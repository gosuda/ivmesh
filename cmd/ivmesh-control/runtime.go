package main

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/audit"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/control/vsrbus"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

const (
	controlRPCGatewaySessions uint64 = 8
	controlReleaseVersion            = protocol.Release(1)
)

// systemLocalClock implements replication.LocalClock and direct 1-node replication.Clock.
type systemLocalClock struct {
	boot time.Time
}

func newSystemLocalClock() *systemLocalClock {
	return &systemLocalClock{boot: time.Now()}
}

func (c *systemLocalClock) Wall() uint64 {
	return uint64(time.Now().UnixNano())
}

func (c *systemLocalClock) Monotonic() uint64 {
	return uint64(time.Since(c.boot).Nanoseconds())
}

func (c *systemLocalClock) Now() replication.TimeSample {
	return replication.TimeSample{
		Wall:         c.Wall(),
		Monotonic:    c.Monotonic(),
		Synchronized: true,
	}
}

type controlRuntime struct {
	spec       *v1alpha1.ControlServerSpec
	logger     *slog.Logger
	auditSink  audit.Sink
	closeAudit func()
	asyncAudit *audit.AsyncSink
	id         *replicaIdentity

	group      protocol.GroupID
	membership replication.Membership
	localIdx   protocol.ReplicaIndex
	clusterCfg replication.ClusterConfig
	processCfg replication.ProcessConfig

	tempDir   string
	storage   *replication.FileStorage
	sm        *statemachine.StateMachine
	metrics   *replication.ReplicaMetrics
	freshness *statemachine.StandbyFreshness
	bus       *vsrbus.Bus
	tcpTr     *vsrbus.TCPTransport
	replica   *replication.Replica
	rpcPool   *vsrbus.ManagedClientPool
	signerMC  *replication.ManagedClient
	ctrlSrv   *server.ControlServer

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	wakeCh chan struct{}
	once   sync.Once
}

func deriveGroupID(clusterID uint64) protocol.GroupID {
	var gid protocol.GroupID
	if clusterID == 0 {
		clusterID = 1
	}
	binary.BigEndian.PutUint64(gid[8:16], clusterID)
	return gid
}

func deriveMemberID(clusterID uint64, replicaID []byte) protocol.MemberID {
	h := sha512.New()
	_, _ = h.Write([]byte("ivmesh-vsr-member-v1"))
	var cb [8]byte
	binary.BigEndian.PutUint64(cb[:], clusterID)
	_, _ = h.Write(cb[:])
	_, _ = h.Write(replicaID)
	sum := h.Sum(nil)
	var out protocol.MemberID
	copy(out[:], sum[:16])
	if out == (protocol.MemberID{}) {
		out[15] = 1
	}
	return out
}

func buildCompactDefaultClusterConfig() replication.ClusterConfig {
	cfg := replication.DefaultClusterConfig()
	cfg.ClientsMax = 32
	cfg.PipelineMax = 4
	cfg.ViewChangeHeadersSuffixMax = 5
	cfg.JournalSlots = 128
	cfg.CompactionOps = 16
	cfg.MessageSizeMax = 64 << 10
	cfg.ApplicationBatchSizeMax = cfg.MessageSizeMax - protocol.HeaderSize
	cfg.ApplicationReplySizeMax = cfg.MessageSizeMax - protocol.HeaderSize
	cfg.BlockSize = 64 << 10
	return cfg
}

func buildClusterConfig(vsr *v1alpha1.VsrTuningConfig) replication.ClusterConfig {
	if vsr == nil {
		return buildCompactDefaultClusterConfig()
	}
	cfg := replication.DefaultClusterConfig()
	if vsr.ClientsMax > 0 {
		cfg.ClientsMax = uint64(vsr.ClientsMax)
	}
	if vsr.PipelineMax > 0 {
		cfg.PipelineMax = uint64(vsr.PipelineMax)
		cfg.ViewChangeHeadersSuffixMax = uint64(vsr.PipelineMax) + 1
	}
	if vsr.ReplicationQuorumMax > 0 {
		cfg.ReplicationQuorumMax = uint64(vsr.ReplicationQuorumMax)
	}
	if vsr.JournalSlots > 0 {
		cfg.JournalSlots = uint64(vsr.JournalSlots)
	}
	if vsr.CompactionOps > 0 {
		cfg.CompactionOps = uint64(vsr.CompactionOps)
	}
	if vsr.MessageSizeMax > 0 {
		cfg.MessageSizeMax = uint64(vsr.MessageSizeMax)
		cfg.ApplicationBatchSizeMax = cfg.MessageSizeMax - protocol.HeaderSize
		cfg.ApplicationReplySizeMax = cfg.MessageSizeMax - protocol.HeaderSize
	}
	if vsr.BlockSize > 0 {
		cfg.BlockSize = uint64(vsr.BlockSize)
	}
	return cfg
}

func buildProcessConfig(vsr *v1alpha1.VsrTuningConfig) replication.ProcessConfig {
	pcfg := replication.DefaultProcessConfig()
	if vsr == nil {
		return pcfg
	}
	if vsr.PrimaryRequestQueueMax > 0 {
		pcfg.PrimaryRequestQueueMax = vsr.PrimaryRequestQueueMax
	}
	if vsr.RepairRequestsMax > 0 {
		pcfg.RepairRequestsMax = vsr.RepairRequestsMax
	}
	if vsr.ScrubReadConcurrency > 0 {
		pcfg.ScrubReadConcurrency = vsr.ScrubReadConcurrency
	}
	if vsr.StorageSizeLimit > 0 {
		pcfg.StorageSizeLimit = vsr.StorageSizeLimit
	}
	return pcfg
}

func buildMembership(spec *v1alpha1.ControlServerSpec, id *replicaIdentity) (replication.Membership, protocol.ReplicaIndex, error) {
	if len(spec.Replicas) <= 1 {
		mid := deriveMemberID(spec.ClusterId, id.replicaID)
		var m replication.Membership
		m.Members[0] = mid
		m.ActiveCount = 1
		m.StandbyCount = 0
		m.LocalMember = mid
		return m, 0, m.Validate()
	}
	if len(spec.Replicas) > replication.MembersMax {
		return replication.Membership{}, 0, fmt.Errorf("ivmesh-control: replicas count %d exceeds MembersMax", len(spec.Replicas))
	}
	var m replication.Membership
	var active, standby uint8
	var localMember protocol.MemberID
	foundLocal := false
	for i, r := range spec.Replicas {
		if r == nil {
			return replication.Membership{}, 0, fmt.Errorf("ivmesh-control: replicas[%d] is nil", i)
		}
		idx := int(r.ReplicaIndex)
		if idx < 0 || idx >= len(spec.Replicas) {
			return replication.Membership{}, 0, fmt.Errorf("ivmesh-control: invalid replica index %d", idx)
		}
		rid := r.ReplicaId
		if len(rid) == 0 {
			rid = fmt.Appendf(nil, "replica-%d", idx)
		}
		mid := deriveMemberID(spec.ClusterId, rid)
		m.Members[idx] = mid
		if r.IsStandby {
			standby++
		} else {
			active++
		}
		if r.ReplicaIndex == spec.ReplicaIndex {
			localMember = mid
			foundLocal = true
		}
	}
	if !foundLocal {
		return replication.Membership{}, 0, fmt.Errorf("ivmesh-control: local replica index %d not present in replicas roster", spec.ReplicaIndex)
	}
	m.ActiveCount = active
	m.StandbyCount = standby
	m.LocalMember = localMember
	if err := m.Validate(); err != nil {
		return replication.Membership{}, 0, err
	}
	localIdx, ok := m.LocalIndex()
	if !ok {
		return replication.Membership{}, 0, errors.New("ivmesh-control: local replica index lookup failed")
	}
	return m, localIdx, nil
}

func resolveVSRStoragePath(spec *v1alpha1.ControlServerSpec) (string, string, error) {
	if spec.VsrFilePath != "" {
		if err := os.MkdirAll(filepath.Dir(spec.VsrFilePath), 0o700); err != nil {
			return "", "", err
		}
		return spec.VsrFilePath, "", nil
	}
	if spec.DataDir != "" {
		if err := os.MkdirAll(spec.DataDir, 0o700); err != nil {
			return "", "", err
		}
		return filepath.Join(spec.DataDir, "replica.vsr"), "", nil
	}
	tempDir, err := os.MkdirTemp("", "ivmesh-vsr-*")
	if err != nil {
		return "", "", err
	}
	return filepath.Join(tempDir, "replica.vsr"), tempDir, nil
}

func formatVSRStorageAtomic(
	ctx context.Context,
	vsrPath string,
	group protocol.GroupID,
	membership replication.Membership,
	clusterCfg replication.ClusterConfig,
) error {
	tmpPath := vsrPath + ".fmt.tmp"
	_ = os.Remove(tmpPath)
	fmtStore, err := replication.OpenFileStorage(tmpPath, replication.FileStorageOptions{Create: true})
	if err != nil {
		return fmt.Errorf("ivmesh-control: create temp vsr storage: %w", err)
	}
	ferr := replication.Format(ctx, replication.FormatConfig{
		Group:          group,
		Membership:     membership,
		Cluster:        clusterCfg,
		CurrentRelease: controlReleaseVersion,
	}, replication.FormatDependencies{Storage: fmtStore})
	cerr := fmtStore.Close()
	if ferr != nil || cerr != nil {
		_ = os.Remove(tmpPath)
		if ferr != nil {
			return fmt.Errorf("ivmesh-control: format vsr storage: %w", ferr)
		}
		return fmt.Errorf("ivmesh-control: close formatted vsr storage: %w", cerr)
	}
	if rerr := os.Rename(tmpPath, vsrPath); rerr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("ivmesh-control: rename formatted vsr storage: %w", rerr)
	}
	return nil
}

func openOrFormatVSRStorage(
	ctx context.Context,
	spec *v1alpha1.ControlServerSpec,
	group protocol.GroupID,
	membership replication.Membership,
	clusterCfg replication.ClusterConfig,
) (*replication.FileStorage, string, error) {
	vsrPath, tempDir, err := resolveVSRStoragePath(spec)
	if err != nil {
		return nil, "", err
	}
	cleanupTemp := func() {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
	}

	info, err := os.Stat(vsrPath)
	needFormat := errors.Is(err, os.ErrNotExist) || (err == nil && info.Size() == 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		cleanupTemp()
		return nil, "", err
	}
	if needFormat {
		if err := formatVSRStorageAtomic(ctx, vsrPath, group, membership, clusterCfg); err != nil {
			cleanupTemp()
			return nil, "", err
		}
	}
	fs, err := replication.OpenFileStorage(vsrPath, replication.FileStorageOptions{Create: false})
	if err != nil {
		cleanupTemp()
		return nil, "", fmt.Errorf("ivmesh-control: open vsr storage %q: %w", vsrPath, err)
	}
	return fs, tempDir, nil
}

func startControlRuntime(parentCtx context.Context, spec *v1alpha1.ControlServerSpec, logger *slog.Logger) (*controlRuntime, error) {
	sink, closeAudit, asyncAudit, err := openAuditSinkDetailed(spec.Audit)
	if err != nil {
		return nil, err
	}
	id, err := loadOrCreateReplicaIdentity(spec)
	if err != nil {
		closeAudit()
		return nil, err
	}
	group := deriveGroupID(spec.ClusterId)
	membership, localIdx, err := buildMembership(spec, id)
	if err != nil {
		id.wipe()
		closeAudit()
		return nil, err
	}
	clusterCfg := buildClusterConfig(spec.Vsr)
	if membership.ActiveCount == 1 && clusterCfg.ReplicationQuorumMax > 1 {
		clusterCfg.ReplicationQuorumMax = 1
	}
	if err := clusterCfg.Validate(membership.ActiveCount, membership.StandbyCount); err != nil {
		id.wipe()
		closeAudit()
		return nil, fmt.Errorf("ivmesh-control: invalid supervsr cluster config: %w", err)
	}
	processCfg := buildProcessConfig(spec.Vsr)

	ctx, cancel := context.WithCancel(parentCtx)
	rt := &controlRuntime{
		spec:       spec,
		logger:     logger,
		auditSink:  sink,
		closeAudit: closeAudit,
		asyncAudit: asyncAudit,
		id:         id,
		group:      group,
		membership: membership,
		localIdx:   localIdx,
		clusterCfg: clusterCfg,
		processCfg: processCfg,
		metrics:    &replication.ReplicaMetrics{},
		freshness:  statemachine.NewStandbyFreshness(statemachine.DefaultStandbyMaxLag, statemachine.DefaultStandbyMaxCommitGap),
		ctx:        ctx,
		cancel:     cancel,
		wakeCh:     make(chan struct{}, 1),
	}
	if err := rt.initComponents(); err != nil {
		rt.Close()
		return nil, err
	}
	return rt, nil
}

func (rt *controlRuntime) initComponents() error {
	fs, tempDir, err := openOrFormatVSRStorage(rt.ctx, rt.spec, rt.group, rt.membership, rt.clusterCfg)
	if err != nil {
		return err
	}
	rt.storage = fs
	rt.tempDir = tempDir

	smCfg := statemachine.Config{
		Cluster:   rt.clusterCfg,
		GroupID:   fmt.Sprintf("cluster-%d", rt.spec.ClusterId),
		AuditSink: rt.auditSink,
	}
	if rt.spec.Vsr != nil && rt.spec.Vsr.CheckpointMax > 0 {
		smCfg.CheckpointMax = rt.spec.Vsr.CheckpointMax
	}
	sm, err := statemachine.New(smCfg)
	if err != nil {
		return err
	}
	rt.sm = sm

	clock, err := rt.buildClock()
	if err != nil {
		return err
	}
	rt.sm.SetClock(clock)

	if err := rt.initBusAndReplica(clock); err != nil {
		return err
	}
	if err := rt.initClientPools(clock); err != nil {
		return err
	}
	return rt.initControlServerAndWorkers()
}

func (rt *controlRuntime) initBusAndReplica(clock replication.Clock) error {
	var transportHolder atomic.Pointer[vsrbus.TCPTransport]
	bus, err := vsrbus.NewBus(vsrbus.Config{
		LocalIndex:        rt.localIdx,
		MemberCount:       rt.membership.ActiveCount + rt.membership.StandbyCount,
		Group:             rt.group,
		MessageSizeMax:    uint32(rt.clusterCfg.MessageSizeMax),
		ChecksumAlgorithm: rt.clusterCfg.ChecksumAlgorithm,
		Transport:         &lazyPeerTransport{ptr: &transportHolder},
		OnPrimaryFrame: func(protocol.ReplicaIndex, protocol.Command) {
			rt.freshness.ObservePrimaryFrame()
		},
		PrimaryProvider: func() protocol.ReplicaIndex {
			if rt.replica == nil {
				return 0
			}
			return rt.membership.Primary(rt.replica.Snapshot().View)
		},
	})
	if err != nil {
		return err
	}
	rt.bus = bus

	rep, err := replication.Open(rt.ctx, replication.Config{
		Group:            rt.group,
		Membership:       rt.membership,
		Cluster:          rt.clusterCfg,
		Process:          rt.processCfg,
		CurrentRelease:   controlReleaseVersion,
		ClientReleaseMin: controlReleaseVersion,
	}, replication.Dependencies{
		Storage:      rt.storage,
		MessageBus:   rt.bus,
		Clock:        clock,
		Entropy:      rand.Reader,
		StateMachine: rt.sm,
		Metrics:      rt.metrics,
		Logger:       rt.logger,
	})
	if err != nil {
		return fmt.Errorf("ivmesh-control: open supervsr replica: %w", err)
	}
	// Publish rt.replica and attach the replica callback BEFORE starting
	// TCPTransport acceptLoop so inbound peer frames never race with startup.
	rt.replica = rep
	rt.bus.AttachReplica(rep.Submit)

	if len(rt.spec.Replicas) > 1 {
		if err := rt.initTCPTransport(&transportHolder); err != nil {
			return err
		}
	}

	rt.wg.Go(func() {
		if rerr := rep.Run(rt.ctx); rerr != nil && !errors.Is(rerr, context.Canceled) {
			rt.logger.Error("supervsr replica stopped", "err", rerr)
		}
	})
	return nil
}

func (rt *controlRuntime) buildClock() (replication.Clock, error) {
	localClock := newSystemLocalClock()
	if rt.membership.ActiveCount == 1 {
		return localClock, nil
	}
	quorum := uint8(min(rt.clusterCfg.ReplicationQuorumMax, uint64(rt.membership.ActiveCount)))
	return replication.NewClockSynchronizer(localClock, rt.localIdx, rt.membership.ActiveCount, quorum, rt.processCfg)
}

func (rt *controlRuntime) initTCPTransport(holder *atomic.Pointer[vsrbus.TCPTransport]) error {
	listenAddr := rt.spec.VsrBusListenAddr
	if listenAddr == "" {
		for _, r := range rt.spec.Replicas {
			if r != nil && r.ReplicaIndex == rt.spec.ReplicaIndex {
				listenAddr = r.VsrBusAddr
				break
			}
		}
	}
	peers := make([]vsrbus.PeerEndpoint, 0, len(rt.spec.Replicas))
	for _, r := range rt.spec.Replicas {
		if r == nil || r.ReplicaIndex == rt.spec.ReplicaIndex {
			continue
		}
		rid := r.ReplicaId
		if len(rid) == 0 {
			rid = fmt.Appendf(nil, "replica-%d", r.ReplicaIndex)
		}
		peers = append(peers, vsrbus.PeerEndpoint{
			Index:       protocol.ReplicaIndex(r.ReplicaIndex),
			MemberID:    deriveMemberID(rt.spec.ClusterId, rid),
			Addr:        r.VsrBusAddr,
			SignSuiteID: uint16(r.SignSuiteId),
			PublicKey:   r.PublicKey,
		})
	}
	tr, err := vsrbus.NewTCPTransport(vsrbus.TCPTransportConfig{
		ClusterID:      rt.spec.ClusterId,
		LocalIndex:     rt.localIdx,
		ListenAddr:     listenAddr,
		SignSuiteID:    rt.id.signSuiteID,
		SignPrivKey:    rt.id.privKey,
		MessageSizeMax: uint32(rt.clusterCfg.MessageSizeMax),
		ClientsMax:     int(rt.clusterCfg.ClientsMax),
		Peers:          peers,
		Bus:            rt.bus,
	})
	if err != nil {
		return err
	}
	rt.tcpTr = tr
	holder.Store(tr)
	return nil
}

func (rt *controlRuntime) initClientPools(clock replication.Clock) error {
	gateways := uint64(rt.membership.ActiveCount + rt.membership.StandbyCount)
	perGW := controlRPCGatewaySessions
	// Reserve 1 dedicated ManagedClient for signer/reconciler per replica.
	for perGW > 1 && vsrbus.ValidateClientBudget(gateways, perGW+1, uint64(rt.membership.ActiveCount), rt.clusterCfg.ClientsMax) != nil {
		perGW--
	}
	pool, err := vsrbus.NewManagedClientPool(vsrbus.PoolConfig{
		Gateways:           gateways,
		SessionsPerGateway: perGW,
		ActiveMax:          uint64(rt.membership.ActiveCount) + gateways, // account for 1 dedicated signer per gateway
		ClientsMax:         rt.clusterCfg.ClientsMax,
		Group:              rt.group,
		Release:            controlReleaseVersion,
		ActiveCount:        rt.membership.ActiveCount,
		MessageSizeMax:     uint32(rt.clusterCfg.MessageSizeMax),
		ChecksumAlgorithm:  rt.clusterCfg.ChecksumAlgorithm,
		Process:            rt.processCfg,
		Bus:                rt.bus,
		Clock:              clock,
		RegisterCallback: func(cid protocol.ClientID, mc *replication.ManagedClient) {
			rt.bus.AttachLocalClient(cid, func(from protocol.ReplicaIndex, raw []byte) {
				mc.HandleFrame(from, raw)
			})
		},
	})
	if err != nil {
		return err
	}
	rt.rpcPool = pool

	var signerID protocol.ClientID
	if _, err := rand.Read(signerID[:]); err != nil {
		return err
	}
	signerMC, err := replication.NewManagedClient(replication.ClientConfig{
		Group:             rt.group,
		ID:                signerID,
		Release:           controlReleaseVersion,
		ActiveCount:       rt.membership.ActiveCount,
		MessageSizeMax:    uint32(rt.clusterCfg.MessageSizeMax),
		ChecksumAlgorithm: rt.clusterCfg.ChecksumAlgorithm,
		Process:           rt.processCfg,
	}, rt.bus.ClientBusFor(signerID), clock, rand.Reader)
	if err != nil {
		return err
	}
	rt.bus.AttachLocalClient(signerID, func(from protocol.ReplicaIndex, raw []byte) {
		signerMC.HandleFrame(from, raw)
	})
	rt.signerMC = signerMC
	return nil
}

func (rt *controlRuntime) initControlServerAndWorkers() error {
	ctrlSrv, err := server.NewControlServer(server.Config{
		StateMachine:          rt.sm,
		Submit:                rt.submit,
		Freshness:             rt.freshness,
		ReplicaSnapshot:       rt.replica.Snapshot,
		ReplicaMetrics:        rt.metrics.Snapshot,
		IsPrimary:             rt.isPrimary,
		ReplicaCert:           rt.id.cert,
		ReplicaSignSuiteID:    rt.id.signSuiteID,
		ReplicaSignPrivKey:    rt.id.privKey,
		RequireReplicaSigning: true,
		OnStateChanged:        rt.wakeSigner,
	})
	if err != nil {
		return err
	}
	rt.ctrlSrv = ctrlSrv
	rt.wg.Go(rt.runSignerAndReconcilerLoop)
	return nil
}

func (rt *controlRuntime) isPrimary() bool {
	if rt.replica == nil {
		return false
	}
	snap := rt.replica.Snapshot()
	return snap.Status == replication.StatusNormal && rt.membership.Primary(snap.View) == rt.localIdx
}

func (rt *controlRuntime) submit(ctx context.Context, op protocol.Operation, body []byte) ([]byte, error) {
	rep, err := rt.rpcPool.Submit(ctx, op, body)
	if err != nil {
		return nil, err
	}
	return rep.Body, nil
}

func (rt *controlRuntime) submitSigner(ctx context.Context, op protocol.Operation, body []byte) error {
	if rt.signerMC.State() != replication.ClientRegistered {
		if err := rt.signerMC.Register(ctx); err != nil {
			return err
		}
	}
	_, err := rt.signerMC.Submit(ctx, op, body)
	return err
}

func (rt *controlRuntime) wakeSigner() {
	select {
	case rt.wakeCh <- struct{}{}:
	default:
	}
}

func (rt *controlRuntime) Close() {
	rt.once.Do(func() {
		rt.cancel()
		if rt.ctrlSrv != nil {
			rt.ctrlSrv.CloseSessions()
		}
		if rt.signerMC != nil {
			_ = rt.signerMC.Close()
		}
		if rt.rpcPool != nil {
			_ = rt.rpcPool.Close()
		}
		if rt.replica != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = rt.replica.Close(closeCtx)
			cancel()
		}
		if rt.bus != nil {
			_ = rt.bus.Close()
		}
		if rt.tcpTr != nil {
			_ = rt.tcpTr.Close()
		}
		rt.wg.Wait()
		if rt.sm != nil {
			_ = rt.sm.Close()
		}
		if rt.storage != nil {
			_ = rt.storage.Close()
		}
		if rt.tempDir != "" {
			_ = os.RemoveAll(rt.tempDir)
		}
		if rt.closeAudit != nil {
			rt.closeAudit()
		}
		rt.id.wipe()
	})
}

type lazyPeerTransport struct {
	ptr *atomic.Pointer[vsrbus.TCPTransport]
}

func (l *lazyPeerTransport) WriteReplica(to protocol.ReplicaIndex, wire []byte) error {
	if tr := l.ptr.Load(); tr != nil {
		return tr.WriteReplica(to, wire)
	}
	return nil
}

func (l *lazyPeerTransport) WriteClient(to protocol.ClientID, wire []byte) error {
	if tr := l.ptr.Load(); tr != nil {
		return tr.WriteClient(to, wire)
	}
	return nil
}

func (l *lazyPeerTransport) WriteClientRequest(to protocol.ReplicaIndex, clientID protocol.ClientID, raw []byte) error {
	if tr := l.ptr.Load(); tr != nil {
		return tr.WriteClientRequest(to, clientID, raw)
	}
	return nil
}
