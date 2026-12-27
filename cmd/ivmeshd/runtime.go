package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	ctrlclient "gosuda.org/ivmesh/internal/control/client"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/osnet"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	endpointTTLSeconds      int64 = 3600
	endpointRefreshInterval       = 20 * time.Minute
	endpointPollInterval          = 30 * time.Second
	fetchCertInitialBackoff       = 50 * time.Millisecond
	fetchCertMaxBackoff           = 500 * time.Millisecond
	fetchCertDefaultTimeout       = 30 * time.Second
)

type peerDirectoryEntry struct {
	nodeID         [cert.NodeIDSize]byte
	hostname       string
	meshIPv4       netip.Addr
	meshIPv6       netip.Addr
	tags           []string
	approvedRoutes []netip.Prefix
	isExitNode     bool
	destB32        string
}

type phaseBInput struct {
	m             *meshRuntime
	id            *meshIdentity
	pinnedSuiteID uint16
	pinnedRootPub []byte
	wm            ctrlclient.Watermarks
	req           *v1alpha1.UpRequest
}

type phaseBState struct {
	ivnpOpts        engine.IVNPOptions
	router          *ivnp.Router
	dest            *ivnp.Destination
	destB32         string
	destHash        ivnp.Hash
	pinnedRelays    []ivnp.Hash
	ctrlClient      *ctrlclient.Client
	signedCert      *v1alpha1.SignedNodeCert
	parsedCert      *cert.NodeCert
	verifiedTB      *cert.ReplicaTrustBundle
	pendingApproval bool
}

func (p *phaseBState) cleanup() {
	if p == nil {
		return
	}
	if p.ctrlClient != nil {
		_ = p.ctrlClient.Close()
	}
	if p.dest != nil {
		_ = p.dest.Close()
	}
	if p.router != nil {
		_ = p.router.Close()
	}
}

func (d *Daemon) daemonHostname() string {
	if meta := d.cfg.GetMetadata(); meta != nil && strings.TrimSpace(meta.Name) != "" {
		return strings.TrimSpace(meta.Name)
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return "ivmesh-node"
}

func (d *Daemon) activateConnectedMesh(
	ctx context.Context,
	m *meshRuntime,
	req *v1alpha1.UpRequest,
) (*v1alpha1.UpResponse, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.stateMu.RLock()
	running := m.eng != nil
	m.stateMu.RUnlock()
	if running {
		return d.reactivateRunningMeshLocked(ctx, m, req)
	}

	in, err := d.prepareConnectedPhaseA(ctx, m, req)
	if err != nil {
		return nil, err
	}

	phaseB, err := d.bootConnectedPhaseB(ctx, in)
	if err != nil {
		in.id.wipe()
		return nil, err
	}
	if phaseB.pendingApproval {
		phaseB.cleanup()
		in.id.wipe()
		return &v1alpha1.UpResponse{
			Ok:      false,
			Message: "enrollment submitted; pending manual admin approval",
		}, nil
	}

	// bootConnectedPhaseC owns cleanup of phaseB and in.id on failure once called.
	if err := d.bootConnectedPhaseC(ctx, m, in.id, phaseB, req); err != nil {
		return nil, err
	}

	m.stateMu.RLock()
	tun := m.tunName
	m.stateMu.RUnlock()
	return &v1alpha1.UpResponse{
		Ok:      true,
		Message: fmt.Sprintf("mesh %s is up (%s)", m.name, tun),
	}, nil
}

func (d *Daemon) reactivateRunningMeshLocked(ctx context.Context, m *meshRuntime, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error) {
	reqExit := strings.TrimSpace(req.GetExitNode())
	if reqExit != "" {
		if err := d.applyMeshExitNodeLocked(ctx, m, reqExit); err != nil {
			return nil, err
		}
	} else {
		m.stateMu.RLock()
		hadExit := m.activeExitNode != "" || m.desiredExitNode != ""
		m.stateMu.RUnlock()
		if hadExit {
			d.clearMeshExitNodeLocked(ctx, m, true)
		}
	}
	m.stateMu.Lock()
	m.up = true
	tun := m.tunName
	m.stateMu.Unlock()
	return &v1alpha1.UpResponse{
		Ok:      true,
		Message: fmt.Sprintf("mesh %s is up (%s)", m.name, tun),
	}, nil
}

func (d *Daemon) prepareConnectedPhaseA(ctx context.Context, m *meshRuntime, req *v1alpha1.UpRequest) (phaseBInput, error) {
	signSuiteID := uint16(m.profile.SignSuiteId)
	if signSuiteID == 0 {
		signSuiteID = sign.SuiteMLDSA87Ed448
	}
	id, err := loadOrCreateMeshIdentity(d.ks, m.meshID, signSuiteID)
	if err != nil {
		return phaseBInput{}, err
	}
	pinnedSuiteID, pinnedRootPub, err := loadPinnedRoot(d.ks, m.meshID, m.profile.TrustBundle)
	if err != nil {
		id.wipe()
		return phaseBInput{}, err
	}
	wm := loadPersistedWatermarks(d.ks, m.meshID)

	// Seed monotonic endpoint sequence above both persisted sequence and Unix time
	// so restarts never conflict with previously published control-plane seq values.
	seedSeq := max(loadPersistedEndpointSeq(d.ks, m.meshID), uint64(max(int64(1), d.nowFn().Unix())))
	m.epSeq.Store(seedSeq)

	if !d.cfg.Spec.UserspaceMode {
		if rerr := d.osnetCfg.RecoverPendingDNS(ctx, m.name); rerr != nil {
			d.logger.Warn("pending DNS rollback recovery failed", "mesh", m.name, "err", rerr)
		}
		var uplink osnet.UplinkInfo
		if u, uerr := d.osnetCfg.DetectUplink(ctx, d.cfg.Spec.LinuxFwmark); uerr == nil {
			uplink = u
		}
		m.sockCtrlPtr.Store(&routing.SocketControlConfig{
			LinuxFwMark:    d.cfg.Spec.LinuxFwmark,
			ExitNodeActive: false,
			UplinkIndex:    uplink.InterfaceIdx,
		})
	} else {
		m.sockCtrlPtr.Store(nil)
	}
	return phaseBInput{
		m:             m,
		id:            id,
		pinnedSuiteID: pinnedSuiteID,
		pinnedRootPub: pinnedRootPub,
		wm:            wm,
		req:           req,
	}, nil
}

func (d *Daemon) bootConnectedPhaseB(ctx context.Context, in phaseBInput) (*phaseBState, error) {
	ivnpOpts, router, dest, pinnedRelays, err := d.startSharedIVNP(ctx, in.m, in.id)
	if err != nil {
		return nil, err
	}
	storedCert, _ := loadPersistedNodeCert(d.ks, in.m.meshID)
	ctrlCli, err := d.newMeshControlClient(in, dest, storedCert)
	if err != nil {
		_ = dest.Close()
		_ = router.Close()
		return nil, fmt.Errorf("ivmeshd: init control client: %w", err)
	}
	st := &phaseBState{
		ivnpOpts:     ivnpOpts,
		router:       router,
		dest:         dest,
		destB32:      dest.B32(),
		destHash:     dest.Hash(),
		pinnedRelays: pinnedRelays,
		ctrlClient:   ctrlCli,
		verifiedTB:   ctrlCli.VerifiedTrustBundle(),
	}
	if err := d.resolveInitialNodeCert(ctx, in, st, storedCert); err != nil {
		st.cleanup()
		return nil, err
	}
	return st, nil
}

func (d *Daemon) startSharedIVNP(
	ctx context.Context,
	m *meshRuntime,
	id *meshIdentity,
) (engine.IVNPOptions, *ivnp.Router, *ivnp.Destination, []ivnp.Hash, error) {
	ivnpOpts, err := engine.IVNPOptionsFromMeshProfile(m.profile)
	if err != nil {
		return engine.IVNPOptions{}, nil, nil, nil, err
	}
	d.applyDaemonIVNPOverrides(&ivnpOpts, m)
	ivnpOpts.Identity = id.ivnpID
	ivnpOpts.Logger = d.logger

	routerCfg, err := engine.BuildIVNPRouterConfig(ivnpOpts)
	if err != nil {
		return engine.IVNPOptions{}, nil, nil, nil, err
	}
	baseCtx := context.WithoutCancel(ctx)
	router, err := ivnp.NewRouter(baseCtx, routerCfg)
	if err != nil {
		return engine.IVNPOptions{}, nil, nil, nil, fmt.Errorf("ivmeshd: start ivnp router: %w", err)
	}
	destCfg := engine.BuildIVNPDestinationConfig(ivnpOpts, func(info ivnp.PeerRouteInfo) {
		if fn := m.pathSwap.Load(); fn != nil {
			(*fn)(info)
		}
	})
	dest, err := router.NewDestination(baseCtx, destCfg)
	if err != nil {
		_ = router.Close()
		return engine.IVNPOptions{}, nil, nil, nil, fmt.Errorf("ivmeshd: start ivnp destination: %w", err)
	}

	pinnedRelays := importAndPinBootstrapRelays(ctx, router, m.profile.BootstrapRelays, d.logger)
	if hasIVNPControlEndpoint(m.profile.ControlEndpoints) {
		readyCtx, readyCancel := context.WithTimeout(ctx, 15*time.Second)
		_ = router.WaitReadyNetwork(readyCtx, engine.IVNPNetworkHandle)
		_ = dest.WaitReady(readyCtx)
		readyCancel()
	}
	return ivnpOpts, router, dest, pinnedRelays, nil
}

func (d *Daemon) applyDaemonIVNPOverrides(ivnpOpts *engine.IVNPOptions, m *meshRuntime) {
	if d.cfg.Spec.MobileProfile {
		ivnpOpts.Profile = engine.ProfileMobile
	}
	if m.outboundOnly {
		ivnpOpts.Mode = engine.ModeClientOutboundOnly
	}
	if d.cfg.Spec.StateDir != "" {
		ivnpOpts.StateDir = filepath.Join(d.cfg.Spec.StateDir, "ivnp", m.name)
	}
	if !d.cfg.Spec.UserspaceMode {
		ivnpOpts.SocketControl = func(network, address string, c syscall.RawConn) error {
			sc := m.sockCtrlPtr.Load()
			if sc == nil {
				return nil
			}
			return routing.SocketControlFunc(*sc)(network, address, c)
		}
	}
}

func (d *Daemon) newMeshControlClient(
	in phaseBInput,
	dest *ivnp.Destination,
	storedCert *v1alpha1.SignedNodeCert,
) (*ctrlclient.Client, error) {
	prefAEADs := effectivePreferredAEADs(in.m.profile)
	var sockCtrlProvider func() routing.SocketControlConfig
	if !d.cfg.Spec.UserspaceMode {
		sockCtrlProvider = func() routing.SocketControlConfig {
			if sc := in.m.sockCtrlPtr.Load(); sc != nil {
				return *sc
			}
			return routing.SocketControlConfig{}
		}
	}
	return ctrlclient.New(ctrlclient.Config{
		MeshID:                  in.m.meshID,
		Endpoints:               in.m.profile.ControlEndpoints,
		TrustBundle:             in.m.profile.TrustBundle,
		PinnedRootPubKey:        in.pinnedRootPub,
		PinnedRootSignSuiteID:   in.pinnedSuiteID,
		KEMSuiteID:              uint16(in.m.profile.KemSuiteId),
		PreferredAEADs:          prefAEADs,
		AllowClassicalDowngrade: in.m.profile.AllowClassicalDowngrade,
		StrictCamouflage:        in.m.profile.StrictCamouflage,
		NodeCert:                storedCert,
		NodeSignSuiteID:         in.id.signSuiteID,
		NodeSignPrivKey:         in.id.privKey,
		SocketControl:           sockCtrlProvider,
		IVNPDest:                dest,
		InitialWatermarks:       in.wm,
		Now:                     d.nowFn,
		Logger:                  d.logger,
	})
}

func (d *Daemon) resolveInitialNodeCert(
	ctx context.Context,
	in phaseBInput,
	st *phaseBState,
	storedCert *v1alpha1.SignedNodeCert,
) error {
	nowUnix := d.nowFn().Unix()
	if storedCert != nil {
		if parsed, err := cert.NodeCertFromProto(storedCert); err == nil {
			if cert.VerifyNodeCert(parsed, st.verifiedTB, nil, nowUnix) == nil &&
				parsed.NodeID == in.id.nodeID &&
				ivnp.Hash(parsed.IVNPDestHash) == st.destHash {
				st.signedCert = storedCert
				st.parsedCert = parsed
				return nil
			}
		}
	}

	signedCert, pending, err := d.enrollOrFetchCert(ctx, in.m, in.id, st, in.req)
	if err != nil {
		return err
	}
	if pending {
		st.pendingApproval = true
		return nil
	}

	parsed, err := cert.NodeCertFromProto(signedCert)
	if err != nil {
		return fmt.Errorf("ivmeshd: parse fetched NodeCert: %w", err)
	}
	if err := cert.VerifyNodeCert(parsed, st.verifiedTB, nil, d.nowFn().Unix()); err != nil {
		return fmt.Errorf("ivmeshd: verify fetched NodeCert: %w", err)
	}
	if parsed.NodeID != in.id.nodeID || ivnp.Hash(parsed.IVNPDestHash) != st.destHash {
		return errors.New("ivmeshd: fetched NodeCert identity or IVNP destination mismatch")
	}
	if err := savePersistedNodeCert(d.ks, in.m.meshID, signedCert); err != nil {
		return err
	}
	if err := st.ctrlClient.UpdateNodeCert(signedCert); err != nil {
		return err
	}
	st.signedCert = signedCert
	st.parsedCert = parsed
	return nil
}

func effectivePreferredAEADs(prof *v1alpha1.MeshProfileSpec) []uint16 {
	out := make([]uint16, 0, len(prof.PreferredAeads))
	for _, a := range prof.PreferredAeads {
		if a > 0 && a <= 0xffff {
			out = append(out, uint16(a))
		}
	}
	if len(out) == 0 {
		return []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305}
	}
	return out
}

func (d *Daemon) enrollOrFetchCert(
	ctx context.Context,
	m *meshRuntime,
	id *meshIdentity,
	st *phaseBState,
	req *v1alpha1.UpRequest,
) (*v1alpha1.SignedNodeCert, bool, error) {
	// Always probe FetchCert(AuthModeEnroll) first regardless of whether a
	// PreAuthKey is still present in env/args so nodes recovering after manual
	// approval never re-submit an already-consumed single-use PreAuthKey.
	if sc, ferr := st.ctrlClient.FetchCert(ctx, controlcrypto.AuthModeEnroll, id.nodeID[:]); ferr == nil && sc != nil {
		return sc, false, nil
	} else if connect.CodeOf(ferr) == connect.CodeFailedPrecondition {
		return d.pollFetchCert(ctx, st.ctrlClient, id.nodeID[:])
	}

	preAuth := strings.TrimSpace(req.GetPreAuthKey())
	if preAuth == "" {
		preAuth = strings.TrimSpace(os.Getenv(preAuthKeyEnv))
	}

	initSeq := m.epSeq.Add(1)
	initEP, err := d.signCurrentEndpoints(m, id, st.router, st.destB32, initSeq)
	if err != nil {
		return nil, false, err
	}
	var pakHash []byte
	if preAuth != "" {
		rawSecret := []byte(preAuth)
		sum := sha512.Sum512(rawSecret)
		clear(rawSecret)
		pakHash = sum[:]
		defer clear(pakHash)
	}
	leaseTTL := m.profile.NodeCertTtlSeconds
	if leaseTTL == 0 {
		leaseTTL = v1alpha1.DefaultNodeCertTTLSeconds
	}
	res, err := st.ctrlClient.Enroll(ctx, &v1alpha1.EnrollNodeCmd{
		NodeId:              bytes.Clone(id.nodeID[:]),
		Hostname:            d.daemonHostname(),
		IdentitySignSuiteId: uint32(id.signSuiteID),
		IdentityPubKey:      bytes.Clone(id.pubKey),
		IvnpDestHash:        bytes.Clone(st.destHash[:]),
		PreAuthKeyHash:      pakHash,
		LeaseTtlSeconds:     int64(leaseTTL),
		InitialEndpoints:    initEP,
	})
	if err != nil {
		return nil, false, fmt.Errorf("ivmeshd: control enroll failed: %w", err)
	}
	switch res.Status {
	case v1alpha1.CommandStatus_COMMAND_STATUS_OK, v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS:
		_ = savePersistedEndpointSeq(d.ks, m.meshID, initSeq)
	default:
		return nil, false, fmt.Errorf("ivmeshd: control enroll rejected (%s): %s", res.Status, res.ErrorMessage)
	}
	return d.pollFetchCert(ctx, st.ctrlClient, id.nodeID[:])
}

func (d *Daemon) pollFetchCert(
	ctx context.Context,
	ctrlCli *ctrlclient.Client,
	nodeID []byte,
) (*v1alpha1.SignedNodeCert, bool, error) {
	pollCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		pollCtx, cancel = context.WithTimeout(ctx, fetchCertDefaultTimeout)
		defer cancel()
	}

	backoff := fetchCertInitialBackoff
	var lastErr error
	for {
		sc, err := ctrlCli.FetchCert(pollCtx, controlcrypto.AuthModeEnroll, nodeID)
		if err == nil && sc != nil {
			return sc, false, nil
		}
		lastErr = err
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			return nil, false, fmt.Errorf("ivmeshd: FetchCert failed: %w", err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			if connect.CodeOf(lastErr) == connect.CodeFailedPrecondition {
				return nil, true, nil
			}
			return nil, false, pollCtx.Err()
		case <-timer.C:
		}
		backoff = min(backoff*2, fetchCertMaxBackoff)
	}
}

func (d *Daemon) signCurrentEndpoints(
	m *meshRuntime,
	id *meshIdentity,
	router *ivnp.Router,
	destB32 string,
	seq uint64,
) (*v1alpha1.SignedNodeEndpoints, error) {
	if seq == 0 {
		seq = 1
	}
	riWire, err := router.ExportLocalRouterInfo(engine.IVNPNetworkHandle)
	if err != nil {
		return nil, fmt.Errorf("ivmeshd: export local RouterInfo: %w", err)
	}
	localHash := router.Hash()
	var routerHashBytes []byte
	if localHash != (ivnp.Hash{}) {
		routerHashBytes = bytes.Clone(localHash[:])
	} else {
		rHash := sha512.Sum512(riWire)
		routerHashBytes = bytes.Clone(rHash[:cert.RouterHashSize])
	}

	s, err := sign.Lookup(id.signSuiteID)
	if err != nil {
		return nil, err
	}
	bodyBytes, err := (&v1alpha1.NodeEndpointsBody{
		MeshId:             m.meshID,
		NodeId:             bytes.Clone(id.nodeID[:]),
		Seq:                seq,
		ExpiresAtUnix:      d.nowFn().Unix() + endpointTTLSeconds,
		IvnpDestB32:        destB32,
		IvnpRouterHash:     routerHashBytes,
		IvnpRouterInfoWire: riWire,
	}).MarshalVT()
	if err != nil {
		return nil, err
	}
	digest := cert.NodeEndpointsProtoSignDigest(bodyBytes)
	sig, err := s.Sign(rand.Reader, id.privKey, digest[:])
	if err != nil {
		return nil, err
	}
	return &v1alpha1.SignedNodeEndpoints{
		BodyBytes:   bodyBytes,
		SignSuiteId: uint32(id.signSuiteID),
		Signature:   sig,
	}, nil
}

func (d *Daemon) bootConnectedPhaseC(
	ctx context.Context,
	m *meshRuntime,
	id *meshIdentity,
	st *phaseBState,
	req *v1alpha1.UpRequest,
) error {
	selfV4, selfV6 := resolveAuthoritativeMeshIPs(m, st.parsedCert)
	dev, nsDev, tunName, err := d.openMeshPacketDevice(ctx, m, selfV4, selfV6)
	if err != nil {
		st.cleanup()
		id.wipe()
		return err
	}

	resp := d.buildConnectedDNSResponder(m, nsDev, tunName, selfV4, selfV6, false)
	dnsInt := dns.NewAsyncPacketInterceptor(dns.InterceptorConfig{
		Responder: resp,
		Device:    dev,
		LocalIPv4: selfV4,
		LocalIPv6: selfV6,
		MTU:       int(m.tunMTU),
		Mobile:    d.cfg.Spec.MobileProfile,
	})

	pskCache := newPSKCache(d.ks)
	runCtx, runCancel := context.WithCancel(context.WithoutCancel(ctx))
	handles := connectedHandles{
		dev:       dev,
		nsDev:     nsDev,
		dnsInt:    dnsInt,
		pskCache:  pskCache,
		runCtx:    runCtx,
		runCancel: runCancel,
		tunName:   tunName,
		selfV4:    selfV4,
		selfV6:    selfV6,
		dnsResp:   resp,
	}
	eng, err := d.startConnectedEngine(m, id, st, handles)
	if err != nil {
		runCancel()
		dnsInt.Close()
		_ = dev.Close()
		pskCache.Clear()
		st.cleanup()
		id.wipe()
		return fmt.Errorf("ivmeshd: start data-plane engine: %w", err)
	}
	handles.eng = eng

	// Ownership of st and id transfers atomically to m here.
	commitConnectedRuntimeHandles(m, id, st, handles)

	if err := d.configurePostBootOSAndExitLocked(ctx, m, req); err != nil {
		d.deactivateConnectedMeshLocked(context.WithoutCancel(ctx), m)
		return err
	}

	workers := meshWorkerHandles{
		eng:        eng,
		router:     st.router,
		ctrlClient: st.ctrlClient,
		id:         id,
		destB32:    st.destB32,
	}
	m.runWG.Go(func() { d.runMeshSyncLoop(runCtx, m, workers) })
	m.runWG.Go(func() { d.runMeshEndpointAndRenewalLoop(runCtx, m, workers) })
	return nil
}

type connectedHandles struct {
	dev       device.PacketDevice
	nsDev     *device.NetstackDevice
	dnsInt    *dns.AsyncPacketInterceptor
	pskCache  *pskCache
	eng       *engine.Engine
	runCtx    context.Context
	runCancel context.CancelFunc
	tunName   string
	selfV4    netip.Addr
	selfV6    netip.Addr
	dnsResp   *dns.Responder
}

type meshWorkerHandles struct {
	eng        *engine.Engine
	router     *ivnp.Router
	ctrlClient *ctrlclient.Client
	id         *meshIdentity
	destB32    string
}

func resolveAuthoritativeMeshIPs(m *meshRuntime, parsed *cert.NodeCert) (netip.Addr, netip.Addr) {
	var selfV4, selfV6 netip.Addr
	if parsed.MeshIPv4 != "" {
		if ip, err := netip.ParseAddr(parsed.MeshIPv4); err == nil {
			selfV4 = ip.Unmap()
		}
	}
	if !m.profile.StrictCamouflage && m.profile.Ipv6Enabled && parsed.MeshIPv6 != "" {
		if ip, err := netip.ParseAddr(parsed.MeshIPv6); err == nil {
			selfV6 = ip.WithZone("")
		}
	}
	if !selfV4.IsValid() && !selfV6.IsValid() {
		return m.selfIPv4, m.selfIPv6
	}
	return selfV4, selfV6
}

func (d *Daemon) openMeshPacketDevice(
	ctx context.Context,
	m *meshRuntime,
	selfV4, selfV6 netip.Addr,
) (device.PacketDevice, *device.NetstackDevice, string, error) {
	tunName := m.tunName
	if d.cfg.Spec.UserspaceMode {
		nsDev, err := device.NewNetstackDevice(device.NetstackConfig{
			Name:      tunName,
			MTU:       int(m.tunMTU),
			LocalIPv4: selfV4,
			LocalIPv6: selfV6,
		})
		if err != nil {
			return nil, nil, "", fmt.Errorf("ivmeshd: create NetstackDevice: %w", err)
		}
		return nsDev, nsDev, tunName, nil
	}

	reqTUN := tunName
	if runtime.GOOS == "darwin" && !strings.HasPrefix(reqTUN, "utun") {
		reqTUN = "utun"
	}
	ktun, err := device.NewKernelTUN(reqTUN, int(m.tunMTU))
	if err != nil {
		return nil, nil, "", fmt.Errorf("ivmeshd: create KernelTUN %q: %w", reqTUN, err)
	}
	tunName = ktun.Name()

	linkCfg := osnet.LinkConfig{TUNName: tunName, MTU: int(m.tunMTU)}
	if selfV4.IsValid() && m.pool.IPv4Prefix().IsValid() {
		linkCfg.IPv4 = netip.PrefixFrom(selfV4, m.pool.IPv4Prefix().Bits())
	}
	if selfV6.IsValid() && m.pool.IPv6Prefix().IsValid() {
		linkCfg.IPv6 = netip.PrefixFrom(selfV6, m.pool.IPv6Prefix().Bits())
	}
	if err := d.osnetCfg.ConfigureLink(ctx, linkCfg); err != nil {
		_ = ktun.Close()
		return nil, nil, "", fmt.Errorf("ivmeshd: osnet ConfigureLink: %w", err)
	}
	return ktun, nil, tunName, nil
}

func (d *Daemon) startConnectedEngine(
	m *meshRuntime,
	id *meshIdentity,
	st *phaseBState,
	h connectedHandles,
) (*engine.Engine, error) {
	return engine.New(h.runCtx, engine.EngineConfig{
		IVNP:           st.ivnpOpts,
		Router:         st.router,
		Destination:    st.dest,
		PathChangeSwap: &m.pathSwap,
		Device:         h.dev,
		Handshake: handshake.Config{
			MeshID:                  m.meshID,
			KEMSuiteID:              uint16(m.profile.KemSuiteId),
			PreferredAEADs:          effectivePreferredAEADs(m.profile),
			AllowClassicalDowngrade: m.profile.AllowClassicalDowngrade,
			LocalCert:               st.parsedCert,
			LocalPrivKey:            id.privKey,
			TrustBundle:             st.verifiedTB,
			Now:                     d.nowFn,
			PSKLookup:               h.pskCache.Lookup,
		},
		Policy: acl.DefaultDenyPolicy(),
		LocalContext: cryptokey.LocalContext{
			LocalNodeID:   st.parsedCert.NodeID,
			LocalMeshIPv4: h.selfV4,
			LocalMeshIPv6: h.selfV6,
			LocalTags:     append([]string(nil), st.parsedCert.Tags...),
		},
		PinnedRelays:        st.pinnedRelays,
		TUNMTU:              int(m.tunMTU),
		StrictCamouflage:    m.profile.StrictCamouflage,
		Logger:              d.logger,
		OutboundInterceptor: h.dnsInt.Intercept,
	})
}

func commitConnectedRuntimeHandles(m *meshRuntime, id *meshIdentity, st *phaseBState, h connectedHandles) {
	m.identity = id
	m.ivnpRouter = st.router
	m.ctrlClient = st.ctrlClient
	m.dev = h.dev
	m.netstackDev = h.nsDev
	m.dnsInt = h.dnsInt
	m.pskCache = h.pskCache
	m.runCtx = h.runCtx
	m.runCancel = h.runCancel
	m.exitRoutesReady.Store(false)

	m.stateMu.Lock()
	m.eng = h.eng
	m.ivnpDest = st.dest
	m.tunName = h.tunName
	m.selfIPv4 = h.selfV4
	m.selfIPv6 = h.selfV6
	m.selfNodeID = id.nodeID
	m.ivnpDestB32 = st.destB32
	m.rootEpoch = st.verifiedTB.RootEpoch
	m.dns = h.dnsResp
	m.up = true
	m.peerMeta = make(map[[cert.NodeIDSize]byte]peerDirectoryEntry)
	m.stateMu.Unlock()

	var lpmEntries []routing.Entry[string]
	if h.selfV4.IsValid() {
		lpmEntries = append(lpmEntries, routing.Entry[string]{Prefix: netip.PrefixFrom(h.selfV4, 32), Value: "self"})
	}
	if h.selfV6.IsValid() {
		lpmEntries = append(lpmEntries, routing.Entry[string]{Prefix: netip.PrefixFrom(h.selfV6, 128), Value: "self"})
	}
	m.lpm.ReplaceAll(lpmEntries)
}

func (d *Daemon) configurePostBootOSAndExitLocked(ctx context.Context, m *meshRuntime, req *v1alpha1.UpRequest) error {
	acceptDNS := req.GetAcceptDns() || m.acceptDNS || (m.profile.Dns != nil)
	m.stateMu.Lock()
	m.acceptDNS = acceptDNS
	m.stateMu.Unlock()

	if !d.cfg.Spec.UserspaceMode {
		if acceptDNS {
			if err := d.applyMeshOSDNSLocked(ctx, m, false); err != nil {
				d.logger.Warn("osnet ApplyDNS failed", "mesh", m.name, "err", err)
			}
		}
		if err := d.reconcileKernelIsolation(ctx); err != nil {
			d.logger.Warn("osnet SyncIsolation failed", "mesh", m.name, "err", err)
		}
	}

	effectiveExit := strings.TrimSpace(req.GetExitNode())
	if effectiveExit == "" {
		effectiveExit = m.configuredExit
	}
	if effectiveExit == "" {
		return nil
	}
	// On cold boot before the first SyncStream delta arrives, only hex NodeIDs
	// resolve immediately. For hostname/IP targets, defer OS exit-route activation
	// until the exit peer appears in peerMeta so host traffic is never blackholed.
	if _, ok := m.resolvePeerNodeID(effectiveExit); ok {
		return d.applyMeshExitNodeLocked(ctx, m, effectiveExit)
	}
	m.stateMu.Lock()
	m.desiredExitNode = effectiveExit
	m.stateMu.Unlock()
	return nil
}
