package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

var (
	ErrPeerUnknown  = errors.New("engine: unknown peer")
	ErrPeerRevoked  = errors.New("engine: peer is revoked")
	ErrNoSession    = errors.New("engine: no active session for peer")
	ErrEngineClosed = errors.New("engine: engine closed")
)

// PeerPathSnapshot is an immutable per-peer route and L3 budget snapshot
// updated atomically from ivnp's WithOnPeerPathChanged callback.
type PeerPathSnapshot struct {
	Route           ivnp.PeerRouteInfo
	EffectiveBudget int
	UpdatedAt       time.Time
}

// PeerConfig registers a mesh peer's verified certificate and optional locator.
type PeerConfig struct {
	Cert          *cert.NodeCert
	Endpoints     *cert.NodeEndpoints // optional; verified if provided
	RouterHash    ivnp.Hash           // optional fallback if Endpoints is nil
	DestB32       string              // optional fallback if Endpoints is nil
	RoutePriority uint32
}

// EngineConfig configures a single mounted mesh's data-plane engine.
type EngineConfig struct {
	IVNP                IVNPOptions
	Device              device.PacketDevice
	Handshake           handshake.Config
	Policy              *acl.CompiledPolicy
	ConnTrackMaxEntries int
	LocalContext        cryptokey.LocalContext
	PinnedRelays        []ivnp.Hash
	TUNMTU              int
	StrictCamouflage    bool
	Logger              *slog.Logger

	// OutboundInterceptor optionally intercepts outbound packets read from
	// Device before peer routing (e.g., for in-process MagicDNS responders).
	// Return true if the packet was consumed.
	OutboundInterceptor func(pkt []byte, info l3.PacketInfo) bool
}

// PeerStats exposes per-peer data-plane counters and path state.
type PeerStats struct {
	NodeID          [16]byte
	DestHash        ivnp.Hash
	HasSession      bool
	RekeyEpoch      uint64
	Path            PeerPathSnapshot
	TxPackets       uint64
	RxPackets       uint64
	TxBytes         uint64
	RxBytes         uint64
	QueueLen        int
	OverflowDrops   uint64
	CoDelDrops      uint64
	StagingDrops    uint64
	Revoked         bool
}

// EngineStats exposes aggregate data-plane observability counters.
type EngineStats struct {
	SpoofDrops      uint64
	DstDrops        uint64
	ACLDrops        uint64
	AuthDrops       uint64
	ICMPFragSynth   uint64
	HandshakesOK    uint64
	HandshakesFail  uint64
	RekeysOK        uint64
	ConnTrackActive int
}

const (
	// defaultIdleReapInterval controls how often the idle session reaper sweeps peers.
	defaultIdleReapInterval = 15 * time.Second

	// ControlStreamIdleTimeout bounds how long an idle port-1 control stream
	// may wait between frames before closing.
	ControlStreamIdleTimeout = 5 * time.Minute

	// MaxGlobalControlStreams caps concurrent accepted port-1 control streams.
	MaxGlobalControlStreams = 256

	// MaxControlStreamsPerPeer caps concurrent active port-1 control streams per peer.
	MaxControlStreamsPerPeer = 2

	// shardCtrlQueueCap bounds queued PingProbe datagrams per outbound shard.
	shardCtrlQueueCap = 64

	// outboundBatchSize caps packets dequeued per peer per shard turn.
	outboundBatchSize = 8
)

type peerEntry struct {
	nodeID        [16]byte
	nodeIDStr     string
	destHash      ivnp.Hash
	destB32       string
	routerHash    ivnp.Hash
	routePriority atomic.Uint32
	shardIdx      int

	cert     atomic.Pointer[cert.NodeCert]
	certView atomic.Pointer[cryptokey.PeerCertView]

	egress      *CoDelQueue
	staging     *StagingQueue
	dialLimiter *HandshakeRateLimiter
	path        atomic.Pointer[PeerPathSnapshot]

	mu                sync.Mutex
	active            *handshake.SessionState
	prev              *handshake.SessionState
	prevTimer         *time.Timer
	pendingRekey      *handshake.SessionState
	pendingRekeyBase  *handshake.SessionState
	pendingRekeyTimer *time.Timer
	ctrlStream        net.Conn
	ctrlStreams       []net.Conn
	handshaking       bool
	rekeying          bool
	rekeyAborted      bool
	rekeyCancel       context.CancelFunc
	routePrepping     bool
	revoked           bool
	lastActivity      time.Time

	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
}

type rxBinding struct {
	peer        *peerEntry
	state       *handshake.SessionState
	provisional bool
}

type pendingRxBuffer struct {
	fromHash ivnp.Hash
	frames   [][]byte
}

type shardDatagram struct {
	peer  *peerEntry
	dst   ivnp.Addr
	raw   []byte
	errCh chan error
}

type shardPacketConn interface {
	ReadFromAddr(p []byte) (int, ivnp.Addr, error)
	WriteToAddr(p []byte, addr ivnp.Addr) (int, error)
	SetWriteDeadline(t time.Time) error
	Close() error
}

type outboundShard struct {
	idx            int
	conn           shardPacketConn
	notify         chan struct{}
	ctrlQ          chan shardDatagram
	mu             sync.Mutex
	peers          []*peerEntry
	rr             int
	writeState     atomic.Uint64
	writeStartMono atomic.Int64
	writeSeq       uint64
	deadlineMu     sync.Mutex
}

type subnetRouteEntry struct {
	prefix netip.Prefix
	peer   *peerEntry
	noSNAT bool
}

type interopRouteEntry struct {
	name   string
	prefix netip.Prefix
	peer   *peerEntry
}

type routeTable struct {
	byIP     map[netip.Addr]*peerEntry
	subnets  []subnetRouteEntry
	interops []interopRouteEntry
	exitV4   *peerEntry
	exitV6   *peerEntry
}

type pingWaiter struct {
	peerID [16]byte
	ch     chan time.Duration
}

// Engine is the complete single-mesh ivmesh data-plane engine.
type Engine struct {
	cfg        EngineConfig
	logger     *slog.Logger
	tunMTU     int
	budgetCfg  l3.PathBudgetConfig
	dev        device.PacketDevice
	router     *ivnp.Router
	dest       *ivnp.Destination
	ctrlLn     net.Listener
	inboundPC  *ivnp.PacketConn
	shards     []*outboundShard
	cryptoRtr  *cryptokey.Router
	connTrack  *acl.ConnTrack

	policyPtr   atomic.Pointer[acl.CompiledPolicy]
	localCtxPtr atomic.Pointer[cryptokey.LocalContext]
	routesPtr   atomic.Pointer[routeTable]
	crlPtr      atomic.Pointer[cert.CRL]

	peersMu    sync.RWMutex
	peersByID  map[[16]byte]*peerEntry
	peersByDst map[ivnp.Hash]*peerEntry
	pinned     map[ivnp.Hash]struct{}
	revokedIDs map[[16]byte]struct{}
	revokedRtr map[ivnp.Hash]struct{}

	rxMu       sync.RWMutex
	rxSessions map[uint32]rxBinding
	pendingRx  map[uint32]*pendingRxBuffer

	pingMu       sync.Mutex
	pendingPings map[uint64]pingWaiter

	aclDrops       atomic.Uint64
	authDrops      atomic.Uint64
	icmpFragSynth  atomic.Uint64
	handshakesOK   atomic.Uint64
	handshakesFail atomic.Uint64
	rekeysOK       atomic.Uint64

	idleReapInterval     time.Duration
	controlIdleTimeout   time.Duration
	maxGlobalCtrlStreams int
	maxPeerCtrlStreams   int
	ctrlActive           atomic.Int32

	bootTime       time.Time
	watchdogWake   chan struct{}
	watchdogParked atomic.Bool

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// New constructs and starts a live data-plane Engine backed by gosuda.org/ivnp.
func New(ctx context.Context, cfg EngineConfig) (*Engine, error) {
	if cfg.Device == nil {
		return nil, errors.New("engine: nil PacketDevice")
	}
	if cfg.Handshake.LocalCert == nil || len(cfg.Handshake.LocalPrivKey) == 0 {
		return nil, errors.New("engine: LocalCert and LocalPrivKey are required")
	}
	if cfg.Handshake.TrustBundle == nil {
		return nil, errors.New("engine: TrustBundle is required")
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	tunMTU := cfg.TUNMTU
	if tunMTU <= 0 {
		tunMTU = cfg.Device.MTU()
	}
	if tunMTU <= 0 {
		tunMTU = l3.DefaultTUNMTU
	}
	if cfg.StrictCamouflage {
		tunMTU = l3.ShapedVQUICBudget
	}

	if cfg.IVNP.MeshID == "" {
		cfg.IVNP.MeshID = cfg.Handshake.MeshID
	}
	if cfg.IVNP.Logger == nil {
		cfg.IVNP.Logger = logger
	}

	// Build local context from LocalCert if not already populated.
	localCtx := cfg.LocalContext
	if localCtx.LocalNodeID == ([16]byte{}) {
		localCtx.LocalNodeID = cfg.Handshake.LocalCert.NodeID
	}
	if !localCtx.LocalMeshIPv4.IsValid() && cfg.Handshake.LocalCert.MeshIPv4 != "" {
		if ip, err := netip.ParseAddr(cfg.Handshake.LocalCert.MeshIPv4); err == nil {
			localCtx.LocalMeshIPv4 = ip.Unmap()
		}
	}
	if !localCtx.LocalMeshIPv6.IsValid() && cfg.Handshake.LocalCert.MeshIPv6 != "" {
		if ip, err := netip.ParseAddr(cfg.Handshake.LocalCert.MeshIPv6); err == nil {
			localCtx.LocalMeshIPv6 = ip.Unmap()
		}
	}
	if len(localCtx.LocalTags) == 0 && len(cfg.Handshake.LocalCert.Tags) > 0 {
		localCtx.LocalTags = append([]string(nil), cfg.Handshake.LocalCert.Tags...)
	}
	localCtx.LocalNodeIDHex = hex.EncodeToString(localCtx.LocalNodeID[:])

	runCtx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		cfg:                  cfg,
		logger:               logger,
		tunMTU:               tunMTU,
		budgetCfg:            l3.PathBudgetConfig{VQUICEnabled: cfg.IVNP.vquicEnabled(), TUNMTU: tunMTU},
		dev:                  cfg.Device,
		cryptoRtr:            cryptokey.NewRouter(),
		connTrack:            acl.NewConnTrack(cfg.ConnTrackMaxEntries),
		peersByID:            make(map[[16]byte]*peerEntry),
		peersByDst:           make(map[ivnp.Hash]*peerEntry),
		pinned:               make(map[ivnp.Hash]struct{}, len(cfg.PinnedRelays)),
		revokedIDs:           make(map[[16]byte]struct{}),
		revokedRtr:           make(map[ivnp.Hash]struct{}),
		rxSessions:           make(map[uint32]rxBinding),
		pendingRx:            make(map[uint32]*pendingRxBuffer),
		pendingPings:         make(map[uint64]pingWaiter),
		idleReapInterval:     defaultIdleReapInterval,
		controlIdleTimeout:   ControlStreamIdleTimeout,
		maxGlobalCtrlStreams: MaxGlobalControlStreams,
		maxPeerCtrlStreams:   MaxControlStreamsPerPeer,
		bootTime:             time.Now(),
		watchdogWake:         make(chan struct{}, 1),
		ctx:                  runCtx,
		cancel:               cancel,
	}
	for _, h := range cfg.PinnedRelays {
		if h != (ivnp.Hash{}) {
			e.pinned[h] = struct{}{}
		}
	}
	if cfg.Policy != nil {
		e.policyPtr.Store(cfg.Policy)
	} else {
		e.policyPtr.Store(acl.DefaultDenyPolicy())
	}
	e.localCtxPtr.Store(&localCtx)
	e.routesPtr.Store(&routeTable{byIP: make(map[netip.Addr]*peerEntry)})
	if cfg.Handshake.CRL != nil {
		e.crlPtr.Store(cfg.Handshake.CRL)
	}

	// Build Veil-only IVNP router config.
	ivnpOpts := cfg.IVNP
	if ivnpOpts.PeerAdmission == nil {
		ivnpOpts.PeerAdmission = e.buildPeerAdmissionFuncLocked()
	}
	routerCfg, err := BuildIVNPRouterConfig(ivnpOpts)
	if err != nil {
		cancel()
		return nil, err
	}
	router, err := ivnp.NewRouter(ctx, routerCfg)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("engine: ivnp.NewRouter: %w", err)
	}
	e.router = router

	destCfg := BuildIVNPDestinationConfig(ivnpOpts, e.onPeerPathChanged)
	dest, err := router.NewDestination(ctx, destCfg)
	if err != nil {
		_ = router.Close()
		cancel()
		return nil, fmt.Errorf("engine: ivnp.NewDestination: %w", err)
	}
	e.dest = dest

	// Single :1 inbound Protocol 241 PacketConn.
	inboundPC, err := dest.ListenPacketContext(ctx, IVNPDatagramNetwork, fmt.Sprintf(":%d", IVNPDataPort))
	if err != nil {
		_ = router.Close()
		cancel()
		return nil, fmt.Errorf("engine: listen inbound packet :1: %w", err)
	}
	e.inboundPC = inboundPC

	// Port-1 reliable stream listener for Cat-5 handshakes, soft rekeys, and CRL sync.
	ctrlLn, err := dest.ListenContext(ctx, IVNPNetworkHandle, fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil {
		_ = router.Close()
		cancel()
		return nil, fmt.Errorf("engine: listen control stream :1: %w", err)
	}
	e.ctrlLn = ctrlLn

	// Sharded :0 outbound PacketConn pool (min(NumCPU, 8) desktop / 2 mobile).
	shardCount := OutboundShardCount(cfg.IVNP.Profile)
	e.shards = make([]*outboundShard, shardCount)
	for i := range shardCount {
		pc, err := dest.ListenPacketContext(ctx, IVNPDatagramNetwork, ":0")
		if err != nil {
			_ = router.Close()
			cancel()
			return nil, fmt.Errorf("engine: listen outbound shard %d: %w", i, err)
		}
		e.shards[i] = &outboundShard{
			idx:    i,
			conn:   pc,
			notify: make(chan struct{}, 1),
			ctrlQ:  make(chan shardDatagram, shardCtrlQueueCap),
		}
	}

	// Start background workers.
	e.wg.Add(5 + shardCount*2)
	go e.controlAcceptLoop()
	go e.inboundPacketLoop()
	go e.tunReadLoop()
	go e.idleReaperLoop()
	go e.outboundWatchdogLoop()
	for _, sh := range e.shards {
		go e.outboundDiscardReadLoop(sh)
		go e.outboundWriteLoop(sh)
	}

	return e, nil
}

// Router returns the underlying *ivnp.Router.
func (e *Engine) Router() *ivnp.Router { return e.router }

// Destination returns the underlying *ivnp.Destination.
func (e *Engine) Destination() *ivnp.Destination { return e.dest }

// WaitReady blocks until the mesh IVNP network and destination tunnels are ready.
func (e *Engine) WaitReady(ctx context.Context) error {
	if err := e.router.WaitReadyNetwork(ctx, IVNPNetworkHandle); err != nil {
		return err
	}
	return e.dest.WaitReady(ctx)
}

// ConnTrack returns the per-mesh bounded ConnTrack table.
func (e *Engine) ConnTrack() *acl.ConnTrack { return e.connTrack }

// CryptoRouter returns the Ingress Cryptokey Router (for audit counters).
func (e *Engine) CryptoRouter() *cryptokey.Router { return e.cryptoRtr }

// ExportLocalRouterInfo returns this mesh router's signed IVNP RouterInfo wire bytes.
func (e *Engine) ExportLocalRouterInfo() ([]byte, error) {
	return e.router.ExportLocalRouterInfo(IVNPNetworkHandle)
}

// SetPolicy atomically installs a newly compiled MeshPolicy.
func (e *Engine) SetPolicy(p *acl.CompiledPolicy) {
	if p == nil {
		p = acl.DefaultDenyPolicy()
	}
	e.policyPtr.Store(p)
}

// UpdateLocalContext atomically replaces the local cryptokey routing context
// (e.g., when changing ActiveExitNodeID or locally approved routes) and rebuilds
// the lock-free route table.
func (e *Engine) UpdateLocalContext(lc cryptokey.LocalContext) {
	cp := lc
	cp.LocalNodeIDHex = hex.EncodeToString(cp.LocalNodeID[:])
	e.localCtxPtr.Store(&cp)
	e.peersMu.RLock()
	e.rebuildRouteTableLocked()
	e.peersMu.RUnlock()
}

// Stats returns a snapshot of aggregate engine counters.
func (e *Engine) Stats() EngineStats {
	return EngineStats{
		SpoofDrops:      e.cryptoRtr.SpoofDrops(),
		DstDrops:        e.cryptoRtr.DstDrops(),
		ACLDrops:        e.aclDrops.Load(),
		AuthDrops:       e.authDrops.Load(),
		ICMPFragSynth:   e.icmpFragSynth.Load(),
		HandshakesOK:    e.handshakesOK.Load(),
		HandshakesFail:  e.handshakesFail.Load(),
		RekeysOK:        e.rekeysOK.Load(),
		ConnTrackActive: e.connTrack.Len(),
	}
}

// PeerStats returns live stats for a specific peer NodeID.
func (e *Engine) PeerStats(nodeID [16]byte) (PeerStats, bool) {
	e.peersMu.RLock()
	p := e.peersByID[nodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return PeerStats{}, false
	}
	p.mu.Lock()
	hasSess := p.active != nil
	var epoch uint64
	if p.active != nil {
		epoch = p.active.RekeyEpoch
	}
	revoked := p.revoked
	p.mu.Unlock()

	var snap PeerPathSnapshot
	if ptr := p.path.Load(); ptr != nil {
		snap = *ptr
	}
	return PeerStats{
		NodeID:        p.nodeID,
		DestHash:      p.destHash,
		HasSession:    hasSess,
		RekeyEpoch:    epoch,
		Path:          snap,
		TxPackets:     p.txPackets.Load(),
		RxPackets:     p.rxPackets.Load(),
		TxBytes:       p.txBytes.Load(),
		RxBytes:       p.rxBytes.Load(),
		QueueLen:      p.egress.Len(),
		OverflowDrops: p.egress.OverflowDrops(),
		CoDelDrops:    p.egress.CoDelDrops(),
		StagingDrops:  p.staging.Drops(),
		Revoked:       revoked,
	}, true
}

// UpsertPeer verifies and registers (or updates) a mesh peer, optionally
// verifying and importing its SignedNodeEndpoints into IVNP NetDB.
func (e *Engine) UpsertPeer(ctx context.Context, pc PeerConfig) error {
	if pc.Cert == nil {
		return errors.New("engine: nil peer cert")
	}
	nowUnix := e.nowTime().Unix()
	crl := e.crlPtr.Load()
	if err := cert.VerifyNodeCert(pc.Cert, e.cfg.Handshake.TrustBundle, crl, nowUnix); err != nil {
		return fmt.Errorf("engine: verify peer cert: %w", err)
	}
	view, err := cryptokey.PeerCertViewFromCert(pc.Cert)
	if err != nil {
		return err
	}

	destHash := ivnp.Hash(pc.Cert.IVNPDestHash)
	routerHash := pc.RouterHash
	destB32 := pc.DestB32
	if destB32 == "" {
		destB32 = (ivnp.Addr{Hash: destHash, Port: 1}).String()
		if idx := bytes.IndexByte([]byte(destB32), ':'); idx > 0 {
			destB32 = destB32[:idx]
		}
	}

	if pc.Endpoints != nil {
		if err := cert.VerifyNodeEndpoints(pc.Endpoints, pc.Cert, nowUnix); err != nil {
			return fmt.Errorf("engine: verify peer endpoints: %w", err)
		}
		// Enforce parseB32(IVNPDestB32) == SignedNodeCert.IVNPDestHash.
		parsedAddr, err := ivnp.ParseAddr(pc.Endpoints.IVNPDestB32 + ":1")
		if err != nil || parsedAddr.Hash != destHash {
			return errors.New("engine: peer endpoints IVNPDestB32 does not match SignedNodeCert.IVNPDestHash")
		}
		routerHash = ivnp.Hash(pc.Endpoints.IVNPRouterHash)
		destB32 = pc.Endpoints.IVNPDestB32
	}

	e.peersMu.Lock()
	if _, rev := e.revokedIDs[pc.Cert.NodeID]; rev {
		e.peersMu.Unlock()
		return ErrPeerRevoked
	}

	existing, exists := e.peersByID[pc.Cert.NodeID]
	var (
		p                 *peerEntry
		prevCert          *cert.NodeCert
		prevCertView      *cryptokey.PeerCertView
		prevRoutePriority uint32
		prevRouterHash    ivnp.Hash
		prevDestB32       string
		prevDestHash      ivnp.Hash
	)
	if exists {
		p = existing
		prevCert = existing.cert.Load()
		prevCertView = existing.certView.Load()
		prevRoutePriority = existing.routePriority.Load()
		prevRouterHash = existing.routerHash
		prevDestB32 = existing.destB32
		prevDestHash = existing.destHash

		existing.cert.Store(pc.Cert)
		existing.certView.Store(view)
		existing.routePriority.Store(pc.RoutePriority)
		if routerHash != (ivnp.Hash{}) {
			existing.routerHash = routerHash
		}
		if destB32 != "" {
			existing.destB32 = destB32
		}
		e.peersByDst[destHash] = existing
	} else {
		shardIdx := int(binary.BigEndian.Uint32(pc.Cert.NodeID[:4])) % len(e.shards)
		p = &peerEntry{
			nodeID:     pc.Cert.NodeID,
			nodeIDStr:  hex.EncodeToString(pc.Cert.NodeID[:]),
			destHash:   destHash,
			destB32:    destB32,
			routerHash: routerHash,
			shardIdx:   shardIdx,
			egress:     NewCoDelQueue(CoDelCapacity(e.cfg.IVNP.Profile)),
			staging:    NewStagingQueue(StagingQueueCapacity),
			dialLimiter: NewHandshakeRateLimiter(HandshakeRateLimitInterval),
		}
		p.routePriority.Store(pc.RoutePriority)
		p.cert.Store(pc.Cert)
		p.certView.Store(view)
		defaultBudget := l3.EffectiveL3Budget(l3.UnshapedRecommended, false, e.budgetCfg)
		p.path.Store(&PeerPathSnapshot{
			EffectiveBudget: defaultBudget,
			UpdatedAt:       e.nowTime(),
		})
		e.peersByID[pc.Cert.NodeID] = p
		e.peersByDst[destHash] = p

		sh := e.shards[shardIdx]
		sh.mu.Lock()
		sh.peers = append(sh.peers, p)
		sh.mu.Unlock()
	}

	admissionFn := e.buildPeerAdmissionFuncLocked()
	e.rebuildRouteTableLocked()
	e.peersMu.Unlock()

	rollback := func() {
		e.peersMu.Lock()
		if exists {
			if e.peersByID[pc.Cert.NodeID] == p {
				p.cert.Store(prevCert)
				p.certView.Store(prevCertView)
				p.routePriority.Store(prevRoutePriority)
				p.routerHash = prevRouterHash
				p.destB32 = prevDestB32
				if destHash != prevDestHash {
					if e.peersByDst[destHash] == p {
						delete(e.peersByDst, destHash)
					}
					e.peersByDst[prevDestHash] = p
				}
			}
		} else {
			if e.peersByID[pc.Cert.NodeID] == p {
				delete(e.peersByID, pc.Cert.NodeID)
			}
			if e.peersByDst[destHash] == p {
				delete(e.peersByDst, destHash)
			}
		}
		rollbackAdm := e.buildPeerAdmissionFuncLocked()
		e.rebuildRouteTableLocked()
		e.peersMu.Unlock()

		if !exists {
			sh := e.shards[p.shardIdx]
			sh.mu.Lock()
			for i, sp := range sh.peers {
				if sp == p {
					sh.peers = append(sh.peers[:i], sh.peers[i+1:]...)
					break
				}
			}
			sh.mu.Unlock()
		}
		_ = e.router.UpdatePeerAdmission(IVNPNetworkHandle, rollbackAdm)
	}

	// Refresh IVNP admission allowlist BEFORE importing RouterInfo so new peer is admitted.
	if err := e.router.UpdatePeerAdmission(IVNPNetworkHandle, admissionFn); err != nil {
		rollback()
		return fmt.Errorf("engine: UpdatePeerAdmission: %w", err)
	}

	if pc.Endpoints != nil && len(pc.Endpoints.IVNPRouterInfoWire) > 0 {
		importedHash, err := e.router.ImportRouterInfo(ctx, IVNPNetworkHandle, pc.Endpoints.IVNPRouterInfoWire)
		if err != nil {
			rollback()
			return fmt.Errorf("engine: ImportRouterInfo: %w", err)
		}
		if importedHash != routerHash {
			rollback()
			return fmt.Errorf("engine: imported router hash mismatch")
		}
	}

	return nil
}

// ImportPeerEndpoints verifies and imports updated SignedNodeEndpoints for a
// known peer, checking parseB32(IVNPDestB32) == cert.IVNPDestHash and
// importedHash == ep.IVNPRouterHash.
func (e *Engine) ImportPeerEndpoints(ctx context.Context, ep *cert.NodeEndpoints) error {
	if ep == nil {
		return errors.New("engine: nil NodeEndpoints")
	}
	e.peersMu.RLock()
	p := e.peersByID[ep.NodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return ErrPeerUnknown
	}
	return e.UpsertPeer(ctx, PeerConfig{
		Cert:          p.cert.Load(),
		Endpoints:     ep,
		RoutePriority: p.routePriority.Load(),
	})
}

// RevokePeer immediately revokes a peer:
//  1. Updates IVNP PeerAdmission allowlist FIRST (preserving pinned relays/control replicas).
//  2. Calls router.DisconnectPeer SECOND so the revoked peer cannot race a reconnect.
//  3. Wipes active + overlap Cat-5 session keys, closes control stream, drains
//     egress/staging queues, removes routes, and evicts peer ConnTrack entries.
func (e *Engine) RevokePeer(nodeID [16]byte) error {
	e.peersMu.Lock()
	e.revokedIDs[nodeID] = struct{}{}
	p := e.peersByID[nodeID]
	var routerHash ivnp.Hash
	if p != nil {
		routerHash = p.routerHash
		if routerHash != (ivnp.Hash{}) {
			e.revokedRtr[routerHash] = struct{}{}
		}
		delete(e.peersByID, nodeID)
		delete(e.peersByDst, p.destHash)
	}
	admissionFn := e.buildPeerAdmissionFuncLocked()
	e.rebuildRouteTableLocked()
	e.peersMu.Unlock()

	// Order invariant: UpdatePeerAdmission MUST precede DisconnectPeer.
	var firstErr error
	if err := e.router.UpdatePeerAdmission(IVNPNetworkHandle, admissionFn); err != nil {
		firstErr = err
	}
	if routerHash != (ivnp.Hash{}) {
		if err := e.router.DisconnectPeer(IVNPNetworkHandle, routerHash); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if p != nil {
		e.evictPeerState(p)
	}
	e.connTrack.EvictPeer(nodeID)
	return firstErr
}

// ApplyCRL verifies and installs a newer quorum-signed CRL and immediately
// revokes every locally known peer matching a revoked serial or NodeID.
func (e *Engine) ApplyCRL(newCRL *cert.CRL) error {
	if newCRL == nil {
		return errors.New("engine: nil CRL")
	}
	if err := cert.VerifyCRL(newCRL, e.cfg.Handshake.TrustBundle, e.nowTime().Unix()); err != nil {
		return err
	}
	if cur := e.crlPtr.Load(); cur != nil && newCRL.CRLEpoch < cur.CRLEpoch {
		return errors.New("engine: stale CRL epoch")
	}
	e.crlPtr.Store(newCRL)

	var toRevoke [][16]byte
	e.peersMu.RLock()
	for id, p := range e.peersByID {
		if nc := p.cert.Load(); nc != nil && newCRL.IsRevoked(nc.Serial, id) {
			toRevoke = append(toRevoke, id)
		}
	}
	e.peersMu.RUnlock()

	var firstErr error
	for _, id := range toRevoke {
		if err := e.RevokePeer(id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *Engine) evictPeerState(p *peerEntry) {
	p.mu.Lock()
	p.revoked = true
	active := p.active
	prev := p.prev
	pending := p.pendingRekey
	p.active = nil
	p.prev = nil
	p.pendingRekey = nil
	p.pendingRekeyBase = nil
	if p.prevTimer != nil {
		p.prevTimer.Stop()
		p.prevTimer = nil
	}
	if p.pendingRekeyTimer != nil {
		p.pendingRekeyTimer.Stop()
		p.pendingRekeyTimer = nil
	}
	rekeyCancel := p.rekeyCancel
	p.rekeyCancel = nil
	cs := p.ctrlStream
	p.ctrlStream = nil
	streams := p.ctrlStreams
	p.ctrlStreams = nil
	p.mu.Unlock()

	if rekeyCancel != nil {
		rekeyCancel()
	}
	if cs != nil {
		_ = cs.Close()
	}
	for _, s := range streams {
		if s != nil && s != cs {
			_ = s.Close()
		}
	}

	e.removeRxSessionAndClear(active)
	e.removeRxSessionAndClear(prev)
	e.removeRxSessionAndClear(pending)

	p.egress.Drain()
	p.staging.FlushAll()

	sh := e.shards[p.shardIdx]
	sh.mu.Lock()
	for i, sp := range sh.peers {
		if sp == p {
			sh.peers = append(sh.peers[:i], sh.peers[i+1:]...)
			break
		}
	}
	sh.mu.Unlock()
}

// buildPeerAdmissionFuncLocked builds an immutable PeerAdmissionFunc that
// permanently pins authorized mesh relays & control replicas alongside active
// peers while denying revoked peers. Caller holds peersMu.
func (e *Engine) buildPeerAdmissionFuncLocked() ivnp.PeerAdmissionFunc {
	allowed := make(map[ivnp.Hash]struct{}, len(e.pinned)+len(e.peersByID))
	for h := range e.pinned {
		allowed[h] = struct{}{}
	}
	for _, p := range e.peersByID {
		if p.routerHash != (ivnp.Hash{}) {
			allowed[p.routerHash] = struct{}{}
		}
	}
	denied := make(map[ivnp.Hash]struct{}, len(e.revokedRtr))
	for h := range e.revokedRtr {
		// Never deny a pinned relay/control replica unless explicitly unpinned.
		if _, isPinned := e.pinned[h]; !isPinned {
			denied[h] = struct{}{}
		}
	}

	// If no peers or relays are registered yet, only enforce the denylist so
	// bootstrap discovery can proceed; once any peer or pinned relay exists,
	// enforce strict allowlist + denylist.
	restrictToAllowlist := len(allowed) > 0
	return func(_ context.Context, adm ivnp.PeerAdmission) error {
		if _, isDenied := denied[adm.Peer]; isDenied {
			return ivnp.ErrPeerDenied
		}
		if restrictToAllowlist {
			if _, ok := allowed[adm.Peer]; !ok {
				return ivnp.ErrPeerDenied
			}
		}
		return nil
	}
}

// NotifyNetworkChange propagates an OS link/roaming event into IVNP with
// ResetConnections: true and asynchronously re-opens active peers' port-1
// control streams so soft rekeys never stall across roaming transitions.
func (e *Engine) NotifyNetworkChange(ctx context.Context, kind ivnp.NetworkChangeKind) error {
	if err := e.router.NotifyNetworkChange(ctx, ivnp.NetworkChangeEvent{
		Kind:             kind,
		Networks:         []string{IVNPNetworkHandle},
		ResetConnections: true,
	}); err != nil {
		return err
	}

	e.peersMu.RLock()
	activePeers := make([]*peerEntry, 0, len(e.peersByID))
	for _, p := range e.peersByID {
		activePeers = append(activePeers, p)
	}
	e.peersMu.RUnlock()

	for _, p := range activePeers {
		p.mu.Lock()
		hadSession := p.active != nil && !p.revoked
		oldStream := p.ctrlStream
		p.ctrlStream = nil
		oldStreams := p.ctrlStreams
		p.ctrlStreams = nil
		p.mu.Unlock()
		if oldStream != nil {
			_ = oldStream.Close()
		}
		for _, s := range oldStreams {
			if s != nil && s != oldStream {
				_ = s.Close()
			}
		}
		if hadSession {
			p.dialLimiter.Reset()
			e.wg.Add(1)
			go func(peer *peerEntry) {
				defer e.wg.Done()
				dialCtx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
				defer cancel()
				conn, err := e.dest.DialContext(dialCtx, IVNPNetworkHandle, fmt.Sprintf("%s:%d", peer.destB32, IVNPControlPort))
				if err != nil {
					return
				}
				peer.mu.Lock()
				if peer.revoked || e.ctx.Err() != nil {
					peer.mu.Unlock()
					_ = conn.Close()
					return
				}
				replaced := peer.ctrlStream
				peer.ctrlStream = conn
				evicted := e.addPeerControlStreamLocked(peer, conn)
				peer.mu.Unlock()
				if replaced != nil && replaced != conn {
					_ = replaced.Close()
				}
				for _, s := range evicted {
					if s != nil && s != replaced {
						_ = s.Close()
					}
				}
				e.wg.Add(1)
				go func() {
					defer e.wg.Done()
					e.serveControlStream(conn, peer)
				}()
			}(p)
		}
	}
	return nil
}

// InitiateHandshake explicitly triggers an outbound Cat-5 handshake with peer
// nodeID and waits for completion. Useful for deterministic startup and tests.
func (e *Engine) InitiateHandshake(ctx context.Context, nodeID [16]byte) error {
	e.peersMu.RLock()
	p := e.peersByID[nodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return ErrPeerUnknown
	}
	return e.performOutboundHandshake(ctx, p)
}

// TriggerSoftRekey initiates an authenticated hitless soft rekey with peer
// nodeID over its port-1 control stream (opening one if needed).
func (e *Engine) TriggerSoftRekey(ctx context.Context, nodeID [16]byte, updatedLocalCert *cert.NodeCert) error {
	e.peersMu.RLock()
	p := e.peersByID[nodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return ErrPeerUnknown
	}
	return e.performOutboundRekey(ctx, p, updatedLocalCert)
}

// PingPeer sends a Cat-5 FramePingProbe (0x02, kind=0x00) to nodeID and waits
// for the authenticated 0x01 echo reply, returning measured RTT.
func (e *Engine) PingPeer(ctx context.Context, nodeID [16]byte) (time.Duration, error) {
	e.peersMu.RLock()
	p := e.peersByID[nodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return 0, ErrPeerUnknown
	}

	p.mu.Lock()
	active := p.active
	revoked := p.revoked
	p.mu.Unlock()
	if revoked {
		return 0, ErrPeerRevoked
	}
	if active == nil || active.Cipher == nil {
		return 0, ErrNoSession
	}

	var idBuf [8]byte
	_, _ = rand.Read(idBuf[:])
	probeID := binary.LittleEndian.Uint64(idBuf[:])
	txMono := uint64(time.Now().UnixNano())

	probe := envelope.PingProbe{
		Kind:       envelope.PingKindRequest,
		ProbeID:    probeID,
		TxMonoNano: txMono,
	}
	rawProbe, err := probe.Marshal()
	if err != nil {
		return 0, err
	}

	ch := make(chan time.Duration, 1)
	e.pingMu.Lock()
	e.pendingPings[probeID] = pingWaiter{peerID: nodeID, ch: ch}
	e.pingMu.Unlock()
	defer func() {
		e.pingMu.Lock()
		delete(e.pendingPings, probeID)
		e.pingMu.Unlock()
	}()

	sealed, _, err := active.Cipher.SealFrameAt(nil, envelope.FramePingProbe, rawProbe[:], e.nowTime())
	if err != nil {
		if errors.Is(err, envelope.ErrSessionExpired) {
			e.retireExpiredActiveSession(p, active)
			e.maybeStartHandshake(p)
		}
		return 0, err
	}
	writeErrCh := make(chan error, 1)
	sh := e.shards[p.shardIdx]
	select {
	case sh.ctrlQ <- shardDatagram{
		peer:  p,
		dst:   ivnp.Addr{Hash: p.destHash, Port: IVNPDataPort},
		raw:   sealed,
		errCh: writeErrCh,
	}:
		e.signalShard(p.shardIdx)
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-e.ctx.Done():
		return 0, ErrEngineClosed
	default:
		return 0, errors.New("engine: outbound shard ping queue full")
	}

	select {
	case err := <-writeErrCh:
		if err != nil {
			return 0, err
		}
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-e.ctx.Done():
		return 0, ErrEngineClosed
	}

	select {
	case rtt := <-ch:
		return rtt, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-e.ctx.Done():
		return 0, ErrEngineClosed
	}
}

// Close tears down all engine goroutines, wipes all Cat-5 session keys, closes
// IVNP sockets/destination/router, and closes the PacketDevice.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		var errs []error
		if e.ctrlLn != nil {
			errs = append(errs, e.ctrlLn.Close())
		}
		if e.inboundPC != nil {
			errs = append(errs, e.inboundPC.Close())
		}
		for _, sh := range e.shards {
			if sh != nil && sh.conn != nil {
				errs = append(errs, sh.conn.Close())
			}
		}
		if e.dev != nil {
			errs = append(errs, e.dev.Close())
		}

		// Close active control streams and cancel in-flight rekeys so all worker
		// goroutines unblock and exit before e.wg.Wait().
		var toClose []net.Conn
		var toCancel []context.CancelFunc
		e.peersMu.RLock()
		for _, p := range e.peersByID {
			p.mu.Lock()
			if p.rekeyCancel != nil {
				toCancel = append(toCancel, p.rekeyCancel)
				p.rekeyCancel = nil
			}
			if p.ctrlStream != nil {
				toClose = append(toClose, p.ctrlStream)
				p.ctrlStream = nil
			}
			if len(p.ctrlStreams) > 0 {
				toClose = append(toClose, p.ctrlStreams...)
				p.ctrlStreams = nil
			}
			p.mu.Unlock()
		}
		e.peersMu.RUnlock()
		for _, fn := range toCancel {
			fn()
		}
		for _, c := range toClose {
			if c != nil {
				_ = c.Close()
			}
		}

		if e.dest != nil {
			errs = append(errs, e.dest.Close())
		}
		if e.router != nil {
			errs = append(errs, e.router.Close())
		}

		// Wait for all engine goroutines to exit BEFORE the final key-wipe pass
		// so no in-flight handshake or rekey can install keys after wiping.
		e.wg.Wait()

		// Final key-wipe pass across all peers and RX session tables.
		e.peersMu.Lock()
		for _, p := range e.peersByID {
			p.mu.Lock()
			if p.ctrlStream != nil {
				_ = p.ctrlStream.Close()
				p.ctrlStream = nil
			}
			for _, cs := range p.ctrlStreams {
				if cs != nil {
					_ = cs.Close()
				}
			}
			p.ctrlStreams = nil
			if p.prevTimer != nil {
				p.prevTimer.Stop()
				p.prevTimer = nil
			}
			if p.pendingRekeyTimer != nil {
				p.pendingRekeyTimer.Stop()
				p.pendingRekeyTimer = nil
			}
			if p.active != nil {
				p.active.Clear()
				p.active = nil
			}
			if p.prev != nil {
				p.prev.Clear()
				p.prev = nil
			}
			if p.pendingRekey != nil {
				p.pendingRekey.Clear()
				p.pendingRekey = nil
			}
			p.pendingRekeyBase = nil
			p.mu.Unlock()
			p.egress.Drain()
			p.staging.FlushAll()
		}
		e.peersMu.Unlock()

		e.rxMu.Lock()
		for _, b := range e.rxSessions {
			if b.state != nil {
				b.state.Clear()
			}
		}
		clear(e.rxSessions)
		clear(e.pendingRx)
		e.rxMu.Unlock()

		e.closeErr = errors.Join(errs...)
	})
	return e.closeErr
}

// --- Route table & path tracking ---

func (e *Engine) onPeerPathChanged(info ivnp.PeerRouteInfo) {
	e.peersMu.RLock()
	p := e.peersByDst[info.Remote]
	e.peersMu.RUnlock()
	if p == nil {
		return
	}
	budget := l3.EffectiveL3Budget(info.RecommendedPayload, info.UnreliableDatagrams, e.budgetCfg)
	p.path.Store(&PeerPathSnapshot{
		Route:           info,
		EffectiveBudget: budget,
		UpdatedAt:       e.nowTime(),
	})
	p.mu.Lock()
	hasActive := p.active != nil && !p.revoked
	p.mu.Unlock()
	if hasActive {
		if staged := p.staging.FlushAll(); len(staged) > 0 {
			for _, pkt := range staged {
				p.egress.Enqueue(pkt)
			}
			e.signalShard(p.shardIdx)
		}
	}
}

func (e *Engine) peerEffectiveBudget(p *peerEntry) int {
	if snap := p.path.Load(); snap != nil && snap.EffectiveBudget > 0 {
		return snap.EffectiveBudget
	}
	if info, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, p.destHash); ok {
		budget := l3.EffectiveL3Budget(info.RecommendedPayload, info.UnreliableDatagrams, e.budgetCfg)
		p.path.Store(&PeerPathSnapshot{
			Route:           info,
			EffectiveBudget: budget,
			UpdatedAt:       e.nowTime(),
		})
		return budget
	}
	return l3.EffectiveL3Budget(l3.UnshapedRecommended, false, e.budgetCfg)
}

func (e *Engine) rebuildRouteTableLocked() {
	rt := &routeTable{
		byIP: make(map[netip.Addr]*peerEntry, len(e.peersByID)*2),
	}
	lc := e.localCtxPtr.Load()
	var activeExit [16]byte
	if lc != nil {
		activeExit = lc.ActiveExitNodeID
	}

	for _, p := range e.peersByID {
		cv := p.certView.Load()
		if cv == nil {
			continue
		}
		if cv.MeshIPv4.IsValid() {
			rt.byIP[cv.MeshIPv4.Unmap()] = p
		}
		if cv.MeshIPv6.IsValid() {
			rt.byIP[cv.MeshIPv6.Unmap()] = p
		}
		for _, sub := range cv.ApprovedSubnetRoutes {
			if sub.Prefix.IsValid() && sub.Prefix.Bits() > 0 {
				rt.subnets = append(rt.subnets, subnetRouteEntry{
					prefix: sub.Prefix.Masked(),
					peer:   p,
					noSNAT: sub.NoSNAT,
				})
			}
		}
		for _, z := range cv.ApprovedInteropZones {
			if z.Prefix.IsValid() && z.Prefix.Bits() > 0 {
				rt.interops = append(rt.interops, interopRouteEntry{
					name:   z.Name,
					prefix: z.Prefix.Masked(),
					peer:   p,
				})
			}
		}
		if activeExit != ([16]byte{}) && p.nodeID == activeExit {
			if cv.IsExitNodeV4 {
				rt.exitV4 = p
			}
			if cv.IsExitNodeV6 {
				rt.exitV6 = p
			}
		}
	}

	sort.Slice(rt.subnets, func(i, j int) bool {
		if rt.subnets[i].prefix.Bits() != rt.subnets[j].prefix.Bits() {
			return rt.subnets[i].prefix.Bits() > rt.subnets[j].prefix.Bits()
		}
		return rt.subnets[i].peer.routePriority.Load() < rt.subnets[j].peer.routePriority.Load()
	})
	sort.Slice(rt.interops, func(i, j int) bool {
		if rt.interops[i].prefix.Bits() != rt.interops[j].prefix.Bits() {
			return rt.interops[i].prefix.Bits() > rt.interops[j].prefix.Bits()
		}
		return rt.interops[i].peer.routePriority.Load() < rt.interops[j].peer.routePriority.Load()
	})

	e.routesPtr.Store(rt)
}

func (e *Engine) lookupDestination(dstIP netip.Addr) (peer *peerEntry, dstPrincipal acl.Principal, ctOwner acl.OwnerBinding) {
	rt := e.routesPtr.Load()
	if rt == nil {
		return nil, acl.Principal{}, acl.OwnerBinding{}
	}
	u := dstIP.Unmap()
	if p, ok := rt.byIP[u]; ok {
		var tags []string
		if cv := p.certView.Load(); cv != nil {
			tags = cv.Tags
		}
		return p, acl.Principal{
			NodeID: p.nodeIDStr,
			IP:     u,
			Tags:   tags,
		}, acl.OwnerBinding{PeerNodeID: p.nodeID}
	}
	for _, z := range rt.interops {
		if z.prefix.Contains(u) {
			return z.peer, acl.Principal{
				IP:   u,
				Zone: "zone:" + z.name,
			}, acl.OwnerBinding{PeerNodeID: z.peer.nodeID}
		}
	}
	for _, sub := range rt.subnets {
		if sub.prefix.Contains(u) {
			owner := acl.OwnerBinding{PeerNodeID: sub.peer.nodeID}
			if sub.noSNAT {
				owner = acl.OwnerBinding{RouteSelector: sub.prefix.String()}
			}
			return sub.peer, acl.Principal{
				IP:             u,
				SubnetSelector: sub.prefix.String(),
			}, owner
		}
	}
	if u.Is4() && rt.exitV4 != nil {
		return rt.exitV4, acl.Principal{IP: u}, acl.OwnerBinding{PeerNodeID: rt.exitV4.nodeID}
	}
	if u.Is6() && rt.exitV6 != nil {
		return rt.exitV6, acl.Principal{IP: u}, acl.OwnerBinding{PeerNodeID: rt.exitV6.nodeID}
	}
	return nil, acl.Principal{}, acl.OwnerBinding{}
}

// --- Outbound TUN reader pipeline ---

func (e *Engine) tunReadLoop() {
	defer e.wg.Done()

	batchSize := e.dev.BatchSize()
	if batchSize <= 0 {
		batchSize = device.DesktopBatchSize
	}
	if e.cfg.IVNP.Profile == ProfileMobile && batchSize > device.MobileBatchSize {
		batchSize = device.MobileBatchSize
	}

	bufs := make([][]byte, batchSize)
	for i := range bufs {
		bufs[i] = device.AllocPacketBuf(e.tunMTU)
	}
	sizes := make([]int, batchSize)
	var icmpBuf [128]byte

	for {
		n, err := e.dev.ReadBatch(bufs, sizes, device.Headroom)
		if err != nil {
			if e.ctx.Err() != nil || errors.Is(err, device.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		for i := range n {
			sz := sizes[i]
			if sz <= 0 || device.Headroom+sz > len(bufs[i]) {
				continue
			}
			pkt := bufs[i][device.Headroom : device.Headroom+sz]
			e.handleOutboundPacket(pkt, icmpBuf[:0])
		}
	}
}

func (e *Engine) handleOutboundPacket(pkt []byte, icmpScratch []byte) {
	info, err := l3.Parse(pkt)
	if err != nil {
		return
	}
	if e.cfg.StrictCamouflage && info.IPVersion == 6 {
		return
	}
	if e.cfg.OutboundInterceptor != nil && e.cfg.OutboundInterceptor(pkt, info) {
		return
	}

	peer, dstPrincipal, ctOwner := e.lookupDestination(info.DstIP)
	if peer == nil {
		return
	}

	lc := e.localCtxPtr.Load()
	srcPrincipal := acl.Principal{
		NodeID: lc.LocalNodeIDHex,
		IP:     info.SrcIP.Unmap(),
		Tags:   lc.LocalTags,
	}

	// Bidirectional sender pre-filter: permit if active inbound ConnTrack OR egress ACL allows.
	dec := acl.CheckOutboundPreFilter(e.policyPtr.Load(), e.connTrack, ctOwner, srcPrincipal, dstPrincipal, pkt, info)
	if !dec.Allowed {
		e.aclDrops.Add(1)
		return
	}

	// Dynamic per-peer TCP MSS clamping (including safe IPv6 SYN 4-byte insertion).
	budget := e.peerEffectiveBudget(peer)
	pkt, _, err = l3.ClampTCPMSS(pkt, info, budget, e.tunMTU)
	if err != nil {
		return
	}

	// Mid-flow shrink (e.g. 1252 -> 1046): synthesize local ICMPv4 Fragmentation Needed
	// back into PacketDevice for oversized DF IPv4 packets.
	if info.IPVersion == 4 && info.DF && len(pkt) > budget {
		icmpPkt, synthErr := l3.SynthesizeICMPv4FragNeeded(icmpScratch, pkt, info, lc.LocalMeshIPv4, uint16(budget))
		if synthErr == nil {
			e.icmpFragSynth.Add(1)
			frame := make([]byte, device.Headroom+len(icmpPkt))
			copy(frame[device.Headroom:], icmpPkt)
			_, _ = e.dev.WriteBatch([][]byte{frame}, device.Headroom)
		}
		return
	}

	now := e.nowTime()
	var expiredActive *handshake.SessionState
	peer.mu.Lock()
	revoked := peer.revoked
	hasActive := false
	if !revoked && peer.active != nil {
		if peer.active.Cipher != nil && peer.active.Cipher.IsHardExpired(now) {
			expiredActive = peer.active
			peer.active = nil
		} else {
			hasActive = true
		}
	}
	peer.mu.Unlock()
	if expiredActive != nil {
		e.removeRxSessionAndClear(expiredActive)
	}
	if revoked {
		return
	}

	if hasActive {
		if peer.egress.EnqueueCopy(pkt) {
			e.signalShard(peer.shardIdx)
		}
		return
	}

	// No active Cat-5 session yet: stage in 16-packet pre-handshake queue and
	// trigger rate-limited (1/s) handshake initiation.
	peer.staging.Push(bytes.Clone(pkt))
	e.maybeStartHandshake(peer)
}

func (e *Engine) signalShard(idx int) {
	sh := e.shards[idx]
	select {
	case sh.notify <- struct{}{}:
	default:
	}
}

// --- Sharded :0 outbound PacketConn workers ---

// outboundDiscardReadLoop drains any unsolicited packets arriving on an
// ephemeral :0 outbound socket so pooled slabs and packetBudget are freed
// immediately. Continues on ErrMessageTruncated and exits only on net.ErrClosed.
func (e *Engine) outboundDiscardReadLoop(sh *outboundShard) {
	defer e.wg.Done()
	var discardBuf [64]byte
	for {
		_, _, err := sh.conn.ReadFromAddr(discardBuf[:])
		if err == nil || errors.Is(err, ivnp.ErrMessageTruncated) {
			continue
		}
		if errors.Is(err, net.ErrClosed) || e.ctx.Err() != nil {
			return
		}
	}
}

func (e *Engine) writeShardDatagram(sh *outboundShard, raw []byte, dst ivnp.Addr) (int, error) {
	sh.writeSeq += 2
	if sh.writeSeq == 0 {
		sh.writeSeq = 2
	}
	tag := sh.writeSeq
	sh.writeStartMono.Store(int64(time.Since(e.bootTime)))
	sh.writeState.Store(tag)
	if e.watchdogParked.Load() {
		select {
		case e.watchdogWake <- struct{}{}:
		default:
		}
	}
	n, err := sh.conn.WriteToAddr(raw, dst)
	if !sh.writeState.CompareAndSwap(tag, 0) {
		sh.deadlineMu.Lock()
		_ = sh.conn.SetWriteDeadline(time.Time{})
		sh.writeState.Store(0)
		sh.deadlineMu.Unlock()
	}
	return n, err
}

func (e *Engine) outboundWatchdogLoop() {
	defer e.wg.Done()
	const tickInterval = 25 * time.Millisecond

	for {
		e.watchdogParked.Store(true)
		active := false
		for _, sh := range e.shards {
			if sh.writeState.Load() != 0 {
				active = true
				break
			}
		}
		if !active {
			select {
			case <-e.ctx.Done():
				e.watchdogParked.Store(false)
				return
			case <-e.watchdogWake:
			}
		}
		e.watchdogParked.Store(false)

		ticker := time.NewTicker(tickInterval)
		idleScans := 0
		for idleScans < 2 {
			select {
			case <-e.ctx.Done():
				ticker.Stop()
				return
			case <-ticker.C:
				nowMono := int64(time.Since(e.bootTime))
				anyActive := false
				for _, sh := range e.shards {
					tag := sh.writeState.Load()
					if tag == 0 {
						continue
					}
					anyActive = true
					if tag&1 != 0 {
						continue
					}
					if nowMono-sh.writeStartMono.Load() >= int64(OutboundWriteDeadline) {
						sh.deadlineMu.Lock()
						if sh.writeState.CompareAndSwap(tag, tag|1) {
							_ = sh.conn.SetWriteDeadline(time.Now().Add(-time.Second))
						}
						sh.deadlineMu.Unlock()
					}
				}
				if anyActive {
					idleScans = 0
				} else {
					idleScans++
				}
			}
		}
		ticker.Stop()
	}
}

func (e *Engine) drainShardCtrlQueue(sh *outboundShard) {
	for {
		select {
		case dg := <-sh.ctrlQ:
			if e.ctx.Err() != nil {
				if dg.errCh != nil {
					dg.errCh <- ErrEngineClosed
				}
				return
			}
			if dg.peer != nil {
				if _, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, dg.dst.Hash); !ok {
					e.maybePreparePeerRoute(dg.peer)
					if dg.errCh != nil {
						dg.errCh <- errors.New("engine: peer route not ready")
					}
					continue
				}
			}
			_, err := e.writeShardDatagram(sh, dg.raw, dg.dst)
			if dg.errCh != nil {
				dg.errCh <- err
			}
		default:
			return
		}
	}
}

func (e *Engine) outboundWriteLoop(sh *outboundShard) {
	defer e.wg.Done()
	var sealBuf []byte
	var batchStorage [outboundBatchSize][codelSlabSize]byte
	var batchSlices [outboundBatchSize][]byte
	for i := range batchSlices {
		batchSlices[i] = batchStorage[i][:]
	}

	for {
		select {
		case <-e.ctx.Done():
			e.drainShardCtrlQueue(sh)
			return
		case <-sh.notify:
		}

		// Drain control/probe datagrams and round-robin across all peers assigned to this shard.
		for {
			if e.ctx.Err() != nil {
				e.drainShardCtrlQueue(sh)
				return
			}
			e.drainShardCtrlQueue(sh)

			sh.mu.Lock()
			nPeers := len(sh.peers)
			if nPeers == 0 {
				sh.mu.Unlock()
				break
			}
			var chosen *peerEntry
			var batchN int
			for range nPeers {
				idx := sh.rr % nPeers
				sh.rr = (idx + 1) % nPeers
				candidate := sh.peers[idx]
				if n := candidate.egress.DequeueBatchInto(batchSlices[:]); n > 0 {
					chosen = candidate
					batchN = n
					break
				}
			}
			sh.mu.Unlock()

			if chosen == nil {
				e.drainShardCtrlQueue(sh)
				break
			}

			e.sendPeerBatch(sh, chosen, batchSlices[:batchN], &sealBuf)

			// Reset any slot whose capacity diverged (oversized >2048 packet)
			// so no heap slice is pinned across future iterations.
			for i := range batchN {
				if cap(batchSlices[i]) != codelSlabSize {
					batchSlices[i] = batchStorage[i][:]
				}
			}
		}
	}
}

func (e *Engine) sendPeerBatch(sh *outboundShard, chosen *peerEntry, batch [][]byte, sealBuf *[]byte) {
	chosen.mu.Lock()
	active := chosen.active
	revoked := chosen.revoked
	chosen.mu.Unlock()
	if revoked || active == nil || active.Cipher == nil {
		return
	}

	// Verify cached IVNP route BEFORE writing on this shard's PacketConn so
	// unreachable/unprepared peers never block healthy peers inside WriteToAddr.
	info, routeOK := e.dest.PeerRouteInfo(IVNPNetworkHandle, chosen.destHash)
	if !routeOK {
		for _, pkt := range batch {
			chosen.staging.Push(bytes.Clone(pkt))
		}
		e.maybePreparePeerRoute(chosen)
		return
	}
	if snap := chosen.path.Load(); snap == nil ||
		snap.Route.RouteGeneration != info.RouteGeneration ||
		snap.Route.RecommendedPayload != info.RecommendedPayload ||
		snap.Route.UnreliableDatagrams != info.UnreliableDatagrams {
		e.onPeerPathChanged(info)
	}

	now := e.nowTime()
	if active.Cipher.NeedsSoftRekey(now) {
		e.maybeStartRekey(chosen)
	}

	dst := ivnp.Addr{Hash: chosen.destHash, Port: IVNPDataPort}
	for i, pkt := range batch {
		var err error
		*sealBuf, _, err = active.Cipher.SealFrameAt((*sealBuf)[:0], envelope.FrameData, pkt, now)
		if err != nil {
			if errors.Is(err, envelope.ErrSessionExpired) {
				e.retireExpiredActiveSession(chosen, active)
				for j := i; j < len(batch); j++ {
					chosen.staging.Push(bytes.Clone(batch[j]))
				}
				e.maybeStartHandshake(chosen)
				return
			}
			if errors.Is(err, envelope.ErrSessionClosed) {
				return
			}
			continue
		}

		if _, err := e.writeShardDatagram(sh, *sealBuf, dst); err == nil {
			chosen.txPackets.Add(1)
			chosen.txBytes.Add(uint64(len(pkt)))
		} else {
			e.logger.Debug("outbound datagram write failed", "peer", chosen.nodeIDStr, "err", err)
			if _, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, chosen.destHash); !ok {
				for j := i + 1; j < len(batch); j++ {
					chosen.staging.Push(bytes.Clone(batch[j]))
				}
				e.maybePreparePeerRoute(chosen)
			}
			return
		}
	}
}

func (e *Engine) maybePreparePeerRoute(peer *peerEntry) {
	peer.mu.Lock()
	if peer.revoked || peer.routePrepping || peer.handshaking {
		peer.mu.Unlock()
		return
	}
	if peer.active == nil {
		peer.mu.Unlock()
		e.maybeStartHandshake(peer)
		return
	}
	if !peer.dialLimiter.Allow() {
		peer.mu.Unlock()
		return
	}
	peer.routePrepping = true
	peer.mu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		defer func() {
			peer.mu.Lock()
			peer.routePrepping = false
			peer.mu.Unlock()
		}()

		prepCtx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
		defer cancel()
		conn, err := e.dest.DialContext(prepCtx, IVNPNetworkHandle, fmt.Sprintf("%s:%d", peer.destB32, IVNPControlPort))
		if err != nil {
			return
		}
		peer.mu.Lock()
		if peer.revoked || e.ctx.Err() != nil {
			peer.mu.Unlock()
			_ = conn.Close()
			return
		}
		replaced := peer.ctrlStream
		peer.ctrlStream = conn
		evicted := e.addPeerControlStreamLocked(peer, conn)
		hasActive := peer.active != nil
		peer.mu.Unlock()

		if replaced != nil && replaced != conn {
			_ = replaced.Close()
		}
		for _, s := range evicted {
			if s != nil && s != replaced {
				_ = s.Close()
			}
		}

		if info, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, peer.destHash); ok {
			e.onPeerPathChanged(info)
		} else if hasActive {
			if staged := peer.staging.FlushAll(); len(staged) > 0 {
				for _, pkt := range staged {
					peer.egress.Enqueue(pkt)
				}
				e.signalShard(peer.shardIdx)
			}
		}

		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			e.serveControlStream(conn, peer)
		}()
	}()
}

func (e *Engine) idleReaperLoop() {
	defer e.wg.Done()
	interval := e.idleReapInterval
	if interval <= 0 {
		interval = defaultIdleReapInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			e.reapIdleSessions(e.nowTime())
		}
	}
}

func (e *Engine) reapIdleSessions(now time.Time) {
	e.peersMu.RLock()
	peers := make([]*peerEntry, 0, len(e.peersByID))
	for _, p := range e.peersByID {
		peers = append(peers, p)
	}
	e.peersMu.RUnlock()

	for _, p := range peers {
		var toWipe []*handshake.SessionState
		p.mu.Lock()
		activityIdle := !p.lastActivity.IsZero() && now.Sub(p.lastActivity) >= envelope.IdleWipeTime
		if p.active != nil {
			cipherIdle := p.active.Cipher != nil && p.active.Cipher.IsIdleExpired(now)
			cipherHard := p.active.Cipher != nil && p.active.Cipher.IsHardExpired(now)
			if activityIdle || cipherIdle || cipherHard {
				toWipe = append(toWipe, p.active)
				p.active = nil
				if p.prev != nil {
					toWipe = append(toWipe, p.prev)
					p.prev = nil
				}
				if p.prevTimer != nil {
					p.prevTimer.Stop()
					p.prevTimer = nil
				}
				if p.pendingRekey != nil {
					toWipe = append(toWipe, p.pendingRekey)
					p.pendingRekey = nil
					p.pendingRekeyBase = nil
				}
				if p.pendingRekeyTimer != nil {
					p.pendingRekeyTimer.Stop()
					p.pendingRekeyTimer = nil
				}
			}
		} else if p.prev != nil {
			prevExpired := activityIdle || (p.prev.Cipher != nil && (p.prev.Cipher.IsIdleExpired(now) || p.prev.Cipher.IsHardExpired(now)))
			if prevExpired {
				toWipe = append(toWipe, p.prev)
				p.prev = nil
				if p.prevTimer != nil {
					p.prevTimer.Stop()
					p.prevTimer = nil
				}
			}
		}
		p.mu.Unlock()

		for _, s := range toWipe {
			e.removeRxSessionAndClear(s)
		}
	}
}

func (e *Engine) retireExpiredActiveSession(peer *peerEntry, target *handshake.SessionState) {
	if target == nil {
		return
	}
	var wiped *handshake.SessionState
	peer.mu.Lock()
	if peer.active == target {
		wiped = peer.active
		peer.active = nil
	}
	peer.mu.Unlock()
	if wiped != nil {
		e.removeRxSessionAndClear(wiped)
	}
}

func (e *Engine) removeRxSessionAndClear(state *handshake.SessionState) {
	if state == nil {
		return
	}
	e.rxMu.Lock()
	if state.Cipher != nil {
		if cur, ok := e.rxSessions[state.Cipher.LocalRxIndex()]; ok && cur.state == state {
			delete(e.rxSessions, state.Cipher.LocalRxIndex())
		}
	}
	e.rxMu.Unlock()
	state.Clear()
}

// --- Single :1 inbound PacketConn pipeline ---

func (e *Engine) inboundPacketLoop() {
	defer e.wg.Done()
	// Sized generously above MaxTUNMTU + 28 B Cat-5 envelope.
	rxBuf := make([]byte, 4096)
	ptBuf := make([]byte, 4096)
	outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
	var writeBatch [1][]byte

	for {
		n, from, err := e.inboundPC.ReadFromAddr(rxBuf)
		if err != nil {
			if errors.Is(err, ivnp.ErrMessageTruncated) {
				continue
			}
			if errors.Is(err, net.ErrClosed) || e.ctx.Err() != nil {
				return
			}
			continue
		}
		if n < envelope.Overhead {
			e.authDrops.Add(1)
			continue
		}
		e.processInboundRawBatch(from.Hash, rxBuf[:n], ptBuf, outBuf, &writeBatch)
	}
}

func (e *Engine) processInboundRaw(fromHash ivnp.Hash, raw, ptBuf, outBuf []byte) {
	var writeBatch [1][]byte
	e.processInboundRawBatch(fromHash, raw, ptBuf, outBuf, &writeBatch)
}

func (e *Engine) processInboundRawBatch(fromHash ivnp.Hash, raw, ptBuf, outBuf []byte, writeBatch *[1][]byte) {
	rxIdx, ok := envelope.PeekReceiverIndex(raw)
	if !ok {
		e.authDrops.Add(1)
		return
	}

	e.rxMu.RLock()
	binding, found := e.rxSessions[rxIdx]
	e.rxMu.RUnlock()
	if !found || binding.peer == nil || binding.state == nil || binding.state.Cipher == nil {
		// Buffer early post-HandshakeCommit datagrams that race ahead of
		// reliable-stream signature verification on the responder.
		e.rxMu.Lock()
		if pbuf, pending := e.pendingRx[rxIdx]; pending && pbuf.fromHash == fromHash {
			if len(pbuf.frames) < StagingQueueCapacity {
				cp := make([]byte, len(raw))
				copy(cp, raw)
				pbuf.frames = append(pbuf.frames, cp)
			}
			e.rxMu.Unlock()
			return
		}
		e.rxMu.Unlock()
		e.authDrops.Add(1)
		return
	}
	peer := binding.peer
	if fromHash != peer.destHash {
		e.authDrops.Add(1)
		return
	}

	now := e.nowTime()
	ft, pt, _, err := binding.state.Cipher.OpenFrameAt(ptBuf[:0], raw, now)
	if err != nil {
		if errors.Is(err, envelope.ErrSessionExpired) {
			e.retireExpiredActiveSession(peer, binding.state)
			e.maybeStartHandshake(peer)
		}
		e.authDrops.Add(1)
		return
	}

	if binding.provisional {
		e.promoteProvisionalRekey(peer, binding.state)
	}

	peer.mu.Lock()
	revoked := peer.revoked
	peer.lastActivity = now
	peer.mu.Unlock()
	if revoked {
		return
	}

	if binding.state.Cipher.NeedsSoftRekey(now) {
		e.maybeStartRekey(peer)
	}

	switch ft {
	case envelope.FrameKeepalive:
		return

	case envelope.FramePingProbe:
		e.handleInboundPingProbe(peer, pt)
		return

	case envelope.FrameData:
		peer.rxPackets.Add(1)
		peer.rxBytes.Add(uint64(len(pt)))
		e.handleInboundData(peer, pt, outBuf, writeBatch)
	}
}

func (e *Engine) handleInboundPingProbe(peer *peerEntry, pt []byte) {
	probe, err := envelope.UnmarshalPingProbe(pt)
	if err != nil {
		return
	}
	switch probe.Kind {
	case envelope.PingKindRequest:
		reply := envelope.PingProbe{
			Kind:       envelope.PingKindReply,
			ProbeID:    probe.ProbeID,
			TxMonoNano: probe.TxMonoNano,
		}
		rawReply, err := reply.Marshal()
		if err != nil {
			return
		}
		peer.mu.Lock()
		active := peer.active
		peer.mu.Unlock()
		if active == nil || active.Cipher == nil {
			return
		}
		sealed, _, err := active.Cipher.SealFrameAt(nil, envelope.FramePingProbe, rawReply[:], e.nowTime())
		if err != nil {
			if errors.Is(err, envelope.ErrSessionExpired) {
				e.retireExpiredActiveSession(peer, active)
				e.maybeStartHandshake(peer)
			}
			return
		}
		sh := e.shards[peer.shardIdx]
		select {
		case sh.ctrlQ <- shardDatagram{
			peer: peer,
			dst:  ivnp.Addr{Hash: peer.destHash, Port: IVNPDataPort},
			raw:  sealed,
		}:
			e.signalShard(peer.shardIdx)
		default:
		}

	case envelope.PingKindReply:
		e.pingMu.Lock()
		waiter, ok := e.pendingPings[probe.ProbeID]
		if ok && waiter.peerID == peer.nodeID {
			delete(e.pendingPings, probe.ProbeID)
		} else {
			ok = false
		}
		e.pingMu.Unlock()
		if !ok {
			return // drop unmatched 0x01 replies
		}
		rtt := time.Duration(time.Now().UnixNano() - int64(probe.TxMonoNano))
		if rtt < 0 {
			rtt = 0
		}
		select {
		case waiter.ch <- rtt:
		default:
		}
	}
}

func (e *Engine) handleInboundData(peer *peerEntry, pt []byte, outBuf []byte, writeBatch *[1][]byte) {
	info, err := l3.Parse(pt)
	if err != nil {
		return
	}
	if e.cfg.StrictCamouflage && info.IPVersion == 6 {
		return
	}

	lc := e.localCtxPtr.Load()
	verdict := e.cryptoRtr.ClassifyIngress(peer.certView.Load(), lc, e.connTrack, pt, info)
	if !verdict.Allowed {
		return
	}

	// Rules 3 (noSnat: false) and 4 (Exit Node) already validated active
	// outbound ConnTrack return matching inside ClassifyIngress. For Rules 1, 2,
	// and 3a (noSnat: true), evaluate stateful inbound ACL + ConnTrack.
	if !verdict.ReturnMatched {
		dec := acl.CheckInbound(e.policyPtr.Load(), e.connTrack, verdict.ConnTrackKey, verdict.SrcPrincipal, verdict.DstPrincipal, pt, info)
		if !dec.Allowed {
			e.aclDrops.Add(1)
			return
		}
	}

	// Copy into headroom+tailroom buffer so in-place inbound MSS clamping or
	// IPv6 SYN 4-byte insertion is zero-copy.
	pktSlice := outBuf[device.Headroom : device.Headroom+len(pt)]
	copy(pktSlice, pt)

	budget := e.peerEffectiveBudget(peer)
	pktSlice, _, err = l3.ClampTCPMSS(pktSlice, info, budget, e.tunMTU)
	if err != nil {
		return
	}

	// Ensure frame slice starts at outBuf[0] with Headroom bytes before pktSlice.
	var frame []byte
	if &pktSlice[0] == &outBuf[device.Headroom] {
		frame = outBuf[:device.Headroom+len(pktSlice)]
	} else {
		frame = make([]byte, device.Headroom+len(pktSlice))
		copy(frame[device.Headroom:], pktSlice)
	}
	if writeBatch == nil {
		var local [1][]byte
		writeBatch = &local
	}
	writeBatch[0] = frame
	_, _ = e.dev.WriteBatch(writeBatch[:], device.Headroom)
	writeBatch[0] = nil
}

// --- Port-1 Cat-5 handshake, glare resolution, soft rekey, and CRL sync ---

type prefixConn struct {
	net.Conn
	buf []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func peekFrameType(conn net.Conn) (uint8, net.Conn, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	return hdr[4], &prefixConn{Conn: conn, buf: hdr[:]}, nil
}

func (e *Engine) controlAcceptLoop() {
	defer e.wg.Done()
	for {
		conn, err := e.ctrlLn.Accept()
		if err != nil {
			if e.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		maxGlobal := e.maxGlobalCtrlStreams
		if maxGlobal <= 0 {
			maxGlobal = MaxGlobalControlStreams
		}
		if int(e.ctrlActive.Add(1)) > maxGlobal {
			e.ctrlActive.Add(-1)
			_ = conn.Close()
			continue
		}
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			defer e.ctrlActive.Add(-1)
			e.handleAcceptedControlConn(c)
		}(conn)
	}
}

func (e *Engine) addPeerControlStreamLocked(peer *peerEntry, conn net.Conn) []net.Conn {
	maxPerPeer := e.maxPeerCtrlStreams
	if maxPerPeer <= 0 {
		maxPerPeer = MaxControlStreamsPerPeer
	}
	for _, existing := range peer.ctrlStreams {
		if existing == conn {
			return nil
		}
	}
	var evicted []net.Conn
	for len(peer.ctrlStreams) >= maxPerPeer {
		old := peer.ctrlStreams[0]
		peer.ctrlStreams = peer.ctrlStreams[1:]
		if peer.ctrlStream == old {
			peer.ctrlStream = nil
		}
		evicted = append(evicted, old)
	}
	peer.ctrlStreams = append(peer.ctrlStreams, conn)
	return evicted
}

func (e *Engine) registerPeerControlStream(peer *peerEntry, conn net.Conn) bool {
	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil {
		peer.mu.Unlock()
		_ = conn.Close()
		return false
	}
	evicted := e.addPeerControlStreamLocked(peer, conn)
	peer.mu.Unlock()
	for _, old := range evicted {
		if old != nil {
			_ = old.Close()
		}
	}
	return true
}

func (e *Engine) unregisterPeerControlStream(peer *peerEntry, conn net.Conn) {
	peer.mu.Lock()
	if peer.ctrlStream == conn {
		peer.ctrlStream = nil
	}
	for i, c := range peer.ctrlStreams {
		if c == conn {
			peer.ctrlStreams = append(peer.ctrlStreams[:i], peer.ctrlStreams[i+1:]...)
			break
		}
	}
	peer.mu.Unlock()
	_ = conn.Close()
}

func (e *Engine) handleAcceptedControlConn(conn net.Conn) {
	streamInfo, ok := ivnp.ConnInfo(conn)
	if !ok {
		_ = conn.Close()
		return
	}
	remoteHash := streamInfo.RemoteAddr.Hash

	e.peersMu.RLock()
	peer := e.peersByDst[remoteHash]
	e.peersMu.RUnlock()
	if peer == nil {
		_ = conn.Close()
		return
	}
	if !e.registerPeerControlStream(peer, conn) {
		return
	}

	e.serveControlStream(conn, peer)
}

func (e *Engine) serveControlStream(conn net.Conn, peer *peerEntry) {
	defer e.unregisterPeerControlStream(peer, conn)

	for {
		if e.ctx.Err() != nil {
			return
		}
		idleTimeout := e.controlIdleTimeout
		if idleTimeout <= 0 {
			idleTimeout = ControlStreamIdleTimeout
		}
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		msgType, wrapped, err := peekFrameType(conn)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})

		switch msgType {
		case handshake.MsgHandshakeInit:
			if err := e.handleInboundHandshake(wrapped, conn, peer); err != nil {
				e.handshakesFail.Add(1)
				return
			}

		case handshake.MsgRekeyInit:
			if err := e.handleInboundRekey(wrapped, peer); err != nil {
				return
			}

		case handshake.MsgCRLSyncReq:
			_ = conn.SetDeadline(time.Now().Add(handshake.StreamTimeout))
			err := e.handleInboundCRLSyncReq(wrapped, conn)
			_ = conn.SetDeadline(time.Time{})
			if err != nil {
				return
			}

		default:
			return
		}
	}
}

func (e *Engine) handleInboundHandshake(r net.Conn, rawConn net.Conn, peer *peerEntry) error {
	// Glare check: if we are actively dialing this peer and our NodeID is
	// lexicographically greater, keep our outbound dial and reject the inbound stream.
	peer.mu.Lock()
	if peer.revoked {
		peer.mu.Unlock()
		return ErrPeerRevoked
	}
	if peer.handshaking && handshake.ShouldKeepDial(e.cfg.Handshake.LocalCert.NodeID, peer.nodeID) {
		peer.mu.Unlock()
		return errors.New("engine: glare resolved in favor of local outbound dial")
	}
	peer.mu.Unlock()

	localSessionID, err := e.allocSessionID()
	if err != nil {
		return err
	}

	e.rxMu.Lock()
	e.pendingRx[localSessionID] = &pendingRxBuffer{fromHash: peer.destHash}
	e.rxMu.Unlock()
	defer func() {
		e.rxMu.Lock()
		delete(e.pendingRx, localSessionID)
		e.rxMu.Unlock()
	}()

	hsCfg := e.snapshotHandshakeConfig(peer.destHash)
	state, err := handshake.Respond(r, hsCfg, localSessionID)
	if err != nil {
		return err
	}
	if state.PeerCert.NodeID != peer.nodeID {
		state.Clear()
		return errors.New("engine: responder peer NodeID mismatch")
	}

	if !e.installSession(peer, state, rawConn, false, nil) {
		return ErrEngineClosed
	}
	e.handshakesOK.Add(1)
	return nil
}

func (e *Engine) handleInboundRekey(r net.Conn, peer *peerEntry) error {
	peer.mu.Lock()
	if peer.revoked || peer.active == nil {
		peer.mu.Unlock()
		return ErrNoSession
	}
	var abortOutbound context.CancelFunc
	if peer.rekeying {
		if handshake.ShouldKeepDial(e.cfg.Handshake.LocalCert.NodeID, peer.nodeID) {
			peer.mu.Unlock()
			return errors.New("engine: rekey glare resolved in favor of local outbound rekey")
		}
		// Peer NodeID is lexicographically greater: abort our outbound rekey.
		peer.rekeyAborted = true
		abortOutbound = peer.rekeyCancel
		peer.rekeyCancel = nil
	}
	prev := peer.active
	peer.mu.Unlock()
	if abortOutbound != nil {
		abortOutbound()
	}

	newSessionID, err := e.allocSessionID()
	if err != nil {
		return err
	}
	e.rxMu.Lock()
	e.pendingRx[newSessionID] = &pendingRxBuffer{fromHash: peer.destHash}
	e.rxMu.Unlock()
	defer func() {
		e.rxMu.Lock()
		delete(e.pendingRx, newSessionID)
		e.rxMu.Unlock()
	}()

	var provisionalState *handshake.SessionState
	hsCfg := e.snapshotHandshakeConfig(peer.destHash)
	hsCfg.OnProvisionalRekey = func(provisional *handshake.SessionState) {
		provisionalState = provisional
		e.installProvisionalRekey(peer, prev, provisional)
	}

	nextState, err := handshake.RespondRekey(r, hsCfg, prev, newSessionID, nil)
	if err != nil {
		if errors.Is(err, handshake.ErrRekeyCommitDropped) {
			// Keep provisional RX live for the overlap window so the first
			// AEAD-authenticated packet on NewSessionID_R promotes it to active.
			return err
		}
		if provisionalState != nil {
			e.discardPendingRekey(peer, provisionalState)
		}
		return err
	}

	// Promote provisional rekey -> active (no-op if already promoted by an early packet).
	if e.promoteProvisionalRekey(peer, nextState) {
		return nil
	}
	// If already promoted to active, do not double-install or wipe active.
	peer.mu.Lock()
	alreadyActive := peer.active == nextState
	peer.mu.Unlock()
	if alreadyActive {
		return nil
	}
	if e.installSession(peer, nextState, nil, true, prev) {
		e.rekeysOK.Add(1)
	}
	return nil
}

func (e *Engine) handleInboundCRLSyncReq(r net.Conn, w io.Writer) error {
	msgType, payload, err := handshake.ReadFrame(r)
	if err != nil || msgType != handshake.MsgCRLSyncReq {
		return errors.New("engine: malformed CRLSyncReq")
	}
	req, err := handshake.UnmarshalCRLSyncReq(payload)
	if err != nil {
		return err
	}
	cur := e.crlPtr.Load()
	var resp handshake.CRLSyncResp
	if cur != nil && cur.CRLEpoch > req.HaveEpoch {
		resp.CRL = cur
	}
	return handshake.WriteCRLSyncResp(w, resp)
}

func (e *Engine) maybeStartHandshake(peer *peerEntry) {
	now := e.nowTime()
	var expired *handshake.SessionState
	peer.mu.Lock()
	if peer.revoked || peer.handshaking {
		peer.mu.Unlock()
		return
	}
	if peer.active != nil {
		if peer.active.Cipher == nil || !peer.active.Cipher.IsHardExpired(now) {
			peer.mu.Unlock()
			return
		}
	}
	if !peer.dialLimiter.Allow() {
		peer.mu.Unlock()
		return
	}
	if peer.active != nil {
		expired = peer.active
		peer.active = nil
	}
	peer.handshaking = true
	peer.mu.Unlock()

	if expired != nil {
		e.removeRxSessionAndClear(expired)
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ctx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
		defer cancel()
		_ = e.performOutboundHandshakeLockedFlag(ctx, peer)
	}()
}

func (e *Engine) performOutboundHandshake(ctx context.Context, peer *peerEntry) error {
	peer.mu.Lock()
	if peer.revoked {
		peer.mu.Unlock()
		return ErrPeerRevoked
	}
	if peer.handshaking {
		peer.mu.Unlock()
		return errors.New("engine: handshake already in progress")
	}
	peer.handshaking = true
	peer.mu.Unlock()
	return e.performOutboundHandshakeLockedFlag(ctx, peer)
}

func (e *Engine) performOutboundHandshakeLockedFlag(ctx context.Context, peer *peerEntry) error {
	defer func() {
		peer.mu.Lock()
		peer.handshaking = false
		peer.mu.Unlock()
	}()

	conn, err := e.dest.DialContext(ctx, IVNPNetworkHandle, fmt.Sprintf("%s:%d", peer.destB32, IVNPControlPort))
	if err != nil {
		e.handshakesFail.Add(1)
		return err
	}
	streamInfo, ok := ivnp.ConnInfo(conn)
	if !ok || streamInfo.RemoteAddr.Hash != peer.destHash {
		_ = conn.Close()
		e.handshakesFail.Add(1)
		return handshake.ErrDestHashMismatch
	}

	localSessionID, err := e.allocSessionID()
	if err != nil {
		_ = conn.Close()
		e.handshakesFail.Add(1)
		return err
	}

	hsCfg := e.snapshotHandshakeConfig(peer.destHash)
	var state *handshake.SessionState
	if hsCfg.PSKLookup != nil {
		state, err = handshake.InitiateWithPSK(conn, hsCfg, peer.nodeID, localSessionID)
	} else {
		state, err = handshake.Initiate(conn, hsCfg, localSessionID)
	}
	if err != nil {
		_ = conn.Close()
		e.handshakesFail.Add(1)
		return err
	}
	if state.PeerCert.NodeID != peer.nodeID {
		state.Clear()
		_ = conn.Close()
		e.handshakesFail.Add(1)
		return errors.New("engine: initiator peer NodeID mismatch")
	}

	if !e.installSession(peer, state, conn, false, nil) {
		return ErrEngineClosed
	}
	e.handshakesOK.Add(1)

	// Refresh path snapshot immediately after handshake stream completes.
	if info, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, peer.destHash); ok {
		e.onPeerPathChanged(info)
	}

	if !e.registerPeerControlStream(peer, conn) {
		return nil
	}

	// Keep listening on the control stream for peer-initiated soft rekeys.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.serveControlStream(conn, peer)
	}()
	return nil
}

func (e *Engine) maybeStartRekey(peer *peerEntry) {
	peer.mu.Lock()
	if peer.revoked || peer.active == nil || peer.rekeying {
		peer.mu.Unlock()
		return
	}
	peer.rekeying = true
	peer.rekeyAborted = false
	peer.mu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		ctx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
		defer cancel()
		_ = e.performOutboundRekeyLockedFlag(ctx, peer, nil)
	}()
}

func (e *Engine) performOutboundRekey(ctx context.Context, peer *peerEntry, updatedLocalCert *cert.NodeCert) error {
	peer.mu.Lock()
	if peer.revoked {
		peer.mu.Unlock()
		return ErrPeerRevoked
	}
	if peer.active == nil {
		peer.mu.Unlock()
		return ErrNoSession
	}
	if peer.rekeying {
		peer.mu.Unlock()
		return errors.New("engine: rekey already in progress")
	}
	peer.rekeying = true
	peer.rekeyAborted = false
	peer.mu.Unlock()
	return e.performOutboundRekeyLockedFlag(ctx, peer, updatedLocalCert)
}

func (e *Engine) performOutboundRekeyLockedFlag(ctx context.Context, peer *peerEntry, updatedLocalCert *cert.NodeCert) error {
	rekeyCtx, rekeyCancel := context.WithCancel(ctx)
	peer.mu.Lock()
	if peer.rekeyAborted {
		peer.rekeying = false
		peer.rekeyAborted = false
		peer.rekeyCancel = nil
		peer.mu.Unlock()
		rekeyCancel()
		return errors.New("engine: outbound rekey aborted by glare")
	}
	prev := peer.active
	peer.rekeyCancel = rekeyCancel
	peer.mu.Unlock()

	defer func() {
		rekeyCancel()
		peer.mu.Lock()
		peer.rekeying = false
		peer.rekeyAborted = false
		peer.rekeyCancel = nil
		peer.mu.Unlock()
	}()

	if prev == nil {
		return ErrNoSession
	}

	// Open a clean port-1 control stream for the rekey exchange so concurrent
	// readers on an older stream never race on the same TCP/IVNP stream.
	conn, err := e.dest.DialContext(rekeyCtx, IVNPNetworkHandle, fmt.Sprintf("%s:%d", peer.destB32, IVNPControlPort))
	if err != nil {
		return err
	}
	defer conn.Close()

	stopAbort := context.AfterFunc(rekeyCtx, func() {
		_ = conn.Close()
	})
	defer stopAbort()

	streamInfo, ok := ivnp.ConnInfo(conn)
	if !ok || streamInfo.RemoteAddr.Hash != peer.destHash {
		return handshake.ErrDestHashMismatch
	}

	newSessionID, err := e.allocSessionID()
	if err != nil {
		return err
	}
	hsCfg := e.snapshotHandshakeConfig(peer.destHash)
	nextState, err := handshake.InitiateRekey(conn, hsCfg, prev, newSessionID, updatedLocalCert)
	if err != nil {
		return err
	}
	if !e.installSession(peer, nextState, nil, true, prev) {
		return errors.New("engine: stale outbound rekey discarded")
	}
	e.rekeysOK.Add(1)
	return nil
}

func (e *Engine) installProvisionalRekey(peer *peerEntry, base *handshake.SessionState, provisional *handshake.SessionState) {
	if provisional == nil || provisional.Cipher == nil {
		return
	}
	if e.ctx.Err() != nil {
		provisional.Clear()
		return
	}
	newIdx := provisional.Cipher.LocalRxIndex()

	var oldPending *handshake.SessionState
	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil || peer.active != base {
		peer.mu.Unlock()
		provisional.Clear()
		return
	}
	if peer.pendingRekey != nil && peer.pendingRekey != provisional {
		oldPending = peer.pendingRekey
	}
	if peer.pendingRekeyTimer != nil {
		peer.pendingRekeyTimer.Stop()
		peer.pendingRekeyTimer = nil
	}
	peer.pendingRekey = provisional
	peer.pendingRekeyBase = base
	peer.pendingRekeyTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
		e.expirePendingRekey(peer, provisional)
	})
	peer.mu.Unlock()

	e.rxMu.Lock()
	if oldPending != nil && oldPending.Cipher != nil {
		if cur, ok := e.rxSessions[oldPending.Cipher.LocalRxIndex()]; ok && cur.state == oldPending {
			delete(e.rxSessions, oldPending.Cipher.LocalRxIndex())
		}
	}
	e.rxSessions[newIdx] = rxBinding{peer: peer, state: provisional, provisional: true}
	var earlyFrames [][]byte
	if pbuf, ok := e.pendingRx[newIdx]; ok {
		earlyFrames = pbuf.frames
		delete(e.pendingRx, newIdx)
	}
	e.rxMu.Unlock()

	if oldPending != nil {
		oldPending.Clear()
	}

	if len(earlyFrames) > 0 {
		ptBuf := make([]byte, 4096)
		outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
		for _, frame := range earlyFrames {
			e.processInboundRaw(peer.destHash, frame, ptBuf, outBuf)
		}
	}
}

func (e *Engine) promoteProvisionalRekey(peer *peerEntry, target *handshake.SessionState) bool {
	if target == nil || target.Cipher == nil {
		return false
	}

	var immediateWipe *handshake.SessionState
	var delayedPrev *handshake.SessionState

	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil || peer.pendingRekey != target {
		peer.mu.Unlock()
		return false
	}
	expectedBase := peer.pendingRekeyBase
	if expectedBase != nil && peer.active != expectedBase {
		peer.pendingRekey = nil
		peer.pendingRekeyBase = nil
		if peer.pendingRekeyTimer != nil {
			peer.pendingRekeyTimer.Stop()
			peer.pendingRekeyTimer = nil
		}
		peer.mu.Unlock()
		e.removeRxSessionAndClear(target)
		return false
	}

	peer.pendingRekey = nil
	peer.pendingRekeyBase = nil
	if peer.pendingRekeyTimer != nil {
		peer.pendingRekeyTimer.Stop()
		peer.pendingRekeyTimer = nil
	}

	oldActive := peer.active
	oldPrev := peer.prev
	if peer.prevTimer != nil {
		peer.prevTimer.Stop()
		peer.prevTimer = nil
	}

	peer.active = target
	peer.lastActivity = e.nowTime()
	immediateWipe = oldPrev
	if oldActive != nil {
		peer.prev = oldActive
		delayedPrev = oldActive
		peer.prevTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
			e.expirePrevSession(peer, delayedPrev)
		})
	} else {
		peer.prev = nil
	}

	certUpdated := false
	if target.PeerCert != nil {
		prevCert := peer.cert.Swap(target.PeerCert)
		if view, err := cryptokey.PeerCertViewFromCert(target.PeerCert); err == nil {
			peer.certView.Store(view)
		}
		if prevCert == nil || prevCert.Serial != target.PeerCert.Serial || prevCert.KeyEpoch != target.PeerCert.KeyEpoch {
			certUpdated = true
		}
	}
	peer.mu.Unlock()

	// Commit any tentative +1 PSK ratchet step associated with this provisional rekey.
	target.ConfirmProvisional()

	idx := target.Cipher.LocalRxIndex()
	e.rxMu.Lock()
	if cur, ok := e.rxSessions[idx]; ok && cur.state == target {
		cur.provisional = false
		e.rxSessions[idx] = cur
	}
	e.rxMu.Unlock()

	if certUpdated {
		e.peersMu.RLock()
		e.rebuildRouteTableLocked()
		e.peersMu.RUnlock()
	}

	if immediateWipe != nil {
		e.removeRxSessionAndClear(immediateWipe)
	}

	if staged := peer.staging.FlushAll(); len(staged) > 0 {
		for _, pkt := range staged {
			peer.egress.Enqueue(pkt)
		}
		e.signalShard(peer.shardIdx)
	}

	e.rekeysOK.Add(1)
	return true
}

func (e *Engine) discardPendingRekey(peer *peerEntry, target *handshake.SessionState) {
	if target == nil {
		return
	}
	var removed *handshake.SessionState
	peer.mu.Lock()
	if peer.pendingRekey == target {
		removed = peer.pendingRekey
		peer.pendingRekey = nil
		peer.pendingRekeyBase = nil
		if peer.pendingRekeyTimer != nil {
			peer.pendingRekeyTimer.Stop()
			peer.pendingRekeyTimer = nil
		}
	}
	peer.mu.Unlock()
	if removed != nil {
		e.removeRxSessionAndClear(removed)
	}
}

func (e *Engine) expirePendingRekey(peer *peerEntry, target *handshake.SessionState) {
	e.discardPendingRekey(peer, target)
}

func (e *Engine) installSession(peer *peerEntry, next *handshake.SessionState, ctrlStream net.Conn, isRekey bool, expectedPrev *handshake.SessionState) bool {
	if e.ctx.Err() != nil {
		next.Clear()
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}

	newIdx := next.Cipher.LocalRxIndex()

	// Register new rxIndex first so inbound packets on new session work immediately,
	// and pop any early frames buffered during responder HandshakeCommit verification.
	e.rxMu.Lock()
	e.rxSessions[newIdx] = rxBinding{peer: peer, state: next}
	var earlyFrames [][]byte
	if pbuf, ok := e.pendingRx[newIdx]; ok {
		earlyFrames = pbuf.frames
		delete(e.pendingRx, newIdx)
	}
	e.rxMu.Unlock()

	var immediateWipe *handshake.SessionState
	var supersededPending *handshake.SessionState
	var delayedPrev *handshake.SessionState
	var replacedStream net.Conn

	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil {
		peer.mu.Unlock()
		e.removeRxSessionAndClear(next)
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}
	if isRekey && expectedPrev != nil && peer.active != expectedPrev {
		peer.mu.Unlock()
		e.removeRxSessionAndClear(next)
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}

	oldActive := peer.active
	oldPrev := peer.prev
	if peer.prevTimer != nil {
		peer.prevTimer.Stop()
		peer.prevTimer = nil
	}
	if peer.pendingRekey != nil && peer.pendingRekey != next {
		supersededPending = peer.pendingRekey
	}
	peer.pendingRekey = nil
	peer.pendingRekeyBase = nil
	if peer.pendingRekeyTimer != nil {
		peer.pendingRekeyTimer.Stop()
		peer.pendingRekeyTimer = nil
	}

	peer.active = next
	peer.lastActivity = e.nowTime()
	if ctrlStream != nil {
		if peer.ctrlStream != nil && peer.ctrlStream != ctrlStream {
			replacedStream = peer.ctrlStream
		}
		peer.ctrlStream = ctrlStream
	}

	if isRekey && oldActive != nil {
		// Retain old RxKey for 15-second hitless overlap, wiping any even older prev.
		immediateWipe = oldPrev
		peer.prev = oldActive
		delayedPrev = oldActive
		peer.prevTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
			e.expirePrevSession(peer, delayedPrev)
		})
	} else {
		immediateWipe = oldPrev
		if oldActive != nil {
			peer.prev = oldActive
			delayedPrev = oldActive
			peer.prevTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
				e.expirePrevSession(peer, delayedPrev)
			})
		} else {
			peer.prev = nil
		}
	}
	certUpdated := false
	if next.PeerCert != nil {
		prevCert := peer.cert.Swap(next.PeerCert)
		if view, err := cryptokey.PeerCertViewFromCert(next.PeerCert); err == nil {
			peer.certView.Store(view)
		}
		if prevCert == nil || prevCert.Serial != next.PeerCert.Serial || prevCert.KeyEpoch != next.PeerCert.KeyEpoch {
			certUpdated = true
		}
	}
	peer.mu.Unlock()

	if replacedStream != nil {
		_ = replacedStream.Close()
	}

	if certUpdated {
		e.peersMu.RLock()
		e.rebuildRouteTableLocked()
		e.peersMu.RUnlock()
	}

	if immediateWipe != nil {
		e.removeRxSessionAndClear(immediateWipe)
	}
	if supersededPending != nil {
		e.removeRxSessionAndClear(supersededPending)
	}

	// Flush any pre-handshake staged packets into the peer's CoDel egress queue.
	if staged := peer.staging.FlushAll(); len(staged) > 0 {
		for _, pkt := range staged {
			peer.egress.Enqueue(pkt)
		}
		e.signalShard(peer.shardIdx)
	}

	// Replay any early frames buffered while verifying HandshakeCommit.
	if len(earlyFrames) > 0 {
		ptBuf := make([]byte, 4096)
		outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
		for _, frame := range earlyFrames {
			e.processInboundRaw(peer.destHash, frame, ptBuf, outBuf)
		}
	}
	return true
}

func (e *Engine) expirePrevSession(peer *peerEntry, target *handshake.SessionState) {
	if target == nil {
		return
	}
	peer.mu.Lock()
	if peer.prev == target {
		peer.prev = nil
		peer.prevTimer = nil
	}
	peer.mu.Unlock()

	e.rxMu.Lock()
	if target.Cipher != nil {
		if cur, ok := e.rxSessions[target.Cipher.LocalRxIndex()]; ok && cur.state == target {
			delete(e.rxSessions, target.Cipher.LocalRxIndex())
		}
	}
	e.rxMu.Unlock()
	target.Clear()
}

func (e *Engine) snapshotHandshakeConfig(remoteDest ivnp.Hash) handshake.Config {
	cfg := e.cfg.Handshake
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	cfg.CRL = e.crlPtr.Load()
	var h [cert.DestHashSize]byte
	copy(h[:], remoteDest[:])
	cfg.RemoteDestHash = &h
	return cfg
}

func (e *Engine) allocSessionID() (uint32, error) {
	var b [4]byte
	e.rxMu.RLock()
	defer e.rxMu.RUnlock()
	for range 64 {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(b[:]) & envelope.MaxReceiverIndex
		if id == 0 {
			continue
		}
		if _, used := e.rxSessions[id]; !used {
			if _, pend := e.pendingRx[id]; !pend {
				return id, nil
			}
		}
	}
	return 0, errors.New("engine: failed to allocate unique 30-bit session ID")
}

func (e *Engine) nowTime() time.Time {
	if e.cfg.Handshake.Now != nil {
		return e.cfg.Handshake.Now()
	}
	return time.Now()
}
