package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"
	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/cert"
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

	// Optional externally owned IVNP Router and Destination (e.g., started during
	// Phase B control-plane enrollment). When provided, Engine attaches its
	// sockets, PeerAdmission allowlist, and PathChangeSwap callback without
	// owning or closing Router/Destination in Engine.Close().
	Router         *ivnp.Router
	Destination    *ivnp.Destination
	PathChangeSwap *atomic.Pointer[func(ivnp.PeerRouteInfo)]
}

// PeerStats exposes per-peer data-plane counters and path state.
type PeerStats struct {
	NodeID        [16]byte
	DestHash      ivnp.Hash
	HasSession    bool
	RekeyEpoch    uint64
	Path          PeerPathSnapshot
	TxPackets     uint64
	RxPackets     uint64
	TxBytes       uint64
	RxBytes       uint64
	QueueLen      int
	OverflowDrops uint64
	CoDelDrops    uint64
	StagingDrops  uint64
	Revoked       bool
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

	// outboundBatchSizeDesktop and outboundBatchSizeMobile cap packets dequeued
	// per peer per shard turn.
	outboundBatchSizeDesktop = 16
	outboundBatchSizeMobile  = 8

	// inboundBatchSizeDesktop and inboundBatchSizeMobile cap packets read per
	// ReadBatchAddr call on the inbound :1 PacketConn.
	inboundBatchSizeDesktop = 64
	inboundBatchSizeMobile  = 16
)

func outboundBatchSizeFor(profile ResourceProfile) int {
	if profile == ProfileMobile {
		return outboundBatchSizeMobile
	}
	return outboundBatchSizeDesktop
}

func inboundBatchSizeFor(profile ResourceProfile) int {
	if profile == ProfileMobile {
		return inboundBatchSizeMobile
	}
	return inboundBatchSizeDesktop
}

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

	activePtr       atomic.Pointer[handshake.SessionState]
	pendingRekeyPtr atomic.Pointer[handshake.SessionState]
	revokedFlag     atomic.Bool

	_                cpu.CacheLinePad
	txPackets        atomic.Uint64
	txBytes          atomic.Uint64
	_                cpu.CacheLinePad
	rxPackets        atomic.Uint64
	rxBytes          atomic.Uint64
	lastActivityNano atomic.Int64
	_                cpu.CacheLinePad
}

func setPeerActiveLocked(p *peerEntry, next *handshake.SessionState) {
	p.active = next
	p.activePtr.Store(next)
}

func clearPeerActiveLocked(p *peerEntry) *handshake.SessionState {
	old := p.active
	p.active = nil
	p.activePtr.Store(nil)
	return old
}

func setPeerPendingRekeyLocked(p *peerEntry, provisional, base *handshake.SessionState) {
	p.pendingRekey = provisional
	p.pendingRekeyBase = base
	p.pendingRekeyPtr.Store(provisional)
}

func setPeerLastActivity(p *peerEntry, now time.Time) {
	if now.IsZero() {
		p.lastActivityNano.Store(0)
		return
	}
	p.lastActivityNano.Store(now.UnixNano())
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
	prefix    netip.Prefix
	prefixStr string
	peer      *peerEntry
	noSNAT    bool
}

type interopRouteEntry struct {
	name         string
	zoneSelector string
	prefix       netip.Prefix
	peer         *peerEntry
}

type routeTable struct {
	epoch    uint64
	byIP     map[netip.Addr]*peerEntry
	subnets  []subnetRouteEntry
	interops []interopRouteEntry
	exitV4   *peerEntry
	exitV6   *peerEntry
}

type policySnapshot struct {
	policy *acl.CompiledPolicy
	epoch  uint64
}

type localCtxSnapshot struct {
	ctx cryptokey.LocalContext
	gen uint64
}

type pingWaiter struct {
	peerID [16]byte
	ch     chan time.Duration
}

// Engine is the complete single-mesh ivmesh data-plane engine.
type Engine struct {
	cfg            EngineConfig
	logger         *slog.Logger
	tunMTU         int
	budgetCfg      l3.PathBudgetConfig
	dev            device.PacketDevice
	router         *ivnp.Router
	dest           *ivnp.Destination
	ownsIVNP       bool
	pathChangeSwap *atomic.Pointer[func(ivnp.PeerRouteInfo)]
	ctrlLn         net.Listener
	inboundPC      *ivnp.PacketConn
	shards         []*outboundShard
	cryptoRtr      *cryptokey.Router
	connTrack      *acl.ConnTrack

	localCertPtr   atomic.Pointer[cert.NodeCert]
	trustBundlePtr atomic.Pointer[cert.ReplicaTrustBundle]
	closeMu        sync.RWMutex
	closing        bool

	policyMu    sync.Mutex
	policyEpoch uint64
	policyPtr   atomic.Pointer[policySnapshot]
	localCtxGen uint64
	localCtxPtr atomic.Pointer[localCtxSnapshot]
	routesEpoch uint64
	routesPtr   atomic.Pointer[routeTable]
	crlPtr      atomic.Pointer[cert.CRL]

	peersMu    sync.RWMutex
	peersByID  map[[16]byte]*peerEntry
	peersByDst map[ivnp.Hash]*peerEntry
	pinned     map[ivnp.Hash]struct{}
	revokedIDs map[[16]byte]struct{}
	revokedRtr map[ivnp.Hash]struct{}

	rxMu           sync.RWMutex
	rxSessions     map[uint32]rxBinding
	rxSessionsSnap atomic.Pointer[map[uint32]rxBinding]
	pendingRx      map[uint32]*pendingRxBuffer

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
	if err := validateEngineConfig(cfg); err != nil {
		return nil, err
	}
	logger, tunMTU := resolveEngineDefaults(&cfg)
	localCtx := buildEngineLocalContext(cfg)
	e := newBaseEngine(ctx, cfg, logger, tunMTU, localCtx)

	ivnpOpts := cfg.IVNP
	if ivnpOpts.PeerAdmission == nil {
		ivnpOpts.PeerAdmission = e.buildPeerAdmissionFuncLocked()
	}
	if err := e.startIVNPAndSockets(ctx, ivnpOpts); err != nil {
		e.cancel()
		return nil, err
	}
	e.startBackgroundWorkers()
	return e, nil
}

func validateEngineConfig(cfg EngineConfig) error {
	if cfg.Device == nil {
		return errors.New("engine: nil PacketDevice")
	}
	if (cfg.Router == nil) != (cfg.Destination == nil) {
		return errors.New("engine: Router and Destination must both be provided or both be nil")
	}
	if cfg.Handshake.LocalCert == nil || len(cfg.Handshake.LocalPrivKey) == 0 {
		return errors.New("engine: LocalCert and LocalPrivKey are required")
	}
	if cfg.Handshake.TrustBundle == nil {
		return errors.New("engine: TrustBundle is required")
	}
	return nil
}

func resolveEngineDefaults(cfg *EngineConfig) (*slog.Logger, int) {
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
	return logger, tunMTU
}

func buildEngineLocalContext(cfg EngineConfig) cryptokey.LocalContext {
	localCtx := cfg.LocalContext
	localCert := cfg.Handshake.LocalCert
	if localCtx.LocalNodeID == ([16]byte{}) {
		localCtx.LocalNodeID = localCert.NodeID
	}
	if !localCtx.LocalMeshIPv4.IsValid() && localCert.MeshIPv4 != "" {
		if ip, err := netip.ParseAddr(localCert.MeshIPv4); err == nil {
			localCtx.LocalMeshIPv4 = ip.Unmap()
		}
	}
	if !localCtx.LocalMeshIPv6.IsValid() && localCert.MeshIPv6 != "" {
		if ip, err := netip.ParseAddr(localCert.MeshIPv6); err == nil {
			localCtx.LocalMeshIPv6 = ip.Unmap()
		}
	}
	if len(localCtx.LocalTags) == 0 && len(localCert.Tags) > 0 {
		localCtx.LocalTags = append([]string(nil), localCert.Tags...)
	}
	return cryptokey.PrepareLocalContext(localCtx)
}

func newBaseEngine(ctx context.Context, cfg EngineConfig, logger *slog.Logger, tunMTU int, localCtx cryptokey.LocalContext) *Engine {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e := &Engine{
		cfg:                  cfg,
		logger:               logger,
		tunMTU:               tunMTU,
		budgetCfg:            l3.PathBudgetConfig{VQUICEnabled: cfg.IVNP.vquicEnabled(), TUNMTU: tunMTU},
		dev:                  cfg.Device,
		ownsIVNP:             cfg.Router == nil && cfg.Destination == nil,
		pathChangeSwap:       cfg.PathChangeSwap,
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
	e.policyEpoch = 1
	pol := cfg.Policy
	if pol == nil {
		pol = acl.DefaultDenyPolicy()
	}
	e.policyPtr.Store(&policySnapshot{policy: pol, epoch: e.policyEpoch})
	e.localCtxGen = 1
	e.localCtxPtr.Store(&localCtxSnapshot{ctx: localCtx, gen: e.localCtxGen})
	e.routesEpoch = 1
	e.routesPtr.Store(&routeTable{epoch: e.routesEpoch, byIP: make(map[netip.Addr]*peerEntry)})
	emptyRx := make(map[uint32]rxBinding)
	e.rxSessionsSnap.Store(&emptyRx)
	e.localCertPtr.Store(cfg.Handshake.LocalCert)
	e.trustBundlePtr.Store(cfg.Handshake.TrustBundle)
	if cfg.Handshake.CRL != nil {
		e.crlPtr.Store(cfg.Handshake.CRL)
	}
	return e
}

func (e *Engine) startIVNPAndSockets(ctx context.Context, ivnpOpts IVNPOptions) error {
	if err := e.initIVNPHandles(ctx, ivnpOpts); err != nil {
		return err
	}

	// Single :1 inbound Protocol 241 PacketConn.
	inboundPC, err := e.dest.ListenPacketContext(ctx, IVNPDatagramNetwork, fmt.Sprintf(":%d", IVNPDataPort))
	if err != nil {
		e.cleanupStartFailure()
		return fmt.Errorf("engine: listen inbound packet :1: %w", err)
	}
	e.inboundPC = inboundPC

	// Port-1 reliable stream listener for Cat-5 handshakes, soft rekeys, and CRL sync.
	ctrlLn, err := e.dest.ListenContext(ctx, IVNPNetworkHandle, fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil {
		e.cleanupStartFailure()
		return fmt.Errorf("engine: listen control stream :1: %w", err)
	}
	e.ctrlLn = ctrlLn

	if err := e.initOutboundShards(ctx); err != nil {
		e.cleanupStartFailure()
		return err
	}
	return nil
}

func (e *Engine) initIVNPHandles(ctx context.Context, ivnpOpts IVNPOptions) error {
	if e.ownsIVNP {
		routerCfg, err := BuildIVNPRouterConfig(ivnpOpts)
		if err != nil {
			return err
		}
		router, err := ivnp.NewRouter(ctx, routerCfg)
		if err != nil {
			return fmt.Errorf("engine: ivnp.NewRouter: %w", err)
		}
		destCfg := BuildIVNPDestinationConfig(ivnpOpts, e.onPeerPathChanged)
		dest, err := router.NewDestination(ctx, destCfg)
		if err != nil {
			_ = router.Close()
			return fmt.Errorf("engine: ivnp.NewDestination: %w", err)
		}
		e.router = router
		e.dest = dest
		return nil
	}

	e.router = e.cfg.Router
	e.dest = e.cfg.Destination
	if e.pathChangeSwap != nil {
		cb := e.onPeerPathChanged
		e.pathChangeSwap.Store(&cb)
	}
	e.peersMu.RLock()
	admFn := e.buildPeerAdmissionFuncLocked()
	e.peersMu.RUnlock()
	if err := e.router.UpdatePeerAdmission(IVNPNetworkHandle, admFn); err != nil {
		if e.pathChangeSwap != nil {
			e.pathChangeSwap.Store(nil)
		}
		return fmt.Errorf("engine: UpdatePeerAdmission on injected router: %w", err)
	}
	return nil
}

func (e *Engine) cleanupStartFailure() {
	if e.ctrlLn != nil {
		_ = e.ctrlLn.Close()
		e.ctrlLn = nil
	}
	if e.inboundPC != nil {
		_ = e.inboundPC.Close()
		e.inboundPC = nil
	}
	for _, sh := range e.shards {
		if sh != nil && sh.conn != nil {
			_ = sh.conn.Close()
		}
	}
	e.shards = nil
	if e.ownsIVNP && e.router != nil {
		_ = e.router.Close()
		e.router = nil
		e.dest = nil
	} else if e.pathChangeSwap != nil {
		e.pathChangeSwap.Store(nil)
	}
}

func (e *Engine) initOutboundShards(ctx context.Context) error {
	shardCount := OutboundShardCount(e.cfg.IVNP.Profile)
	e.shards = make([]*outboundShard, shardCount)
	for i := range shardCount {
		pc, err := e.dest.ListenPacketContext(ctx, IVNPDatagramNetwork, ":0")
		if err != nil {
			return fmt.Errorf("engine: listen outbound shard %d: %w", i, err)
		}
		e.shards[i] = &outboundShard{
			idx:    i,
			conn:   pc,
			notify: make(chan struct{}, 1),
			ctrlQ:  make(chan shardDatagram, shardCtrlQueueCap),
		}
	}
	return nil
}

func (e *Engine) startBackgroundWorkers() {
	e.wg.Go(e.controlAcceptLoop)
	e.wg.Go(e.inboundPacketLoop)
	e.wg.Go(e.tunReadLoop)
	e.wg.Go(e.idleReaperLoop)
	e.wg.Go(e.outboundWatchdogLoop)
	for _, sh := range e.shards {
		e.wg.Go(func() { e.outboundDiscardReadLoop(sh) })
		e.wg.Go(func() { e.outboundWriteLoop(sh) })
	}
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
	e.policyMu.Lock()
	e.policyEpoch++
	e.policyPtr.Store(&policySnapshot{policy: p, epoch: e.policyEpoch})
	e.policyMu.Unlock()
}

// UpdateLocalContext atomically replaces the local cryptokey routing context
// (e.g., when changing ActiveExitNodeID or locally approved routes) and rebuilds
// the lock-free route table.
func (e *Engine) UpdateLocalContext(lc cryptokey.LocalContext) {
	prepared := cryptokey.PrepareLocalContext(lc)
	e.peersMu.Lock()
	e.localCtxGen++
	e.localCtxPtr.Store(&localCtxSnapshot{ctx: prepared, gen: e.localCtxGen})
	e.rebuildRouteTableLocked()
	e.peersMu.Unlock()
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
	return peerStatsFromEntry(p), true
}

func peerStatsFromEntry(p *peerEntry) PeerStats {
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
	}
}

func (e *Engine) goWorker(fn func()) bool {
	e.closeMu.RLock()
	defer e.closeMu.RUnlock()
	if e.closing {
		return false
	}
	e.wg.Go(fn)
	return true
}

// Close tears down all engine goroutines, wipes all Cat-5 session keys, closes
// IVNP sockets (and destination/router when owned), and closes the PacketDevice.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.closeMu.Lock()
		e.closing = true
		e.closeMu.Unlock()

		e.cancel()
		if e.pathChangeSwap != nil {
			e.pathChangeSwap.Store(nil)
		}
		errs := e.closeSocketsAndDevice()
		e.abortPeerStreamsAndRekeys()
		if e.ownsIVNP {
			if e.dest != nil {
				errs = append(errs, e.dest.Close())
			}
			if e.router != nil {
				errs = append(errs, e.router.Close())
			}
		}
		// Wait for all engine goroutines to exit BEFORE the final key-wipe pass
		// so no in-flight handshake or rekey can install keys after wiping.
		e.wg.Wait()
		e.wipeAllPeerSessions()
		e.wipeAllRxSessions()
		e.closeErr = errors.Join(errs...)
	})
	return e.closeErr
}

func (e *Engine) closeSocketsAndDevice() []error {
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
	return errs
}

func (e *Engine) abortPeerStreamsAndRekeys() {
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
}

func (e *Engine) wipeAllPeerSessions() {
	e.peersMu.Lock()
	for _, p := range e.peersByID {
		wipePeerEntry(p)
	}
	e.peersMu.Unlock()
}

func wipePeerEntry(p *peerEntry) {
	p.mu.Lock()
	var toClose []net.Conn
	if p.ctrlStream != nil {
		toClose = append(toClose, p.ctrlStream)
		p.ctrlStream = nil
	}
	toClose = append(toClose, p.ctrlStreams...)
	p.ctrlStreams = nil
	stopPeerTimersLocked(p)
	toClear := detachPeerSessionsLocked(p)
	p.mu.Unlock()
	for _, c := range toClose {
		if c != nil {
			_ = c.Close()
		}
	}
	for _, s := range toClear {
		if s != nil {
			s.Clear()
		}
	}
	p.egress.Drain()
	p.staging.FlushAll()
}

func stopPeerTimersLocked(p *peerEntry) {
	if p.prevTimer != nil {
		p.prevTimer.Stop()
		p.prevTimer = nil
	}
	if p.pendingRekeyTimer != nil {
		p.pendingRekeyTimer.Stop()
		p.pendingRekeyTimer = nil
	}
}

func detachPeerSessionsLocked(p *peerEntry) [3]*handshake.SessionState {
	var out [3]*handshake.SessionState
	out[0] = clearPeerActiveLocked(p)
	out[1] = p.prev
	p.prev = nil
	out[2] = p.pendingRekey
	clearPendingRekeyLocked(p)
	return out
}

func (e *Engine) publishRxSessionsLocked() {
	snap := make(map[uint32]rxBinding, len(e.rxSessions))
	maps.Copy(snap, e.rxSessions)
	e.rxSessionsSnap.Store(&snap)
}

func (e *Engine) deletePendingRxLocked(idx uint32) {
	if pbuf, ok := e.pendingRx[idx]; ok {
		clearRawFrames(pbuf.frames)
		delete(e.pendingRx, idx)
	}
}

func clearRawFrames(frames [][]byte) {
	for i := range frames {
		clear(frames[i])
		frames[i] = nil
	}
}

func (e *Engine) wipeAllRxSessions() {
	e.rxMu.Lock()
	toClear := make([]*handshake.SessionState, 0, len(e.rxSessions))
	for _, b := range e.rxSessions {
		if b.state != nil {
			toClear = append(toClear, b.state)
		}
	}
	clear(e.rxSessions)
	for idx := range e.pendingRx {
		e.deletePendingRxLocked(idx)
	}
	e.publishRxSessionsLocked()
	e.rxMu.Unlock()
	for _, s := range toClear {
		s.Clear()
	}
}

func (e *Engine) nowTime() time.Time {
	if e.cfg.Handshake.Now != nil {
		return e.cfg.Handshake.Now()
	}
	return time.Now()
}
