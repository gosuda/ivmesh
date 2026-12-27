package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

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
	cfg       EngineConfig
	logger    *slog.Logger
	tunMTU    int
	budgetCfg l3.PathBudgetConfig
	dev       device.PacketDevice
	router    *ivnp.Router
	dest      *ivnp.Destination
	ctrlLn    net.Listener
	inboundPC *ivnp.PacketConn
	shards    []*outboundShard
	cryptoRtr *cryptokey.Router
	connTrack *acl.ConnTrack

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
	localCtx.LocalNodeIDHex = hex.EncodeToString(localCtx.LocalNodeID[:])
	return localCtx
}

func newBaseEngine(ctx context.Context, cfg EngineConfig, logger *slog.Logger, tunMTU int, localCtx cryptokey.LocalContext) *Engine {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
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
	return e
}

func (e *Engine) startIVNPAndSockets(ctx context.Context, ivnpOpts IVNPOptions) error {
	routerCfg, err := BuildIVNPRouterConfig(ivnpOpts)
	if err != nil {
		return err
	}
	router, err := ivnp.NewRouter(ctx, routerCfg)
	if err != nil {
		return fmt.Errorf("engine: ivnp.NewRouter: %w", err)
	}
	e.router = router

	destCfg := BuildIVNPDestinationConfig(ivnpOpts, e.onPeerPathChanged)
	dest, err := router.NewDestination(ctx, destCfg)
	if err != nil {
		_ = router.Close()
		return fmt.Errorf("engine: ivnp.NewDestination: %w", err)
	}
	e.dest = dest

	// Single :1 inbound Protocol 241 PacketConn.
	inboundPC, err := dest.ListenPacketContext(ctx, IVNPDatagramNetwork, fmt.Sprintf(":%d", IVNPDataPort))
	if err != nil {
		_ = router.Close()
		return fmt.Errorf("engine: listen inbound packet :1: %w", err)
	}
	e.inboundPC = inboundPC

	// Port-1 reliable stream listener for Cat-5 handshakes, soft rekeys, and CRL sync.
	ctrlLn, err := dest.ListenContext(ctx, IVNPNetworkHandle, fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil {
		_ = router.Close()
		return fmt.Errorf("engine: listen control stream :1: %w", err)
	}
	e.ctrlLn = ctrlLn

	if err := e.initOutboundShards(ctx); err != nil {
		_ = router.Close()
		return err
	}
	return nil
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

// Close tears down all engine goroutines, wipes all Cat-5 session keys, closes
// IVNP sockets/destination/router, and closes the PacketDevice.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		errs := e.closeSocketsAndDevice()
		e.abortPeerStreamsAndRekeys()
		if e.dest != nil {
			errs = append(errs, e.dest.Close())
		}
		if e.router != nil {
			errs = append(errs, e.router.Close())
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
	stopPeerTimersLocked(p)
	clearPeerSessionsLocked(p)
	p.mu.Unlock()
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

func clearPeerSessionsLocked(p *peerEntry) {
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
}

func (e *Engine) wipeAllRxSessions() {
	e.rxMu.Lock()
	for _, b := range e.rxSessions {
		if b.state != nil {
			b.state.Clear()
		}
	}
	clear(e.rxSessions)
	clear(e.pendingRx)
	e.rxMu.Unlock()
}

func (e *Engine) nowTime() time.Time {
	if e.cfg.Handshake.Now != nil {
		return e.cfg.Handshake.Now()
	}
	return time.Now()
}
