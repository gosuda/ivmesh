package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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

type peerEntry struct {
	nodeID        [16]byte
	nodeIDStr     string
	destHash      ivnp.Hash
	destB32       string
	routerHash    ivnp.Hash
	routePriority uint32
	shardIdx      int

	cert     atomic.Pointer[cert.NodeCert]
	certView atomic.Pointer[cryptokey.PeerCertView]

	egress      *CoDelQueue
	staging     *StagingQueue
	dialLimiter *HandshakeRateLimiter
	path        atomic.Pointer[PeerPathSnapshot]

	mu           sync.Mutex
	active       *handshake.SessionState
	prev         *handshake.SessionState
	prevTimer    *time.Timer
	ctrlStream   net.Conn
	handshaking  bool
	rekeying     bool
	revoked      bool
	lastActivity time.Time

	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
}

type rxBinding struct {
	peer  *peerEntry
	state *handshake.SessionState
}

type pendingRxBuffer struct {
	fromHash ivnp.Hash
	frames   [][]byte
}

type outboundShard struct {
	idx    int
	conn   *ivnp.PacketConn
	notify chan struct{}
	mu     sync.Mutex
	peers  []*peerEntry
	rr     int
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

	runCtx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		cfg:          cfg,
		logger:       logger,
		tunMTU:       tunMTU,
		budgetCfg:    l3.PathBudgetConfig{VQUICEnabled: cfg.IVNP.vquicEnabled(), TUNMTU: tunMTU},
		dev:          cfg.Device,
		cryptoRtr:    cryptokey.NewRouter(),
		connTrack:    acl.NewConnTrack(cfg.ConnTrackMaxEntries),
		peersByID:    make(map[[16]byte]*peerEntry),
		peersByDst:   make(map[ivnp.Hash]*peerEntry),
		pinned:       make(map[ivnp.Hash]struct{}, len(cfg.PinnedRelays)),
		revokedIDs:   make(map[[16]byte]struct{}),
		revokedRtr:   make(map[ivnp.Hash]struct{}),
		rxSessions:   make(map[uint32]rxBinding),
		pendingRx:    make(map[uint32]*pendingRxBuffer),
		pendingPings: make(map[uint64]pingWaiter),
		ctx:          runCtx,
		cancel:       cancel,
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
		}
	}

	// Start background workers.
	e.wg.Add(3 + shardCount*2)
	go e.controlAcceptLoop()
	go e.inboundPacketLoop()
	go e.tunReadLoop()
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
	if exists {
		existing.cert.Store(pc.Cert)
		existing.certView.Store(view)
		existing.routePriority = pc.RoutePriority
		if routerHash != (ivnp.Hash{}) {
			existing.routerHash = routerHash
		}
		if destB32 != "" {
			existing.destB32 = destB32
		}
		e.peersByDst[destHash] = existing
	} else {
		shardIdx := int(binary.BigEndian.Uint32(pc.Cert.NodeID[:4])) % len(e.shards)
		p := &peerEntry{
			nodeID:        pc.Cert.NodeID,
			nodeIDStr:     hex.EncodeToString(pc.Cert.NodeID[:]),
			destHash:      destHash,
			destB32:       destB32,
			routerHash:    routerHash,
			routePriority: pc.RoutePriority,
			shardIdx:      shardIdx,
			egress:        NewCoDelQueue(CoDelCapacity(e.cfg.IVNP.Profile)),
			staging:       NewStagingQueue(StagingQueueCapacity),
			dialLimiter:   NewHandshakeRateLimiter(HandshakeRateLimitInterval),
		}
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

	// Refresh IVNP admission allowlist BEFORE importing RouterInfo so new peer is admitted.
	if err := e.router.UpdatePeerAdmission(IVNPNetworkHandle, admissionFn); err != nil {
		return fmt.Errorf("engine: UpdatePeerAdmission: %w", err)
	}

	if pc.Endpoints != nil && len(pc.Endpoints.IVNPRouterInfoWire) > 0 {
		importedHash, err := e.router.ImportRouterInfo(ctx, IVNPNetworkHandle, pc.Endpoints.IVNPRouterInfoWire)
		if err != nil {
			return fmt.Errorf("engine: ImportRouterInfo: %w", err)
		}
		if importedHash != routerHash {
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
		RoutePriority: p.routePriority,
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
	p.active = nil
	p.prev = nil
	if p.prevTimer != nil {
		p.prevTimer.Stop()
		p.prevTimer = nil
	}
	cs := p.ctrlStream
	p.ctrlStream = nil
	p.mu.Unlock()

	if cs != nil {
		_ = cs.Close()
	}

	e.rxMu.Lock()
	if active != nil && active.Cipher != nil {
		delete(e.rxSessions, active.Cipher.LocalRxIndex())
	}
	if prev != nil && prev.Cipher != nil {
		delete(e.rxSessions, prev.Cipher.LocalRxIndex())
	}
	e.rxMu.Unlock()

	if active != nil {
		active.Clear()
	}
	if prev != nil {
		prev.Clear()
	}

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
		p.mu.Unlock()
		if oldStream != nil {
			_ = oldStream.Close()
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
				if peer.ctrlStream != nil {
					_ = peer.ctrlStream.Close()
				}
				peer.ctrlStream = conn
				peer.mu.Unlock()
				e.wg.Add(1)
				go e.serveControlStream(conn, peer)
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

	sealed, _, err := active.Cipher.SealFrame(nil, envelope.FramePingProbe, rawProbe[:])
	if err != nil {
		return 0, err
	}
	sh := e.shards[p.shardIdx]
	_ = sh.conn.SetWriteDeadline(time.Now().Add(OutboundWriteDeadline))
	if _, err := sh.conn.WriteToAddr(sealed, ivnp.Addr{Hash: p.destHash, Port: IVNPDataPort}); err != nil {
		return 0, err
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

		// Wipe all Cat-5 peer sessions.
		e.peersMu.Lock()
		for _, p := range e.peersByID {
			p.mu.Lock()
			if p.ctrlStream != nil {
				_ = p.ctrlStream.Close()
				p.ctrlStream = nil
			}
			if p.prevTimer != nil {
				p.prevTimer.Stop()
				p.prevTimer = nil
			}
			if p.active != nil {
				p.active.Clear()
				p.active = nil
			}
			if p.prev != nil {
				p.prev.Clear()
				p.prev = nil
			}
			p.mu.Unlock()
		}
		e.peersMu.Unlock()

		e.rxMu.Lock()
		clear(e.rxSessions)
		clear(e.pendingRx)
		e.rxMu.Unlock()

		if e.dest != nil {
			errs = append(errs, e.dest.Close())
		}
		if e.router != nil {
			errs = append(errs, e.router.Close())
		}
		e.wg.Wait()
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
		return rt.subnets[i].peer.routePriority < rt.subnets[j].peer.routePriority
	})
	sort.Slice(rt.interops, func(i, j int) bool {
		if rt.interops[i].prefix.Bits() != rt.interops[j].prefix.Bits() {
			return rt.interops[i].prefix.Bits() > rt.interops[j].prefix.Bits()
		}
		return rt.interops[i].peer.routePriority < rt.interops[j].peer.routePriority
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
		NodeID: hex.EncodeToString(lc.LocalNodeID[:]),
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

	// Copy packet into an owned buffer for queued transmission.
	owned := make([]byte, len(pkt))
	copy(owned, pkt)

	peer.mu.Lock()
	hasActive := peer.active != nil && !peer.revoked
	revoked := peer.revoked
	peer.mu.Unlock()
	if revoked {
		return
	}

	if hasActive {
		if peer.egress.Enqueue(owned) {
			e.signalShard(peer.shardIdx)
		}
		return
	}

	// No active Cat-5 session yet: stage in 16-packet pre-handshake queue and
	// trigger rate-limited (1/s) handshake initiation.
	peer.staging.Push(owned)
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

func (e *Engine) outboundWriteLoop(sh *outboundShard) {
	defer e.wg.Done()
	var sealBuf []byte

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-sh.notify:
		}

		// Drain round-robin across all peers assigned to this shard until empty.
		for {
			if e.ctx.Err() != nil {
				return
			}
			sh.mu.Lock()
			nPeers := len(sh.peers)
			if nPeers == 0 {
				sh.mu.Unlock()
				break
			}
			var chosen *peerEntry
			var pkt []byte
			for range nPeers {
				idx := sh.rr % nPeers
				sh.rr = (idx + 1) % nPeers
				candidate := sh.peers[idx]
				if data, ok := candidate.egress.Dequeue(); ok {
					chosen = candidate
					pkt = data
					break
				}
			}
			sh.mu.Unlock()

			if chosen == nil {
				break
			}

			chosen.mu.Lock()
			active := chosen.active
			revoked := chosen.revoked
			chosen.mu.Unlock()
			if revoked || active == nil || active.Cipher == nil {
				continue
			}

			now := e.nowTime()
			if active.Cipher.NeedsSoftRekey(now) {
				e.maybeStartRekey(chosen)
			}

			var err error
			sealBuf, _, err = active.Cipher.SealFrameAt(sealBuf[:0], envelope.FrameData, pkt, now)
			if err != nil {
				if errors.Is(err, envelope.ErrSessionExpired) {
					e.maybeStartHandshake(chosen)
				}
				continue
			}

			// Refresh atomic path snapshot from PeerRouteInfo when available.
			if info, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, chosen.destHash); ok {
				if snap := chosen.path.Load(); snap == nil ||
					snap.Route.RouteGeneration != info.RouteGeneration ||
					snap.Route.RecommendedPayload != info.RecommendedPayload ||
					snap.Route.UnreliableDatagrams != info.UnreliableDatagrams {
					e.onPeerPathChanged(info)
				}
			}

			// Uncontended 50ms write deadline on this shard's dedicated :0 PacketConn.
			_ = sh.conn.SetWriteDeadline(time.Now().Add(OutboundWriteDeadline))
			if _, err := sh.conn.WriteToAddr(sealBuf, ivnp.Addr{Hash: chosen.destHash, Port: IVNPDataPort}); err == nil {
				chosen.txPackets.Add(1)
				chosen.txBytes.Add(uint64(len(pkt)))
			} else {
				e.logger.Debug("outbound datagram write failed", "peer", chosen.nodeIDStr, "err", err)
			}
		}
	}
}

// --- Single :1 inbound PacketConn pipeline ---

func (e *Engine) inboundPacketLoop() {
	defer e.wg.Done()
	// Sized generously above MaxTUNMTU + 28 B Cat-5 envelope.
	rxBuf := make([]byte, 4096)
	ptBuf := make([]byte, 4096)
	outBuf := make([]byte, device.Headroom+4096+device.Tailroom)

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
		e.processInboundRaw(from.Hash, rxBuf[:n], ptBuf, outBuf)
	}
}

func (e *Engine) processInboundRaw(fromHash ivnp.Hash, raw, ptBuf, outBuf []byte) {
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
		e.authDrops.Add(1)
		return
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
		e.handleInboundData(peer, pt, outBuf)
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
		sealed, _, err := active.Cipher.SealFrame(nil, envelope.FramePingProbe, rawReply[:])
		if err != nil {
			return
		}
		sh := e.shards[peer.shardIdx]
		_ = sh.conn.SetWriteDeadline(time.Now().Add(OutboundWriteDeadline))
		_, _ = sh.conn.WriteToAddr(sealed, ivnp.Addr{Hash: peer.destHash, Port: IVNPDataPort})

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

func (e *Engine) handleInboundData(peer *peerEntry, pt []byte, outBuf []byte) {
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
	_, _ = e.dev.WriteBatch([][]byte{frame}, device.Headroom)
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
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			e.handleAcceptedControlConn(c)
		}(conn)
	}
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

	e.serveControlStream(conn, peer)
}

func (e *Engine) serveControlStream(conn net.Conn, peer *peerEntry) {
	defer conn.Close()

	for {
		if e.ctx.Err() != nil {
			return
		}
		msgType, wrapped, err := peekFrameType(conn)
		if err != nil {
			return
		}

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
			if err := e.handleInboundCRLSyncReq(wrapped, conn); err != nil {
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

	e.installSession(peer, state, rawConn, false)
	e.handshakesOK.Add(1)
	return nil
}

func (e *Engine) handleInboundRekey(r net.Conn, peer *peerEntry) error {
	peer.mu.Lock()
	if peer.revoked || peer.active == nil {
		peer.mu.Unlock()
		return ErrNoSession
	}
	prev := peer.active
	peer.mu.Unlock()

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

	hsCfg := e.snapshotHandshakeConfig(peer.destHash)
	nextState, err := handshake.RespondRekey(r, hsCfg, prev, newSessionID, nil)
	if err != nil {
		return err
	}
	e.installSession(peer, nextState, nil, true)
	e.rekeysOK.Add(1)
	return nil
}

func (e *Engine) handleInboundCRLSyncReq(r net.Conn, w io.Writer) error {
	msgType, payload, err := handshake.ReadFrame(r)
	if err != nil || msgType != handshake.MsgCRLSyncReq {
		return errors.New("engine: malformed CRLSyncReq")
	}
	var req handshake.CRLSyncReq
	if err := json.Unmarshal(payload, &req); err != nil {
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
	if !peer.dialLimiter.Allow() {
		return
	}
	peer.mu.Lock()
	if peer.revoked || peer.handshaking || peer.active != nil {
		peer.mu.Unlock()
		return
	}
	peer.handshaking = true
	peer.mu.Unlock()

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

	e.installSession(peer, state, conn, false)
	e.handshakesOK.Add(1)

	// Refresh path snapshot immediately after handshake stream completes.
	if info, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, peer.destHash); ok {
		e.onPeerPathChanged(info)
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
	peer.mu.Unlock()
	return e.performOutboundRekeyLockedFlag(ctx, peer, updatedLocalCert)
}

func (e *Engine) performOutboundRekeyLockedFlag(ctx context.Context, peer *peerEntry, updatedLocalCert *cert.NodeCert) error {
	defer func() {
		peer.mu.Lock()
		peer.rekeying = false
		peer.mu.Unlock()
	}()

	peer.mu.Lock()
	prev := peer.active
	peer.mu.Unlock()
	if prev == nil {
		return ErrNoSession
	}

	// Open a clean port-1 control stream for the rekey exchange so concurrent
	// readers on an older stream never race on the same TCP/IVNP stream.
	conn, err := e.dest.DialContext(ctx, IVNPNetworkHandle, fmt.Sprintf("%s:%d", peer.destB32, IVNPControlPort))
	if err != nil {
		return err
	}
	defer conn.Close()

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
	e.installSession(peer, nextState, nil, true)
	e.rekeysOK.Add(1)
	return nil
}

func (e *Engine) installSession(peer *peerEntry, next *handshake.SessionState, ctrlStream net.Conn, isRekey bool) {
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
	var delayedPrev *handshake.SessionState

	peer.mu.Lock()
	if peer.revoked {
		peer.mu.Unlock()
		e.rxMu.Lock()
		delete(e.rxSessions, newIdx)
		e.rxMu.Unlock()
		next.Clear()
		return
	}
	oldActive := peer.active
	oldPrev := peer.prev
	if peer.prevTimer != nil {
		peer.prevTimer.Stop()
		peer.prevTimer = nil
	}

	peer.active = next
	peer.lastActivity = e.nowTime()
	if ctrlStream != nil {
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

	if certUpdated {
		e.peersMu.RLock()
		e.rebuildRouteTableLocked()
		e.peersMu.RUnlock()
	}

	if immediateWipe != nil {
		e.rxMu.Lock()
		if immediateWipe.Cipher != nil {
			delete(e.rxSessions, immediateWipe.Cipher.LocalRxIndex())
		}
		e.rxMu.Unlock()
		immediateWipe.Clear()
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
