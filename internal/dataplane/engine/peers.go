package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

type verifiedPeerConfig struct {
	view       *cryptokey.PeerCertView
	destHash   ivnp.Hash
	routerHash ivnp.Hash
	destB32    string
}

type peerUpsertSnapshot struct {
	exists            bool
	peer              *peerEntry
	prevCert          *cert.NodeCert
	prevCertView      *cryptokey.PeerCertView
	prevRoutePriority uint32
	prevRouterHash    ivnp.Hash
	prevDestB32       string
	prevDestHash      ivnp.Hash
}

// UpsertPeer verifies and registers (or updates) a mesh peer, optionally
// verifying and importing its SignedNodeEndpoints into IVNP NetDB.
func (e *Engine) UpsertPeer(ctx context.Context, pc PeerConfig) error {
	verified, err := e.verifyPeerConfig(pc)
	if err != nil {
		return err
	}

	e.peersMu.Lock()
	if _, rev := e.revokedIDs[pc.Cert.NodeID]; rev {
		e.peersMu.Unlock()
		return ErrPeerRevoked
	}
	if existing, exists := e.peersByID[pc.Cert.NodeID]; exists {
		prevCert := existing.cert.Load()
		if prevCert != nil && !sameNodeCert(prevCert, pc.Cert) {
			tb := e.trustBundlePtr.Load()
			crl := e.crlPtr.Load()
			nowUnix := e.nowTime().Unix()
			if err := cert.VerifyNodeCertRenewal(prevCert, pc.Cert, tb, crl, nowUnix); err != nil {
				e.peersMu.Unlock()
				return fmt.Errorf("engine: verify peer cert renewal: %w", err)
			}
		}
	}
	snap := e.applyPeerUpsertLocked(pc, verified)
	admissionFn := e.buildPeerAdmissionFuncLocked()
	e.rebuildRouteTableLocked()
	e.peersMu.Unlock()

	// Refresh IVNP admission allowlist BEFORE importing RouterInfo so new peer is admitted.
	if err := e.router.UpdatePeerAdmission(IVNPNetworkHandle, admissionFn); err != nil {
		e.rollbackPeerUpsert(snap, pc.Cert.NodeID, verified.destHash)
		return fmt.Errorf("engine: UpdatePeerAdmission: %w", err)
	}

	if pc.Endpoints != nil && len(pc.Endpoints.IVNPRouterInfoWire) > 0 {
		importedHash, err := e.router.ImportRouterInfo(ctx, IVNPNetworkHandle, pc.Endpoints.IVNPRouterInfoWire)
		if err != nil {
			e.rollbackPeerUpsert(snap, pc.Cert.NodeID, verified.destHash)
			return fmt.Errorf("engine: ImportRouterInfo: %w", err)
		}
		if importedHash != verified.routerHash {
			e.rollbackPeerUpsert(snap, pc.Cert.NodeID, verified.destHash)
			return fmt.Errorf("engine: imported router hash mismatch")
		}
	}

	return nil
}

func sameNodeCert(a, b *cert.NodeCert) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return sameNodeCertMeta(a, b) && sameNodeCertPayload(a, b)
}

func sameNodeCertMeta(a, b *cert.NodeCert) bool {
	return a.Serial == b.Serial &&
		a.KeyEpoch == b.KeyEpoch &&
		a.MeshID == b.MeshID &&
		a.NodeID == b.NodeID &&
		a.NotBefore == b.NotBefore &&
		a.NotAfter == b.NotAfter &&
		a.IdentitySuiteID == b.IdentitySuiteID
}

func sameNodeCertPayload(a, b *cert.NodeCert) bool {
	return a.IVNPDestHash == b.IVNPDestHash &&
		a.MeshIPv4 == b.MeshIPv4 &&
		a.MeshIPv6 == b.MeshIPv6 &&
		bytes.Equal(a.IdentityPubKey, b.IdentityPubKey) &&
		slices.Equal(a.Tags, b.Tags) &&
		bytes.Equal(a.RawProtoBody(), b.RawProtoBody())
}

func (e *Engine) verifyPeerConfig(pc PeerConfig) (verifiedPeerConfig, error) {
	if pc.Cert == nil {
		return verifiedPeerConfig{}, errors.New("engine: nil peer cert")
	}
	nowUnix := e.nowTime().Unix()
	crl := e.crlPtr.Load()
	tb := e.trustBundlePtr.Load()
	if err := cert.VerifyNodeCert(pc.Cert, tb, crl, nowUnix); err != nil {
		return verifiedPeerConfig{}, fmt.Errorf("engine: verify peer cert: %w", err)
	}
	view, err := cryptokey.PeerCertViewFromCert(pc.Cert)
	if err != nil {
		return verifiedPeerConfig{}, err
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
			return verifiedPeerConfig{}, fmt.Errorf("engine: verify peer endpoints: %w", err)
		}
		// Enforce parseB32(IVNPDestB32) == SignedNodeCert.IVNPDestHash.
		parsedAddr, err := ivnp.ParseAddr(pc.Endpoints.IVNPDestB32 + ":1")
		if err != nil || parsedAddr.Hash != destHash {
			return verifiedPeerConfig{}, errors.New("engine: peer endpoints IVNPDestB32 does not match SignedNodeCert.IVNPDestHash")
		}
		routerHash = ivnp.Hash(pc.Endpoints.IVNPRouterHash)
		destB32 = pc.Endpoints.IVNPDestB32
	}
	return verifiedPeerConfig{
		view:       view,
		destHash:   destHash,
		routerHash: routerHash,
		destB32:    destB32,
	}, nil
}

func (e *Engine) applyPeerUpsertLocked(pc PeerConfig, v verifiedPeerConfig) peerUpsertSnapshot {
	if existing, exists := e.peersByID[pc.Cert.NodeID]; exists {
		snap := peerUpsertSnapshot{
			exists:            true,
			peer:              existing,
			prevCert:          existing.cert.Load(),
			prevCertView:      existing.certView.Load(),
			prevRoutePriority: existing.routePriority.Load(),
			prevRouterHash:    existing.routerHash,
			prevDestB32:       existing.destB32,
			prevDestHash:      existing.destHash,
		}
		existing.cert.Store(pc.Cert)
		existing.certView.Store(v.view)
		existing.routePriority.Store(pc.RoutePriority)
		if v.routerHash != (ivnp.Hash{}) {
			existing.routerHash = v.routerHash
		}
		if v.destB32 != "" {
			existing.destB32 = v.destB32
		}
		e.peersByDst[v.destHash] = existing
		return snap
	}

	shardIdx := int(binary.BigEndian.Uint32(pc.Cert.NodeID[:4])) % len(e.shards)
	p := &peerEntry{
		nodeID:      pc.Cert.NodeID,
		nodeIDStr:   hex.EncodeToString(pc.Cert.NodeID[:]),
		destHash:    v.destHash,
		destB32:     v.destB32,
		routerHash:  v.routerHash,
		shardIdx:    shardIdx,
		egress:      NewCoDelQueue(CoDelCapacity(e.cfg.IVNP.Profile)),
		staging:     NewStagingQueue(StagingQueueCapacity),
		dialLimiter: NewHandshakeRateLimiter(HandshakeRateLimitInterval),
	}
	p.routePriority.Store(pc.RoutePriority)
	p.cert.Store(pc.Cert)
	p.certView.Store(v.view)
	defaultBudget := l3.EffectiveL3Budget(l3.UnshapedRecommended, false, e.budgetCfg)
	p.path.Store(&PeerPathSnapshot{
		EffectiveBudget: defaultBudget,
		UpdatedAt:       e.nowTime(),
	})
	e.peersByID[pc.Cert.NodeID] = p
	e.peersByDst[v.destHash] = p

	sh := e.shards[shardIdx]
	sh.mu.Lock()
	sh.peers = append(sh.peers, p)
	sh.mu.Unlock()
	return peerUpsertSnapshot{peer: p}
}

func (e *Engine) rollbackPeerUpsert(snap peerUpsertSnapshot, nodeID [16]byte, destHash ivnp.Hash) {
	e.peersMu.Lock()
	if snap.exists {
		e.restorePeerSnapshotLocked(snap, nodeID, destHash)
	} else {
		if e.peersByID[nodeID] == snap.peer {
			delete(e.peersByID, nodeID)
		}
		if e.peersByDst[destHash] == snap.peer {
			delete(e.peersByDst, destHash)
		}
	}
	rollbackAdm := e.buildPeerAdmissionFuncLocked()
	e.rebuildRouteTableLocked()
	e.peersMu.Unlock()

	if !snap.exists {
		e.removePeerFromShard(snap.peer)
	}
	_ = e.router.UpdatePeerAdmission(IVNPNetworkHandle, rollbackAdm)
}

func (e *Engine) restorePeerSnapshotLocked(snap peerUpsertSnapshot, nodeID [16]byte, destHash ivnp.Hash) {
	if e.peersByID[nodeID] != snap.peer {
		return
	}
	snap.peer.cert.Store(snap.prevCert)
	snap.peer.certView.Store(snap.prevCertView.CloneWithNewCertGen())
	snap.peer.routePriority.Store(snap.prevRoutePriority)
	snap.peer.routerHash = snap.prevRouterHash
	snap.peer.destB32 = snap.prevDestB32
	if destHash != snap.prevDestHash {
		if e.peersByDst[destHash] == snap.peer {
			delete(e.peersByDst, destHash)
		}
		e.peersByDst[snap.prevDestHash] = snap.peer
	}
}

func (e *Engine) removePeerFromShard(p *peerEntry) {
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
	if err := cert.VerifyCRL(newCRL, e.trustBundlePtr.Load(), e.nowTime().Unix()); err != nil {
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
	p.revokedFlag.Store(true)
	active := clearPeerActiveLocked(p)
	prev := p.prev
	p.prev = nil
	pending := p.pendingRekey
	clearPendingRekeyLocked(p)
	stopPeerTimersLocked(p)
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
	closeControlStreams(cs, streams)

	e.removeRxSessionAndClear(active)
	e.removeRxSessionAndClear(prev)
	e.removeRxSessionAndClear(pending)

	p.egress.Drain()
	p.staging.FlushAll()
	e.removePeerFromShard(p)
}

func closeControlStreams(primary net.Conn, extras []net.Conn) {
	if primary != nil {
		_ = primary.Close()
	}
	for _, s := range extras {
		if s != nil && s != primary {
			_ = s.Close()
		}
	}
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
		closeControlStreams(oldStream, oldStreams)
		if hadSession {
			p.dialLimiter.Reset()
			peer := p
			e.goWorker(func() { e.reopenPeerControlStream(peer) })
		}
	}
	return nil
}

func (e *Engine) reopenPeerControlStream(peer *peerEntry) {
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
	if !e.goWorker(func() { e.serveControlStream(conn, peer) }) {
		_ = conn.Close()
	}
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
	p, active, err := e.lookupActivePeerSession(nodeID)
	if err != nil {
		return 0, err
	}

	probeID, sealed, err := e.sealPingProbe(p, active)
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

	if err := e.sendShardPing(ctx, p, sealed); err != nil {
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

func (e *Engine) lookupActivePeerSession(nodeID [16]byte) (*peerEntry, *handshake.SessionState, error) {
	e.peersMu.RLock()
	p := e.peersByID[nodeID]
	e.peersMu.RUnlock()
	if p == nil {
		return nil, nil, ErrPeerUnknown
	}
	p.mu.Lock()
	active := p.active
	revoked := p.revoked
	p.mu.Unlock()
	if revoked {
		return nil, nil, ErrPeerRevoked
	}
	if active == nil || active.Cipher == nil {
		return nil, nil, ErrNoSession
	}
	return p, active, nil
}

func (e *Engine) sealPingProbe(p *peerEntry, active *handshake.SessionState) (uint64, []byte, error) {
	var idBuf [8]byte
	_, _ = rand.Read(idBuf[:])
	probeID := binary.LittleEndian.Uint64(idBuf[:])
	probe := envelope.PingProbe{
		Kind:       envelope.PingKindRequest,
		ProbeID:    probeID,
		TxMonoNano: uint64(time.Now().UnixNano()),
	}
	rawProbe, err := probe.Marshal()
	if err != nil {
		return 0, nil, err
	}
	sealed, _, err := active.Cipher.SealFrameAt(nil, envelope.FramePingProbe, rawProbe[:], e.nowTime())
	if err != nil {
		if errors.Is(err, envelope.ErrSessionExpired) {
			e.retireExpiredActiveSession(p, active)
			e.maybeStartHandshake(p)
		}
		return 0, nil, err
	}
	return probeID, sealed, nil
}

func (e *Engine) sendShardPing(ctx context.Context, p *peerEntry, sealed []byte) error {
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
		return ctx.Err()
	case <-e.ctx.Done():
		return ErrEngineClosed
	default:
		return errors.New("engine: outbound shard ping queue full")
	}

	select {
	case err := <-writeErrCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-e.ctx.Done():
		return ErrEngineClosed
	}
}

// Route table and path tracking.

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
		e.flushStagedToEgress(p)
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

// rebuildRouteTableLocked requires exclusive e.peersMu.Lock().
func (e *Engine) rebuildRouteTableLocked() {
	e.routesEpoch++
	rt := &routeTable{
		epoch: e.routesEpoch,
		byIP:  make(map[netip.Addr]*peerEntry, len(e.peersByID)*2),
	}
	lcSnap := e.localCtxPtr.Load()
	var activeExit [16]byte
	if lcSnap != nil {
		activeExit = lcSnap.ctx.ActiveExitNodeID
	}
	for _, p := range e.peersByID {
		appendPeerRoutes(rt, p, activeExit)
	}
	sortRouteTable(rt)
	e.routesPtr.Store(rt)
}

func appendPeerRoutes(rt *routeTable, p *peerEntry, activeExit [16]byte) {
	cv := p.certView.Load()
	if cv == nil {
		return
	}
	if cv.MeshIPv4.IsValid() {
		rt.byIP[cv.MeshIPv4.Unmap()] = p
	}
	if cv.MeshIPv6.IsValid() {
		rt.byIP[cv.MeshIPv6.Unmap()] = p
	}
	appendPeerSubnetAndInteropRoutes(rt, p, cv)
	if activeExit != ([16]byte{}) && p.nodeID == activeExit {
		if cv.IsExitNodeV4 {
			rt.exitV4 = p
		}
		if cv.IsExitNodeV6 {
			rt.exitV6 = p
		}
	}
}

func appendPeerSubnetAndInteropRoutes(rt *routeTable, p *peerEntry, cv *cryptokey.PeerCertView) {
	for _, sub := range cv.ApprovedSubnetRoutes {
		if !sub.Prefix.IsValid() || sub.Prefix.Bits() <= 0 {
			continue
		}
		masked := sub.Prefix.Masked()
		pfxStr := sub.PrefixStr
		if pfxStr == "" {
			pfxStr = masked.String()
		}
		rt.subnets = append(rt.subnets, subnetRouteEntry{
			prefix:    masked,
			prefixStr: pfxStr,
			peer:      p,
			noSNAT:    sub.NoSNAT,
		})
	}
	for _, z := range cv.ApprovedInteropZones {
		if !z.Prefix.IsValid() || z.Prefix.Bits() <= 0 {
			continue
		}
		zSel := z.ZoneSelector
		if zSel == "" {
			zSel = "zone:" + z.Name
		}
		rt.interops = append(rt.interops, interopRouteEntry{
			name:         z.Name,
			zoneSelector: zSel,
			prefix:       z.Prefix.Masked(),
			peer:         p,
		})
	}
}

func sortRouteTable(rt *routeTable) {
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
}

func peerCertGen(p *peerEntry) uint64 {
	if cv := p.certView.Load(); cv != nil {
		return cv.CertGen
	}
	return 0
}

func (e *Engine) lookupDestination(dstIP netip.Addr) (peer *peerEntry, dstPrincipal acl.Principal, ctOwner acl.OwnerBinding, certOrRouteGen uint64) {
	rt := e.routesPtr.Load()
	if rt == nil {
		return nil, acl.Principal{}, acl.OwnerBinding{}, 0
	}
	u := dstIP.Unmap()
	if p, ok := rt.byIP[u]; ok {
		var tags []string
		var gen uint64
		if cv := p.certView.Load(); cv != nil {
			tags = cv.Tags
			gen = cv.CertGen
		}
		return p, acl.Principal{NodeID: p.nodeIDStr, IP: u, Tags: tags}, acl.OwnerBinding{PeerNodeID: p.nodeID}, gen
	}
	return lookupNonMeshDestination(rt, u)
}

func lookupNonMeshDestination(rt *routeTable, u netip.Addr) (*peerEntry, acl.Principal, acl.OwnerBinding, uint64) {
	for _, z := range rt.interops {
		if z.prefix.Contains(u) {
			return z.peer, acl.Principal{IP: u, Zone: z.zoneSelector}, acl.OwnerBinding{PeerNodeID: z.peer.nodeID}, peerCertGen(z.peer)
		}
	}
	for _, sub := range rt.subnets {
		if !sub.prefix.Contains(u) {
			continue
		}
		if sub.noSNAT {
			return sub.peer, acl.Principal{IP: u, SubnetSelector: sub.prefixStr}, acl.OwnerBinding{RouteSelector: sub.prefixStr}, rt.epoch
		}
		return sub.peer, acl.Principal{IP: u, SubnetSelector: sub.prefixStr}, acl.OwnerBinding{PeerNodeID: sub.peer.nodeID}, peerCertGen(sub.peer)
	}
	if u.Is4() && rt.exitV4 != nil {
		return rt.exitV4, acl.Principal{IP: u}, acl.OwnerBinding{PeerNodeID: rt.exitV4.nodeID}, peerCertGen(rt.exitV4)
	}
	if u.Is6() && rt.exitV6 != nil {
		return rt.exitV6, acl.Principal{IP: u}, acl.OwnerBinding{PeerNodeID: rt.exitV6.nodeID}, peerCertGen(rt.exitV6)
	}
	return nil, acl.Principal{}, acl.OwnerBinding{}, 0
}
