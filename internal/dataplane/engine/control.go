package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
)

// Port-1 Cat-5 handshake, glare resolution, soft rekey, and CRL sync.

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
		c := conn
		if !e.goWorker(func() {
			defer e.ctrlActive.Add(-1)
			e.handleAcceptedControlConn(c)
		}) {
			e.ctrlActive.Add(-1)
			_ = c.Close()
			return
		}
	}
}

func (e *Engine) addPeerControlStreamLocked(peer *peerEntry, conn net.Conn) []net.Conn {
	maxPerPeer := e.maxPeerCtrlStreams
	if maxPerPeer <= 0 {
		maxPerPeer = MaxControlStreamsPerPeer
	}
	if slices.Contains(peer.ctrlStreams, conn) {
		return nil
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

	for e.ctx.Err() == nil {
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
		if !e.dispatchControlMessage(msgType, wrapped, conn, peer) {
			return
		}
	}
}

func (e *Engine) dispatchControlMessage(msgType uint8, wrapped, conn net.Conn, peer *peerEntry) bool {
	switch msgType {
	case handshake.MsgHandshakeInit:
		if err := e.handleInboundHandshake(wrapped, conn, peer); err != nil {
			e.handshakesFail.Add(1)
			return false
		}
		return true
	case handshake.MsgRekeyInit:
		return e.handleInboundRekey(wrapped, peer) == nil
	case handshake.MsgCRLSyncReq:
		_ = conn.SetDeadline(time.Now().Add(handshake.StreamTimeout))
		err := e.handleInboundCRLSyncReq(wrapped, conn)
		_ = conn.SetDeadline(time.Time{})
		return err == nil
	default:
		return false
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
	if peer.handshaking && handshake.ShouldKeepDial(e.localCertPtr.Load().NodeID, peer.nodeID) {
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
		e.deletePendingRxLocked(localSessionID)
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
		if handshake.ShouldKeepDial(e.localCertPtr.Load().NodeID, peer.nodeID) {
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
		e.deletePendingRxLocked(newSessionID)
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
		expired = clearPeerActiveLocked(peer)
	}
	peer.handshaking = true
	peer.mu.Unlock()

	if expired != nil {
		e.removeRxSessionAndClear(expired)
	}

	if !e.goWorker(func() {
		ctx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
		defer cancel()
		_ = e.performOutboundHandshakeLockedFlag(ctx, peer)
	}) {
		peer.mu.Lock()
		peer.handshaking = false
		peer.mu.Unlock()
	}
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
	if !e.goWorker(func() { e.serveControlStream(conn, peer) }) {
		_ = conn.Close()
		return ErrEngineClosed
	}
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

	if !e.goWorker(func() {
		ctx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
		defer cancel()
		_ = e.performOutboundRekeyLockedFlag(ctx, peer, nil)
	}) {
		peer.mu.Lock()
		peer.rekeying = false
		peer.mu.Unlock()
	}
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

func clearPendingRekeyLocked(peer *peerEntry) {
	peer.pendingRekey = nil
	peer.pendingRekeyBase = nil
	peer.pendingRekeyPtr.Store(nil)
	if peer.pendingRekeyTimer != nil {
		peer.pendingRekeyTimer.Stop()
		peer.pendingRekeyTimer = nil
	}
}

func (e *Engine) rotateActiveToPrevLocked(peer *peerEntry, oldActive *handshake.SessionState) {
	if oldActive == nil {
		peer.prev = nil
		return
	}
	peer.prev = oldActive
	delayedPrev := oldActive
	peer.prevTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
		e.expirePrevSession(peer, delayedPrev)
	})
}

func updatePeerCertLocked(peer *peerEntry, peerCert *cert.NodeCert) bool {
	if peerCert == nil {
		return false
	}
	prevCert := peer.cert.Swap(peerCert)
	if view, err := cryptokey.PeerCertViewFromCert(peerCert); err == nil {
		peer.certView.Store(view)
	}
	return prevCert == nil || prevCert.Serial != peerCert.Serial || prevCert.KeyEpoch != peerCert.KeyEpoch
}

func (e *Engine) detachPendingRxFrames(idx uint32) [][]byte {
	e.rxMu.Lock()
	defer e.rxMu.Unlock()
	pbuf, ok := e.pendingRx[idx]
	if !ok || len(pbuf.frames) == 0 {
		return nil
	}
	frames := pbuf.frames
	pbuf.frames = nil
	return frames
}

func (e *Engine) popAndDeletePendingRxLocked(idx uint32) [][]byte {
	pbuf, ok := e.pendingRx[idx]
	if !ok {
		return nil
	}
	frames := pbuf.frames
	pbuf.frames = nil
	delete(e.pendingRx, idx)
	return frames
}

func (e *Engine) replayEarlyFramesWithBinding(binding rxBinding, earlyFrames [][]byte) {
	if len(earlyFrames) == 0 {
		return
	}
	ptBuf := make([]byte, 4096)
	outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
	var writeBatch [1][]byte
	defer func() {
		clearRawFrames(earlyFrames)
		clear(ptBuf)
		clear(outBuf)
	}()
	for _, frame := range earlyFrames {
		e.processInboundWithBinding(binding, frame, ptBuf, outBuf, &writeBatch)
	}
}

func (e *Engine) installProvisionalRekey(peer *peerEntry, base *handshake.SessionState, provisional *handshake.SessionState) {
	if provisional == nil || provisional.Cipher == nil {
		return
	}
	newIdx := provisional.Cipher.LocalRxIndex()
	if e.ctx.Err() != nil {
		e.rxMu.Lock()
		e.deletePendingRxLocked(newIdx)
		e.rxMu.Unlock()
		provisional.Clear()
		return
	}

	var oldPending *handshake.SessionState
	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil || peer.active != base {
		peer.mu.Unlock()
		e.rxMu.Lock()
		e.deletePendingRxLocked(newIdx)
		e.rxMu.Unlock()
		provisional.Clear()
		return
	}
	if peer.pendingRekey != nil && peer.pendingRekey != provisional {
		oldPending = peer.pendingRekey
	}
	clearPendingRekeyLocked(peer)
	setPeerPendingRekeyLocked(peer, provisional, base)
	peer.pendingRekeyTimer = time.AfterFunc(envelope.RekeyOverlapTime, func() {
		e.expirePendingRekey(peer, provisional)
	})
	peer.mu.Unlock()

	if oldPending != nil {
		e.removeRxSessionAndClear(oldPending)
	}

	binding := rxBinding{peer: peer, state: provisional, provisional: true}

	// Step 2: detach earlyFrames while keeping pendingRx[newIdx] alive for stragglers,
	// and replay them directly with binding (preserving order before publishing rxSessions).
	earlyFrames := e.detachPendingRxFrames(newIdx)
	e.replayEarlyFramesWithBinding(binding, earlyFrames)

	// Step 3: re-acquire rxMu without nested peer.mu, pop stragglers, delete
	// pendingRx[newIdx], and re-verify linearizable atomic peer state.
	e.rxMu.Lock()
	stragglers := e.popAndDeletePendingRxLocked(newIdx)
	curActive := peer.activePtr.Load()
	curPending := peer.pendingRekeyPtr.Load()
	if peer.revokedFlag.Load() || e.ctx.Err() != nil || (curActive != provisional && curPending != provisional) {
		e.rxMu.Unlock()
		clearRawFrames(stragglers)
		return
	}
	if curActive == provisional {
		// Promoted to active during Step 2 replay: publish non-provisional binding.
		binding.provisional = false
	}
	e.rxSessions[newIdx] = binding
	e.publishRxSessionsLocked()
	e.rxMu.Unlock()

	e.replayEarlyFramesWithBinding(binding, stragglers)
}

func (e *Engine) promoteProvisionalRekey(peer *peerEntry, target *handshake.SessionState) bool {
	if target == nil || target.Cipher == nil {
		return false
	}
	immediateWipe, certUpdated, ok := e.commitProvisionalPeerState(peer, target)
	if !ok {
		return false
	}

	// Commit any tentative +1 PSK ratchet step associated with this provisional rekey.
	target.ConfirmProvisional()

	idx := target.Cipher.LocalRxIndex()
	e.rxMu.Lock()
	if cur, ok := e.rxSessions[idx]; ok && cur.state == target {
		cur.provisional = false
		e.rxSessions[idx] = cur
		e.publishRxSessionsLocked()
	}
	e.rxMu.Unlock()

	if certUpdated {
		e.peersMu.Lock()
		e.rebuildRouteTableLocked()
		e.peersMu.Unlock()
	}
	if immediateWipe != nil {
		e.removeRxSessionAndClear(immediateWipe)
	}
	e.flushStagedToEgress(peer)
	e.rekeysOK.Add(1)
	return true
}

func (e *Engine) commitProvisionalPeerState(peer *peerEntry, target *handshake.SessionState) (*handshake.SessionState, bool, bool) {
	peer.mu.Lock()
	if peer.revoked || e.ctx.Err() != nil || peer.pendingRekey != target {
		peer.mu.Unlock()
		return nil, false, false
	}
	if peer.pendingRekeyBase != nil && peer.active != peer.pendingRekeyBase {
		clearPendingRekeyLocked(peer)
		peer.mu.Unlock()
		e.removeRxSessionAndClear(target)
		return nil, false, false
	}

	clearPendingRekeyLocked(peer)
	oldActive := peer.active
	oldPrev := peer.prev
	if peer.prevTimer != nil {
		peer.prevTimer.Stop()
		peer.prevTimer = nil
	}
	setPeerActiveLocked(peer, target)
	setPeerLastActivity(peer, e.nowTime())
	e.rotateActiveToPrevLocked(peer, oldActive)
	certUpdated := updatePeerCertLocked(peer, target.PeerCert)
	peer.mu.Unlock()
	return oldPrev, certUpdated, true
}

func (e *Engine) discardPendingRekey(peer *peerEntry, target *handshake.SessionState) {
	if target == nil {
		return
	}
	var removed *handshake.SessionState
	peer.mu.Lock()
	if peer.pendingRekey == target {
		removed = peer.pendingRekey
		clearPendingRekeyLocked(peer)
	}
	peer.mu.Unlock()
	if removed != nil {
		e.removeRxSessionAndClear(removed)
	}
}

func (e *Engine) expirePendingRekey(peer *peerEntry, target *handshake.SessionState) {
	e.discardPendingRekey(peer, target)
}

type installSessionResult struct {
	installed         bool
	certUpdated       bool
	immediateWipe     *handshake.SessionState
	supersededPending *handshake.SessionState
	replacedStream    net.Conn
}

func (e *Engine) installSession(peer *peerEntry, next *handshake.SessionState, ctrlStream net.Conn, isRekey bool, expectedPrev *handshake.SessionState) bool {
	if next == nil || next.Cipher == nil {
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}
	newIdx := next.Cipher.LocalRxIndex()
	if e.ctx.Err() != nil {
		e.rxMu.Lock()
		e.deletePendingRxLocked(newIdx)
		e.rxMu.Unlock()
		next.Clear()
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}

	// Step 1: swapPeerSessionState FIRST while keeping pendingRx[newIdx] alive
	// so live datagrams arriving during the swap are buffered instead of dropped.
	res := e.swapPeerSessionState(peer, next, ctrlStream, isRekey, expectedPrev)
	if !res.installed {
		e.rxMu.Lock()
		e.deletePendingRxLocked(newIdx)
		e.rxMu.Unlock()
		next.Clear()
		if ctrlStream != nil {
			_ = ctrlStream.Close()
		}
		return false
	}
	if res.replacedStream != nil {
		_ = res.replacedStream.Close()
	}
	if res.certUpdated {
		e.peersMu.Lock()
		e.rebuildRouteTableLocked()
		e.peersMu.Unlock()
	}
	if res.immediateWipe != nil {
		e.removeRxSessionAndClear(res.immediateWipe)
	}
	if res.supersededPending != nil {
		e.removeRxSessionAndClear(res.supersededPending)
	}

	binding := rxBinding{peer: peer, state: next}

	// Step 2: detach earlyFrames (keeping pendingRx[newIdx] alive with frames=nil)
	// and replay them directly with binding before exposing rxSessions[newIdx].
	earlyFrames := e.detachPendingRxFrames(newIdx)
	e.replayEarlyFramesWithBinding(binding, earlyFrames)

	// Step 3: re-acquire rxMu without nested peer.mu, pop stragglers, delete
	// pendingRx[newIdx], and re-verify linearizable atomic peer state.
	e.rxMu.Lock()
	stragglers := e.popAndDeletePendingRxLocked(newIdx)
	if peer.revokedFlag.Load() || e.ctx.Err() != nil || peer.activePtr.Load() != next {
		e.rxMu.Unlock()
		clearRawFrames(stragglers)
		detachAndCloseCtrlStream(peer, ctrlStream)
		return false
	}
	e.rxSessions[newIdx] = binding
	e.publishRxSessionsLocked()
	e.rxMu.Unlock()

	e.replayEarlyFramesWithBinding(binding, stragglers)

	// Flush any pre-handshake staged packets into the peer's CoDel egress queue.
	e.flushStagedToEgress(peer)
	return true
}

func detachAndCloseCtrlStream(peer *peerEntry, ctrlStream net.Conn) {
	if ctrlStream == nil {
		return
	}
	peer.mu.Lock()
	if peer.ctrlStream == ctrlStream {
		peer.ctrlStream = nil
	}
	peer.mu.Unlock()
	_ = ctrlStream.Close()
}

func (e *Engine) swapPeerSessionState(peer *peerEntry, next *handshake.SessionState, ctrlStream net.Conn, isRekey bool, expectedPrev *handshake.SessionState) installSessionResult {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.revoked || e.ctx.Err() != nil {
		return installSessionResult{}
	}
	if isRekey && expectedPrev != nil && peer.active != expectedPrev {
		return installSessionResult{}
	}

	var res installSessionResult
	res.installed = true
	oldActive := peer.active
	res.immediateWipe = peer.prev
	if peer.prevTimer != nil {
		peer.prevTimer.Stop()
		peer.prevTimer = nil
	}
	if peer.pendingRekey != nil && peer.pendingRekey != next {
		res.supersededPending = peer.pendingRekey
	}
	clearPendingRekeyLocked(peer)

	setPeerActiveLocked(peer, next)
	setPeerLastActivity(peer, e.nowTime())
	if ctrlStream != nil {
		if peer.ctrlStream != nil && peer.ctrlStream != ctrlStream {
			res.replacedStream = peer.ctrlStream
		}
		peer.ctrlStream = ctrlStream
	}
	// Retain old RxKey for 15-second hitless overlap, wiping any even older prev.
	e.rotateActiveToPrevLocked(peer, oldActive)
	res.certUpdated = updatePeerCertLocked(peer, next.PeerCert)
	return res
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
	e.removeRxSessionAndClear(target)
}

func (e *Engine) snapshotHandshakeConfig(remoteDest ivnp.Hash) handshake.Config {
	cfg := e.cfg.Handshake
	if lc := e.localCertPtr.Load(); lc != nil {
		cfg.LocalCert = lc
	}
	if tb := e.trustBundlePtr.Load(); tb != nil {
		cfg.TrustBundle = tb
	}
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
