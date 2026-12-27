package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// Outbound TUN reader pipeline.

func (e *Engine) tunReadLoop() {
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
	dec := acl.CheckOutboundPreFilter(e.policyPtr.Load(), e.connTrack, acl.PacketCheck{
		Owner: ctOwner,
		Src:   srcPrincipal,
		Dst:   dstPrincipal,
		Pkt:   pkt,
		Info:  info,
	})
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

	if e.maybeSynthesizeICMPv4FragNeeded(pkt, info, budget, lc.LocalMeshIPv4, icmpScratch) {
		return
	}

	hasActive, revoked := e.checkPeerActiveSession(peer, e.nowTime())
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

func (e *Engine) maybeSynthesizeICMPv4FragNeeded(pkt []byte, info l3.PacketInfo, budget int, localV4 netip.Addr, icmpScratch []byte) bool {
	// Mid-flow shrink (e.g. 1252 -> 1046): synthesize local ICMPv4 Fragmentation Needed
	// back into PacketDevice for oversized DF IPv4 packets.
	if info.IPVersion != 4 || !info.DF || len(pkt) <= budget {
		return false
	}
	icmpPkt, synthErr := l3.SynthesizeICMPv4FragNeeded(icmpScratch, pkt, info, localV4, uint16(budget))
	if synthErr == nil {
		e.icmpFragSynth.Add(1)
		frame := make([]byte, device.Headroom+len(icmpPkt))
		copy(frame[device.Headroom:], icmpPkt)
		_, _ = e.dev.WriteBatch([][]byte{frame}, device.Headroom)
	}
	return true
}

func (e *Engine) checkPeerActiveSession(peer *peerEntry, now time.Time) (hasActive, revoked bool) {
	var expiredActive *handshake.SessionState
	peer.mu.Lock()
	revoked = peer.revoked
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
	return hasActive, revoked
}

func (e *Engine) signalShard(idx int) {
	sh := e.shards[idx]
	select {
	case sh.notify <- struct{}{}:
	default:
	}
}

func (e *Engine) flushStagedToEgress(peer *peerEntry) {
	staged := peer.staging.FlushAll()
	if len(staged) == 0 {
		return
	}
	for _, pkt := range staged {
		peer.egress.Enqueue(pkt)
	}
	e.signalShard(peer.shardIdx)
}

// Sharded :0 outbound PacketConn workers.

// outboundDiscardReadLoop drains any unsolicited packets arriving on an
// ephemeral :0 outbound socket so pooled slabs and packetBudget are freed
// immediately. Continues on ErrMessageTruncated and exits only on net.ErrClosed.
func (e *Engine) outboundDiscardReadLoop(sh *outboundShard) {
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
	for {
		if !e.parkWatchdogUntilActive() {
			return
		}
		if !e.runWatchdogActiveWindow() {
			return
		}
	}
}

func (e *Engine) anyShardWriteActive() bool {
	for _, sh := range e.shards {
		if sh.writeState.Load() != 0 {
			return true
		}
	}
	return false
}

func (e *Engine) parkWatchdogUntilActive() bool {
	e.watchdogParked.Store(true)
	if !e.anyShardWriteActive() {
		select {
		case <-e.ctx.Done():
			e.watchdogParked.Store(false)
			return false
		case <-e.watchdogWake:
		}
	}
	e.watchdogParked.Store(false)
	return true
}

func (e *Engine) runWatchdogActiveWindow() bool {
	const tickInterval = 25 * time.Millisecond
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	idleScans := 0
	for idleScans < 2 {
		select {
		case <-e.ctx.Done():
			return false
		case <-ticker.C:
			if e.scanShardWriteDeadlines(int64(time.Since(e.bootTime))) {
				idleScans = 0
			} else {
				idleScans++
			}
		}
	}
	return true
}

func (e *Engine) scanShardWriteDeadlines(nowMono int64) bool {
	anyActive := false
	for _, sh := range e.shards {
		tag := sh.writeState.Load()
		if tag == 0 {
			continue
		}
		anyActive = true
		if tag&1 != 0 || nowMono-sh.writeStartMono.Load() < int64(OutboundWriteDeadline) {
			continue
		}
		sh.deadlineMu.Lock()
		if sh.writeState.CompareAndSwap(tag, tag|1) {
			_ = sh.conn.SetWriteDeadline(time.Now().Add(-time.Second))
		}
		sh.deadlineMu.Unlock()
	}
	return anyActive
}

func (e *Engine) drainShardCtrlQueue(sh *outboundShard) {
	for {
		select {
		case dg := <-sh.ctrlQ:
			if !e.processShardCtrlDatagram(sh, dg) {
				return
			}
		default:
			return
		}
	}
}

func (e *Engine) processShardCtrlDatagram(sh *outboundShard, dg shardDatagram) bool {
	if e.ctx.Err() != nil {
		if dg.errCh != nil {
			dg.errCh <- ErrEngineClosed
		}
		return false
	}
	if dg.peer != nil {
		if _, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, dg.dst.Hash); !ok {
			e.maybePreparePeerRoute(dg.peer)
			if dg.errCh != nil {
				dg.errCh <- errors.New("engine: peer route not ready")
			}
			return true
		}
	}
	_, err := e.writeShardDatagram(sh, dg.raw, dg.dst)
	if dg.errCh != nil {
		dg.errCh <- err
	}
	return true
}

func (e *Engine) outboundWriteLoop(sh *outboundShard) {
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
		if !e.drainShardTurn(sh, &batchStorage, &batchSlices, &sealBuf) {
			return
		}
	}
}

func (e *Engine) drainShardTurn(sh *outboundShard, batchStorage *[outboundBatchSize][codelSlabSize]byte, batchSlices *[outboundBatchSize][]byte, sealBuf *[]byte) bool {
	// Drain control/probe datagrams and round-robin across all peers assigned to this shard.
	for {
		if e.ctx.Err() != nil {
			e.drainShardCtrlQueue(sh)
			return false
		}
		e.drainShardCtrlQueue(sh)

		chosen, batchN := dequeueNextShardBatch(sh, batchSlices[:])
		if chosen == nil {
			e.drainShardCtrlQueue(sh)
			return true
		}
		e.sendPeerBatch(sh, chosen, batchSlices[:batchN], sealBuf)
		resetOversizedBatchSlices(batchStorage, batchSlices, batchN)
	}
}

func dequeueNextShardBatch(sh *outboundShard, batchSlices [][]byte) (*peerEntry, int) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	nPeers := len(sh.peers)
	for range nPeers {
		idx := sh.rr % nPeers
		sh.rr = (idx + 1) % nPeers
		candidate := sh.peers[idx]
		if n := candidate.egress.DequeueBatchInto(batchSlices); n > 0 {
			return candidate, n
		}
	}
	return nil, 0
}

func resetOversizedBatchSlices(batchStorage *[outboundBatchSize][codelSlabSize]byte, batchSlices *[outboundBatchSize][]byte, batchN int) {
	// Reset any slot whose capacity diverged (oversized >2048 packet)
	// so no heap slice is pinned across future iterations.
	for i := range batchN {
		if cap(batchSlices[i]) != codelSlabSize {
			batchSlices[i] = batchStorage[i][:]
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
	if !e.ensurePeerRouteForBatch(chosen, batch) {
		return
	}

	now := e.nowTime()
	if active.Cipher.NeedsSoftRekey(now) {
		e.maybeStartRekey(chosen)
	}

	tx := peerBatchSender{
		sh:      sh,
		chosen:  chosen,
		active:  active,
		dst:     ivnp.Addr{Hash: chosen.destHash, Port: IVNPDataPort},
		now:     now,
		sealBuf: sealBuf,
	}
	for i := range batch {
		if !e.sealAndSendBatchPacket(&tx, batch[i:]) {
			return
		}
	}
}

type peerBatchSender struct {
	sh      *outboundShard
	chosen  *peerEntry
	active  *handshake.SessionState
	dst     ivnp.Addr
	now     time.Time
	sealBuf *[]byte
}

func (e *Engine) ensurePeerRouteForBatch(chosen *peerEntry, batch [][]byte) bool {
	// Verify cached IVNP route BEFORE writing on this shard's PacketConn so
	// unreachable/unprepared peers never block healthy peers inside WriteToAddr.
	info, routeOK := e.dest.PeerRouteInfo(IVNPNetworkHandle, chosen.destHash)
	if !routeOK {
		restagePackets(chosen, batch)
		e.maybePreparePeerRoute(chosen)
		return false
	}
	if snap := chosen.path.Load(); snap == nil ||
		snap.Route.RouteGeneration != info.RouteGeneration ||
		snap.Route.RecommendedPayload != info.RecommendedPayload ||
		snap.Route.UnreliableDatagrams != info.UnreliableDatagrams {
		e.onPeerPathChanged(info)
	}
	return true
}

func restagePackets(peer *peerEntry, pkts [][]byte) {
	for _, pkt := range pkts {
		peer.staging.Push(bytes.Clone(pkt))
	}
}

func (e *Engine) sealAndSendBatchPacket(tx *peerBatchSender, remaining [][]byte) bool {
	pkt := remaining[0]
	var err error
	*tx.sealBuf, _, err = tx.active.Cipher.SealFrameAt((*tx.sealBuf)[:0], envelope.FrameData, pkt, tx.now)
	if err != nil {
		if errors.Is(err, envelope.ErrSessionExpired) {
			e.retireExpiredActiveSession(tx.chosen, tx.active)
			restagePackets(tx.chosen, remaining)
			e.maybeStartHandshake(tx.chosen)
			return false
		}
		return !errors.Is(err, envelope.ErrSessionClosed)
	}

	if _, err := e.writeShardDatagram(tx.sh, *tx.sealBuf, tx.dst); err == nil {
		tx.chosen.txPackets.Add(1)
		tx.chosen.txBytes.Add(uint64(len(pkt)))
		return true
	} else {
		e.logger.Debug("outbound datagram write failed", "peer", tx.chosen.nodeIDStr, "err", err)
		if _, ok := e.dest.PeerRouteInfo(IVNPNetworkHandle, tx.chosen.destHash); !ok {
			restagePackets(tx.chosen, remaining[1:])
			e.maybePreparePeerRoute(tx.chosen)
		}
		return false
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

	e.wg.Go(func() { e.preparePeerRouteWorker(peer) })
}

func (e *Engine) preparePeerRouteWorker(peer *peerEntry) {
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
		e.flushStagedToEgress(peer)
	}

	e.wg.Go(func() { e.serveControlStream(conn, peer) })
}

func (e *Engine) idleReaperLoop() {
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
		for _, s := range collectIdleSessionsToWipe(p, now) {
			e.removeRxSessionAndClear(s)
		}
	}
}

func collectIdleSessionsToWipe(p *peerEntry, now time.Time) []*handshake.SessionState {
	p.mu.Lock()
	defer p.mu.Unlock()

	activityIdle := !p.lastActivity.IsZero() && now.Sub(p.lastActivity) >= envelope.IdleWipeTime
	if p.active != nil {
		cipherExpired := p.active.Cipher != nil && (p.active.Cipher.IsIdleExpired(now) || p.active.Cipher.IsHardExpired(now))
		if !activityIdle && !cipherExpired {
			return nil
		}
		return detachAllPeerSessionsLocked(p)
	}
	if p.prev == nil {
		return nil
	}
	prevExpired := activityIdle || (p.prev.Cipher != nil && (p.prev.Cipher.IsIdleExpired(now) || p.prev.Cipher.IsHardExpired(now)))
	if !prevExpired {
		return nil
	}
	prev := p.prev
	p.prev = nil
	if p.prevTimer != nil {
		p.prevTimer.Stop()
		p.prevTimer = nil
	}
	return []*handshake.SessionState{prev}
}

func detachAllPeerSessionsLocked(p *peerEntry) []*handshake.SessionState {
	var toWipe []*handshake.SessionState
	if p.active != nil {
		toWipe = append(toWipe, p.active)
		p.active = nil
	}
	if p.prev != nil {
		toWipe = append(toWipe, p.prev)
		p.prev = nil
	}
	if p.pendingRekey != nil {
		toWipe = append(toWipe, p.pendingRekey)
		p.pendingRekey = nil
		p.pendingRekeyBase = nil
	}
	stopPeerTimersLocked(p)
	return toWipe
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
