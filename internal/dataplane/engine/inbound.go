package engine

import (
	"encoding/binary"
	"errors"
	"net"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

const inboundReadStart = device.Headroom - envelope.HeaderSize

// Single :1 inbound PacketConn pipeline.

type inboundBatchScratch struct {
	rxBufs       [][]byte
	readBufs     [][]byte
	sizes        []int
	addrs        []ivnp.Addr
	origEnd      []int
	readyBufs    [][]byte
	readySlotIdx []int
}

func newInboundBatchScratch(rxBatchCap, bufSize int) *inboundBatchScratch {
	s := &inboundBatchScratch{
		rxBufs:       make([][]byte, rxBatchCap),
		readBufs:     make([][]byte, rxBatchCap),
		sizes:        make([]int, rxBatchCap),
		addrs:        make([]ivnp.Addr, rxBatchCap),
		origEnd:      make([]int, rxBatchCap),
		readyBufs:    make([][]byte, rxBatchCap),
		readySlotIdx: make([]int, rxBatchCap),
	}
	for i := range rxBatchCap {
		s.rxBufs[i] = make([]byte, bufSize)
		s.readBufs[i] = s.rxBufs[i][inboundReadStart : device.Headroom+4096]
	}
	return s
}

func (e *Engine) inboundPacketLoop() {
	scratch := newInboundBatchScratch(inboundBatchSizeFor(e.cfg.IVNP.Profile), e.inboundBufferSize())

	for {
		n, err := e.inboundPC.ReadBatchAddr(scratch.readBufs, scratch.sizes, scratch.addrs)
		truncated := errors.Is(err, ivnp.ErrMessageTruncated)
		if err != nil && !truncated {
			if errors.Is(err, net.ErrClosed) || e.ctx.Err() != nil {
				return
			}
			if n <= 0 {
				continue
			}
		}
		if n <= 0 {
			continue
		}
		e.processInboundBatch(scratch, n, truncated)
	}
}

func (e *Engine) inboundBufferSize() int {
	bufSize := device.Headroom + 4096 + device.Tailroom
	if e.cfg.IVNP.Profile == ProfileDesktop {
		if groDev, ok := e.dev.(device.GROCapableDevice); ok {
			if groSize := groDev.GROBufferSize(); groSize > bufSize {
				bufSize = groSize
			}
		}
	}
	return bufSize
}

type inboundBatchAcc struct {
	peer   *peerEntry
	cipher *envelope.SessionCipher
	pkts   uint64
	bytes  uint64
}

func (a *inboundBatchAcc) flush(e *Engine, now time.Time) {
	if a.peer == nil {
		return
	}
	setPeerLastActivity(a.peer, now)
	if a.pkts > 0 {
		a.peer.rxPackets.Add(a.pkts)
		a.peer.rxBytes.Add(a.bytes)
	}
	if a.cipher != nil && a.cipher.NeedsSoftRekey(now) {
		e.maybeStartRekey(a.peer)
	}
	*a = inboundBatchAcc{}
}

func (a *inboundBatchAcc) switchPeer(e *Engine, peer *peerEntry, cipher *envelope.SessionCipher, now time.Time) {
	if a.peer == peer && a.cipher == cipher {
		return
	}
	a.flush(e, now)
	a.peer = peer
	a.cipher = cipher
}

func (e *Engine) processInboundBatch(s *inboundBatchScratch, n int, truncated bool) {
	if n > len(s.rxBufs) {
		n = len(s.rxBufs)
	}
	validN := n
	if truncated {
		validN = max(0, n-1)
	}
	for i := range validN {
		s.origEnd[i] = min(len(s.rxBufs[i]), max(0, inboundReadStart+s.sizes[i]))
	}
	if truncated && n > 0 {
		s.origEnd[n-1] = min(len(s.rxBufs[n-1]), device.Headroom+4096)
	}

	now := e.nowTime()
	k := 0
	batchTotalPlainBytes := 0
	var acc inboundBatchAcc

	for i := range validN {
		frame, plainLen, ready := e.processInboundBatchSlot(s, i, now, &acc)
		if !ready {
			continue
		}
		s.readyBufs[k] = frame
		s.readySlotIdx[k] = i
		k++
		batchTotalPlainBytes += plainLen
	}
	acc.flush(e, now)

	if k > 0 {
		written, writeErr := e.dev.WriteBatch(s.readyBufs[:k], device.Headroom)
		clearPostWriteBatch(s, k, written, writeErr, batchTotalPlainBytes)
	}

	// Pass 2: zero dropped, control, truncated slots and [0:Headroom] (including virtio_net_hdr).
	for i := range n {
		clear(s.rxBufs[i][:s.origEnd[i]])
	}
}

func (e *Engine) processInboundBatchSlot(
	s *inboundBatchScratch,
	slotIdx int,
	now time.Time,
	acc *inboundBatchAcc,
) ([]byte, int, bool) {
	sz := s.sizes[slotIdx]
	buf := s.rxBufs[slotIdx]
	if sz < envelope.Overhead || inboundReadStart+sz > len(buf) {
		e.authDrops.Add(1)
		return nil, 0, false
	}
	raw := buf[inboundReadStart : inboundReadStart+sz]
	rxIdx, ok := envelope.PeekReceiverIndex(raw)
	if !ok {
		e.authDrops.Add(1)
		return nil, 0, false
	}
	binding, found := e.lookupOrBufferRxBinding(s.addrs[slotIdx].Hash, rxIdx, raw)
	if !found || binding.peer.revokedFlag.Load() {
		return nil, 0, false
	}
	peer := binding.peer
	ft, pt, _, openErr := binding.state.Cipher.OpenFrameInPlace(raw, now)
	if openErr != nil {
		if errors.Is(openErr, envelope.ErrSessionExpired) {
			e.retireExpiredActiveSession(peer, binding.state)
			e.maybeStartHandshake(peer)
		}
		e.authDrops.Add(1)
		return nil, 0, false
	}
	if binding.provisional {
		e.promoteProvisionalRekey(peer, binding.state)
	}
	if peer.revokedFlag.Load() {
		return nil, 0, false
	}
	acc.switchPeer(e, peer, binding.state.Cipher, now)

	switch ft {
	case envelope.FramePingProbe:
		e.handleInboundPingProbe(peer, pt)
		return nil, 0, false
	case envelope.FrameData:
		acc.pkts++
		acc.bytes += uint64(len(pt))
		pktSlice, valid := e.prepareInboundDataInPlace(peer, pt)
		if !valid {
			return nil, 0, false
		}
		if len(pktSlice) > 0 && &pktSlice[0] == &buf[device.Headroom] {
			end := device.Headroom + len(pktSlice)
			s.origEnd[slotIdx] = max(s.origEnd[slotIdx], end)
			return buf[:end], len(pktSlice), true
		}
		frame := make([]byte, device.Headroom+len(pktSlice))
		copy(frame[device.Headroom:], pktSlice)
		clear(pktSlice)
		return frame, len(pktSlice), true
	default:
		return nil, 0, false
	}
}

// clearPostWriteBatch performs Pass 1 of two-pass RX buffer zeroing. Linux
// wireguard/tun tcpGRO may coalesce packets in-place into a leader slice up to
// 65,535 B and reorder/swap slices inside readyBufs[:k].
func clearPostWriteBatch(s *inboundBatchScratch, k, written int, writeErr error, batchTotalPlainBytes int) {
	conservative := written < k || writeErr != nil
	for j := range k {
		b := s.readyBufs[j]
		if len(b) == 0 {
			conservative = true
			continue
		}
		end := groCoalescedClearEnd(b, conservative, batchTotalPlainBytes)
		clear(b[:min(cap(b), end)])
		s.readyBufs[j] = nil
	}
	if conservative {
		// Cover any swapped or nil'd slots conservatively up to batchTotalPlainBytes.
		for j := range k {
			slot := s.readySlotIdx[j]
			clear(s.rxBufs[slot][:min(cap(s.rxBufs[slot]), device.Headroom+batchTotalPlainBytes)])
			s.readyBufs[j] = nil
		}
	}
}

func groCoalescedClearEnd(b []byte, conservative bool, batchTotalPlainBytes int) int {
	end := len(b)
	if len(b) >= device.Headroom+20 && b[device.Headroom]>>4 == 4 {
		end = max(end, device.Headroom+int(binary.BigEndian.Uint16(b[device.Headroom+2:])))
	} else if len(b) >= device.Headroom+40 && b[device.Headroom]>>4 == 6 {
		end = max(end, device.Headroom+40+int(binary.BigEndian.Uint16(b[device.Headroom+4:])))
	}
	if conservative {
		end = max(end, device.Headroom+batchTotalPlainBytes)
	}
	return end
}

func (e *Engine) prepareInboundDataInPlace(peer *peerEntry, pt []byte) ([]byte, bool) {
	info, err := l3.Parse(pt)
	if err != nil {
		return nil, false
	}
	if e.cfg.StrictCamouflage && info.IPVersion == 6 {
		return nil, false
	}

	lcSnap := e.localCtxPtr.Load()
	peerCV := peer.certView.Load()
	verdict := e.cryptoRtr.ClassifyIngress(peerCV, &lcSnap.ctx, e.connTrack, pt, info)
	if !verdict.Allowed {
		return nil, false
	}

	// Rules 3 (noSnat: false) and 4 (Exit Node) already validated active
	// outbound ConnTrack return matching inside ClassifyIngress. For Rules 1, 2,
	// and 3a (noSnat: true), evaluate stateful inbound ACL + ConnTrack.
	if !verdict.ReturnMatched {
		polSnap := e.policyPtr.Load()
		var certOrRouteGen uint64
		if verdict.ConnTrackKey.RouteSelector != "" {
			if rt := e.routesPtr.Load(); rt != nil {
				certOrRouteGen = rt.epoch
			}
		} else if peerCV != nil {
			certOrRouteGen = peerCV.CertGen
		}
		dec := acl.CheckInbound(polSnap.policy, e.connTrack, acl.PacketCheck{
			Owner:          verdict.ConnTrackKey,
			Src:            verdict.SrcPrincipal,
			Dst:            verdict.DstPrincipal,
			Pkt:            pt,
			Info:           info,
			PolicyEpoch:    polSnap.epoch,
			LocalCtxGen:    lcSnap.gen,
			CertOrRouteGen: certOrRouteGen,
		})
		if !dec.Allowed {
			e.aclDrops.Add(1)
			return nil, false
		}
	}

	budget := e.peerEffectiveBudget(peer)
	pktSlice, _, err := l3.ClampTCPMSS(pt, info, budget, e.tunMTU)
	if err != nil {
		return nil, false
	}
	return pktSlice, true
}

func (e *Engine) processInboundRaw(fromHash ivnp.Hash, raw, ptBuf, outBuf []byte) {
	rxIdx, ok := envelope.PeekReceiverIndex(raw)
	if !ok {
		e.authDrops.Add(1)
		return
	}

	binding, found := e.lookupOrBufferRxBinding(fromHash, rxIdx, raw)
	if !found {
		return
	}
	var writeBatch [1][]byte
	e.processInboundWithBinding(binding, raw, ptBuf, outBuf, &writeBatch)
}

func (e *Engine) processInboundWithBinding(binding rxBinding, raw, ptBuf, outBuf []byte, writeBatch *[1][]byte) {
	if binding.peer == nil || binding.state == nil || binding.state.Cipher == nil {
		return
	}
	peer := binding.peer
	if peer.revokedFlag.Load() {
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
	if peer.revokedFlag.Load() {
		return
	}
	setPeerLastActivity(peer, now)

	if binding.state.Cipher.NeedsSoftRekey(now) {
		e.maybeStartRekey(peer)
	}
	e.dispatchInboundFrame(peer, ft, pt, outBuf, writeBatch)
}

func (e *Engine) lookupOrBufferRxBinding(fromHash ivnp.Hash, rxIdx uint32, raw []byte) (rxBinding, bool) {
	if snap := e.rxSessionsSnap.Load(); snap != nil {
		if binding, found := (*snap)[rxIdx]; found && binding.peer != nil && binding.state != nil && binding.state.Cipher != nil {
			if fromHash != binding.peer.destHash {
				e.authDrops.Add(1)
				return rxBinding{}, false
			}
			return binding, true
		}
	}

	// Slow path: re-check rxSessions under rxMu and buffer early post-HandshakeCommit
	// datagrams that race ahead of reliable-stream verification on the responder.
	e.rxMu.Lock()
	if binding, found := e.rxSessions[rxIdx]; found && binding.peer != nil && binding.state != nil && binding.state.Cipher != nil {
		e.rxMu.Unlock()
		if fromHash != binding.peer.destHash {
			e.authDrops.Add(1)
			return rxBinding{}, false
		}
		return binding, true
	}
	if pbuf, pending := e.pendingRx[rxIdx]; pending && pbuf.fromHash == fromHash {
		if len(pbuf.frames) < StagingQueueCapacity {
			cp := make([]byte, len(raw))
			copy(cp, raw)
			pbuf.frames = append(pbuf.frames, cp)
		}
		e.rxMu.Unlock()
		return rxBinding{}, false
	}
	e.rxMu.Unlock()
	e.authDrops.Add(1)
	return rxBinding{}, false
}

func (e *Engine) dispatchInboundFrame(peer *peerEntry, ft envelope.FrameType, pt, outBuf []byte, writeBatch *[1][]byte) {
	switch ft {
	case envelope.FrameKeepalive:
		return
	case envelope.FramePingProbe:
		e.handleInboundPingProbe(peer, pt)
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
		e.handlePingProbeRequest(peer, probe)
	case envelope.PingKindReply:
		e.handlePingProbeReply(peer, probe)
	}
}

func (e *Engine) handlePingProbeRequest(peer *peerEntry, probe envelope.PingProbe) {
	reply := envelope.PingProbe{
		Kind:       envelope.PingKindReply,
		ProbeID:    probe.ProbeID,
		TxMonoNano: probe.TxMonoNano,
	}
	rawReply, err := reply.Marshal()
	if err != nil {
		return
	}
	if peer.revokedFlag.Load() {
		return
	}
	active := peer.activePtr.Load()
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
}

func (e *Engine) handlePingProbeReply(peer *peerEntry, probe envelope.PingProbe) {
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
	rtt := max(time.Duration(time.Now().UnixNano()-int64(probe.TxMonoNano)), 0)
	select {
	case waiter.ch <- rtt:
	default:
	}
}

func (e *Engine) handleInboundData(peer *peerEntry, pt []byte, outBuf []byte, writeBatch *[1][]byte) {
	// Copy into headroom+tailroom buffer so in-place inbound MSS clamping or
	// IPv6 SYN 4-byte insertion is zero-copy.
	pktSlice := outBuf[device.Headroom : device.Headroom+len(pt)]
	copy(pktSlice, pt)

	pktSlice, ok := e.prepareInboundDataInPlace(peer, pktSlice)
	if !ok {
		return
	}

	var frame []byte
	heapAlloc := false
	if len(pktSlice) > 0 && &pktSlice[0] == &outBuf[device.Headroom] {
		frame = outBuf[:device.Headroom+len(pktSlice)]
	} else {
		frame = make([]byte, device.Headroom+len(pktSlice))
		copy(frame[device.Headroom:], pktSlice)
		clear(pktSlice)
		heapAlloc = true
	}
	if writeBatch == nil {
		var local [1][]byte
		writeBatch = &local
	}
	writeBatch[0] = frame
	_, _ = e.dev.WriteBatch(writeBatch[:], device.Headroom)
	if heapAlloc {
		clear(frame)
	}
	writeBatch[0] = nil
}
