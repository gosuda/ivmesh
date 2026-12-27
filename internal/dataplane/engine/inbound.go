package engine

import (
	"errors"
	"net"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// Single :1 inbound PacketConn pipeline.

func (e *Engine) inboundPacketLoop() {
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

	binding, found := e.lookupOrBufferRxBinding(fromHash, rxIdx, raw)
	if !found {
		return
	}
	peer := binding.peer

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
	e.dispatchInboundFrame(peer, ft, pt, outBuf, writeBatch)
}

func (e *Engine) lookupOrBufferRxBinding(fromHash ivnp.Hash, rxIdx uint32, raw []byte) (rxBinding, bool) {
	e.rxMu.RLock()
	binding, found := e.rxSessions[rxIdx]
	e.rxMu.RUnlock()
	if found && binding.peer != nil && binding.state != nil && binding.state.Cipher != nil {
		if fromHash != binding.peer.destHash {
			e.authDrops.Add(1)
			return rxBinding{}, false
		}
		return binding, true
	}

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
		dec := acl.CheckInbound(e.policyPtr.Load(), e.connTrack, acl.PacketCheck{
			Owner: verdict.ConnTrackKey,
			Src:   verdict.SrcPrincipal,
			Dst:   verdict.DstPrincipal,
			Pkt:   pt,
			Info:  info,
		})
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
