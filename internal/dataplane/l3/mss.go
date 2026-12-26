package l3

import "encoding/binary"

// PathBudgetConfig holds mesh-level MTU and transport parameters used to
// compute the effective per-peer L3 payload budget E.
type PathBudgetConfig struct {
	// VQUICEnabled indicates whether VQUIC is enabled on the mesh. When true,
	// VTLS and relayed paths are capped to the promoted-safe 1252-byte budget
	// so mid-flow promotions to direct VQUIC never trap IPv6 TCP flows.
	VQUICEnabled bool

	// TUNMTU is the local TUN MTU (defaults to DefaultTUNMTU = 1280).
	TUNMTU int
}

// EffectiveL3Budget computes the effective per-peer L3 payload budget E in bytes
// from IVNP PeerRouteInfo fields and mesh configuration:
//   - Shaped VQUIC (UnreliableDatagrams && RecommendedPayload == 1074): E = 1046
//   - Unshaped VQUIC (UnreliableDatagrams && RecommendedPayload == 1280): E = 1252
//   - VTLS / Relayed when VQUIC is enabled on mesh: E = 1252 (promoted-safe)
//   - VTLS-only private mesh (VQUIC disabled): E = tunMTU (up to 1420)
func EffectiveL3Budget(recommendedPayload int, unreliableDatagrams bool, cfg PathBudgetConfig) int {
	tunMTU := cfg.TUNMTU
	if tunMTU <= 0 {
		tunMTU = DefaultTUNMTU
	}
	if !cfg.VQUICEnabled {
		return tunMTU
	}
	var budget int
	if unreliableDatagrams && recommendedPayload > EnvelopeOverhead {
		budget = recommendedPayload - EnvelopeOverhead
	} else {
		budget = UnshapedVQUICBudget
	}
	if budget > UnshapedVQUICBudget {
		budget = UnshapedVQUICBudget
	}
	if budget > tunMTU {
		budget = tunMTU
	}
	return budget
}

// TargetTCPMSS returns the maximum TCP MSS for the given IP header length and
// effective L3 budget E (E - ipHeaderLen - 20).
func TargetTCPMSS(effectiveBudget, ipHeaderLen int) uint16 {
	mss := effectiveBudget - ipHeaderLen - 20
	if mss < 64 {
		return 64
	}
	if mss > 65535 {
		return 65535
	}
	return uint16(mss)
}

// ClampTCPMSS clamps the TCP MSS option on SYN and SYN-ACK packets in place
// using RFC 1624 incremental checksum updates. If an IPv6 SYN omits an MSS option
// and DataOffset < 15 and len(pkt)+4 <= tunMTU, ClampTCPMSS safely inserts a
// 4-byte MSS option, updates IPv6 PayloadLength and TCP DataOffset, preserves
// any TCP Fast Open payload, and recomputes the TCP checksum.
//
// Returns the resulting packet slice (which may grow by 4 bytes on IPv6 SYN
// insertion), whether the packet was modified, and any error.
func ClampTCPMSS(pkt []byte, info PacketInfo, effectiveBudget, tunMTU int) ([]byte, bool, error) {
	if info.Proto != ProtoTCP || info.IsFragment || (info.TCPFlags&TCPFlagSYN) == 0 {
		return pkt, false, nil
	}
	if tunMTU <= 0 {
		tunMTU = DefaultTUNMTU
	}
	if effectiveBudget <= info.IPHeaderLen+20 {
		return pkt, false, nil
	}

	targetMSS := TargetTCPMSS(effectiveBudget, info.IPHeaderLen)
	tcpStart := info.IPHeaderLen
	optStart := tcpStart + 20
	optEnd := tcpStart + info.L4HeaderLen
	if optEnd > info.TotalLen || optEnd > len(pkt) {
		return pkt, false, ErrMalformedL4Header
	}

	// Scan existing TCP options for Kind=2 (MSS), Len=4.
	i := optStart
	for i < optEnd {
		kind := pkt[i]
		if kind == 0 { // EOL
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= optEnd {
			return pkt, false, ErrMalformedL4Header
		}
		optLen := int(pkt[i+1])
		if optLen < 2 || i+optLen > optEnd {
			return pkt, false, ErrMalformedL4Header
		}
		if kind == 2 && optLen == 4 {
			existingMSS := binary.BigEndian.Uint16(pkt[i+2 : i+4])
			if existingMSS <= targetMSS {
				return pkt, false, nil
			}
			// Rewrite MSS and apply RFC 1624 incremental checksum update.
			// Note: Handle both even and odd byte alignment relative to TCP start!
			relOff := (i + 2) - tcpStart
			oldCsum := binary.BigEndian.Uint16(pkt[tcpStart+16 : tcpStart+18])
			if relOff%2 == 0 {
				binary.BigEndian.PutUint16(pkt[i+2:i+4], targetMSS)
				newCsum := UpdateChecksum16(oldCsum, existingMSS, targetMSS)
				binary.BigEndian.PutUint16(pkt[tcpStart+16:tcpStart+18], newCsum)
			} else {
				// Odd alignment inside TCP header: update the two overlapping 16-bit words.
				word1Off := i + 1
				word2Off := i + 3
				oldW1 := binary.BigEndian.Uint16(pkt[word1Off : word1Off+2])
				var oldW2 uint16
				if word2Off+1 < info.TotalLen {
					oldW2 = binary.BigEndian.Uint16(pkt[word2Off : word2Off+2])
				} else {
					oldW2 = uint16(pkt[word2Off]) << 8
				}
				binary.BigEndian.PutUint16(pkt[i+2:i+4], targetMSS)
				newW1 := binary.BigEndian.Uint16(pkt[word1Off : word1Off+2])
				var newW2 uint16
				if word2Off+1 < info.TotalLen {
					newW2 = binary.BigEndian.Uint16(pkt[word2Off : word2Off+2])
				} else {
					newW2 = uint16(pkt[word2Off]) << 8
				}
				newCsum := UpdateChecksum16(oldCsum, oldW1, newW1)
				newCsum = UpdateChecksum16(newCsum, oldW2, newW2)
				binary.BigEndian.PutUint16(pkt[tcpStart+16:tcpStart+18], newCsum)
			}
			return pkt, true, nil
		}
		i += optLen
	}

	// No MSS option was present. On IPv6 SYN, insert a 4-byte MSS option when
	// DataOffset < 15 and len+4 <= tunMTU, preserving any TFO payload.
	if info.IPVersion != 6 {
		return pkt, false, nil
	}
	dataOffset := pkt[tcpStart+12] >> 4
	if dataOffset >= 15 || info.TotalLen+4 > tunMTU {
		return pkt, false, nil
	}

	oldLen := info.TotalLen
	newLen := oldLen + 4
	if cap(pkt) >= newLen {
		pkt = pkt[:newLen]
	} else {
		grown := make([]byte, newLen)
		copy(grown, pkt[:oldLen])
		pkt = grown
	}

	// Shift existing TCP options and any TFO payload forward by 4 bytes so the
	// new 4-byte aligned MSS option sits at tcpStart+20.
	copy(pkt[optStart+4:newLen], pkt[optStart:oldLen])
	pkt[optStart] = 2 // Kind = MSS
	pkt[optStart+1] = 4
	binary.BigEndian.PutUint16(pkt[optStart+2:optStart+4], targetMSS)

	// Bump IPv6 PayloadLength by 4 and TCP DataOffset by 1 (4 bytes).
	oldPayloadLen := binary.BigEndian.Uint16(pkt[4:6])
	binary.BigEndian.PutUint16(pkt[4:6], oldPayloadLen+4)
	pkt[tcpStart+12] = ((dataOffset + 1) << 4) | (pkt[tcpStart+12] & 0x0f)

	// Recompute TCP checksum over the grown packet.
	updatedInfo := info
	updatedInfo.TotalLen = newLen
	updatedInfo.L4HeaderLen += 4
	csum := ComputeTCPChecksum(pkt, updatedInfo)
	binary.BigEndian.PutUint16(pkt[tcpStart+16:tcpStart+18], csum)
	return pkt, true, nil
}
