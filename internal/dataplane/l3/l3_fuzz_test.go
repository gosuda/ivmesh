package l3

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func fuzzBuildIPv4UDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = ProtoUDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ComputeChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func fuzzBuildIPv6UDPWithExt(src, dst netip.Addr, extCount int, srcPort, dstPort uint16) []byte {
	extLen := extCount * 8
	payloadLen := extLen + 8
	pkt := make([]byte, 40+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	if extCount == 0 {
		pkt[6] = ProtoUDP
	} else {
		pkt[6] = ipv6NextDestOption
	}
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	for i := range extCount {
		off := 40 + i*8
		if i == extCount-1 {
			pkt[off] = ProtoUDP
		} else {
			pkt[off] = ipv6NextDestOption
		}
		pkt[off+1] = 0
	}
	u := 40 + extLen
	binary.BigEndian.PutUint16(pkt[u:u+2], srcPort)
	binary.BigEndian.PutUint16(pkt[u+2:u+4], dstPort)
	binary.BigEndian.PutUint16(pkt[u+4:u+6], 8)
	return pkt
}

func fuzzBuildICMPv6PTB(src, dst netip.Addr, embedded []byte) []byte {
	payloadLen := 8 + len(embedded)
	pkt := make([]byte, 40+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	pkt[6] = ProtoICMPv6
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	pkt[40] = 2 // Packet Too Big
	pkt[41] = 0
	binary.BigEndian.PutUint32(pkt[44:48], DefaultTUNMTU)
	copy(pkt[48:], embedded)
	return pkt
}

func extractFirstTCPMSS(pkt []byte, info PacketInfo) (uint16, bool) {
	if info.Proto != ProtoTCP || info.IsFragment {
		return 0, false
	}
	optStart := info.IPHeaderLen + 20
	optEnd := info.IPHeaderLen + info.L4HeaderLen
	if optEnd > info.TotalLen || optEnd > len(pkt) {
		return 0, false
	}
	for i := optStart; i < optEnd; {
		kind := pkt[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= optEnd {
			return 0, false
		}
		optLen := int(pkt[i+1])
		if optLen < 2 || i+optLen > optEnd {
			return 0, false
		}
		if kind == 2 && optLen == 4 {
			return binary.BigEndian.Uint16(pkt[i+2 : i+4]), true
		}
		i += optLen
	}
	return 0, false
}

func countIPv6ExtHeaders(pkt []byte, totalLen int) int {
	if len(pkt) < 40 || totalLen > len(pkt) {
		return 0
	}
	nextHdr := pkt[6]
	offset := 40
	count := 0
	for offset < totalLen {
		switch nextHdr {
		case ipv6NextHopByHop, ipv6NextRouting, ipv6NextDestOption:
			if offset+2 > totalLen {
				return count
			}
			hdrLen := (int(pkt[offset+1]) + 1) * 8
			if offset+hdrLen > totalLen {
				return count
			}
			nextHdr = pkt[offset]
			offset += hdrLen
			count++
		case ipv6NextFragment:
			if offset+8 > totalLen {
				return count
			}
			nextHdr = pkt[offset]
			offset += 8
			count++
		default:
			return count
		}
		if count > 64 {
			return count
		}
	}
	return count
}

func FuzzParseAndClampTCPMSS(f *testing.F) {
	src4 := netip.MustParseAddr("10.240.0.10")
	dst4 := netip.MustParseAddr("10.240.0.20")
	router4 := netip.MustParseAddr("10.240.0.1")
	src6 := netip.MustParseAddr("fd11:2233:4455::10")
	dst6 := netip.MustParseAddr("fd11:2233:4455::20")

	// Valid IPv4 TCP SYN seeds (even MSS, odd MSS, no MSS).
	syn4Even := buildIPv4TCPSYN(ipv4TCPSYNSpec{src: src4, dst: dst4, srcPort: 40000, dstPort: 443, mss: 1460, includeMSS: true})
	syn4Odd := buildIPv4TCPSYN(ipv4TCPSYNSpec{src: src4, dst: dst4, srcPort: 40001, dstPort: 443, mss: 1460, includeMSS: true, oddPad: true, payload: []byte("hi")})
	syn4NoMSS := buildIPv4TCPSYN(ipv4TCPSYNSpec{src: src4, dst: dst4, srcPort: 40002, dstPort: 80})

	// Valid IPv6 TCP SYN seeds (with MSS, without MSS + TFO payload).
	syn6MSS := buildIPv6TCPSYN(ipv6TCPSYNSpec{src: src6, dst: dst6, srcPort: 50000, dstPort: 443, mss: 1440, includeMSS: true})
	syn6NoMSS := buildIPv6TCPSYN(ipv6TCPSYNSpec{src: src6, dst: dst6, srcPort: 50001, dstPort: 443, extraOpts: []byte{4, 2, 1, 1}, tfoPayload: []byte("TFO")})

	// Valid UDP seeds.
	udp4 := fuzzBuildIPv4UDP(src4, dst4, 51820, 51820, []byte("payload"))
	udp6 := fuzzBuildIPv6UDPWithExt(src6, dst6, 0, 12345, 53)

	// Valid IPv6 extension-header chain seeds (3, 7 accepted; 9 rejected).
	ext3 := fuzzBuildIPv6UDPWithExt(src6, dst6, 3, 1000, 2000)
	ext7 := fuzzBuildIPv6UDPWithExt(src6, dst6, 7, 1000, 2000)
	ext9 := fuzzBuildIPv6UDPWithExt(src6, dst6, 9, 1000, 2000)

	// Valid ICMPv4 Frag Needed embedding an IPv4 TCP SYN.
	syn4Info, _ := Parse(syn4Even)
	icmp4Err, _ := SynthesizeICMPv4FragNeeded(nil, syn4Even, syn4Info, router4, ShapedVQUICBudget)

	// Valid ICMPv6 Packet Too Big embedding an IPv6 TCP SYN.
	icmp6Err := fuzzBuildICMPv6PTB(src6, dst6, syn6MSS[:min(len(syn6MSS), 48)])

	// Non-initial IPv4 fragment seed.
	frag4 := append([]byte(nil), syn4Even...)
	binary.BigEndian.PutUint16(frag4[6:8], 0x4000|0x0002)

	// Truncated / malformed seeds.
	seeds := [][]byte{
		syn4Even,
		syn4Odd,
		syn4NoMSS,
		syn6MSS,
		syn6NoMSS,
		udp4,
		udp6,
		ext3,
		ext7,
		ext9,
		icmp4Err,
		icmp6Err,
		frag4,
		{},
		{0x45},
		{0x60, 0, 0, 0, 0, 0, ProtoTCP, 64},
		bytes.Repeat([]byte{0x45}, 19),
		bytes.Repeat([]byte{0x60}, 39),
		{0x40, 0, 0, 20, 0, 0, 0, 0, 64, ProtoTCP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2},
	}

	for _, s := range seeds {
		f.Add(s, uint16(ShapedVQUICBudget), uint16(DefaultTUNMTU))
	}

	f.Fuzz(func(t *testing.T, pkt []byte, budgetRaw uint16, tunMTURaw uint16) {
		info, err := Parse(pkt)
		if err != nil {
			// Verify ParseICMPErrorEmbedded still does not panic with zero PacketInfo.
			_, _ = ParseICMPErrorEmbedded(pkt, info)
			return
		}
		if info.IPVersion == 6 {
			if extCount := countIPv6ExtHeaders(pkt, info.TotalLen); extCount >= 8 {
				t.Fatalf("Parse accepted IPv6 packet with %d extension headers (must reject >= 8)", extCount)
			}
		}
		assertFuzzClampTCPMSS(t, pkt, info, int(budgetRaw), int(tunMTURaw))
		assertFuzzSynthesizeICMPv4(t, pkt, info, router4, budgetRaw)
		_, _ = ParseICMPErrorEmbedded(pkt, info)
	})
}

func assertFuzzClampTCPMSS(t *testing.T, pkt []byte, info PacketInfo, budget, tunMTU int) {
	t.Helper()
	clampBuf := append([]byte(nil), pkt...)
	out, modified, clampErr := ClampTCPMSS(clampBuf, info, budget, tunMTU)
	if clampErr != nil || !modified {
		return
	}
	newInfo, parseErr := Parse(out)
	if parseErr != nil {
		t.Fatalf("ClampTCPMSS produced unparseable packet: %v", parseErr)
	}
	targetMSS := TargetTCPMSS(budget, info.IPHeaderLen)
	if mss, ok := extractFirstTCPMSS(out, newInfo); ok && mss > targetMSS {
		t.Fatalf("clamped MSS %d exceeds target %d", mss, targetMSS)
	}
	out2 := append([]byte(nil), out...)
	if _, mod2, err2 := ClampTCPMSS(out2, newInfo, budget, tunMTU); err2 != nil || mod2 {
		t.Fatalf("second ClampTCPMSS = (mod=%v, err=%v), want (false, nil)", mod2, err2)
	}
}

func assertFuzzSynthesizeICMPv4(t *testing.T, pkt []byte, info PacketInfo, router4 netip.Addr, budgetRaw uint16) {
	t.Helper()
	var icmpBuf [128]byte
	nextHopMTU := budgetRaw
	if nextHopMTU < 68 {
		nextHopMTU = ShapedVQUICBudget
	}
	icmpOut, icmpErr := SynthesizeICMPv4FragNeeded(icmpBuf[:0], pkt, info, router4, nextHopMTU)
	isNonInitialIPv4Frag := info.IPVersion == 4 &&
		(info.FragOffset != 0 || (len(pkt) >= 8 && (binary.BigEndian.Uint16(pkt[6:8])&0x1fff) != 0))
	if isNonInitialIPv4Frag && icmpErr == nil {
		t.Fatalf("SynthesizeICMPv4FragNeeded accepted non-initial IPv4 fragment (offset=%d)", info.FragOffset)
	}
	if icmpErr != nil {
		return
	}
	icmpInfo, pErr := Parse(icmpOut)
	if pErr != nil {
		t.Fatalf("SynthesizeICMPv4FragNeeded produced unparseable packet: %v", pErr)
	}
	if !icmpInfo.IsICMPError() {
		t.Fatalf("synthesized ICMPv4 packet not recognized as ICMP error: %+v", icmpInfo)
	}
	_, _ = ParseICMPErrorEmbedded(icmpOut, icmpInfo)
}
