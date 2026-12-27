package l3

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

type ipv4TCPSYNSpec struct {
	src        netip.Addr
	dst        netip.Addr
	srcPort    uint16
	dstPort    uint16
	mss        uint16
	includeMSS bool
	oddPad     bool
	payload    []byte
}

func buildIPv4TCPSYN(spec ipv4TCPSYNSpec) []byte {
	var opts []byte
	if spec.oddPad {
		opts = append(opts, 1) // NOP to force odd alignment
	}
	if spec.includeMSS {
		opts = append(opts, 2, 4, byte(spec.mss>>8), byte(spec.mss))
	}
	for len(opts)%4 != 0 {
		opts = append(opts, 1) // NOP pad to 32-bit boundary
	}
	tcpLen := 20 + len(opts) + len(spec.payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
	pkt[8] = 64
	pkt[9] = ProtoTCP
	s4 := spec.src.As4()
	d4 := spec.dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ComputeChecksum(pkt[:20]))

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], spec.srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], spec.dstPort)
	dataOff := uint8((20 + len(opts)) / 4)
	tcp[12] = dataOff << 4
	tcp[13] = TCPFlagSYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], opts)
	copy(tcp[20+len(opts):], spec.payload)

	info, err := Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(tcp[16:18], ComputeTCPChecksum(pkt, info))
	return pkt
}

type ipv6TCPSYNSpec struct {
	src        netip.Addr
	dst        netip.Addr
	srcPort    uint16
	dstPort    uint16
	mss        uint16
	includeMSS bool
	extraOpts  []byte
	tfoPayload []byte
}

func buildIPv6TCPSYN(spec ipv6TCPSYNSpec) []byte {
	var opts []byte
	if spec.includeMSS {
		opts = append(opts, 2, 4, byte(spec.mss>>8), byte(spec.mss))
	}
	opts = append(opts, spec.extraOpts...)
	for len(opts)%4 != 0 {
		opts = append(opts, 1)
	}
	tcpLen := 20 + len(opts) + len(spec.tfoPayload)
	totalLen := 40 + tcpLen
	pkt := make([]byte, totalLen, totalLen+16) // include tailroom for in-place insertion
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = ProtoTCP
	pkt[7] = 64
	s6 := spec.src.As16()
	d6 := spec.dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], spec.srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], spec.dstPort)
	dataOff := uint8((20 + len(opts)) / 4)
	tcp[12] = dataOff << 4
	tcp[13] = TCPFlagSYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], opts)
	copy(tcp[20+len(opts):], spec.tfoPayload)

	info, err := Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(tcp[16:18], ComputeTCPChecksum(pkt, info))
	return pkt
}

func TestEffectiveL3BudgetAndMSS(t *testing.T) {
	cases := []struct {
		name       string
		recPayload int
		unreliable bool
		cfg        PathBudgetConfig
		wantE      int
		wantMSS4   uint16
		wantMSS6   uint16
	}{
		{
			name:       "ShapedVQUIC",
			recPayload: ShapedVQUICRecommended,
			unreliable: true,
			cfg:        PathBudgetConfig{VQUICEnabled: true, TUNMTU: DefaultTUNMTU},
			wantE:      ShapedVQUICBudget,
			wantMSS4:   ShapedMSSIPv4,
			wantMSS6:   ShapedMSSIPv6,
		},
		{
			name:       "UnshapedVQUIC",
			recPayload: UnshapedRecommended,
			unreliable: true,
			cfg:        PathBudgetConfig{VQUICEnabled: true, TUNMTU: DefaultTUNMTU},
			wantE:      UnshapedVQUICBudget,
			wantMSS4:   UnshapedMSSIPv4,
			wantMSS6:   UnshapedMSSIPv6,
		},
		{
			name:       "VTLSOrRelayedWithVQUICEnabled",
			recPayload: UnshapedRecommended,
			unreliable: false,
			cfg:        PathBudgetConfig{VQUICEnabled: true, TUNMTU: DefaultTUNMTU},
			wantE:      UnshapedVQUICBudget,
			wantMSS4:   UnshapedMSSIPv4,
			wantMSS6:   UnshapedMSSIPv6,
		},
		{
			name:       "VTLSOnly1280",
			recPayload: UnshapedRecommended,
			unreliable: false,
			cfg:        PathBudgetConfig{VQUICEnabled: false, TUNMTU: DefaultTUNMTU},
			wantE:      1280,
			wantMSS4:   VTLSOnlyMSSIPv4,
			wantMSS6:   VTLSOnlyMSSIPv6,
		},
		{
			name:       "VTLSOnly1420",
			recPayload: UnshapedRecommended,
			unreliable: false,
			cfg:        PathBudgetConfig{VQUICEnabled: false, TUNMTU: 1420},
			wantE:      1420,
			wantMSS4:   1380,
			wantMSS6:   1360,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := EffectiveL3Budget(tc.recPayload, tc.unreliable, tc.cfg)
			if e != tc.wantE {
				t.Fatalf("EffectiveL3Budget = %d, want %d", e, tc.wantE)
			}
			if got := TargetTCPMSS(e, 20); got != tc.wantMSS4 {
				t.Fatalf("IPv4 TargetTCPMSS = %d, want %d", got, tc.wantMSS4)
			}
			if got := TargetTCPMSS(e, 40); got != tc.wantMSS6 {
				t.Fatalf("IPv6 TargetTCPMSS = %d, want %d", got, tc.wantMSS6)
			}
		})
	}
}

func TestClampTCPMSSIPv4EvenAndOddAlignment(t *testing.T) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")

	for _, oddPad := range []bool{false, true} {
		pkt := buildIPv4TCPSYN(ipv4TCPSYNSpec{
			src: src, dst: dst, srcPort: 40000, dstPort: 443,
			mss: 1460, includeMSS: true, oddPad: oddPad,
		})
		info, err := Parse(pkt)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		out, modified, err := ClampTCPMSS(pkt, info, ShapedVQUICBudget, DefaultTUNMTU)
		if err != nil || !modified {
			t.Fatalf("ClampTCPMSS(odd=%v) = (mod=%v, err=%v), want true, nil", oddPad, modified, err)
		}
		newInfo, err := Parse(out)
		if err != nil {
			t.Fatalf("re-parse: %v", err)
		}
		wantCsum := ComputeTCPChecksum(out, newInfo)
		gotCsum := binary.BigEndian.Uint16(out[newInfo.IPHeaderLen+16 : newInfo.IPHeaderLen+18])
		if gotCsum != wantCsum {
			t.Fatalf("incremental checksum mismatch (odd=%v): got 0x%04x, want 0x%04x", oddPad, gotCsum, wantCsum)
		}
		// Clamping a second time with same budget must be a no-op.
		_, mod2, err := ClampTCPMSS(out, newInfo, ShapedVQUICBudget, DefaultTUNMTU)
		if err != nil || mod2 {
			t.Fatalf("second clamp = (mod=%v, err=%v), want false, nil", mod2, err)
		}
	}
}

func TestClampTCPMSSIPv6InsertionPreservesTFO(t *testing.T) {
	src := netip.MustParseAddr("fd11:2233:4455::10")
	dst := netip.MustParseAddr("fd11:2233:4455::20")
	tfoData := []byte("GET /hello HTTP/1.1\r\n\r\n")
	// Build IPv6 SYN without MSS option, with a SACK-Permitted option and TFO payload.
	extraOpt := []byte{4, 2, 1, 1}
	pkt := buildIPv6TCPSYN(ipv6TCPSYNSpec{
		src: src, dst: dst, srcPort: 50000, dstPort: 443,
		extraOpts: extraOpt, tfoPayload: tfoData,
	})
	origLen := len(pkt)

	info, err := Parse(pkt)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	out, modified, err := ClampTCPMSS(pkt, info, ShapedVQUICBudget, DefaultTUNMTU)
	if err != nil || !modified {
		t.Fatalf("ClampTCPMSS = (mod=%v, err=%v), want true, nil", modified, err)
	}
	if len(out) != origLen+4 {
		t.Fatalf("len(out) = %d, want %d", len(out), origLen+4)
	}

	newInfo, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse(out): %v", err)
	}
	// Verify MSS option inserted at TCP header offset 20 with value 986.
	mssOpt := out[newInfo.IPHeaderLen+20 : newInfo.IPHeaderLen+24]
	if mssOpt[0] != 2 || mssOpt[1] != 4 || binary.BigEndian.Uint16(mssOpt[2:4]) != ShapedMSSIPv6 {
		t.Fatalf("inserted MSS opt = %x, want kind=2 len=4 mss=%d", mssOpt, ShapedMSSIPv6)
	}
	// Verify TFO payload preserved verbatim.
	gotPayload := out[newInfo.IPHeaderLen+newInfo.L4HeaderLen:]
	if !bytes.Equal(gotPayload, tfoData) {
		t.Fatalf("TFO payload = %q, want %q", gotPayload, tfoData)
	}
	// Verify TCP checksum is valid.
	wantCsum := ComputeTCPChecksum(out, newInfo)
	gotCsum := binary.BigEndian.Uint16(out[newInfo.IPHeaderLen+16 : newInfo.IPHeaderLen+18])
	if gotCsum != wantCsum {
		t.Fatalf("TCP checksum = 0x%04x, want 0x%04x", gotCsum, wantCsum)
	}
}

func TestClampTCPMSSIPv6SkipsInsertionWhenDataOffsetFullOrMTUExceeded(t *testing.T) {
	src := netip.MustParseAddr("fd11:2233:4455::10")
	dst := netip.MustParseAddr("fd11:2233:4455::20")

	// Case 1: DataOffset == 15 (40 bytes of options).
	fullOpts := bytes.Repeat([]byte{1}, 40)
	pktFull := buildIPv6TCPSYN(ipv6TCPSYNSpec{
		src: src, dst: dst, srcPort: 50001, dstPort: 443, extraOpts: fullOpts,
	})
	infoFull, err := Parse(pktFull)
	if err != nil {
		t.Fatal(err)
	}
	_, mod, err := ClampTCPMSS(pktFull, infoFull, ShapedVQUICBudget, DefaultTUNMTU)
	if err != nil || mod {
		t.Fatalf("full DataOffset insert = (%v, %v), want (false, nil)", mod, err)
	}

	// Case 2: len(pkt)+4 > tunMTU (1278 bytes + 4 = 1282 > 1280).
	bigPayload := bytes.Repeat([]byte{'A'}, DefaultTUNMTU-40-20-2)
	pktBig := buildIPv6TCPSYN(ipv6TCPSYNSpec{
		src: src, dst: dst, srcPort: 50002, dstPort: 443, tfoPayload: bigPayload,
	})
	infoBig, err := Parse(pktBig)
	if err != nil {
		t.Fatal(err)
	}
	_, mod, err = ClampTCPMSS(pktBig, infoBig, ShapedVQUICBudget, DefaultTUNMTU)
	if err != nil || mod {
		t.Fatalf("MTU exceeded insert = (%v, %v), want (false, nil)", mod, err)
	}
}

func TestSynthesizeICMPv4FragNeeded(t *testing.T) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	routerIP := netip.MustParseAddr("10.240.0.1")
	orig := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 12345, dstPort: 443,
		mss: 1212, includeMSS: true, payload: bytes.Repeat([]byte{0xab}, 1100),
	})
	origInfo, err := Parse(orig)
	if err != nil {
		t.Fatal(err)
	}

	var buf [128]byte
	icmpPkt, err := SynthesizeICMPv4FragNeeded(buf[:0], orig, origInfo, routerIP, ShapedVQUICBudget)
	if err != nil {
		t.Fatalf("SynthesizeICMPv4FragNeeded: %v", err)
	}
	assertICMPv4FragNeededPacket(t, icmpPkt, icmpv4FragExpect{
		routerIP: routerIP,
		src:      src,
		dst:      dst,
		srcPort:  12345,
		dstPort:  443,
		wantMTU:  ShapedVQUICBudget,
	})
}

type icmpv4FragExpect struct {
	routerIP netip.Addr
	src      netip.Addr
	dst      netip.Addr
	srcPort  uint16
	dstPort  uint16
	wantMTU  uint16
}

func assertICMPv4FragNeededPacket(t *testing.T, icmpPkt []byte, want icmpv4FragExpect) {
	t.Helper()
	icmpInfo, err := Parse(icmpPkt)
	if err != nil {
		t.Fatalf("Parse(icmpPkt): %v", err)
	}
	if icmpInfo.IPVersion != 4 || icmpInfo.Proto != ProtoICMP || icmpInfo.ICMPType != 3 || icmpInfo.ICMPCode != 4 {
		t.Fatalf("unexpected ICMP info: %+v", icmpInfo)
	}
	if icmpInfo.SrcIP != want.routerIP || icmpInfo.DstIP != want.src {
		t.Fatalf("ICMP src/dst = %v -> %v, want %v -> %v", icmpInfo.SrcIP, icmpInfo.DstIP, want.routerIP, want.src)
	}
	if gotMTU := binary.BigEndian.Uint16(icmpPkt[26:28]); gotMTU != want.wantMTU {
		t.Fatalf("Next-Hop MTU = %d, want %d", gotMTU, want.wantMTU)
	}
	assertValidIPv4ICMPChecksums(t, icmpPkt)
	emb, ok := ParseICMPErrorEmbedded(icmpPkt, icmpInfo)
	if !ok {
		t.Fatal("ParseICMPErrorEmbedded failed")
	}
	if emb.SrcIP != want.src || emb.DstIP != want.dst || emb.Proto != ProtoTCP || emb.SrcPort != want.srcPort || emb.DstPort != want.dstPort {
		t.Fatalf("embedded flow mismatch: %+v", emb)
	}
}

func assertValidIPv4ICMPChecksums(t *testing.T, icmpPkt []byte) {
	t.Helper()
	if c := ComputeChecksum(icmpPkt[:20]); c != 0 {
		t.Fatalf("IPv4 header checksum invalid: 0x%04x", c)
	}
	if c := ComputeChecksum(icmpPkt[20:]); c != 0 {
		t.Fatalf("ICMP checksum invalid: 0x%04x", c)
	}
}

func TestFinalizePartialChecksum(t *testing.T) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	pkt := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 40000, dstPort: 443, mss: 1460, includeMSS: true,
	})
	info, err := Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	wantCsum := binary.BigEndian.Uint16(pkt[info.IPHeaderLen+16 : info.IPHeaderLen+18])

	// Replace TCP checksum with uncomplemented pseudo-header sum (as virtio_net_hdr does).
	phSum := PseudoHeaderSum(src, dst, ProtoTCP, info.TotalLen-info.IPHeaderLen)
	for (phSum >> 16) != 0 {
		phSum = (phSum & 0xffff) + (phSum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[info.IPHeaderLen+16:info.IPHeaderLen+18], uint16(phSum))

	if err := FinalizePartialChecksum(pkt, uint16(info.IPHeaderLen), 16, false); err != nil {
		t.Fatalf("FinalizePartialChecksum: %v", err)
	}
	gotCsum := binary.BigEndian.Uint16(pkt[info.IPHeaderLen+16 : info.IPHeaderLen+18])
	if gotCsum != wantCsum {
		t.Fatalf("finalized checksum = 0x%04x, want 0x%04x", gotCsum, wantCsum)
	}
}

func TestParseZeroAllocs(t *testing.T) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	pkt := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 40000, dstPort: 443, mss: 1460, includeMSS: true,
	})

	allocs := testing.AllocsPerRun(100, func() {
		info, err := Parse(pkt)
		if err != nil || info.DstPort != 443 {
			t.Fatal("unexpected parse failure")
		}
	})
	if allocs != 0 {
		t.Fatalf("Parse allocs = %v, want 0", allocs)
	}
}

func TestParseIPv6TooManyExtensionHeaders(t *testing.T) {
	buildWithExtHeaders := func(count int) []byte {
		extLen := count * 8
		payloadLen := extLen + 8 // UDP header
		pkt := make([]byte, 40+payloadLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
		if count == 0 {
			pkt[6] = ProtoUDP
		} else {
			pkt[6] = ipv6NextDestOption
		}
		pkt[7] = 64
		src := netip.MustParseAddr("fd11::1").As16()
		dst := netip.MustParseAddr("fd11::2").As16()
		copy(pkt[8:24], src[:])
		copy(pkt[24:40], dst[:])
		for i := range count {
			off := 40 + i*8
			if i == count-1 {
				pkt[off] = ProtoUDP
			} else {
				pkt[off] = ipv6NextDestOption
			}
			pkt[off+1] = 0 // 8 bytes total
		}
		udpOff := 40 + extLen
		binary.BigEndian.PutUint16(pkt[udpOff:udpOff+2], 12345)
		binary.BigEndian.PutUint16(pkt[udpOff+2:udpOff+4], 53)
		binary.BigEndian.PutUint16(pkt[udpOff+4:udpOff+6], 8)
		return pkt
	}

	// 7 extension headers followed by UDP fits within the 8-iteration bound.
	okPkt := buildWithExtHeaders(7)
	info, err := Parse(okPkt)
	if err != nil {
		t.Fatalf("Parse(7 ext headers): %v", err)
	}
	if info.Proto != ProtoUDP || info.DstPort != 53 {
		t.Fatalf("unexpected info for 7 ext headers: %+v", info)
	}

	// 8 extension headers exhausts the 8-header loop without reaching a non-extension header.
	badPkt := buildWithExtHeaders(8)
	if _, err := Parse(badPkt); err != ErrMalformedIPHeader {
		t.Fatalf("Parse(8 ext headers) err = %v, want ErrMalformedIPHeader", err)
	}

	// 9 extension headers also fails with ErrMalformedIPHeader.
	badPkt9 := buildWithExtHeaders(9)
	if _, err := Parse(badPkt9); err != ErrMalformedIPHeader {
		t.Fatalf("Parse(9 ext headers) err = %v, want ErrMalformedIPHeader", err)
	}
}

func TestSynthesizeICMPv4FragNeededRejectsFragmentsNonEchoAndBroadcastMulticast(t *testing.T) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	routerIP := netip.MustParseAddr("10.240.0.1")

	// Non-initial IPv4 fragment (FragOffset != 0) must be rejected.
	fragPkt := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 12345, dstPort: 443,
		mss: 1212, includeMSS: true, payload: bytes.Repeat([]byte{0x11}, 64),
	})
	// Set DF + FragOffset=1 (8 bytes).
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x4000|0x0001)
	binary.BigEndian.PutUint16(fragPkt[10:12], 0)
	binary.BigEndian.PutUint16(fragPkt[10:12], ComputeChecksum(fragPkt[:20]))
	fragInfo, err := Parse(fragPkt)
	if err != nil {
		t.Fatalf("Parse(fragPkt): %v", err)
	}
	if fragInfo.FragOffset != 1 {
		t.Fatalf("FragOffset = %d, want 1", fragInfo.FragOffset)
	}
	if _, err := SynthesizeICMPv4FragNeeded(nil, fragPkt, fragInfo, routerIP, ShapedVQUICBudget); err != ErrNotICMPError {
		t.Fatalf("non-initial fragment err = %v, want ErrNotICMPError", err)
	}

	// Helper to build an IPv4 ICMP packet with DF=1 and a given ICMP type.
	buildICMP := func(s, d netip.Addr, icmpType uint8) ([]byte, PacketInfo) {
		pkt := make([]byte, 20+8+64)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
		pkt[8] = 64
		pkt[9] = ProtoICMP
		s4 := s.As4()
		d4 := d.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], ComputeChecksum(pkt[:20]))
		pkt[20] = icmpType
		pkt[21] = 0
		binary.BigEndian.PutUint16(pkt[22:24], ComputeChecksum(pkt[20:]))
		info, err := Parse(pkt)
		if err != nil {
			t.Fatalf("Parse(icmp type %d): %v", icmpType, err)
		}
		return pkt, info
	}

	// 2. Non-echo ICMP types (e.g. Redirect type 5, Dest Unreachable type 3, Time Exceeded type 11) must be rejected.
	for _, icmpType := range []uint8{3, 5, 11, 12, 13} {
		p, info := buildICMP(src, dst, icmpType)
		if _, err := SynthesizeICMPv4FragNeeded(nil, p, info, routerIP, ShapedVQUICBudget); err != ErrNotICMPError {
			t.Fatalf("ICMP type %d err = %v, want ErrNotICMPError", icmpType, err)
		}
	}

	// Echo Request (type 8) is still eligible for PMTUD Fragmentation Needed.
	echoPkt, echoInfo := buildICMP(src, dst, 8)
	if _, err := SynthesizeICMPv4FragNeeded(nil, echoPkt, echoInfo, routerIP, ShapedVQUICBudget); err != nil {
		t.Fatalf("ICMP echo request should be eligible: %v", err)
	}

	// Multicast and limited broadcast DstIP must be rejected.
	for _, badDst := range []netip.Addr{
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("239.255.255.250"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("0.0.0.0"),
	} {
		p := buildIPv4TCPSYN(ipv4TCPSYNSpec{
			src: src, dst: badDst, srcPort: 12345, dstPort: 443,
			mss: 1212, includeMSS: true, payload: bytes.Repeat([]byte{0x22}, 64),
		})
		info, err := Parse(p)
		if err != nil {
			t.Fatalf("Parse(badDst %v): %v", badDst, err)
		}
		if _, err := SynthesizeICMPv4FragNeeded(nil, p, info, routerIP, ShapedVQUICBudget); err != ErrNotICMPError {
			t.Fatalf("dst %v err = %v, want ErrNotICMPError", badDst, err)
		}
	}
}
