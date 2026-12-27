package l3

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildBenchIPv4UDP(src, dst netip.Addr, srcPort, dstPort uint16, payloadLen int) []byte {
	udpLen := 8 + payloadLen
	totalLen := 20 + udpLen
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
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	info, err := Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[26:28], ComputeUDPChecksum(pkt, info))
	return pkt
}

func buildBenchIPv6UDP(src, dst netip.Addr, srcPort, dstPort uint16, payloadLen int) []byte {
	udpLen := 8 + payloadLen
	totalLen := 40 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = ProtoUDP
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	info, err := Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[46:48], ComputeUDPChecksum(pkt, info))
	return pkt
}

func BenchmarkParseIPv4(b *testing.B) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	pkt := buildBenchIPv4UDP(src, dst, 42000, 443, 1200)

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	var sink uint16
	for i := 0; i < b.N; i++ {
		info, err := Parse(pkt)
		if err != nil {
			b.Fatal(err)
		}
		sink ^= info.DstPort
	}
	_ = sink
}

func BenchmarkParseIPv6(b *testing.B) {
	src := netip.MustParseAddr("fd11:2233:4455::10")
	dst := netip.MustParseAddr("fd11:2233:4455::20")
	pkt := buildBenchIPv6UDP(src, dst, 42000, 443, 1200)

	b.ReportAllocs()
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	var sink uint16
	for i := 0; i < b.N; i++ {
		info, err := Parse(pkt)
		if err != nil {
			b.Fatal(err)
		}
		sink ^= info.DstPort
	}
	_ = sink
}

func BenchmarkClampTCPMSSIPv4(b *testing.B) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	template := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 40000, dstPort: 443, mss: 1460, includeMSS: true,
	})
	info, err := Parse(template)
	if err != nil {
		b.Fatal(err)
	}
	work := make([]byte, len(template))

	b.ReportAllocs()
	b.SetBytes(int64(len(template)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(work, template)
		_, mod, err := ClampTCPMSS(work, info, ShapedVQUICBudget, DefaultTUNMTU)
		if err != nil || !mod {
			b.Fatalf("ClampTCPMSS: mod=%v err=%v", mod, err)
		}
	}
}

func BenchmarkClampTCPMSSIPv6Insert(b *testing.B) {
	src := netip.MustParseAddr("fd11:2233:4455::10")
	dst := netip.MustParseAddr("fd11:2233:4455::20")
	extraOpt := []byte{4, 2, 1, 1}
	tfoData := []byte("GET / HTTP/1.1\r\nHost: mesh\r\n\r\n")
	template := buildIPv6TCPSYN(ipv6TCPSYNSpec{
		src: src, dst: dst, srcPort: 50000, dstPort: 443, extraOpts: extraOpt, tfoPayload: tfoData,
	})
	info, err := Parse(template)
	if err != nil {
		b.Fatal(err)
	}
	workBuf := make([]byte, len(template), len(template)+16)

	b.ReportAllocs()
	b.SetBytes(int64(len(template) + 4))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		work := workBuf[:len(template)]
		copy(work, template)
		out, mod, err := ClampTCPMSS(work, info, ShapedVQUICBudget, DefaultTUNMTU)
		if err != nil || !mod || len(out) != len(template)+4 {
			b.Fatalf("ClampTCPMSS IPv6 insert: len=%d mod=%v err=%v", len(out), mod, err)
		}
	}
}

func BenchmarkSynthesizeICMPv4FragNeeded(b *testing.B) {
	src := netip.MustParseAddr("10.240.0.10")
	dst := netip.MustParseAddr("10.240.0.20")
	routerIP := netip.MustParseAddr("10.240.0.1")
	orig := buildIPv4TCPSYN(ipv4TCPSYNSpec{
		src: src, dst: dst, srcPort: 12345, dstPort: 443,
		mss: 1212, includeMSS: true, payload: bytes.Repeat([]byte{0xab}, 1100),
	})
	origInfo, err := Parse(orig)
	if err != nil {
		b.Fatal(err)
	}
	var dstBuf [128]byte
	sample, err := SynthesizeICMPv4FragNeeded(dstBuf[:0], orig, origInfo, routerIP, ShapedVQUICBudget)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(sample)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := SynthesizeICMPv4FragNeeded(dstBuf[:0], orig, origInfo, routerIP, ShapedVQUICBudget)
		if err != nil || len(out) != len(sample) {
			b.Fatalf("SynthesizeICMPv4FragNeeded: len=%d err=%v", len(out), err)
		}
	}
}
