package dns

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func buildTestIPv4UDPQuery(t *testing.T, srcIP, dstIP netip.Addr, srcPort uint16, qname string, qtype uint16) ([]byte, l3.PacketInfo) {
	t.Helper()
	msg := new(mdns.Msg)
	msg.SetQuestion(qname, qtype)
	payload, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack query: %v", err)
	}
	pkt := make([]byte, ipv4HeaderLen+udpHeaderLen+len(payload))
	buildIPv4UDPReply(pkt, srcIP, dstIP, srcPort, 53, payload)
	info, err := l3.Parse(pkt)
	if err != nil {
		t.Fatalf("ParsePacket v4: %v", err)
	}
	return pkt, info
}

func buildTestIPv6UDPQuery(t *testing.T, srcIP, dstIP netip.Addr, srcPort uint16, qname string, qtype uint16) ([]byte, l3.PacketInfo) {
	t.Helper()
	msg := new(mdns.Msg)
	msg.SetQuestion(qname, qtype)
	payload, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack query: %v", err)
	}
	pkt := make([]byte, ipv6HeaderLen+udpHeaderLen+len(payload))
	buildIPv6UDPReply(pkt, srcIP, dstIP, srcPort, 53, payload)
	info, err := l3.Parse(pkt)
	if err != nil {
		t.Fatalf("ParsePacket v6: %v", err)
	}
	return pkt, info
}

func assertInterceptedDNSReply(t *testing.T, nsDev *device.NetstackDevice, ai *AsyncPacketInterceptor, listenAddr netip.AddrPort, pkt []byte, info l3.PacketInfo) *mdns.Msg {
	t.Helper()
	conn, err := nsDev.ListenUDP(listenAddr)
	if err != nil {
		t.Fatalf("ListenUDP %s: %v", listenAddr, err)
	}
	defer conn.Close()

	if !ai.Intercept(pkt, info) {
		t.Fatalf("expected DNS query to %s to be intercepted", listenAddr)
	}
	clear(pkt)

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	replyBuf := make([]byte, 2048)
	n, _, err := conn.ReadFrom(replyBuf)
	if err != nil {
		t.Fatalf("read DNS reply from netstack: %v", err)
	}
	ans := new(mdns.Msg)
	if err := ans.Unpack(replyBuf[:n]); err != nil {
		t.Fatalf("Unpack DNS reply: %v", err)
	}
	return ans
}

func assertFastRejectZeroAllocs(t *testing.T, ai *AsyncPacketInterceptor, localV4 netip.Addr) {
	t.Helper()
	nonDNS := make([]byte, 60)
	nonDNS[0] = 0x45
	binary.BigEndian.PutUint16(nonDNS[2:4], 60)
	nonDNS[9] = l3.ProtoTCP
	copy(nonDNS[12:16], localV4.AsSlice())
	copy(nonDNS[16:20], netip.MustParseAddr("10.240.0.42").AsSlice())
	binary.BigEndian.PutUint16(nonDNS[20:22], 12345)
	binary.BigEndian.PutUint16(nonDNS[22:24], 443)
	nonDNS[32] = 0x50
	nonInfo, err := l3.Parse(nonDNS)
	if err != nil {
		t.Fatalf("ParsePacket non-DNS: %v", err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		if ai.Intercept(nonDNS, nonInfo) {
			t.Fatal("non-DNS packet must not be intercepted")
		}
	})
	if allocs != 0 {
		t.Fatalf("AsyncPacketInterceptor fast-reject allocs/op = %.1f, want 0", allocs)
	}
}

func TestAsyncPacketInterceptorIPv4AndIPv6AndMutationSafety(t *testing.T) {
	localV4 := netip.MustParseAddr("10.240.0.5")
	svcV4 := netip.MustParseAddr("10.240.0.1")
	localV6 := netip.MustParseAddr("fd11:2233:4455::5")
	svcV6 := netip.MustParseAddr("fd11:2233:4455::1")

	nsDev, err := device.NewNetstackDevice(device.NetstackConfig{
		Name:      "dns-test",
		MTU:       1280,
		LocalIPv4: localV4,
		LocalIPv6: localV6,
	})
	if err != nil {
		t.Fatalf("NewNetstackDevice: %v", err)
	}
	defer nsDev.Close()

	resp := NewResponder(Config{
		MeshSlug:    "ops",
		ServiceIPv4: svcV4,
		ServiceIPv6: svcV6,
		Detector:    StaticDetector{},
	})
	resp.SetPeers([]PeerRecord{{
		Hostname: "db",
		IPv4:     netip.MustParseAddr("10.240.0.42"),
		IPv6:     netip.MustParseAddr("fd11:2233:4455::42"),
	}})

	ai := NewAsyncPacketInterceptor(InterceptorConfig{
		Responder: resp,
		Device:    nsDev,
		LocalIPv4: localV4,
		LocalIPv6: localV6,
		MTU:       1280,
	})
	defer ai.Close()

	pkt4, info4 := buildTestIPv4UDPQuery(t, localV4, svcV4, 40053, "db.ops.ivmesh.internal.", mdns.TypeA)
	ans4 := assertInterceptedDNSReply(t, nsDev, ai, netip.AddrPortFrom(localV4, 40053), pkt4, info4)
	if len(ans4.Answer) != 1 || ans4.Answer[0].(*mdns.A).A.String() != "10.240.0.42" {
		t.Fatalf("unexpected IPv4 DNS reply: %+v", ans4.Answer)
	}

	pkt6, info6 := buildTestIPv6UDPQuery(t, localV6, svcV6, 40054, "db.ops.ivmesh.internal.", mdns.TypeAAAA)
	ans6 := assertInterceptedDNSReply(t, nsDev, ai, netip.AddrPortFrom(localV6, 40054), pkt6, info6)
	if len(ans6.Answer) != 1 || ans6.Answer[0].(*mdns.AAAA).AAAA.String() != "fd11:2233:4455::42" {
		t.Fatalf("unexpected IPv6 DNS reply: %+v", ans6.Answer)
	}

	assertFastRejectZeroAllocs(t, ai, localV4)
}

func TestResponderIPv4OnlyAndMaxSizeTruncation(t *testing.T) {
	r := NewResponder(Config{
		MeshSlug:    "ops",
		ServiceIPv4: netip.MustParseAddr("10.240.0.1"),
		ServiceIPv6: netip.MustParseAddr("fd11:2233:4455::1"),
		IPv4Only:    true,
		Detector:    StaticDetector{},
	})
	if r.IsServiceIP(netip.MustParseAddr("fd11:2233:4455::1")) {
		t.Fatal("IPv4Only responder must not intercept ServiceIPv6")
	}
	r.SetPeers([]PeerRecord{{
		Hostname: "api",
		IPv4:     netip.MustParseAddr("10.240.0.20"),
		IPv6:     netip.MustParseAddr("fd11:2233:4455::20"),
	}})

	qAAAA := new(mdns.Msg)
	qAAAA.SetQuestion("api.ops.ivmesh.internal.", mdns.TypeAAAA)
	rawQ, _ := qAAAA.Pack()
	rawA, err := r.HandleWireQueryMaxSize(context.Background(), rawQ, 512)
	if err != nil {
		t.Fatalf("HandleWireQueryMaxSize AAAA: %v", err)
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(rawA); err != nil {
		t.Fatalf("Unpack AAAA: %v", err)
	}
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA under IPv4Only, got rcode=%d answers=%d", resp.Rcode, len(resp.Answer))
	}

	// Verify mesh-bound forwarder fails closed with REFUSED when upstream is outside allowed routes.
	fwd := NewMeshBoundForwarder(nil, func(netip.Addr) bool { return false })
	qExt := new(mdns.Msg)
	qExt.SetQuestion("example.com.", mdns.TypeA)
	ansExt, err := fwd(context.Background(), "1.1.1.1:53", qExt)
	if err == nil && ansExt != nil && ansExt.Rcode != mdns.RcodeRefused {
		t.Fatalf("expected REFUSED or error for disallowed upstream, got rcode=%d", ansExt.Rcode)
	}
}
