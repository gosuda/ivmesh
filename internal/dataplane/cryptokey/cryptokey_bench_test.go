package cryptokey

import (
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func setupBenchCryptokey() (*Router, *PeerCertView, *PeerCertView, *LocalContext, *acl.ConnTrack) {
	router := NewRouter()
	ct := acl.NewConnTrack(1024)
	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ct.SetClock(func() time.Time { return fixedNow })

	peerID := [16]byte{0xaa, 0x01}
	exitID := [16]byte{0xee, 0x02}
	local := &LocalContext{
		LocalNodeID:      [16]byte{0x01, 0x02},
		LocalMeshIPv4:    netip.MustParseAddr("10.240.0.10"),
		LocalMeshIPv6:    netip.MustParseAddr("fd11:2233:4455::10"),
		LocalTags:        []string{"tag:workstation"},
		MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16"), netip.MustParsePrefix("fd11:2233:4455::/48")},
		ActiveExitNodeID: exitID,
	}
	peer := &PeerCertView{
		NodeID:   peerID,
		MeshIPv4: netip.MustParseAddr("10.240.0.20"),
		MeshIPv6: netip.MustParseAddr("fd11:2233:4455::20"),
		Tags:     []string{"tag:api", "tag:trusted"},
		ApprovedSubnetRoutes: []SubnetRoute{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), NoSNAT: false},
			{Prefix: netip.MustParsePrefix("10.43.0.0/16"), NoSNAT: true},
		},
	}
	exitPeer := &PeerCertView{
		NodeID:       exitID,
		MeshIPv4:     netip.MustParseAddr("10.240.0.30"),
		Tags:         []string{"tag:exit"},
		IsExitNodeV4: true,
	}
	return router, peer, exitPeer, local, ct
}

func BenchmarkClassifyIngressAllowed(b *testing.B) {
	router, peer, _, local, ct := setupBenchCryptokey()
	pkt, info := makePacket(peer.MeshIPv4, local.LocalMeshIPv4, 50000, 443, l3.TCPFlagACK)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v := router.ClassifyIngress(peer, local, ct, pkt, info)
		if !v.Allowed || v.SourceClass != ClassMeshPeer {
			b.Fatalf("unexpected verdict: %+v", v)
		}
	}
}

func BenchmarkClassifyIngressReturnFlow(b *testing.B) {
	router, _, exitPeer, local, ct := setupBenchCryptokey()
	publicHost := netip.MustParseAddr("93.184.216.34")
	_, outInfo := makePacket(local.LocalMeshIPv4, publicHost, 52000, 443, l3.TCPFlagSYN)
	ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: exitPeer.NodeID}, outInfo)

	retPkt, retInfo := makePacket(publicHost, local.LocalMeshIPv4, 443, 52000, l3.TCPFlagACK)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v := router.ClassifyIngress(exitPeer, local, ct, retPkt, retInfo)
		if !v.Allowed || v.SourceClass != ClassExitNodeReturn || !v.ReturnMatched {
			b.Fatalf("unexpected return verdict: %+v", v)
		}
	}
}

func BenchmarkClassifyIngressSpoofDrop(b *testing.B) {
	router, peer, _, local, ct := setupBenchCryptokey()
	spoofPkt, spoofInfo := makePacket(netip.MustParseAddr("10.240.0.99"), local.LocalMeshIPv4, 50000, 443, l3.TCPFlagSYN)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v := router.ClassifyIngress(peer, local, ct, spoofPkt, spoofInfo)
		if v.Allowed || v.SourceClass != ClassDrop {
			b.Fatalf("expected spoof drop, got %+v", v)
		}
	}
}
