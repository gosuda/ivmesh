package cryptokey

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func makePacket(src, dst netip.Addr, sport, dport uint16, flags uint8) ([]byte, l3.PacketInfo) {
	if src.Is4() {
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], 40)
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
		pkt[8] = 64
		pkt[9] = l3.ProtoTCP
		s4 := src.As4()
		d4 := dst.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], l3.ComputeChecksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[20:22], sport)
		binary.BigEndian.PutUint16(pkt[22:24], dport)
		pkt[32] = 0x50
		pkt[33] = flags
		info, err := l3.Parse(pkt)
		if err != nil {
			panic(err)
		}
		return pkt, info
	}
	pkt := make([]byte, 60)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 20)
	pkt[6] = l3.ProtoTCP
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	pkt[52] = 0x50
	pkt[53] = flags
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	return pkt, info
}

type fourRuleTestEnv struct {
	router   *Router
	ct       *acl.ConnTrack
	local    *LocalContext
	peer     *PeerCertView
	exitPeer *PeerCertView
	localIP  netip.Addr
	peerIP   netip.Addr
	peerID   [16]byte
	exitID   [16]byte
}

func TestFourRuleIngressCryptokeyRouting(t *testing.T) {
	localIP := netip.MustParseAddr("10.240.0.10")
	peerID := [16]byte{0xaa}
	peerIP := netip.MustParseAddr("10.240.0.20")
	exitID := [16]byte{0xee}
	exitIP := netip.MustParseAddr("10.240.0.30")

	env := fourRuleTestEnv{
		router:  NewRouter(),
		ct:      acl.NewConnTrack(64),
		localIP: localIP,
		peerIP:  peerIP,
		peerID:  peerID,
		exitID:  exitID,
		local: &LocalContext{
			LocalNodeID:      [16]byte{0x01},
			LocalMeshIPv4:    localIP,
			LocalTags:        []string{"tag:workstation"},
			MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
			ActiveExitNodeID: exitID,
		},
		peer: &PeerCertView{
			NodeID:   peerID,
			MeshIPv4: peerIP,
			Tags:     []string{"tag:gw", "tag:trusted"},
			ApprovedInteropZones: []InteropZoneRoute{
				{Name: "interop-ts", Prefix: netip.MustParsePrefix("100.64.0.0/10")},
			},
			ApprovedSubnetRoutes: []SubnetRoute{
				{Prefix: netip.MustParsePrefix("10.42.0.0/16"), NoSNAT: false},
				{Prefix: netip.MustParsePrefix("10.43.0.0/16"), NoSNAT: true},
			},
		},
		exitPeer: &PeerCertView{
			NodeID:       exitID,
			MeshIPv4:     exitIP,
			Tags:         []string{"tag:exit"},
			IsExitNodeV4: true,
		},
	}

	assertRuleMeshPeerAndSpoof(t, env)
	assertRuleInteropAndSubnetRoutes(t, env)
	assertRuleExitNodeReturn(t, env)
	assertUnauthorizedDstDrop(t, env)
}

func assertRuleMeshPeerAndSpoof(t *testing.T, env fourRuleTestEnv) {
	t.Helper()
	// Peer's own MeshIP keeps peer's NodeID tags.
	p1, i1 := makePacket(env.peerIP, env.localIP, 50000, 443, l3.TCPFlagSYN)
	v1 := env.router.ClassifyIngress(env.peer, env.local, env.ct, p1, i1)
	if !v1.Allowed || v1.SourceClass != ClassMeshPeer || len(v1.SrcPrincipal.Tags) != 2 {
		t.Fatalf("Rule 1 verdict = %+v", v1)
	}

	// Spoofed peer IP (another mesh node 10.240.0.99) drops and increments spoof counter.
	pSpoof, iSpoof := makePacket(netip.MustParseAddr("10.240.0.99"), env.localIP, 50000, 443, l3.TCPFlagSYN)
	vSpoof := env.router.ClassifyIngress(env.peer, env.local, env.ct, pSpoof, iSpoof)
	if vSpoof.Allowed || env.router.SpoofDrops() != 1 {
		t.Fatalf("Spoof verdict = %+v, drops = %d", vSpoof, env.router.SpoofDrops())
	}
}

func assertRuleInteropAndSubnetRoutes(t *testing.T, env fourRuleTestEnv) {
	t.Helper()
	// ApprovedInteropZone strips NodeID tags and sets Zone="zone:interop-ts".
	p2, i2 := makePacket(netip.MustParseAddr("100.64.1.5"), env.localIP, 50001, 22, l3.TCPFlagSYN)
	v2 := env.router.ClassifyIngress(env.peer, env.local, env.ct, p2, i2)
	if !v2.Allowed || v2.SourceClass != ClassInteropZone || v2.SrcPrincipal.Zone != "zone:interop-ts" || len(v2.SrcPrincipal.Tags) != 0 {
		t.Fatalf("Rule 2 verdict = %+v", v2)
	}

	// ApprovedSubnetRoute with noSnat:true allows unsolicited inbound with subnet selector.
	p3a, i3a := makePacket(netip.MustParseAddr("10.43.1.5"), env.localIP, 50002, 443, l3.TCPFlagSYN)
	v3a := env.router.ClassifyIngress(env.peer, env.local, env.ct, p3a, i3a)
	if !v3a.Allowed || v3a.SourceClass != ClassSubnetRouteNoSNAT || v3a.SrcPrincipal.SubnetSelector != "10.43.0.0/16" {
		t.Fatalf("Rule 3a verdict = %+v", v3a)
	}

	// ApprovedSubnetRoute with noSnat:false drops unsolicited inbound and allows ConnTrack return.
	subHost := netip.MustParseAddr("10.42.1.5")
	p3bUnsol, i3bUnsol := makePacket(subHost, env.localIP, 443, 51000, l3.TCPFlagSYN)
	if v := env.router.ClassifyIngress(env.peer, env.local, env.ct, p3bUnsol, i3bUnsol); v.Allowed {
		t.Fatalf("Rule 3b unsolicited should drop: %+v", v)
	}
	_, outSubInfo := makePacket(env.localIP, subHost, 51000, 443, l3.TCPFlagSYN)
	env.ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: env.peerID}, outSubInfo)
	p3bRet, i3bRet := makePacket(subHost, env.localIP, 443, 51000, l3.TCPFlagSYN|l3.TCPFlagACK)
	v3bRet := env.router.ClassifyIngress(env.peer, env.local, env.ct, p3bRet, i3bRet)
	if !v3bRet.Allowed || v3bRet.SourceClass != ClassSubnetRouteReturn || !v3bRet.ReturnMatched {
		t.Fatalf("Rule 3b return verdict = %+v", v3bRet)
	}
}

func assertRuleExitNodeReturn(t *testing.T, env fourRuleTestEnv) {
	t.Helper()
	publicHost := netip.MustParseAddr("93.184.216.34")
	p4Unsol, i4Unsol := makePacket(publicHost, env.localIP, 443, 52000, l3.TCPFlagSYN)
	if v := env.router.ClassifyIngress(env.exitPeer, env.local, env.ct, p4Unsol, i4Unsol); v.Allowed {
		t.Fatalf("Rule 4 unsolicited public packet should drop: %+v", v)
	}
	_, outPubInfo := makePacket(env.localIP, publicHost, 52000, 443, l3.TCPFlagSYN)
	env.ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: env.exitID}, outPubInfo)
	p4Ret, i4Ret := makePacket(publicHost, env.localIP, 443, 52000, l3.TCPFlagSYN|l3.TCPFlagACK)
	v4Ret := env.router.ClassifyIngress(env.exitPeer, env.local, env.ct, p4Ret, i4Ret)
	if !v4Ret.Allowed || v4Ret.SourceClass != ClassExitNodeReturn || !v4Ret.ReturnMatched {
		t.Fatalf("Rule 4 return verdict = %+v", v4Ret)
	}

	// Compromised Exit Node spoofing private/IMDS/mesh IP must drop even if ConnTrack had an entry.
	for _, badSrc := range []string{"10.240.0.99", "127.0.0.1", "169.254.169.254", "192.168.1.1", "100.64.0.5"} {
		badAddr := netip.MustParseAddr(badSrc)
		_, fakeOut := makePacket(env.localIP, badAddr, 53000, 80, l3.TCPFlagSYN)
		env.ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: env.exitID}, fakeOut)
		pBad, iBad := makePacket(badAddr, env.localIP, 80, 53000, l3.TCPFlagSYN|l3.TCPFlagACK)
		if v := env.router.ClassifyIngress(env.exitPeer, env.local, env.ct, pBad, iBad); v.Allowed {
			t.Fatalf("compromised Exit Node spoofed %s and was allowed: %+v", badSrc, v)
		}
	}
}

func assertUnauthorizedDstDrop(t *testing.T, env fourRuleTestEnv) {
	t.Helper()
	pBadDst, iBadDst := makePacket(env.peerIP, netip.MustParseAddr("10.240.0.99"), 50000, 443, l3.TCPFlagSYN)
	vBadDst := env.router.ClassifyIngress(env.peer, env.local, env.ct, pBadDst, iBadDst)
	if vBadDst.Allowed || env.router.DstDrops() != 1 {
		t.Fatalf("unauthorized dst verdict = %+v, dstDrops = %d", vBadDst, env.router.DstDrops())
	}
}

func TestUnauthorizedDstDoesNotMutateOrPromoteConnTrack(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	router := NewRouter()
	ct := acl.NewConnTrack(64)
	ct.SetClock(func() time.Time { return now })

	localIP := netip.MustParseAddr("10.240.0.10")
	otherIP := netip.MustParseAddr("10.240.0.99")
	exitID := [16]byte{0xee}
	publicHost := netip.MustParseAddr("93.184.216.34")

	local := &LocalContext{
		LocalNodeID:      [16]byte{0x01},
		LocalMeshIPv4:    localIP,
		MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		ActiveExitNodeID: exitID,
	}
	exitPeer := &PeerCertView{
		NodeID:       exitID,
		MeshIPv4:     netip.MustParseAddr("10.240.0.30"),
		IsExitNodeV4: true,
	}

	// Record a half-open (60s) outbound TCP SYN to publicHost via exitID.
	outPkt, outInfo := makePacket(localIP, publicHost, 54000, 443, l3.TCPFlagSYN)
	ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: exitID}, outInfo)

	// Craft an ICMPv4 error from publicHost embedding outPkt, but addressed to
	// unauthorized outer dstIP (otherIP != localIP).
	icmpErr, err := l3.SynthesizeICMPv4FragNeeded(nil, outPkt, outInfo, publicHost, l3.ShapedVQUICBudget)
	if err != nil {
		t.Fatalf("SynthesizeICMPv4FragNeeded: %v", err)
	}
	o4 := otherIP.As4()
	copy(icmpErr[16:20], o4[:])
	binary.BigEndian.PutUint16(icmpErr[10:12], 0)
	binary.BigEndian.PutUint16(icmpErr[10:12], l3.ComputeChecksum(icmpErr[:20]))
	icmpInfo, err := l3.Parse(icmpErr)
	if err != nil {
		t.Fatalf("Parse(icmpErr): %v", err)
	}

	// Advance 45s (still within 60s half-open timeout) and deliver unauthorized-dst ICMP error.
	now = now.Add(45 * time.Second)
	v := router.ClassifyIngress(exitPeer, local, ct, icmpErr, icmpInfo)
	if v.Allowed || v.DestClass != DstDrop || router.DstDrops() != 1 {
		t.Fatalf("expected unauthorized dst drop, got %+v dstDrops=%d", v, router.DstDrops())
	}

	// Advance 20s more (total 65s > 60s half-open): if unauthorized-dst packet had
	// refreshed ConnTrack, entry would still be alive; it MUST be expired now.
	now = now.Add(20 * time.Second)
	retPkt, retInfo := makePacket(publicHost, localIP, 443, 54000, l3.TCPFlagSYN|l3.TCPFlagACK)
	if ct.MatchReturn(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: exitID}, retPkt, retInfo) {
		t.Fatal("unauthorized-dst packet mutated/refreshed ConnTrack entry")
	}

	// Verify spoofed srcIP with unauthorized dstIP still increments spoofDrops.
	spoofPkt, spoofInfo := makePacket(netip.MustParseAddr("10.240.0.77"), otherIP, 12345, 443, l3.TCPFlagSYN)
	vs := router.ClassifyIngress(exitPeer, local, ct, spoofPkt, spoofInfo)
	if vs.Allowed || router.SpoofDrops() != 1 {
		t.Fatalf("expected spoofDrop for spoofed src + bad dst, got %+v spoofDrops=%d", vs, router.SpoofDrops())
	}
}
