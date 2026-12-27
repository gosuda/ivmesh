package acl

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func makeTCPPacket(src, dst netip.Addr, sport, dport uint16, flags uint8) ([]byte, l3.PacketInfo) {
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

func TestPolicyDenyOverridesAllowAndInteropDowngrade(t *testing.T) {
	spec := PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{
			{
				ID:     "db-read",
				Src:    []string{"tag:api"},
				Dst:    []string{"tag:pg"},
				Proto:  "tcp",
				Ports:  []string{"5432"},
				Action: ActionAllow,
			},
			{
				ID:     "deny-bad-api",
				Src:    []string{"node:bad-api"},
				Dst:    []string{"tag:pg"},
				Proto:  "tcp",
				Ports:  []string{"5432"},
				Action: ActionDeny,
			},
			{
				ID:                    "corp-bridge",
				Src:                   []string{"tag:ops-admin"},
				Dst:                   []string{"zone:interop-ts"},
				Proto:                 "tcp",
				Ports:                 []string{"22", "443"},
				Action:                ActionAllow,
				AllowInteropDowngrade: true,
			},
			{
				ID:                    "unsafe-bridge-no-flag",
				Src:                   []string{"tag:api"},
				Dst:                   []string{"zone:interop-ts"},
				Proto:                 "tcp",
				Ports:                 []string{"22"},
				Action:                ActionAllow,
				AllowInteropDowngrade: false,
			},
		},
		Assertions: []AssertionSpec{
			{Src: "tag:api", Dst: "tag:pg:5432", Proto: "tcp", Expect: ActionAllow},
			{Src: "tag:api", Dst: "zone:interop-ts:22", Proto: "tcp", Expect: ActionDeny},
			{Src: "tag:ops-admin", Dst: "zone:interop-ts:443", Proto: "tcp", Expect: ActionAllow},
			{Src: "tag:ops-admin", Dst: "zone:interop-ts:80", Proto: "tcp", Expect: ActionDeny},
		},
	}

	compiled, err := Compile(spec)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Explicit deny overrides allow for node:bad-api even though it also has tag:api.
	dec := compiled.Evaluate(
		Principal{NodeID: "bad-api", Tags: []string{"tag:api"}},
		Principal{Tags: []string{"tag:pg"}},
		l3.ProtoTCP,
		5432,
	)
	if dec.Allowed || dec.MatchedRuleID != "deny-bad-api" {
		t.Fatalf("deny override decision = %+v, want deny by deny-bad-api", dec)
	}

	// Assertions evaluation.
	results := EvaluateAssertions(compiled, spec.Assertions)
	for _, r := range results {
		if !r.Passed || r.Err != nil {
			t.Fatalf("assertion %d failed: %+v", r.Index, r)
		}
	}
}

type connTrackTestEnv struct {
	ct      *ConnTrack
	now     *time.Time
	peerA   OwnerBinding
	peerB   OwnerBinding
	ipLocal netip.Addr
	ipPeer  netip.Addr
}

func TestConnTrackLifecycleLRUExpiryRelatedICMPAndRevocation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ct := NewConnTrack(3)
	ct.SetClock(func() time.Time { return now })

	env := connTrackTestEnv{
		ct:      ct,
		now:     &now,
		peerA:   OwnerBinding{PeerNodeID: [16]byte{1}},
		peerB:   OwnerBinding{PeerNodeID: [16]byte{2}},
		ipLocal: netip.MustParseAddr("10.240.0.10"),
		ipPeer:  netip.MustParseAddr("10.240.0.20"),
	}

	assertConnTrackTCPAndRelatedICMP(t, env)
	assertConnTrackLRUAndEvictPeer(t, env)
}

func assertConnTrackTCPAndRelatedICMP(t *testing.T, env connTrackTestEnv) {
	t.Helper()
	// Outbound TCP SYN starts half-open (60s timeout).
	synPkt, synInfo := makeTCPPacket(env.ipLocal, env.ipPeer, 40000, 443, l3.TCPFlagSYN)
	env.ct.Record(DirOutbound, env.peerA, synInfo)

	// Wrong peer cannot match peerA's ConnTrack entry.
	synAckPkt, synAckInfo := makeTCPPacket(env.ipPeer, env.ipLocal, 443, 40000, l3.TCPFlagSYN|l3.TCPFlagACK)
	if env.ct.MatchReturn(DirOutbound, env.peerB, synAckPkt, synAckInfo) {
		t.Fatal("wrong peer matched peerA ConnTrack entry")
	}

	// Matching SYN-ACK from peerA transitions entry to established (15m timeout).
	*env.now = env.now.Add(30 * time.Second)
	if !env.ct.MatchReturn(DirOutbound, env.peerA, synAckPkt, synAckInfo) {
		t.Fatal("SYN-ACK did not match outbound flow")
	}

	// After 10 minutes (exceeds 60s half-open, within 15m established), still alive.
	*env.now = env.now.Add(10 * time.Minute)
	if !env.ct.MatchReturn(DirOutbound, env.peerA, synAckPkt, synAckInfo) {
		t.Fatal("established TCP flow expired prematurely")
	}

	// Related ICMPv4 Fragmentation Needed error from peerA matches outbound flow.
	icmpErr, err := l3.SynthesizeICMPv4FragNeeded(nil, synPkt, synInfo, env.ipPeer, 1046)
	if err != nil {
		t.Fatal(err)
	}
	icmpInfo, err := l3.Parse(icmpErr)
	if err != nil {
		t.Fatal(err)
	}
	if !env.ct.MatchReturn(DirOutbound, env.peerA, icmpErr, icmpInfo) {
		t.Fatal("related ICMPv4 error did not match active outbound flow")
	}
	if env.ct.MatchReturn(DirOutbound, env.peerB, icmpErr, icmpInfo) {
		t.Fatal("wrong peer matched related ICMP error")
	}

	// After 16 minutes idle, flow expires.
	*env.now = env.now.Add(16 * time.Minute)
	if env.ct.MatchReturn(DirOutbound, env.peerA, synAckPkt, synAckInfo) {
		t.Fatal("expired flow still matched")
	}
}

func assertConnTrackLRUAndEvictPeer(t *testing.T, env connTrackTestEnv) {
	t.Helper()
	// LRU eviction at capacity 3.
	for port := uint16(1000); port < 1004; port++ {
		_, info := makeTCPPacket(env.ipLocal, env.ipPeer, port, 80, l3.TCPFlagSYN)
		env.ct.Record(DirOutbound, env.peerA, info)
	}
	if env.ct.Len() != 3 {
		t.Fatalf("Len = %d, want 3", env.ct.Len())
	}
	p1000, i1000 := makeTCPPacket(env.ipPeer, env.ipLocal, 80, 1000, l3.TCPFlagSYN|l3.TCPFlagACK)
	if env.ct.MatchReturn(DirOutbound, env.peerA, p1000, i1000) {
		t.Fatal("LRU oldest entry (port 1000) should have been evicted")
	}
	p1003, i1003 := makeTCPPacket(env.ipPeer, env.ipLocal, 80, 1003, l3.TCPFlagSYN|l3.TCPFlagACK)
	if !env.ct.MatchReturn(DirOutbound, env.peerA, p1003, i1003) {
		t.Fatal("most recent entry (port 1003) should remain")
	}

	// EvictPeer removes all entries for revoked peer immediately.
	_, infoB := makeTCPPacket(env.ipLocal, env.ipPeer, 2000, 80, l3.TCPFlagSYN)
	env.ct.Record(DirOutbound, env.peerB, infoB)
	if n := env.ct.EvictPeer(env.peerA.PeerNodeID); n == 0 {
		t.Fatalf("EvictPeer(peerA) removed %d, want >0", n)
	}
	if env.ct.MatchReturn(DirOutbound, env.peerA, p1003, i1003) {
		t.Fatal("revoked peerA entry survived EvictPeer")
	}
	p2000, i2000 := makeTCPPacket(env.ipPeer, env.ipLocal, 80, 2000, l3.TCPFlagSYN|l3.TCPFlagACK)
	if !env.ct.MatchReturn(DirOutbound, env.peerB, p2000, i2000) {
		t.Fatal("peerB entry was wrongly evicted")
	}
}

func TestBidirectionalSenderPreFilter(t *testing.T) {
	// Policy allows only tag:client -> tag:server:443 (NOT server -> client).
	policy, err := Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{
			{
				ID:     "client-to-server",
				Src:    []string{"tag:client"},
				Dst:    []string{"tag:server"},
				Proto:  "tcp",
				Ports:  []string{"443"},
				Action: ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ct := NewConnTrack(64)
	owner := OwnerBinding{PeerNodeID: [16]byte{9}}
	clientIP := netip.MustParseAddr("10.240.0.11")
	serverIP := netip.MustParseAddr("10.240.0.12")
	clientP := Principal{IP: clientIP, Tags: []string{"tag:client"}}
	serverP := Principal{IP: serverIP, Tags: []string{"tag:server"}}

	// Unsolicited server -> client packet is denied by sender pre-filter.
	unsolPkt, unsolInfo := makeTCPPacket(serverIP, clientIP, 443, 55000, l3.TCPFlagSYN)
	dec := CheckOutboundPreFilter(policy, ct, PacketCheck{
		Owner: owner, Src: serverP, Dst: clientP, Pkt: unsolPkt, Info: unsolInfo,
	})
	if dec.Allowed {
		t.Fatal("unsolicited server->client packet should be denied by sender pre-filter")
	}

	// Inbound client -> server SYN passes ACL and records DirInbound ConnTrack.
	inPkt, inInfo := makeTCPPacket(clientIP, serverIP, 55000, 443, l3.TCPFlagSYN)
	inDec := CheckInbound(policy, ct, PacketCheck{
		Owner: owner, Src: clientP, Dst: serverP, Pkt: inPkt, Info: inInfo,
	})
	if !inDec.Allowed {
		t.Fatalf("inbound client->server SYN should be allowed: %+v", inDec)
	}

	// Now server -> client SYN-ACK passes sender pre-filter via active inbound ConnTrack!
	repPkt, repInfo := makeTCPPacket(serverIP, clientIP, 443, 55000, l3.TCPFlagSYN|l3.TCPFlagACK)
	repDec := CheckOutboundPreFilter(policy, ct, PacketCheck{
		Owner: owner, Src: serverP, Dst: clientP, Pkt: repPkt, Info: repInfo,
	})
	if !repDec.Allowed || !repDec.FromConnTrack {
		t.Fatalf("server->client return packet should be allowed via ConnTrack: %+v", repDec)
	}
}

func TestPortScopedRuleDoesNotMatchNonTCPUDP(t *testing.T) {
	policy, err := Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{
			{
				ID:     "allow-443-any-proto",
				Src:    []string{"tag:client"},
				Dst:    []string{"tag:server"},
				Proto:  "any",
				Ports:  []string{"443"},
				Action: ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	src := Principal{Tags: []string{"tag:client"}}
	dst := Principal{Tags: []string{"tag:server"}}

	if dec := policy.Evaluate(src, dst, l3.ProtoTCP, 443); !dec.Allowed {
		t.Fatalf("TCP/443 should be allowed: %+v", dec)
	}
	if dec := policy.Evaluate(src, dst, l3.ProtoUDP, 443); !dec.Allowed {
		t.Fatalf("UDP/443 should be allowed: %+v", dec)
	}
	if dec := policy.Evaluate(src, dst, l3.ProtoICMP, 0); dec.Allowed {
		t.Fatalf("ICMP must not match port-scoped rule: %+v", dec)
	}
	if dec := policy.Evaluate(src, dst, l3.ProtoICMPv6, 0); dec.Allowed {
		t.Fatalf("ICMPv6 must not match port-scoped rule: %+v", dec)
	}
	if dec := policy.Evaluate(src, dst, 47, 443); dec.Allowed {
		t.Fatalf("GRE (proto 47) must not match port-scoped rule: %+v", dec)
	}
}

func TestIPv4MappedIPv6PrefixNormalizationAndRejection(t *testing.T) {
	// Valid IPv4-mapped IPv6 CIDR (bits >= 96) converts to IPv4 prefix.
	policy, err := Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{
			{
				ID:     "deny-mapped-v4",
				Src:    []string{"*"},
				Dst:    []string{"::ffff:10.240.0.0/112"},
				Proto:  "tcp",
				Ports:  []string{"443"},
				Action: ActionDeny,
			},
			{
				ID:     "allow-all",
				Src:    []string{"*"},
				Dst:    []string{"*"},
				Proto:  "tcp",
				Ports:  []string{"443"},
				Action: ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile valid mapped CIDR: %v", err)
	}
	dec := policy.Evaluate(
		Principal{IP: netip.MustParseAddr("10.1.0.1")},
		Principal{IP: netip.MustParseAddr("10.240.1.5")},
		l3.ProtoTCP,
		443,
	)
	if dec.Allowed || dec.MatchedRuleID != "deny-mapped-v4" {
		t.Fatalf("mapped IPv4 prefix did not deny 10.240.1.5: %+v", dec)
	}

	// Ambiguous IPv4-mapped IPv6 prefix (bits < 96) must be rejected at compile time.
	_, err = Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{
			{
				ID:     "ambiguous-mapped",
				Src:    []string{"*"},
				Dst:    []string{"::ffff:10.240.0.0/80"},
				Proto:  "tcp",
				Action: ActionAllow,
			},
		},
	})
	if err == nil {
		t.Fatal("expected compile error for ambiguous IPv4-mapped IPv6 prefix with bits < 96")
	}
}

func TestConnTrackForwardFastPathEpochInvalidationAndICMPGates(t *testing.T) {
	allowPol, err := Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules: []RuleSpec{{
			ID:     "allow-tcp-443",
			Src:    []string{"tag:client"},
			Dst:    []string{"tag:server"},
			Proto:  "tcp",
			Ports:  []string{"443"},
			Action: ActionAllow,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	denyPol := DefaultDenyPolicy()
	ct := NewConnTrack(64)

	clientIP := netip.MustParseAddr("10.240.0.10")
	serverIP := netip.MustParseAddr("10.240.0.20")
	clientP := Principal{IP: clientIP, Tags: []string{"tag:client"}}
	serverP := Principal{IP: serverIP, Tags: []string{"tag:server"}}
	owner := OwnerBinding{PeerNodeID: [16]byte{0x11}}
	pkt, info := makeTCPPacket(clientIP, serverIP, 55001, 443, l3.TCPFlagSYN)

	// First packet misses forward cache, evaluates ACL, and records epoch (1, 1, 1).
	dec1 := CheckOutboundPreFilter(allowPol, ct, PacketCheck{
		Owner: owner, Src: clientP, Dst: serverP, Pkt: pkt, Info: info,
		PolicyEpoch: 1, LocalCtxGen: 1, CertOrRouteGen: 1,
	})
	if !dec1.Allowed || dec1.FromConnTrack {
		t.Fatalf("first packet should evaluate ACL: %+v", dec1)
	}

	// Second packet with matching epochs hits forward fast path without policy.Evaluate.
	pkt2, info2 := makeTCPPacket(clientIP, serverIP, 55001, 443, l3.TCPFlagACK)
	dec2 := CheckOutboundPreFilter(denyPol, ct, PacketCheck{
		Owner: owner, Src: clientP, Dst: serverP, Pkt: pkt2, Info: info2,
		PolicyEpoch: 1, LocalCtxGen: 1, CertOrRouteGen: 1,
	})
	if !dec2.Allowed || !dec2.FromConnTrack || dec2.MatchedRuleID != "conntrack-outbound-forward" {
		t.Fatalf("expected forward fast-path hit, got %+v", dec2)
	}

	// Bumping PolicyEpoch forces re-evaluation and removes stale entry on deny so MatchReturn is also gone.
	dec3 := CheckOutboundPreFilter(denyPol, ct, PacketCheck{
		Owner: owner, Src: clientP, Dst: serverP, Pkt: pkt2, Info: info2,
		PolicyEpoch: 2, LocalCtxGen: 1, CertOrRouteGen: 1,
	})
	if dec3.Allowed {
		t.Fatalf("expected policy epoch bump to deny: %+v", dec3)
	}
	retPkt, retInfo := makeTCPPacket(serverIP, clientIP, 443, 55001, l3.TCPFlagACK)
	if ct.MatchReturn(DirOutbound, owner, retPkt, retInfo) {
		t.Fatal("stale ConnTrack entry survived policy deny; MatchReturn should be false")
	}

	// Echo ID=0 is trackable, while non-Echo ICMP with ICMPID=0 must not match Echo ID=0 in MatchReturn or MatchForward.
	echoInfo := l3.PacketInfo{
		IPVersion: 4, SrcIP: clientIP, DstIP: serverIP,
		Proto: l3.ProtoICMP, ICMPType: 8, ICMPID: 0,
	}
	ct.RecordOrRefresh(DirOutbound, owner, echoInfo, EpochStamp{Policy: 3, LocalCtx: 1, CertOrRoute: 1})
	echoReply := l3.PacketInfo{
		IPVersion: 4, SrcIP: serverIP, DstIP: clientIP,
		Proto: l3.ProtoICMP, ICMPType: 0, ICMPID: 0,
	}
	if !ct.MatchReturn(DirOutbound, owner, nil, echoReply) {
		t.Fatal("valid ICMP Echo Reply with ID=0 should match")
	}
	nonEchoReturn := l3.PacketInfo{
		IPVersion: 4, SrcIP: serverIP, DstIP: clientIP,
		Proto: l3.ProtoICMP, ICMPType: 13, ICMPID: 0, // Timestamp request (non-Echo)
	}
	if ct.MatchReturn(DirOutbound, owner, nil, nonEchoReturn) {
		t.Fatal("non-Echo ICMP with ICMPID=0 matched active Echo ID=0 flow in MatchReturn")
	}
	nonEchoFwd := l3.PacketInfo{
		IPVersion: 4, SrcIP: clientIP, DstIP: serverIP,
		Proto: l3.ProtoICMP, ICMPType: 13, ICMPID: 0,
	}
	if mr, mf, _ := ct.MatchReturnOrForward(DirInbound, owner, nil, nonEchoFwd, EpochStamp{Policy: 3, LocalCtx: 1, CertOrRoute: 1}); mr || mf {
		t.Fatal("non-Echo ICMP matched in MatchReturnOrForward")
	}

	// Non-initial fragments must never be recorded or matched on forward fast path.
	fragInfo := info2
	fragInfo.IsFragment = true
	fragInfo.FragOffset = 185
	ct.RecordOrRefresh(DirOutbound, owner, fragInfo, EpochStamp{Policy: 4, LocalCtx: 1, CertOrRoute: 1})
	if mr, mf, _ := ct.MatchReturnOrForward(DirInbound, owner, nil, fragInfo, EpochStamp{Policy: 4, LocalCtx: 1, CertOrRoute: 1}); mr || mf {
		t.Fatal("non-initial fragment should never match ConnTrack")
	}
}
