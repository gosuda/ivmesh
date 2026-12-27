package routing

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestLPMTableInsertLookupDeleteAndUnmap(t *testing.T) {
	tbl := NewLPMTable[string]()

	tbl.Insert(netip.MustParsePrefix("0.0.0.0/0"), "exit")
	tbl.Insert(netip.MustParsePrefix("10.240.0.0/16"), "mesh")
	tbl.Insert(netip.MustParsePrefix("10.240.1.5/32"), "peer-a")
	tbl.Insert(netip.MustParsePrefix("fd11:2233:4455::/48"), "mesh-v6")
	tbl.Insert(netip.MustParsePrefix("fd11:2233:4455::2/128"), "peer-a-v6")

	cases := []struct {
		ip   string
		want string
	}{
		{"10.240.1.5", "peer-a"},
		{"::ffff:10.240.1.5", "peer-a"}, // IPv4-mapped IPv6 unmap
		{"10.240.9.9", "mesh"},
		{"8.8.8.8", "exit"},
		{"fd11:2233:4455::2", "peer-a-v6"},
		{"fd11:2233:4455::99", "mesh-v6"},
	}
	for _, tc := range cases {
		got, _, ok := tbl.Lookup(netip.MustParseAddr(tc.ip))
		if !ok || got != tc.want {
			t.Fatalf("Lookup(%s) = (%q, %v), want %q", tc.ip, got, ok, tc.want)
		}
	}

	if !tbl.Delete(netip.MustParsePrefix("10.240.1.5/32")) {
		t.Fatalf("Delete existing prefix returned false")
	}
	got, _, ok := tbl.Lookup(netip.MustParseAddr("10.240.1.5"))
	if !ok || got != "mesh" {
		t.Fatalf("after delete expected fallback to mesh, got (%q, %v)", got, ok)
	}
}

func TestLPMTableConcurrentLockFreeReads(t *testing.T) {
	tbl := NewLPMTable[int]()
	tbl.Insert(netip.MustParsePrefix("10.240.0.0/16"), 1)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for range 8 {
		wg.Go(func() {
			ip := netip.MustParseAddr("10.240.0.42")
			for {
				select {
				case <-stop:
					return
				default:
					val, _, ok := tbl.Lookup(ip)
					if !ok || val < 1 {
						t.Errorf("unexpected lookup result: %d, %v", val, ok)
						return
					}
				}
			}
		})
	}

	for w := 2; w <= 50; w++ {
		tbl.Insert(netip.MustParsePrefix("10.240.0.42/32"), w)
		tbl.Delete(netip.MustParsePrefix("10.240.0.42/32"))
	}
	close(stop)
	wg.Wait()
}

func TestSubnetRouterHAFailover(t *testing.T) {
	sel := NewSubnetRouterSelector()
	pfx := netip.MustParsePrefix("10.42.0.0/16")

	// Primary with priority 100 (direct, 20ms) and Standby with priority 50 (direct, 5ms).
	sel.Upsert(SubnetCandidate{
		NodeID:        "gw-primary",
		Prefix:        pfx,
		RoutePriority: 100,
		RouteInfo:     PeerRouteInfo{Alive: true, Direct: true, SRTT: 20 * time.Millisecond},
	})
	sel.Upsert(SubnetCandidate{
		NodeID:        "gw-standby",
		Prefix:        pfx,
		RoutePriority: 50,
		RouteInfo:     PeerRouteInfo{Alive: true, Direct: true, SRTT: 5 * time.Millisecond},
	})

	active, ok := sel.Active(pfx)
	if !ok || active.NodeID != "gw-primary" {
		t.Fatalf("expected gw-primary, got %+v (%v)", active, ok)
	}

	// Primary goes down -> failover to standby.
	changed := sel.UpdatePeerRouteInfo("gw-primary", PeerRouteInfo{Alive: false})
	if len(changed) != 1 {
		t.Fatalf("expected 1 changed prefix on failover, got %d", len(changed))
	}
	active, ok = sel.Active(pfx)
	if !ok || active.NodeID != "gw-standby" {
		t.Fatalf("expected failover to gw-standby, got %+v (%v)", active, ok)
	}

	// Equal priority: direct beats relayed, lower SRTT beats higher SRTT.
	sel.Upsert(SubnetCandidate{
		NodeID:        "gw-relayed",
		Prefix:        pfx,
		RoutePriority: 50,
		RouteInfo:     PeerRouteInfo{Alive: true, Direct: false, SRTT: 2 * time.Millisecond},
	})
	active, _ = sel.Active(pfx)
	if active.NodeID != "gw-standby" {
		t.Fatalf("expected direct gw-standby to beat relayed gw-relayed, got %s", active.NodeID)
	}

	sel.Upsert(SubnetCandidate{
		NodeID:        "gw-faster",
		Prefix:        pfx,
		RoutePriority: 50,
		RouteInfo:     PeerRouteInfo{Alive: true, Direct: true, SRTT: 2 * time.Millisecond},
	})
	active, _ = sel.Active(pfx)
	if active.NodeID != "gw-faster" {
		t.Fatalf("expected faster direct gw-faster to win tie, got %s", active.NodeID)
	}
}

func TestEgressFilterExitNodeBlocklistAndUnmap(t *testing.T) {
	f := NewEgressFilter(EgressFilterConfig{
		Mode: EgressModeExitNode,
		VPNInterfaceCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.240.0.0/16"),
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("203.0.113.0/24"), // custom mounted VPN CIDR
		},
		HostLocalIPs: []netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("2001:db8:1::10"),
		},
	})

	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",       // IPv4-mapped IPv6 loopback bypass
		"169.254.169.254",        // Cloud IMDS
		"::ffff:169.254.169.254", // IPv4-mapped IPv6 IMDS bypass
		"0.0.0.0",
		"::",
		"255.255.255.255",
		"240.0.0.1",
		"fe80::1",
		"fec0::1",
		"224.0.0.251",
		"ff02::1",
		"100::1",               // Discard
		"64:ff9b::1.1.1.1",     // NAT64
		"64:ff9b:1::1",         // Local NAT64
		"10.0.0.1",             // RFC 1918
		"172.16.5.4",           // RFC 1918
		"192.168.1.1",          // RFC 1918
		"100.64.0.5",           // CGNAT
		"fd12:3456:789a::1",    // ULA
		"203.0.113.5",          // Mounted VPN CIDR
		"198.51.100.10",        // Host-local self-reflection IPv4
		"::ffff:198.51.100.10", // IPv4-mapped host-local self-reflection
		"2001:db8:1::10",       // Host-local self-reflection IPv6
	}

	protos := []EgressProto{EgressProtoTCP, EgressProtoUDP, EgressProtoICMP}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		for _, proto := range protos {
			if err := f.Check(proto, ip); !errors.Is(err, ErrEgressDenied) {
				t.Fatalf("expected %s %s to be blocked, got err=%v", proto, raw, err)
			}
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
		"198.51.100.11", // adjacent to host-local .10, not local
	}
	for _, raw := range allowed {
		ip := netip.MustParseAddr(raw)
		for _, proto := range protos {
			if err := f.Check(proto, ip); err != nil {
				t.Fatalf("expected %s %s to be allowed, got err=%v", proto, raw, err)
			}
		}
	}
}

func TestEgressFilterSubnetAndInteropModes(t *testing.T) {
	sub := NewEgressFilter(EgressFilterConfig{
		Mode: EgressModeSubnetRouter,
		ApprovedSubnetRoutes: []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
		},
	})
	if err := sub.Check(EgressProtoTCP, netip.MustParseAddr("10.42.1.5")); err != nil {
		t.Fatalf("expected approved subnet IP allowed, got %v", err)
	}
	if err := sub.Check(EgressProtoUDP, netip.MustParseAddr("10.43.1.5")); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected non-approved subnet IP denied, got %v", err)
	}

	interop := NewEgressFilter(EgressFilterConfig{
		Mode: EgressModeInteropZone,
		ApprovedInteropCIDRs: []netip.Prefix{
			netip.MustParsePrefix("100.100.10.0/24"),
		},
		BindInterface: "tailscale0",
	})
	if err := interop.Check(EgressProtoTCP, netip.MustParseAddr("100.100.10.42")); err != nil {
		t.Fatalf("expected approved interop IP allowed, got %v", err)
	}
	if err := interop.Check(EgressProtoICMP, netip.MustParseAddr("::ffff:100.100.11.1")); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected non-approved interop IP denied, got %v", err)
	}
	if interop.BindInterface() != "tailscale0" {
		t.Fatalf("expected BindInterface tailscale0, got %s", interop.BindInterface())
	}
}

func hasExitRoute(routes []RouteSpec, dst string, blackhole bool, dev string) bool {
	wantDst := netip.MustParsePrefix(dst)
	for _, r := range routes {
		if r.Dst == wantDst && r.Table == DefaultLinuxRouteTable && r.Blackhole == blackhole && (dev == "" || r.Device == dev) {
			return true
		}
	}
	return false
}

func hasSuppressRule(rules []PolicyRule, family int) bool {
	for _, rule := range rules {
		if rule.Family == family && rule.SuppressPrefixLen == 0 {
			return true
		}
	}
	return false
}

func TestBuildLinuxExitNodePlanDualStackAndIPv4OnlyBlackhole(t *testing.T) {
	plan, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName:        "ivm0",
		HasIPv4:        true,
		HasIPv6:        false,
		AllowLANAccess: true,
		MountedMeshCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.240.0.0/16"),
			netip.MustParsePrefix("fd11:2233:4455::/48"),
		},
	})
	if err != nil {
		t.Fatalf("BuildLinuxExitNodePlan failed: %v", err)
	}
	if plan.Table != DefaultLinuxRouteTable || plan.FwMark != DefaultLinuxFwMark {
		t.Fatalf("unexpected table/mark: %d / 0x%x", plan.Table, plan.FwMark)
	}
	if !hasExitRoute(plan.Routes, "0.0.0.0/0", false, "ivm0") ||
		!hasExitRoute(plan.Routes, "::/0", true, "") ||
		!hasExitRoute(plan.Routes, "10.240.0.0/16", false, "") ||
		!hasSuppressRule(plan.Rules, 4) ||
		hasSuppressRule(plan.Rules, 6) {
		t.Fatalf("unexpected IPv4-only exit node routes/rules (pref 5230 must be omitted for disabled IPv6): %+v", plan)
	}
	assertLinuxExitNodeFamilySymmetry(t)

	warns := CheckLinuxRPFilter(func(_ string) (string, error) { return "1\n", nil })
	if len(warns) != 2 {
		t.Fatalf("expected 2 rp_filter advisories, got %d", len(warns))
	}
}

func assertLinuxExitNodeFamilySymmetry(t *testing.T) {
	t.Helper()
	dual, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName: "ivm0", HasIPv4: true, HasIPv6: true, AllowLANAccess: true,
	})
	if err != nil {
		t.Fatalf("dual-stack plan failed: %v", err)
	}
	if !hasSuppressRule(dual.Rules, 4) || !hasSuppressRule(dual.Rules, 6) {
		t.Fatalf("expected suppress_prefixlength 0 for both families on dual-stack exit node: %+v", dual.Rules)
	}

	v6LAN, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName: "ivm0", HasIPv4: false, HasIPv6: true, AllowLANAccess: true,
	})
	if err != nil {
		t.Fatalf("IPv6-only allowLAN plan failed: %v", err)
	}
	if hasSuppressRule(v6LAN.Rules, 4) || !hasSuppressRule(v6LAN.Rules, 6) {
		t.Fatalf("expected pref 5230 omitted for disabled IPv4 and present for enabled IPv6: %+v", v6LAN.Rules)
	}

	noLAN, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName: "ivm0", HasIPv4: false, HasIPv6: true, AllowLANAccess: false,
	})
	if err != nil {
		t.Fatalf("IPv6-only plan failed: %v", err)
	}
	if hasSuppressRule(noLAN.Rules, 4) || hasSuppressRule(noLAN.Rules, 6) {
		t.Fatalf("unexpected suppress_prefixlength 0 rule when AllowLANAccess=false")
	}
	if !hasExitRoute(noLAN.Routes, "0.0.0.0/0", true, "") {
		t.Fatalf("expected 0.0.0.0/0 blackhole on IPv6-only Exit Node")
	}
}

func TestEgressFilterRejectsIPv6Zones(t *testing.T) {
	f := NewEgressFilter(EgressFilterConfig{
		Mode: EgressModeExitNode,
		VPNInterfaceCIDRs: []netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("::ffff:198.18.0.0/112"),
		},
		HostLocalIPs: []netip.Addr{
			netip.MustParseAddr("2001:db8:1::10%eth0"),
		},
	})

	zonedTargets := []string{
		"::1%lo0",
		"fe80::1%eth0",
		"fd00:ec2::254%eth0",
		"::ffff:169.254.169.254%eth0",
		"2001:db8:1::10%eth0",
		"2606:4700:4700::1111%eth0",
	}
	for _, raw := range zonedTargets {
		ip := netip.MustParseAddr(raw)
		for _, proto := range []EgressProto{EgressProtoTCP, EgressProtoUDP, EgressProtoICMP} {
			if err := f.Check(proto, ip); !errors.Is(err, ErrEgressDenied) {
				t.Fatalf("expected zoned %s %s to be denied, got err=%v", proto, raw, err)
			}
		}
	}

	// Verify IPv4-mapped IPv6 VPN CIDR (::ffff:198.18.0.0/112 -> 198.18.0.0/16) is normalized.
	if err := f.Check(EgressProtoTCP, netip.MustParseAddr("198.18.1.5")); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected IPv4-mapped VPN CIDR to block 198.18.1.5, got %v", err)
	}
}

func testLPM4in6Safety(t *testing.T) {
	t.Helper()
	tbl := NewLPMTable[string]()
	tbl.Insert(netip.MustParsePrefix("::ffff:10.0.0.0/104"), "v4-mapped")
	tbl.Insert(netip.MustParsePrefix("::ffff:10.0.0.0/64"), "invalid-ignored")
	if v, pfx, found := tbl.Lookup(netip.MustParseAddr("10.5.6.7")); !found || v != "v4-mapped" || pfx != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("LPM lookup after 4in6 insert = (%q, %v, %v)", v, pfx, found)
	}
	if !tbl.Delete(netip.MustParsePrefix("::ffff:10.0.0.0/104")) {
		t.Fatal("LPM Delete on normalized 4in6 prefix returned false")
	}
	tbl.ReplaceAll([]Entry[string]{
		{Prefix: netip.MustParsePrefix("::ffff:192.0.2.0/120"), Value: "doc"},
		{Prefix: netip.MustParsePrefix("::ffff:192.0.2.0/64"), Value: "bad"},
	})
	if v, _, found := tbl.Lookup(netip.MustParseAddr("192.0.2.42")); !found || v != "doc" {
		t.Fatalf("LPM ReplaceAll lookup = (%q, %v), want doc", v, found)
	}
}

func TestNormalizePrefixAndIPv4MappedIPv6Safety(t *testing.T) {
	if _, ok := NormalizePrefix(netip.Prefix{}); ok {
		t.Fatal("expected invalid zero prefix to fail NormalizePrefix")
	}
	if _, ok := NormalizePrefix(netip.MustParsePrefix("::ffff:10.0.0.0/64")); ok {
		t.Fatal("expected ::ffff:10.0.0.0/64 (bits < 96) to fail NormalizePrefix")
	}
	got, ok := NormalizePrefix(netip.MustParsePrefix("::ffff:10.1.2.3/104"))
	if !ok || got != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("NormalizePrefix(::ffff:10.1.2.3/104) = (%v, %v), want 10.0.0.0/8", got, ok)
	}

	testLPM4in6Safety(t)

	sel := NewSubnetRouterSelector()
	if _, ok := sel.Upsert(SubnetCandidate{NodeID: "bad", Prefix: netip.Prefix{}, RouteInfo: PeerRouteInfo{Alive: true}}); ok {
		t.Fatal("expected invalid prefix Upsert to be ignored")
	}
	if _, ok := sel.Upsert(SubnetCandidate{NodeID: "n1", Prefix: netip.MustParsePrefix("::ffff:10.42.0.0/112"), RouteInfo: PeerRouteInfo{Alive: true}}); !ok {
		t.Fatal("expected valid 4in6 Upsert to succeed")
	}
	if active, ok := sel.Active(netip.MustParsePrefix("10.42.0.0/16")); !ok || active.NodeID != "n1" {
		t.Fatalf("Active(10.42.0.0/16) = (%+v, %v), want n1", active, ok)
	}

	plan, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName:          "ivm0",
		HasIPv4:          true,
		MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:10.240.0.0/112")},
	})
	if err != nil {
		t.Fatalf("BuildLinuxExitNodePlan: %v", err)
	}
	if !hasExitRoute(plan.Routes, "10.240.0.0/16", false, "") {
		t.Fatalf("expected normalized 10.240.0.0/16 route in exit node plan, got %+v", plan.Routes)
	}
}
