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

	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		}()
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
		"::ffff:127.0.0.1",          // IPv4-mapped IPv6 loopback bypass
		"169.254.169.254",           // Cloud IMDS
		"::ffff:169.254.169.254",    // IPv4-mapped IPv6 IMDS bypass
		"0.0.0.0",
		"::",
		"255.255.255.255",
		"240.0.0.1",
		"fe80::1",
		"fec0::1",
		"224.0.0.251",
		"ff02::1",
		"100::1",                    // Discard
		"64:ff9b::1.1.1.1",          // NAT64
		"64:ff9b:1::1",              // Local NAT64
		"10.0.0.1",                  // RFC 1918
		"172.16.5.4",                // RFC 1918
		"192.168.1.1",               // RFC 1918
		"100.64.0.5",                // CGNAT
		"fd12:3456:789a::1",         // ULA
		"203.0.113.5",               // Mounted VPN CIDR
		"198.51.100.10",             // Host-local self-reflection IPv4
		"::ffff:198.51.100.10",      // IPv4-mapped host-local self-reflection
		"2001:db8:1::10",            // Host-local self-reflection IPv6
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

func TestBuildLinuxExitNodePlanDualStackAndIPv4OnlyBlackhole(t *testing.T) {
	// IPv4-only Exit Node on dual-stack host must blackhole ::/0 and keep table 5300 / fwmark 0x40000.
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

	var foundV4Default, foundV6Blackhole, foundV4Suppress, foundV6Suppress, foundMeshInTable bool
	for _, r := range plan.Routes {
		if r.Dst == netip.MustParsePrefix("0.0.0.0/0") && !r.Blackhole && r.Device == "ivm0" {
			foundV4Default = true
		}
		if r.Dst == netip.MustParsePrefix("::/0") && r.Blackhole && r.Table == 5300 {
			foundV6Blackhole = true
		}
		if r.Dst == netip.MustParsePrefix("10.240.0.0/16") && r.Table == 5300 {
			foundMeshInTable = true
		}
	}
	for _, rule := range plan.Rules {
		if rule.Family == 4 && rule.SuppressPrefixLen == 0 {
			foundV4Suppress = true
		}
		if rule.Family == 6 && rule.SuppressPrefixLen == 0 {
			foundV6Suppress = true
		}
	}
	if !foundV4Default || !foundV6Blackhole || !foundV4Suppress || !foundV6Suppress || !foundMeshInTable {
		t.Fatalf("missing expected routes/rules: v4Def=%v v6BH=%v v4Sup=%v v6Sup=%v mesh=%v",
			foundV4Default, foundV6Blackhole, foundV4Suppress, foundV6Suppress, foundMeshInTable)
	}

	// AllowLANAccess=false must omit suppress_prefixlength 0 rules while keeping mesh CIDRs in table 5300.
	noLAN, err := BuildLinuxExitNodePlan(ExitNodeConfig{
		TUNName:        "ivm0",
		HasIPv4:        false,
		HasIPv6:        true,
		AllowLANAccess: false,
	})
	if err != nil {
		t.Fatalf("IPv6-only plan failed: %v", err)
	}
	for _, rule := range noLAN.Rules {
		if rule.SuppressPrefixLen == 0 {
			t.Fatalf("unexpected suppress_prefixlength 0 rule when AllowLANAccess=false")
		}
	}
	foundV4BH := false
	for _, r := range noLAN.Routes {
		if r.Dst == netip.MustParsePrefix("0.0.0.0/0") && r.Blackhole {
			foundV4BH = true
		}
	}
	if !foundV4BH {
		t.Fatalf("expected 0.0.0.0/0 blackhole on IPv6-only Exit Node")
	}

	// CheckLinuxRPFilter warning check.
	warns := CheckLinuxRPFilter(func(path string) (string, error) {
		return "1\n", nil
	})
	if len(warns) != 2 {
		t.Fatalf("expected 2 rp_filter advisories, got %d", len(warns))
	}
}
