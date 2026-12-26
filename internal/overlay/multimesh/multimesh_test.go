package multimesh

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestMultiMeshMountGuards(t *testing.T) {
	mgr := NewManager("tailscale0", "wt0")

	err := mgr.Mount(MeshMount{
		MeshID:  "mesh-ops",
		Slug:    "ops",
		TUNName: "ivm0",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.240.0.0/16"),
			netip.MustParsePrefix("fd11:2233:4455::/48"),
		},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), HasPriority: true, RoutePriority: 100},
		},
		ExitNodeActive: true,
	})
	if err != nil {
		t.Fatalf("first mount failed: %v", err)
	}

	// Overlapping primary CIDR must be rejected.
	err = mgr.Mount(MeshMount{
		MeshID:  "mesh-overlap",
		Slug:    "overlap",
		TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.240.128.0/17"),
		},
	})
	if !errors.Is(err, ErrPrimaryCIDROverlap) {
		t.Fatalf("expected ErrPrimaryCIDROverlap, got %v", err)
	}

	// Second active Exit Node must be rejected globally.
	err = mgr.Mount(MeshMount{
		MeshID:  "mesh-second-exit",
		Slug:    "corp",
		TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/16"),
		},
		ExitNodeActive: true,
	})
	if !errors.Is(err, ErrMultipleExitNodes) {
		t.Fatalf("expected ErrMultipleExitNodes, got %v", err)
	}

	// Overlapping Subnet Route without routePriority must be rejected.
	err = mgr.Mount(MeshMount{
		MeshID:  "mesh-noprio",
		Slug:    "corp",
		TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/16"),
		},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), HasPriority: false},
		},
	})
	if !errors.Is(err, ErrSubnetPriorityMissing) {
		t.Fatalf("expected ErrSubnetPriorityMissing, got %v", err)
	}

	// Overlapping Subnet Route with same routePriority must be rejected.
	err = mgr.Mount(MeshMount{
		MeshID:  "mesh-tieprio",
		Slug:    "corp",
		TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/16"),
		},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), HasPriority: true, RoutePriority: 100},
		},
	})
	if !errors.Is(err, ErrSubnetPriorityTie) {
		t.Fatalf("expected ErrSubnetPriorityTie, got %v", err)
	}

	// Disjoint primary CIDR + disambiguated Subnet Route priority + ExitNodeActive=false succeeds.
	err = mgr.Mount(MeshMount{
		MeshID:  "mesh-corp",
		Slug:    "corp",
		TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/16"),
		},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), HasPriority: true, RoutePriority: 50},
		},
	})
	if err != nil {
		t.Fatalf("valid second mount failed: %v", err)
	}

	// Enabling Exit Node on second mesh while first is active fails; switching after disabling succeeds.
	if err := mgr.SetExitNode("mesh-corp", true); !errors.Is(err, ErrMultipleExitNodes) {
		t.Fatalf("expected ErrMultipleExitNodes on SetExitNode, got %v", err)
	}
	if err := mgr.SetExitNode("mesh-ops", false); err != nil {
		t.Fatalf("disable exit node failed: %v", err)
	}
	if err := mgr.SetExitNode("mesh-corp", true); err != nil {
		t.Fatalf("enable exit node on corp failed: %v", err)
	}
}

func TestBuildIsolationNftablesAndBridgeExceptions(t *testing.T) {
	mgr := NewManager("tailscale0", "wt0")
	if err := mgr.AddBridgeException(BridgeRuleSpec{
		LegacyInterface: "tailscale0",
		MeshInterface:   "ivm0",
		InteropCIDR:     netip.MustParsePrefix("100.100.10.0/24"),
		MeshCIDR:        netip.MustParsePrefix("10.240.0.0/16"),
		NonSNATOutbound: false,
	}); err != nil {
		t.Fatalf("AddBridgeException IPv4 failed: %v", err)
	}
	if err := mgr.AddBridgeException(BridgeRuleSpec{
		LegacyInterface: "wt0",
		MeshInterface:   "ivm0",
		InteropCIDR:     netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		MeshCIDR:        netip.MustParsePrefix("fd11:2233:4455::/48"),
		NonSNATOutbound: true,
	}); err != nil {
		t.Fatalf("AddBridgeException IPv6 failed: %v", err)
	}

	plan, err := mgr.BuildIsolationNftables()
	if err != nil {
		t.Fatalf("BuildIsolationNftables failed: %v", err)
	}
	rendered := plan.Render()

	required := []string{
		"table inet ivmesh {",
		`iifname "tailscale0" ip saddr 100.100.10.0/24 oifname "ivm0" ip daddr 10.240.0.0/16 accept`,
		`iifname "ivm0" ip saddr 10.240.0.0/16 oifname "tailscale0" ip daddr 100.100.10.0/24 ct state established,related accept`,
		`iifname "wt0" ip6 saddr fd7a:115c:a1e0::/48 oifname "ivm0" ip6 daddr fd11:2233:4455::/48 accept`,
		`iifname "ivm0" ip6 saddr fd11:2233:4455::/48 oifname "wt0" ip6 daddr fd7a:115c:a1e0::/48 accept`,
		`iifname "ivm*" oifname "ivm*" drop`,
		`iifname "tailscale0" oifname "ivm*" drop`,
		`iifname "ivm*" oifname "tailscale0" drop`,
		`iifname "wt0" oifname "ivm*" drop`,
		`iifname "ivm*" oifname "wt0" drop`,
	}
	for _, want := range required {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered nftables missing rule:\n  want: %s\n  got:\n%s", want, rendered)
		}
	}

	// Ensure bridge accept rules appear BEFORE drop rules.
	idxAccept := strings.Index(rendered, `oifname "ivm0" ip daddr 10.240.0.0/16 accept`)
	idxDrop := strings.Index(rendered, `iifname "tailscale0" oifname "ivm*" drop`)
	if idxAccept < 0 || idxDrop < 0 || idxAccept > idxDrop {
		t.Fatalf("bridge accept rule must precede default-drop rule")
	}
}

func TestMultiMeshSecurityGuardsPrefixInjectionAndCrossOverlap(t *testing.T) {
	mgr := NewManager("tailscale0", "wt0")

	// Reject invalid primary CIDR and invalid IPv4-mapped IPv6 prefix.
	if err := mgr.Mount(MeshMount{
		MeshID:       "m-bad-pfx",
		Slug:         "bad",
		TUNName:      "ivm0",
		PrimaryCIDRs: []netip.Prefix{{}},
	}); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("expected ErrInvalidPrefix for zero prefix, got %v", err)
	}
	if err := mgr.Mount(MeshMount{
		MeshID:       "m-bad-4in6",
		Slug:         "bad4in6",
		TUNName:      "ivm0",
		PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/64")},
	}); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("expected ErrInvalidPrefix for ::ffff:10.0.0.0/64, got %v", err)
	}

	// Reject reserved slugs ts / nb.
	for _, slug := range []string{"ts", "nb", "TS"} {
		if err := mgr.Mount(MeshMount{
			MeshID:       "m-res-" + slug,
			Slug:         slug,
			TUNName:      "ivm0",
			PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		}); !errors.Is(err, ErrReservedMeshSlug) {
			t.Fatalf("expected ErrReservedMeshSlug for %q, got %v", slug, err)
		}
	}

	// Mount first mesh with primary 10.240.0.0/16 and subnet route 10.42.0.0/16.
	if err := mgr.Mount(MeshMount{
		MeshID:       "m1",
		Slug:         "ops",
		TUNName:      "ivm0",
		PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.42.0.0/16"), HasPriority: true, RoutePriority: 100},
		},
	}); err != nil {
		t.Fatalf("mount m1: %v", err)
	}

	// Reject new mesh whose SubnetRoute overlaps existing PrimaryCIDR.
	if err := mgr.Mount(MeshMount{
		MeshID:       "m2",
		Slug:         "corp",
		TUNName:      "ivm1",
		PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("10.241.0.0/16")},
		SubnetRoutes: []SubnetRouteSpec{
			{Prefix: netip.MustParsePrefix("10.240.1.0/24"), HasPriority: true, RoutePriority: 50},
		},
	}); !errors.Is(err, ErrPrimaryCIDROverlap) {
		t.Fatalf("expected ErrPrimaryCIDROverlap for subnet overlapping primary, got %v", err)
	}

	// Reject new mesh whose PrimaryCIDR overlaps existing SubnetRoute.
	if err := mgr.Mount(MeshMount{
		MeshID:       "m3",
		Slug:         "dev",
		TUNName:      "ivm2",
		PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("10.42.10.0/24")},
	}); !errors.Is(err, ErrPrimaryCIDROverlap) {
		t.Fatalf("expected ErrPrimaryCIDROverlap for primary overlapping subnet, got %v", err)
	}

	// Reject nftables rule injection in interface names via AddBridgeException and BuildIsolationNftables.
	badIfaces := []string{
		`eth0" accept; #`,
		"eth0\naccept",
		"ivm*",
		"toolonginterfacename16",
		"..",
		"eth 0",
	}
	for _, bad := range badIfaces {
		err := mgr.AddBridgeException(BridgeRuleSpec{
			LegacyInterface: bad,
			MeshInterface:   "ivm0",
			InteropCIDR:     netip.MustParsePrefix("100.100.10.0/24"),
			MeshCIDR:        netip.MustParsePrefix("10.240.0.0/16"),
		})
		if !errors.Is(err, ErrInvalidInterfaceName) {
			t.Fatalf("AddBridgeException(%q): expected ErrInvalidInterfaceName, got %v", bad, err)
		}
		_, err = BuildIsolationNftables([]string{bad}, nil)
		if !errors.Is(err, ErrInvalidInterfaceName) {
			t.Fatalf("BuildIsolationNftables(legacy=%q): expected ErrInvalidInterfaceName, got %v", bad, err)
		}
		_, err = BuildIsolationNftables([]string{"tailscale0"}, []BridgeRuleSpec{{
			LegacyInterface: "tailscale0",
			MeshInterface:   bad,
			InteropCIDR:     netip.MustParsePrefix("100.100.10.0/24"),
			MeshCIDR:        netip.MustParsePrefix("10.240.0.0/16"),
		}})
		if !errors.Is(err, ErrInvalidInterfaceName) {
			t.Fatalf("BuildIsolationNftables(mesh=%q): expected ErrInvalidInterfaceName, got %v", bad, err)
		}
	}
}
