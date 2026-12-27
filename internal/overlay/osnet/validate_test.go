package osnet

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

func TestValidateTUNNameAndInjectionRejection(t *testing.T) {
	valid := []string{"ivm0", "utun4", "ivm_ops-1", "a", "0123456789abcde"}
	for _, name := range valid {
		if err := ValidateTUNName(name); err != nil {
			t.Fatalf("expected valid TUN name %q, got %v", name, err)
		}
	}
	invalid := []string{
		"",
		"-ivm0",
		"-f",
		"--help",
		"ivm.0",
		"ivm 0",
		"ivm0;rm",
		"ivm0\nfoo",
		"ivm0$x",
		"ivm0`id`",
		"toolongname12345",
		"..",
	}
	for _, name := range invalid {
		if err := ValidateTUNName(name); !errors.Is(err, ErrInvalidTUNName) {
			t.Fatalf("expected ErrInvalidTUNName for %q, got %v", name, err)
		}
	}

	// Windows adapter names reject spaces, quotes, '=', '.', '$', ';', backticks, leading '-'.
	for _, badWin := range []string{"", "-ivm0", "ivm 0", `ivm"0`, "ivm=0", "ivm.0", "ivm$0", "ivm;0", "ivm`0"} {
		if err := ValidateWindowsTUNName(badWin); !errors.Is(err, ErrInvalidTUNName) {
			t.Fatalf("expected ErrInvalidTUNName for Windows %q, got %v", badWin, err)
		}
	}
	if err := ValidateWindowsTUNName("ivmesh-corp_01"); err != nil {
		t.Fatalf("expected valid Windows TUN name, got %v", err)
	}
}

func TestValidateMeshSlugDNSDomainAndMTU(t *testing.T) {
	for _, okSlug := range []string{"ops", "prod-1", "a"} {
		if err := ValidateMeshSlug(okSlug); err != nil {
			t.Fatalf("expected valid slug %q, got %v", okSlug, err)
		}
	}
	for _, badSlug := range []string{"", "ts", "nb", "../etc", "-bad", "bad-", "BadUpper", "a/b", "a.b"} {
		if err := ValidateMeshSlug(badSlug); !errors.Is(err, ErrInvalidMeshSlug) {
			t.Fatalf("expected ErrInvalidMeshSlug for %q, got %v", badSlug, err)
		}
	}

	for _, okDom := range []string{"ivmesh.internal", "ops.ivmesh.internal.", "corp-1.example.com"} {
		if err := ValidateDNSDomain(okDom); err != nil {
			t.Fatalf("expected valid domain %q, got %v", okDom, err)
		}
	}
	for _, badDom := range []string{"", "../etc/passwd", "a/b", `a\b`, "a..b", "-bad.com", "bad-.com", "UPPER.COM", "space .com"} {
		if err := ValidateDNSDomain(badDom); !errors.Is(err, ErrInvalidDNSDomain) {
			t.Fatalf("expected ErrInvalidDNSDomain for %q, got %v", badDom, err)
		}
	}

	if err := ValidateMTU(575); !errors.Is(err, ErrInvalidMTU) {
		t.Fatalf("expected ErrInvalidMTU for 575, got %v", err)
	}
	if err := ValidateMTU(9001); !errors.Is(err, ErrInvalidMTU) {
		t.Fatalf("expected ErrInvalidMTU for 9001, got %v", err)
	}
	if err := ValidateMTU(1280); err != nil {
		t.Fatalf("expected MTU 1280 valid, got %v", err)
	}
}

func TestParsers(t *testing.T) {
	iface, gw, ok := ParseLinuxRouteGetOutput("1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.42 mark 0x40000 uid 0 \\    cache")
	if !ok || iface != "eth0" || gw != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("ParseLinuxRouteGetOutput = (%q, %v, %v)", iface, gw, ok)
	}

	dIface, dGW, dOK := ParseDarwinRouteGetOutput("   route to: default\n  gateway: 10.0.0.1\n  interface: en0\n")
	if !dOK || dIface != "en0" || dGW != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("ParseDarwinRouteGetOutput = (%q, %v, %v)", dIface, dGW, dOK)
	}

	wIdx, wGW, wOK := ParseWindowsUplinkOutput("12|192.168.10.1\r\n")
	if !wOK || wIdx != 12 || wGW != netip.MustParseAddr("192.168.10.1") {
		t.Fatalf("ParseWindowsUplinkOutput = (%d, %v, %v)", wIdx, wGW, wOK)
	}
}

func TestBuilders(t *testing.T) {
	args := BuildLinuxRuleArgs(routing.PolicyRule{
		Family:            6,
		Priority:          5250,
		Table:             "5300",
		SuppressPrefixLen: -1,
		FwMark:            0x40000,
		FwMarkMask:        0x40000,
		InvertFwMark:      true,
	}, "add")
	got := strings.Join(args, " ")
	want := "-6 rule add not fwmark 0x40000/0x40000 lookup 5300 pref 5250"
	if got != want {
		t.Fatalf("BuildLinuxRuleArgs = %q, want %q", got, want)
	}

	sc, err := BuildDarwinScutilDNSStdin("utun4", []netip.Addr{netip.MustParseAddr("10.240.0.1")})
	if err != nil {
		t.Fatalf("BuildDarwinScutilDNSStdin: %v", err)
	}
	if !strings.Contains(sc, "SupplementalMatchOrders * 5000") || !strings.Contains(sc, "State:/Network/Service/ivmesh-utun4/DNS") {
		t.Fatalf("unexpected scutil script:\n%s", sc)
	}

	mask, err := IPv4MaskString(16)
	if err != nil || mask != "255.255.0.0" {
		t.Fatalf("IPv4MaskString(16) = (%q, %v)", mask, err)
	}
}
