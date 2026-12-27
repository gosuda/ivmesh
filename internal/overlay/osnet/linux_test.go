//go:build linux

package osnet

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

type recordedCmd struct {
	env   []string
	stdin string
	name  string
	args  []string
}

func assertLinuxIsolationApplied(t *testing.T, cmds []recordedCmd) {
	t.Helper()
	for _, c := range cmds {
		if c.name == "nft" && len(c.args) == 2 && c.args[0] == "-f" && c.args[1] == "-" {
			if !strings.HasPrefix(c.stdin, "table inet ivmesh\nflush table inet ivmesh\n") {
				t.Fatalf("nft stdin missing atomic flush:\n%s", c.stdin)
			}
			if !strings.Contains(c.stdin, `oifname != "lo"`) || !strings.Contains(c.stdin, "meta nfproto ipv6 drop") {
				t.Fatalf("nft stdin missing output leak-guard rules:\n%s", c.stdin)
			}
			return
		}
	}
	t.Fatal("expected nft -f - command")
}

func assertLinuxResolvConfRefCounting(t *testing.T, ctx context.Context, cfg *LinuxConfigurator, resolvPath, origResolv string) {
	t.Helper()
	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:       "ops",
		TUNName:        "ivm0",
		DomainSuffix:   "ivmesh.internal",
		ServiceIPv4:    netip.MustParseAddr("10.240.0.1"),
		GlobalOverride: true,
	}); err != nil {
		t.Fatalf("ApplyDNS ops: %v", err)
	}
	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:     "corp",
		TUNName:      "ivm1",
		DomainSuffix: "ivmesh.internal",
		ServiceIPv4:  netip.MustParseAddr("10.241.0.1"),
	}); err != nil {
		t.Fatalf("ApplyDNS corp: %v", err)
	}
	if err := cfg.RestoreDNS(ctx, "ops", "ivm0"); err != nil {
		t.Fatalf("RestoreDNS ops: %v", err)
	}
	midRaw, _ := os.ReadFile(resolvPath)
	if !strings.Contains(string(midRaw), "# ivmesh-managed") || !strings.Contains(string(midRaw), "nameserver 10.241.0.1") || strings.Contains(string(midRaw), "nameserver 10.240.0.1") {
		t.Fatalf("expected resolv.conf re-rendered with only corp active, got %q", string(midRaw))
	}
	if err := cfg.RestoreDNS(ctx, "corp", "ivm1"); err != nil {
		t.Fatalf("RestoreDNS corp: %v", err)
	}
	restoredRaw, _ := os.ReadFile(resolvPath)
	if string(restoredRaw) != origResolv {
		t.Fatalf("expected original resolv.conf restored, got %q", string(restoredRaw))
	}
}

func TestLinuxConfiguratorCommandsAndResolvConfRollback(t *testing.T) {
	var cmds []recordedCmd
	stateDir := t.TempDir()
	resolvPath := filepath.Join(stateDir, "resolv.conf")
	origResolv := "nameserver 1.1.1.1\n"
	if err := os.WriteFile(resolvPath, []byte(origResolv), 0o644); err != nil {
		t.Fatalf("write fake resolv.conf: %v", err)
	}

	cfg := NewLinuxConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, env []string, stdin, name string, args ...string) (string, string, error) {
			cmds = append(cmds, recordedCmd{env: env, stdin: stdin, name: name, args: append([]string(nil), args...)})
			if name == "ip" && len(args) >= 4 && args[0] == "-o" && args[1] == "route" && args[2] == "get" {
				return "1.1.1.1 via 192.168.1.1 dev eth0 src 192.168.1.9 mark 0x40000", "", nil
			}
			return "", "", nil
		},
	})
	cfg.resolvConfPath = resolvPath
	cfg.systemdResolvedFn = func(context.Context) bool { return false }
	cfg.readProcFn = func(string) (string, error) { return "2\n", nil }
	cfg.ifaceIndexFn = func(string) (int, error) { return 7, nil }

	ctx := context.Background()
	if err := cfg.ConfigureLink(ctx, LinkConfig{
		TUNName: "ivm0",
		IPv4:    netip.MustParsePrefix("10.240.0.5/16"),
		MTU:     1280,
	}); err != nil {
		t.Fatalf("ConfigureLink: %v", err)
	}
	if err := cfg.SyncRoutes(ctx, "ivm0", []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}); err != nil {
		t.Fatalf("SyncRoutes add: %v", err)
	}
	if err := cfg.SyncRoutes(ctx, "ivm0", nil); err != nil {
		t.Fatalf("SyncRoutes del: %v", err)
	}
	if err := cfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		TUNName:        "ivm0",
		HasIPv4:        true,
		HasIPv6:        false,
		AllowLANAccess: true,
	}, true); err != nil {
		t.Fatalf("ApplyExitNode: %v", err)
	}
	if err := cfg.SyncIsolation(ctx, &IsolationConfig{
		LegacyInterfaces: []string{"tailscale0"},
		LeakGuard: &multimesh.OutputLeakGuardSpec{
			ExitTUN:           "ivm0",
			GlobalDNSOverride: true,
			BlockIPv6:         true,
		},
	}); err != nil {
		t.Fatalf("SyncIsolation: %v", err)
	}

	assertLinuxIsolationApplied(t, cmds)
	assertLinuxResolvConfRefCounting(t, ctx, cfg, resolvPath, origResolv)

	uplink, err := cfg.DetectUplink(ctx, routing.DefaultLinuxFwMark)
	if err != nil || uplink.InterfaceName != "eth0" || uplink.InterfaceIdx != 7 {
		t.Fatalf("DetectUplink = (%+v, %v)", uplink, err)
	}
	if err := cfg.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
