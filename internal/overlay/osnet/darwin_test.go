//go:build darwin

package osnet

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

type recordedDarwinCmd struct {
	stdin string
	name  string
	args  []string
}

func assertDarwinLinkAndExitNode(t *testing.T, ctx context.Context, cfg *DarwinConfigurator, cmds *[]recordedDarwinCmd) {
	t.Helper()
	if err := cfg.ConfigureLink(ctx, LinkConfig{
		TUNName: "utun4",
		IPv4:    netip.MustParsePrefix("10.240.0.5/16"),
		MTU:     1280,
	}); err != nil {
		t.Fatalf("ConfigureLink: %v", err)
	}
	if !hasDarwinCmd(*cmds, "route", "-n change -net 10.240.0.0/16") {
		t.Fatal("expected route -n change fallback on File exists")
	}
	if err := cfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		TUNName: "utun4",
		HasIPv4: true,
		HasIPv6: false,
	}, true); err != nil {
		t.Fatalf("ApplyExitNode: %v", err)
	}
	if !hasDarwinCmd(*cmds, "route", "-inet6 -net ::/1 ::1 -blackhole") {
		t.Fatalf("expected valid BSD IPv6 blackhole route (::1 -blackhole), cmds=%+v", *cmds)
	}
}

func hasDarwinCmd(cmds []recordedDarwinCmd, name, substr string) bool {
	for _, c := range cmds {
		if c.name == name && strings.Contains(strings.Join(c.args, " "), substr) {
			return true
		}
	}
	return false
}

func assertDarwinSlugKeyedRecovery(t *testing.T, ctx context.Context, stateDir, resolverDir, opsResolver, foreignPath string) {
	t.Helper()
	var recCmds []recordedDarwinCmd
	fresh := NewDarwinConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, _ []string, stdin, name string, args ...string) (string, string, error) {
			recCmds = append(recCmds, recordedDarwinCmd{stdin: stdin, name: name, args: append([]string(nil), args...)})
			return "", "", nil
		},
	})
	fresh.resolverDir = resolverDir
	if err := fresh.RecoverPendingDNS(ctx, "ops"); err != nil {
		t.Fatalf("RecoverPendingDNS: %v", err)
	}
	if _, err := os.Stat(opsResolver); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected managed resolver file removed on recovery, err=%v", err)
	}
	if _, err := os.Stat(foreignPath); err != nil {
		t.Fatalf("foreign resolver file must remain untouched: %v", err)
	}
	var sawScutilRemove bool
	for _, c := range recCmds {
		if c.name == "scutil" && strings.Contains(c.stdin, "remove State:/Network/Service/ivmesh-utun4/DNS") {
			sawScutilRemove = true
		}
	}
	if !sawScutilRemove {
		t.Fatalf("expected scutil remove for previous utun4 during slug-keyed recovery, recCmds=%+v", recCmds)
	}
}

func TestDarwinConfiguratorExitNodeAndSlugKeyedCrashRecovery(t *testing.T) {
	var cmds []recordedDarwinCmd
	stateDir := t.TempDir()
	resolverDir := filepath.Join(stateDir, "resolver")

	cfg := NewDarwinConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, _ []string, stdin, name string, args ...string) (string, string, error) {
			cmds = append(cmds, recordedDarwinCmd{stdin: stdin, name: name, args: append([]string(nil), args...)})
			if name == "route" && len(args) >= 3 && args[1] == "get" && args[2] == "default" {
				return "   route to: default\n  gateway: 192.168.1.1\n  interface: en0\n", "", nil
			}
			if name == "route" && len(args) >= 4 && args[1] == "add" && args[3] == "10.240.0.0/16" {
				return "", "route: writing to routing socket: File exists", errors.New("exit 1")
			}
			return "", "", nil
		},
	})
	cfg.resolverDir = resolverDir
	cfg.ifaceIndexFn = func(string) (int, error) { return 4, nil }

	ctx := context.Background()
	assertDarwinLinkAndExitNode(t, ctx, cfg, &cmds)

	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:       "ops",
		TUNName:        "utun4",
		DomainSuffix:   "ivmesh.internal",
		ServiceIPv4:    netip.MustParseAddr("10.240.0.1"),
		GlobalOverride: true,
	}); err != nil {
		t.Fatalf("ApplyDNS: %v", err)
	}
	foreignPath := filepath.Join(resolverDir, "corp.local")
	if err := os.WriteFile(foreignPath, []byte("nameserver 8.8.8.8\n"), 0o644); err != nil {
		t.Fatalf("write foreign resolver: %v", err)
	}
	opsResolver := filepath.Join(resolverDir, "ops.ivmesh.internal")
	if _, err := os.Stat(opsResolver); err != nil {
		t.Fatalf("expected %s created: %v", opsResolver, err)
	}

	assertDarwinSlugKeyedRecovery(t, ctx, stateDir, resolverDir, opsResolver, foreignPath)

	uplink, err := cfg.DetectUplink(ctx, 0)
	if err != nil || uplink.InterfaceName != "en0" || uplink.InterfaceIdx != 4 {
		t.Fatalf("DetectUplink = (%+v, %v)", uplink, err)
	}
}

func TestDarwinGlobalDNSToggleAndObsoleteResolverCleanup(t *testing.T) {
	var cmds []recordedDarwinCmd
	stateDir := t.TempDir()
	resolverDir := filepath.Join(stateDir, "resolver")
	cfg := NewDarwinConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, _ []string, stdin, name string, args ...string) (string, string, error) {
			cmds = append(cmds, recordedDarwinCmd{stdin: stdin, name: name, args: append([]string(nil), args...)})
			return "", "", nil
		},
	})
	cfg.resolverDir = resolverDir
	ctx := context.Background()

	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:       "ops",
		TUNName:        "utun4",
		DomainSuffix:   "ivmesh.internal",
		SplitDomains:   []string{"a.local", "b.local"},
		ServiceIPv4:    netip.MustParseAddr("10.240.0.1"),
		GlobalOverride: true,
	}); err != nil {
		t.Fatalf("ApplyDNS global=true: %v", err)
	}
	bPath := filepath.Join(resolverDir, "b.local")
	if _, err := os.Stat(bPath); err != nil {
		t.Fatalf("expected %s created: %v", bPath, err)
	}

	// Toggle GlobalOverride off and drop b.local: scutil key and b.local must both be removed.
	cmds = nil
	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:       "ops",
		TUNName:        "utun4",
		DomainSuffix:   "ivmesh.internal",
		SplitDomains:   []string{"a.local"},
		ServiceIPv4:    netip.MustParseAddr("10.240.0.1"),
		GlobalOverride: false,
	}); err != nil {
		t.Fatalf("ApplyDNS global=false: %v", err)
	}
	if _, err := os.Stat(bPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected obsolete resolver file b.local removed, err=%v", err)
	}
	var sawRemove bool
	for _, c := range cmds {
		if c.name == "scutil" && strings.Contains(c.stdin, "remove State:/Network/Service/ivmesh-utun4/DNS") {
			sawRemove = true
		}
	}
	if !sawRemove {
		t.Fatalf("expected scutil remove when toggling GlobalOverride=false, cmds=%+v", cmds)
	}
}
