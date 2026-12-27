//go:build windows

package osnet

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

type recordedWinCmd struct {
	env  []string
	name string
	args []string
}

func assertWindowsNRPTAndFirewallCommands(t *testing.T, cmds []recordedWinCmd) {
	t.Helper()
	var sawNRPT, sawFW bool
	for _, c := range cmds {
		if c.name != winPowerShellExe {
			continue
		}
		script := c.args[len(c.args)-1]
		if strings.Contains(script, "Add-DnsClientNrptRule") {
			sawNRPT = true
			for _, e := range c.env {
				if strings.HasPrefix(e, "IVMESH_NRPT_SERVERS=") && strings.Contains(e, "fd11") {
					t.Fatalf("StrictCamouflage must omit IPv6 DNS server, got %s", e)
				}
			}
		}
		if strings.Contains(script, "New-NetFirewallRule") {
			sawFW = true
			if !strings.Contains(script, "Select-Object -ExpandProperty InterfaceAlias -Unique") ||
				!strings.Contains(script, "if ($nonTunAliases.Count -gt 0)") {
				t.Fatalf("firewall script missing deduplicated non-TUN guard:\n%s", script)
			}
		}
	}
	if !sawNRPT || !sawFW {
		t.Fatalf("expected both NRPT and Firewall PS commands (sawNRPT=%v sawFW=%v)", sawNRPT, sawFW)
	}
}

func assertWindowsRecoveryClearsNRPTAndFirewall(t *testing.T, ctx context.Context, stateDir string) {
	t.Helper()
	var recCmds []recordedWinCmd
	fresh := NewWindowsConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, env []string, _, name string, args ...string) (string, string, error) {
			recCmds = append(recCmds, recordedWinCmd{env: append([]string(nil), env...), name: name, args: append([]string(nil), args...)})
			return "", "", nil
		},
	})
	if err := fresh.RecoverPendingDNS(ctx, "ops"); err != nil {
		t.Fatalf("RecoverPendingDNS: %v", err)
	}
	var clearedNRPT, clearedFW bool
	for _, c := range recCmds {
		if c.name != winPowerShellExe {
			continue
		}
		script := c.args[len(c.args)-1]
		if strings.Contains(script, "Remove-DnsClientNrptRule") {
			clearedNRPT = true
		}
		if strings.Contains(script, "Remove-NetFirewallRule") {
			clearedFW = true
		}
	}
	if !clearedNRPT || !clearedFW {
		t.Fatalf("expected recovery to clear both NRPT and FirewallGroup (nrpt=%v fw=%v)", clearedNRPT, clearedFW)
	}
}

func TestWindowsConfiguratorStaticPSAndFirewallJournalRollback(t *testing.T) {
	var cmds []recordedWinCmd
	stateDir := t.TempDir()

	cfg := NewWindowsConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, env []string, _, name string, args ...string) (string, string, error) {
			cmds = append(cmds, recordedWinCmd{env: append([]string(nil), env...), name: name, args: append([]string(nil), args...)})
			if name == winPowerShellExe && len(args) > 0 && strings.Contains(args[len(args)-1], "Get-NetRoute") {
				return "9|192.168.1.1\r\n", "", nil
			}
			return "", "", nil
		},
	})

	ctx := context.Background()
	if err := cfg.ConfigureLink(ctx, LinkConfig{
		TUNName: "ivm0",
		IPv4:    netip.MustParsePrefix("10.240.0.5/16"),
		MTU:     1280,
	}); err != nil {
		t.Fatalf("ConfigureLink: %v", err)
	}
	if err := cfg.ApplyDNS(ctx, DNSConfig{
		MeshSlug:         "ops",
		TUNName:          "ivm0",
		DomainSuffix:     "ivmesh.internal",
		ServiceIPv4:      netip.MustParseAddr("10.240.0.1"),
		ServiceIPv6:      netip.MustParseAddr("fd11:2233:4455::1"),
		GlobalOverride:   true,
		StrictCamouflage: true,
	}); err != nil {
		t.Fatalf("ApplyDNS: %v", err)
	}
	if err := cfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		TUNName: "ivm0",
		HasIPv4: true,
		HasIPv6: false,
	}, true); err != nil {
		t.Fatalf("ApplyExitNode: %v", err)
	}

	assertWindowsNRPTAndFirewallCommands(t, cmds)
	assertWindowsRecoveryClearsNRPTAndFirewall(t, ctx, stateDir)

	uplink, err := cfg.DetectUplink(ctx, 0)
	if err != nil || uplink.InterfaceIdx != 9 || uplink.Gateway != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("DetectUplink = (%+v, %v)", uplink, err)
	}
}

func TestWindowsExitNodeIPv6OnlyAndMeshSlugJournalWithoutDNS(t *testing.T) {
	var cmds []recordedWinCmd
	stateDir := t.TempDir()
	cfg := NewWindowsConfigurator(Options{
		StateDir: stateDir,
		Command: func(_ context.Context, env []string, _, name string, args ...string) (string, string, error) {
			cmds = append(cmds, recordedWinCmd{env: append([]string(nil), env...), name: name, args: append([]string(nil), args...)})
			return "", "", nil
		},
	})
	ctx := context.Background()

	// ApplyExitNode WITHOUT prior ApplyDNS using explicit MeshSlug and IPv6-only Exit Node.
	if err := cfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		MeshSlug: "ops",
		TUNName:  "ivm0",
		HasIPv4:  false,
		HasIPv6:  true,
	}, true); err != nil {
		t.Fatalf("ApplyExitNode ipv6-only: %v", err)
	}
	var sawBlockV4, sawDoQ bool
	for _, c := range cmds {
		if c.name != winPowerShellExe {
			continue
		}
		script := c.args[len(c.args)-1]
		if strings.Contains(script, "53,853,5353,5355") {
			sawDoQ = true
		}
		for _, e := range c.env {
			if e == "IVMESH_BLOCK_IPV4=1" {
				sawBlockV4 = true
			}
		}
	}
	if !sawBlockV4 || !sawDoQ {
		t.Fatalf("expected IVMESH_BLOCK_IPV4=1 and UDP/853 DoQ rule (blockV4=%v doq=%v)", sawBlockV4, sawDoQ)
	}

	jPath, _ := JournalPath(stateDir, "ops")
	if _, err := os.Stat(jPath); err != nil {
		t.Fatalf("expected mesh-slug keyed journal %s created: %v", jPath, err)
	}
	if err := cfg.ClearExitNode(ctx, "ivm0", 0); err != nil {
		t.Fatalf("ClearExitNode: %v", err)
	}
	if _, err := os.Stat(jPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected firewall-only journal cleared cleanly on ClearExitNode, err=%v", err)
	}
}
