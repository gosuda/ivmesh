// Package osnet provides CGO-free multi-platform OS network, routing, isolation,
// and DNS configurators for Linux, macOS, and Windows, plus a no-op configurator
// for userspace mode and unsupported targets.
package osnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const defaultCommandTimeout = 10 * time.Second

// CommandFunc executes a single OS administration command with optional extra
// environment variables and stdin, returning captured stdout, stderr, and error.
// Implementations MUST execute name directly without shell interpolation.
type CommandFunc func(ctx context.Context, env []string, stdin, name string, args ...string) (stdout, stderr string, err error)

// DefaultCommandFunc runs commands directly via exec.CommandContext with a
// bounded timeout and zero shell interpolation.
func DefaultCommandFunc(ctx context.Context, env []string, stdin, name string, args ...string) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, defaultCommandTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(runCtx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// Options configures a platform Configurator.
type Options struct {
	StateDir string
	Command  CommandFunc
	Logger   *slog.Logger
}

// LinkConfig specifies IP addresses and MTU for a kernel TUN interface.
type LinkConfig struct {
	TUNName string
	IPv4    netip.Prefix // host address with mesh mask, e.g. 10.240.0.5/16
	IPv6    netip.Prefix // optional host address with mesh mask
	MTU     int
}

// DNSConfig specifies split/global OS DNS configuration for one mounted mesh.
type DNSConfig struct {
	MeshSlug         string
	TUNName          string
	DomainSuffix     string
	ServiceIPv4      netip.Addr
	ServiceIPv6      netip.Addr
	SplitDomains     []string
	GlobalOverride   bool
	StrictCamouflage bool
}

// UplinkInfo describes the host's active physical default-route uplink.
type UplinkInfo struct {
	InterfaceName string
	InterfaceIdx  int
	Gateway       netip.Addr
	HasIPv4       bool
	HasIPv6       bool
}

// IsolationConfig configures daemon-wide Linux table inet ivmesh rules.
type IsolationConfig struct {
	LegacyInterfaces []string
	BridgeExceptions []multimesh.BridgeRuleSpec
	LeakGuard        *multimesh.OutputLeakGuardSpec
}

// Configurator applies and rolls back OS interface, route, Exit Node, isolation,
// and DNS configuration for kernel-mode meshes.
type Configurator interface {
	ConfigureLink(ctx context.Context, cfg LinkConfig) error
	SyncRoutes(ctx context.Context, tunName string, routes []netip.Prefix) error
	ApplyExitNode(ctx context.Context, cfg routing.ExitNodeConfig, globalDNSOverride bool) error
	ClearExitNode(ctx context.Context, tunName string, table int) error
	SyncIsolation(ctx context.Context, cfg *IsolationConfig) error
	ApplyDNS(ctx context.Context, cfg DNSConfig) error
	RestoreDNS(ctx context.Context, meshSlug, tunName string) error
	RecoverPendingDNS(ctx context.Context, meshSlug string) error
	DetectUplink(ctx context.Context, fwMark uint32) (UplinkInfo, error)
	Close(ctx context.Context) error
}

// New returns the native Configurator for the current operating system.
func New(opts Options) Configurator {
	if opts.Command == nil {
		opts.Command = DefaultCommandFunc
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return newPlatformConfigurator(opts)
}

// JournalPath returns the stable per-mesh-slug rollback journal path inside stateDir.
func JournalPath(stateDir, meshSlug string) (string, error) {
	if err := ValidateMeshSlug(meshSlug); err != nil {
		return "", err
	}
	if strings.TrimSpace(stateDir) == "" {
		return "", nil
	}
	return filepath.Join(stateDir, "dns-rollback-"+meshSlug+".json"), nil
}

// collectDNSServers returns validated DNS server IPs for cfg (omitting IPv6 under StrictCamouflage).
func collectDNSServers(cfg DNSConfig) ([]netip.Addr, error) {
	var out []netip.Addr
	if cfg.ServiceIPv4.IsValid() {
		v4 := cfg.ServiceIPv4.WithZone("").Unmap()
		if !v4.Is4() {
			return nil, fmt.Errorf("%w: invalid ServiceIPv4 %q", ErrInvalidAddress, cfg.ServiceIPv4)
		}
		out = append(out, v4)
	}
	if !cfg.StrictCamouflage && cfg.ServiceIPv6.IsValid() {
		v6 := cfg.ServiceIPv6.WithZone("")
		if !v6.Is6() || v6.Is4In6() {
			return nil, fmt.Errorf("%w: invalid ServiceIPv6 %q", ErrInvalidAddress, cfg.ServiceIPv6)
		}
		out = append(out, v6)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no valid DNS service IP configured", ErrInvalidAddress)
	}
	return out, nil
}

// collectDNSDomains returns deduplicated, validated lowercase domains for Split-DNS.
func collectDNSDomains(cfg DNSConfig) ([]string, error) {
	if err := ValidateMeshSlug(cfg.MeshSlug); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(dom string) error {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
		if d == "" {
			return nil
		}
		if err := ValidateDNSDomain(d); err != nil {
			return err
		}
		if _, dup := seen[d]; dup {
			return nil
		}
		seen[d] = struct{}{}
		out = append(out, d)
		return nil
	}
	if cfg.DomainSuffix != "" {
		suffix := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfg.DomainSuffix), "."))
		if err := add(cfg.MeshSlug + "." + suffix); err != nil {
			return nil, err
		}
		if err := add(suffix); err != nil {
			return nil, err
		}
	}
	for _, sd := range cfg.SplitDomains {
		if err := add(sd); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("osnet: refusing to overwrite symlink %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
