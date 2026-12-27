//go:build darwin

package osnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

// DarwinConfigurator manages macOS utun addressing, BSD routes, Exit Node split
// default and blackhole routes, /etc/resolver split-DNS files, and scutil
// global DNS overrides without CGO.
//
// Scope note: macOS Exit Node relies on BSD /1 routes, disabled-family blackhole
// routes, and scutil SupplementalMatchOrders priority ordering. It intentionally
// does not mutate /etc/pf.conf or install PF anchors in v1 to avoid interfering
// with host or enterprise PF rules.
type DarwinConfigurator struct {
	opts         Options
	resolverDir  string
	ifaceIndexFn func(string) (int, error)

	mu            sync.Mutex
	appliedRoutes map[string][]netip.Prefix
	activeExit    map[string]struct{}
	activeDNS     map[string]string // meshSlug -> utunName
}

func newPlatformConfigurator(opts Options) Configurator {
	return NewDarwinConfigurator(opts)
}

// NewDarwinConfigurator constructs a macOS Configurator.
func NewDarwinConfigurator(opts Options) *DarwinConfigurator {
	if opts.Command == nil {
		opts.Command = DefaultCommandFunc
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &DarwinConfigurator{
		opts:        opts,
		resolverDir: "/etc/resolver",
		ifaceIndexFn: func(name string) (int, error) {
			ifi, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return ifi.Index, nil
		},
		appliedRoutes: make(map[string][]netip.Prefix),
		activeExit:    make(map[string]struct{}),
		activeDNS:     make(map[string]string),
	}
}

func (c *DarwinConfigurator) routeAddOrChange(ctx context.Context, args []string) error {
	addArgs := append([]string{"-n", "add"}, args...)
	_, stderr, err := c.opts.Command(ctx, nil, "", "route", addArgs...)
	if err == nil {
		return nil
	}
	if !strings.Contains(strings.ToLower(stderr), "file exists") {
		return fmt.Errorf("osnet/darwin: route %v: %w (%s)", addArgs, err, strings.TrimSpace(stderr))
	}
	chgArgs := append([]string{"-n", "change"}, args...)
	if _, stderr2, err2 := c.opts.Command(ctx, nil, "", "route", chgArgs...); err2 != nil {
		return fmt.Errorf("osnet/darwin: route %v: %w (%s)", chgArgs, err2, strings.TrimSpace(stderr2))
	}
	return nil
}

func (c *DarwinConfigurator) routeDeleteBestEffort(ctx context.Context, args []string) error {
	delArgs := append([]string{"-n", "delete"}, args...)
	_, stderr, err := c.opts.Command(ctx, nil, "", "route", delArgs...)
	if err != nil && !isBenignDarwinRouteNotFound(stderr) {
		return fmt.Errorf("osnet/darwin: route %v: %w (%s)", delArgs, err, strings.TrimSpace(stderr))
	}
	return nil
}

func isBenignDarwinRouteNotFound(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "not in table") || strings.Contains(low, "no such process")
}

func (c *DarwinConfigurator) ConfigureLink(ctx context.Context, cfg LinkConfig) error {
	if err := ValidateTUNName(cfg.TUNName); err != nil {
		return err
	}
	if err := ValidateMTU(cfg.MTU); err != nil {
		return err
	}
	if !cfg.IPv4.IsValid() && !cfg.IPv6.IsValid() {
		return fmt.Errorf("%w: at least one IPv4 or IPv6 address required", ErrInvalidAddress)
	}
	if cfg.IPv4.IsValid() {
		if err := c.configureLinkIPv4(ctx, cfg.TUNName, cfg.IPv4, cfg.MTU); err != nil {
			return err
		}
	}
	if cfg.IPv6.IsValid() {
		if err := c.configureLinkIPv6(ctx, cfg.TUNName, cfg.IPv6); err != nil {
			return err
		}
	}
	return nil
}

func (c *DarwinConfigurator) configureLinkIPv4(ctx context.Context, tunName string, pfx netip.Prefix, mtu int) error {
	addr := pfx.Addr().WithZone("").Unmap()
	if !addr.Is4() || pfx.Bits() <= 0 || pfx.Bits() > 32 {
		return fmt.Errorf("%w: invalid IPv4 link address %q", ErrInvalidAddress, pfx)
	}
	v4Str := addr.String()
	if _, stderr, err := c.opts.Command(ctx, nil, "", "ifconfig", tunName, "inet", v4Str, v4Str, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return fmt.Errorf("osnet/darwin: ifconfig %s inet: %w (%s)", tunName, err, strings.TrimSpace(stderr))
	}
	return c.routeAddOrChange(ctx, []string{"-net", pfx.Masked().String(), "-interface", tunName})
}

func (c *DarwinConfigurator) configureLinkIPv6(ctx context.Context, tunName string, pfx netip.Prefix) error {
	addr := pfx.Addr().WithZone("")
	if !addr.Is6() || addr.Is4In6() || pfx.Bits() <= 0 || pfx.Bits() > 128 {
		return fmt.Errorf("%w: invalid IPv6 link address %q", ErrInvalidAddress, pfx)
	}
	cidr := fmt.Sprintf("%s/%d", addr.String(), pfx.Bits())
	if _, stderr, err := c.opts.Command(ctx, nil, "", "ifconfig", tunName, "inet6", cidr, "up"); err != nil {
		return fmt.Errorf("osnet/darwin: ifconfig %s inet6: %w (%s)", tunName, err, strings.TrimSpace(stderr))
	}
	return c.routeAddOrChange(ctx, []string{"-inet6", "-net", pfx.Masked().String(), "-interface", tunName})
}

func (c *DarwinConfigurator) SyncRoutes(ctx context.Context, tunName string, routes []netip.Prefix) error {
	if err := ValidateTUNName(tunName); err != nil {
		return err
	}
	desired, err := NormalizePrefixList(routes)
	if err != nil {
		return err
	}
	c.mu.Lock()
	prev := append([]netip.Prefix(nil), c.appliedRoutes[tunName]...)
	c.mu.Unlock()

	desiredSet := make(map[netip.Prefix]struct{}, len(desired))
	for _, p := range desired {
		desiredSet[p] = struct{}{}
	}
	active := make(map[netip.Prefix]struct{}, len(prev))
	for _, p := range prev {
		active[p] = struct{}{}
	}
	saveActive := func() {
		list := make([]netip.Prefix, 0, len(active))
		for p := range active {
			list = append(list, p)
		}
		norm, _ := NormalizePrefixList(list)
		c.mu.Lock()
		c.appliedRoutes[tunName] = norm
		c.mu.Unlock()
	}

	for _, p := range desired {
		if _, exists := active[p]; exists {
			continue
		}
		if err := c.routeAddOrChange(ctx, darwinRouteArgs(p, tunName)); err != nil {
			saveActive()
			return err
		}
		active[p] = struct{}{}
	}
	for _, p := range prev {
		if _, keep := desiredSet[p]; keep {
			continue
		}
		if err := c.routeDeleteBestEffort(ctx, darwinRouteArgs(p, tunName)); err != nil {
			saveActive()
			return err
		}
		delete(active, p)
	}

	c.mu.Lock()
	c.appliedRoutes[tunName] = desired
	c.mu.Unlock()
	return nil
}

func darwinRouteArgs(p netip.Prefix, tunName string) []string {
	if p.Addr().Is6() {
		return []string{"-inet6", "-net", p.Masked().String(), "-interface", tunName}
	}
	return []string{"-net", p.Masked().String(), "-interface", tunName}
}

func (c *DarwinConfigurator) ApplyExitNode(ctx context.Context, cfg routing.ExitNodeConfig, _ bool) error {
	if err := ValidateTUNName(cfg.TUNName); err != nil {
		return err
	}
	if !cfg.HasIPv4 && !cfg.HasIPv6 {
		return errors.New("osnet/darwin: exit node must support IPv4, IPv6, or both")
	}
	c.opts.Logger.Info("macOS exit node active via BSD split-default and blackhole routes (PF firewall anchors are not modified in v1)", "tun", cfg.TUNName)

	if err := c.applyExitRoutes(ctx, false, cfg.HasIPv4, cfg.TUNName); err != nil {
		return err
	}
	if err := c.applyExitRoutes(ctx, true, cfg.HasIPv6, cfg.TUNName); err != nil {
		return err
	}

	c.mu.Lock()
	c.activeExit[cfg.TUNName] = struct{}{}
	c.mu.Unlock()
	return nil
}

func (c *DarwinConfigurator) applyExitRoutes(ctx context.Context, isIPv6, enabled bool, tunName string) error {
	prefixes := [2]string{"0.0.0.0/1", "128.0.0.0/1"}
	loopback := "127.0.0.1"
	if isIPv6 {
		prefixes = [2]string{"::/1", "8000::/1"}
		loopback = "::1"
	}
	for _, pfx := range prefixes {
		var args []string
		if isIPv6 {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", pfx)
		if enabled {
			args = append(args, "-interface", tunName)
		} else {
			args = append(args, loopback, "-blackhole")
		}
		if err := c.routeAddOrChange(ctx, args); err != nil {
			return err
		}
	}
	return nil
}

func (c *DarwinConfigurator) ClearExitNode(ctx context.Context, tunName string, _ int) error {
	if err := ValidateTUNName(tunName); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"-net", "0.0.0.0/1"},
		{"-net", "128.0.0.0/1"},
		{"-inet6", "-net", "::/1"},
		{"-inet6", "-net", "8000::/1"},
	} {
		_ = c.routeDeleteBestEffort(ctx, args)
	}
	c.mu.Lock()
	delete(c.activeExit, tunName)
	c.mu.Unlock()
	return nil
}

func (c *DarwinConfigurator) SyncIsolation(context.Context, *IsolationConfig) error { return nil }

func (c *DarwinConfigurator) ApplyDNS(ctx context.Context, cfg DNSConfig) error {
	if err := ValidateTUNName(cfg.TUNName); err != nil {
		return err
	}
	servers, err := collectDNSServers(cfg)
	if err != nil {
		return err
	}
	domains, err := collectDNSDomains(cfg)
	if err != nil {
		return err
	}
	jPath, err := JournalPath(c.opts.StateDir, cfg.MeshSlug)
	if err != nil {
		return err
	}
	journal := dns.RollbackJournal{Path: jPath}
	prevEntry, _ := journal.Load()

	// Persist the union of old and new managed files BEFORE mutating /etc/resolver
	// or SCDynamicStore so crash recovery cleans both old and new domains cleanly.
	unionFiles := mergeUniqueStrings(prevEntryFiles(prevEntry), domains)
	if err := journal.Save(dns.JournalEntry{
		Platform:     "darwin",
		Target:       cfg.TUNName,
		ManagedFiles: unionFiles,
		UpdatedAt:    time.Now().UTC(),
		GlobalDNS:    cfg.GlobalOverride || (prevEntry != nil && prevEntry.GlobalDNS),
	}); err != nil {
		return fmt.Errorf("osnet/darwin: save DNS rollback journal: %w", err)
	}

	if err := c.writeDarwinResolvers(cfg.TUNName, servers, domains, prevEntry); err != nil {
		return err
	}
	if err := c.syncDarwinGlobalDNS(ctx, cfg.TUNName, servers, cfg.GlobalOverride); err != nil {
		return err
	}

	// Update journal with the exact active managed files and GlobalDNS state.
	if err := journal.Save(dns.JournalEntry{
		Platform:     "darwin",
		Target:       cfg.TUNName,
		ManagedFiles: domains,
		UpdatedAt:    time.Now().UTC(),
		GlobalDNS:    cfg.GlobalOverride,
	}); err != nil {
		return fmt.Errorf("osnet/darwin: finalize DNS rollback journal: %w", err)
	}

	c.mu.Lock()
	c.activeDNS[cfg.MeshSlug] = cfg.TUNName
	c.mu.Unlock()
	return nil
}

func prevEntryFiles(e *dns.JournalEntry) []string {
	if e == nil {
		return nil
	}
	return e.ManagedFiles
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func (c *DarwinConfigurator) writeDarwinResolvers(tunName string, servers []netip.Addr, domains []string, prevEntry *dns.JournalEntry) error {
	content, err := BuildDarwinResolverContent(tunName, servers)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.resolverDir, 0o755); err != nil {
		return fmt.Errorf("osnet/darwin: mkdir %s: %w", c.resolverDir, err)
	}
	desired := make(map[string]struct{}, len(domains))
	for _, dom := range domains {
		desired[dom] = struct{}{}
		target := filepath.Join(c.resolverDir, dom)
		if err := writeFileAtomic(target, []byte(content), 0o644); err != nil {
			return fmt.Errorf("osnet/darwin: write resolver %s: %w", target, err)
		}
	}
	if prevEntry != nil && prevEntry.Target != "" && ValidateTUNName(prevEntry.Target) == nil {
		c.removeMarkedResolvers(prevEntry.Target, prevEntry.ManagedFiles, desired)
	}
	return nil
}

func (c *DarwinConfigurator) removeMarkedResolvers(tunName string, domains []string, keep map[string]struct{}) {
	marker := []byte(DarwinResolverMarker(tunName))
	for _, dom := range domains {
		if _, kept := keep[dom]; kept || ValidateDNSDomain(dom) != nil {
			continue
		}
		p := filepath.Join(c.resolverDir, dom)
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if raw, err := os.ReadFile(p); err == nil && bytes.HasPrefix(raw, marker) {
			_ = os.Remove(p)
		}
	}
}

func (c *DarwinConfigurator) syncDarwinGlobalDNS(ctx context.Context, tunName string, servers []netip.Addr, globalOverride bool) error {
	if globalOverride {
		script, err := BuildDarwinScutilDNSStdin(tunName, servers)
		if err != nil {
			return err
		}
		if _, stderr, err := c.opts.Command(ctx, nil, script, "scutil"); err != nil {
			return fmt.Errorf("osnet/darwin: scutil global DNS: %w (%s)", err, strings.TrimSpace(stderr))
		}
		return nil
	}
	if rmScript, err := BuildDarwinScutilRemoveStdin(tunName); err == nil {
		_, _, _ = c.opts.Command(ctx, nil, rmScript, "scutil")
	}
	return nil
}

func (c *DarwinConfigurator) RestoreDNS(ctx context.Context, meshSlug, tunName string) error {
	if err := ValidateMeshSlug(meshSlug); err != nil {
		return err
	}
	jPath, err := JournalPath(c.opts.StateDir, meshSlug)
	if err != nil {
		return err
	}
	journal := dns.RollbackJournal{Path: jPath}
	entry, err := journal.Load()
	if err != nil {
		return err
	}
	if entry == nil {
		if tunName != "" && ValidateTUNName(tunName) == nil {
			if rmScript, rerr := BuildDarwinScutilRemoveStdin(tunName); rerr == nil {
				_, _, _ = c.opts.Command(ctx, nil, rmScript, "scutil")
			}
		}
		c.mu.Lock()
		delete(c.activeDNS, meshSlug)
		c.mu.Unlock()
		return nil
	}
	return c.restoreFromEntry(ctx, meshSlug, entry, journal)
}

func (c *DarwinConfigurator) RecoverPendingDNS(ctx context.Context, meshSlug string) error {
	if err := ValidateMeshSlug(meshSlug); err != nil {
		return err
	}
	jPath, err := JournalPath(c.opts.StateDir, meshSlug)
	if err != nil {
		return err
	}
	journal := dns.RollbackJournal{Path: jPath}
	entry, err := journal.Load()
	if err != nil || entry == nil {
		return err
	}
	return c.restoreFromEntry(ctx, meshSlug, entry, journal)
}

func (c *DarwinConfigurator) restoreFromEntry(
	ctx context.Context,
	meshSlug string,
	entry *dns.JournalEntry,
	journal dns.RollbackJournal,
) error {
	if entry.Target == "" || ValidateTUNName(entry.Target) != nil {
		return journal.Clear()
	}
	c.removeMarkedResolvers(entry.Target, entry.ManagedFiles, nil)
	// Always remove the SCDynamicStore service key regardless of entry.GlobalDNS
	// so stale global overrides from prior transitions can never persist.
	if rmScript, err := BuildDarwinScutilRemoveStdin(entry.Target); err == nil {
		_, _, _ = c.opts.Command(ctx, nil, rmScript, "scutil")
	}
	c.mu.Lock()
	delete(c.activeDNS, meshSlug)
	c.mu.Unlock()
	return journal.Clear()
}

func (c *DarwinConfigurator) DetectUplink(ctx context.Context, _ uint32) (UplinkInfo, error) {
	stdout, _, err := c.opts.Command(ctx, nil, "", "route", "-n", "get", "default")
	var info UplinkInfo
	if err == nil {
		if iface, gw, ok := ParseDarwinRouteGetOutput(stdout); ok {
			info.InterfaceName = iface
			info.Gateway = gw
			info.HasIPv4 = true
			if idx, ierr := c.ifaceIndexFn(iface); ierr == nil {
				info.InterfaceIdx = idx
			}
		}
	}
	stdout6, _, err6 := c.opts.Command(ctx, nil, "", "route", "-n", "get", "-inet6", "default")
	if err6 == nil {
		if iface6, gw6, ok := ParseDarwinRouteGetOutput(stdout6); ok {
			info.HasIPv6 = true
			if info.InterfaceName == "" {
				info.InterfaceName = iface6
				info.Gateway = gw6
				if idx, ierr := c.ifaceIndexFn(iface6); ierr == nil {
					info.InterfaceIdx = idx
				}
			}
		}
	}
	if !info.HasIPv4 && !info.HasIPv6 && err != nil {
		return UplinkInfo{}, fmt.Errorf("osnet/darwin: detect uplink: %w", err)
	}
	return info, nil
}

func (c *DarwinConfigurator) Close(ctx context.Context) error {
	c.mu.Lock()
	dnsMap := make(map[string]string, len(c.activeDNS))
	maps.Copy(dnsMap, c.activeDNS)
	exitKeys := make([]string, 0, len(c.activeExit))
	for tun := range c.activeExit {
		exitKeys = append(exitKeys, tun)
	}
	routeKeys := make([]string, 0, len(c.appliedRoutes))
	for tun := range c.appliedRoutes {
		routeKeys = append(routeKeys, tun)
	}
	c.mu.Unlock()

	var errs []error
	for slug, tun := range dnsMap {
		if err := c.RestoreDNS(ctx, slug, tun); err != nil {
			errs = append(errs, err)
		}
	}
	for _, tun := range exitKeys {
		if err := c.ClearExitNode(ctx, tun, 0); err != nil {
			errs = append(errs, err)
		}
	}
	for _, tun := range routeKeys {
		if err := c.SyncRoutes(ctx, tun, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
