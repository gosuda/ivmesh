//go:build linux

package osnet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

type resolvOwnerSpec struct {
	servers []netip.Addr
	domains []string
}

// LinuxConfigurator manages kernel TUN addresses, routes, policy-routing Exit Node
// rules, atomic nftables isolation/leak-guard tables, and systemd-resolved or
// ref-counted /etc/resolv.conf DNS configuration on Linux without CGO.
type LinuxConfigurator struct {
	opts              Options
	resolvConfPath    string
	systemdResolvedFn func(context.Context) bool
	readProcFn        func(string) (string, error)
	ifaceIndexFn      func(string) (int, error)

	mu                sync.Mutex
	appliedRoutes     map[string][]netip.Prefix
	activeExit        map[string]routing.LinuxExitNodePlan
	activeDNS         map[string]string // meshSlug -> tunName
	resolvOwners      map[string]resolvOwnerSpec
	resolvOrigBackup  string
	resolvOrigSymlink string
	isolationActive   bool
}

func newPlatformConfigurator(opts Options) Configurator {
	return NewLinuxConfigurator(opts)
}

// NewLinuxConfigurator constructs a Linux kernel Configurator.
func NewLinuxConfigurator(opts Options) *LinuxConfigurator {
	if opts.Command == nil {
		opts.Command = DefaultCommandFunc
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	c := &LinuxConfigurator{
		opts:           opts,
		resolvConfPath: "/etc/resolv.conf",
		readProcFn: func(p string) (string, error) {
			b, err := os.ReadFile(p)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		ifaceIndexFn: func(name string) (int, error) {
			ifi, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return ifi.Index, nil
		},
		appliedRoutes: make(map[string][]netip.Prefix),
		activeExit:    make(map[string]routing.LinuxExitNodePlan),
		activeDNS:     make(map[string]string),
		resolvOwners:  make(map[string]resolvOwnerSpec),
	}
	c.systemdResolvedFn = c.probeSystemdResolved
	return c
}

func (c *LinuxConfigurator) probeSystemdResolved(ctx context.Context) bool {
	_, _, err := c.opts.Command(ctx, nil, "", "resolvectl", "status")
	return err == nil
}

func (c *LinuxConfigurator) ConfigureLink(ctx context.Context, cfg LinkConfig) error {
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
		if err := c.configureLinkIPv4(ctx, cfg.TUNName, cfg.IPv4); err != nil {
			return err
		}
	}
	if cfg.IPv6.IsValid() {
		if err := c.configureLinkIPv6(ctx, cfg.TUNName, cfg.IPv6); err != nil {
			return err
		}
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", "link", "set", "dev", cfg.TUNName, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return fmt.Errorf("osnet/linux: ip link set %s up: %w (%s)", cfg.TUNName, err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *LinuxConfigurator) configureLinkIPv4(ctx context.Context, tunName string, pfx netip.Prefix) error {
	addr := pfx.Addr().WithZone("").Unmap()
	if !addr.Is4() || pfx.Bits() <= 0 || pfx.Bits() > 32 {
		return fmt.Errorf("%w: invalid IPv4 link address %q", ErrInvalidAddress, pfx)
	}
	cidr := fmt.Sprintf("%s/%d", addr.String(), pfx.Bits())
	if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", "addr", "replace", cidr, "dev", tunName); err != nil {
		return fmt.Errorf("osnet/linux: ip addr replace %s dev %s: %w (%s)", cidr, tunName, err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *LinuxConfigurator) configureLinkIPv6(ctx context.Context, tunName string, pfx netip.Prefix) error {
	addr := pfx.Addr().WithZone("")
	if !addr.Is6() || addr.Is4In6() || pfx.Bits() <= 0 || pfx.Bits() > 128 {
		return fmt.Errorf("%w: invalid IPv6 link address %q", ErrInvalidAddress, pfx)
	}
	cidr := fmt.Sprintf("%s/%d", addr.String(), pfx.Bits())
	if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", "-6", "addr", "replace", cidr, "dev", tunName); err != nil {
		return fmt.Errorf("osnet/linux: ip -6 addr replace %s dev %s: %w (%s)", cidr, tunName, err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *LinuxConfigurator) SyncRoutes(ctx context.Context, tunName string, routes []netip.Prefix) error {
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
		args := linuxRouteArgs(p, "replace", tunName)
		if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", args...); err != nil {
			saveActive()
			return fmt.Errorf("osnet/linux: ip %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
		active[p] = struct{}{}
	}
	for _, p := range prev {
		if _, keep := desiredSet[p]; keep {
			continue
		}
		args := linuxRouteArgs(p, "del", tunName)
		if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", args...); err != nil && !isBenignLinuxNotFound(stderr) {
			saveActive()
			return fmt.Errorf("osnet/linux: ip %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
		delete(active, p)
	}

	c.mu.Lock()
	c.appliedRoutes[tunName] = desired
	c.mu.Unlock()
	return nil
}

func linuxRouteArgs(p netip.Prefix, action, tunName string) []string {
	if p.Addr().Is6() {
		return []string{"-6", "route", action, p.Masked().String(), "dev", tunName}
	}
	return []string{"route", action, p.Masked().String(), "dev", tunName}
}

func isBenignLinuxNotFound(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "no such process") ||
		strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "cannot find device")
}

func (c *LinuxConfigurator) ApplyExitNode(ctx context.Context, cfg routing.ExitNodeConfig, _ bool) error {
	if err := ValidateTUNName(cfg.TUNName); err != nil {
		return err
	}
	plan, err := routing.BuildLinuxExitNodePlan(cfg)
	if err != nil {
		return err
	}
	for _, warn := range routing.CheckLinuxRPFilter(c.readProcFn) {
		c.opts.Logger.Warn("linux exit-node rp_filter advisory", "advisory", warn)
	}

	c.mu.Lock()
	prevPlan, hadPrev := c.activeExit[cfg.TUNName]
	c.mu.Unlock()

	if hadPrev {
		c.removeExitPlanRules(ctx, prevPlan.Rules)
		c.flushExitRouteTable(ctx, prevPlan.Table)
	}
	if err := c.installExitPlanRoutes(ctx, plan); err != nil {
		c.flushExitRouteTable(ctx, plan.Table)
		return err
	}
	addedRules := make([]routing.PolicyRule, 0, len(plan.Rules))
	for _, rule := range plan.Rules {
		_, _, _ = c.opts.Command(ctx, nil, "", "ip", BuildLinuxRuleArgs(rule, "del")...)
		addArgs := BuildLinuxRuleArgs(rule, "add")
		if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", addArgs...); err != nil {
			c.removeExitPlanRules(ctx, addedRules)
			c.flushExitRouteTable(ctx, plan.Table)
			return fmt.Errorf("osnet/linux: ip %v: %w (%s)", addArgs, err, strings.TrimSpace(stderr))
		}
		addedRules = append(addedRules, rule)
	}

	c.mu.Lock()
	c.activeExit[cfg.TUNName] = plan
	c.mu.Unlock()
	return nil
}

func (c *LinuxConfigurator) installExitPlanRoutes(ctx context.Context, plan routing.LinuxExitNodePlan) error {
	tableStr := strconv.Itoa(plan.Table)
	for _, r := range plan.Routes {
		var args []string
		if r.Family == 6 {
			args = append(args, "-6")
		}
		if r.Blackhole {
			args = append(args, "route", "replace", "blackhole", r.Dst.Masked().String(), "table", tableStr)
		} else {
			if err := ValidateTUNName(r.Device); err != nil {
				return err
			}
			args = append(args, "route", "replace", r.Dst.Masked().String(), "dev", r.Device, "table", tableStr)
		}
		if _, stderr, err := c.opts.Command(ctx, nil, "", "ip", args...); err != nil {
			return fmt.Errorf("osnet/linux: ip %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

func (c *LinuxConfigurator) removeExitPlanRules(ctx context.Context, rules []routing.PolicyRule) {
	for _, rule := range rules {
		_, _, _ = c.opts.Command(ctx, nil, "", "ip", BuildLinuxRuleArgs(rule, "del")...)
	}
}

func (c *LinuxConfigurator) flushExitRouteTable(ctx context.Context, table int) {
	if table <= 0 {
		table = routing.DefaultLinuxRouteTable
	}
	tableStr := strconv.Itoa(table)
	_, _, _ = c.opts.Command(ctx, nil, "", "ip", "route", "flush", "table", tableStr)
	_, _, _ = c.opts.Command(ctx, nil, "", "ip", "-6", "route", "flush", "table", tableStr)
}

func (c *LinuxConfigurator) ClearExitNode(ctx context.Context, tunName string, table int) error {
	if err := ValidateTUNName(tunName); err != nil {
		return err
	}
	c.mu.Lock()
	plan, hadPlan := c.activeExit[tunName]
	delete(c.activeExit, tunName)
	c.mu.Unlock()

	if hadPlan {
		table = plan.Table
		for _, rule := range plan.Rules {
			delArgs := BuildLinuxRuleArgs(rule, "del")
			_, _, _ = c.opts.Command(ctx, nil, "", "ip", delArgs...)
		}
	}
	if table <= 0 {
		table = routing.DefaultLinuxRouteTable
	}
	tableStr := strconv.Itoa(table)
	_, _, _ = c.opts.Command(ctx, nil, "", "ip", "route", "flush", "table", tableStr)
	_, _, _ = c.opts.Command(ctx, nil, "", "ip", "-6", "route", "flush", "table", tableStr)
	return nil
}

func (c *LinuxConfigurator) SyncIsolation(ctx context.Context, cfg *IsolationConfig) error {
	if cfg == nil {
		_, stderr, err := c.opts.Command(ctx, nil, "", "nft", "delete", "table", "inet", "ivmesh")
		c.mu.Lock()
		c.isolationActive = false
		c.mu.Unlock()
		if err != nil && !isBenignLinuxNotFound(stderr) {
			return fmt.Errorf("osnet/linux: nft delete table inet ivmesh: %w (%s)", err, strings.TrimSpace(stderr))
		}
		return nil
	}
	plan, err := multimesh.BuildIsolationNftablesWithLeakGuard(cfg.LegacyInterfaces, cfg.BridgeExceptions, cfg.LeakGuard)
	if err != nil {
		return err
	}
	script := plan.RenderAtomic()
	if _, stderr, err := c.opts.Command(ctx, nil, script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("osnet/linux: nft -f -: %w (%s)", err, strings.TrimSpace(stderr))
	}
	c.mu.Lock()
	c.isolationActive = true
	c.mu.Unlock()
	return nil
}

func (c *LinuxConfigurator) ApplyDNS(ctx context.Context, cfg DNSConfig) error {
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

	if c.systemdResolvedFn(ctx) {
		if err := journal.Save(dns.JournalEntry{
			Platform:  "linux-resolved",
			Target:    cfg.TUNName,
			UpdatedAt: time.Now().UTC(),
			GlobalDNS: cfg.GlobalOverride,
		}); err != nil {
			return fmt.Errorf("osnet/linux: save resolved rollback journal: %w", err)
		}
		if err := c.applySystemdResolved(ctx, cfg.TUNName, servers, domains, cfg.GlobalOverride); err != nil {
			return err
		}
	} else {
		if err := c.applyResolvConf(cfg.MeshSlug, cfg.TUNName, servers, domains, cfg.GlobalOverride, journal); err != nil {
			return err
		}
	}

	c.mu.Lock()
	c.activeDNS[cfg.MeshSlug] = cfg.TUNName
	c.mu.Unlock()
	return nil
}

func (c *LinuxConfigurator) applySystemdResolved(
	ctx context.Context,
	tunName string,
	servers []netip.Addr,
	domains []string,
	globalOverride bool,
) error {
	dnsArgs := make([]string, 0, 2+len(servers))
	dnsArgs = append(dnsArgs, "dns", tunName)
	for _, s := range servers {
		dnsArgs = append(dnsArgs, s.String())
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "resolvectl", dnsArgs...); err != nil {
		return fmt.Errorf("osnet/linux: resolvectl dns: %w (%s)", err, strings.TrimSpace(stderr))
	}

	domArgs := make([]string, 0, 3+len(domains))
	domArgs = append(domArgs, "domain", tunName)
	for _, d := range domains {
		domArgs = append(domArgs, "~"+d)
	}
	if globalOverride {
		domArgs = append(domArgs, "~.")
	}
	if len(domArgs) > 2 {
		if _, stderr, err := c.opts.Command(ctx, nil, "", "resolvectl", domArgs...); err != nil {
			return fmt.Errorf("osnet/linux: resolvectl domain: %w (%s)", err, strings.TrimSpace(stderr))
		}
	}
	defVal := "false"
	if globalOverride {
		defVal = "true"
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "resolvectl", "default-route", tunName, defVal); err != nil {
		return fmt.Errorf("osnet/linux: resolvectl default-route: %w (%s)", err, strings.TrimSpace(stderr))
	}
	_, _, _ = c.opts.Command(ctx, nil, "", "resolvectl", "llmnr", tunName, "no")
	_, _, _ = c.opts.Command(ctx, nil, "", "resolvectl", "mdns", tunName, "no")
	return nil
}

func (c *LinuxConfigurator) captureOrigResolvConfLocked() {
	if len(c.resolvOwners) != 0 {
		return
	}
	c.resolvOrigBackup = ""
	c.resolvOrigSymlink = ""
	info, err := os.Lstat(c.resolvConfPath)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if tgt, rerr := os.Readlink(c.resolvConfPath); rerr == nil {
			c.resolvOrigSymlink = tgt
		}
		return
	}
	if raw, rerr := os.ReadFile(c.resolvConfPath); rerr == nil {
		c.resolvOrigBackup = string(raw)
	}
}

func (c *LinuxConfigurator) applyResolvConf(
	meshSlug, tunName string,
	servers []netip.Addr,
	domains []string,
	globalOverride bool,
	journal dns.RollbackJournal,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.captureOrigResolvConfLocked()
	if err := journal.Save(dns.JournalEntry{
		Platform:      "linux-resolvconf",
		Target:        tunName,
		Backup:        c.resolvOrigBackup,
		SymlinkTarget: c.resolvOrigSymlink,
		UpdatedAt:     time.Now().UTC(),
		GlobalDNS:     globalOverride,
	}); err != nil {
		return fmt.Errorf("osnet/linux: save resolv.conf rollback journal: %w", err)
	}

	prevSpec, hadPrev := c.resolvOwners[meshSlug]
	wasEmpty := len(c.resolvOwners) == 0
	c.resolvOwners[meshSlug] = resolvOwnerSpec{
		servers: append([]netip.Addr(nil), servers...),
		domains: append([]string(nil), domains...),
	}
	rendered := renderCombinedResolvConf(c.resolvOwners)

	// If resolv.conf was a symlink, remove the symlink before atomic replacement so we do not follow it.
	unlinkedSymlink := false
	if c.resolvOrigSymlink != "" && wasEmpty {
		if err := os.Remove(c.resolvConfPath); err == nil {
			unlinkedSymlink = true
		}
	}
	if err := writeFileAtomic(c.resolvConfPath, []byte(rendered), 0o644); err != nil {
		if hadPrev {
			c.resolvOwners[meshSlug] = prevSpec
		} else {
			delete(c.resolvOwners, meshSlug)
		}
		if unlinkedSymlink {
			_ = os.Symlink(c.resolvOrigSymlink, c.resolvConfPath)
		}
		return fmt.Errorf("osnet/linux: write %s: %w", c.resolvConfPath, err)
	}
	return nil
}

func renderCombinedResolvConf(owners map[string]resolvOwnerSpec) string {
	slugs := make([]string, 0, len(owners))
	for s := range owners {
		slugs = append(slugs, s)
	}
	sort.Strings(slugs)

	seenDom := make(map[string]struct{})
	var domains []string
	seenSrv := make(map[netip.Addr]struct{})
	var servers []netip.Addr
	for _, s := range slugs {
		spec := owners[s]
		for _, d := range spec.domains {
			if _, ok := seenDom[d]; !ok {
				seenDom[d] = struct{}{}
				domains = append(domains, d)
			}
		}
		for _, srv := range spec.servers {
			if _, ok := seenSrv[srv]; !ok {
				seenSrv[srv] = struct{}{}
				servers = append(servers, srv)
			}
		}
	}
	var b strings.Builder
	b.WriteString("# ivmesh-managed\n")
	if len(domains) > 0 {
		b.WriteString("search ")
		b.WriteString(strings.Join(domains, " "))
		b.WriteByte('\n')
	}
	for _, srv := range servers {
		b.WriteString("nameserver ")
		b.WriteString(srv.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func (c *LinuxConfigurator) RestoreDNS(ctx context.Context, meshSlug, tunName string) error {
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
		if tunName != "" {
			if err := ValidateTUNName(tunName); err == nil && c.systemdResolvedFn(ctx) {
				_, _, _ = c.opts.Command(ctx, nil, "", "resolvectl", "revert", tunName)
			}
		}
		c.mu.Lock()
		delete(c.activeDNS, meshSlug)
		delete(c.resolvOwners, meshSlug)
		c.mu.Unlock()
		return nil
	}
	return c.restoreFromEntry(ctx, meshSlug, entry, journal)
}

func (c *LinuxConfigurator) RecoverPendingDNS(ctx context.Context, meshSlug string) error {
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

func (c *LinuxConfigurator) restoreFromEntry(
	ctx context.Context,
	meshSlug string,
	entry *dns.JournalEntry,
	journal dns.RollbackJournal,
) error {
	switch entry.Platform {
	case "linux-resolved":
		if entry.Target != "" && ValidateTUNName(entry.Target) == nil {
			_, _, _ = c.opts.Command(ctx, nil, "", "resolvectl", "revert", entry.Target)
		}
	case "linux-resolvconf":
		if err := c.restoreResolvConfEntry(meshSlug, entry); err != nil {
			return err
		}
	}
	c.mu.Lock()
	delete(c.activeDNS, meshSlug)
	c.mu.Unlock()
	return journal.Clear()
}

func (c *LinuxConfigurator) restoreResolvConfEntry(meshSlug string, entry *dns.JournalEntry) error {
	c.mu.Lock()
	delete(c.resolvOwners, meshSlug)
	remaining := len(c.resolvOwners)
	var rerender string
	if remaining > 0 {
		rerender = renderCombinedResolvConf(c.resolvOwners)
	}
	c.mu.Unlock()
	if remaining > 0 {
		if err := writeFileAtomic(c.resolvConfPath, []byte(rerender), 0o644); err != nil {
			return fmt.Errorf("osnet/linux: update %s: %w", c.resolvConfPath, err)
		}
		return nil
	}
	if entry.SymlinkTarget != "" {
		_ = os.Remove(c.resolvConfPath)
		if err := os.Symlink(entry.SymlinkTarget, c.resolvConfPath); err != nil {
			return fmt.Errorf("osnet/linux: restore resolv.conf symlink: %w", err)
		}
		return nil
	}
	if entry.Backup != "" {
		if err := writeFileAtomic(c.resolvConfPath, []byte(entry.Backup), 0o644); err != nil {
			return fmt.Errorf("osnet/linux: restore %s: %w", c.resolvConfPath, err)
		}
	}
	return nil
}

func (c *LinuxConfigurator) DetectUplink(ctx context.Context, fwMark uint32) (UplinkInfo, error) {
	if fwMark == 0 {
		fwMark = routing.DefaultLinuxFwMark
	}
	markStr := fmt.Sprintf("0x%x", fwMark)
	stdout, _, err := c.opts.Command(ctx, nil, "", "ip", "-o", "route", "get", "1.1.1.1", "mark", markStr)
	var info UplinkInfo
	if err == nil {
		if iface, gw, ok := ParseLinuxRouteGetOutput(stdout); ok {
			info.InterfaceName = iface
			info.Gateway = gw
			info.HasIPv4 = true
			if idx, ierr := c.ifaceIndexFn(iface); ierr == nil {
				info.InterfaceIdx = idx
			}
		}
	}
	stdout6, _, err6 := c.opts.Command(ctx, nil, "", "ip", "-6", "-o", "route", "get", "2606:4700:4700::1111", "mark", markStr)
	if err6 == nil {
		if iface6, gw6, ok := ParseLinuxRouteGetOutput(stdout6); ok {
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
		return UplinkInfo{}, fmt.Errorf("osnet/linux: detect uplink: %w", err)
	}
	return info, nil
}

func (c *LinuxConfigurator) Close(ctx context.Context) error {
	c.mu.Lock()
	dnsMap := make(map[string]string, len(c.activeDNS))
	maps.Copy(dnsMap, c.activeDNS)
	exitMap := make(map[string]int, len(c.activeExit))
	for tun, plan := range c.activeExit {
		exitMap[tun] = plan.Table
	}
	routeKeys := make([]string, 0, len(c.appliedRoutes))
	for tun := range c.appliedRoutes {
		routeKeys = append(routeKeys, tun)
	}
	isoActive := c.isolationActive
	c.mu.Unlock()

	var errs []error
	for slug, tun := range dnsMap {
		if err := c.RestoreDNS(ctx, slug, tun); err != nil {
			errs = append(errs, err)
		}
	}
	for tun, tbl := range exitMap {
		if err := c.ClearExitNode(ctx, tun, tbl); err != nil {
			errs = append(errs, err)
		}
	}
	for _, tun := range routeKeys {
		if err := c.SyncRoutes(ctx, tun, nil); err != nil {
			errs = append(errs, err)
		}
	}
	if isoActive {
		if err := c.SyncIsolation(ctx, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
