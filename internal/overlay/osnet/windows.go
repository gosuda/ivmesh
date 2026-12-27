//go:build windows

package osnet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	winPowerShellExe = "powershell.exe"

	// Static env-var-only PowerShell script for Exit Node non-TUN leak guard.
	// Zero string interpolation of external arguments.
	winPSApplyLeakGuard = `$ErrorActionPreference = 'Stop'
$grp = $env:IVMESH_FW_GROUP
$tun = $env:IVMESH_TUN_ALIAS
if (-not $grp -or -not $tun) { throw 'missing required firewall env vars' }
Get-NetFirewallRule -Group $grp -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
$nonTunAliases = @(Get-NetIPInterface | Where-Object { $_.InterfaceAlias -ne $tun -and $_.InterfaceAlias -notlike '*Loopback*' } | Select-Object -ExpandProperty InterfaceAlias -Unique)
if ($nonTunAliases.Count -gt 0) {
  if ($env:IVMESH_BLOCK_IPV4 -eq '1') {
    New-NetFirewallRule -DisplayName ($grp + ' block-ipv4') -Group $grp -Direction Outbound -Action Block -Profile Any -InterfaceAlias $nonTunAliases -RemoteAddress '0.0.0.0/0' | Out-Null
  }
  if ($env:IVMESH_BLOCK_IPV6 -eq '1') {
    New-NetFirewallRule -DisplayName ($grp + ' block-ipv6') -Group $grp -Direction Outbound -Action Block -Profile Any -InterfaceAlias $nonTunAliases -RemoteAddress '::/0' | Out-Null
  }
  if ($env:IVMESH_BLOCK_DNS -eq '1') {
    New-NetFirewallRule -DisplayName ($grp + ' block-dns-udp') -Group $grp -Direction Outbound -Action Block -Profile Any -InterfaceAlias $nonTunAliases -Protocol UDP -RemotePort 53,853,5353,5355 | Out-Null
    New-NetFirewallRule -DisplayName ($grp + ' block-dns-tcp') -Group $grp -Direction Outbound -Action Block -Profile Any -InterfaceAlias $nonTunAliases -Protocol TCP -RemotePort 53,853 | Out-Null
  }
}
`

	winPSClearLeakGuard = `$ErrorActionPreference = 'Stop'
$grp = $env:IVMESH_FW_GROUP
if ($grp) {
  Get-NetFirewallRule -Group $grp -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
`

	winPSApplyNRPT = `$ErrorActionPreference = 'Stop'
$comment = $env:IVMESH_NRPT_COMMENT
$nsRaw = $env:IVMESH_NRPT_NAMESPACES
$srvRaw = $env:IVMESH_NRPT_SERVERS
if (-not $comment -or -not $srvRaw) { throw 'missing required NRPT env vars' }
Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $comment } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }
$servers = @($srvRaw.Split(',') | Where-Object { $_ -ne '' })
$namespaces = @($nsRaw.Split(',') | Where-Object { $_ -ne '' })
foreach ($ns in $namespaces) {
  Add-DnsClientNrptRule -Namespace $ns -NameServers $servers -Comment $comment | Out-Null
}
`

	winPSClearNRPT = `$ErrorActionPreference = 'Stop'
$comment = $env:IVMESH_NRPT_COMMENT
if ($comment) {
  Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $comment } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }
}
`

	winPSDetectUplink = `$ErrorActionPreference = 'Stop'
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notlike 'ivm*' -and $_.InterfaceAlias -notlike '*Loopback*' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
if ($null -ne $r) {
  Write-Output ("{0}|{1}" -f $r.InterfaceIndex, $r.NextHop)
}
`
)

// WindowsConfigurator manages Wintun interface addressing, routes, Exit Node
// split-default + non-TUN Windows Firewall leak guard, and NRPT DNS rules
// without CGO.
type WindowsConfigurator struct {
	opts Options

	mu            sync.Mutex
	appliedRoutes map[string][]netip.Prefix
	activeExit    map[string]string // tunName -> meshSlug (optional)
	activeDNS     map[string]string // meshSlug -> tunName
	fwGroups      map[string]string // tunName -> firewallGroup
}

func newPlatformConfigurator(opts Options) Configurator {
	return NewWindowsConfigurator(opts)
}

// NewWindowsConfigurator constructs a Windows Configurator.
func NewWindowsConfigurator(opts Options) *WindowsConfigurator {
	if opts.Command == nil {
		opts.Command = DefaultCommandFunc
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &WindowsConfigurator{
		opts:          opts,
		appliedRoutes: make(map[string][]netip.Prefix),
		activeExit:    make(map[string]string),
		activeDNS:     make(map[string]string),
		fwGroups:      make(map[string]string),
	}
}

func (c *WindowsConfigurator) runPS(ctx context.Context, env []string, script string) (string, string, error) {
	return c.opts.Command(
		ctx,
		env,
		"",
		winPowerShellExe,
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-Command", script,
	)
}

func isBenignNetshExists(stdout, stderr string) bool {
	combined := strings.ToLower(stdout + " " + stderr)
	return strings.Contains(combined, "object already exists")
}

func isBenignNetshNotFound(stdout, stderr string) bool {
	combined := strings.ToLower(stdout + " " + stderr)
	return strings.Contains(combined, "element not found") || strings.Contains(combined, "cannot find")
}

func (c *WindowsConfigurator) ConfigureLink(ctx context.Context, cfg LinkConfig) error {
	if err := ValidateWindowsTUNName(cfg.TUNName); err != nil {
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
		if err := c.configureLinkIPv6(ctx, cfg.TUNName, cfg.IPv6, cfg.MTU); err != nil {
			return err
		}
	}
	return nil
}

func (c *WindowsConfigurator) configureLinkIPv4(ctx context.Context, tunName string, pfx netip.Prefix, mtu int) error {
	addr := pfx.Addr().WithZone("").Unmap()
	if !addr.Is4() || pfx.Bits() <= 0 || pfx.Bits() > 32 {
		return fmt.Errorf("%w: invalid IPv4 link address %q", ErrInvalidAddress, pfx)
	}
	mask, err := IPv4MaskString(pfx.Bits())
	if err != nil {
		return err
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "netsh", "interface", "ipv4", "set", "address",
		"name="+tunName, "source=static", "address="+addr.String(), "mask="+mask, "store=active"); err != nil {
		return fmt.Errorf("osnet/windows: netsh set ipv4 address: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "netsh", "interface", "ipv4", "set", "subinterface",
		tunName, "mtu="+strconv.Itoa(mtu), "store=active"); err != nil {
		return fmt.Errorf("osnet/windows: netsh set ipv4 mtu: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *WindowsConfigurator) configureLinkIPv6(ctx context.Context, tunName string, pfx netip.Prefix, mtu int) error {
	addr := pfx.Addr().WithZone("")
	if !addr.Is6() || addr.Is4In6() || pfx.Bits() <= 0 || pfx.Bits() > 128 {
		return fmt.Errorf("%w: invalid IPv6 link address %q", ErrInvalidAddress, pfx)
	}
	cidr := fmt.Sprintf("%s/%d", addr.String(), pfx.Bits())
	if stdout, stderr, err := c.opts.Command(ctx, nil, "", "netsh", "interface", "ipv6", "add", "address",
		"interface="+tunName, "address="+cidr, "store=active"); err != nil && !isBenignNetshExists(stdout, stderr) {
		return fmt.Errorf("osnet/windows: netsh add ipv6 address: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if _, stderr, err := c.opts.Command(ctx, nil, "", "netsh", "interface", "ipv6", "set", "subinterface",
		tunName, "mtu="+strconv.Itoa(mtu), "store=active"); err != nil {
		return fmt.Errorf("osnet/windows: netsh set ipv6 mtu: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *WindowsConfigurator) SyncRoutes(ctx context.Context, tunName string, routes []netip.Prefix) error {
	if err := ValidateWindowsTUNName(tunName); err != nil {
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
		args := windowsNetshRouteArgs(p, "add", tunName)
		if stdout, stderr, err := c.opts.Command(ctx, nil, "", "netsh", args...); err != nil && !isBenignNetshExists(stdout, stderr) {
			saveActive()
			return fmt.Errorf("osnet/windows: netsh %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
		active[p] = struct{}{}
	}
	for _, p := range prev {
		if _, keep := desiredSet[p]; keep {
			continue
		}
		args := windowsNetshRouteArgs(p, "delete", tunName)
		if stdout, stderr, err := c.opts.Command(ctx, nil, "", "netsh", args...); err != nil && !isBenignNetshNotFound(stdout, stderr) {
			saveActive()
			return fmt.Errorf("osnet/windows: netsh %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
		delete(active, p)
	}

	c.mu.Lock()
	c.appliedRoutes[tunName] = desired
	c.mu.Unlock()
	return nil
}

func windowsNetshRouteArgs(p netip.Prefix, action, tunName string) []string {
	fam := "ipv4"
	if p.Addr().Is6() {
		fam = "ipv6"
	}
	return []string{"interface", fam, action, "route", "prefix=" + p.Masked().String(), "interface=" + tunName, "store=active"}
}

func (c *WindowsConfigurator) findMeshSlugForTUNLocked(tunName string) string {
	for slug, t := range c.activeDNS {
		if t == tunName {
			return slug
		}
	}
	return ""
}

func (c *WindowsConfigurator) ApplyExitNode(ctx context.Context, cfg routing.ExitNodeConfig, globalDNSOverride bool) error {
	if err := ValidateWindowsTUNName(cfg.TUNName); err != nil {
		return err
	}
	if !cfg.HasIPv4 && !cfg.HasIPv6 {
		return errors.New("osnet/windows: exit node must support IPv4, IPv6, or both")
	}

	fwGroup := "ivmesh-managed:" + cfg.TUNName
	slug := strings.TrimSpace(cfg.MeshSlug)
	if slug == "" {
		c.mu.Lock()
		slug = c.findMeshSlugForTUNLocked(cfg.TUNName)
		c.mu.Unlock()
	}

	// Persist FirewallGroup into the rollback journal BEFORE installing rules,
	// and record activeExit/fwGroups immediately so ClearExitNode resolves the
	// exact mesh slug journal even if a later route/firewall step fails.
	if err := c.persistFirewallGroupJournal(slug, cfg.TUNName, fwGroup); err != nil {
		return err
	}
	c.mu.Lock()
	c.activeExit[cfg.TUNName] = slug
	c.fwGroups[cfg.TUNName] = fwGroup
	c.mu.Unlock()

	if err := c.addExitSplitRoutes(ctx, cfg); err != nil {
		return err
	}

	blockIPv4 := "0"
	if !cfg.HasIPv4 {
		blockIPv4 = "1"
	}
	blockIPv6 := "0"
	if !cfg.HasIPv6 {
		blockIPv6 = "1"
	}
	blockDNS := "0"
	if globalDNSOverride {
		blockDNS = "1"
	}
	env := []string{
		"IVMESH_FW_GROUP=" + fwGroup,
		"IVMESH_TUN_ALIAS=" + cfg.TUNName,
		"IVMESH_BLOCK_IPV4=" + blockIPv4,
		"IVMESH_BLOCK_IPV6=" + blockIPv6,
		"IVMESH_BLOCK_DNS=" + blockDNS,
	}
	if _, stderr, err := c.runPS(ctx, env, winPSApplyLeakGuard); err != nil {
		return fmt.Errorf("osnet/windows: apply firewall leak guard: %w (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (c *WindowsConfigurator) addExitSplitRoutes(ctx context.Context, cfg routing.ExitNodeConfig) error {
	var pairs [][2]string
	if cfg.HasIPv4 {
		pairs = append(pairs, [2]string{"ipv4", "0.0.0.0/1"}, [2]string{"ipv4", "128.0.0.0/1"})
	}
	if cfg.HasIPv6 {
		pairs = append(pairs, [2]string{"ipv6", "::/1"}, [2]string{"ipv6", "8000::/1"})
	}
	for _, pair := range pairs {
		args := []string{"interface", pair[0], "add", "route", "prefix=" + pair[1], "interface=" + cfg.TUNName, "store=active"}
		if stdout, stderr, err := c.opts.Command(ctx, nil, "", "netsh", args...); err != nil && !isBenignNetshExists(stdout, stderr) {
			return fmt.Errorf("osnet/windows: netsh %v: %w (%s)", args, err, strings.TrimSpace(stderr))
		}
	}
	return nil
}

func (c *WindowsConfigurator) persistFirewallGroupJournal(slug, tunName, fwGroup string) error {
	if c.opts.StateDir == "" {
		return nil
	}
	key := slug
	if key == "" {
		key = strings.ToLower(strings.ReplaceAll(tunName, "_", "-"))
	}
	jPath, err := JournalPath(c.opts.StateDir, key)
	if err != nil {
		return err
	}
	journal := dns.RollbackJournal{Path: jPath}
	entry, _ := journal.Load()
	if entry == nil {
		// Leave Target empty for firewall-only journal entries so ClearExitNode
		// clears the journal cleanly when no NRPT rules were installed.
		entry = &dns.JournalEntry{
			Platform: "windows-nrpt",
		}
	}
	entry.FirewallGroup = fwGroup
	entry.UpdatedAt = time.Now().UTC()
	return journal.Save(*entry)
}

func (c *WindowsConfigurator) ClearExitNode(ctx context.Context, tunName string, _ int) error {
	if err := ValidateWindowsTUNName(tunName); err != nil {
		return err
	}
	for _, pair := range [][2]string{
		{"ipv4", "0.0.0.0/1"},
		{"ipv4", "128.0.0.0/1"},
		{"ipv6", "::/1"},
		{"ipv6", "8000::/1"},
	} {
		args := []string{"interface", pair[0], "delete", "route", "prefix=" + pair[1], "interface=" + tunName, "store=active"}
		_, _, _ = c.opts.Command(ctx, nil, "", "netsh", args...)
	}

	c.mu.Lock()
	fwGroup := c.fwGroups[tunName]
	slug := c.activeExit[tunName]
	delete(c.fwGroups, tunName)
	delete(c.activeExit, tunName)
	c.mu.Unlock()

	if fwGroup == "" {
		fwGroup = "ivmesh-managed:" + tunName
	}
	_, _, _ = c.runPS(ctx, []string{"IVMESH_FW_GROUP=" + fwGroup}, winPSClearLeakGuard)

	// Clear FirewallGroup from journal if present.
	if c.opts.StateDir != "" {
		key := slug
		if key == "" {
			key = strings.ToLower(strings.ReplaceAll(tunName, "_", "-"))
		}
		if jPath, err := JournalPath(c.opts.StateDir, key); err == nil && jPath != "" {
			j := dns.RollbackJournal{Path: jPath}
			if entry, err := j.Load(); err == nil && entry != nil {
				entry.FirewallGroup = ""
				if entry.Target == "" && !entry.GlobalDNS {
					_ = j.Clear()
				} else {
					_ = j.Save(*entry)
				}
			}
		}
	}
	return nil
}

func (c *WindowsConfigurator) SyncIsolation(context.Context, *IsolationConfig) error { return nil }

func (c *WindowsConfigurator) ApplyDNS(ctx context.Context, cfg DNSConfig) error {
	if err := ValidateWindowsTUNName(cfg.TUNName); err != nil {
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

	comment := "ivmesh-managed:" + cfg.TUNName
	var existingFW string
	if prev, err := journal.Load(); err == nil && prev != nil {
		existingFW = prev.FirewallGroup
	}
	if err := journal.Save(dns.JournalEntry{
		Platform:      "windows-nrpt",
		Target:        comment,
		ManagedFiles:  domains,
		FirewallGroup: existingFW,
		UpdatedAt:     time.Now().UTC(),
		GlobalDNS:     cfg.GlobalOverride,
	}); err != nil {
		return fmt.Errorf("osnet/windows: save NRPT rollback journal: %w", err)
	}

	namespaces := make([]string, 0, len(domains)+1)
	if cfg.GlobalOverride {
		namespaces = append(namespaces, ".")
	}
	for _, d := range domains {
		namespaces = append(namespaces, "."+d)
	}
	srvStrs := make([]string, 0, len(servers))
	for _, s := range servers {
		srvStrs = append(srvStrs, s.String())
	}

	env := []string{
		"IVMESH_NRPT_COMMENT=" + comment,
		"IVMESH_NRPT_NAMESPACES=" + strings.Join(namespaces, ","),
		"IVMESH_NRPT_SERVERS=" + strings.Join(srvStrs, ","),
	}
	if _, stderr, err := c.runPS(ctx, env, winPSApplyNRPT); err != nil {
		return fmt.Errorf("osnet/windows: apply NRPT DNS rules: %w (%s)", err, strings.TrimSpace(stderr))
	}

	c.mu.Lock()
	c.activeDNS[cfg.MeshSlug] = cfg.TUNName
	c.mu.Unlock()
	return nil
}

func (c *WindowsConfigurator) RestoreDNS(ctx context.Context, meshSlug, tunName string) error {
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
	comment := ""
	if entry != nil && entry.Target != "" {
		comment = entry.Target
	} else if tunName != "" && ValidateWindowsTUNName(tunName) == nil {
		comment = "ivmesh-managed:" + tunName
	}
	if comment != "" {
		_, _, _ = c.runPS(ctx, []string{"IVMESH_NRPT_COMMENT=" + comment}, winPSClearNRPT)
	}
	c.mu.Lock()
	delete(c.activeDNS, meshSlug)
	c.mu.Unlock()
	if entry != nil && entry.FirewallGroup != "" {
		entry.Target = ""
		entry.GlobalDNS = false
		return journal.Save(*entry)
	}
	return journal.Clear()
}

func (c *WindowsConfigurator) RecoverPendingDNS(ctx context.Context, meshSlug string) error {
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
	if entry.Target != "" {
		_, _, _ = c.runPS(ctx, []string{"IVMESH_NRPT_COMMENT=" + entry.Target}, winPSClearNRPT)
	}
	if entry.FirewallGroup != "" {
		_, _, _ = c.runPS(ctx, []string{"IVMESH_FW_GROUP=" + entry.FirewallGroup}, winPSClearLeakGuard)
	}
	return journal.Clear()
}

func (c *WindowsConfigurator) DetectUplink(ctx context.Context, _ uint32) (UplinkInfo, error) {
	stdout, stderr, err := c.runPS(ctx, nil, winPSDetectUplink)
	if err != nil {
		return UplinkInfo{}, fmt.Errorf("osnet/windows: detect uplink: %w (%s)", err, strings.TrimSpace(stderr))
	}
	idx, gw, ok := ParseWindowsUplinkOutput(stdout)
	if !ok {
		return UplinkInfo{}, nil
	}
	return UplinkInfo{
		InterfaceIdx: idx,
		Gateway:      gw,
		HasIPv4:      true,
	}, nil
}

func (c *WindowsConfigurator) Close(ctx context.Context) error {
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
