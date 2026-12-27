package routing

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultLinuxRouteTable is disjoint from Tailscale's table 52.
	DefaultLinuxRouteTable = 5300
	// DefaultLinuxFwMark is disjoint from Tailscale's 0x80000 mark.
	DefaultLinuxFwMark     uint32 = 0x40000
	DefaultLinuxFwMarkMask uint32 = 0x40000

	TailscaleLinuxRouteTable        = 52
	TailscaleLinuxFwMark     uint32 = 0x80000
)

// MountedMeshRoute associates a mounted mesh CIDR with its own TUN device
// inside Linux Exit Node table 5300 so multi-mesh traffic never blackholes.
type MountedMeshRoute struct {
	Prefix netip.Prefix
	Device string
}

// ExitNodeConfig specifies dual-stack Exit Node routing and loop prevention parameters.
type ExitNodeConfig struct {
	MeshSlug             string
	TUNName              string
	HasIPv4              bool
	HasIPv6              bool
	AllowLANAccess       bool
	LinuxTable           int
	LinuxFwMark          uint32
	LinuxFwMarkMask      uint32
	MountedMeshRoutes    []MountedMeshRoute
	MountedMeshCIDRs     []netip.Prefix
	ApprovedSubnetRoutes []netip.Prefix
	UplinkInterface      string
	UplinkIndex          int
}

// PolicyRule describes a Linux ip rule / ip -6 rule entry.
type PolicyRule struct {
	Family            int // 4 or 6
	Priority          int
	Table             string // "main" or numeric table e.g. "5300"
	SuppressPrefixLen int    // -1 if unused
	FwMark            uint32
	FwMarkMask        uint32
	InvertFwMark      bool
}

// RouteSpec describes a route installed in the Exit Node routing table.
type RouteSpec struct {
	Family    int // 4 or 6
	Table     int
	Dst       netip.Prefix
	Device    string
	Blackhole bool
}

// LinuxExitNodePlan is the deterministic policy-routing plan for dual-stack Exit Node loop prevention.
type LinuxExitNodePlan struct {
	Table  int
	FwMark uint32
	Mask   uint32
	Rules  []PolicyRule
	Routes []RouteSpec
}

func buildExitNodeRules(table int, mark, mask uint32, hasIPv4, hasIPv6, allowLAN bool) []PolicyRule {
	tableStr := fmt.Sprintf("%d", table)
	rules := make([]PolicyRule, 0, 6)
	for _, fam := range []int{4, 6} {
		famEnabled := (fam == 4 && hasIPv4) || (fam == 6 && hasIPv6)
		// Priority 5210: bypass packets marked with ivmesh underlay fwmark (0x40000/0x40000) to main table.
		rules = append(rules, PolicyRule{
			Family:            fam,
			Priority:          5210,
			Table:             "main",
			SuppressPrefixLen: -1,
			FwMark:            mark,
			FwMarkMask:        mask,
		})
		if allowLAN && famEnabled {
			// Priority 5230: preserve local LAN non-default routes ONLY for enabled IP families
			// so disabled families cannot leak over on-link prefixes or SLAAC RDNSS.
			rules = append(rules, PolicyRule{
				Family:            fam,
				Priority:          5230,
				Table:             "main",
				SuppressPrefixLen: 0,
			})
		}
		// Priority 5250: route unmarked traffic through ivmesh table 5300.
		rules = append(rules, PolicyRule{
			Family:            fam,
			Priority:          5250,
			Table:             tableStr,
			SuppressPrefixLen: -1,
			FwMark:            mark,
			FwMarkMask:        mask,
			InvertFwMark:      true,
		})
	}
	return rules
}

func buildExitNodeRoutes(cfg ExitNodeConfig, table int) []RouteSpec {
	var routes []RouteSpec
	seen := make(map[netip.Prefix]struct{})
	addRoute := func(p netip.Prefix, dev string) {
		p, ok := NormalizePrefix(p)
		if !ok || p.Bits() == 0 {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		fam := 6
		if p.Addr().Is4() {
			fam = 4
		}
		if dev == "" {
			dev = cfg.TUNName
		}
		routes = append(routes, RouteSpec{
			Family: fam,
			Table:  table,
			Dst:    p,
			Device: dev,
		})
	}
	for _, mr := range cfg.MountedMeshRoutes {
		addRoute(mr.Prefix, mr.Device)
	}
	for _, p := range cfg.MountedMeshCIDRs {
		addRoute(p, cfg.TUNName)
	}
	for _, p := range cfg.ApprovedSubnetRoutes {
		addRoute(p, cfg.TUNName)
	}
	routes = append(routes, defaultExitRoute(4, table, netip.MustParsePrefix("0.0.0.0/0"), cfg.TUNName, cfg.HasIPv4))
	routes = append(routes, defaultExitRoute(6, table, netip.MustParsePrefix("::/0"), cfg.TUNName, cfg.HasIPv6))
	return routes
}

func defaultExitRoute(fam, table int, dst netip.Prefix, tunName string, enabled bool) RouteSpec {
	if enabled {
		return RouteSpec{Family: fam, Table: table, Dst: dst, Device: tunName}
	}
	return RouteSpec{Family: fam, Table: table, Dst: dst, Blackhole: true}
}

// BuildLinuxExitNodePlan builds the exact Linux policy-routing rules and routes for an Exit Node:
//   - Disjoint table 5300 and fwmark 0x40000/0x40000 across both IPv4 and IPv6
//   - All mounted ivm* CIDRs and approved Subnet Routes live inside table 5300 so allow-lan-access=false
//     never blackholes mesh traffic
//   - When AllowLANAccess is true, installs suppress_prefixlength 0 lookup main rule
//   - Installs ::/0 blackhole on IPv4-only Exit Node (and 0.0.0.0/0 blackhole on IPv6-only Exit Node)
//     to prevent dual-stack native leaks.
func BuildLinuxExitNodePlan(cfg ExitNodeConfig) (LinuxExitNodePlan, error) {
	if !cfg.HasIPv4 && !cfg.HasIPv6 {
		return LinuxExitNodePlan{}, fmt.Errorf("routing: exit node must support IPv4, IPv6, or both")
	}
	if cfg.TUNName == "" {
		return LinuxExitNodePlan{}, fmt.Errorf("routing: exit node TUNName is required")
	}
	table := cfg.LinuxTable
	if table == 0 {
		table = DefaultLinuxRouteTable
	}
	mark := cfg.LinuxFwMark
	if mark == 0 {
		mark = DefaultLinuxFwMark
	}
	mask := cfg.LinuxFwMarkMask
	if mask == 0 {
		mask = DefaultLinuxFwMarkMask
	}

	return LinuxExitNodePlan{
		Table:  table,
		FwMark: mark,
		Mask:   mask,
		Rules:  buildExitNodeRules(table, mark, mask, cfg.HasIPv4, cfg.HasIPv6, cfg.AllowLANAccess),
		Routes: buildExitNodeRoutes(cfg, table),
	}, nil
}

// CheckLinuxRPFilter inspects sysctl rp_filter values and returns operator advisories
// when strict reverse path filtering (1) could interfere with asymmetric Exit Node routing.
func CheckLinuxRPFilter(readProc func(path string) (string, error)) []string {
	if readProc == nil {
		return nil
	}
	var warnings []string
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/default/rp_filter",
	} {
		val, err := readProc(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(val) == "1" {
			warnings = append(warnings, fmt.Sprintf("%s is 1 (strict); recommend setting rp_filter=2 (loose) for Exit Node coexistence", path))
		}
	}
	return warnings
}

// SocketControlConfig configures underlay bypass socket options used by both
// ivnp.WithSocketControl and ivmeshd's control-plane HTTP/DNS dialers.
type SocketControlConfig struct {
	// LinuxFwMark sets SO_MARK on Linux (defaults to 0x40000).
	LinuxFwMark uint32
	// ExitNodeActive enables IP_BOUND_IF (macOS) / IP_UNICAST_IF (Windows) binding.
	ExitNodeActive bool
	// UplinkIndex is the OS network interface index of the physical uplink (macOS/Windows).
	UplinkIndex int
	// Protector is an optional mobile socket-protect callback (e.g. Android VpnService.protect).
	Protector func(fd int) error
}

// SocketControlFunc returns a syscall.RawConn control hook suitable for both
// net.Dialer.Control, net.ListenConfig.Control, and ivnp.WithSocketControl.
func SocketControlFunc(cfg SocketControlConfig) func(network, address string, c syscall.RawConn) error {
	mark := cfg.LinuxFwMark
	if mark == 0 {
		mark = DefaultLinuxFwMark
	}
	return func(network, address string, c syscall.RawConn) error {
		var ctrlErr error
		err := c.Control(func(fd uintptr) {
			if cfg.Protector != nil {
				if pErr := cfg.Protector(int(fd)); pErr != nil {
					ctrlErr = pErr
					return
				}
			}
			ctrlErr = applyPlatformSocketBypass(fd, network, mark, cfg.ExitNodeActive, cfg.UplinkIndex)
		})
		if err != nil {
			return err
		}
		return ctrlErr
	}
}

// BindSocketToInterface returns a net.Dialer.Control hook binding sockets
// strictly to the specified OS network interface (e.g. a mesh TUN device) so
// traffic can never escape out the physical underlay NIC.
func BindSocketToInterface(ifaceName string, ifaceIdx int) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		var ctrlErr error
		if err := c.Control(func(fd uintptr) {
			ctrlErr = bindPlatformSocketToInterface(fd, network, ifaceName, ifaceIdx)
		}); err != nil {
			return err
		}
		return ctrlErr
	}
}

// NewProtectedDialer creates a net.Dialer and bootstrap net.Resolver sharing the exact
// Exit Node loop-prevention socket control hook.
func NewProtectedDialer(cfg SocketControlConfig, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctrl := SocketControlFunc(cfg)
	baseDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   ctrl,
	}
	baseDialer.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := &net.Dialer{
				Timeout: 5 * time.Second,
				Control: ctrl,
			}
			return d.DialContext(ctx, network, address)
		},
	}
	return baseDialer
}

// NewProtectedHTTPTransport creates an http.Transport for ivmesh-control endpoints wired
// with the same Exit Node loop-prevention socket bypass hook.
func NewProtectedHTTPTransport(cfg SocketControlConfig) *http.Transport {
	dialer := NewProtectedDialer(cfg, 15*time.Second)
	return &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}
