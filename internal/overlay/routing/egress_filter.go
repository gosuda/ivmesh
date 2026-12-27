package routing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

// EgressMode defines the gvisor forwarding egress policy context.
type EgressMode uint8

const (
	EgressModeExitNode EgressMode = iota + 1
	EgressModeSubnetRouter
	EgressModeInteropZone
)

// EgressProto identifies the L4 transport protocol checked before gvisor egress dial.
type EgressProto uint8

const (
	EgressProtoTCP EgressProto = iota + 1
	EgressProtoUDP
	EgressProtoICMP
)

func (p EgressProto) String() string {
	switch p {
	case EgressProtoTCP:
		return "tcp"
	case EgressProtoUDP:
		return "udp"
	case EgressProtoICMP:
		return "icmp"
	default:
		return "unknown"
	}
}

var (
	ErrEgressDenied       = errors.New("routing: gvisor pre-connect egress denied")
	ErrInvalidDestination = errors.New("routing: invalid egress destination")
)

var exitNodeStaticBlocklist = []netip.Prefix{
	// Loopback
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	// Unspecified / this-net
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
	// Reserved / broadcast
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	// Link-local & cloud IMDS (169.254.169.254 covered by 169.254.0.0/16)
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	// Multicast
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
	// Discard (RFC 6666)
	netip.MustParsePrefix("100::/64"),
	// NAT64 (RFC 6052, RFC 8215)
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	// RFC 1918 private
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	// CGNAT (RFC 6598)
	netip.MustParsePrefix("100.64.0.0/10"),
	// IPv6 ULA (RFC 4193)
	netip.MustParsePrefix("fc00::/7"),
}

// EgressFilterConfig configures pre-connect destination filtering for gvisor TCP/UDP/ICMP egress.
type EgressFilterConfig struct {
	Mode EgressMode
	// VPNInterfaceCIDRs lists every CIDR owned by any mounted ivm*, tailscale0, or wt0 interface.
	VPNInterfaceCIDRs []netip.Prefix
	// HostLocalIPs lists every IP assigned to any local interface on the host (prevents self-reflection).
	HostLocalIPs []netip.Addr
	// ApprovedSubnetRoutes lists quorum-approved advertiseRoutes CIDRs (for EgressModeSubnetRouter).
	ApprovedSubnetRoutes []netip.Prefix
	// ApprovedInteropCIDRs lists quorum-approved Interop Zone CIDRs (for EgressModeInteropZone).
	ApprovedInteropCIDRs []netip.Prefix
	// BindInterface specifies the physical uplink or legacy interface scope for outbound sockets.
	BindInterface string
}

// EgressFilter enforces pre-connect destination filtering before gvisor dials host sockets.
type EgressFilter struct {
	mu             sync.RWMutex
	mode           EgressMode
	vpnCIDRs       []netip.Prefix
	hostLocalIPs   map[netip.Addr]struct{}
	approvedRoutes []netip.Prefix
	interopCIDRs   []netip.Prefix
	bindInterface  string
}

// NewEgressFilter constructs an EgressFilter from cfg.
func NewEgressFilter(cfg EgressFilterConfig) *EgressFilter {
	f := &EgressFilter{
		mode:          cfg.Mode,
		hostLocalIPs:  make(map[netip.Addr]struct{}, len(cfg.HostLocalIPs)),
		bindInterface: cfg.BindInterface,
	}
	for _, p := range cfg.VPNInterfaceCIDRs {
		if np, ok := NormalizePrefix(p); ok {
			f.vpnCIDRs = append(f.vpnCIDRs, np)
		}
	}
	for _, ip := range cfg.HostLocalIPs {
		if ip.IsValid() {
			f.hostLocalIPs[ip.WithZone("").Unmap()] = struct{}{}
		}
	}
	for _, p := range cfg.ApprovedSubnetRoutes {
		if np, ok := NormalizePrefix(p); ok {
			f.approvedRoutes = append(f.approvedRoutes, np)
		}
	}
	for _, p := range cfg.ApprovedInteropCIDRs {
		if np, ok := NormalizePrefix(p); ok {
			f.interopCIDRs = append(f.interopCIDRs, np)
		}
	}
	return f
}

// BindInterface returns the configured outbound interface binding target.
func (f *EgressFilter) BindInterface() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.bindInterface
}

// RefreshHostLocalIPs replaces the host-local IP blocklist from live OS interfaces.
func (f *EgressFilter) RefreshHostLocalIPs() error {
	ips, err := CollectHostLocalIPs()
	if err != nil {
		return err
	}
	f.SetHostLocalIPs(ips)
	return nil
}

// SetHostLocalIPs replaces the set of host-local IPs blocked from Exit Node self-reflection.
func (f *EgressFilter) SetHostLocalIPs(ips []netip.Addr) {
	next := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		if ip.IsValid() {
			next[ip.WithZone("").Unmap()] = struct{}{}
		}
	}
	f.mu.Lock()
	f.hostLocalIPs = next
	f.mu.Unlock()
}

// Check evaluates whether gvisor is permitted to dial addr over proto (TCP, UDP, or ICMP).
// It unconditionally normalizes IPv4-mapped IPv6 addresses via addr.Unmap().
func (f *EgressFilter) Check(proto EgressProto, addr netip.Addr) error {
	if !addr.IsValid() {
		return ErrInvalidDestination
	}
	if proto != EgressProtoTCP && proto != EgressProtoUDP && proto != EgressProtoICMP {
		return fmt.Errorf("%w: unsupported protocol %d", ErrEgressDenied, proto)
	}

	if addr.Zone() != "" {
		return fmt.Errorf("%w: %s destination %s contains disallowed IPv6 zone", ErrEgressDenied, proto, addr)
	}

	// Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
	// and ensure no zone identifier survives before prefix or host-local lookups.
	addr = addr.WithZone("").Unmap()

	f.mu.RLock()
	defer f.mu.RUnlock()

	switch f.mode {
	case EgressModeExitNode:
		return f.checkExitNodeLocked(proto, addr)
	case EgressModeSubnetRouter:
		return f.checkSubnetRouterLocked(proto, addr)
	case EgressModeInteropZone:
		return f.checkInteropZoneLocked(proto, addr)
	default:
		return fmt.Errorf("%w: unknown egress mode %d", ErrEgressDenied, f.mode)
	}
}

func (f *EgressFilter) checkExitNodeLocked(proto EgressProto, addr netip.Addr) error {
	for _, blocked := range exitNodeStaticBlocklist {
		if blocked.Contains(addr) {
			return fmt.Errorf("%w: %s destination %s blocked by exit-node range %s", ErrEgressDenied, proto, addr, blocked)
		}
	}
	for _, vpn := range f.vpnCIDRs {
		if vpn.Contains(addr) {
			return fmt.Errorf("%w: %s destination %s blocked by mounted VPN CIDR %s", ErrEgressDenied, proto, addr, vpn)
		}
	}
	if _, self := f.hostLocalIPs[addr]; self {
		return fmt.Errorf("%w: %s destination %s matches exit-node host-local IP", ErrEgressDenied, proto, addr)
	}
	return nil
}

func (f *EgressFilter) checkSubnetRouterLocked(proto EgressProto, addr netip.Addr) error {
	if addr.IsLoopback() || addr.IsUnspecified() {
		return fmt.Errorf("%w: %s destination %s is loopback/unspecified", ErrEgressDenied, proto, addr)
	}
	for _, allowed := range f.approvedRoutes {
		if allowed.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s destination %s outside approved subnet routes", ErrEgressDenied, proto, addr)
}

func (f *EgressFilter) checkInteropZoneLocked(proto EgressProto, addr netip.Addr) error {
	if addr.IsLoopback() || addr.IsUnspecified() {
		return fmt.Errorf("%w: %s destination %s is loopback/unspecified", ErrEgressDenied, proto, addr)
	}
	for _, allowed := range f.interopCIDRs {
		if allowed.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s destination %s outside approved interop zone CIDRs", ErrEgressDenied, proto, addr)
}

func extractNetAddrIP(a net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := a.(type) {
	case *net.IPNet:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

// CollectHostLocalIPs returns every IP address assigned to any local interface on the host.
func CollectHostLocalIPs() ([]netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if addr, ok := extractNetAddrIP(a); ok {
				out = append(out, addr)
			}
		}
	}
	return out, nil
}
