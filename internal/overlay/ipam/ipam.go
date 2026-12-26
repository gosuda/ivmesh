package ipam

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	// DefaultIPv4CIDR is the default overlay IPv4 prefix, outside RFC 6598 CGNAT (100.64.0.0/10).
	DefaultIPv4CIDR = "10.240.0.0/16"

	// MinIPv4PrefixBits is the largest configurable IPv4 mesh prefix (/14).
	MinIPv4PrefixBits = 14
	// MaxIPv4PrefixBits is the smallest configurable IPv4 mesh prefix (/30).
	MaxIPv4PrefixBits = 30

	ulaDomainTag = "ivmesh-ula-v1"
)

var (
	// CGNATPrefix is RFC 6598 100.64.0.0/10 used by Tailscale and NetBird.
	CGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

	ErrInvalidPrefix      = errors.New("ipam: invalid prefix")
	ErrPrefixTooLarge     = errors.New("ipam: IPv4 prefix exceeds /14 limit")
	ErrPrefixTooSmall     = errors.New("ipam: IPv4 prefix smaller than /30")
	ErrPoolExhausted      = errors.New("ipam: address pool exhausted")
	ErrAddressOutOfRange  = errors.New("ipam: address outside mesh prefix")
	ErrAddressReserved    = errors.New("ipam: address is reserved")
	ErrAddressAllocated   = errors.New("ipam: address already allocated")
	ErrEmptyTrustRoot     = errors.New("ipam: MeshRootCAPubKey and MeshUUID are required for ULA derivation")
	ErrIPv4Disabled       = errors.New("ipam: IPv4 allocation is disabled for this mesh")
	ErrIPv6Disabled       = errors.New("ipam: IPv6 allocation is disabled for this mesh")
	ErrRouteOverlapFound  = errors.New("ipam: route overlap detected")
)

// DeriveULAPrefix computes the deterministic RFC 4193 IPv6 ULA /48 prefix from
// the mesh cryptographic trust root:
//
//	ULA_Prefix = 0xfd || SHA-512("ivmesh-ula-v1" || MeshRootCAPubKey || MeshUUID)[0:5] || ::/48
func DeriveULAPrefix(meshRootCAPubKey []byte, meshUUID []byte) (netip.Prefix, error) {
	if len(meshRootCAPubKey) == 0 || len(meshUUID) == 0 {
		return netip.Prefix{}, ErrEmptyTrustRoot
	}
	h := sha512.New()
	h.Write([]byte(ulaDomainTag))
	h.Write(meshRootCAPubKey)
	h.Write(meshUUID)
	sum := h.Sum(nil)

	var raw [16]byte
	raw[0] = 0xfd
	copy(raw[1:6], sum[0:5])
	return netip.PrefixFrom(netip.AddrFrom16(raw), 48), nil
}

// ServiceIPv4 returns the local mesh service IPv4 address (network address + 1,
// e.g. 10.240.0.1 for 10.240.0.0/16).
func ServiceIPv4(prefix netip.Prefix) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, ErrInvalidPrefix
	}
	masked := prefix.Masked()
	if masked.Bits() < MinIPv4PrefixBits {
		return netip.Addr{}, ErrPrefixTooLarge
	}
	if masked.Bits() > MaxIPv4PrefixBits {
		return netip.Addr{}, ErrPrefixTooSmall
	}
	b := masked.Addr().As4()
	v := binary.BigEndian.Uint32(b[:]) + 1
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], v)
	return netip.AddrFrom4(out), nil
}

// ServiceIPv6 returns the local mesh service IPv6 address (<ULA>::1).
func ServiceIPv6(prefix netip.Prefix) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Bits() > 126 {
		return netip.Addr{}, ErrInvalidPrefix
	}
	masked := prefix.Masked()
	b := masked.Addr().As16()
	b[15] |= 0x01
	return netip.AddrFrom16(b), nil
}

// Config configures a dual-stack (or single-stack) mesh IPAM pool.
type Config struct {
	// IPv4Prefix is optional when IPv6Only is true. Defaults to 10.240.0.0/16.
	IPv4Prefix netip.Prefix
	// IPv6Only disables IPv4 allocation completely.
	IPv6Only bool
	// IPv4Only disables IPv6 allocation (used in strict-camouflage mode).
	IPv4Only bool
	// IPv6Prefix overrides ULA derivation if valid; otherwise derived from MeshRootCAPubKey and MeshUUID.
	IPv6Prefix netip.Prefix
	// MeshRootCAPubKey and MeshUUID are used to derive the cryptographic IPv6 ULA /48.
	MeshRootCAPubKey []byte
	MeshUUID         []byte
}

// Allocation holds the assigned overlay addresses for a node.
type Allocation struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// Pool manages IPv4 and IPv6 ULA address allocations for a single mesh.
type Pool struct {
	mu sync.Mutex

	v4Enabled   bool
	v4Prefix    netip.Prefix
	v4ServiceIP netip.Addr
	v4NetAddr   uint32
	v4Broadcast uint32
	v4Cursor    uint32
	v4Used      map[netip.Addr]string

	v6Enabled   bool
	v6Prefix    netip.Prefix
	v6ServiceIP netip.Addr
	v6Cursor    uint64
	v6Used      map[netip.Addr]string

	byOwner map[string]Allocation
}

// NewPool creates an initialized mesh IPAM pool.
func NewPool(cfg Config) (*Pool, error) {
	if cfg.IPv6Only && cfg.IPv4Only {
		return nil, fmt.Errorf("%w: cannot enable both IPv6Only and IPv4Only", ErrInvalidPrefix)
	}

	p := &Pool{
		v4Used:  make(map[netip.Addr]string),
		v6Used:  make(map[netip.Addr]string),
		byOwner: make(map[string]Allocation),
	}

	if !cfg.IPv6Only {
		v4 := cfg.IPv4Prefix
		if !v4.IsValid() {
			v4 = netip.MustParsePrefix(DefaultIPv4CIDR)
		}
		v4 = v4.Masked()
		if !v4.Addr().Is4() {
			return nil, fmt.Errorf("%w: expected IPv4 prefix", ErrInvalidPrefix)
		}
		if v4.Bits() < MinIPv4PrefixBits {
			return nil, fmt.Errorf("%w: got /%d", ErrPrefixTooLarge, v4.Bits())
		}
		if v4.Bits() > MaxIPv4PrefixBits {
			return nil, fmt.Errorf("%w: got /%d", ErrPrefixTooSmall, v4.Bits())
		}
		svc, err := ServiceIPv4(v4)
		if err != nil {
			return nil, err
		}
		b := v4.Addr().As4()
		netAddr := binary.BigEndian.Uint32(b[:])
		hostBits := uint32(32 - v4.Bits())
		broadcast := netAddr | ((uint32(1) << hostBits) - 1)

		p.v4Enabled = true
		p.v4Prefix = v4
		p.v4ServiceIP = svc
		p.v4NetAddr = netAddr
		p.v4Broadcast = broadcast
		p.v4Cursor = netAddr + 2 // skip .0 network and .1 service IP
	}

	if !cfg.IPv4Only {
		v6 := cfg.IPv6Prefix
		if !v6.IsValid() {
			var err error
			v6, err = DeriveULAPrefix(cfg.MeshRootCAPubKey, cfg.MeshUUID)
			if err != nil {
				return nil, err
			}
		} else {
			v6 = v6.Masked()
			if !v6.Addr().Is6() || v6.Bits() > 64 {
				return nil, fmt.Errorf("%w: expected IPv6 prefix <= /64", ErrInvalidPrefix)
			}
		}
		svc6, err := ServiceIPv6(v6)
		if err != nil {
			return nil, err
		}
		p.v6Enabled = true
		p.v6Prefix = v6
		p.v6ServiceIP = svc6
		p.v6Cursor = 2 // skip ::0 and ::1 service IP
	}

	return p, nil
}

// IPv4Prefix returns the configured IPv4 prefix (invalid if IPv6Only).
func (p *Pool) IPv4Prefix() netip.Prefix { return p.v4Prefix }

// IPv6Prefix returns the configured IPv6 ULA prefix (invalid if IPv4Only).
func (p *Pool) IPv6Prefix() netip.Prefix { return p.v6Prefix }

// ServiceIPv4 returns the reserved IPv4 MagicDNS/service IP (e.g. 10.240.0.1).
func (p *Pool) ServiceIPv4() netip.Addr { return p.v4ServiceIP }

// ServiceIPv6 returns the reserved IPv6 MagicDNS/service IP (<ULA>::1).
func (p *Pool) ServiceIPv6() netip.Addr { return p.v6ServiceIP }

// Prefixes returns all enabled prefixes for this mesh.
func (p *Pool) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, 2)
	if p.v4Enabled {
		out = append(out, p.v4Prefix)
	}
	if p.v6Enabled {
		out = append(out, p.v6Prefix)
	}
	return out
}

// Allocate assigns IPv4 and/or IPv6 addresses to ownerID. If ownerID already has
// an allocation, it is returned idempotently.
func (p *Pool) Allocate(ownerID string) (Allocation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if existing, ok := p.byOwner[ownerID]; ok {
		return existing, nil
	}

	var alloc Allocation
	if p.v4Enabled {
		ip4, err := p.allocV4Locked(ownerID)
		if err != nil {
			return Allocation{}, err
		}
		alloc.IPv4 = ip4
	}
	if p.v6Enabled {
		ip6, err := p.allocV6Locked(ownerID)
		if err != nil {
			if alloc.IPv4.IsValid() {
				delete(p.v4Used, alloc.IPv4)
			}
			return Allocation{}, err
		}
		alloc.IPv6 = ip6
	}
	p.byOwner[ownerID] = alloc
	return alloc, nil
}

// Reserve explicitly assigns specific addresses to ownerID (e.g. when replaying state).
func (p *Pool) Reserve(ownerID string, alloc Allocation) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if alloc.IPv4.IsValid() {
		if !p.v4Enabled {
			return ErrIPv4Disabled
		}
		ip4 := alloc.IPv4.Unmap()
		if !p.v4Prefix.Contains(ip4) {
			return ErrAddressOutOfRange
		}
		if p.isReservedV4(ip4) {
			return ErrAddressReserved
		}
		if cur, taken := p.v4Used[ip4]; taken && cur != ownerID {
			return ErrAddressAllocated
		}
		alloc.IPv4 = ip4
	}
	if alloc.IPv6.IsValid() {
		if !p.v6Enabled {
			return ErrIPv6Disabled
		}
		if !p.v6Prefix.Contains(alloc.IPv6) {
			return ErrAddressOutOfRange
		}
		if p.isReservedV6(alloc.IPv6) {
			return ErrAddressReserved
		}
		if cur, taken := p.v6Used[alloc.IPv6]; taken && cur != ownerID {
			return ErrAddressAllocated
		}
	}

	if prev, ok := p.byOwner[ownerID]; ok {
		if prev.IPv4.IsValid() {
			delete(p.v4Used, prev.IPv4)
		}
		if prev.IPv6.IsValid() {
			delete(p.v6Used, prev.IPv6)
		}
	}
	if alloc.IPv4.IsValid() {
		p.v4Used[alloc.IPv4] = ownerID
	}
	if alloc.IPv6.IsValid() {
		p.v6Used[alloc.IPv6] = ownerID
	}
	p.byOwner[ownerID] = alloc
	return nil
}

// Release frees all addresses held by ownerID.
func (p *Pool) Release(ownerID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev, ok := p.byOwner[ownerID]
	if !ok {
		return
	}
	if prev.IPv4.IsValid() {
		delete(p.v4Used, prev.IPv4)
	}
	if prev.IPv6.IsValid() {
		delete(p.v6Used, prev.IPv6)
	}
	delete(p.byOwner, ownerID)
}

func (p *Pool) isReservedV4(ip netip.Addr) bool {
	b := ip.As4()
	v := binary.BigEndian.Uint32(b[:])
	return v == p.v4NetAddr || v == p.v4NetAddr+1 || v == p.v4Broadcast
}

func (p *Pool) isReservedV6(ip netip.Addr) bool {
	return ip == p.v6Prefix.Addr() || ip == p.v6ServiceIP
}

func (p *Pool) allocV4Locked(ownerID string) (netip.Addr, error) {
	firstUsable := p.v4NetAddr + 2
	lastUsable := p.v4Broadcast - 1
	if firstUsable > lastUsable {
		return netip.Addr{}, ErrPoolExhausted
	}
	span := lastUsable - firstUsable + 1
	start := p.v4Cursor
	if start < firstUsable || start > lastUsable {
		start = firstUsable
	}
	for i := uint32(0); i < span; i++ {
		cand := firstUsable + ((start - firstUsable + i) % span)
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], cand)
		ip := netip.AddrFrom4(raw)
		if _, used := p.v4Used[ip]; !used {
			p.v4Used[ip] = ownerID
			p.v4Cursor = firstUsable + ((cand - firstUsable + 1) % span)
			return ip, nil
		}
	}
	return netip.Addr{}, ErrPoolExhausted
}

func (p *Pool) allocV6Locked(ownerID string) (netip.Addr, error) {
	base := p.v6Prefix.Addr().As16()
	for attempts := 0; attempts < 1<<20; attempts++ {
		id := p.v6Cursor
		p.v6Cursor++
		if id < 2 {
			p.v6Cursor = 2
			continue
		}
		raw := base
		binary.BigEndian.PutUint64(raw[8:16], id)
		ip := netip.AddrFrom16(raw)
		if _, used := p.v6Used[ip]; !used {
			p.v6Used[ip] = ownerID
			return ip, nil
		}
	}
	return netip.Addr{}, ErrPoolExhausted
}

// RouteEntry describes an existing local interface or OS route used for startup overlap detection.
type RouteEntry struct {
	Interface string
	Prefix    netip.Prefix
	Source    string // e.g. "interface", "os-route", "tailscale", "netbird"
}

// OverlapConflict describes an overlap between a desired mesh prefix/host route and an existing route.
type OverlapConflict struct {
	MeshPrefix     netip.Prefix
	Existing       RouteEntry
	LegacyVPNMatch bool
}

func (c OverlapConflict) String() string {
	return fmt.Sprintf("mesh prefix %s overlaps existing %s on %s (%s)",
		c.MeshPrefix, c.Existing.Prefix, c.Existing.Interface, c.Existing.Source)
}

// IsLegacyVPNInterface reports whether an interface name belongs to Tailscale or NetBird.
func IsLegacyVPNInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "tailscale0" ||
		strings.HasPrefix(lower, "tailscale") ||
		lower == "wt0" ||
		strings.HasPrefix(lower, "netbird")
}

// CheckRouteOverlaps checks desired mesh prefixes (or /32 /128 peer host routes in strict
// coexistence mode) against existing host interface and routing table entries.
func CheckRouteOverlaps(meshPrefixes []netip.Prefix, existing []RouteEntry, strictCoexistence bool) []OverlapConflict {
	var conflicts []OverlapConflict
	for _, mp := range meshPrefixes {
		mp, ok := routing.NormalizePrefix(mp)
		if !ok {
			continue
		}
		if strictCoexistence && mp.Addr().Is4() && mp.Overlaps(CGNATPrefix) {
			conflicts = append(conflicts, OverlapConflict{
				MeshPrefix: mp,
				Existing: RouteEntry{
					Interface: "cgnat-reserved",
					Prefix:    CGNATPrefix,
					Source:    "strict-coexistence-cgnat",
				},
				LegacyVPNMatch: true,
			})
		}
		for _, ex := range existing {
			ep, ok := routing.NormalizePrefix(ex.Prefix)
			if !ok {
				continue
			}
			// Ignore default routes (0.0.0.0/0, ::/0) during subnet overlap checks.
			if ep.Bits() == 0 {
				continue
			}
			if mp.Overlaps(ep) {
				exCopy := ex
				exCopy.Prefix = ep
				conflicts = append(conflicts, OverlapConflict{
					MeshPrefix:     mp,
					Existing:       exCopy,
					LegacyVPNMatch: IsLegacyVPNInterface(ex.Interface) || ex.Source == "tailscale" || ex.Source == "netbird",
				})
			}
		}
	}
	return conflicts
}

// CheckStartupOverlaps verifies meshPrefixes against existing routes and returns
// a descriptive error wrapping ErrRouteOverlapFound if any conflict is detected.
func CheckStartupOverlaps(meshPrefixes []netip.Prefix, existing []RouteEntry, strictCoexistence bool) error {
	conflicts := CheckRouteOverlaps(meshPrefixes, existing, strictCoexistence)
	if len(conflicts) == 0 {
		return nil
	}
	parts := make([]string, len(conflicts))
	for i, c := range conflicts {
		parts[i] = c.String()
	}
	return fmt.Errorf("%w: %s", ErrRouteOverlapFound, strings.Join(parts, "; "))
}

// LocalInterfaceRoutes collects active non-loopback interface prefixes from the host OS.
func LocalInterfaceRoutes() ([]RouteEntry, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []RouteEntry
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ones, totalBits := ipNet.Mask.Size()
			if totalBits == 0 {
				continue
			}
			rawPfx := netip.PrefixFrom(addr, ones)
			if addr.Is4In6() && totalBits == 32 {
				rawPfx = netip.PrefixFrom(addr.Unmap(), ones)
			}
			pfx, ok := routing.NormalizePrefix(rawPfx)
			if !ok {
				continue
			}
			if pfx.Addr().IsLinkLocalUnicast() || pfx.Addr().IsLoopback() {
				continue
			}
			src := "interface"
			if IsLegacyVPNInterface(iface.Name) {
				if strings.HasPrefix(strings.ToLower(iface.Name), "tailscale") {
					src = "tailscale"
				} else {
					src = "netbird"
				}
			}
			out = append(out, RouteEntry{
				Interface: iface.Name,
				Prefix:    pfx,
				Source:    src,
			})
		}
	}
	return out, nil
}
