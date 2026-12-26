package routing

import "net/netip"

// NormalizePrefix validates p, strips any IPv6 zone identifier, converts
// IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d/N with N >= 96) into canonical
// masked IPv4 prefixes, and returns the masked prefix.
// It returns (zero, false) if p is invalid or if p is an IPv4-mapped IPv6
// prefix with fewer than 96 prefix bits.
func NormalizePrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	addr := p.Addr().WithZone("")
	bits := p.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(addr.Unmap(), bits-96)
	} else {
		p = netip.PrefixFrom(addr, bits)
	}
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}
