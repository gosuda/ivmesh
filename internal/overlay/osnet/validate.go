package osnet

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	MinMTU = 576
	MaxMTU = 9000
)

var (
	// ErrInvalidTUNName indicates an unsafe or malformed TUN interface name.
	ErrInvalidTUNName = errors.New("osnet: invalid TUN interface name")
	// ErrInvalidMeshSlug indicates an unsafe or reserved mesh slug.
	ErrInvalidMeshSlug = errors.New("osnet: invalid mesh slug")
	// ErrInvalidDNSDomain indicates an invalid RFC-1035 DNS domain name.
	ErrInvalidDNSDomain = errors.New("osnet: invalid DNS domain")
	// ErrInvalidMTU indicates an MTU outside [576, 9000].
	ErrInvalidMTU = errors.New("osnet: MTU out of range [576, 9000]")
	// ErrInvalidAddress indicates an invalid IP address or CIDR prefix.
	ErrInvalidAddress = errors.New("osnet: invalid IP address or prefix")
)

// ValidateTUNName validates a Linux/macOS TUN interface name strictly against
// ^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$ (rejecting leading '-', '.', spaces, and shell chars).
func ValidateTUNName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
	}
	if !isASCIIAlphaNum(name[0]) {
		return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaNum(c) && c != '_' && c != '-' {
			return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
		}
	}
	return nil
}

// ValidateWindowsTUNName validates a Windows Wintun adapter alias strictly against
// ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ (rejecting spaces, quotes, '$', '`', ';', '=', '.').
func ValidateWindowsTUNName(name string) error {
	if len(name) == 0 || len(name) > 64 {
		return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
	}
	if !isASCIIAlphaNum(name[0]) {
		return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaNum(c) && c != '_' && c != '-' {
			return fmt.Errorf("%w: %q", ErrInvalidTUNName, name)
		}
	}
	return nil
}

// ValidateMeshSlug validates a stable mesh slug suitable for rollback journal filenames.
func ValidateMeshSlug(slug string) error {
	if len(slug) == 0 || len(slug) > 63 {
		return fmt.Errorf("%w: %q", ErrInvalidMeshSlug, slug)
	}
	if slug == "ts" || slug == "nb" {
		return fmt.Errorf("%w: reserved slug %q", ErrInvalidMeshSlug, slug)
	}
	if !isASCIILowerAlphaNum(slug[0]) || !isASCIILowerAlphaNum(slug[len(slug)-1]) {
		return fmt.Errorf("%w: %q", ErrInvalidMeshSlug, slug)
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if !isASCIILowerAlphaNum(c) && c != '-' {
			return fmt.Errorf("%w: %q", ErrInvalidMeshSlug, slug)
		}
	}
	return nil
}

// ValidateDNSDomain validates a strict lowercase RFC-1035 domain name (<= 253 chars,
// zero slashes, backslashes, or '..').
func ValidateDNSDomain(domain string) error {
	d := strings.TrimSuffix(domain, ".")
	if len(d) == 0 || len(d) > 253 {
		return fmt.Errorf("%w: %q", ErrInvalidDNSDomain, domain)
	}
	if strings.ContainsAny(d, `/\`) || strings.Contains(d, "..") {
		return fmt.Errorf("%w: %q", ErrInvalidDNSDomain, domain)
	}
	for lbl := range strings.SplitSeq(d, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("%w: %q", ErrInvalidDNSDomain, domain)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: %q", ErrInvalidDNSDomain, domain)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !isASCIILowerAlphaNum(c) && c != '-' {
				return fmt.Errorf("%w: %q", ErrInvalidDNSDomain, domain)
			}
		}
	}
	return nil
}

// ValidateMTU ensures mtu is within [576, 9000].
func ValidateMTU(mtu int) error {
	if mtu < MinMTU || mtu > MaxMTU {
		return fmt.Errorf("%w: %d", ErrInvalidMTU, mtu)
	}
	return nil
}

// NormalizePrefixList normalizes, deduplicates, and canonically sorts a slice of prefixes.
func NormalizePrefixList(in []netip.Prefix) ([]netip.Prefix, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[netip.Prefix]struct{}, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		np, ok := routing.NormalizePrefix(p)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAddress, p.String())
		}
		if _, dup := seen[np]; dup {
			continue
		}
		seen[np] = struct{}{}
		out = append(out, np)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr().Is4() != out[j].Addr().Is4() {
			return out[i].Addr().Is4()
		}
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out, nil
}

// BuildLinuxRuleArgs constructs exact `ip [-6] rule <action> ...` arguments matching
// every selector in rule (priority, fwmark/mask, invert, suppress_prefixlength, table).
func BuildLinuxRuleArgs(rule routing.PolicyRule, action string) []string {
	args := make([]string, 0, 12)
	if rule.Family == 6 {
		args = append(args, "-6")
	}
	args = append(args, "rule", action)
	if rule.InvertFwMark {
		args = append(args, "not")
	}
	if rule.FwMark != 0 || rule.FwMarkMask != 0 {
		args = append(args, "fwmark", fmt.Sprintf("0x%x/0x%x", rule.FwMark, rule.FwMarkMask))
	}
	args = append(args, "lookup", rule.Table)
	if rule.SuppressPrefixLen >= 0 {
		args = append(args, "suppress_prefixlength", strconv.Itoa(rule.SuppressPrefixLen))
	}
	if rule.Priority > 0 {
		args = append(args, "pref", strconv.Itoa(rule.Priority))
	}
	return args
}

// ParseLinuxRouteGetOutput parses `ip -o route get 1.1.1.1 mark 0x...` output.
func ParseLinuxRouteGetOutput(out string) (iface string, gw netip.Addr, ok bool) {
	fields := strings.Fields(out)
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "dev":
			if i+1 < len(fields) {
				iface = fields[i+1]
				i++
			}
		case "via":
			if i+1 < len(fields) {
				if parsed, err := netip.ParseAddr(fields[i+1]); err == nil {
					gw = parsed.WithZone("").Unmap()
				}
				i++
			}
		}
	}
	if iface == "" {
		return "", netip.Addr{}, false
	}
	return iface, gw, true
}

// ParseDarwinRouteGetOutput parses `route -n get default` output.
func ParseDarwinRouteGetOutput(out string) (iface string, gw netip.Addr, ok bool) {
	for line := range strings.SplitSeq(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if val, found := strings.CutPrefix(trimmed, "interface:"); found {
			iface = strings.TrimSpace(val)
		} else if val, found := strings.CutPrefix(trimmed, "gateway:"); found {
			if parsed, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil {
				gw = parsed.WithZone("").Unmap()
			}
		}
	}
	if iface == "" {
		return "", netip.Addr{}, false
	}
	return iface, gw, true
}

// ParseWindowsUplinkOutput parses `<InterfaceIndex>|<NextHop>` output from the Windows uplink probe.
func ParseWindowsUplinkOutput(out string) (ifaceIdx int, gw netip.Addr, ok bool) {
	line := strings.TrimSpace(out)
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	parts := strings.Split(line, "|")
	if len(parts) < 1 {
		return 0, netip.Addr{}, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || n <= 0 {
		return 0, netip.Addr{}, false
	}
	if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		if parsed, perr := netip.ParseAddr(strings.TrimSpace(parts[1])); perr == nil {
			gw = parsed.WithZone("").Unmap()
		}
	}
	return n, gw, true
}

// DarwinResolverMarker returns the exact first-line comment marker identifying an
// ivmesh-managed /etc/resolver/<domain> file.
func DarwinResolverMarker(tunName string) string {
	return "# ivmesh-managed:" + tunName
}

// BuildDarwinResolverContent formats an /etc/resolver/<domain> file safely from validated inputs.
func BuildDarwinResolverContent(tunName string, servers []netip.Addr) (string, error) {
	if err := ValidateTUNName(tunName); err != nil {
		return "", err
	}
	if len(servers) == 0 {
		return "", fmt.Errorf("%w: at least one DNS server IP required", ErrInvalidAddress)
	}
	var b strings.Builder
	b.WriteString(DarwinResolverMarker(tunName))
	b.WriteByte('\n')
	for _, s := range servers {
		if !s.IsValid() || s.Zone() != "" {
			return "", fmt.Errorf("%w: %q", ErrInvalidAddress, s.String())
		}
		b.WriteString("nameserver ")
		b.WriteString(s.Unmap().String())
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// BuildDarwinScutilDNSStdin builds the scutil command script for global DNS override.
func BuildDarwinScutilDNSStdin(tunName string, servers []netip.Addr) (string, error) {
	if err := ValidateTUNName(tunName); err != nil {
		return "", err
	}
	if len(servers) == 0 {
		return "", fmt.Errorf("%w: at least one DNS server IP required", ErrInvalidAddress)
	}
	ips := make([]string, 0, len(servers))
	for _, s := range servers {
		if !s.IsValid() || s.Zone() != "" {
			return "", fmt.Errorf("%w: %q", ErrInvalidAddress, s.String())
		}
		ips = append(ips, s.Unmap().String())
	}
	var b strings.Builder
	b.WriteString("d.init\n")
	b.WriteString("d.add ServerAddresses * ")
	b.WriteString(strings.Join(ips, " "))
	b.WriteByte('\n')
	b.WriteString("d.add SupplementalMatchDomains * \"\"\n")
	b.WriteString("d.add SupplementalMatchOrders * 5000\n")
	b.WriteString("set State:/Network/Service/ivmesh-")
	b.WriteString(tunName)
	b.WriteString("/DNS\n")
	b.WriteString("quit\n")
	return b.String(), nil
}

// BuildDarwinScutilRemoveStdin builds the scutil removal script for State:/Network/Service/ivmesh-<tun>/DNS.
func BuildDarwinScutilRemoveStdin(tunName string) (string, error) {
	if err := ValidateTUNName(tunName); err != nil {
		return "", err
	}
	return "remove State:/Network/Service/ivmesh-" + tunName + "/DNS\nquit\n", nil
}

// IPv4MaskString converts a valid IPv4 prefix length [0, 32] into dotted-quad netmask.
func IPv4MaskString(bits int) (string, error) {
	if bits < 0 || bits > 32 {
		return "", fmt.Errorf("%w: invalid IPv4 prefix bits %d", ErrInvalidAddress, bits)
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask)), nil
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isASCIILowerAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
