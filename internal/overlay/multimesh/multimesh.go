package multimesh

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

var (
	ErrMeshAlreadyMounted    = errors.New("multimesh: mesh already mounted")
	ErrDuplicateTUNName      = errors.New("multimesh: TUN interface name already in use")
	ErrPrimaryCIDROverlap    = errors.New("multimesh: primary mesh CIDR overlaps an already mounted mesh")
	ErrSubnetPriorityMissing = errors.New("multimesh: overlapping subnet route requires explicit routePriority")
	ErrSubnetPriorityTie     = errors.New("multimesh: overlapping subnet routes across meshes cannot share the same routePriority")
	ErrMultipleExitNodes     = errors.New("multimesh: at most one active exit node is permitted globally")
	ErrMeshNotMounted        = errors.New("multimesh: mesh not mounted")
	ErrInvalidInterfaceName  = errors.New("multimesh: invalid Linux interface name")
	ErrInvalidPrefix         = errors.New("multimesh: invalid prefix")
	ErrReservedMeshSlug      = errors.New("multimesh: reserved mesh slug")
)

func isValidInterfaceChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

// ValidateInterfaceName validates a Linux network interface name against
// IFNAMSIZ (1..15 bytes) and safe charset ^[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,14}$
// (excluding leading '-', ".", and "..").
func ValidateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." || name[0] == '-' {
		return fmt.Errorf("%w: %q", ErrInvalidInterfaceName, name)
	}
	for i := 0; i < len(name); i++ {
		if !isValidInterfaceChar(name[i]) {
			return fmt.Errorf("%w: %q", ErrInvalidInterfaceName, name)
		}
	}
	return nil
}

// SubnetRouteSpec declares a subnet route attached to a mounted mesh.
type SubnetRouteSpec struct {
	Prefix        netip.Prefix
	HasPriority   bool
	RoutePriority int32
}

// BridgeRuleSpec describes a Level 2 Linux routed L3 Interop Zone exception inside table inet ivmesh.
type BridgeRuleSpec struct {
	LegacyInterface string
	MeshInterface   string
	InteropCIDR     netip.Prefix
	MeshCIDR        netip.Prefix
	// NonSNATOutbound emits symmetric accept instead of ct state established,related on return path.
	NonSNATOutbound bool
}

// MeshMount describes a mounted mesh profile enforced by the multi-mesh guard.
type MeshMount struct {
	MeshID         string
	Slug           string
	TUNName        string
	PrimaryCIDRs   []netip.Prefix
	SubnetRoutes   []SubnetRouteSpec
	ExitNodeActive bool
}

// Manager enforces multi-mesh isolation invariants across all meshes attached to one ivmeshd.
type Manager struct {
	mu               sync.RWMutex
	mounts           map[string]MeshMount
	legacyInterfaces []string
	bridgeExceptions []BridgeRuleSpec
}

// NewManager creates a multi-mesh guard manager.
func NewManager(legacyInterfaces ...string) *Manager {
	if len(legacyInterfaces) == 0 {
		legacyInterfaces = []string{"tailscale0", "wt0"}
	}
	return &Manager{
		mounts:           make(map[string]MeshMount),
		legacyInterfaces: append([]string(nil), legacyInterfaces...),
	}
}

func normalizeMount(spec MeshMount) (MeshMount, error) {
	if spec.MeshID == "" || spec.Slug == "" || spec.TUNName == "" {
		return MeshMount{}, fmt.Errorf("multimesh: MeshID, Slug, and TUNName are required")
	}
	slugLower := strings.ToLower(strings.TrimSpace(spec.Slug))
	if slugLower == "ts" || slugLower == "nb" {
		return MeshMount{}, fmt.Errorf("%w: %q is reserved for interop DNS federation", ErrReservedMeshSlug, spec.Slug)
	}
	if err := ValidateInterfaceName(spec.TUNName); err != nil {
		return MeshMount{}, err
	}
	norm := cloneMount(spec)
	for i, p := range norm.PrimaryCIDRs {
		np, ok := routing.NormalizePrefix(p)
		if !ok {
			return MeshMount{}, fmt.Errorf("%w: primary CIDR %q", ErrInvalidPrefix, p)
		}
		norm.PrimaryCIDRs[i] = np
	}
	for i, sr := range norm.SubnetRoutes {
		np, ok := routing.NormalizePrefix(sr.Prefix)
		if !ok {
			return MeshMount{}, fmt.Errorf("%w: subnet route %q", ErrInvalidPrefix, sr.Prefix)
		}
		norm.SubnetRoutes[i].Prefix = np
	}
	return norm, nil
}

func checkPrimaryCIDRConflicts(norm, existing MeshMount) error {
	for _, np := range norm.PrimaryCIDRs {
		for _, op := range existing.PrimaryCIDRs {
			if np.Overlaps(op) {
				return fmt.Errorf("%w: %s (%s) overlaps %s (%s)",
					ErrPrimaryCIDROverlap, norm.Slug, np, existing.Slug, op)
			}
		}
		for _, er := range existing.SubnetRoutes {
			if np.Overlaps(er.Prefix) {
				return fmt.Errorf("%w: %s primary CIDR (%s) overlaps %s subnet route (%s)",
					ErrPrimaryCIDROverlap, norm.Slug, np, existing.Slug, er.Prefix)
			}
		}
	}
	return nil
}

func checkSubnetRouteConflicts(norm, existing MeshMount) error {
	for _, nr := range norm.SubnetRoutes {
		for _, op := range existing.PrimaryCIDRs {
			if nr.Prefix.Overlaps(op) {
				return fmt.Errorf("%w: %s subnet route (%s) overlaps %s primary CIDR (%s)",
					ErrPrimaryCIDROverlap, norm.Slug, nr.Prefix, existing.Slug, op)
			}
		}
		for _, er := range existing.SubnetRoutes {
			if !nr.Prefix.Overlaps(er.Prefix) {
				continue
			}
			if !nr.HasPriority || !er.HasPriority {
				return fmt.Errorf("%w: %s (%s) vs %s (%s)",
					ErrSubnetPriorityMissing, norm.Slug, nr.Prefix, existing.Slug, er.Prefix)
			}
			if nr.RoutePriority == er.RoutePriority {
				return fmt.Errorf("%w: priority %d on %s vs %s",
					ErrSubnetPriorityTie, nr.RoutePriority, nr.Prefix, er.Prefix)
			}
		}
	}
	return nil
}

func checkMountConflict(norm, existing MeshMount) error {
	if existing.Slug == norm.Slug {
		return fmt.Errorf("%w: slug %s", ErrMeshAlreadyMounted, norm.Slug)
	}
	if existing.TUNName == norm.TUNName {
		return fmt.Errorf("%w: %s", ErrDuplicateTUNName, norm.TUNName)
	}
	if norm.ExitNodeActive && existing.ExitNodeActive {
		return fmt.Errorf("%w: %s already owns the global exit node", ErrMultipleExitNodes, existing.Slug)
	}
	if err := checkPrimaryCIDRConflicts(norm, existing); err != nil {
		return err
	}
	return checkSubnetRouteConflicts(norm, existing)
}

// Mount validates all multi-mesh isolation guards and registers m atomically.
func (m *Manager) Mount(spec MeshMount) error {
	norm, err := normalizeMount(spec)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.mounts[norm.MeshID]; exists {
		return fmt.Errorf("%w: %s", ErrMeshAlreadyMounted, norm.MeshID)
	}
	for _, existing := range m.mounts {
		if err := checkMountConflict(norm, existing); err != nil {
			return err
		}
	}

	m.mounts[norm.MeshID] = norm
	return nil
}

// Unmount removes a mesh from the manager.
func (m *Manager) Unmount(meshID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.mounts[meshID]; !ok {
		return fmt.Errorf("%w: %s", ErrMeshNotMounted, meshID)
	}
	delete(m.mounts, meshID)
	return nil
}

// SetExitNode updates whether meshID owns the single global Exit Node slot.
func (m *Manager) SetExitNode(meshID string, active bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.mounts[meshID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrMeshNotMounted, meshID)
	}
	if active {
		for id, other := range m.mounts {
			if id != meshID && other.ExitNodeActive {
				return fmt.Errorf("%w: %s already active", ErrMultipleExitNodes, other.Slug)
			}
		}
	}
	target.ExitNodeActive = active
	m.mounts[meshID] = target
	return nil
}

// AddBridgeException registers a validated Level 2 Interop Zone Linux L3 bridge exception.
func (m *Manager) AddBridgeException(rule BridgeRuleSpec) error {
	if err := ValidateInterfaceName(rule.LegacyInterface); err != nil {
		return fmt.Errorf("multimesh: invalid legacy interface: %w", err)
	}
	if err := ValidateInterfaceName(rule.MeshInterface); err != nil {
		return fmt.Errorf("multimesh: invalid mesh interface: %w", err)
	}
	ic, ok := routing.NormalizePrefix(rule.InteropCIDR)
	if !ok {
		return fmt.Errorf("multimesh: bridge exception requires valid InteropCIDR: %w", ErrInvalidPrefix)
	}
	mc, ok := routing.NormalizePrefix(rule.MeshCIDR)
	if !ok {
		return fmt.Errorf("multimesh: bridge exception requires valid MeshCIDR: %w", ErrInvalidPrefix)
	}
	if ic.Addr().Is4() != mc.Addr().Is4() {
		return fmt.Errorf("multimesh: bridge exception InteropCIDR and MeshCIDR must share address family")
	}
	rule.InteropCIDR = ic
	rule.MeshCIDR = mc
	m.mu.Lock()
	m.bridgeExceptions = append(m.bridgeExceptions, rule)
	m.mu.Unlock()
	return nil
}

// List returns all currently mounted meshes sorted by MeshID.
func (m *Manager) List() []MeshMount {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]MeshMount, 0, len(m.mounts))
	for _, mt := range m.mounts {
		out = append(out, cloneMount(mt))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MeshID < out[j].MeshID })
	return out
}

// OutputLeakGuardSpec configures optional Linux `chain output` DNS and IPv6
// leak-guard drop rules inside `table inet ivmesh`.
type OutputLeakGuardSpec struct {
	ExitTUN           string
	FwMark            uint32
	FwMarkMask        uint32
	GlobalDNSOverride bool
	BlockIPv6         bool
}

// NftablesPlan represents the deterministic Linux `table inet ivmesh` ruleset
// enforcing inter-mesh/legacy-VPN isolation in FORWARD and optional leak-guard
// rules in OUTPUT.
type NftablesPlan struct {
	TableName   string
	ChainName   string
	Rules       []string
	OutputRules []string
}

// Render returns the nftables ruleset text for `table inet ivmesh`.
func (p NftablesPlan) Render() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("table inet %s {\n", p.TableName))
	b.WriteString(fmt.Sprintf("  chain %s {\n", p.ChainName))
	b.WriteString("    type filter hook forward priority 0; policy accept;\n")
	for _, r := range p.Rules {
		b.WriteString("    ")
		b.WriteString(r)
		b.WriteString("\n")
	}
	b.WriteString("  }\n")
	if len(p.OutputRules) > 0 {
		b.WriteString("  chain output {\n")
		b.WriteString("    type filter hook output priority 0; policy accept;\n")
		for _, r := range p.OutputRules {
			b.WriteString("    ")
			b.WriteString(r)
			b.WriteString("\n")
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// RenderAtomic prefixes the ruleset with `table inet <name>` and `flush table inet <name>`
// so `nft -f -` atomically replaces previous rules in a single kernel transaction.
func (p NftablesPlan) RenderAtomic() string {
	return fmt.Sprintf("table inet %s\nflush table inet %s\n%s", p.TableName, p.TableName, p.Render())
}

// BuildIsolationNftables produces the Linux `table inet ivmesh` FORWARD rules blocking
// kernel forwarding between ivm* interfaces and between tailscale0/wt0 and ivm* whenever
// ip_forward=1 is enabled, while placing explicit paired Level 2 Interop Zone bridge
// exceptions ahead of the default-drop rules.
func (m *Manager) BuildIsolationNftables() (NftablesPlan, error) {
	m.mu.RLock()
	legacy := append([]string(nil), m.legacyInterfaces...)
	bridges := append([]BridgeRuleSpec(nil), m.bridgeExceptions...)
	m.mu.RUnlock()

	return BuildIsolationNftables(legacy, bridges)
}

func buildBridgeRules(br BridgeRuleSpec) ([]string, error) {
	if err := ValidateInterfaceName(br.LegacyInterface); err != nil {
		return nil, fmt.Errorf("multimesh: bridge legacy interface: %w", err)
	}
	if err := ValidateInterfaceName(br.MeshInterface); err != nil {
		return nil, fmt.Errorf("multimesh: bridge mesh interface: %w", err)
	}
	ic, ok := routing.NormalizePrefix(br.InteropCIDR)
	if !ok {
		return nil, fmt.Errorf("multimesh: bridge InteropCIDR: %w", ErrInvalidPrefix)
	}
	mc, ok := routing.NormalizePrefix(br.MeshCIDR)
	if !ok {
		return nil, fmt.Errorf("multimesh: bridge MeshCIDR: %w", ErrInvalidPrefix)
	}
	if ic.Addr().Is4() != mc.Addr().Is4() {
		return nil, fmt.Errorf("multimesh: bridge InteropCIDR and MeshCIDR address family mismatch")
	}
	proto := "ip6"
	if ic.Addr().Is4() {
		proto = "ip"
	}
	inbound := fmt.Sprintf(
		`iifname "%s" %s saddr %s oifname "%s" %s daddr %s accept`,
		br.LegacyInterface, proto, ic, br.MeshInterface, proto, mc,
	)
	var outbound string
	if br.NonSNATOutbound {
		outbound = fmt.Sprintf(
			`iifname "%s" %s saddr %s oifname "%s" %s daddr %s accept`,
			br.MeshInterface, proto, mc, br.LegacyInterface, proto, ic,
		)
	} else {
		outbound = fmt.Sprintf(
			`iifname "%s" %s saddr %s oifname "%s" %s daddr %s ct state established,related accept`,
			br.MeshInterface, proto, mc, br.LegacyInterface, proto, ic,
		)
	}
	return []string{inbound, outbound}, nil
}

// BuildIsolationNftables constructs the standalone Linux `table inet ivmesh` plan.
func BuildIsolationNftables(legacyIfaces []string, bridgeExceptions []BridgeRuleSpec) (NftablesPlan, error) {
	return BuildIsolationNftablesWithLeakGuard(legacyIfaces, bridgeExceptions, nil)
}

func buildOutputLeakGuardRules(lg *OutputLeakGuardSpec) ([]string, error) {
	if lg == nil || (!lg.GlobalDNSOverride && !lg.BlockIPv6) {
		return nil, nil
	}
	if lg.ExitTUN != "" {
		if err := ValidateInterfaceName(lg.ExitTUN); err != nil {
			return nil, fmt.Errorf("multimesh: leak-guard exit TUN: %w", err)
		}
	}
	mark := lg.FwMark
	if mark == 0 {
		mark = routing.DefaultLinuxFwMark
	}
	mask := lg.FwMarkMask
	if mask == 0 {
		mask = routing.DefaultLinuxFwMarkMask
	}
	// Exempt loopback ("lo") so systemd-resolved (127.0.0.53) and local IPC stay reachable.
	prefix := `oifname != "lo"`
	if lg.ExitTUN != "" {
		prefix += fmt.Sprintf(` oifname != "%s"`, lg.ExitTUN)
	}
	prefix += fmt.Sprintf(` meta mark & 0x%x != 0x%x`, mask, mark)

	var out []string
	if lg.GlobalDNSOverride {
		out = append(out,
			prefix+` udp dport { 53, 853, 5353, 5355 } drop`,
			prefix+` tcp dport { 53, 853 } drop`,
		)
	}
	if lg.BlockIPv6 {
		out = append(out, prefix+` meta nfproto ipv6 drop`)
	}
	return out, nil
}

// BuildIsolationNftablesWithLeakGuard constructs the standalone Linux `table inet ivmesh`
// plan including optional OUTPUT chain DNS and IPv6 leak-guard drop rules.
func BuildIsolationNftablesWithLeakGuard(
	legacyIfaces []string,
	bridgeExceptions []BridgeRuleSpec,
	leakGuard *OutputLeakGuardSpec,
) (NftablesPlan, error) {
	var rules []string

	// Explicit paired Level 2 Interop Zone L3 bridge exceptions (IPv4 "ip" and IPv6 "ip6").
	for _, br := range bridgeExceptions {
		brRules, err := buildBridgeRules(br)
		if err != nil {
			return NftablesPlan{}, err
		}
		rules = append(rules, brRules...)
	}

	// Default-drop inter-mesh forwarding across any ivm* interfaces.
	rules = append(rules, `iifname "ivm*" oifname "ivm*" drop`)

	// Default-drop forwarding between legacy VPN interfaces (tailscale0, wt0) and ivm*.
	seenLegacy := make(map[string]struct{}, len(legacyIfaces))
	for _, lif := range legacyIfaces {
		if lif == "" {
			continue
		}
		if err := ValidateInterfaceName(lif); err != nil {
			return NftablesPlan{}, fmt.Errorf("multimesh: legacy interface: %w", err)
		}
		if _, dup := seenLegacy[lif]; dup {
			continue
		}
		seenLegacy[lif] = struct{}{}
		rules = append(rules,
			fmt.Sprintf(`iifname "%s" oifname "ivm*" drop`, lif),
			fmt.Sprintf(`iifname "ivm*" oifname "%s" drop`, lif),
		)
	}

	outputRules, err := buildOutputLeakGuardRules(leakGuard)
	if err != nil {
		return NftablesPlan{}, err
	}

	return NftablesPlan{
		TableName:   "ivmesh",
		ChainName:   "forward",
		Rules:       rules,
		OutputRules: outputRules,
	}, nil
}

func cloneMount(src MeshMount) MeshMount {
	cp := src
	cp.PrimaryCIDRs = append([]netip.Prefix(nil), src.PrimaryCIDRs...)
	cp.SubnetRoutes = append([]SubnetRouteSpec(nil), src.SubnetRoutes...)
	return cp
}
