// Package acl implements the MeshPolicy compiler, bounded per-mesh ConnTrack
// table, bidirectional sender pre-filter, and assertion evaluator for
// ivmesh policy test.
package acl

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// Action represents an ACL rule or policy decision.
type Action uint8

const (
	ActionDeny Action = iota
	ActionAllow
)

func (a Action) String() string {
	if a == ActionAllow {
		return "allow"
	}
	return "deny"
}

// ParseAction parses "allow" or "deny" (case-insensitive).
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow":
		return ActionAllow, nil
	case "deny", "":
		return ActionDeny, nil
	default:
		return ActionDeny, fmt.Errorf("acl: invalid action %q", s)
	}
}

// PolicySpec is the decoded representation of a MeshPolicy spec ready for
// compilation into a lock-free runtime policy.
type PolicySpec struct {
	DefaultAction Action
	Rules         []RuleSpec
	Assertions    []AssertionSpec
}

// RuleSpec describes one MeshPolicy ACL rule.
type RuleSpec struct {
	ID                    string
	Src                   []string
	Dst                   []string
	Proto                 string
	Ports                 []string
	Action                Action
	AllowInteropDowngrade bool
}

// AssertionSpec describes one ivmesh policy test assertion.
type AssertionSpec struct {
	Src    string
	Dst    string
	Proto  string
	Expect Action
}

// AssertionResult reports the outcome of one policy assertion evaluation.
type AssertionResult struct {
	Index    int
	Src      string
	Dst      string
	Proto    string
	Expected Action
	Actual   Action
	Matched  string // matched rule ID or "default"
	Passed   bool
	Err      error
}

// Principal identifies a traffic source or destination for ACL evaluation.
type Principal struct {
	NodeID         string
	IP             netip.Addr
	Tags           []string
	Zone           string // non-empty for Interop Zone ("zone:<name>")
	SubnetSelector string // non-empty for noSnat:true subnet route selector
}

// IsInteropZone reports whether p represents a legacy Interop Zone endpoint.
func (p Principal) IsInteropZone() bool {
	return p.Zone != ""
}

// Decision describes the outcome of an ACL or stateful flow evaluation.
type Decision struct {
	Allowed         bool
	MatchedRuleID   string
	FromConnTrack   bool
	InteropRequired bool
}

type selectorKind uint8

const (
	selAny selectorKind = iota
	selTag
	selZone
	selNode
	selPrefix
)

type compiledSelector struct {
	kind   selectorKind
	value  string
	prefix netip.Prefix
}

func compileSelector(raw string) (compiledSelector, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return compiledSelector{}, fmt.Errorf("acl: empty selector")
	}
	if s == "*" || strings.EqualFold(s, "any") {
		return compiledSelector{kind: selAny}, nil
	}
	if name, ok := strings.CutPrefix(s, "tag:"); ok {
		if name == "" {
			return compiledSelector{}, fmt.Errorf("acl: empty tag selector %q", raw)
		}
		return compiledSelector{kind: selTag, value: "tag:" + name}, nil
	}
	if name, ok := strings.CutPrefix(s, "zone:"); ok {
		if name == "" {
			return compiledSelector{}, fmt.Errorf("acl: empty zone selector %q", raw)
		}
		return compiledSelector{kind: selZone, value: "zone:" + name}, nil
	}
	if id, ok := strings.CutPrefix(s, "node:"); ok {
		if id == "" {
			return compiledSelector{}, fmt.Errorf("acl: empty node selector %q", raw)
		}
		return compiledSelector{kind: selNode, value: id}, nil
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return compiledSelector{}, fmt.Errorf("acl: ambiguous IPv4-mapped IPv6 prefix %q", raw)
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		return compiledSelector{kind: selPrefix, prefix: pfx.Masked()}, nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		u := addr.Unmap()
		return compiledSelector{kind: selPrefix, prefix: netip.PrefixFrom(u, u.BitLen())}, nil
	}
	return compiledSelector{}, fmt.Errorf("acl: unsupported selector %q", raw)
}

func (s compiledSelector) matches(p Principal) bool {
	switch s.kind {
	case selAny:
		return true
	case selTag:
		return s.matchesTag(p)
	case selZone:
		return p.Zone != "" && normalizeZone(p.Zone) == s.value
	case selNode:
		return p.Zone == "" && p.NodeID != "" && p.NodeID == s.value
	case selPrefix:
		return s.matchesPrefix(p)
	default:
		return false
	}
}

func (s compiledSelector) matchesTag(p Principal) bool {
	// Interop Zone principals have NodeID tags stripped and cannot match tag selectors.
	if p.Zone != "" {
		return false
	}
	for _, t := range p.Tags {
		if normalizeTag(t) == s.value {
			return true
		}
	}
	return false
}

func (s compiledSelector) matchesPrefix(p Principal) bool {
	if p.IP.IsValid() && s.prefix.Contains(p.IP.Unmap()) {
		return true
	}
	if p.SubnetSelector == "" {
		return false
	}
	subPfx, err := netip.ParsePrefix(p.SubnetSelector)
	if err != nil {
		return false
	}
	subPfx = subPfx.Masked()
	return s.prefix.Bits() <= subPfx.Bits() && s.prefix.Contains(subPfx.Addr())
}

func normalizeTag(t string) string {
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}
	if strings.HasPrefix(t, "tag:") {
		return t
	}
	return "tag:" + t
}

func normalizeZone(z string) string {
	z = strings.TrimSpace(z)
	if z == "" {
		return ""
	}
	if strings.HasPrefix(z, "zone:") {
		return z
	}
	return "zone:" + z
}

type portRange struct {
	min uint16
	max uint16
}

func compilePortRange(raw string) (portRange, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "any") {
		return portRange{min: 0, max: 65535}, nil
	}
	if loStr, hiStr, ok := strings.Cut(s, "-"); ok {
		lo, err := strconv.ParseUint(strings.TrimSpace(loStr), 10, 16)
		if err != nil {
			return portRange{}, fmt.Errorf("acl: invalid port range %q: %w", raw, err)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(hiStr), 10, 16)
		if err != nil || hi < lo {
			return portRange{}, fmt.Errorf("acl: invalid port range %q", raw)
		}
		return portRange{min: uint16(lo), max: uint16(hi)}, nil
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return portRange{}, fmt.Errorf("acl: invalid port %q: %w", raw, err)
	}
	return portRange{min: uint16(p), max: uint16(p)}, nil
}

type protoFilter uint8

const (
	protoAny protoFilter = iota
	protoTCP
	protoUDP
	protoICMP
	protoICMPv6
)

func compileProto(raw string) (protoFilter, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "*", "any":
		return protoAny, nil
	case "tcp":
		return protoTCP, nil
	case "udp":
		return protoUDP, nil
	case "icmp", "icmpv4":
		return protoICMP, nil
	case "icmpv6":
		return protoICMPv6, nil
	default:
		return protoAny, fmt.Errorf("acl: unsupported protocol %q", raw)
	}
}

func (pf protoFilter) matches(ipProto uint8) bool {
	switch pf {
	case protoAny:
		return true
	case protoTCP:
		return ipProto == l3.ProtoTCP
	case protoUDP:
		return ipProto == l3.ProtoUDP
	case protoICMP:
		return ipProto == l3.ProtoICMP
	case protoICMPv6:
		return ipProto == l3.ProtoICMPv6
	default:
		return false
	}
}

type compiledRule struct {
	id                    string
	src                   []compiledSelector
	dst                   []compiledSelector
	proto                 protoFilter
	ports                 []portRange
	action                Action
	allowInteropDowngrade bool
}

func (r *compiledRule) matches(src, dst Principal, ipProto uint8, dstPort uint16) bool {
	if !r.proto.matches(ipProto) {
		return false
	}
	if len(r.ports) > 0 {
		if ipProto != l3.ProtoTCP && ipProto != l3.ProtoUDP {
			return false
		}
		portOK := false
		for _, pr := range r.ports {
			if dstPort >= pr.min && dstPort <= pr.max {
				portOK = true
				break
			}
		}
		if !portOK {
			return false
		}
	}
	srcOK := false
	for _, s := range r.src {
		if s.matches(src) {
			srcOK = true
			break
		}
	}
	if !srcOK {
		return false
	}
	for _, d := range r.dst {
		if d.matches(dst) {
			return true
		}
	}
	return false
}

// CompiledPolicy is an immutable, goroutine-safe compiled MeshPolicy.
// Evaluation enforces defaultAction: deny (unless overridden) and
// explicit-deny-overrides-allow, plus mandatory allowInteropDowngrade: true
// whenever either endpoint belongs to an Interop Zone.
type CompiledPolicy struct {
	defaultAction Action
	denyRules     []compiledRule
	allowRules    []compiledRule
}

// Compile compiles a PolicySpec into an immutable CompiledPolicy.
func Compile(spec PolicySpec) (*CompiledPolicy, error) {
	cp := &CompiledPolicy{
		defaultAction: spec.DefaultAction,
	}
	for idx, r := range spec.Rules {
		cr, err := compileRule(idx, r)
		if err != nil {
			return nil, err
		}
		if r.Action == ActionDeny {
			cp.denyRules = append(cp.denyRules, cr)
		} else {
			cp.allowRules = append(cp.allowRules, cr)
		}
	}
	return cp, nil
}

func compileRule(idx int, r RuleSpec) (compiledRule, error) {
	if len(r.Src) == 0 {
		return compiledRule{}, fmt.Errorf("acl: rule %d (%q) missing src selectors", idx, r.ID)
	}
	if len(r.Dst) == 0 {
		return compiledRule{}, fmt.Errorf("acl: rule %d (%q) missing dst selectors", idx, r.ID)
	}
	pf, err := compileProto(r.Proto)
	if err != nil {
		return compiledRule{}, fmt.Errorf("acl: rule %d (%q): %w", idx, r.ID, err)
	}
	ruleID := r.ID
	if ruleID == "" {
		ruleID = fmt.Sprintf("rule-%d", idx)
	}
	src, err := compileSelectorList(ruleID, "src", r.Src)
	if err != nil {
		return compiledRule{}, err
	}
	dst, err := compileSelectorList(ruleID, "dst", r.Dst)
	if err != nil {
		return compiledRule{}, err
	}
	ports, err := compilePortRangeList(ruleID, r.Ports)
	if err != nil {
		return compiledRule{}, err
	}
	return compiledRule{
		id:                    ruleID,
		src:                   src,
		dst:                   dst,
		proto:                 pf,
		ports:                 ports,
		action:                r.Action,
		allowInteropDowngrade: r.AllowInteropDowngrade,
	}, nil
}

func compileSelectorList(ruleID, side string, raw []string) ([]compiledSelector, error) {
	out := make([]compiledSelector, 0, len(raw))
	for _, s := range raw {
		cs, err := compileSelector(s)
		if err != nil {
			return nil, fmt.Errorf("acl: rule %q %s: %w", ruleID, side, err)
		}
		out = append(out, cs)
	}
	return out, nil
}

func compilePortRangeList(ruleID string, raw []string) ([]portRange, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]portRange, 0, len(raw))
	for _, p := range raw {
		pr, err := compilePortRange(p)
		if err != nil {
			return nil, fmt.Errorf("acl: rule %q port: %w", ruleID, err)
		}
		out = append(out, pr)
	}
	return out, nil
}

// DefaultDenyPolicy returns an empty fail-closed policy (defaultAction: deny).
func DefaultDenyPolicy() *CompiledPolicy {
	return &CompiledPolicy{defaultAction: ActionDeny}
}

// Evaluate evaluates a packet against the compiled policy using
// explicit-deny-overrides-allow semantics. Traffic crossing an Interop Zone
// requires an explicit allow rule with AllowInteropDowngrade == true.
func (p *CompiledPolicy) Evaluate(src, dst Principal, ipProto uint8, dstPort uint16) Decision {
	if p == nil {
		return Decision{Allowed: false, MatchedRuleID: "default"}
	}
	interop := src.IsInteropZone() || dst.IsInteropZone()

	// Explicit deny always overrides allow.
	for i := range p.denyRules {
		if p.denyRules[i].matches(src, dst, ipProto, dstPort) {
			return Decision{
				Allowed:         false,
				MatchedRuleID:   p.denyRules[i].id,
				InteropRequired: interop,
			}
		}
	}

	// Check allow rules. Interop Zone traffic requires allowInteropDowngrade: true.
	for i := range p.allowRules {
		r := &p.allowRules[i]
		if !r.matches(src, dst, ipProto, dstPort) {
			continue
		}
		if interop && !r.allowInteropDowngrade {
			continue
		}
		return Decision{
			Allowed:         true,
			MatchedRuleID:   r.id,
			InteropRequired: interop,
		}
	}

	// Interop Zone traffic can never be implicitly permitted by defaultAction: allow.
	if interop {
		return Decision{
			Allowed:         false,
			MatchedRuleID:   "interop-downgrade-required",
			InteropRequired: true,
		}
	}
	return Decision{
		Allowed:       p.defaultAction == ActionAllow,
		MatchedRuleID: "default",
	}
}

// EvaluateAssertions runs MeshPolicy test assertions for ivmesh policy test.
func EvaluateAssertions(p *CompiledPolicy, assertions []AssertionSpec) []AssertionResult {
	results := make([]AssertionResult, len(assertions))
	for i, a := range assertions {
		res := AssertionResult{
			Index:    i,
			Src:      a.Src,
			Dst:      a.Dst,
			Proto:    a.Proto,
			Expected: a.Expect,
		}
		srcPrincipal, err := parseAssertionPrincipal(a.Src)
		if err != nil {
			res.Err = fmt.Errorf("invalid assertion src %q: %w", a.Src, err)
			results[i] = res
			continue
		}
		dstPrincipal, dstPort, err := parseAssertionTarget(a.Dst)
		if err != nil {
			res.Err = fmt.Errorf("invalid assertion dst %q: %w", a.Dst, err)
			results[i] = res
			continue
		}
		ipProto, err := protoStringToIPProto(a.Proto)
		if err != nil {
			res.Err = err
			results[i] = res
			continue
		}
		dec := p.Evaluate(srcPrincipal, dstPrincipal, ipProto, dstPort)
		if dec.Allowed {
			res.Actual = ActionAllow
		} else {
			res.Actual = ActionDeny
		}
		res.Matched = dec.MatchedRuleID
		res.Passed = res.Actual == res.Expected
		results[i] = res
	}
	return results
}

func protoStringToIPProto(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "tcp":
		return l3.ProtoTCP, nil
	case "udp":
		return l3.ProtoUDP, nil
	case "icmp", "icmpv4":
		return l3.ProtoICMP, nil
	case "icmpv6":
		return l3.ProtoICMPv6, nil
	default:
		return 0, fmt.Errorf("acl: unsupported assertion proto %q", s)
	}
}

func parseAssertionPrincipal(raw string) (Principal, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Principal{}, fmt.Errorf("empty principal")
	}
	switch {
	case strings.HasPrefix(s, "tag:"):
		return Principal{Tags: []string{s}}, nil
	case strings.HasPrefix(s, "zone:"):
		return Principal{Zone: s}, nil
	case strings.HasPrefix(s, "node:"):
		return Principal{NodeID: strings.TrimPrefix(s, "node:")}, nil
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return Principal{IP: addr.Unmap()}, nil
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return Principal{IP: pfx.Masked().Addr(), SubnetSelector: pfx.Masked().String()}, nil
	}
	return Principal{}, fmt.Errorf("unrecognized principal %q", raw)
}

// parseAssertionTarget parses assertion dst expressions such as:
//   - "tag:pg:5432"
//   - "zone:interop-ts:22"
//   - "node:abc:443"
//   - "10.240.0.10:443"
//   - "[fd11::1]:443"
//   - "tag:pg" (port 0)
func parseAssertionTarget(raw string) (Principal, uint16, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Principal{}, 0, fmt.Errorf("empty target")
	}
	if strings.HasPrefix(s, "[") {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return Principal{}, 0, fmt.Errorf("invalid bracketed target %q", raw)
		}
		return Principal{IP: ap.Addr().Unmap()}, ap.Port(), nil
	}
	if p, port, matched, err := parsePrefixedAssertionTarget(raw, s); matched {
		return p, port, err
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return Principal{IP: ap.Addr().Unmap()}, ap.Port(), nil
	}
	if p, port, matched, err := parseCIDRPortTarget(raw, s); matched {
		return p, port, err
	}
	p, err := parseAssertionPrincipal(s)
	return p, 0, err
}

func parsePrefixedAssertionTarget(raw, s string) (Principal, uint16, bool, error) {
	for _, prefix := range []string{"tag:", "zone:", "node:"} {
		rest, ok := strings.CutPrefix(s, prefix)
		if !ok {
			continue
		}
		if name, portStr, hasPort := strings.Cut(rest, ":"); hasPort {
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return Principal{}, 0, true, fmt.Errorf("invalid port in %q: %w", raw, err)
			}
			p, err := parseAssertionPrincipal(prefix + name)
			return p, uint16(port), true, err
		}
		p, err := parseAssertionPrincipal(s)
		return p, 0, true, err
	}
	return Principal{}, 0, false, nil
}

func parseCIDRPortTarget(raw, s string) (Principal, uint16, bool, error) {
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 || !strings.Contains(s[:idx], "/") {
		return Principal{}, 0, false, nil
	}
	if pfx, err := netip.ParsePrefix(s[:idx]); err == nil {
		port, err := strconv.ParseUint(s[idx+1:], 10, 16)
		if err != nil {
			return Principal{}, 0, true, fmt.Errorf("invalid port in %q: %w", raw, err)
		}
		m := pfx.Masked()
		return Principal{IP: m.Addr(), SubnetSelector: m.String()}, uint16(port), true, nil
	}
	return Principal{}, 0, false, nil
}
