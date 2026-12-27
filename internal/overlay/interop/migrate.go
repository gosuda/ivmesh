package interop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
)

// MaxMigrationInputBytes bounds HuJSON/JSON migration inputs to prevent OOM DoS.
const MaxMigrationInputBytes = 4 << 20

// MigrationResult holds the migrated v1alpha1 MeshPolicy and optional NodeConfig manifests
// plus their canonical YAML encodings.
type MigrationResult struct {
	Policy     *v1alpha1.MeshPolicy
	NodeConfig *v1alpha1.NodeConfig
	PolicyYAML []byte
	NodeYAML   []byte
	Warnings   []string
}

func advanceStringState(c byte, inString, escaped bool) (nextInString, nextEscaped bool) {
	if !inString {
		return c == '"', false
	}
	if escaped {
		return true, false
	}
	if c == '\\' {
		return true, true
	}
	if c == '"' {
		return false, false
	}
	return true, false
}

func skipLineComment(input []byte, start int) (nextIdx int, wroteNewline bool) {
	i := start
	for i < len(input) && input[i] != '\n' {
		i++
	}
	return i, i < len(input)
}

func skipBlockComment(input []byte, start int) (int, error) {
	for i := start; i+1 < len(input); i++ {
		if input[i] == '*' && input[i+1] == '/' {
			return i + 1, nil
		}
	}
	return 0, fmt.Errorf("interop/migrate: unterminated block comment")
}

func stripHuJSONComments(input []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(input))
	inString, escaped := false, false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if inString {
			out.WriteByte(c)
			inString, escaped = advanceStringState(c, inString, escaped)
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(input) && input[i+1] == '/' {
			var nl bool
			i, nl = skipLineComment(input, i+2)
			if nl {
				out.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(input) && input[i+1] == '*' {
			endIdx, err := skipBlockComment(input, i+2)
			if err != nil {
				return nil, err
			}
			i = endIdx
			continue
		}
		out.WriteByte(c)
	}
	return out.Bytes(), nil
}

func isTrailingComma(data []byte, commaIdx int) bool {
	j := commaIdx + 1
	for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
		j++
	}
	return j < len(data) && (data[j] == '}' || data[j] == ']')
}

func stripHuJSONTrailingCommas(noComments []byte) []byte {
	var cleaned bytes.Buffer
	cleaned.Grow(len(noComments))
	inString, escaped := false, false
	for i := range noComments {
		c := noComments[i]
		if inString {
			cleaned.WriteByte(c)
			inString, escaped = advanceStringState(c, inString, escaped)
			continue
		}
		if c == '"' {
			inString = true
			cleaned.WriteByte(c)
			continue
		}
		if c == ',' && isTrailingComma(noComments, i) {
			continue
		}
		cleaned.WriteByte(c)
	}
	return cleaned.Bytes()
}

// StripHuJSON converts Tailscale/Headscale HuJSON (C-style // and /* */ comments plus
// trailing commas before ] or }) into strict RFC 8259 JSON, returning an error on
// oversized inputs or unterminated block comments.
func StripHuJSON(input []byte) ([]byte, error) {
	if len(input) > MaxMigrationInputBytes {
		return nil, fmt.Errorf("interop/migrate: input size %d exceeds maximum %d bytes", len(input), MaxMigrationInputBytes)
	}
	noComments, err := stripHuJSONComments(input)
	if err != nil {
		return nil, err
	}
	return stripHuJSONTrailingCommas(noComments), nil
}

type tailscalePolicyFile struct {
	Groups        map[string][]string `json:"groups"`
	TagOwners     map[string][]string `json:"tagOwners"`
	AutoApprovers *struct {
		Routes   map[string][]string `json:"routes"`
		ExitNode []string            `json:"exitNode"`
	} `json:"autoApprovers"`
	ACLs []struct {
		Action string   `json:"action"`
		Src    []string `json:"src"`
		Dst    []string `json:"dst"`
		Proto  string   `json:"proto"`
	} `json:"acls"`
	Tests []struct {
		Src    string   `json:"src"`
		Accept []string `json:"accept"`
		Deny   []string `json:"deny"`
	} `json:"tests"`
}

func parseMigratedAction(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "accept", "allow":
		return "allow", true
	case "deny", "drop":
		return "deny", true
	default:
		return "", false
	}
}

func appendAutoAssertion(policy *v1alpha1.MeshPolicy, src, dst, proto, action string, ports []string) {
	if src == "*" || dst == "*" {
		return
	}
	dstAssert := dst
	if len(ports) > 0 && ports[0] != "*" && !strings.Contains(ports[0], "-") {
		dstAssert += ":" + ports[0]
	}
	assertProto := proto
	if assertProto == "any" {
		assertProto = "tcp"
	}
	policy.Spec.Assertions = append(policy.Spec.Assertions, &v1alpha1.PolicyAssertion{
		Src:    src,
		Dst:    dstAssert,
		Proto:  assertProto,
		Expect: action,
	})
}

func translateTailscaleACLs(ts *tailscalePolicyFile, policy *v1alpha1.MeshPolicy) error {
	for idx, rule := range ts.ACLs {
		action, ok := parseMigratedAction(rule.Action)
		if !ok {
			return fmt.Errorf("interop/migrate: tailscale acl[%d] has unsupported action %q", idx, rule.Action)
		}
		proto := strings.ToLower(strings.TrimSpace(rule.Proto))
		if proto == "" {
			proto = "tcp"
		}
		srcSelectors := make([]string, 0, len(rule.Src))
		for _, s := range rule.Src {
			srcSelectors = append(srcSelectors, normalizeMigratedSubject(s))
		}
		dstMap := make(map[string][]string)
		for _, rawDst := range rule.Dst {
			target, portSpec := splitTailscaleDstPort(rawDst)
			dstMap[portSpec] = append(dstMap[portSpec], normalizeMigratedSubject(target))
		}
		for pIdx, portSpec := range sortedKeys(dstMap) {
			pr := &v1alpha1.PolicyRule{
				Id:     fmt.Sprintf("ts-acl-%d-%d", idx+1, pIdx+1),
				Src:    srcSelectors,
				Dst:    dstMap[portSpec],
				Proto:  proto,
				Ports:  splitPorts(portSpec),
				Action: action,
			}
			policy.Spec.Rules = append(policy.Spec.Rules, pr)
			if len(ts.Tests) == 0 && len(pr.Src) > 0 && len(pr.Dst) > 0 {
				appendAutoAssertion(policy, pr.Src[0], pr.Dst[0], pr.Proto, pr.Action, pr.Ports)
			}
		}
	}
	return nil
}

func translateTailscaleTestsAndApprovers(ts *tailscalePolicyFile, policy *v1alpha1.MeshPolicy) {
	for _, tc := range ts.Tests {
		src := normalizeMigratedSubject(tc.Src)
		for _, acc := range tc.Accept {
			policy.Spec.Assertions = append(policy.Spec.Assertions, &v1alpha1.PolicyAssertion{
				Src:    src,
				Dst:    normalizeAssertionDst(acc),
				Proto:  "tcp",
				Expect: "allow",
			})
		}
		for _, den := range tc.Deny {
			policy.Spec.Assertions = append(policy.Spec.Assertions, &v1alpha1.PolicyAssertion{
				Src:    src,
				Dst:    normalizeAssertionDst(den),
				Proto:  "tcp",
				Expect: "deny",
			})
		}
	}
	if ts.AutoApprovers == nil {
		return
	}
	for _, cidr := range sortedKeys(ts.AutoApprovers.Routes) {
		subjects := make([]string, 0, len(ts.AutoApprovers.Routes[cidr]))
		for _, sub := range ts.AutoApprovers.Routes[cidr] {
			subjects = append(subjects, normalizeMigratedSubject(sub))
		}
		policy.Spec.Grants = append(policy.Spec.Grants, &v1alpha1.RouteGrant{
			Subjects:          subjects,
			AdvertiseRoutes:   []string{cidr},
			AutoApproveRoutes: true,
		})
	}
	if len(ts.AutoApprovers.ExitNode) > 0 {
		subjects := make([]string, 0, len(ts.AutoApprovers.ExitNode))
		for _, sub := range ts.AutoApprovers.ExitNode {
			subjects = append(subjects, normalizeMigratedSubject(sub))
		}
		policy.Spec.Grants = append(policy.Spec.Grants, &v1alpha1.RouteGrant{
			Subjects:      subjects,
			AllowExitNode: true,
		})
	}
}

// MigrateTailscale translates a Tailscale / Headscale HuJSON policy into a validated
// apiVersion: ivmesh.gosuda.org/v1alpha1 MeshPolicy (with generated assertions) and NodeConfig YAML.
func MigrateTailscale(meshName string, hujson []byte) (*MigrationResult, error) {
	if meshName == "" {
		meshName = "migrated-ts"
	}
	strictJSON, err := StripHuJSON(hujson)
	if err != nil {
		return nil, err
	}
	var ts tailscalePolicyFile
	if err := json.Unmarshal(strictJSON, &ts); err != nil {
		return nil, fmt.Errorf("interop/migrate: parse tailscale HuJSON: %w", err)
	}

	policy := newMigratedMeshPolicy(meshName)
	for _, g := range sortedKeys(ts.Groups) {
		policy.Spec.Groups = append(policy.Spec.Groups, &v1alpha1.PolicyGroup{
			Name:    g,
			Members: append([]string(nil), ts.Groups[g]...),
		})
	}
	for _, tag := range sortedKeys(ts.TagOwners) {
		policy.Spec.TagOwners = append(policy.Spec.TagOwners, &v1alpha1.TagOwner{
			Tag:    tag,
			Owners: append([]string(nil), ts.TagOwners[tag]...),
		})
	}
	if err := translateTailscaleACLs(&ts, policy); err != nil {
		return nil, err
	}
	translateTailscaleTestsAndApprovers(&ts, policy)

	nodeCfg := defaultMigratedNodeConfig(meshName, "tailscale", "tailscale0")
	return finalizeMigration(policy, nodeCfg, nil)
}

func newMigratedMeshPolicy(meshName string) *v1alpha1.MeshPolicy {
	return &v1alpha1.MeshPolicy{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindMeshPolicy,
		Metadata: &v1alpha1.ObjectMeta{
			Name: meshName + "-policy",
			Mesh: meshName,
		},
		Spec: &v1alpha1.MeshPolicySpec{
			DefaultAction: "deny",
		},
	}
}

type netbirdRuleExport struct {
	Name          string   `json:"name"`
	Action        string   `json:"action"`
	Protocol      string   `json:"protocol"`
	Ports         []string `json:"ports"`
	Sources       []string `json:"sources"`
	Destinations  []string `json:"destinations"`
	Bidirectional bool     `json:"bidirectional"`
}

type netbirdPolicyExport struct {
	Policies []struct {
		Name    string              `json:"name"`
		Enabled bool                `json:"enabled"`
		Rules   []netbirdRuleExport `json:"rules"`
	} `json:"policies"`
	Routes []struct {
		Network string   `json:"network"`
		Groups  []string `json:"groups"`
		Masq    bool     `json:"masquerade"`
	} `json:"routes"`
}

func translateNetBirdRule(polName string, ruleSeq int, r netbirdRuleExport, policy *v1alpha1.MeshPolicy) error {
	action, ok := parseMigratedAction(r.Action)
	if !ok {
		return fmt.Errorf("interop/migrate: netbird policy %q rule %q has unsupported action %q", polName, r.Name, r.Action)
	}
	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "" || proto == "all" {
		proto = "any"
	}
	srcs := make([]string, 0, len(r.Sources))
	for _, s := range r.Sources {
		srcs = append(srcs, normalizeNetBirdGroup(s))
	}
	dsts := make([]string, 0, len(r.Destinations))
	for _, d := range r.Destinations {
		dsts = append(dsts, normalizeNetBirdGroup(d))
	}
	ports := append([]string(nil), r.Ports...)
	id := fmt.Sprintf("nb-rule-%d", ruleSeq)
	if r.Name != "" {
		id = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(r.Name), " ", "-"))
	}

	policy.Spec.Rules = append(policy.Spec.Rules, &v1alpha1.PolicyRule{
		Id:     id,
		Src:    srcs,
		Dst:    dsts,
		Proto:  proto,
		Ports:  ports,
		Action: action,
	})
	if r.Bidirectional {
		policy.Spec.Rules = append(policy.Spec.Rules, &v1alpha1.PolicyRule{
			Id:     id + "-rev",
			Src:    dsts,
			Dst:    srcs,
			Proto:  proto,
			Ports:  ports,
			Action: action,
		})
	}
	if len(srcs) > 0 && len(dsts) > 0 {
		appendAutoAssertion(policy, srcs[0], dsts[0], proto, action, ports)
	}
	return nil
}

// MigrateNetBird translates a NetBird JSON policy/route export into a validated
// apiVersion: ivmesh.gosuda.org/v1alpha1 MeshPolicy (with generated assertions) and NodeConfig YAML.
func MigrateNetBird(meshName string, rawJSON []byte) (*MigrationResult, error) {
	if meshName == "" {
		meshName = "migrated-nb"
	}
	strictJSON, err := StripHuJSON(rawJSON)
	if err != nil {
		return nil, err
	}
	var nb netbirdPolicyExport
	if err := json.Unmarshal(strictJSON, &nb); err != nil {
		return nil, fmt.Errorf("interop/migrate: parse netbird config: %w", err)
	}

	policy := newMigratedMeshPolicy(meshName)
	var warnings []string
	ruleSeq := 0
	for _, pol := range nb.Policies {
		if !pol.Enabled {
			warnings = append(warnings, fmt.Sprintf("skipped disabled NetBird policy %q", pol.Name))
			continue
		}
		for _, r := range pol.Rules {
			ruleSeq++
			if err := translateNetBirdRule(pol.Name, ruleSeq, r, policy); err != nil {
				return nil, err
			}
		}
	}

	for _, rt := range nb.Routes {
		if rt.Network == "" {
			continue
		}
		subjects := make([]string, 0, len(rt.Groups))
		for _, g := range rt.Groups {
			subjects = append(subjects, normalizeNetBirdGroup(g))
		}
		if len(subjects) == 0 {
			subjects = []string{"tag:router"}
		}
		policy.Spec.Grants = append(policy.Spec.Grants, &v1alpha1.RouteGrant{
			Subjects:          subjects,
			AdvertiseRoutes:   []string{rt.Network},
			AutoApproveRoutes: true,
			NoSnat:            !rt.Masq,
		})
	}

	nodeCfg := defaultMigratedNodeConfig(meshName, "netbird", "wt0")
	return finalizeMigration(policy, nodeCfg, warnings)
}

func defaultMigratedNodeConfig(meshName, provider, legacyIface string) *v1alpha1.NodeConfig {
	cfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Metadata: &v1alpha1.ObjectMeta{
			Name: meshName + "-node",
			Mesh: meshName,
		},
		Spec: &v1alpha1.NodeConfigSpec{
			StrictCoexistence: true,
			AllowLanAccess:    true,
			LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
			LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
			Meshes: []*v1alpha1.MeshMount{
				{
					Name:         meshName,
					TunName:      "ivm0",
					AcceptRoutes: true,
					AcceptDns:    true,
					InlineProfile: &v1alpha1.MeshProfileSpec{
						MeshId:      meshName,
						IvnpNetId:   v1alpha1.DefaultIVNPNetID,
						Ipv4Cidr:    v1alpha1.DefaultIPv4CIDR,
						Ipv6Enabled: true,
						TunMtu:      v1alpha1.DefaultTUNMTU,
						KemSuiteId:  uint32(v1alpha1.KEMSuiteP521MLKEM1024),
						SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
						PreferredAeads: []uint32{
							uint32(v1alpha1.AEADSuiteAES256GCM),
							uint32(v1alpha1.AEADSuiteXChaCha20Poly1305),
						},
					},
				},
			},
			InteropBridges: []*v1alpha1.InteropBridgeConfig{
				{
					Name:            provider + "-bridge",
					Provider:        provider,
					Mesh:            meshName,
					ZoneName:        "zone:interop-" + provider,
					LegacyInterface: legacyIface,
					DnsFederation:   true,
				},
			},
		},
	}
	return cfg
}

func finalizeMigration(policy *v1alpha1.MeshPolicy, nodeCfg *v1alpha1.NodeConfig, warnings []string) (*MigrationResult, error) {
	config.ApplyMeshPolicyDefaults(policy)
	if err := config.ValidateMeshPolicy(policy); err != nil {
		return nil, fmt.Errorf("interop/migrate: generated invalid MeshPolicy: %w", err)
	}
	config.ApplyNodeConfigDefaults(nodeCfg)
	if err := config.ValidateNodeConfig(nodeCfg); err != nil {
		return nil, fmt.Errorf("interop/migrate: generated invalid NodeConfig: %w", err)
	}
	polYAML, err := config.MarshalYAML(policy)
	if err != nil {
		return nil, err
	}
	nodeYAML, err := config.MarshalYAML(nodeCfg)
	if err != nil {
		return nil, err
	}
	return &MigrationResult{
		Policy:     policy,
		NodeConfig: nodeCfg,
		PolicyYAML: polYAML,
		NodeYAML:   nodeYAML,
		Warnings:   warnings,
	}, nil
}

func normalizeMigratedSubject(s string) string {
	s = strings.TrimSpace(s)
	if s == "*" || strings.HasPrefix(s, "tag:") || strings.HasPrefix(s, "zone:") || strings.HasPrefix(s, "node:") {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "group:"); ok {
		return "tag:" + rest
	}
	if strings.Contains(s, "/") || strings.Contains(s, ".") || strings.Contains(s, ":") {
		return s
	}
	return "tag:" + s
}

func normalizeNetBirdGroup(g string) string {
	g = strings.TrimSpace(g)
	if g == "*" || strings.EqualFold(g, "all") {
		return "*"
	}
	if strings.HasPrefix(g, "tag:") || strings.HasPrefix(g, "zone:") || strings.HasPrefix(g, "node:") {
		return g
	}
	return "tag:" + strings.ToLower(strings.ReplaceAll(g, " ", "-"))
}

func splitTailscaleDstPort(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "*"
	}
	// Bracketed IPv6 literal or CIDR: [fd00::1]:443, [fd00::1]:*, [fd00::1]
	if strings.HasPrefix(raw, "[") {
		if end := strings.IndexByte(raw, ']'); end > 1 {
			target := raw[1:end]
			rest := raw[end+1:]
			if strings.HasPrefix(rest, ":") && len(rest) > 1 {
				return target, rest[1:]
			}
			return target, "*"
		}
	}
	// Bare IPv6 address or CIDR without port (e.g. "fd00::1", "fd00::/48").
	if _, err := netip.ParseAddr(raw); err == nil {
		return raw, "*"
	}
	if _, err := netip.ParsePrefix(raw); err == nil {
		return raw, "*"
	}
	idx := strings.LastIndexByte(raw, ':')
	if idx <= 0 {
		return raw, "*"
	}
	return raw[:idx], raw[idx+1:]
}

func normalizeAssertionDst(raw string) string {
	target, port := splitTailscaleDstPort(raw)
	target = normalizeMigratedSubject(target)
	if port == "" || port == "*" {
		return target
	}
	if addr, err := netip.ParseAddr(target); err == nil && addr.Is6() {
		return "[" + target + "]:" + port
	}
	return target + ":" + port
}

func splitPorts(portSpec string) []string {
	if portSpec == "" || portSpec == "*" {
		return nil
	}
	parts := strings.Split(portSpec, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
