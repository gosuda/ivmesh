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

// StripHuJSON converts Tailscale/Headscale HuJSON (C-style // and /* */ comments plus
// trailing commas before ] or }) into strict RFC 8259 JSON, returning an error on
// oversized inputs or unterminated block comments.
func StripHuJSON(input []byte) ([]byte, error) {
	if len(input) > MaxMigrationInputBytes {
		return nil, fmt.Errorf("interop/migrate: input size %d exceeds maximum %d bytes", len(input), MaxMigrationInputBytes)
	}
	var out bytes.Buffer
	out.Grow(len(input))

	inString := false
	escaped := false
	n := len(input)

	// Pass 1: strip // line comments and /* */ block comments while preserving string literals.
	for i := 0; i < n; i++ {
		c := input[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < n && input[i+1] == '/' {
			i += 2
			for i < n && input[i] != '\n' {
				i++
			}
			if i < n {
				out.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < n && input[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if input[i] == '*' && input[i+1] == '/' {
					i++ // outer loop increment advances past '/'
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("interop/migrate: unterminated block comment")
			}
			continue
		}
		out.WriteByte(c)
	}

	// Pass 2: remove trailing commas before '}' or ']'.
	noComments := out.Bytes()
	var cleaned bytes.Buffer
	cleaned.Grow(len(noComments))
	inString = false
	escaped = false
	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			cleaned.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			cleaned.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(noComments) && (noComments[j] == ' ' || noComments[j] == '\t' || noComments[j] == '\n' || noComments[j] == '\r') {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				continue // skip trailing comma
			}
		}
		cleaned.WriteByte(c)
	}
	return cleaned.Bytes(), nil
}

type tailscalePolicyFile struct {
	Groups      map[string][]string `json:"groups"`
	TagOwners   map[string][]string `json:"tagOwners"`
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

	policy := &v1alpha1.MeshPolicy{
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

	// Deterministic sorted groups.
	groupKeys := sortedKeys(ts.Groups)
	for _, g := range groupKeys {
		policy.Spec.Groups = append(policy.Spec.Groups, &v1alpha1.PolicyGroup{
			Name:    g,
			Members: append([]string(nil), ts.Groups[g]...),
		})
	}
	tagKeys := sortedKeys(ts.TagOwners)
	for _, tag := range tagKeys {
		policy.Spec.TagOwners = append(policy.Spec.TagOwners, &v1alpha1.TagOwner{
			Tag:    tag,
			Owners: append([]string(nil), ts.TagOwners[tag]...),
		})
	}

	var warnings []string
	// Translate ACL rules (grouping destinations by port spec to produce clean ivmesh rules).
	for idx, rule := range ts.ACLs {
		var action string
		switch strings.ToLower(strings.TrimSpace(rule.Action)) {
		case "accept", "allow":
			action = "allow"
		case "deny", "drop":
			action = "deny"
		default:
			return nil, fmt.Errorf("interop/migrate: tailscale acl[%d] has unsupported action %q", idx, rule.Action)
		}
		proto := strings.ToLower(strings.TrimSpace(rule.Proto))
		if proto == "" {
			proto = "tcp"
		}

		srcSelectors := make([]string, 0, len(rule.Src))
		for _, s := range rule.Src {
			srcSelectors = append(srcSelectors, normalizeMigratedSubject(s))
		}

		dstMap := make(map[string][]string) // portSpec -> dst selectors
		for _, rawDst := range rule.Dst {
			target, portSpec := splitTailscaleDstPort(rawDst)
			target = normalizeMigratedSubject(target)
			dstMap[portSpec] = append(dstMap[portSpec], target)
		}
		portKeys := sortedKeys(dstMap)
		for pIdx, portSpec := range portKeys {
			id := fmt.Sprintf("ts-acl-%d-%d", idx+1, pIdx+1)
			ports := splitPorts(portSpec)
			pr := &v1alpha1.PolicyRule{
				Id:     id,
				Src:    srcSelectors,
				Dst:    dstMap[portSpec],
				Proto:  proto,
				Ports:  ports,
				Action: action,
			}
			policy.Spec.Rules = append(policy.Spec.Rules, pr)
			// Auto-generate a positive verification assertion for each migrated rule when none given.
			if len(ts.Tests) == 0 && len(pr.Src) > 0 && len(pr.Dst) > 0 && pr.Src[0] != "*" && pr.Dst[0] != "*" {
				dstAssert := pr.Dst[0]
				if len(pr.Ports) > 0 && pr.Ports[0] != "*" && !strings.Contains(pr.Ports[0], "-") {
					dstAssert = dstAssert + ":" + pr.Ports[0]
				}
				policy.Spec.Assertions = append(policy.Spec.Assertions, &v1alpha1.PolicyAssertion{
					Src:    pr.Src[0],
					Dst:    dstAssert,
					Proto:  pr.Proto,
					Expect: pr.Action,
				})
			}
		}
	}

	// Translate Tailscale policy tests into ivmesh PolicyAssertions.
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

	// Translate autoApprovers into RouteGrants.
	if ts.AutoApprovers != nil {
		routeKeys := sortedKeys(ts.AutoApprovers.Routes)
		for _, cidr := range routeKeys {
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

	nodeCfg := defaultMigratedNodeConfig(meshName, "tailscale", "tailscale0")
	return finalizeMigration(policy, nodeCfg, warnings)
}

type netbirdPolicyExport struct {
	Policies []struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Rules   []struct {
			Name          string   `json:"name"`
			Action        string   `json:"action"`
			Protocol      string   `json:"protocol"`
			Ports         []string `json:"ports"`
			Sources       []string `json:"sources"`
			Destinations  []string `json:"destinations"`
			Bidirectional bool     `json:"bidirectional"`
		} `json:"rules"`
	} `json:"policies"`
	Routes []struct {
		Network string   `json:"network"`
		Groups  []string `json:"groups"`
		Masq    bool     `json:"masquerade"`
	} `json:"routes"`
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

	policy := &v1alpha1.MeshPolicy{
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

	var warnings []string
	ruleSeq := 0
	for _, pol := range nb.Policies {
		if !pol.Enabled {
			warnings = append(warnings, fmt.Sprintf("skipped disabled NetBird policy %q", pol.Name))
			continue
		}
		for _, r := range pol.Rules {
			ruleSeq++
			var action string
			switch strings.ToLower(strings.TrimSpace(r.Action)) {
			case "accept", "allow":
				action = "allow"
			case "drop", "deny":
				action = "deny"
			default:
				return nil, fmt.Errorf("interop/migrate: netbird policy %q rule %q has unsupported action %q", pol.Name, r.Name, r.Action)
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
				dstAssert := dsts[0]
				assertProto := proto
				if assertProto == "any" {
					assertProto = "tcp"
				}
				if len(ports) > 0 && ports[0] != "*" && !strings.Contains(ports[0], "-") {
					dstAssert += ":" + ports[0]
				}
				policy.Spec.Assertions = append(policy.Spec.Assertions, &v1alpha1.PolicyAssertion{
					Src:    srcs[0],
					Dst:    dstAssert,
					Proto:  assertProto,
					Expect: action,
				})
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
	if strings.HasPrefix(s, "group:") {
		return "tag:" + strings.TrimPrefix(s, "group:")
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
