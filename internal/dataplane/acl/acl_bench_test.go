package acl

import (
	"fmt"
	"net/netip"
	"testing"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func buildBenchPolicy128(b *testing.B) *CompiledPolicy {
	b.Helper()
	rules := make([]RuleSpec, 0, 128)

	// 16 explicit deny rules (explicit-deny-overrides-allow).
	for i := 0; i < 16; i++ {
		rules = append(rules, RuleSpec{
			ID:     fmt.Sprintf("deny-%03d", i),
			Src:    []string{fmt.Sprintf("tag:svc-%02d", i)},
			Dst:    []string{fmt.Sprintf("tag:restricted-%02d", i)},
			Proto:  "tcp",
			Ports:  []string{"22", "2375", "5432"},
			Action: ActionDeny,
		})
	}

	// 112 allow rules covering tags, prefixes, protocols, and port ranges.
	for i := 0; i < 110; i++ {
		rules = append(rules, RuleSpec{
			ID:     fmt.Sprintf("allow-%03d", i),
			Src:    []string{fmt.Sprintf("tag:tier-%02d", i%32)},
			Dst:    []string{fmt.Sprintf("tag:backend-%03d", i)},
			Proto:  "tcp",
			Ports:  []string{"443", "8000-8080"},
			Action: ActionAllow,
		})
	}
	rules = append(rules,
		RuleSpec{
			ID:     "allow-db-port",
			Src:    []string{"tag:api"},
			Dst:    []string{"tag:pg"},
			Proto:  "tcp",
			Ports:  []string{"5432", "6432"},
			Action: ActionAllow,
		},
		RuleSpec{
			ID:     "allow-cidr-range",
			Src:    []string{"10.240.0.0/16"},
			Dst:    []string{"10.241.0.0/16"},
			Proto:  "udp",
			Ports:  []string{"53", "443", "9000-9100"},
			Action: ActionAllow,
		},
	)

	cp, err := Compile(PolicySpec{
		DefaultAction: ActionDeny,
		Rules:         rules,
	})
	if err != nil {
		b.Fatalf("Compile(128 rules): %v", err)
	}
	return cp
}

func BenchmarkACLEval(b *testing.B) {
	policy := buildBenchPolicy128(b)

	cases := []struct {
		name      string
		src       Principal
		dst       Principal
		proto     uint8
		dstPort   uint16
		wantAllow bool
	}{
		{
			name:      "AllowPortMatchTail",
			src:       Principal{NodeID: "n-api", IP: netip.MustParseAddr("10.240.0.10"), Tags: []string{"tag:api"}},
			dst:       Principal{NodeID: "n-pg", IP: netip.MustParseAddr("10.240.0.20"), Tags: []string{"tag:pg"}},
			proto:     l3.ProtoTCP,
			dstPort:   5432,
			wantAllow: true,
		},
		{
			name:      "AllowCIDRPortRange",
			src:       Principal{NodeID: "n-1", IP: netip.MustParseAddr("10.240.1.5"), Tags: []string{"tag:misc"}},
			dst:       Principal{NodeID: "n-2", IP: netip.MustParseAddr("10.241.2.9"), Tags: []string{"tag:misc"}},
			proto:     l3.ProtoUDP,
			dstPort:   9050,
			wantAllow: true,
		},
		{
			name:      "DenyOverride",
			src:       Principal{NodeID: "n-svc", IP: netip.MustParseAddr("10.240.0.11"), Tags: []string{"tag:svc-07", "tag:api"}},
			dst:       Principal{NodeID: "n-res", IP: netip.MustParseAddr("10.240.0.21"), Tags: []string{"tag:restricted-07", "tag:pg"}},
			proto:     l3.ProtoTCP,
			dstPort:   5432,
			wantAllow: false,
		},
		{
			name:      "DefaultDenyFullScan",
			src:       Principal{NodeID: "n-unk", IP: netip.MustParseAddr("10.242.0.1"), Tags: []string{"tag:unmatched"}},
			dst:       Principal{NodeID: "n-dst", IP: netip.MustParseAddr("10.242.0.2"), Tags: []string{"tag:other"}},
			proto:     l3.ProtoTCP,
			dstPort:   8443,
			wantAllow: false,
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				dec := policy.Evaluate(tc.src, tc.dst, tc.proto, tc.dstPort)
				if dec.Allowed != tc.wantAllow {
					b.Fatalf("Evaluate(%s) = %v, want %v", tc.name, dec.Allowed, tc.wantAllow)
				}
			}
		})
	}
}
