package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"
)

func fuzzPackMsg(t testing.TB, m *mdns.Msg) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("dns.Msg.Pack: %v", err)
	}
	return b
}

func assertRRSliceWithinCIDRs(t *testing.T, section string, rrs []mdns.RR, allowed []netip.Prefix) {
	t.Helper()
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *mdns.A:
			addr, ok := netip.AddrFromSlice(v.A)
			if !ok || !containsAny(allowed, addr.WithZone("").Unmap()) {
				t.Fatalf("%s leaked out-of-CIDR A record: %v", section, v.A)
			}
		case *mdns.AAAA:
			addr, ok := netip.AddrFromSlice(v.AAAA)
			if !ok || !containsAny(allowed, addr.WithZone("").Unmap()) {
				t.Fatalf("%s leaked out-of-CIDR AAAA record: %v", section, v.AAAA)
			}
		}
	}
}

func FuzzDNSQueryAndResponseFilter(f *testing.F) {
	qA := new(mdns.Msg)
	qA.SetQuestion("pg-primary.ops.ivmesh.internal.", mdns.TypeA)

	qAAAA := new(mdns.Msg)
	qAAAA.SetQuestion("pg-primary.ops.ivmesh.internal.", mdns.TypeAAAA)

	qSRV := new(mdns.Msg)
	qSRV.SetQuestion("_https._tcp.ops.ivmesh.internal.", mdns.TypeSRV)

	qTXT := new(mdns.Msg)
	qTXT.SetQuestion("svc.tail123.ts.net.", mdns.TypeTXT)

	qTS := new(mdns.Msg)
	qTS.SetQuestion("db.tail123.ts.net.", mdns.TypeA)

	qNB := new(mdns.Msg)
	qNB.SetQuestion("app.netbird.cloud.", mdns.TypeAAAA)

	qBridged := new(mdns.Msg)
	qBridged.SetQuestion("allowed-box.ts.ivmesh.internal.", mdns.TypeA)

	qPTR := new(mdns.Msg)
	qPTR.SetQuestion("10.0.240.10.in-addr.arpa.", mdns.TypePTR)

	respMixed := new(mdns.Msg)
	respMixed.SetReply(qTS)
	respMixed.Answer = []mdns.RR{
		&mdns.A{
			Hdr: mdns.RR_Header{Name: "db.tail123.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   net.ParseIP("100.100.10.5"),
		},
		&mdns.A{
			Hdr: mdns.RR_Header{Name: "db.tail123.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   net.ParseIP("169.254.169.254"),
		},
		&mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: "db.tail123.ts.net.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 30},
			AAAA: net.ParseIP("fd7a:115c:a1e0::10"),
		},
		&mdns.AAAA{
			Hdr:  mdns.RR_Header{Name: "db.tail123.ts.net.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 30},
			AAAA: net.ParseIP("2606:4700:4700::1111"),
		},
		&mdns.TXT{
			Hdr: mdns.RR_Header{Name: "db.tail123.ts.net.", Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 30},
			Txt: []string{"env=prod"},
		},
	}
	respMixed.Ns = []mdns.RR{
		&mdns.A{
			Hdr: mdns.RR_Header{Name: "ns.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   net.ParseIP("127.0.0.1"),
		},
	}
	respMixed.Extra = []mdns.RR{
		&mdns.A{
			Hdr: mdns.RR_Header{Name: "glue.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   net.ParseIP("10.240.0.99"),
		},
		&mdns.A{
			Hdr: mdns.RR_Header{Name: "ok.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   net.ParseIP("100.100.10.6"),
		},
	}

	respSRV := new(mdns.Msg)
	respSRV.SetReply(qSRV)
	respSRV.Answer = []mdns.RR{
		&mdns.SRV{
			Hdr:    mdns.RR_Header{Name: "_https._tcp.ops.ivmesh.internal.", Rrtype: mdns.TypeSRV, Class: mdns.ClassINET, Ttl: 30},
			Port:   443,
			Target: "pg-primary.ops.ivmesh.internal.",
		},
	}

	rawRespMixed := fuzzPackMsg(f, respMixed)
	rawRespSRV := fuzzPackMsg(f, respSRV)

	f.Add(fuzzPackMsg(f, qA), rawRespMixed)
	f.Add(fuzzPackMsg(f, qAAAA), rawRespMixed)
	f.Add(fuzzPackMsg(f, qSRV), rawRespSRV)
	f.Add(fuzzPackMsg(f, qTXT), rawRespMixed)
	f.Add(fuzzPackMsg(f, qTS), rawRespMixed)
	f.Add(fuzzPackMsg(f, qNB), rawRespMixed)
	f.Add(fuzzPackMsg(f, qBridged), rawRespMixed)
	f.Add(fuzzPackMsg(f, qPTR), rawRespMixed)

	// Malformed and truncated DNS wire seeds.
	f.Add([]byte{}, []byte{})
	f.Add([]byte{0x00, 0x01, 0x01, 0x00}, []byte{0xff, 0xff})
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}, rawRespMixed)

	allowedCIDRs := []netip.Prefix{
		netip.MustParsePrefix("100.100.10.0/24"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	}

	f.Fuzz(func(t *testing.T, queryWire []byte, upstreamRespWire []byte) {
		var upstreamMsg *mdns.Msg
		if len(upstreamRespWire) > 0 {
			m := new(mdns.Msg)
			if err := m.Unpack(upstreamRespWire); err == nil {
				upstreamMsg = m
			}
		}

		r := NewResponder(Config{
			MeshSlug:         "ops",
			ServiceIPv4:      netip.MustParseAddr("10.240.0.1"),
			ServiceIPv6:      netip.MustParseAddr("fd11:2233:4455::1"),
			InteropZoneCIDRs: allowedCIDRs,
			SplitForwarders: []SplitForwarder{
				{Domain: "ts.net", Upstreams: []string{"100.100.100.100:53"}},
				{Domain: "netbird.cloud", Upstreams: []string{"100.88.0.1:53"}},
				{Domain: "corp.example", Upstreams: []string{"10.42.0.53:53"}},
			},
			Detector: StaticDetector{Tailscaled: false, NetBird: false},
			Forwarder: func(_ context.Context, _ string, req *mdns.Msg) (*mdns.Msg, error) {
				if upstreamMsg != nil {
					cp := upstreamMsg.Copy()
					cp.Id = req.Id
					return cp, nil
				}
				ans := new(mdns.Msg)
				ans.SetReply(req)
				return ans, nil
			},
		})
		r.SetPeers([]PeerRecord{
			{
				Hostname: "pg-primary",
				IPv4:     netip.MustParseAddr("10.240.0.10"),
				IPv6:     netip.MustParseAddr("fd11:2233:4455::10"),
			},
		})
		r.SetBridgedPeers([]BridgedRecord{
			{
				Provider: "ts",
				Hostname: "allowed-box",
				IPv4:     netip.MustParseAddr("100.100.10.5"),
				IPv6:     netip.MustParseAddr("fd7a:115c:a1e0::5"),
			},
			{
				Provider: "ts",
				Hostname: "blocked-box",
				IPv4:     netip.MustParseAddr("10.240.0.99"),
				IPv6:     netip.MustParseAddr("2606:4700:4700::1111"),
			},
		})

		ctx := context.Background()

		// 1. Raw wire query handling must never panic.
		_, _ = r.HandleWireQuery(ctx, queryWire)

		// 2. Direct Resolve on parsed query must enforce CIDR containment on bridged/legacy zones.
		req := new(mdns.Msg)
		if err := req.Unpack(queryWire); err == nil {
			resp := r.Resolve(ctx, req)
			if resp == nil {
				t.Fatal("Resolve returned nil response")
			}
			if len(req.Question) > 0 {
				qname := canonicalFQDN(req.Question[0].Name)
				isContainmentZone := hasDomainSuffix(qname, "ts.net.") ||
					hasDomainSuffix(qname, "netbird.cloud.") ||
					hasDomainSuffix(qname, "ts.ivmesh.internal.") ||
					hasDomainSuffix(qname, "nb.ivmesh.internal.")
				if isContainmentZone {
					assertRRSliceWithinCIDRs(t, "Answer", resp.Answer, allowedCIDRs)
					assertRRSliceWithinCIDRs(t, "Ns", resp.Ns, allowedCIDRs)
					assertRRSliceWithinCIDRs(t, "Extra", resp.Extra, allowedCIDRs)
				}
			}
		}

		// 3. Direct filterAnswersByCIDR must never panic or leak records outside allowedCIDRs.
		if upstreamMsg != nil {
			filtered := filterAnswersByCIDR(upstreamMsg.Copy(), allowedCIDRs)
			assertRRSliceWithinCIDRs(t, "filter.Answer", filtered.Answer, allowedCIDRs)
			assertRRSliceWithinCIDRs(t, "filter.Ns", filtered.Ns, allowedCIDRs)
			assertRRSliceWithinCIDRs(t, "filter.Extra", filtered.Extra, allowedCIDRs)
		}
	})
}
