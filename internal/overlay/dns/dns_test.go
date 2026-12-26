package dns

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestMagicDNSAndWireQueryHandling(t *testing.T) {
	r := NewResponder(Config{
		MeshSlug:    "ops",
		ServiceIPv4: netip.MustParseAddr("10.240.0.1"),
		ServiceIPv6: netip.MustParseAddr("fd11:2233:4455::1"),
		Detector:    StaticDetector{},
	})
	r.SetPeers([]PeerRecord{
		{
			Hostname: "pg-primary",
			IPv4:     netip.MustParseAddr("10.240.0.10"),
			IPv6:     netip.MustParseAddr("fd11:2233:4455::10"),
		},
	})

	if !r.IsServiceIP(netip.MustParseAddr("10.240.0.1")) {
		t.Fatalf("expected 10.240.0.1 to be recognized as service IP")
	}
	if !r.IsServiceIP(netip.MustParseAddr("fd11:2233:4455::1")) {
		t.Fatalf("expected fd11:2233:4455::1 to be recognized as service IP")
	}

	// A query over raw wire format.
	qA := new(mdns.Msg)
	qA.SetQuestion("pg-primary.ops.ivmesh.internal.", mdns.TypeA)
	rawReq, err := qA.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	rawResp, err := r.HandleWireQuery(context.Background(), rawReq)
	if err != nil {
		t.Fatalf("HandleWireQuery failed: %v", err)
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(rawResp); err != nil {
		t.Fatalf("unpack resp: %v", err)
	}
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected 1 A answer, got rcode=%d answers=%d", resp.Rcode, len(resp.Answer))
	}
	if aRec := resp.Answer[0].(*mdns.A); aRec.A.String() != "10.240.0.10" {
		t.Fatalf("got A=%s want 10.240.0.10", aRec.A.String())
	}

	// AAAA query.
	qAAAA := new(mdns.Msg)
	qAAAA.SetQuestion("pg-primary.ops.ivmesh.internal.", mdns.TypeAAAA)
	resp6 := r.Resolve(context.Background(), qAAAA)
	if len(resp6.Answer) != 1 || resp6.Answer[0].(*mdns.AAAA).AAAA.String() != "fd11:2233:4455::10" {
		t.Fatalf("unexpected AAAA response: %+v", resp6.Answer)
	}

	// Reverse PTR query.
	qPTR := new(mdns.Msg)
	qPTR.SetQuestion("10.0.240.10.in-addr.arpa.", mdns.TypePTR)
	respPTR := r.Resolve(context.Background(), qPTR)
	if len(respPTR.Answer) != 1 || respPTR.Answer[0].(*mdns.PTR).Ptr != "pg-primary.ops.ivmesh.internal." {
		t.Fatalf("unexpected PTR response: %+v", respPTR.Answer)
	}

	// Unknown name inside .ivmesh.internal returns NXDOMAIN.
	qUnknown := new(mdns.Msg)
	qUnknown.SetQuestion("missing.ops.ivmesh.internal.", mdns.TypeA)
	respNX := r.Resolve(context.Background(), qUnknown)
	if respNX.Rcode != mdns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got rcode=%d", respNX.Rcode)
	}

	// Unrelated lookalike domain without a dot boundary must NOT be answered with authoritative NXDOMAIN.
	qLookalike := new(mdns.Msg)
	qLookalike.SetQuestion("evilivmesh.internal.", mdns.TypeA)
	respLook := r.Resolve(context.Background(), qLookalike)
	if respLook.Rcode == mdns.RcodeNameError || respLook.Authoritative {
		t.Fatalf("expected non-authoritative non-NXDOMAIN for evilivmesh.internal., got rcode=%d auth=%v",
			respLook.Rcode, respLook.Authoritative)
	}
}

func TestBridgedDNSToCIDRContainmentAndLegacyAutoDisable(t *testing.T) {
	// 1. Bridged records outside Interop Zone CIDR must be dropped.
	r := NewResponder(Config{
		MeshSlug: "ops",
		InteropZoneCIDRs: []netip.Prefix{
			netip.MustParsePrefix("100.100.10.0/24"),
		},
		SplitForwarders: []SplitForwarder{
			{Domain: "ts.net", Upstreams: []string{"100.100.100.100:53"}},
			{Domain: "netbird.cloud", Upstreams: []string{"100.88.0.1:53"}},
			{Domain: "corp.example", Upstreams: []string{"10.42.0.53:53"}},
		},
		Detector: StaticDetector{Tailscaled: true, NetBird: true},
		Forwarder: func(_ context.Context, upstream string, req *mdns.Msg) (*mdns.Msg, error) {
			ans := new(mdns.Msg)
			ans.SetReply(req)
			ans.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
					A:   net.ParseIP("10.42.1.1"),
				},
			}
			return ans, nil
		},
	})

	dropped := r.SetBridgedPeers([]BridgedRecord{
		{Provider: "ts", Hostname: "allowed-box", IPv4: netip.MustParseAddr("100.100.10.5")},
		{Provider: "ts", Hostname: "hijack-box", IPv4: netip.MustParseAddr("10.240.0.50")}, // outside interop CIDR!
		{Provider: "nb", Hostname: "hijack-nb", IPv4: netip.MustParseAddr("169.254.169.254")},
	})
	if dropped != 2 {
		t.Fatalf("expected 2 out-of-CIDR bridged IPs dropped, got %d", dropped)
	}

	qAllowed := new(mdns.Msg)
	qAllowed.SetQuestion("allowed-box.ts.ivmesh.internal.", mdns.TypeA)
	resAllowed := r.Resolve(context.Background(), qAllowed)
	if len(resAllowed.Answer) != 1 || resAllowed.Answer[0].(*mdns.A).A.String() != "100.100.10.5" {
		t.Fatalf("expected bridged allowed-box A=100.100.10.5, got %+v", resAllowed.Answer)
	}

	qHijack := new(mdns.Msg)
	qHijack.SetQuestion("hijack-box.ts.ivmesh.internal.", mdns.TypeA)
	resHijack := r.Resolve(context.Background(), qHijack)
	if resHijack.Rcode != mdns.RcodeNameError || len(resHijack.Answer) != 0 {
		t.Fatalf("expected hijacked bridged host to return NXDOMAIN with 0 answers, got rcode=%d len=%d",
			resHijack.Rcode, len(resHijack.Answer))
	}

	// 2. Local tailscaled / netbird detected -> *.ts.net and *.netbird.cloud forwarding MUST auto-disable.
	qTS := new(mdns.Msg)
	qTS.SetQuestion("box.tail123.ts.net.", mdns.TypeA)
	if resp := r.Resolve(context.Background(), qTS); resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("expected *.ts.net refused when local tailscaled running, got rcode=%d", resp.Rcode)
	}

	qNB := new(mdns.Msg)
	qNB.SetQuestion("svc.netbird.cloud.", mdns.TypeA)
	if resp := r.Resolve(context.Background(), qNB); resp.Rcode != mdns.RcodeRefused {
		t.Fatalf("expected *.netbird.cloud refused when local netbird running, got rcode=%d", resp.Rcode)
	}

	// Custom Split-DNS forwarder still works.
	qCorp := new(mdns.Msg)
	qCorp.SetQuestion("git.corp.example.", mdns.TypeA)
	resCorp := r.Resolve(context.Background(), qCorp)
	if len(resCorp.Answer) != 1 || resCorp.Answer[0].(*mdns.A).A.String() != "10.42.1.1" {
		t.Fatalf("expected split-DNS answer 10.42.1.1, got %+v", resCorp.Answer)
	}

	// 3. When local tailscaled is NOT running, forwarded *.ts.net answers are STILL filtered by InteropZoneCIDR.
	rNoLocal := NewResponder(Config{
		MeshSlug:         "ops",
		InteropZoneCIDRs: []netip.Prefix{netip.MustParsePrefix("100.100.10.0/24")},
		SplitForwarders:  []SplitForwarder{{Domain: "ts.net", Upstreams: []string{"100.100.100.100:53"}}},
		Detector:         StaticDetector{Tailscaled: false, NetBird: false},
		Forwarder: func(_ context.Context, _ string, req *mdns.Msg) (*mdns.Msg, error) {
			ans := new(mdns.Msg)
			ans.SetReply(req)
			ans.Answer = []mdns.RR{
				&mdns.A{Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("100.100.10.9")},
				&mdns.A{Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("10.240.0.99")},
			}
			return ans, nil
		},
	})
	resFiltered := rNoLocal.Resolve(context.Background(), qTS)
	if len(resFiltered.Answer) != 1 || resFiltered.Answer[0].(*mdns.A).A.String() != "100.100.10.9" {
		t.Fatalf("expected forwarded *.ts.net answer filtered to interop CIDR only, got %+v", resFiltered.Answer)
	}
}

func TestExitNodeGlobalDNSOverrideAndRollbackJournal(t *testing.T) {
	var usedUpstream string
	r := NewResponder(Config{
		MeshSlug:          "ops",
		ExitNodeActive:    true,
		ExitNodeUpstreams: []string{"10.240.0.250:53"},
		SplitForwarders:   []SplitForwarder{{Domain: "corp.example", Upstreams: []string{"10.42.0.53:53"}}},
		Detector:          StaticDetector{},
		Forwarder: func(_ context.Context, upstream string, req *mdns.Msg) (*mdns.Msg, error) {
			usedUpstream = upstream
			ans := new(mdns.Msg)
			ans.SetReply(req)
			ans.Answer = []mdns.RR{
				&mdns.A{Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
			}
			return ans, nil
		},
	})

	q := new(mdns.Msg)
	q.SetQuestion("example.org.", mdns.TypeA)
	resp := r.Resolve(context.Background(), q)
	if usedUpstream != "10.240.0.250:53" || len(resp.Answer) != 1 {
		t.Fatalf("expected exit-node global DNS upstream, got %q answers=%d", usedUpstream, len(resp.Answer))
	}

	// Verify crash-recoverable rollback journal roundtrip.
	j := RollbackJournal{Path: filepath.Join(t.TempDir(), "dns-journal.json")}
	entry := JournalEntry{
		Platform:  "darwin",
		Target:    "SCDynamicStore",
		Backup:    "192.168.1.1",
		UpdatedAt: time.Now().UTC().Truncate(time.Second),
		GlobalDNS: true,
	}
	if err := j.Save(entry); err != nil {
		t.Fatalf("journal Save: %v", err)
	}
	loaded, err := j.Load()
	if err != nil || loaded == nil || loaded.Backup != "192.168.1.1" {
		t.Fatalf("journal Load: %+v err=%v", loaded, err)
	}
	if err := j.Clear(); err != nil {
		t.Fatalf("journal Clear: %v", err)
	}
}

func TestDNSContainmentNsExtraExitNodeLabelsAndReservedSlugs(t *testing.T) {
	// 1. Exit Node active MUST still enforce InteropZoneCIDR containment on *.ts.net / *.netbird.cloud
	// across Answer, Ns, and Extra sections.
	r := NewResponder(Config{
		MeshSlug:          "ops",
		ExitNodeActive:    true,
		ExitNodeUpstreams: []string{"10.240.0.250:53"},
		InteropZoneCIDRs: []netip.Prefix{
			netip.MustParsePrefix("::ffff:100.100.10.0/120"), // normalized to 100.100.10.0/24
		},
		Detector: StaticDetector{Tailscaled: false, NetBird: false},
		Forwarder: func(_ context.Context, _ string, req *mdns.Msg) (*mdns.Msg, error) {
			ans := new(mdns.Msg)
			ans.SetReply(req)
			ans.Answer = []mdns.RR{
				&mdns.A{Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("100.100.10.5")},
				&mdns.A{Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("169.254.169.254")},
			}
			ans.Ns = []mdns.RR{
				&mdns.A{Hdr: mdns.RR_Header{Name: "ns.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("127.0.0.1")},
			}
			ans.Extra = []mdns.RR{
				&mdns.A{Hdr: mdns.RR_Header{Name: "glue.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("10.240.0.99")},
				&mdns.A{Hdr: mdns.RR_Header{Name: "ok.ts.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: net.ParseIP("100.100.10.6")},
			}
			return ans, nil
		},
	})

	q := new(mdns.Msg)
	q.SetQuestion("db.tail123.ts.net.", mdns.TypeA)
	resp := r.Resolve(context.Background(), q)
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "100.100.10.5" {
		t.Fatalf("expected Answer filtered to 100.100.10.5, got %+v", resp.Answer)
	}
	if len(resp.Ns) != 0 {
		t.Fatalf("expected out-of-CIDR Ns record stripped, got %+v", resp.Ns)
	}
	if len(resp.Extra) != 1 || resp.Extra[0].(*mdns.A).A.String() != "100.100.10.6" {
		t.Fatalf("expected Extra filtered to 100.100.10.6, got %+v", resp.Extra)
	}

	// 2. Hostnames with dots or invalid label chars must be rejected in SetPeers and SetBridgedPeers.
	r.SetPeers([]PeerRecord{
		{Hostname: "evil.ts", IPv4: netip.MustParseAddr("10.240.0.77")},
		{Hostname: "-bad", IPv4: netip.MustParseAddr("10.240.0.78")},
		{Hostname: "good-node", IPv4: netip.MustParseAddr("10.240.0.79")},
	})
	qEvil := new(mdns.Msg)
	qEvil.SetQuestion("evil.ts.ops.ivmesh.internal.", mdns.TypeA)
	if res := r.Resolve(context.Background(), qEvil); len(res.Answer) != 0 {
		t.Fatalf("expected dotted peer hostname rejected, got %+v", res.Answer)
	}

	r.SetBridgedPeers([]BridgedRecord{
		{Provider: "ts", Hostname: "sub.host", IPv4: netip.MustParseAddr("100.100.10.7")},
	})
	qBadBridge := new(mdns.Msg)
	qBadBridge.SetQuestion("sub.host.ts.ivmesh.internal.", mdns.TypeA)
	if res := r.Resolve(context.Background(), qBadBridge); len(res.Answer) != 0 {
		t.Fatalf("expected dotted bridged hostname rejected, got %+v", res.Answer)
	}

	// 3. Reserved mesh slugs "ts" and "nb" cannot register local peers that shadow bridged namespaces.
	for _, reserved := range []string{"ts", "nb"} {
		if !IsReservedMeshSlug(reserved) {
			t.Fatalf("expected IsReservedMeshSlug(%q) == true", reserved)
		}
		rr := NewResponder(Config{MeshSlug: reserved, Detector: StaticDetector{}})
		rr.SetPeers([]PeerRecord{{Hostname: "db", IPv4: netip.MustParseAddr("10.240.0.10")}})
		qRes := new(mdns.Msg)
		qRes.SetQuestion("db." + reserved + ".ivmesh.internal.", mdns.TypeA)
		if res := rr.Resolve(context.Background(), qRes); len(res.Answer) != 0 {
			t.Fatalf("expected reserved slug %q peer rejected, got %+v", reserved, res.Answer)
		}
	}
}
