package pair

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

func FuzzParseMDNSAnnouncement(f *testing.F) {
	// Valid LAN / link-local announcements.
	validRecords := []DiscoveryRecord{
		{
			Instance: "node-alpha",
			MeshID:   "ops",
			NodeID:   "01020304",
			Addr:     netip.MustParseAddr("192.168.1.50"),
			Port:     41234,
		},
		{
			Instance: "node-v6-ula",
			MeshID:   "prod",
			NodeID:   "aabbccdd",
			Addr:     netip.MustParseAddr("fd12:3456:789a::1"),
			Port:     41235,
		},
		{
			Instance: "node-ll4",
			MeshID:   "lab",
			NodeID:   "11223344",
			Addr:     netip.MustParseAddr("169.254.10.20"),
			Port:     41236,
		},
		{
			Instance: "node-ll6",
			MeshID:   "lab",
			NodeID:   "55667788",
			Addr:     netip.MustParseAddr("fe80::1"),
			Port:     41237,
		},
	}
	for _, rec := range validRecords {
		if raw, err := BuildMDNSAnnouncement(rec); err == nil {
			f.Add(raw)
		}
	}

	// Disallowed IP seeds (loopback, multicast, unspecified, IMDS, public).
	for _, badIP := range []string{
		"127.0.0.1",
		"::1",
		"224.0.0.251",
		"ff02::fb",
		"0.0.0.0",
		"::",
		"169.254.169.254",
		"8.8.8.8",
		"2606:4700:4700::1111",
	} {
		if raw, err := BuildMDNSAnnouncement(DiscoveryRecord{
			Instance: "bad-ip",
			MeshID:   "ops",
			NodeID:   "deadbeef",
			Addr:     netip.MustParseAddr(badIP),
			Port:     41234,
		}); err == nil {
			f.Add(raw)
		}
	}

	// Malformed PTR / SRV / TXT record seeds (excess TXT entries, zero port, missing target).
	manyTXT := make([]string, maxMDNSTXTEntries+2)
	for i := range manyTXT {
		manyTXT[i] = "k=v"
	}
	badTXT := new(mdns.Msg)
	badTXT.Response = true
	badTXT.Answer = []mdns.RR{
		&mdns.PTR{Hdr: mdns.RR_Header{Name: MDNSServiceName, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: 120}, Ptr: "bad." + MDNSServiceName},
		&mdns.SRV{Hdr: mdns.RR_Header{Name: "bad." + MDNSServiceName, Rrtype: mdns.TypeSRV, Class: mdns.ClassINET, Ttl: 120}, Port: 40002, Target: "bad.local."},
		&mdns.TXT{Hdr: mdns.RR_Header{Name: "bad." + MDNSServiceName, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 120}, Txt: manyTXT},
	}
	badTXT.Extra = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "bad.local.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120}, A: net.ParseIP("192.168.1.21")},
	}
	if raw, err := badTXT.Pack(); err == nil {
		f.Add(raw)
	}

	zeroPort := new(mdns.Msg)
	zeroPort.Response = true
	zeroPort.Answer = []mdns.RR{
		&mdns.PTR{Hdr: mdns.RR_Header{Name: MDNSServiceName, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: 120}, Ptr: "zp." + MDNSServiceName},
		&mdns.SRV{Hdr: mdns.RR_Header{Name: "zp." + MDNSServiceName, Rrtype: mdns.TypeSRV, Class: mdns.ClassINET, Ttl: 120}, Port: 0, Target: "zp.local."},
		&mdns.TXT{Hdr: mdns.RR_Header{Name: "zp." + MDNSServiceName, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 120}, Txt: []string{"mesh=" + strings.Repeat("a", 240)}},
	}
	if raw, err := zeroPort.Pack(); err == nil {
		f.Add(raw)
	}

	// Empty, truncated, and oversized packets.
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00, 0x84, 0x00})
	f.Add(bytes.Repeat([]byte{0x41}, maxMDNSPacketBytes+1))

	f.Fuzz(func(t *testing.T, raw []byte) {
		rec, ok := ParseMDNSAnnouncement(raw)
		if !ok {
			return
		}

		if len(raw) > maxMDNSPacketBytes {
			t.Fatalf("ParseMDNSAnnouncement accepted oversized packet of %d bytes", len(raw))
		}
		if rec.Port == 0 {
			t.Fatalf("ParseMDNSAnnouncement accepted zero port: %+v", rec)
		}
		if rec.Instance == "" {
			t.Fatalf("ParseMDNSAnnouncement accepted empty instance: %+v", rec)
		}
		if !rec.Addr.IsValid() {
			t.Fatalf("ParseMDNSAnnouncement returned invalid Addr: %+v", rec)
		}
		u := rec.Addr.WithZone("").Unmap()
		if u.IsLoopback() || u.IsMulticast() || u.IsUnspecified() || u == cloudIMDSAddr {
			t.Fatalf("ParseMDNSAnnouncement accepted forbidden address %v", u)
		}
		if !u.IsPrivate() && !u.IsLinkLocalUnicast() {
			t.Fatalf("ParseMDNSAnnouncement accepted non-LAN/public address %v", u)
		}
		if len(rec.MeshID) > maxMDNSTXTEntryLen || len(rec.NodeID) > maxMDNSTXTEntryLen {
			t.Fatalf("ParseMDNSAnnouncement exceeded TXT entry cap: meshLen=%d nodeLen=%d", len(rec.MeshID), len(rec.NodeID))
		}
		if rec.Endpoint() == "" {
			t.Fatalf("ParseMDNSAnnouncement returned record with empty Endpoint")
		}
	})
}
