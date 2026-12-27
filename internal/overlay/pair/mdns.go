package pair

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	// MDNSServiceName is the LAN mDNS service type for `ivmesh pair --lan`.
	MDNSServiceName = "_ivmesh-pair._tcp.local."
	// MDNSMulticastAddr is standard IPv4 mDNS group 224.0.0.251:5353.
	MDNSMulticastAddr = "224.0.0.251:5353"

	maxMDNSPacketBytes = 4096
	maxMDNSTXTEntries  = 16
	maxMDNSTXTEntryLen = 255
)

// DiscoveryRecord represents a LAN peer discovered via `_ivmesh-pair._tcp.local.`.
type DiscoveryRecord struct {
	Instance string
	MeshID   string
	NodeID   string
	Host     string
	Addr     netip.Addr
	Port     uint16
}

// Endpoint returns host:port suitable for net.Dial.
func (d DiscoveryRecord) Endpoint() string {
	if d.Addr.IsValid() {
		return netip.AddrPortFrom(d.Addr, d.Port).String()
	}
	return net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
}

// BuildMDNSAnnouncement encodes an unsolicited mDNS DNS-SD response packet advertising
// a pairing listener under `_ivmesh-pair._tcp.local.`.
func BuildMDNSAnnouncement(rec DiscoveryRecord) ([]byte, error) {
	if rec.Instance == "" || rec.Port == 0 {
		return nil, fmt.Errorf("pair/mdns: instance and port are required")
	}
	svc := MDNSServiceName
	instFQDN := mdns.Fqdn(rec.Instance + "." + strings.TrimSuffix(svc, "."))
	hostFQDN := mdns.Fqdn(rec.Instance + ".local.")

	msg := new(mdns.Msg)
	msg.Response = true
	msg.Authoritative = true
	msg.Answer = []mdns.RR{
		&mdns.PTR{
			Hdr: mdns.RR_Header{Name: svc, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: 120},
			Ptr: instFQDN,
		},
		&mdns.SRV{
			Hdr:    mdns.RR_Header{Name: instFQDN, Rrtype: mdns.TypeSRV, Class: mdns.ClassINET, Ttl: 120},
			Port:   rec.Port,
			Target: hostFQDN,
		},
		&mdns.TXT{
			Hdr: mdns.RR_Header{Name: instFQDN, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 120},
			Txt: []string{"mesh=" + rec.MeshID, "node=" + rec.NodeID},
		},
	}
	if rec.Addr.IsValid() {
		addr := rec.Addr.Unmap()
		if addr.Is4() {
			msg.Extra = append(msg.Extra, &mdns.A{
				Hdr: mdns.RR_Header{Name: hostFQDN, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120},
				A:   net.IP(addr.AsSlice()),
			})
		} else {
			msg.Extra = append(msg.Extra, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: hostFQDN, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: 120},
				AAAA: net.IP(addr.AsSlice()),
			})
		}
	}
	return msg.Pack()
}

type mdnsTXTFields struct {
	meshID  string
	nodeID  string
	invalid bool
}

type mdnsAnnouncementIndex struct {
	suffixLower    string
	candidateOrder []string
	seenCand       map[string]struct{}
	srvs           map[string]*mdns.SRV
	txts           map[string]*mdnsTXTFields
	addrsByHost    map[string][]netip.Addr
}

func newMDNSAnnouncementIndex() *mdnsAnnouncementIndex {
	return &mdnsAnnouncementIndex{
		suffixLower: "." + strings.ToLower(MDNSServiceName),
		seenCand:    make(map[string]struct{}),
		srvs:        make(map[string]*mdns.SRV),
		txts:        make(map[string]*mdnsTXTFields),
		addrsByHost: make(map[string][]netip.Addr),
	}
}

func (idx *mdnsAnnouncementIndex) addCandidate(instFQDN string) {
	key := strings.ToLower(strings.TrimSpace(instFQDN))
	if key == "" || !strings.HasSuffix(key, idx.suffixLower) || len(key) <= len(idx.suffixLower) {
		return
	}
	if _, exists := idx.seenCand[key]; !exists {
		idx.seenCand[key] = struct{}{}
		idx.candidateOrder = append(idx.candidateOrder, key)
	}
}

func (idx *mdnsAnnouncementIndex) indexTXT(v *mdns.TXT) {
	key := strings.ToLower(v.Hdr.Name)
	if !strings.HasSuffix(key, idx.suffixLower) {
		return
	}
	tf := idx.txts[key]
	if tf == nil {
		tf = &mdnsTXTFields{}
		idx.txts[key] = tf
	}
	if len(v.Txt) > maxMDNSTXTEntries {
		tf.invalid = true
		return
	}
	for _, kv := range v.Txt {
		if len(kv) > maxMDNSTXTEntryLen {
			tf.invalid = true
			return
		}
		if k, val, ok := strings.Cut(kv, "="); ok {
			switch k {
			case "mesh":
				tf.meshID = val
			case "node":
				tf.nodeID = val
			}
		}
	}
}

func (idx *mdnsAnnouncementIndex) indexRR(rr mdns.RR) {
	switch v := rr.(type) {
	case *mdns.PTR:
		if strings.EqualFold(v.Hdr.Name, MDNSServiceName) {
			idx.addCandidate(v.Ptr)
		}
	case *mdns.SRV:
		key := strings.ToLower(v.Hdr.Name)
		if strings.HasSuffix(key, idx.suffixLower) {
			idx.addCandidate(v.Hdr.Name)
			if _, exists := idx.srvs[key]; !exists {
				idx.srvs[key] = v
			}
		}
	case *mdns.TXT:
		idx.indexTXT(v)
	case *mdns.A:
		if ip, ok := netip.AddrFromSlice(v.A); ok {
			hkey := strings.ToLower(v.Hdr.Name)
			idx.addrsByHost[hkey] = append(idx.addrsByHost[hkey], ip.WithZone("").Unmap())
		}
	case *mdns.AAAA:
		if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
			hkey := strings.ToLower(v.Hdr.Name)
			idx.addrsByHost[hkey] = append(idx.addrsByHost[hkey], ip.WithZone("").Unmap())
		}
	}
}

func selectAllowedMDNSAddr(addrs []netip.Addr) netip.Addr {
	var selected netip.Addr
	for _, ip := range addrs {
		if !isAllowedMDNSLANAddr(ip) {
			continue
		}
		if !selected.IsValid() || (ip.Is4() && !selected.Is4()) {
			selected = ip
		}
	}
	return selected
}

// ParseMDNSAnnouncement extracts a DiscoveryRecord from a raw mDNS DNS-SD packet.
// Records are strictly keyed by instance FQDN, TXT bounds are enforced, and only
// unicast LAN/link-local addresses (never loopback, multicast, unspecified, IMDS,
// or public external IPs) are accepted.
func ParseMDNSAnnouncement(raw []byte) (DiscoveryRecord, bool) {
	if len(raw) == 0 || len(raw) > maxMDNSPacketBytes {
		return DiscoveryRecord{}, false
	}
	msg := new(mdns.Msg)
	if err := msg.Unpack(raw); err != nil {
		return DiscoveryRecord{}, false
	}

	idx := newMDNSAnnouncementIndex()
	for _, rr := range msg.Answer {
		idx.indexRR(rr)
	}
	for _, rr := range msg.Extra {
		idx.indexRR(rr)
	}

	for _, instKey := range idx.candidateOrder {
		srv, ok := idx.srvs[instKey]
		if !ok || srv.Port == 0 || srv.Target == "" {
			continue
		}
		tf := idx.txts[instKey]
		if tf != nil && tf.invalid {
			continue
		}
		selected := selectAllowedMDNSAddr(idx.addrsByHost[strings.ToLower(srv.Target)])
		if !selected.IsValid() {
			continue
		}
		rec := DiscoveryRecord{
			Instance: strings.TrimSuffix(instKey, idx.suffixLower),
			Host:     strings.TrimSuffix(srv.Target, "."),
			Addr:     selected,
			Port:     srv.Port,
		}
		if tf != nil {
			rec.MeshID = tf.meshID
			rec.NodeID = tf.nodeID
		}
		return rec, true
	}
	return DiscoveryRecord{}, false
}

var cloudIMDSAddr = netip.MustParseAddr("169.254.169.254")

// isAllowedMDNSLANAddr permits only unicast LAN-scoped addresses (RFC 1918, RFC 4193 ULA,
// or link-local unicast excluding cloud IMDS), rejecting loopback, multicast, unspecified,
// and public routable addresses.
func isAllowedMDNSLANAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	if addr == cloudIMDSAddr {
		return false
	}
	return addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// AdvertiseMDNS broadcasts mDNS pairing announcements over conn to dst until ctx is cancelled.
func AdvertiseMDNS(ctx context.Context, conn net.PacketConn, dst net.Addr, rec DiscoveryRecord, interval time.Duration) error {
	if interval <= 0 {
		interval = time.Second
	}
	pkt, err := BuildMDNSAnnouncement(rec)
	if err != nil {
		return err
	}
	if _, err := conn.WriteTo(pkt, dst); err != nil {
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_, _ = conn.WriteTo(pkt, dst)
		}
	}
}

// BrowseMDNS listens on conn for `_ivmesh-pair._tcp.local.` announcements matching meshID
// (or any mesh if meshID == "") and returns the first discovered peer before ctx expires.
func BrowseMDNS(ctx context.Context, conn net.PacketConn, meshID string) (DiscoveryRecord, error) {
	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return DiscoveryRecord{}, ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errorsAsTimeout(err, &ne) {
				continue
			}
			return DiscoveryRecord{}, err
		}
		rec, ok := ParseMDNSAnnouncement(buf[:n])
		if !ok {
			continue
		}
		if meshID != "" && rec.MeshID != meshID {
			continue
		}
		return rec, nil
	}
}

func errorsAsTimeout(err error, ne *net.Error) bool {
	if e, ok := err.(net.Error); ok {
		*ne = e
		return e.Timeout()
	}
	return false
}
