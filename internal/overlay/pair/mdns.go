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

// ParseMDNSAnnouncement extracts a DiscoveryRecord from a raw mDNS DNS-SD packet.
func ParseMDNSAnnouncement(raw []byte) (DiscoveryRecord, bool) {
	msg := new(mdns.Msg)
	if err := msg.Unpack(raw); err != nil {
		return DiscoveryRecord{}, false
	}
	var rec DiscoveryRecord
	var targetHost string
	allRRs := append(append([]mdns.RR(nil), msg.Answer...), msg.Extra...)

	for _, rr := range allRRs {
		switch v := rr.(type) {
		case *mdns.PTR:
			if strings.EqualFold(v.Hdr.Name, MDNSServiceName) {
				rec.Instance = strings.TrimSuffix(v.Ptr, "."+MDNSServiceName)
			}
		case *mdns.SRV:
			if strings.HasSuffix(strings.ToLower(v.Hdr.Name), strings.ToLower("."+MDNSServiceName)) {
				rec.Port = v.Port
				targetHost = strings.ToLower(v.Target)
				rec.Host = strings.TrimSuffix(v.Target, ".")
				if rec.Instance == "" {
					rec.Instance = strings.TrimSuffix(v.Hdr.Name, "."+MDNSServiceName)
				}
			}
		case *mdns.TXT:
			for _, kv := range v.Txt {
				if k, val, ok := strings.Cut(kv, "="); ok {
					switch k {
					case "mesh":
						rec.MeshID = val
					case "node":
						rec.NodeID = val
					}
				}
			}
		}
	}
	if rec.Port == 0 {
		return DiscoveryRecord{}, false
	}
	for _, rr := range allRRs {
		switch v := rr.(type) {
		case *mdns.A:
			if targetHost == "" || strings.EqualFold(v.Hdr.Name, targetHost) {
				if ip, ok := netip.AddrFromSlice(v.A); ok {
					rec.Addr = ip.Unmap()
				}
			}
		case *mdns.AAAA:
			if !rec.Addr.IsValid() && (targetHost == "" || strings.EqualFold(v.Hdr.Name, targetHost)) {
				if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
					rec.Addr = ip
				}
			}
		}
	}
	return rec, true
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
