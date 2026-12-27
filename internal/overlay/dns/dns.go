package dns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	DefaultDomainSuffix = "ivmesh.internal"
	DefaultTTLSeconds   = 60
)

var ErrBridgedIPOutsideInteropCIDR = errors.New("dns: bridged record IP outside approved interop zone CIDR")

// PeerRecord maps a mesh node hostname to its overlay IPv4/IPv6 addresses.
type PeerRecord struct {
	Hostname string // short hostname without domain suffix (e.g. "api-1")
	IPv4     netip.Addr
	IPv6     netip.Addr
}

// BridgedRecord maps a legacy Tailscale or NetBird peer into <peer>.ts.ivmesh.internal
// or <peer>.nb.ivmesh.internal, subject to strict DNS-to-CIDR containment.
type BridgedRecord struct {
	Provider string // "ts" or "nb"
	Hostname string
	IPv4     netip.Addr
	IPv6     netip.Addr
}

// SplitForwarder maps a domain suffix to one or more upstream DNS servers.
type SplitForwarder struct {
	Domain    string
	Upstreams []string // host:port
}

// ForwardFunc forwards a DNS query message to an upstream address.
type ForwardFunc func(ctx context.Context, upstream string, req *mdns.Msg) (*mdns.Msg, error)

// LocalDaemonDetector detects whether local tailscaled or netbird daemons are active
// on this host so *.ts.net / *.netbird.cloud forwarding is auto-disabled to avoid loops.
type LocalDaemonDetector interface {
	TailscaledRunning() bool
	NetBirdRunning() bool
}

// StaticDetector is a deterministic LocalDaemonDetector useful in config and tests.
type StaticDetector struct {
	Tailscaled bool
	NetBird    bool
}

func (s StaticDetector) TailscaledRunning() bool { return s.Tailscaled }
func (s StaticDetector) NetBirdRunning() bool    { return s.NetBird }

// OSDetector probes standard local Unix sockets/paths for tailscaled and netbird.
type OSDetector struct{}

func (OSDetector) TailscaledRunning() bool {
	for _, p := range []string{"/var/run/tailscale/tailscaled.sock", "/run/tailscale/tailscaled.sock"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (OSDetector) NetBirdRunning() bool {
	for _, p := range []string{"/var/run/netbird.sock", "/run/netbird/netbird.sock"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// Config configures the in-process miekg/dns responder for one mounted mesh.
type Config struct {
	MeshSlug          string
	DomainSuffix      string // defaults to "ivmesh.internal"
	ServiceIPv4       netip.Addr
	ServiceIPv6       netip.Addr
	SplitForwarders   []SplitForwarder
	ExitNodeActive    bool
	ExitNodeUpstreams []string // global DNS override when Exit Node is active or OverrideLocalDNS is set
	OverrideLocalDNS  bool
	IPv4Only          bool // suppresses ServiceIPv6 and AAAA responses (e.g. StrictCamouflage)
	InteropZoneCIDRs  []netip.Prefix
	Detector          LocalDaemonDetector
	Forwarder         ForwardFunc
	TTL               uint32
}

// Responder is the in-process miekg/dns MagicDNS, Split-DNS, Exit Node global DNS,
// and bridged Interop DNS resolver.
type Responder struct {
	mu sync.RWMutex

	meshSlug          string
	meshSlugReserved  bool
	domainSuffix      string // canonical trailing-dot lowercase e.g. "ivmesh.internal."
	meshFQDNSuffix    string // e.g. "ops.ivmesh.internal."
	serviceIPv4       netip.Addr
	serviceIPv6       netip.Addr
	ipv4Only          bool
	ttl               uint32
	peers             map[string]PeerRecord    // fqdn -> record
	reverse           map[netip.Addr]string    // ip -> fqdn
	bridged           map[string]BridgedRecord // fqdn -> record
	interopCIDRs      []netip.Prefix
	splitForwarders   []SplitForwarder
	exitNodeActive    bool
	overrideLocalDNS  bool
	exitNodeUpstreams []string
	detector          LocalDaemonDetector
	forward           ForwardFunc
}

// IsReservedMeshSlug reports whether slug is reserved for bridged legacy providers ("ts", "nb").
func IsReservedMeshSlug(slug string) bool {
	switch strings.ToLower(strings.TrimSpace(slug)) {
	case "ts", "nb":
		return true
	default:
		return false
	}
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

// NewResponder creates a configured in-process miekg/dns Responder.
func NewResponder(cfg Config) *Responder {
	suffix := strings.TrimSpace(cfg.DomainSuffix)
	if suffix == "" {
		suffix = DefaultDomainSuffix
	}
	suffix = canonicalFQDN(suffix)
	slug := strings.ToLower(strings.TrimSpace(cfg.MeshSlug))
	reservedSlug := IsReservedMeshSlug(slug) || (slug != "" && !isValidDNSLabel(slug))
	meshSuffix := suffix
	if slug != "" && !reservedSlug {
		meshSuffix = canonicalFQDN(slug + "." + strings.TrimSuffix(suffix, "."))
	}
	ttl := cfg.TTL
	if ttl == 0 {
		ttl = DefaultTTLSeconds
	}
	det := cfg.Detector
	if det == nil {
		det = OSDetector{}
	}
	fwd := cfg.Forwarder
	if fwd == nil {
		fwd = defaultForwardDNS
	}

	svcV6 := cfg.ServiceIPv6.WithZone("")
	if cfg.IPv4Only {
		svcV6 = netip.Addr{}
	}
	r := &Responder{
		meshSlug:          slug,
		meshSlugReserved:  reservedSlug,
		domainSuffix:      suffix,
		meshFQDNSuffix:    meshSuffix,
		serviceIPv4:       cfg.ServiceIPv4.WithZone("").Unmap(),
		serviceIPv6:       svcV6,
		ipv4Only:          cfg.IPv4Only,
		ttl:               ttl,
		peers:             make(map[string]PeerRecord),
		reverse:           make(map[netip.Addr]string),
		bridged:           make(map[string]BridgedRecord),
		exitNodeActive:    cfg.ExitNodeActive,
		overrideLocalDNS:  cfg.OverrideLocalDNS,
		exitNodeUpstreams: append([]string(nil), cfg.ExitNodeUpstreams...),
		detector:          det,
		forward:           fwd,
	}
	for _, p := range cfg.InteropZoneCIDRs {
		if np, ok := routing.NormalizePrefix(p); ok {
			r.interopCIDRs = append(r.interopCIDRs, np)
		}
	}
	for _, sf := range cfg.SplitForwarders {
		if strings.TrimSpace(sf.Domain) == "" || len(sf.Upstreams) == 0 {
			continue
		}
		r.splitForwarders = append(r.splitForwarders, SplitForwarder{
			Domain:    canonicalFQDN(sf.Domain),
			Upstreams: append([]string(nil), sf.Upstreams...),
		})
	}
	return r
}

// IsServiceIP reports whether dst matches this responder's intercepted IPv4 or IPv6 service IP.
// serviceIPv4 and serviceIPv6 are immutable after NewResponder, so no lock is required.
func (r *Responder) IsServiceIP(dst netip.Addr) bool {
	if !dst.IsValid() {
		return false
	}
	dst = dst.WithZone("").Unmap()
	return (r.serviceIPv4.IsValid() && dst == r.serviceIPv4) ||
		(r.serviceIPv6.IsValid() && dst == r.serviceIPv6)
}

// ServiceIPv4 returns the responder's immutable IPv4 service address.
func (r *Responder) ServiceIPv4() netip.Addr { return r.serviceIPv4 }

// ServiceIPv6 returns the responder's immutable IPv6 service address (zero when IPv4Only).
func (r *Responder) ServiceIPv6() netip.Addr { return r.serviceIPv6 }

// LookupPeerIP resolves a MagicDNS FQDN or short peer hostname to a peer overlay IP.
func (r *Responder) LookupPeerIP(host string) (netip.Addr, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(host))
	if trimmed == "" {
		return netip.Addr{}, false
	}
	candidates := []string{canonicalFQDN(trimmed)}
	if !strings.Contains(trimmed, ".") && isValidDNSLabel(trimmed) {
		candidates = append(candidates, canonicalFQDN(trimmed+"."+strings.TrimSuffix(r.meshFQDNSuffix, ".")))
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, fqdn := range candidates {
		if rec, ok := r.peers[fqdn]; ok {
			if rec.IPv4.IsValid() {
				return rec.IPv4, true
			}
			if !r.ipv4Only && rec.IPv6.IsValid() {
				return rec.IPv6, true
			}
		}
	}
	return netip.Addr{}, false
}

// SetPeers replaces the MagicDNS peer map (<node>.<mesh>.ivmesh.internal).
func (r *Responder) SetPeers(records []PeerRecord) {
	if r.meshSlugReserved {
		r.mu.Lock()
		r.peers = make(map[string]PeerRecord)
		r.reverse = make(map[netip.Addr]string)
		r.mu.Unlock()
		return
	}
	peers := make(map[string]PeerRecord, len(records))
	rev := make(map[netip.Addr]string, len(records)*2)
	for _, rec := range records {
		host := strings.ToLower(strings.TrimSpace(rec.Hostname))
		if !isValidDNSLabel(host) {
			continue
		}
		fqdn := canonicalFQDN(host + "." + strings.TrimSuffix(r.meshFQDNSuffix, "."))
		if rec.IPv4.IsValid() {
			rec.IPv4 = rec.IPv4.WithZone("").Unmap()
			rev[rec.IPv4] = fqdn
		}
		if rec.IPv6.IsValid() {
			rec.IPv6 = rec.IPv6.WithZone("")
			rev[rec.IPv6] = fqdn
		}
		peers[fqdn] = rec
	}
	r.mu.Lock()
	r.peers = peers
	r.reverse = rev
	r.mu.Unlock()
}

// SetBridgedPeers installs bridged Tailscale (<peer>.ts.<suffix>) and NetBird
// (<peer>.nb.<suffix>) records, silently filtering out any IP outside InteropZoneCIDRs.
// Returns the number of dropped out-of-CIDR addresses for telemetry.
func (r *Responder) SetBridgedPeers(records []BridgedRecord) (dropped int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	next := make(map[string]BridgedRecord, len(records))
	for _, rec := range records {
		prov := strings.ToLower(strings.TrimSpace(rec.Provider))
		if prov != "ts" && prov != "nb" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(rec.Hostname))
		if !isValidDNSLabel(host) {
			continue
		}
		var kept BridgedRecord
		kept.Provider = prov
		kept.Hostname = host

		if rec.IPv4.IsValid() {
			v4 := rec.IPv4.WithZone("").Unmap()
			if r.inInteropCIDRLocked(v4) {
				kept.IPv4 = v4
			} else {
				dropped++
			}
		}
		if rec.IPv6.IsValid() {
			v6 := rec.IPv6.WithZone("").Unmap()
			if r.inInteropCIDRLocked(v6) {
				kept.IPv6 = v6
			} else {
				dropped++
			}
		}
		if kept.IPv4.IsValid() || kept.IPv6.IsValid() {
			fqdn := canonicalFQDN(host + "." + prov + "." + strings.TrimSuffix(r.domainSuffix, "."))
			next[fqdn] = kept
		}
	}
	r.bridged = next
	return dropped
}

// SetExitNodeOverride updates Exit Node global DNS override state dynamically.
func (r *Responder) SetExitNodeOverride(active bool, upstreams []string) {
	r.mu.Lock()
	r.exitNodeActive = active
	if upstreams != nil {
		r.exitNodeUpstreams = append([]string(nil), upstreams...)
	}
	r.mu.Unlock()
}

// HandleWireQuery processes a raw DNS wire message (intercepted in-process before kernel TUN
// injection) and returns the raw DNS wire response.
func (r *Responder) HandleWireQuery(ctx context.Context, raw []byte) ([]byte, error) {
	return r.HandleWireQueryMaxSize(ctx, raw, 0)
}

// HandleWireQueryMaxSize processes a raw DNS wire query and truncates the
// response strictly to min(maxPayload, clientEDNS0Or512) before packing.
func (r *Responder) HandleWireQueryMaxSize(ctx context.Context, raw []byte, maxPayload int) ([]byte, error) {
	req := new(mdns.Msg)
	if err := req.Unpack(raw); err != nil {
		return nil, fmt.Errorf("dns: unpack query: %w", err)
	}
	resp := r.Resolve(ctx, req)

	clientCap := 512
	if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > clientCap {
		clientCap = int(opt.UDPSize())
	}
	effectiveCap := clientCap
	if maxPayload > 0 && maxPayload < effectiveCap {
		effectiveCap = maxPayload
	}
	if effectiveCap > 0 {
		resp.Truncate(effectiveCap)
		if resp.Len() > effectiveCap {
			resp.Answer = nil
			resp.Ns = nil
			resp.Extra = nil
			resp.Truncated = true
		}
	}
	return resp.Pack()
}

// ServeDNS implements github.com/miekg/dns.Handler so Responder can also run on a
// loopback or gvisor UDP/TCP listener.
func (r *Responder) ServeDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp := r.Resolve(ctx, req)
	_ = w.WriteMsg(resp)
}

type resolveSnapshot struct {
	meshSuffix    string
	domainSuffix  string
	peerRec       PeerRecord
	isPeer        bool
	bridgedRec    BridgedRecord
	isBridged     bool
	exitActive    bool
	exitUpstreams []string
	splitList     []SplitForwarder
	interopCIDRs  []netip.Prefix
}

func (r *Responder) snapshotForQuery(qname string) resolveSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	peerRec, isPeer := r.peers[qname]
	bridgedRec, isBridged := r.bridged[qname]
	return resolveSnapshot{
		meshSuffix:    r.meshFQDNSuffix,
		domainSuffix:  r.domainSuffix,
		peerRec:       peerRec,
		isPeer:        isPeer,
		bridgedRec:    bridgedRec,
		isBridged:     isBridged,
		exitActive:    r.exitNodeActive || r.overrideLocalDNS,
		exitUpstreams: append([]string(nil), r.exitNodeUpstreams...),
		splitList:     append([]SplitForwarder(nil), r.splitForwarders...),
		interopCIDRs:  append([]netip.Prefix(nil), r.interopCIDRs...),
	}
}

func (r *Responder) resolvePTR(q mdns.Question, qname string) (*mdns.PTR, bool) {
	ip, ok := parseReversePTR(qname)
	if !ok {
		return nil, false
	}
	r.mu.RLock()
	target, found := r.reverse[ip]
	r.mu.RUnlock()
	if !found {
		return nil, false
	}
	return &mdns.PTR{
		Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypePTR, Class: mdns.ClassINET, Ttl: r.ttl},
		Ptr: target,
	}, true
}

func filterBridgedAddrs(rec BridgedRecord, interopCIDRs []netip.Prefix) (v4, v6 netip.Addr) {
	if rec.IPv4.IsValid() && containsAny(interopCIDRs, rec.IPv4) {
		v4 = rec.IPv4
	}
	if rec.IPv6.IsValid() && containsAny(interopCIDRs, rec.IPv6) {
		v6 = rec.IPv6
	}
	return v4, v6
}

func findBestSplitForwarder(qname string, splitList []SplitForwarder) *SplitForwarder {
	var best *SplitForwarder
	for i := range splitList {
		sf := &splitList[i]
		if hasDomainSuffix(qname, sf.Domain) && (best == nil || len(sf.Domain) > len(best.Domain)) {
			best = sf
		}
	}
	return best
}

func (r *Responder) forwardExternal(ctx context.Context, req, resp *mdns.Msg, qname string, snap resolveSnapshot) *mdns.Msg {
	if r.ipv4Only && len(req.Question) > 0 && req.Question[0].Qtype == mdns.TypeAAAA {
		resp.Authoritative = false
		resp.Rcode = mdns.RcodeSuccess
		return resp
	}
	if r.isAutoDisabledLegacyDomain(qname) {
		resp.Authoritative = false
		resp.Rcode = mdns.RcodeRefused
		return resp
	}
	enforceContainment := hasDomainSuffix(qname, "ts.net.") || hasDomainSuffix(qname, "netbird.cloud.")

	var upstreams []string
	if snap.exitActive && len(snap.exitUpstreams) > 0 {
		upstreams = snap.exitUpstreams
	} else if bestSplit := findBestSplitForwarder(qname, snap.splitList); bestSplit != nil {
		upstreams = bestSplit.Upstreams
	} else {
		resp.Authoritative = false
		resp.Rcode = mdns.RcodeRefused
		return resp
	}

	forwarded, err := r.forwardToList(ctx, upstreams, req, enforceContainment, snap.interopCIDRs)
	if err == nil && forwarded != nil {
		forwarded.Id = req.Id
		return forwarded
	}
	resp.Authoritative = false
	resp.Rcode = mdns.RcodeServerFailure
	return resp
}

// Resolve handles a miekg/dns query according to MagicDNS, bridged Interop DNS containment,
// Split-DNS (with local tailscaled/netbird auto-disable), and Exit Node global DNS override.
func (r *Responder) Resolve(ctx context.Context, req *mdns.Msg) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		resp.Rcode = mdns.RcodeFormatError
		return resp
	}

	q := req.Question[0]
	qname := canonicalFQDN(q.Name)

	// PTR reverse lookup for local mesh IPs.
	if q.Qtype == mdns.TypePTR {
		if ptr, ok := r.resolvePTR(q, qname); ok {
			resp.Answer = append(resp.Answer, ptr)
			return resp
		}
	}

	snap := r.snapshotForQuery(qname)

	// Local mesh MagicDNS (*.<mesh>.ivmesh.internal).
	if snap.isPeer {
		r.appendAddrAnswers(resp, q, snap.peerRec.IPv4, snap.peerRec.IPv6)
		return resp
	}

	// Bridged Interop peers (<peer>.ts.ivmesh.internal, <peer>.nb.ivmesh.internal)
	// with strict DNS-to-CIDR containment re-checked at answer time.
	if snap.isBridged {
		v4, v6 := filterBridgedAddrs(snap.bridgedRec, snap.interopCIDRs)
		r.appendAddrAnswers(resp, q, v4, v6)
		return resp
	}

	// Authoritative NXDOMAIN for unknown names under our mesh/domain suffix.
	if hasDomainSuffix(qname, snap.meshSuffix) || hasDomainSuffix(qname, snap.domainSuffix) {
		resp.Rcode = mdns.RcodeNameError
		return resp
	}

	return r.forwardExternal(ctx, req, resp, qname, snap)
}

func (r *Responder) isAutoDisabledLegacyDomain(qname string) bool {
	if r.detector == nil {
		return false
	}
	if hasDomainSuffix(qname, "ts.net.") && r.detector.TailscaledRunning() {
		return true
	}
	if hasDomainSuffix(qname, "netbird.cloud.") && r.detector.NetBirdRunning() {
		return true
	}
	return false
}

func (r *Responder) forwardToList(ctx context.Context, upstreams []string, req *mdns.Msg, enforceInteropCIDR bool, interopCIDRs []netip.Prefix) (*mdns.Msg, error) {
	var lastErr error
	for _, up := range upstreams {
		ans, err := r.forward(ctx, up, req.Copy())
		if err != nil {
			lastErr = err
			continue
		}
		if enforceInteropCIDR {
			ans = filterAnswersByCIDR(ans, interopCIDRs)
		}
		if r.ipv4Only {
			ans = stripAAAARecords(ans)
		}
		return ans, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dns: no upstreams configured")
	}
	return nil, lastErr
}

// filterAnswersByCIDR enforces strict DNS-to-CIDR containment by dropping any A or AAAA
// record outside approved Interop Zone CIDRs across Answer, Ns, and Extra sections.
func filterAnswersByCIDR(msg *mdns.Msg, cidrs []netip.Prefix) *mdns.Msg {
	if msg == nil {
		return nil
	}
	msg.Answer = filterRRSliceByCIDR(msg.Answer, cidrs)
	msg.Ns = filterRRSliceByCIDR(msg.Ns, cidrs)
	msg.Extra = filterRRSliceByCIDR(msg.Extra, cidrs)
	return msg
}

func filterRRSliceByCIDR(rrs []mdns.RR, cidrs []netip.Prefix) []mdns.RR {
	if len(rrs) == 0 {
		return rrs
	}
	kept := make([]mdns.RR, 0, len(rrs))
	for _, rr := range rrs {
		switch v := rr.(type) {
		case *mdns.A:
			if addr, ok := netip.AddrFromSlice(v.A); ok && containsAny(cidrs, addr.WithZone("").Unmap()) {
				kept = append(kept, rr)
			}
		case *mdns.AAAA:
			if addr, ok := netip.AddrFromSlice(v.AAAA); ok && containsAny(cidrs, addr.WithZone("").Unmap()) {
				kept = append(kept, rr)
			}
		default:
			kept = append(kept, rr)
		}
	}
	return kept
}

func stripAAAARecords(msg *mdns.Msg) *mdns.Msg {
	if msg == nil {
		return nil
	}
	msg.Answer = stripAAAASlice(msg.Answer)
	msg.Ns = stripAAAASlice(msg.Ns)
	msg.Extra = stripAAAASlice(msg.Extra)
	return msg
}

func stripAAAASlice(rrs []mdns.RR) []mdns.RR {
	if len(rrs) == 0 {
		return rrs
	}
	kept := make([]mdns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if _, isAAAA := rr.(*mdns.AAAA); !isAAAA {
			kept = append(kept, rr)
		}
	}
	return kept
}

func (r *Responder) appendAddrAnswers(resp *mdns.Msg, q mdns.Question, v4, v6 netip.Addr) {
	if r.ipv4Only {
		v6 = netip.Addr{}
	}
	switch q.Qtype {
	case mdns.TypeA:
		if v4.IsValid() {
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: r.ttl},
				A:   net.IP(v4.AsSlice()),
			})
		}
	case mdns.TypeAAAA:
		if v6.IsValid() {
			resp.Answer = append(resp.Answer, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: r.ttl},
				AAAA: net.IP(v6.AsSlice()),
			})
		}
	case mdns.TypeANY:
		if v4.IsValid() {
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: r.ttl},
				A:   net.IP(v4.AsSlice()),
			})
		}
		if v6.IsValid() {
			resp.Answer = append(resp.Answer, &mdns.AAAA{
				Hdr:  mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET, Ttl: r.ttl},
				AAAA: net.IP(v6.AsSlice()),
			})
		}
	}
}

func (r *Responder) inInteropCIDRLocked(ip netip.Addr) bool {
	return containsAny(r.interopCIDRs, ip)
}

func containsAny(cidrs []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	for _, p := range cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func canonicalFQDN(s string) string {
	return strings.ToLower(mdns.Fqdn(strings.TrimSpace(s)))
}

func hasDomainSuffix(fqdn, suffix string) bool {
	if fqdn == suffix {
		return true
	}
	return strings.HasSuffix(fqdn, "."+suffix)
}

func parseReversePTR(qname string) (netip.Addr, bool) {
	if trimmed, ok := strings.CutSuffix(qname, ".in-addr.arpa."); ok {
		parts := strings.Split(trimmed, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		rev := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
		addr, err := netip.ParseAddr(rev)
		return addr, err == nil
	}
	return netip.Addr{}, false
}

func defaultForwardDNS(ctx context.Context, upstream string, req *mdns.Msg) (*mdns.Msg, error) {
	c := &mdns.Client{Net: "udp", Timeout: 4 * time.Second}
	resp, _, err := c.ExchangeContext(ctx, req, upstream)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// RollbackJournal persists crash-recoverable OS DNS configuration state (e.g. macOS
// SCDynamicStore, Linux resolv.conf, Windows NRPT tags) so abnormal exits restore host DNS.
type RollbackJournal struct {
	Path string
}

// JournalEntry records a single reversible OS DNS or firewall leak-guard change.
type JournalEntry struct {
	Platform      string    `json:"platform"`
	Target        string    `json:"target"`
	Backup        string    `json:"backup,omitempty"`
	ManagedFiles  []string  `json:"managedFiles,omitempty"`
	SymlinkTarget string    `json:"symlinkTarget,omitempty"`
	FirewallGroup string    `json:"firewallGroup,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
	GlobalDNS     bool      `json:"globalDns"`
}

// Save atomically persists a DNS rollback journal entry (0600, synced, rejecting symlinks).
func (j RollbackJournal) Save(entry JournalEntry) error {
	if j.Path == "" {
		return nil
	}
	if info, err := os.Lstat(j.Path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("dns: refusing to overwrite symlink rollback journal %s", j.Path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(j.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(j.Path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, j.Path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Load reads an existing rollback journal entry if present.
func (j RollbackJournal) Load() (*JournalEntry, error) {
	if j.Path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e JournalEntry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// Clear removes the journal file after a clean rollback.
func (j RollbackJournal) Clear() error {
	if j.Path == "" {
		return nil
	}
	err := os.Remove(j.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
