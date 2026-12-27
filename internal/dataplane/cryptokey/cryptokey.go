// Package cryptokey implements the exact 4-rule Ingress Cryptokey Routing
// classifier and destination IP validator for ivmesh data-plane packets.
package cryptokey

import (
	"encoding/hex"
	"net/netip"
	"sync"
	"sync/atomic"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// InteropZoneRoute describes a quorum-certified Interop Zone CIDR on a peer or
// local node.
type InteropZoneRoute struct {
	Name         string
	ZoneSelector string // optional precomputed "zone:" + Name
	Prefix       netip.Prefix
}

func (z InteropZoneRoute) selector() string {
	if z.ZoneSelector != "" {
		return z.ZoneSelector
	}
	return "zone:" + z.Name
}

// SubnetRoute describes a quorum-certified non-default Subnet Route CIDR.
type SubnetRoute struct {
	Prefix    netip.Prefix
	PrefixStr string // optional precomputed Prefix.Masked().String()
	NoSNAT    bool
}

func (s SubnetRoute) selector() string {
	if s.PrefixStr != "" {
		return s.PrefixStr
	}
	return s.Prefix.Masked().String()
}

// PeerCertView is the verified subset of a peer's quorum-signed SignedNodeCert
// used by Ingress Cryptokey Routing.
type PeerCertView struct {
	CertGen              uint64
	NodeID               [16]byte
	NodeIDHex            string
	MeshIPv4             netip.Addr
	MeshIPv6             netip.Addr
	Tags                 []string
	ApprovedInteropZones []InteropZoneRoute
	ApprovedSubnetRoutes []SubnetRoute
	IsExitNodeV4         bool
	IsExitNodeV6         bool
}

// LocalContext captures the local node's mesh addressing, mounted mesh CIDRs,
// locally hosted routes, and active Exit Node selection.
type LocalContext struct {
	LocalNodeID               [16]byte
	LocalNodeIDHex            string
	LocalMeshIPv4             netip.Addr
	LocalMeshIPv6             netip.Addr
	LocalTags                 []string
	MountedMeshCIDRs          []netip.Prefix
	LocalApprovedSubnetRoutes []netip.Prefix
	LocalSubnetSelectors      []string // parallel precomputed Prefix.Masked().String()
	LocalApprovedInteropZones []InteropZoneRoute
	LocalIsExitNodeV4         bool
	LocalIsExitNodeV6         bool
	ActiveExitNodeID          [16]byte
	AllApprovedSubnetRoutes   []netip.Prefix
	AllApprovedInteropZones   []netip.Prefix
}

// PrepareLocalContext returns a copy of lc with precomputed hex and route
// selector strings populated so hot-path classification allocates zero memory.
func PrepareLocalContext(lc LocalContext) LocalContext {
	cp := lc
	cp.LocalNodeIDHex = hex.EncodeToString(cp.LocalNodeID[:])
	if len(lc.LocalApprovedSubnetRoutes) > 0 {
		cp.LocalApprovedSubnetRoutes = make([]netip.Prefix, len(lc.LocalApprovedSubnetRoutes))
		cp.LocalSubnetSelectors = make([]string, len(lc.LocalApprovedSubnetRoutes))
		for i, pfx := range lc.LocalApprovedSubnetRoutes {
			m := pfx.Masked()
			cp.LocalApprovedSubnetRoutes[i] = m
			if m.IsValid() && m.Bits() > 0 {
				cp.LocalSubnetSelectors[i] = m.String()
			}
		}
	}
	if len(lc.LocalApprovedInteropZones) > 0 {
		cp.LocalApprovedInteropZones = make([]InteropZoneRoute, len(lc.LocalApprovedInteropZones))
		for i, z := range lc.LocalApprovedInteropZones {
			z.Prefix = z.Prefix.Masked()
			if z.Name != "" {
				z.ZoneSelector = "zone:" + z.Name
			}
			cp.LocalApprovedInteropZones[i] = z
		}
	}
	return cp
}

// SourceClass identifies which of the 4 ordered Ingress Cryptokey Routing rules
// classified a packet's inner source IP.
type SourceClass uint8

const (
	ClassDrop SourceClass = iota
	ClassMeshPeer
	ClassInteropZone
	ClassSubnetRouteNoSNAT
	ClassSubnetRouteReturn
	ClassExitNodeReturn
)

// DestClass identifies how the packet's inner destination IP was validated.
type DestClass uint8

const (
	DstDrop DestClass = iota
	DstLocalMesh
	DstLocalInteropZone
	DstLocalSubnetRoute
	DstLocalExitEgress
)

// Verdict is the result of Ingress Cryptokey Routing and dstIP validation.
type Verdict struct {
	Allowed       bool
	SourceClass   SourceClass
	DestClass     DestClass
	SrcPrincipal  acl.Principal
	DstPrincipal  acl.Principal
	ConnTrackKey  acl.OwnerBinding
	ReturnMatched bool
	Reason        string
}

const maxNodeIDHexCacheEntries = 4096

// Router enforces the 4-rule Ingress Cryptokey Routing classification and dstIP
// validation, tracking spoof-drop and invalid-dst audit counters.
type Router struct {
	spoofDrops atomic.Uint64
	dstDrops   atomic.Uint64

	hexMu    sync.RWMutex
	hexCache map[[16]byte]string
}

// NewRouter creates a new Ingress Cryptokey Router.
func NewRouter() *Router {
	return &Router{
		hexCache: make(map[[16]byte]string, 64),
	}
}

func (r *Router) nodeIDHex(id [16]byte, precomputed string) string {
	if precomputed != "" {
		return precomputed
	}
	r.hexMu.RLock()
	s, ok := r.hexCache[id]
	r.hexMu.RUnlock()
	if ok {
		return s
	}
	s = hex.EncodeToString(id[:])
	r.hexMu.Lock()
	if r.hexCache == nil {
		r.hexCache = make(map[[16]byte]string, 64)
	}
	if len(r.hexCache) < maxNodeIDHexCacheEntries {
		r.hexCache[id] = s
	}
	r.hexMu.Unlock()
	return s
}

// SpoofDrops returns the cumulative count of packets dropped for failing all 4
// source classification rules (including spoofed peer/Exit Node srcIPs and
// unsolicited noSnat:false subnet route flows).
func (r *Router) SpoofDrops() uint64 {
	return r.spoofDrops.Load()
}

// DstDrops returns the cumulative count of packets dropped due to unauthorized
// inner dstIP targets.
func (r *Router) DstDrops() uint64 {
	return r.dstDrops.Load()
}

// ClassifyIngress evaluates an authenticated, AEAD-decrypted packet from peer
// against the 4 ordered mutually exclusive source rules and destination IP
// validation rules.
func (r *Router) ClassifyIngress(peer *PeerCertView, local *LocalContext, ct *acl.ConnTrack, pkt []byte, info l3.PacketInfo) Verdict {
	if peer == nil || local == nil || !info.SrcIP.IsValid() || !info.DstIP.IsValid() {
		r.spoofDrops.Add(1)
		return Verdict{Reason: "missing-context-or-ip"}
	}
	srcIP := info.SrcIP.Unmap()
	dstIP := info.DstIP.Unmap()

	// Validate destination IP before any ConnTrack lookup so unauthorized dstIP
	// packets cannot mutate or promote ConnTrack entries, while still running
	// static source checks first so spoofed srcIPs increment spoofDrops.
	dstClass, dstPrincipal := validateDest(r, local, dstIP)
	srcClass, srcPrincipal, ctOwner, returnMatched, reason := r.classifySource(ingressContext{
		peer:           peer,
		local:          local,
		ct:             ct,
		pkt:            pkt,
		info:           info,
		srcIP:          srcIP,
		allowConnTrack: dstClass != DstDrop,
	})
	if srcClass == ClassDrop {
		r.spoofDrops.Add(1)
		return Verdict{
			Allowed:     false,
			SourceClass: ClassDrop,
			Reason:      reason,
		}
	}

	if dstClass == DstDrop {
		r.dstDrops.Add(1)
		return Verdict{
			Allowed:      false,
			SourceClass:  srcClass,
			DestClass:    DstDrop,
			SrcPrincipal: srcPrincipal,
			Reason:       "unauthorized-dst-ip",
		}
	}

	return Verdict{
		Allowed:       true,
		SourceClass:   srcClass,
		DestClass:     dstClass,
		SrcPrincipal:  srcPrincipal,
		DstPrincipal:  dstPrincipal,
		ConnTrackKey:  ctOwner,
		ReturnMatched: returnMatched,
	}
}

type ingressContext struct {
	peer           *PeerCertView
	local          *LocalContext
	ct             *acl.ConnTrack
	pkt            []byte
	info           l3.PacketInfo
	srcIP          netip.Addr
	allowConnTrack bool
}

func (r *Router) classifySource(ctx ingressContext) (SourceClass, acl.Principal, acl.OwnerBinding, bool, string) {
	peer := ctx.peer
	peerOwner := acl.OwnerBinding{PeerNodeID: peer.NodeID}

	// Match the peer's own MeshIPv4 or MeshIPv6.
	if matchesPeerMeshIP(peer, ctx.srcIP) {
		return ClassMeshPeer, acl.Principal{
			NodeID: r.nodeIDHex(peer.NodeID, peer.NodeIDHex),
			IP:     ctx.srcIP,
			Tags:   peer.Tags,
		}, peerOwner, false, ""
	}

	// Match an ApprovedInteropZone CIDR certified for NodeID.
	// Principal becomes zone:<name> (NodeID's own tags are stripped) and
	// requires allowInteropDowngrade: true in ACL evaluation.
	if zone, ok := matchLongestInteropZone(peer.ApprovedInteropZones, ctx.srcIP); ok {
		return ClassInteropZone, acl.Principal{
			IP:   ctx.srcIP,
			Zone: zone.selector(),
		}, peerOwner, false, ""
	}

	// Match a non-default (prefixLen > 0) ApprovedSubnetRoute CIDR certified for NodeID.
	if route, ok := matchLongestSubnetRoute(peer.ApprovedSubnetRoutes, ctx.srcIP); ok {
		return classifySubnetRoute(ctx, route, peerOwner)
	}

	// Match Exit Node return traffic from the active certified Exit Node.
	return classifyExitNodeReturn(ctx, peerOwner)
}

func matchesPeerMeshIP(peer *PeerCertView, srcIP netip.Addr) bool {
	return (peer.MeshIPv4.IsValid() && srcIP == peer.MeshIPv4.Unmap()) ||
		(peer.MeshIPv6.IsValid() && srcIP == peer.MeshIPv6.Unmap())
}

func classifySubnetRoute(ctx ingressContext, route SubnetRoute, peerOwner acl.OwnerBinding) (SourceClass, acl.Principal, acl.OwnerBinding, bool, string) {
	if prefixSliceContains(ctx.local.MountedMeshCIDRs, ctx.srcIP) {
		return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "subnet-route-overlaps-mesh-cidr"
	}
	selector := route.selector()
	principal := acl.Principal{
		IP:             ctx.srcIP,
		SubnetSelector: selector,
	}
	if route.NoSNAT {
		return ClassSubnetRouteNoSNAT, principal, acl.OwnerBinding{RouteSelector: selector}, false, ""
	}
	// noSnat: false allows only return packets matching an active outbound
	// ConnTrack entry bound to (NodeID, 5-tuple).
	if !ctx.allowConnTrack {
		return ClassSubnetRouteReturn, principal, peerOwner, false, ""
	}
	if ctx.ct != nil && ctx.ct.MatchReturn(acl.DirOutbound, peerOwner, ctx.pkt, ctx.info) {
		return ClassSubnetRouteReturn, principal, peerOwner, true, ""
	}
	return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "subnet-route-unsolicited-inbound"
}

func classifyExitNodeReturn(ctx ingressContext, peerOwner acl.OwnerBinding) (SourceClass, acl.Principal, acl.OwnerBinding, bool, string) {
	peer := ctx.peer
	isExitCertified := (ctx.srcIP.Is4() && peer.IsExitNodeV4) || (ctx.srcIP.Is6() && peer.IsExitNodeV6)
	isSelectedExit := ctx.local.ActiveExitNodeID != ([16]byte{}) && peer.NodeID == ctx.local.ActiveExitNodeID
	if !isExitCertified || !isSelectedExit {
		return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "src-ip-not-certified"
	}
	if isDisallowedExitReturnSrc(ctx.srcIP, peer, ctx.local) {
		return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "exit-node-spoofed-private-or-mesh-src"
	}
	principal := acl.Principal{IP: ctx.srcIP}
	if !ctx.allowConnTrack {
		return ClassExitNodeReturn, principal, peerOwner, false, ""
	}
	if ctx.ct != nil && ctx.ct.MatchReturn(acl.DirOutbound, peerOwner, ctx.pkt, ctx.info) {
		return ClassExitNodeReturn, principal, peerOwner, true, ""
	}
	return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "exit-node-unsolicited-inbound"
}

func matchLocalSubnetRoute(local *LocalContext, dstIP netip.Addr) (string, bool) {
	for i, pfx := range local.LocalApprovedSubnetRoutes {
		if !pfx.IsValid() || pfx.Bits() <= 0 || !pfx.Contains(dstIP) {
			continue
		}
		if i < len(local.LocalSubnetSelectors) && local.LocalSubnetSelectors[i] != "" {
			return local.LocalSubnetSelectors[i], true
		}
		return pfx.Masked().String(), true
	}
	return "", false
}

func validateDest(r *Router, local *LocalContext, dstIP netip.Addr) (DestClass, acl.Principal) {
	// Match the local node's MeshIPv4 or MeshIPv6.
	if (local.LocalMeshIPv4.IsValid() && dstIP == local.LocalMeshIPv4.Unmap()) ||
		(local.LocalMeshIPv6.IsValid() && dstIP == local.LocalMeshIPv6.Unmap()) {
		return DstLocalMesh, acl.Principal{
			NodeID: r.nodeIDHex(local.LocalNodeID, local.LocalNodeIDHex),
			IP:     dstIP,
			Tags:   local.LocalTags,
		}
	}

	// Match a locally hosted approved Interop Zone.
	if zone, ok := matchLongestInteropZone(local.LocalApprovedInteropZones, dstIP); ok {
		return DstLocalInteropZone, acl.Principal{
			IP:   dstIP,
			Zone: zone.selector(),
		}
	}

	// Match a locally hosted approved non-default Subnet Route.
	if sel, ok := matchLocalSubnetRoute(local, dstIP); ok {
		return DstLocalSubnetRoute, acl.Principal{
			IP:             dstIP,
			SubnetSelector: sel,
		}
	}

	// Allow Exit Node egress when the local node is an active approved Exit Node.
	if (dstIP.Is4() && local.LocalIsExitNodeV4) || (dstIP.Is6() && local.LocalIsExitNodeV6) {
		return DstLocalExitEgress, acl.Principal{
			IP: dstIP,
		}
	}

	return DstDrop, acl.Principal{}
}

func matchLongestInteropZone(zones []InteropZoneRoute, ip netip.Addr) (InteropZoneRoute, bool) {
	var best InteropZoneRoute
	bestBits := -1
	for _, z := range zones {
		if z.Prefix.IsValid() && z.Prefix.Bits() > 0 && z.Prefix.Contains(ip) && z.Prefix.Bits() > bestBits {
			best = z
			bestBits = z.Prefix.Bits()
		}
	}
	return best, bestBits >= 0
}

func matchLongestSubnetRoute(routes []SubnetRoute, ip netip.Addr) (SubnetRoute, bool) {
	var best SubnetRoute
	bestBits := -1
	for _, rt := range routes {
		if rt.Prefix.IsValid() && rt.Prefix.Bits() > 0 && rt.Prefix.Contains(ip) && rt.Prefix.Bits() > bestBits {
			best = rt
			bestBits = rt.Prefix.Bits()
		}
	}
	return best, bestBits >= 0
}

func prefixSliceContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.IsValid() && p.Contains(ip) {
			return true
		}
	}
	return false
}

// Bogon, private, link-local, CGNAT, ULA, NAT64, multicast, and reserved ranges
// excluded from Exit Node return traffic (Rule 4).
var disallowedExitRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // This network / unspecified
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),    // Loopback
	netip.MustParsePrefix("169.254.0.0/16"), // Link-local / Cloud IMDS
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("224.0.0.0/4"),    // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved / Broadcast
	netip.MustParsePrefix("::/128"),         // Unspecified
	netip.MustParsePrefix("::1/128"),        // Loopback
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("100::/64"),       // Discard-only
	netip.MustParsePrefix("fc00::/7"),       // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
	netip.MustParsePrefix("fec0::/10"),      // Deprecated site-local
	netip.MustParsePrefix("ff00::/8"),       // IPv6 multicast
}

// IsBogonOrPrivate reports whether addr falls in loopback, unspecified,
// link-local/IMDS, RFC 1918, CGNAT, ULA, NAT64, discard, multicast, or
// reserved/broadcast space.
func IsBogonOrPrivate(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	u := addr.Unmap()
	return prefixSliceContains(disallowedExitRanges, u)
}

func isDisallowedExitReturnSrc(srcIP netip.Addr, peer *PeerCertView, local *LocalContext) bool {
	if IsBogonOrPrivate(srcIP) ||
		prefixSliceContains(local.MountedMeshCIDRs, srcIP) ||
		prefixSliceContains(local.AllApprovedSubnetRoutes, srcIP) ||
		prefixSliceContains(local.AllApprovedInteropZones, srcIP) ||
		prefixSliceContains(local.LocalApprovedSubnetRoutes, srcIP) {
		return true
	}
	return interopZonesContain(local.LocalApprovedInteropZones, srcIP, false) ||
		subnetRoutesContain(peer.ApprovedSubnetRoutes, srcIP) ||
		interopZonesContain(peer.ApprovedInteropZones, srcIP, true)
}

func interopZonesContain(zones []InteropZoneRoute, ip netip.Addr, nonDefaultOnly bool) bool {
	for _, z := range zones {
		if z.Prefix.IsValid() && (!nonDefaultOnly || z.Prefix.Bits() > 0) && z.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func subnetRoutesContain(routes []SubnetRoute, ip netip.Addr) bool {
	for _, rt := range routes {
		if rt.Prefix.IsValid() && rt.Prefix.Bits() > 0 && rt.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}
