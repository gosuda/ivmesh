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
	Name   string
	Prefix netip.Prefix
}

// SubnetRoute describes a quorum-certified non-default Subnet Route CIDR.
type SubnetRoute struct {
	Prefix netip.Prefix
	NoSNAT bool
}

// PeerCertView is the verified subset of a peer's quorum-signed SignedNodeCert
// used by Ingress Cryptokey Routing.
type PeerCertView struct {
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
	LocalApprovedInteropZones []InteropZoneRoute
	LocalIsExitNodeV4         bool
	LocalIsExitNodeV6         bool
	ActiveExitNodeID          [16]byte
	AllApprovedSubnetRoutes   []netip.Prefix
	AllApprovedInteropZones   []netip.Prefix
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
	srcClass, srcPrincipal, ctOwner, returnMatched, reason := classifySource(r, peer, local, ct, pkt, info, srcIP, dstClass != DstDrop)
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

func classifySource(r *Router, peer *PeerCertView, local *LocalContext, ct *acl.ConnTrack, pkt []byte, info l3.PacketInfo, srcIP netip.Addr, allowConnTrack bool) (SourceClass, acl.Principal, acl.OwnerBinding, bool, string) {
	peerOwner := acl.OwnerBinding{PeerNodeID: peer.NodeID}

	// Rule 1: srcIP matches NodeID's own MeshIPv4 or MeshIPv6.
	if (peer.MeshIPv4.IsValid() && srcIP == peer.MeshIPv4.Unmap()) ||
		(peer.MeshIPv6.IsValid() && srcIP == peer.MeshIPv6.Unmap()) {
		return ClassMeshPeer, acl.Principal{
			NodeID: r.nodeIDHex(peer.NodeID, peer.NodeIDHex),
			IP:     srcIP,
			Tags:   peer.Tags,
		}, peerOwner, false, ""
	}

	// Rule 2: srcIP matches an ApprovedInteropZone CIDR certified for NodeID.
	// Principal becomes zone:<name> (NodeID's own tags are stripped) and
	// requires allowInteropDowngrade: true in ACL evaluation.
	if zone, ok := matchLongestInteropZone(peer.ApprovedInteropZones, srcIP); ok {
		return ClassInteropZone, acl.Principal{
			IP:   srcIP,
			Zone: "zone:" + zone.Name,
		}, peerOwner, false, ""
	}

	// Rule 3: srcIP matches a non-default (prefixLen > 0) ApprovedSubnetRoute
	// CIDR certified for NodeID that does not overlap any mounted mesh CIDR.
	if route, ok := matchLongestSubnetRoute(peer.ApprovedSubnetRoutes, srcIP); ok {
		if !prefixSliceContains(local.MountedMeshCIDRs, srcIP) {
			if route.NoSNAT {
				selector := route.Prefix.Masked().String()
				return ClassSubnetRouteNoSNAT, acl.Principal{
					IP:             srcIP,
					SubnetSelector: selector,
				}, acl.OwnerBinding{RouteSelector: selector}, false, ""
			}
			// noSnat: false -> allow ONLY return packets matching an active
			// outbound ConnTrack entry bound to (NodeID, 5-tuple).
			if !allowConnTrack {
				return ClassSubnetRouteReturn, acl.Principal{
					IP:             srcIP,
					SubnetSelector: route.Prefix.Masked().String(),
				}, peerOwner, false, ""
			}
			if ct != nil && ct.MatchReturn(acl.DirOutbound, peerOwner, pkt, info) {
				return ClassSubnetRouteReturn, acl.Principal{
					IP:             srcIP,
					SubnetSelector: route.Prefix.Masked().String(),
				}, peerOwner, true, ""
			}
			return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "subnet-route-unsolicited-inbound"
		}
		return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "subnet-route-overlaps-mesh-cidr"
	}

	// Rule 4: Exit Node return traffic.
	isExitCertified := (srcIP.Is4() && peer.IsExitNodeV4) || (srcIP.Is6() && peer.IsExitNodeV6)
	isSelectedExit := local.ActiveExitNodeID != ([16]byte{}) && peer.NodeID == local.ActiveExitNodeID
	if isExitCertified && isSelectedExit {
		if isDisallowedExitReturnSrc(srcIP, peer, local) {
			return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "exit-node-spoofed-private-or-mesh-src"
		}
		if !allowConnTrack {
			return ClassExitNodeReturn, acl.Principal{
				IP: srcIP,
			}, peerOwner, false, ""
		}
		if ct != nil && ct.MatchReturn(acl.DirOutbound, peerOwner, pkt, info) {
			return ClassExitNodeReturn, acl.Principal{
				IP: srcIP,
			}, peerOwner, true, ""
		}
		return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "exit-node-unsolicited-inbound"
	}

	return ClassDrop, acl.Principal{}, acl.OwnerBinding{}, false, "src-ip-not-certified"
}

func validateDest(r *Router, local *LocalContext, dstIP netip.Addr) (DestClass, acl.Principal) {
	// 1. Local node's MeshIPv4 or MeshIPv6.
	if (local.LocalMeshIPv4.IsValid() && dstIP == local.LocalMeshIPv4.Unmap()) ||
		(local.LocalMeshIPv6.IsValid() && dstIP == local.LocalMeshIPv6.Unmap()) {
		return DstLocalMesh, acl.Principal{
			NodeID: r.nodeIDHex(local.LocalNodeID, local.LocalNodeIDHex),
			IP:     dstIP,
			Tags:   local.LocalTags,
		}
	}

	// 2. Locally hosted approved Interop Zone.
	if zone, ok := matchLongestInteropZone(local.LocalApprovedInteropZones, dstIP); ok {
		return DstLocalInteropZone, acl.Principal{
			IP:   dstIP,
			Zone: "zone:" + zone.Name,
		}
	}

	// 3. Locally hosted approved non-default Subnet Route.
	for _, pfx := range local.LocalApprovedSubnetRoutes {
		if pfx.IsValid() && pfx.Bits() > 0 && pfx.Contains(dstIP) {
			return DstLocalSubnetRoute, acl.Principal{
				IP:             dstIP,
				SubnetSelector: pfx.Masked().String(),
			}
		}
	}

	// 4. Exit Node egress when local node is an active approved Exit Node.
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
	netip.MustParsePrefix("0.0.0.0/8"),         // This network / unspecified
	netip.MustParsePrefix("10.0.0.0/8"),        // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),     // CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),       // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),    // Link-local / Cloud IMDS
	netip.MustParsePrefix("172.16.0.0/12"),     // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"),    // RFC 1918
	netip.MustParsePrefix("224.0.0.0/4"),       // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),       // Reserved / Broadcast
	netip.MustParsePrefix("::/128"),            // Unspecified
	netip.MustParsePrefix("::1/128"),           // Loopback
	netip.MustParsePrefix("64:ff9b::/96"),      // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),    // NAT64 local-use
	netip.MustParsePrefix("100::/64"),          // Discard-only
	netip.MustParsePrefix("fc00::/7"),          // IPv6 ULA
	netip.MustParsePrefix("fe80::/10"),         // IPv6 link-local
	netip.MustParsePrefix("fec0::/10"),         // Deprecated site-local
	netip.MustParsePrefix("ff00::/8"),          // IPv6 multicast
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
	if IsBogonOrPrivate(srcIP) {
		return true
	}
	if prefixSliceContains(local.MountedMeshCIDRs, srcIP) {
		return true
	}
	if prefixSliceContains(local.AllApprovedSubnetRoutes, srcIP) {
		return true
	}
	if prefixSliceContains(local.AllApprovedInteropZones, srcIP) {
		return true
	}
	if prefixSliceContains(local.LocalApprovedSubnetRoutes, srcIP) {
		return true
	}
	for _, z := range local.LocalApprovedInteropZones {
		if z.Prefix.IsValid() && z.Prefix.Contains(srcIP) {
			return true
		}
	}
	for _, rt := range peer.ApprovedSubnetRoutes {
		if rt.Prefix.IsValid() && rt.Prefix.Bits() > 0 && rt.Prefix.Contains(srcIP) {
			return true
		}
	}
	for _, z := range peer.ApprovedInteropZones {
		if z.Prefix.IsValid() && z.Prefix.Bits() > 0 && z.Prefix.Contains(srcIP) {
			return true
		}
	}
	return false
}
