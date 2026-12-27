package cryptokey

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync/atomic"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
)

var nextCertGen atomic.Uint64

// CloneWithNewCertGen returns a shallow copy of v with a freshly assigned
// monotonic CertGen so rollback restores never move CertGen backward.
func (v *PeerCertView) CloneWithNewCertGen() *PeerCertView {
	if v == nil {
		return nil
	}
	cp := *v
	cp.CertGen = nextCertGen.Add(1)
	return &cp
}

// PeerCertViewFromCert converts a verified crypto/cert.NodeCert into a
// PeerCertView for Ingress Cryptokey Routing.
func PeerCertViewFromCert(nc *cert.NodeCert) (*PeerCertView, error) {
	if nc == nil {
		return nil, fmt.Errorf("cryptokey: nil NodeCert")
	}
	v4, v6, err := parsePeerMeshIPs(nc.MeshIPv4, nc.MeshIPv6)
	if err != nil {
		return nil, err
	}
	view := &PeerCertView{
		CertGen:   nextCertGen.Add(1),
		NodeID:    nc.NodeID,
		NodeIDHex: hex.EncodeToString(nc.NodeID[:]),
		MeshIPv4:  v4,
		MeshIPv6:  v6,
		Tags:      append([]string(nil), nc.Tags...),
	}
	for _, rt := range nc.ApprovedRoutes {
		if err := appendApprovedRoute(view, rt.Kind, rt.CIDR, rt.NoSNAT, rt.ZoneName); err != nil {
			return nil, err
		}
	}
	return view, nil
}

// PeerCertViewFromProto converts a verified v1alpha1.NodeCertBody into a
// PeerCertView for Ingress Cryptokey Routing.
func PeerCertViewFromProto(body *v1alpha1.NodeCertBody) (*PeerCertView, error) {
	if body == nil {
		return nil, fmt.Errorf("cryptokey: nil NodeCertBody")
	}
	if len(body.GetNodeId()) != 16 {
		return nil, fmt.Errorf("cryptokey: invalid node_id length %d", len(body.GetNodeId()))
	}
	v4, v6, err := parsePeerMeshIPs(body.GetMeshIpv4(), body.GetMeshIpv6())
	if err != nil {
		return nil, err
	}
	view := &PeerCertView{
		CertGen:  nextCertGen.Add(1),
		MeshIPv4: v4,
		MeshIPv6: v6,
		Tags:     append([]string(nil), body.GetTags()...),
	}
	copy(view.NodeID[:], body.GetNodeId())
	view.NodeIDHex = hex.EncodeToString(view.NodeID[:])
	for _, rt := range body.GetApprovedRoutes() {
		if rt == nil {
			continue
		}
		if err := appendProtoApprovedRoute(view, rt); err != nil {
			return nil, err
		}
	}
	return view, nil
}

func parsePeerMeshIPs(v4Str, v6Str string) (netip.Addr, netip.Addr, error) {
	var v4, v6 netip.Addr
	if v4Str != "" {
		addr, err := netip.ParseAddr(v4Str)
		if err != nil || !addr.Unmap().Is4() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("cryptokey: invalid MeshIPv4 %q", v4Str)
		}
		v4 = addr.Unmap()
	}
	if v6Str != "" {
		addr, err := netip.ParseAddr(v6Str)
		if err != nil || !addr.Unmap().Is6() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("cryptokey: invalid MeshIPv6 %q", v6Str)
		}
		v6 = addr.Unmap()
	}
	return v4, v6, nil
}

func markExitNodePrefix(view *PeerCertView, pfx netip.Prefix) {
	if pfx.Bits() != 0 {
		return
	}
	if pfx.Addr().Is4() {
		view.IsExitNodeV4 = true
		return
	}
	view.IsExitNodeV6 = true
}

func appendApprovedRoute(view *PeerCertView, kind uint8, cidr string, noSNAT bool, zoneName string) error {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("cryptokey: invalid ApprovedRoute CIDR %q: %w", cidr, err)
	}
	pfx = pfx.Masked()
	switch kind {
	case 0: // subnet route
		if pfx.Bits() == 0 {
			markExitNodePrefix(view, pfx)
			return nil
		}
		view.ApprovedSubnetRoutes = append(view.ApprovedSubnetRoutes, SubnetRoute{
			Prefix:    pfx,
			PrefixStr: pfx.String(),
			NoSNAT:    noSNAT,
		})
	case 1: // exit node
		markExitNodePrefix(view, pfx)
	case 2: // interop zone
		if pfx.Bits() > 0 && zoneName != "" {
			view.ApprovedInteropZones = append(view.ApprovedInteropZones, InteropZoneRoute{
				Name:         zoneName,
				ZoneSelector: "zone:" + zoneName,
				Prefix:       pfx,
			})
		}
	}
	return nil
}

func appendProtoApprovedRoute(view *PeerCertView, rt *v1alpha1.ApprovedRoute) error {
	var kind uint8
	switch rt.GetKind() {
	case v1alpha1.RouteKind_ROUTE_KIND_SUBNET:
		kind = 0
	case v1alpha1.RouteKind_ROUTE_KIND_EXIT_NODE:
		kind = 1
	case v1alpha1.RouteKind_ROUTE_KIND_INTEROP_ZONE:
		kind = 2
	default:
		if _, err := netip.ParsePrefix(rt.GetCidr()); err != nil {
			return fmt.Errorf("cryptokey: invalid approved route CIDR %q: %w", rt.GetCidr(), err)
		}
		return nil
	}
	return appendApprovedRoute(view, kind, rt.GetCidr(), rt.GetNoSnat(), rt.GetZoneName())
}
