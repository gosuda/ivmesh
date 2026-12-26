package cryptokey

import (
	"fmt"
	"net/netip"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
)

// PeerCertViewFromCert converts a verified crypto/cert.NodeCert into a
// PeerCertView for Ingress Cryptokey Routing.
func PeerCertViewFromCert(nc *cert.NodeCert) (*PeerCertView, error) {
	if nc == nil {
		return nil, fmt.Errorf("cryptokey: nil NodeCert")
	}
	view := &PeerCertView{
		NodeID: nc.NodeID,
		Tags:   append([]string(nil), nc.Tags...),
	}
	if nc.MeshIPv4 != "" {
		addr, err := netip.ParseAddr(nc.MeshIPv4)
		if err != nil || !addr.Unmap().Is4() {
			return nil, fmt.Errorf("cryptokey: invalid MeshIPv4 %q", nc.MeshIPv4)
		}
		view.MeshIPv4 = addr.Unmap()
	}
	if nc.MeshIPv6 != "" {
		addr, err := netip.ParseAddr(nc.MeshIPv6)
		if err != nil || !addr.Unmap().Is6() {
			return nil, fmt.Errorf("cryptokey: invalid MeshIPv6 %q", nc.MeshIPv6)
		}
		view.MeshIPv6 = addr.Unmap()
	}
	for _, rt := range nc.ApprovedRoutes {
		pfx, err := netip.ParsePrefix(rt.CIDR)
		if err != nil {
			return nil, fmt.Errorf("cryptokey: invalid ApprovedRoute CIDR %q: %w", rt.CIDR, err)
		}
		pfx = pfx.Masked()
		switch rt.Kind {
		case 0: // subnet route
			if pfx.Bits() == 0 {
				if pfx.Addr().Is4() {
					view.IsExitNodeV4 = true
				} else {
					view.IsExitNodeV6 = true
				}
			} else {
				view.ApprovedSubnetRoutes = append(view.ApprovedSubnetRoutes, SubnetRoute{
					Prefix: pfx,
					NoSNAT: rt.NoSNAT,
				})
			}
		case 1: // exit node
			if pfx.Bits() == 0 {
				if pfx.Addr().Is4() {
					view.IsExitNodeV4 = true
				} else {
					view.IsExitNodeV6 = true
				}
			}
		case 2: // interop zone
			if pfx.Bits() > 0 && rt.ZoneName != "" {
				view.ApprovedInteropZones = append(view.ApprovedInteropZones, InteropZoneRoute{
					Name:   rt.ZoneName,
					Prefix: pfx,
				})
			}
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
	view := &PeerCertView{
		Tags: append([]string(nil), body.GetTags()...),
	}
	copy(view.NodeID[:], body.GetNodeId())
	if s := body.GetMeshIpv4(); s != "" {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Unmap().Is4() {
			return nil, fmt.Errorf("cryptokey: invalid mesh_ipv4 %q", s)
		}
		view.MeshIPv4 = addr.Unmap()
	}
	if s := body.GetMeshIpv6(); s != "" {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Unmap().Is6() {
			return nil, fmt.Errorf("cryptokey: invalid mesh_ipv6 %q", s)
		}
		view.MeshIPv6 = addr.Unmap()
	}
	for _, rt := range body.GetApprovedRoutes() {
		if rt == nil {
			continue
		}
		pfx, err := netip.ParsePrefix(rt.GetCidr())
		if err != nil {
			return nil, fmt.Errorf("cryptokey: invalid approved route CIDR %q: %w", rt.GetCidr(), err)
		}
		pfx = pfx.Masked()
		switch rt.GetKind() {
		case v1alpha1.RouteKind_ROUTE_KIND_EXIT_NODE:
			if pfx.Bits() == 0 {
				if pfx.Addr().Is4() {
					view.IsExitNodeV4 = true
				} else {
					view.IsExitNodeV6 = true
				}
			}
		case v1alpha1.RouteKind_ROUTE_KIND_INTEROP_ZONE:
			if pfx.Bits() > 0 && rt.GetZoneName() != "" {
				view.ApprovedInteropZones = append(view.ApprovedInteropZones, InteropZoneRoute{
					Name:   rt.GetZoneName(),
					Prefix: pfx,
				})
			}
		case v1alpha1.RouteKind_ROUTE_KIND_SUBNET:
			if pfx.Bits() == 0 {
				if pfx.Addr().Is4() {
					view.IsExitNodeV4 = true
				} else {
					view.IsExitNodeV6 = true
				}
			} else {
				view.ApprovedSubnetRoutes = append(view.ApprovedSubnetRoutes, SubnetRoute{
					Prefix: pfx,
					NoSNAT: rt.GetNoSnat(),
				})
			}
		}
	}
	return view, nil
}
