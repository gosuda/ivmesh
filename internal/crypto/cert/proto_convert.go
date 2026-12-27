package cert

import (
	"bytes"
	"crypto/sha512"
	"fmt"
	"net/netip"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

// TrustBundleVerifyParams holds pinned verification inputs for a protobuf
// SignedReplicaTrustBundle.
type TrustBundleVerifyParams struct {
	ExpectedMeshID    string
	PinnedRootPub     []byte
	PinnedRootSuiteID uint16
	MinRootEpoch      uint64
	NowUnix           int64
}

// QuorumSigsFromProto converts protobuf QuorumSignature entries into cert types.
func QuorumSigsFromProto(sigs []*v1alpha1.QuorumSignature) ([]QuorumSignature, error) {
	if len(sigs) > 64 {
		return nil, ErrInvalidEncoding
	}
	out := make([]QuorumSignature, 0, len(sigs))
	for _, qs := range sigs {
		if qs == nil || qs.SignSuiteId > 0xffff {
			return nil, ErrInvalidEncoding
		}
		out = append(out, QuorumSignature{
			SignerReplicaID: string(qs.SignerReplicaId),
			SuiteID:         uint16(qs.SignSuiteId),
			Signature:       bytes.Clone(qs.Signature),
		})
	}
	return out, nil
}

// VerifyAndConvertTrustBundle verifies a Root-signed protobuf ReplicaTrustBundle
// (including dual-signature root rotation and per-replica voting/standby root
// signatures) against the pinned root key and converts it to ReplicaTrustBundle.
func VerifyAndConvertTrustBundle(
	tb *v1alpha1.SignedReplicaTrustBundle,
	p TrustBundleVerifyParams,
) (*ReplicaTrustBundle, *v1alpha1.ReplicaTrustBundleBody, error) {
	if tb == nil || len(tb.BodyBytes) == 0 || len(p.PinnedRootPub) == 0 {
		return nil, nil, ErrInvalidBundle
	}
	pinnedSuite, err := sign.Lookup(p.PinnedRootSuiteID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	if err := validateProtoTrustBundleHeader(tb, &body, p); err != nil {
		return nil, nil, err
	}
	activeSuite, err := verifyProtoTrustBundleRootSig(tb, &body, pinnedSuite, p)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]struct{}, len(body.ActiveVotingReplicaCerts)+len(body.ActiveStandbyTransportCerts))
	rctx := protoReplicaVerifyCtx{
		meshID:      body.MeshId,
		rootSuiteID: uint16(body.RootSignSuiteId),
		rootSuite:   activeSuite,
		rootPub:     body.RootPublicKey,
		nowUnix:     p.NowUnix,
		seen:        seen,
	}
	voting, err := verifyProtoReplicaCerts(rctx, body.ActiveVotingReplicaCerts, true)
	if err != nil {
		return nil, nil, err
	}
	standby, err := verifyProtoReplicaCerts(rctx, body.ActiveStandbyTransportCerts, false)
	if err != nil {
		return nil, nil, err
	}
	if uint32(len(voting)) < body.RequiredQuorum {
		return nil, nil, fmt.Errorf("%w: voting replicas=%d < Qr=%d", ErrInvalidBundle, len(voting), body.RequiredQuorum)
	}
	out := &ReplicaTrustBundle{
		RootEpoch:                   body.RootEpoch,
		MeshID:                      body.MeshId,
		RequiredQuorum:              body.RequiredQuorum,
		ActiveVotingReplicaCerts:    voting,
		ActiveStandbyTransportCerts: standby,
		RootSuiteID:                 uint16(body.RootSignSuiteId),
		RootSig:                     bytes.Clone(tb.RootSignature),
	}
	return out, &body, nil
}

func validateProtoTrustBundleHeader(
	tb *v1alpha1.SignedReplicaTrustBundle,
	body *v1alpha1.ReplicaTrustBundleBody,
	p TrustBundleVerifyParams,
) error {
	if body.MeshId == "" || (p.ExpectedMeshID != "" && body.MeshId != p.ExpectedMeshID) {
		return ErrMeshMismatch
	}
	if body.IssuedAtUnix <= 0 || body.RequiredQuorum == 0 || len(body.RootPublicKey) == 0 {
		return ErrInvalidBundle
	}
	if body.RootEpoch < p.MinRootEpoch {
		return ErrCertRollback
	}
	if tb.RootSignSuiteId == 0 || tb.RootSignSuiteId > 0xffff || tb.RootSignSuiteId != body.RootSignSuiteId {
		return ErrInvalidSignature
	}
	return nil
}

func verifyProtoTrustBundleRootSig(
	tb *v1alpha1.SignedReplicaTrustBundle,
	body *v1alpha1.ReplicaTrustBundleBody,
	pinnedSuite sign.Suite,
	p TrustBundleVerifyParams,
) (sign.Suite, error) {
	digest := TrustBundleProtoSignDigest(tb.BodyBytes)
	sameRoot := uint16(body.RootSignSuiteId) == p.PinnedRootSuiteID && bytes.Equal(body.RootPublicKey, p.PinnedRootPub)
	if sameRoot {
		if !pinnedSuite.Verify(p.PinnedRootPub, digest[:], tb.RootSignature) {
			return nil, ErrInvalidSignature
		}
		return pinnedSuite, nil
	}
	// Root key or suite rotation requires strict epoch advance and dual signatures.
	if body.RootEpoch <= p.MinRootEpoch {
		return nil, ErrCertRollback
	}
	if len(tb.PreviousRootSignature) == 0 || !pinnedSuite.Verify(p.PinnedRootPub, digest[:], tb.PreviousRootSignature) {
		return nil, ErrInvalidSignature
	}
	newSuite, err := sign.Lookup(uint16(body.RootSignSuiteId))
	if err != nil {
		return nil, err
	}
	if !newSuite.Verify(body.RootPublicKey, digest[:], tb.RootSignature) {
		return nil, ErrInvalidSignature
	}
	return newSuite, nil
}

type protoReplicaVerifyCtx struct {
	meshID      string
	rootSuiteID uint16
	rootSuite   sign.Suite
	rootPub     []byte
	nowUnix     int64
	seen        map[string]struct{}
}

func verifyProtoReplicaCerts(
	rctx protoReplicaVerifyCtx,
	entries []*v1alpha1.SignedReplicaCert,
	wantCanSignCA bool,
) ([]ReplicaCert, error) {
	out := make([]ReplicaCert, 0, len(entries))
	for _, src := range entries {
		rc, err := verifyOneProtoReplicaCert(rctx, src, wantCanSignCA)
		if err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, nil
}

func verifyOneProtoReplicaCert(
	rctx protoReplicaVerifyCtx,
	src *v1alpha1.SignedReplicaCert,
	wantCanSignCA bool,
) (ReplicaCert, error) {
	if err := verifyProtoReplicaRootSig(rctx, src); err != nil {
		return ReplicaCert{}, err
	}
	var body v1alpha1.ReplicaCertBody
	if err := body.UnmarshalVT(src.BodyBytes); err != nil {
		return ReplicaCert{}, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}
	if err := validateProtoReplicaBody(rctx, &body, wantCanSignCA); err != nil {
		return ReplicaCert{}, err
	}
	rid := string(body.ReplicaId)
	if _, dup := rctx.seen[rid]; dup {
		return ReplicaCert{}, fmt.Errorf("%w: duplicate replica %q", ErrInvalidBundle, rid)
	}
	rctx.seen[rid] = struct{}{}
	return ReplicaCert{
		MeshID:      body.MeshId,
		ReplicaID:   rid,
		SuiteID:     uint16(body.SignSuiteId),
		PubKey:      bytes.Clone(body.PublicKey),
		CanSignCA:   body.CanSignCa,
		NotBefore:   body.NotBeforeUnix,
		NotAfter:    body.NotAfterUnix,
		Serial:      body.Serial,
		RootSig:     bytes.Clone(src.RootSignature),
		RootSuiteID: uint16(src.RootSignSuiteId),
	}, nil
}

func verifyProtoReplicaRootSig(rctx protoReplicaVerifyCtx, src *v1alpha1.SignedReplicaCert) error {
	if src == nil || len(src.BodyBytes) == 0 || len(src.RootSignature) == 0 {
		return ErrInvalidBundle
	}
	if src.RootSignSuiteId > 0xffff || uint16(src.RootSignSuiteId) != rctx.rootSuiteID {
		return ErrInvalidSignature
	}
	digest := ReplicaCertProtoSignDigest(src.BodyBytes)
	if !rctx.rootSuite.Verify(rctx.rootPub, digest[:], src.RootSignature) {
		return ErrInvalidSignature
	}
	return nil
}

func validateProtoReplicaBody(rctx protoReplicaVerifyCtx, body *v1alpha1.ReplicaCertBody, wantCanSignCA bool) error {
	if body.MeshId != rctx.meshID {
		return ErrMeshMismatch
	}
	if body.CanSignCa != wantCanSignCA || len(body.ReplicaId) == 0 || len(body.PublicKey) == 0 {
		return ErrInvalidBundle
	}
	if body.SignSuiteId == 0 || body.SignSuiteId > 0xffff {
		return ErrInvalidBundle
	}
	if _, err := sign.Lookup(uint16(body.SignSuiteId)); err != nil {
		return err
	}
	if body.NotAfterUnix <= 0 || body.NotAfterUnix < body.NotBeforeUnix ||
		rctx.nowUnix < body.NotBeforeUnix || rctx.nowUnix > body.NotAfterUnix {
		return ErrExpired
	}
	return nil
}

// NodeCertFromProto parses and validates a protobuf SignedNodeCert into a cert.NodeCert
// bound to the immutable raw protobuf body bytes.
func NodeCertFromProto(sc *v1alpha1.SignedNodeCert) (*NodeCert, error) {
	if sc == nil || len(sc.BodyBytes) == 0 {
		return nil, ErrInvalidEncoding
	}
	var body v1alpha1.NodeCertBody
	if err := body.UnmarshalVT(sc.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}
	if err := validateProtoNodeCertBody(&body); err != nil {
		return nil, err
	}
	sigs, err := QuorumSigsFromProto(sc.QuorumSignatures)
	if err != nil {
		return nil, err
	}
	nc := &NodeCert{
		MeshID:          body.MeshId,
		IdentitySuiteID: uint16(body.IdentitySignSuiteId),
		IdentityPubKey:  bytes.Clone(body.IdentityPubKey),
		MeshIPv4:        body.MeshIpv4,
		MeshIPv6:        body.MeshIpv6,
		Tags:            append([]string(nil), body.Tags...),
		ApprovedRoutes:  approvedRoutesFromProto(body.ApprovedRoutes),
		NotBefore:       body.NotBeforeUnix,
		NotAfter:        body.NotAfterUnix,
		Serial:          body.Serial,
		QuorumSigs:      sigs,
		rawProtoBody:    bytes.Clone(sc.BodyBytes),
	}
	copy(nc.NodeID[:], body.NodeId)
	copy(nc.IVNPDestHash[:], body.IvnpDestHash)
	return nc, nil
}

func validateProtoNodeCertBody(body *v1alpha1.NodeCertBody) error {
	if body.MeshId == "" || body.Serial == 0 || len(body.NodeId) != NodeIDSize || len(body.IvnpDestHash) != DestHashSize {
		return ErrInvalidEncoding
	}
	if len(body.IdentityPubKey) == 0 || body.IdentitySignSuiteId == 0 || body.IdentitySignSuiteId > 0xffff {
		return ErrInvalidEncoding
	}
	if body.NotAfterUnix <= 0 || body.NotAfterUnix < body.NotBeforeUnix {
		return ErrExpired
	}
	return validateProtoNodeCertIPs(body.MeshIpv4, body.MeshIpv6)
}

func validateProtoNodeCertIPs(v4, v6 string) error {
	if v4 != "" {
		addr, err := netip.ParseAddr(v4)
		if err != nil || !addr.Is4() {
			return ErrInvalidEncoding
		}
	}
	if v6 != "" {
		addr, err := netip.ParseAddr(v6)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return ErrInvalidEncoding
		}
	}
	return nil
}

func approvedRoutesFromProto(in []*v1alpha1.ApprovedRoute) []ApprovedRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]ApprovedRoute, 0, len(in))
	for _, r := range in {
		if r == nil {
			continue
		}
		var kind uint8
		switch r.Kind {
		case v1alpha1.RouteKind_ROUTE_KIND_EXIT_NODE:
			kind = 1
		case v1alpha1.RouteKind_ROUTE_KIND_INTEROP_ZONE:
			kind = 2
		default:
			kind = 0
		}
		out = append(out, ApprovedRoute{
			CIDR:          r.Cidr,
			Kind:          kind,
			ZoneName:      r.ZoneName,
			NoSNAT:        r.NoSnat,
			RoutePriority: r.Priority,
		})
	}
	return out
}

// NodeEndpointsFromProto parses and validates a protobuf SignedNodeEndpoints
// into a cert.NodeEndpoints bound to the immutable raw protobuf body bytes.
func NodeEndpointsFromProto(ep *v1alpha1.SignedNodeEndpoints) (*NodeEndpoints, error) {
	if ep == nil || len(ep.BodyBytes) == 0 || len(ep.Signature) == 0 {
		return nil, ErrInvalidEncoding
	}
	if ep.SignSuiteId == 0 || ep.SignSuiteId > 0xffff {
		return nil, ErrInvalidEncoding
	}
	var body v1alpha1.NodeEndpointsBody
	if err := body.UnmarshalVT(ep.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}
	if body.MeshId == "" || len(body.NodeId) != NodeIDSize || body.ExpiresAtUnix <= 0 {
		return nil, ErrInvalidEncoding
	}
	if len(body.IvnpRouterHash) != 0 && len(body.IvnpRouterHash) != RouterHashSize {
		return nil, ErrInvalidEncoding
	}
	ne := &NodeEndpoints{
		MeshID:             body.MeshId,
		Seq:                body.Seq,
		ExpiresAt:          body.ExpiresAtUnix,
		IVNPDestB32:        body.IvnpDestB32,
		IVNPRouterInfoWire: bytes.Clone(body.IvnpRouterInfoWire),
		SigSuiteID:         uint16(ep.SignSuiteId),
		Signature:          bytes.Clone(ep.Signature),
		rawProtoBody:       bytes.Clone(ep.BodyBytes),
	}
	copy(ne.NodeID[:], body.NodeId)
	if len(body.IvnpRouterHash) == RouterHashSize {
		copy(ne.IVNPRouterHash[:], body.IvnpRouterHash)
	}
	return ne, nil
}

// CRLFromProto parses and validates a protobuf SignedCRL into a cert.CRL
// bound to the immutable raw protobuf body bytes.
func CRLFromProto(sc *v1alpha1.SignedCRL) (*CRL, error) {
	if sc == nil || len(sc.BodyBytes) == 0 {
		return nil, ErrInvalidEncoding
	}
	var body v1alpha1.CRLBody
	if err := body.UnmarshalVT(sc.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}
	if body.MeshId == "" || body.IssuedAtUnix <= 0 {
		return nil, ErrInvalidEncoding
	}
	sigs, err := QuorumSigsFromProto(sc.QuorumSignatures)
	if err != nil {
		return nil, err
	}
	c := &CRL{
		MeshID:       body.MeshId,
		CRLEpoch:     body.CrlEpoch,
		IssuedAt:     body.IssuedAtUnix,
		ExpiresAt:    body.IssuedAtUnix + DefaultProtoCRLTTLSeconds,
		QuorumSigs:   sigs,
		rawProtoBody: bytes.Clone(sc.BodyBytes),
	}
	for _, entry := range body.Entries {
		if entry == nil {
			continue
		}
		if entry.CertSerial != 0 {
			c.RevokedSerials = append(c.RevokedSerials, entry.CertSerial)
		}
		if len(entry.NodeId) == NodeIDSize {
			var id [NodeIDSize]byte
			copy(id[:], entry.NodeId)
			c.RevokedNodeIDs = append(c.RevokedNodeIDs, id)
		}
	}
	return c, nil
}

// PolicyEpochFromProto parses and validates a protobuf SignedPolicyEpoch into
// both a cert.PolicyEpoch (bound to rawProtoBody) and the decoded PolicyEpochBody.
func PolicyEpochFromProto(sp *v1alpha1.SignedPolicyEpoch) (*PolicyEpoch, *v1alpha1.PolicyEpochBody, error) {
	if sp == nil || len(sp.BodyBytes) == 0 {
		return nil, nil, ErrInvalidEncoding
	}
	var body v1alpha1.PolicyEpochBody
	if err := body.UnmarshalVT(sp.BodyBytes); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}
	if body.MeshId == "" {
		return nil, nil, ErrInvalidEncoding
	}
	sigs, err := QuorumSigsFromProto(sp.QuorumSignatures)
	if err != nil {
		return nil, nil, err
	}
	rawCopy := bytes.Clone(sp.BodyBytes)
	pe := &PolicyEpoch{
		MeshID:       body.MeshId,
		Epoch:        body.PolicyEpoch,
		IssuedAt:     body.IssuedAtUnix,
		PolicyBytes:  rawCopy,
		PolicyHash:   sha512.Sum512(rawCopy),
		QuorumSigs:   sigs,
		rawProtoBody: bytes.Clone(sp.BodyBytes),
	}
	return pe, &body, nil
}
