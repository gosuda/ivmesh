// Package cert implements canonical Category 5 certificate, trust bundle,
// endpoint locator, CRL, and policy epoch structures and quorum verification.
package cert

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"slices"

	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	// NodeIDSize is the fixed 16-byte UUID size for nodes.
	NodeIDSize = 16
	// DestHashSize is the fixed 32-byte IVNP destination hash size.
	DestHashSize = 32
	// RouterHashSize is the fixed 32-byte IVNP router hash size.
	RouterHashSize = 32

	// Domain separation prefixes for canonical signing payloads.
	domTrustBundle   = "ivmesh-trust-bundle-v1"
	domReplicaCert   = "ivmesh-replica-cert-v1"
	domNodeCert      = "ivmesh-node-cert-v1"
	domNodeEndpoints = "ivmesh-node-endpoints-v1"
	domCRL           = "ivmesh-crl-v1"
	domPolicyEpoch   = "ivmesh-policy-epoch-v1"
)

var (
	// ErrInvalidSignature indicates a root, replica, quorum, or self-signature failed.
	ErrInvalidSignature = errors.New("cert: invalid signature")
	// ErrInsufficientQuorum indicates fewer than Qr distinct active voting replica signatures.
	ErrInsufficientQuorum = errors.New("cert: insufficient quorum signatures")
	// ErrDuplicateSigner indicates duplicate replica IDs inside quorum signatures.
	ErrDuplicateSigner = errors.New("cert: duplicate quorum signer")
	// ErrUnknownReplica indicates a signer replica is not an active voting replica in the trust bundle.
	ErrUnknownReplica = errors.New("cert: unknown or non-voting replica signer")
	// ErrMeshMismatch indicates a MeshID mismatch against the pinned trust bundle.
	ErrMeshMismatch = errors.New("cert: mesh ID mismatch")
	// ErrExpired indicates a certificate, endpoint, CRL, or bundle is outside its validity window.
	ErrExpired = errors.New("cert: expired or not yet valid")
	// ErrRevoked indicates the node serial or ID appears on the CRL.
	ErrRevoked = errors.New("cert: node revoked")
	// ErrImmutableFieldChanged indicates a renewed NodeCert changed MeshID, NodeID, IdentityPubKey, or IVNPDestHash.
	ErrImmutableFieldChanged = errors.New("cert: immutable identity field changed during renewal")
	// ErrInvalidBundle indicates a malformed trust bundle or invalid quorum threshold.
	ErrInvalidBundle = errors.New("cert: invalid trust bundle")
	// ErrCertRollback indicates a renewed NodeCert rolled back Serial, KeyEpoch, or NotAfter.
	ErrCertRollback = errors.New("cert: certificate renewal rollback detected")
	// ErrInvalidEncoding indicates a malformed canonical binary payload.
	ErrInvalidEncoding = errors.New("cert: malformed canonical encoding")
)

// QuorumSignature pairs a replica identifier with its signature over a canonical payload.
type QuorumSignature struct {
	SignerReplicaID string
	SuiteID         uint16
	Signature       []byte
}

// ReplicaCert authenticates a voting replica (CanSignCA=true) or standby (CanSignCA=false).
type ReplicaCert struct {
	MeshID      string
	ReplicaID   string
	SuiteID     uint16
	PubKey      []byte
	CanSignCA   bool
	NotBefore   int64
	NotAfter    int64
	Serial      uint64
	RootSig     []byte
	RootSuiteID uint16
}

// ReplicaTrustBundle is signed offline by the Mesh Root CA and pins Qr and active replicas.
type ReplicaTrustBundle struct {
	RootEpoch                   uint64
	MeshID                      string
	RequiredQuorum              uint32
	ActiveVotingReplicaCerts    []ReplicaCert
	ActiveStandbyTransportCerts []ReplicaCert
	NotBefore                   int64
	NotAfter                    int64
	RootSuiteID                 uint16
	RootSig                     []byte
}

// ApprovedRoute represents a quorum-certified CIDR grant (subnet route, exit node, or interop zone).
type ApprovedRoute struct {
	CIDR                  string
	Kind                  uint8 // 0=subnet, 1=exit, 2=interop
	ZoneName              string
	NoSNAT                bool
	RoutePriority         uint32
	AllowInteropDowngrade bool
}

// NodeCert is the canonical quorum-signed node certificate replacing X.509.
type NodeCert struct {
	MeshID          string
	NodeID          [NodeIDSize]byte
	IdentitySuiteID uint16
	IdentityPubKey  []byte
	IVNPDestHash    [DestHashSize]byte
	MeshIPv4        string
	MeshIPv6        string
	Tags            []string
	ApprovedRoutes  []ApprovedRoute
	NotBefore       int64
	NotAfter        int64
	Serial          uint64
	KeyEpoch        uint64
	QuorumSigs      []QuorumSignature
	rawProtoBody    []byte
}

// RawProtoBody returns a defensive copy of the canonical vtprotobuf NodeCertBody
// bytes when this certificate was decoded from a protobuf SignedNodeCert.
func (nc *NodeCert) RawProtoBody() []byte {
	if nc == nil || len(nc.rawProtoBody) == 0 {
		return nil
	}
	return bytes.Clone(nc.rawProtoBody)
}

// NodeEndpoints is a node self-signed IVNP transport locator payload.
type NodeEndpoints struct {
	MeshID             string
	NodeID             [NodeIDSize]byte
	Seq                uint64
	ExpiresAt          int64
	IVNPRouterHash     [RouterHashSize]byte
	IVNPDestB32        string
	IVNPRouterInfoWire []byte
	SigSuiteID         uint16
	Signature          []byte
	rawProtoBody       []byte
}

// RawProtoBody returns a defensive copy of the canonical vtprotobuf NodeEndpointsBody
// bytes when this record was decoded from a protobuf SignedNodeEndpoints.
func (ne *NodeEndpoints) RawProtoBody() []byte {
	if ne == nil || len(ne.rawProtoBody) == 0 {
		return nil
	}
	return bytes.Clone(ne.rawProtoBody)
}

// CRL is a quorum-signed monotonic certificate revocation list.
type CRL struct {
	MeshID         string
	CRLEpoch       uint64
	IssuedAt       int64
	ExpiresAt      int64
	RevokedSerials []uint64
	RevokedNodeIDs [][NodeIDSize]byte
	QuorumSigs     []QuorumSignature
	rawProtoBody   []byte
}

// RawProtoBody returns a defensive copy of the canonical vtprotobuf CRLBody
// bytes when this CRL was decoded from a protobuf SignedCRL.
func (c *CRL) RawProtoBody() []byte {
	if c == nil || len(c.rawProtoBody) == 0 {
		return nil
	}
	return bytes.Clone(c.rawProtoBody)
}

// PolicyEpoch is a quorum-signed monotonic snapshot/hash of MeshPolicy.
type PolicyEpoch struct {
	MeshID       string
	Epoch        uint64
	IssuedAt     int64
	PolicyHash   [64]byte
	PolicyBytes  []byte
	QuorumSigs   []QuorumSignature
	rawProtoBody []byte
}

// RawProtoBody returns a defensive copy of the canonical vtprotobuf PolicyEpochBody
// bytes when this policy epoch was decoded from a protobuf SignedPolicyEpoch.
func (p *PolicyEpoch) RawProtoBody() []byte {
	if p == nil || len(p.rawProtoBody) == 0 {
		return nil
	}
	return bytes.Clone(p.rawProtoBody)
}

// Signing helpers.

// SignReplicaCert signs rc using the offline Mesh Root CA private key.
func SignReplicaCert(rand io.Reader, rc *ReplicaCert, rootSuiteID uint16, rootPriv []byte) error {
	s, err := sign.Lookup(rootSuiteID)
	if err != nil {
		return err
	}
	sig, err := s.Sign(rand, rootPriv, rc.signingBytes())
	if err != nil {
		return err
	}
	rc.RootSuiteID = rootSuiteID
	rc.RootSig = sig
	return nil
}

// SignTrustBundle signs tb using the offline Mesh Root CA private key.
func SignTrustBundle(rand io.Reader, tb *ReplicaTrustBundle, rootSuiteID uint16, rootPriv []byte) error {
	s, err := sign.Lookup(rootSuiteID)
	if err != nil {
		return err
	}
	sig, err := s.Sign(rand, rootPriv, tb.signingBytes())
	if err != nil {
		return err
	}
	tb.RootSuiteID = rootSuiteID
	tb.RootSig = sig
	return nil
}

// SignNodeCert produces one replica quorum signature over nc.
func SignNodeCert(rand io.Reader, nc *NodeCert, replicaID string, suiteID uint16, replicaPriv []byte) (QuorumSignature, error) {
	s, err := sign.Lookup(suiteID)
	if err != nil {
		return QuorumSignature{}, err
	}
	sig, err := s.Sign(rand, replicaPriv, nc.SigningBytes())
	if err != nil {
		return QuorumSignature{}, err
	}
	return QuorumSignature{SignerReplicaID: replicaID, SuiteID: suiteID, Signature: sig}, nil
}

// SignCRL produces one replica quorum signature over c.
func SignCRL(rand io.Reader, c *CRL, replicaID string, suiteID uint16, replicaPriv []byte) (QuorumSignature, error) {
	s, err := sign.Lookup(suiteID)
	if err != nil {
		return QuorumSignature{}, err
	}
	sig, err := s.Sign(rand, replicaPriv, c.SigningBytes())
	if err != nil {
		return QuorumSignature{}, err
	}
	return QuorumSignature{SignerReplicaID: replicaID, SuiteID: suiteID, Signature: sig}, nil
}

// SignPolicyEpoch produces one replica quorum signature over p.
func SignPolicyEpoch(rand io.Reader, p *PolicyEpoch, replicaID string, suiteID uint16, replicaPriv []byte) (QuorumSignature, error) {
	s, err := sign.Lookup(suiteID)
	if err != nil {
		return QuorumSignature{}, err
	}
	sig, err := s.Sign(rand, replicaPriv, p.SigningBytes())
	if err != nil {
		return QuorumSignature{}, err
	}
	return QuorumSignature{SignerReplicaID: replicaID, SuiteID: suiteID, Signature: sig}, nil
}

// SignNodeEndpoints self-signs locator info with the node's identity private key.
func SignNodeEndpoints(rand io.Reader, ne *NodeEndpoints, suiteID uint16, nodePriv []byte) error {
	s, err := sign.Lookup(suiteID)
	if err != nil {
		return err
	}
	sig, err := s.Sign(rand, nodePriv, ne.signingBytes())
	if err != nil {
		return err
	}
	ne.SigSuiteID = suiteID
	ne.Signature = sig
	return nil
}

// Verification.

type replicaCheckCtx struct {
	meshID      string
	rootSuiteID uint16
	rs          sign.Suite
	rootPub     []byte
	nowUnix     int64
	seen        map[string]struct{}
}

func verifyReplicaCertList(ctx replicaCheckCtx, replicas []ReplicaCert, wantCanSignCA bool, roleLabel string) error {
	for i := range replicas {
		rc := &replicas[i]
		if rc.MeshID != ctx.meshID {
			return ErrMeshMismatch
		}
		if rc.CanSignCA != wantCanSignCA {
			return fmt.Errorf("%w: %s %q invalid CanSignCA=%v", ErrInvalidBundle, roleLabel, rc.ReplicaID, rc.CanSignCA)
		}
		if _, dup := ctx.seen[rc.ReplicaID]; dup {
			return fmt.Errorf("%w: duplicate %s %q", ErrInvalidBundle, roleLabel, rc.ReplicaID)
		}
		ctx.seen[rc.ReplicaID] = struct{}{}
		if ctx.nowUnix < rc.NotBefore || ctx.nowUnix > rc.NotAfter {
			return ErrExpired
		}
		if rc.RootSuiteID != ctx.rootSuiteID || !ctx.rs.Verify(ctx.rootPub, rc.signingBytes(), rc.RootSig) {
			return ErrInvalidSignature
		}
	}
	return nil
}

// VerifyTrustBundle verifies tb and all embedded replica/standby certs against rootPub.
func VerifyTrustBundle(tb *ReplicaTrustBundle, rootSuiteID uint16, rootPub []byte, nowUnix int64) error {
	if tb == nil || tb.MeshID == "" || tb.RequiredQuorum == 0 {
		return ErrInvalidBundle
	}
	if uint64(tb.RequiredQuorum) > uint64(len(tb.ActiveVotingReplicaCerts)) {
		return fmt.Errorf("%w: Qr=%d > active voting replicas=%d", ErrInvalidBundle, tb.RequiredQuorum, len(tb.ActiveVotingReplicaCerts))
	}
	if tb.RootSuiteID != rootSuiteID {
		return ErrInvalidSignature
	}
	if nowUnix < tb.NotBefore || nowUnix > tb.NotAfter {
		return ErrExpired
	}
	rs, err := sign.Lookup(rootSuiteID)
	if err != nil {
		return err
	}
	ctx := replicaCheckCtx{
		meshID:      tb.MeshID,
		rootSuiteID: rootSuiteID,
		rs:          rs,
		rootPub:     rootPub,
		nowUnix:     nowUnix,
		seen:        make(map[string]struct{}, len(tb.ActiveVotingReplicaCerts)+len(tb.ActiveStandbyTransportCerts)),
	}
	if err := verifyReplicaCertList(ctx, tb.ActiveVotingReplicaCerts, true, "voting replica"); err != nil {
		return err
	}
	if err := verifyReplicaCertList(ctx, tb.ActiveStandbyTransportCerts, false, "standby replica"); err != nil {
		return err
	}
	if !rs.Verify(rootPub, tb.signingBytes(), tb.RootSig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyQuorum verifies at least tb.RequiredQuorum distinct active voting replica signatures over msg.
func VerifyQuorum(tb *ReplicaTrustBundle, msg []byte, sigs []QuorumSignature, nowUnix int64) error {
	if tb == nil || tb.RequiredQuorum == 0 {
		return ErrInvalidBundle
	}
	voting := make(map[string]*ReplicaCert, len(tb.ActiveVotingReplicaCerts))
	for i := range tb.ActiveVotingReplicaCerts {
		rc := &tb.ActiveVotingReplicaCerts[i]
		if rc.CanSignCA {
			voting[rc.ReplicaID] = rc
		}
	}
	seen := make(map[string]struct{}, len(sigs))
	valid := uint32(0)
	for _, qs := range sigs {
		if _, dup := seen[qs.SignerReplicaID]; dup {
			return ErrDuplicateSigner
		}
		seen[qs.SignerReplicaID] = struct{}{}
		rc, ok := voting[qs.SignerReplicaID]
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnknownReplica, qs.SignerReplicaID)
		}
		if nowUnix < rc.NotBefore || nowUnix > rc.NotAfter {
			return ErrExpired
		}
		if qs.SuiteID != rc.SuiteID {
			return ErrInvalidSignature
		}
		s, err := sign.Lookup(rc.SuiteID)
		if err != nil {
			return err
		}
		if !s.Verify(rc.PubKey, msg, qs.Signature) {
			return ErrInvalidSignature
		}
		valid++
	}
	if valid < tb.RequiredQuorum {
		return fmt.Errorf("%w: got %d, need %d", ErrInsufficientQuorum, valid, tb.RequiredQuorum)
	}
	return nil
}

// VerifyNodeCert verifies nc against the pinned trust bundle, optional CRL, and current time.
func VerifyNodeCert(nc *NodeCert, tb *ReplicaTrustBundle, crl *CRL, nowUnix int64) error {
	if nc == nil || tb == nil {
		return ErrInvalidBundle
	}
	if nc.MeshID != tb.MeshID {
		return ErrMeshMismatch
	}
	if nowUnix < nc.NotBefore || nowUnix > nc.NotAfter {
		return ErrExpired
	}
	var signMsg []byte
	if len(nc.rawProtoBody) > 0 {
		d := NodeCertProtoSignDigest(nc.rawProtoBody)
		signMsg = d[:]
	} else {
		signMsg = nc.SigningBytes()
	}
	if err := VerifyQuorum(tb, signMsg, nc.QuorumSigs, nowUnix); err != nil {
		return err
	}
	if crl != nil {
		if crl.MeshID != tb.MeshID {
			return ErrMeshMismatch
		}
		if crl.IsRevoked(nc.Serial, nc.NodeID) {
			return ErrRevoked
		}
	}
	return nil
}

// VerifyNodeCertRenewal checks that renewed keeps immutable identity fields from prev,
// advances Serial/KeyEpoch monotonically without reducing NotAfter, and passes full quorum/CRL verification.
func VerifyNodeCertRenewal(prev, renewed *NodeCert, tb *ReplicaTrustBundle, crl *CRL, nowUnix int64) error {
	if prev == nil || renewed == nil {
		return ErrInvalidBundle
	}
	if prev.MeshID != renewed.MeshID ||
		prev.NodeID != renewed.NodeID ||
		prev.IdentitySuiteID != renewed.IdentitySuiteID ||
		!bytes.Equal(prev.IdentityPubKey, renewed.IdentityPubKey) ||
		prev.IVNPDestHash != renewed.IVNPDestHash {
		return ErrImmutableFieldChanged
	}
	if renewed.NotAfter < prev.NotAfter {
		return ErrCertRollback
	}
	if renewed.Serial < prev.Serial {
		return ErrCertRollback
	}
	if renewed.Serial == prev.Serial && renewed.KeyEpoch <= prev.KeyEpoch {
		return ErrCertRollback
	}
	return VerifyNodeCert(renewed, tb, crl, nowUnix)
}

// VerifyNodeEndpoints verifies a self-signed NodeEndpoints payload against the node's certified key.
func VerifyNodeEndpoints(ne *NodeEndpoints, nc *NodeCert, nowUnix int64) error {
	if ne == nil || nc == nil {
		return ErrInvalidBundle
	}
	if ne.MeshID != nc.MeshID {
		return ErrMeshMismatch
	}
	if ne.NodeID != nc.NodeID {
		return ErrMeshMismatch
	}
	if nowUnix > ne.ExpiresAt {
		return ErrExpired
	}
	if ne.SigSuiteID != nc.IdentitySuiteID {
		return ErrInvalidSignature
	}
	s, err := sign.Lookup(nc.IdentitySuiteID)
	if err != nil {
		return err
	}
	var signMsg []byte
	if len(ne.rawProtoBody) > 0 {
		d := NodeEndpointsProtoSignDigest(ne.rawProtoBody)
		signMsg = d[:]
	} else {
		signMsg = ne.signingBytes()
	}
	if !s.Verify(nc.IdentityPubKey, signMsg, ne.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyCRL verifies c against the pinned trust bundle.
func VerifyCRL(c *CRL, tb *ReplicaTrustBundle, nowUnix int64) error {
	if c == nil || tb == nil {
		return ErrInvalidBundle
	}
	if c.MeshID != tb.MeshID {
		return ErrMeshMismatch
	}
	if len(c.rawProtoBody) > 0 && c.IssuedAt <= 0 {
		return ErrInvalidEncoding
	}
	if nowUnix > c.ExpiresAt {
		return ErrExpired
	}
	var signMsg []byte
	if len(c.rawProtoBody) > 0 {
		d := CRLProtoSignDigest(c.rawProtoBody)
		signMsg = d[:]
	} else {
		signMsg = c.SigningBytes()
	}
	return VerifyQuorum(tb, signMsg, c.QuorumSigs, nowUnix)
}

// IsRevoked returns true if serial or nodeID appears in c.
func (c *CRL) IsRevoked(serial uint64, nodeID [NodeIDSize]byte) bool {
	if c == nil {
		return false
	}
	return slices.Contains(c.RevokedSerials, serial) || slices.Contains(c.RevokedNodeIDs, nodeID)
}

// VerifyPolicyEpoch verifies p against the pinned trust bundle and policy digest.
func VerifyPolicyEpoch(p *PolicyEpoch, tb *ReplicaTrustBundle, nowUnix int64) error {
	if p == nil || tb == nil {
		return ErrInvalidBundle
	}
	if p.MeshID != tb.MeshID {
		return ErrMeshMismatch
	}
	if sha512.Sum512(p.PolicyBytes) != p.PolicyHash {
		return ErrInvalidSignature
	}
	var signMsg []byte
	if len(p.rawProtoBody) > 0 {
		d := PolicyEpochProtoSignDigest(p.rawProtoBody)
		signMsg = d[:]
	} else {
		signMsg = p.SigningBytes()
	}
	return VerifyQuorum(tb, signMsg, p.QuorumSigs, nowUnix)
}

// FindReplicaCert returns the voting or standby cert matching replicaID inside tb.
func FindReplicaCert(tb *ReplicaTrustBundle, replicaID string) (*ReplicaCert, bool) {
	if tb == nil {
		return nil, false
	}
	for i := range tb.ActiveVotingReplicaCerts {
		if tb.ActiveVotingReplicaCerts[i].ReplicaID == replicaID {
			return &tb.ActiveVotingReplicaCerts[i], true
		}
	}
	for i := range tb.ActiveStandbyTransportCerts {
		if tb.ActiveStandbyTransportCerts[i].ReplicaID == replicaID {
			return &tb.ActiveStandbyTransportCerts[i], true
		}
	}
	return nil, false
}
