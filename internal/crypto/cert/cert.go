// Package cert implements canonical Category 5 certificate, trust bundle,
// endpoint locator, CRL, and policy epoch structures and quorum verification.
package cert

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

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
}

// CRL is a quorum-signed monotonic certificate revocation list.
type CRL struct {
	MeshID          string
	CRLEpoch        uint64
	IssuedAt        int64
	ExpiresAt       int64
	RevokedSerials  []uint64
	RevokedNodeIDs  [][NodeIDSize]byte
	QuorumSigs      []QuorumSignature
}

// PolicyEpoch is a quorum-signed monotonic snapshot/hash of MeshPolicy.
type PolicyEpoch struct {
	MeshID      string
	Epoch       uint64
	IssuedAt    int64
	PolicyHash  [64]byte
	PolicyBytes []byte
	QuorumSigs  []QuorumSignature
}

// --- Deterministic canonical encoding helpers ---

type enc struct {
	b bytes.Buffer
}

func (e *enc) u8(v uint8) { e.b.WriteByte(v) }
func (e *enc) boolByte(v bool) {
	if v {
		e.b.WriteByte(1)
	} else {
		e.b.WriteByte(0)
	}
}
func (e *enc) u16(v uint16) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	e.b.Write(buf[:])
}
func (e *enc) u32(v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	e.b.Write(buf[:])
}
func (e *enc) u64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.b.Write(buf[:])
}
func (e *enc) i64(v int64) { e.u64(uint64(v)) }
func (e *enc) bytes(p []byte) {
	e.u32(uint32(len(p)))
	e.b.Write(p)
}
func (e *enc) str(s string) {
	e.u32(uint32(len(s)))
	e.b.WriteString(s)
}
func (e *enc) raw(p []byte) { e.b.Write(p) }

// --- Signing payloads ---

func (rc *ReplicaCert) signingBytes() []byte {
	var e enc
	e.str(domReplicaCert)
	e.str(rc.MeshID)
	e.str(rc.ReplicaID)
	e.u16(rc.SuiteID)
	e.bytes(rc.PubKey)
	e.boolByte(rc.CanSignCA)
	e.i64(rc.NotBefore)
	e.i64(rc.NotAfter)
	e.u64(rc.Serial)
	return e.b.Bytes()
}

func (tb *ReplicaTrustBundle) signingBytes() []byte {
	var e enc
	e.str(domTrustBundle)
	e.u64(tb.RootEpoch)
	e.str(tb.MeshID)
	e.u32(tb.RequiredQuorum)
	e.i64(tb.NotBefore)
	e.i64(tb.NotAfter)
	e.u32(uint32(len(tb.ActiveVotingReplicaCerts)))
	for i := range tb.ActiveVotingReplicaCerts {
		rc := &tb.ActiveVotingReplicaCerts[i]
		e.bytes(rc.signingBytes())
		e.u16(rc.RootSuiteID)
		e.bytes(rc.RootSig)
	}
	e.u32(uint32(len(tb.ActiveStandbyTransportCerts)))
	for i := range tb.ActiveStandbyTransportCerts {
		rc := &tb.ActiveStandbyTransportCerts[i]
		e.bytes(rc.signingBytes())
		e.u16(rc.RootSuiteID)
		e.bytes(rc.RootSig)
	}
	return e.b.Bytes()
}

// SigningBytes returns the canonical byte representation signed by quorum replicas.
func (nc *NodeCert) SigningBytes() []byte {
	var e enc
	e.str(domNodeCert)
	e.str(nc.MeshID)
	e.raw(nc.NodeID[:])
	e.u16(nc.IdentitySuiteID)
	e.bytes(nc.IdentityPubKey)
	e.raw(nc.IVNPDestHash[:])
	e.str(nc.MeshIPv4)
	e.str(nc.MeshIPv6)
	e.u32(uint32(len(nc.Tags)))
	for _, t := range nc.Tags {
		e.str(t)
	}
	e.u32(uint32(len(nc.ApprovedRoutes)))
	for _, r := range nc.ApprovedRoutes {
		e.str(r.CIDR)
		e.u8(r.Kind)
		e.str(r.ZoneName)
		e.boolByte(r.NoSNAT)
		e.u32(r.RoutePriority)
		e.boolByte(r.AllowInteropDowngrade)
	}
	e.i64(nc.NotBefore)
	e.i64(nc.NotAfter)
	e.u64(nc.Serial)
	e.u64(nc.KeyEpoch)
	return e.b.Bytes()
}

// CanonicalBytes serializes the NodeCert including QuorumSigs deterministically
// for use inside handshake and rekey transcripts.
func (nc *NodeCert) CanonicalBytes() []byte {
	var e enc
	e.bytes(nc.SigningBytes())
	sigs := make([]QuorumSignature, len(nc.QuorumSigs))
	copy(sigs, nc.QuorumSigs)
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].SignerReplicaID < sigs[j].SignerReplicaID })
	e.u32(uint32(len(sigs)))
	for _, s := range sigs {
		e.str(s.SignerReplicaID)
		e.u16(s.SuiteID)
		e.bytes(s.Signature)
	}
	return e.b.Bytes()
}

func (ne *NodeEndpoints) signingBytes() []byte {
	var e enc
	e.str(domNodeEndpoints)
	e.str(ne.MeshID)
	e.raw(ne.NodeID[:])
	e.u64(ne.Seq)
	e.i64(ne.ExpiresAt)
	e.raw(ne.IVNPRouterHash[:])
	e.str(ne.IVNPDestB32)
	e.bytes(ne.IVNPRouterInfoWire)
	return e.b.Bytes()
}

// SigningBytes returns the canonical byte representation of the CRL signed by quorum replicas.
func (c *CRL) SigningBytes() []byte {
	var e enc
	e.str(domCRL)
	e.str(c.MeshID)
	e.u64(c.CRLEpoch)
	e.i64(c.IssuedAt)
	e.i64(c.ExpiresAt)
	e.u32(uint32(len(c.RevokedSerials)))
	for _, s := range c.RevokedSerials {
		e.u64(s)
	}
	e.u32(uint32(len(c.RevokedNodeIDs)))
	for i := range c.RevokedNodeIDs {
		e.raw(c.RevokedNodeIDs[i][:])
	}
	return e.b.Bytes()
}

// SummaryDigest returns a SHA-512 summary of the CRL for handshake exchange.
func (c *CRL) SummaryDigest() [32]byte {
	sum := sha512.Sum512(c.SigningBytes())
	var out [32]byte
	copy(out[:], sum[:32])
	return out
}

// SigningBytes returns the canonical byte representation of the PolicyEpoch signed by quorum replicas.
func (p *PolicyEpoch) SigningBytes() []byte {
	var e enc
	e.str(domPolicyEpoch)
	e.str(p.MeshID)
	e.u64(p.Epoch)
	e.i64(p.IssuedAt)
	e.raw(p.PolicyHash[:])
	e.bytes(p.PolicyBytes)
	return e.b.Bytes()
}

// --- Signing helpers ---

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

// --- Verification ---

// VerifyTrustBundle verifies tb and all embedded replica/standby certs against rootPub.
func VerifyTrustBundle(tb *ReplicaTrustBundle, rootSuiteID uint16, rootPub []byte, nowUnix int64) error {
	if tb == nil || tb.MeshID == "" || tb.RequiredQuorum == 0 {
		return ErrInvalidBundle
	}
	if int(tb.RequiredQuorum) > len(tb.ActiveVotingReplicaCerts) {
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
	seen := make(map[string]struct{}, len(tb.ActiveVotingReplicaCerts)+len(tb.ActiveStandbyTransportCerts))
	for i := range tb.ActiveVotingReplicaCerts {
		rc := &tb.ActiveVotingReplicaCerts[i]
		if rc.MeshID != tb.MeshID {
			return ErrMeshMismatch
		}
		if !rc.CanSignCA {
			return fmt.Errorf("%w: voting replica %q lacks CanSignCA", ErrInvalidBundle, rc.ReplicaID)
		}
		if _, dup := seen[rc.ReplicaID]; dup {
			return fmt.Errorf("%w: duplicate replica %q", ErrInvalidBundle, rc.ReplicaID)
		}
		seen[rc.ReplicaID] = struct{}{}
		if nowUnix < rc.NotBefore || nowUnix > rc.NotAfter {
			return ErrExpired
		}
		if rc.RootSuiteID != rootSuiteID || !rs.Verify(rootPub, rc.signingBytes(), rc.RootSig) {
			return ErrInvalidSignature
		}
	}
	for i := range tb.ActiveStandbyTransportCerts {
		rc := &tb.ActiveStandbyTransportCerts[i]
		if rc.MeshID != tb.MeshID {
			return ErrMeshMismatch
		}
		if rc.CanSignCA {
			return fmt.Errorf("%w: standby replica %q must not have CanSignCA", ErrInvalidBundle, rc.ReplicaID)
		}
		if _, dup := seen[rc.ReplicaID]; dup {
			return fmt.Errorf("%w: duplicate standby %q", ErrInvalidBundle, rc.ReplicaID)
		}
		seen[rc.ReplicaID] = struct{}{}
		if nowUnix < rc.NotBefore || nowUnix > rc.NotAfter {
			return ErrExpired
		}
		if rc.RootSuiteID != rootSuiteID || !rs.Verify(rootPub, rc.signingBytes(), rc.RootSig) {
			return ErrInvalidSignature
		}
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
	if err := VerifyQuorum(tb, nc.SigningBytes(), nc.QuorumSigs, nowUnix); err != nil {
		return err
	}
	if crl != nil {
		if crl.IsRevoked(nc.Serial, nc.NodeID) {
			return ErrRevoked
		}
	}
	return nil
}

// VerifyNodeCertRenewal checks that renewed keeps immutable identity fields from prev
// and passes full quorum/CRL verification.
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
	if !s.Verify(nc.IdentityPubKey, ne.signingBytes(), ne.Signature) {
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
	if nowUnix > c.ExpiresAt {
		return ErrExpired
	}
	return VerifyQuorum(tb, c.SigningBytes(), c.QuorumSigs, nowUnix)
}

// IsRevoked returns true if serial or nodeID appears in c.
func (c *CRL) IsRevoked(serial uint64, nodeID [NodeIDSize]byte) bool {
	if c == nil {
		return false
	}
	for _, s := range c.RevokedSerials {
		if s == serial {
			return true
		}
	}
	for i := range c.RevokedNodeIDs {
		if c.RevokedNodeIDs[i] == nodeID {
			return true
		}
	}
	return false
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
	return VerifyQuorum(tb, p.SigningBytes(), p.QuorumSigs, nowUnix)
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
