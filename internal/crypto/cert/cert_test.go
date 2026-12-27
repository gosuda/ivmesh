package cert

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/sign"
)

func setupTestCA(t *testing.T, now int64) (rootPub []byte, tb *ReplicaTrustBundle, rPrivs [][]byte) {
	t.Helper()
	sigSuite := sign.Default()
	rootPub, rootPriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var voters []ReplicaCert
	for _, id := range []string{"r1", "r2", "r3"} {
		pub, priv, err := sigSuite.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rc := ReplicaCert{
			MeshID: "ops", ReplicaID: id, SuiteID: sigSuite.ID(), PubKey: pub,
			CanSignCA: true, NotBefore: now - 60, NotAfter: now + 3600, Serial: uint64(len(voters) + 1),
		}
		if err := SignReplicaCert(rand.Reader, &rc, sigSuite.ID(), rootPriv); err != nil {
			t.Fatal(err)
		}
		voters = append(voters, rc)
		rPrivs = append(rPrivs, priv)
	}
	sPub, _, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	standby := ReplicaCert{
		MeshID: "ops", ReplicaID: "sb1", SuiteID: sigSuite.ID(), PubKey: sPub,
		CanSignCA: false, NotBefore: now - 60, NotAfter: now + 3600, Serial: 99,
	}
	if err := SignReplicaCert(rand.Reader, &standby, sigSuite.ID(), rootPriv); err != nil {
		t.Fatal(err)
	}
	tb = &ReplicaTrustBundle{
		RootEpoch: 1, MeshID: "ops", RequiredQuorum: 2,
		ActiveVotingReplicaCerts:    voters,
		ActiveStandbyTransportCerts: []ReplicaCert{standby},
		NotBefore:                   now - 60, NotAfter: now + 3600,
	}
	if err := SignTrustBundle(rand.Reader, tb, sigSuite.ID(), rootPriv); err != nil {
		t.Fatal(err)
	}
	return rootPub, tb, rPrivs
}

func TestTrustBundleNodeCertEndpointsCRLPolicy(t *testing.T) {
	now := time.Now().Unix()
	sigSuite := sign.Default()
	rootPub, tb, rPrivs := setupTestCA(t, now)

	if err := VerifyTrustBundle(tb, sigSuite.ID(), rootPub, now); err != nil {
		t.Fatalf("VerifyTrustBundle: %v", err)
	}

	nPub, nPriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nodeID [NodeIDSize]byte
	var destHash [DestHashSize]byte
	_, _ = rand.Read(nodeID[:])
	_, _ = rand.Read(destHash[:])

	nc := &NodeCert{
		MeshID: "ops", NodeID: nodeID, IdentitySuiteID: sigSuite.ID(), IdentityPubKey: nPub,
		IVNPDestHash: destHash, MeshIPv4: "10.240.0.10", Tags: []string{"tag:api"},
		ApprovedRoutes: []ApprovedRoute{{CIDR: "10.42.0.0/16", Kind: 0, RoutePriority: 100}},
		NotBefore:      now - 60, NotAfter: now + 3600, Serial: 42, KeyEpoch: 1,
	}
	// Single signature must fail quorum (Qr=2).
	s1, err := SignNodeCert(rand.Reader, nc, "r1", sigSuite.ID(), rPrivs[0])
	if err != nil {
		t.Fatal(err)
	}
	nc.QuorumSigs = []QuorumSignature{s1}
	if err := VerifyNodeCert(nc, tb, nil, now); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum, got %v", err)
	}
	// Duplicate signer must fail.
	nc.QuorumSigs = []QuorumSignature{s1, s1}
	if err := VerifyNodeCert(nc, tb, nil, now); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner, got %v", err)
	}
	// Standby replica must fail.
	nc.QuorumSigs = []QuorumSignature{s1, {SignerReplicaID: "sb1", SuiteID: sigSuite.ID(), Signature: s1.Signature}}
	if err := VerifyNodeCert(nc, tb, nil, now); !errors.Is(err, ErrUnknownReplica) {
		t.Fatalf("expected ErrUnknownReplica, got %v", err)
	}
	// Valid 2-of-3 quorum succeeds.
	s2, err := SignNodeCert(rand.Reader, nc, "r2", sigSuite.ID(), rPrivs[1])
	if err != nil {
		t.Fatal(err)
	}
	nc.QuorumSigs = []QuorumSignature{s1, s2}
	if err := VerifyNodeCert(nc, tb, nil, now); err != nil {
		t.Fatalf("VerifyNodeCert: %v", err)
	}

	// Self-signed NodeEndpoints.
	ne := &NodeEndpoints{
		MeshID: "ops", NodeID: nodeID, Seq: 1, ExpiresAt: now + 300,
		IVNPDestB32: "test.b32.i2p", IVNPRouterInfoWire: []byte("router-info"),
	}
	if err := SignNodeEndpoints(rand.Reader, ne, sigSuite.ID(), nPriv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyNodeEndpoints(ne, nc, now); err != nil {
		t.Fatalf("VerifyNodeEndpoints: %v", err)
	}
	ne.IVNPDestB32 = "tampered.b32.i2p"
	if err := VerifyNodeEndpoints(ne, nc, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered endpoint, got %v", err)
	}

	// CRL revocation check.
	crl := &CRL{MeshID: "ops", CRLEpoch: 1, IssuedAt: now, ExpiresAt: now + 3600, RevokedSerials: []uint64{42}}
	cs1, _ := SignCRL(rand.Reader, crl, "r1", sigSuite.ID(), rPrivs[0])
	cs2, _ := SignCRL(rand.Reader, crl, "r3", sigSuite.ID(), rPrivs[2])
	crl.QuorumSigs = []QuorumSignature{cs1, cs2}
	if err := VerifyCRL(crl, tb, now); err != nil {
		t.Fatalf("VerifyCRL: %v", err)
	}
	if err := VerifyNodeCert(nc, tb, crl, now); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}

	// PolicyEpoch verification.
	pBytes := []byte("policy-v1")
	pe := &PolicyEpoch{MeshID: "ops", Epoch: 1, IssuedAt: now, PolicyHash: sha512.Sum512(pBytes), PolicyBytes: pBytes}
	ps1, _ := SignPolicyEpoch(rand.Reader, pe, "r1", sigSuite.ID(), rPrivs[0])
	ps2, _ := SignPolicyEpoch(rand.Reader, pe, "r2", sigSuite.ID(), rPrivs[1])
	pe.QuorumSigs = []QuorumSignature{ps1, ps2}
	if err := VerifyPolicyEpoch(pe, tb, now); err != nil {
		t.Fatalf("VerifyPolicyEpoch: %v", err)
	}
}

func TestCertRenewalRollbackCRLMeshAndCanonicalUnmarshal(t *testing.T) {
	now := time.Now().Unix()
	sigSuite := sign.Default()
	rootPub, tb, rPrivs := setupTestCA(t, now)

	nPub, _, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nodeID [NodeIDSize]byte
	var destHash [DestHashSize]byte
	_, _ = rand.Read(nodeID[:])
	_, _ = rand.Read(destHash[:])

	issue := func(serial, keyEpoch uint64, notAfter int64) *NodeCert {
		nc := &NodeCert{
			MeshID: "ops", NodeID: nodeID, IdentitySuiteID: sigSuite.ID(), IdentityPubKey: nPub,
			IVNPDestHash: destHash, MeshIPv4: "10.240.0.10", Tags: []string{"tag:api"},
			ApprovedRoutes: []ApprovedRoute{{CIDR: "10.42.0.0/16", Kind: 0, RoutePriority: 100}},
			NotBefore:      now - 60, NotAfter: notAfter, Serial: serial, KeyEpoch: keyEpoch,
		}
		s1, err := SignNodeCert(rand.Reader, nc, "r1", sigSuite.ID(), rPrivs[0])
		if err != nil {
			t.Fatal(err)
		}
		s2, err := SignNodeCert(rand.Reader, nc, "r2", sigSuite.ID(), rPrivs[1])
		if err != nil {
			t.Fatal(err)
		}
		nc.QuorumSigs = []QuorumSignature{s1, s2}
		return nc
	}

	prev := issue(10, 2, now+3600)
	// Same serial and same key epoch -> rollback rejected.
	if err := VerifyNodeCertRenewal(prev, issue(10, 2, now+7200), tb, nil, now); !errors.Is(err, ErrCertRollback) {
		t.Fatalf("expected ErrCertRollback on equal serial/epoch, got %v", err)
	}
	// Lower serial -> rollback rejected.
	if err := VerifyNodeCertRenewal(prev, issue(9, 3, now+7200), tb, nil, now); !errors.Is(err, ErrCertRollback) {
		t.Fatalf("expected ErrCertRollback on lower serial, got %v", err)
	}
	// Shorter NotAfter -> rollback rejected.
	if err := VerifyNodeCertRenewal(prev, issue(11, 2, now+1800), tb, nil, now); !errors.Is(err, ErrCertRollback) {
		t.Fatalf("expected ErrCertRollback on earlier NotAfter, got %v", err)
	}
	// Higher serial with >= NotAfter succeeds.
	if err := VerifyNodeCertRenewal(prev, issue(11, 2, now+3600), tb, nil, now); err != nil {
		t.Fatalf("valid renewal failed: %v", err)
	}
	// Equal serial with higher KeyEpoch succeeds.
	if err := VerifyNodeCertRenewal(prev, issue(10, 3, now+3600), tb, nil, now); err != nil {
		t.Fatalf("valid key-epoch renewal failed: %v", err)
	}

	// VerifyNodeCert must reject CRL for a different mesh.
	otherCRL := &CRL{MeshID: "other-mesh", CRLEpoch: 1, IssuedAt: now, ExpiresAt: now + 3600}
	if err := VerifyNodeCert(prev, tb, otherCRL, now); !errors.Is(err, ErrMeshMismatch) {
		t.Fatalf("expected ErrMeshMismatch for wrong CRL mesh, got %v", err)
	}

	// VerifyTrustBundle rejects huge RequiredQuorum without integer overflow.
	badTB := *tb
	badTB.RequiredQuorum = 0x80000001
	if err := VerifyTrustBundle(&badTB, sigSuite.ID(), rootPub, now); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle on high RequiredQuorum, got %v", err)
	}

	// Canonical binary body round-trip for NodeCert and CRL.
	verifyCertAndCRLCanonicalUnmarshal(t, prev, nodeID, now)
}

func verifyCertAndCRLCanonicalUnmarshal(t *testing.T, prev *NodeCert, nodeID [NodeIDSize]byte, now int64) {
	t.Helper()
	decodedCert, err := UnmarshalNodeCertBody(prev.SigningBytes())
	if err != nil {
		t.Fatalf("UnmarshalNodeCertBody: %v", err)
	}
	if decodedCert.Serial != prev.Serial || decodedCert.MeshID != prev.MeshID || len(decodedCert.ApprovedRoutes) != 1 {
		t.Fatalf("decoded cert mismatch: %+v", decodedCert)
	}
	if _, err := UnmarshalNodeCertBody(append(prev.SigningBytes(), 0x00)); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("expected ErrInvalidEncoding on trailing cert bytes, got %v", err)
	}

	crl := &CRL{
		MeshID: "ops", CRLEpoch: 7, IssuedAt: now, ExpiresAt: now + 3600,
		RevokedSerials: []uint64{10, 20}, RevokedNodeIDs: [][NodeIDSize]byte{nodeID},
	}
	decodedCRL, err := UnmarshalCRLBody(crl.SigningBytes())
	if err != nil {
		t.Fatalf("UnmarshalCRLBody: %v", err)
	}
	if decodedCRL.CRLEpoch != 7 || len(decodedCRL.RevokedSerials) != 2 || len(decodedCRL.RevokedNodeIDs) != 1 {
		t.Fatalf("decoded CRL mismatch: %+v", decodedCRL)
	}
	if _, err := UnmarshalCRLBody(crl.SigningBytes()[:10]); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("expected ErrInvalidEncoding on truncated CRL bytes, got %v", err)
	}
}
