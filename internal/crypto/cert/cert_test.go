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
