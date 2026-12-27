package cert

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const testProtoMeshID = "mesh-ops"

type protoReplicaCertSpec struct {
	replicaID string
	canSignCA bool
	serial    uint64
	notBefore int64
	notAfter  int64
	repPub    []byte
	rootSuite sign.Suite
	rootPriv  []byte
}

func makeSignedProtoReplicaCert(t *testing.T, spec protoReplicaCertSpec) *v1alpha1.SignedReplicaCert {
	t.Helper()
	body, err := (&v1alpha1.ReplicaCertBody{
		MeshId:        testProtoMeshID,
		ReplicaId:     []byte(spec.replicaID),
		SignSuiteId:   uint32(sign.SuiteMLDSA87Ed448),
		PublicKey:     spec.repPub,
		CanSignCa:     spec.canSignCA,
		NotBeforeUnix: spec.notBefore,
		NotAfterUnix:  spec.notAfter,
		Serial:        spec.serial,
	}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT ReplicaCertBody: %v", err)
	}
	digest := ReplicaCertProtoSignDigest(body)
	sig, err := spec.rootSuite.Sign(rand.Reader, spec.rootPriv, digest[:])
	if err != nil {
		t.Fatalf("sign ReplicaCert: %v", err)
	}
	return &v1alpha1.SignedReplicaCert{
		BodyBytes:       body,
		RootSignSuiteId: uint32(spec.rootSuite.ID()),
		RootSignature:   sig,
	}
}

type protoTestPKI struct {
	suite       sign.Suite
	rootPub1    []byte
	rootPriv1   []byte
	rootPub2    []byte
	rootPriv2   []byte
	rep1Pub     []byte
	rep1Priv    []byte
	rep2Pub     []byte
	rep2Priv    []byte
	standbyPub  []byte
	standbyPriv []byte
	now         int64
}

func newProtoTestPKI(t *testing.T) *protoTestPKI {
	t.Helper()
	s := sign.Default()
	gen := func(name string) ([]byte, []byte) {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey %s: %v", name, err)
		}
		return pub, priv
	}
	p := &protoTestPKI{suite: s, now: time.Now().Unix()}
	p.rootPub1, p.rootPriv1 = gen("root1")
	p.rootPub2, p.rootPriv2 = gen("root2")
	p.rep1Pub, p.rep1Priv = gen("rep1")
	p.rep2Pub, p.rep2Priv = gen("rep2")
	p.standbyPub, p.standbyPriv = gen("standby")
	return p
}

func TestVerifyAndConvertTrustBundleRootRotationAndStandby(t *testing.T) {
	pki := newProtoTestPKI(t)
	verified := assertTrustBundlePinAndRotation(t, pki)
	validNC, nodeID, nodePriv := assertNodeCertProtoAndStandbyRejection(t, pki, verified)
	assertEndpointsCRLAndPolicyProto(t, pki, verified, validNC, nodeID, nodePriv)
}

func assertTrustBundlePinAndRotation(t *testing.T, p *protoTestPKI) *ReplicaTrustBundle {
	t.Helper()
	rc1 := makeSignedProtoReplicaCert(t, protoReplicaCertSpec{"rep-1", true, 1, p.now - 60, p.now + 3600, p.rep1Pub, p.suite, p.rootPriv1})
	rc2 := makeSignedProtoReplicaCert(t, protoReplicaCertSpec{"rep-2", true, 2, p.now - 60, p.now + 3600, p.rep2Pub, p.suite, p.rootPriv1})
	rcStandby := makeSignedProtoReplicaCert(t, protoReplicaCertSpec{"rep-standby", false, 3, p.now - 60, p.now + 3600, p.standbyPub, p.suite, p.rootPriv1})

	tbBody1, err := (&v1alpha1.ReplicaTrustBundleBody{
		RootEpoch:                   1,
		MeshId:                      testProtoMeshID,
		RequiredQuorum:              2,
		ActiveVotingReplicaCerts:    []*v1alpha1.SignedReplicaCert{rc1, rc2},
		ActiveStandbyTransportCerts: []*v1alpha1.SignedReplicaCert{rcStandby},
		RootSignSuiteId:             uint32(p.suite.ID()),
		RootPublicKey:               p.rootPub1,
		IssuedAtUnix:                p.now,
	}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT tb1: %v", err)
	}
	d1 := TrustBundleProtoSignDigest(tbBody1)
	sig1, _ := p.suite.Sign(rand.Reader, p.rootPriv1, d1[:])
	tb1 := &v1alpha1.SignedReplicaTrustBundle{
		BodyBytes:       tbBody1,
		RootSignSuiteId: uint32(p.suite.ID()),
		RootSignature:   sig1,
	}

	if _, _, err := VerifyAndConvertTrustBundle(tb1, TrustBundleVerifyParams{
		ExpectedMeshID:    testProtoMeshID,
		PinnedRootPub:     p.rootPub2,
		PinnedRootSuiteID: p.suite.ID(),
		NowUnix:           p.now,
	}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for unpinned root, got %v", err)
	}

	verified, body, err := VerifyAndConvertTrustBundle(tb1, TrustBundleVerifyParams{
		ExpectedMeshID:    testProtoMeshID,
		PinnedRootPub:     p.rootPub1,
		PinnedRootSuiteID: p.suite.ID(),
		NowUnix:           p.now,
	})
	if err != nil {
		t.Fatalf("VerifyAndConvertTrustBundle valid: %v", err)
	}
	if body.RootEpoch != 1 || len(verified.ActiveVotingReplicaCerts) != 2 || len(verified.ActiveStandbyTransportCerts) != 1 {
		t.Fatalf("unexpected verified bundle: %+v", verified)
	}

	assertDualSigRootRotation(t, p)
	return verified
}

func assertDualSigRootRotation(t *testing.T, p *protoTestPKI) {
	t.Helper()
	rc1v2 := makeSignedProtoReplicaCert(t, protoReplicaCertSpec{"rep-1", true, 10, p.now - 60, p.now + 7200, p.rep1Pub, p.suite, p.rootPriv2})
	rc2v2 := makeSignedProtoReplicaCert(t, protoReplicaCertSpec{"rep-2", true, 11, p.now - 60, p.now + 7200, p.rep2Pub, p.suite, p.rootPriv2})
	tbBody2, _ := (&v1alpha1.ReplicaTrustBundleBody{
		RootEpoch:                2,
		MeshId:                   testProtoMeshID,
		RequiredQuorum:           2,
		ActiveVotingReplicaCerts: []*v1alpha1.SignedReplicaCert{rc1v2, rc2v2},
		RootSignSuiteId:          uint32(p.suite.ID()),
		RootPublicKey:            p.rootPub2,
		IssuedAtUnix:             p.now + 1,
	}).MarshalVT()
	d2 := TrustBundleProtoSignDigest(tbBody2)
	newSig, _ := p.suite.Sign(rand.Reader, p.rootPriv2, d2[:])
	prevSig, _ := p.suite.Sign(rand.Reader, p.rootPriv1, d2[:])

	params := TrustBundleVerifyParams{
		ExpectedMeshID:    testProtoMeshID,
		PinnedRootPub:     p.rootPub1,
		PinnedRootSuiteID: p.suite.ID(),
		MinRootEpoch:      1,
		NowUnix:           p.now + 1,
	}
	singleSigRot := &v1alpha1.SignedReplicaTrustBundle{
		BodyBytes:       tbBody2,
		RootSignSuiteId: uint32(p.suite.ID()),
		RootSignature:   newSig,
	}
	if _, _, err := VerifyAndConvertTrustBundle(singleSigRot, params); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for single-sig root rotation, got %v", err)
	}
	dualSigRot := &v1alpha1.SignedReplicaTrustBundle{
		BodyBytes:             tbBody2,
		RootSignSuiteId:       uint32(p.suite.ID()),
		RootSignature:         newSig,
		PreviousRootSignature: prevSig,
	}
	if _, _, err := VerifyAndConvertTrustBundle(dualSigRot, params); err != nil {
		t.Fatalf("expected valid dual-sig root rotation, got %v", err)
	}
}

func assertNodeCertProtoAndStandbyRejection(t *testing.T, p *protoTestPKI, verified *ReplicaTrustBundle) (*NodeCert, [NodeIDSize]byte, []byte) {
	t.Helper()
	nodePub, nodePriv, _ := p.suite.GenerateKey(rand.Reader)
	var nodeID [NodeIDSize]byte
	nodeID[0] = 0x42
	var destHash [DestHashSize]byte
	destHash[0] = 0x99
	ncBody, _ := (&v1alpha1.NodeCertBody{
		MeshId:              testProtoMeshID,
		NodeId:              nodeID[:],
		IdentitySignSuiteId: uint32(p.suite.ID()),
		IdentityPubKey:      nodePub,
		IvnpDestHash:        destHash[:],
		MeshIpv4:            "10.240.0.10",
		NotBeforeUnix:       p.now - 60,
		NotAfterUnix:        p.now + 3600,
		Serial:              1,
	}).MarshalVT()
	ncDigest := NodeCertProtoSignDigest(ncBody)
	s1, _ := p.suite.Sign(rand.Reader, p.rep1Priv, ncDigest[:])
	s2, _ := p.suite.Sign(rand.Reader, p.rep2Priv, ncDigest[:])
	sStandby, _ := p.suite.Sign(rand.Reader, p.standbyPriv, ncDigest[:])

	forgedNC, err := NodeCertFromProto(&v1alpha1.SignedNodeCert{
		BodyBytes: ncBody,
		QuorumSignatures: []*v1alpha1.QuorumSignature{
			{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(p.suite.ID()), Signature: s1},
			{SignerReplicaId: []byte("rep-standby"), SignSuiteId: uint32(p.suite.ID()), Signature: sStandby},
		},
	})
	if err != nil {
		t.Fatalf("NodeCertFromProto forged: %v", err)
	}
	if err := VerifyNodeCert(forgedNC, verified, nil, p.now); !errors.Is(err, ErrUnknownReplica) {
		t.Fatalf("expected ErrUnknownReplica when standby signs NodeCert, got %v", err)
	}

	validNC, err := NodeCertFromProto(&v1alpha1.SignedNodeCert{
		BodyBytes: ncBody,
		QuorumSignatures: []*v1alpha1.QuorumSignature{
			{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(p.suite.ID()), Signature: s1},
			{SignerReplicaId: []byte("rep-2"), SignSuiteId: uint32(p.suite.ID()), Signature: s2},
		},
	})
	if err != nil {
		t.Fatalf("NodeCertFromProto valid: %v", err)
	}
	if err := VerifyNodeCert(validNC, verified, nil, p.now); err != nil {
		t.Fatalf("VerifyNodeCert valid proto cert: %v", err)
	}

	rawCopy := validNC.RawProtoBody()
	if !bytes.Equal(rawCopy, ncBody) {
		t.Fatal("RawProtoBody mismatch")
	}
	rawCopy[0] ^= 0xff
	if err := VerifyNodeCert(validNC, verified, nil, p.now); err != nil {
		t.Fatalf("mutating RawProtoBody copy broke VerifyNodeCert: %v", err)
	}
	return validNC, nodeID, nodePriv
}

func assertEndpointsCRLAndPolicyProto(t *testing.T, p *protoTestPKI, verified *ReplicaTrustBundle, validNC *NodeCert, nodeID [NodeIDSize]byte, nodePriv []byte) {
	t.Helper()
	epBody, _ := (&v1alpha1.NodeEndpointsBody{
		MeshId:        testProtoMeshID,
		NodeId:        nodeID[:],
		Seq:           1,
		ExpiresAtUnix: p.now + 600,
		IvnpDestB32:   "peer.b32.ivnp",
	}).MarshalVT()
	epDigest := NodeEndpointsProtoSignDigest(epBody)
	epSig, _ := p.suite.Sign(rand.Reader, nodePriv, epDigest[:])
	ne, err := NodeEndpointsFromProto(&v1alpha1.SignedNodeEndpoints{
		BodyBytes:   epBody,
		SignSuiteId: uint32(p.suite.ID()),
		Signature:   epSig,
	})
	if err != nil {
		t.Fatalf("NodeEndpointsFromProto: %v", err)
	}
	if err := VerifyNodeEndpoints(ne, validNC, p.now); err != nil {
		t.Fatalf("VerifyNodeEndpoints proto: %v", err)
	}

	crlBody, _ := (&v1alpha1.CRLBody{
		MeshId:       testProtoMeshID,
		CrlEpoch:     1,
		IssuedAtUnix: p.now,
		Entries:      []*v1alpha1.RevokedCertEntry{{CertSerial: 99, NodeId: nodeID[:]}},
	}).MarshalVT()
	crlDigest := CRLProtoSignDigest(crlBody)
	cs1, _ := p.suite.Sign(rand.Reader, p.rep1Priv, crlDigest[:])
	cs2, _ := p.suite.Sign(rand.Reader, p.rep2Priv, crlDigest[:])
	crlObj, err := CRLFromProto(&v1alpha1.SignedCRL{
		BodyBytes: crlBody,
		QuorumSignatures: []*v1alpha1.QuorumSignature{
			{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(p.suite.ID()), Signature: cs1},
			{SignerReplicaId: []byte("rep-2"), SignSuiteId: uint32(p.suite.ID()), Signature: cs2},
		},
	})
	if err != nil {
		t.Fatalf("CRLFromProto: %v", err)
	}
	if err := VerifyCRL(crlObj, verified, p.now); err != nil {
		t.Fatalf("VerifyCRL proto: %v", err)
	}

	peBody, _ := (&v1alpha1.PolicyEpochBody{
		MeshId:       testProtoMeshID,
		PolicyEpoch:  3,
		IssuedAtUnix: p.now,
		Policy:       &v1alpha1.MeshPolicySpec{DefaultAction: "allow"},
	}).MarshalVT()
	peDigest := PolicyEpochProtoSignDigest(peBody)
	ps1, _ := p.suite.Sign(rand.Reader, p.rep1Priv, peDigest[:])
	ps2, _ := p.suite.Sign(rand.Reader, p.rep2Priv, peDigest[:])
	peObj, decodedPE, err := PolicyEpochFromProto(&v1alpha1.SignedPolicyEpoch{
		BodyBytes: peBody,
		QuorumSignatures: []*v1alpha1.QuorumSignature{
			{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(p.suite.ID()), Signature: ps1},
			{SignerReplicaId: []byte("rep-2"), SignSuiteId: uint32(p.suite.ID()), Signature: ps2},
		},
	})
	if err != nil || decodedPE.PolicyEpoch != 3 {
		t.Fatalf("PolicyEpochFromProto: err=%v body=%+v", err, decodedPE)
	}
	if err := VerifyPolicyEpoch(peObj, verified, p.now); err != nil {
		t.Fatalf("VerifyPolicyEpoch proto: %v", err)
	}
}
