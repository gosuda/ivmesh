package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

type testReplicaCA struct {
	meshID   string
	rootPub  []byte
	rootPriv []byte
	bundle   *v1alpha1.SignedReplicaTrustBundle
	repCerts []*v1alpha1.SignedReplicaCert
	privs    [][]byte
	ids      [][]byte
}

func newTestReplicaCA(t *testing.T, meshID string) *testReplicaCA {
	t.Helper()
	s := sign.Default()
	rootPub, rootPriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("root GenerateKey: %v", err)
	}
	voting := make([]*v1alpha1.SignedReplicaCert, 3)
	var privs, ids [][]byte
	for i := range 3 {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("replica GenerateKey: %v", err)
		}
		rid := []byte(fmt.Sprintf("rep-%s-%d", meshID, i))
		cb, err := (&v1alpha1.ReplicaCertBody{
			MeshId:        meshID,
			ReplicaId:     rid,
			SignSuiteId:   uint32(s.ID()),
			PublicKey:     pub,
			CanSignCa:     true,
			NotBeforeUnix: 0,
			NotAfterUnix:  1 << 40,
			Serial:        uint64(i + 1),
		}).MarshalVT()
		if err != nil {
			t.Fatalf("MarshalVT ReplicaCertBody: %v", err)
		}
		rcDigest := cert.ReplicaCertProtoSignDigest(cb)
		rcSig, err := s.Sign(rand.Reader, rootPriv, rcDigest[:])
		if err != nil {
			t.Fatalf("Sign ReplicaCert: %v", err)
		}
		voting[i] = &v1alpha1.SignedReplicaCert{
			BodyBytes:       cb,
			RootSignSuiteId: uint32(s.ID()),
			RootSignature:   rcSig,
		}
		privs = append(privs, priv)
		ids = append(ids, rid)
	}
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   meshID,
		RootEpoch:                1,
		RequiredQuorum:           2,
		RootSignSuiteId:          uint32(s.ID()),
		RootPublicKey:            rootPub,
		ActiveVotingReplicaCerts: voting,
		IssuedAtUnix:             1,
	}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT ReplicaTrustBundleBody: %v", err)
	}
	tbDigest := cert.TrustBundleProtoSignDigest(tbBody)
	tbSig, err := s.Sign(rand.Reader, rootPriv, tbDigest[:])
	if err != nil {
		t.Fatalf("Sign TrustBundle: %v", err)
	}
	return &testReplicaCA{
		meshID:   meshID,
		rootPub:  rootPub,
		rootPriv: rootPriv,
		bundle: &v1alpha1.SignedReplicaTrustBundle{
			BodyBytes:       tbBody,
			RootSignSuiteId: uint32(s.ID()),
			RootSignature:   tbSig,
		},
		repCerts: voting,
		privs:    privs,
		ids:      ids,
	}
}

func (ca *testReplicaCA) signNodeCert(t *testing.T, cb *v1alpha1.NodeCertBody, signerIdxs ...int) *v1alpha1.SignedNodeCert {
	t.Helper()
	bodyBytes, err := cb.MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT NodeCertBody: %v", err)
	}
	digest := cert.NodeCertProtoSignDigest(bodyBytes)
	s := sign.Default()
	sigs := make([]*v1alpha1.QuorumSignature, 0, len(signerIdxs))
	for _, idx := range signerIdxs {
		sig, err := s.Sign(rand.Reader, ca.privs[idx], digest[:])
		if err != nil {
			t.Fatalf("Sign cert: %v", err)
		}
		sigs = append(sigs, &v1alpha1.QuorumSignature{
			SignerReplicaId: ca.ids[idx],
			SignSuiteId:     uint32(s.ID()),
			Signature:       sig,
		})
	}
	return &v1alpha1.SignedNodeCert{
		BodyBytes:        bodyBytes,
		QuorumSignatures: sigs,
	}
}

func (ca *testReplicaCA) sealPendingSpecs(t *testing.T, sm *statemachine.StateMachine, submitFn SubmitFunc) {
	t.Helper()
	s := sign.Default()
	for _, p := range sm.UnsealedSpecs() {
		if p.MeshID != ca.meshID {
			continue
		}
		var items []*v1alpha1.SignatureInstallItem
		for _, idx := range []int{0, 1} {
			sig, err := s.Sign(rand.Reader, ca.privs[idx], p.Spec.DigestSha512)
			if err != nil {
				t.Fatalf("Sign pending spec: %v", err)
			}
			items = append(items, &v1alpha1.SignatureInstallItem{
				Kind:                p.Spec.Kind,
				TargetId:            p.Spec.TargetId,
				TargetEpochOrSerial: p.Spec.SerialOrEpoch,
				DigestSha512:        p.Spec.DigestSha512,
				Signature: &v1alpha1.QuorumSignature{
					SignerReplicaId: ca.ids[idx],
					SignSuiteId:     uint32(s.ID()),
					Signature:       sig,
				},
			})
		}
		raw, _ := (&v1alpha1.ControlCommandBatch{
			Commands: []*v1alpha1.ControlCommand{{
				MeshId: ca.meshID,
				Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
					SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{Items: items},
				},
			}},
		}).MarshalVT()
		if _, err := submitFn(context.Background(), statemachine.OpControlBatch, raw); err != nil {
			t.Fatalf("sealPendingSpecs submit: %v", err)
		}
	}
}

func makeSignedInitialEndpoints(t *testing.T, meshID string, nodeID []byte, s sign.Suite, priv []byte) *v1alpha1.SignedNodeEndpoints {
	t.Helper()
	body, err := (&v1alpha1.NodeEndpointsBody{
		MeshId:        meshID,
		NodeId:        nodeID,
		Seq:           1,
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		IvnpDestB32:   "init.b32.ivnp",
	}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT endpoints: %v", err)
	}
	sig, err := s.Sign(rand.Reader, priv, statemachine.NodeEndpointsSignBytes(body))
	if err != nil {
		t.Fatalf("Sign endpoints: %v", err)
	}
	return &v1alpha1.SignedNodeEndpoints{
		BodyBytes:   body,
		SignSuiteId: uint32(s.ID()),
		Signature:   sig,
	}
}

func newTestSM(t *testing.T) (*statemachine.StateMachine, SubmitFunc) {
	t.Helper()
	sm, err := statemachine.New(statemachine.Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("statemachine.New: %v", err)
	}
	var opMu sync.Mutex
	var opCounter uint64
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	submitFn := func(_ context.Context, op protocol.Operation, body []byte) ([]byte, error) {
		opMu.Lock()
		defer opMu.Unlock()
		opCounter++
		n, err := sm.Commit(replication.CommitInput{
			Operation: op,
			Body:      body,
			Timestamp: uint64(time.Now().UnixNano()),
			Op:        protocol.Op(opCounter),
		}, 0, replyBuf)
		if err != nil {
			return nil, err
		}
		out := make([]byte, n)
		copy(out, replyBuf[:n])
		return out, nil
	}
	return sm, submitFn
}

func doHandshakeEnroll(t *testing.T, baseURL string) (*controlcrypto.Session, [controlcrypto.SessionIDSize]byte, error) {
	t.Helper()
	const meshID = "ops"
	k := kem.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		http.DefaultClient,
		baseURL+v1alpha1.ProcedureControlAuthHandshake,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	resp, err := hsClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL,
		MeshId:            meshID,
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
	}))
	if err != nil {
		return nil, [controlcrypto.SessionIDSize]byte{}, err
	}
	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, resp.Msg.CiphertextClassical, resp.Msg.CiphertextPq)
	if err != nil {
		t.Fatalf("DecapsulateSplit: %v", err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], resp.Msg.SessionId)
	ms := controlcrypto.DeriveMasterSecret(controlcrypto.MasterSecretParams{
		ProtocolVersion: v1alpha1.ProtocolVersion,
		AuthMode:        uint32(v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL),
		MeshID:          meshID,
		SessionID:       sid,
		KEMSuiteID:      k.ID(),
		AEADSuiteID:     uint16(resp.Msg.SelectedAead),
		ClientNonce:     nonce,
		SSClassical:     ssC,
		SSPQ:            ssPQ,
		ExpiresAtUnix:   resp.Msg.ExpiresAtUnix,
	})
	sess, err := controlcrypto.NewSession(sid, uint16(resp.Msg.SelectedAead), ms, controlcrypto.AuthModeEnroll, false)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess, sid, nil
}

type nodeHandshakeInput struct {
	httpCli  *http.Client
	baseURL  string
	meshID   string
	certMsg  *v1alpha1.SignedNodeCert
	nodePriv []byte
	repPub   []byte
}

func doHandshakeNode(
	t *testing.T,
	baseURL string,
	certMsg *v1alpha1.SignedNodeCert,
	nodePriv []byte,
	repPub []byte,
) (*controlcrypto.Session, [controlcrypto.SessionIDSize]byte, error) {
	t.Helper()
	return doHandshakeNodeWithInput(t, nodeHandshakeInput{
		httpCli:  http.DefaultClient,
		baseURL:  baseURL,
		meshID:   "ops",
		certMsg:  certMsg,
		nodePriv: nodePriv,
		repPub:   repPub,
	})
}

func doHandshakeNodeWithInput(t *testing.T, in nodeHandshakeInput) (*controlcrypto.Session, [controlcrypto.SessionIDSize]byte, error) {
	t.Helper()
	k := kem.Default()
	s := sign.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	var cSig []byte
	if len(in.nodePriv) > 0 {
		cSig, err = s.Sign(rand.Reader, in.nodePriv, controlcrypto.HandshakeClientSignBytes(controlcrypto.HandshakeClientSignInput{
			ProtocolVersion: v1alpha1.ProtocolVersion,
			AuthMode:        uint32(v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE),
			MeshID:          in.meshID,
			KEMSuiteID:      k.ID(),
			OfferedAEADs:    []uint16{uint16(v1alpha1.AEADSuiteXChaCha20Poly1305)},
			ClientNonce:     nonce,
			EpkC:            eKP.PubClassical,
			EpkPQ:           eKP.PubPQ,
		}))
		if err != nil {
			t.Fatalf("client Sign: %v", err)
		}
	}
	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		in.httpCli,
		in.baseURL+v1alpha1.ProcedureControlAuthHandshake,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	resp, err := hsClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE,
		MeshId:            in.meshID,
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteXChaCha20Poly1305)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
		NodeCert:          in.certMsg,
		ClientSignature:   cSig,
	}))
	if err != nil {
		return nil, [controlcrypto.SessionIDSize]byte{}, err
	}
	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, resp.Msg.CiphertextClassical, resp.Msg.CiphertextPq)
	if err != nil {
		t.Fatalf("DecapsulateSplit: %v", err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], resp.Msg.SessionId)
	ms := controlcrypto.DeriveMasterSecret(controlcrypto.MasterSecretParams{
		ProtocolVersion: v1alpha1.ProtocolVersion,
		AuthMode:        uint32(v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE),
		MeshID:          in.meshID,
		SessionID:       sid,
		KEMSuiteID:      k.ID(),
		AEADSuiteID:     uint16(resp.Msg.SelectedAead),
		ClientNonce:     nonce,
		SSClassical:     ssC,
		SSPQ:            ssPQ,
		ExpiresAtUnix:   resp.Msg.ExpiresAtUnix,
	})
	if len(in.repPub) > 0 && resp.Msg.ReplicaCert != nil {
		repInput := controlcrypto.HandshakeReplicaSignBytes(controlcrypto.HandshakeReplicaSignInput{
			ProtocolVersion:      v1alpha1.ProtocolVersion,
			AuthMode:             uint32(v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE),
			MeshID:               in.meshID,
			SessionID:            sid,
			KEMSuiteID:           k.ID(),
			SelectedAEAD:         uint16(resp.Msg.SelectedAead),
			ClientNonce:          nonce,
			EpkC:                 eKP.PubClassical,
			EpkPQ:                eKP.PubPQ,
			CtC:                  resp.Msg.CiphertextClassical,
			CtPQ:                 resp.Msg.CiphertextPq,
			ReplicaCertBodyBytes: resp.Msg.ReplicaCert.BodyBytes,
			ExpiresAtUnix:        resp.Msg.ExpiresAtUnix,
		})
		if !s.Verify(in.repPub, repInput, resp.Msg.ReplicaSignature) {
			t.Fatal("replica signature verify failed")
		}
	}
	sess, err := controlcrypto.NewSession(sid, uint16(resp.Msg.SelectedAead), ms, controlcrypto.AuthModeNode, false)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess, sid, nil
}

func callEncryptedUnary(
	t *testing.T,
	baseURL, procedure string,
	sess *controlcrypto.Session,
	sid [controlcrypto.SessionIDSize]byte,
	reqPT []byte,
) ([]byte, error) {
	t.Helper()
	cli := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		baseURL+procedure,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	ef, err := sess.SealC2S(procedure, reqPT)
	if err != nil {
		t.Fatalf("SealC2S: %v", err)
	}
	resp, err := cli.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  ef.SessionID[:],
		Seq:        ef.Seq,
		Ciphertext: ef.Ciphertext,
	}))
	if err != nil {
		return nil, err
	}
	return sess.OpenS2CUnary(procedure, ef.Seq, controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        resp.Msg.Seq,
		Ciphertext: resp.Msg.Ciphertext,
	})
}

func TestControlServerHandshakeEnvelopeAndSyncStream(t *testing.T) {
	sm, submitFn := newTestSM(t)
	defer sm.Close()

	ca := newTestReplicaCA(t, "ops")
	pakHashSum := sha512.Sum512([]byte("ops-enroll-pak"))
	pakHash := pakHashSum[:]

	createBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{1}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: ca.bundle,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{9}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
					CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
						KeyHash:       pakHash,
						CreatedBy:     "admin",
						Reusable:      false,
						ExpiresAtNano: time.Now().Add(time.Hour).UnixNano(),
					},
				},
			},
		},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, createBatch); err != nil {
		t.Fatalf("CreateMesh+PAK: %v", err)
	}

	s := sign.Default()
	repPub, repPriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("replica GenerateKey: %v", err)
	}
	nodePub, nodePriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("node GenerateKey: %v", err)
	}
	nodeID := bytes.Repeat([]byte{0x42}, 16)

	freshness := statemachine.NewStandbyFreshness(5*time.Second, 64)
	freshness.ObservePrimaryFrame()

	ctrl, err := NewControlServer(Config{
		StateMachine: sm,
		Submit:       submitFn,
		Freshness:    freshness,
		ReplicaSnapshot: func() replication.ReplicaSnapshot {
			return replication.ReplicaSnapshot{Status: replication.StatusNormal}
		},
		ReplicaMetrics: func() replication.ReplicaMetricSnapshot {
			return replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0}
		},
		IsPrimary:          func() bool { return true },
		ReplicaCert:        ca.repCerts[0],
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: ca.privs[0],
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	defer ctrl.CloseSessions()

	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	runEnrollPhaseChecks(t, &enrollPhaseFixture{
		baseURL:  ts.URL,
		suite:    s,
		nodeID:   nodeID,
		nodePub:  nodePub,
		nodePriv: nodePriv,
		pakHash:  pakHash,
	})
	var rep0Body v1alpha1.ReplicaCertBody
	_ = rep0Body.UnmarshalVT(ca.repCerts[0].BodyBytes)
	runNodeReadAndSyncChecks(t, &nodeReadSyncFixture{
		baseURL:  ts.URL,
		ca:       ca,
		suite:    s,
		nodeID:   nodeID,
		nodePub:  nodePub,
		nodePriv: nodePriv,
		repPub:   rep0Body.PublicKey,
	})
	_ = repPub
	_ = repPriv
}

type nodeReadSyncFixture struct {
	baseURL  string
	ca       *testReplicaCA
	suite    sign.Suite
	nodeID   []byte
	nodePub  []byte
	nodePriv []byte
	repPub   []byte
}

type enrollPhaseFixture struct {
	baseURL  string
	suite    sign.Suite
	nodeID   []byte
	nodePub  []byte
	nodePriv []byte
	pakHash  []byte
}

func runEnrollPhaseChecks(t *testing.T, fx *enrollPhaseFixture) {
	t.Helper()
	enrollSess, sid, err := doHandshakeEnroll(t, fx.baseURL)
	if err != nil {
		t.Fatalf("Enroll Handshake: %v", err)
	}
	defer enrollSess.Close()

	if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlSubmitBatch, enrollSess, sid, []byte("nope")); err == nil {
		t.Fatal("expected AuthModeEnroll to reject SubmitBatch")
	}

	enrollBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{2}, 16),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              fx.nodeID,
					Hostname:            "web-1",
					IdentitySignSuiteId: uint32(fx.suite.ID()),
					IdentityPubKey:      fx.nodePub,
					PreAuthKeyHash:      fx.pakHash,
					LeaseTtlSeconds:     3600,
					InitialEndpoints:    makeSignedInitialEndpoints(t, "ops", fx.nodeID, fx.suite, fx.nodePriv),
				},
			},
		}},
	}).MarshalVT()
	ptEnr, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlEnroll, enrollSess, sid, enrollBatch)
	if err != nil {
		t.Fatalf("Enroll RPC failed: %v", err)
	}
	var enrRep v1alpha1.ControlCommandBatchReply
	if err := enrRep.UnmarshalVT(ptEnr); err != nil || enrRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("unexpected Enroll reply: err=%v rep=%v", err, &enrRep)
	}
}

func runNodeReadAndSyncChecks(t *testing.T, fx *nodeReadSyncFixture) {
	t.Helper()
	signedCert := fx.ca.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              fx.nodeID,
		IdentitySignSuiteId: uint32(fx.suite.ID()),
		IdentityPubKey:      fx.nodePub,
		NotBeforeUnix:       time.Now().Add(-time.Minute).Unix(),
		NotAfterUnix:        time.Now().Add(time.Hour).Unix(),
		Serial:              1,
	}, 0, 1)

	nodeSess, sid2, err := doHandshakeNode(t, fx.baseURL, signedCert, fx.nodePriv, fx.repPub)
	if err != nil {
		t.Fatalf("Node Handshake: %v", err)
	}
	defer nodeSess.Close()

	linReqBytes, _ := (&v1alpha1.LinearizableReadRequest{MeshId: "ops"}).MarshalVT()
	ptLin, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlLinearizableRead, nodeSess, sid2, linReqBytes)
	if err != nil {
		t.Fatalf("LinearizableRead: %v", err)
	}
	var linRep v1alpha1.LinearizableReadReply
	if err := linRep.UnmarshalVT(ptLin); err != nil || linRep.ClusterOp == 0 || linRep.MeshRevision == 0 {
		t.Fatalf("bad LinearizableReadReply: err=%v op=%d rev=%d", err, linRep.ClusterOp, linRep.MeshRevision)
	}

	delta := receiveFirstSyncDelta(t, fx.baseURL, fx.nodeID, nodeSess, sid2)
	if !delta.FullResync || len(delta.NodesAdded) != 1 {
		t.Fatalf("unexpected initial delta: full=%v nodes=%d", delta.FullResync, len(delta.NodesAdded))
	}
}

func receiveFirstSyncDelta(
	t *testing.T,
	baseURL string,
	nodeID []byte,
	sess *controlcrypto.Session,
	sid [controlcrypto.SessionIDSize]byte,
) *v1alpha1.MeshDelta {
	t.Helper()
	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		baseURL+v1alpha1.ProcedureControlSyncStream,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	subReqBytes, err := (&v1alpha1.SyncStreamRequest{MeshId: "ops", NodeId: nodeID}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT SyncStreamRequest: %v", err)
	}
	efSub, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
	if err != nil {
		t.Fatalf("SealC2S: %v", err)
	}
	sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher: %v", err)
	}
	defer sc.Close()

	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer scancel()
	stream, err := streamClient.CallServerStream(sctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efSub.SessionID[:], Seq: efSub.Seq, Ciphertext: efSub.Ciphertext,
	}))
	if err != nil {
		t.Fatalf("CallServerStream: %v", err)
	}
	defer stream.Close()
	return readStreamDelta(t, stream, sc, sid)
}

func TestControlServerAuthModeNodeCertVerification(t *testing.T) {
	sm, submitFn := newTestSM(t)
	defer sm.Close()

	ca := newTestReplicaCA(t, "ops")
	s := sign.Default()
	_, repPriv, _ := s.GenerateKey(rand.Reader)
	nodePub, nodePriv, _ := s.GenerateKey(rand.Reader)
	unapprovedPub, unapprovedPriv, _ := s.GenerateKey(rand.Reader)
	roguePub, roguePriv, _ := s.GenerateKey(rand.Reader)

	nodeID := bytes.Repeat([]byte{0x11}, 16)
	unapprovedID := bytes.Repeat([]byte{0x22}, 16)
	unenrolledID := bytes.Repeat([]byte{0x33}, 16)

	seedBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{1}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: ca.bundle,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{2}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              nodeID,
						Hostname:            "approved-node",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      nodePub,
						LeaseTtlSeconds:     3600,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{3}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:                unapprovedID,
						Hostname:              "pending-node",
						IdentitySignSuiteId:   uint32(s.ID()),
						IdentityPubKey:        unapprovedPub,
						RequireManualApproval: true,
						LeaseTtlSeconds:       3600,
					},
				},
			},
		},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, seedBatch); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ca.sealPendingSpecs(t, sm, submitFn)

	ctrl, err := NewControlServer(Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: repPriv,
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	defer ctrl.CloseSessions()
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	now := time.Now()
	validBody := &v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              nodeID,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      nodePub,
		NotBeforeUnix:       now.Add(-time.Minute).Unix(),
		NotAfterUnix:        now.Add(time.Hour).Unix(),
		Serial:              10,
	}

	// 1. Unsigned self-asserted cert (empty QuorumSignatures) MUST fail.
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, validBody), nodePriv, nil); err == nil {
		t.Fatal("expected unsigned NodeCert to be rejected")
	}

	// 2. Insufficient quorum (1 < Qr=2) MUST fail.
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, validBody, 0), nodePriv, nil); err == nil {
		t.Fatal("expected single-replica cert (< Qr=2) to be rejected")
	}

	// 3. Duplicate signer ([0, 0]) MUST fail.
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, validBody, 0, 0), nodePriv, nil); err == nil {
		t.Fatal("expected duplicate signer cert to be rejected")
	}

	// 4. Expired cert MUST fail.
	expiredBody := validBody.CloneVT()
	expiredBody.NotBeforeUnix = now.Add(-2 * time.Hour).Unix()
	expiredBody.NotAfterUnix = now.Add(-time.Minute).Unix()
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, expiredBody, 0, 1), nodePriv, nil); err == nil {
		t.Fatal("expected expired cert to be rejected")
	}

	// 5. Not-yet-valid cert MUST fail.
	futureBody := validBody.CloneVT()
	futureBody.NotBeforeUnix = now.Add(time.Hour).Unix()
	futureBody.NotAfterUnix = now.Add(2 * time.Hour).Unix()
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, futureBody, 0, 1), nodePriv, nil); err == nil {
		t.Fatal("expected future cert to be rejected")
	}

	// 6. Unapproved node MUST fail even with valid quorum-signed cert.
	unappCert := ca.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              unapprovedID,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      unapprovedPub,
		NotBeforeUnix:       now.Add(-time.Minute).Unix(),
		NotAfterUnix:        now.Add(time.Hour).Unix(),
		Serial:              11,
	}, 0, 1)
	if _, _, err := doHandshakeNode(t, ts.URL, unappCert, unapprovedPriv, nil); err == nil {
		t.Fatal("expected unapproved node to be rejected")
	}

	// 7. Unenrolled node MUST fail even with valid quorum-signed cert.
	unenrCert := ca.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              unenrolledID,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      roguePub,
		NotBeforeUnix:       now.Add(-time.Minute).Unix(),
		NotAfterUnix:        now.Add(time.Hour).Unix(),
		Serial:              12,
	}, 0, 1)
	if _, _, err := doHandshakeNode(t, ts.URL, unenrCert, roguePriv, nil); err == nil {
		t.Fatal("expected unenrolled node to be rejected")
	}

	// 8. Mismatched identity public key MUST fail.
	mismatchBody := validBody.CloneVT()
	mismatchBody.IdentityPubKey = roguePub
	if _, _, err := doHandshakeNode(t, ts.URL, ca.signNodeCert(t, mismatchBody, 0, 1), roguePriv, nil); err == nil {
		t.Fatal("expected mismatched identity pubkey to be rejected")
	}

	// 9. Valid quorum-signed cert for enrolled+approved node MUST succeed.
	validCert := ca.signNodeCert(t, validBody, 0, 1)
	sess, _, err := doHandshakeNode(t, ts.URL, validCert, nodePriv, nil)
	if err != nil {
		t.Fatalf("expected valid cert to succeed, got: %v", err)
	}
	sess.Close()

	// 10. Revoking the node MUST cause subsequent handshakes to be rejected.
	revBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_RevokeNode{
				RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: nodeID, Reason: "compromised"},
			},
		}},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, revBatch); err != nil {
		t.Fatalf("RevokeNode: %v", err)
	}
	if _, _, err := doHandshakeNode(t, ts.URL, validCert, nodePriv, nil); err == nil {
		t.Fatal("expected revoked node cert to be rejected")
	}
}

func TestControlServerSessionAuthzTenantAndACLStream(t *testing.T) {
	sm, submitFn := newTestSM(t)
	defer sm.Close()

	caOps := newTestReplicaCA(t, "ops")
	caOther := newTestReplicaCA(t, "other")
	s := sign.Default()
	_, repPriv, _ := s.GenerateKey(rand.Reader)

	apiPub, apiPriv, _ := s.GenerateKey(rand.Reader)
	dbPub, _, _ := s.GenerateKey(rand.Reader)
	isoPub, isoPriv, _ := s.GenerateKey(rand.Reader)
	adminPub, adminPriv, _ := s.GenerateKey(rand.Reader)

	apiID := bytes.Repeat([]byte{0xA1}, 16)
	dbID := bytes.Repeat([]byte{0xB2}, 16)
	isoID := bytes.Repeat([]byte{0xC3}, 16)
	adminID := bytes.Repeat([]byte{0xAD}, 16)

	seedBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{1}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: caOps.bundle,
						InitialPolicy: &v1alpha1.MeshPolicySpec{
							DefaultAction: "deny",
							Rules: []*v1alpha1.PolicyRule{
								{Id: "api-db", Src: []string{"tag:api"}, Dst: []string{"tag:db"}, Action: "allow"},
							},
						},
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{2}, 16),
				MeshId:          "other",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.241.0.0/16"},
						TrustBundle: caOther.bundle,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{3}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              apiID,
						Hostname:            "node-api",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      apiPub,
						RequestedTags:       []string{"api"},
						LeaseTtlSeconds:     3600,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{4}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              dbID,
						Hostname:            "node-db",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      dbPub,
						RequestedTags:       []string{"db"},
						LeaseTtlSeconds:     3600,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{5}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              isoID,
						Hostname:            "node-iso",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      isoPub,
						RequestedTags:       []string{"isolated"},
						LeaseTtlSeconds:     3600,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{6}, 16),
				MeshId:          "ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              adminID,
						Hostname:            "node-admin",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      adminPub,
						RequestedTags:       []string{"admin"},
						LeaseTtlSeconds:     3600,
					},
				},
			},
		},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, seedBatch); err != nil {
		t.Fatalf("seed: %v", err)
	}
	caOps.sealPendingSpecs(t, sm, submitFn)

	ctrl, err := NewControlServer(Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: repPriv,
		OIDCVerifier: func(_ context.Context, token string) (string, []string, error) {
			if token == "good-oidc-token" {
				return "user-alice", []string{"eng"}, nil
			}
			return "", nil, errors.New("invalid oidc token")
		},
		AdminNodeAuthorizer: func(meshID string, nodeID []byte, _ *v1alpha1.NodeCertBody) bool {
			return meshID == "ops" && bytes.Equal(nodeID, adminID)
		},
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	defer ctrl.CloseSessions()
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	assertEnrollFailClosedAndIsolation(t, ts.URL, s)

	now := time.Now()
	apiCert := caOps.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId: "ops", NodeId: apiID, IdentitySignSuiteId: uint32(s.ID()), IdentityPubKey: apiPub,
		NotBeforeUnix: now.Add(-time.Minute).Unix(), NotAfterUnix: now.Add(time.Hour).Unix(), Serial: 1,
	}, 0, 1)
	apiSess, apiSID, err := doHandshakeNode(t, ts.URL, apiCert, apiPriv, nil)
	if err != nil {
		t.Fatalf("api handshake: %v", err)
	}
	defer apiSess.Close()

	authzFx := &authzTestFixture{
		baseURL:  ts.URL,
		sm:       sm,
		submitFn: submitFn,
		caOps:    caOps,
		suite:    s,
		apiSess:  apiSess,
		apiSID:   apiSID,
		apiID:    apiID,
		dbID:     dbID,
		isoID:    isoID,
		adminID:  adminID,
		apiPriv:  apiPriv,
		isoPriv:  isoPriv,
		now:      now,
	}
	authzFx.assertNodeSessionAuthz(t)

	adminCert := caOps.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId: "ops", NodeId: adminID, IdentitySignSuiteId: uint32(s.ID()), IdentityPubKey: adminPub,
		NotBeforeUnix: now.Add(-time.Minute).Unix(), NotAfterUnix: now.Add(time.Hour).Unix(), Serial: 99,
	}, 0, 1)
	adminSess, adminSID, err := doHandshakeNode(t, ts.URL, adminCert, adminPriv, nil)
	if err != nil {
		t.Fatalf("admin handshake: %v", err)
	}
	defer adminSess.Close()
	authzFx.adminSess = adminSess
	authzFx.adminSID = adminSID

	setFmt, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body:   &v1alpha1.ControlCommand_SetFormatVersion{SetFormatVersion: &v1alpha1.SetFormatVersionCmd{FormatVersion: 1}},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, ts.URL, v1alpha1.ProcedureControlSubmitBatch, adminSess, adminSID, setFmt); err != nil {
		t.Fatalf("expected admin session SetFormatVersion to succeed, got: %v", err)
	}

	authzFx.assertACLFilteredSyncStream(t)
}

type authzTestFixture struct {
	baseURL   string
	sm        *statemachine.StateMachine
	submitFn  SubmitFunc
	caOps     *testReplicaCA
	suite     sign.Suite
	apiSess   *controlcrypto.Session
	apiSID    [controlcrypto.SessionIDSize]byte
	adminSess *controlcrypto.Session
	adminSID  [controlcrypto.SessionIDSize]byte
	apiID     []byte
	dbID      []byte
	isoID     []byte
	adminID   []byte
	apiPriv   []byte
	isoPriv   []byte
	now       time.Time
}

func assertEnrollFailClosedAndIsolation(t *testing.T, baseURL string, s sign.Suite) {
	t.Helper()
	enrSess, enrSID, err := doHandshakeEnroll(t, baseURL)
	if err != nil {
		t.Fatalf("enroll handshake: %v", err)
	}
	defer enrSess.Close()

	newNodePub, newNodePriv, _ := s.GenerateKey(rand.Reader)
	noAuthEnr, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{0x50}, 16),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              bytes.Repeat([]byte{0x50}, 16),
					Hostname:            "bypass-attempt",
					UserId:              "alice",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      newNodePub,
					InitialEndpoints:    makeSignedInitialEndpoints(t, "ops", bytes.Repeat([]byte{0x50}, 16), s, newNodePriv),
				},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, baseURL, v1alpha1.ProcedureControlEnroll, enrSess, enrSID, noAuthEnr); err == nil {
		t.Fatal("expected enroll without PAK or oidc: token to fail closed")
	}

	crossMeshEnr, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{0x51}, 16),
			MeshId:          "other",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              bytes.Repeat([]byte{0x51}, 16),
					Hostname:            "cross-mesh",
					UserId:              "oidc:good-oidc-token",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      newNodePub,
					InitialEndpoints:    makeSignedInitialEndpoints(t, "other", bytes.Repeat([]byte{0x51}, 16), s, newNodePriv),
				},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, baseURL, v1alpha1.ProcedureControlEnroll, enrSess, enrSID, crossMeshEnr); err == nil {
		t.Fatal("expected cross-mesh enroll to be denied")
	}

	goodOIDCEnr, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{0x52}, 16),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              bytes.Repeat([]byte{0x52}, 16),
					Hostname:            "oidc-node",
					UserId:              "oidc:good-oidc-token",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      newNodePub,
					RequestedTags:       []string{"isolated"},
					LeaseTtlSeconds:     3600,
					InitialEndpoints:    makeSignedInitialEndpoints(t, "ops", bytes.Repeat([]byte{0x52}, 16), s, newNodePriv),
				},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, baseURL, v1alpha1.ProcedureControlEnroll, enrSess, enrSID, goodOIDCEnr); err != nil {
		t.Fatalf("expected valid OIDC enroll to succeed, got: %v", err)
	}
}

func (fx *authzTestFixture) assertNodeSessionAuthz(t *testing.T) {
	t.Helper()
	adminCmds := []*v1alpha1.ControlCommand{
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: fx.dbID}}},
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_UpdatePolicy{UpdatePolicy: &v1alpha1.UpdatePolicyCmd{Policy: &v1alpha1.MeshPolicySpec{DefaultAction: "allow"}}}},
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_SetFormatVersion{SetFormatVersion: &v1alpha1.SetFormatVersionCmd{FormatVersion: 1}}},
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_ApproveNode{ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: fx.dbID}}},
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_UpdateTrustBundle{UpdateTrustBundle: &v1alpha1.UpdateTrustBundleCmd{TrustBundle: fx.caOps.bundle}}},
		{MeshId: "other", Body: &v1alpha1.ControlCommand_RenewLease{RenewLease: &v1alpha1.RenewLeaseCmd{NodeId: fx.apiID, NewExpiresAtNano: fx.now.Add(2 * time.Hour).UnixNano()}}},
		{MeshId: "ops", Body: &v1alpha1.ControlCommand_RenewLease{RenewLease: &v1alpha1.RenewLeaseCmd{NodeId: fx.dbID, NewExpiresAtNano: fx.now.Add(2 * time.Hour).UnixNano()}}},
	}
	for i, cmd := range adminCmds {
		raw, _ := (&v1alpha1.ControlCommandBatch{Commands: []*v1alpha1.ControlCommand{cmd}}).MarshalVT()
		if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlSubmitBatch, fx.apiSess, fx.apiSID, raw); err == nil {
			t.Fatalf("regular node was unexpectedly allowed SubmitBatch command %d", i)
		}
	}

	ownRenew, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_RenewLease{
				RenewLease: &v1alpha1.RenewLeaseCmd{NodeId: fx.apiID, NewExpiresAtNano: fx.now.Add(2 * time.Hour).UnixNano()},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlSubmitBatch, fx.apiSess, fx.apiSID, ownRenew); err != nil {
		t.Fatalf("expected own RenewLease to succeed, got: %v", err)
	}

	otherLin, _ := (&v1alpha1.LinearizableReadRequest{MeshId: "other"}).MarshalVT()
	if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlLinearizableRead, fx.apiSess, fx.apiSID, otherLin); err == nil {
		t.Fatal("expected cross-mesh LinearizableRead to be denied")
	}

	smuggleRevoke, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body:   &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: fx.dbID}},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlUpdateEndpoints, fx.apiSess, fx.apiSID, smuggleRevoke); err == nil {
		t.Fatal("expected smuggled RevokeNode on UpdateEndpoints RPC to be denied")
	}

	epBodyBytes, _ := (&v1alpha1.NodeEndpointsBody{
		MeshId: "ops", NodeId: fx.apiID, Seq: 1, ExpiresAtUnix: fx.now.Add(time.Hour).Unix(), IvnpDestB32: "api.b32.ivnp",
	}).MarshalVT()
	epSig, _ := fx.suite.Sign(rand.Reader, fx.apiPriv, statemachine.NodeEndpointsSignBytes(epBodyBytes))
	goodEP := &v1alpha1.SignedNodeEndpoints{BodyBytes: epBodyBytes, SignSuiteId: uint32(fx.suite.ID()), Signature: epSig}

	hijackEP, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_UpdateEndpoints{
				UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{NodeId: fx.dbID, Endpoints: goodEP},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlUpdateEndpoints, fx.apiSess, fx.apiSID, hijackEP); err == nil {
		t.Fatal("expected UpdateEndpoints targeting another node to be denied")
	}

	ownEP, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_UpdateEndpoints{
				UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{NodeId: fx.apiID, Endpoints: goodEP},
			},
		}},
	}).MarshalVT()
	epRespPT, err := callEncryptedUnary(t, fx.baseURL, v1alpha1.ProcedureControlUpdateEndpoints, fx.apiSess, fx.apiSID, ownEP)
	if err != nil {
		t.Fatalf("expected own signed UpdateEndpoints to succeed, got: %v", err)
	}
	var epRep v1alpha1.ControlCommandBatchReply
	if err := epRep.UnmarshalVT(epRespPT); err != nil || epRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("unexpected UpdateEndpoints reply: err=%v rep=%v", err, &epRep)
	}
}

func (fx *authzTestFixture) assertACLFilteredSyncStream(t *testing.T) {
	t.Helper()
	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		fx.baseURL+v1alpha1.ProcedureControlSyncStream,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)

	assertCrossMeshSyncDenied(t, streamClient, fx.apiSess, fx.apiID)

	apiSubReq, _ := (&v1alpha1.SyncStreamRequest{MeshId: "ops", NodeId: fx.apiID}).MarshalVT()
	efAPISub, _ := fx.apiSess.SealC2S(v1alpha1.ProcedureControlSyncStream, apiSubReq)
	apiSC, err := fx.apiSess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efAPISub.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher: %v", err)
	}
	defer apiSC.Close()

	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	apiStream, err := streamClient.CallServerStream(sctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efAPISub.SessionID[:], Seq: efAPISub.Seq, Ciphertext: efAPISub.Ciphertext,
	}))
	if err != nil {
		t.Fatalf("CallServerStream api: %v", err)
	}
	defer apiStream.Close()

	initDelta := readStreamDelta(t, apiStream, apiSC, fx.apiSID)
	seenIDs := make(map[string]bool)
	for _, p := range initDelta.NodesAdded {
		seenIDs[string(p.NodeId)] = true
	}
	if !seenIDs[string(fx.apiID)] || !seenIDs[string(fx.dbID)] {
		t.Fatalf("expected api to see self and db, got %d peers", len(initDelta.NodesAdded))
	}
	if seenIDs[string(fx.isoID)] || seenIDs[string(fx.adminID)] {
		t.Fatalf("ACL leak: api saw hidden peer(s) in full resync")
	}

	submitHiddenIsoEndpoints(t, fx.submitFn, fx.suite, fx.isoID, fx.isoPriv, fx.now)
	submitPolicyAllowIso(t, fx.baseURL, fx.adminSess, fx.adminSID)
	fx.caOps.sealPendingSpecs(t, fx.sm, fx.submitFn)

	nextDelta := readStreamDelta(t, apiStream, apiSC, fx.apiSID)
	if nextDelta.PolicyEpoch == nil {
		t.Fatalf("expected skipped hidden endpoint delta and received PolicyEpoch delta, got %+v", nextDelta)
	}
	for _, p := range nextDelta.NodesAdded {
		if bytes.Equal(p.NodeId, fx.isoID) {
			return
		}
	}
	t.Fatal("expected policy update granting tag:api -> tag:isolated to add node-iso to apiStream")
}

func assertCrossMeshSyncDenied(
	t *testing.T,
	streamClient *connect.Client[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope],
	apiSess *controlcrypto.Session,
	apiID []byte,
) {
	t.Helper()
	badSubReq, _ := (&v1alpha1.SyncStreamRequest{MeshId: "other", NodeId: apiID}).MarshalVT()
	efBadSub, _ := apiSess.SealC2S(v1alpha1.ProcedureControlSyncStream, badSubReq)
	bctx, bcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer bcancel()
	badStream, err := streamClient.CallServerStream(bctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efBadSub.SessionID[:], Seq: efBadSub.Seq, Ciphertext: efBadSub.Ciphertext,
	}))
	if err != nil {
		return
	}
	defer badStream.Close()
	if badStream.Receive() {
		t.Fatal("expected cross-mesh SyncStream to fail, but received a frame")
	}
	if badStream.Err() == nil {
		t.Fatal("expected cross-mesh SyncStream error")
	}
}

func readStreamDelta(
	t *testing.T,
	stream *connect.ServerStreamForClient[v1alpha1.EncryptedEnvelope],
	sc *controlcrypto.StreamCipher,
	sid [controlcrypto.SessionIDSize]byte,
) *v1alpha1.MeshDelta {
	t.Helper()
	if !stream.Receive() {
		t.Fatalf("expected MeshDelta frame, err=%v", stream.Err())
	}
	pt, err := sc.Open(controlcrypto.EncryptedFrame{
		SessionID: sid, Seq: stream.Msg().Seq, Ciphertext: stream.Msg().Ciphertext,
	})
	if err != nil {
		t.Fatalf("sc.Open: %v", err)
	}
	var delta v1alpha1.MeshDelta
	if err := delta.UnmarshalVT(pt); err != nil {
		t.Fatalf("UnmarshalVT delta: %v", err)
	}
	return &delta
}

func submitHiddenIsoEndpoints(t *testing.T, submitFn SubmitFunc, s sign.Suite, isoID, isoPriv []byte, now time.Time) {
	t.Helper()
	isoEPBody, _ := (&v1alpha1.NodeEndpointsBody{
		MeshId: "ops", NodeId: isoID, Seq: 1, ExpiresAtUnix: now.Add(time.Hour).Unix(), IvnpDestB32: "iso.b32.ivnp",
	}).MarshalVT()
	isoEPSig, _ := s.Sign(rand.Reader, isoPriv, statemachine.NodeEndpointsSignBytes(isoEPBody))
	isoEPBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_UpdateEndpoints{
				UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
					NodeId:    isoID,
					Endpoints: &v1alpha1.SignedNodeEndpoints{BodyBytes: isoEPBody, SignSuiteId: uint32(s.ID()), Signature: isoEPSig},
				},
			},
		}},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, isoEPBatch); err != nil {
		t.Fatalf("iso UpdateEndpoints: %v", err)
	}
}

func submitPolicyAllowIso(t *testing.T, baseURL string, adminSess *controlcrypto.Session, adminSID [controlcrypto.SessionIDSize]byte) {
	t.Helper()
	polUpdate, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: "ops",
			Body: &v1alpha1.ControlCommand_UpdatePolicy{
				UpdatePolicy: &v1alpha1.UpdatePolicyCmd{
					Policy: &v1alpha1.MeshPolicySpec{
						DefaultAction: "deny",
						Rules: []*v1alpha1.PolicyRule{
							{Id: "api-db", Src: []string{"tag:api"}, Dst: []string{"tag:db"}, Action: "allow"},
							{Id: "api-iso", Src: []string{"tag:api"}, Dst: []string{"tag:isolated"}, Action: "allow"},
						},
					},
				},
			},
		}},
	}).MarshalVT()
	if _, err := callEncryptedUnary(t, baseURL, v1alpha1.ProcedureControlSubmitBatch, adminSess, adminSID, polUpdate); err != nil {
		t.Fatalf("admin UpdatePolicy: %v", err)
	}
}

func TestControlServerBoundedReplayNoncesAndSessions(t *testing.T) {
	sm, submitFn := newTestSM(t)
	defer sm.Close()

	s := sign.Default()
	_, repPriv, _ := s.GenerateKey(rand.Reader)

	ctrl, err := NewControlServer(Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: repPriv,
		SessionTTL:         60 * time.Millisecond,
		EnrollSessionTTL:   60 * time.Millisecond,
		MaxReplayNonces:    4,
		MaxSessions:        3,
		MaxEnrollSessions:  3,
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	defer ctrl.CloseSessions()
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// Run 12 handshakes and assert replayNonces <= 4 and sessions <= 3 at every step.
	for i := range 12 {
		sess, _, err := doHandshakeEnroll(t, ts.URL)
		if err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		sess.Close()
		ctrl.mu.RLock()
		nNonces := len(ctrl.replayNonces)
		nSess := len(ctrl.enrollSessions.items)
		ctrl.mu.RUnlock()
		if nNonces > 4 {
			t.Fatalf("replayNonces exceeded cap 4: got %d", nNonces)
		}
		if nSess > 3 {
			t.Fatalf("sessions exceeded cap 3: got %d", nSess)
		}
	}

	// Wait past SessionTTL and perform one new handshake: expired sessions must be swept.
	time.Sleep(80 * time.Millisecond)
	sess, _, err := doHandshakeEnroll(t, ts.URL)
	if err != nil {
		t.Fatalf("post-expiry handshake: %v", err)
	}
	sess.Close()
	ctrl.mu.RLock()
	nSess := len(ctrl.enrollSessions.items)
	ctrl.mu.RUnlock()
	if nSess != 1 {
		t.Fatalf("expected expired sessions swept leaving 1 active session, got %d", nSess)
	}
}

func reserveLoopbackTCP(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp4: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	_ = ln.Close()
	return addr
}

func newLoopbackVeilNode(
	t *testing.T,
	ctx context.Context,
	netID uint32,
	partKey [32]byte,
	bind netip.AddrPort,
	seeds ...[]byte,
) (*ivnp.Router, *ivnp.Destination, func()) {
	t.Helper()
	id, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("ivnp.GenerateIdentity: %v", err)
	}
	vtlsCfg := ivnp.VeilTransportConfig{
		SNIs: []string{"fonts.gstatic.com"},

		Enabled:     true,
		Bind:        bind,
		Advertised:  bind,
		MaxSessions: 32,
		IdleTimeout: 5 * time.Minute,
	}
	netOpts := []ivnp.NetworkOption{
		ivnp.WithParticipation(ivnp.ParticipationContributor),
		ivnp.WithDisableReseed(),
		ivnp.WithIPRestriction(0),
		ivnp.WithDisableNTCP2(),
		ivnp.WithDisableSSU2(),
		ivnp.WithNetDBConfig(ivnp.NetDBConfig{
			DisableBucketSubnetQuota: true,
			MinRouters:               1,
			RouterInfoFloodfillK:     1,
			LeaseSetFloodfillK:       1,
		}),
		ivnp.WithVTLS(vtlsCfg),
		ivnp.WithAllowZeroHop(),
		ivnp.WithPartitionKey(partKey),
	}
	if len(seeds) > 0 {
		netOpts = append(netOpts, ivnp.WithPeerSeeds(seeds...))
	}
	netCfg := ivnp.NewDirectNetwork("mesh", netID, netOpts...)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rCfg := ivnp.NewRouterConfig(netCfg).With(
		ivnp.WithLimits(ivnp.RouterLimits{
			MaxDestinations:        16,
			MaxPendingPacketWrites: 128,
			PacketQueueBytes:       16 << 20,
		}),
		ivnp.WithLogger(logger),
	)
	router, err := ivnp.NewRouter(ctx, rCfg)
	if err != nil {
		id.ReleaseSensitive()
		t.Fatalf("ivnp.NewRouter: %v", err)
	}
	dCfg := ivnp.DirectDestinationConfig(
		ivnp.WithNetworks("mesh"),
		ivnp.WithReadyMode(ivnp.ReadyAsync),
		ivnp.WithIdentity(id),
	)
	dCfg.PacketQueue = ivnp.PacketQueueConfig{MaxPackets: 256, MaxBytes: 2 << 20}
	dest, err := router.NewDestination(ctx, dCfg)
	if err != nil {
		_ = router.Close()
		id.ReleaseSensitive()
		t.Fatalf("router.NewDestination: %v", err)
	}
	cleanup := func() {
		_ = dest.Close()
		_ = router.Close()
		id.ReleaseSensitive()
	}
	return router, dest, cleanup
}

func TestNewIVNPHTTPClientValidation(t *testing.T) {
	if _, err := NewIVNPHTTPClient(nil, "example.b32.ivnp"); err == nil {
		t.Fatal("expected error for nil destination")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	partKey := [32]byte{1, 2, 3, 4}
	_, dest, cleanup := newLoopbackVeilNode(t, ctx, 125, partKey, reserveLoopbackTCP(t))
	defer cleanup()

	invalidTargets := []string{
		"",
		"   ",
		"has space.b32.ivnp",
		"has\ttab.b32.ivnp",
		"has\nnewline.b32.ivnp",
		"has\x00nul.b32.ivnp",
		":443",
		"target.b32.ivnp:",
		"target.b32.ivnp:abc",
		"target.b32.ivnp:0",
		"target.b32.ivnp:70000",
		"a:b:c",
	}
	for _, bad := range invalidTargets {
		if _, err := NewIVNPHTTPClient(dest, bad); err == nil {
			t.Errorf("expected error for invalid target %q", bad)
		}
	}

	for _, good := range []string{"example.b32.ivnp", "  example.b32.ivnp  ", "example.b32.ivnp:443", "example.b32.ivnp:8443"} {
		cli, err := NewIVNPHTTPClient(dest, good)
		if err != nil {
			t.Errorf("NewIVNPHTTPClient(%q) unexpected error: %v", good, err)
			continue
		}
		if cli.Timeout != 0 {
			t.Errorf("NewIVNPHTTPClient(%q) Timeout=%v, want 0", good, cli.Timeout)
		}
	}
}

func TestControlServerServeIVNPGracefulShutdownAndSyncStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := setupVeilControlServerFixture(t, ctx)
	defer fx.cleanup()

	if err := fx.ctrl.ServeIVNP(ctx, nil); err == nil {
		t.Fatal("expected ServeIVNP to reject nil destination")
	}

	srvDest, cliDest, stopNodes := startPairedLoopbackVeilNodes(t, ctx)
	defer stopNodes()

	serveCtx, serveCancel := context.WithCancel(ctx)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- fx.ctrl.ServeIVNP(serveCtx, srvDest)
	}()

	readyCtx, readyCancel := context.WithTimeout(ctx, 15*time.Second)
	defer readyCancel()
	if err := srvDest.WaitReady(readyCtx); err != nil {
		t.Fatalf("srvDest.WaitReady: %v", err)
	}
	if err := cliDest.WaitReady(readyCtx); err != nil {
		t.Fatalf("cliDest.WaitReady: %v", err)
	}

	httpCli, err := NewIVNPHTTPClient(cliDest, srvDest.B32())
	if err != nil {
		t.Fatalf("NewIVNPHTTPClient: %v", err)
	}

	const baseURL = "http://ivmesh-control.internal"
	nodeCert := fx.ca.signNodeCert(t, &v1alpha1.NodeCertBody{
		MeshId:              "veil-ops",
		NodeId:              fx.nodeID,
		IdentitySignSuiteId: uint32(fx.suite.ID()),
		IdentityPubKey:      fx.nodePub,
		NotBeforeUnix:       time.Now().Add(-time.Minute).Unix(),
		NotAfterUnix:        time.Now().Add(time.Hour).Unix(),
		Serial:              1,
	}, 0, 1)

	sess, sid, err := doHandshakeNodeWithInput(t, nodeHandshakeInput{
		httpCli:  httpCli,
		baseURL:  baseURL,
		meshID:   "veil-ops",
		certMsg:  nodeCert,
		nodePriv: fx.nodePriv,
		repPub:   fx.repPub,
	})
	if err != nil {
		t.Fatalf("Veil Handshake failed: %v", err)
	}
	defer sess.Close()

	cleanupStream := fx.openAndVerifyVeilSyncStream(t, ctx, httpCli, baseURL, sess, sid)
	defer cleanupStream()

	// Cancel server context while SyncStream is still open and verify prompt graceful shutdown.
	shutStart := time.Now()
	serveCancel()
	select {
	case serr := <-serveErrCh:
		if serr != nil {
			t.Fatalf("ServeIVNP returned error on graceful shutdown: %v", serr)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("ServeIVNP did not shut down promptly on context cancellation")
	}
	if elapsed := time.Since(shutStart); elapsed > 3*time.Second {
		t.Fatalf("ServeIVNP graceful shutdown took too long: %v", elapsed)
	}
}

type veilServerFixture struct {
	ctrl     *ControlServer
	ca       *testReplicaCA
	suite    sign.Suite
	nodeID   []byte
	nodePub  []byte
	nodePriv []byte
	repPub   []byte
	cleanup  func()
}

func setupVeilControlServerFixture(t *testing.T, ctx context.Context) *veilServerFixture {
	t.Helper()
	sm, submitFn := newTestSM(t)
	ca := newTestReplicaCA(t, "veil-ops")
	s := sign.Default()
	repPub, repPriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		sm.Close()
		t.Fatalf("replica GenerateKey: %v", err)
	}
	nodePub, nodePriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		sm.Close()
		t.Fatalf("node GenerateKey: %v", err)
	}
	nodeID := bytes.Repeat([]byte{0x77}, 16)

	seedBatch, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{1}, 16),
				MeshId:          "veil-ops",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: ca.bundle,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{2}, 16),
				MeshId:          "veil-ops",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              nodeID,
						Hostname:            "veil-node-1",
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      nodePub,
						LeaseTtlSeconds:     3600,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		sm.Close()
		t.Fatalf("MarshalVT seed: %v", err)
	}
	if _, err := submitFn(ctx, statemachine.OpControlBatch, seedBatch); err != nil {
		sm.Close()
		t.Fatalf("seed commit: %v", err)
	}

	ctrl, err := NewControlServer(Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: repPriv,
	})
	if err != nil {
		sm.Close()
		t.Fatalf("NewControlServer: %v", err)
	}
	return &veilServerFixture{
		ctrl:     ctrl,
		ca:       ca,
		suite:    s,
		nodeID:   nodeID,
		nodePub:  nodePub,
		nodePriv: nodePriv,
		repPub:   repPub,
		cleanup: func() {
			ctrl.CloseSessions()
			sm.Close()
		},
	}
}

func startPairedLoopbackVeilNodes(t *testing.T, ctx context.Context) (*ivnp.Destination, *ivnp.Destination, func()) {
	t.Helper()
	partKey := [32]byte{9, 8, 7, 6, 5, 4, 3, 2, 1}
	srvRouter, srvDest, stopSrv := newLoopbackVeilNode(t, ctx, 126, partKey, reserveLoopbackTCP(t))
	srvRI, err := srvRouter.ExportLocalRouterInfo("mesh")
	if err != nil {
		stopSrv()
		t.Fatalf("srvRouter.ExportLocalRouterInfo: %v", err)
	}
	cliRouter, cliDest, stopCli := newLoopbackVeilNode(t, ctx, 126, partKey, reserveLoopbackTCP(t), srvRI)
	cliRI, err := cliRouter.ExportLocalRouterInfo("mesh")
	if err != nil {
		stopCli()
		stopSrv()
		t.Fatalf("cliRouter.ExportLocalRouterInfo: %v", err)
	}
	if _, err := srvRouter.ImportRouterInfo(ctx, "mesh", cliRI); err != nil {
		stopCli()
		stopSrv()
		t.Fatalf("srvRouter.ImportRouterInfo: %v", err)
	}
	if _, err := cliRouter.ImportRouterInfo(ctx, "mesh", srvRI); err != nil {
		stopCli()
		stopSrv()
		t.Fatalf("cliRouter.ImportRouterInfo: %v", err)
	}
	return srvDest, cliDest, func() {
		stopCli()
		stopSrv()
	}
}

func (fx *veilServerFixture) openAndVerifyVeilSyncStream(
	t *testing.T,
	ctx context.Context,
	httpCli *http.Client,
	baseURL string,
	sess *controlcrypto.Session,
	sid [controlcrypto.SessionIDSize]byte,
) func() {
	t.Helper()
	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		httpCli,
		baseURL+v1alpha1.ProcedureControlSyncStream,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	subReqBytes, err := (&v1alpha1.SyncStreamRequest{MeshId: "veil-ops", NodeId: fx.nodeID}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT SyncStreamRequest: %v", err)
	}
	efSub, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
	if err != nil {
		t.Fatalf("SealC2S: %v", err)
	}
	sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher: %v", err)
	}
	streamCtx, streamCancel := context.WithTimeout(ctx, 10*time.Second)
	stream, err := streamClient.CallServerStream(streamCtx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  efSub.SessionID[:],
		Seq:        efSub.Seq,
		Ciphertext: efSub.Ciphertext,
	}))
	if err != nil {
		streamCancel()
		sc.Close()
		t.Fatalf("Veil CallServerStream: %v", err)
	}
	delta := readStreamDelta(t, stream, sc, sid)
	if !delta.FullResync || len(delta.NodesAdded) != 1 {
		stream.Close()
		streamCancel()
		sc.Close()
		t.Fatalf("unexpected Veil initial delta: full=%v nodes=%d", delta.FullResync, len(delta.NodesAdded))
	}
	return func() {
		stream.Close()
		streamCancel()
		sc.Close()
	}
}
