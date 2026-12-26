package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

func TestControlServerHandshakeEnvelopeAndSyncStream(t *testing.T) {
	sm, err := statemachine.New(statemachine.Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("statemachine.New: %v", err)
	}
	defer sm.Close()

	// Seed a mesh via direct Commit.
	var opCounter uint64
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	submitFn := func(_ context.Context, op protocol.Operation, body []byte) ([]byte, error) {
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
	createBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{1}, 16),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile: &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
				},
			},
		}},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, createBatch); err != nil {
		t.Fatalf("CreateMesh: %v", err)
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
	cbBytes, _ := (&v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              nodeID,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      nodePub,
	}).MarshalVT()

	freshness := statemachine.NewStandbyFreshness(5*time.Second, 64)
	freshness.ObservePrimaryFrame()

	ctrl, err := NewControlServer(Config{
		StateMachine:       sm,
		Submit:             submitFn,
		Freshness:          freshness,
		ReplicaSnapshot:    func() replication.ReplicaSnapshot { return replication.ReplicaSnapshot{Status: replication.StatusNormal} },
		ReplicaMetrics:     func() replication.ReplicaMetricSnapshot { return replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0} },
		IsPrimary:          func() bool { return true },
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: repPriv,
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	defer ctrl.CloseSessions()

	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()
	codecOpt := connect.WithCodec(v1alpha1.VTProtoCodec{})

	// 1. AuthModeEnroll handshake + Enroll RPC works; SubmitBatch denied!
	k := kem.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)

	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		http.DefaultClient,
		ts.URL+v1alpha1.ProcedureControlAuthHandshake,
		codecOpt,
	)
	hsResp, err := hsClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL,
		MeshId:            "ops",
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
	}))
	if err != nil {
		t.Fatalf("Enroll Handshake: %v", err)
	}
	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, hsResp.Msg.CiphertextClassical, hsResp.Msg.CiphertextPq)
	if err != nil {
		t.Fatalf("DecapsulateSplit: %v", err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], hsResp.Msg.SessionId)
	ms := deriveControlMasterSecret("ops", sid, k.ID(), uint16(hsResp.Msg.SelectedAead), nonce, ssC, ssPQ)
	if !s.Verify(repPub, controlHandshakeReplicaSignBytes("ops", sid, nonce, hsResp.Msg.CiphertextClassical, hsResp.Msg.CiphertextPq), hsResp.Msg.ReplicaSignature) {
		t.Fatal("replica signature verify failed")
	}
	enrollSess, err := controlcrypto.NewSession(sid, uint16(hsResp.Msg.SelectedAead), ms, controlcrypto.AuthModeEnroll, false)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer enrollSess.Close()

	// SubmitBatch must be rejected under AuthModeEnroll.
	submitClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		ts.URL+v1alpha1.ProcedureControlSubmitBatch,
		codecOpt,
	)
	efDeny, err := enrollSess.SealC2S(v1alpha1.ProcedureControlSubmitBatch, []byte("nope"))
	if err != nil {
		t.Fatalf("SealC2S: %v", err)
	}
	if _, err := submitClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efDeny.SessionID[:], Seq: efDeny.Seq, Ciphertext: efDeny.Ciphertext,
	})); err == nil {
		t.Fatal("expected AuthModeEnroll to reject SubmitBatch")
	}

	// Enroll RPC succeeds under AuthModeEnroll.
	enrollBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: bytes.Repeat([]byte{2}, 16),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              nodeID,
					Hostname:            "web-1",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      nodePub,
					LeaseTtlSeconds:     3600,
				},
			},
		}},
	}).MarshalVT()
	enrollClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		ts.URL+v1alpha1.ProcedureControlEnroll,
		codecOpt,
	)
	efEnr, _ := enrollSess.SealC2S(v1alpha1.ProcedureControlEnroll, enrollBatch)
	enrEnvResp, err := enrollClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efEnr.SessionID[:], Seq: efEnr.Seq, Ciphertext: efEnr.Ciphertext,
	}))
	if err != nil {
		t.Fatalf("Enroll RPC failed: %v", err)
	}
	ptEnr, err := enrollSess.OpenS2CUnary(v1alpha1.ProcedureControlEnroll, efEnr.Seq, controlcrypto.EncryptedFrame{
		SessionID: sid, Seq: enrEnvResp.Msg.Seq, Ciphertext: enrEnvResp.Msg.Ciphertext,
	})
	if err != nil {
		t.Fatalf("OpenS2CUnary Enroll: %v", err)
	}
	var enrRep v1alpha1.ControlCommandBatchReply
	if err := enrRep.UnmarshalVT(ptEnr); err != nil || enrRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("unexpected Enroll reply: err=%v rep=%v", err, &enrRep)
	}

	// 2. AuthModeNode mutual-auth handshake + LinearizableRead + SyncStream.
	eKP2, _ := k.GenerateKeySplit(rand.Reader)
	nonce2 := make([]byte, 32)
	_, _ = rand.Read(nonce2)
	cSig, err := s.Sign(rand.Reader, nodePriv, controlHandshakeClientSignBytes("ops", nonce2, eKP2.PubClassical, eKP2.PubPQ))
	if err != nil {
		t.Fatalf("client Sign: %v", err)
	}
	hsResp2, err := hsClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE,
		MeshId:            "ops",
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteXChaCha20Poly1305)},
		EphemPubClassical: eKP2.PubClassical,
		EphemPubPq:        eKP2.PubPQ,
		ClientNonce:       nonce2,
		NodeCert:          &v1alpha1.SignedNodeCert{BodyBytes: cbBytes},
		ClientSignature:   cSig,
	}))
	if err != nil {
		t.Fatalf("Node Handshake: %v", err)
	}
	ssC2, ssPQ2, _ := k.DecapsulateSplit(eKP2.PrivClassical, eKP2.PrivPQ, hsResp2.Msg.CiphertextClassical, hsResp2.Msg.CiphertextPq)
	var sid2 [controlcrypto.SessionIDSize]byte
	copy(sid2[:], hsResp2.Msg.SessionId)
	ms2 := deriveControlMasterSecret("ops", sid2, k.ID(), uint16(hsResp2.Msg.SelectedAead), nonce2, ssC2, ssPQ2)
	nodeSess, _ := controlcrypto.NewSession(sid2, uint16(hsResp2.Msg.SelectedAead), ms2, controlcrypto.AuthModeNode, false)
	defer nodeSess.Close()

	// LinearizableRead.
	linClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		ts.URL+v1alpha1.ProcedureControlLinearizableRead,
		codecOpt,
	)
	linReqBytes, _ := (&v1alpha1.LinearizableReadRequest{MeshId: "ops"}).MarshalVT()
	efLin, _ := nodeSess.SealC2S(v1alpha1.ProcedureControlLinearizableRead, linReqBytes)
	linResp, err := linClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: efLin.SessionID[:], Seq: efLin.Seq, Ciphertext: efLin.Ciphertext,
	}))
	if err != nil {
		t.Fatalf("LinearizableRead: %v", err)
	}
	ptLin, err := nodeSess.OpenS2CUnary(v1alpha1.ProcedureControlLinearizableRead, efLin.Seq, controlcrypto.EncryptedFrame{
		SessionID: sid2, Seq: linResp.Msg.Seq, Ciphertext: linResp.Msg.Ciphertext,
	})
	if err != nil {
		t.Fatalf("OpenS2CUnary Lin: %v", err)
	}
	var linRep v1alpha1.LinearizableReadReply
	if err := linRep.UnmarshalVT(ptLin); err != nil || linRep.ClusterOp == 0 || linRep.MeshRevision == 0 {
		t.Fatalf("bad LinearizableReadReply: err=%v op=%d rev=%d", err, linRep.ClusterOp, linRep.MeshRevision)
	}

	// SyncStream receives encrypted full resync MeshDelta.
	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		ts.URL+v1alpha1.ProcedureControlSyncStream,
		codecOpt,
	)
	subReqBytes, _ := (&v1alpha1.SyncStreamRequest{MeshId: "ops", NodeId: nodeID}).MarshalVT()
	efSub, _ := nodeSess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
	sc, err := nodeSess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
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
	if !stream.Receive() {
		t.Fatalf("expected initial MeshDelta frame, err=%v", stream.Err())
	}
	msg := stream.Msg()
	ptDelta, err := sc.Open(controlcrypto.EncryptedFrame{
		SessionID: sid2, Seq: msg.Seq, Ciphertext: msg.Ciphertext,
	})
	if err != nil {
		t.Fatalf("sc.Open: %v", err)
	}
	var delta v1alpha1.MeshDelta
	if err := delta.UnmarshalVT(ptDelta); err != nil || !delta.FullResync || len(delta.NodesAdded) != 1 {
		t.Fatalf("unexpected initial delta: err=%v full=%v nodes=%d", err, delta.FullResync, len(delta.NodesAdded))
	}
}
