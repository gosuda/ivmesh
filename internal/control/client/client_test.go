package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

type clientTestHarness struct {
	sm       *statemachine.StateMachine
	ctrlSrv  *server.ControlServer
	httpSrv  *httptest.Server
	rootPub  []byte
	rootPriv []byte
	rep1Priv []byte
	rep2Priv []byte
	rep1Cert *v1alpha1.SignedReplicaCert
	tb       *v1alpha1.SignedReplicaTrustBundle
	op       uint64
}

func newClientTestHarness(t *testing.T, meshID string) *clientTestHarness {
	t.Helper()
	s := sign.Default()
	rootPub, rootPriv, _ := s.GenerateKey(rand.Reader)
	rep1Pub, rep1Priv, _ := s.GenerateKey(rand.Reader)
	rep2Pub, rep2Priv, _ := s.GenerateKey(rand.Reader)

	now := time.Now().Unix()
	signRC := func(id string, pub []byte, serial uint64) *v1alpha1.SignedReplicaCert {
		body, _ := (&v1alpha1.ReplicaCertBody{
			MeshId:        meshID,
			ReplicaId:     []byte(id),
			SignSuiteId:   uint32(s.ID()),
			PublicKey:     pub,
			CanSignCa:     true,
			NotBeforeUnix: now - 60,
			NotAfterUnix:  now + 86400,
			Serial:        serial,
		}).MarshalVT()
		d := cert.ReplicaCertProtoSignDigest(body)
		sig, _ := s.Sign(rand.Reader, rootPriv, d[:])
		return &v1alpha1.SignedReplicaCert{BodyBytes: body, RootSignSuiteId: uint32(s.ID()), RootSignature: sig}
	}
	rc1 := signRC("rep-1", rep1Pub, 1)
	rc2 := signRC("rep-2", rep2Pub, 2)
	tbBody, _ := (&v1alpha1.ReplicaTrustBundleBody{
		RootEpoch:                1,
		MeshId:                   meshID,
		RequiredQuorum:           2,
		ActiveVotingReplicaCerts: []*v1alpha1.SignedReplicaCert{rc1, rc2},
		RootSignSuiteId:          uint32(s.ID()),
		RootPublicKey:            rootPub,
		IssuedAtUnix:             now,
	}).MarshalVT()
	tbd := cert.TrustBundleProtoSignDigest(tbBody)
	tbSig, _ := s.Sign(rand.Reader, rootPriv, tbd[:])
	tb := &v1alpha1.SignedReplicaTrustBundle{
		BodyBytes:       tbBody,
		RootSignSuiteId: uint32(s.ID()),
		RootSignature:   tbSig,
	}

	sm, err := statemachine.New(statemachine.Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("statemachine.New: %v", err)
	}
	t.Cleanup(func() { _ = sm.Close() })

	h := &clientTestHarness{
		sm:       sm,
		rootPub:  rootPub,
		rootPriv: rootPriv,
		rep1Priv: rep1Priv,
		rep2Priv: rep2Priv,
		rep1Cert: rc1,
		tb:       tb,
	}

	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	submit := func(_ context.Context, op protocol.Operation, body []byte) ([]byte, error) {
		h.op++
		n, err := sm.Commit(replication.CommitInput{
			Operation: op,
			Body:      body,
			Timestamp: uint64(time.Now().UnixNano()),
			Op:        protocol.Op(h.op),
		}, 0, replyBuf)
		if err != nil {
			return nil, err
		}
		return bytes.Clone(replyBuf[:n]), nil
	}

	ctrlSrv, err := server.NewControlServer(server.Config{
		StateMachine:          sm,
		Submit:                submit,
		IsPrimary:             func() bool { return true },
		ReplicaCert:           rc1,
		ReplicaSignSuiteID:    s.ID(),
		ReplicaSignPrivKey:    rep1Priv,
		RequireReplicaSigning: true,
	})
	if err != nil {
		t.Fatalf("NewControlServer: %v", err)
	}
	h.ctrlSrv = ctrlSrv

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(ctrlSrv.Handler())
	ts.Config.Protocols = &protos
	ts.Start()
	t.Cleanup(ts.Close)
	h.httpSrv = ts

	// Bootstrap mesh + open & seal initial PolicyEpoch.
	polBody, _ := (&v1alpha1.PolicyEpochBody{
		MeshId:       meshID,
		PolicyEpoch:  1,
		RootEpoch:    1,
		IssuedAtUnix: now,
		Policy:       &v1alpha1.MeshPolicySpec{DefaultAction: "allow"},
	}).MarshalVT()
	polDigest := cert.PolicyEpochProtoSignDigest(polBody)
	h.mustCommitCmds(t,
		&v1alpha1.ControlCommand{
			MeshId: meshID,
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile: &v1alpha1.MeshProfileSpec{
						MeshId:   meshID,
						Ipv4Cidr: "10.240.0.0/16",
					},
					TrustBundle: tb,
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: meshID,
			Body: &v1alpha1.ControlCommand_EpochOpen{
				EpochOpen: &v1alpha1.EpochOpenCmd{
					Kind:         v1alpha1.EpochKind_EPOCH_KIND_POLICY,
					Epoch:        1,
					BodyBytes:    polBody,
					DigestSha512: polDigest[:],
				},
			},
		},
	)
	h.sealAllPending(t, meshID)
	return h
}

func (h *clientTestHarness) mustCommitCmds(t *testing.T, cmds ...*v1alpha1.ControlCommand) {
	t.Helper()
	raw, err := (&v1alpha1.ControlCommandBatch{Commands: cmds}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT batch: %v", err)
	}
	replyBuf := make([]byte, h.sm.Capacities().ReplyBytes)
	h.op++
	n, err := h.sm.Commit(replication.CommitInput{
		Operation: statemachine.OpControlBatch,
		Body:      raw,
		Timestamp: uint64(time.Now().UnixNano()),
		Op:        protocol.Op(h.op),
	}, 0, replyBuf)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	var rep v1alpha1.ControlCommandBatchReply
	if err := rep.UnmarshalVT(replyBuf[:n]); err != nil {
		t.Fatalf("UnmarshalVT reply: %v", err)
	}
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("cmd %d failed: %+v", i, r)
		}
	}
}

func (h *clientTestHarness) sealAllPending(t *testing.T, meshID string) {
	t.Helper()
	s := sign.Default()
	// First commit CertSpecCommit for any approved node missing a cert.
	for _, nr := range h.sm.ActiveNodes(meshID) {
		if nr.Approved && !nr.Revoked && nr.Cert == nil {
			now := time.Now().Unix()
			cb := &v1alpha1.NodeCertBody{
				MeshId:              meshID,
				NodeId:              nr.NodeId,
				IdentitySignSuiteId: nr.IdentitySignSuiteId,
				IdentityPubKey:      nr.IdentityPubKey,
				IvnpDestHash:        nr.IvnpDestHash,
				MeshIpv4:            nr.MeshIpv4,
				NotBeforeUnix:       now - 30,
				NotAfterUnix:        now + 3600,
			}
			h.mustCommitCmds(t, &v1alpha1.ControlCommand{
				MeshId: meshID,
				Body: &v1alpha1.ControlCommand_CertSpecCommit{
					CertSpecCommit: &v1alpha1.CertSpecCommitCmd{CertBody: cb},
				},
			})
		}
	}

	var items []*v1alpha1.SignatureInstallItem
	for _, pending := range h.sm.UnsealedSpecs() {
		if pending.MeshID != meshID || pending.Spec == nil {
			continue
		}
		spec := pending.Spec
		sig1, _ := s.Sign(rand.Reader, h.rep1Priv, spec.DigestSha512)
		sig2, _ := s.Sign(rand.Reader, h.rep2Priv, spec.DigestSha512)
		items = append(items,
			&v1alpha1.SignatureInstallItem{
				Kind:                spec.Kind,
				TargetId:            spec.TargetId,
				TargetEpochOrSerial: spec.SerialOrEpoch,
				DigestSha512:        spec.DigestSha512,
				Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(s.ID()), Signature: sig1},
			},
			&v1alpha1.SignatureInstallItem{
				Kind:                spec.Kind,
				TargetId:            spec.TargetId,
				TargetEpochOrSerial: spec.SerialOrEpoch,
				DigestSha512:        spec.DigestSha512,
				Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: []byte("rep-2"), SignSuiteId: uint32(s.ID()), Signature: sig2},
			},
		)
	}
	if len(items) > 0 {
		h.mustCommitCmds(t, &v1alpha1.ControlCommand{
			MeshId: meshID,
			Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
				SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{Items: items},
			},
		})
	}
}

func makeSignedInitialEP(t *testing.T, meshID string, nodeID, priv []byte, seq uint64) *v1alpha1.SignedNodeEndpoints {
	t.Helper()
	s := sign.Default()
	body, _ := (&v1alpha1.NodeEndpointsBody{
		MeshId:        meshID,
		NodeId:        nodeID,
		Seq:           seq,
		ExpiresAtUnix: time.Now().Unix() + 600,
		IvnpDestB32:   "node.b32.ivnp",
	}).MarshalVT()
	d := cert.NodeEndpointsProtoSignDigest(body)
	sig, _ := s.Sign(rand.Reader, priv, d[:])
	return &v1alpha1.SignedNodeEndpoints{BodyBytes: body, SignSuiteId: uint32(s.ID()), Signature: sig}
}

func TestControlClientEndpointPolicyValidation(t *testing.T) {
	h := newClientTestHarness(t, "mesh-pol")
	s := sign.Default()
	_, priv, _ := s.GenerateKey(rand.Reader)

	// StrictCamouflage must fail closed on non-ivnp:// endpoints.
	for _, ep := range []string{"https://ctrl.example.com:443", "http://127.0.0.1:8080"} {
		_, err := New(Config{
			MeshID:                "mesh-pol",
			Endpoints:             []string{ep},
			TrustBundle:           h.tb,
			PinnedRootPubKey:      h.rootPub,
			PinnedRootSignSuiteID: s.ID(),
			StrictCamouflage:      true,
			NodeSignSuiteID:       s.ID(),
			NodeSignPrivKey:       priv,
		})
		if !errors.Is(err, ErrStrictCamouflageEndpoint) {
			t.Fatalf("StrictCamouflage endpoint %q: want ErrStrictCamouflageEndpoint, got %v", ep, err)
		}
	}

	// Non-loopback cleartext http:// must fail closed.
	for _, ep := range []string{"http://example.com:8080", "http://10.0.0.1:8080", "http://localhost:8080"} {
		_, err := New(Config{
			MeshID:                "mesh-pol",
			Endpoints:             []string{ep},
			TrustBundle:           h.tb,
			PinnedRootPubKey:      h.rootPub,
			PinnedRootSignSuiteID: s.ID(),
			NodeSignSuiteID:       s.ID(),
			NodeSignPrivKey:       priv,
		})
		if !errors.Is(err, ErrCleartextEndpoint) {
			t.Fatalf("cleartext endpoint %q: want ErrCleartextEndpoint, got %v", ep, err)
		}
	}
}

func TestControlClientManualApprovalRecoveryAndPoPSecurity(t *testing.T) {
	const meshID = "mesh-flow"
	h := newClientTestHarness(t, meshID)
	s := sign.Default()
	nodePub, nodePriv, _ := s.GenerateKey(rand.Reader)
	var nodeID [cert.NodeIDSize]byte
	var destHash [cert.DestHashSize]byte
	_, _ = rand.Read(nodeID[:])
	_, _ = rand.Read(destHash[:])

	// Register single-use PreAuthKey requiring manual approval.
	pakRaw := []byte("single-use-secret-key-cat5")
	pakHash := sha512.Sum512(pakRaw)
	h.mustCommitCmds(t, &v1alpha1.ControlCommand{
		MeshId: meshID,
		Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
			CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
				KeyHash:       pakHash[:],
				CreatedBy:     "admin",
				Reusable:      false,
				ExpiresAtNano: time.Now().Add(time.Hour).UnixNano(),
			},
		},
	})

	cli, err := New(Config{
		MeshID:                meshID,
		Endpoints:             []string{h.httpSrv.URL},
		TrustBundle:           h.tb,
		PinnedRootPubKey:      h.rootPub,
		PinnedRootSignSuiteID: s.ID(),
		NodeSignSuiteID:       s.ID(),
		NodeSignPrivKey:       nodePriv,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer cli.Close()

	ctx := context.Background()
	res, err := cli.Enroll(ctx, &v1alpha1.EnrollNodeCmd{
		NodeId:                nodeID[:],
		Hostname:              "node-alpha",
		IdentitySignSuiteId:   uint32(s.ID()),
		IdentityPubKey:        nodePub,
		IvnpDestHash:          destHash[:],
		PreAuthKeyHash:        pakHash[:],
		RequireManualApproval: true,
		LeaseTtlSeconds:       3600,
		InitialEndpoints:      makeSignedInitialEP(t, meshID, nodeID[:], nodePriv, 1),
	})
	if err != nil || res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("Enroll: res=%+v err=%v", res, err)
	}

	// Before admin approval, FetchCert must return CodeFailedPrecondition.
	if _, err := cli.FetchCert(ctx, controlcrypto.AuthModeEnroll, nodeID[:]); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("FetchCert before approval: want CodeFailedPrecondition, got %v", err)
	}

	// Admin approves node and quorum seals NodeCert.
	h.mustCommitCmds(t, &v1alpha1.ControlCommand{
		MeshId: meshID,
		Body: &v1alpha1.ControlCommand_ApproveNode{
			ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: nodeID[:], ApprovedTags: []string{"app"}},
		},
	})
	h.sealAllPending(t, meshID)

	// Fresh client (new session, no PreAuthKey reuse!) recovers cert via session-bound PoP FetchCert.
	cli2, err := New(Config{
		MeshID:                meshID,
		Endpoints:             []string{h.httpSrv.URL},
		TrustBundle:           h.tb,
		PinnedRootPubKey:      h.rootPub,
		PinnedRootSignSuiteID: s.ID(),
		NodeSignSuiteID:       s.ID(),
		NodeSignPrivKey:       nodePriv,
	})
	if err != nil {
		t.Fatalf("client.New cli2: %v", err)
	}
	defer cli2.Close()

	fetchedCert, err := cli2.FetchCert(ctx, controlcrypto.AuthModeEnroll, nodeID[:])
	if err != nil || fetchedCert == nil {
		t.Fatalf("FetchCert after approval failed: %v", err)
	}
	if err := cli2.UpdateNodeCert(fetchedCert); err != nil {
		t.Fatalf("UpdateNodeCert: %v", err)
	}

	assertFetchCertReplayRejected(t, ctx, cli2, meshID, nodeID[:], nodePriv)
	assertSyncStreamDeliversFullResync(t, ctx, cli2, meshID)
}

func assertFetchCertReplayRejected(t *testing.T, ctx context.Context, cli2 *Client, meshID string, nodeID, nodePriv []byte) {
	t.Helper()
	sess, ep, err := cli2.ensureSession(ctx, controlcrypto.AuthModeEnroll)
	if err != nil {
		t.Fatalf("ensureSession: %v", err)
	}
	replayEP := makeSignedInitialEP(t, meshID, nodeID, nodePriv, 1)
	rawReplay, _ := replayEP.MarshalVT()
	ef, err := sess.SealC2S(v1alpha1.ProcedureControlFetchCert, rawReplay)
	if err != nil {
		t.Fatalf("SealC2S: %v", err)
	}
	rpcCli := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		ep.httpCli, ep.baseURL+v1alpha1.ProcedureControlFetchCert, connect.WithCodec(cli2.codec),
	)
	if _, err := rpcCli.CallUnary(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId: ef.SessionID[:], Seq: ef.Seq, Ciphertext: ef.Ciphertext,
	})); err == nil {
		t.Fatal("expected SyncStream endpoint replay (Seq=1) in FetchCert to be rejected")
	}
}

func assertSyncStreamDeliversFullResync(t *testing.T, ctx context.Context, cli2 *Client, meshID string) {
	t.Helper()
	syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
	defer syncCancel()
	gotDelta := make(chan VerifiedDelta, 1)
	go func() {
		_ = cli2.RunSync(syncCtx, DeltaHandlerFunc(func(_ context.Context, vd VerifiedDelta) error {
			select {
			case gotDelta <- vd:
			default:
			}
			syncCancel()
			return nil
		}))
	}()
	select {
	case vd := <-gotDelta:
		if vd.PolicyEpoch == nil || vd.Raw.MeshId != meshID {
			t.Fatalf("unexpected verified delta: %+v", vd)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for verified SyncStream delta")
	}
}

func TestControlClientAntiRollbackAndEqualEpochDigestPinning(t *testing.T) {
	const meshID = "mesh-rb"
	h := newClientTestHarness(t, meshID)
	s := sign.Default()
	_, priv, _ := s.GenerateKey(rand.Reader)

	cli, err := New(Config{
		MeshID:                meshID,
		Endpoints:             []string{h.httpSrv.URL},
		TrustBundle:           h.tb,
		PinnedRootPubKey:      h.rootPub,
		PinnedRootSignSuiteID: s.ID(),
		NodeSignSuiteID:       s.ID(),
		NodeSignPrivKey:       priv,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer cli.Close()

	makeSignedPolicy := func(epoch uint64, action string) *v1alpha1.SignedPolicyEpoch {
		body, _ := (&v1alpha1.PolicyEpochBody{
			MeshId:       meshID,
			PolicyEpoch:  epoch,
			IssuedAtUnix: time.Now().Unix(),
			Policy:       &v1alpha1.MeshPolicySpec{DefaultAction: action},
		}).MarshalVT()
		d := cert.PolicyEpochProtoSignDigest(body)
		s1, _ := s.Sign(rand.Reader, h.rep1Priv, d[:])
		s2, _ := s.Sign(rand.Reader, h.rep2Priv, d[:])
		return &v1alpha1.SignedPolicyEpoch{
			BodyBytes: body,
			QuorumSignatures: []*v1alpha1.QuorumSignature{
				{SignerReplicaId: []byte("rep-1"), SignSuiteId: uint32(s.ID()), Signature: s1},
				{SignerReplicaId: []byte("rep-2"), SignSuiteId: uint32(s.ID()), Signature: s2},
			},
		}
	}

	pol2A := makeSignedPolicy(2, "deny")
	pol2B := makeSignedPolicy(2, "allow") // same epoch 2, different body!
	pol1 := makeSignedPolicy(1, "allow")  // rolled-back epoch 1!

	if _, commit, err := cli.verifyDelta(&v1alpha1.MeshDelta{
		MeshId:       meshID,
		MeshRevision: 5,
		PolicyEpoch:  pol2A,
	}); err != nil {
		t.Fatalf("commit epoch 2A: %v", err)
	} else {
		commit()
	}
	// Identical epoch 2A re-sent on resync at same revision is allowed.
	if _, commit, err := cli.verifyDelta(&v1alpha1.MeshDelta{
		MeshId:       meshID,
		MeshRevision: 5,
		FullResync:   true,
		PolicyEpoch:  pol2A,
	}); err != nil {
		t.Fatalf("idempotent resync epoch 2A: %v", err)
	} else {
		commit()
	}
	// Lagging FullResync with lower MeshRevision MUST be rejected!
	if _, _, err := cli.verifyDelta(&v1alpha1.MeshDelta{
		MeshId:       meshID,
		MeshRevision: 4,
		FullResync:   true,
		PolicyEpoch:  pol2A,
	}); !errors.Is(err, ErrAntiRollback) {
		t.Fatalf("expected ErrAntiRollback for lagging FullResync revision, got %v", err)
	}
	// Equal epoch 2B with DIFFERENT body digest MUST be rejected!
	if _, _, err := cli.verifyDelta(&v1alpha1.MeshDelta{
		MeshId:       meshID,
		MeshRevision: 6,
		PolicyEpoch:  pol2B,
	}); !errors.Is(err, ErrAntiRollback) {
		t.Fatalf("expected ErrAntiRollback for equal-epoch policy substitution, got %v", err)
	}
	// Lower epoch 1 MUST be rejected!
	if _, _, err := cli.verifyDelta(&v1alpha1.MeshDelta{
		MeshId:       meshID,
		MeshRevision: 6,
		PolicyEpoch:  pol1,
	}); !errors.Is(err, ErrAntiRollback) {
		t.Fatalf("expected ErrAntiRollback for policy epoch regression, got %v", err)
	}
}
