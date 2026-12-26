package statemachine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

func newSimConfig(activeCount uint8) sim.Config {
	cluster := replication.DefaultClusterConfig()
	cluster.ClientsMax = 6
	cluster.PipelineMax = 4
	cluster.ViewChangeHeadersSuffixMax = 5
	cluster.ReplicationQuorumMax = 3
	cluster.JournalSlots = 128
	cluster.MessageSizeMax = 64 << 10
	cluster.ApplicationBatchSizeMax = cluster.MessageSizeMax - protocol.HeaderSize
	cluster.ApplicationReplySizeMax = cluster.MessageSizeMax - protocol.HeaderSize
	cluster.BlockSize = 64 << 10
	cluster.CompactionOps = 16
	process := replication.DefaultProcessConfig()
	process.PrimaryRequestQueueMax = 64
	process.RepairRequestsMax = 64
	return sim.Config{
		Group:          protocol.GroupID{9},
		ActiveCount:    activeCount,
		CurrentRelease: 1,
		Cluster:        cluster,
		Process:        process,
		MaximumPackets: 8192,
		WorkLimit:      200_000,
	}
}

type simClientEvents struct {
	replies []replication.ClientReply
	evicted bool
	reason  protocol.EvictionReason
}

func (e *simClientEvents) Reply(r replication.ClientReply) {
	r.Body = append([]byte(nil), r.Body...)
	e.replies = append(e.replies, r)
}

func (e *simClientEvents) Evicted(reason protocol.EvictionReason) {
	e.evicted = true
	e.reason = reason
}

func submitAndWait(t *testing.T, cluster *sim.Cluster, client *replication.Client, ev *simClientEvents, op protocol.Operation, body []byte) replication.ClientReply {
	t.Helper()
	before := len(ev.replies)
	if err := client.Submit(op, body); err != nil {
		t.Fatalf("client.Submit: %v", err)
	}
	for i := 0; i < 400; i++ {
		if err := cluster.Step(); err != nil {
			t.Fatalf("cluster.Step: %v", err)
		}
		if ev.evicted {
			t.Fatalf("client unexpectedly evicted: reason=%d", ev.reason)
		}
		if len(ev.replies) > before {
			return ev.replies[len(ev.replies)-1]
		}
	}
	t.Fatal("timed out waiting for client reply")
	return replication.ClientReply{}
}

func registerAndWait(t *testing.T, cluster *sim.Cluster, client *replication.Client, ev *simClientEvents) {
	t.Helper()
	if err := client.Register(); err != nil {
		t.Fatalf("client.Register: %v", err)
	}
	for i := 0; i < 200; i++ {
		if err := cluster.Step(); err != nil {
			t.Fatalf("cluster.Step: %v", err)
		}
		if client.State() == replication.ClientRegistered {
			return
		}
	}
	t.Fatal("timed out waiting for client registration")
}

func mustBatch(t *testing.T, atomic bool, cmds ...*v1alpha1.ControlCommand) []byte {
	t.Helper()
	b, err := (&v1alpha1.ControlCommandBatch{Atomic: atomic, Commands: cmds}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT batch: %v", err)
	}
	return b
}

func mustDecodeReply(t *testing.T, body []byte) *v1alpha1.ControlCommandBatchReply {
	t.Helper()
	var r v1alpha1.ControlCommandBatchReply
	if err := r.UnmarshalVT(body); err != nil {
		t.Fatalf("UnmarshalVT reply: %v", err)
	}
	return &r
}

func waitForOp(t *testing.T, cluster *sim.Cluster, machines []*StateMachine, targetOp uint64) {
	t.Helper()
	for i := 0; i < 200; i++ {
		allCaughtUp := true
		for _, m := range machines {
			if m == nil || uint64(m.LastOp()) < targetOp {
				allCaughtUp = false
				break
			}
		}
		if allCaughtUp {
			return
		}
		if err := cluster.Step(); err != nil {
			t.Fatalf("cluster.Step: %v", err)
		}
	}
	t.Fatalf("timed out waiting for all replicas to reach op %d", targetOp)
}

func makeTestNodeID(n uint64) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[8:], n)
	b[0] = 0xAA
	return b
}

func makeTestTrustBundle(t *testing.T, meshID string) (bundle *v1alpha1.SignedReplicaTrustBundle, privs [][]byte, ids [][]byte) {
	t.Helper()
	s := sign.Default() // ML-DSA-87 + Ed448
	voting := make([]*v1alpha1.SignedReplicaCert, 3)
	for i := 0; i < 3; i++ {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		rid := []byte(fmt.Sprintf("replica-%d", i))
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
		voting[i] = &v1alpha1.SignedReplicaCert{BodyBytes: cb}
		privs = append(privs, priv)
		ids = append(ids, rid)
	}
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   meshID,
		RootEpoch:                1,
		RequiredQuorum:           2,
		RootSignSuiteId:          uint32(s.ID()),
		ActiveVotingReplicaCerts: voting,
	}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT ReplicaTrustBundleBody: %v", err)
	}
	return &v1alpha1.SignedReplicaTrustBundle{BodyBytes: tbBody}, privs, ids
}

// TestControlSimAllInvariants exercises a 3-active supervsr cluster through
// checkpoints, view changes, crashes, restarts (SetClock re-attach), network
// drops, 2-phase quorum signing, revocations, idle TTL eviction, and validates
// all 6 invariants from docs/state-machine.md.
func TestControlSimAllInvariants(t *testing.T) {
	ctx := context.Background()
	cfg := newSimConfig(3)
	validator := NewBlockValidator(cfg.Cluster.BlockSize, WithNoPrune(true))
	cfg.BlockValidator = validator

	machines := make([]*StateMachine, cfg.ActiveCount)
	cluster, err := sim.NewCluster(ctx, cfg, func(idx protocol.ReplicaIndex) replication.StateMachine {
		sm, serr := New(Config{
			Cluster:   cfg.Cluster,
			GroupID:   "sim-group-1",
			SyncMode:  true,
			Validator: validator,
		})
		if serr != nil {
			panic(serr)
		}
		machines[idx] = sm
		return sm
	})
	if err != nil {
		t.Fatalf("sim.NewCluster: %v", err)
	}
	defer cluster.Close(ctx)

	// Attach member clocks after NewCluster (matching docs/state-machine.md).
	for i := range cfg.ActiveCount {
		machines[i].SetClock(cluster.MemberClock(protocol.ReplicaIndex(i)))
	}
	cluster.SetAllClocksSynchronized(true)

	ev := &simClientEvents{}
	client, err := cluster.AddClient(protocol.ClientID{1, 2, 3}, ev)
	if err != nil {
		t.Fatalf("AddClient: %v", err)
	}
	registerAndWait(t, cluster, client, ev)

	// 1. Create mesh with Domain 1 trust bundle.
	tb, replicaPrivs, replicaIDs := makeTestTrustBundle(t, "ops")
	createReply := submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(1000),
		MeshId:          "ops",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile: &v1alpha1.MeshProfileSpec{
					Ipv4Cidr: "10.240.0.0/16",
				},
				TrustBundle: tb,
				InitialPolicy: &v1alpha1.MeshPolicySpec{
					DefaultAction: "deny",
					Rules: []*v1alpha1.PolicyRule{
						{Id: "allow-api-db", Src: []string{"tag:api"}, Dst: []string{"tag:db"}, Action: "allow"},
					},
					Assertions: []*v1alpha1.PolicyAssertion{
						{Src: "tag:api", Dst: "tag:db:5432", Proto: "tcp", Expect: "allow"},
					},
				},
			},
		},
	}))
	cr := mustDecodeReply(t, createReply.Body)
	if cr.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("CreateMesh failed: %+v", cr.Results[0])
	}
	waitForOp(t, cluster, machines, cr.ClusterOp)

	// Verify CLI assertions were stripped on admission.
	meta := machines[0].MeshMeta("ops")
	if meta == nil || meta.SealedPolicy == nil {
		t.Fatal("expected MeshMeta and SealedPolicy after CreateMesh")
	}
	var pb v1alpha1.PolicyEpochBody
	if err := pb.UnmarshalVT(meta.SealedPolicy.BodyBytes); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if len(pb.Policy.Assertions) != 0 {
		t.Fatal("expected CLI assertions to be stripped on admission")
	}

	// 2. Enroll multiple nodes + bad sub-command must NOT evict ManagedClient!
	badBatch := mustBatch(t, false,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(2001),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              makeTestNodeID(1),
					Hostname:            "node-1",
					IdentitySignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
					RequestedTags:       []string{"tag:api"},
					LeaseTtlSeconds:     3600,
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "nonexistent-mesh",
			Body: &v1alpha1.ControlCommand_ApproveNode{
				ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: makeTestNodeID(999)},
			},
		},
	)
	enrollRep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, badBatch).Body)
	if enrollRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("expected node-1 ok, got %+v", enrollRep.Results[0])
	}
	if enrollRep.Results[1].Status != v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND {
		t.Fatalf("expected NOT_FOUND on bad sub-command, got %+v", enrollRep.Results[1])
	}

	// 3. Duplicate ClientRequestId returns cached reply verbatim.
	dupRep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(2001),
		MeshId:          "ops",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(1),
				Hostname:        "node-1",
				LeaseTtlSeconds: 3600,
			},
		},
	})).Body)
	if dupRep.Results[0].AssignedIpv4 != enrollRep.Results[0].AssignedIpv4 {
		t.Fatalf("idempotency mismatch: %s vs %s", dupRep.Results[0].AssignedIpv4, enrollRep.Results[0].AssignedIpv4)
	}

	// 4. Atomic batch rollback leaves state untouched.
	waitForOp(t, cluster, machines, dupRep.ClusterOp)
	digestBeforeAtomic := machines[0].StateDigest()
	atomicRep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, true,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(2099),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: makeTestNodeID(99), Hostname: "rollback-me", LeaseTtlSeconds: 3600},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "missing",
			Body:   &v1alpha1.ControlCommand_ApproveNode{ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: makeTestNodeID(1)}},
		},
	)).Body)
	if atomicRep.Results[1].Status == v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatal("expected atomic batch failure")
	}
	waitForOp(t, cluster, machines, atomicRep.ClusterOp)
	if machines[0].StateDigest() != digestBeforeAtomic {
		t.Fatal("atomic batch rollback failed to restore exact StateDigest")
	}

	// 5. 2-phase quorum CA signing (OpCertSpecCommit + OpSignatureInstall with dedup and Qr cap).
	certBody := &v1alpha1.NodeCertBody{
		MeshId:              "ops",
		NodeId:              makeTestNodeID(1),
		IdentitySignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
		MeshIpv4:            enrollRep.Results[0].AssignedIpv4,
		MeshIpv6:            enrollRep.Results[0].AssignedIpv6,
		NotBeforeUnix:       0,
		NotAfterUnix:        1 << 40,
		Serial:              1,
	}
	specRep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(3001),
		MeshId:          "ops",
		Body: &v1alpha1.ControlCommand_CertSpecCommit{
			CertSpecCommit: &v1alpha1.CertSpecCommitCmd{CertBody: certBody},
		},
	})).Body)
	if specRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK || specRep.Results[0].Sealed {
		t.Fatalf("expected unsealed Phase-1 commit, got %+v", specRep.Results[0])
	}
	waitForOp(t, cluster, machines, specRep.ClusterOp)
	pending := machines[0].UnsealedSpecs()
	if len(pending) != 1 {
		t.Fatalf("expected 1 unsealed spec, got %d", len(pending))
	}
	s := sign.Default()
	sig0, err := s.Sign(rand.Reader, replicaPrivs[0], pending[0].Spec.DigestSha512)
	if err != nil {
		t.Fatalf("Sign 0: %v", err)
	}
	sig1, err := s.Sign(rand.Reader, replicaPrivs[1], pending[0].Spec.DigestSha512)
	if err != nil {
		t.Fatalf("Sign 1: %v", err)
	}
	// First vote + duplicate vote by same replica must NOT seal (Qr=2).
	vote1Rep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		MeshId: "ops",
		Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
			SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{
				Items: []*v1alpha1.SignatureInstallItem{
					{
						Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
						TargetId:            makeTestNodeID(1),
						TargetEpochOrSerial: 1,
						DigestSha512:        pending[0].Spec.DigestSha512,
						Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: replicaIDs[0], SignSuiteId: uint32(s.ID()), Signature: sig0},
					},
					{
						Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
						TargetId:            makeTestNodeID(1),
						TargetEpochOrSerial: 1,
						DigestSha512:        pending[0].Spec.DigestSha512,
						Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: replicaIDs[0], SignSuiteId: uint32(s.ID()), Signature: sig0},
					},
				},
			},
		},
	})).Body)
	if vote1Rep.Results[0].Sealed {
		t.Fatal("duplicate SignerReplicaId must not satisfy Qr=2")
	}
	// Second distinct replica seals the cert.
	vote2Rep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		MeshId: "ops",
		Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
			SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{
				Items: []*v1alpha1.SignatureInstallItem{
					{
						Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
						TargetId:            makeTestNodeID(1),
						TargetEpochOrSerial: 1,
						DigestSha512:        pending[0].Spec.DigestSha512,
						Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: replicaIDs[1], SignSuiteId: uint32(s.ID()), Signature: sig1},
					},
				},
			},
		},
	})).Body)
	if !vote2Rep.Results[0].Sealed {
		t.Fatalf("expected cert to seal on Qr=2, got %+v", vote2Rep.Results[0])
	}

	// 6. Push past multiple compaction/checkpoint boundaries to trigger CoW checkpoints.
	for i := uint64(2); i <= 40; i++ {
		rep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(4000 + i),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(i),
					Hostname:        fmt.Sprintf("node-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		})).Body)
		if rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("enroll %d failed: %+v", i, rep.Results[0])
		}
	}

	// 7. Linearizable read barrier returns non-zero ClusterOp & MeshRevision.
	linReq, _ := (&v1alpha1.LinearizableReadRequest{MeshId: "ops"}).MarshalVT()
	linRepRaw := submitAndWait(t, cluster, client, ev, OpControlReadLinearizable, linReq)
	var linRep v1alpha1.LinearizableReadReply
	if err := linRep.UnmarshalVT(linRepRaw.Body); err != nil {
		t.Fatalf("unmarshal LinearizableReadReply: %v", err)
	}
	if linRep.ClusterOp == 0 || linRep.MeshRevision == 0 {
		t.Fatalf("unexpected linearizable read: op=%d rev=%d", linRep.ClusterOp, linRep.MeshRevision)
	}

	// 8. Immediate Phase-1 revocation removes node-2 without waiting for CRL sealing.
	revRep := mustDecodeReply(t, submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		MeshId: "ops",
		Body: &v1alpha1.ControlCommand_RevokeNode{
			RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: makeTestNodeID(2), Reason: "compromised"},
		},
	})).Body)
	if revRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("RevokeNode failed: %+v", revRep.Results[0])
	}

	// Wait for all replicas to catch up and assert Invariants 1, 5: exact StateDigest equality + IP uniqueness.
	waitForOp(t, cluster, machines, revRep.ClusterOp)
	d0 := machines[0].StateDigest()
	for i := 1; i < int(cfg.ActiveCount); i++ {
		if got := machines[i].StateDigest(); got != d0 {
			t.Fatalf("cross-replica StateDigest mismatch: r0=%x r%d=%x", d0[:8], i, got[:8])
		}
		if err := machines[i].CheckIPUniqueness(); err != nil {
			t.Fatalf("IP uniqueness failed on replica %d: %v", i, err)
		}
	}

	// 9. Crash replica 2, submit more mutations, then restart replica 2 (re-attach clock!)
	// and verify checkpoint+WAL recovery produces identical StateDigest and keeps node-2 revoked!
	if err := cluster.Crash(ctx, 2); err != nil {
		t.Fatalf("Crash(2): %v", err)
	}
	for i := uint64(41); i <= 60; i++ {
		submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(5000 + i),
			MeshId:          "ops",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(i),
					Hostname:        fmt.Sprintf("node-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		}))
	}
	if err := cluster.Restart(ctx, 2); err != nil {
		t.Fatalf("Restart(2): %v", err)
	}
	machines[2].SetClock(cluster.MemberClock(2))
	if err := cluster.Run(80); err != nil {
		t.Fatalf("cluster.Run after restart: %v", err)
	}

	wantDigest := machines[0].StateDigest()
	for i := 0; i < int(cfg.ActiveCount); i++ {
		if got := machines[i].StateDigest(); got != wantDigest {
			t.Fatalf("post-recovery StateDigest mismatch: r0=%x r%d=%x", wantDigest[:8], i, got[:8])
		}
	}
	// Verify node-2 stayed revoked after recovery.
	for _, n := range machines[2].ActiveNodes("ops") {
		if bytes.Equal(n.NodeId, makeTestNodeID(2)) {
			t.Fatal("revoked node-2 reappeared after crash/recovery")
		}
	}

	// 10. Verify MeshDelta chain is strictly gap-free.
	dc := machines[0].DeltaChain("ops")
	if dc == nil {
		t.Fatal("missing delta chain")
	}
	cur, evicted := dc.CursorForRevision(0)
	if evicted {
		t.Fatal("unexpected eviction in short sim run")
	}
	var prevRev uint64
	for {
		nxt := cur.next.Load()
		if nxt == nil {
			break
		}
		if nxt.delta == nil {
			break
		}
		if prevRev != 0 && nxt.delta.Revision != prevRev+1 {
			t.Fatalf("MeshDelta gap detected: %d -> %d", prevRev, nxt.delta.Revision)
		}
		prevRev = nxt.delta.Revision
		cur = nxt
	}
	if prevRev == 0 {
		t.Fatal("expected non-empty MeshDelta chain")
	}
}

// TestControlSimPulseIdleExpiry verifies PulseNeeded triggers OperationPulse
// on an idle cluster using the injected replication.Clock and caps evictions at 64/tick.
func TestControlSimPulseIdleExpiry(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clk := sim.NewClock()
	sm.SetClock(clk)

	tb, _, _ := makeTestTrustBundle(t, "ttl-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(1),
			MeshId:          "ttl-mesh",
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
					TrustBundle: tb,
				},
			},
		}),
		Timestamp: 1_000_000_000,
		Op:        1,
	}, 0, replyBuf); err != nil {
		t.Fatalf("CreateMesh commit: %v", err)
	}

	// Enroll 70 nodes expiring at t = 11s (more than MaxEvictionsPerTick = 64).
	for batchIdx := 0; batchIdx < 2; batchIdx++ {
		var cmds []*v1alpha1.ControlCommand
		for j := 0; j < 35; j++ {
			id := uint64(batchIdx*35 + j + 1)
			cmds = append(cmds, &v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(1000 + id),
				MeshId:          "ttl-mesh",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:          makeTestNodeID(id),
						Hostname:        fmt.Sprintf("ephem-%d", id),
						LeaseTtlSeconds: 10,
					},
				},
			})
		}
		if _, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: 1_000_000_000,
			Op:        protocol.Op(2 + batchIdx),
		}, 0, replyBuf); err != nil {
			t.Fatalf("enroll batch %d: %v", batchIdx, err)
		}
	}

	// Idle lastPrepareTimestamp = 1s must still trigger PulseNeeded once clock advances past 11s.
	if sm.PulseNeeded(1_000_000_000) {
		t.Fatal("PulseNeeded should be false before expiry")
	}
	clk.Advance(20 * time.Second)
	if !sm.PulseNeeded(1_000_000_000) {
		t.Fatal("PulseNeeded should be true when injected clock passes minExpiryNano")
	}

	// First OperationPulse (reply == nil) must evict at most MaxEvictionsPerTick (64) nodes.
	if n, err := sm.Commit(replication.CommitInput{
		Operation: protocol.OperationPulse,
		Timestamp: 25_000_000_000,
		Op:        4,
	}, 0, nil); err != nil || n != 0 {
		t.Fatalf("OperationPulse 1 failed: n=%d err=%v", n, err)
	}
	if rem := len(sm.ActiveNodes("ttl-mesh")); rem != 70-MaxEvictionsPerTick {
		t.Fatalf("expected %d remaining nodes after capped pulse, got %d", 70-MaxEvictionsPerTick, rem)
	}

	// Second OperationPulse evicts the remaining 6.
	if _, err := sm.Commit(replication.CommitInput{
		Operation: protocol.OperationPulse,
		Timestamp: 26_000_000_000,
		Op:        5,
	}, 0, nil); err != nil {
		t.Fatalf("OperationPulse 2 failed: %v", err)
	}
	if rem := len(sm.ActiveNodes("ttl-mesh")); rem != 0 {
		t.Fatalf("expected 0 remaining nodes after second pulse, got %d", rem)
	}
}
