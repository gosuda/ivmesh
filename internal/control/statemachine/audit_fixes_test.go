package statemachine

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

type abortedCheckpointProbeSM struct {
	*StateMachine
	t                   *testing.T
	checkpointCalls     int
	firstCheckpointOp   protocol.Op
	firstDurableLeafRef map[ShardKey]uint64
	fakeDelKey          ShardKey
	verifiedAbortRetry  bool
	verifiedPromotion   bool
}

func (p *abortedCheckpointProbeSM) StartCheckpoint(input replication.CheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.CheckpointManifest], error) {
	p.checkpointCalls++
	if p.checkpointCalls == 1 {
		p.firstCheckpointOp = input.Op
		// Simulate a prior aborted StartCheckpoint(Op: input.Op) that wrote
		// forfeited block address 999999 for DomainClusterMeta before yielding
		// to view change without advancing replica.checkpoint.PrepareOp().
		clusterKey := MakeShardKey(DomainClusterMeta, 0, 0)
		p.fakeDelKey = MakeShardKey(DomainCRLs, 1, 0)
		p.mu.Lock()
		p.deletedShards[p.fakeDelKey] = protocol.Op(1)
		p.pendingPersisted = &persistedTree{
			baseCheckpointOp: input.Op,
			leaves: map[ShardKey]DirectoryEntry{
				clusterKey: {
					FirstShardKey:     clusterKey,
					ChildType:         protocol.BlockValue,
					ChildAddress:      999999,
					ChildChecksum:     protocol.Checksum{0xDE, 0xAD},
					CreatedSnapshotOp: uint64(input.Op),
					ChildBodySize:     64,
				},
			},
		}
		p.mu.Unlock()

		res, err := p.StateMachine.StartCheckpoint(input, completion)
		if err != nil {
			return res, err
		}
		// Immediately after StartCheckpoint(T1):
		// 1. Retried T1 must NOT reuse forfeited address 999999.
		// 2. Durable sm.persisted must still remain at baseCheckpointOp == 0.
		// 3. sm.deletedShards must NOT have been pruned prematurely.
		p.mu.Lock()
		if p.persisted.baseCheckpointOp != 0 {
			p.mu.Unlock()
			p.t.Errorf("StartCheckpoint(T1) prematurely overwrote durable sm.persisted: base=%d", p.persisted.baseCheckpointOp)
			return res, nil
		}
		if p.pendingPersisted == nil || p.pendingPersisted.baseCheckpointOp != input.Op {
			p.mu.Unlock()
			p.t.Errorf("StartCheckpoint(T1) did not stage pendingPersisted for op %d", input.Op)
			return res, nil
		}
		if e, ok := p.pendingPersisted.leaves[clusterKey]; !ok || e.ChildAddress == 999999 {
			p.mu.Unlock()
			p.t.Errorf("retried StartCheckpoint(T1) embedded forfeited address: %+v", e)
			return res, nil
		}
		if _, stillDel := p.deletedShards[p.fakeDelKey]; !stillDel {
			p.mu.Unlock()
			p.t.Errorf("unconfirmed StartCheckpoint(T1) prematurely pruned deletedShards")
			return res, nil
		}
		p.firstDurableLeafRef = make(map[ShardKey]uint64, len(p.pendingPersisted.leaves))
		for k, e := range p.pendingPersisted.leaves {
			p.firstDurableLeafRef[k] = e.ChildAddress
		}
		p.mu.Unlock()
		p.verifiedAbortRetry = true
		return res, nil
	}

	// Second checkpoint T2 > T1 confirms T1 became durable in supervsr!
	res, err := p.StateMachine.StartCheckpoint(input, completion)
	if err != nil {
		return res, err
	}
	if p.checkpointCalls == 2 {
		clusterKey := MakeShardKey(DomainClusterMeta, 0, 0)
		p.mu.Lock()
		if p.persisted.baseCheckpointOp != p.firstCheckpointOp {
			p.mu.Unlock()
			p.t.Errorf("StartCheckpoint(T2) did not promote durable T1 (%d): got %d", p.firstCheckpointOp, p.persisted.baseCheckpointOp)
			return res, nil
		}
		if _, stillDel := p.deletedShards[p.fakeDelKey]; stillDel {
			p.mu.Unlock()
			p.t.Errorf("StartCheckpoint(T2) did not prune deletedShards <= durable T1")
			return res, nil
		}
		if e, ok := p.pendingPersisted.leaves[clusterKey]; !ok || e.ChildAddress != p.firstDurableLeafRef[clusterKey] {
			p.mu.Unlock()
			p.t.Errorf("expected untouched ClusterMeta leaf to reuse durable T1 address %d, got %+v", p.firstDurableLeafRef[clusterKey], e)
			return res, nil
		}
		p.mu.Unlock()
		p.verifiedPromotion = true
	}
	return res, nil
}

// TestAbortedCheckpointDoesNotPoisonPersisted verifies inside a real supervsr
// sim.Cluster that an aborted checkpoint never poisons durable sm.persisted or
// prunes deletedShards prematurely, retrying never embeds forfeited addresses,
// and confirming a subsequent checkpoint promotes durable state.
func TestAbortedCheckpointDoesNotPoisonPersisted(t *testing.T) {
	ctx := context.Background()
	cfg := newSimConfig(3)
	cfg.Cluster.PipelineMax = 2
	cfg.Cluster.ViewChangeHeadersSuffixMax = 3
	cfg.Cluster.CompactionOps = 4
	cfg.Cluster.JournalSlots = 32 // CheckpointInterval = 32 - (4 + 4) = 24 -> checkpoints at op 23, 47, ...
	validator := NewBlockValidator(cfg.Cluster.BlockSize, WithNoPrune(true))
	cfg.BlockValidator = validator

	probes := make([]*abortedCheckpointProbeSM, cfg.ActiveCount)
	machines := make([]*StateMachine, cfg.ActiveCount)
	cluster, err := sim.NewCluster(ctx, cfg, func(idx protocol.ReplicaIndex) replication.StateMachine {
		sm, serr := New(Config{
			Cluster:   cfg.Cluster,
			GroupID:   "cp-abort-group",
			SyncMode:  true,
			Validator: validator,
		})
		if serr != nil {
			panic(serr)
		}
		machines[idx] = sm
		p := &abortedCheckpointProbeSM{StateMachine: sm, t: t}
		probes[idx] = p
		return p
	})
	if err != nil {
		t.Fatalf("sim.NewCluster: %v", err)
	}
	defer cluster.Close(ctx)
	for i := range cfg.ActiveCount {
		machines[i].SetClock(cluster.MemberClock(protocol.ReplicaIndex(i)))
	}
	cluster.SetAllClocksSynchronized(true)

	ev := &simClientEvents{}
	client, err := cluster.AddClient(protocol.ClientID{4, 4, 4}, ev)
	if err != nil {
		t.Fatalf("AddClient: %v", err)
	}
	registerAndWait(t, cluster, client, ev)

	tb, _, _ := makeTestTrustBundle(t, "cp-mesh")
	submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(1),
		MeshId:          "cp-mesh",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
				TrustBundle: tb,
			},
		},
	}))

	// Submit enough ops to cross at least 2 checkpoints (interval=24, trigger at op 27 and 51).
	verifiedAny := false
	for i := uint64(2); i <= 65; i++ {
		submitAndWait(t, cluster, client, ev, OpControlBatch, mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(100 + i),
			MeshId:          "cp-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(i),
					Hostname:        fmt.Sprintf("cp-node-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		}))
		for _, p := range probes {
			if p != nil && p.verifiedAbortRetry && p.verifiedPromotion {
				verifiedAny = true
				break
			}
		}
		if verifiedAny {
			break
		}
	}
	if !verifiedAny {
		t.Fatalf("expected at least one replica to verify abort-retry and durable-promotion")
	}
	if err := cluster.CheckInvariants(); err != nil {
		t.Fatalf("cluster.CheckInvariants: %v", err)
	}
}

// TestExpiryMinHeapPoppedAndPulseNeededStops verifies sm.expiries is popped on
// eviction (including stale renewed entries) and PulseNeeded returns false once done.
func TestExpiryMinHeapPoppedAndPulseNeededStops(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()
	clk := sim.NewClock()
	sm.SetClock(clk)

	tb, _, _ := makeTestTrustBundle(t, "exp-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)

	mustCommit := func(op uint64, ts uint64, cmds ...*v1alpha1.ControlCommand) {
		t.Helper()
		if _, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: ts,
			Op:        protocol.Op(op),
		}, 0, replyBuf); err != nil {
			t.Fatalf("Commit op %d: %v", op, err)
		}
	}

	mustCommit(1, 1_000_000_000, &v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(1),
		MeshId:          "exp-mesh",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
				TrustBundle: tb,
			},
		},
	})
	// Enroll node 1 (expires at 11s) and node 2 (expires at 11s, then renewed to 100s -> stale entry!).
	mustCommit(2, 1_000_000_000,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(2),
			MeshId:          "exp-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(101),
					Hostname:        "n1",
					LeaseTtlSeconds: 10,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(3),
			MeshId:          "exp-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(102),
					Hostname:        "n2",
					LeaseTtlSeconds: 10,
				},
			},
		},
	)
	mustCommit(3, 2_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "exp-mesh",
		Body: &v1alpha1.ControlCommand_RenewLease{
			RenewLease: &v1alpha1.RenewLeaseCmd{
				NodeId:           makeTestNodeID(102),
				NewExpiresAtNano: 100_000_000_000,
			},
		},
	})

	clk.Advance(20 * time.Second)
	if !sm.PulseNeeded(2_000_000_000) {
		t.Fatal("expected PulseNeeded true after node 1 expiry")
	}

	// Pulse at 20s evicts node 1 and discards stale entry for node 2.
	if _, err := sm.Commit(replication.CommitInput{
		Operation: protocol.OperationPulse,
		Timestamp: 20_000_000_000,
		Op:        4,
	}, 0, nil); err != nil {
		t.Fatalf("OperationPulse: %v", err)
	}
	if len(sm.ActiveNodes("exp-mesh")) != 1 {
		t.Fatalf("expected only renewed node 2 active, got %d", len(sm.ActiveNodes("exp-mesh")))
	}
	// PulseNeeded MUST now be false at 20s because node 2 expires at 100s (and idempotency at 301s).
	if sm.PulseNeeded(20_000_000_000) {
		t.Fatalf("PulseNeeded stayed true after evictions completed (minExpiryNano=%d)", sm.minExpiryNano.Load())
	}

	// Advance past all expiries (node 2 at 100s + idempotency records at 301s) and pulse.
	clk.Advance(400 * time.Second)
	if _, err := sm.Commit(replication.CommitInput{
		Operation: protocol.OperationPulse,
		Timestamp: 500_000_000_000,
		Op:        5,
	}, 0, nil); err != nil {
		t.Fatalf("OperationPulse 2: %v", err)
	}
	sm.mu.Lock()
	heapLen := sm.expiries.Len()
	sm.mu.Unlock()
	if heapLen != 0 {
		t.Fatalf("expected sm.expiries heap completely drained, got len=%d", heapLen)
	}
	if sm.PulseNeeded(500_000_000_000) {
		t.Fatal("expected PulseNeeded false once heap is empty")
	}
}

// TestAtomicBatchRollbackNoEvictionLeakAndLiveSubscriberPreserved verifies that
// a failed atomic batch does not leak evicted deltas and preserves live
// SyncStream DeltaChain cursors.
func TestAtomicBatchRollbackNoEvictionLeakAndLiveSubscriberPreserved(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()

	tb, _, _ := makeTestTrustBundle(t, "atomic-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)

	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false,
			&v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(1),
				MeshId:          "atomic-mesh",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: tb,
					},
				},
			},
			&v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(2),
				MeshId:          "atomic-mesh",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:          makeTestNodeID(10),
						Hostname:        "expiring-node",
						LeaseTtlSeconds: 5,
					},
				},
			},
		),
		Timestamp: 1_000_000_000,
		Op:        1,
	}, 0, replyBuf); err != nil {
		t.Fatalf("seed commit: %v", err)
	}

	dcBefore := sm.DeltaChain("atomic-mesh")
	cur := dcBefore.Cursor()
	revBefore := dcBefore.LatestRevision()
	digestBefore := sm.StateDigest()

	// Start a live subscriber waiting on cur.
	gotCh := make(chan *MeshDelta, 2)
	doneCh := make(chan struct{})
	defer close(doneCh)
	go func() {
		_, delta, st := NextDelta(cur, doneCh)
		if st == DeltaOK {
			gotCh <- delta
		}
	}()

	// Submit a FAILING atomic batch at t=20s (when expiring-node would be evicted).
	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, true,
			&v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(3),
				MeshId:          "atomic-mesh",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:          makeTestNodeID(11),
						Hostname:        "rolled-back",
						LeaseTtlSeconds: 3600,
					},
				},
			},
			&v1alpha1.ControlCommand{
				MeshId: "missing-mesh",
				Body: &v1alpha1.ControlCommand_ApproveNode{
					ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: makeTestNodeID(10)},
				},
			},
		),
		Timestamp: 20_000_000_000,
		Op:        2,
	}, 0, replyBuf); err != nil {
		t.Fatalf("failed atomic commit: %v", err)
	}

	// Verify ZERO state mutation and ZERO leaked eviction delta!
	if sm.StateDigest() != digestBefore {
		t.Fatal("atomic batch rollback did not restore exact StateDigest")
	}
	if sm.DeltaChain("atomic-mesh") != dcBefore {
		t.Fatal("atomic batch rollback replaced DeltaChain pointer instead of preserving it")
	}
	if dcBefore.LatestRevision() != revBefore {
		t.Fatalf("atomic batch rollback leaked delta: rev %d -> %d", revBefore, dcBefore.LatestRevision())
	}
	select {
	case leaked := <-gotCh:
		t.Fatalf("subscriber received leaked delta from rolled-back atomic batch: %+v", leaked)
	case <-time.After(20 * time.Millisecond):
	}

	// Now commit a valid update and verify the EXISTING subscriber wakes immediately.
	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(4),
			MeshId:          "atomic-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(12),
					Hostname:        "live-node",
					LeaseTtlSeconds: 3600,
				},
			},
		}),
		Timestamp: 2_000_000_000,
		Op:        3,
	}, 0, replyBuf); err != nil {
		t.Fatalf("post-rollback commit: %v", err)
	}

	select {
	case delta := <-gotCh:
		if delta.Revision != revBefore+1 {
			t.Fatalf("expected revision %d, got %d", revBefore+1, delta.Revision)
		}
	case <-time.After(time.Second):
		t.Fatal("live subscriber hung after atomic batch rollback")
	}
}

// TestMultiCommandBatchConsistentMeshRevision verifies every sub-command,
// NodeRecord, PolicyEpochBody, reply, and MeshDelta in a multi-command batch
// shares the exact same batchRev = prevRev + 1 with zero overwrite/collision.
func TestMultiCommandBatchConsistentMeshRevision(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()

	tb, _, _ := makeTestTrustBundle(t, "rev-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)

	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(1),
			MeshId:          "rev-mesh",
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
		t.Fatalf("CreateMesh: %v", err)
	}

	// Multi-command batch with 3 mutations on rev-mesh (prevRev == 1 -> batchRev == 2).
	n, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false,
			&v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(2),
				MeshId:          "rev-mesh",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: makeTestNodeID(10), Hostname: "n1", LeaseTtlSeconds: 3600},
				},
			},
			&v1alpha1.ControlCommand{
				ClientRequestId: makeTestNodeID(3),
				MeshId:          "rev-mesh",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: makeTestNodeID(11), Hostname: "n2", LeaseTtlSeconds: 3600},
				},
			},
			&v1alpha1.ControlCommand{
				MeshId: "rev-mesh",
				Body: &v1alpha1.ControlCommand_UpdatePolicy{
					UpdatePolicy: &v1alpha1.UpdatePolicyCmd{
						Policy: &v1alpha1.MeshPolicySpec{DefaultAction: "allow"},
					},
				},
			},
		),
		Timestamp: 2_000_000_000,
		Op:        2,
	}, 0, replyBuf)
	if err != nil {
		t.Fatalf("multi-command batch: %v", err)
	}
	rep := mustDecodeReply(t, replyBuf[:n])
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK || r.MeshRevision != 2 {
			t.Fatalf("result[%d] = status=%v rev=%d, want OK rev=2", i, r.Status, r.MeshRevision)
		}
	}
	meta := sm.MeshMeta("rev-mesh")
	if meta.MeshRevision != 2 {
		t.Fatalf("MeshMeta.MeshRevision = %d, want 2", meta.MeshRevision)
	}
	var pb v1alpha1.PolicyEpochBody
	if err := pb.UnmarshalVT(meta.SealedPolicy.BodyBytes); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if pb.MeshRevision != 2 {
		t.Fatalf("PolicyEpochBody.MeshRevision = %d, want 2", pb.MeshRevision)
	}
	for _, id := range [][]byte{makeTestNodeID(10), makeTestNodeID(11)} {
		rec := sm.NodeRecord("rev-mesh", id)
		if rec == nil || rec.LastModifiedRevision != 2 {
			t.Fatalf("NodeRecord.LastModifiedRevision = %v, want 2", rec)
		}
	}
	if got := sm.DeltaChain("rev-mesh").LatestRevision(); got != 2 {
		t.Fatalf("DeltaChain.LatestRevision = %d, want 2", got)
	}

	// Next batch must advance to revision 3 with zero collision.
	n2, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body: mustBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(4),
			MeshId:          "rev-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: makeTestNodeID(12), Hostname: "n3", LeaseTtlSeconds: 3600},
			},
		}),
		Timestamp: 3_000_000_000,
		Op:        3,
	}, 0, replyBuf)
	if err != nil {
		t.Fatalf("next batch: %v", err)
	}
	rep2 := mustDecodeReply(t, replyBuf[:n2])
	if rep2.Results[0].MeshRevision != 3 || sm.DeltaChain("rev-mesh").LatestRevision() != 3 {
		t.Fatalf("expected revision 3, got reply=%d chain=%d", rep2.Results[0].MeshRevision, sm.DeltaChain("rev-mesh").LatestRevision())
	}
}

// TestSingleUsePreAuthKeyNotBurnedOnFailureAndIPv4Wraparound verifies that
// failed enrollments do not burn single-use PreAuthKeys and that NextIpv4Cursor
// wraps modulo the usable host range to reuse freed IPs.
func TestSingleUsePreAuthKeyNotBurnedOnFailureAndIPv4Wraparound(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()

	tb, _, _ := makeTestTrustBundle(t, "ipam-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	var op uint64
	exec := func(cmds ...*v1alpha1.ControlCommand) *v1alpha1.ControlCommandBatchReply {
		t.Helper()
		op++
		n, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: op * 1_000_000_000,
			Op:        protocol.Op(op),
		}, 0, replyBuf)
		if err != nil {
			t.Fatalf("Commit op %d: %v", op, err)
		}
		return mustDecodeReply(t, replyBuf[:n])
	}

	// /29 has 5 usable host offsets (.2, .3, .4, .5, .6).
	exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(1),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/29"},
				TrustBundle: tb,
			},
		},
	})

	pakHash := sha512Bytes([]byte("one-shot-secret"))
	exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(2),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
			CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
				KeyHash:       pakHash,
				CreatedBy:     "admin",
				Reusable:      false,
				ExpiresAtNano: 1 << 60,
			},
		},
	})

	// Enroll 5 nodes filling all 5 IPv4 slots.
	for i := uint64(1); i <= 5; i++ {
		rep := exec(&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(100 + i),
			MeshId:          "ipam-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          makeTestNodeID(i),
					Hostname:        fmt.Sprintf("n-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		})
		if rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("enroll %d failed: %+v", i, rep.Results[0])
		}
	}

	// Attempt enrollment with single-use PAK when duplicate node_id fails -> PAK must NOT burn.
	dupRep := exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(200),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(1), // already enrolled
				Hostname:        "dup",
				PreAuthKeyHash:  pakHash,
				LeaseTtlSeconds: 3600,
			},
		},
	})
	if dupRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS {
		t.Fatalf("expected ALREADY_EXISTS, got %+v", dupRep.Results[0])
	}

	// Attempt enrollment with single-use PAK when IPv4 exhausted -> PAK must NOT burn.
	exhRep := exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(201),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(6),
				Hostname:        "sixth",
				PreAuthKeyHash:  pakHash,
				LeaseTtlSeconds: 3600,
			},
		},
	})
	if exhRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_IPAM_EXHAUSTED {
		t.Fatalf("expected IPAM_EXHAUSTED, got %+v", exhRep.Results[0])
	}

	// Revoke nodes 2 and 4 to free two IPs, then enroll node 6 using the STILL-UNBURNED single-use PAK!
	exec(
		&v1alpha1.ControlCommand{
			MeshId: "ipam-mesh",
			Body:   &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: makeTestNodeID(2)}},
		},
		&v1alpha1.ControlCommand{
			MeshId: "ipam-mesh",
			Body:   &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: makeTestNodeID(4)}},
		},
	)

	okRep := exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(202),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(6),
				Hostname:        "reused-1",
				PreAuthKeyHash:  pakHash,
				LeaseTtlSeconds: 3600,
			},
		},
	})
	if okRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK || okRep.Results[0].AssignedIpv4 == "" {
		t.Fatalf("expected single-use PAK + wrapped IPv4 reuse to succeed, got %+v", okRep.Results[0])
	}

	// Reusing the same single-use PAK now MUST fail because it was actually consumed.
	burnRep := exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(203),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(7),
				Hostname:        "reused-2",
				PreAuthKeyHash:  pakHash,
				LeaseTtlSeconds: 3600,
			},
		},
	})
	if burnRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED {
		t.Fatalf("expected consumed single-use PAK to fail UNAUTHORIZED, got %+v", burnRep.Results[0])
	}

	// Enrolling node 7 without PAK reuses the second freed IPv4 across wraparound.
	okRep2 := exec(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(204),
		MeshId:          "ipam-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(7),
				Hostname:        "reused-2",
				LeaseTtlSeconds: 3600,
			},
		},
	})
	if okRep2.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK || okRep2.Results[0].AssignedIpv4 == "" {
		t.Fatalf("expected second wrapped IPv4 reuse to succeed, got %+v", okRep2.Results[0])
	}
	if err := sm.CheckIPUniqueness(); err != nil {
		t.Fatalf("CheckIPUniqueness: %v", err)
	}
}

// TestUpdateEndpointsVerifiesSelfSignatureAndMonotonicSeq verifies that
// applyUpdateEndpointsLocked rejects forged/unsigned/expired/stale endpoints
// and accepts properly self-signed SignedNodeEndpoints.
func TestUpdateEndpointsVerifiesSelfSignatureAndMonotonicSeq(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()

	s := sign.Default()
	nodePub, nodePriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, attackerPriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey attacker: %v", err)
	}
	tb, _, _ := makeTestTrustBundle(t, "ep-mesh")
	nodeID := makeTestNodeID(55)
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)

	var op uint64
	exec := func(ts uint64, cmds ...*v1alpha1.ControlCommand) *v1alpha1.ControlCommandBatchReply {
		t.Helper()
		op++
		n, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: ts,
			Op:        protocol.Op(op),
		}, 0, replyBuf)
		if err != nil {
			t.Fatalf("Commit op %d: %v", op, err)
		}
		return mustDecodeReply(t, replyBuf[:n])
	}

	exec(1_000_000_000,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(1),
			MeshId:          "ep-mesh",
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
					TrustBundle: tb,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(2),
			MeshId:          "ep-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              nodeID,
					Hostname:            "ep-node",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      nodePub,
					LeaseTtlSeconds:     3600,
				},
			},
		},
	)

	makeSignedEP := func(mesh string, nid []byte, seq uint64, expUnix int64, priv []byte) *v1alpha1.SignedNodeEndpoints {
		body, err := (&v1alpha1.NodeEndpointsBody{
			MeshId:        mesh,
			NodeId:        nid,
			Seq:           seq,
			ExpiresAtUnix: expUnix,
			IvnpDestB32:   "test.b32.ivnp",
		}).MarshalVT()
		if err != nil {
			t.Fatal(err)
		}
		var sig []byte
		if len(priv) > 0 {
			sig, err = s.Sign(rand.Reader, priv, NodeEndpointsSignBytes(body))
			if err != nil {
				t.Fatal(err)
			}
		}
		return &v1alpha1.SignedNodeEndpoints{
			BodyBytes:   body,
			SignSuiteId: uint32(s.ID()),
			Signature:   sig,
		}
	}

	// 1. Unsigned endpoints rejected.
	r := exec(10_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: makeSignedEP("ep-mesh", nodeID, 1, 1000, nil),
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT {
		t.Fatalf("expected INVALID_ARGUMENT for unsigned endpoints, got %+v", r.Results[0])
	}

	// 2. Attacker-signed endpoints rejected.
	r = exec(10_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: makeSignedEP("ep-mesh", nodeID, 1, 1000, attackerPriv),
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED {
		t.Fatalf("expected UNAUTHORIZED for attacker-signed endpoints, got %+v", r.Results[0])
	}

	// 3. Expired endpoints rejected.
	r = exec(2000_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: makeSignedEP("ep-mesh", nodeID, 1, 1000, nodePriv),
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED {
		t.Fatalf("expected EXPIRED for expired endpoints, got %+v", r.Results[0])
	}

	// 4. Valid self-signed endpoints accepted.
	validEP := makeSignedEP("ep-mesh", nodeID, 1, 5000, nodePriv)
	r = exec(10_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: validEP,
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("expected OK for valid self-signed endpoints, got %+v", r.Results[0])
	}
	if rec := sm.NodeRecord("ep-mesh", nodeID); rec == nil || !bytes.Equal(rec.Endpoints.Signature, validEP.Signature) {
		t.Fatalf("expected node endpoints updated")
	}

	// 5. Replayed/stale seq rejected with CONFLICT.
	r = exec(11_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: validEP,
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_CONFLICT {
		t.Fatalf("expected CONFLICT for stale seq, got %+v", r.Results[0])
	}

	// 6. Strictly higher seq accepted.
	r = exec(12_000_000_000, &v1alpha1.ControlCommand{
		MeshId: "ep-mesh",
		Body: &v1alpha1.ControlCommand_UpdateEndpoints{
			UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
				NodeId:    nodeID,
				Endpoints: makeSignedEP("ep-mesh", nodeID, 2, 5000, nodePriv),
			},
		},
	})
	if r.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("expected OK for seq=2, got %+v", r.Results[0])
	}
}

// assertRecordsMatchFullRebuild asserts every shard's incremental s.records
// CoW B-tree matches buildRecordsTree(s.domain, s.payload) byte-for-byte.
func assertRecordsMatchFullRebuild(t *testing.T, sm *StateMachine, stage string) {
	t.Helper()
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.shards.Ascend(func(k ShardKey, s *shard) bool {
		want := buildRecordsTree(s.domain, s.payload)
		got := s.records
		if got == nil {
			t.Errorf("%s: shard %v has nil s.records", stage, k)
			return false
		}
		if got.Len() != want.Len() {
			t.Errorf("%s: shard %v (domain=%d) records len=%d, want %d", stage, k, s.domain, got.Len(), want.Len())
			return false
		}
		want.Ascend(func(rk string, wantVal []byte) bool {
			gotVal, ok := got.Get(rk)
			if !ok {
				t.Errorf("%s: shard %v (domain=%d) missing key %x", stage, k, s.domain, []byte(rk))
				return false
			}
			if !bytes.Equal(gotVal, wantVal) {
				t.Errorf("%s: shard %v (domain=%d) value mismatch for key %x: got %d bytes, want %d bytes", stage, k, s.domain, []byte(rk), len(gotVal), len(wantVal))
				return false
			}
			return true
		})
		return true
	})
}

// TestIncrementalRecordsTreeMatchesFullRebuild verifies that incremental CoW
// updates to s.records across all mutators match buildRecordsTree byte-for-byte.
func TestIncrementalRecordsTreeMatchesFullRebuild(t *testing.T) {
	sm, err := New(Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()

	s := sign.Default()
	n1Pub, n1Priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey n1: %v", err)
	}
	n2Pub, _, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey n2: %v", err)
	}
	n3Pub, _, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey n3: %v", err)
	}

	tb, repPrivs, repIDs := makeTestTrustBundle(t, "inc-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	var op uint64
	exec := func(ts uint64, cmds ...*v1alpha1.ControlCommand) *v1alpha1.ControlCommandBatchReply {
		t.Helper()
		op++
		n, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: ts,
			Op:        protocol.Op(op),
		}, 0, replyBuf)
		if err != nil {
			t.Fatalf("Commit op %d: %v", op, err)
		}
		return mustDecodeReply(t, replyBuf[:n])
	}
	pulse := func(ts uint64) {
		t.Helper()
		op++
		if _, err := sm.Commit(replication.CommitInput{
			Operation: protocol.OperationPulse,
			Timestamp: ts,
			Op:        protocol.Op(op),
		}, 0, nil); err != nil {
			t.Fatalf("Pulse op %d: %v", op, err)
		}
	}

	node1 := makeTestNodeID(101)
	node2 := makeTestNodeID(102)
	node3 := makeTestNodeID(103)
	pak1 := sha512Bytes([]byte("pak-single-use"))
	pak2 := sha512Bytes([]byte("pak-expiring"))

	// 1. CreateMesh + UpsertUser + CreatePreAuthKeys.
	rep := exec(1_000_000_000,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(1),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
					TrustBundle: tb,
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_UpsertUser{
				UpsertUser: &v1alpha1.UpsertUserCmd{
					UserId:  "alice",
					Subject: "sub:alice",
					Groups:  []string{"ops", "eng"},
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(2),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
				CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
					KeyHash:       pak1,
					CreatedBy:     "alice",
					Tags:          []string{"web"},
					Reusable:      false,
					ExpiresAtNano: 1000_000_000_000,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(3),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
				CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
					KeyHash:       pak2,
					CreatedBy:     "alice",
					Reusable:      true,
					ExpiresAtNano: 50_000_000_000,
				},
			},
		},
	)
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("step 1 cmd %d failed: %+v", i, r)
		}
	}
	assertRecordsMatchFullRebuild(t, sm, "create+user+paks")

	// 2. Update existing user + enroll 3 nodes (node1 via single-use PAK, node2 manual approval, node3 short TTL).
	rep = exec(2_000_000_000,
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_UpsertUser{
				UpsertUser: &v1alpha1.UpsertUserCmd{
					UserId:   "alice",
					Subject:  "sub:alice-v2",
					Groups:   []string{"admin"},
					Disabled: false,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(4),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              node1,
					Hostname:            "node-1",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      n1Pub,
					PreAuthKeyHash:      pak1,
					LeaseTtlSeconds:     3600,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(5),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:                node2,
					Hostname:              "node-2",
					IdentitySignSuiteId:   uint32(s.ID()),
					IdentityPubKey:        n2Pub,
					RequireManualApproval: true,
					LeaseTtlSeconds:       3600,
				},
			},
		},
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(6),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              node3,
					Hostname:            "node-3",
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      n3Pub,
					LeaseTtlSeconds:     10,
				},
			},
		},
	)
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("step 2 cmd %d failed: %+v", i, r)
		}
	}
	assertRecordsMatchFullRebuild(t, sm, "upsertUser+enroll3")

	// 3. Approve node2, update endpoints on node1, update routes on node1, renew lease on node2.
	epBody, err := (&v1alpha1.NodeEndpointsBody{
		MeshId:        "inc-mesh",
		NodeId:        node1,
		Seq:           1,
		ExpiresAtUnix: 5000,
		IvnpDestB32:   "node1.b32.ivnp",
	}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	epSig, err := s.Sign(rand.Reader, n1Priv, NodeEndpointsSignBytes(epBody))
	if err != nil {
		t.Fatal(err)
	}

	rep = exec(3_000_000_000,
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_ApproveNode{
				ApproveNode: &v1alpha1.ApproveNodeCmd{
					NodeId:       node2,
					ApprovedTags: []string{"db", "prod"},
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_UpdateEndpoints{
				UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
					NodeId: node1,
					Endpoints: &v1alpha1.SignedNodeEndpoints{
						BodyBytes:   epBody,
						SignSuiteId: uint32(s.ID()),
						Signature:   epSig,
					},
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_UpdateRoutes{
				UpdateRoutes: &v1alpha1.UpdateRoutesCmd{
					NodeId: node1,
					ApprovedRoutes: []*v1alpha1.ApprovedRoute{
						{Cidr: "10.10.0.0/16", Kind: v1alpha1.RouteKind_ROUTE_KIND_SUBNET},
					},
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_RenewLease{
				RenewLease: &v1alpha1.RenewLeaseCmd{
					NodeId:           node2,
					NewExpiresAtNano: 7200_000_000_000,
				},
			},
		},
	)
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("step 3 cmd %d failed: %+v", i, r)
		}
	}
	assertRecordsMatchFullRebuild(t, sm, "approve+endpoints+routes+renew")

	// 4. CertSpecCommit + SignatureInstallBatch (cert seal on node1).
	certBody := &v1alpha1.NodeCertBody{
		MeshId:              "inc-mesh",
		NodeId:              node1,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      n1Pub,
		NotBeforeUnix:       1,
		NotAfterUnix:        80,
		Serial:              77,
	}
	certBodyBytes, err := certBody.MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	certDigest := sha512Bytes(certBodyBytes)
	sig0, err := s.Sign(rand.Reader, repPrivs[0], certDigest)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := s.Sign(rand.Reader, repPrivs[1], certDigest)
	if err != nil {
		t.Fatal(err)
	}
	rep = exec(4_000_000_000,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(7),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_CertSpecCommit{
				CertSpecCommit: &v1alpha1.CertSpecCommitCmd{
					CertBody:     certBody,
					DigestSha512: certDigest,
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
				SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{
					Items: []*v1alpha1.SignatureInstallItem{
						{
							Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
							TargetId:            node1,
							TargetEpochOrSerial: 77,
							DigestSha512:        certDigest,
							Signature: &v1alpha1.QuorumSignature{
								SignerReplicaId: repIDs[0],
								SignSuiteId:     uint32(s.ID()),
								Signature:       sig0,
							},
						},
						{
							Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
							TargetId:            node1,
							TargetEpochOrSerial: 77,
							DigestSha512:        certDigest,
							Signature: &v1alpha1.QuorumSignature{
								SignerReplicaId: repIDs[1],
								SignSuiteId:     uint32(s.ID()),
								Signature:       sig1,
							},
						},
					},
				},
			},
		},
	)
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("step 4 cmd %d failed: %+v", i, r)
		}
	}
	assertRecordsMatchFullRebuild(t, sm, "certSeal")

	// 5. Revoke node1 (keeps revoked NodeRecord in DomainNodes, inserts CRL entry in DomainCRLs)
	//    and enroll+revoke another node so DomainCRLs stays non-empty after first CRL eviction.
	node4 := makeTestNodeID(104)
	rep = exec(5_000_000_000,
		&v1alpha1.ControlCommand{
			ClientRequestId: makeTestNodeID(8),
			MeshId:          "inc-mesh",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          node4,
					Hostname:        "node-4",
					LeaseTtlSeconds: 3600,
				},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_RevokeNode{
				RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: node1, Reason: "rotated"},
			},
		},
		&v1alpha1.ControlCommand{
			MeshId: "inc-mesh",
			Body: &v1alpha1.ControlCommand_RevokeNode{
				RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: node4, Reason: "retired"},
			},
		},
	)
	for i, r := range rep.Results {
		if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("step 5 cmd %d failed: %+v", i, r)
		}
	}
	assertRecordsMatchFullRebuild(t, sm, "revoke")

	// 6. TTL evictions:
	//    - at 20s: node3 expires (expiryNode deletes from DomainNodes while node1/node2/node4 remain)
	pulse(20_000_000_000)
	assertRecordsMatchFullRebuild(t, sm, "evictNode")

	//    - at 60s: pak2 expires (expiryPreAuth deletes from DomainUsersGroupsAndPreAuth while user+pak1 remain)
	pulse(60_000_000_000)
	assertRecordsMatchFullRebuild(t, sm, "evictPreAuth")

	//    - at 100s: node1 CRL (NotAfterUnix=80) expires (expiryCRL deletes from DomainCRLs while node4 CRL remains)
	pulse(100_000_000_000)
	assertRecordsMatchFullRebuild(t, sm, "evictCRL")

	//    - at 302s: idempotency records from op 1 (expires at 301s) expire while op 4/5 records (expires at 304/305s) remain!
	pulse(302_000_000_000)
	assertRecordsMatchFullRebuild(t, sm, "evictIdempotencyPartial")

	//    - at 400s: all remaining idempotency records expire (bucket deleted cleanly).
	pulse(400_000_000_000)
	assertRecordsMatchFullRebuild(t, sm, "evictIdempotencyAll")
}

// TestACLNodeSignatureNoInPlaceMutationAndFastPath verifies that nodeSignature
// never mutates caller Tags/Groups slices in place and that the default-policy
// ACL fast path preserves exact visibility semantics across enrollments.
func TestACLNodeSignatureNoInPlaceMutationAndFastPath(t *testing.T) {
	tags2 := []string{"zebra", "alpha"}
	tags3 := []string{"charlie", "alpha", "bravo"}
	groups2 := []string{"z-team", "a-team"}
	groups3 := []string{"g3", "g1", "g2"}

	nodes := []NodeClassIdentity{
		{NodeID: "n-2", Tags: tags2, Groups: groups2},
		{NodeID: "n-1", Tags: tags3, Groups: groups3},
		{NodeID: "n-3", Tags: []string{"only"}, Groups: []string{"solo"}},
		{NodeID: "n-4"},
	}
	tbl := CompileSelectorClassTable(1, false, nil, nodes)

	// Verify caller slices were NOT mutated in place.
	if tags2[0] != "zebra" || tags2[1] != "alpha" {
		t.Fatalf("tags2 mutated in place: %v", tags2)
	}
	if tags3[0] != "charlie" || tags3[1] != "alpha" || tags3[2] != "bravo" {
		t.Fatalf("tags3 mutated in place: %v", tags3)
	}
	if groups2[0] != "z-team" || groups2[1] != "a-team" {
		t.Fatalf("groups2 mutated in place: %v", groups2)
	}
	if groups3[0] != "g3" || groups3[1] != "g1" || groups3[2] != "g2" {
		t.Fatalf("groups3 mutated in place: %v", groups3)
	}

	// Verify equivalent unsorted/sorted tag sets map to the exact same class.
	c1 := tbl.ClassForNode(NodeClassIdentity{NodeID: "x", Tags: []string{"alpha", "zebra"}, Groups: []string{"a-team", "z-team"}})
	c2 := tbl.ClassForNode(NodeClassIdentity{NodeID: "y", Tags: []string{"zebra", "alpha"}, Groups: []string{"z-team", "a-team"}})
	if c1 == 0 || c1 != c2 {
		t.Fatalf("expected identical class for reordered tags/groups, got c1=%d c2=%d", c1, c2)
	}

	// Verify fast path in StateMachine reuses PolicyClasses pointer when enrolling
	// another node with identical tags under default empty policy, and recompiles
	// when a new tag combination arrives.
	sm, err := New(Config{Cluster: replication.DefaultClusterConfig(), SyncMode: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sm.Close()
	tb, _, _ := makeTestTrustBundle(t, "acl-fp-mesh")
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	var op uint64
	commit := func(cmds ...*v1alpha1.ControlCommand) {
		t.Helper()
		op++
		if _, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      mustBatch(t, false, cmds...),
			Timestamp: op * 1_000_000_000,
			Op:        protocol.Op(op),
		}, 0, replyBuf); err != nil {
			t.Fatalf("Commit op %d: %v", op, err)
		}
	}

	commit(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(1),
		MeshId:          "acl-fp-mesh",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
				TrustBundle: tb,
			},
		},
	})
	commit(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(2),
		MeshId:          "acl-fp-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(10),
				Hostname:        "n1",
				RequestedTags:   []string{"web"},
				LeaseTtlSeconds: 3600,
			},
		},
	})
	clsAfterFirst := sm.MeshSnapshot("acl-fp-mesh").PolicyClasses

	// Second node with same tags hits fast path -> same PolicyClasses pointer!
	commit(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(3),
		MeshId:          "acl-fp-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(11),
				Hostname:        "n2",
				RequestedTags:   []string{"web"},
				LeaseTtlSeconds: 3600,
			},
		},
	})
	clsAfterSecond := sm.MeshSnapshot("acl-fp-mesh").PolicyClasses
	if clsAfterSecond != clsAfterFirst {
		t.Fatal("expected ACL fast path to reuse existing SelectorClassTable for identical tags under default policy")
	}

	// Third node with new tags forces full recompile!
	commit(&v1alpha1.ControlCommand{
		ClientRequestId: makeTestNodeID(4),
		MeshId:          "acl-fp-mesh",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{
				NodeId:          makeTestNodeID(12),
				Hostname:        "n3",
				RequestedTags:   []string{"db"},
				LeaseTtlSeconds: 3600,
			},
		},
	})
	clsAfterThird := sm.MeshSnapshot("acl-fp-mesh").PolicyClasses
	if clsAfterThird == clsAfterSecond {
		t.Fatal("expected new tag combination to trigger SelectorClassTable recompile")
	}
	if clsAfterThird.ClassForNode(NodeClassIdentity{NodeID: string(makeTestNodeID(12)), Tags: []string{"db"}}) == 0 {
		t.Fatal("expected recompiled table to contain new tag class")
	}
}
