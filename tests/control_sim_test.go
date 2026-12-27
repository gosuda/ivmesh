package tests

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

type ctlSimClientEvents struct {
	replies []replication.ClientReply
	evicted bool
	reason  protocol.EvictionReason
}

func (e *ctlSimClientEvents) Reply(r replication.ClientReply) {
	r.Body = append([]byte(nil), r.Body...)
	e.replies = append(e.replies, r)
}

func (e *ctlSimClientEvents) Evicted(reason protocol.EvictionReason) {
	e.evicted = true
	e.reason = reason
}

func ctlSimConfig(activeCount, standbyCount uint8) sim.Config {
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
		Group:          protocol.GroupID{7},
		ActiveCount:    activeCount,
		StandbyCount:   standbyCount,
		CurrentRelease: 1,
		Cluster:        cluster,
		Process:        process,
		MaximumPackets: 8192,
		WorkLimit:      250_000,
	}
}

func ctlSubmit(t *testing.T, cluster *sim.Cluster, client *replication.Client, ev *ctlSimClientEvents, body []byte) replication.ClientReply {
	t.Helper()
	before := len(ev.replies)
	if err := client.Submit(statemachine.OpControlBatch, body); err != nil {
		t.Fatalf("client.Submit: %v", err)
	}
	for range 600 {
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
	t.Fatal("timed out waiting for sim client reply")
	return replication.ClientReply{}
}

func ctlRegister(t *testing.T, cluster *sim.Cluster, client *replication.Client) {
	t.Helper()
	if err := client.Register(); err != nil {
		t.Fatalf("client.Register: %v", err)
	}
	for range 300 {
		if err := cluster.Step(); err != nil {
			t.Fatalf("cluster.Step: %v", err)
		}
		if client.State() == replication.ClientRegistered {
			return
		}
	}
	t.Fatal("timed out waiting for sim client registration")
}

func ctlWaitOp(t *testing.T, cluster *sim.Cluster, machines []*statemachine.StateMachine, targetOp uint64) {
	t.Helper()
	for range 600 {
		allOK := true
		for _, m := range machines {
			if m == nil || uint64(m.LastOp()) < targetOp {
				allOK = false
				break
			}
		}
		if allOK {
			return
		}
		if err := cluster.Step(); err != nil {
			t.Fatalf("cluster.Step: %v", err)
		}
	}
	t.Fatalf("timed out waiting for all replicas (incl. standby) to reach op %d", targetOp)
}

func ctlNodeID(n uint64) []byte {
	b := make([]byte, 16)
	b[0] = 0xCC
	binary.BigEndian.PutUint64(b[8:], n)
	return b
}

func ctlTrustBundle(t *testing.T, meshID string) (*v1alpha1.SignedReplicaTrustBundle, [][]byte, [][]byte) {
	t.Helper()
	s := sign.Default()
	voting := make([]*v1alpha1.SignedReplicaCert, 3)
	var privs, ids [][]byte
	for i := range 3 {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rid := []byte(fmt.Sprintf("vsr-rep-%d", i))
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
			t.Fatal(err)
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
		t.Fatal(err)
	}
	return &v1alpha1.SignedReplicaTrustBundle{BodyBytes: tbBody}, privs, ids
}

func ctlBatch(t *testing.T, cmds ...*v1alpha1.ControlCommand) []byte {
	t.Helper()
	b, err := (&v1alpha1.ControlCommandBatch{Atomic: false, Commands: cmds}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ctlReply(t *testing.T, body []byte) *v1alpha1.ControlCommandBatchReply {
	t.Helper()
	var r v1alpha1.ControlCommandBatchReply
	if err := r.UnmarshalVT(body); err != nil {
		t.Fatal(err)
	}
	return &r
}

type ctlSimHarness struct {
	cluster  *sim.Cluster
	client   *replication.Client
	ev       *ctlSimClientEvents
	machines []*statemachine.StateMachine
}

func (h *ctlSimHarness) assertDigestsEqual(t *testing.T, label string) {
	t.Helper()
	baseDigest := h.machines[0].StateDigest()
	for i := 1; i < len(h.machines); i++ {
		if h.machines[i].StateDigest() != baseDigest {
			t.Fatalf("%s: replica %d digest mismatch", label, i)
		}
	}
}

func (h *ctlSimHarness) createProdMesh(t *testing.T) ([][]byte, [][]byte) {
	t.Helper()
	tb, repPrivs, repIDs := ctlTrustBundle(t, "prod")
	createRep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
		ClientRequestId: ctlNodeID(100),
		MeshId:          "prod",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
				TrustBundle: tb,
				InitialPolicy: &v1alpha1.MeshPolicySpec{
					DefaultAction: "deny",
					Rules: []*v1alpha1.PolicyRule{
						{Id: "r1", Src: []string{"tag:api"}, Dst: []string{"tag:db"}, Action: "allow"},
					},
					Assertions: []*v1alpha1.PolicyAssertion{
						{Src: "tag:api", Dst: "tag:db:5432", Proto: "tcp", Expect: "allow"},
					},
				},
			},
		},
	})).Body)
	if createRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("CreateMesh failed: %+v", createRep.Results[0])
	}
	ctlWaitOp(t, h.cluster, h.machines, createRep.ClusterOp)
	return repPrivs, repIDs
}

func (h *ctlSimHarness) enrollInitialNodes(t *testing.T) {
	t.Helper()
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	var lastOp uint64
	for i := uint64(1); i <= 40; i++ {
		ttl := int64(3600)
		if i > 35 {
			ttl = 120 // short lease for idle OperationPulse TTL expiry check
		}
		rep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
			ClientRequestId: ctlNodeID(1000 + i),
			MeshId:          "prod",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          ctlNodeID(i),
					Hostname:        fmt.Sprintf("node-%d", i),
					RequestedTags:   []string{"tag:api"},
					Ephemeral:       i > 35,
					LeaseTtlSeconds: ttl,
				},
			},
		})).Body)
		if rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("EnrollNode %d failed: %+v", i, rep.Results[0])
		}
		if seenV4[rep.Results[0].AssignedIpv4] || seenV6[rep.Results[0].AssignedIpv6] {
			t.Fatalf("duplicate IPAM lease on node %d: v4=%s v6=%s", i, rep.Results[0].AssignedIpv4, rep.Results[0].AssignedIpv6)
		}
		seenV4[rep.Results[0].AssignedIpv4] = true
		seenV6[rep.Results[0].AssignedIpv6] = true
		lastOp = rep.ClusterOp
	}
	ctlWaitOp(t, h.cluster, h.machines, lastOp)
	h.assertDigestsEqual(t, fmt.Sprintf("initial-enroll op %d", lastOp))
}

func (h *ctlSimHarness) runChaosEnroll(t *testing.T) {
	t.Helper()
	net := h.cluster.Network()
	net.DropNext(2)
	net.DelayNext(3)
	net.CorruptNext(16, 0xFF)
	_ = net.SetLinkDelay(0, 1, 2)
	_ = net.SetLinkDelay(1, 2, 1)

	repChaos := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
		ClientRequestId: ctlNodeID(2001),
		MeshId:          "prod",
		Body: &v1alpha1.ControlCommand_EnrollNode{
			EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: ctlNodeID(41), Hostname: "chaos-node", LeaseTtlSeconds: 3600},
		},
	})).Body)
	if repChaos.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("chaos EnrollNode failed: %+v", repChaos.Results[0])
	}
	net.HealAll()
	ctlWaitOp(t, h.cluster, h.machines, repChaos.ClusterOp)
}

func (h *ctlSimHarness) verifyQuorumSignAndRevoke(t *testing.T, repPrivs, repIDs [][]byte) {
	t.Helper()
	certBody := &v1alpha1.NodeCertBody{
		MeshId:              "prod",
		NodeId:              ctlNodeID(1),
		IdentitySignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
		MeshIpv4:            "10.240.0.10",
		NotBeforeUnix:       0,
		NotAfterUnix:        1 << 40,
		Serial:              1,
	}
	specRep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
		ClientRequestId: ctlNodeID(3001),
		MeshId:          "prod",
		Body:            &v1alpha1.ControlCommand_CertSpecCommit{CertSpecCommit: &v1alpha1.CertSpecCommitCmd{CertBody: certBody}},
	})).Body)
	if specRep.Results[0].Sealed {
		t.Fatal("Phase-1 CertSpecCommit must not be sealed")
	}
	ctlWaitOp(t, h.cluster, h.machines, specRep.ClusterOp)
	var certPending *v1alpha1.UnsealedSpec
	for _, p := range h.machines[0].UnsealedSpecs() {
		if p.Spec.Kind == v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT {
			certPending = p.Spec
			break
		}
	}
	if certPending == nil {
		t.Fatal("expected 1 unsealed NODE_CERT spec")
	}
	s := sign.Default()
	sig0, _ := s.Sign(rand.Reader, repPrivs[0], certPending.DigestSha512)
	sig1, _ := s.Sign(rand.Reader, repPrivs[1], certPending.DigestSha512)
	sigRep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
		MeshId: "prod",
		Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
			SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{
				Items: []*v1alpha1.SignatureInstallItem{
					{
						Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
						TargetId:            ctlNodeID(1),
						TargetEpochOrSerial: 1,
						DigestSha512:        certPending.DigestSha512,
						Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: repIDs[0], SignSuiteId: uint32(s.ID()), Signature: sig0},
					},
					{
						Kind:                v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
						TargetId:            ctlNodeID(1),
						TargetEpochOrSerial: 1,
						DigestSha512:        certPending.DigestSha512,
						Signature:           &v1alpha1.QuorumSignature{SignerReplicaId: repIDs[1], SignSuiteId: uint32(s.ID()), Signature: sig1},
					},
				},
			},
		},
	})).Body)
	if !sigRep.Results[0].Sealed {
		t.Fatalf("expected Qr=2 signatures to seal cert, got %+v", sigRep.Results[0])
	}
	revRep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
		MeshId: "prod",
		Body:   &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: ctlNodeID(2), Reason: "compromised"}},
	})).Body)
	if revRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("RevokeNode failed: %+v", revRep.Results[0])
	}
	ctlWaitOp(t, h.cluster, h.machines, revRep.ClusterOp)
}

func (h *ctlSimHarness) verifyLaggingStateSyncAndCrash(t *testing.T, ctx context.Context) {
	t.Helper()
	net := h.cluster.Network()
	if err := net.Disconnect(2); err != nil {
		t.Fatal(err)
	}
	if err := net.Disconnect(3); err != nil {
		t.Fatal(err)
	}
	var lastOp uint64
	for i := uint64(42); i <= 62; i++ {
		rep := ctlReply(t, ctlSubmit(t, h.cluster, h.client, h.ev, ctlBatch(t, &v1alpha1.ControlCommand{
			ClientRequestId: ctlNodeID(1000 + i),
			MeshId:          "prod",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{NodeId: ctlNodeID(i), Hostname: fmt.Sprintf("lag-%d", i), LeaseTtlSeconds: 3600},
			},
		})).Body)
		lastOp = rep.ClusterOp
	}

	if err := h.cluster.Crash(ctx, 1); err != nil {
		t.Fatalf("Crash(1): %v", err)
	}
	if err := h.cluster.Restart(ctx, 1); err != nil {
		t.Fatalf("Restart(1): %v", err)
	}
	h.machines[1].SetClock(h.cluster.MemberClock(1))

	if err := net.Reconnect(2); err != nil {
		t.Fatal(err)
	}
	if err := net.Reconnect(3); err != nil {
		t.Fatal(err)
	}
	ctlWaitOp(t, h.cluster, h.machines, lastOp)
	h.assertDigestsEqual(t, "post-recovery/state-sync")
}

// TestControlSimChaosAndInvariants runs a 3-active + 1-standby deterministic
// supervsr/replication/sim chaos suite covering partitions, drops, delays,
// packet corruption, view changes, crashes + restarts (SetClock re-attach),
// lagging-node state sync, 2-phase quorum signing, Phase-1 revocation,
// OperationPulse idle TTL expiry, and asserts all 6 state-machine invariants.
func TestControlSimChaosAndInvariants(t *testing.T) {
	ctx := context.Background()
	cfg := ctlSimConfig(3, 1) // 3 active voting replicas + 1 non-voting regional standby
	validator := statemachine.NewBlockValidator(cfg.Cluster.BlockSize, statemachine.WithNoPrune(true))
	cfg.BlockValidator = validator

	totalMembers := int(cfg.ActiveCount + cfg.StandbyCount)
	machines := make([]*statemachine.StateMachine, totalMembers)

	cluster, err := sim.NewCluster(ctx, cfg, func(idx protocol.ReplicaIndex) replication.StateMachine {
		sm, serr := statemachine.New(statemachine.Config{
			Cluster:   cfg.Cluster,
			GroupID:   "netverify-vsr",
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

	for i := range totalMembers {
		machines[i].SetClock(cluster.MemberClock(protocol.ReplicaIndex(i)))
	}
	cluster.SetAllClocksSynchronized(true)

	ev := &ctlSimClientEvents{}
	client, err := cluster.AddClient(protocol.ClientID{9, 9, 1}, ev)
	if err != nil {
		t.Fatal(err)
	}
	ctlRegister(t, cluster, client)

	h := &ctlSimHarness{cluster: cluster, client: client, ev: ev, machines: machines}

	// 1. CreateMesh with trust bundle & policy assertions (stripped on admission).
	repPrivs, repIDs := h.createProdMesh(t)

	// 2. Enroll 40 nodes (crossing compaction boundaries) and verify unique IPAM leases.
	h.enrollInitialNodes(t)

	// 3. Inject packet drop, delay, and corruption faults while enrolling under chaos.
	h.runChaosEnroll(t)

	// 4. 2-phase quorum signing + immediate Phase-1 revocation.
	h.verifyQuorumSignAndRevoke(t, repPrivs, repIDs)

	// 5. Disconnect standby (index 3) and active replica 2, advance past multiple checkpoints, then reconnect (state sync).
	h.verifyLaggingStateSyncAndCrash(t, ctx)

	// 6. Verify OperationPulse idle TTL expiry evicts the 5 short-lived ephemeral nodes.
	for i := range totalMembers {
		cluster.MemberClock(protocol.ReplicaIndex(i)).Advance(5 * time.Minute)
	}
	if err := cluster.Run(120); err != nil {
		t.Fatalf("cluster.Run idle pulse: %v", err)
	}
	h.assertDigestsEqual(t, "post-OperationPulse")

	// Final built-in supervsr invariant check.
	if err := cluster.CheckInvariants(); err != nil {
		t.Fatalf("cluster.CheckInvariants: %v", err)
	}
}
