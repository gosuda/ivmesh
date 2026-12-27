package statemachine

import (
	"context"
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

func makeBenchNodeID(n uint64) []byte {
	b := make([]byte, 16)
	b[0] = 0xBB
	binary.BigEndian.PutUint64(b[8:], n)
	return b
}

func makeBenchTrustBundle(b *testing.B, meshID string) *v1alpha1.SignedReplicaTrustBundle {
	b.Helper()
	s := sign.Default()
	pub := make([]byte, s.PublicKeySize())
	pub[0] = 0x42
	voting := make([]*v1alpha1.SignedReplicaCert, 3)
	for i := range 3 {
		cb, err := (&v1alpha1.ReplicaCertBody{
			MeshId:        meshID,
			ReplicaId:     []byte(fmt.Sprintf("replica-%d", i)),
			SignSuiteId:   uint32(s.ID()),
			PublicKey:     pub,
			CanSignCa:     true,
			NotBeforeUnix: 0,
			NotAfterUnix:  1 << 40,
			Serial:        uint64(i + 1),
		}).MarshalVT()
		if err != nil {
			b.Fatalf("MarshalVT ReplicaCertBody: %v", err)
		}
		voting[i] = &v1alpha1.SignedReplicaCert{BodyBytes: cb}
	}
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   meshID,
		RootEpoch:                1,
		RequiredQuorum:           2,
		RootSignSuiteId:          uint32(s.ID()),
		ActiveVotingReplicaCerts: voting,
	}).MarshalVT()
	if err != nil {
		b.Fatalf("MarshalVT ReplicaTrustBundleBody: %v", err)
	}
	return &v1alpha1.SignedReplicaTrustBundle{BodyBytes: tbBody}
}

func BenchmarkEnrollNodes(b *testing.B) {
	clusterCfg := replication.DefaultClusterConfig()
	clusterCfg.CompactionOps = 64
	sm, err := New(Config{
		Cluster:       clusterCfg,
		GroupID:       "bench-enroll-group",
		CheckpointMax: DefaultCheckpointMax,
		SyncMode:      true,
	})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	b.Cleanup(func() { sm.Close() })

	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	tb := makeBenchTrustBundle(b, "bench-mesh")
	createBatch, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: makeBenchNodeID(1),
				MeshId:          "bench-mesh",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.0.0.0/8"},
						TrustBundle: tb,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		b.Fatalf("MarshalVT CreateMesh: %v", err)
	}
	if _, err := sm.Commit(replication.CommitInput{
		Operation: OpControlBatch,
		Body:      createBatch,
		Timestamp: 1_000_000_000,
		Op:        1,
	}, 0, replyBuf); err != nil {
		b.Fatalf("Commit CreateMesh: %v", err)
	}

	pubKey := make([]byte, sign.Default().PublicKeySize())
	pubKey[0] = 0x55
	destHash := make([]byte, 32)
	destHash[0] = 0x77
	tags := []string{"tag:node", "tag:bench"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := uint64(i + 2)
		raw, err := (&v1alpha1.ControlCommandBatch{
			Commands: []*v1alpha1.ControlCommand{
				{
					ClientRequestId: makeBenchNodeID(1_000_000 + id),
					MeshId:          "bench-mesh",
					Body: &v1alpha1.ControlCommand_EnrollNode{
						EnrollNode: &v1alpha1.EnrollNodeCmd{
							NodeId:              makeBenchNodeID(id),
							Hostname:            fmt.Sprintf("node-%d", id),
							IdentitySignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
							IdentityPubKey:      pubKey,
							IvnpDestHash:        destHash,
							RequestedTags:       tags,
							LeaseTtlSeconds:     3600,
						},
					},
				},
			},
		}).MarshalVT()
		if err != nil {
			b.Fatalf("MarshalVT EnrollNode: %v", err)
		}
		n, err := sm.Commit(replication.CommitInput{
			Operation: OpControlBatch,
			Body:      raw,
			Timestamp: uint64(2+i) * 1_000_000_000,
			Op:        protocol.Op(2 + i),
		}, 0, replyBuf)
		if err != nil {
			b.Fatalf("Commit EnrollNode %d: %v", i, err)
		}
		var rep v1alpha1.ControlCommandBatchReply
		if err := rep.UnmarshalVT(replyBuf[:n]); err != nil {
			b.Fatalf("UnmarshalVT reply: %v", err)
		}
		if len(rep.Results) != 1 || rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			b.Fatalf("enroll %d failed: %+v", i, rep.Results)
		}
	}
}

type checkpointBenchProbeSM struct {
	*StateMachine
	measuring   bool
	checkpoints int
	dirtyLeaves int64
	totalLeaves int64
	cpDuration  time.Duration
}

func (p *checkpointBenchProbeSM) StartCheckpoint(input replication.CheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.CheckpointManifest], error) {
	dirty, total := p.inspectDirtyLeaves(input.Op)
	start := time.Now()
	res, err := p.StateMachine.StartCheckpoint(input, completion)
	elapsed := time.Since(start)
	if err != nil {
		panic(fmt.Sprintf("StartCheckpoint(op=%d, dirty=%d, total=%d) failed: %v", input.Op, dirty, total, err))
	}
	p.checkpoints++
	if p.measuring {
		p.dirtyLeaves += int64(dirty)
		p.totalLeaves += int64(total)
		p.cpDuration += elapsed
	}
	return res, err
}

func (p *checkpointBenchProbeSM) inspectDirtyLeaves(op protocol.Op) (dirty, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var snap frozenSnapshot
	found := false
	for i := range p.frozen {
		if p.frozen[i].valid && p.frozen[i].op == op {
			snap = p.frozen[i]
			found = true
			break
		}
	}
	if !found {
		return 0, 0
	}
	prev := p.persisted
	if p.pendingPersisted != nil && op > p.pendingPersisted.baseCheckpointOp {
		prev = p.pendingPersisted
	}
	snap.shards.Ascend(func(k ShardKey, s *shard) bool {
		total++
		var hadPrev bool
		if prev != nil {
			_, hadPrev = prev.leaves[k]
		}
		isDirty := !hadPrev || prev == nil || op <= prev.baseCheckpointOp || (s.modifiedOp > prev.baseCheckpointOp && s.modifiedOp <= op)
		if isDirty {
			dirty++
		}
		return true
	})
	return dirty, total
}

func submitBenchWait(b *testing.B, cluster *sim.Cluster, client *replication.Client, ev *simClientEvents, op protocol.Operation, body []byte) replication.ClientReply {
	b.Helper()
	before := len(ev.replies)
	if err := client.Submit(op, body); err != nil {
		b.Fatalf("client.Submit: %v", err)
	}
	for range 400 {
		if err := cluster.Step(); err != nil {
			b.Fatalf("cluster.Step: %v", err)
		}
		if ev.evicted {
			b.Fatalf("client unexpectedly evicted: reason=%d", ev.reason)
		}
		if len(ev.replies) > before {
			return ev.replies[len(ev.replies)-1]
		}
	}
	b.Fatal("timed out waiting for client reply")
	return replication.ClientReply{}
}

type checkpoint1000Fixture struct {
	cluster    *sim.Cluster
	client     *replication.Client
	ev         *simClientEvents
	probes     []*checkpointBenchProbeSM
	primary    *checkpointBenchProbeSM
	machines   []*StateMachine
	linReq     []byte
	leaseEpoch int64
	iter       int
}

var cachedCP1000 *checkpoint1000Fixture

func getOrCreateCP1000Fixture(b *testing.B) *checkpoint1000Fixture {
	b.Helper()
	if cachedCP1000 != nil {
		return cachedCP1000
	}

	cluster, client, ev, probes, machines := setupCP1000Cluster(b)
	lastOp := enrollCP1000Nodes(b, cluster, client, ev, 1000)
	primary := findSyncedCP1000Probe(b, probes, lastOp, 1000)

	linReq, err := (&v1alpha1.LinearizableReadRequest{MeshId: "cp-1000"}).MarshalVT()
	if err != nil {
		b.Fatalf("MarshalVT linearizable read: %v", err)
	}
	fx := &checkpoint1000Fixture{
		cluster:    cluster,
		client:     client,
		ev:         ev,
		probes:     probes,
		primary:    primary,
		machines:   machines,
		linReq:     linReq,
		leaseEpoch: 100_000_000_000_000,
	}
	fx.primary = waitForInitialCP1000Checkpoints(b, fx)
	cachedCP1000 = fx
	return cachedCP1000
}

func setupCP1000Cluster(b *testing.B) (*sim.Cluster, *replication.Client, *simClientEvents, []*checkpointBenchProbeSM, []*StateMachine) {
	b.Helper()
	ctx := context.Background()
	clusterCfg := replication.DefaultClusterConfig()
	clusterCfg.ClientsMax = 4
	clusterCfg.PipelineMax = 2
	clusterCfg.ViewChangeHeadersSuffixMax = 3
	clusterCfg.ReplicationQuorumMax = 3
	clusterCfg.CompactionOps = 4
	clusterCfg.JournalSlots = 32 // CheckpointInterval = 32 - 8 = 24 ops
	clusterCfg.MessageSizeMax = 512 << 10
	clusterCfg.ApplicationBatchSizeMax = clusterCfg.MessageSizeMax - protocol.HeaderSize
	clusterCfg.ApplicationReplySizeMax = clusterCfg.MessageSizeMax - protocol.HeaderSize
	clusterCfg.BlockSize = 512 << 10

	processCfg := replication.DefaultProcessConfig()
	processCfg.PrimaryRequestQueueMax = 64
	processCfg.RepairRequestsMax = 64

	validator := NewBlockValidator(clusterCfg.BlockSize, WithNoPrune(true))
	simCfg := sim.Config{
		Group:          protocol.GroupID{7},
		ActiveCount:    3,
		CurrentRelease: 1,
		Cluster:        clusterCfg,
		Process:        processCfg,
		BlockValidator: validator,
		MaximumPackets: 8192,
		WorkLimit:      4_000_000,
	}

	probes := make([]*checkpointBenchProbeSM, simCfg.ActiveCount)
	machines := make([]*StateMachine, simCfg.ActiveCount)
	cluster, err := sim.NewCluster(ctx, simCfg, func(idx protocol.ReplicaIndex) replication.StateMachine {
		sm, serr := New(Config{
			Cluster:       clusterCfg,
			GroupID:       "bench-cp-1000",
			CheckpointMax: DefaultCheckpointMax,
			SyncMode:      true,
			Validator:     validator,
		})
		if serr != nil {
			panic(serr)
		}
		machines[idx] = sm
		p := &checkpointBenchProbeSM{StateMachine: sm}
		probes[idx] = p
		return p
	})
	if err != nil {
		b.Fatalf("sim.NewCluster: %v", err)
	}

	for i := range simCfg.ActiveCount {
		machines[i].SetClock(cluster.MemberClock(protocol.ReplicaIndex(i)))
	}
	cluster.SetAllClocksSynchronized(true)

	ev := &simClientEvents{}
	client, err := cluster.AddClient(protocol.ClientID{7, 7, 7}, ev)
	if err != nil {
		b.Fatalf("AddClient: %v", err)
	}
	if err := client.Register(); err != nil {
		b.Fatalf("client.Register: %v", err)
	}
	for i := 0; i < 200 && client.State() != replication.ClientRegistered; i++ {
		if err := cluster.Step(); err != nil {
			b.Fatalf("cluster.Step(register): %v", err)
		}
	}
	if client.State() != replication.ClientRegistered {
		b.Fatal("client failed to register")
	}
	return cluster, client, ev, probes, machines
}

func enrollCP1000Nodes(
	b *testing.B,
	cluster *sim.Cluster,
	client *replication.Client,
	ev *simClientEvents,
	totalNodes int,
) uint64 {
	b.Helper()
	tb := makeBenchTrustBundle(b, "cp-1000")
	createRaw, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: makeBenchNodeID(1),
				MeshId:          "cp-1000",
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: tb,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		b.Fatalf("MarshalVT create: %v", err)
	}
	submitBenchWait(b, cluster, client, ev, OpControlBatch, createRaw)

	pubKey := make([]byte, 1024)
	pubKey[0] = 0x33
	destHash := make([]byte, 32)
	destHash[0] = 0x44

	const batchSize = DefaultMaxBatchCommands
	var lastOp uint64
	for start := 1; start <= totalNodes; start += batchSize {
		cmds := make([]*v1alpha1.ControlCommand, 0, batchSize)
		for id := start; id < start+batchSize && id <= totalNodes; id++ {
			cmds = append(cmds, &v1alpha1.ControlCommand{
				ClientRequestId: makeBenchNodeID(10_000 + uint64(id)),
				MeshId:          "cp-1000",
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              makeBenchNodeID(uint64(id)),
						Hostname:            fmt.Sprintf("node-%04d", id),
						IdentitySignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
						IdentityPubKey:      pubKey,
						IvnpDestHash:        destHash,
						RequestedTags:       []string{fmt.Sprintf("tag:role-%02d", id%20)},
						LeaseTtlSeconds:     86400,
					},
				},
			})
		}
		raw, err := (&v1alpha1.ControlCommandBatch{Commands: cmds}).MarshalVT()
		if err != nil {
			b.Fatalf("MarshalVT enroll batch: %v", err)
		}
		rep := submitBenchWait(b, cluster, client, ev, OpControlBatch, raw)
		var br v1alpha1.ControlCommandBatchReply
		if err := br.UnmarshalVT(rep.Body); err != nil {
			b.Fatalf("UnmarshalVT enroll reply: %v", err)
		}
		lastOp = br.ClusterOp
		for _, r := range br.Results {
			if r.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
				b.Fatalf("enroll failed: %+v", r)
			}
		}
	}
	return lastOp
}

func findSyncedCP1000Probe(b *testing.B, probes []*checkpointBenchProbeSM, lastOp uint64, totalNodes int) *checkpointBenchProbeSM {
	b.Helper()
	for _, p := range probes {
		if uint64(p.LastOp()) >= lastOp && len(p.ActiveNodes("cp-1000")) == totalNodes {
			return p
		}
	}
	b.Fatalf("no replica applied all %d enrolled nodes at op %d", totalNodes, lastOp)
	return nil
}

func waitForInitialCP1000Checkpoints(b *testing.B, fx *checkpoint1000Fixture) *checkpointBenchProbeSM {
	b.Helper()
	for tries := 0; ; tries++ {
		if tries > 80 {
			b.Fatalf("timed out waiting for 2 initial checkpoints across 3 replicas (lastOp=%d)", fx.primary.LastOp())
		}
		submitBenchWait(b, fx.cluster, fx.client, fx.ev, OpControlReadLinearizable, fx.linReq)
		for _, p := range fx.probes {
			if p.checkpoints >= 2 {
				return p
			}
		}
	}
}

func BenchmarkIncrementalCheckpoint1000Nodes(b *testing.B) {
	const totalNodes = 1000
	fx := getOrCreateCP1000Fixture(b)

	// Reset measurement counters and measure incremental CoW checkpoints after mutating 1 single node.
	p := fx.primary
	p.checkpoints = 0
	p.dirtyLeaves = 0
	p.totalLeaves = 0
	p.cpDuration = 0
	p.measuring = true

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		targetCheckpoints := i + 1
		fx.iter++
		nodeNum := uint64((fx.iter % totalNodes) + 1)
		fx.leaseEpoch += 1_000_000_000
		mutRaw, err := (&v1alpha1.ControlCommandBatch{
			Commands: []*v1alpha1.ControlCommand{
				{
					MeshId: "cp-1000",
					Body: &v1alpha1.ControlCommand_RenewLease{
						RenewLease: &v1alpha1.RenewLeaseCmd{
							NodeId:           makeBenchNodeID(nodeNum),
							NewExpiresAtNano: fx.leaseEpoch,
						},
					},
				},
			},
		}).MarshalVT()
		if err != nil {
			b.Fatalf("MarshalVT RenewLease: %v", err)
		}
		submitBenchWait(b, fx.cluster, fx.client, fx.ev, OpControlBatch, mutRaw)

		// Advance through the checkpoint interval until the active replica executes its incremental StartCheckpoint.
		for tries := 0; p.checkpoints < targetCheckpoints; tries++ {
			if tries > 64 {
				b.Fatalf("timed out waiting for incremental checkpoint %d (got %d)", targetCheckpoints, p.checkpoints)
			}
			submitBenchWait(b, fx.cluster, fx.client, fx.ev, OpControlReadLinearizable, fx.linReq)
		}
	}

	b.StopTimer()
	p.measuring = false
	if p.checkpoints == 0 {
		b.Fatal("expected at least one measured incremental checkpoint")
	}
	avgDirty := float64(p.dirtyLeaves) / float64(p.checkpoints)
	avgTotal := float64(p.totalLeaves) / float64(p.checkpoints)
	avgCPNs := float64(p.cpDuration.Nanoseconds()) / float64(p.checkpoints)
	if avgTotal <= 2 || avgDirty >= avgTotal {
		b.Fatalf("expected incremental CoW leaf reuse (dirty < total > 2), got dirty=%.1f total=%.1f", avgDirty, avgTotal)
	}
	b.ReportMetric(avgCPNs, "cow-cp-ns/op")
	b.ReportMetric(avgDirty, "dirty-leaves/op")
	b.ReportMetric(avgTotal, "total-leaves/op")
}

func BenchmarkPolicyRecompile1000Nodes(b *testing.B) {
	const numNodes = 1000
	nodes := make([]NodeClassIdentity, numNodes)
	for i := range numNodes {
		nodes[i] = NodeClassIdentity{
			NodeID: fmt.Sprintf("node-%04d", i),
			Tags: []string{
				fmt.Sprintf("role-%02d", i%20),
				fmt.Sprintf("env-%d", i%4),
			},
			Groups: []string{
				fmt.Sprintf("team-%02d", i%10),
			},
		}
	}

	rules := make([]ACLRuleSpec, 0, 64)
	for i := range 48 {
		rules = append(rules, ACLRuleSpec{
			ID:           fmt.Sprintf("allow-%02d", i),
			SrcSelectors: []string{fmt.Sprintf("tag:role-%02d", i%20)},
			DstSelectors: []string{fmt.Sprintf("tag:role-%02d", (i+3)%20)},
			Allow:        true,
		})
	}
	for i := range 12 {
		rules = append(rules, ACLRuleSpec{
			ID:           fmt.Sprintf("deny-%02d", i),
			SrcSelectors: []string{fmt.Sprintf("group:team-%02d", i%10)},
			DstSelectors: []string{fmt.Sprintf("tag:role-%02d", (i+7)%20)},
			Allow:        false,
		})
	}
	for i := range 4 {
		singletonID := fmt.Sprintf("node-%04d", i*200)
		rules = append(rules, ACLRuleSpec{
			ID:            fmt.Sprintf("singleton-%d", i),
			SrcSelectors:  []string{"node:" + singletonID},
			DstSelectors:  []string{"*"},
			Allow:         true,
			SingletonNode: singletonID,
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink SelectorClass
	for i := 0; i < b.N; i++ {
		tbl := CompileSelectorClassTable(uint64(i+1), false, rules, nodes)
		sink ^= tbl.ClassForNode(nodes[0])
	}
	_ = sink
}
