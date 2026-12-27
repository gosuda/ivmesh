package statemachine

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/audit"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

const (
	// OpControlBatch carries 1..MaxBatchCommands canonical ControlCommand entries.
	OpControlBatch = protocol.OperationApplicationMin + 0

	// OpControlReadLinearizable is a read-only linearizable barrier returning
	// LinearizableReadReply{ClusterOp, MeshRevision}.
	OpControlReadLinearizable = protocol.OperationApplicationMin + 1

	// DefaultMaxBatchCommands caps commands per OpControlBatch.
	DefaultMaxBatchCommands = 64

	// MaxEvictionsPerTick caps authoritative TTL evictions per Commit or OperationPulse.
	MaxEvictionsPerTick = 64

	// DefaultCheckpointMax is the default block reservation cap per checkpoint.
	DefaultCheckpointMax = 4096

	// CurrentFormatVersion is the initial authoritative ClusterMeta format version.
	CurrentFormatVersion uint32 = 1
)

var (
	ErrSnapshotNotFound = errors.New("statemachine: frozen snapshot not found for op")
	ErrStateCorrupt     = errors.New("statemachine: corrupt checkpoint state")
)

// Config configures a ControlStateMachine instance.
type Config struct {
	Cluster          replication.ClusterConfig
	GroupID          string
	CheckpointMax    uint32
	MaxBatchCommands int
	SyncMode         bool // true for deterministic replication/sim inline completions
	Validator        *BlockValidator
	AuditSink        audit.Sink
	Clock            replication.Clock
}

// shard is the logical value stored inside the outer CoW B-tree.
// Because mutableShard shallow-clones a shard whenever frozenEpoch < currentFreezeEpoch,
// frozen snapshots remain completely isolated while sharing untouched shards in O(1).
type shard struct {
	key         ShardKey
	domain      Domain
	modifiedOp  protocol.Op
	frozenEpoch uint64
	payload     *v1alpha1.ShardPayload
	// records holds immutable per-record bytes for O(dirty) MeshReadSnapshot publishing.
	records *CowBTree[string, []byte]
	// cachedBytes stores the canonical encoded ShardPayload when frozen.
	cachedBytes []byte
}

func (s *shard) cloneForWrite(epoch uint64, op protocol.Op) *shard {
	return &shard{
		key:         s.key,
		domain:      s.domain,
		modifiedOp:  op,
		frozenEpoch: epoch,
		payload:     s.payload.CloneVT(),
		records:     s.records.Clone(),
		cachedBytes: nil,
	}
}

type frozenSnapshot struct {
	valid         bool
	op            protocol.Op
	epoch         uint64
	shards        *CowBTree[ShardKey, *shard]
	deleted       map[ShardKey]protocol.Op
	formatVersion uint32
	nextMeshSlot  uint32
}

type persistedTree struct {
	baseCheckpointOp protocol.Op
	leaves           map[ShardKey]DirectoryEntry
	root             DirectoryEntry
	hasRoot          bool
	treeLevel        uint8
}

// meshRuntime holds pure in-memory secondary indexes for one mesh, rebuilt on StartOpen.
type meshRuntime struct {
	meshSlot uint32
	meshID   string
	dirs     map[Domain]*ExtendibleDir // Domains 2..5
	usedIPv4 map[string]string         // ip -> nodeID
	usedIPv6 map[string]string         // ip -> nodeID
	delta    *DeltaChain
	snap     atomic.Pointer[MeshReadSnapshot]
}

// StateMachine is the deterministic supervsr replication.StateMachine for ivmesh-control.
type StateMachine struct {
	mu               sync.RWMutex
	cfg              Config
	compactionOps    uint64
	blockSize        uint64
	capacities       replication.StateMachineCapacities
	validator        *BlockValidator
	auditSink        audit.Sink
	clock            atomic.Pointer[replication.Clock]
	minExpiryNano    atomic.Uint64
	maxBatchCommands int
	groupID          string

	// Authoritative CoW state.
	formatVersion uint32
	nextMeshSlot  uint32
	lastOp        protocol.Op
	shards        *CowBTree[ShardKey, *shard]
	deletedShards map[ShardKey]protocol.Op

	// Target-vs-trigger CoW snapshot ring.
	currentFreezeEpoch uint64
	frozen             [2]frozenSnapshot
	persisted          *persistedTree
	pendingPersisted   *persistedTree

	// activeBatchStartRevs holds per-mesh starting MeshRevisions during commitBatchLocked
	// so every sub-command in a batch shares one consistent batchRev = prevRev + 1.
	activeBatchStartRevs map[uint32]uint64

	// Secondary in-memory indexes rebuilt during StartOpen.
	meshIDToSlot map[string]uint32
	meshes       map[uint32]*meshRuntime
	expiries     expiryMinHeap

	// Recent commit history for sim.Cluster.CheckInvariants().
	recent      [sim.CommitHistoryMax]sim.Commit
	recentNext  int
	recentCount int

	// Background worker coordination (StartCheckpoint / StartOpen / StartReset).
	workerCtx    context.Context
	workerCancel context.CancelFunc
	workerWg     sync.WaitGroup
}

// New constructs a ControlStateMachine matching cfg.Cluster.
func New(cfg Config) (*StateMachine, error) {
	if cfg.Cluster.CompactionOps == 0 || cfg.Cluster.CompactionOps&(cfg.Cluster.CompactionOps-1) != 0 {
		return nil, replication.ErrInvalidConfiguration
	}
	if cfg.Cluster.BlockSize <= protocol.HeaderSize {
		return nil, replication.ErrInvalidConfiguration
	}
	cpMax := cfg.CheckpointMax
	if cpMax == 0 {
		cpMax = DefaultCheckpointMax
	}
	maxBatch := cfg.MaxBatchCommands
	if maxBatch <= 0 {
		maxBatch = DefaultMaxBatchCommands
	}
	validator := cfg.Validator
	if validator == nil {
		validator = NewBlockValidator(cfg.Cluster.BlockSize)
	}
	sink := cfg.AuditSink
	if sink == nil {
		sink = audit.NoopSink{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	sm := &StateMachine{
		cfg:           cfg,
		compactionOps: cfg.Cluster.CompactionOps,
		blockSize:     cfg.Cluster.BlockSize,
		capacities: replication.StateMachineCapacities{
			RequestBytes:  uint32(cfg.Cluster.ApplicationBatchSizeMax),
			ReplyBytes:    uint32(cfg.Cluster.ApplicationReplySizeMax),
			PrefetchMax:   uint32(cfg.Cluster.PipelineMax),
			CheckpointMax: cpMax,
		},
		validator:        validator,
		auditSink:        sink,
		maxBatchCommands: maxBatch,
		groupID:          cfg.GroupID,
		formatVersion:    CurrentFormatVersion,
		nextMeshSlot:     1,
		shards:           NewCowBTree[ShardKey, *shard](CompareShardKey),
		deletedShards:    make(map[ShardKey]protocol.Op),
		persisted:        &persistedTree{leaves: make(map[ShardKey]DirectoryEntry)},
		meshIDToSlot:     make(map[string]uint32),
		meshes:           make(map[uint32]*meshRuntime),
		workerCtx:        ctx,
		workerCancel:     cancel,
	}
	if cfg.Clock != nil {
		sm.SetClock(cfg.Clock)
	}
	return sm, nil
}

// SetClock attaches or replaces the replication.Clock used by PulseNeeded.
// Safe to call immediately after sim.NewCluster and again after cluster.Restart.
func (sm *StateMachine) SetClock(clock replication.Clock) {
	if clock == nil {
		sm.clock.Store(nil)
		return
	}
	c := clock
	sm.clock.Store(&c)
}

func (sm *StateMachine) Capacities() replication.StateMachineCapacities {
	return sm.capacities
}

// Validate checks ONLY outer ControlCommandBatch framing, command count, and
// worst-case reply size so a bad sub-command can never evict a shared ManagedClient.
func (sm *StateMachine) Validate(input replication.ValidateInput) replication.ValidationResult {
	switch input.Operation {
	case OpControlBatch:
		if len(input.Body) == 0 || uint32(len(input.Body)) > sm.capacities.RequestBytes {
			return replication.ValidationInvalidBodySize
		}
		var batch v1alpha1.ControlCommandBatch
		if err := batch.UnmarshalVT(input.Body); err != nil {
			return replication.ValidationInvalidBody
		}
		if len(batch.Commands) == 0 || len(batch.Commands) > sm.maxBatchCommands {
			return replication.ValidationInvalidBody
		}
		if worstCaseReplySize(&batch) > int(sm.capacities.ReplyBytes) {
			return replication.ValidationInvalidBodySize
		}
		return replication.ValidationOK

	case OpControlReadLinearizable:
		if uint32(len(input.Body)) > sm.capacities.RequestBytes {
			return replication.ValidationInvalidBodySize
		}
		if len(input.Body) > 0 {
			var req v1alpha1.LinearizableReadRequest
			if err := req.UnmarshalVT(input.Body); err != nil {
				return replication.ValidationInvalidBody
			}
		}
		return replication.ValidationOK

	default:
		return replication.ValidationInvalidOperation
	}
}

// PulseNeeded checks whether any authoritative record expires at or before
// max(timestamp, clock.Now().Wall) so idle clusters still expire TTL leases.
func (sm *StateMachine) PulseNeeded(timestamp uint64) bool {
	minExp := sm.minExpiryNano.Load()
	if minExp == 0 {
		return false
	}
	now := timestamp
	if cp := sm.clock.Load(); cp != nil && *cp != nil {
		wall := (*cp).Now().Wall
		if wall > now {
			now = wall
		}
	}
	return now >= minExp
}

func (sm *StateMachine) StartPrefetch(replication.PrefetchInput, *replication.SMCompletion) (replication.StartResult[replication.PrefetchToken], error) {
	return replication.Ready(replication.PrefetchToken(0)), nil
}

// Commit applies OpControlBatch, OpControlReadLinearizable, or OperationPulse deterministically.
func (sm *StateMachine) Commit(input replication.CommitInput, _ replication.PrefetchToken, reply []byte) (int, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if input.Op == 0 || uint64(input.Op) == ^uint64(0) {
		return 0, replication.ErrStateMachine
	}
	if input.Op > sm.lastOp {
		sm.captureThroughLocked(input.Op - 1)
	}

	replyLen, err := sm.dispatchCommitLocked(input, reply)
	if err != nil {
		return 0, err
	}
	sm.lastOp = max(sm.lastOp, input.Op)
	if sm.isBoundary(input.Op) {
		sm.freezeLocked(input.Op)
	}
	sm.recordCommitLocked(input)
	sm.updateMinExpiryLocked()
	return replyLen, nil
}

func (sm *StateMachine) dispatchCommitLocked(input replication.CommitInput, reply []byte) (int, error) {
	switch input.Operation {
	case protocol.OperationPulse:
		sm.commitPulseLocked(input)
		return 0, nil
	case OpControlReadLinearizable:
		return sm.commitLinearizableReadLocked(input, reply)
	case OpControlBatch:
		return sm.commitBatchLocked(input, reply)
	default:
		return 0, replication.ErrStateMachine
	}
}

func (sm *StateMachine) commitPulseLocked(input replication.CommitInput) {
	// OperationPulse passes reply == nil and performs bounded TTL eviction.
	evictionEvents := sm.runEvictionsLocked(input.Op, input.Timestamp, MaxEvictionsPerTick)
	if len(evictionEvents) == 0 {
		return
	}
	slots := make([]uint32, 0, len(evictionEvents))
	for slot := range evictionEvents {
		slots = append(slots, slot)
	}
	slices.Sort(slots)
	for _, slot := range slots {
		sm.nextBatchRevisionLocked(slot, input.Op)
		sm.publishMeshUpdateLocked(slot, uint64(input.Op), evictionEvents[slot], nil, nil)
	}
}

func (sm *StateMachine) commitLinearizableReadLocked(input replication.CommitInput, reply []byte) (int, error) {
	var req v1alpha1.LinearizableReadRequest
	if len(input.Body) > 0 {
		if err := req.UnmarshalVT(input.Body); err != nil {
			return 0, replication.ErrStateMachine
		}
	}
	var rev uint64
	if req.MeshId != "" {
		if slot, ok := sm.meshIDToSlot[req.MeshId]; ok {
			if m := sm.getMeshMetaLocked(slot); m != nil {
				rev = m.MeshRevision
			}
		}
	}
	out := &v1alpha1.LinearizableReadReply{
		ClusterOp:    uint64(input.Op),
		MeshRevision: rev,
	}
	encoded, err := out.MarshalVT()
	if err != nil || len(encoded) > len(reply) {
		return 0, replication.ErrStateMachine
	}
	copy(reply, encoded)
	return len(encoded), nil
}

// StartCompact is strictly side-effect-free on authoritative state.
// It only freezes crossed compaction boundaries idempotently.
func (sm *StateMachine) StartCompact(input replication.CompactInput, _ *replication.SMCompletion) (replication.StartResult[replication.CompactResult], error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if input.Op < sm.lastOp || uint64(input.Op) == ^uint64(0) {
		return replication.StartResult[replication.CompactResult]{}, ErrSnapshotNotFound
	}
	sm.captureThroughLocked(input.Op)
	if sm.isBoundary(input.Op) {
		sm.freezeLocked(input.Op)
	}
	return replication.Ready(replication.CompactResult{}), nil
}

func (sm *StateMachine) isBoundary(op protocol.Op) bool {
	return (uint64(op)+1)%sm.compactionOps == 0
}

func (sm *StateMachine) captureThroughLocked(through protocol.Op) {
	if through <= sm.lastOp {
		return
	}
	completed := uint64(through) + 1
	boundary := completed - completed%sm.compactionOps
	if boundary > sm.compactionOps {
		prev := protocol.Op(boundary - sm.compactionOps - 1)
		if prev > sm.lastOp {
			sm.freezeLocked(prev)
		}
	}
	if boundary != 0 {
		last := protocol.Op(boundary - 1)
		if last > sm.lastOp {
			sm.freezeLocked(last)
		}
	}
	sm.lastOp = through
}

func (sm *StateMachine) freezeLocked(op protocol.Op) {
	for i := range sm.frozen {
		if sm.frozen[i].valid && sm.frozen[i].op == op {
			return
		}
	}
	sm.currentFreezeEpoch++
	delCopy := make(map[ShardKey]protocol.Op, len(sm.deletedShards))
	maps.Copy(delCopy, sm.deletedShards)
	snap := frozenSnapshot{
		valid:         true,
		op:            op,
		epoch:         sm.currentFreezeEpoch,
		shards:        sm.shards.Clone(),
		deleted:       delCopy,
		formatVersion: sm.formatVersion,
		nextMeshSlot:  sm.nextMeshSlot,
	}
	sm.frozen[0] = sm.frozen[1]
	sm.frozen[1] = snap
}

func (sm *StateMachine) recordCommitLocked(input replication.CommitInput) {
	body := make([]byte, len(input.Body))
	copy(body, input.Body)
	c := sim.Commit{
		Operation: input.Operation,
		Body:      body,
		Timestamp: input.Timestamp,
		Op:        input.Op,
		Release:   input.Release,
	}
	sm.recent[sm.recentNext] = c
	sm.recentNext = (sm.recentNext + 1) % len(sm.recent)
	sm.recentCount = min(sm.recentCount+1, len(sm.recent))
}

// Commits returns the bounded recent commit ring for sim.Cluster.CheckInvariants().
// Bodies stored in sm.recent are immutable after insertion in recordCommitLocked,
// so returning the slice headers avoids copying multi-KiB Cat-5 payloads on every check.
func (sm *StateMachine) Commits() []sim.Commit {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	out := make([]sim.Commit, sm.recentCount)
	start := (sm.recentNext - sm.recentCount + len(sm.recent)) % len(sm.recent)
	for i := range out {
		out[i] = sm.recent[(start+i)%len(sm.recent)]
	}
	return out
}

// StateDigest returns the deterministic SHA-512 over FormatVersion, NextMeshSlot,
// and ascending (ShardKey, canonical ShardPayload bytes).
func (sm *StateMachine) StateDigest() [64]byte {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	h := sha512.New()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], sm.formatVersion)
	binary.BigEndian.PutUint32(buf[4:8], sm.nextMeshSlot)
	h.Write(buf[:8])
	sm.shards.Ascend(func(k ShardKey, s *shard) bool {
		h.Write(k[:])
		enc, err := encodeShardPayload(s.payload)
		if err != nil {
			panic(err)
		}
		var lbuf [4]byte
		binary.BigEndian.PutUint32(lbuf[:], uint32(len(enc)))
		h.Write(lbuf[:])
		h.Write(enc)
		return true
	})
	var out [64]byte
	h.Sum(out[:0])
	return out
}

func (sm *StateMachine) Close() error {
	sm.mu.Lock()
	cancel := sm.workerCancel
	sm.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	sm.workerWg.Wait()
	return nil
}
