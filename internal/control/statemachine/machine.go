package statemachine

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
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
	c := &shard{
		key:         s.key,
		domain:      s.domain,
		modifiedOp:  op,
		frozenEpoch: epoch,
		payload:     s.payload.CloneVT(),
		records:     s.records.Clone(),
		cachedBytes: nil,
	}
	return c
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
	mu               sync.Mutex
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

	var replyLen int
	var err error
	switch input.Operation {
	case protocol.OperationPulse:
		// OperationPulse passes reply == nil and performs bounded TTL eviction.
		evictionEvents := sm.runEvictionsLocked(input.Op, input.Timestamp, MaxEvictionsPerTick)
		if len(evictionEvents) > 0 {
			slots := make([]uint32, 0, len(evictionEvents))
			for slot := range evictionEvents {
				slots = append(slots, slot)
			}
			sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
			for _, slot := range slots {
				sm.nextBatchRevisionLocked(slot, input.Op)
				sm.publishMeshUpdateLocked(slot, uint64(input.Op), evictionEvents[slot], nil, nil)
			}
		}
		sm.lastOp = max(sm.lastOp, input.Op)
		replyLen = 0

	case OpControlReadLinearizable:
		var req v1alpha1.LinearizableReadRequest
		if len(input.Body) > 0 {
			if uerr := req.UnmarshalVT(input.Body); uerr != nil {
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
		encoded, merr := out.MarshalVT()
		if merr != nil || len(encoded) > len(reply) {
			return 0, replication.ErrStateMachine
		}
		copy(reply, encoded)
		replyLen = len(encoded)
		sm.lastOp = max(sm.lastOp, input.Op)

	case OpControlBatch:
		replyLen, err = sm.commitBatchLocked(input, reply)
		if err != nil {
			return 0, err
		}
		sm.lastOp = max(sm.lastOp, input.Op)

	default:
		return 0, replication.ErrStateMachine
	}

	if sm.isBoundary(input.Op) {
		sm.freezeLocked(input.Op)
	}
	sm.recordCommitLocked(input)
	sm.updateMinExpiryLocked()
	return replyLen, nil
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
	for k, v := range sm.deletedShards {
		delCopy[k] = v
	}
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
	sm.mu.Lock()
	defer sm.mu.Unlock()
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
	sm.mu.Lock()
	defer sm.mu.Unlock()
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

// --- Incremental bounded-fanout F=16 checkpointing ---

type blockWriteJob struct {
	block    replication.CheckpointBlock
	metadata [96]byte
	body     []byte
}

func (sm *StateMachine) StartCheckpoint(input replication.CheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.CheckpointManifest], error) {
	sm.mu.Lock()
	var snap frozenSnapshot
	found := false
	for i := range sm.frozen {
		if sm.frozen[i].valid && sm.frozen[i].op == input.Op {
			snap = sm.frozen[i]
			found = true
			break
		}
	}
	var pinDurableRoot *replication.BlockReference
	if found && input.Op != 0 && input.Blocks != nil && sm.pendingPersisted != nil {
		if input.Op > sm.pendingPersisted.baseCheckpointOp {
			// supervsr only advances checkpoint target past pendingPersisted.baseCheckpointOp
			// after the pending checkpoint became durable in the superblock.
			sm.persisted = sm.pendingPersisted
			sm.pendingPersisted = nil
			for k, delOp := range sm.deletedShards {
				if delOp <= sm.persisted.baseCheckpointOp {
					delete(sm.deletedShards, k)
				}
			}
			if sm.persisted.hasRoot {
				ref := sm.persisted.root.Reference()
				pinDurableRoot = &ref
			}
		} else {
			// Aborted checkpoint retry: discard forfeited pending block addresses
			// and build from the last confirmed durable persistedTree.
			sm.pendingPersisted = nil
		}
	}
	prevPersisted := sm.persisted
	sm.mu.Unlock()

	if pinDurableRoot != nil {
		sm.validator.PinRoot(*pinDurableRoot)
	}

	if !found || input.Op == 0 || input.Blocks == nil {
		return replication.StartResult[replication.CheckpointManifest]{}, ErrSnapshotNotFound
	}
	if snap.shards.Len() == 0 {
		// Empty genesis checkpoint: no empty block written.
		return replication.Ready(replication.CheckpointManifest{}), nil
	}

	// Collect dirty leaves and reuse untouched leaves from confirmed durable prevPersisted.
	type leafPlan struct {
		key       ShardKey
		shard     *shard
		dirty     bool
		meta      [96]byte
		body      []byte
		recordCnt uint32
		prevEntry DirectoryEntry
		block     replication.CheckpointBlock
	}

	plans := make([]leafPlan, 0, snap.shards.Len())
	dirtyCount := 0
	var prepErr error
	snap.shards.Ascend(func(k ShardKey, s *shard) bool {
		var prevEntry DirectoryEntry
		var hadPrev bool
		if prevPersisted != nil {
			prevEntry, hadPrev = prevPersisted.leaves[k]
		}
		isDirty := !hadPrev || prevPersisted == nil || input.Op <= prevPersisted.baseCheckpointOp || (s.modifiedOp > prevPersisted.baseCheckpointOp && s.modifiedOp <= input.Op)
		if !isDirty {
			plans = append(plans, leafPlan{key: k, shard: s, dirty: false, prevEntry: prevEntry})
			return true
		}
		enc, err := encodeShardPayload(s.payload)
		if err != nil {
			prepErr = err
			return false
		}
		meta, body, err := EncodeBlockValue(sm.blockSize, s.domain, BlockFormatVersion, enc)
		if err != nil {
			prepErr = err
			return false
		}
		blk, err := input.Blocks.Reserve(protocol.BlockValue)
		if err != nil {
			prepErr = err
			return false
		}
		plans = append(plans, leafPlan{
			key:       k,
			shard:     s,
			dirty:     true,
			meta:      meta,
			body:      body,
			recordCnt: countShardRecords(s.payload),
			block:     blk,
		})
		dirtyCount++
		return true
	})
	if prepErr != nil {
		return replication.StartResult[replication.CheckpointManifest]{}, prepErr
	}

	// Compute total internal BlockIndex nodes needed (bounded fanout F=16).
	// Even when dirtyCount == 0, we rewrite the Root BlockIndex so its Snapshot == input.Op.
	levelCounts := computeLevelCounts(len(plans))
	totalIndexBlocks := 0
	for _, c := range levelCounts {
		totalIndexBlocks += c
	}
	indexBlocks := make([]replication.CheckpointBlock, totalIndexBlocks)
	for i := range indexBlocks {
		blk, err := input.Blocks.Reserve(protocol.BlockIndex)
		if err != nil {
			return replication.StartResult[replication.CheckpointManifest]{}, err
		}
		indexBlocks[i] = blk
	}

	writeFn := func(ctx context.Context) (replication.CheckpointManifest, error) {
		nextLeaves := make(map[ShardKey]DirectoryEntry, len(plans))
		leafEntries := make([]DirectoryEntry, len(plans))

		for i := range plans {
			if ctx.Err() != nil {
				return replication.CheckpointManifest{}, ctx.Err()
			}
			p := &plans[i]
			if !p.dirty {
				nextLeaves[p.key] = p.prevEntry
				leafEntries[i] = p.prevEntry
				continue
			}
			ref, err := p.block.Write(p.meta, p.body)
			if err != nil {
				return replication.CheckpointManifest{}, err
			}
			e := DirectoryEntry{
				FirstShardKey:     p.key,
				ChildType:         protocol.BlockValue,
				ChildAddress:      ref.Address,
				ChildChecksum:     ref.Checksum,
				CreatedSnapshotOp: uint64(input.Op),
				ChildBodySize:     uint32(len(p.body)),
				SubtreeBlockCount: 1,
				RecordCount:       p.recordCnt,
			}
			nextLeaves[p.key] = e
			leafEntries[i] = e
		}

		// Write bounded-fanout F=16 BlockIndex tree bottom-up.
		curEntries := leafEntries
		idxCursor := 0
		var treeLevel uint8
		var rootRef replication.BlockReference
		var rootEntry DirectoryEntry
		for {
			nextLevel := make([]DirectoryEntry, 0, (len(curEntries)+BlockIndexFanout-1)/BlockIndexFanout)
			for start := 0; start < len(curEntries); start += BlockIndexFanout {
				if ctx.Err() != nil {
					return replication.CheckpointManifest{}, ctx.Err()
				}
				end := min(start+BlockIndexFanout, len(curEntries))
				chunk := curEntries[start:end]
				meta := EncodeBlockIndexMetadata(uint32(len(chunk)), treeLevel, BlockFormatVersion)
				body, err := EncodeBlockIndexBody(chunk)
				if err != nil {
					return replication.CheckpointManifest{}, err
				}
				blk := indexBlocks[idxCursor]
				idxCursor++
				ref, err := blk.Write(meta, body)
				if err != nil {
					return replication.CheckpointManifest{}, err
				}
				var subtree uint32 = 1
				var recCnt uint32
				reqs := make([]replication.BlockRequirement, len(chunk))
				for j, ce := range chunk {
					subtree += ce.SubtreeBlockCount
					recCnt += ce.RecordCount
					reqs[j] = ce.Requirement()
				}
				sm.validator.RecordEdges(ref, reqs)
				de := DirectoryEntry{
					FirstShardKey:     chunk[0].FirstShardKey,
					ChildType:         protocol.BlockIndex,
					ChildAddress:      ref.Address,
					ChildChecksum:     ref.Checksum,
					CreatedSnapshotOp: uint64(input.Op),
					ChildBodySize:     uint32(len(body)),
					SubtreeBlockCount: subtree,
					RecordCount:       recCnt,
				}
				nextLevel = append(nextLevel, de)
				rootRef = ref
				rootEntry = de
			}
			if len(nextLevel) == 1 {
				break
			}
			curEntries = nextLevel
			treeLevel++
		}

		// Stage pendingPersisted without overwriting durable sm.persisted, pruning
		// sm.deletedShards, or pinning the root until a subsequent checkpoint
		// confirms this checkpoint became durable.
		sm.mu.Lock()
		sm.pendingPersisted = &persistedTree{
			baseCheckpointOp: input.Op,
			leaves:           nextLeaves,
			root:             rootEntry,
			hasRoot:          true,
			treeLevel:        treeLevel,
		}
		sm.mu.Unlock()

		return replication.CheckpointManifest{
			Root:       rootRef,
			BlockCount: 0,
		}, nil
	}

	if sm.cfg.SyncMode || completion == nil {
		manifest, err := writeFn(context.Background())
		if err != nil {
			return replication.StartResult[replication.CheckpointManifest]{}, err
		}
		return replication.Ready(manifest), nil
	}

	sm.mu.Lock()
	ctx := sm.workerCtx
	sm.workerWg.Add(1)
	sm.mu.Unlock()
	go func() {
		defer sm.workerWg.Done()
		manifest, err := writeFn(ctx)
		if ctx.Err() != nil {
			return
		}
		completeWithRetry(ctx, completion, replication.SMResult{
			Kind:     replication.SMCompletionCheckpoint,
			Manifest: manifest,
			Err:      err,
		})
	}()
	return replication.Pending[replication.CheckpointManifest](), nil
}

func computeLevelCounts(leafCount int) []int {
	if leafCount <= 0 {
		return nil
	}
	var counts []int
	cur := leafCount
	for {
		groups := (cur + BlockIndexFanout - 1) / BlockIndexFanout
		counts = append(counts, groups)
		if groups == 1 {
			break
		}
		cur = groups
	}
	return counts
}

func countShardRecords(p *v1alpha1.ShardPayload) uint32 {
	if p == nil {
		return 0
	}
	switch x := p.Payload.(type) {
	case *v1alpha1.ShardPayload_ClusterMeta:
		return uint32(len(x.ClusterMeta.GetMeshes()))
	case *v1alpha1.ShardPayload_MeshMetaAndPolicy:
		return 1
	case *v1alpha1.ShardPayload_NodesBucket:
		return uint32(len(x.NodesBucket.GetNodes()))
	case *v1alpha1.ShardPayload_CrlBucket:
		return uint32(len(x.CrlBucket.GetEntries()))
	case *v1alpha1.ShardPayload_UsersPreAuthBucket:
		return uint32(len(x.UsersPreAuthBucket.GetUsers()) + len(x.UsersPreAuthBucket.GetPreAuthKeys()))
	case *v1alpha1.ShardPayload_IdempotencyBucket:
		return uint32(len(x.IdempotencyBucket.GetRecords()))
	default:
		return 0
	}
}

func completeWithRetry(ctx context.Context, completion *replication.SMCompletion, res replication.SMResult) {
	for {
		err := completion.Complete(res)
		if err == nil || errors.Is(err, replication.ErrCompletionGeneration) || ctx.Err() != nil {
			return
		}
		if !errors.Is(err, replication.ErrReplicaBackpressure) {
			return
		}
	}
}

// --- Recovery (StartOpen) and Reset (StartReset) ---

func (sm *StateMachine) StartOpen(input replication.OpenCheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.OpenResult], error) {
	openFn := func(ctx context.Context) error {
		rootReq, err := sm.validator.CheckpointRoot(input.State)
		if err != nil {
			return err
		}

		newShards := NewCowBTree[ShardKey, *shard](CompareShardKey)
		newLeaves := make(map[ShardKey]DirectoryEntry)
		var rootEntry DirectoryEntry
		var hasRoot bool
		var rootTreeLevel uint8

		if rootReq.Reference.Address != 0 {
			buf := make([]byte, sm.blockSize)
			var walk func(req replication.BlockRequirement, isRoot bool, leafKey ShardKey) error
			walk = func(req replication.BlockRequirement, isRoot bool, leafKey ShardKey) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				res, err := input.Blocks.Read(req.Reference, req.Type, buf)
				if err != nil {
					return err
				}
				if req.SnapshotExact && res.Snapshot != req.Snapshot {
					return ErrStateCorrupt
				}
				if req.BodySize != 0 && res.BodySize != req.BodySize {
					return ErrStateCorrupt
				}
				body := buf[:res.BodySize]
				out := make([]replication.BlockRequirement, BlockIndexFanout)
				count, err := sm.validator.ValidateBlock(replication.BlockValidationInput{
					Reference:          req.Reference,
					NeededAtCheckpoint: input.State.PrepareOp(),
					Snapshot:           res.Snapshot,
					Type:               res.Type,
					Metadata:           res.Metadata,
					Body:               body,
				}, out)
				if err != nil {
					return err
				}
				if res.Type == protocol.BlockIndex {
					values, treeLevel, _, err := DecodeBlockIndexMetadata(res.Metadata)
					if err != nil {
						return err
					}
					entries, err := DecodeBlockIndexBody(body, values, treeLevel)
					if err != nil {
						return err
					}
					if isRoot {
						hasRoot = true
						rootTreeLevel = treeLevel
						rootEntry = DirectoryEntry{
							FirstShardKey:     entries[0].FirstShardKey,
							ChildType:         protocol.BlockIndex,
							ChildAddress:      req.Reference.Address,
							ChildChecksum:     req.Reference.Checksum,
							CreatedSnapshotOp: res.Snapshot,
							ChildBodySize:     res.BodySize,
						}
					}
					for i := 0; i < count; i++ {
						e := entries[i]
						if e.ChildType == protocol.BlockValue {
							newLeaves[e.FirstShardKey] = e
						}
						if err := walk(e.Requirement(), false, e.FirstShardKey); err != nil {
							return err
						}
					}
					return nil
				}
				// BlockValue leaf.
				dom, _, payloadBytes, err := DecodeBlockValue(sm.blockSize, res.Metadata, body)
				if err != nil {
					return err
				}
				sp, err := decodeShardPayload(payloadBytes)
				if err != nil {
					return err
				}
				s := &shard{
					key:        leafKey,
					domain:     dom,
					modifiedOp: protocol.Op(res.Snapshot),
					payload:    sp,
					records:    buildRecordsTree(dom, sp),
				}
				newShards.Set(leafKey, s)
				return nil
			}
			if err := walk(rootReq, true, ShardKey{}); err != nil {
				return err
			}
			sm.validator.PinRoot(rootReq.Reference)
		}

		sm.mu.Lock()
		defer sm.mu.Unlock()
		sm.shards = newShards
		sm.deletedShards = make(map[ShardKey]protocol.Op)
		sm.frozen = [2]frozenSnapshot{}
		sm.currentFreezeEpoch = 0
		sm.lastOp = input.State.PrepareOp()
		sm.persisted = &persistedTree{
			baseCheckpointOp: input.State.PrepareOp(),
			leaves:           newLeaves,
			root:             rootEntry,
			hasRoot:          hasRoot,
			treeLevel:        rootTreeLevel,
		}
		sm.pendingPersisted = nil
		sm.recent = [sim.CommitHistoryMax]sim.Commit{}
		sm.recentNext, sm.recentCount = 0, 0
		sm.rebuildSecondaryIndexesLocked(false)
		return nil
	}

	if sm.cfg.SyncMode || completion == nil {
		if err := openFn(context.Background()); err != nil {
			return replication.StartResult[replication.OpenResult]{}, err
		}
		return replication.Ready(replication.OpenResult{}), nil
	}

	sm.mu.Lock()
	ctx := sm.workerCtx
	sm.workerWg.Add(1)
	sm.mu.Unlock()
	go func() {
		defer sm.workerWg.Done()
		err := openFn(ctx)
		if ctx.Err() != nil {
			return
		}
		completeWithRetry(ctx, completion, replication.SMResult{
			Kind: replication.SMCompletionOpen,
			Err:  err,
		})
	}()
	return replication.Pending[replication.OpenResult](), nil
}

func (sm *StateMachine) StartReset(completion *replication.SMCompletion) (replication.StartResult[replication.ResetResult], error) {
	sm.mu.Lock()
	oldCancel := sm.workerCancel
	for _, m := range sm.meshes {
		if m.delta != nil {
			m.delta.Reset()
		}
	}
	sm.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	sm.workerWg.Wait()

	sm.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	sm.workerCtx = ctx
	sm.workerCancel = cancel
	sm.formatVersion = CurrentFormatVersion
	sm.nextMeshSlot = 1
	sm.lastOp = 0
	sm.shards = NewCowBTree[ShardKey, *shard](CompareShardKey)
	sm.deletedShards = make(map[ShardKey]protocol.Op)
	sm.frozen = [2]frozenSnapshot{}
	sm.currentFreezeEpoch = 0
	sm.persisted = &persistedTree{leaves: make(map[ShardKey]DirectoryEntry)}
	sm.pendingPersisted = nil
	sm.meshIDToSlot = make(map[string]uint32)
	sm.meshes = make(map[uint32]*meshRuntime)
	sm.expiries = nil
	sm.minExpiryNano.Store(0)
	sm.recent = [sim.CommitHistoryMax]sim.Commit{}
	sm.recentNext, sm.recentCount = 0, 0
	sm.mu.Unlock()

	if sm.cfg.SyncMode || completion == nil {
		return replication.Ready(replication.ResetResult{}), nil
	}
	completeWithRetry(context.Background(), completion, replication.SMResult{
		Kind: replication.SMCompletionReset,
	})
	return replication.Pending[replication.ResetResult](), nil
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

// --- Read-side accessors for ConnectRPC / signing workers ---

// MeshSnapshot returns the latest immutable MeshReadSnapshot for meshID.
func (sm *StateMachine) MeshSnapshot(meshID string) *MeshReadSnapshot {
	sm.mu.Lock()
	slot, ok := sm.meshIDToSlot[meshID]
	var rt *meshRuntime
	if ok {
		rt = sm.meshes[slot]
	}
	sm.mu.Unlock()
	if rt == nil {
		return nil
	}
	return rt.snap.Load()
}

// DeltaChain returns the MeshDelta chain for meshID.
func (sm *StateMachine) DeltaChain(meshID string) *DeltaChain {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return nil
	}
	if rt := sm.meshes[slot]; rt != nil {
		return rt.delta
	}
	return nil
}

// UnsealedSpecs returns a copy of all pending unsealed Phase-1 specs across
// all meshes (used by voting replicas including StartOpen recovery rescan).
func (sm *StateMachine) UnsealedSpecs() []PendingSpec {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	var out []PendingSpec
	slots := sm.sortedMeshSlotsLocked()
	for _, slot := range slots {
		meta := sm.getMeshMetaLocked(slot)
		if meta == nil {
			continue
		}
		for _, spec := range meta.UnsealedSpecs {
			out = append(out, PendingSpec{
				MeshID: meta.MeshId,
				Spec:   spec.CloneVT(),
			})
		}
	}
	return out
}

// PendingSpec pairs a mesh ID with an unsealed Phase-1 spec.
type PendingSpec struct {
	MeshID string
	Spec   *v1alpha1.UnsealedSpec
}

// MeshMeta returns a cloned copy of Domain 1 MeshMetaAndPolicyShard for meshID.
func (sm *StateMachine) MeshMeta(meshID string) *v1alpha1.MeshMetaAndPolicyShard {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return nil
	}
	m := sm.getMeshMetaLocked(slot)
	if m == nil {
		return nil
	}
	return m.CloneVT()
}

// ActiveNodes returns cloned approved non-revoked nodes for meshID.
func (sm *StateMachine) ActiveNodes(meshID string) []*v1alpha1.NodeRecord {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return nil
	}
	return sm.collectMeshNodesLocked(slot)
}

// NodeRecord returns a cloned NodeRecord for (meshID, nodeID), including
// unapproved or revoked records, or nil if not found.
func (sm *StateMachine) NodeRecord(meshID string, nodeID []byte) *v1alpha1.NodeRecord {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return nil
	}
	rt := sm.meshes[slot]
	if rt == nil || len(nodeID) == 0 {
		return nil
	}
	bucket, _ := rt.dirs[DomainNodes].LookupKey(nodeID)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	n := sm.findNodeInShardLocked(shardKey, nodeID)
	if n == nil {
		return nil
	}
	return n.CloneVT()
}

// IsCertRevoked reports whether the given node or certificate serial is revoked
// in DomainNodes, DomainCRLs, or the mesh's latest sealed CRL.
func (sm *StateMachine) IsCertRevoked(meshID string, serial uint64, nodeID []byte) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return false
	}
	rt := sm.meshes[slot]
	if rt == nil {
		return false
	}
	if len(nodeID) > 0 {
		bucket, _ := rt.dirs[DomainNodes].LookupKey(nodeID)
		if n := sm.findNodeInShardLocked(MakeShardKey(DomainNodes, slot, bucket), nodeID); n != nil && n.Revoked {
			return true
		}
	}
	for _, k := range sm.meshDomainKeysLocked(slot, DomainCRLs) {
		s, ok := sm.shards.Get(k)
		if !ok || s.payload.GetCrlBucket() == nil {
			continue
		}
		for _, e := range s.payload.GetCrlBucket().Entries {
			if (serial != 0 && e.CertSerial == serial) || (len(nodeID) > 0 && bytes.Equal(e.NodeId, nodeID)) {
				return true
			}
		}
	}
	if meta := sm.getMeshMetaLocked(slot); meta != nil && meta.LatestCrl != nil && len(meta.LatestCrl.BodyBytes) > 0 {
		var cb v1alpha1.CRLBody
		if err := cb.UnmarshalVT(meta.LatestCrl.BodyBytes); err == nil {
			for _, e := range cb.Entries {
				if (serial != 0 && e.CertSerial == serial) || (len(nodeID) > 0 && bytes.Equal(e.NodeId, nodeID)) {
					return true
				}
			}
		}
	}
	return false
}

// LastOp returns the highest committed op applied.
func (sm *StateMachine) LastOp() protocol.Op {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.lastOp
}

// FormatVersion returns the authoritative ClusterMeta format version.
func (sm *StateMachine) FormatVersion() uint32 {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.formatVersion
}

// CheckIPUniqueness verifies no two active nodes in any mesh share an IPv4 or IPv6 lease.
func (sm *StateMachine) CheckIPUniqueness() error {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for _, slot := range sm.sortedMeshSlotsLocked() {
		v4 := make(map[string]string)
		v6 := make(map[string]string)
		for _, n := range sm.collectMeshNodesLocked(slot) {
			if n.Revoked {
				continue
			}
			id := string(n.NodeId)
			if n.MeshIpv4 != "" {
				if prev, dup := v4[n.MeshIpv4]; dup && prev != id {
					return fmt.Errorf("duplicate IPv4 %s in meshSlot %d", n.MeshIpv4, slot)
				}
				v4[n.MeshIpv4] = id
			}
			if n.MeshIpv6 != "" {
				if prev, dup := v6[n.MeshIpv6]; dup && prev != id {
					return fmt.Errorf("duplicate IPv6 %s in meshSlot %d", n.MeshIpv6, slot)
				}
				v6[n.MeshIpv6] = id
			}
		}
	}
	return nil
}

// SortShards returns all shard keys in ascending order (diagnostic helper).
func (sm *StateMachine) ShardCount() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.shards.Len()
}

func (sm *StateMachine) sortedMeshSlotsLocked() []uint32 {
	slots := make([]uint32, 0, len(sm.meshes))
	for slot := range sm.meshes {
		slots = append(slots, slot)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	return slots
}
