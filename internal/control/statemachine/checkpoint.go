package statemachine

import (
	"context"
	"errors"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

// Incremental bounded-fanout F=16 checkpointing, recovery (StartOpen), and reset (StartReset).

type checkpointLeafPlan struct {
	key       ShardKey
	shard     *shard
	dirty     bool
	meta      [96]byte
	body      []byte
	recordCnt uint32
	prevEntry DirectoryEntry
	block     replication.CheckpointBlock
}

func (sm *StateMachine) StartCheckpoint(input replication.CheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.CheckpointManifest], error) {
	snap, prevPersisted, pinDurableRoot, found := sm.selectCheckpointSnapshot(input)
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

	plans, err := sm.planCheckpointLeaves(snap, prevPersisted, input)
	if err != nil {
		return replication.StartResult[replication.CheckpointManifest]{}, err
	}
	indexBlocks, err := reserveIndexBlocks(input, len(plans))
	if err != nil {
		return replication.StartResult[replication.CheckpointManifest]{}, err
	}

	writeFn := func(ctx context.Context) (replication.CheckpointManifest, error) {
		return sm.writeCheckpointTree(ctx, input.Op, plans, indexBlocks)
	}
	if sm.cfg.SyncMode || completion == nil {
		manifest, err := writeFn(context.Background())
		if err != nil {
			return replication.StartResult[replication.CheckpointManifest]{}, err
		}
		return replication.Ready(manifest), nil
	}

	sm.launchCheckpointWorker(writeFn, completion)
	return replication.Pending[replication.CheckpointManifest](), nil
}

func (sm *StateMachine) selectCheckpointSnapshot(input replication.CheckpointInput) (frozenSnapshot, *persistedTree, *replication.BlockReference, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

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
		pinDurableRoot = sm.reconcilePendingPersistedLocked(input.Op)
	}
	return snap, sm.persisted, pinDurableRoot, found
}

func (sm *StateMachine) reconcilePendingPersistedLocked(op protocol.Op) *replication.BlockReference {
	if op <= sm.pendingPersisted.baseCheckpointOp {
		// Aborted checkpoint retry: discard forfeited pending block addresses
		// and build from the last confirmed durable persistedTree.
		sm.pendingPersisted = nil
		return nil
	}
	// supervsr only advances checkpoint target past pendingPersisted.baseCheckpointOp
	// after the pending checkpoint became durable in the superblock.
	sm.persisted = sm.pendingPersisted
	sm.pendingPersisted = nil
	for k, delOp := range sm.deletedShards {
		if delOp <= sm.persisted.baseCheckpointOp {
			delete(sm.deletedShards, k)
		}
	}
	if !sm.persisted.hasRoot {
		return nil
	}
	ref := sm.persisted.root.Reference()
	return &ref
}

func (sm *StateMachine) planCheckpointLeaves(
	snap frozenSnapshot,
	prevPersisted *persistedTree,
	input replication.CheckpointInput,
) ([]checkpointLeafPlan, error) {
	plans := make([]checkpointLeafPlan, 0, snap.shards.Len())
	var prepErr error
	snap.shards.Ascend(func(k ShardKey, s *shard) bool {
		plan, err := sm.planSingleLeaf(k, s, prevPersisted, input)
		if err != nil {
			prepErr = err
			return false
		}
		plans = append(plans, plan)
		return true
	})
	if prepErr != nil {
		return nil, prepErr
	}
	return plans, nil
}

func (sm *StateMachine) planSingleLeaf(
	k ShardKey,
	s *shard,
	prevPersisted *persistedTree,
	input replication.CheckpointInput,
) (checkpointLeafPlan, error) {
	var prevEntry DirectoryEntry
	var hadPrev bool
	if prevPersisted != nil {
		prevEntry, hadPrev = prevPersisted.leaves[k]
	}
	isDirty := !hadPrev || prevPersisted == nil || input.Op <= prevPersisted.baseCheckpointOp ||
		(s.modifiedOp > prevPersisted.baseCheckpointOp && s.modifiedOp <= input.Op)
	if !isDirty {
		return checkpointLeafPlan{key: k, shard: s, dirty: false, prevEntry: prevEntry}, nil
	}
	enc, err := encodeShardPayload(s.payload)
	if err != nil {
		return checkpointLeafPlan{}, err
	}
	meta, body, err := EncodeBlockValue(sm.blockSize, s.domain, BlockFormatVersion, enc)
	if err != nil {
		return checkpointLeafPlan{}, err
	}
	blk, err := input.Blocks.Reserve(protocol.BlockValue)
	if err != nil {
		return checkpointLeafPlan{}, err
	}
	return checkpointLeafPlan{
		key:       k,
		shard:     s,
		dirty:     true,
		meta:      meta,
		body:      body,
		recordCnt: countShardRecords(s.payload),
		block:     blk,
	}, nil
}

func reserveIndexBlocks(input replication.CheckpointInput, leafCount int) ([]replication.CheckpointBlock, error) {
	// Even when no leaves are dirty, we rewrite the Root BlockIndex so its Snapshot == input.Op.
	levelCounts := computeLevelCounts(leafCount)
	totalIndexBlocks := 0
	for _, c := range levelCounts {
		totalIndexBlocks += c
	}
	indexBlocks := make([]replication.CheckpointBlock, totalIndexBlocks)
	for i := range indexBlocks {
		blk, err := input.Blocks.Reserve(protocol.BlockIndex)
		if err != nil {
			return nil, err
		}
		indexBlocks[i] = blk
	}
	return indexBlocks, nil
}

func (sm *StateMachine) writeCheckpointTree(
	ctx context.Context,
	op protocol.Op,
	plans []checkpointLeafPlan,
	indexBlocks []replication.CheckpointBlock,
) (replication.CheckpointManifest, error) {
	nextLeaves, leafEntries, err := writeCheckpointLeaves(ctx, op, plans)
	if err != nil {
		return replication.CheckpointManifest{}, err
	}
	rootRef, rootEntry, treeLevel, err := sm.writeIndexTree(ctx, op, leafEntries, indexBlocks)
	if err != nil {
		return replication.CheckpointManifest{}, err
	}

	// Stage pendingPersisted without overwriting durable sm.persisted, pruning
	// sm.deletedShards, or pinning the root until a subsequent checkpoint
	// confirms this checkpoint became durable.
	sm.mu.Lock()
	sm.pendingPersisted = &persistedTree{
		baseCheckpointOp: op,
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

func writeCheckpointLeaves(
	ctx context.Context,
	op protocol.Op,
	plans []checkpointLeafPlan,
) (map[ShardKey]DirectoryEntry, []DirectoryEntry, error) {
	nextLeaves := make(map[ShardKey]DirectoryEntry, len(plans))
	leafEntries := make([]DirectoryEntry, len(plans))
	for i := range plans {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		p := &plans[i]
		if !p.dirty {
			nextLeaves[p.key] = p.prevEntry
			leafEntries[i] = p.prevEntry
			continue
		}
		ref, err := p.block.Write(p.meta, p.body)
		if err != nil {
			return nil, nil, err
		}
		e := DirectoryEntry{
			FirstShardKey:     p.key,
			ChildType:         protocol.BlockValue,
			ChildAddress:      ref.Address,
			ChildChecksum:     ref.Checksum,
			CreatedSnapshotOp: uint64(op),
			ChildBodySize:     uint32(len(p.body)),
			SubtreeBlockCount: 1,
			RecordCount:       p.recordCnt,
		}
		nextLeaves[p.key] = e
		leafEntries[i] = e
	}
	return nextLeaves, leafEntries, nil
}

func (sm *StateMachine) writeIndexTree(
	ctx context.Context,
	op protocol.Op,
	leafEntries []DirectoryEntry,
	indexBlocks []replication.CheckpointBlock,
) (replication.BlockReference, DirectoryEntry, uint8, error) {
	curEntries := leafEntries
	idxCursor := 0
	var treeLevel uint8
	for {
		nextLevel, used, err := sm.writeIndexLevel(ctx, op, treeLevel, curEntries, indexBlocks[idxCursor:])
		if err != nil {
			return replication.BlockReference{}, DirectoryEntry{}, 0, err
		}
		idxCursor += used
		if len(nextLevel) == 1 {
			root := nextLevel[0]
			return root.Reference(), root, treeLevel, nil
		}
		curEntries = nextLevel
		treeLevel++
	}
}

func (sm *StateMachine) writeIndexLevel(
	ctx context.Context,
	op protocol.Op,
	treeLevel uint8,
	curEntries []DirectoryEntry,
	availBlocks []replication.CheckpointBlock,
) ([]DirectoryEntry, int, error) {
	nextLevel := make([]DirectoryEntry, 0, (len(curEntries)+BlockIndexFanout-1)/BlockIndexFanout)
	used := 0
	for start := 0; start < len(curEntries); start += BlockIndexFanout {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		end := min(start+BlockIndexFanout, len(curEntries))
		de, err := sm.writeIndexChunk(op, treeLevel, curEntries[start:end], availBlocks[used])
		if err != nil {
			return nil, 0, err
		}
		used++
		nextLevel = append(nextLevel, de)
	}
	return nextLevel, used, nil
}

func (sm *StateMachine) writeIndexChunk(
	op protocol.Op,
	treeLevel uint8,
	chunk []DirectoryEntry,
	blk replication.CheckpointBlock,
) (DirectoryEntry, error) {
	meta := EncodeBlockIndexMetadata(uint32(len(chunk)), treeLevel, BlockFormatVersion)
	body, err := EncodeBlockIndexBody(chunk)
	if err != nil {
		return DirectoryEntry{}, err
	}
	ref, err := blk.Write(meta, body)
	if err != nil {
		return DirectoryEntry{}, err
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
	return DirectoryEntry{
		FirstShardKey:     chunk[0].FirstShardKey,
		ChildType:         protocol.BlockIndex,
		ChildAddress:      ref.Address,
		ChildChecksum:     ref.Checksum,
		CreatedSnapshotOp: uint64(op),
		ChildBodySize:     uint32(len(body)),
		SubtreeBlockCount: subtree,
		RecordCount:       recCnt,
	}, nil
}

func (sm *StateMachine) launchCheckpointWorker(
	writeFn func(context.Context) (replication.CheckpointManifest, error),
	completion *replication.SMCompletion,
) {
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

type checkpointLoader struct {
	sm            *StateMachine
	input         replication.OpenCheckpointInput
	buf           []byte
	newShards     *CowBTree[ShardKey, *shard]
	newLeaves     map[ShardKey]DirectoryEntry
	rootEntry     DirectoryEntry
	hasRoot       bool
	rootTreeLevel uint8
}

func (sm *StateMachine) StartOpen(input replication.OpenCheckpointInput, completion *replication.SMCompletion) (replication.StartResult[replication.OpenResult], error) {
	openFn := func(ctx context.Context) error {
		return sm.openCheckpoint(ctx, input)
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

func (sm *StateMachine) openCheckpoint(ctx context.Context, input replication.OpenCheckpointInput) error {
	rootReq, err := sm.validator.CheckpointRoot(input.State)
	if err != nil {
		return err
	}
	loader := &checkpointLoader{
		sm:        sm,
		input:     input,
		buf:       make([]byte, sm.blockSize),
		newShards: NewCowBTree[ShardKey, *shard](CompareShardKey),
		newLeaves: make(map[ShardKey]DirectoryEntry),
	}
	if rootReq.Reference.Address != 0 {
		if err := loader.walk(ctx, rootReq, true, ShardKey{}); err != nil {
			return err
		}
		sm.validator.PinRoot(rootReq.Reference)
	}
	sm.installOpenedState(input.State.PrepareOp(), loader)
	return nil
}

func (l *checkpointLoader) walk(ctx context.Context, req replication.BlockRequirement, isRoot bool, leafKey ShardKey) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	res, count, err := l.readAndValidateBlock(req)
	if err != nil {
		return err
	}
	body := l.buf[:res.BodySize]
	if res.Type == protocol.BlockIndex {
		return l.walkBlockIndex(ctx, req, res, body, count, isRoot)
	}
	return l.loadBlockValue(res, body, leafKey)
}

func (l *checkpointLoader) readAndValidateBlock(req replication.BlockRequirement) (replication.BlockReadResult, int, error) {
	res, err := l.input.Blocks.Read(req.Reference, req.Type, l.buf)
	if err != nil {
		return replication.BlockReadResult{}, 0, err
	}
	if req.SnapshotExact && res.Snapshot != req.Snapshot {
		return replication.BlockReadResult{}, 0, ErrStateCorrupt
	}
	if req.BodySize != 0 && res.BodySize != req.BodySize {
		return replication.BlockReadResult{}, 0, ErrStateCorrupt
	}
	out := make([]replication.BlockRequirement, BlockIndexFanout)
	count, err := l.sm.validator.ValidateBlock(replication.BlockValidationInput{
		Reference:          req.Reference,
		NeededAtCheckpoint: l.input.State.PrepareOp(),
		Snapshot:           res.Snapshot,
		Type:               res.Type,
		Metadata:           res.Metadata,
		Body:               l.buf[:res.BodySize],
	}, out)
	if err != nil {
		return replication.BlockReadResult{}, 0, err
	}
	return res, count, nil
}

func (l *checkpointLoader) walkBlockIndex(
	ctx context.Context,
	req replication.BlockRequirement,
	res replication.BlockReadResult,
	body []byte,
	count int,
	isRoot bool,
) error {
	values, treeLevel, _, err := DecodeBlockIndexMetadata(res.Metadata)
	if err != nil {
		return err
	}
	entries, err := DecodeBlockIndexBody(body, values, treeLevel)
	if err != nil {
		return err
	}
	if isRoot {
		l.hasRoot = true
		l.rootTreeLevel = treeLevel
		l.rootEntry = DirectoryEntry{
			FirstShardKey:     entries[0].FirstShardKey,
			ChildType:         protocol.BlockIndex,
			ChildAddress:      req.Reference.Address,
			ChildChecksum:     req.Reference.Checksum,
			CreatedSnapshotOp: res.Snapshot,
			ChildBodySize:     res.BodySize,
		}
	}
	for i := range count {
		e := entries[i]
		if e.ChildType == protocol.BlockValue {
			l.newLeaves[e.FirstShardKey] = e
		}
		if err := l.walk(ctx, e.Requirement(), false, e.FirstShardKey); err != nil {
			return err
		}
	}
	return nil
}

func (l *checkpointLoader) loadBlockValue(res replication.BlockReadResult, body []byte, leafKey ShardKey) error {
	dom, _, payloadBytes, err := DecodeBlockValue(l.sm.blockSize, res.Metadata, body)
	if err != nil {
		return err
	}
	sp, err := decodeShardPayload(payloadBytes)
	if err != nil {
		return err
	}
	l.newShards.Set(leafKey, &shard{
		key:        leafKey,
		domain:     dom,
		modifiedOp: protocol.Op(res.Snapshot),
		payload:    sp,
		records:    buildRecordsTree(dom, sp),
	})
	return nil
}

func (sm *StateMachine) installOpenedState(prepareOp protocol.Op, l *checkpointLoader) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.shards = l.newShards
	sm.deletedShards = make(map[ShardKey]protocol.Op)
	sm.frozen = [2]frozenSnapshot{}
	sm.currentFreezeEpoch = 0
	sm.lastOp = prepareOp
	sm.persisted = &persistedTree{
		baseCheckpointOp: prepareOp,
		leaves:           l.newLeaves,
		root:             l.rootEntry,
		hasRoot:          l.hasRoot,
		treeLevel:        l.rootTreeLevel,
	}
	sm.pendingPersisted = nil
	sm.recent = [sim.CommitHistoryMax]sim.Commit{}
	sm.recentNext, sm.recentCount = 0, 0
	sm.rebuildSecondaryIndexesLocked(false)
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
