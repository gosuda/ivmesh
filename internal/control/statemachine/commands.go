package statemachine

import (
	"maps"
	"slices"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/audit"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

type atomicBatchBackup struct {
	shards        *CowBTree[ShardKey, *shard]
	deleted       map[ShardKey]protocol.Op
	formatVersion uint32
	nextMeshSlot  uint32
}

type batchExecState struct {
	results        []*v1alpha1.ControlCommandResult
	dirtyBuckets   map[uint32]map[ShardKey]*BucketSnapshot
	deletedBuckets map[uint32][]ShardKey
	meshEvents     map[uint32][]DeltaEvent
	touchedBuckets map[ShardKey]struct{}
	meshMutated    map[uint32]bool
	stagedAudit    []audit.Event
	failed         bool
}

func (sm *StateMachine) commitBatchLocked(input replication.CommitInput, reply []byte) (int, error) {
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(input.Body); err != nil {
		return 0, replication.ErrStateMachine
	}

	var backup *atomicBatchBackup
	if batch.Atomic {
		backup = sm.snapshotForAtomicBatchLocked()
	}

	startRevs := sm.captureBatchStartRevsLocked()
	sm.activeBatchStartRevs = startRevs
	defer func() { sm.activeBatchStartRevs = nil }()

	// Opportunistic bounded TTL eviction inside OpControlBatch as well as OperationPulse.
	// Delta publication is staged until commit succeeds so atomic rollback never leaks deltas.
	evictionEvents := sm.runEvictionsLocked(input.Op, input.Timestamp, MaxEvictionsPerTick)
	state := newBatchExecState(len(batch.Commands), evictionEvents)

	for idx, cmd := range batch.Commands {
		sm.executeBatchCommandLocked(input.Op, input.Timestamp, idx, cmd, state)
	}

	if batch.Atomic && state.failed {
		sm.restoreAtomicBatchLocked(backup)
	} else {
		sm.finalizeBatchCommitLocked(input.Op, startRevs, state)
	}

	return marshalBatchReply(input.Op, state.results, reply)
}

func (sm *StateMachine) snapshotForAtomicBatchLocked() *atomicBatchBackup {
	// Bump currentFreezeEpoch so mutableShardLocked shallow-clones any shard
	// touched during the atomic batch instead of mutating backup.shards in place.
	sm.currentFreezeEpoch++
	deletedCopy := make(map[ShardKey]protocol.Op, len(sm.deletedShards))
	maps.Copy(deletedCopy, sm.deletedShards)
	return &atomicBatchBackup{
		shards:        sm.shards.Clone(),
		deleted:       deletedCopy,
		formatVersion: sm.formatVersion,
		nextMeshSlot:  sm.nextMeshSlot,
	}
}

func (sm *StateMachine) restoreAtomicBatchLocked(backup *atomicBatchBackup) {
	// Roll back authoritative CoW state completely while preserving live
	// DeltaChain pointers for surviving meshes so SyncStream subscribers
	// never block on orphaned channels.
	sm.shards = backup.shards
	sm.deletedShards = backup.deleted
	sm.formatVersion = backup.formatVersion
	sm.nextMeshSlot = backup.nextMeshSlot
	sm.rebuildSecondaryIndexesLocked(true)
}

func (sm *StateMachine) captureBatchStartRevsLocked() map[uint32]uint64 {
	// Capture starting MeshRevision per mesh before evictions and commands so every
	// mutation in this batch uses one consistent batchRev = prevRev + 1 per mesh.
	startRevs := make(map[uint32]uint64, len(sm.meshes))
	for slot := range sm.meshes {
		if m := sm.getMeshMetaLocked(slot); m != nil {
			startRevs[slot] = m.MeshRevision
		}
	}
	return startRevs
}

func newBatchExecState(cmdCount int, evictionEvents map[uint32][]DeltaEvent) *batchExecState {
	st := &batchExecState{
		results:        make([]*v1alpha1.ControlCommandResult, cmdCount),
		dirtyBuckets:   make(map[uint32]map[ShardKey]*BucketSnapshot),
		deletedBuckets: make(map[uint32][]ShardKey),
		meshEvents:     make(map[uint32][]DeltaEvent),
		touchedBuckets: make(map[ShardKey]struct{}),
		meshMutated:    make(map[uint32]bool),
	}
	for slot, evs := range evictionEvents {
		if len(evs) > 0 {
			st.meshMutated[slot] = true
			st.meshEvents[slot] = append(st.meshEvents[slot], evs...)
		}
	}
	return st
}

type commandOutcome struct {
	res     *v1alpha1.ControlCommandResult
	slot    uint32
	events  []DeltaEvent
	touched []ShardKey
}

func (sm *StateMachine) executeBatchCommandLocked(
	op protocol.Op,
	tsNano uint64,
	idx int,
	cmd *v1alpha1.ControlCommand,
	st *batchExecState,
) {
	if cmd == nil {
		st.results[idx] = errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "nil command")
		st.failed = true
		return
	}
	if cached := sm.lookupCachedCommandResultLocked(cmd, int64(tsNano)); cached != nil {
		st.results[idx] = cached
		return
	}

	res, slot, events, touched := sm.applyCommandLocked(op, tsNano, cmd)
	st.results[idx] = res
	if res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK &&
		res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_DUPLICATE_IGNORED {
		st.failed = true
		return
	}
	outcome := commandOutcome{res: res, slot: slot, events: events, touched: touched}
	sm.recordBatchCommandSuccessLocked(op, tsNano, idx, cmd, outcome, st)
}

func (sm *StateMachine) lookupCachedCommandResultLocked(cmd *v1alpha1.ControlCommand, nowNano int64) *v1alpha1.ControlCommandResult {
	if !isIdempotentTracked(cmd) || len(cmd.ClientRequestId) != 16 || cmd.MeshId == "" {
		return nil
	}
	slot, ok := sm.meshIDToSlot[cmd.MeshId]
	if !ok {
		return nil
	}
	cached, hit := sm.lookupIdempotencyLocked(slot, cmd.ClientRequestId, nowNano)
	if !hit {
		return nil
	}
	var res v1alpha1.ControlCommandResult
	if err := res.UnmarshalVT(cached); err != nil {
		return nil
	}
	return &res
}

func (sm *StateMachine) recordBatchCommandSuccessLocked(
	op protocol.Op,
	tsNano uint64,
	idx int,
	cmd *v1alpha1.ControlCommand,
	out commandOutcome,
	st *batchExecState,
) {
	if out.slot != 0 {
		st.meshMutated[out.slot] = true
		st.meshEvents[out.slot] = append(st.meshEvents[out.slot], out.events...)
	}
	for _, tk := range out.touched {
		st.touchedBuckets[tk] = struct{}{}
	}
	if isIdempotentTracked(cmd) && len(cmd.ClientRequestId) == 16 && out.slot != 0 {
		if raw, err := out.res.MarshalVT(); err == nil {
			sm.storeIdempotencyLocked(out.slot, op, cmd.ClientRequestId, int64(tsNano)+IdempotencyTTLNs, raw)
		}
	}
	// Stage non-blocking audit event so rolled-back atomic batches do not emit phantom events.
	st.stagedAudit = append(st.stagedAudit, audit.Event{
		GroupID:       sm.groupID,
		VsrOp:         uint64(op),
		SubCmdIndex:   uint32(idx),
		EventSeq:      0,
		TimestampNano: tsNano,
		MeshID:        cmd.MeshId,
		Action:        commandActionName(cmd),
	})
}

func (sm *StateMachine) finalizeBatchCommitLocked(op protocol.Op, startRevs map[uint32]uint64, st *batchExecState) {
	for _, ev := range st.stagedAudit {
		sm.auditSink.EnqueueEvent(ev)
	}
	// Proactive splits (up to 2 per Commit) on touched buckets exceeding 75% HardSplitBytes.
	sm.runProactiveSplitsLocked(op, st.touchedBuckets)

	// Publish one MeshReadSnapshot + one gap-free MeshDelta per mutated mesh.
	slots := make([]uint32, 0, len(st.meshMutated))
	for s := range st.meshMutated {
		slots = append(slots, s)
	}
	slices.Sort(slots)
	for _, slot := range slots {
		// Skip no-op commands (for example duplicate quorum votes) that did
		// not advance MeshRevision or emit events so MeshDeltas stay strictly
		// monotonic and gap-free.
		mMeta := sm.getMeshMetaLocked(slot)
		if mMeta == nil {
			continue
		}
		prevRev, existed := startRevs[slot]
		if existed && mMeta.MeshRevision == prevRev && len(st.meshEvents[slot]) == 0 {
			continue
		}
		sm.nextBatchRevisionLocked(slot, op)
		sm.publishMeshUpdateLocked(slot, uint64(op), st.meshEvents[slot], st.dirtyBuckets[slot], st.deletedBuckets[slot])
	}
}

func marshalBatchReply(op protocol.Op, results []*v1alpha1.ControlCommandResult, reply []byte) (int, error) {
	out := &v1alpha1.ControlCommandBatchReply{
		ClusterOp: uint64(op),
		Results:   results,
	}
	encoded, err := out.MarshalVT()
	if err != nil || len(encoded) > len(reply) {
		return 0, replication.ErrStateMachine
	}
	copy(reply, encoded)
	return len(encoded), nil
}

func isIdempotentTracked(cmd *v1alpha1.ControlCommand) bool {
	switch cmd.Body.(type) {
	case *v1alpha1.ControlCommand_CreateMesh,
		*v1alpha1.ControlCommand_EnrollNode,
		*v1alpha1.ControlCommand_CreatePreAuthKey,
		*v1alpha1.ControlCommand_CertSpecCommit:
		return true
	default:
		return false
	}
}

func commandActionName(cmd *v1alpha1.ControlCommand) string {
	switch cmd.Body.(type) {
	case *v1alpha1.ControlCommand_CreateMesh:
		return "create_mesh"
	case *v1alpha1.ControlCommand_UpdateTrustBundle:
		return "update_trust_bundle"
	case *v1alpha1.ControlCommand_EnrollNode:
		return "enroll_node"
	case *v1alpha1.ControlCommand_ApproveNode:
		return "approve_node"
	case *v1alpha1.ControlCommand_UpdateEndpoints:
		return "update_endpoints"
	case *v1alpha1.ControlCommand_UpdateRoutes:
		return "update_routes"
	case *v1alpha1.ControlCommand_UpdatePolicy:
		return "update_policy"
	case *v1alpha1.ControlCommand_RevokeNode:
		return "revoke_node"
	default:
		return auxiliaryCommandActionName(cmd)
	}
}

func auxiliaryCommandActionName(cmd *v1alpha1.ControlCommand) string {
	switch cmd.Body.(type) {
	case *v1alpha1.ControlCommand_CreatePreAuthKey:
		return "create_pre_auth_key"
	case *v1alpha1.ControlCommand_UpsertUser:
		return "upsert_user"
	case *v1alpha1.ControlCommand_RenewLease:
		return "renew_lease"
	case *v1alpha1.ControlCommand_CertSpecCommit:
		return "cert_spec_commit"
	case *v1alpha1.ControlCommand_EpochOpen:
		return "epoch_open"
	case *v1alpha1.ControlCommand_SignatureInstallBatch:
		return "signature_install_batch"
	case *v1alpha1.ControlCommand_SetFormatVersion:
		return "set_format_version"
	default:
		return "unknown"
	}
}

func errResult(st v1alpha1.CommandStatus, msg string) *v1alpha1.ControlCommandResult {
	return &v1alpha1.ControlCommandResult{Status: st, ErrorMessage: msg}
}

func (sm *StateMachine) applyCommandLocked(
	op protocol.Op,
	tsNano uint64,
	cmd *v1alpha1.ControlCommand,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	switch body := cmd.Body.(type) {
	case *v1alpha1.ControlCommand_CreateMesh:
		return sm.applyCreateMeshLocked(op, tsNano, cmd.MeshId, body.CreateMesh)
	case *v1alpha1.ControlCommand_UpdateTrustBundle:
		return sm.applyUpdateTrustBundleLocked(op, tsNano, cmd.MeshId, body.UpdateTrustBundle)
	case *v1alpha1.ControlCommand_EnrollNode:
		return sm.applyEnrollNodeLocked(op, tsNano, cmd.MeshId, body.EnrollNode)
	case *v1alpha1.ControlCommand_ApproveNode:
		return sm.applyApproveNodeLocked(op, cmd.MeshId, body.ApproveNode)
	case *v1alpha1.ControlCommand_UpdateEndpoints:
		return sm.applyUpdateEndpointsLocked(op, tsNano, cmd.MeshId, body.UpdateEndpoints)
	case *v1alpha1.ControlCommand_UpdateRoutes:
		return sm.applyUpdateRoutesLocked(op, cmd.MeshId, body.UpdateRoutes)
	case *v1alpha1.ControlCommand_UpdatePolicy:
		return sm.applyUpdatePolicyLocked(op, tsNano, cmd.MeshId, body.UpdatePolicy)
	case *v1alpha1.ControlCommand_RevokeNode:
		return sm.applyRevokeNodeLocked(op, tsNano, cmd.MeshId, body.RevokeNode)
	default:
		return sm.applyAuxiliaryCommandLocked(op, tsNano, cmd)
	}
}

func (sm *StateMachine) applyAuxiliaryCommandLocked(
	op protocol.Op,
	tsNano uint64,
	cmd *v1alpha1.ControlCommand,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	switch body := cmd.Body.(type) {
	case *v1alpha1.ControlCommand_CreatePreAuthKey:
		return sm.applyCreatePreAuthKeyLocked(op, tsNano, cmd.MeshId, body.CreatePreAuthKey)
	case *v1alpha1.ControlCommand_UpsertUser:
		return sm.applyUpsertUserLocked(op, cmd.MeshId, body.UpsertUser)
	case *v1alpha1.ControlCommand_RenewLease:
		return sm.applyRenewLeaseLocked(op, tsNano, cmd.MeshId, body.RenewLease)
	case *v1alpha1.ControlCommand_CertSpecCommit:
		return sm.applyCertSpecCommitLocked(op, tsNano, cmd.MeshId, body.CertSpecCommit)
	case *v1alpha1.ControlCommand_EpochOpen:
		return sm.applyEpochOpenLocked(op, tsNano, cmd.MeshId, body.EpochOpen)
	case *v1alpha1.ControlCommand_SignatureInstallBatch:
		return sm.applySignatureInstallBatchLocked(op, tsNano, cmd.MeshId, body.SignatureInstallBatch)
	case *v1alpha1.ControlCommand_SetFormatVersion:
		return sm.applySetFormatVersionLocked(op, body.SetFormatVersion)
	default:
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "unknown command body"), 0, nil, nil
	}
}
