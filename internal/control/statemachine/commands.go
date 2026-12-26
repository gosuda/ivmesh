package statemachine

import (
	"bytes"
	"encoding/binary"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/audit"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

func (sm *StateMachine) commitBatchLocked(input replication.CommitInput, reply []byte) (int, error) {
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(input.Body); err != nil {
		return 0, replication.ErrStateMachine
	}

	// Optional atomic mode stages on a CoW snapshot and rolls back on any sub-command failure.
	var backupShards *CowBTree[ShardKey, *shard]
	var backupDeleted map[ShardKey]protocol.Op
	var backupFormat uint32
	var backupNextSlot uint32
	if batch.Atomic {
		// Bump currentFreezeEpoch so mutableShardLocked shallow-clones any shard
		// touched during the atomic batch instead of mutating backupShards in place.
		sm.currentFreezeEpoch++
		backupShards = sm.shards.Clone()
		backupDeleted = make(map[ShardKey]protocol.Op, len(sm.deletedShards))
		for k, v := range sm.deletedShards {
			backupDeleted[k] = v
		}
		backupFormat = sm.formatVersion
		backupNextSlot = sm.nextMeshSlot
	}

	// Opportunistic bounded TTL eviction inside OpControlBatch as well as OperationPulse.
	sm.runEvictionsLocked(input.Op, input.Timestamp, MaxEvictionsPerTick)

	// Capture starting MeshRevision per mesh AFTER evictions so MeshRevision
	// increments exactly once per mutating batch per mesh (gap-free MeshDelta chain).
	startRevs := make(map[uint32]uint64, len(sm.meshes))
	for slot := range sm.meshes {
		if m := sm.getMeshMetaLocked(slot); m != nil {
			startRevs[slot] = m.MeshRevision
		}
	}

	results := make([]*v1alpha1.ControlCommandResult, len(batch.Commands))
	dirtyBuckets := make(map[uint32]map[ShardKey]*BucketSnapshot)
	deletedBuckets := make(map[uint32][]ShardKey)
	meshEvents := make(map[uint32][]DeltaEvent)
	touchedBuckets := make(map[ShardKey]struct{})
	meshMutated := make(map[uint32]bool)
	var batchFailed bool

	for idx, cmd := range batch.Commands {
		if cmd == nil {
			results[idx] = &v1alpha1.ControlCommandResult{
				Status:       v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT,
				ErrorMessage: "nil command",
			}
			batchFailed = true
			continue
		}

		// Idempotency check for non-naturally-idempotent commands.
		if isIdempotentTracked(cmd) && len(cmd.ClientRequestId) == 16 && cmd.MeshId != "" {
			if slot, ok := sm.meshIDToSlot[cmd.MeshId]; ok {
				if cached, hit := sm.lookupIdempotencyLocked(slot, cmd.ClientRequestId, int64(input.Timestamp)); hit {
					var res v1alpha1.ControlCommandResult
					if err := res.UnmarshalVT(cached); err == nil {
						results[idx] = &res
						continue
					}
				}
			}
		}

		res, slot, events, touched := sm.applyCommandLocked(input.Op, input.Timestamp, cmd)
		results[idx] = res
		if res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK && res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_DUPLICATE_IGNORED {
			batchFailed = true
		} else {
			if slot != 0 {
				meshMutated[slot] = true
				meshEvents[slot] = append(meshEvents[slot], events...)
			}
			for _, tk := range touched {
				touchedBuckets[tk] = struct{}{}
			}
			// Record idempotency cache on success.
			if isIdempotentTracked(cmd) && len(cmd.ClientRequestId) == 16 && slot != 0 {
				if raw, err := res.MarshalVT(); err == nil {
					sm.storeIdempotencyLocked(slot, input.Op, cmd.ClientRequestId, int64(input.Timestamp)+IdempotencyTTLNs, raw)
				}
			}
			// Emit non-blocking audit event.
			sm.auditSink.EnqueueEvent(audit.Event{
				GroupID:       sm.groupID,
				VsrOp:         uint64(input.Op),
				SubCmdIndex:   uint32(idx),
				EventSeq:      0,
				TimestampNano: input.Timestamp,
				MeshID:        cmd.MeshId,
				Action:        commandActionName(cmd),
			})
		}
	}

	if batch.Atomic && batchFailed {
		// Roll back authoritative CoW state completely.
		sm.shards = backupShards
		sm.deletedShards = backupDeleted
		sm.formatVersion = backupFormat
		sm.nextMeshSlot = backupNextSlot
		sm.rebuildSecondaryIndexesLocked()
	} else {
		// Proactive splits (up to 2 per Commit) on touched buckets exceeding 75% HardSplitBytes.
		sm.runProactiveSplitsLocked(input.Op, touchedBuckets)

		// Publish one MeshReadSnapshot + one gap-free MeshDelta per mutated mesh.
		slots := make([]uint32, 0, len(meshMutated))
		for s := range meshMutated {
			slots = append(slots, s)
		}
		sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
		for _, slot := range slots {
			// Skip no-op commands (for example duplicate quorum votes) that did
			// not advance MeshRevision or emit events so MeshDeltas stay strictly
			// monotonic and gap-free.
			mMeta := sm.getMeshMetaLocked(slot)
			if mMeta == nil {
				continue
			}
			prevRev, existed := startRevs[slot]
			if existed && mMeta.MeshRevision == prevRev && len(meshEvents[slot]) == 0 {
				continue
			}
			mMeta = sm.mutableMeshMetaLocked(slot, input.Op)
			if existed {
				mMeta.MeshRevision = prevRev + 1
			} else if mMeta.MeshRevision != 1 {
				mMeta.MeshRevision = 1
			}
			sm.publishMeshUpdateLocked(slot, uint64(input.Op), meshEvents[slot], dirtyBuckets[slot], deletedBuckets[slot])
		}
	}

	out := &v1alpha1.ControlCommandBatchReply{
		ClusterOp: uint64(input.Op),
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
		return sm.applyUpdateTrustBundleLocked(op, cmd.MeshId, body.UpdateTrustBundle)
	case *v1alpha1.ControlCommand_EnrollNode:
		return sm.applyEnrollNodeLocked(op, tsNano, cmd.MeshId, body.EnrollNode)
	case *v1alpha1.ControlCommand_ApproveNode:
		return sm.applyApproveNodeLocked(op, cmd.MeshId, body.ApproveNode)
	case *v1alpha1.ControlCommand_UpdateEndpoints:
		return sm.applyUpdateEndpointsLocked(op, cmd.MeshId, body.UpdateEndpoints)
	case *v1alpha1.ControlCommand_UpdateRoutes:
		return sm.applyUpdateRoutesLocked(op, cmd.MeshId, body.UpdateRoutes)
	case *v1alpha1.ControlCommand_UpdatePolicy:
		return sm.applyUpdatePolicyLocked(op, cmd.MeshId, body.UpdatePolicy)
	case *v1alpha1.ControlCommand_RevokeNode:
		return sm.applyRevokeNodeLocked(op, tsNano, cmd.MeshId, body.RevokeNode)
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

// --- Shard access helpers ---

func (sm *StateMachine) mutableShardLocked(key ShardKey, op protocol.Op, initPayload func() *v1alpha1.ShardPayload) *shard {
	existing, ok := sm.shards.Get(key)
	if !ok {
		p := initPayload()
		s := &shard{
			key:         key,
			domain:      key.Domain(),
			modifiedOp:  op,
			frozenEpoch: sm.currentFreezeEpoch,
			payload:     p,
			records:     buildRecordsTree(key.Domain(), p),
		}
		sm.shards.Set(key, s)
		delete(sm.deletedShards, key)
		return s
	}
	if existing.frozenEpoch < sm.currentFreezeEpoch {
		c := existing.cloneForWrite(sm.currentFreezeEpoch, op)
		sm.shards.Set(key, c)
		return c
	}
	existing.modifiedOp = op
	existing.cachedBytes = nil
	return existing
}

func (sm *StateMachine) deleteShardLocked(key ShardKey, op protocol.Op) {
	if _, ok := sm.shards.Delete(key); ok {
		sm.deletedShards[key] = op
	}
}

func (sm *StateMachine) getClusterMetaLocked() *v1alpha1.ClusterMetaShard {
	key := MakeShardKey(DomainClusterMeta, 0, 0)
	s, ok := sm.shards.Get(key)
	if !ok {
		return nil
	}
	return s.payload.GetClusterMeta()
}

func (sm *StateMachine) getMeshMetaLocked(slot uint32) *v1alpha1.MeshMetaAndPolicyShard {
	key := MakeShardKey(DomainMeshMetaAndPolicy, slot, 0)
	s, ok := sm.shards.Get(key)
	if !ok {
		return nil
	}
	return s.payload.GetMeshMetaAndPolicy()
}

func (sm *StateMachine) mutableMeshMetaLocked(slot uint32, op protocol.Op) *v1alpha1.MeshMetaAndPolicyShard {
	key := MakeShardKey(DomainMeshMetaAndPolicy, slot, 0)
	s := sm.mutableShardLocked(key, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{
			Payload: &v1alpha1.ShardPayload_MeshMetaAndPolicy{
				MeshMetaAndPolicy: &v1alpha1.MeshMetaAndPolicyShard{MeshSlot: slot},
			},
		}
	})
	return s.payload.GetMeshMetaAndPolicy()
}

func (sm *StateMachine) ensureMeshRuntimeLocked(slot uint32, meshID string) *meshRuntime {
	rt, ok := sm.meshes[slot]
	if ok {
		return rt
	}
	rt = &meshRuntime{
		meshSlot: slot,
		meshID:   meshID,
		dirs: map[Domain]*ExtendibleDir{
			DomainNodes:                 NewExtendibleDir(),
			DomainCRLs:                  NewExtendibleDir(),
			DomainUsersGroupsAndPreAuth: NewExtendibleDir(),
			DomainIdempotencyIndex:      NewExtendibleDir(),
		},
		usedIPv4: make(map[string]string),
		usedIPv6: make(map[string]string),
		delta:    NewDeltaChain(),
	}
	rt.snap.Store(&MeshReadSnapshot{
		MeshID:     meshID,
		MeshSlot:   slot,
		Buckets:    make(map[ShardKey]*BucketSnapshot),
		DeltaChain: rt.delta,
	})
	sm.meshes[slot] = rt
	sm.meshIDToSlot[meshID] = slot
	return rt
}

func (sm *StateMachine) syncDomainTableLocked(meta *v1alpha1.MeshMetaAndPolicyShard, dom Domain, dir *ExtendibleDir) {
	depths := dir.SortedDepths()
	dt := &v1alpha1.DomainBucketTable{
		Domain:   uint32(dom),
		MaxDepth: uint32(dir.MaxDepth()),
		Buckets:  make([]*v1alpha1.BucketDepthEntry, len(depths)),
	}
	for i, d := range depths {
		dt.Buckets[i] = &v1alpha1.BucketDepthEntry{
			Bucket: uint32(d.Bucket),
			Depth:  uint32(d.Depth),
		}
	}
	for i, existing := range meta.BucketTables {
		if Domain(existing.Domain) == dom {
			meta.BucketTables[i] = dt
			return
		}
	}
	meta.BucketTables = append(meta.BucketTables, dt)
	sort.Slice(meta.BucketTables, func(i, j int) bool {
		return meta.BucketTables[i].Domain < meta.BucketTables[j].Domain
	})
}

func (sm *StateMachine) bumpMeshRevisionLocked(slot uint32, op protocol.Op) uint64 {
	m := sm.mutableMeshMetaLocked(slot, op)
	m.MeshRevision++
	return m.MeshRevision
}

// --- Command implementations ---

func (sm *StateMachine) applyCreateMeshLocked(
	op protocol.Op,
	_ uint64,
	meshID string,
	cmd *v1alpha1.CreateMeshCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	if meshID == "" || cmd == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "mesh_id and payload required"), 0, nil, nil
	}
	if _, exists := sm.meshIDToSlot[meshID]; exists {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS, "mesh already exists"), 0, nil, nil
	}
	if sm.nextMeshSlot > MaxMeshSlot {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_SHARD_LIMIT_REACHED, "mesh slot space exhausted"), 0, nil, nil
	}
	// Check CheckpointMax headroom for Domain 0 (if new) + Domain 1 + Domain 2 bucket 0.
	need := 2
	if _, ok := sm.shards.Get(MakeShardKey(DomainClusterMeta, 0, 0)); !ok {
		need++
	}
	if uint32(sm.shards.Len()+need) > sm.capacities.CheckpointMax {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_SHARD_LIMIT_REACHED, "checkpoint max exceeded"), 0, nil, nil
	}

	slot := sm.nextMeshSlot
	sm.nextMeshSlot++

	// Update Domain 0 ClusterMeta.
	cmKey := MakeShardKey(DomainClusterMeta, 0, 0)
	cmShard := sm.mutableShardLocked(cmKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{
			Payload: &v1alpha1.ShardPayload_ClusterMeta{
				ClusterMeta: &v1alpha1.ClusterMetaShard{
					FormatVersion: sm.formatVersion,
					NextMeshSlot:  sm.nextMeshSlot,
				},
			},
		}
	})
	cm := cmShard.payload.GetClusterMeta()
	cm.FormatVersion = sm.formatVersion
	cm.NextMeshSlot = sm.nextMeshSlot
	cm.Meshes = append(cm.Meshes, &v1alpha1.MeshDirectoryEntry{MeshId: meshID, MeshSlot: slot})
	sort.Slice(cm.Meshes, func(i, j int) bool { return cm.Meshes[i].MeshId < cm.Meshes[j].MeshId })

	rt := sm.ensureMeshRuntimeLocked(slot, meshID)

	// Initialize Domain 1 MeshMetaAndPolicy.
	meta := sm.mutableMeshMetaLocked(slot, op)
	meta.MeshId = meshID
	meta.MeshSlot = slot
	meta.Profile = cmd.Profile.CloneVT()
	meta.TrustBundle = cmd.TrustBundle.CloneVT()
	meta.MeshRevision = 1
	meta.NextIpv4Cursor = 2 // .0 network, .1 MagicDNS service IP
	meta.NextIpv6HostOffset = 2
	meta.NextCertSerial = 1

	if cmd.InitialPolicy != nil {
		stripped := stripPolicy(cmd.InitialPolicy)
		bodyBytes, _ := (&v1alpha1.PolicyEpochBody{
			MeshId:       meshID,
			PolicyEpoch:  1,
			MeshRevision: 1,
			Policy:       stripped,
		}).MarshalVT()
		meta.CurrentPolicyEpoch = 1
		meta.SealedPolicy = &v1alpha1.SignedPolicyEpoch{BodyBytes: bodyBytes}
	}
	sm.syncDomainTableLocked(meta, DomainNodes, rt.dirs[DomainNodes])

	// Allocate Domain 2 bucket 0.
	nKey := MakeShardKey(DomainNodes, slot, 0)
	sm.mutableShardLocked(nKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})

	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: meta.MeshRevision,
	}, slot, []DeltaEvent{{Kind: DeltaMeshUpdated, BucketShardKey: MakeShardKey(DomainMeshMetaAndPolicy, slot, 0)}}, []ShardKey{nKey}
}

func (sm *StateMachine) applyUpdateTrustBundleLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.UpdateTrustBundleCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || cmd.TrustBundle == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "missing trust bundle"), 0, nil, nil
	}
	meta := sm.mutableMeshMetaLocked(slot, op)
	meta.TrustBundle = cmd.TrustBundle.CloneVT()
	meta.MeshRevision++
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: meta.MeshRevision,
	}, slot, []DeltaEvent{{Kind: DeltaMeshUpdated}}, nil
}

func (sm *StateMachine) applyEnrollNodeLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.EnrollNodeCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "valid 16-byte node_id required"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	meta := sm.getMeshMetaLocked(slot)

	// Inline Pre-Auth key validation and expiry check.
	tags := canonicalizeStrings(cmd.RequestedTags)
	ephemeral := cmd.Ephemeral
	if len(cmd.PreAuthKeyHash) > 0 {
		pak, pakKey, found := sm.findPreAuthKeyLocked(slot, cmd.PreAuthKeyHash)
		if !found {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "unknown pre-auth key"), 0, nil, nil
		}
		if pak.ExpiresAtNano > 0 && uint64(pak.ExpiresAtNano) <= tsNano {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "pre-auth key expired"), 0, nil, nil
		}
		if !pak.Reusable && pak.Used {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "pre-auth key already used"), 0, nil, nil
		}
		if len(pak.Tags) > 0 {
			tags = canonicalizeStrings(append(tags, pak.Tags...))
		}
		ephemeral = ephemeral || pak.Ephemeral
		if !pak.Reusable {
			pak.Used = true
			sm.upsertPreAuthKeyLocked(slot, op, pak)
			_ = pakKey
		}
	}

	// Check if node already exists.
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	if existing := sm.findNodeInShardLocked(shardKey, cmd.NodeId); existing != nil && !existing.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS, "node already enrolled"), 0, nil, nil
	}

	// Deterministic IPAM allocation.
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	var assignedV4, assignedV6 string
	if v4Prefix, hasV4 := parseMeshIPv4Prefix(mMeta.Profile); hasV4 {
		found := false
		for tries := uint32(0); tries < 65536; tries++ {
			addr, ok := ipv4At(v4Prefix, mMeta.NextIpv4Cursor)
			if !ok {
				break
			}
			mMeta.NextIpv4Cursor++
			s := addr.String()
			if _, used := rt.usedIPv4[s]; !used {
				assignedV4 = s
				rt.usedIPv4[s] = idKey(cmd.NodeId)
				found = true
				break
			}
		}
		if !found {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_IPAM_EXHAUSTED, "IPv4 space exhausted"), 0, nil, nil
		}
	}
	if v6Prefix, hasV6 := parseMeshIPv6Prefix(mMeta.Profile, mMeta.TrustBundle, meshID); hasV6 {
		for tries := 0; tries < 65536; tries++ {
			addr, ok := ipv6At(v6Prefix, mMeta.NextIpv6HostOffset)
			if !ok {
				break
			}
			mMeta.NextIpv6HostOffset++
			s := addr.String()
			if _, used := rt.usedIPv6[s]; !used {
				assignedV6 = s
				rt.usedIPv6[s] = idKey(cmd.NodeId)
				break
			}
		}
	}

	ttlSec := cmd.LeaseTtlSeconds
	if ttlSec <= 0 {
		ttlSec = DefaultLeaseTTLSeconds
	}
	expiresAt := int64(tsNano) + ttlSec*1e9
	serial := mMeta.NextCertSerial
	mMeta.NextCertSerial++
	mMeta.MeshRevision++
	_ = meta

	approved := !cmd.RequireManualApproval
	node := &v1alpha1.NodeRecord{
		NodeId:               bytes.Clone(cmd.NodeId),
		Hostname:             cmd.Hostname,
		UserId:               cmd.UserId,
		IdentitySignSuiteId:  cmd.IdentitySignSuiteId,
		IdentityPubKey:       bytes.Clone(cmd.IdentityPubKey),
		IvnpDestHash:         bytes.Clone(cmd.IvnpDestHash),
		MeshIpv4:             assignedV4,
		MeshIpv6:             assignedV6,
		Tags:                 tags,
		Endpoints:            cmd.InitialEndpoints.CloneVT(),
		Approved:             approved,
		Ephemeral:            ephemeral,
		Revoked:              false,
		CreatedAtNano:        int64(tsNano),
		ExpiresAtNano:        expiresAt,
		LastModifiedRevision: mMeta.MeshRevision,
	}

	// HardSplitBytes admission guard + loop split.
	targetKey, status := sm.insertNodeWithSplitLocked(slot, op, node)
	if status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		if assignedV4 != "" {
			delete(rt.usedIPv4, assignedV4)
		}
		if assignedV6 != "" {
			delete(rt.usedIPv6, assignedV6)
		}
		return errResult(status, "bucket split limit reached"), 0, nil, nil
	}

	sm.expiries.pushItem(expiryItem{
		expiresAtNano: expiresAt,
		meshSlot:      slot,
		kind:          expiryNode,
		key:           idKey(node.NodeId),
	})

	var events []DeltaEvent
	if approved {
		events = append(events, DeltaEvent{
			Kind:           DeltaNodeAdded,
			EntityID:       bytes.Clone(node.NodeId),
			BucketShardKey: targetKey,
		})
	}
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          mMeta.MeshRevision,
		NodeId:                bytes.Clone(node.NodeId),
		AssignedIpv4:          assignedV4,
		AssignedIpv6:          assignedV6,
		AssignedSerialOrEpoch: serial,
	}, slot, events, []ShardKey{targetKey}
}

func (sm *StateMachine) applyApproveNodeLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.ApproveNodeCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid node_id"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	node := sm.findNodeInShardLocked(shardKey, cmd.NodeId)
	if node == nil || node.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}
	rev := sm.bumpMeshRevisionLocked(slot, op)
	s := sm.mutableShardLocked(shardKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	nb := s.payload.GetNodesBucket()
	for _, n := range nb.Nodes {
		if bytes.Equal(n.NodeId, cmd.NodeId) {
			n.Approved = true
			if len(cmd.ApprovedTags) > 0 {
				n.Tags = canonicalizeStrings(cmd.ApprovedTags)
			}
			if len(cmd.ApprovedRoutes) > 0 {
				n.ApprovedRoutes = canonicalizeRoutes(cmd.ApprovedRoutes)
			}
			n.LastModifiedRevision = rev
			break
		}
	}
	s.records = buildRecordsTree(DomainNodes, s.payload)
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, []DeltaEvent{{Kind: DeltaNodeAdded, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey}}, []ShardKey{shardKey}
}

func (sm *StateMachine) applyUpdateEndpointsLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.UpdateEndpointsCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 || cmd.Endpoints == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid endpoints update"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	if node := sm.findNodeInShardLocked(shardKey, cmd.NodeId); node == nil || node.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}
	rev := sm.bumpMeshRevisionLocked(slot, op)
	s := sm.mutableShardLocked(shardKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, cmd.NodeId) {
			n.Endpoints = cmd.Endpoints.CloneVT()
			n.LastModifiedRevision = rev
			break
		}
	}
	s.records = buildRecordsTree(DomainNodes, s.payload)
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, []DeltaEvent{{Kind: DeltaEndpointsUpdated, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey}}, []ShardKey{shardKey}
}

func (sm *StateMachine) applyUpdateRoutesLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.UpdateRoutesCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid routes update"), 0, nil, nil
	}
	meta := sm.getMeshMetaLocked(slot)
	if cmd.ExpectedMeshRevision != 0 && meta.MeshRevision != cmd.ExpectedMeshRevision {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_CONFLICT, "mesh revision mismatch"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	if node := sm.findNodeInShardLocked(shardKey, cmd.NodeId); node == nil || node.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}
	rev := sm.bumpMeshRevisionLocked(slot, op)
	s := sm.mutableShardLocked(shardKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, cmd.NodeId) {
			n.ApprovedRoutes = canonicalizeRoutes(cmd.ApprovedRoutes)
			n.LastModifiedRevision = rev
			break
		}
	}
	s.records = buildRecordsTree(DomainNodes, s.payload)
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, []DeltaEvent{{Kind: DeltaNodeUpdated, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey}}, []ShardKey{shardKey}
}

func (sm *StateMachine) applyUpdatePolicyLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.UpdatePolicyCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || cmd.Policy == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "missing policy"), 0, nil, nil
	}
	meta := sm.getMeshMetaLocked(slot)
	if cmd.ExpectedMeshRevision != 0 && meta.MeshRevision != cmd.ExpectedMeshRevision {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_CONFLICT, "mesh revision mismatch"), 0, nil, nil
	}
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.MeshRevision++
	mMeta.CurrentPolicyEpoch++
	stripped := stripPolicy(cmd.Policy)
	bodyBytes, _ := (&v1alpha1.PolicyEpochBody{
		MeshId:       meshID,
		PolicyEpoch:  mMeta.CurrentPolicyEpoch,
		MeshRevision: mMeta.MeshRevision,
		Policy:       stripped,
	}).MarshalVT()
	mMeta.SealedPolicy = &v1alpha1.SignedPolicyEpoch{BodyBytes: bodyBytes}
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          mMeta.MeshRevision,
		AssignedSerialOrEpoch: mMeta.CurrentPolicyEpoch,
	}, slot, []DeltaEvent{{Kind: DeltaPolicyUpdated}}, nil
}

// applyRevokeNodeLocked removes the node from active visibility immediately in Phase 1
// (emitting NodeRemoved without waiting for CRL sealing) and records the revoked serial in Domain 3.
func (sm *StateMachine) applyRevokeNodeLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.RevokeNodeCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid node_id"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	node := sm.findNodeInShardLocked(shardKey, cmd.NodeId)
	if node == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}
	rev := sm.bumpMeshRevisionLocked(slot, op)

	var certSerial uint64
	var notAfterUnix int64
	s := sm.mutableShardLocked(shardKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, cmd.NodeId) {
			n.Revoked = true
			n.Approved = false
			n.LastModifiedRevision = rev
			if n.MeshIpv4 != "" {
				delete(rt.usedIPv4, n.MeshIpv4)
			}
			if n.MeshIpv6 != "" {
				delete(rt.usedIPv6, n.MeshIpv6)
			}
			if n.Cert != nil && len(n.Cert.BodyBytes) > 0 {
				var cb v1alpha1.NodeCertBody
				if err := cb.UnmarshalVT(n.Cert.BodyBytes); err == nil {
					certSerial = cb.Serial
					notAfterUnix = cb.NotAfterUnix
				}
			}
			if notAfterUnix == 0 {
				notAfterUnix = int64(tsNano/1e9) + DefaultLeaseTTLSeconds
			}
			break
		}
	}
	s.records = buildRecordsTree(DomainNodes, s.payload)

	// Lazily allocate Domain 3 CRL bucket and record revoked serial.
	var serialBytes [8]byte
	binary.BigEndian.PutUint64(serialBytes[:], certSerial)
	crlBucket, _ := rt.dirs[DomainCRLs].LookupKey(serialBytes[:])
	crlKey := MakeShardKey(DomainCRLs, slot, crlBucket)
	crlShard := sm.mutableShardLocked(crlKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_CrlBucket{CrlBucket: &v1alpha1.CRLBucketShard{}}}
	})
	entry := &v1alpha1.RevokedCertEntry{
		CertSerial:       certSerial,
		NodeId:           bytes.Clone(cmd.NodeId),
		RevokedAtUnix:    int64(tsNano / 1e9),
		CertNotAfterUnix: notAfterUnix,
		Reason:           cmd.Reason,
	}
	cb := crlShard.payload.GetCrlBucket()
	cb.Entries = append(cb.Entries, entry)
	sort.Slice(cb.Entries, func(i, j int) bool {
		if cb.Entries[i].CertSerial != cb.Entries[j].CertSerial {
			return cb.Entries[i].CertSerial < cb.Entries[j].CertSerial
		}
		return bytes.Compare(cb.Entries[i].NodeId, cb.Entries[j].NodeId) < 0
	})
	crlShard.records = buildRecordsTree(DomainCRLs, crlShard.payload)

	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.CurrentCrlEpoch++
	sm.syncDomainTableLocked(mMeta, DomainCRLs, rt.dirs[DomainCRLs])

	sm.expiries.pushItem(expiryItem{
		expiresAtNano: notAfterUnix * 1e9,
		meshSlot:      slot,
		kind:          expiryCRL,
		key:           idKey(serialBytes[:]) + idKey(cmd.NodeId),
	})

	events := []DeltaEvent{
		{Kind: DeltaNodeRemoved, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey},
		{Kind: DeltaCRLUpdated, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: crlKey},
	}
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		NodeId:                bytes.Clone(cmd.NodeId),
		AssignedSerialOrEpoch: mMeta.CurrentCrlEpoch,
	}, slot, events, []ShardKey{shardKey, crlKey}
}

func (sm *StateMachine) applyCreatePreAuthKeyLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.CreatePreAuthKeyCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.KeyHash) == 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "key_hash required"), 0, nil, nil
	}
	if cmd.ExpiresAtNano > 0 && uint64(cmd.ExpiresAtNano) <= tsNano {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "pre-auth key already expired"), 0, nil, nil
	}
	rec := &v1alpha1.PreAuthKeyRecord{
		KeyHash:       bytes.Clone(cmd.KeyHash),
		CreatedBy:     cmd.CreatedBy,
		Tags:          canonicalizeStrings(cmd.Tags),
		Reusable:      cmd.Reusable,
		Ephemeral:     cmd.Ephemeral,
		Used:          false,
		ExpiresAtNano: cmd.ExpiresAtNano,
	}
	uKey := sm.upsertPreAuthKeyLocked(slot, op, rec)
	rev := sm.bumpMeshRevisionLocked(slot, op)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: cmd.ExpiresAtNano,
		meshSlot:      slot,
		kind:          expiryPreAuth,
		key:           idKey(cmd.KeyHash),
	})
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
	}, slot, nil, []ShardKey{uKey}
}

func (sm *StateMachine) applyUpsertUserLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.UpsertUserCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || cmd.UserId == "" {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "user_id required"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainUsersGroupsAndPreAuth].LookupKey([]byte("user:" + cmd.UserId))
	uKey := MakeShardKey(DomainUsersGroupsAndPreAuth, slot, bucket)
	s := sm.mutableShardLocked(uKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_UsersPreAuthBucket{UsersPreAuthBucket: &v1alpha1.UsersPreAuthBucketShard{}}}
	})
	ub := s.payload.GetUsersPreAuthBucket()
	rec := &v1alpha1.UserRecord{
		UserId:   cmd.UserId,
		Subject:  cmd.Subject,
		Groups:   canonicalizeStrings(cmd.Groups),
		Disabled: cmd.Disabled,
	}
	replaced := false
	for i, existing := range ub.Users {
		if existing.UserId == cmd.UserId {
			ub.Users[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		ub.Users = append(ub.Users, rec)
		sort.Slice(ub.Users, func(i, j int) bool { return ub.Users[i].UserId < ub.Users[j].UserId })
	}
	s.records = buildRecordsTree(DomainUsersGroupsAndPreAuth, s.payload)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.MeshRevision++
	sm.syncDomainTableLocked(mMeta, DomainUsersGroupsAndPreAuth, rt.dirs[DomainUsersGroupsAndPreAuth])
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: mMeta.MeshRevision,
	}, slot, nil, []ShardKey{uKey}
}

func (sm *StateMachine) applyRenewLeaseLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.RenewLeaseCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid node_id"), 0, nil, nil
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	node := sm.findNodeInShardLocked(shardKey, cmd.NodeId)
	if node == nil || node.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}
	if node.ExpiresAtNano > 0 && uint64(node.ExpiresAtNano) <= tsNano {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "node lease expired"), 0, nil, nil
	}
	rev := sm.bumpMeshRevisionLocked(slot, op)
	s := sm.mutableShardLocked(shardKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, cmd.NodeId) {
			n.ExpiresAtNano = cmd.NewExpiresAtNano
			n.LastModifiedRevision = rev
			break
		}
	}
	s.records = buildRecordsTree(DomainNodes, s.payload)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: cmd.NewExpiresAtNano,
		meshSlot:      slot,
		kind:          expiryNode,
		key:           idKey(cmd.NodeId),
	})
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, nil, []ShardKey{shardKey}
}

// --- 2-phase quorum CA signing ---

func (sm *StateMachine) applyCertSpecCommitLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.CertSpecCommitCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || cmd.CertBody == nil || len(cmd.CertBody.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid cert spec"), 0, nil, nil
	}
	bodyBytes, err := cmd.CertBody.MarshalVT()
	if err != nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "marshal cert body failed"), 0, nil, nil
	}
	digest := sha512Bytes(bodyBytes)
	if len(cmd.DigestSha512) > 0 && !bytes.Equal(cmd.DigestSha512, digest) {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "digest mismatch"), 0, nil, nil
	}
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.MeshRevision++
	serial := cmd.CertBody.Serial
	if serial == 0 {
		serial = mMeta.NextCertSerial
		mMeta.NextCertSerial++
	}
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
		TargetId:      bytes.Clone(cmd.CertBody.NodeId),
		SerialOrEpoch: serial,
		MeshRevision:  mMeta.MeshRevision,
		BodyBytes:     bodyBytes,
		DigestSha512:  digest,
		ExpiresAtNano: exp,
	}
	mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs, spec)
	sortUnsealedSpecs(mMeta.UnsealedSpecs)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: exp,
		meshSlot:      slot,
		kind:          expiryUnsealedSpec,
		key:           unsealedSpecKey(spec.Kind, spec.TargetId, spec.SerialOrEpoch),
	})
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          mMeta.MeshRevision,
		NodeId:                bytes.Clone(cmd.CertBody.NodeId),
		AssignedSerialOrEpoch: serial,
		Sealed:                false,
	}, slot, nil, nil
}

func (sm *StateMachine) applyEpochOpenLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.EpochOpenCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.BodyBytes) == 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid epoch spec"), 0, nil, nil
	}
	digest := sha512Bytes(cmd.BodyBytes)
	if len(cmd.DigestSha512) > 0 && !bytes.Equal(cmd.DigestSha512, digest) {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "digest mismatch"), 0, nil, nil
	}
	var kind v1alpha1.SignatureTargetKind
	switch cmd.Kind {
	case v1alpha1.EpochKind_EPOCH_KIND_POLICY:
		kind = v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_POLICY_EPOCH
	case v1alpha1.EpochKind_EPOCH_KIND_CRL:
		kind = v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_CRL
	default:
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "unknown epoch kind"), 0, nil, nil
	}
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.MeshRevision++
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          kind,
		SerialOrEpoch: cmd.Epoch,
		MeshRevision:  mMeta.MeshRevision,
		BodyBytes:     bytes.Clone(cmd.BodyBytes),
		DigestSha512:  digest,
		ExpiresAtNano: exp,
	}
	mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs, spec)
	sortUnsealedSpecs(mMeta.UnsealedSpecs)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: exp,
		meshSlot:      slot,
		kind:          expiryUnsealedSpec,
		key:           unsealedSpecKey(spec.Kind, spec.TargetId, spec.SerialOrEpoch),
	})
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          mMeta.MeshRevision,
		AssignedSerialOrEpoch: cmd.Epoch,
		Sealed:                false,
	}, slot, nil, nil
}

func (sm *StateMachine) applySignatureInstallBatchLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.SignatureInstallBatchCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.Items) == 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "empty signature batch"), 0, nil, nil
	}
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	nowUnix := int64(tsNano / 1e9)
	var events []DeltaEvent
	var touched []ShardKey
	anySealed := false

	for _, item := range cmd.Items {
		if item == nil || item.Signature == nil {
			continue
		}
		idx := -1
		for i, sp := range mMeta.UnsealedSpecs {
			if sp.Kind == item.Kind && sp.SerialOrEpoch == item.TargetEpochOrSerial && bytes.Equal(sp.TargetId, item.TargetId) {
				idx = i
				break
			}
		}
		if idx < 0 {
			// Already sealed or expired: late vote treated as no-op.
			continue
		}
		spec := mMeta.UnsealedSpecs[idx]
		if len(item.DigestSha512) > 0 && !bytes.Equal(spec.DigestSha512, item.DigestSha512) {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "signature digest mismatch"), 0, nil, nil
		}
		qr, err := verifyReplicaSignature(mMeta.TrustBundle, spec.DigestSha512, item.Signature, nowUnix)
		if err != nil {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, err.Error()), 0, nil, nil
		}
		// Deduplicate by SignerReplicaId.
		dup := false
		for _, existing := range spec.Signatures {
			if bytes.Equal(existing.SignerReplicaId, item.Signature.SignerReplicaId) {
				dup = true
				break
			}
		}
		if dup || uint32(len(spec.Signatures)) >= qr {
			continue
		}
		spec.Signatures = append(spec.Signatures, item.Signature.CloneVT())
		sort.Slice(spec.Signatures, func(i, j int) bool {
			return bytes.Compare(spec.Signatures[i].SignerReplicaId, spec.Signatures[j].SignerReplicaId) < 0
		})
		if uint32(len(spec.Signatures)) >= qr {
			// Seal the object and remove from UnsealedSpecs.
			mMeta.MeshRevision++
			anySealed = true
			switch spec.Kind {
			case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT:
				rt := sm.ensureMeshRuntimeLocked(slot, meshID)
				bucket, _ := rt.dirs[DomainNodes].LookupKey(spec.TargetId)
				sk := MakeShardKey(DomainNodes, slot, bucket)
				if node := sm.findNodeInShardLocked(sk, spec.TargetId); node != nil {
					ns := sm.mutableShardLocked(sk, op, func() *v1alpha1.ShardPayload {
						return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
					})
					for _, n := range ns.payload.GetNodesBucket().Nodes {
						if bytes.Equal(n.NodeId, spec.TargetId) {
							n.Cert = &v1alpha1.SignedNodeCert{
								BodyBytes:        bytes.Clone(spec.BodyBytes),
								QuorumSignatures: spec.Signatures,
							}
							n.LastModifiedRevision = mMeta.MeshRevision
							break
						}
					}
					ns.records = buildRecordsTree(DomainNodes, ns.payload)
					touched = append(touched, sk)
					events = append(events, DeltaEvent{Kind: DeltaCertSealed, EntityID: bytes.Clone(spec.TargetId), BucketShardKey: sk})
				}
			case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_POLICY_EPOCH:
				mMeta.SealedPolicy = &v1alpha1.SignedPolicyEpoch{
					BodyBytes:        bytes.Clone(spec.BodyBytes),
					QuorumSignatures: spec.Signatures,
				}
				mMeta.CurrentPolicyEpoch = spec.SerialOrEpoch
				events = append(events, DeltaEvent{Kind: DeltaPolicyUpdated})
			case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_CRL:
				mMeta.LatestCrl = &v1alpha1.SignedCRL{
					BodyBytes:        bytes.Clone(spec.BodyBytes),
					QuorumSignatures: spec.Signatures,
				}
				mMeta.CurrentCrlEpoch = spec.SerialOrEpoch
				events = append(events, DeltaEvent{Kind: DeltaCRLUpdated})
			}
			mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs[:idx], mMeta.UnsealedSpecs[idx+1:]...)
		}
	}
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: mMeta.MeshRevision,
		Sealed:       anySealed,
	}, slot, events, touched
}

func (sm *StateMachine) applySetFormatVersionLocked(
	op protocol.Op,
	cmd *v1alpha1.SetFormatVersionCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	if cmd == nil || cmd.FormatVersion < uint32(MinSupportedBlockFormatVersion) || cmd.FormatVersion > uint32(MaxSupportedBlockFormatVersion) {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "unsupported format version"), 0, nil, nil
	}
	sm.formatVersion = cmd.FormatVersion
	cmKey := MakeShardKey(DomainClusterMeta, 0, 0)
	s := sm.mutableShardLocked(cmKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_ClusterMeta{ClusterMeta: &v1alpha1.ClusterMetaShard{}}}
	})
	s.payload.GetClusterMeta().FormatVersion = cmd.FormatVersion
	return &v1alpha1.ControlCommandResult{Status: v1alpha1.CommandStatus_COMMAND_STATUS_OK}, 0, nil, nil
}

// --- Extendible hash splitting & HardSplitBytes guard ---

func (sm *StateMachine) insertNodeWithSplitLocked(slot uint32, op protocol.Op, node *v1alpha1.NodeRecord) (ShardKey, v1alpha1.CommandStatus) {
	rt := sm.meshes[slot]
	dir := rt.dirs[DomainNodes]
	for {
		bucket, _ := dir.LookupKey(node.NodeId)
		key := MakeShardKey(DomainNodes, slot, bucket)
		s := sm.mutableShardLocked(key, op, func() *v1alpha1.ShardPayload {
			return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
		})
		nb := s.payload.GetNodesBucket()
		projected := bucketEncodedSize(s.payload) + node.SizeVT() + 8
		if projected <= HardSplitBytes {
			nb.Nodes = append(nb.Nodes, node)
			sort.Slice(nb.Nodes, func(i, j int) bool { return bytes.Compare(nb.Nodes[i].NodeId, nb.Nodes[j].NodeId) < 0 })
			s.records = buildRecordsTree(DomainNodes, s.payload)
			return key, v1alpha1.CommandStatus_COMMAND_STATUS_OK
		}
		depth, _ := dir.Depth(bucket)
		if depth >= MaxExtendibleDepth {
			return key, v1alpha1.CommandStatus_COMMAND_STATUS_BUCKET_CAPACITY_REACHED
		}
		if uint32(sm.shards.Len()+1) > sm.capacities.CheckpointMax {
			return key, v1alpha1.CommandStatus_COMMAND_STATUS_SHARD_LIMIT_REACHED
		}
		sm.splitNodesBucketLocked(slot, op, bucket)
	}
}

func (sm *StateMachine) splitNodesBucketLocked(slot uint32, op protocol.Op, bucket uint16) bool {
	rt := sm.meshes[slot]
	dir := rt.dirs[DomainNodes]
	oldDepth, ok := dir.Depth(bucket)
	if !ok || oldDepth >= MaxExtendibleDepth {
		return false
	}
	if uint32(sm.shards.Len()+1) > sm.capacities.CheckpointMax {
		return false
	}
	sibling, _, err := dir.Split(bucket)
	if err != nil {
		return false
	}
	bit := uint16(uint32(1) << oldDepth)
	oldKey := MakeShardKey(DomainNodes, slot, bucket)
	sibKey := MakeShardKey(DomainNodes, slot, sibling)

	oldShard := sm.mutableShardLocked(oldKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	var keep, move []*v1alpha1.NodeRecord
	for _, n := range oldShard.payload.GetNodesBucket().Nodes {
		if EntityHash16(n.NodeId)&bit != 0 {
			move = append(move, n)
		} else {
			keep = append(keep, n)
		}
	}
	oldShard.payload.GetNodesBucket().Nodes = keep
	oldShard.records = buildRecordsTree(DomainNodes, oldShard.payload)

	sibShard := sm.mutableShardLocked(sibKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
	sibShard.payload.GetNodesBucket().Nodes = move
	sibShard.records = buildRecordsTree(DomainNodes, sibShard.payload)

	meta := sm.mutableMeshMetaLocked(slot, op)
	sm.syncDomainTableLocked(meta, DomainNodes, dir)
	return true
}

func (sm *StateMachine) runProactiveSplitsLocked(op protocol.Op, touched map[ShardKey]struct{}) {
	if len(touched) == 0 {
		return
	}
	keys := make([]ShardKey, 0, len(touched))
	for k := range touched {
		if k.Domain() == DomainNodes {
			keys = append(keys, k)
		}
	}
	sortShardKeys(keys)
	splits := 0
	threshold := HardSplitBytes * ProactiveSplitPercent / 100
	for _, k := range keys {
		if splits >= MaxProactiveSplitsPerCommit {
			return
		}
		s, ok := sm.shards.Get(k)
		if !ok {
			continue
		}
		if bucketEncodedSize(s.payload) >= threshold {
			if sm.splitNodesBucketLocked(k.MeshSlot(), op, k.Bucket()) {
				splits++
			}
		}
	}
}

// --- Bounded TTL eviction (OperationPulse & OpControlBatch) ---

func (sm *StateMachine) runEvictionsLocked(op protocol.Op, tsNano uint64, capCount int) {
	if tsNano == 0 || capCount <= 0 {
		return
	}
	evicted := 0
	slots := sm.sortedMeshSlotsLocked()
	for _, slot := range slots {
		if evicted >= capCount {
			break
		}
		rt := sm.meshes[slot]
		if rt == nil {
			continue
		}
		var events []DeltaEvent

		// Domain 2: Expired nodes.
		for _, k := range sm.meshDomainKeysLocked(slot, DomainNodes) {
			if evicted >= capCount {
				break
			}
			s, ok := sm.shards.Get(k)
			if !ok {
				continue
			}
			nb := s.payload.GetNodesBucket()
			if nb == nil {
				continue
			}
			var keep []*v1alpha1.NodeRecord
			changed := false
			for _, n := range nb.Nodes {
				if evicted < capCount && !n.Revoked && n.ExpiresAtNano > 0 && uint64(n.ExpiresAtNano) <= tsNano {
					if n.MeshIpv4 != "" {
						delete(rt.usedIPv4, n.MeshIpv4)
					}
					if n.MeshIpv6 != "" {
						delete(rt.usedIPv6, n.MeshIpv6)
					}
					events = append(events, DeltaEvent{Kind: DeltaNodeRemoved, EntityID: bytes.Clone(n.NodeId), BucketShardKey: k})
					evicted++
					changed = true
					continue
				}
				keep = append(keep, n)
			}
			if changed {
				ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
					return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
				})
				ms.payload.GetNodesBucket().Nodes = keep
				ms.records = buildRecordsTree(DomainNodes, ms.payload)
			}
		}

		// Domain 3: Expired CRLs (prune empty shard lazily).
		for _, k := range sm.meshDomainKeysLocked(slot, DomainCRLs) {
			if evicted >= capCount {
				break
			}
			s, ok := sm.shards.Get(k)
			if !ok || s.payload.GetCrlBucket() == nil {
				continue
			}
			var keep []*v1alpha1.RevokedCertEntry
			changed := false
			for _, e := range s.payload.GetCrlBucket().Entries {
				if evicted < capCount && e.CertNotAfterUnix > 0 && uint64(e.CertNotAfterUnix)*1e9 < tsNano {
					evicted++
					changed = true
					continue
				}
				keep = append(keep, e)
			}
			if changed {
				if len(keep) == 0 {
					sm.deleteShardLocked(k, op)
				} else {
					ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
						return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_CrlBucket{CrlBucket: &v1alpha1.CRLBucketShard{}}}
					})
					ms.payload.GetCrlBucket().Entries = keep
					ms.records = buildRecordsTree(DomainCRLs, ms.payload)
				}
			}
		}

		// Domain 4: Expired Pre-Auth keys (prune empty shard lazily).
		for _, k := range sm.meshDomainKeysLocked(slot, DomainUsersGroupsAndPreAuth) {
			if evicted >= capCount {
				break
			}
			s, ok := sm.shards.Get(k)
			if !ok || s.payload.GetUsersPreAuthBucket() == nil {
				continue
			}
			var keepKeys []*v1alpha1.PreAuthKeyRecord
			changed := false
			for _, pk := range s.payload.GetUsersPreAuthBucket().PreAuthKeys {
				if evicted < capCount && pk.ExpiresAtNano > 0 && uint64(pk.ExpiresAtNano) <= tsNano {
					evicted++
					changed = true
					continue
				}
				keepKeys = append(keepKeys, pk)
			}
			if changed {
				users := s.payload.GetUsersPreAuthBucket().Users
				if len(keepKeys) == 0 && len(users) == 0 {
					sm.deleteShardLocked(k, op)
				} else {
					ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
						return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_UsersPreAuthBucket{UsersPreAuthBucket: &v1alpha1.UsersPreAuthBucketShard{}}}
					})
					ms.payload.GetUsersPreAuthBucket().PreAuthKeys = keepKeys
					ms.records = buildRecordsTree(DomainUsersGroupsAndPreAuth, ms.payload)
				}
			}
		}

		// Domain 5: Expired IdempotencyIndex records (prune empty shard lazily).
		for _, k := range sm.meshDomainKeysLocked(slot, DomainIdempotencyIndex) {
			if evicted >= capCount {
				break
			}
			s, ok := sm.shards.Get(k)
			if !ok || s.payload.GetIdempotencyBucket() == nil {
				continue
			}
			var keep []*v1alpha1.IdempotencyRecord
			changed := false
			for _, r := range s.payload.GetIdempotencyBucket().Records {
				if evicted < capCount && r.ExpiresAtNano > 0 && uint64(r.ExpiresAtNano) <= tsNano {
					evicted++
					changed = true
					continue
				}
				keep = append(keep, r)
			}
			if changed {
				if len(keep) == 0 {
					sm.deleteShardLocked(k, op)
				} else {
					ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
						return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_IdempotencyBucket{IdempotencyBucket: &v1alpha1.IdempotencyBucketShard{}}}
					})
					ms.payload.GetIdempotencyBucket().Records = keep
					ms.records = buildRecordsTree(DomainIdempotencyIndex, ms.payload)
				}
			}
		}

		// Domain 1: Expired unsealed specs.
		if meta := sm.getMeshMetaLocked(slot); meta != nil && len(meta.UnsealedSpecs) > 0 && evicted < capCount {
			var keep []*v1alpha1.UnsealedSpec
			changed := false
			for _, sp := range meta.UnsealedSpecs {
				if evicted < capCount && sp.ExpiresAtNano > 0 && uint64(sp.ExpiresAtNano) <= tsNano {
					evicted++
					changed = true
					continue
				}
				keep = append(keep, sp)
			}
			if changed {
				mm := sm.mutableMeshMetaLocked(slot, op)
				mm.UnsealedSpecs = keep
			}
		}

		if len(events) > 0 {
			sm.bumpMeshRevisionLocked(slot, op)
			sm.publishMeshUpdateLocked(slot, uint64(op), events, nil, nil)
		}
	}
}

// --- Lookup & persistence helpers ---

func (sm *StateMachine) lookupIdempotencyLocked(slot uint32, reqID []byte, nowNano int64) ([]byte, bool) {
	rt := sm.meshes[slot]
	if rt == nil {
		return nil, false
	}
	bucket, _ := rt.dirs[DomainIdempotencyIndex].LookupKey(reqID)
	key := MakeShardKey(DomainIdempotencyIndex, slot, bucket)
	s, ok := sm.shards.Get(key)
	if !ok || s.payload.GetIdempotencyBucket() == nil {
		return nil, false
	}
	for _, r := range s.payload.GetIdempotencyBucket().Records {
		if bytes.Equal(r.ClientRequestId, reqID) {
			if r.ExpiresAtNano > 0 && r.ExpiresAtNano <= nowNano {
				return nil, false
			}
			return r.CompactReplyBytes, true
		}
	}
	return nil, false
}

func (sm *StateMachine) storeIdempotencyLocked(slot uint32, op protocol.Op, reqID []byte, expiresAtNano int64, replyBytes []byte) {
	rt := sm.ensureMeshRuntimeLocked(slot, "")
	bucket, _ := rt.dirs[DomainIdempotencyIndex].LookupKey(reqID)
	key := MakeShardKey(DomainIdempotencyIndex, slot, bucket)
	s := sm.mutableShardLocked(key, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_IdempotencyBucket{IdempotencyBucket: &v1alpha1.IdempotencyBucketShard{}}}
	})
	ib := s.payload.GetIdempotencyBucket()
	rec := &v1alpha1.IdempotencyRecord{
		ClientRequestId:   bytes.Clone(reqID),
		ExpiresAtNano:     expiresAtNano,
		CompactReplyBytes: bytes.Clone(replyBytes),
	}
	replaced := false
	for i, existing := range ib.Records {
		if bytes.Equal(existing.ClientRequestId, reqID) {
			ib.Records[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		ib.Records = append(ib.Records, rec)
		sort.Slice(ib.Records, func(i, j int) bool {
			return bytes.Compare(ib.Records[i].ClientRequestId, ib.Records[j].ClientRequestId) < 0
		})
	}
	s.records = buildRecordsTree(DomainIdempotencyIndex, s.payload)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	sm.syncDomainTableLocked(mMeta, DomainIdempotencyIndex, rt.dirs[DomainIdempotencyIndex])
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: expiresAtNano,
		meshSlot:      slot,
		kind:          expiryIdempotency,
		key:           idKey(reqID),
	})
}

func (sm *StateMachine) findPreAuthKeyLocked(slot uint32, keyHash []byte) (*v1alpha1.PreAuthKeyRecord, ShardKey, bool) {
	rt := sm.meshes[slot]
	if rt == nil {
		return nil, ShardKey{}, false
	}
	bucket, _ := rt.dirs[DomainUsersGroupsAndPreAuth].LookupKey(keyHash)
	key := MakeShardKey(DomainUsersGroupsAndPreAuth, slot, bucket)
	s, ok := sm.shards.Get(key)
	if !ok || s.payload.GetUsersPreAuthBucket() == nil {
		return nil, ShardKey{}, false
	}
	for _, pk := range s.payload.GetUsersPreAuthBucket().PreAuthKeys {
		if bytes.Equal(pk.KeyHash, keyHash) {
			return pk.CloneVT(), key, true
		}
	}
	return nil, ShardKey{}, false
}

func (sm *StateMachine) upsertPreAuthKeyLocked(slot uint32, op protocol.Op, rec *v1alpha1.PreAuthKeyRecord) ShardKey {
	rt := sm.meshes[slot]
	bucket, _ := rt.dirs[DomainUsersGroupsAndPreAuth].LookupKey(rec.KeyHash)
	key := MakeShardKey(DomainUsersGroupsAndPreAuth, slot, bucket)
	s := sm.mutableShardLocked(key, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_UsersPreAuthBucket{UsersPreAuthBucket: &v1alpha1.UsersPreAuthBucketShard{}}}
	})
	ub := s.payload.GetUsersPreAuthBucket()
	replaced := false
	for i, existing := range ub.PreAuthKeys {
		if bytes.Equal(existing.KeyHash, rec.KeyHash) {
			ub.PreAuthKeys[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		ub.PreAuthKeys = append(ub.PreAuthKeys, rec)
		sort.Slice(ub.PreAuthKeys, func(i, j int) bool {
			return bytes.Compare(ub.PreAuthKeys[i].KeyHash, ub.PreAuthKeys[j].KeyHash) < 0
		})
	}
	s.records = buildRecordsTree(DomainUsersGroupsAndPreAuth, s.payload)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	sm.syncDomainTableLocked(mMeta, DomainUsersGroupsAndPreAuth, rt.dirs[DomainUsersGroupsAndPreAuth])
	return key
}

func (sm *StateMachine) findNodeInShardLocked(key ShardKey, nodeID []byte) *v1alpha1.NodeRecord {
	s, ok := sm.shards.Get(key)
	if !ok || s.payload.GetNodesBucket() == nil {
		return nil
	}
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, nodeID) {
			return n
		}
	}
	return nil
}

func (sm *StateMachine) meshDomainKeysLocked(slot uint32, dom Domain) []ShardKey {
	lo := MakeShardKey(dom, slot, 0)
	var hi ShardKey
	hasHi := true
	if slot < MaxMeshSlot {
		hi = MakeShardKey(dom, slot+1, 0)
	} else if dom < DomainIdempotencyIndex {
		hi = MakeShardKey(dom+1, 0, 0)
	} else {
		hasHi = false
	}
	var keys []ShardKey
	sm.shards.AscendRange(lo, true, hi, hasHi, func(k ShardKey, _ *shard) bool {
		keys = append(keys, k)
		return true
	})
	return keys
}

func (sm *StateMachine) collectMeshNodesLocked(slot uint32) []*v1alpha1.NodeRecord {
	var out []*v1alpha1.NodeRecord
	for _, k := range sm.meshDomainKeysLocked(slot, DomainNodes) {
		s, ok := sm.shards.Get(k)
		if !ok || s.payload.GetNodesBucket() == nil {
			continue
		}
		for _, n := range s.payload.GetNodesBucket().Nodes {
			if n.Approved && !n.Revoked {
				out = append(out, n.CloneVT())
			}
		}
	}
	return out
}

func (sm *StateMachine) publishMeshUpdateLocked(
	slot uint32,
	clusterOp uint64,
	events []DeltaEvent,
	dirty map[ShardKey]*BucketSnapshot,
	deleted []ShardKey,
) {
	rt := sm.meshes[slot]
	if rt == nil {
		return
	}
	meta := sm.getMeshMetaLocked(slot)
	if meta == nil {
		return
	}
	prevSnap := rt.snap.Load()
	if dirty == nil {
		dirty = make(map[ShardKey]*BucketSnapshot)
	}
	for _, ev := range events {
		if ev.BucketShardKey != (ShardKey{}) {
			if s, ok := sm.shards.Get(ev.BucketShardKey); ok {
				wire, _ := encodeShardPayload(s.payload)
				dirty[ev.BucketShardKey] = &BucketSnapshot{
					Key:              ev.BucketShardKey,
					Domain:           s.domain,
					Revision:         meta.MeshRevision,
					Records:          s.records.Clone(),
					EncodedWireChunk: wire,
				}
			}
		}
	}
	var policySpec *v1alpha1.MeshPolicySpec
	if meta.SealedPolicy != nil && len(meta.SealedPolicy.BodyBytes) > 0 {
		var pb v1alpha1.PolicyEpochBody
		if err := pb.UnmarshalVT(meta.SealedPolicy.BodyBytes); err == nil {
			policySpec = pb.Policy
		}
	}
	classes := prevSnap.PolicyClasses
	if classes == nil || prevSnap.PolicyRevision != meta.CurrentPolicyEpoch {
		classes = compileACLFromPolicy(meta.CurrentPolicyEpoch, policySpec, sm.collectMeshNodesLocked(slot))
	}
	nextSnap := prevSnap.PublishClone(meta.MeshRevision, clusterOp, dirty, deleted, meta.CurrentPolicyEpoch, classes)
	rt.snap.Store(nextSnap)

	estBytes := 64
	for _, ev := range events {
		estBytes += 64 + len(ev.EntityID) + len(ev.Payload)
	}
	rt.delta.Append(&MeshDelta{
		MeshID:       meta.MeshId,
		MeshSlot:     slot,
		Revision:     meta.MeshRevision,
		ClusterOp:    clusterOp,
		Events:       events,
		DirtyBuckets: nextSnap.BucketVersions,
		EncodedBytes: estBytes,
	})
}

func (sm *StateMachine) rebuildSecondaryIndexesLocked() {
	sm.meshIDToSlot = make(map[string]uint32)
	sm.meshes = make(map[uint32]*meshRuntime)
	sm.expiries = nil
	sm.formatVersion = CurrentFormatVersion
	sm.nextMeshSlot = 1

	if cm := sm.getClusterMetaLocked(); cm != nil {
		if cm.FormatVersion > 0 {
			sm.formatVersion = cm.FormatVersion
		}
		if cm.NextMeshSlot > 0 {
			sm.nextMeshSlot = cm.NextMeshSlot
		}
		for _, entry := range cm.Meshes {
			sm.meshIDToSlot[entry.MeshId] = entry.MeshSlot
			sm.ensureMeshRuntimeLocked(entry.MeshSlot, entry.MeshId)
		}
	}

	sm.shards.Ascend(func(k ShardKey, s *shard) bool {
		switch s.domain {
		case DomainMeshMetaAndPolicy:
			meta := s.payload.GetMeshMetaAndPolicy()
			if meta == nil {
				return true
			}
			rt := sm.ensureMeshRuntimeLocked(meta.MeshSlot, meta.MeshId)
			for _, dt := range meta.BucketTables {
				entries := make([]BucketDepthEntry, len(dt.Buckets))
				for i, b := range dt.Buckets {
					entries[i] = BucketDepthEntry{Bucket: uint16(b.Bucket), Depth: uint8(b.Depth)}
				}
				if dir, err := NewExtendibleDirFromDepths(entries); err == nil {
					rt.dirs[Domain(dt.Domain)] = dir
				}
			}
			for _, sp := range meta.UnsealedSpecs {
				sm.expiries.pushItem(expiryItem{
					expiresAtNano: sp.ExpiresAtNano,
					meshSlot:      meta.MeshSlot,
					kind:          expiryUnsealedSpec,
					key:           unsealedSpecKey(sp.Kind, sp.TargetId, sp.SerialOrEpoch),
				})
			}

		case DomainNodes:
			nb := s.payload.GetNodesBucket()
			if nb == nil {
				return true
			}
			rt := sm.ensureMeshRuntimeLocked(k.MeshSlot(), "")
			for _, n := range nb.Nodes {
				if !n.Revoked {
					if n.MeshIpv4 != "" {
						rt.usedIPv4[n.MeshIpv4] = idKey(n.NodeId)
					}
					if n.MeshIpv6 != "" {
						rt.usedIPv6[n.MeshIpv6] = idKey(n.NodeId)
					}
					sm.expiries.pushItem(expiryItem{
						expiresAtNano: n.ExpiresAtNano,
						meshSlot:      k.MeshSlot(),
						kind:          expiryNode,
						key:           idKey(n.NodeId),
					})
				}
			}

		case DomainCRLs:
			cb := s.payload.GetCrlBucket()
			if cb == nil {
				return true
			}
			for _, e := range cb.Entries {
				sm.expiries.pushItem(expiryItem{
					expiresAtNano: e.CertNotAfterUnix * 1e9,
					meshSlot:      k.MeshSlot(),
					kind:          expiryCRL,
					key:           idKey(e.NodeId),
				})
			}

		case DomainUsersGroupsAndPreAuth:
			ub := s.payload.GetUsersPreAuthBucket()
			if ub == nil {
				return true
			}
			for _, pk := range ub.PreAuthKeys {
				sm.expiries.pushItem(expiryItem{
					expiresAtNano: pk.ExpiresAtNano,
					meshSlot:      k.MeshSlot(),
					kind:          expiryPreAuth,
					key:           idKey(pk.KeyHash),
				})
			}

		case DomainIdempotencyIndex:
			ib := s.payload.GetIdempotencyBucket()
			if ib == nil {
				return true
			}
			for _, r := range ib.Records {
				sm.expiries.pushItem(expiryItem{
					expiresAtNano: r.ExpiresAtNano,
					meshSlot:      k.MeshSlot(),
					kind:          expiryIdempotency,
					key:           idKey(r.ClientRequestId),
				})
			}
		}
		return true
	})

	// Rebuild initial MeshReadSnapshots without appending phantom deltas.
	for _, slot := range sm.sortedMeshSlotsLocked() {
		sm.publishMeshSnapshotOnlyLocked(slot, uint64(sm.lastOp))
	}
	sm.updateMinExpiryLocked()
}

func (sm *StateMachine) publishMeshSnapshotOnlyLocked(slot uint32, clusterOp uint64) {
	rt := sm.meshes[slot]
	if rt == nil {
		return
	}
	meta := sm.getMeshMetaLocked(slot)
	if meta == nil {
		return
	}
	prevSnap := rt.snap.Load()
	dirty := make(map[ShardKey]*BucketSnapshot)
	for _, dom := range []Domain{DomainNodes, DomainCRLs, DomainUsersGroupsAndPreAuth, DomainIdempotencyIndex} {
		for _, k := range sm.meshDomainKeysLocked(slot, dom) {
			if s, ok := sm.shards.Get(k); ok {
				wire, _ := encodeShardPayload(s.payload)
				dirty[k] = &BucketSnapshot{
					Key:              k,
					Domain:           s.domain,
					Revision:         meta.MeshRevision,
					Records:          s.records.Clone(),
					EncodedWireChunk: wire,
				}
			}
		}
	}
	var policySpec *v1alpha1.MeshPolicySpec
	if meta.SealedPolicy != nil && len(meta.SealedPolicy.BodyBytes) > 0 {
		var pb v1alpha1.PolicyEpochBody
		if err := pb.UnmarshalVT(meta.SealedPolicy.BodyBytes); err == nil {
			policySpec = pb.Policy
		}
	}
	classes := compileACLFromPolicy(meta.CurrentPolicyEpoch, policySpec, sm.collectMeshNodesLocked(slot))
	nextSnap := prevSnap.PublishClone(meta.MeshRevision, clusterOp, dirty, nil, meta.CurrentPolicyEpoch, classes)
	rt.snap.Store(nextSnap)
}

func (sm *StateMachine) updateMinExpiryLocked() {
	sm.minExpiryNano.Store(sm.expiries.peekNano())
}

func buildRecordsTree(dom Domain, p *v1alpha1.ShardPayload) *CowBTree[string, []byte] {
	tr := NewCowBTree[string, []byte](compareStrings)
	if p == nil {
		return tr
	}
	switch dom {
	case DomainNodes:
		if nb := p.GetNodesBucket(); nb != nil {
			for _, n := range nb.Nodes {
				if raw, err := n.MarshalVT(); err == nil {
					tr.Set(idKey(n.NodeId), raw)
				}
			}
		}
	case DomainCRLs:
		if cb := p.GetCrlBucket(); cb != nil {
			for _, e := range cb.Entries {
				var buf [8]byte
				binary.BigEndian.PutUint64(buf[:], e.CertSerial)
				if raw, err := e.MarshalVT(); err == nil {
					tr.Set(idKey(buf[:])+idKey(e.NodeId), raw)
				}
			}
		}
	case DomainUsersGroupsAndPreAuth:
		if ub := p.GetUsersPreAuthBucket(); ub != nil {
			for _, u := range ub.Users {
				if raw, err := u.MarshalVT(); err == nil {
					tr.Set("u:"+u.UserId, raw)
				}
			}
			for _, pk := range ub.PreAuthKeys {
				if raw, err := pk.MarshalVT(); err == nil {
					tr.Set("k:"+idKey(pk.KeyHash), raw)
				}
			}
		}
	case DomainIdempotencyIndex:
		if ib := p.GetIdempotencyBucket(); ib != nil {
			for _, r := range ib.Records {
				if raw, err := r.MarshalVT(); err == nil {
					tr.Set(idKey(r.ClientRequestId), raw)
				}
			}
		}
	}
	return tr
}

func sortUnsealedSpecs(specs []*v1alpha1.UnsealedSpec) {
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Kind != specs[j].Kind {
			return specs[i].Kind < specs[j].Kind
		}
		if specs[i].SerialOrEpoch != specs[j].SerialOrEpoch {
			return specs[i].SerialOrEpoch < specs[j].SerialOrEpoch
		}
		return bytes.Compare(specs[i].TargetId, specs[j].TargetId) < 0
	})
}

// Unused import guard for replication package.
var _ = replication.ErrStateMachine
