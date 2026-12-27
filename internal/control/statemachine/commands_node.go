package statemachine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"z.gfire.dev/supervsr/replication/protocol"
)

// Mesh, node, policy, user, and pre-auth key command implementations.

func (sm *StateMachine) applyCreateMeshLocked(
	op protocol.Op,
	tsNano uint64,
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
	if !sm.hasCreateMeshHeadroomLocked() {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_SHARD_LIMIT_REACHED, "checkpoint max exceeded"), 0, nil, nil
	}

	slot := sm.nextMeshSlot
	sm.nextMeshSlot++
	sm.registerMeshInClusterMetaLocked(op, meshID, slot)
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	meta := sm.initMeshMetaLocked(op, tsNano, slot, meshID, cmd, rt)

	// Allocate Domain 2 bucket 0.
	nKey := MakeShardKey(DomainNodes, slot, 0)
	sm.mutableNodesShardLocked(nKey, op)

	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: meta.MeshRevision,
	}, slot, []DeltaEvent{{Kind: DeltaMeshUpdated, BucketShardKey: MakeShardKey(DomainMeshMetaAndPolicy, slot, 0)}}, []ShardKey{nKey}
}

func (sm *StateMachine) hasCreateMeshHeadroomLocked() bool {
	// Check CheckpointMax headroom for Domain 0 (if new) + Domain 1 + Domain 2 bucket 0.
	need := 2
	if _, ok := sm.shards.Get(MakeShardKey(DomainClusterMeta, 0, 0)); !ok {
		need++
	}
	return uint32(sm.shards.Len()+need) <= sm.capacities.CheckpointMax
}

func (sm *StateMachine) registerMeshInClusterMetaLocked(op protocol.Op, meshID string, slot uint32) {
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
}

func (sm *StateMachine) initMeshMetaLocked(
	op protocol.Op,
	tsNano uint64,
	slot uint32,
	meshID string,
	cmd *v1alpha1.CreateMeshCmd,
	rt *meshRuntime,
) *v1alpha1.MeshMetaAndPolicyShard {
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
		issuedAt := max(int64(tsNano/1e9), 1)
		bodyBytes, _ := (&v1alpha1.PolicyEpochBody{
			MeshId:       meshID,
			PolicyEpoch:  1,
			RootEpoch:    extractTrustBundleRootEpoch(meta.TrustBundle),
			MeshRevision: 1,
			IssuedAtUnix: issuedAt,
			Policy:       stripped,
		}).MarshalVT()
		meta.CurrentPolicyEpoch = 1
		sm.enqueueUnsealedPolicySpecLocked(slot, meta, tsNano, 1, 1, bodyBytes)
	}
	sm.syncDomainTableLocked(meta, DomainNodes, rt.dirs[DomainNodes])
	return meta
}

func extractTrustBundleRootEpoch(tb *v1alpha1.SignedReplicaTrustBundle) uint64 {
	if tb == nil || len(tb.BodyBytes) == 0 {
		return 0
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return 0
	}
	return body.RootEpoch
}

func (sm *StateMachine) enqueueUnsealedPolicySpecLocked(
	slot uint32,
	mMeta *v1alpha1.MeshMetaAndPolicyShard,
	tsNano uint64,
	epoch, rev uint64,
	bodyBytes []byte,
) {
	digest := cert.PolicyEpochProtoSignDigest(bodyBytes)
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_POLICY_EPOCH,
		SerialOrEpoch: epoch,
		MeshRevision:  rev,
		BodyBytes:     bytes.Clone(bodyBytes),
		DigestSha512:  bytes.Clone(digest[:]),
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
}

func (sm *StateMachine) applyUpdateTrustBundleLocked(
	op protocol.Op,
	tsNano uint64,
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
	prevMeta := sm.getMeshMetaLocked(slot)
	if err := validateTrustBundleRotation(prevMeta.TrustBundle, cmd.TrustBundle, meshID, int64(tsNano/1e9)); err != nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, err.Error()), 0, nil, nil
	}
	meta := sm.mutableMeshMetaLocked(slot, op)
	meta.TrustBundle = cmd.TrustBundle.CloneVT()
	rev := sm.nextBatchRevisionLocked(slot, op)
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
	}, slot, []DeltaEvent{{Kind: DeltaMeshUpdated}}, nil
}

func validateTrustBundleRotation(
	prev, next *v1alpha1.SignedReplicaTrustBundle,
	meshID string,
	nowUnix int64,
) error {
	if prev == nil || len(prev.BodyBytes) == 0 || len(prev.RootSignature) == 0 {
		return nil
	}
	var prevBody v1alpha1.ReplicaTrustBundleBody
	if err := prevBody.UnmarshalVT(prev.BodyBytes); err != nil {
		return fmt.Errorf("statemachine: decode existing trust bundle: %w", err)
	}
	if len(prevBody.RootPublicKey) == 0 {
		return nil
	}
	_, _, err := cert.VerifyAndConvertTrustBundle(next, cert.TrustBundleVerifyParams{
		ExpectedMeshID:    meshID,
		PinnedRootPub:     prevBody.RootPublicKey,
		PinnedRootSuiteID: uint16(prevBody.RootSignSuiteId),
		MinRootEpoch:      prevBody.RootEpoch + 1,
		NowUnix:           nowUnix,
	})
	return err
}

type enrollIPAllocation struct {
	assignedV4   string
	assignedV6   string
	nextV4Cursor uint32
	nextV6Offset uint64
}

type enrollCommitPlan struct {
	slot        uint32
	rt          *meshRuntime
	node        *v1alpha1.NodeRecord
	targetKey   ShardKey
	serial      uint64
	alloc       enrollIPAllocation
	consumedPAK *v1alpha1.PreAuthKeyRecord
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
	if meta == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}

	tags, ephemeral, consumedPAK, errRes := sm.validateEnrollPreAuthLocked(slot, tsNano, cmd)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	if errRes := sm.validateEnrollCandidateLocked(slot, tsNano, meshID, rt, cmd); errRes != nil {
		return errRes, 0, nil, nil
	}
	alloc, errRes := allocateEnrollIPs(meshID, meta, rt)
	if errRes != nil {
		return errRes, 0, nil, nil
	}

	node := sm.buildEnrollNodeRecordLocked(slot, tsNano, cmd, tags, ephemeral, alloc)
	targetKey, status := sm.insertNodeWithSplitLocked(slot, op, node)
	if status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		return errResult(status, "bucket split limit reached"), 0, nil, nil
	}

	plan := enrollCommitPlan{
		slot:        slot,
		rt:          rt,
		node:        node,
		targetKey:   targetKey,
		serial:      meta.NextCertSerial,
		alloc:       alloc,
		consumedPAK: consumedPAK,
	}
	return sm.commitEnrollStateLocked(op, plan)
}

func (sm *StateMachine) validateEnrollPreAuthLocked(
	slot uint32,
	tsNano uint64,
	cmd *v1alpha1.EnrollNodeCmd,
) ([]string, bool, *v1alpha1.PreAuthKeyRecord, *v1alpha1.ControlCommandResult) {
	// Validate Pre-Auth key without mutating pak.Used until enrollment succeeds.
	tags := canonicalizeStrings(cmd.RequestedTags)
	ephemeral := cmd.Ephemeral
	if len(cmd.PreAuthKeyHash) == 0 {
		return tags, ephemeral, nil, nil
	}
	pak, _, found := sm.findPreAuthKeyLocked(slot, cmd.PreAuthKeyHash)
	if !found {
		return nil, false, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "unknown pre-auth key")
	}
	if pak.ExpiresAtNano > 0 && uint64(pak.ExpiresAtNano) <= tsNano {
		return nil, false, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "pre-auth key expired")
	}
	if !pak.Reusable && pak.Used {
		return nil, false, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "pre-auth key already used")
	}
	if len(pak.Tags) > 0 {
		tags = canonicalizeStrings(append(tags, pak.Tags...))
	}
	ephemeral = ephemeral || pak.Ephemeral
	if !pak.Reusable {
		return tags, ephemeral, pak, nil
	}
	return tags, ephemeral, nil, nil
}

func (sm *StateMachine) validateEnrollCandidateLocked(
	slot uint32,
	tsNano uint64,
	meshID string,
	rt *meshRuntime,
	cmd *v1alpha1.EnrollNodeCmd,
) *v1alpha1.ControlCommandResult {
	if cmd.InitialEndpoints != nil {
		st, msg := verifySignedNodeEndpoints(endpointVerifyInput{
			meshID:          meshID,
			nodeID:          cmd.NodeId,
			identitySuiteID: cmd.IdentitySignSuiteId,
			identityPubKey:  cmd.IdentityPubKey,
			ep:              cmd.InitialEndpoints,
			tsNano:          tsNano,
		})
		if st != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			return errResult(st, msg)
		}
	}
	bucket, _ := rt.dirs[DomainNodes].LookupKey(cmd.NodeId)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	if existing := sm.findNodeInShardLocked(shardKey, cmd.NodeId); existing != nil && !existing.Revoked {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS, "node already enrolled")
	}
	return nil
}

func allocateEnrollIPs(meshID string, meta *v1alpha1.MeshMetaAndPolicyShard, rt *meshRuntime) (enrollIPAllocation, *v1alpha1.ControlCommandResult) {
	alloc := enrollIPAllocation{
		nextV4Cursor: meta.NextIpv4Cursor,
		nextV6Offset: meta.NextIpv6HostOffset,
	}
	v4, nextV4, errRes := allocateMeshIPv4(meta.Profile, alloc.nextV4Cursor, rt.usedIPv4)
	if errRes != nil {
		return enrollIPAllocation{}, errRes
	}
	alloc.assignedV4 = v4
	alloc.nextV4Cursor = nextV4

	v6, nextV6 := allocateMeshIPv6(meta.Profile, meta.TrustBundle, meshID, alloc.nextV6Offset, rt.usedIPv6)
	alloc.assignedV6 = v6
	alloc.nextV6Offset = nextV6
	return alloc, nil
}

func allocateMeshIPv4(
	profile *v1alpha1.MeshProfileSpec,
	startCursor uint32,
	usedIPv4 map[string]string,
) (string, uint32, *v1alpha1.ControlCommandResult) {
	v4Prefix, hasV4 := parseMeshIPv4Prefix(profile)
	if !hasV4 {
		return "", startCursor, nil
	}
	minHost, usable, ok := ipv4UsableRange(v4Prefix)
	if !ok || usable == 0 {
		return "", startCursor, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_IPAM_EXHAUSTED, "IPv4 space exhausted")
	}
	maxTries := min(usable, 65536)
	cursor := normalizeIPv4Cursor(startCursor, minHost, usable)
	for range maxTries {
		addr, addrOK := ipv4At(v4Prefix, cursor)
		cursor = minHost + ((cursor - minHost + 1) % usable)
		if !addrOK {
			continue
		}
		s := addr.String()
		if _, used := usedIPv4[s]; !used {
			return s, cursor, nil
		}
	}
	return "", startCursor, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_IPAM_EXHAUSTED, "IPv4 space exhausted")
}

func normalizeIPv4Cursor(cursor, minHost, usable uint32) uint32 {
	if cursor < minHost {
		return minHost
	}
	if cursor >= minHost+usable {
		return minHost + ((cursor - minHost) % usable)
	}
	return cursor
}

func allocateMeshIPv6(
	profile *v1alpha1.MeshProfileSpec,
	tb *v1alpha1.SignedReplicaTrustBundle,
	meshID string,
	startOffset uint64,
	usedIPv6 map[string]string,
) (string, uint64) {
	v6Prefix, hasV6 := parseMeshIPv6Prefix(profile, tb, meshID)
	if !hasV6 {
		return "", startOffset
	}
	offset := startOffset
	if offset == 0 {
		offset = 2
	}
	for range 65536 {
		addr, addrOK := ipv6At(v6Prefix, offset)
		offset++
		if !addrOK {
			break
		}
		s := addr.String()
		if _, used := usedIPv6[s]; !used {
			return s, offset
		}
	}
	return "", startOffset
}

func (sm *StateMachine) buildEnrollNodeRecordLocked(
	slot uint32,
	tsNano uint64,
	cmd *v1alpha1.EnrollNodeCmd,
	tags []string,
	ephemeral bool,
	alloc enrollIPAllocation,
) *v1alpha1.NodeRecord {
	ttlSec := cmd.LeaseTtlSeconds
	if ttlSec <= 0 {
		ttlSec = DefaultLeaseTTLSeconds
	}
	expiresAt := int64(tsNano) + ttlSec*1e9
	targetRev := sm.peekBatchRevisionLocked(slot)
	return &v1alpha1.NodeRecord{
		NodeId:               bytes.Clone(cmd.NodeId),
		Hostname:             cmd.Hostname,
		UserId:               cmd.UserId,
		IdentitySignSuiteId:  cmd.IdentitySignSuiteId,
		IdentityPubKey:       bytes.Clone(cmd.IdentityPubKey),
		IvnpDestHash:         bytes.Clone(cmd.IvnpDestHash),
		MeshIpv4:             alloc.assignedV4,
		MeshIpv6:             alloc.assignedV6,
		Tags:                 tags,
		Endpoints:            cmd.InitialEndpoints.CloneVT(),
		Approved:             !cmd.RequireManualApproval,
		Ephemeral:            ephemeral,
		Revoked:              false,
		CreatedAtNano:        int64(tsNano),
		ExpiresAtNano:        expiresAt,
		LastModifiedRevision: targetRev,
	}
}

func (sm *StateMachine) commitEnrollStateLocked(
	op protocol.Op,
	plan enrollCommitPlan,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	// Commit IPAM reservations, cursors, revision, and single-use PreAuthKey only
	// after node insertion succeeds.
	if plan.alloc.assignedV4 != "" {
		plan.rt.usedIPv4[plan.alloc.assignedV4] = string(plan.node.NodeId)
	}
	if plan.alloc.assignedV6 != "" {
		plan.rt.usedIPv6[plan.alloc.assignedV6] = string(plan.node.NodeId)
	}
	mMeta := sm.mutableMeshMetaLocked(plan.slot, op)
	mMeta.NextIpv4Cursor = plan.alloc.nextV4Cursor
	mMeta.NextIpv6HostOffset = plan.alloc.nextV6Offset
	mMeta.NextCertSerial = plan.serial + 1
	rev := sm.nextBatchRevisionLocked(plan.slot, op)
	touched := []ShardKey{plan.targetKey}
	if plan.consumedPAK != nil {
		plan.consumedPAK.Used = true
		pakKey := sm.upsertPreAuthKeyLocked(plan.slot, op, plan.consumedPAK)
		touched = append(touched, pakKey)
	}
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: plan.node.ExpiresAtNano,
		meshSlot:      plan.slot,
		kind:          expiryNode,
		key:           string(plan.node.NodeId),
	})
	var events []DeltaEvent
	if plan.node.Approved {
		events = append(events, DeltaEvent{
			Kind:           DeltaNodeAdded,
			EntityID:       bytes.Clone(plan.node.NodeId),
			BucketShardKey: plan.targetKey,
		})
	}
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		NodeId:                bytes.Clone(plan.node.NodeId),
		AssignedIpv4:          plan.alloc.assignedV4,
		AssignedIpv6:          plan.alloc.assignedV6,
		AssignedSerialOrEpoch: plan.serial,
	}, plan.slot, events, touched
}

func (sm *StateMachine) lookupActiveNodeForUpdateLocked(
	meshID string,
	nodeID []byte,
) (uint32, ShardKey, *v1alpha1.NodeRecord, *v1alpha1.ControlCommandResult) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return 0, ShardKey{}, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found")
	}
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(nodeID)
	shardKey := MakeShardKey(DomainNodes, slot, bucket)
	node := sm.findNodeInShardLocked(shardKey, nodeID)
	if node == nil || node.Revoked {
		return 0, ShardKey{}, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found")
	}
	return slot, shardKey, node, nil
}

func (sm *StateMachine) updateNodeRecordInShardLocked(
	shardKey ShardKey,
	op protocol.Op,
	nodeID []byte,
	rev uint64,
	mutate func(n *v1alpha1.NodeRecord),
) {
	s := sm.mutableNodesShardLocked(shardKey, op)
	var updated *v1alpha1.NodeRecord
	for _, n := range s.payload.GetNodesBucket().Nodes {
		if bytes.Equal(n.NodeId, nodeID) {
			mutate(n)
			n.LastModifiedRevision = rev
			updated = n
			break
		}
	}
	if updated != nil {
		upsertNodeRecordLocked(s, updated)
	}
}

func (sm *StateMachine) applyApproveNodeLocked(
	op protocol.Op,
	meshID string,
	cmd *v1alpha1.ApproveNodeCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	if cmd == nil || len(cmd.NodeId) != 16 {
		if _, ok := sm.meshIDToSlot[meshID]; !ok {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
		}
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid node_id"), 0, nil, nil
	}
	slot, shardKey, _, errRes := sm.lookupActiveNodeForUpdateLocked(meshID, cmd.NodeId)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	sm.updateNodeRecordInShardLocked(shardKey, op, cmd.NodeId, rev, func(n *v1alpha1.NodeRecord) {
		n.Approved = true
		if len(cmd.ApprovedTags) > 0 {
			n.Tags = canonicalizeStrings(cmd.ApprovedTags)
		}
		if len(cmd.ApprovedRoutes) > 0 {
			n.ApprovedRoutes = canonicalizeRoutes(cmd.ApprovedRoutes)
		}
	})
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, []DeltaEvent{{Kind: DeltaNodeAdded, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey}}, []ShardKey{shardKey}
}

func (sm *StateMachine) applyUpdateEndpointsLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.UpdateEndpointsCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	if cmd == nil || len(cmd.NodeId) != 16 || cmd.Endpoints == nil {
		if _, ok := sm.meshIDToSlot[meshID]; !ok {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
		}
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid endpoints update"), 0, nil, nil
	}
	slot, shardKey, node, errRes := sm.lookupActiveNodeForUpdateLocked(meshID, cmd.NodeId)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	st, msg := verifySignedNodeEndpoints(endpointVerifyInput{
		meshID:          meshID,
		nodeID:          cmd.NodeId,
		identitySuiteID: node.IdentitySignSuiteId,
		identityPubKey:  node.IdentityPubKey,
		ep:              cmd.Endpoints,
		tsNano:          tsNano,
		prev:            node.Endpoints,
	})
	if st != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		return errResult(st, msg), 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	sm.updateNodeRecordInShardLocked(shardKey, op, cmd.NodeId, rev, func(n *v1alpha1.NodeRecord) {
		n.Endpoints = cmd.Endpoints.CloneVT()
	})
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
	_, shardKey, _, errRes := sm.lookupActiveNodeForUpdateLocked(meshID, cmd.NodeId)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	sm.updateNodeRecordInShardLocked(shardKey, op, cmd.NodeId, rev, func(n *v1alpha1.NodeRecord) {
		n.ApprovedRoutes = canonicalizeRoutes(cmd.ApprovedRoutes)
	})
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, []DeltaEvent{{Kind: DeltaNodeUpdated, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey}}, []ShardKey{shardKey}
}

func (sm *StateMachine) applyUpdatePolicyLocked(
	op protocol.Op,
	tsNano uint64,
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
	rev := sm.nextBatchRevisionLocked(slot, op)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.CurrentPolicyEpoch++
	stripped := stripPolicy(cmd.Policy)
	issuedAt := max(int64(tsNano/1e9), 1)
	bodyBytes, _ := (&v1alpha1.PolicyEpochBody{
		MeshId:       meshID,
		PolicyEpoch:  mMeta.CurrentPolicyEpoch,
		RootEpoch:    extractTrustBundleRootEpoch(mMeta.TrustBundle),
		MeshRevision: rev,
		IssuedAtUnix: issuedAt,
		Policy:       stripped,
	}).MarshalVT()
	sm.enqueueUnsealedPolicySpecLocked(slot, mMeta, tsNano, mMeta.CurrentPolicyEpoch, rev, bodyBytes)
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		AssignedSerialOrEpoch: mMeta.CurrentPolicyEpoch,
	}, slot, nil, nil
}

// applyRevokeNodeLocked removes the node from active visibility immediately in Phase 1
// (emitting NodeRemoved without waiting for CRL sealing), records the revoked serial
// in Domain 3, and enqueues an unsealed CRL spec for Phase-2 quorum sealing.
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
	if sm.findNodeInShardLocked(shardKey, cmd.NodeId) == nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "node not found"), 0, nil, nil
	}

	rev := sm.nextBatchRevisionLocked(slot, op)
	certSerial, notAfterUnix := sm.markNodeRevokedLocked(shardKey, op, tsNano, rt, cmd.NodeId, rev)
	entry := &v1alpha1.RevokedCertEntry{
		CertSerial:       certSerial,
		NodeId:           bytes.Clone(cmd.NodeId),
		RevokedAtUnix:    int64(tsNano / 1e9),
		CertNotAfterUnix: notAfterUnix,
		Reason:           cmd.Reason,
	}
	crlKey, crlEpoch := sm.recordRevokedCertLocked(slot, op, rt, entry)
	sm.enqueueUnsealedCRLSpecLocked(slot, op, tsNano, meshID, crlEpoch, rev)

	events := []DeltaEvent{
		{Kind: DeltaNodeRemoved, EntityID: bytes.Clone(cmd.NodeId), BucketShardKey: shardKey},
	}
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		NodeId:                bytes.Clone(cmd.NodeId),
		AssignedSerialOrEpoch: crlEpoch,
	}, slot, events, []ShardKey{shardKey, crlKey}
}

func (sm *StateMachine) enqueueUnsealedCRLSpecLocked(
	slot uint32,
	op protocol.Op,
	tsNano uint64,
	meshID string,
	crlEpoch, rev uint64,
) {
	entries := sm.collectActiveCRLEntriesLocked(slot)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	issuedAt := max(int64(tsNano/1e9), 1)
	bodyBytes, err := (&v1alpha1.CRLBody{
		MeshId:       meshID,
		CrlEpoch:     crlEpoch,
		RootEpoch:    extractTrustBundleRootEpoch(mMeta.TrustBundle),
		IssuedAtUnix: issuedAt,
		Entries:      entries,
	}).MarshalVT()
	if err != nil {
		return
	}
	digest := cert.CRLProtoSignDigest(bodyBytes)
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_CRL,
		SerialOrEpoch: crlEpoch,
		MeshRevision:  rev,
		BodyBytes:     bodyBytes,
		DigestSha512:  bytes.Clone(digest[:]),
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
}

func (sm *StateMachine) collectActiveCRLEntriesLocked(slot uint32) []*v1alpha1.RevokedCertEntry {
	var out []*v1alpha1.RevokedCertEntry
	for _, k := range sm.meshDomainKeysLocked(slot, DomainCRLs) {
		s, exists := sm.shards.Get(k)
		if !exists || s.payload.GetCrlBucket() == nil {
			continue
		}
		for _, e := range s.payload.GetCrlBucket().Entries {
			if e != nil {
				out = append(out, e.CloneVT())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CertSerial != out[j].CertSerial {
			return out[i].CertSerial < out[j].CertSerial
		}
		return bytes.Compare(out[i].NodeId, out[j].NodeId) < 0
	})
	return out
}

func (sm *StateMachine) markNodeRevokedLocked(
	shardKey ShardKey,
	op protocol.Op,
	tsNano uint64,
	rt *meshRuntime,
	nodeID []byte,
	rev uint64,
) (uint64, int64) {
	var certSerial uint64
	var notAfterUnix int64
	sm.updateNodeRecordInShardLocked(shardKey, op, nodeID, rev, func(n *v1alpha1.NodeRecord) {
		n.Revoked = true
		n.Approved = false
		if n.MeshIpv4 != "" {
			delete(rt.usedIPv4, n.MeshIpv4)
		}
		if n.MeshIpv6 != "" {
			delete(rt.usedIPv6, n.MeshIpv6)
		}
		certSerial, notAfterUnix = extractNodeCertExpiry(n, tsNano)
	})
	return certSerial, notAfterUnix
}

func extractNodeCertExpiry(n *v1alpha1.NodeRecord, tsNano uint64) (uint64, int64) {
	var certSerial uint64
	var notAfterUnix int64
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
	return certSerial, notAfterUnix
}

func (sm *StateMachine) recordRevokedCertLocked(
	slot uint32,
	op protocol.Op,
	rt *meshRuntime,
	entry *v1alpha1.RevokedCertEntry,
) (ShardKey, uint64) {
	var serialBytes [8]byte
	binary.BigEndian.PutUint64(serialBytes[:], entry.CertSerial)
	crlBucket, _ := rt.dirs[DomainCRLs].LookupKey(serialBytes[:])
	crlKey := MakeShardKey(DomainCRLs, slot, crlBucket)
	crlShard := sm.mutableShardLocked(crlKey, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_CrlBucket{CrlBucket: &v1alpha1.CRLBucketShard{}}}
	})
	cb := crlShard.payload.GetCrlBucket()
	cb.Entries = append(cb.Entries, entry)
	sort.Slice(cb.Entries, func(i, j int) bool {
		if cb.Entries[i].CertSerial != cb.Entries[j].CertSerial {
			return cb.Entries[i].CertSerial < cb.Entries[j].CertSerial
		}
		return bytes.Compare(cb.Entries[i].NodeId, cb.Entries[j].NodeId) < 0
	})
	upsertCRLRecordLocked(crlShard, entry)

	mMeta := sm.mutableMeshMetaLocked(slot, op)
	mMeta.CurrentCrlEpoch++
	sm.syncDomainTableLocked(mMeta, DomainCRLs, rt.dirs[DomainCRLs])
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: entry.CertNotAfterUnix * 1e9,
		meshSlot:      slot,
		kind:          expiryCRL,
		key:           string(serialBytes[:]) + string(entry.NodeId),
	})
	return crlKey, mMeta.CurrentCrlEpoch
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
	rev := sm.nextBatchRevisionLocked(slot, op)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: cmd.ExpiresAtNano,
		meshSlot:      slot,
		kind:          expiryPreAuth,
		key:           string(cmd.KeyHash),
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
	upsertUserRecordLocked(s, rec)
	rev := sm.nextBatchRevisionLocked(slot, op)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	sm.syncDomainTableLocked(mMeta, DomainUsersGroupsAndPreAuth, rt.dirs[DomainUsersGroupsAndPreAuth])
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
	}, slot, nil, []ShardKey{uKey}
}

func (sm *StateMachine) applyRenewLeaseLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.RenewLeaseCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	if cmd == nil || len(cmd.NodeId) != 16 {
		if _, ok := sm.meshIDToSlot[meshID]; !ok {
			return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
		}
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid node_id"), 0, nil, nil
	}
	slot, shardKey, node, errRes := sm.lookupActiveNodeForUpdateLocked(meshID, cmd.NodeId)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	if node.ExpiresAtNano > 0 && uint64(node.ExpiresAtNano) <= tsNano {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "node lease expired"), 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	sm.updateNodeRecordInShardLocked(shardKey, op, cmd.NodeId, rev, func(n *v1alpha1.NodeRecord) {
		n.ExpiresAtNano = cmd.NewExpiresAtNano
	})
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: cmd.NewExpiresAtNano,
		meshSlot:      slot,
		kind:          expiryNode,
		key:           string(cmd.NodeId),
	})
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: rev,
		NodeId:       bytes.Clone(cmd.NodeId),
	}, slot, nil, []ShardKey{shardKey}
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
