package statemachine

import (
	"bytes"
	"container/heap"
	"encoding/binary"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"z.gfire.dev/supervsr/replication/protocol"
)

// Extendible hash splitting, HardSplitBytes guard, and bounded TTL eviction.

func (sm *StateMachine) insertNodeWithSplitLocked(slot uint32, op protocol.Op, node *v1alpha1.NodeRecord) (ShardKey, v1alpha1.CommandStatus) {
	rt := sm.meshes[slot]
	dir := rt.dirs[DomainNodes]
	for {
		bucket, _ := dir.LookupKey(node.NodeId)
		key := MakeShardKey(DomainNodes, slot, bucket)
		s := sm.mutableNodesShardLocked(key, op)
		nb := s.payload.GetNodesBucket()
		projected := bucketEncodedSize(s.payload) + node.SizeVT() + 8
		if projected <= HardSplitBytes {
			nb.Nodes = append(nb.Nodes, node)
			sort.Slice(nb.Nodes, func(i, j int) bool { return bytes.Compare(nb.Nodes[i].NodeId, nb.Nodes[j].NodeId) < 0 })
			upsertNodeRecordLocked(s, node)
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

	oldShard := sm.mutableNodesShardLocked(oldKey, op)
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

	sibShard := sm.mutableNodesShardLocked(sibKey, op)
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

// runEvictionsLocked pops expired and stale entries from sm.expiries up to
// capCount live evictions and returns staged per-mesh DeltaEvents without
// publishing them so atomic batch rollback cannot leak evicted deltas.
func (sm *StateMachine) runEvictionsLocked(op protocol.Op, tsNano uint64, capCount int) map[uint32][]DeltaEvent {
	if tsNano == 0 || capCount <= 0 {
		return nil
	}
	var eventsByMesh map[uint32][]DeltaEvent
	evicted := 0

	for len(sm.expiries) > 0 && evicted < capCount {
		top := sm.expiries[0]
		if top.expiresAtNano > 0 && uint64(top.expiresAtNano) > tsNano {
			break
		}
		item := heap.Pop(&sm.expiries).(expiryItem)
		didEvict, ev := sm.evictExpiryItemLocked(op, item)
		if !didEvict {
			continue
		}
		evicted++
		if ev != nil {
			if eventsByMesh == nil {
				eventsByMesh = make(map[uint32][]DeltaEvent)
			}
			eventsByMesh[item.meshSlot] = append(eventsByMesh[item.meshSlot], *ev)
		}
	}

	sm.pruneStaleExpiryHeadLocked(tsNano)
	return eventsByMesh
}

func (sm *StateMachine) pruneStaleExpiryHeadLocked(tsNano uint64) {
	// Discard any purely stale entries sitting at the heap top with expiresAt <= tsNano
	// so minExpiryNano reflects only live remaining expiries (preventing PulseNeeded storms).
	for len(sm.expiries) > 0 {
		top := sm.expiries[0]
		if top.expiresAtNano > 0 && uint64(top.expiresAtNano) > tsNano {
			break
		}
		if sm.isExpiryItemLiveLocked(top) {
			break
		}
		heap.Pop(&sm.expiries)
	}
}

func (sm *StateMachine) isExpiryItemLiveLocked(item expiryItem) bool {
	rt := sm.meshes[item.meshSlot]
	if rt == nil {
		return false
	}
	switch item.kind {
	case expiryNode:
		return sm.isNodeExpiryLiveLocked(rt, item)
	case expiryCRL:
		return sm.isCRLExpiryLiveLocked(rt, item)
	case expiryPreAuth:
		return sm.isPreAuthExpiryLiveLocked(rt, item)
	case expiryIdempotency:
		return sm.isIdempotencyExpiryLiveLocked(rt, item)
	case expiryUnsealedSpec:
		return sm.isUnsealedSpecExpiryLiveLocked(item)
	default:
		return false
	}
}

func (sm *StateMachine) isNodeExpiryLiveLocked(rt *meshRuntime, item expiryItem) bool {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(keyBytes)
	n := sm.findNodeInShardLocked(MakeShardKey(DomainNodes, item.meshSlot, bucket), keyBytes)
	return n != nil && !n.Revoked && n.ExpiresAtNano == item.expiresAtNano
}

func (sm *StateMachine) isCRLExpiryLiveLocked(rt *meshRuntime, item expiryItem) bool {
	if len(item.key) < 8 {
		return false
	}
	serial := binary.BigEndian.Uint64([]byte(item.key[:8]))
	nodeID := []byte(item.key[8:])
	bucket, _ := rt.dirs[DomainCRLs].LookupKey([]byte(item.key[:8]))
	s, ok := sm.shards.Get(MakeShardKey(DomainCRLs, item.meshSlot, bucket))
	if !ok || s.payload.GetCrlBucket() == nil {
		return false
	}
	for _, e := range s.payload.GetCrlBucket().Entries {
		if e.CertSerial == serial && bytes.Equal(e.NodeId, nodeID) && e.CertNotAfterUnix*1e9 == item.expiresAtNano {
			return true
		}
	}
	return false
}

func (sm *StateMachine) isPreAuthExpiryLiveLocked(rt *meshRuntime, item expiryItem) bool {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainUsersGroupsAndPreAuth].LookupKey(keyBytes)
	s, ok := sm.shards.Get(MakeShardKey(DomainUsersGroupsAndPreAuth, item.meshSlot, bucket))
	if !ok || s.payload.GetUsersPreAuthBucket() == nil {
		return false
	}
	for _, pk := range s.payload.GetUsersPreAuthBucket().PreAuthKeys {
		if bytes.Equal(pk.KeyHash, keyBytes) && pk.ExpiresAtNano == item.expiresAtNano {
			return true
		}
	}
	return false
}

func (sm *StateMachine) isIdempotencyExpiryLiveLocked(rt *meshRuntime, item expiryItem) bool {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainIdempotencyIndex].LookupKey(keyBytes)
	s, ok := sm.shards.Get(MakeShardKey(DomainIdempotencyIndex, item.meshSlot, bucket))
	if !ok || s.payload.GetIdempotencyBucket() == nil {
		return false
	}
	for _, r := range s.payload.GetIdempotencyBucket().Records {
		if bytes.Equal(r.ClientRequestId, keyBytes) && r.ExpiresAtNano == item.expiresAtNano {
			return true
		}
	}
	return false
}

func (sm *StateMachine) isUnsealedSpecExpiryLiveLocked(item expiryItem) bool {
	meta := sm.getMeshMetaLocked(item.meshSlot)
	if meta == nil {
		return false
	}
	for _, sp := range meta.UnsealedSpecs {
		if unsealedSpecKey(sp.Kind, sp.TargetId, sp.SerialOrEpoch) == item.key && sp.ExpiresAtNano == item.expiresAtNano {
			return true
		}
	}
	return false
}

func (sm *StateMachine) evictExpiryItemLocked(op protocol.Op, item expiryItem) (bool, *DeltaEvent) {
	rt := sm.meshes[item.meshSlot]
	if rt == nil {
		return false, nil
	}
	switch item.kind {
	case expiryNode:
		return sm.evictNodeExpiryLocked(op, rt, item)
	case expiryCRL:
		return sm.evictCRLExpiryLocked(op, rt, item), nil
	case expiryPreAuth:
		return sm.evictPreAuthExpiryLocked(op, rt, item), nil
	case expiryIdempotency:
		return sm.evictIdempotencyExpiryLocked(op, rt, item), nil
	case expiryUnsealedSpec:
		return sm.evictUnsealedSpecExpiryLocked(op, item), nil
	default:
		return false, nil
	}
}

func (sm *StateMachine) evictNodeExpiryLocked(op protocol.Op, rt *meshRuntime, item expiryItem) (bool, *DeltaEvent) {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(keyBytes)
	k := MakeShardKey(DomainNodes, item.meshSlot, bucket)
	s, ok := sm.shards.Get(k)
	if !ok || s.payload.GetNodesBucket() == nil {
		return false, nil
	}
	if !hasMatchingLiveNode(s.payload.GetNodesBucket().Nodes, keyBytes, item.expiresAtNano) {
		return false, nil
	}
	ms := sm.mutableNodesShardLocked(k, op)
	nodes := ms.payload.GetNodesBucket().Nodes
	keep := make([]*v1alpha1.NodeRecord, 0, len(nodes)-1)
	var evictedNode, remainingSameID *v1alpha1.NodeRecord
	for _, n := range nodes {
		if bytes.Equal(n.NodeId, keyBytes) && !n.Revoked && n.ExpiresAtNano == item.expiresAtNano {
			evictedNode = n
			continue
		}
		if bytes.Equal(n.NodeId, keyBytes) {
			remainingSameID = n
		}
		keep = append(keep, n)
	}
	if evictedNode == nil {
		return false, nil
	}
	releaseNodeIPs(rt, evictedNode)
	ms.payload.GetNodesBucket().Nodes = keep
	if remainingSameID != nil {
		upsertNodeRecordLocked(ms, remainingSameID)
	} else {
		deleteRecordLocked(ms, string(evictedNode.NodeId))
	}
	return true, &DeltaEvent{
		Kind:           DeltaNodeRemoved,
		EntityID:       bytes.Clone(evictedNode.NodeId),
		BucketShardKey: k,
	}
}

func hasMatchingLiveNode(nodes []*v1alpha1.NodeRecord, nodeID []byte, expiresAt int64) bool {
	for _, n := range nodes {
		if bytes.Equal(n.NodeId, nodeID) {
			return !n.Revoked && n.ExpiresAtNano == expiresAt
		}
	}
	return false
}

func releaseNodeIPs(rt *meshRuntime, n *v1alpha1.NodeRecord) {
	if n.MeshIpv4 != "" {
		delete(rt.usedIPv4, n.MeshIpv4)
	}
	if n.MeshIpv6 != "" {
		delete(rt.usedIPv6, n.MeshIpv6)
	}
}

func (sm *StateMachine) evictCRLExpiryLocked(op protocol.Op, rt *meshRuntime, item expiryItem) bool {
	if len(item.key) < 8 {
		return false
	}
	serial := binary.BigEndian.Uint64([]byte(item.key[:8]))
	nodeID := []byte(item.key[8:])
	bucket, _ := rt.dirs[DomainCRLs].LookupKey([]byte(item.key[:8]))
	k := MakeShardKey(DomainCRLs, item.meshSlot, bucket)
	s, ok := sm.shards.Get(k)
	if !ok || s.payload.GetCrlBucket() == nil {
		return false
	}
	keep, remainingDup, removed := filterExpiredCRLEntries(s.payload.GetCrlBucket().Entries, serial, nodeID, item.expiresAtNano)
	if !removed {
		return false
	}
	if len(keep) == 0 {
		sm.deleteShardLocked(k, op)
		return true
	}
	ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_CrlBucket{CrlBucket: &v1alpha1.CRLBucketShard{}}}
	})
	ms.payload.GetCrlBucket().Entries = keep
	if remainingDup != nil {
		upsertCRLRecordLocked(ms, remainingDup)
	} else {
		deleteRecordLocked(ms, crlRecordKey(serial, nodeID))
	}
	return true
}

func filterExpiredCRLEntries(
	entries []*v1alpha1.RevokedCertEntry,
	serial uint64,
	nodeID []byte,
	expiresAtNano int64,
) ([]*v1alpha1.RevokedCertEntry, *v1alpha1.RevokedCertEntry, bool) {
	var keep []*v1alpha1.RevokedCertEntry
	var remainingDup *v1alpha1.RevokedCertEntry
	removed := false
	for _, e := range entries {
		if !removed && e.CertSerial == serial && bytes.Equal(e.NodeId, nodeID) && e.CertNotAfterUnix*1e9 == expiresAtNano {
			removed = true
			continue
		}
		if e.CertSerial == serial && bytes.Equal(e.NodeId, nodeID) {
			remainingDup = e
		}
		keep = append(keep, e)
	}
	return keep, remainingDup, removed
}

func (sm *StateMachine) evictPreAuthExpiryLocked(op protocol.Op, rt *meshRuntime, item expiryItem) bool {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainUsersGroupsAndPreAuth].LookupKey(keyBytes)
	k := MakeShardKey(DomainUsersGroupsAndPreAuth, item.meshSlot, bucket)
	s, ok := sm.shards.Get(k)
	if !ok || s.payload.GetUsersPreAuthBucket() == nil {
		return false
	}
	pks := s.payload.GetUsersPreAuthBucket().PreAuthKeys
	keep := make([]*v1alpha1.PreAuthKeyRecord, 0, len(pks))
	removed := false
	for _, pk := range pks {
		if !removed && bytes.Equal(pk.KeyHash, keyBytes) && pk.ExpiresAtNano == item.expiresAtNano {
			removed = true
			continue
		}
		keep = append(keep, pk)
	}
	if !removed {
		return false
	}
	if len(keep) == 0 && len(s.payload.GetUsersPreAuthBucket().Users) == 0 {
		sm.deleteShardLocked(k, op)
		return true
	}
	ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_UsersPreAuthBucket{UsersPreAuthBucket: &v1alpha1.UsersPreAuthBucketShard{}}}
	})
	ms.payload.GetUsersPreAuthBucket().PreAuthKeys = keep
	deleteRecordLocked(ms, "k:"+string(keyBytes))
	return true
}

func (sm *StateMachine) evictIdempotencyExpiryLocked(op protocol.Op, rt *meshRuntime, item expiryItem) bool {
	keyBytes := []byte(item.key)
	bucket, _ := rt.dirs[DomainIdempotencyIndex].LookupKey(keyBytes)
	k := MakeShardKey(DomainIdempotencyIndex, item.meshSlot, bucket)
	s, ok := sm.shards.Get(k)
	if !ok || s.payload.GetIdempotencyBucket() == nil {
		return false
	}
	recs := s.payload.GetIdempotencyBucket().Records
	keep := make([]*v1alpha1.IdempotencyRecord, 0, len(recs))
	removed := false
	for _, r := range recs {
		if !removed && bytes.Equal(r.ClientRequestId, keyBytes) && r.ExpiresAtNano == item.expiresAtNano {
			removed = true
			continue
		}
		keep = append(keep, r)
	}
	if !removed {
		return false
	}
	if len(keep) == 0 {
		sm.deleteShardLocked(k, op)
		return true
	}
	ms := sm.mutableShardLocked(k, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_IdempotencyBucket{IdempotencyBucket: &v1alpha1.IdempotencyBucketShard{}}}
	})
	ms.payload.GetIdempotencyBucket().Records = keep
	deleteRecordLocked(ms, string(keyBytes))
	return true
}

func (sm *StateMachine) evictUnsealedSpecExpiryLocked(op protocol.Op, item expiryItem) bool {
	meta := sm.getMeshMetaLocked(item.meshSlot)
	if meta == nil || len(meta.UnsealedSpecs) == 0 {
		return false
	}
	if !sm.isUnsealedSpecExpiryLiveLocked(item) {
		return false
	}
	mm := sm.mutableMeshMetaLocked(item.meshSlot, op)
	keep := make([]*v1alpha1.UnsealedSpec, 0, len(mm.UnsealedSpecs)-1)
	removed := false
	for _, sp := range mm.UnsealedSpecs {
		if !removed && unsealedSpecKey(sp.Kind, sp.TargetId, sp.SerialOrEpoch) == item.key && sp.ExpiresAtNano == item.expiresAtNano {
			removed = true
			continue
		}
		keep = append(keep, sp)
	}
	if !removed {
		return false
	}
	mm.UnsealedSpecs = keep
	return true
}
