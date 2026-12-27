package statemachine

import (
	"bytes"
	"encoding/binary"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"z.gfire.dev/supervsr/replication/protocol"
)

// Shard access, lookup, snapshot publication, secondary index rebuild, and record-tree helpers.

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

func (sm *StateMachine) mutableNodesShardLocked(key ShardKey, op protocol.Op) *shard {
	return sm.mutableShardLocked(key, op, func() *v1alpha1.ShardPayload {
		return &v1alpha1.ShardPayload{Payload: &v1alpha1.ShardPayload_NodesBucket{NodesBucket: &v1alpha1.NodesBucketShard{}}}
	})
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

// peekBatchRevisionLocked returns the MeshRevision that mutations in the
// current batch will assign to mesh slot without mutating state yet.
func (sm *StateMachine) peekBatchRevisionLocked(slot uint32) uint64 {
	if sm.activeBatchStartRevs != nil {
		if prevRev, existed := sm.activeBatchStartRevs[slot]; existed {
			return prevRev + 1
		}
		if m := sm.getMeshMetaLocked(slot); m != nil && m.MeshRevision > 0 {
			return m.MeshRevision
		}
		return 1
	}
	if m := sm.getMeshMetaLocked(slot); m != nil {
		return m.MeshRevision + 1
	}
	return 1
}

// nextBatchRevisionLocked assigns a single consistent MeshRevision per batch per mesh.
func (sm *StateMachine) nextBatchRevisionLocked(slot uint32, op protocol.Op) uint64 {
	m := sm.mutableMeshMetaLocked(slot, op)
	if sm.activeBatchStartRevs != nil {
		if prevRev, existed := sm.activeBatchStartRevs[slot]; existed {
			target := prevRev + 1
			m.MeshRevision = target
			return target
		}
		if m.MeshRevision == 0 {
			m.MeshRevision = 1
		}
		return m.MeshRevision
	}
	m.MeshRevision++
	return m.MeshRevision
}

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
	upsertIdempotencyRecordLocked(s, rec)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	sm.syncDomainTableLocked(mMeta, DomainIdempotencyIndex, rt.dirs[DomainIdempotencyIndex])
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: expiresAtNano,
		meshSlot:      slot,
		kind:          expiryIdempotency,
		key:           string(reqID),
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
	upsertPreAuthKeyRecordLocked(s, rec)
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

func (sm *StateMachine) collectMeshNodeIdentitiesLocked(slot uint32) []NodeClassIdentity {
	keys := sm.meshDomainKeysLocked(slot, DomainNodes)
	total := 0
	for _, k := range keys {
		if s, ok := sm.shards.Get(k); ok && s.payload.GetNodesBucket() != nil {
			total += len(s.payload.GetNodesBucket().Nodes)
		}
	}
	out := make([]NodeClassIdentity, 0, total)
	for _, k := range keys {
		s, ok := sm.shards.Get(k)
		if !ok || s.payload.GetNodesBucket() == nil {
			continue
		}
		for _, n := range s.payload.GetNodesBucket().Nodes {
			if n.Approved && !n.Revoked {
				out = append(out, NodeClassIdentity{
					NodeID: string(n.NodeId),
					Tags:   n.Tags,
				})
			}
		}
	}
	return out
}

func compileACLFromPolicyIdentities(rev uint64, spec *v1alpha1.MeshPolicySpec, identities []NodeClassIdentity) *SelectorClassTable {
	defaultAllow := false
	var rules []ACLRuleSpec
	if spec != nil {
		defaultAllow = spec.DefaultAction == "allow"
		rules = make([]ACLRuleSpec, 0, len(spec.Rules))
		for _, r := range spec.Rules {
			if r == nil {
				continue
			}
			rules = append(rules, ACLRuleSpec{
				ID:           r.Id,
				SrcSelectors: r.Src,
				DstSelectors: r.Dst,
				Allow:        r.Action == "allow",
			})
		}
	}
	return CompileSelectorClassTable(rev, defaultAllow, rules, identities)
}

func (sm *StateMachine) publishMeshUpdateLocked(
	slot uint32,
	clusterOp uint64,
	events []DeltaEvent,
	dirty map[ShardKey]*BucketSnapshot,
	deleted []ShardKey,
) {
	rt := sm.meshes[slot]
	meta := sm.getMeshMetaLocked(slot)
	if rt == nil || meta == nil {
		return
	}
	prevSnap := rt.snap.Load()
	dirty = sm.populateDirtyEventBucketsLocked(dirty, events, meta.MeshRevision)
	policySpec := decodeMeshPolicySpec(meta)
	classes := prevSnap.PolicyClasses
	if sm.meshNeedsACLRecompileLocked(slot, rt, meta, prevSnap, policySpec, events) {
		classes = compileACLFromPolicyIdentities(meta.CurrentPolicyEpoch, policySpec, sm.collectMeshNodeIdentitiesLocked(slot))
	}
	nextSnap := prevSnap.PublishClone(meta.MeshRevision, clusterOp, dirty, deleted, meta.CurrentPolicyEpoch, classes)
	rt.snap.Store(nextSnap)

	rt.delta.Append(&MeshDelta{
		MeshID:       meta.MeshId,
		MeshSlot:     slot,
		Revision:     meta.MeshRevision,
		ClusterOp:    clusterOp,
		Events:       events,
		DirtyBuckets: nextSnap.BucketVersions,
		EncodedBytes: estimateDeltaBytes(events),
	})
}

func (sm *StateMachine) populateDirtyEventBucketsLocked(
	dirty map[ShardKey]*BucketSnapshot,
	events []DeltaEvent,
	rev uint64,
) map[ShardKey]*BucketSnapshot {
	if dirty == nil {
		dirty = make(map[ShardKey]*BucketSnapshot)
	}
	seenBuckets := make(map[ShardKey]struct{}, len(events))
	for _, ev := range events {
		if ev.BucketShardKey == (ShardKey{}) {
			continue
		}
		if _, dup := seenBuckets[ev.BucketShardKey]; dup {
			continue
		}
		seenBuckets[ev.BucketShardKey] = struct{}{}
		if s, ok := sm.shards.Get(ev.BucketShardKey); ok {
			wire, _ := encodeShardPayload(s.payload)
			dirty[ev.BucketShardKey] = &BucketSnapshot{
				Key:              ev.BucketShardKey,
				Domain:           s.domain,
				Revision:         rev,
				Records:          s.records.Clone(),
				EncodedWireChunk: wire,
			}
		}
	}
	return dirty
}

func decodeMeshPolicySpec(meta *v1alpha1.MeshMetaAndPolicyShard) *v1alpha1.MeshPolicySpec {
	if meta.SealedPolicy == nil || len(meta.SealedPolicy.BodyBytes) == 0 {
		return nil
	}
	var pb v1alpha1.PolicyEpochBody
	if err := pb.UnmarshalVT(meta.SealedPolicy.BodyBytes); err != nil {
		return nil
	}
	return pb.Policy
}

func (sm *StateMachine) meshNeedsACLRecompileLocked(
	slot uint32,
	rt *meshRuntime,
	meta *v1alpha1.MeshMetaAndPolicyShard,
	prevSnap *MeshReadSnapshot,
	policySpec *v1alpha1.MeshPolicySpec,
	events []DeltaEvent,
) bool {
	classes := prevSnap.PolicyClasses
	if classes == nil || prevSnap.PolicyRevision != meta.CurrentPolicyEpoch {
		return true
	}
	fastPathEligible := policySpec == nil && !classes.DefaultAllow && len(classes.singletonNodes) == 0
	for _, ev := range events {
		if sm.eventNeedsACLRecompileLocked(slot, rt, classes, fastPathEligible, ev) {
			return true
		}
	}
	return false
}

func (sm *StateMachine) eventNeedsACLRecompileLocked(
	slot uint32,
	rt *meshRuntime,
	classes *SelectorClassTable,
	fastPathEligible bool,
	ev DeltaEvent,
) bool {
	switch ev.Kind {
	case DeltaEndpointsUpdated, DeltaCertSealed, DeltaCRLUpdated:
		return false
	case DeltaNodeAdded, DeltaNodeUpdated:
		if !fastPathEligible {
			return true
		}
		bucket, _ := rt.dirs[DomainNodes].LookupKey(ev.EntityID)
		n := sm.findNodeInShardLocked(MakeShardKey(DomainNodes, slot, bucket), ev.EntityID)
		if n == nil || !n.Approved || n.Revoked {
			return true
		}
		return classes.ClassForNode(NodeClassIdentity{NodeID: string(n.NodeId), Tags: n.Tags}) == 0
	default:
		return true
	}
}

func estimateDeltaBytes(events []DeltaEvent) int {
	estBytes := 64
	for _, ev := range events {
		estBytes += 64 + len(ev.EntityID) + len(ev.Payload)
	}
	return estBytes
}

func (sm *StateMachine) rebuildSecondaryIndexesLocked(preserveDeltaChains bool) {
	prevMeshes := sm.meshes
	sm.meshIDToSlot = make(map[string]uint32)
	sm.meshes = make(map[uint32]*meshRuntime)
	sm.expiries = nil
	sm.formatVersion = CurrentFormatVersion
	sm.nextMeshSlot = 1

	sm.rebuildClusterMetaIndexLocked()
	sm.shards.Ascend(func(k ShardKey, s *shard) bool {
		sm.indexShardLocked(k, s)
		return true
	})
	sm.rebindDeltaChainsLocked(prevMeshes, preserveDeltaChains)

	// Rebuild initial MeshReadSnapshots without appending phantom deltas.
	for _, slot := range sm.sortedMeshSlotsLocked() {
		sm.publishMeshSnapshotOnlyLocked(slot, uint64(sm.lastOp))
	}
	sm.updateMinExpiryLocked()
}

func (sm *StateMachine) rebuildClusterMetaIndexLocked() {
	cm := sm.getClusterMetaLocked()
	if cm == nil {
		return
	}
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

func (sm *StateMachine) indexShardLocked(k ShardKey, s *shard) {
	switch s.domain {
	case DomainMeshMetaAndPolicy:
		sm.indexMeshMetaShardLocked(s.payload.GetMeshMetaAndPolicy())
	case DomainNodes:
		sm.indexNodesShardLocked(k.MeshSlot(), s.payload.GetNodesBucket())
	case DomainCRLs:
		sm.indexCRLShardLocked(k.MeshSlot(), s.payload.GetCrlBucket())
	case DomainUsersGroupsAndPreAuth:
		sm.indexUsersPreAuthShardLocked(k.MeshSlot(), s.payload.GetUsersPreAuthBucket())
	case DomainIdempotencyIndex:
		sm.indexIdempotencyShardLocked(k.MeshSlot(), s.payload.GetIdempotencyBucket())
	}
}

func (sm *StateMachine) indexMeshMetaShardLocked(meta *v1alpha1.MeshMetaAndPolicyShard) {
	if meta == nil {
		return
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
}

func (sm *StateMachine) indexNodesShardLocked(slot uint32, nb *v1alpha1.NodesBucketShard) {
	if nb == nil {
		return
	}
	rt := sm.ensureMeshRuntimeLocked(slot, "")
	for _, n := range nb.Nodes {
		if n.Revoked {
			continue
		}
		if n.MeshIpv4 != "" {
			rt.usedIPv4[n.MeshIpv4] = string(n.NodeId)
		}
		if n.MeshIpv6 != "" {
			rt.usedIPv6[n.MeshIpv6] = string(n.NodeId)
		}
		sm.expiries.pushItem(expiryItem{
			expiresAtNano: n.ExpiresAtNano,
			meshSlot:      slot,
			kind:          expiryNode,
			key:           string(n.NodeId),
		})
	}
}

func (sm *StateMachine) indexCRLShardLocked(slot uint32, cb *v1alpha1.CRLBucketShard) {
	if cb == nil {
		return
	}
	for _, e := range cb.Entries {
		var serialBytes [8]byte
		binary.BigEndian.PutUint64(serialBytes[:], e.CertSerial)
		sm.expiries.pushItem(expiryItem{
			expiresAtNano: e.CertNotAfterUnix * 1e9,
			meshSlot:      slot,
			kind:          expiryCRL,
			key:           string(serialBytes[:]) + string(e.NodeId),
		})
	}
}

func (sm *StateMachine) indexUsersPreAuthShardLocked(slot uint32, ub *v1alpha1.UsersPreAuthBucketShard) {
	if ub == nil {
		return
	}
	for _, pk := range ub.PreAuthKeys {
		sm.expiries.pushItem(expiryItem{
			expiresAtNano: pk.ExpiresAtNano,
			meshSlot:      slot,
			kind:          expiryPreAuth,
			key:           string(pk.KeyHash),
		})
	}
}

func (sm *StateMachine) indexIdempotencyShardLocked(slot uint32, ib *v1alpha1.IdempotencyBucketShard) {
	if ib == nil {
		return
	}
	for _, r := range ib.Records {
		sm.expiries.pushItem(expiryItem{
			expiresAtNano: r.ExpiresAtNano,
			meshSlot:      slot,
			kind:          expiryIdempotency,
			key:           string(r.ClientRequestId),
		})
	}
}

func (sm *StateMachine) rebindDeltaChainsLocked(prevMeshes map[uint32]*meshRuntime, preserveDeltaChains bool) {
	// Preserve existing DeltaChain pointers on rollback (and wake subscribers via
	// Reset() on removed meshes or full StartOpen rebuilds) so live SyncStream
	// subscribers never block forever on orphaned channels.
	for slot, oldRT := range prevMeshes {
		if oldRT == nil || oldRT.delta == nil {
			continue
		}
		if preserveDeltaChains {
			if newRT, ok := sm.meshes[slot]; ok && newRT != nil {
				newRT.delta = oldRT.delta
				if snap := newRT.snap.Load(); snap != nil {
					snap.DeltaChain = oldRT.delta
				}
				continue
			}
		}
		oldRT.delta.Reset()
	}
}

func (sm *StateMachine) publishMeshSnapshotOnlyLocked(slot uint32, clusterOp uint64) {
	rt := sm.meshes[slot]
	meta := sm.getMeshMetaLocked(slot)
	if rt == nil || meta == nil {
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
	policySpec := decodeMeshPolicySpec(meta)
	classes := compileACLFromPolicyIdentities(meta.CurrentPolicyEpoch, policySpec, sm.collectMeshNodeIdentitiesLocked(slot))
	nextSnap := prevSnap.PublishClone(meta.MeshRevision, clusterOp, dirty, nil, meta.CurrentPolicyEpoch, classes)
	rt.snap.Store(nextSnap)
}

func (sm *StateMachine) updateMinExpiryLocked() {
	sm.minExpiryNano.Store(sm.expiries.peekNano())
}

func upsertRecordLocked(s *shard, key string, val []byte) {
	if s.records == nil {
		s.records = NewCowBTree[string, []byte](compareStrings)
	} else {
		s.records = s.records.Clone()
	}
	s.records.Set(key, val)
}

func deleteRecordLocked(s *shard, key string) {
	if s.records == nil {
		return
	}
	s.records = s.records.Clone()
	s.records.Delete(key)
}

func crlRecordKey(certSerial uint64, nodeID []byte) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], certSerial)
	return string(buf[:]) + string(nodeID)
}

func upsertNodeRecordLocked(s *shard, n *v1alpha1.NodeRecord) {
	if n == nil {
		return
	}
	if raw, err := n.MarshalVT(); err == nil {
		upsertRecordLocked(s, string(n.NodeId), raw)
	}
}

func upsertCRLRecordLocked(s *shard, e *v1alpha1.RevokedCertEntry) {
	if e == nil {
		return
	}
	if raw, err := e.MarshalVT(); err == nil {
		upsertRecordLocked(s, crlRecordKey(e.CertSerial, e.NodeId), raw)
	}
}

func upsertUserRecordLocked(s *shard, u *v1alpha1.UserRecord) {
	if u == nil {
		return
	}
	if raw, err := u.MarshalVT(); err == nil {
		upsertRecordLocked(s, "u:"+u.UserId, raw)
	}
}

func upsertPreAuthKeyRecordLocked(s *shard, pk *v1alpha1.PreAuthKeyRecord) {
	if pk == nil {
		return
	}
	if raw, err := pk.MarshalVT(); err == nil {
		upsertRecordLocked(s, "k:"+string(pk.KeyHash), raw)
	}
}

func upsertIdempotencyRecordLocked(s *shard, r *v1alpha1.IdempotencyRecord) {
	if r == nil {
		return
	}
	if raw, err := r.MarshalVT(); err == nil {
		upsertRecordLocked(s, string(r.ClientRequestId), raw)
	}
}

func buildRecordsTree(dom Domain, p *v1alpha1.ShardPayload) *CowBTree[string, []byte] {
	tr := NewCowBTree[string, []byte](compareStrings)
	if p == nil {
		return tr
	}
	switch dom {
	case DomainNodes:
		fillNodeRecordsTree(tr, p.GetNodesBucket())
	case DomainCRLs:
		fillCRLRecordsTree(tr, p.GetCrlBucket())
	case DomainUsersGroupsAndPreAuth:
		fillUsersPreAuthRecordsTree(tr, p.GetUsersPreAuthBucket())
	case DomainIdempotencyIndex:
		fillIdempotencyRecordsTree(tr, p.GetIdempotencyBucket())
	}
	return tr
}

func fillNodeRecordsTree(tr *CowBTree[string, []byte], nb *v1alpha1.NodesBucketShard) {
	if nb == nil {
		return
	}
	for _, n := range nb.Nodes {
		if raw, err := n.MarshalVT(); err == nil {
			tr.Set(string(n.NodeId), raw)
		}
	}
}

func fillCRLRecordsTree(tr *CowBTree[string, []byte], cb *v1alpha1.CRLBucketShard) {
	if cb == nil {
		return
	}
	for _, e := range cb.Entries {
		if raw, err := e.MarshalVT(); err == nil {
			tr.Set(crlRecordKey(e.CertSerial, e.NodeId), raw)
		}
	}
}

func fillUsersPreAuthRecordsTree(tr *CowBTree[string, []byte], ub *v1alpha1.UsersPreAuthBucketShard) {
	if ub == nil {
		return
	}
	for _, u := range ub.Users {
		if raw, err := u.MarshalVT(); err == nil {
			tr.Set("u:"+u.UserId, raw)
		}
	}
	for _, pk := range ub.PreAuthKeys {
		if raw, err := pk.MarshalVT(); err == nil {
			tr.Set("k:"+string(pk.KeyHash), raw)
		}
	}
}

func fillIdempotencyRecordsTree(tr *CowBTree[string, []byte], ib *v1alpha1.IdempotencyBucketShard) {
	if ib == nil {
		return
	}
	for _, r := range ib.Records {
		if raw, err := r.MarshalVT(); err == nil {
			tr.Set(string(r.ClientRequestId), raw)
		}
	}
}
