package statemachine

import (
	"bytes"
	"fmt"
	"slices"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"z.gfire.dev/supervsr/replication/protocol"
)

// Read-side accessors for ConnectRPC and signing workers.

// PendingSpec pairs a mesh ID with an unsealed Phase-1 spec.
type PendingSpec struct {
	MeshID string
	Spec   *v1alpha1.UnsealedSpec
}

func (sm *StateMachine) lookupMeshSlotAndRuntimeLocked(meshID string) (uint32, *meshRuntime, bool) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return 0, nil, false
	}
	return slot, sm.meshes[slot], true
}

// MeshSnapshot returns the latest immutable MeshReadSnapshot for meshID.
func (sm *StateMachine) MeshSnapshot(meshID string) *MeshReadSnapshot {
	sm.mu.Lock()
	_, rt, _ := sm.lookupMeshSlotAndRuntimeLocked(meshID)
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
	if _, rt, ok := sm.lookupMeshSlotAndRuntimeLocked(meshID); ok && rt != nil {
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
	for _, slot := range sm.sortedMeshSlotsLocked() {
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

// MeshMeta returns a cloned copy of Domain 1 MeshMetaAndPolicyShard for meshID.
func (sm *StateMachine) MeshMeta(meshID string) *v1alpha1.MeshMetaAndPolicyShard {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	slot, _, ok := sm.lookupMeshSlotAndRuntimeLocked(meshID)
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
	slot, _, ok := sm.lookupMeshSlotAndRuntimeLocked(meshID)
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
	slot, rt, ok := sm.lookupMeshSlotAndRuntimeLocked(meshID)
	if !ok || rt == nil || len(nodeID) == 0 {
		return nil
	}
	bucket, _ := rt.dirs[DomainNodes].LookupKey(nodeID)
	n := sm.findNodeInShardLocked(MakeShardKey(DomainNodes, slot, bucket), nodeID)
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
	slot, rt, ok := sm.lookupMeshSlotAndRuntimeLocked(meshID)
	if !ok || rt == nil {
		return false
	}
	if sm.isNodeRevokedLocked(slot, rt, nodeID) {
		return true
	}
	if sm.isCertRevokedInCRLBucketsLocked(slot, serial, nodeID) {
		return true
	}
	return sm.isCertRevokedInSealedCRLLocked(slot, serial, nodeID)
}

func (sm *StateMachine) isNodeRevokedLocked(slot uint32, rt *meshRuntime, nodeID []byte) bool {
	if len(nodeID) == 0 {
		return false
	}
	bucket, _ := rt.dirs[DomainNodes].LookupKey(nodeID)
	n := sm.findNodeInShardLocked(MakeShardKey(DomainNodes, slot, bucket), nodeID)
	return n != nil && n.Revoked
}

func (sm *StateMachine) isCertRevokedInCRLBucketsLocked(slot uint32, serial uint64, nodeID []byte) bool {
	for _, k := range sm.meshDomainKeysLocked(slot, DomainCRLs) {
		s, ok := sm.shards.Get(k)
		if !ok || s.payload.GetCrlBucket() == nil {
			continue
		}
		if crlEntriesMatch(s.payload.GetCrlBucket().Entries, serial, nodeID) {
			return true
		}
	}
	return false
}

func (sm *StateMachine) isCertRevokedInSealedCRLLocked(slot uint32, serial uint64, nodeID []byte) bool {
	meta := sm.getMeshMetaLocked(slot)
	if meta == nil || meta.LatestCrl == nil || len(meta.LatestCrl.BodyBytes) == 0 {
		return false
	}
	var cb v1alpha1.CRLBody
	if err := cb.UnmarshalVT(meta.LatestCrl.BodyBytes); err != nil {
		return false
	}
	return crlEntriesMatch(cb.Entries, serial, nodeID)
}

func crlEntriesMatch(entries []*v1alpha1.RevokedCertEntry, serial uint64, nodeID []byte) bool {
	for _, e := range entries {
		if (serial != 0 && e.CertSerial == serial) || (len(nodeID) > 0 && bytes.Equal(e.NodeId, nodeID)) {
			return true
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
		if err := sm.checkMeshIPUniquenessLocked(slot); err != nil {
			return err
		}
	}
	return nil
}

func (sm *StateMachine) checkMeshIPUniquenessLocked(slot uint32) error {
	v4 := make(map[string]string)
	v6 := make(map[string]string)
	for _, n := range sm.collectMeshNodesLocked(slot) {
		if n.Revoked {
			continue
		}
		id := string(n.NodeId)
		if err := claimUniqueIP(v4, n.MeshIpv4, id, "IPv4", slot); err != nil {
			return err
		}
		if err := claimUniqueIP(v6, n.MeshIpv6, id, "IPv6", slot); err != nil {
			return err
		}
	}
	return nil
}

func claimUniqueIP(used map[string]string, ip, nodeID, family string, slot uint32) error {
	if ip == "" {
		return nil
	}
	if prev, dup := used[ip]; dup && prev != nodeID {
		return fmt.Errorf("duplicate %s %s in meshSlot %d", family, ip, slot)
	}
	used[ip] = nodeID
	return nil
}

// ShardCount returns the total number of shards currently stored.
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
	slices.Sort(slots)
	return slots
}
