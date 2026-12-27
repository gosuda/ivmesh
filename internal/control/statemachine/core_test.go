package statemachine

import (
	"bytes"
	"testing"
	"time"

	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

func TestCowBTreeOrder32CRUDAndSnapshotIsolation(t *testing.T) {
	tr := NewCowBTree[ShardKey, int](CompareShardKey)
	const n = 500
	for i := range n {
		k := MakeShardKey(DomainNodes, 1, uint16(i))
		if _, replaced := tr.Set(k, i); replaced {
			t.Fatalf("unexpected replace for %d", i)
		}
	}
	if tr.Len() != n {
		t.Fatalf("len=%d want %d", tr.Len(), n)
	}
	snap := tr.Clone()
	for i := 0; i < n; i += 2 {
		k := MakeShardKey(DomainNodes, 1, uint16(i))
		tr.Delete(k)
	}
	for i := 1; i < n; i += 2 {
		k := MakeShardKey(DomainNodes, 1, uint16(i))
		tr.Set(k, i*10)
	}
	// Snapshot must remain unchanged.
	if snap.Len() != n {
		t.Fatalf("snapshot len=%d want %d", snap.Len(), n)
	}
	for i := range n {
		k := MakeShardKey(DomainNodes, 1, uint16(i))
		v, ok := snap.Get(k)
		if !ok || v != i {
			t.Fatalf("snapshot mutated at %d: v=%d ok=%v", i, v, ok)
		}
	}
	// Verify ascending iteration on mutated tree.
	var prev ShardKey
	first := true
	count := 0
	tr.Ascend(func(k ShardKey, v int) bool {
		if !first && CompareShardKey(prev, k) >= 0 {
			t.Fatalf("out of order: %s >= %s", prev, k)
		}
		if v != int(k.Bucket())*10 {
			t.Fatalf("bad value at %s: %d", k, v)
		}
		prev = k
		first = false
		count++
		return true
	})
	if count != n/2 {
		t.Fatalf("mutated count=%d want %d", count, n/2)
	}
}

func TestExtendibleDirSplitAndLUT(t *testing.T) {
	dir := NewExtendibleDir()
	if dir.LUTSize() != 1 || dir.Lookup(0xFFFF) != 0 {
		t.Fatalf("bad initial dir")
	}
	assertInitialDirSplit(t, dir)
	assertDirSplitToMaxDepth(t, dir)
	assertDirRebuildMatches(t, dir)
}

func assertInitialDirSplit(t *testing.T, dir *ExtendibleDir) {
	t.Helper()
	sib, d, err := dir.Split(0)
	if err != nil || sib != 1 || d != 1 || dir.LUTSize() != 2 {
		t.Fatalf("split0: sib=%d d=%d lut=%d err=%v", sib, d, dir.LUTSize(), err)
	}
	if dir.Lookup(0) != 0 || dir.Lookup(1) != 1 || dir.Lookup(2) != 0 || dir.Lookup(3) != 1 {
		t.Fatalf("unexpected LSB-first lookup after depth 1")
	}
}

func assertDirSplitToMaxDepth(t *testing.T, dir *ExtendibleDir) {
	t.Helper()
	// Split down to maxDepth == 16 along bucket 0 to verify uint32(1)<<16 shift safety.
	for step := 1; step < MaxExtendibleDepth; step++ {
		sib, d, err := dir.Split(0)
		if err != nil {
			t.Fatalf("split step %d failed: %v", step, err)
		}
		wantSib := uint16(uint32(1) << step)
		if sib != wantSib || int(d) != step+1 {
			t.Fatalf("step %d: sib=%d want=%d d=%d", step, sib, wantSib, d)
		}
	}
	if dir.MaxDepth() != 16 || dir.LUTSize() != 65536 {
		t.Fatalf("maxDepth=%d lut=%d want 16/65536", dir.MaxDepth(), dir.LUTSize())
	}
	if _, _, err := dir.Split(0); err != ErrExtendibleDepthMax {
		t.Fatalf("expected ErrExtendibleDepthMax, got %v", err)
	}
}

func assertDirRebuildMatches(t *testing.T, dir *ExtendibleDir) {
	t.Helper()
	depths := dir.SortedDepths()
	rebuilt, err := NewExtendibleDirFromDepths(depths)
	if err != nil {
		t.Fatalf("rebuild failed: %v", err)
	}
	if rebuilt.LUTSize() != dir.LUTSize() || rebuilt.BucketCount() != dir.BucketCount() {
		t.Fatalf("rebuilt mismatch")
	}
	for i := range 65536 {
		if rebuilt.Lookup(uint16(i)) != dir.Lookup(uint16(i)) {
			t.Fatalf("LUT mismatch at %d", i)
		}
	}
}

func TestBlockIndexAndBlockValueCodecAndValidator(t *testing.T) {
	const blockSize = 512 << 10
	payload := bytes.Repeat([]byte{0xAB}, 137)
	meta, body, err := EncodeBlockValue(blockSize, DomainNodes, BlockFormatVersion, payload)
	if err != nil {
		t.Fatalf("EncodeBlockValue: %v", err)
	}
	dom, ver, got, err := DecodeBlockValue(blockSize, meta, body)
	if err != nil {
		t.Fatalf("DecodeBlockValue: %v", err)
	}
	if dom != DomainNodes || ver != BlockFormatVersion || !bytes.Equal(got, payload) {
		t.Fatalf("decoded mismatch")
	}
	// Corrupt trailing padding byte.
	badBody := append([]byte(nil), body...)
	badBody[len(badBody)-1] = 1
	if _, _, _, err := DecodeBlockValue(blockSize, meta, badBody); err == nil {
		t.Fatal("expected padding validation error")
	}

	leafRef := replication.BlockReference{Address: 10, Checksum: protocol.Checksum{1}}
	entry := DirectoryEntry{
		FirstShardKey:     MakeShardKey(DomainNodes, 1, 0),
		ChildType:         protocol.BlockValue,
		ChildAddress:      leafRef.Address,
		ChildChecksum:     leafRef.Checksum,
		CreatedSnapshotOp: 32,
		ChildBodySize:     uint32(len(body)),
		SubtreeBlockCount: 1,
		RecordCount:       5,
	}
	idxMeta := EncodeBlockIndexMetadata(1, 0, BlockFormatVersion)
	idxBody, err := EncodeBlockIndexBody([]DirectoryEntry{entry})
	if err != nil {
		t.Fatalf("EncodeBlockIndexBody: %v", err)
	}

	validator := NewBlockValidator(blockSize)
	rootRef := replication.BlockReference{Address: 11, Checksum: protocol.Checksum{2}}
	out := make([]replication.BlockRequirement, BlockIndexFanout)

	// Scrub read passes NeededAtCheckpoint == 0.
	count, err := validator.ValidateBlock(replication.BlockValidationInput{
		Reference:          rootRef,
		NeededAtCheckpoint: 0,
		Snapshot:           32,
		Type:               protocol.BlockIndex,
		Metadata:           idxMeta,
		Body:               idxBody,
	}, out)
	if err != nil || count != 1 || out[0].Reference != leafRef {
		t.Fatalf("ValidateBlock scrub: count=%d err=%v", count, err)
	}

	// Non-zero NeededAtCheckpoint rejects snapshot > NeededAtCheckpoint.
	if _, err := validator.ValidateBlock(replication.BlockValidationInput{
		Reference:          rootRef,
		NeededAtCheckpoint: 16,
		Snapshot:           32,
		Type:               protocol.BlockIndex,
		Metadata:           idxMeta,
		Body:               idxBody,
	}, out); err == nil {
		t.Fatal("expected snapshot guard error")
	}
}

func TestDeltaChainEvictionAndReset(t *testing.T) {
	dc := NewDeltaChainWithBounds(4, 1024)
	slow := dc.Cursor()
	for rev := uint64(1); rev <= 6; rev++ {
		dc.Append(&MeshDelta{MeshID: "m1", Revision: rev, EncodedBytes: 100})
	}
	_, _, st := NextDelta(slow, nil)
	if st != DeltaEvicted {
		t.Fatalf("expected DeltaEvicted, got %d", st)
	}
	if _, evicted := dc.CursorForRevision(1); !evicted {
		t.Fatal("expected rev 1 to be evicted")
	}
	cur := dc.Cursor()
	started := make(chan struct{})
	done := make(chan DeltaResult, 1)
	go func() {
		close(started)
		_, _, s := NextDelta(cur, nil)
		done <- s
	}()
	<-started
	dc.Reset()
	if got := <-done; got != DeltaReset {
		t.Fatalf("expected DeltaReset, got %d", got)
	}
}

func TestSelectorClassTableAndMigrationDiff(t *testing.T) {
	rules := []ACLRuleSpec{
		{ID: "api-db", SrcSelectors: []string{"tag:api"}, DstSelectors: []string{"tag:db"}, Allow: true},
	}
	nodes := []NodeClassIdentity{
		{NodeID: "n-api", Tags: []string{"api"}},
		{NodeID: "n-db", Tags: []string{"db"}},
		{NodeID: "n-iso", Tags: []string{"iso"}},
	}
	tbl := CompileSelectorClassTable(1, false, rules, nodes)
	cAPI := tbl.ClassForNode(nodes[0])
	cDB := tbl.ClassForNode(nodes[1])
	cISO := tbl.ClassForNode(nodes[2])
	if cAPI == 0 || cDB == 0 || cISO == 0 {
		t.Fatal("expected non-zero classes")
	}
	diff := tbl.DiffClassMigration(cAPI, cISO)
	if len(diff.RemoveFrom) == 0 || len(diff.AddTo) == 0 {
		t.Fatalf("expected non-empty migration diff, got %+v", diff)
	}
}

func TestStandbyFreshness(t *testing.T) {
	sf := NewStandbyFreshness(5*time.Second, 16)
	snap := replication.ReplicaSnapshot{Status: replication.StatusNormal, CommitMin: 10, CommitMax: 12}
	metrics := replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0}
	if sf.IsFresh(snap, metrics, 1_000_000_000, false) {
		t.Fatal("expected stale before any primary frame")
	}
	sf.ObservePrimaryMono(1_000_000_000)
	if !sf.IsFresh(snap, metrics, 2_000_000_000, false) {
		t.Fatal("expected fresh within lag window")
	}
	if sf.IsFresh(snap, metrics, 7_000_000_000, false) {
		t.Fatal("expected stale past 5s lag")
	}
	metrics.FaultDetectorLevel = 1
	if sf.IsFresh(snap, metrics, 2_000_000_000, false) {
		t.Fatal("expected stale when FaultDetectorLevel != 0")
	}
}
