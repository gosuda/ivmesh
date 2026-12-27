package statemachine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

const (
	// BlockIndexFanout is the maximum child fan-out (F=16) for bounded-fanout
	// CoW BlockIndex nodes, keeping ValidateBlock strictly within targetCapacity.
	BlockIndexFanout = 16

	// BlockIndexKeySize is the 64-bit ShardKey size in bytes.
	BlockIndexKeySize = 8

	// DirectoryEntrySize is the fixed binary size of one BlockIndex entry.
	DirectoryEntrySize = 56

	// BlockValueStride is the fixed alignment stride for BlockValue payloads.
	BlockValueStride = 64

	// BlockFormatVersion is the current on-disk block layout version.
	BlockFormatVersion = uint8(1)

	// MinSupportedBlockFormatVersion / MaxSupportedBlockFormatVersion gate reads.
	MinSupportedBlockFormatVersion = uint8(1)
	MaxSupportedBlockFormatVersion = uint8(1)

	// HardSplitBytes is the bucket encoded-size threshold triggering loop splits.
	HardSplitBytes = 491_520

	// ProactiveSplitPercent triggers proactive splits on touched buckets.
	ProactiveSplitPercent = 75

	// MaxProactiveSplitsPerCommit caps proactive splits per Commit.
	MaxProactiveSplitsPerCommit = 2

	// MinRetainedValidatorRoots is the minimum LRU root count for production validators.
	MinRetainedValidatorRoots = 4
)

var (
	ErrInvalidBlockFormat = errors.New("statemachine: invalid block format")
	ErrUnknownBlockRef    = errors.New("statemachine: unknown block reference")
)

// DirectoryEntry is a 56-byte sorted record inside a BlockIndex body.
type DirectoryEntry struct {
	FirstShardKey     ShardKey
	ChildType         protocol.BlockType
	ChildAddress      uint64
	ChildChecksum     protocol.Checksum
	CreatedSnapshotOp uint64
	ChildBodySize     uint32
	SubtreeBlockCount uint32
	RecordCount       uint32
}

// Reference returns the BlockReference corresponding to e.
func (e DirectoryEntry) Reference() replication.BlockReference {
	return replication.BlockReference{
		Address:  e.ChildAddress,
		Checksum: e.ChildChecksum,
	}
}

// Requirement returns the BlockRequirement for validating or repairing e.
func (e DirectoryEntry) Requirement() replication.BlockRequirement {
	return replication.BlockRequirement{
		Reference:     e.Reference(),
		Type:          e.ChildType,
		Snapshot:      e.CreatedSnapshotOp,
		SnapshotExact: true,
		BodySize:      e.ChildBodySize,
	}
}

// EncodeBlockIndexMetadata builds the 96-byte metadata header for a BlockIndex.
func EncodeBlockIndexMetadata(values uint32, treeLevel, formatVersion uint8) [96]byte {
	var m [96]byte
	binary.LittleEndian.PutUint32(m[0:4], values)
	binary.LittleEndian.PutUint32(m[4:8], BlockIndexFanout)
	binary.LittleEndian.PutUint32(m[8:12], BlockIndexKeySize)
	m[12] = treeLevel
	m[13] = formatVersion
	return m
}

// DecodeBlockIndexMetadata validates and decodes a 96-byte BlockIndex metadata header.
func DecodeBlockIndexMetadata(m [96]byte) (values uint32, treeLevel, formatVersion uint8, err error) {
	values = binary.LittleEndian.Uint32(m[0:4])
	maximum := binary.LittleEndian.Uint32(m[4:8])
	keySize := binary.LittleEndian.Uint32(m[8:12])
	treeLevel = m[12]
	formatVersion = m[13]
	if values == 0 || values > BlockIndexFanout || maximum != BlockIndexFanout || keySize != BlockIndexKeySize {
		return 0, 0, 0, fmt.Errorf("%w: bad BlockIndex header values=%d max=%d keySize=%d", ErrInvalidBlockFormat, values, maximum, keySize)
	}
	if treeLevel > 3 {
		return 0, 0, 0, fmt.Errorf("%w: bad treeLevel %d", ErrInvalidBlockFormat, treeLevel)
	}
	if formatVersion < MinSupportedBlockFormatVersion || formatVersion > MaxSupportedBlockFormatVersion {
		return 0, 0, 0, fmt.Errorf("%w: unsupported BlockIndex formatVersion %d", ErrInvalidBlockFormat, formatVersion)
	}
	if !allZeroBytes(m[14:]) {
		return 0, 0, 0, fmt.Errorf("%w: non-zero BlockIndex reserved metadata", ErrInvalidBlockFormat)
	}
	return values, treeLevel, formatVersion, nil
}

// EncodeBlockIndexBody serializes sorted DirectoryEntry records into values*56 bytes.
func EncodeBlockIndexBody(entries []DirectoryEntry) ([]byte, error) {
	if len(entries) == 0 || len(entries) > BlockIndexFanout {
		return nil, fmt.Errorf("%w: entry count %d out of [1,%d]", ErrInvalidBlockFormat, len(entries), BlockIndexFanout)
	}
	buf := make([]byte, len(entries)*DirectoryEntrySize)
	var prevKey ShardKey
	for i, e := range entries {
		if i > 0 && CompareShardKey(prevKey, e.FirstShardKey) >= 0 {
			return nil, fmt.Errorf("%w: BlockIndex entries not strictly sorted at %d", ErrInvalidBlockFormat, i)
		}
		prevKey = e.FirstShardKey
		off := i * DirectoryEntrySize
		copy(buf[off:off+8], e.FirstShardKey[:])
		buf[off+8] = byte(e.ChildType)
		// off+9..off+12 reserved zeros
		binary.LittleEndian.PutUint64(buf[off+12:off+20], e.ChildAddress)
		copy(buf[off+20:off+36], e.ChildChecksum[:])
		binary.LittleEndian.PutUint64(buf[off+36:off+44], e.CreatedSnapshotOp)
		binary.LittleEndian.PutUint32(buf[off+44:off+48], e.ChildBodySize)
		binary.LittleEndian.PutUint32(buf[off+48:off+52], e.SubtreeBlockCount)
		binary.LittleEndian.PutUint32(buf[off+52:off+56], e.RecordCount)
	}
	return buf, nil
}

// DecodeBlockIndexBody parses and strictly validates a BlockIndex body.
func DecodeBlockIndexBody(body []byte, values uint32, treeLevel uint8) ([]DirectoryEntry, error) {
	expectedLen := int(values) * DirectoryEntrySize
	if len(body) != expectedLen || values == 0 || values > BlockIndexFanout {
		return nil, fmt.Errorf("%w: BlockIndex body len %d != %d", ErrInvalidBlockFormat, len(body), expectedLen)
	}
	expectedChildType := protocol.BlockIndex
	if treeLevel == 0 {
		expectedChildType = protocol.BlockValue
	}
	entries := make([]DirectoryEntry, values)
	for i := range entries {
		off := i * DirectoryEntrySize
		var e DirectoryEntry
		copy(e.FirstShardKey[:], body[off:off+8])
		e.ChildType = protocol.BlockType(body[off+8])
		if !allZeroBytes(body[off+9 : off+12]) {
			return nil, fmt.Errorf("%w: non-zero DirectoryEntry reserved bytes", ErrInvalidBlockFormat)
		}
		e.ChildAddress = binary.LittleEndian.Uint64(body[off+12 : off+20])
		copy(e.ChildChecksum[:], body[off+20:off+36])
		e.CreatedSnapshotOp = binary.LittleEndian.Uint64(body[off+36 : off+44])
		e.ChildBodySize = binary.LittleEndian.Uint32(body[off+44 : off+48])
		e.SubtreeBlockCount = binary.LittleEndian.Uint32(body[off+48 : off+52])
		e.RecordCount = binary.LittleEndian.Uint32(body[off+52 : off+56])

		if !e.FirstShardKey.Valid() {
			return nil, fmt.Errorf("%w: invalid FirstShardKey %s", ErrInvalidBlockFormat, e.FirstShardKey)
		}
		if e.ChildType != expectedChildType {
			return nil, fmt.Errorf("%w: child type %d != expected %d for treeLevel %d", ErrInvalidBlockFormat, e.ChildType, expectedChildType, treeLevel)
		}
		if e.ChildAddress == 0 || e.ChildChecksum.IsZero() || e.CreatedSnapshotOp == 0 || e.ChildBodySize == 0 {
			return nil, fmt.Errorf("%w: invalid DirectoryEntry ref/snapshot/size", ErrInvalidBlockFormat)
		}
		if i > 0 && CompareShardKey(entries[i-1].FirstShardKey, e.FirstShardKey) >= 0 {
			return nil, fmt.Errorf("%w: DirectoryEntry keys not strictly ascending", ErrInvalidBlockFormat)
		}
		entries[i] = e
	}
	return entries, nil
}

// BlockValueMaxCount computes maximum stride-64 slots fitting in blockSize.
func BlockValueMaxCount(blockSize uint64) uint32 {
	if blockSize <= protocol.HeaderSize {
		return 0
	}
	return uint32((blockSize - protocol.HeaderSize) / BlockValueStride)
}

// EncodeBlockValue encodes a canonical ShardPayload into a stride-64 padded
// BlockValue body and 96-byte metadata header.
func EncodeBlockValue(blockSize uint64, domain Domain, formatVersion uint8, payload []byte) ([96]byte, []byte, error) {
	maxCount := BlockValueMaxCount(blockSize)
	total := uint64(4) + uint64(len(payload))
	count := uint32((total + BlockValueStride - 1) / BlockValueStride)
	if count == 0 {
		count = 1
	}
	if maxCount == 0 || count > maxCount {
		return [96]byte{}, nil, fmt.Errorf("%w: BlockValue payload %d exceeds blockSize %d", ErrInvalidBlockFormat, len(payload), blockSize)
	}
	var m [96]byte
	binary.LittleEndian.PutUint32(m[0:4], maxCount)
	binary.LittleEndian.PutUint32(m[4:8], count)
	binary.LittleEndian.PutUint32(m[8:12], BlockValueStride)
	m[12] = byte(domain)
	m[13] = formatVersion

	body := make([]byte, int(count)*BlockValueStride)
	binary.LittleEndian.PutUint32(body[0:4], uint32(len(payload)))
	copy(body[4:4+len(payload)], payload)
	return m, body, nil
}

// DecodeBlockValue validates metadata, stride padding, and extracts the payload.
func DecodeBlockValue(blockSize uint64, m [96]byte, body []byte) (Domain, uint8, []byte, error) {
	expectedMax := BlockValueMaxCount(blockSize)
	maximum := binary.LittleEndian.Uint32(m[0:4])
	count := binary.LittleEndian.Uint32(m[4:8])
	valueSize := binary.LittleEndian.Uint32(m[8:12])
	domain := Domain(m[12])
	formatVersion := m[13]

	if expectedMax == 0 || maximum != expectedMax || count == 0 || count > maximum || valueSize != BlockValueStride {
		return 0, 0, nil, fmt.Errorf("%w: bad BlockValue header max=%d (want %d) count=%d stride=%d", ErrInvalidBlockFormat, maximum, expectedMax, count, valueSize)
	}
	if domain > DomainIdempotencyIndex {
		return 0, 0, nil, fmt.Errorf("%w: bad BlockValue domain %d", ErrInvalidBlockFormat, domain)
	}
	if formatVersion < MinSupportedBlockFormatVersion || formatVersion > MaxSupportedBlockFormatVersion {
		return 0, 0, nil, fmt.Errorf("%w: unsupported BlockValue formatVersion %d", ErrInvalidBlockFormat, formatVersion)
	}
	if !allZeroBytes(m[14:]) {
		return 0, 0, nil, fmt.Errorf("%w: non-zero BlockValue reserved metadata", ErrInvalidBlockFormat)
	}
	if len(body) != int(count)*BlockValueStride {
		return 0, 0, nil, fmt.Errorf("%w: BlockValue body len %d != %d", ErrInvalidBlockFormat, len(body), int(count)*BlockValueStride)
	}
	protoLen := binary.LittleEndian.Uint32(body[0:4])
	total := uint64(4) + uint64(protoLen)
	if total > uint64(len(body)) {
		return 0, 0, nil, fmt.Errorf("%w: protoLen %d overflows body %d", ErrInvalidBlockFormat, protoLen, len(body))
	}
	expectedCount := uint32((total + BlockValueStride - 1) / BlockValueStride)
	if expectedCount == 0 {
		expectedCount = 1
	}
	if count != expectedCount {
		return 0, 0, nil, fmt.Errorf("%w: BlockValue count %d != expected %d for protoLen %d", ErrInvalidBlockFormat, count, expectedCount, protoLen)
	}
	if !allZeroBytes(body[total:]) {
		return 0, 0, nil, fmt.Errorf("%w: non-zero BlockValue padding", ErrInvalidBlockFormat)
	}
	payload := make([]byte, protoLen)
	copy(payload, body[4:4+protoLen])
	return domain, formatVersion, payload, nil
}

func allZeroBytes(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

// BlockValidator implements replication.BlockValidator using a thread-safe
// content-addressed edge graph (childrenByRef). In shared simulation mode
// (noPrune == true), childrenByRef is never pruned so paused replicas never
// lose ResolveBlock metadata before state syncing.
type BlockValidator struct {
	blockSize uint64
	noPrune   bool
	maxRoots  int

	mu            sync.Mutex
	childrenByRef map[replication.BlockReference][]replication.BlockRequirement
	retainedRoots []replication.BlockReference // LRU order: oldest at 0, newest at end
	addrMaps      map[replication.BlockReference]map[uint64]replication.BlockRequirement
}

// BlockValidatorOption configures a BlockValidator.
type BlockValidatorOption func(*BlockValidator)

// WithNoPrune disables pruning of childrenByRef (used when sim.Cluster shares
// a single validator across up to 12 replicas).
func WithNoPrune(noPrune bool) BlockValidatorOption {
	return func(v *BlockValidator) { v.noPrune = noPrune }
}

// WithRetainedRoots sets the production LRU root retention limit (floor 4).
func WithRetainedRoots(n int) BlockValidatorOption {
	return func(v *BlockValidator) {
		if n < MinRetainedValidatorRoots {
			n = MinRetainedValidatorRoots
		}
		v.maxRoots = n
	}
}

// NewBlockValidator constructs a content-addressed BlockValidator for blockSize.
func NewBlockValidator(blockSize uint64, opts ...BlockValidatorOption) *BlockValidator {
	v := &BlockValidator{
		blockSize:     blockSize,
		maxRoots:      MinRetainedValidatorRoots,
		childrenByRef: make(map[replication.BlockReference][]replication.BlockRequirement),
		addrMaps:      make(map[replication.BlockReference]map[uint64]replication.BlockRequirement),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

// RecordEdges records the outgoing child edges for a BlockIndex reference.
// Called by both ValidateBlock and StartOpen.
func (v *BlockValidator) RecordEdges(parent replication.BlockReference, children []replication.BlockRequirement) {
	if parent.Address == 0 || parent.Checksum.IsZero() {
		return
	}
	cp := make([]replication.BlockRequirement, len(children))
	copy(cp, children)
	v.mu.Lock()
	v.childrenByRef[parent] = cp
	// Invalidate cached address maps since a new edge appeared.
	clear(v.addrMaps)
	v.mu.Unlock()
}

// PinRoot pins root in the retained-root LRU (and prunes unreachable edges when
// not in noPrune mode).
func (v *BlockValidator) PinRoot(root replication.BlockReference) {
	if root.Address == 0 || root.Checksum.IsZero() {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pinRootLocked(root)
}

func (v *BlockValidator) pinRootLocked(root replication.BlockReference) {
	for i, r := range v.retainedRoots {
		if r == root {
			// Move to newest position.
			copy(v.retainedRoots[i:], v.retainedRoots[i+1:])
			v.retainedRoots[len(v.retainedRoots)-1] = root
			return
		}
	}
	v.retainedRoots = append(v.retainedRoots, root)
	if v.noPrune || len(v.retainedRoots) <= v.maxRoots {
		return
	}
	for len(v.retainedRoots) > v.maxRoots {
		evicted := v.retainedRoots[0]
		v.retainedRoots = v.retainedRoots[1:]
		delete(v.addrMaps, evicted)
	}
	v.pruneUnreachableLocked()
}

func (v *BlockValidator) pruneUnreachableLocked() {
	keep := make(map[replication.BlockReference]struct{}, len(v.childrenByRef))
	stack := make([]replication.BlockReference, 0, len(v.retainedRoots))
	stack = append(stack, v.retainedRoots...)
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, seen := keep[cur]; seen {
			continue
		}
		keep[cur] = struct{}{}
		for _, child := range v.childrenByRef[cur] {
			if _, seen := keep[child.Reference]; !seen {
				stack = append(stack, child.Reference)
			}
		}
	}
	for ref := range v.childrenByRef {
		if _, ok := keep[ref]; !ok {
			delete(v.childrenByRef, ref)
		}
	}
}

// CheckpointRoot validates manifest shape and returns the Root BlockIndex requirement.
func (v *BlockValidator) CheckpointRoot(checkpoint replication.CheckpointState) (replication.BlockRequirement, error) {
	if checkpoint.ManifestBlockCount != 0 ||
		checkpoint.OldestManifestAddress != 0 ||
		checkpoint.NewestManifestAddress != 0 ||
		!checkpoint.OldestManifestChecksum.IsZero() ||
		!checkpoint.NewestManifestChecksum.IsZero() {
		return replication.BlockRequirement{}, ErrInvalidBlockFormat
	}
	ref := replication.BlockReference{
		Address:  checkpoint.SnapshotRootAddress,
		Checksum: checkpoint.SnapshotRootChecksum,
	}
	if checkpoint.SnapshotRootAddress == 0 {
		if !checkpoint.SnapshotRootChecksum.IsZero() {
			return replication.BlockRequirement{}, ErrInvalidBlockFormat
		}
		return replication.BlockRequirement{}, nil
	}
	if ref.Checksum.IsZero() || checkpoint.PrepareOp() == 0 || uint64(checkpoint.PrepareOp()) == ^uint64(0) {
		return replication.BlockRequirement{}, ErrInvalidBlockFormat
	}
	v.PinRoot(ref)
	return replication.BlockRequirement{
		Reference:     ref,
		Type:          protocol.BlockIndex,
		Snapshot:      uint64(checkpoint.PrepareOp()),
		SnapshotExact: true,
		BodySize:      0,
	}, nil
}

// ResolveBlock resolves the Root BlockIndex, any reachable internal or leaf
// block via childrenByRef, or single-block trailer last addresses.
func (v *BlockValidator) ResolveBlock(checkpoint replication.CheckpointState, address uint64) (replication.BlockRequirement, bool, error) {
	if address == 0 {
		return replication.BlockRequirement{}, false, nil
	}
	rootReq, err := v.CheckpointRoot(checkpoint)
	if err != nil {
		return replication.BlockRequirement{}, false, err
	}
	if rootReq.Reference.Address != 0 && address == rootReq.Reference.Address {
		return rootReq, true, nil
	}
	if req, found, err := resolveTrailerBlock(checkpoint, address); found || err != nil {
		return req, found, err
	}
	if rootReq.Reference.Address == 0 {
		return replication.BlockRequirement{}, false, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pinRootLocked(rootReq.Reference)
	m := v.getOrBuildAddrMapLocked(rootReq.Reference)
	req, found := m[address]
	return req, found, nil
}

func resolveTrailerBlock(checkpoint replication.CheckpointState, address uint64) (replication.BlockRequirement, bool, error) {
	trailers := [...]struct {
		addr uint64
		sum  protocol.Checksum
		typ  protocol.BlockType
	}{
		{checkpoint.AcquiredTrailerLastAddress, checkpoint.AcquiredTrailerLastChecksum, protocol.BlockFreeSet},
		{checkpoint.ReleasedTrailerLastAddress, checkpoint.ReleasedTrailerLastChecksum, protocol.BlockFreeSet},
		{checkpoint.SessionTrailerLastAddress, checkpoint.SessionTrailerLastChecksum, protocol.BlockClientSessions},
	}
	for _, tr := range trailers {
		if tr.addr == 0 || tr.addr != address {
			continue
		}
		if tr.sum.IsZero() {
			return replication.BlockRequirement{}, false, ErrInvalidBlockFormat
		}
		return replication.BlockRequirement{
			Reference: replication.BlockReference{Address: tr.addr, Checksum: tr.sum},
			Type:      tr.typ,
			Snapshot:  uint64(checkpoint.PrepareOp()),
			BodySize:  0,
		}, true, nil
	}
	return replication.BlockRequirement{}, false, nil
}

func (v *BlockValidator) getOrBuildAddrMapLocked(root replication.BlockReference) map[uint64]replication.BlockRequirement {
	if m, ok := v.addrMaps[root]; ok {
		return m
	}
	m := make(map[uint64]replication.BlockRequirement)
	stack := []replication.BlockReference{root}
	visited := make(map[replication.BlockReference]struct{})
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, seen := visited[cur]; seen {
			continue
		}
		visited[cur] = struct{}{}
		for _, child := range v.childrenByRef[cur] {
			m[child.Reference.Address] = child
			if child.Type == protocol.BlockIndex {
				stack = append(stack, child.Reference)
			}
		}
	}
	v.addrMaps[root] = m
	return m
}

// ValidateBlock validates BlockIndex or BlockValue blocks, records BlockIndex
// edges into childrenByRef, and guards NeededAtCheckpoint == 0 for scrub reads.
func (v *BlockValidator) ValidateBlock(input replication.BlockValidationInput, out []replication.BlockRequirement) (int, error) {
	if input.Reference.Address == 0 || input.Reference.Checksum.IsZero() {
		return 0, ErrInvalidBlockFormat
	}
	if input.Snapshot == 0 {
		return 0, ErrInvalidBlockFormat
	}
	if input.NeededAtCheckpoint != 0 && input.Snapshot > uint64(input.NeededAtCheckpoint) {
		return 0, fmt.Errorf("%w: snapshot %d exceeds NeededAtCheckpoint %d", ErrInvalidBlockFormat, input.Snapshot, input.NeededAtCheckpoint)
	}

	switch input.Type {
	case protocol.BlockIndex:
		values, treeLevel, _, err := DecodeBlockIndexMetadata(input.Metadata)
		if err != nil {
			return 0, err
		}
		entries, err := DecodeBlockIndexBody(input.Body, values, treeLevel)
		if err != nil {
			return 0, err
		}
		if len(entries) > len(out) {
			return 0, fmt.Errorf("%w: output slice too small (%d < %d)", ErrInvalidBlockFormat, len(out), len(entries))
		}
		children := make([]replication.BlockRequirement, len(entries))
		for i, e := range entries {
			if e.CreatedSnapshotOp > input.Snapshot {
				return 0, fmt.Errorf("%w: child snapshot %d exceeds parent snapshot %d", ErrInvalidBlockFormat, e.CreatedSnapshotOp, input.Snapshot)
			}
			req := e.Requirement()
			children[i] = req
			out[i] = req
		}
		v.RecordEdges(input.Reference, children)
		return len(entries), nil

	case protocol.BlockValue:
		_, _, _, err := DecodeBlockValue(v.blockSize, input.Metadata, input.Body)
		if err != nil {
			return 0, err
		}
		return 0, nil

	default:
		return 0, fmt.Errorf("%w: unexpected block type %d", ErrInvalidBlockFormat, input.Type)
	}
}

// VerifyBlockIndexMatchesSorted checks that two ShardKey slices share identical bytes.
func VerifyBlockIndexMatchesSorted(a, b ShardKey) bool {
	return bytes.Equal(a[:], b[:])
}
