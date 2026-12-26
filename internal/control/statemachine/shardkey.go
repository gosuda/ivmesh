package statemachine

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

// Domain identifies a logical shard partition in the 64-bit ShardKey.
type Domain uint8

const (
	DomainClusterMeta           Domain = 0 // global singleton shard (created on first mesh)
	DomainMeshMetaAndPolicy     Domain = 1 // 1 shard per mesh
	DomainNodes                 Domain = 2 // extendible-hash buckets per mesh
	DomainCRLs                  Domain = 3 // lazy extendible-hash buckets per mesh
	DomainUsersGroupsAndPreAuth Domain = 4 // lazy extendible-hash buckets per mesh
	DomainIdempotencyIndex      Domain = 5 // lazy extendible-hash buckets per mesh
)

const (
	MaxExtendibleDepth = 16
	MaxMeshSlot        = (1 << 24) - 1
)

var (
	ErrExtendibleDepthMax = errors.New("statemachine: extendible hash depth limit 16 reached")
	ErrMeshSlotExhausted  = errors.New("statemachine: mesh slot space exhausted")
	ErrInvalidShardKey    = errors.New("statemachine: invalid shard key")
)

// ShardKey is a 64-bit big-endian key:
//
//	[0]   = Domain
//	[1:4] = MeshSlot (uint24 BE)
//	[4:6] = Bucket   (uint16 BE)
//	[6:8] = 0x0000
type ShardKey [8]byte

// MakeShardKey builds a canonical 64-bit big-endian ShardKey.
func MakeShardKey(domain Domain, meshSlot uint32, bucket uint16) ShardKey {
	var k ShardKey
	k[0] = byte(domain)
	k[1] = byte(meshSlot >> 16)
	k[2] = byte(meshSlot >> 8)
	k[3] = byte(meshSlot)
	binary.BigEndian.PutUint16(k[4:6], bucket)
	k[6] = 0
	k[7] = 0
	return k
}

// Domain returns the Domain byte of k.
func (k ShardKey) Domain() Domain { return Domain(k[0]) }

// MeshSlot returns the 24-bit MeshSlot of k.
func (k ShardKey) MeshSlot() uint32 {
	return uint32(k[1])<<16 | uint32(k[2])<<8 | uint32(k[3])
}

// Bucket returns the 16-bit bucket index of k.
func (k ShardKey) Bucket() uint16 {
	return binary.BigEndian.Uint16(k[4:6])
}

// Valid reports whether k has a known domain and zero reserved trailer bytes.
func (k ShardKey) Valid() bool {
	return k.Domain() <= DomainIdempotencyIndex && k[6] == 0 && k[7] == 0
}

// CompareShardKey compares two 64-bit ShardKeys in ascending byte order.
func CompareShardKey(a, b ShardKey) int {
	au := binary.BigEndian.Uint64(a[:])
	bu := binary.BigEndian.Uint64(b[:])
	switch {
	case au < bu:
		return -1
	case au > bu:
		return 1
	default:
		return 0
	}
}

// String renders k as a concise hex tuple.
func (k ShardKey) String() string {
	return fmt.Sprintf("d%d:m%d:b%d", k.Domain(), k.MeshSlot(), k.Bucket())
}

// EntityHash16 computes the LSB-first extendible hash value:
// binary.LittleEndian.Uint16(sha512(entityKey)[0:2]).
func EntityHash16(entityKey []byte) uint16 {
	sum := sha512.Sum512(entityKey)
	return binary.LittleEndian.Uint16(sum[:2])
}

// ExtendibleDir tracks LSB-first extendible hashing depths (0 <= d <= 16) for a
// single (meshSlot, domain) pair using a dynamically sized uint32(1)<<maxDepth
// lookup table instead of a fixed 65,536-entry array.
type ExtendibleDir struct {
	maxDepth uint8
	depths   map[uint16]uint8 // bucketID -> local depth (only live buckets)
	lut      []uint16         // length == uint32(1) << maxDepth
}

// NewExtendibleDir creates a directory initialized with bucket 0 at depth 0.
func NewExtendibleDir() *ExtendibleDir {
	d := &ExtendibleDir{
		maxDepth: 0,
		depths:   map[uint16]uint8{0: 0},
		lut:      []uint16{0},
	}
	return d
}

// NewExtendibleDirFromDepths reconstructs a directory from persisted
// (bucket, localDepth) entries (must be sorted and valid).
func NewExtendibleDirFromDepths(entries []BucketDepthEntry) (*ExtendibleDir, error) {
	if len(entries) == 0 {
		return NewExtendibleDir(), nil
	}
	var maxD uint8
	depths := make(map[uint16]uint8, len(entries))
	for _, e := range entries {
		if e.Depth > MaxExtendibleDepth {
			return nil, fmt.Errorf("%w: depth %d", ErrExtendibleDepthMax, e.Depth)
		}
		if _, dup := depths[e.Bucket]; dup {
			return nil, fmt.Errorf("%w: duplicate bucket %d", ErrInvalidShardKey, e.Bucket)
		}
		depths[e.Bucket] = e.Depth
		if e.Depth > maxD {
			maxD = e.Depth
		}
	}
	d := &ExtendibleDir{
		maxDepth: maxD,
		depths:   depths,
	}
	d.rebuildLUT()
	return d, nil
}

// BucketDepthEntry is the canonical persisted representation of one bucket's
// local extendible-hash depth.
type BucketDepthEntry struct {
	Bucket uint16
	Depth  uint8
}

// Clone returns a deep copy of the directory.
func (d *ExtendibleDir) Clone() *ExtendibleDir {
	if d == nil {
		return nil
	}
	depths := make(map[uint16]uint8, len(d.depths))
	for k, v := range d.depths {
		depths[k] = v
	}
	lut := make([]uint16, len(d.lut))
	copy(lut, d.lut)
	return &ExtendibleDir{
		maxDepth: d.maxDepth,
		depths:   depths,
		lut:      lut,
	}
}

// MaxDepth returns the current global maximum depth (0..16).
func (d *ExtendibleDir) MaxDepth() uint8 { return d.maxDepth }

// BucketCount returns the number of active buckets.
func (d *ExtendibleDir) BucketCount() int { return len(d.depths) }

// LUTSize returns the number of entries in the dynamic lookup table
// (always uint32(1) << maxDepth).
func (d *ExtendibleDir) LUTSize() uint32 { return uint32(len(d.lut)) }

// Depth returns the local depth of bucket b.
func (d *ExtendibleDir) Depth(b uint16) (uint8, bool) {
	depth, ok := d.depths[b]
	return depth, ok
}

// Lookup maps a 16-bit hash h to its owning bucket ID using LSB-first masking.
func (d *ExtendibleDir) Lookup(h uint16) uint16 {
	if d.maxDepth == 0 {
		return d.lut[0]
	}
	mask := uint32(len(d.lut)) - 1
	return d.lut[uint32(h)&mask]
}

// LookupKey hashes entityKey with SHA-512 and returns its owning bucket ID.
func (d *ExtendibleDir) LookupKey(entityKey []byte) (bucket uint16, hash uint16) {
	hash = EntityHash16(entityKey)
	return d.Lookup(hash), hash
}

// Split splits bucket b at depth d < 16 into b and sibling = b | uint16(1<<d),
// setting both local depths to d+1 and updating the dynamic LUT.
func (d *ExtendibleDir) Split(b uint16) (sibling uint16, newDepth uint8, err error) {
	curDepth, ok := d.depths[b]
	if !ok {
		return 0, 0, fmt.Errorf("%w: unknown bucket %d", ErrInvalidShardKey, b)
	}
	if curDepth >= MaxExtendibleDepth {
		return 0, 0, ErrExtendibleDepthMax
	}
	newDepth = curDepth + 1
	sibling = b | uint16(uint32(1)<<curDepth)
	d.depths[b] = newDepth
	d.depths[sibling] = newDepth

	if newDepth > d.maxDepth {
		// Double LUT using uint32 shift so maxDepth == 16 never overflows uint16.
		oldSize := uint32(1) << d.maxDepth
		newSize := uint32(1) << newDepth
		newLUT := make([]uint16, newSize)
		copy(newLUT[:oldSize], d.lut)
		copy(newLUT[oldSize:], d.lut)
		d.lut = newLUT
		d.maxDepth = newDepth
	}

	// Update every LUT slot whose low newDepth bits equal sibling.
	stride := uint32(1) << newDepth
	total := uint32(len(d.lut))
	for idx := uint32(sibling); idx < total; idx += stride {
		d.lut[idx] = sibling
	}
	return sibling, newDepth, nil
}

// rebuildLUT recomputes the dynamic LUT deterministically from d.depths.
func (d *ExtendibleDir) rebuildLUT() {
	total := uint32(1) << d.maxDepth
	lut := make([]uint16, total)
	for b, depth := range d.depths {
		stride := uint32(1) << depth
		for idx := uint32(b); idx < total; idx += stride {
			lut[idx] = b
		}
	}
	d.lut = lut
}

// SortedDepths returns all (bucket, depth) pairs sorted in ascending bucket order.
func (d *ExtendibleDir) SortedDepths() []BucketDepthEntry {
	out := make([]BucketDepthEntry, 0, len(d.depths))
	// Iterate in ascending order using the LUT to avoid map ordering variance.
	// Using a fixed bitset ensures deterministic O(len(lut)) traversal.
	var seen [65536 / 64]uint64
	for _, b := range d.lut {
		w := b >> 6
		bit := uint64(1) << (b & 63)
		if seen[w]&bit != 0 {
			continue
		}
		seen[w] |= bit
		out = append(out, BucketDepthEntry{Bucket: b, Depth: d.depths[b]})
	}
	// Insertion sort on bucket ID (typically tiny, and guaranteed deterministic).
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 && out[j].Bucket > cur.Bucket {
			out[j+1] = out[j]
			j--
		}
		out[j+1] = cur
	}
	return out
}
