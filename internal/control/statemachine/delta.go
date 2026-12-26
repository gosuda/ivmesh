package statemachine

import (
	"sync"
	"sync/atomic"
)

const (
	// MaxDeltaDepth caps retained delta nodes per mesh.
	MaxDeltaDepth = 4096

	// MaxDeltaBytes caps retained delta bytes per mesh (32 MiB).
	MaxDeltaBytes = 32 << 20
)

var (
	// evictedSentinel marks head nodes dropped past the retention bounds so a
	// stalled subscriber pins at most one node and falls back to bucket-version
	// vector diffing.
	evictedSentinel = &deltaNode{sentinel: sentinelEvicted}

	// resetSentinel wakes all waiting subscribers when StartReset fires.
	resetSentinel = &deltaNode{sentinel: sentinelReset}
)

const (
	sentinelNone uint8 = iota
	sentinelEvicted
	sentinelReset
)

// DeltaKind describes a single change within a MeshDelta.
type DeltaKind uint8

const (
	DeltaNodeAdded DeltaKind = iota + 1
	DeltaNodeUpdated
	DeltaNodeRemoved
	DeltaPolicyUpdated
	DeltaCRLUpdated
	DeltaEndpointsUpdated
	DeltaCertSealed
	DeltaMeshUpdated
)

// DeltaEvent is one class-scoped mutation inside a MeshDelta.
type DeltaEvent struct {
	Kind           DeltaKind
	EntityID       []byte
	Payload        []byte
	OldClass       SelectorClass
	NewClass       SelectorClass
	TargetClasses  []SelectorClass // empty means broadcast to all classes
	BucketShardKey ShardKey
}

// MeshDelta captures all successful mutations for one mesh within a single
// Commit or OperationPulse, carrying a gap-free MeshRevision.
type MeshDelta struct {
	MeshID       string
	MeshSlot     uint32
	Revision     uint64
	ClusterOp    uint64
	Events       []DeltaEvent
	DirtyBuckets []BucketVersion
	EncodedBytes int
}

// BucketVersion pairs a bucket ShardKey with its last modifying MeshRevision
// for O(buckets) catch-up diffing when a subscriber hits evictedSentinel.
type BucketVersion struct {
	Key      ShardKey
	Revision uint64
}

type deltaNode struct {
	sentinel uint8
	delta    *MeshDelta
	next     atomic.Pointer[deltaNode]
	ready    chan struct{}
}

// DeltaChain is a wait-free singly-linked delta ring bounded by MaxDeltaDepth
// and MaxDeltaBytes. Appends and trimming are serialized on appendMu (single
// Commit event loop), while readers walk next pointers without locking.
type DeltaChain struct {
	maxDepth int
	maxBytes int

	appendMu   sync.Mutex
	head       *deltaNode
	tail       *deltaNode
	count      int
	totalBytes int
	latestRev  atomic.Uint64
}

// NewDeltaChain constructs an empty DeltaChain with default bounds.
func NewDeltaChain() *DeltaChain {
	return NewDeltaChainWithBounds(MaxDeltaDepth, MaxDeltaBytes)
}

// NewDeltaChainWithBounds constructs a DeltaChain with explicit depth/byte caps.
func NewDeltaChainWithBounds(maxDepth, maxBytes int) *DeltaChain {
	anchor := &deltaNode{ready: make(chan struct{})}
	return &DeltaChain{
		maxDepth: maxDepth,
		maxBytes: maxBytes,
		head:     anchor,
		tail:     anchor,
	}
}

// Cursor returns the current tail node so a subscriber can wait for subsequent deltas.
func (c *DeltaChain) Cursor() *deltaNode {
	c.appendMu.Lock()
	defer c.appendMu.Unlock()
	return c.tail
}

// CursorForRevision returns the node immediately preceding the first delta
// strictly greater than rev, or evicted=true if rev was trimmed.
func (c *DeltaChain) CursorForRevision(rev uint64) (node *deltaNode, evicted bool) {
	c.appendMu.Lock()
	cur := c.head
	c.appendMu.Unlock()

	if rev == 0 {
		return cur, false
	}
	// If head's first real delta has Revision > rev+1, the gap was evicted.
	first := cur.next.Load()
	if first == nil {
		if c.latestRev.Load() == rev {
			return cur, false
		}
		if c.latestRev.Load() > rev {
			return nil, true
		}
		return cur, false
	}
	if first == evictedSentinel {
		return nil, true
	}
	if first == resetSentinel {
		return cur, false
	}
	if first.delta != nil && first.delta.Revision > rev+1 {
		return nil, true
	}

	for {
		nxt := cur.next.Load()
		if nxt == nil || nxt == resetSentinel {
			return cur, false
		}
		if nxt == evictedSentinel {
			return nil, true
		}
		if nxt.delta != nil && nxt.delta.Revision <= rev {
			cur = nxt
			continue
		}
		return cur, false
	}
}

// LatestRevision returns the highest revision appended so far.
func (c *DeltaChain) LatestRevision() uint64 {
	return c.latestRev.Load()
}

// Append adds d to the tail, closes the previous tail's ready channel, and
// synchronously trims nodes beyond maxDepth or maxBytes.
func (c *DeltaChain) Append(d *MeshDelta) *deltaNode {
	c.appendMu.Lock()
	defer c.appendMu.Unlock()

	node := &deltaNode{
		delta: d,
		ready: make(chan struct{}),
	}
	prev := c.tail
	prev.next.Store(node)
	close(prev.ready)
	c.tail = node
	c.count++
	sz := d.EncodedBytes
	if sz <= 0 {
		sz = 64
	}
	c.totalBytes += sz
	c.latestRev.Store(d.Revision)

	for c.count > c.maxDepth || c.totalBytes > c.maxBytes {
		old := c.head
		nxt := old.next.Load()
		if nxt == nil || nxt == c.tail {
			break
		}
		oldSz := nxt.delta.EncodedBytes
		if oldSz <= 0 {
			oldSz = 64
		}
		// Mark old head as evicted so stalled readers pin at most one node.
		old.next.Store(evictedSentinel)
		c.head = nxt
		c.count--
		c.totalBytes -= oldSz
	}
	return node
}

// Reset marks the tail with resetSentinel and closes its ready channel to wake
// all blocked subscribers, then installs a fresh empty anchor.
func (c *DeltaChain) Reset() {
	c.appendMu.Lock()
	defer c.appendMu.Unlock()
	prev := c.tail
	prev.next.Store(resetSentinel)
	close(prev.ready)
	anchor := &deltaNode{ready: make(chan struct{})}
	c.head = anchor
	c.tail = anchor
	c.count = 0
	c.totalBytes = 0
	c.latestRev.Store(0)
}

// DeltaResult describes the outcome of advancing a subscriber cursor.
type DeltaResult uint8

const (
	DeltaOK DeltaResult = iota
	DeltaEvicted
	DeltaReset
	DeltaClosed
)

// Next waits until the next delta arrives after cur, ctx is done, eviction
// occurs, or Reset wakes the chain.
func NextDelta(cur *deltaNode, done <-chan struct{}) (next *deltaNode, delta *MeshDelta, status DeltaResult) {
	for {
		nxt := cur.next.Load()
		if nxt != nil {
			switch nxt.sentinel {
			case sentinelEvicted:
				return nil, nil, DeltaEvicted
			case sentinelReset:
				return nil, nil, DeltaReset
			default:
				return nxt, nxt.delta, DeltaOK
			}
		}
		select {
		case <-cur.ready:
		case <-done:
			return nil, nil, DeltaClosed
		}
	}
}

// DiffBucketVersions returns the keys in latest whose revision exceeds sinceRev.
func DiffBucketVersions(latest []BucketVersion, sinceRev uint64) []ShardKey {
	var dirty []ShardKey
	for _, bv := range latest {
		if bv.Revision > sinceRev {
			dirty = append(dirty, bv.Key)
		}
	}
	return dirty
}

// BucketSnapshot holds the immutable inner CoW B-tree root and immutable
// pre-encoded wire chunk pointer for one shard bucket.
type BucketSnapshot struct {
	Key              ShardKey
	Domain           Domain
	Revision         uint64
	Records          *CowBTree[string, []byte]
	EncodedWireChunk []byte // immutable after creation
}

// MeshReadSnapshot is an immutable O(dirty) snapshot published atomically on
// every mutating Commit/OperationPulse for lock-free standby/primary reads.
type MeshReadSnapshot struct {
	MeshID         string
	MeshSlot       uint32
	Revision       uint64
	ClusterOp      uint64
	PolicyRevision uint64
	PolicyClasses  *SelectorClassTable
	Buckets        map[ShardKey]*BucketSnapshot // replaced via O(dirty) shallow copy on publish
	BucketVersions []BucketVersion              // sorted by ShardKey
	DeltaChain     *DeltaChain
}

// PublishClone builds the next immutable MeshReadSnapshot allocating only
// O(dirty) bucket entries while reusing unchanged immutable BucketSnapshots.
func (s *MeshReadSnapshot) PublishClone(
	rev, clusterOp uint64,
	dirty map[ShardKey]*BucketSnapshot,
	deleted []ShardKey,
	policyRev uint64,
	classes *SelectorClassTable,
) *MeshReadSnapshot {
	nextBuckets := make(map[ShardKey]*BucketSnapshot, len(s.Buckets)+len(dirty))
	for k, v := range s.Buckets {
		nextBuckets[k] = v
	}
	for _, k := range deleted {
		delete(nextBuckets, k)
	}
	for k, v := range dirty {
		nextBuckets[k] = v
	}
	// Build sorted BucketVersions slice deterministically.
	keys := make([]ShardKey, 0, len(nextBuckets))
	for k := range nextBuckets {
		keys = append(keys, k)
	}
	sortShardKeys(keys)
	versions := make([]BucketVersion, len(keys))
	for i, k := range keys {
		versions[i] = BucketVersion{Key: k, Revision: nextBuckets[k].Revision}
	}
	return &MeshReadSnapshot{
		MeshID:         s.MeshID,
		MeshSlot:       s.MeshSlot,
		Revision:       rev,
		ClusterOp:      clusterOp,
		PolicyRevision: policyRev,
		PolicyClasses:  classes,
		Buckets:        nextBuckets,
		BucketVersions: versions,
		DeltaChain:     s.DeltaChain,
	}
}

func sortShardKeys(keys []ShardKey) {
	for i := 1; i < len(keys); i++ {
		cur := keys[i]
		j := i - 1
		for j >= 0 && CompareShardKey(keys[j], cur) > 0 {
			keys[j+1] = keys[j]
			j--
		}
		keys[j+1] = cur
	}
}
