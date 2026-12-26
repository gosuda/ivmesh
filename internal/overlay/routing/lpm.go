package routing

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

type trieNode[T any] struct {
	children [2]*trieNode[T]
	hasVal   bool
	prefix   netip.Prefix
	val      T
}

type lpmSnapshot[T any] struct {
	v4 *trieNode[T]
	v6 *trieNode[T]
}

// LPMTable is a lock-free Longest Prefix Match routing table for IPv4 and IPv6.
// Lookups perform a single atomic pointer load and zero allocations.
// Mutations serialize under mu and publish an immutable copy-on-write snapshot.
type LPMTable[T any] struct {
	snap atomic.Pointer[lpmSnapshot[T]]
	mu   sync.Mutex
}

// NewLPMTable returns an empty lock-free LPM table.
func NewLPMTable[T any]() *LPMTable[T] {
	t := &LPMTable[T]{}
	t.snap.Store(&lpmSnapshot[T]{})
	return t
}

// Lookup finds the longest matching prefix for addr. IPv4-mapped IPv6 addresses
// are automatically unmapped before lookup.
func (t *LPMTable[T]) Lookup(addr netip.Addr) (T, netip.Prefix, bool) {
	var zero T
	if !addr.IsValid() {
		return zero, netip.Prefix{}, false
	}
	addr = addr.Unmap()
	snap := t.snap.Load()
	if snap == nil {
		return zero, netip.Prefix{}, false
	}
	if addr.Is4() {
		b := addr.As4()
		return lookupBits(snap.v4, b[:], 32)
	}
	b := addr.As16()
	return lookupBits(snap.v6, b[:], 128)
}

func lookupBits[T any](root *trieNode[T], bytes []byte, maxBits int) (T, netip.Prefix, bool) {
	var bestVal T
	var bestPfx netip.Prefix
	var found bool

	cur := root
	for bit := 0; cur != nil; bit++ {
		if cur.hasVal {
			bestVal = cur.val
			bestPfx = cur.prefix
			found = true
		}
		if bit == maxBits {
			break
		}
		b := (bytes[bit/8] >> uint(7-(bit%8))) & 1
		cur = cur.children[b]
	}
	return bestVal, bestPfx, found
}

// Insert adds or replaces the route for prefix using copy-on-write path cloning.
func (t *LPMTable[T]) Insert(prefix netip.Prefix, val T) {
	if !prefix.IsValid() {
		return
	}
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()

	t.mu.Lock()
	defer t.mu.Unlock()

	old := t.snap.Load()
	next := &lpmSnapshot[T]{v4: old.v4, v6: old.v6}
	if prefix.Addr().Is4() {
		b := prefix.Addr().As4()
		next.v4 = insertCOW(old.v4, b[:], 0, prefix.Bits(), prefix, val)
	} else {
		b := prefix.Addr().As16()
		next.v6 = insertCOW(old.v6, b[:], 0, prefix.Bits(), prefix, val)
	}
	t.snap.Store(next)
}

func insertCOW[T any](n *trieNode[T], bytes []byte, depth, targetBits int, prefix netip.Prefix, val T) *trieNode[T] {
	var cp trieNode[T]
	if n != nil {
		cp = *n
	}
	if depth == targetBits {
		cp.hasVal = true
		cp.prefix = prefix
		cp.val = val
		return &cp
	}
	b := (bytes[depth/8] >> uint(7-(depth%8))) & 1
	cp.children[b] = insertCOW(cp.children[b], bytes, depth+1, targetBits, prefix, val)
	return &cp
}

// Delete removes prefix from the table if present.
func (t *LPMTable[T]) Delete(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return false
	}
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()

	t.mu.Lock()
	defer t.mu.Unlock()

	old := t.snap.Load()
	next := &lpmSnapshot[T]{v4: old.v4, v6: old.v6}
	var removed bool
	if prefix.Addr().Is4() {
		b := prefix.Addr().As4()
		next.v4, removed = deleteCOW(old.v4, b[:], 0, prefix.Bits())
	} else {
		b := prefix.Addr().As16()
		next.v6, removed = deleteCOW(old.v6, b[:], 0, prefix.Bits())
	}
	if removed {
		t.snap.Store(next)
	}
	return removed
}

func deleteCOW[T any](n *trieNode[T], bytes []byte, depth, targetBits int) (*trieNode[T], bool) {
	if n == nil {
		return nil, false
	}
	if depth == targetBits {
		if !n.hasVal {
			return n, false
		}
		if n.children[0] == nil && n.children[1] == nil {
			return nil, true
		}
		cp := *n
		var zero T
		cp.hasVal = false
		cp.prefix = netip.Prefix{}
		cp.val = zero
		return &cp, true
	}
	b := (bytes[depth/8] >> uint(7-(depth%8))) & 1
	child, removed := deleteCOW(n.children[b], bytes, depth+1, targetBits)
	if !removed {
		return n, false
	}
	cp := *n
	cp.children[b] = child
	if !cp.hasVal && cp.children[0] == nil && cp.children[1] == nil {
		return nil, true
	}
	return &cp, true
}

// Entry represents a stored prefix-value pair.
type Entry[T any] struct {
	Prefix netip.Prefix
	Value  T
}

// ReplaceAll atomically replaces the entire table contents in a single swap.
func (t *LPMTable[T]) ReplaceAll(entries []Entry[T]) {
	t.mu.Lock()
	defer t.mu.Unlock()

	next := &lpmSnapshot[T]{}
	for _, e := range entries {
		if !e.Prefix.IsValid() {
			continue
		}
		p := netip.PrefixFrom(e.Prefix.Addr().Unmap(), e.Prefix.Bits()).Masked()
		if p.Addr().Is4() {
			b := p.Addr().As4()
			next.v4 = insertCOW(next.v4, b[:], 0, p.Bits(), p, e.Value)
		} else {
			b := p.Addr().As16()
			next.v6 = insertCOW(next.v6, b[:], 0, p.Bits(), p, e.Value)
		}
	}
	t.snap.Store(next)
}

// Entries returns a snapshot of all routes in the table.
func (t *LPMTable[T]) Entries() []Entry[T] {
	snap := t.snap.Load()
	if snap == nil {
		return nil
	}
	var out []Entry[T]
	collectEntries(snap.v4, &out)
	collectEntries(snap.v6, &out)
	return out
}

func collectEntries[T any](n *trieNode[T], out *[]Entry[T]) {
	if n == nil {
		return
	}
	if n.hasVal {
		*out = append(*out, Entry[T]{Prefix: n.prefix, Value: n.val})
	}
	collectEntries(n.children[0], out)
	collectEntries(n.children[1], out)
}
