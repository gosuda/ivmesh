package statemachine

// btreeMaxKeys is the maximum number of keys stored in a single persistent CoW
// B-tree node (order 32, branching factor 32).
const btreeMaxKeys = 31

// btreeEntry stores a single ordered key-value pair inside a CoW B-tree node.
type btreeEntry[K any, V any] struct {
	key K
	val V
}

// btreeNode is an immutable node in a persistent structural-sharing CoW B-tree.
// Every mutating operation clones only the nodes along the root-to-leaf path,
// giving O(log N) updates, O(1) snapshots, and lock-free reads for snapshots.
type btreeNode[K any, V any] struct {
	entries  []btreeEntry[K, V]
	children []*btreeNode[K, V] // empty for leaf nodes; len == len(entries)+1 for internal nodes
	size     int                // total entries in this subtree
}

func (n *btreeNode[K, V]) isLeaf() bool {
	return len(n.children) == 0
}

func (n *btreeNode[K, V]) clone() *btreeNode[K, V] {
	c := &btreeNode[K, V]{
		entries: make([]btreeEntry[K, V], len(n.entries)),
		size:    n.size,
	}
	copy(c.entries, n.entries)
	if len(n.children) > 0 {
		c.children = make([]*btreeNode[K, V], len(n.children))
		copy(c.children, n.children)
	}
	return c
}

// CowBTree is a persistent structural-sharing copy-on-write B-tree of order 32.
// Cloning a CowBTree is O(1) and completely isolates future mutations.
type CowBTree[K any, V any] struct {
	root *btreeNode[K, V]
	cmp  func(a, b K) int
}

// NewCowBTree constructs an empty persistent CoW B-tree using cmp for ordering.
func NewCowBTree[K any, V any](cmp func(a, b K) int) *CowBTree[K, V] {
	return &CowBTree[K, V]{cmp: cmp}
}

// Clone returns an O(1) snapshot sharing all immutable nodes with t.
func (t *CowBTree[K, V]) Clone() *CowBTree[K, V] {
	if t == nil {
		return nil
	}
	return &CowBTree[K, V]{root: t.root, cmp: t.cmp}
}

// Len returns the number of entries stored in the tree in O(1).
func (t *CowBTree[K, V]) Len() int {
	if t == nil || t.root == nil {
		return 0
	}
	return t.root.size
}

// Clear drops the root pointer, resetting the tree without mutating prior clones.
func (t *CowBTree[K, V]) Clear() {
	t.root = nil
}

// Get looks up key and returns its value and whether it was found.
func (t *CowBTree[K, V]) Get(key K) (V, bool) {
	var zero V
	if t == nil || t.root == nil {
		return zero, false
	}
	n := t.root
	for {
		idx, found := searchEntries(n.entries, key, t.cmp)
		if found {
			return n.entries[idx].val, true
		}
		if n.isLeaf() {
			return zero, false
		}
		n = n.children[idx]
	}
}

// Set inserts or replaces key with val using path-copying CoW.
// Returns the previous value and true if an existing key was replaced.
func (t *CowBTree[K, V]) Set(key K, val V) (V, bool) {
	var zero V
	if t.root == nil {
		t.root = &btreeNode[K, V]{
			entries: []btreeEntry[K, V]{{key: key, val: val}},
			size:    1,
		}
		return zero, false
	}
	newRoot, oldVal, replaced, promoted, hasPromoted, right := t.setNode(t.root, key, val)
	if hasPromoted {
		t.root = &btreeNode[K, V]{
			entries:  []btreeEntry[K, V]{promoted},
			children: []*btreeNode[K, V]{newRoot, right},
			size:     newRoot.size + 1 + right.size,
		}
	} else {
		t.root = newRoot
	}
	return oldVal, replaced
}

func (t *CowBTree[K, V]) setNode(
	n *btreeNode[K, V],
	key K,
	val V,
) (out *btreeNode[K, V], oldVal V, replaced bool, promoted btreeEntry[K, V], hasPromoted bool, right *btreeNode[K, V]) {
	c := n.clone()
	idx, found := searchEntries(c.entries, key, t.cmp)
	if found {
		oldVal = c.entries[idx].val
		c.entries[idx].val = val
		return c, oldVal, true, promoted, false, nil
	}
	if c.isLeaf() {
		c.entries = insertAt(c.entries, idx, btreeEntry[K, V]{key: key, val: val})
		c.size++
		if len(c.entries) > btreeMaxKeys {
			left, med, r := splitLeaf(c)
			return left, oldVal, false, med, true, r
		}
		return c, oldVal, false, promoted, false, nil
	}

	child, childOld, childReplaced, childMed, childSplit, childRight := t.setNode(c.children[idx], key, val)
	c.children[idx] = child
	if !childReplaced {
		c.size++
	}
	if childSplit {
		c.entries = insertAt(c.entries, idx, childMed)
		c.children = insertAt(c.children, idx+1, childRight)
		if len(c.entries) > btreeMaxKeys {
			left, med, r := splitInternal(c)
			return left, childOld, childReplaced, med, true, r
		}
	}
	return c, childOld, childReplaced, promoted, false, nil
}

// Delete removes key using path-copying CoW.
// Returns the removed value and true if the key existed.
func (t *CowBTree[K, V]) Delete(key K) (V, bool) {
	var zero V
	if t == nil || t.root == nil {
		return zero, false
	}
	newRoot, removed, ok := t.deleteNode(t.root, key)
	if !ok {
		return zero, false
	}
	if newRoot != nil && len(newRoot.entries) == 0 {
		if newRoot.isLeaf() {
			t.root = nil
		} else {
			t.root = newRoot.children[0]
		}
	} else {
		t.root = newRoot
	}
	return removed, true
}

func (t *CowBTree[K, V]) deleteNode(n *btreeNode[K, V], key K) (*btreeNode[K, V], V, bool) {
	var zero V
	idx, found := searchEntries(n.entries, key, t.cmp)
	if n.isLeaf() {
		if !found {
			return nil, zero, false
		}
		c := n.clone()
		removed := c.entries[idx].val
		c.entries = deleteAt(c.entries, idx)
		c.size--
		return c, removed, true
	}

	c := n.clone()
	var removed V
	var ok bool
	if found {
		removed = c.entries[idx].val
		// Replace with predecessor (max key of left child).
		predEntry, newLeft := t.deleteMax(c.children[idx])
		c.entries[idx] = predEntry
		c.children[idx] = newLeft
		c.size--
		ok = true
	} else {
		var newChild *btreeNode[K, V]
		newChild, removed, ok = t.deleteNode(c.children[idx], key)
		if !ok {
			return nil, zero, false
		}
		c.children[idx] = newChild
		c.size--
	}

	// Rebalance if the affected child dropped below minimum occupancy.
	rebalanceIdx := idx
	if len(c.children[rebalanceIdx].entries) < btreeMinKeys() {
		rebalanceChild(c, rebalanceIdx)
	}
	return c, removed, ok
}

func (t *CowBTree[K, V]) deleteMax(n *btreeNode[K, V]) (btreeEntry[K, V], *btreeNode[K, V]) {
	c := n.clone()
	c.size--
	if c.isLeaf() {
		last := len(c.entries) - 1
		entry := c.entries[last]
		c.entries = c.entries[:last]
		return entry, c
	}
	lastChild := len(c.children) - 1
	entry, newChild := t.deleteMax(c.children[lastChild])
	c.children[lastChild] = newChild
	if len(c.children[lastChild].entries) < btreeMinKeys() {
		rebalanceChild(c, lastChild)
	}
	return entry, c
}

// Ascend iterates all entries in ascending key order until fn returns false.
func (t *CowBTree[K, V]) Ascend(fn func(key K, val V) bool) {
	if t == nil || t.root == nil {
		return
	}
	ascendNode(t.root, fn)
}

func ascendNode[K any, V any](n *btreeNode[K, V], fn func(key K, val V) bool) bool {
	if n.isLeaf() {
		for i := range n.entries {
			if !fn(n.entries[i].key, n.entries[i].val) {
				return false
			}
		}
		return true
	}
	for i := range n.entries {
		if !ascendNode(n.children[i], fn) {
			return false
		}
		if !fn(n.entries[i].key, n.entries[i].val) {
			return false
		}
	}
	return ascendNode(n.children[len(n.entries)], fn)
}

// AscendRange iterates entries with lo <= key < hi (if hasHi) in ascending order.
func (t *CowBTree[K, V]) AscendRange(lo K, hasLo bool, hi K, hasHi bool, fn func(key K, val V) bool) {
	if t == nil || t.root == nil {
		return
	}
	t.ascendRangeNode(t.root, lo, hasLo, hi, hasHi, fn)
}

func (t *CowBTree[K, V]) ascendRangeNode(
	n *btreeNode[K, V],
	lo K, hasLo bool,
	hi K, hasHi bool,
	fn func(key K, val V) bool,
) bool {
	start := 0
	if hasLo {
		start, _ = searchEntries(n.entries, lo, t.cmp)
	}
	if n.isLeaf() {
		for i := start; i < len(n.entries); i++ {
			if hasHi && t.cmp(n.entries[i].key, hi) >= 0 {
				return false
			}
			if !fn(n.entries[i].key, n.entries[i].val) {
				return false
			}
		}
		return true
	}
	for i := start; i < len(n.entries); i++ {
		if !t.ascendRangeNode(n.children[i], lo, hasLo, hi, hasHi, fn) {
			return false
		}
		if hasHi && t.cmp(n.entries[i].key, hi) >= 0 {
			return false
		}
		if !fn(n.entries[i].key, n.entries[i].val) {
			return false
		}
		hasLo = false
	}
	return t.ascendRangeNode(n.children[len(n.entries)], lo, hasLo, hi, hasHi, fn)
}

func btreeMinKeys() int {
	return btreeMaxKeys / 2
}

func searchEntries[K any, V any](entries []btreeEntry[K, V], key K, cmp func(a, b K) int) (int, bool) {
	lo, hi := 0, len(entries)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		c := cmp(entries[mid].key, key)
		if c < 0 {
			lo = mid + 1
		} else if c > 0 {
			hi = mid
		} else {
			return mid, true
		}
	}
	return lo, false
}

func splitLeaf[K any, V any](n *btreeNode[K, V]) (*btreeNode[K, V], btreeEntry[K, V], *btreeNode[K, V]) {
	mid := len(n.entries) / 2
	med := n.entries[mid]
	leftEntries := make([]btreeEntry[K, V], mid)
	copy(leftEntries, n.entries[:mid])
	rightEntries := make([]btreeEntry[K, V], len(n.entries)-mid-1)
	copy(rightEntries, n.entries[mid+1:])
	left := &btreeNode[K, V]{entries: leftEntries, size: len(leftEntries)}
	right := &btreeNode[K, V]{entries: rightEntries, size: len(rightEntries)}
	return left, med, right
}

func splitInternal[K any, V any](n *btreeNode[K, V]) (*btreeNode[K, V], btreeEntry[K, V], *btreeNode[K, V]) {
	mid := len(n.entries) / 2
	med := n.entries[mid]
	leftEntries := make([]btreeEntry[K, V], mid)
	copy(leftEntries, n.entries[:mid])
	leftChildren := make([]*btreeNode[K, V], mid+1)
	copy(leftChildren, n.children[:mid+1])

	rightEntries := make([]btreeEntry[K, V], len(n.entries)-mid-1)
	copy(rightEntries, n.entries[mid+1:])
	rightChildren := make([]*btreeNode[K, V], len(n.children)-(mid+1))
	copy(rightChildren, n.children[mid+1:])

	left := &btreeNode[K, V]{entries: leftEntries, children: leftChildren, size: nodeSubtreeSize(leftEntries, leftChildren)}
	right := &btreeNode[K, V]{entries: rightEntries, children: rightChildren, size: nodeSubtreeSize(rightEntries, rightChildren)}
	return left, med, right
}

func nodeSubtreeSize[K any, V any](entries []btreeEntry[K, V], children []*btreeNode[K, V]) int {
	total := len(entries)
	for _, ch := range children {
		total += ch.size
	}
	return total
}

func rebalanceChild[K any, V any](parent *btreeNode[K, V], idx int) {
	// Try borrowing from left sibling.
	if idx > 0 && len(parent.children[idx-1].entries) > btreeMinKeys() {
		left := parent.children[idx-1].clone()
		child := parent.children[idx].clone()
		sep := parent.entries[idx-1]
		lastIdx := len(left.entries) - 1
		parent.entries[idx-1] = left.entries[lastIdx]
		left.entries = left.entries[:lastIdx]
		child.entries = insertAt(child.entries, 0, sep)
		if !left.isLeaf() {
			moved := left.children[len(left.children)-1]
			left.children = left.children[:len(left.children)-1]
			child.children = insertAt(child.children, 0, moved)
			left.size -= moved.size
			child.size += moved.size
		}
		left.size--
		child.size++
		parent.children[idx-1] = left
		parent.children[idx] = child
		return
	}
	// Try borrowing from right sibling.
	if idx+1 < len(parent.children) && len(parent.children[idx+1].entries) > btreeMinKeys() {
		child := parent.children[idx].clone()
		right := parent.children[idx+1].clone()
		sep := parent.entries[idx]
		parent.entries[idx] = right.entries[0]
		right.entries = deleteAt(right.entries, 0)
		child.entries = append(child.entries, sep)
		if !right.isLeaf() {
			moved := right.children[0]
			right.children = deleteAt(right.children, 0)
			child.children = append(child.children, moved)
			right.size -= moved.size
			child.size += moved.size
		}
		right.size--
		child.size++
		parent.children[idx] = child
		parent.children[idx+1] = right
		return
	}
	// Merge with left or right sibling.
	var leftIdx int
	if idx > 0 {
		leftIdx = idx - 1
	} else {
		leftIdx = idx
	}
	left := parent.children[leftIdx].clone()
	right := parent.children[leftIdx+1]
	sep := parent.entries[leftIdx]
	left.entries = append(left.entries, sep)
	left.entries = append(left.entries, right.entries...)
	if !left.isLeaf() {
		left.children = append(left.children, right.children...)
	}
	left.size += 1 + right.size
	parent.entries = deleteAt(parent.entries, leftIdx)
	parent.children[leftIdx] = left
	parent.children = deleteAt(parent.children, leftIdx+1)
}

func insertAt[T any](s []T, idx int, v T) []T {
	s = append(s, v)
	copy(s[idx+1:], s[idx:])
	s[idx] = v
	return s
}

func deleteAt[T any](s []T, idx int) []T {
	copy(s[idx:], s[idx+1:])
	var zero T
	s[len(s)-1] = zero
	return s[:len(s)-1]
}
