package statemachine

import (
	"cmp"
	"slices"
	"sort"
	"strings"
)

// SelectorClass identifies an immutable ACL equivalence class. Per-node IP or
// NodeID rules are assigned distinct singleton classes.
type SelectorClass uint32

// ACLRuleSpec describes a simplified policy rule used to compile the
// selector-class visibility table.
type ACLRuleSpec struct {
	ID            string
	SrcSelectors  []string
	DstSelectors  []string
	Allow         bool
	SingletonNode string // non-empty when rule references a specific node/IP
}

// NodeClassIdentity describes the attributes that assign a node to a SelectorClass.
type NodeClassIdentity struct {
	NodeID string
	Tags   []string
	Groups []string
}

// SelectorClassTable is an immutable compiled visibility graph mapping each
// SelectorClass to the set of SelectorClasses it may see.
type SelectorClassTable struct {
	DefaultAllow bool
	Revision     uint64
	// sigToClass maps canonical selector signature -> SelectorClass.
	sigToClass map[string]SelectorClass
	// visible maps srcClass -> sorted set of visible dstClasses.
	visible map[SelectorClass][]SelectorClass
	// singletonNodes marks nodes referenced directly by a per-node/IP rule.
	singletonNodes map[string]struct{}
	nextClass      SelectorClass
}

// CompileSelectorClassTable builds an immutable SelectorClassTable from policy
// rules and active node identities.
func CompileSelectorClassTable(rev uint64, defaultAllow bool, rules []ACLRuleSpec, nodes []NodeClassIdentity) *SelectorClassTable {
	sigHint := min(len(nodes), 64)
	t := &SelectorClassTable{
		DefaultAllow:   defaultAllow,
		Revision:       rev,
		sigToClass:     make(map[string]SelectorClass, sigHint),
		singletonNodes: make(map[string]struct{}),
		nextClass:      1,
	}

	for _, r := range rules {
		if r.SingletonNode != "" {
			t.singletonNodes[r.SingletonNode] = struct{}{}
		}
		for _, s := range r.SrcSelectors {
			if len(s) > 5 && s[:5] == "node:" {
				t.singletonNodes[s[5:]] = struct{}{}
			}
		}
		for _, d := range r.DstSelectors {
			if len(d) > 5 && d[:5] == "node:" {
				t.singletonNodes[d[5:]] = struct{}{}
			}
		}
	}

	// Deterministic node class assignment without mutating caller's slice.
	sortedNodes := nodes
	if len(nodes) > 1 && !slices.IsSortedFunc(nodes, func(a, b NodeClassIdentity) int { return cmp.Compare(a.NodeID, b.NodeID) }) {
		sortedNodes = make([]NodeClassIdentity, len(nodes))
		copy(sortedNodes, nodes)
		slices.SortFunc(sortedNodes, func(a, b NodeClassIdentity) int { return cmp.Compare(a.NodeID, b.NodeID) })
	}

	classSels := make([]map[string]struct{}, 0, sigHint)
	for _, n := range sortedNodes {
		sig := t.nodeSignature(n)
		if _, ok := t.sigToClass[sig]; !ok {
			cls := t.nextClass
			t.nextClass++
			t.sigToClass[sig] = cls
			sels := make(map[string]struct{}, len(n.Tags)*2+len(n.Groups)+2)
			sels["*"] = struct{}{}
			sels["node:"+n.NodeID] = struct{}{}
			for _, tag := range n.Tags {
				sels["tag:"+tag] = struct{}{}
				sels[tag] = struct{}{}
			}
			for _, g := range n.Groups {
				sels["group:"+g] = struct{}{}
			}
			classSels = append(classSels, sels)
		}
	}

	nClasses := len(classSels)
	t.visible = make(map[SelectorClass][]SelectorClass, nClasses)
	if nClasses == 0 {
		return t
	}

	// Precompute directed pair decisions in O(C*R + C^2) instead of O(C^2*R):
	// 0 = default (t.DefaultAllow), 1 = explicitly allowed, 2 = explicitly denied.
	const (
		pairDefault uint8 = 0
		pairAllow   uint8 = 1
		pairDeny    uint8 = 2
	)
	pairState := make([]uint8, nClasses*nClasses)
	srcMatched := make([]int, 0, nClasses)
	dstMatched := make([]int, 0, nClasses)
	for _, r := range rules {
		srcMatched = srcMatched[:0]
		for i, sels := range classSels {
			if selectorMatch(r.SrcSelectors, sels) {
				srcMatched = append(srcMatched, i)
			}
		}
		if len(srcMatched) == 0 {
			continue
		}
		dstMatched = dstMatched[:0]
		for j, sels := range classSels {
			if selectorMatch(r.DstSelectors, sels) {
				dstMatched = append(dstMatched, j)
			}
		}
		if len(dstMatched) == 0 {
			continue
		}
		if !r.Allow {
			for _, i := range srcMatched {
				row := i * nClasses
				for _, j := range dstMatched {
					pairState[row+j] = pairDeny
				}
			}
		} else {
			for _, i := range srcMatched {
				row := i * nClasses
				for _, j := range dstMatched {
					if pairState[row+j] == pairDefault {
						pairState[row+j] = pairAllow
					}
				}
			}
		}
	}

	allows := func(i, j int) bool {
		st := pairState[i*nClasses+j]
		return st == pairAllow || (st == pairDefault && t.DefaultAllow)
	}
	for i := 0; i < nClasses; i++ {
		src := SelectorClass(i + 1)
		vis := make([]SelectorClass, 0, 4)
		for j := 0; j < nClasses; j++ {
			if i == j || allows(i, j) || allows(j, i) {
				vis = append(vis, SelectorClass(j+1))
			}
		}
		t.visible[src] = vis
	}
	return t
}

func (t *SelectorClassTable) nodeSignature(n NodeClassIdentity) string {
	if _, isSingle := t.singletonNodes[n.NodeID]; isSingle {
		return "singleton:" + n.NodeID
	}
	if len(n.Tags) == 0 && len(n.Groups) == 0 {
		return "shared:"
	}

	var tagPair [2]string
	tags := n.Tags
	if len(tags) == 2 {
		if tags[0] > tags[1] {
			tagPair[0], tagPair[1] = tags[1], tags[0]
			tags = tagPair[:]
		}
	} else if len(tags) > 2 && !sort.StringsAreSorted(tags) {
		tags = make([]string, len(n.Tags))
		copy(tags, n.Tags)
		sort.Strings(tags)
	}

	var groupPair [2]string
	groups := n.Groups
	if len(groups) == 2 {
		if groups[0] > groups[1] {
			groupPair[0], groupPair[1] = groups[1], groups[0]
			groups = groupPair[:]
		}
	} else if len(groups) > 2 && !sort.StringsAreSorted(groups) {
		groups = make([]string, len(n.Groups))
		copy(groups, n.Groups)
		sort.Strings(groups)
	}

	size := len("shared:")
	for _, tg := range tags {
		size += 3 + len(tg)
	}
	for _, g := range groups {
		size += 3 + len(g)
	}

	var b strings.Builder
	b.Grow(size)
	b.WriteString("shared:")
	for _, tg := range tags {
		b.WriteString("t=")
		b.WriteString(tg)
		b.WriteByte(';')
	}
	for _, g := range groups {
		b.WriteString("g=")
		b.WriteString(g)
		b.WriteByte(';')
	}
	return b.String()
}

func selectorMatch(ruleSels []string, nodeSels map[string]struct{}) bool {
	for _, rs := range ruleSels {
		if rs == "*" {
			return true
		}
		if _, ok := nodeSels[rs]; ok {
			return true
		}
	}
	return false
}

// ClassForNode returns the SelectorClass for n (0 if unknown).
func (t *SelectorClassTable) ClassForNode(n NodeClassIdentity) SelectorClass {
	if t == nil {
		return 0
	}
	return t.sigToClass[t.nodeSignature(n)]
}

// VisibleBy returns the sorted list of classes visible to srcClass.
func (t *SelectorClassTable) VisibleBy(srcClass SelectorClass) []SelectorClass {
	if t == nil {
		return nil
	}
	return t.visible[srcClass]
}

// CanSee reports whether srcClass is permitted to see dstClass.
func (t *SelectorClassTable) CanSee(srcClass, dstClass SelectorClass) bool {
	if t == nil || srcClass == 0 || dstClass == 0 {
		return false
	}
	vis := t.visible[srcClass]
	idx := sort.Search(len(vis), func(i int) bool { return vis[i] >= dstClass })
	return idx < len(vis) && vis[idx] == dstClass
}

// ClassMigrationDiff holds the exact delta fan-out sets when a node migrates
// from oldClass to newClass.
type ClassMigrationDiff struct {
	RemoveFrom []SelectorClass // VisibleBy(old) \ VisibleBy(new)
	AddTo      []SelectorClass // VisibleBy(new) \ VisibleBy(old)
	UpdateTo   []SelectorClass // VisibleBy(old) intersect VisibleBy(new)
}

// DiffClassMigration computes Removed/Added/Updated subscriber class sets for a
// node moving from oldClass to newClass.
func (t *SelectorClassTable) DiffClassMigration(oldClass, newClass SelectorClass) ClassMigrationDiff {
	oldVis := t.VisibleBy(oldClass)
	newVis := t.VisibleBy(newClass)
	var diff ClassMigrationDiff
	i, j := 0, 0
	for i < len(oldVis) && j < len(newVis) {
		switch {
		case oldVis[i] < newVis[j]:
			diff.RemoveFrom = append(diff.RemoveFrom, oldVis[i])
			i++
		case oldVis[i] > newVis[j]:
			diff.AddTo = append(diff.AddTo, newVis[j])
			j++
		default:
			diff.UpdateTo = append(diff.UpdateTo, oldVis[i])
			i++
			j++
		}
	}
	diff.RemoveFrom = append(diff.RemoveFrom, oldVis[i:]...)
	diff.AddTo = append(diff.AddTo, newVis[j:]...)
	return diff
}
