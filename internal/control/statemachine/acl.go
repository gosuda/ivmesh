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
		singletonNodes: collectSingletonNodes(rules),
		nextClass:      1,
	}

	sortedNodes := sortNodeIdentities(nodes)
	classSels := t.assignNodeClasses(sortedNodes, sigHint)
	t.visible = buildVisibilityMap(rules, classSels, defaultAllow)
	return t
}

func collectSingletonNodes(rules []ACLRuleSpec) map[string]struct{} {
	singletons := make(map[string]struct{})
	for _, r := range rules {
		if r.SingletonNode != "" {
			singletons[r.SingletonNode] = struct{}{}
		}
		addNodeSelectors(singletons, r.SrcSelectors)
		addNodeSelectors(singletons, r.DstSelectors)
	}
	return singletons
}

func addNodeSelectors(dst map[string]struct{}, selectors []string) {
	for _, s := range selectors {
		if len(s) > 5 && s[:5] == "node:" {
			dst[s[5:]] = struct{}{}
		}
	}
}

func sortNodeIdentities(nodes []NodeClassIdentity) []NodeClassIdentity {
	cmpNodeID := func(a, b NodeClassIdentity) int { return cmp.Compare(a.NodeID, b.NodeID) }
	if len(nodes) <= 1 || slices.IsSortedFunc(nodes, cmpNodeID) {
		return nodes
	}
	sortedNodes := make([]NodeClassIdentity, len(nodes))
	copy(sortedNodes, nodes)
	slices.SortFunc(sortedNodes, cmpNodeID)
	return sortedNodes
}

func (t *SelectorClassTable) assignNodeClasses(sortedNodes []NodeClassIdentity, sigHint int) []map[string]struct{} {
	classSels := make([]map[string]struct{}, 0, sigHint)
	for _, n := range sortedNodes {
		sig := t.nodeSignature(n)
		if _, ok := t.sigToClass[sig]; ok {
			continue
		}
		cls := t.nextClass
		t.nextClass++
		t.sigToClass[sig] = cls
		classSels = append(classSels, buildNodeSelectors(n))
	}
	return classSels
}

func buildNodeSelectors(n NodeClassIdentity) map[string]struct{} {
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
	return sels
}

const (
	aclPairDefault uint8 = 0
	aclPairAllow   uint8 = 1
	aclPairDeny    uint8 = 2
)

func buildVisibilityMap(rules []ACLRuleSpec, classSels []map[string]struct{}, defaultAllow bool) map[SelectorClass][]SelectorClass {
	nClasses := len(classSels)
	visible := make(map[SelectorClass][]SelectorClass, nClasses)
	if nClasses == 0 {
		return visible
	}

	// Precompute directed pair decisions in O(C*R + C^2) instead of O(C^2*R).
	pairState := computeRulePairStates(rules, classSels)
	allows := func(i, j int) bool {
		st := pairState[i*nClasses+j]
		return st == aclPairAllow || (st == aclPairDefault && defaultAllow)
	}
	for i := range nClasses {
		src := SelectorClass(i + 1)
		vis := make([]SelectorClass, 0, 4)
		for j := range nClasses {
			if i == j || allows(i, j) || allows(j, i) {
				vis = append(vis, SelectorClass(j+1))
			}
		}
		visible[src] = vis
	}
	return visible
}

func computeRulePairStates(rules []ACLRuleSpec, classSels []map[string]struct{}) []uint8 {
	nClasses := len(classSels)
	pairState := make([]uint8, nClasses*nClasses)
	srcMatched := make([]int, 0, nClasses)
	dstMatched := make([]int, 0, nClasses)
	for _, r := range rules {
		srcMatched = matchClassIndices(srcMatched[:0], r.SrcSelectors, classSels)
		if len(srcMatched) == 0 {
			continue
		}
		dstMatched = matchClassIndices(dstMatched[:0], r.DstSelectors, classSels)
		if len(dstMatched) == 0 {
			continue
		}
		applyRulePairState(pairState, nClasses, srcMatched, dstMatched, r.Allow)
	}
	return pairState
}

func matchClassIndices(dst []int, ruleSels []string, classSels []map[string]struct{}) []int {
	for i, sels := range classSels {
		if selectorMatch(ruleSels, sels) {
			dst = append(dst, i)
		}
	}
	return dst
}

func applyRulePairState(pairState []uint8, nClasses int, srcMatched, dstMatched []int, allow bool) {
	if !allow {
		for _, i := range srcMatched {
			row := i * nClasses
			for _, j := range dstMatched {
				pairState[row+j] = aclPairDeny
			}
		}
		return
	}
	for _, i := range srcMatched {
		row := i * nClasses
		for _, j := range dstMatched {
			if pairState[row+j] == aclPairDefault {
				pairState[row+j] = aclPairAllow
			}
		}
	}
}

func (t *SelectorClassTable) nodeSignature(n NodeClassIdentity) string {
	if _, isSingle := t.singletonNodes[n.NodeID]; isSingle {
		return "singleton:" + n.NodeID
	}
	if len(n.Tags) == 0 && len(n.Groups) == 0 {
		return "shared:"
	}

	var tagPair [2]string
	tags := sortedStringsNoMutate(n.Tags, &tagPair)
	var groupPair [2]string
	groups := sortedStringsNoMutate(n.Groups, &groupPair)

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

func sortedStringsNoMutate(in []string, pair *[2]string) []string {
	if len(in) == 2 {
		if in[0] > in[1] {
			pair[0], pair[1] = in[1], in[0]
			return pair[:]
		}
		return in
	}
	if len(in) > 2 && !sort.StringsAreSorted(in) {
		cp := make([]string, len(in))
		copy(cp, in)
		sort.Strings(cp)
		return cp
	}
	return in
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
