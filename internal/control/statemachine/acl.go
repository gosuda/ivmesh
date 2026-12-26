package statemachine

import "sort"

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
	t := &SelectorClassTable{
		DefaultAllow:   defaultAllow,
		Revision:       rev,
		sigToClass:     make(map[string]SelectorClass),
		visible:        make(map[SelectorClass][]SelectorClass),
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

	// Deterministic node class assignment.
	sortedNodes := make([]NodeClassIdentity, len(nodes))
	copy(sortedNodes, nodes)
	sort.Slice(sortedNodes, func(i, j int) bool { return sortedNodes[i].NodeID < sortedNodes[j].NodeID })

	classSelectors := make(map[SelectorClass]map[string]struct{})
	for _, n := range sortedNodes {
		sig := t.nodeSignature(n)
		cls, ok := t.sigToClass[sig]
		if !ok {
			cls = t.nextClass
			t.nextClass++
			t.sigToClass[sig] = cls
			sels := make(map[string]struct{}, len(n.Tags)+len(n.Groups)+2)
			sels["*"] = struct{}{}
			sels["node:"+n.NodeID] = struct{}{}
			for _, tag := range n.Tags {
				sels["tag:"+tag] = struct{}{}
				sels[tag] = struct{}{}
			}
			for _, g := range n.Groups {
				sels["group:"+g] = struct{}{}
			}
			classSelectors[cls] = sels
		}
	}

	allClasses := make([]SelectorClass, 0, len(classSelectors))
	for c := range classSelectors {
		allClasses = append(allClasses, c)
	}
	sort.Slice(allClasses, func(i, j int) bool { return allClasses[i] < allClasses[j] })

	for _, src := range allClasses {
		srcSels := classSelectors[src]
		var vis []SelectorClass
		for _, dst := range allClasses {
			if src == dst {
				vis = append(vis, dst)
				continue
			}
			dstSels := classSelectors[dst]
			if t.allowsPair(rules, srcSels, dstSels) || t.allowsPair(rules, dstSels, srcSels) {
				vis = append(vis, dst)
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
	tags := make([]string, len(n.Tags))
	copy(tags, n.Tags)
	sort.Strings(tags)
	groups := make([]string, len(n.Groups))
	copy(groups, n.Groups)
	sort.Strings(groups)
	out := "shared:"
	for _, tg := range tags {
		out += "t=" + tg + ";"
	}
	for _, g := range groups {
		out += "g=" + g + ";"
	}
	return out
}

func (t *SelectorClassTable) allowsPair(rules []ACLRuleSpec, srcSels, dstSels map[string]struct{}) bool {
	// Explicit deny overrides allow.
	allowed := t.DefaultAllow
	for _, r := range rules {
		if selectorMatch(r.SrcSelectors, srcSels) && selectorMatch(r.DstSelectors, dstSels) {
			if !r.Allow {
				return false
			}
			allowed = true
		}
	}
	return allowed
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
