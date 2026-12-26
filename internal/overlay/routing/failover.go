package routing

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// PeerRouteInfo captures path health metrics derived from ivnp.Destination.PeerRouteInfo.
type PeerRouteInfo struct {
	Alive    bool
	Direct   bool
	SRTT     time.Duration
	LastSeen time.Time
}

// SubnetCandidate represents a Subnet Router advertising a prefix.
type SubnetCandidate struct {
	NodeID        string
	Prefix        netip.Prefix
	RoutePriority int32 // Higher priority wins among healthy routers.
	NoSNAT        bool
	RouteInfo     PeerRouteInfo
}

// SubnetRouterSelector maintains active-standby HA failover state across multiple
// peers advertising overlapping or identical subnet routes.
type SubnetRouterSelector struct {
	mu         sync.RWMutex
	candidates map[netip.Prefix]map[string]SubnetCandidate
	active     map[netip.Prefix]SubnetCandidate
}

// NewSubnetRouterSelector constructs an empty HA Subnet Router selector.
func NewSubnetRouterSelector() *SubnetRouterSelector {
	return &SubnetRouterSelector{
		candidates: make(map[netip.Prefix]map[string]SubnetCandidate),
		active:     make(map[netip.Prefix]SubnetCandidate),
	}
}

// Upsert registers or updates a candidate Subnet Router and recalculates active failover.
func (s *SubnetRouterSelector) Upsert(c SubnetCandidate) (SubnetCandidate, bool) {
	p, ok := NormalizePrefix(c.Prefix)
	if !ok {
		return SubnetCandidate{}, false
	}
	c.Prefix = p

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.candidates[p] == nil {
		s.candidates[p] = make(map[string]SubnetCandidate)
	}
	s.candidates[p][c.NodeID] = c
	return s.reselectLocked(p)
}

// UpdatePeerRouteInfo updates liveness, direct/relayed status, and SRTT for all
// subnet routes advertised by nodeID and triggers failover if needed.
func (s *SubnetRouterSelector) UpdatePeerRouteInfo(nodeID string, info PeerRouteInfo) []netip.Prefix {
	s.mu.Lock()
	defer s.mu.Unlock()

	var changed []netip.Prefix
	for p, peers := range s.candidates {
		c, ok := peers[nodeID]
		if !ok {
			continue
		}
		c.RouteInfo = info
		peers[nodeID] = c
		prev, hadPrev := s.active[p]
		next, hasNext := s.reselectLocked(p)
		if hadPrev != hasNext || (hasNext && prev.NodeID != next.NodeID) {
			changed = append(changed, p)
		}
	}
	return changed
}

// RemovePeer withdraws all subnet routes advertised by nodeID.
func (s *SubnetRouterSelector) RemovePeer(nodeID string) []netip.Prefix {
	s.mu.Lock()
	defer s.mu.Unlock()

	var changed []netip.Prefix
	for p, peers := range s.candidates {
		if _, ok := peers[nodeID]; !ok {
			continue
		}
		delete(peers, nodeID)
		if len(peers) == 0 {
			delete(s.candidates, p)
		}
		prev, hadPrev := s.active[p]
		next, hasNext := s.reselectLocked(p)
		if hadPrev != hasNext || (hasNext && prev.NodeID != next.NodeID) {
			changed = append(changed, p)
		}
	}
	return changed
}

// Active returns the currently selected active Subnet Router for prefix.
func (s *SubnetRouterSelector) Active(prefix netip.Prefix) (SubnetCandidate, bool) {
	p, ok := NormalizePrefix(prefix)
	if !ok {
		return SubnetCandidate{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.active[p]
	return c, ok
}

// ActiveRoutes returns all currently selected active Subnet Routes.
func (s *SubnetRouterSelector) ActiveRoutes() []SubnetCandidate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SubnetCandidate, 0, len(s.active))
	for _, c := range s.active {
		out = append(out, c)
	}
	return out
}

// SyncToTable updates an LPMTable with all active subnet routes (preserving existing
// entries that are not managed by this selector is handled by caller or ReplaceAll).
func (s *SubnetRouterSelector) SyncToTable(table *LPMTable[SubnetCandidate]) {
	routes := s.ActiveRoutes()
	entries := make([]Entry[SubnetCandidate], len(routes))
	for i, r := range routes {
		entries[i] = Entry[SubnetCandidate]{Prefix: r.Prefix, Value: r}
	}
	table.ReplaceAll(entries)
}

func (s *SubnetRouterSelector) reselectLocked(p netip.Prefix) (SubnetCandidate, bool) {
	peers := s.candidates[p]
	if len(peers) == 0 {
		delete(s.active, p)
		return SubnetCandidate{}, false
	}

	healthy := make([]SubnetCandidate, 0, len(peers))
	for _, c := range peers {
		if c.RouteInfo.Alive {
			healthy = append(healthy, c)
		}
	}
	if len(healthy) == 0 {
		delete(s.active, p)
		return SubnetCandidate{}, false
	}

	sort.Slice(healthy, func(i, j int) bool {
		a, b := healthy[i], healthy[j]
		if a.RoutePriority != b.RoutePriority {
			return a.RoutePriority > b.RoutePriority
		}
		if a.RouteInfo.Direct != b.RouteInfo.Direct {
			return a.RouteInfo.Direct
		}
		if a.RouteInfo.SRTT != b.RouteInfo.SRTT {
			// Treat 0 SRTT (unmeasured) as worse than measured positive SRTT.
			if a.RouteInfo.SRTT <= 0 {
				return false
			}
			if b.RouteInfo.SRTT <= 0 {
				return true
			}
			return a.RouteInfo.SRTT < b.RouteInfo.SRTT
		}
		return a.NodeID < b.NodeID
	})

	winner := healthy[0]
	s.active[p] = winner
	return winner, true
}
