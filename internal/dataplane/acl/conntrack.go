package acl

import (
	"net/netip"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

const (
	// DefaultConnTrackMaxEntries is the per-mesh bounded ConnTrack capacity.
	DefaultConnTrackMaxEntries = 65536

	// Standard ConnTrack idle timeouts.
	TimeoutTCPEstablished = 15 * time.Minute
	TimeoutTCPHalfOpen    = 60 * time.Second
	TimeoutUDP            = 60 * time.Second
	TimeoutICMP           = 30 * time.Second
)

// Direction records whether a tracked flow was initiated outbound by the local
// node or inbound by a remote peer.
type Direction uint8

const (
	DirOutbound Direction = iota + 1
	DirInbound
)

// OwnerBinding binds a ConnTrack entry to a specific authenticated peer NodeID
// (or a certified subnet-route selector for noSnat:true HA).
type OwnerBinding struct {
	PeerNodeID    [16]byte
	RouteSelector string
}

// FlowKey is a comparable 5-tuple identifying a unidirectional flow.
type FlowKey struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	Proto   uint8
	SrcPort uint16
	DstPort uint16
}

// Reverse returns the opposing direction's 5-tuple.
func (k FlowKey) Reverse() FlowKey {
	return FlowKey{
		SrcIP:   k.DstIP,
		DstIP:   k.SrcIP,
		Proto:   k.Proto,
		SrcPort: k.DstPort,
		DstPort: k.SrcPort,
	}
}

// FlowKeyFromPacket constructs a FlowKey from parsed L3/L4 packet metadata.
func FlowKeyFromPacket(info l3.PacketInfo) FlowKey {
	srcPort := info.SrcPort
	dstPort := info.DstPort
	if info.Proto == l3.ProtoICMP || info.Proto == l3.ProtoICMPv6 {
		// Bind Echo Request/Reply flows by symmetric ICMP Identifier so Reverse()
		// matches naturally.
		srcPort = info.ICMPID
		dstPort = info.ICMPID
	}
	return FlowKey{
		SrcIP:   info.SrcIP.Unmap(),
		DstIP:   info.DstIP.Unmap(),
		Proto:   info.Proto,
		SrcPort: srcPort,
		DstPort: dstPort,
	}
}

type ctKey struct {
	owner OwnerBinding
	dir   Direction
	flow  FlowKey
}

type tcpState uint8

const (
	tcpHalfOpen tcpState = iota
	tcpEstablished
	tcpClosing
)

type ctEntry struct {
	key            ctKey
	expiresAt      time.Time
	policyEpoch    uint64
	localCtxGen    uint64
	certOrRouteGen uint64
	tcpState       tcpState
	prev, next     *ctEntry
}

func isICMPEcho(info l3.PacketInfo) bool {
	return (info.Proto == l3.ProtoICMP && (info.ICMPType == 8 || info.ICMPType == 0)) ||
		(info.Proto == l3.ProtoICMPv6 && (info.ICMPType == 128 || info.ICMPType == 129))
}

func isTrackableFlow(info l3.PacketInfo) bool {
	if info.IsICMPError() {
		return false
	}
	if info.IsFragment && info.FragOffset != 0 {
		return false
	}
	if (info.Proto == l3.ProtoICMP || info.Proto == l3.ProtoICMPv6) && !isICMPEcho(info) {
		return false
	}
	return true
}

func oppositeDirection(dir Direction) Direction {
	if dir == DirOutbound {
		return DirInbound
	}
	return DirOutbound
}

// ConnTrack is a bounded, LRU-evicting per-mesh connection tracking table
// binding each flow to (PeerNodeID / RouteSelector, Direction, 5-tuple).
type ConnTrack struct {
	mu         sync.Mutex
	maxEntries int
	now        func() time.Time
	entries    map[ctKey]*ctEntry
	head       *ctEntry // most recently used
	tail       *ctEntry // least recently used
}

// NewConnTrack creates a bounded per-mesh ConnTrack table. If maxEntries <= 0,
// DefaultConnTrackMaxEntries (65,536) is used.
func NewConnTrack(maxEntries int) *ConnTrack {
	if maxEntries <= 0 {
		maxEntries = DefaultConnTrackMaxEntries
	}
	return &ConnTrack{
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[ctKey]*ctEntry, min(maxEntries, 1024)),
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (ct *ConnTrack) SetClock(fn func() time.Time) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if fn == nil {
		ct.now = time.Now
	} else {
		ct.now = fn
	}
}

// Len returns the current number of entries in the table.
func (ct *ConnTrack) Len() int {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return len(ct.entries)
}

func (ct *ConnTrack) timeoutFor(proto uint8, st tcpState) time.Duration {
	switch proto {
	case l3.ProtoTCP:
		if st == tcpEstablished {
			return TimeoutTCPEstablished
		}
		return TimeoutTCPHalfOpen
	case l3.ProtoUDP:
		return TimeoutUDP
	case l3.ProtoICMP, l3.ProtoICMPv6:
		return TimeoutICMP
	default:
		return TimeoutUDP
	}
}

func nextTCPState(cur tcpState, flags uint8, isReturn bool) tcpState {
	if (flags & (l3.TCPFlagRST | l3.TCPFlagFIN)) != 0 {
		return tcpClosing
	}
	if cur == tcpEstablished {
		return tcpEstablished
	}
	// Transition to established once we see return traffic with ACK (SYN-ACK or
	// data ACK) or non-SYN ACK after SYN.
	if (flags&l3.TCPFlagACK) != 0 && (isReturn || (flags&l3.TCPFlagSYN) == 0) {
		return tcpEstablished
	}
	return tcpHalfOpen
}

// EpochStamp bundles the monotonic policy, local-context, and cert/route
// generations validated when caching a forward ConnTrack flow.
type EpochStamp struct {
	Policy      uint64
	LocalCtx    uint64
	CertOrRoute uint64
}

// Record inserts or refreshes an active flow initiated in direction dir.
func (ct *ConnTrack) Record(dir Direction, owner OwnerBinding, info l3.PacketInfo) {
	ct.RecordOrRefresh(dir, owner, info, EpochStamp{})
}

// RecordOrRefresh inserts or refreshes an active flow initiated in direction
// dir, recording its validated policy/context/cert-or-route epochs while
// preserving existing TCP state transitions on refresh.
func (ct *ConnTrack) RecordOrRefresh(dir Direction, owner OwnerBinding, info l3.PacketInfo, stamp EpochStamp) {
	if ct == nil || !isTrackableFlow(info) {
		return
	}
	flow := FlowKeyFromPacket(info)
	key := ctKey{owner: owner, dir: dir, flow: flow}

	ct.mu.Lock()
	defer ct.mu.Unlock()

	now := ct.now()
	if e, ok := ct.entries[key]; ok {
		if info.Proto == l3.ProtoTCP {
			e.tcpState = nextTCPState(e.tcpState, info.TCPFlags, false)
		}
		e.expiresAt = now.Add(ct.timeoutFor(info.Proto, e.tcpState))
		e.policyEpoch = stamp.Policy
		e.localCtxGen = stamp.LocalCtx
		e.certOrRouteGen = stamp.CertOrRoute
		ct.moveToFrontLocked(e)
		return
	}

	// Evict oldest LRU entry if at capacity.
	for len(ct.entries) >= ct.maxEntries && ct.tail != nil {
		ct.removeLocked(ct.tail)
	}

	st := tcpHalfOpen
	if info.Proto == l3.ProtoTCP {
		st = nextTCPState(tcpHalfOpen, info.TCPFlags, false)
	}
	e := &ctEntry{
		key:            key,
		expiresAt:      now.Add(ct.timeoutFor(info.Proto, st)),
		policyEpoch:    stamp.Policy,
		localCtxGen:    stamp.LocalCtx,
		certOrRouteGen: stamp.CertOrRoute,
		tcpState:       st,
	}
	ct.entries[key] = e
	ct.pushFrontLocked(e)
}

// RemoveForward removes an existing forward-direction flow entry immediately
// when policy re-evaluation denies a previously permitted flow.
func (ct *ConnTrack) RemoveForward(dir Direction, owner OwnerBinding, info l3.PacketInfo) {
	if ct == nil || !isTrackableFlow(info) {
		return
	}
	key := ctKey{owner: owner, dir: dir, flow: FlowKeyFromPacket(info)}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if e, ok := ct.entries[key]; ok {
		ct.removeLocked(e)
	}
}

// MatchReturn checks whether pkt/info is a valid return packet (or related
// ICMP/ICMPv6 error) for an active flow initiated in initiatedDir under owner.
// If matched, the entry's timeout and TCP state are updated and its LRU
// position is refreshed.
func (ct *ConnTrack) MatchReturn(initiatedDir Direction, owner OwnerBinding, pkt []byte, info l3.PacketInfo) bool {
	matchedReturn, _, _ := ct.MatchReturnOrForward(initiatedDir, owner, pkt, info, EpochStamp{})
	return matchedReturn
}

// MatchReturnOrForward checks both the return direction (initiatedDir) and,
// when stamp.Policy != 0, the forward direction (opposite of initiatedDir)
// under a single ConnTrack lock acquisition.
func (ct *ConnTrack) MatchReturnOrForward(
	initiatedDir Direction, owner OwnerBinding, pkt []byte, info l3.PacketInfo, stamp EpochStamp,
) (matchedReturn, matchedForward, forwardStale bool) {
	if ct == nil {
		return false, false, false
	}

	ct.mu.Lock()
	defer ct.mu.Unlock()
	now := ct.now()

	if info.IsICMPError() {
		emb, ok := l3.ParseICMPErrorEmbedded(pkt, info)
		if !ok {
			return false, false, false
		}
		embFlow := FlowKeyFromPacket(emb)
		// The embedded offending packet was transmitted in initiatedDir, so its
		// 5-tuple matches the stored forward key directly; also check reverse in
		// case the error was triggered by a reply packet on the same flow.
		if ct.touchIfAliveLocked(ctKey{owner: owner, dir: initiatedDir, flow: embFlow}, now, emb.Proto, 0, true) {
			return true, false, false
		}
		return ct.touchIfAliveLocked(ctKey{owner: owner, dir: initiatedDir, flow: embFlow.Reverse()}, now, emb.Proto, 0, true), false, false
	}

	if !isTrackableFlow(info) {
		return false, false, false
	}

	flow := FlowKeyFromPacket(info)
	revKey := ctKey{
		owner: owner,
		dir:   initiatedDir,
		flow:  flow.Reverse(),
	}
	if ct.touchIfAliveLocked(revKey, now, info.Proto, info.TCPFlags, true) {
		return true, false, false
	}

	if stamp.Policy == 0 {
		return false, false, false
	}

	fwdKey := ctKey{
		owner: owner,
		dir:   oppositeDirection(initiatedDir),
		flow:  flow,
	}
	e, ok := ct.entries[fwdKey]
	if !ok {
		return false, false, false
	}
	if !now.Before(e.expiresAt) {
		ct.removeLocked(e)
		return false, false, false
	}
	if e.policyEpoch != stamp.Policy || e.localCtxGen != stamp.LocalCtx || e.certOrRouteGen != stamp.CertOrRoute {
		return false, false, true
	}
	if info.Proto == l3.ProtoTCP && info.TCPFlags != 0 {
		e.tcpState = nextTCPState(e.tcpState, info.TCPFlags, false)
	}
	e.expiresAt = now.Add(ct.timeoutFor(info.Proto, e.tcpState))
	ct.moveToFrontLocked(e)
	return false, true, false
}

func (ct *ConnTrack) touchIfAliveLocked(key ctKey, now time.Time, proto uint8, tcpFlags uint8, isReturn bool) bool {
	e, ok := ct.entries[key]
	if !ok {
		return false
	}
	if !now.Before(e.expiresAt) {
		ct.removeLocked(e)
		return false
	}
	if proto == l3.ProtoTCP && tcpFlags != 0 {
		e.tcpState = nextTCPState(e.tcpState, tcpFlags, isReturn)
	}
	e.expiresAt = now.Add(ct.timeoutFor(proto, e.tcpState))
	ct.moveToFrontLocked(e)
	return true
}

// EvictPeer immediately removes all ConnTrack entries bound to peerNodeID.
// Called on CRL revocation or peer disconnect.
func (ct *ConnTrack) EvictPeer(peerNodeID [16]byte) int {
	if ct == nil {
		return 0
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	removed := 0
	for k, e := range ct.entries {
		if k.owner.PeerNodeID == peerNodeID {
			ct.removeLocked(e)
			removed++
		}
	}
	return removed
}

// EvictExpired sweeps expired entries from the table and returns how many were removed.
func (ct *ConnTrack) EvictExpired() int {
	if ct == nil {
		return 0
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	now := ct.now()
	removed := 0
	for _, e := range ct.entries {
		if !now.Before(e.expiresAt) {
			ct.removeLocked(e)
			removed++
		}
	}
	return removed
}

func (ct *ConnTrack) pushFrontLocked(e *ctEntry) {
	e.prev = nil
	e.next = ct.head
	if ct.head != nil {
		ct.head.prev = e
	} else {
		ct.tail = e
	}
	ct.head = e
}

func (ct *ConnTrack) moveToFrontLocked(e *ctEntry) {
	if ct.head == e {
		return
	}
	if e.prev != nil {
		e.prev.next = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		ct.tail = e.prev
	}
	ct.pushFrontLocked(e)
}

func (ct *ConnTrack) removeLocked(e *ctEntry) {
	delete(ct.entries, e.key)
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		ct.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		ct.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

// PacketCheck bundles the per-packet inputs for CheckOutboundPreFilter and
// CheckInbound without exceeding parameter-count limits.
type PacketCheck struct {
	Owner          OwnerBinding
	Src            Principal
	Dst            Principal
	Pkt            []byte
	Info           l3.PacketInfo
	PolicyEpoch    uint64
	LocalCtxGen    uint64
	CertOrRouteGen uint64
}

// CheckOutboundPreFilter enforces the bidirectional sender pre-filter:
// an outbound packet is permitted if it matches an active inbound ConnTrack
// return entry, matches a current-epoch outbound ConnTrack forward entry, or
// is allowed by the compiled egress ACL.
func CheckOutboundPreFilter(policy *CompiledPolicy, ct *ConnTrack, check PacketCheck) Decision {
	stamp := EpochStamp{Policy: check.PolicyEpoch, LocalCtx: check.LocalCtxGen, CertOrRoute: check.CertOrRouteGen}
	var forwardStale bool
	if ct != nil {
		matchedReturn, matchedForward, stale := ct.MatchReturnOrForward(DirInbound, check.Owner, check.Pkt, check.Info, stamp)
		if matchedReturn {
			return Decision{Allowed: true, MatchedRuleID: "conntrack-inbound-return", FromConnTrack: true}
		}
		if matchedForward {
			return Decision{Allowed: true, MatchedRuleID: "conntrack-outbound-forward", FromConnTrack: true}
		}
		forwardStale = stale
	}
	dec := policy.Evaluate(check.Src, check.Dst, check.Info.Proto, check.Info.DstPort)
	if dec.Allowed {
		if ct != nil {
			ct.RecordOrRefresh(DirOutbound, check.Owner, check.Info, stamp)
		}
	} else if forwardStale && ct != nil {
		ct.RemoveForward(DirOutbound, check.Owner, check.Info)
	}
	return dec
}

// CheckInbound evaluates an inbound packet at the destination:
// allows immediately if it matches an active outbound ConnTrack return entry or
// a current-epoch inbound ConnTrack forward entry; otherwise evaluates the
// compiled ACL and updates or evicts the inbound ConnTrack entry.
func CheckInbound(policy *CompiledPolicy, ct *ConnTrack, check PacketCheck) Decision {
	stamp := EpochStamp{Policy: check.PolicyEpoch, LocalCtx: check.LocalCtxGen, CertOrRoute: check.CertOrRouteGen}
	var forwardStale bool
	if ct != nil {
		matchedReturn, matchedForward, stale := ct.MatchReturnOrForward(DirOutbound, check.Owner, check.Pkt, check.Info, stamp)
		if matchedReturn {
			return Decision{Allowed: true, MatchedRuleID: "conntrack-outbound-return", FromConnTrack: true}
		}
		if matchedForward {
			return Decision{Allowed: true, MatchedRuleID: "conntrack-inbound-forward", FromConnTrack: true}
		}
		forwardStale = stale
	}
	dec := policy.Evaluate(check.Src, check.Dst, check.Info.Proto, check.Info.DstPort)
	if dec.Allowed {
		if ct != nil {
			ct.RecordOrRefresh(DirInbound, check.Owner, check.Info, stamp)
		}
	} else if forwardStale && ct != nil {
		ct.RemoveForward(DirInbound, check.Owner, check.Info)
	}
	return dec
}
