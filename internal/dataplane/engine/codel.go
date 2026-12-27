package engine

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultCoDelTarget is the RFC 8289 target sojourn time (5ms).
	DefaultCoDelTarget = 5 * time.Millisecond
	// DefaultCoDelInterval is the RFC 8289 observation interval (100ms).
	DefaultCoDelInterval = 100 * time.Millisecond

	// StagingQueueCapacity is the per-peer bounded pre-handshake packet buffer.
	StagingQueueCapacity = 16

	// HandshakeRateLimitInterval caps outbound handshake dials to 1/second per peer.
	HandshakeRateLimitInterval = time.Second

	// codelSlabSize is the pooled packet slab size confined strictly inside codel.go.
	codelSlabSize = 2048
)

var codelSlabPool = sync.Pool{
	New: func() any {
		return new([codelSlabSize]byte)
	},
}

type queuedPacket struct {
	slab       *[codelSlabSize]byte
	data       []byte
	enqueuedAt time.Time
}

func (qp *queuedPacket) release() {
	if qp.slab != nil {
		clear(qp.slab[:len(qp.data)])
		codelSlabPool.Put(qp.slab)
		qp.slab = nil
	}
	qp.data = nil
}

// CoDelQueue is a bounded per-peer FIFO ring buffer implementing RFC 8289
// Controlled Delay (CoDel) active queue management on dequeue.
type CoDelQueue struct {
	mu       sync.Mutex
	ring     []queuedPacket
	head     int
	count    int
	capacity int
	target   time.Duration
	interval time.Duration

	// RFC 8289 CoDel state variables
	firstAboveTime time.Time
	dropNext       time.Time
	dropCount      uint32
	dropping       bool

	now func() time.Time

	overflowDrops atomic.Uint64
	codelDrops    atomic.Uint64
}

// NewCoDelQueue creates a bounded CoDel egress queue with cap slots.
func NewCoDelQueue(capacity int) *CoDelQueue {
	if capacity <= 0 {
		capacity = 256
	}
	return &CoDelQueue{
		ring:     make([]queuedPacket, capacity),
		capacity: capacity,
		target:   DefaultCoDelTarget,
		interval: DefaultCoDelInterval,
		now:      time.Now,
	}
}

// Enqueue appends pkt to the bounded queue. If the queue is full, the packet
// is tail-dropped and OverflowDrops is incremented. Returns true if queued.
func (q *CoDelQueue) Enqueue(pkt []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.count >= q.capacity {
		q.overflowDrops.Add(1)
		return false
	}
	tail := (q.head + q.count) % q.capacity
	q.ring[tail] = queuedPacket{
		data:       pkt,
		enqueuedAt: q.now(),
	}
	q.count++
	return true
}

// EnqueueCopy copies pkt into an internal pooled slab (or heap slice when
// len(pkt) > codelSlabSize) and appends it to the bounded queue. If the queue
// is full, the packet is tail-dropped and OverflowDrops is incremented.
// Internal pooled slabs never escape CoDelQueue.
func (q *CoDelQueue) EnqueueCopy(pkt []byte) bool {
	return q.EnqueueCopyAt(pkt, time.Time{})
}

// EnqueueCopyAt is identical to EnqueueCopy but reuses the caller-sampled
// timestamp when non-zero (falling back to q.now() otherwise) to avoid taking
// time.Now() per packet under q.mu.
func (q *CoDelQueue) EnqueueCopyAt(pkt []byte, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.count >= q.capacity {
		q.overflowDrops.Add(1)
		return false
	}
	var slab *[codelSlabSize]byte
	var data []byte
	if len(pkt) <= codelSlabSize {
		slab = codelSlabPool.Get().(*[codelSlabSize]byte)
		data = slab[:len(pkt)]
		copy(data, pkt)
	} else {
		data = make([]byte, len(pkt))
		copy(data, pkt)
	}
	if now.IsZero() {
		now = q.now()
	}
	tail := (q.head + q.count) % q.capacity
	q.ring[tail] = queuedPacket{
		slab:       slab,
		data:       data,
		enqueuedAt: now,
	}
	q.count++
	return true
}

// Dequeue pops the next packet, applying RFC 8289 CoDel sojourn-time dropping
// under sustained standing-queue congestion.
func (q *CoDelQueue) Dequeue() ([]byte, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	pkt, ok := q.dequeueOneLocked(q.now())
	if !ok {
		return nil, false
	}
	if pkt.slab != nil {
		out := make([]byte, len(pkt.data))
		copy(out, pkt.data)
		pkt.release()
		return out, true
	}
	return pkt.data, true
}

// DequeueBatchInto pops up to len(dst) packets into dst, copying each packet
// into dst[i][:len(data)] when capacity permits and releasing any internal
// pooled slabs before returning.
func (q *CoDelQueue) DequeueBatchInto(dst [][]byte) int {
	if len(dst) == 0 {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.count == 0 {
		q.firstAboveTime = time.Time{}
		return 0
	}
	now := q.now()
	n := 0
	for n < len(dst) {
		pkt, ok := q.dequeueOneLocked(now)
		if !ok {
			break
		}
		if len(pkt.data) <= cap(dst[n]) {
			dst[n] = dst[n][:len(pkt.data)]
			copy(dst[n], pkt.data)
		} else if pkt.slab != nil {
			cp := make([]byte, len(pkt.data))
			copy(cp, pkt.data)
			dst[n] = cp
		} else {
			dst[n] = pkt.data
		}
		pkt.release()
		n++
	}
	return n
}

func (q *CoDelQueue) dequeueOneLocked(now time.Time) (queuedPacket, bool) {
	pkt, okToDrop, ok := q.doDequeueLocked(now)
	if !ok {
		return queuedPacket{}, false
	}

	if q.dropping {
		if !okToDrop {
			q.dropping = false
			return pkt, true
		}
		for !now.Before(q.dropNext) && q.dropping {
			// Drop current packet and inspect next.
			pkt.release()
			q.codelDrops.Add(1)
			q.dropCount++
			pkt, okToDrop, ok = q.doDequeueLocked(now)
			if !ok {
				q.dropping = false
				return queuedPacket{}, false
			}
			if !okToDrop {
				q.dropping = false
				return pkt, true
			}
			q.dropNext = q.controlLaw(q.dropNext)
		}
		return pkt, true
	}

	if okToDrop {
		// Drop first packet and enter dropping state.
		pkt.release()
		q.codelDrops.Add(1)
		pkt, _, ok = q.doDequeueLocked(now)
		if !ok {
			return queuedPacket{}, false
		}
		q.dropping = true
		if q.dropCount > 2 && now.Sub(q.dropNext) < 16*q.interval {
			q.dropCount -= 2
		} else {
			q.dropCount = 1
		}
		q.dropNext = q.controlLaw(now)
	}
	return pkt, true
}

func (q *CoDelQueue) doDequeueLocked(now time.Time) (queuedPacket, bool, bool) {
	if q.count == 0 {
		q.firstAboveTime = time.Time{}
		return queuedPacket{}, false, false
	}
	pkt := q.ring[q.head]
	q.ring[q.head] = queuedPacket{}
	q.head = (q.head + 1) % q.capacity
	q.count--

	sojourn := now.Sub(pkt.enqueuedAt)
	if sojourn < q.target || q.count == 0 {
		q.firstAboveTime = time.Time{}
		return pkt, false, true
	}
	if q.firstAboveTime.IsZero() {
		q.firstAboveTime = now.Add(q.interval)
		return pkt, false, true
	}
	if !now.Before(q.firstAboveTime) {
		return pkt, true, true
	}
	return pkt, false, true
}

func (q *CoDelQueue) controlLaw(t time.Time) time.Time {
	c := max(q.dropCount, 1)
	delta := time.Duration(float64(q.interval) / math.Sqrt(float64(c)))
	return t.Add(delta)
}

// Drain clears all queued packets and releases any internal pooled slabs
// (used on peer revocation/eviction and engine close).
func (q *CoDelQueue) Drain() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := q.count
	for i := range n {
		idx := (q.head + i) % q.capacity
		q.ring[idx].release()
		q.ring[idx] = queuedPacket{}
	}
	q.head = 0
	q.count = 0
	q.firstAboveTime = time.Time{}
	q.dropping = false
	return n
}

// Len returns the current number of queued packets.
func (q *CoDelQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.count
}

// OverflowDrops returns the count of tail drops due to full queue capacity.
func (q *CoDelQueue) OverflowDrops() uint64 { return q.overflowDrops.Load() }

// CoDelDrops returns the count of packets dropped by CoDel sojourn control.
func (q *CoDelQueue) CoDelDrops() uint64 { return q.codelDrops.Load() }

// StagingQueue is a bounded 16-packet pre-handshake staging buffer per peer.
type StagingQueue struct {
	mu       sync.Mutex
	pkts     [][]byte
	capacity int
	drops    atomic.Uint64
}

// NewStagingQueue creates a bounded pre-handshake staging queue (default 16 packets).
func NewStagingQueue(capacity int) *StagingQueue {
	if capacity <= 0 {
		capacity = StagingQueueCapacity
	}
	return &StagingQueue{
		pkts:     make([][]byte, 0, capacity),
		capacity: capacity,
	}
}

// Push stages a packet awaiting handshake completion. If full, drops the oldest
// staged packet to keep recent flow initiation frames fresh.
func (s *StagingQueue) Push(pkt []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pkts) >= s.capacity {
		copy(s.pkts, s.pkts[1:])
		s.pkts[len(s.pkts)-1] = pkt
		s.drops.Add(1)
		return
	}
	s.pkts = append(s.pkts, pkt)
}

// FlushAll atomically removes and returns all staged packets in FIFO order.
func (s *StagingQueue) FlushAll() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pkts) == 0 {
		return nil
	}
	out := make([][]byte, len(s.pkts))
	copy(out, s.pkts)
	clear(s.pkts)
	s.pkts = s.pkts[:0]
	return out
}

// Len returns the number of staged packets.
func (s *StagingQueue) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pkts)
}

// Drops returns how many packets were evicted from the staging queue.
func (s *StagingQueue) Drops() uint64 { return s.drops.Load() }

// HandshakeRateLimiter enforces at most 1 outbound handshake initiation per
// interval (1 second) per peer.
type HandshakeRateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	last     time.Time
	now      func() time.Time
}

// NewHandshakeRateLimiter creates a per-peer handshake dial rate limiter.
func NewHandshakeRateLimiter(interval time.Duration) *HandshakeRateLimiter {
	if interval <= 0 {
		interval = HandshakeRateLimitInterval
	}
	return &HandshakeRateLimiter{
		interval: interval,
		now:      time.Now,
	}
}

// Allow returns true if a new handshake attempt is permitted now.
func (l *HandshakeRateLimiter) Allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.last.IsZero() && now.Sub(l.last) < l.interval {
		return false
	}
	l.last = now
	return true
}

// Reset clears the cooldown (e.g., on explicit roaming reconnect).
func (l *HandshakeRateLimiter) Reset() {
	l.mu.Lock()
	l.last = time.Time{}
	l.mu.Unlock()
}
