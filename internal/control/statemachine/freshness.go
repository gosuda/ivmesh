package statemachine

import (
	"sync/atomic"
	"time"

	"z.gfire.dev/supervsr/replication"
)

const (
	// DefaultStandbyMaxLag is the default monotonic freshness ceiling for
	// standby SyncStream and read RPCs.
	DefaultStandbyMaxLag = 10 * time.Second

	// DefaultStandbyMaxCommitGap is the max tolerated CommitMax - CommitMin gap.
	DefaultStandbyMaxCommitGap = 64
)

// StandbyFreshness evaluates whether a replica may serve fresh non-linearizable
// reads/SyncStreams by combining Replica.Snapshot(), ReplicaMetrics.Snapshot().FaultDetectorLevel,
// and a vsrbus-tracked monotonic timestamp of the last authenticated primary
// CommandPrepare / CommandCommit frame.
type StandbyFreshness struct {
	maxLag       time.Duration
	maxCommitGap uint64
	lastMono     atomic.Int64 // monotonic nanoseconds from time.Since(epoch)
	epoch        time.Time
}

// NewStandbyFreshness constructs a freshness circuit-breaker.
func NewStandbyFreshness(maxLag time.Duration, maxCommitGap uint64) *StandbyFreshness {
	if maxLag <= 0 {
		maxLag = DefaultStandbyMaxLag
	}
	if maxCommitGap == 0 {
		maxCommitGap = DefaultStandbyMaxCommitGap
	}
	sf := &StandbyFreshness{
		maxLag:       maxLag,
		maxCommitGap: maxCommitGap,
		epoch:        time.Now(),
	}
	sf.lastMono.Store(0)
	return sf
}

// ObservePrimaryFrame records receipt of an authenticated CommandCommit or
// CommandPrepare frame from Snapshot().Primary.
func (sf *StandbyFreshness) ObservePrimaryFrame() {
	sf.lastMono.Store(int64(time.Since(sf.epoch)))
}

// ObservePrimaryMono records an explicit monotonic timestamp (for deterministic tests).
func (sf *StandbyFreshness) ObservePrimaryMono(monoNanos int64) {
	for {
		cur := sf.lastMono.Load()
		if monoNanos <= cur {
			return
		}
		if sf.lastMono.CompareAndSwap(cur, monoNanos) {
			return
		}
	}
}

// NowMono returns the current monotonic offset in nanoseconds.
func (sf *StandbyFreshness) NowMono() int64 {
	return int64(time.Since(sf.epoch))
}

// IsFresh reports whether the replica passes all three freshness checks.
func (sf *StandbyFreshness) IsFresh(
	snap replication.ReplicaSnapshot,
	metrics replication.ReplicaMetricSnapshot,
	nowMonoNanos int64,
	isPrimary bool,
) bool {
	if snap.Status != replication.StatusNormal {
		return false
	}
	if snap.CommitMax < snap.CommitMin {
		return false
	}
	if uint64(snap.CommitMax-snap.CommitMin) > sf.maxCommitGap {
		return false
	}
	if isPrimary {
		return true
	}
	// FaultDetectorLevel must be Green (0).
	if metrics.FaultDetectorLevel != 0 {
		return false
	}
	last := sf.lastMono.Load()
	if last <= 0 {
		return false
	}
	if nowMonoNanos < last {
		return true
	}
	return time.Duration(nowMonoNanos-last) <= sf.maxLag
}
