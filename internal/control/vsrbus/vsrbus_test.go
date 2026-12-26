package vsrbus

import (
	"errors"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

type recordingTransport struct {
	mu      sync.Mutex
	replica [][]byte
	client  [][]byte
}

func (r *recordingTransport) WriteReplica(_ protocol.ReplicaIndex, wire []byte) error {
	r.mu.Lock()
	cp := append([]byte(nil), wire...)
	r.replica = append(r.replica, cp)
	r.mu.Unlock()
	return nil
}

func (r *recordingTransport) WriteClient(_ protocol.ClientID, wire []byte) error {
	r.mu.Lock()
	cp := append([]byte(nil), wire...)
	r.client = append(r.client, cp)
	r.mu.Unlock()
	return nil
}

func makeSignedPingFrame(t *testing.T, pool *protocol.FramePool, group protocol.GroupID) *protocol.Frame {
	t.Helper()
	f, err := pool.Acquire(0)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	hdr := protocol.Header{
		Group:    group,
		Release:  1,
		Protocol: protocol.ProtocolVersion,
		Command:  protocol.CommandPing,
	}
	if err := f.Seal(&hdr, protocol.ChecksumAEGIS128L); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return f
}

func TestBusRetainReleaseAndSubmitOwnership(t *testing.T) {
	group := protocol.GroupID{7}
	tr := &recordingTransport{}
	bus, err := NewBus(Config{
		LocalIndex:        0,
		MemberCount:       3,
		Group:             group,
		MessageSizeMax:    4096,
		ChecksumAlgorithm: protocol.ChecksumAEGIS128L,
		PeerQueueSize:     2,
		ClientQueueSize:   2,
		PoolFrames:        8,
		Transport:         tr,
	})
	if err != nil {
		t.Fatalf("NewBus: %v", err)
	}
	defer bus.Close()

	// Test inbound BindReplica and Submit error releases frame back to pool.
	pool, err := protocol.NewFramePool(4, 4096)
	if err != nil {
		t.Fatalf("FramePool: %v", err)
	}
	f := makeSignedPingFrame(t, pool, group)
	raw, err := f.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	rawCopy := append([]byte(nil), raw...)

	var gotSource protocol.FrameSource
	bus.AttachReplica(func(fr *protocol.Frame) error {
		gotSource, _, _ = fr.Source()
		return errors.New("boom")
	})
	availBefore := bus.pool.Available()
	if err := bus.HandleInboundReplicaFrame(1, rawCopy); err == nil {
		t.Fatal("expected Submit error")
	}
	if gotSource != protocol.FrameSourceReplica {
		t.Fatalf("expected FrameSourceReplica, got %d", gotSource)
	}
	if bus.pool.Available() != availBefore {
		t.Fatalf("frame leaked on Submit error: before=%d after=%d", availBefore, bus.pool.Available())
	}

	// Test BroadcastReplicas retains and releases cleanly.
	bus.BroadcastReplicas(f)
	f.Release()
	time.Sleep(25 * time.Millisecond)

	tr.mu.Lock()
	sent := len(tr.replica)
	tr.mu.Unlock()
	if sent != 2 {
		t.Fatalf("expected 2 broadcast replica frames, got %d", sent)
	}
}

func TestValidateClientBudget(t *testing.T) {
	if err := ValidateClientBudget(4, 8, 6, 128); err != nil {
		t.Fatalf("unexpected budget error: %v", err)
	}
	if err := ValidateClientBudget(16, 8, 6, 128); !errors.Is(err, ErrPoolBudgetExceeded) {
		t.Fatalf("expected ErrPoolBudgetExceeded, got %v", err)
	}
	_ = replication.DefaultClusterConfig()
}
