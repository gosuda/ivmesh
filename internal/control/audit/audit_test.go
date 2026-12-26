package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAsyncSinkIdempotentAndSeparated(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.sqlite")
	jsonlPath := filepath.Join(dir, "audit.jsonl")

	sink, err := OpenAsyncSink(Config{
		SQLitePath: dbPath,
		JSONLPath:  jsonlPath,
		QueueSize:  64,
	})
	if err != nil {
		t.Fatalf("OpenAsyncSink: %v", err)
	}

	ev1 := Event{GroupID: "g1", VsrOp: 1, SubCmdIndex: 0, EventSeq: 0, TimestampNano: 100, MeshID: "m1", Action: "enroll"}
	ev1Dup := ev1
	ev1Dup.Detail = "duplicate-replay"
	ev2 := Event{GroupID: "g1", VsrOp: 3, SubCmdIndex: 0, EventSeq: 0, TimestampNano: 200, MeshID: "m1", Action: "pulse"}
	ev2b := Event{GroupID: "g1", VsrOp: 3, SubCmdIndex: 0, EventSeq: 1, TimestampNano: 200, MeshID: "m1", Action: "pulse"}

	for _, ev := range []Event{ev1, ev1Dup, ev2, ev2b} {
		if !sink.EnqueueEvent(ev) {
			t.Fatalf("unexpected drop for event %+v", ev)
		}
	}

	row1 := TelemetryRow{NodeID: "n1", CollectorSeq: 1, TimestampNano: 300, Zone: "zone:interop-ts", SrcIP: "100.64.0.1", DstIP: "10.240.0.2", Proto: "tcp", Bytes: 128, Packets: 2, Decision: "allow"}
	row1Dup := row1
	if !sink.EnqueueTelemetry(row1) || !sink.EnqueueTelemetry(row1Dup) {
		t.Fatal("unexpected telemetry drop")
	}

	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open to verify persisted SQLite state.
	reopen, err := OpenAsyncSink(Config{SQLitePath: dbPath, QueueSize: 16})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopen.Close()

	events, err := reopen.QueryEvents(context.Background(), "g1")
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 deduplicated events, got %d: %+v", len(events), events)
	}

	gaps, err := reopen.DetectGaps(context.Background(), "g1", 0, 4)
	if err != nil {
		t.Fatalf("DetectGaps: %v", err)
	}
	if len(gaps) != 2 || gaps[0] != 2 || gaps[1] != 4 {
		t.Fatalf("expected gaps [2 4], got %v", gaps)
	}

	tels, err := reopen.QueryTelemetry(context.Background(), "n1")
	if err != nil {
		t.Fatalf("QueryTelemetry: %v", err)
	}
	if len(tels) != 1 {
		t.Fatalf("expected 1 deduplicated telemetry row, got %d", len(tels))
	}

	data, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSONL lines (3 audit + 1 telemetry), got %d", len(lines))
	}
}

func TestNoopSink(t *testing.T) {
	var s Sink = NoopSink{}
	if !s.EnqueueEvent(Event{}) || !s.EnqueueTelemetry(TelemetryRow{}) {
		t.Fatal("NoopSink should accept without dropping")
	}
	if s.DroppedEvents() != 0 || s.DroppedTelemetry() != 0 {
		t.Fatal("NoopSink should report zero drops")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("NoopSink.Close: %v", err)
	}
}
