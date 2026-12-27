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

	verifyPersistedAuditOutputs(t, dbPath, jsonlPath)
}

func verifyPersistedAuditOutputs(t *testing.T, dbPath, jsonlPath string) {
	t.Helper()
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

func TestAsyncSinkTracksSQLiteAndJSONLWriteErrors(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "err.sqlite")
	jsonlPath := filepath.Join(dir, "fallback.jsonl")

	var cbCount int
	sink, err := OpenAsyncSink(Config{
		SQLitePath: dbPath,
		JSONLPath:  jsonlPath,
		QueueSize:  32,
		OnWriteError: func(err error) {
			if err != nil {
				cbCount++
			}
		},
	})
	if err != nil {
		t.Fatalf("OpenAsyncSink: %v", err)
	}

	// Break SQLite writes by dropping tables while sink is running.
	if _, err := sink.db.Exec(`DROP TABLE control_audit_events; DROP TABLE interop_flow_telemetry;`); err != nil {
		t.Fatalf("drop tables: %v", err)
	}

	sink.EnqueueEvent(Event{GroupID: "g1", VsrOp: 1, Action: "enroll", MeshID: "m1"})
	sink.EnqueueTelemetry(TelemetryRow{NodeID: "n1", CollectorSeq: 1, Decision: "allow"})
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if sink.WriteErrors() < 2 {
		t.Fatalf("expected >= 2 SQLite write errors recorded, got %d", sink.WriteErrors())
	}
	if cbCount < 2 {
		t.Fatalf("expected OnWriteError called >= 2 times, got %d", cbCount)
	}
	// JSONL fallback must still contain both records despite SQLite failure.
	data, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read fallback jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 fallback JSONL lines, got %d (%q)", len(lines), string(data))
	}

	// Verify JSONL write/flush errors are tracked instead of silently dropped.
	var jsonlErrs int
	jsonlOnlyPath := filepath.Join(dir, "closed.jsonl")
	jsink, err := OpenAsyncSink(Config{
		JSONLPath: jsonlOnlyPath,
		QueueSize: 16,
		OnWriteError: func(err error) {
			if err != nil {
				jsonlErrs++
			}
		},
	})
	if err != nil {
		t.Fatalf("OpenAsyncSink jsonl: %v", err)
	}
	jsink.jsonlMu.Lock()
	_ = jsink.jsonlFile.Close()
	jsink.jsonlMu.Unlock()

	jsink.EnqueueEvent(Event{GroupID: "g1", VsrOp: 9, Action: "revoke", MeshID: "m1"})
	_ = jsink.Close()
	if jsink.WriteErrors() == 0 || jsonlErrs == 0 {
		t.Fatalf("expected JSONL flush/write error to be recorded, writeErrors=%d cb=%d", jsink.WriteErrors(), jsonlErrs)
	}
}
