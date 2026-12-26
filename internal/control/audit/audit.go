package audit

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

const (
	// DefaultQueueSize bounds the non-blocking async audit enqueue buffer.
	DefaultQueueSize = 4096
)

var (
	ErrSinkClosed = errors.New("audit: sink is closed")
)

// Event represents a single control-plane audit row with deterministic
// idempotency primary key (GroupID, VsrOp, SubCmdIndex, EventSeq).
type Event struct {
	GroupID       string `json:"group_id"`
	VsrOp         uint64 `json:"vsr_op"`
	SubCmdIndex   uint32 `json:"sub_cmd_index"`
	EventSeq      uint32 `json:"event_seq"`
	TimestampNano uint64 `json:"timestamp_nano"`
	MeshID        string `json:"mesh_id,omitempty"`
	Action        string `json:"action"`
	Actor         string `json:"actor,omitempty"`
	Target        string `json:"target,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// TelemetryRow represents a non-consensus data-plane Interop Zone flow
// telemetry record keyed separately by (NodeID, CollectorSeq).
type TelemetryRow struct {
	NodeID        string `json:"node_id"`
	CollectorSeq  uint64 `json:"collector_seq"`
	TimestampNano uint64 `json:"timestamp_nano"`
	MeshID        string `json:"mesh_id,omitempty"`
	Zone          string `json:"zone,omitempty"`
	SrcIP         string `json:"src_ip,omitempty"`
	DstIP         string `json:"dst_ip,omitempty"`
	Proto         string `json:"proto,omitempty"`
	Bytes         uint64 `json:"bytes"`
	Packets       uint64 `json:"packets"`
	Decision      string `json:"decision"`
}

// Sink receives consensus audit events and non-consensus telemetry rows without
// ever blocking Replica.Run.
type Sink interface {
	EnqueueEvent(ev Event) bool
	EnqueueTelemetry(row TelemetryRow) bool
	DroppedEvents() uint64
	DroppedTelemetry() uint64
	Close() error
}

// NoopSink discards all events (used in replication/sim).
type NoopSink struct{}

func (NoopSink) EnqueueEvent(Event) bool           { return true }
func (NoopSink) EnqueueTelemetry(TelemetryRow) bool { return true }
func (NoopSink) DroppedEvents() uint64              { return 0 }
func (NoopSink) DroppedTelemetry() uint64           { return 0 }
func (NoopSink) Close() error                       { return nil }

// Config configures the async SQLite + JSONL audit sink.
type Config struct {
	SQLitePath   string
	JSONLPath    string
	QueueSize    int
	OnWriteError func(error)
}

// AsyncSink drains bounded event and telemetry queues in a background goroutine
// into modernc.org/sqlite (with INSERT OR IGNORE idempotency) and/or JSONL.
type AsyncSink struct {
	eventCh     chan Event
	telemetryCh chan TelemetryRow

	droppedEvents    atomic.Uint64
	droppedTelemetry atomic.Uint64
	writtenEvents    atomic.Uint64
	writtenTelemetry atomic.Uint64
	writeErrors      atomic.Uint64
	onWriteError     func(error)

	db        *sql.DB
	jsonlFile *os.File
	jsonlBuf  *bufio.Writer
	jsonlMu   sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	closed atomic.Bool
}

// OpenAsyncSink opens an AsyncSink backed by SQLite and/or JSONL.
func OpenAsyncSink(cfg Config) (*AsyncSink, error) {
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = DefaultQueueSize
	}
	s := &AsyncSink{
		eventCh:      make(chan Event, qSize),
		telemetryCh:  make(chan TelemetryRow, qSize),
		onWriteError: cfg.OnWriteError,
	}
	if cfg.SQLitePath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.SQLitePath), 0o700); err != nil {
			return nil, fmt.Errorf("audit: mkdir sqlite dir: %w", err)
		}
		db, err := sql.Open("sqlite", cfg.SQLitePath)
		if err != nil {
			return nil, fmt.Errorf("audit: open sqlite: %w", err)
		}
		db.SetMaxOpenConns(1)
		if err := initSchema(db); err != nil {
			_ = db.Close()
			return nil, err
		}
		s.db = db
	}
	if cfg.JSONLPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.JSONLPath), 0o700); err != nil {
			if s.db != nil {
				_ = s.db.Close()
			}
			return nil, fmt.Errorf("audit: mkdir jsonl dir: %w", err)
		}
		f, err := os.OpenFile(cfg.JSONLPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			if s.db != nil {
				_ = s.db.Close()
			}
			return nil, fmt.Errorf("audit: open jsonl: %w", err)
		}
		s.jsonlFile = f
		s.jsonlBuf = bufio.NewWriterSize(f, 32<<10)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.run()
	return s, nil
}

func initSchema(db *sql.DB) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`CREATE TABLE IF NOT EXISTS control_audit_events (
			group_id TEXT NOT NULL,
			vsr_op INTEGER NOT NULL,
			sub_cmd_index INTEGER NOT NULL,
			event_seq INTEGER NOT NULL,
			timestamp_nano INTEGER NOT NULL,
			mesh_id TEXT NOT NULL,
			action TEXT NOT NULL,
			actor TEXT NOT NULL,
			target TEXT NOT NULL,
			detail TEXT NOT NULL,
			PRIMARY KEY (group_id, vsr_op, sub_cmd_index, event_seq)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_audit_vsr_op ON control_audit_events(group_id, vsr_op);`,
		`CREATE TABLE IF NOT EXISTS interop_flow_telemetry (
			node_id TEXT NOT NULL,
			collector_seq INTEGER NOT NULL,
			timestamp_nano INTEGER NOT NULL,
			mesh_id TEXT NOT NULL,
			zone TEXT NOT NULL,
			src_ip TEXT NOT NULL,
			dst_ip TEXT NOT NULL,
			proto TEXT NOT NULL,
			bytes INTEGER NOT NULL,
			packets INTEGER NOT NULL,
			decision TEXT NOT NULL,
			PRIMARY KEY (node_id, collector_seq)
		);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("audit: init schema: %w", err)
		}
	}
	return nil
}

// EnqueueEvent non-blockingly submits a control-plane audit event.
// Returns false and increments DroppedEvents when the bounded queue is full or closed.
func (s *AsyncSink) EnqueueEvent(ev Event) bool {
	if s.closed.Load() {
		s.droppedEvents.Add(1)
		return false
	}
	select {
	case s.eventCh <- ev:
		return true
	default:
		s.droppedEvents.Add(1)
		return false
	}
}

// EnqueueTelemetry non-blockingly submits a non-consensus Interop Zone flow row.
func (s *AsyncSink) EnqueueTelemetry(row TelemetryRow) bool {
	if s.closed.Load() {
		s.droppedTelemetry.Add(1)
		return false
	}
	select {
	case s.telemetryCh <- row:
		return true
	default:
		s.droppedTelemetry.Add(1)
		return false
	}
}

func (s *AsyncSink) DroppedEvents() uint64    { return s.droppedEvents.Load() }
func (s *AsyncSink) DroppedTelemetry() uint64 { return s.droppedTelemetry.Load() }
func (s *AsyncSink) WrittenEvents() uint64    { return s.writtenEvents.Load() }
func (s *AsyncSink) WrittenTelemetry() uint64 { return s.writtenTelemetry.Load() }
func (s *AsyncSink) WriteErrors() uint64      { return s.writeErrors.Load() }

func (s *AsyncSink) recordWriteError(err error) {
	if err == nil {
		return
	}
	s.writeErrors.Add(1)
	if s.onWriteError != nil {
		s.onWriteError(err)
	}
}

func (s *AsyncSink) run() {
	defer s.wg.Done()
	for {
		select {
		case ev := <-s.eventCh:
			s.writeEvent(ev)
		case row := <-s.telemetryCh:
			s.writeTelemetry(row)
		case <-s.ctx.Done():
			// Drain remaining buffered entries before exiting.
			for {
				select {
				case ev := <-s.eventCh:
					s.writeEvent(ev)
				case row := <-s.telemetryCh:
					s.writeTelemetry(row)
				default:
					s.flushJSONL()
					return
				}
			}
		}
	}
}

func (s *AsyncSink) writeEvent(ev Event) {
	inserted := true
	dbFailed := false
	if s.db != nil {
		res, err := s.db.Exec(
			`INSERT OR IGNORE INTO control_audit_events (
				group_id, vsr_op, sub_cmd_index, event_seq,
				timestamp_nano, mesh_id, action, actor, target, detail
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.GroupID, ev.VsrOp, ev.SubCmdIndex, ev.EventSeq,
			ev.TimestampNano, ev.MeshID, ev.Action, ev.Actor, ev.Target, ev.Detail,
		)
		if err != nil {
			s.recordWriteError(fmt.Errorf("audit: sqlite insert event: %w", err))
			dbFailed = true
			inserted = false
		} else if n, rerr := res.RowsAffected(); rerr != nil {
			s.recordWriteError(fmt.Errorf("audit: sqlite rows affected event: %w", rerr))
			dbFailed = true
			inserted = false
		} else if n == 0 {
			// Duplicate PK ignored (idempotent WAL replay).
			inserted = false
		}
	}
	if inserted || dbFailed {
		if inserted {
			s.writtenEvents.Add(1)
		}
		if s.jsonlBuf != nil {
			s.writeJSONL(struct {
				Type string `json:"type"`
				Event
			}{Type: "audit", Event: ev})
		}
	}
}

func (s *AsyncSink) writeTelemetry(row TelemetryRow) {
	inserted := true
	dbFailed := false
	if s.db != nil {
		res, err := s.db.Exec(
			`INSERT OR IGNORE INTO interop_flow_telemetry (
				node_id, collector_seq, timestamp_nano, mesh_id,
				zone, src_ip, dst_ip, proto, bytes, packets, decision
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.NodeID, row.CollectorSeq, row.TimestampNano, row.MeshID,
			row.Zone, row.SrcIP, row.DstIP, row.Proto, row.Bytes, row.Packets, row.Decision,
		)
		if err != nil {
			s.recordWriteError(fmt.Errorf("audit: sqlite insert telemetry: %w", err))
			dbFailed = true
			inserted = false
		} else if n, rerr := res.RowsAffected(); rerr != nil {
			s.recordWriteError(fmt.Errorf("audit: sqlite rows affected telemetry: %w", rerr))
			dbFailed = true
			inserted = false
		} else if n == 0 {
			inserted = false
		}
	}
	if inserted || dbFailed {
		if inserted {
			s.writtenTelemetry.Add(1)
		}
		if s.jsonlBuf != nil {
			s.writeJSONL(struct {
				Type string `json:"type"`
				TelemetryRow
			}{Type: "telemetry", TelemetryRow: row})
		}
	}
}

func (s *AsyncSink) writeJSONL(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		s.recordWriteError(fmt.Errorf("audit: marshal jsonl: %w", err))
		return
	}
	s.jsonlMu.Lock()
	defer s.jsonlMu.Unlock()
	if s.jsonlBuf == nil {
		return
	}
	if _, err := s.jsonlBuf.Write(data); err != nil {
		s.recordWriteError(fmt.Errorf("audit: write jsonl: %w", err))
		return
	}
	if err := s.jsonlBuf.WriteByte('\n'); err != nil {
		s.recordWriteError(fmt.Errorf("audit: write jsonl newline: %w", err))
	}
}

func (s *AsyncSink) flushJSONL() {
	s.jsonlMu.Lock()
	defer s.jsonlMu.Unlock()
	if s.jsonlBuf != nil {
		if err := s.jsonlBuf.Flush(); err != nil {
			s.recordWriteError(fmt.Errorf("audit: flush jsonl: %w", err))
		}
	}
}

// DetectGaps returns any missing VsrOp numbers in (fromOp, toOp] for groupID.
func (s *AsyncSink) DetectGaps(ctx context.Context, groupID string, fromOp, toOp uint64) ([]uint64, error) {
	if s.db == nil {
		return nil, errors.New("audit: sqlite backend not configured")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT vsr_op FROM control_audit_events
		 WHERE group_id = ? AND vsr_op > ? AND vsr_op <= ?
		 ORDER BY vsr_op ASC`,
		groupID, fromOp, toOp,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var seen []uint64
	for rows.Next() {
		var op uint64
		if err := rows.Scan(&op); err != nil {
			return nil, err
		}
		seen = append(seen, op)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var missing []uint64
	expect := fromOp + 1
	for _, op := range seen {
		for expect < op {
			missing = append(missing, expect)
			expect++
		}
		expect = op + 1
	}
	for expect <= toOp {
		missing = append(missing, expect)
		expect++
	}
	return missing, nil
}

// QueryEvents returns committed audit events for groupID ordered by PK.
func (s *AsyncSink) QueryEvents(ctx context.Context, groupID string) ([]Event, error) {
	if s.db == nil {
		return nil, errors.New("audit: sqlite backend not configured")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT group_id, vsr_op, sub_cmd_index, event_seq, timestamp_nano,
		        mesh_id, action, actor, target, detail
		 FROM control_audit_events
		 WHERE group_id = ?
		 ORDER BY vsr_op ASC, sub_cmd_index ASC, event_seq ASC`,
		groupID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		if err := rows.Scan(
			&ev.GroupID, &ev.VsrOp, &ev.SubCmdIndex, &ev.EventSeq,
			&ev.TimestampNano, &ev.MeshID, &ev.Action, &ev.Actor, &ev.Target, &ev.Detail,
		); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// QueryTelemetry returns Interop Zone flow rows ordered by (node_id, collector_seq).
func (s *AsyncSink) QueryTelemetry(ctx context.Context, nodeID string) ([]TelemetryRow, error) {
	if s.db == nil {
		return nil, errors.New("audit: sqlite backend not configured")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT node_id, collector_seq, timestamp_nano, mesh_id, zone,
		        src_ip, dst_ip, proto, bytes, packets, decision
		 FROM interop_flow_telemetry
		 WHERE node_id = ?
		 ORDER BY collector_seq ASC`,
		nodeID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TelemetryRow
	for rows.Next() {
		var row TelemetryRow
		if err := rows.Scan(
			&row.NodeID, &row.CollectorSeq, &row.TimestampNano, &row.MeshID,
			&row.Zone, &row.SrcIP, &row.DstIP, &row.Proto, &row.Bytes, &row.Packets, &row.Decision,
		); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// Close flushes all queued records and closes underlying SQLite/JSONL handles.
func (s *AsyncSink) Close() error {
	var closeErr error
	s.once.Do(func() {
		s.closed.Store(true)
		s.cancel()
		s.wg.Wait()
		s.jsonlMu.Lock()
		if s.jsonlBuf != nil {
			if err := s.jsonlBuf.Flush(); err != nil {
				s.recordWriteError(fmt.Errorf("audit: close flush jsonl: %w", err))
				if closeErr == nil {
					closeErr = err
				}
			}
			s.jsonlBuf = nil
		}
		if s.jsonlFile != nil {
			if err := s.jsonlFile.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
			s.jsonlFile = nil
		}
		s.jsonlMu.Unlock()
		if s.db != nil {
			if err := s.db.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}
