package ledger

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"os"
	"sync"

	_ "modernc.org/sqlite"
)

type ReserveResult struct {
	Allowed         bool
	WindowStart     int64
	ReservedBytes   int64
	UsedAndReserved int64
	BudgetBytes     int64
}

type UsageRow struct {
	Identity      string
	WindowStart   int64
	UsedBytes     int64
	ReservedBytes int64
}

type Ledger struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(path string) (*Ledger, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite ledger %s: %w", path, err)
	}
	// Single writer connection guarantees clean serialization of BEGIN IMMEDIATE transactions.
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS budget_windows (
		identity TEXT NOT NULL,
		window_start INTEGER NOT NULL,
		used_bytes INTEGER NOT NULL DEFAULT 0,
		reserved_bytes INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (identity, window_start)
	);
	CREATE TABLE IF NOT EXISTS audit_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,
		identity TEXT NOT NULL,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		requested_bytes INTEGER NOT NULL,
		streamed_bytes INTEGER NOT NULL,
		decision TEXT NOT NULL,
		mode TEXT NOT NULL,
		reason TEXT NOT NULL
	);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	if path != "" && path != ":memory:" {
		_ = os.Chmod(path, 0o600)
	}
	return &Ledger{db: db}, nil
}

func (l *Ledger) Close() error {
	if l.db == nil {
		return nil
	}
	return l.db.Close()
}

// Reserve atomically reserves bytesNeeded BEFORE streaming any object bytes.
// Any SQLite error returns an error so the caller fails closed (HTTP 503, 0 bytes).
func (l *Ledger) Reserve(ctx context.Context, identity string, windowSec, budgetBytes, bytesNeeded, nowUnix int64) (ReserveResult, error) {
	if windowSec <= 0 {
		return ReserveResult{}, fmt.Errorf("invalid windowSec=%d", windowSec)
	}
	if bytesNeeded < 0 {
		return ReserveResult{}, fmt.Errorf("invalid negative bytesNeeded=%d", bytesNeeded)
	}
	winStart := nowUnix - ((nowUnix%windowSec + windowSec) % windowSec)

	l.mu.Lock()
	defer l.mu.Unlock()

	conn, err := l.db.Conn(ctx)
	if err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite BEGIN IMMEDIATE: %w", err)
	}
	rollback := true
	defer func() {
		if rollback {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	if _, err := conn.ExecContext(ctx,
		`INSERT OR IGNORE INTO budget_windows (identity, window_start, used_bytes, reserved_bytes)
		 VALUES (?, ?, 0, 0)`,
		identity, winStart,
	); err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite insert window: %w", err)
	}

	var used, reserved int64
	if err := conn.QueryRowContext(ctx,
		`SELECT used_bytes, reserved_bytes FROM budget_windows WHERE identity = ? AND window_start = ?`,
		identity, winStart,
	).Scan(&used, &reserved); err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite select window: %w", err)
	}

	current := used + reserved
	if bytesNeeded > math.MaxInt64-current {
		return ReserveResult{
			Allowed:         false,
			WindowStart:     winStart,
			ReservedBytes:   0,
			UsedAndReserved: current,
			BudgetBytes:     budgetBytes,
		}, nil
	}
	projected := current + bytesNeeded
	if projected > budgetBytes {
		return ReserveResult{
			Allowed:         false,
			WindowStart:     winStart,
			ReservedBytes:   0,
			UsedAndReserved: current,
			BudgetBytes:     budgetBytes,
		}, nil
	}

	if _, err := conn.ExecContext(ctx,
		`UPDATE budget_windows SET reserved_bytes = reserved_bytes + ?
		 WHERE identity = ? AND window_start = ?`,
		bytesNeeded, identity, winStart,
	); err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite update reserve: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return ReserveResult{}, fmt.Errorf("sqlite commit reserve: %w", err)
	}
	rollback = false

	return ReserveResult{
		Allowed:         true,
		WindowStart:     winStart,
		ReservedBytes:   bytesNeeded,
		UsedAndReserved: projected,
		BudgetBytes:     budgetBytes,
	}, nil
}

// Finalize reconciles a pre-stream reservation with actual bytes delivered.
// If a client aborts mid-download, unused reserved bytes are returned to the window.
func (l *Ledger) Finalize(ctx context.Context, identity string, windowStart, reservedBytes, actualStreamed int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	conn, err := l.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("sqlite conn finalize: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("sqlite BEGIN IMMEDIATE finalize: %w", err)
	}
	rollback := true
	defer func() {
		if rollback {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	if _, err := conn.ExecContext(ctx,
		`UPDATE budget_windows
		 SET reserved_bytes = MAX(0, reserved_bytes - ?),
		     used_bytes = used_bytes + ?
		 WHERE identity = ? AND window_start = ?`,
		reservedBytes, actualStreamed, identity, windowStart,
	); err != nil {
		return fmt.Errorf("sqlite finalize update: %w", err)
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("sqlite commit finalize: %w", err)
	}
	rollback = false
	return nil
}

func (l *Ledger) RecordAudit(ctx context.Context, ts int64, identity, method, path string, reqBytes, streamedBytes int64, decision, mode, reason string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.db.ExecContext(ctx,
		`INSERT INTO audit_events (ts, identity, method, path, requested_bytes, streamed_bytes, decision, mode, reason)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts, identity, method, path, reqBytes, streamedBytes, decision, mode, reason,
	)
	return err
}

func (l *Ledger) UsageSummary(ctx context.Context) ([]UsageRow, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rows, err := l.db.QueryContext(ctx,
		`SELECT identity, window_start, used_bytes, reserved_bytes
		 FROM budget_windows ORDER BY window_start DESC, identity ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageRow
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.Identity, &r.WindowStart, &r.UsedBytes, &r.ReservedBytes); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (l *Ledger) CountDecisions(ctx context.Context, decision string) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var n int64
	err := l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE decision = ?`, decision).Scan(&n)
	return n, err
}

// DB exposes the underlying *sql.DB for testing fail-closed behavior.
func (l *Ledger) DB() *sql.DB {
	return l.db
}
