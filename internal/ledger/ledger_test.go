package ledger_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/simodc/s3cap/internal/ledger"
)

func TestWindowRolloverAndPersistence(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "persist.db")

	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	const (
		winSec = 3600
		budget = 1000
		t0     = 1798650000 // exact window boundary
	)

	// Consume 1000 bytes in window 0
	res, err := l.Reserve(ctx, "agent-1", winSec, budget, 1000, t0+12)
	if err != nil || !res.Allowed {
		t.Fatalf("expected first reserve allowed: res=%+v err=%v", res, err)
	}
	if err := l.Finalize(ctx, "agent-1", res.WindowStart, 1000, 1000); err != nil {
		t.Fatalf("Finalize: %v", err)
	}

	// Next byte in same window MUST be denied
	res2, err := l.Reserve(ctx, "agent-1", winSec, budget, 1, t0+3599)
	if err != nil || res2.Allowed {
		t.Fatalf("expected deny within same window: res=%+v err=%v", res2, err)
	}

	// Close & reopen DB (simulates process restart) -> still denied in same window!
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	l2, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer l2.Close()

	resAfterRestart, err := l2.Reserve(ctx, "agent-1", winSec, budget, 1, t0+3599)
	if err != nil || resAfterRestart.Allowed {
		t.Fatalf("expected budget cap to persist across restart: res=%+v err=%v", resAfterRestart, err)
	}

	// Window rollover (t0 + 3600) MUST grant fresh budget
	resNextWin, err := l2.Reserve(ctx, "agent-1", winSec, budget, 1000, t0+3600)
	if err != nil || !resNextWin.Allowed {
		t.Fatalf("expected fresh budget on window rollover: res=%+v err=%v", resNextWin, err)
	}
	if resNextWin.WindowStart == res.WindowStart {
		t.Fatalf("expected new WindowStart, got same %d", resNextWin.WindowStart)
	}
}
