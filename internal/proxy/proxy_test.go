package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/demo"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/proxy"
	"github.com/simodc/s3cap/internal/sigv4"
)

func setupTestProxy(t *testing.T, upstreamURL, dbPath string, mode config.Mode, budget int64) (*httptest.Server, *ledger.Ledger) {
	t.Helper()
	cfg := &config.Config{
		Listen:     "127.0.0.1:0",
		Mode:       mode,
		SQLitePath: dbPath,
		Upstream: config.UpstreamConfig{
			Endpoint:          upstreamURL,
			Region:            "us-east-1",
			AccessKey:         "UP_AK",
			SecretKey:         "UP_SK",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "dev",
			AccessKey:       "AK_DEV",
			SecretKey:       "SK_DEV",
			BudgetBytes:     budget,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"*"},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(cfg, l)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(p), l
}

func Test32ParallelGETsZeroOvershoot(t *testing.T) {
	const objSize = 256 * 1024
	const budget = 10 * objSize
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()

	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	srv, l := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, budget)
	defer srv.Close()
	defer l.Close()

	stats := demo.RunParallelBurst(srv.URL, 32, "AK_DEV", "SK_DEV")
	if stats.Other != 0 {
		t.Fatalf("unexpected non-200/403 responses: %d", stats.Other)
	}
	if stats.OK != 10 || stats.Denied != 22 {
		t.Fatalf("got ok=%d denied=%d, want ok=10 denied=22", stats.OK, stats.Denied)
	}
	if stats.TotalBytes != budget {
		t.Fatalf("got %d bytes, want exact budget %d (0 overshoot)", stats.TotalBytes, budget)
	}
}

func Test200ParallelGETsZeroOvershoot(t *testing.T) {
	const objSize = 32 * 1024
	const budget = 50 * objSize
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()

	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	srv, l := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, budget)
	defer srv.Close()
	defer l.Close()

	stats := demo.RunParallelBurst(srv.URL, 200, "AK_DEV", "SK_DEV")
	if stats.Other != 0 {
		t.Fatalf("unexpected errors under 200 parallel GETs: %d", stats.Other)
	}
	if stats.OK != 50 || stats.Denied != 150 {
		t.Fatalf("got ok=%d denied=%d, want ok=50 denied=150", stats.OK, stats.Denied)
	}
	if stats.TotalBytes != budget {
		t.Fatalf("got %d bytes, want exact budget %d", stats.TotalBytes, budget)
	}
}

func TestObserveModeLogsWouldDenyWithoutBlocking(t *testing.T) {
	const objSize = 64 * 1024
	const budget = 5 * objSize
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()

	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	srv, l := setupTestProxy(t, s3.URL, dbPath, config.ModeObserve, budget)
	defer srv.Close()
	defer l.Close()

	stats := demo.RunParallelBurst(srv.URL, 12, "AK_DEV", "SK_DEV")
	// Drain all active server handler goroutines so post-stream RecordAudit writes complete.
	srv.Close()
	if stats.OK != 12 || stats.Denied != 0 || stats.Other != 0 {
		t.Fatalf("observe mode should allow all 12: %+v", stats)
	}
	n, err := l.CountDecisions(context.Background(), "observe-would-deny")
	if err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Fatalf("got observe-would-deny=%d, want 7", n)
	}
}

func TestRangeRequestBillsOnlyRequestedSpan(t *testing.T) {
	const objSize = 100 * 1024 // 100 KB object
	const budget = 2000        // only 2,000 bytes budget
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()

	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	srv, l := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, budget)
	defer srv.Close()
	defer l.Close()

	client := &http.Client{Timeout: 10 * time.Second}
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/big.bin", nil)
		req.Header.Set("Range", "bytes=0-999")
		sigv4.SignRequest(req, "AK_DEV", "SK_DEV", "", "us-east-1", "s3", time.Now().UTC())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPartialContent || n != 1000 {
			t.Fatalf("range #%d: got status=%d bytes=%d, want 206 and 1000", i, resp.StatusCode, n)
		}
	}

	// 3rd 1000-byte range must exceed 2000-byte budget -> 403.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/b/big.bin", nil)
	req.Header.Set("Range", "bytes=0-999")
	sigv4.SignRequest(req, "AK_DEV", "SK_DEV", "", "us-east-1", "s3", time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("3rd range should be 403, got %d", resp.StatusCode)
	}
}

func TestReadOnlyRejectsWriteMethods(t *testing.T) {
	s3 := demo.NewMockS3Server(1024)
	defer s3.Close()

	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	srv, l := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, 1024*1024)
	defer srv.Close()
	defer l.Close()

	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPost} {
		req, _ := http.NewRequest(method, srv.URL+"/b/k", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s expected 405, got %d", method, resp.StatusCode)
		}
	}
}

func TestRestartPersistenceAndFailClosedOnSQLiteFailure(t *testing.T) {
	const objSize = 64 * 1024
	const budget = 3 * objSize
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()
	dbPath := filepath.Join(t.TempDir(), "s3cap.db")

	// Session 1: consume 2 of 3 units.
	srv1, l1 := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, budget)
	for i := 0; i < 2; i++ {
		code, n, err := demo.SignedGET(http.DefaultClient, srv1.URL, "/b/k", "AK_DEV", "SK_DEV")
		if err != nil || code != 200 || n != objSize {
			t.Fatalf("session 1 get %d failed: code=%d n=%d err=%v", i, code, n, err)
		}
	}
	srv1.Close()
	l1.Close()

	// Session 2 (restart): only 1 unit left, 2nd must be 403.
	srv2, l2 := setupTestProxy(t, s3.URL, dbPath, config.ModeEnforce, budget)
	defer srv2.Close()
	defer l2.Close()

	code, n, err := demo.SignedGET(http.DefaultClient, srv2.URL, "/b/k3", "AK_DEV", "SK_DEV")
	if err != nil || code != 200 || n != objSize {
		t.Fatalf("session 2 get 3 failed: code=%d n=%d err=%v", code, n, err)
	}
	code, _, err = demo.SignedGET(http.DefaultClient, srv2.URL, "/b/k4", "AK_DEV", "SK_DEV")
	if err != nil || code != 403 {
		t.Fatalf("session 2 get 4 expected 403, got %d (err=%v)", code, err)
	}

	// Sabotage SQLite table at runtime -> proxy MUST fail-closed with 503.
	if _, err := l2.DB().Exec("DROP TABLE budget_windows"); err != nil {
		t.Fatal(err)
	}
	code, _, err = demo.SignedGET(http.DefaultClient, srv2.URL, "/b/k5", "AK_DEV", "SK_DEV")
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("SQLite failure MUST fail-closed with 503, got %d (err=%v)", code, err)
	}
}

func BenchmarkProxy1MBObject(b *testing.B) {
	const objSize = 1024 * 1024
	s3 := demo.NewMockS3Server(objSize)
	defer s3.Close()
	dbPath := filepath.Join(b.TempDir(), "bench.db")

	cfg := &config.Config{
		Listen:     "127.0.0.1:0",
		Mode:       config.ModeEnforce,
		SQLitePath: dbPath,
		Upstream: config.UpstreamConfig{
			Endpoint:          s3.URL,
			Region:            "us-east-1",
			AccessKey:         "UP_AK",
			SecretKey:         "UP_SK",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "bench",
			AccessKey:       "AK_BENCH",
			SecretKey:       "SK_BENCH",
			BudgetBytes:     100 * 1024 * 1024 * 1024,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"*"},
		}},
	}
	_ = cfg.Validate()
	l, _ := ledger.Open(dbPath)
	defer l.Close()
	p, _ := proxy.New(cfg, l)
	srv := httptest.NewServer(p)
	defer srv.Close()

	client := &http.Client{Timeout: 10 * time.Second}
	b.SetBytes(objSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		code, n, err := demo.SignedGET(client, srv.URL, "/b/obj.bin", "AK_BENCH", "SK_BENCH")
		if err != nil || code != 200 || n != objSize {
			b.Fatalf("bench failed: code=%d n=%d err=%v", code, n, err)
		}
	}
}
