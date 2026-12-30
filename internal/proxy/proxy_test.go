package proxy_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/proxy"
	"github.com/simodc/s3cap/internal/sigv4"
)

const (
	testAccessKey   = "AKIA_TEST_AGENT"
	testSecretKey   = "SECRET_TEST_AGENT_KEY_0123456789"
	upstreamAK      = "AKIA_UPSTREAM_PROXY"
	upstreamSK      = "SECRET_UPSTREAM_PROXY_KEY_987654"
	testRegion      = "us-east-1"
)

func newMockS3(t *testing.T, objects map[string][]byte, verifyUpstreamSig bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(mockS3Handler(objects, verifyUpstreamSig, false))
}

func mockS3Handler(objects map[string][]byte, verifyUpstreamSig bool, omitContentLength bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifyUpstreamSig {
			auth, err := sigv4.ParseAuthorization(r.Header.Get("Authorization"))
			if err != nil || auth.AccessKey != upstreamAK {
				http.Error(w, "upstream auth failed", http.StatusForbidden)
				return
			}
			if err := sigv4.VerifyRequest(r, auth, upstreamSK, time.Now().UTC(), 900); err != nil {
				http.Error(w, "upstream sig mismatch: "+err.Error(), http.StatusForbidden)
				return
			}
		}

		// ListObjectsV2
		if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "list-type=2") {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>models</Name><KeyCount>1</KeyCount></ListBucketResult>`))
			return
		}

		data, ok := objects[r.URL.Path]
		if !ok {
			http.Error(w, "NoSuchKey", http.StatusNotFound)
			return
		}

		if r.Method == http.MethodHead {
			if !omitContentLength {
				w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			}
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
			return
		}

		// Handle single-range GET
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			spec := strings.TrimPrefix(rng, "bytes=")
			sStr, eStr, _ := strings.Cut(spec, "-")
			start, _ := strconv.Atoi(sStr)
			end := len(data) - 1
			if eStr != "" {
				if e, err := strconv.Atoi(eStr); err == nil && e < end {
					end = e
				}
			}
			slice := data[start : end+1]
			w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
			return
		}

		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
}

func newTestProxy(t *testing.T, upstreamURL string, mode config.Mode, budgetBytes int64) (*httptest.Server, *ledger.Ledger, *proxy.Proxy) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "s3cap.db")
	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	cfg := &config.Config{
		Listen:              "127.0.0.1:0",
		Mode:                mode,
		SQLitePath:          dbPath,
		MaxClockSkewSeconds: 900,
		Upstream: config.UpstreamConfig{
			Endpoint:  upstreamURL,
			Region:    testRegion,
			AccessKey: upstreamAK,
			SecretKey: upstreamSK,
		},
		Identities: []config.IdentityConfig{
			{
				Name:          "ml-agent",
				AccessKey:     testAccessKey,
				SecretKey:     testSecretKey,
				BudgetBytes:   budgetBytes,
				WindowSeconds: 3600,
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	p, err := proxy.New(cfg, l)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, l, p
}

func signedReq(t *testing.T, method, urlStr, rangeHdr string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	sigv4.SignRequest(req, testAccessKey, testSecretKey, "", testRegion, "s3", time.Now().UTC())
	return req
}

func TestConcurrentExfiltrationExactCap(t *testing.T) {
	const (
		objSize     = 1 << 20 // 1 MiB
		budgetBytes = 10 * objSize
		concurrency = 32
	)
	payload := bytes.Repeat([]byte("A"), objSize)
	upstream := newMockS3(t, map[string][]byte{"/weights/shard.bin": payload}, true)
	defer upstream.Close()

	srv, l, _ := newTestProxy(t, upstream.URL, config.ModeEnforce, budgetBytes)

	var okCount, denyCount, totalBytes int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	client := &http.Client{Timeout: 15 * time.Second}

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := signedReq(t, http.MethodGet, srv.URL+"/weights/shard.bin", "")
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			n, _ := io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				atomic.AddInt64(&okCount, 1)
				atomic.AddInt64(&totalBytes, n)
			case http.StatusForbidden:
				atomic.AddInt64(&denyCount, 1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}

	close(start)
	wg.Wait()

	if okCount != 10 || denyCount != 22 {
		t.Fatalf("expected 10 OK / 22 403, got %d OK / %d 403", okCount, denyCount)
	}
	if totalBytes != budgetBytes {
		t.Fatalf("expected exact %d bytes streamed, got %d (overshoot=%d)", budgetBytes, totalBytes, totalBytes-budgetBytes)
	}

	rows, err := l.UsageSummary(context.Background())
	if err != nil {
		t.Fatalf("UsageSummary: %v", err)
	}
	if len(rows) != 1 || rows[0].UsedBytes != budgetBytes || rows[0].ReservedBytes != 0 {
		t.Fatalf("unexpected ledger state: %+v", rows)
	}
}

func TestStreamingAndClientAbortReconciliation(t *testing.T) {
	const (
		objSize     = 16 << 20 // 16 MiB
		budgetBytes = 20 << 20 // 20 MiB
	)

	// Slow chunked upstream so client can abort mid-stream deterministically.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", strconv.Itoa(objSize))
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(objSize))
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		chunk := make([]byte, 64*1024)
		for sent := 0; sent < objSize; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}))
	defer upstream.Close()

	srv, l, _ := newTestProxy(t, upstream.URL, config.ModeEnforce, budgetBytes)

	ctx, cancel := context.WithCancel(context.Background())
	req := signedReq(t, http.MethodGet, srv.URL+"/weights/huge.bin", "").WithContext(ctx)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	// Read only 256 KiB then abort the connection mid-stream.
	buf := make([]byte, 256*1024)
	_, _ = io.ReadFull(resp.Body, buf)
	cancel()
	_ = resp.Body.Close()

	// Wait briefly for server handler goroutine to run Finalize.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := l.UsageSummary(context.Background())
		if err == nil && len(rows) == 1 && rows[0].ReservedBytes == 0 {
			if rows[0].UsedBytes >= objSize {
				t.Fatalf("abort did not release unused reservation: used=%d (object=%d)", rows[0].UsedBytes, objSize)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	rows, _ := l.UsageSummary(context.Background())
	t.Fatalf("timed out waiting for Finalize to release reservation; state=%+v", rows)
}

func TestTLSUpstream(t *testing.T) {
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	tlsUpstream := httptest.NewTLSServer(mockS3Handler(map[string][]byte{"/secure/model.safetensors": payload}, true, false))
	defer tlsUpstream.Close()

	srv, _, p := newTestProxy(t, tlsUpstream.URL, config.ModeEnforce, 200*1024)
	p.SetHTTPClient(tlsUpstream.Client())

	// First GET (128 KiB) fits inside 200 KiB budget.
	resp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/secure/model.safetensors", ""))
	if err != nil {
		t.Fatalf("TLS GET 1: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("TLS GET 1 mismatch: status=%d len=%d", resp.StatusCode, len(got))
	}

	// Second GET (128 KiB) exceeds 200 KiB budget -> 403.
	resp2, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/secure/model.safetensors", ""))
	if err != nil {
		t.Fatalf("TLS GET 2: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on second TLS GET, got %d", resp2.StatusCode)
	}
}

func TestFailClosedOnSQLiteError(t *testing.T) {
	upstream := newMockS3(t, map[string][]byte{"/bucket/file.bin": bytes.Repeat([]byte("Z"), 4096)}, true)
	defer upstream.Close()

	srv, l, _ := newTestProxy(t, upstream.URL, config.ModeEnforce, 10*1024*1024)
	// Force SQLite error by closing the DB underneath the proxy.
	_ = l.DB().Close()

	resp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/bucket/file.bin", ""))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed, got %d (%s)", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "BudgetLedgerUnavailable") {
		t.Fatalf("expected BudgetLedgerUnavailable XML, got %s", string(body))
	}
}

func TestReadOnlyRangeObserveMetadataAndMissingCL(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789"), 1000) // 10,000 bytes
	upstream := newMockS3(t, map[string][]byte{"/models/a.bin": payload}, true)
	defer upstream.Close()

	// 1. Enforce mode with 2500-byte budget
	srv, l, _ := newTestProxy(t, upstream.URL, config.ModeEnforce, 2500)

	// PUT rejected with 405
	putResp, err := http.DefaultClient.Do(signedReq(t, http.MethodPut, srv.URL+"/models/a.bin", ""))
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for PUT, got %d", putResp.StatusCode)
	}

	// Unsigned request rejected with 403
	unauthResp, err := http.Get(srv.URL + "/models/a.bin")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unsigned GET, got %d", unauthResp.StatusCode)
	}

	// HEAD & ListObjectsV2 pass through as metadata without consuming budget
	headResp, err := http.DefaultClient.Do(signedReq(t, http.MethodHead, srv.URL+"/models/a.bin", ""))
	if err != nil || headResp.StatusCode != http.StatusOK || headResp.Header.Get("X-S3Cap-Decision") != "pass-metadata" {
		t.Fatalf("HEAD metadata failed: err=%v status=%v hdr=%v", err, headResp.StatusCode, headResp.Header.Get("X-S3Cap-Decision"))
	}
	_ = headResp.Body.Close()

	listResp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/models?list-type=2", ""))
	if err != nil || listResp.StatusCode != http.StatusOK || listResp.Header.Get("X-S3Cap-Decision") != "pass-metadata" {
		t.Fatalf("ListObjectsV2 metadata failed: err=%v status=%v", err, listResp.StatusCode)
	}
	_ = listResp.Body.Close()

	// Two 1000-byte Range GETs succeed (2000 <= 2500), third 1000-byte Range GET is denied (3000 > 2500)
	for i := 0; i < 2; i++ {
		rResp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/models/a.bin", "bytes=0-999"))
		if err != nil {
			t.Fatalf("Range GET %d: %v", i, err)
		}
		b, _ := io.ReadAll(rResp.Body)
		_ = rResp.Body.Close()
		if rResp.StatusCode != http.StatusPartialContent || len(b) != 1000 {
			t.Fatalf("Range GET %d unexpected: status=%d len=%d", i, rResp.StatusCode, len(b))
		}
	}
	rDeny, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, srv.URL+"/models/a.bin", "bytes=0-999"))
	if err != nil {
		t.Fatalf("Range GET 3: %v", err)
	}
	_ = rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on 3rd range GET, got %d", rDeny.StatusCode)
	}

	// Verify ledger charged exactly 2000 bytes
	rows, _ := l.UsageSummary(context.Background())
	if len(rows) != 1 || rows[0].UsedBytes != 2000 || rows[0].ReservedBytes != 0 {
		t.Fatalf("expected 2000 used / 0 reserved, got %+v", rows)
	}

	// 2. Observe mode logs observe-would-deny without blocking
	obsSrv, obsLedger, _ := newTestProxy(t, upstream.URL, config.ModeObserve, 1000)
	obsResp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, obsSrv.URL+"/models/a.bin", ""))
	if err != nil {
		t.Fatalf("observe GET: %v", err)
	}
	obsBody, _ := io.ReadAll(obsResp.Body)
	_ = obsResp.Body.Close()
	if obsResp.StatusCode != http.StatusOK || len(obsBody) != len(payload) {
		t.Fatalf("observe mode should not block: status=%d len=%d", obsResp.StatusCode, len(obsBody))
	}
	if obsResp.Header.Get("X-S3Cap-Decision") != "observe-would-deny" {
		t.Fatalf("expected X-S3Cap-Decision=observe-would-deny, got %q", obsResp.Header.Get("X-S3Cap-Decision"))
	}
	obsCount, _ := obsLedger.CountDecisions(context.Background(), "observe-would-deny")
	if obsCount != 1 {
		t.Fatalf("expected 1 observe-would-deny audit row, got %d", obsCount)
	}

	// 3. Missing Content-Length on upstream HEAD fails closed (502)
	noCLUpstream := httptest.NewServer(mockS3Handler(map[string][]byte{"/models/a.bin": payload}, true, true))
	defer noCLUpstream.Close()
	noCLSrv, _, _ := newTestProxy(t, noCLUpstream.URL, config.ModeEnforce, 100000)
	noCLResp, err := http.DefaultClient.Do(signedReq(t, http.MethodGet, noCLSrv.URL+"/models/a.bin", ""))
	if err != nil {
		t.Fatalf("noCL GET: %v", err)
	}
	_ = noCLResp.Body.Close()
	if noCLResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 fail-closed on missing Content-Length, got %d", noCLResp.StatusCode)
	}
}

func BenchmarkProxyThroughput1MB(b *testing.B) {
	payload := bytes.Repeat([]byte("M"), 1<<20)
	upstream := httptest.NewServer(mockS3Handler(map[string][]byte{"/bench/1mb.bin": payload}, true, false))
	defer upstream.Close()

	dbPath := filepath.Join(b.TempDir(), "bench.db")
	l, err := ledger.Open(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()

	cfg := &config.Config{
		Listen:              "127.0.0.1:0",
		Mode:                config.ModeEnforce,
		SQLitePath:          dbPath,
		MaxClockSkewSeconds: 900,
		Upstream: config.UpstreamConfig{
			Endpoint:  upstream.URL,
			Region:    testRegion,
			AccessKey: upstreamAK,
			SecretKey: upstreamSK,
		},
		Identities: []config.IdentityConfig{{
			Name:          "bench",
			AccessKey:     testAccessKey,
			SecretKey:     testSecretKey,
			BudgetBytes:   1 << 50,
			WindowSeconds: 3600,
		}},
	}
	p, err := proxy.New(cfg, l)
	if err != nil {
		b.Fatal(err)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()

	client := &http.Client{}
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/bench/1mb.bin", nil)
		sigv4.SignRequest(req, testAccessKey, testSecretKey, "", testRegion, "s3", time.Now().UTC())
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
}
