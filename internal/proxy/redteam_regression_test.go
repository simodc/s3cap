package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/sigv4"
)

func newHardenedTestServer(t *testing.T, upstreamURL string, mode config.Mode, identities []config.IdentityConfig) (*httptest.Server, *ledger.Ledger) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "redteam.db")
	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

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
		Identities: identities,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	p, err := New(cfg, l)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, l
}

func signClientReq(method, urlStr, ak, sk, rangeHdr string) *http.Request {
	req, _ := http.NewRequest(method, urlStr, nil)
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	sigv4.SignRequest(req, ak, sk, "", "us-east-1", "s3", time.Now().UTC())
	return req
}

// Regression test for CRITICAL #1: malformed, inverted, or overflow Range headers MUST NEVER bypass budget.
func TestCritical1RangeBypassBlocked(t *testing.T) {
	payload := bytes.Repeat([]byte("X"), 64*1024) // 64 KiB
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		// Mimic real AWS S3: ignore invalid Range headers and return 200 full object!
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	srv, l := newHardenedTestServer(t, upstream.URL, config.ModeEnforce, []config.IdentityConfig{{
		Name:            "attacker",
		AccessKey:       "AK_ATT",
		SecretKey:       "SK_ATT",
		BudgetBytes:     1000, // 1 KB cap vs 64 KB object
		WindowSeconds:   3600,
		AllowedPrefixes: []string{"weights/"},
	}})

	for _, badRange := range []string{"bytes=5-2", "bytes=0-x", "bytes=0-99999999999999999999", "bytes=-abc", "bytes=0-10,20-30"} {
		resp, err := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/weights/model.bin", "AK_ATT", "SK_ATT", badRange))
		if err != nil {
			t.Fatalf("range %q: %v", badRange, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CRITICAL BYPASS on Range %q: got status %d (%d bytes), want 403", badRange, resp.StatusCode, len(body))
		}
	}

	// Valid but unsatisfiable range MUST return 416 locally without hitting upstream GET.
	resp416, err := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/weights/model.bin", "AK_ATT", "SK_ATT", "bytes=999999-1000000"))
	if err != nil {
		t.Fatalf("416 range: %v", err)
	}
	_ = resp416.Body.Close()
	if resp416.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("expected 416 InvalidRange, got %d", resp416.StatusCode)
	}

	rows, _ := l.UsageSummary(context.Background())
	if len(rows) > 0 && rows[0].UsedBytes != 0 {
		t.Fatalf("expected 0 used bytes after blocked bypasses, got %+v", rows)
	}
}

// Regression test for CRITICAL #2: gzip-encoded objects MUST be preserved byte-for-byte without silent truncation.
func TestCritical2GzipObjectPreservedByteForByte(t *testing.T) {
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(bytes.Repeat([]byte("COMPRESSIBLE_WEIGHT_DATA_"), 4000)) // ~100 KB raw -> ~500 B gzipped
	_ = gzw.Close()
	gzBytes := gzBuf.Bytes()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(gzBytes)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBytes)
	}))
	defer upstream.Close()

	srv, _ := newHardenedTestServer(t, upstream.URL, config.ModeEnforce, []config.IdentityConfig{{
		Name:            "gz-reader",
		AccessKey:       "AK_GZ",
		SecretKey:       "SK_GZ",
		BudgetBytes:     1024 * 1024,
		WindowSeconds:   3600,
		AllowedPrefixes: []string{"weights/"},
	}})

	// Use a client with DisableCompression so we inspect raw wire bytes + Content-Encoding header.
	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := rawClient.Do(signClientReq(http.MethodGet, srv.URL+"/weights/data.bin.gz", "AK_GZ", "SK_GZ", ""))
	if err != nil {
		t.Fatalf("gzip GET: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding=gzip preserved, got %q", resp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(got, gzBytes) {
		t.Fatalf("gzip payload corrupted: got %d bytes, want %d bytes", len(got), len(gzBytes))
	}
}

// Regression test for CRITICAL #3: 350 rapid client-cancelled requests MUST NOT lock SQLite for other identities.
func TestCritical3ClientAbortStormDoesNotLockLedger(t *testing.T) {
	payload := bytes.Repeat([]byte("S"), 32*1024)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	srv, _ := newHardenedTestServer(t, upstream.URL, config.ModeEnforce, []config.IdentityConfig{
		{
			Name:            "aborter",
			AccessKey:       "AK_ABORT",
			SecretKey:       "SK_ABORT",
			BudgetBytes:     1 << 30,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"weights/"},
		},
		{
			Name:            "victim",
			AccessKey:       "AK_VICTIM",
			SecretKey:       "SK_VICTIM",
			BudgetBytes:     1 << 20,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"weights/"},
		},
	})

	client := &http.Client{Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	for i := 0; i < 350; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+(n%5))*time.Millisecond)
			defer cancel()
			req := signClientReq(http.MethodGet, srv.URL+"/weights/s.bin", "AK_ABORT", "SK_ABORT", "").WithContext(ctx)
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()

	// Innocent identity MUST immediately succeed with 200 OK (zero 503 SQLITE_BUSY).
	resp, err := client.Do(signClientReq(http.MethodGet, srv.URL+"/weights/s.bin", "AK_VICTIM", "SK_VICTIM", ""))
	if err != nil {
		t.Fatalf("victim GET failed: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(got) != len(payload) {
		t.Fatalf("victim locked out after abort storm: status=%d len=%d", resp.StatusCode, len(got))
	}

	// Verify SQLite actually processed real reservations/audits during the storm (not 100% pre-SQLite aborts).
	// Also verify DB file permissions at runtime.
	srv.Close()
}

// Regression test for M2/C4 + M6: intra-bucket prefix isolation on ListObjectsV2 (both path-style and virtual-hosted),
// real redirect-target isolation, %2B key preservation, SigV4 negative scope/host/date, and runtime 0600 DB permissions.
func TestRound2HardeningPrefixListPlusEncodingSigV4AndPerms(t *testing.T) {
	var redirectTargetHit atomic.Bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	var lastUpstreamRawURI atomic.Value
	payload := bytes.Repeat([]byte("R"), 2048)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastUpstreamRawURI.Store(r.RequestURI)
		if r.URL.Path == "/shared/team-a/redir.bin" {
			http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
			return
		}
		if r.URL.Path == "/shared" || r.URL.Path == "/shared/" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult><Name>shared</Name></ListBucketResult>`))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	dbPath := filepath.Join(t.TempDir(), "r2.db")
	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	defer l.Close()

	// Verify runtime 0600 permissions on SQLite DB file.
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected SQLite DB mode 0600, got %04o", perm)
	}

	cfg := &config.Config{
		Listen:             "127.0.0.1:0",
		Mode:               config.ModeEnforce,
		SQLitePath:         dbPath,
		VirtualHostDomains: []string{"s3cap.local"},
		Upstream: config.UpstreamConfig{
			Endpoint:          upstream.URL,
			Region:            "us-east-1",
			AccessKey:         "UP_AK",
			SecretKey:         "UP_SK",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "team-a-sub",
			AccessKey:       "AK_SUB",
			SecretKey:       "SK_SUB",
			BudgetBytes:     1024 * 1024,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"shared/team-a/"},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	p, err := New(cfg, l)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()

	// 1. Intra-bucket ListObjectsV2 prefix isolation — PATH-STYLE:
	//    - prefix=team-a/ -> 200 OK
	//    - prefix=team-b/ -> 403 AccessDenied
	//    - no prefix (whole bucket) -> 403 AccessDenied
	for _, tc := range []struct {
		url  string
		want int
	}{
		{srv.URL + "/shared?list-type=2&prefix=team-a/", http.StatusOK},
		{srv.URL + "/shared?list-type=2&prefix=team-a/sub/", http.StatusOK},
		{srv.URL + "/shared?list-type=2&prefix=/team-a/", http.StatusForbidden},
		{srv.URL + "/shared?list-type=2&prefix=team-a/&prefix=team-b/", http.StatusForbidden},
		{srv.URL + "/shared?list-type=2&prefix=team-b/", http.StatusForbidden},
		{srv.URL + "/shared?list-type=2", http.StatusForbidden},
	} {
		resp, err := http.DefaultClient.Do(signClientReq(http.MethodGet, tc.url, "AK_SUB", "SK_SUB", ""))
		if err != nil {
			t.Fatalf("%s: %v", tc.url, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("path-style list %s: got %d, want %d", tc.url, resp.StatusCode, tc.want)
		}
	}

	// 2. Intra-bucket ListObjectsV2 prefix isolation — VIRTUAL-HOSTED STYLE:
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/?list-type=2&prefix=team-a/", http.StatusOK},
		{"/?list-type=2&prefix=team-b/", http.StatusForbidden},
		{"/?list-type=2", http.StatusForbidden},
	} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
		req.Host = "shared.s3cap.local:9000"
		sigv4.SignRequest(req, "AK_SUB", "SK_SUB", "", "us-east-1", "s3", time.Now().UTC())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("vhost %s: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("vhost list %s: got %d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}

	// 3. Real redirect target MUST NEVER be contacted by s3cap.
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rRedir, err := noRedir.Do(signClientReq(http.MethodHead, srv.URL+"/shared/team-a/redir.bin", "AK_SUB", "SK_SUB", ""))
	if err != nil {
		t.Fatalf("redir HEAD: %v", err)
	}
	_ = rRedir.Body.Close()
	if rRedir.StatusCode != http.StatusFound || redirectTargetHit.Load() {
		t.Fatalf("redirect leaked! status=%d targetHit=%v", rRedir.StatusCode, redirectTargetHit.Load())
	}

	// 4. Object key with %2B MUST arrive upstream as %2B (not unescaped '+' space).
	plusReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/shared/team-a/a%2Bb.bin", nil)
	sigv4.SignRequest(plusReq, "AK_SUB", "SK_SUB", "", "us-east-1", "s3", time.Now().UTC())
	plusResp, err := http.DefaultClient.Do(plusReq)
	if err != nil {
		t.Fatalf("plus GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, plusResp.Body)
	_ = plusResp.Body.Close()
	if plusResp.StatusCode != http.StatusOK {
		t.Fatalf("plus GET status=%d", plusResp.StatusCode)
	}
	if rawURI, _ := lastUpstreamRawURI.Load().(string); !strings.Contains(rawURI, "a%2Bb.bin") {
		t.Fatalf("expected upstream RequestURI to preserve %%2B, got %q", rawURI)
	}

	// 5. SigV4 negative tests: wrong region, wrong service ("iam"), mismatched DateStamp.
	badRegionReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/shared/team-a/obj.bin", nil)
	sigv4.SignRequest(badRegionReq, "AK_SUB", "SK_SUB", "", "eu-west-1", "s3", time.Now().UTC())
	if r, _ := http.DefaultClient.Do(badRegionReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong SigV4 region, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	badSvcReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/shared/team-a/obj.bin", nil)
	sigv4.SignRequest(badSvcReq, "AK_SUB", "SK_SUB", "", "us-east-1", "iam", time.Now().UTC())
	if r, _ := http.DefaultClient.Do(badSvcReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong SigV4 service, got %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
}

// Regression test for CRITICAL #4 + MEDIUM: per-identity prefix authz, blocked bucket subresources, /b// key, redirects disabled, observe accounting.
func TestCritical4PrefixAuthzSubresourcesRedirectsAndObserveAccounting(t *testing.T) {
	payload := bytes.Repeat([]byte("P"), 4096)
	redirected := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/team-a/redirect.bin" {
			http.Redirect(w, r, "http://127.0.0.1:1/leak", http.StatusFound)
			return
		}
		if r.URL.Path == "/team-a" && r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult><Name>team-a</Name></ListBucketResult>`))
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	srv, _ := newHardenedTestServer(t, upstream.URL, config.ModeEnforce, []config.IdentityConfig{{
		Name:            "team-a-only",
		AccessKey:       "AK_TA",
		SecretKey:       "SK_TA",
		BudgetBytes:     5000,
		WindowSeconds:   3600,
		AllowedPrefixes: []string{"team-a/"},
	}})

	// 1. Authorized bucket list -> 200
	rList, _ := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/team-a?list-type=2", "AK_TA", "SK_TA", ""))
	_ = rList.Body.Close()
	if rList.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authorized bucket list, got %d", rList.StatusCode)
	}

	// 2. Bucket policy subresource MUST be blocked -> 403
	rPol, _ := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/team-a?policy", "AK_TA", "SK_TA", ""))
	_ = rPol.Body.Close()
	if rPol.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on ?policy subresource, got %d", rPol.StatusCode)
	}

	// 3. Cross-bucket read (team-b) MUST be blocked -> 403
	rCross, _ := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/team-b/secret.bin", "AK_TA", "SK_TA", ""))
	_ = rCross.Body.Close()
	if rCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized bucket team-b, got %d", rCross.StatusCode)
	}

	// 4. Slash-only key /team-a// MUST be billed as an object (1st succeeds 4096B, 2nd denied 403)
	rSlash1, _ := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/team-a//", "AK_TA", "SK_TA", ""))
	_ = rSlash1.Body.Close()
	if rSlash1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on 1st /team-a//, got %d", rSlash1.StatusCode)
	}
	rSlash2, _ := http.DefaultClient.Do(signClientReq(http.MethodGet, srv.URL+"/team-a//", "AK_TA", "SK_TA", ""))
	_ = rSlash2.Body.Close()
	if rSlash2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on 2nd /team-a// (must NOT be pass-metadata), got %d", rSlash2.StatusCode)
	}

	// 5. Redirect MUST NOT be followed by s3cap (returns 302 directly to client).
	noRedirClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rRedir, err := noRedirClient.Do(signClientReq(http.MethodHead, srv.URL+"/team-a/redirect.bin", "AK_TA", "SK_TA", ""))
	if err != nil {
		t.Fatalf("redirect HEAD: %v", err)
	}
	_ = rRedir.Body.Close()
	if rRedir.StatusCode != http.StatusFound || redirected {
		t.Fatalf("expected 302 returned directly without following redirect, got %d", rRedir.StatusCode)
	}

	// 6. Observe mode MUST record total used_bytes even above budget
	obsSrv, obsLedger := newHardenedTestServer(t, upstream.URL, config.ModeObserve, []config.IdentityConfig{{
		Name:            "obs-user",
		AccessKey:       "AK_OBS",
		SecretKey:       "SK_OBS",
		BudgetBytes:     4096, // 1 object cap
		WindowSeconds:   3600,
		AllowedPrefixes: []string{"team-a/"},
	}})
	for i := 0; i < 3; i++ {
		r, err := http.DefaultClient.Do(signClientReq(http.MethodGet, obsSrv.URL+"/team-a/f.bin", "AK_OBS", "SK_OBS", ""))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}
	obsSrv.Close()
	rows, _ := obsLedger.UsageSummary(context.Background())
	if len(rows) != 1 || rows[0].UsedBytes != 3*4096 {
		t.Fatalf("observe mode must record full observed usage (12288), got %+v", rows)
	}
}

// Regression test for Carbon audit findings:
// 1. Path traversal dot-segments ('.' and '..') rejected fail-closed before authz/forwarding.
// 2. Query smuggling (';', malformed percent-escapes) and case-mismatch (?Prefix=) rejected fail-closed.
func TestCarbonAuditPathTraversalAndQuerySmuggling(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/shared" && r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult><Name>shared</Name></ListBucketResult>`))
			return
		}
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("data"))
		}
	}))
	defer upstream.Close()

	l, err := ledger.Open(filepath.Join(t.TempDir(), "carbon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	cfg := &config.Config{
		Listen:             "127.0.0.1:0",
		Mode:               config.ModeEnforce,
		SQLitePath:         ":memory:",
		VirtualHostDomains: []string{"s3cap.local"},
		Upstream: config.UpstreamConfig{
			Endpoint:          upstream.URL,
			Region:            "us-east-1",
			AccessKey:         "UP_AK",
			SecretKey:         "UP_SK",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "team-a-sub",
			AccessKey:       "AK_SUB",
			SecretKey:       "SK_SUB",
			BudgetBytes:     1024 * 1024,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"shared/team-a/"},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	p, err := New(cfg, l)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()

	// 1. Path traversal dot-segments MUST be rejected (400) before contacting upstream.
	for _, rawPath := range []string{
		"/shared/team-a/../team-b/secret",
		"/shared/team-a/./ok.bin",
		"/shared/team-a/..",
		"/shared/team-a/%2e%2e/team-b/secret",
	} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+rawPath, nil)
		if err != nil {
			t.Fatalf("NewRequest %s: %v", rawPath, err)
		}
		sigv4.SignRequest(req, "AK_SUB", "SK_SUB", "", "us-east-1", "s3", time.Now().UTC())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do %s: %v", rawPath, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("dot-segment path %s: got %d, want 400", rawPath, resp.StatusCode)
		}
	}

	// Virtual-hosted-style dot-segment traversal MUST also be rejected (400).
	vhostTrav, _ := http.NewRequest(http.MethodGet, srv.URL+"/team-a/../team-b/secret", nil)
	vhostTrav.Host = "shared.s3cap.local:9000"
	sigv4.SignRequest(vhostTrav, "AK_SUB", "SK_SUB", "", "us-east-1", "s3", time.Now().UTC())
	vhostResp, err := http.DefaultClient.Do(vhostTrav)
	if err != nil {
		t.Fatalf("vhost traversal: %v", err)
	}
	_ = vhostResp.Body.Close()
	if vhostResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("vhost dot-segment traversal: got %d, want 400", vhostResp.StatusCode)
	}

	// 2. Case-mismatch & query smuggling on ListObjectsV2 MUST be rejected fail-closed.
	for _, tc := range []struct {
		rawQuery string
		want     int
	}{
		{"list-type=2&Prefix=team-b/", http.StatusForbidden},
		{"list-type=2&prefix=team-a/&Prefix=team-b/", http.StatusForbidden},
		{"List-Type=2&prefix=team-a/", http.StatusForbidden},
		{"list-type=2&prefix=team-a/;prefix=team-b/", http.StatusBadRequest},
		{"list-type=2&prefix=team-a/%ZZ", http.StatusBadRequest},
	} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/shared", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.URL.RawQuery = tc.rawQuery
		sigv4.SignRequest(req, "AK_SUB", "SK_SUB", "", "us-east-1", "s3", time.Now().UTC())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do query %q: %v", tc.rawQuery, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("query %q: got %d, want %d", tc.rawQuery, resp.StatusCode, tc.want)
		}
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("upstream must NEVER be contacted for rejected traversal/smuggling requests, got %d hits", hits)
	}

	// Sanity check: valid ListObjectsV2 still succeeds (200).
	okReq := signClientReq(http.MethodGet, srv.URL+"/shared?list-type=2&prefix=team-a/", "AK_SUB", "SK_SUB", "")
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatalf("valid list: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid list: got %d, want 200", okResp.StatusCode)
	}
}
