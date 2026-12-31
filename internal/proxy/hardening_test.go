package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/sigv4"
)

func FuzzParseRangeLength(f *testing.F) {
	f.Add("bytes=0-999", int64(10000))
	f.Add("bytes=-500", int64(10000))
	f.Add("bytes=500-", int64(10000))
	f.Add("bytes=0-0,10-20", int64(10000))
	f.Add("bytes=999999-1000000", int64(100))
	f.Add("invalid", int64(100))
	f.Add("bytes=-999999999999999999999", int64(100))

	f.Fuzz(func(t *testing.T, hdr string, total int64) {
		if total < 0 {
			total = -total
		}
		n, ok := parseRangeLength(hdr, total)
		if ok && n < 0 {
			t.Fatalf("parseRangeLength(%q, %d) returned negative length %d", hdr, total, n)
		}
	})
}

func FuzzSigV4Parsers(f *testing.F) {
	f.Add("InvalidScheme foo", "b=2&a=1")
	f.Add("", "list-type=2&prefix=weights/2026")
	f.Add("AWS4-HMAC-SHA256 ,,,,", "x=1&y=a+b")

	f.Fuzz(func(t *testing.T, authHdr, rawQuery string) {
		_, _ = sigv4.ParseAuthorization(authHdr)
		_ = sigv4.CanonicalQueryString(rawQuery)
	})
}

func TestVirtualHostedStylePresignedRejectAndMetrics(t *testing.T) {
	payload := bytes.Repeat([]byte("V"), 4096)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/weights/" && strings.Contains(r.URL.RawQuery, "list-type=2") {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListBucketResult><Name>weights</Name></ListBucketResult>`))
			return
		}
		if r.URL.Path != "/weights/shard.bin" {
			http.NotFound(w, r)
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

	dbPath := filepath.Join(t.TempDir(), "vhost.db")
	l, err := ledger.Open(dbPath)
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}
	defer l.Close()

	cfg := &config.Config{
		Listen:             "127.0.0.1:0",
		Mode:               config.ModeEnforce,
		SQLitePath:         dbPath,
		VirtualHostDomains: []string{"s3cap.local"},
		Upstream: config.UpstreamConfig{
			Endpoint:          upstream.URL,
			Region:            "us-east-1",
			AccessKey:         "AKIA_UP",
			SecretKey:         "SECRET_UP",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "vh-agent",
			AccessKey:       "AKIA_VH",
			SecretKey:       "SECRET_VH",
			BudgetBytes:     5000, // allows 1x 4096B GET, denies 2nd
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"weights/"},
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

	metricsSrv := httptest.NewServer(p.MetricsHandler())
	defer metricsSrv.Close()

	// 1. Presigned URL MUST be rejected with 403
	preReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/weights/shard.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef", nil)
	preResp, err := http.DefaultClient.Do(preReq)
	if err != nil {
		t.Fatalf("presigned GET: %v", err)
	}
	_ = preResp.Body.Close()
	if preResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for presigned URL, got %d", preResp.StatusCode)
	}

	// 2. Virtual-hosted ListObjectsV2 (Host: weights.s3cap.local:9000, path: /?list-type=2)
	listReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/?list-type=2", nil)
	listReq.Host = "weights.s3cap.local:9000"
	sigv4.SignRequest(listReq, "AKIA_VH", "SECRET_VH", "", "us-east-1", "s3", time.Now().UTC())
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("vhost list: %v", err)
	}
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || listResp.Header.Get("X-S3Cap-Decision") != "pass-metadata" {
		t.Fatalf("vhost list failed: status=%d hdr=%q", listResp.StatusCode, listResp.Header.Get("X-S3Cap-Decision"))
	}

	// 3. Virtual-hosted object GET (Host: weights.s3cap.local:9000, path: /shard.bin) -> 200 OK
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/shard.bin", nil)
	getReq.Host = "weights.s3cap.local:9000"
	sigv4.SignRequest(getReq, "AKIA_VH", "SECRET_VH", "", "us-east-1", "s3", time.Now().UTC())
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("vhost GET 1: %v", err)
	}
	got, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("vhost GET 1 failed: status=%d len=%d", getResp.StatusCode, len(got))
	}

	// 4. Path-style GET to SAME identity MUST hit the same 5000B budget -> 403!
	pathReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/weights/shard.bin", nil)
	sigv4.SignRequest(pathReq, "AKIA_VH", "SECRET_VH", "", "us-east-1", "s3", time.Now().UTC())
	pathResp, err := http.DefaultClient.Do(pathReq)
	if err != nil {
		t.Fatalf("path GET 2: %v", err)
	}
	_ = pathResp.Body.Close()
	if pathResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-style budget exhaustion, got %d", pathResp.StatusCode)
	}

	// 4b. Anti-bypass regression: query parameters on an object path MUST NEVER bypass budget!
	for _, q := range []string{"policy=1", "list-type=2", "uploads=", "location=", "versioning="} {
		bypassReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/weights/shard.bin?"+q, nil)
		sigv4.SignRequest(bypassReq, "AKIA_VH", "SECRET_VH", "", "us-east-1", "s3", time.Now().UTC())
		bResp, err := http.DefaultClient.Do(bypassReq)
		if err != nil {
			t.Fatalf("bypass test %s: %v", q, err)
		}
		_ = bResp.Body.Close()
		if bResp.StatusCode != http.StatusForbidden {
			t.Fatalf("SECURITY BYPASS: object GET with ?%s returned %d instead of 403", q, bResp.StatusCode)
		}
	}

	// 5. Verify /healthz and /metrics Prometheus counters
	hzResp, err := http.Get(metricsSrv.URL + "/healthz")
	if err != nil || hzResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: err=%v status=%v", err, hzResp.StatusCode)
	}
	_ = hzResp.Body.Close()

	mResp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("metrics failed: err=%v status=%v", err, mResp.StatusCode)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	for _, want := range []string{
		"s3cap_bytes_streamed_total 4096",
		"s3cap_requests_allowed_total 1",
		"s3cap_requests_denied_total 6",
		"s3cap_metadata_passthrough_total 1",
		"s3cap_auth_denied_total 1",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("expected metric %q in:\n%s", want, mText)
		}
	}
}
