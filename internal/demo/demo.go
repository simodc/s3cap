package demo

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/proxy"
	"github.com/simodc/s3cap/internal/sigv4"
)

// NewMockS3Server starts an in-process mock S3 server serving fixed-size objects
// (and supporting HEAD, GET, Range, and ListObjectsV2).
func NewMockS3Server(objectSizeBytes int) *httptest.Server {
	payload := bytes.Repeat([]byte("X"), objectSizeBytes)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult><Buckets><Bucket><Name>acme-model-weights</Name></Bucket></Buckets></ListAllMyBucketsResult>`)
			return
		}
		if r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w,
				`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>shard-0000.safetensors</Key><Size>%d</Size></Contents></ListBucketResult>`,
				objectSizeBytes,
			)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, "shard.safetensors", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
}

func SignedGET(client *http.Client, baseURL, path, ak, sk string) (int, int64, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+path, nil)
	if err != nil {
		return 0, 0, err
	}
	sigv4.SignRequest(req, ak, sk, "", "us-east-1", "s3", time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, n, err
}

type BurstStats struct {
	OK         int
	Denied     int
	Other      int
	TotalBytes int64
	Elapsed    time.Duration
}

func RunParallelBurst(baseURL string, concurrency int, ak, sk string) BurstStats {
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        concurrency + 16,
			MaxIdleConnsPerHost: concurrency + 16,
		},
		Timeout: 30 * time.Second,
	}
	start := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var stats BurstStats

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := fmt.Sprintf("/acme-model-weights/shard-%04d.safetensors", idx)
			code, n, err := SignedGET(client, baseURL, p, ak, sk)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				stats.Other++
				return
			}
			switch code {
			case http.StatusOK:
				stats.OK++
				stats.TotalBytes += n
			case http.StatusForbidden:
				stats.Denied++
			default:
				stats.Other++
			}
		}(i)
	}
	wg.Wait()
	stats.Elapsed = time.Since(start)
	return stats
}

func Run(concurrency, objectMB int, budgetMB int64) error {
	objBytes := objectMB * 1024 * 1024
	budgetBytes := budgetMB * 1024 * 1024
	totalMB := concurrency * objectMB

	mockS3 := NewMockS3Server(objBytes)
	defer mockS3.Close()

	tmpDir, err := os.MkdirTemp("", "s3cap-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	dbPath := filepath.Join(tmpDir, "s3cap.db")

	cfg := &config.Config{
		Listen:     "127.0.0.1:0",
		Mode:       config.ModeEnforce,
		SQLitePath: dbPath,
		Upstream: config.UpstreamConfig{
			Endpoint:          mockS3.URL,
			Region:            "us-east-1",
			AccessKey:         "PROXY_UPSTREAM_AK",
			SecretKey:         "PROXY_UPSTREAM_SK",
			AllowInsecureHTTP: true,
		},
		Identities: []config.IdentityConfig{{
			Name:            "stolen-dev-key",
			AccessKey:       "AKIASTOLENDEV001",
			SecretKey:       "stolen-dev-secret-key",
			BudgetBytes:     budgetBytes,
			WindowSeconds:   3600,
			AllowedPrefixes: []string{"*"},
		}},
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	l, err := ledger.Open(dbPath)
	if err != nil {
		return err
	}
	defer l.Close()

	p, err := proxy.New(cfg, l)
	if err != nil {
		return err
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	fmt.Println("s3cap v0.1 (Go) — Offline Concurrent Exfiltration Demo")
	fmt.Println("================================================================================")
	fmt.Printf("Scenario: stolen token fires %d SIMULTANEOUS SigV4 GETs (%d MB each = %d MB total)\n", concurrency, objectMB, totalMB)
	fmt.Printf("Budget cap configured on s3cap: %d MB / hour (atomic SQLite pre-reservation)\n\n", budgetMB)

	direct := RunParallelBurst(mockS3.URL, concurrency, "AKIASTOLENDEV001", "stolen-dev-secret-key")
	capped := RunParallelBurst(proxySrv.URL, concurrency, "AKIASTOLENDEV001", "stolen-dev-secret-key")

	overshoot := capped.TotalBytes - budgetBytes
	if overshoot < 0 {
		overshoot = 0
	}

	fmt.Println("  [WITHOUT s3cap — Direct S3]                |  [WITH s3cap — SigV4 Drop-in Proxy]")
	fmt.Println("  -------------------------------------------+-------------------------------------------")
	fmt.Printf("  200 OK downloads : %-24d|  200 OK downloads : %d\n", direct.OK, capped.OK)
	fmt.Printf("  403 Blocked      : %-24d|  403 Blocked      : %d\n", direct.Denied, capped.Denied)
	fmt.Printf("  Bytes exfiltrated: %-24s|  Bytes exfiltrated: %.2f MB (cap: %s MB)\n",
		fmt.Sprintf("%.2f MB", float64(direct.TotalBytes)/(1024*1024)),
		float64(capped.TotalBytes)/(1024*1024),
		strconv.FormatInt(budgetMB, 10),
	)
	fmt.Printf("  Overshoot        : %-24s|  Overshoot        : %d bytes (errors: %d)\n", "UNBOUNDED", overshoot, capped.Other)
	fmt.Printf("  Elapsed          : %-24s|  Elapsed          : %s\n\n", direct.Elapsed.Round(time.Millisecond), capped.Elapsed.Round(time.Millisecond))
	fmt.Printf("Result: Your token expires in 15 minutes. Without s3cap it drained %d MB in parallel.\n", totalMB)
	fmt.Printf("        With s3cap it stopped at EXACTLY %.2f MB (%d bytes overshoot).\n", float64(capped.TotalBytes)/(1024*1024), overshoot)
	if overshoot > 0 || capped.Other > 0 {
		return fmt.Errorf("demo invariant failed: overshoot=%d errors=%d", overshoot, capped.Other)
	}
	return nil
}
