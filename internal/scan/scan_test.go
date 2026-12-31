package scan_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/simodc/s3cap/internal/scan"
)

func TestDemoFixtureAnalysisAndJSON(t *testing.T) {
	buckets, identities := scan.DemoFixture()
	findings := scan.Analyze(buckets, identities, 10.0)
	if len(findings) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(findings))
	}

	unbounded := 0
	for _, f := range findings {
		if f.EgressBudgetBytes == nil {
			unbounded++
		}
	}
	if unbounded != 3 {
		t.Fatalf("expected 3 unbounded identities, got %d", unbounded)
	}
	if findings[0].Identity != "intern-notebook-key" {
		t.Fatalf("expected top risk identity intern-notebook-key, got %s", findings[0].Identity)
	}

	out, err := scan.RenderJSON(buckets, findings, 10.0, "offline demo")
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
}

func TestBucketPolicyBlocksDirectAccess(t *testing.T) {
	locked := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Deny",
				"Principal": "*",
				"Action":    []any{"s3:GetObject", "s3:GetObjectVersion"},
				"Resource":  "arn:aws:s3:::weights/*",
				"Condition": map[string]any{
					"StringNotEquals": map[string]any{
						"aws:PrincipalArn": "arn:aws:iam::123456789012:role/s3cap-proxy",
					},
				},
			},
		},
	}
	if !scan.BucketPolicyBlocksDirectAccess(locked, "weights") {
		t.Fatalf("expected locked policy covering GetObject+GetObjectVersion to block direct access")
	}

	// Regression for CRITICAL #5: denying only s3:GetObject leaves ?versionId= open -> MUST return false.
	missingVersionDeny := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Deny",
				"Principal": "*",
				"Action":    "s3:GetObject",
				"Resource":  "arn:aws:s3:::weights/*",
				"Condition": map[string]any{
					"StringNotEquals": map[string]any{
						"aws:PrincipalArn": "arn:aws:iam::123456789012:role/s3cap-proxy",
					},
				},
			},
		},
	}
	if scan.BucketPolicyBlocksDirectAccess(missingVersionDeny, "weights") {
		t.Fatalf("policy denying only s3:GetObject without s3:GetObjectVersion must NOT report direct access blocked")
	}

	openPolicy := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect":    "Allow",
				"Principal": "*",
				"Action":    "s3:GetObject",
				"Resource":  "arn:aws:s3:::weights/*",
			},
		},
	}
	if scan.BucketPolicyBlocksDirectAccess(openPolicy, "weights") {
		t.Fatalf("expected allow-only policy NOT to block direct access")
	}
}

func TestScanLiveAgainstMockS3(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case r.URL.Path == "/" && r.URL.RawQuery == "":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>model-weights</Name></Bucket>
  </Buckets>
</ListAllMyBucketsResult>`))
		case r.URL.Path == "/model-weights" && strings.Contains(r.URL.RawQuery, "list-type=2"):
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>model-weights</Name>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>a.safetensors</Key><Size>1073741824</Size></Contents>
  <Contents><Key>b.safetensors</Key><Size>2147483648</Size></Contents>
</ListBucketResult>`))
		case r.URL.Path == "/model-weights" && strings.Contains(r.URL.RawQuery, "policy"):
			http.Error(w, "NoSuchBucketPolicy", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA_MOCK_SCAN")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECRET_MOCK_SCAN")

	buckets, identities, err := scan.ScanLive(context.Background(), scan.Options{
		EndpointURL:      mock.URL,
		Region:           "us-east-1",
		MaxKeysPerBucket: 1000,
		BandwidthGbps:    10.0,
	})
	if err != nil {
		t.Fatalf("ScanLive: %v", err)
	}
	if len(buckets) != 1 || buckets[0].Name != "model-weights" {
		t.Fatalf("unexpected buckets: %+v", buckets)
	}
	if buckets[0].ObjectCount != 2 || buckets[0].TotalBytes != 3221225472 || buckets[0].LargestObjectBytes != 2147483648 {
		t.Fatalf("unexpected bucket inventory: %+v", buckets[0])
	}
	if buckets[0].DirectAccessBlocked {
		t.Fatalf("expected DirectAccessBlocked=false when no policy exists")
	}
	if len(identities) != 1 {
		t.Fatalf("expected 1 active identity, got %d", len(identities))
	}
}
