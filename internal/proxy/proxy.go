package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/simodc/s3cap/internal/config"
	"github.com/simodc/s3cap/internal/ledger"
	"github.com/simodc/s3cap/internal/sigv4"
)

var copyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64*1024)
		return &buf
	},
}

// Metrics tracks lock-free Prometheus counters for the proxy data-plane.
type Metrics struct {
	BytesStreamed            atomic.Int64
	RequestsAllowed          atomic.Int64
	RequestsDenied           atomic.Int64
	RequestsObserveWouldDeny atomic.Int64
	FailClosed               atomic.Int64
	MetadataPassthrough      atomic.Int64
	AuthDenied               atomic.Int64
	MethodRejected           atomic.Int64
}

type Proxy struct {
	cfg        *config.Config
	identities map[string]config.IdentityConfig
	ledger     *ledger.Ledger
	upstream   *url.URL
	client     *http.Client
	metrics    Metrics
}

func New(cfg *config.Config, l *ledger.Ledger) (*Proxy, error) {
	up, err := url.Parse(strings.TrimRight(cfg.Upstream.Endpoint, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid upstream.endpoint: %w", err)
	}
	if up.Scheme != "http" && up.Scheme != "https" {
		return nil, fmt.Errorf("upstream.endpoint scheme must be http or https, got %q", up.Scheme)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &Proxy{
		cfg:        cfg,
		identities: cfg.IdentityMap(),
		ledger:     l,
		upstream:   up,
		client: &http.Client{
			Transport: transport,
		},
	}, nil
}

// SetHTTPClient overrides the upstream HTTP client (useful for custom TLS roots in tests).
func (p *Proxy) SetHTTPClient(c *http.Client) {
	if c != nil {
		p.client = c
	}
}

// MetricsHandler returns an HTTP handler serving Prometheus /metrics and /healthz
// on a dedicated listener so it never collides with S3 bucket paths.
func (p *Proxy) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "# HELP s3cap_bytes_streamed_total Total object bytes streamed through s3cap.\n# TYPE s3cap_bytes_streamed_total counter\ns3cap_bytes_streamed_total %d\n", p.metrics.BytesStreamed.Load())
		fmt.Fprintf(w, "# HELP s3cap_requests_allowed_total Object GET requests allowed within budget.\n# TYPE s3cap_requests_allowed_total counter\ns3cap_requests_allowed_total %d\n", p.metrics.RequestsAllowed.Load())
		fmt.Fprintf(w, "# HELP s3cap_requests_denied_total Object GET requests blocked with 403 EgressBudgetExceeded.\n# TYPE s3cap_requests_denied_total counter\ns3cap_requests_denied_total %d\n", p.metrics.RequestsDenied.Load())
		fmt.Fprintf(w, "# HELP s3cap_requests_observe_would_deny_total Object GET requests that would be denied in enforce mode.\n# TYPE s3cap_requests_observe_would_deny_total counter\ns3cap_requests_observe_would_deny_total %d\n", p.metrics.RequestsObserveWouldDeny.Load())
		fmt.Fprintf(w, "# HELP s3cap_fail_closed_total Requests rejected fail-closed due to ledger or Content-Length errors.\n# TYPE s3cap_fail_closed_total counter\ns3cap_fail_closed_total %d\n", p.metrics.FailClosed.Load())
		fmt.Fprintf(w, "# HELP s3cap_metadata_passthrough_total Metadata requests (HEAD, ListBuckets, ListObjects) passed through.\n# TYPE s3cap_metadata_passthrough_total counter\ns3cap_metadata_passthrough_total %d\n", p.metrics.MetadataPassthrough.Load())
		fmt.Fprintf(w, "# HELP s3cap_auth_denied_total Requests rejected due to missing/invalid SigV4 or presigned query auth.\n# TYPE s3cap_auth_denied_total counter\ns3cap_auth_denied_total %d\n", p.metrics.AuthDenied.Load())
		fmt.Fprintf(w, "# HELP s3cap_method_rejected_total Non-read-only HTTP requests rejected with 405.\n# TYPE s3cap_method_rejected_total counter\ns3cap_method_rejected_total %d\n", p.metrics.MethodRejected.Load())
	})
	return mux
}

// resolveUpstreamPath maps virtual-hosted-style requests (e.g. bucket.s3cap.local/key)
// to path-style (/bucket/key) when the Host matches a configured VirtualHostDomains suffix.
// Incoming SigV4 verification always runs against the original client Host and path first.
func (p *Proxy) resolveUpstreamPath(host, reqPath string) string {
	if len(p.cfg.VirtualHostDomains) == 0 {
		return reqPath
	}
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	for _, base := range p.cfg.VirtualHostDomains {
		if base == "" {
			continue
		}
		suffix := "." + base
		if strings.HasSuffix(hostname, suffix) {
			bucket := strings.TrimSuffix(hostname, suffix)
			if bucket != "" && !strings.Contains(bucket, "/") {
				cleanPath := reqPath
				if cleanPath == "" {
					cleanPath = "/"
				}
				if !strings.HasPrefix(cleanPath, "/") {
					cleanPath = "/" + cleanPath
				}
				return "/" + bucket + cleanPath
			}
		}
	}
	return reqPath
}

func upstreamHeadErrorCode(status int) string {
	switch status {
	case http.StatusForbidden:
		return "AccessDenied"
	case http.StatusNotFound:
		return "NoSuchKey"
	default:
		return "UpstreamError"
	}
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeS3Error(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w,
		`<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`,
		xmlEscape(code), xmlEscape(message),
	)
}

// isObjectGet returns true for ANY path that addresses an object key (/bucket/key).
// Query parameters on an object path (e.g. ?policy=1, ?list-type=2) MUST NEVER bypass
// byte-budget enforcement because S3 ignores unknown query parameters on GetObject.
// Only service root (/) and bucket root (/bucket or /bucket/) are metadata-only.
func isObjectGet(path, _ string) bool {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return false // ListBuckets
	}
	return strings.Contains(trimmed, "/")
}

func parseRangeLength(rangeHdr string, totalLen int64) (int64, bool) {
	if !strings.HasPrefix(rangeHdr, "bytes=") {
		return 0, false
	}
	spec := strings.TrimPrefix(rangeHdr, "bytes=")
	if strings.Contains(spec, ",") {
		return 0, false // multi-range falls back to full object size
	}
	startS, endS, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, false
	}
	if startS == "" {
		suffix, err := strconv.ParseInt(endS, 10, 64)
		if err != nil || suffix < 0 {
			return 0, false
		}
		if suffix > totalLen {
			return totalLen, true
		}
		return suffix, true
	}
	start, err := strconv.ParseInt(startS, 10, 64)
	if err != nil || start < 0 {
		return 0, false
	}
	if start >= totalLen {
		return 0, true
	}
	if endS == "" {
		return totalLen - start, true
	}
	end, err := strconv.ParseInt(endS, 10, 64)
	if err != nil || end < start {
		return 0, true
	}
	if end >= totalLen {
		end = totalLen - 1
	}
	return end - start + 1, true
}

func (p *Proxy) buildUpstreamRequest(ctx context.Context, method, path, rawQuery, rangeHdr string) (*http.Request, error) {
	target := *p.upstream
	target.Path = path
	target.RawPath = ""
	target.RawQuery = rawQuery

	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = p.upstream.Host
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	sigv4.SignRequest(
		req,
		p.cfg.Upstream.AccessKey,
		p.cfg.Upstream.SecretKey,
		p.cfg.Upstream.SessionToken,
		p.cfg.Upstream.Region,
		"s3",
		time.Now().UTC(),
	)
	return req, nil
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		kl := strings.ToLower(k)
		if kl == "transfer-encoding" || kl == "connection" || kl == "keep-alive" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		p.metrics.MethodRejected.Add(1)
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "s3cap is a read-only S3 egress proxy (GET/HEAD only).")
		return
	}

	if r.URL.Query().Has("X-Amz-Signature") || r.URL.Query().Has("Signature") {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "AccessDenied", "Presigned query-string authentication is disabled; use AWS SigV4 Authorization header.")
		return
	}

	authHdr := r.Header.Get("Authorization")
	if authHdr == "" {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "AccessDenied", "Missing AWS SigV4 Authorization header.")
		return
	}
	parsedAuth, err := sigv4.ParseAuthorization(authHdr)
	if err != nil {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "AuthorizationHeaderMalformed", err.Error())
		return
	}
	identity, ok := p.identities[parsedAuth.AccessKey]
	if !ok {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "InvalidAccessKeyId", "Unknown access key.")
		return
	}
	if err := sigv4.VerifyRequest(r, parsedAuth, identity.SecretKey, time.Now().UTC(), p.cfg.MaxClockSkewSeconds); err != nil {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
		return
	}

	ctx := r.Context()
	rangeHdr := r.Header.Get("Range")
	nowUnix := time.Now().UTC().Unix()
	upstreamPath := p.resolveUpstreamPath(r.Host, r.URL.Path)

	// Metadata operations (HEAD, ListBuckets, ListObjectsV2) pass through without consuming byte budget.
	if r.Method == http.MethodHead || !isObjectGet(upstreamPath, r.URL.RawQuery) {
		upReq, err := p.buildUpstreamRequest(ctx, r.Method, upstreamPath, r.URL.RawQuery, rangeHdr)
		if err != nil {
			writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
			return
		}
		upResp, err := p.client.Do(upReq)
		if err != nil {
			writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
			return
		}
		defer upResp.Body.Close()
		p.metrics.MetadataPassthrough.Add(1)
		copyResponseHeaders(w.Header(), upResp.Header)
		w.Header().Set("X-S3Cap-Decision", "pass-metadata")
		w.WriteHeader(upResp.StatusCode)
		if r.Method != http.MethodHead {
			bufPtr := copyBufPool.Get().(*[]byte)
			_, _ = io.CopyBuffer(w, upResp.Body, *bufPtr)
			copyBufPool.Put(bufPtr)
		}
		return
	}

	// Step 1: Probe object size via upstream HEAD before streaming a single byte.
	headReq, err := p.buildUpstreamRequest(ctx, http.MethodHead, upstreamPath, r.URL.RawQuery, "")
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
		return
	}
	headResp, err := p.client.Do(headReq)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
		return
	}
	_, _ = io.Copy(io.Discard, headResp.Body)
	_ = headResp.Body.Close()

	if headResp.StatusCode < 200 || headResp.StatusCode >= 300 {
		writeS3Error(w, headResp.StatusCode, upstreamHeadErrorCode(headResp.StatusCode), "Upstream HEAD failed for requested object.")
		return
	}
	if headResp.ContentLength < 0 {
		// Fail-closed if upstream does not report Content-Length.
		p.metrics.FailClosed.Add(1)
		writeS3Error(w, http.StatusBadGateway, "MissingContentLength", "Fail-closed: upstream HEAD did not return Content-Length.")
		return
	}

	bytesNeeded := headResp.ContentLength
	if rangeHdr != "" {
		if rLen, ok := parseRangeLength(rangeHdr, headResp.ContentLength); ok {
			bytesNeeded = rLen
		}
	}

	// Step 2: Atomic SQLite pre-reservation BEFORE forwarding any bytes.
	res, err := p.ledger.Reserve(ctx, identity.Name, identity.WindowSeconds, identity.BudgetBytes, bytesNeeded, nowUnix)
	if err != nil {
		// Fail-closed on ANY SQLite error without leaking internal DB details to clients.
		p.metrics.FailClosed.Add(1)
		fmt.Fprintf(os.Stderr, "s3cap fail-closed ledger error for identity %q: %v\n", identity.Name, err)
		writeS3Error(w, http.StatusServiceUnavailable, "BudgetLedgerUnavailable", "Fail-closed: budget ledger unavailable.")
		return
	}

	decisionHdr := "allow"
	reservedBytes := res.ReservedBytes
	if !res.Allowed {
		if p.cfg.Mode == config.ModeEnforce {
			p.metrics.RequestsDenied.Add(1)
			_ = p.ledger.RecordAudit(ctx, nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, 0, "deny", string(p.cfg.Mode), "budget_exceeded")
			w.Header().Set("X-S3Cap-Decision", "deny")
			w.Header().Set("X-S3Cap-Budget-Used", strconv.FormatInt(res.UsedAndReserved, 10))
			w.Header().Set("X-S3Cap-Budget-Limit", strconv.FormatInt(res.BudgetBytes, 10))
			writeS3Error(
				w,
				http.StatusForbidden,
				"EgressBudgetExceeded",
				fmt.Sprintf("Download budget exceeded for identity %s (%d/%d bytes).", identity.Name, res.UsedAndReserved, res.BudgetBytes),
			)
			return
		}
		p.metrics.RequestsObserveWouldDeny.Add(1)
		decisionHdr = "observe-would-deny"
		reservedBytes = 0
	} else {
		p.metrics.RequestsAllowed.Add(1)
	}

	// Step 3: Stream upstream GET chunk-by-chunk (constant O(1) memory) hard-capped at bytesNeeded.
	upReq, err := p.buildUpstreamRequest(ctx, http.MethodGet, upstreamPath, r.URL.RawQuery, rangeHdr)
	if err != nil {
		if reservedBytes > 0 {
			_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, 0)
		}
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
		return
	}
	upResp, err := p.client.Do(upReq)
	if err != nil {
		if reservedBytes > 0 {
			_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, 0)
		}
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", err.Error())
		return
	}
	defer upResp.Body.Close()

	copyResponseHeaders(w.Header(), upResp.Header)
	w.Header().Set("X-S3Cap-Decision", decisionHdr)
	w.Header().Set("X-S3Cap-Budget-Used", strconv.FormatInt(res.UsedAndReserved, 10))
	w.Header().Set("X-S3Cap-Budget-Limit", strconv.FormatInt(identity.BudgetBytes, 10))
	w.WriteHeader(upResp.StatusCode)

	var reader io.Reader = upResp.Body
	if reservedBytes > 0 {
		// Hard cap: even if upstream lies about Content-Length, never deliver more than reserved.
		reader = io.LimitReader(upResp.Body, reservedBytes)
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	streamed, _ := io.CopyBuffer(w, reader, *bufPtr)
	copyBufPool.Put(bufPtr)
	p.metrics.BytesStreamed.Add(streamed)

	if reservedBytes > 0 {
		// Always finalize with Background context so client disconnect still releases unused reservation!
		_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, streamed)
		_ = p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), "ok")
	} else {
		_ = p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), "budget_exceeded_observe_only")
	}
}
