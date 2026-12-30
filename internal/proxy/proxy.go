package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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

type Proxy struct {
	cfg        *config.Config
	identities map[string]config.IdentityConfig
	ledger     *ledger.Ledger
	upstream   *url.URL
	client     *http.Client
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

func writeS3Error(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w,
		`<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`,
		code, message,
	)
}

func isObjectGet(path, rawQuery string) bool {
	trimmed := strings.Trim(path, "/")
	if !strings.Contains(trimmed, "/") {
		return false // ListBuckets or bucket-level ListObjects
	}
	if strings.Contains(rawQuery, "list-type=") ||
		strings.Contains(rawQuery, "uploads") ||
		strings.Contains(rawQuery, "policy") ||
		strings.Contains(rawQuery, "location") ||
		strings.Contains(rawQuery, "versioning") {
		return false
	}
	return true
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
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "s3cap is a read-only S3 egress proxy (GET/HEAD only).")
		return
	}

	authHdr := r.Header.Get("Authorization")
	if authHdr == "" {
		writeS3Error(w, http.StatusForbidden, "AccessDenied", "Missing AWS SigV4 Authorization header.")
		return
	}
	parsedAuth, err := sigv4.ParseAuthorization(authHdr)
	if err != nil {
		writeS3Error(w, http.StatusForbidden, "AuthorizationHeaderMalformed", err.Error())
		return
	}
	identity, ok := p.identities[parsedAuth.AccessKey]
	if !ok {
		writeS3Error(w, http.StatusForbidden, "InvalidAccessKeyId", "Unknown access key.")
		return
	}
	if err := sigv4.VerifyRequest(r, parsedAuth, identity.SecretKey, time.Now().UTC(), p.cfg.MaxClockSkewSeconds); err != nil {
		writeS3Error(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
		return
	}

	ctx := r.Context()
	rangeHdr := r.Header.Get("Range")
	nowUnix := time.Now().UTC().Unix()

	// Metadata operations (HEAD, ListBuckets, ListObjectsV2) pass through without consuming byte budget.
	if r.Method == http.MethodHead || !isObjectGet(r.URL.Path, r.URL.RawQuery) {
		upReq, err := p.buildUpstreamRequest(ctx, r.Method, r.URL.Path, r.URL.RawQuery, rangeHdr)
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
	headReq, err := p.buildUpstreamRequest(ctx, http.MethodHead, r.URL.Path, r.URL.RawQuery, "")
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
		writeS3Error(w, headResp.StatusCode, "NoSuchKey", "Upstream HEAD failed for requested object.")
		return
	}
	if headResp.ContentLength < 0 {
		// Fail-closed if upstream does not report Content-Length.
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
		// Fail-closed on ANY SQLite error.
		writeS3Error(w, http.StatusServiceUnavailable, "BudgetLedgerUnavailable", "Fail-closed: "+err.Error())
		return
	}

	decisionHdr := "allow"
	reservedBytes := res.ReservedBytes
	if !res.Allowed {
		if p.cfg.Mode == config.ModeEnforce {
			_ = p.ledger.RecordAudit(ctx, nowUnix, identity.Name, r.Method, r.URL.Path, bytesNeeded, 0, "deny", string(p.cfg.Mode), "budget_exceeded")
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
		decisionHdr = "observe-would-deny"
		reservedBytes = 0
	}

	// Step 3: Stream upstream GET chunk-by-chunk (constant O(1) memory) hard-capped at bytesNeeded.
	upReq, err := p.buildUpstreamRequest(ctx, http.MethodGet, r.URL.Path, r.URL.RawQuery, rangeHdr)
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

	if reservedBytes > 0 {
		// Always finalize with Background context so client disconnect still releases unused reservation!
		_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, streamed)
		_ = p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, r.URL.Path, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), "ok")
	} else {
		_ = p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, r.URL.Path, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), "budget_exceeded_observe_only")
	}
}
