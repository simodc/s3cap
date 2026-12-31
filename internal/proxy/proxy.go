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
		DisableCompression:    true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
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
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// SetHTTPClient overrides the upstream HTTP client (useful for custom TLS roots in tests).
// Always preserves DisableCompression and disabled redirects for safety.
func (p *Proxy) SetHTTPClient(c *http.Client) {
	if c != nil {
		cloned := *c
		if tr, ok := cloned.Transport.(*http.Transport); ok && tr != nil {
			trCopy := tr.Clone()
			trCopy.DisableCompression = true
			cloned.Transport = trCopy
		}
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		p.client = &cloned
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

// splitBucketKey splits an upstream path ("/bucket/key") by stripping ONLY a single leading slash.
// Even "/b//" yields bucket="b", key="/", isObj=true so slash-only keys can never bypass the budget.
func splitBucketKey(upstreamPath string) (bucket, key string, isObj bool) {
	p := strings.TrimPrefix(upstreamPath, "/")
	if p == "" {
		return "", "", false
	}
	b, k, hasSlash := strings.Cut(p, "/")
	if !hasSlash || k == "" {
		return b, "", false
	}
	return b, k, true
}

// hasDotSegment returns true if any slash-delimited path segment is "." or "..".
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// canonicalizeQuery returns an RFC 3986 percent-encoded query string from already-validated url.Values.
func canonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

// isAllowedBucketMetadataQuery restricts bucket-root GET queries to safe listing parameters
// using exact case-sensitive matching, blocking bucket-level subresources such as
// ?policy, ?acl, ?cors, ?lifecycle, ?uploads, ?versions and case-mismatch smuggling (e.g. ?Prefix=).
func isAllowedBucketMetadataQuery(q url.Values) bool {
	for k := range q {
		switch k {
		case "list-type", "prefix", "delimiter", "continuation-token", "max-keys", "start-after", "encoding-type", "fetch-owner", "marker":
			continue
		default:
			return false
		}
	}
	return true
}

type rangeStatus int

const (
	rangeInvalid rangeStatus = iota
	rangeValid
	rangeUnsatisfiable
)

// parseRange strictly parses single-range HTTP Range headers against totalLen.
// - Invalid, malformed, inverted (end < start), or overflow ranges return (0, rangeInvalid),
//   causing s3cap to strip the invalid Range header and bill the full object size.
// - Valid but unsatisfiable ranges (e.g. start >= totalLen or suffix -0) return (0, rangeUnsatisfiable),
//   causing s3cap to return HTTP 416 locally without issuing an upstream GET.
func parseRange(rangeHdr string, totalLen int64) (int64, rangeStatus) {
	if !strings.HasPrefix(rangeHdr, "bytes=") {
		return 0, rangeInvalid
	}
	spec := strings.TrimPrefix(rangeHdr, "bytes=")
	if spec == "" || strings.Contains(spec, ",") {
		return 0, rangeInvalid
	}
	startS, endS, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, rangeInvalid
	}
	if startS == "" {
		if endS == "" {
			return 0, rangeInvalid
		}
		suffix, err := strconv.ParseInt(endS, 10, 64)
		if err != nil || suffix < 0 {
			return 0, rangeInvalid
		}
		if suffix == 0 || totalLen == 0 {
			return 0, rangeUnsatisfiable
		}
		if suffix > totalLen {
			return totalLen, rangeValid
		}
		return suffix, rangeValid
	}
	start, err := strconv.ParseInt(startS, 10, 64)
	if err != nil || start < 0 {
		return 0, rangeInvalid
	}
	if endS == "" {
		if start >= totalLen {
			return 0, rangeUnsatisfiable
		}
		return totalLen - start, rangeValid
	}
	end, err := strconv.ParseInt(endS, 10, 64)
	if err != nil || end < start {
		return 0, rangeInvalid
	}
	if start >= totalLen {
		return 0, rangeUnsatisfiable
	}
	if end >= totalLen {
		end = totalLen - 1
	}
	return end - start + 1, rangeValid
}

// parseRangeLength preserves the boolean wrapper used by FuzzParseRangeLength.
func parseRangeLength(rangeHdr string, totalLen int64) (int64, bool) {
	n, st := parseRange(rangeHdr, totalLen)
	return n, st == rangeValid
}

func (p *Proxy) buildUpstreamRequest(ctx context.Context, method, path, rawQuery, rangeHdr string, clientHdr http.Header) (*http.Request, error) {
	target := *p.upstream
	target.Path = path
	target.RawPath = sigv4.URIEncode(path, false)
	target.RawQuery = rawQuery

	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = p.upstream.Host
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	if clientHdr != nil {
		for _, h := range []string{"If-Match", "If-None-Match", "If-Range"} {
			if v := clientHdr.Get(h); v != "" {
				req.Header.Set(h, v)
			}
		}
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

	parsedQuery, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || strings.Contains(r.URL.RawQuery, ";") {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusBadRequest, "InvalidArgument", "Malformed query string.")
		return
	}
	canonicalQuery := canonicalizeQuery(parsedQuery)

	if parsedQuery.Has("X-Amz-Signature") || parsedQuery.Has("Signature") {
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
	if err := sigv4.VerifyScope(parsedAuth, p.cfg.Upstream.Region, "s3"); err != nil {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusForbidden, "AuthorizationHeaderMalformed", err.Error())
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
	if hasDotSegment(r.URL.Path) || hasDotSegment(upstreamPath) {
		p.metrics.AuthDenied.Add(1)
		writeS3Error(w, http.StatusBadRequest, "InvalidURI", "Path traversal dot-segments ('.' or '..') are not allowed.")
		return
	}
	bucket, _, isObj := splitBucketKey(upstreamPath)

	// Per-identity deny-by-default authorization (enforced on BOTH objects and metadata).
	if isObj {
		if !identity.AllowsObjectPath(upstreamPath) {
			p.metrics.AuthDenied.Add(1)
			writeS3Error(w, http.StatusForbidden, "AccessDenied", "Identity is not authorized for this object prefix.")
			return
		}
	} else if bucket == "" {
		// Service root (ListBuckets) is only allowed for explicit wildcard identities.
		if !identity.AllowsObjectPath("/") {
			p.metrics.AuthDenied.Add(1)
			writeS3Error(w, http.StatusForbidden, "AccessDenied", "ListBuckets is disabled for prefix-scoped identities.")
			return
		}
	} else {
		if r.Method == http.MethodGet && !isAllowedBucketMetadataQuery(parsedQuery) {
			p.metrics.AuthDenied.Add(1)
			writeS3Error(w, http.StatusForbidden, "AccessDenied", "Bucket subresource queries are blocked by s3cap.")
			return
		}
		if len(parsedQuery["prefix"]) > 1 {
			p.metrics.AuthDenied.Add(1)
			writeS3Error(w, http.StatusForbidden, "AccessDenied", "Multiple prefix query parameters are not allowed.")
			return
		}
		if !identity.AllowsBucketListPrefix(bucket, parsedQuery.Get("prefix")) {
			p.metrics.AuthDenied.Add(1)
			writeS3Error(w, http.StatusForbidden, "AccessDenied", "Identity is not authorized to list this bucket or prefix.")
			return
		}
	}

	// Metadata operations (HEAD, authorized ListBuckets, authorized ListObjectsV2) pass through without consuming byte budget.
	if r.Method == http.MethodHead || !isObj {
		upReq, err := p.buildUpstreamRequest(ctx, r.Method, upstreamPath, canonicalQuery, rangeHdr, r.Header)
		if err != nil {
			fmt.Fprintf(os.Stderr, "s3cap upstream metadata build error: %v\n", err)
			writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
			return
		}
		upResp, err := p.client.Do(upReq)
		if err != nil {
			fmt.Fprintf(os.Stderr, "s3cap upstream metadata error: %v\n", err)
			writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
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
	headReq, err := p.buildUpstreamRequest(ctx, http.MethodHead, upstreamPath, canonicalQuery, "", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "s3cap upstream HEAD build error: %v\n", err)
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
		return
	}
	headResp, err := p.client.Do(headReq)
	if err != nil {
		fmt.Fprintf(os.Stderr, "s3cap upstream HEAD error: %v\n", err)
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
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
	forwardRangeHdr := rangeHdr
	if rangeHdr != "" {
		rLen, rStatus := parseRange(rangeHdr, headResp.ContentLength)
		switch rStatus {
		case rangeValid:
			bytesNeeded = rLen
		case rangeUnsatisfiable:
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", headResp.ContentLength))
			writeS3Error(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The requested range is not satisfiable.")
			return
		case rangeInvalid:
			// Invalid/inverted/multi-range: strip Range so upstream cannot behave ambiguously, and bill full object size.
			bytesNeeded = headResp.ContentLength
			forwardRangeHdr = ""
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
			if aErr := p.ledger.RecordAudit(ctx, nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, 0, "deny", string(p.cfg.Mode), "budget_exceeded"); aErr != nil {
				fmt.Fprintf(os.Stderr, "s3cap audit write error: %v\n", aErr)
			}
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

	// Step 3: Stream upstream GET chunk-by-chunk (constant O(1) memory per stream) hard-capped at reservedBytes.
	upReq, err := p.buildUpstreamRequest(ctx, http.MethodGet, upstreamPath, canonicalQuery, forwardRangeHdr, r.Header)
	if err != nil {
		if res.Allowed {
			_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, 0)
		}
		fmt.Fprintf(os.Stderr, "s3cap upstream GET build error: %v\n", err)
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
		return
	}
	upResp, err := p.client.Do(upReq)
	if err != nil {
		if res.Allowed {
			_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, 0)
		}
		fmt.Fprintf(os.Stderr, "s3cap upstream GET error: %v\n", err)
		writeS3Error(w, http.StatusBadGateway, "UpstreamError", "Upstream request failed.")
		return
	}
	defer upResp.Body.Close()

	// Coherence check before sending headers: if upstream GET reports more bytes than reserved, fail closed.
	if res.Allowed && upResp.ContentLength > reservedBytes {
		_ = p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, 0)
		p.metrics.FailClosed.Add(1)
		writeS3Error(w, http.StatusBadGateway, "UpstreamSizeMismatch", "Fail-closed: upstream GET Content-Length exceeded pre-reserved budget.")
		return
	}

	copyResponseHeaders(w.Header(), upResp.Header)
	w.Header().Set("X-S3Cap-Decision", decisionHdr)
	w.Header().Set("X-S3Cap-Budget-Used", strconv.FormatInt(res.UsedAndReserved, 10))
	w.Header().Set("X-S3Cap-Budget-Limit", strconv.FormatInt(identity.BudgetBytes, 10))
	w.WriteHeader(upResp.StatusCode)

	var reader io.Reader = upResp.Body
	if res.Allowed {
		// Hard cap ALWAYS active on allowed requests (even when reservedBytes == 0).
		reader = io.LimitReader(upResp.Body, reservedBytes)
	}

	bufPtr := copyBufPool.Get().(*[]byte)
	streamed, copyErr := io.CopyBuffer(w, reader, *bufPtr)
	copyBufPool.Put(bufPtr)
	p.metrics.BytesStreamed.Add(streamed)

	reason := "ok"
	if copyErr != nil {
		reason = "stream_interrupted"
	}

	if res.Allowed {
		if fErr := p.ledger.Finalize(context.Background(), identity.Name, res.WindowStart, reservedBytes, streamed); fErr != nil {
			fmt.Fprintf(os.Stderr, "s3cap finalize error for identity %q: %v\n", identity.Name, fErr)
		}
		if aErr := p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), reason); aErr != nil {
			fmt.Fprintf(os.Stderr, "s3cap audit error: %v\n", aErr)
		}
	} else {
		// Observe mode above budget: record actual observed usage so `s3cap status` reflects real traffic.
		if oErr := p.ledger.RecordObservedUsage(context.Background(), identity.Name, res.WindowStart, streamed); oErr != nil {
			fmt.Fprintf(os.Stderr, "s3cap observe usage error: %v\n", oErr)
		}
		if copyErr == nil {
			reason = "budget_exceeded_observe_only"
		}
		if aErr := p.ledger.RecordAudit(context.Background(), nowUnix, identity.Name, r.Method, upstreamPath, bytesNeeded, streamed, decisionHdr, string(p.cfg.Mode), reason); aErr != nil {
			fmt.Fprintf(os.Stderr, "s3cap audit error: %v\n", aErr)
		}
	}
}
