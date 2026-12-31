package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type ParsedAuth struct {
	AccessKey     string
	DateStamp     string
	Region        string
	Service       string
	SignedHeaders []string
	Signature     string
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func SigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

// URIEncode implements AWS SigV4 URI encoding (RFC 3986 unreserved set).
func URIEncode(input string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(input))
	for i := 0; i < len(input); i++ {
		c := input[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func CanonicalQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		dk, err1 := url.QueryUnescape(strings.ReplaceAll(k, "+", "%2B"))
		if err1 != nil {
			dk = k
		}
		dv, err2 := url.QueryUnescape(strings.ReplaceAll(v, "+", "%2B"))
		if err2 != nil {
			dv = v
		}
		pairs = append(pairs, kv{k: URIEncode(dk, true), v: URIEncode(dv, true)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

func ParseAuthorization(header string) (*ParsedAuth, error) {
	if !strings.HasPrefix(header, "AWS4-HMAC-SHA256 ") {
		return nil, errors.New("unsupported Authorization scheme")
	}
	rest := strings.TrimPrefix(header, "AWS4-HMAC-SHA256 ")
	var cred, signedHdrs, sig string
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, "Credential="):
			cred = strings.TrimSpace(strings.TrimPrefix(part, "Credential="))
		case strings.HasPrefix(part, "SignedHeaders="):
			signedHdrs = strings.TrimSpace(strings.TrimPrefix(part, "SignedHeaders="))
		case strings.HasPrefix(part, "Signature="):
			sig = strings.TrimSpace(strings.TrimPrefix(part, "Signature="))
		}
	}
	if cred == "" || signedHdrs == "" || sig == "" {
		return nil, errors.New("malformed Authorization header: missing Credential, SignedHeaders, or Signature")
	}
	parts := strings.Split(cred, "/")
	if len(parts) != 5 || parts[4] != "aws4_request" {
		return nil, errors.New("malformed Credential scope")
	}
	sh := strings.Split(strings.ToLower(signedHdrs), ";")
	return &ParsedAuth{
		AccessKey:     parts[0],
		DateStamp:     parts[1],
		Region:        parts[2],
		Service:       parts[3],
		SignedHeaders: sh,
		Signature:     strings.ToLower(sig),
	}, nil
}

func normalizeHeaderValue(vals []string) string {
	trimmed := make([]string, 0, len(vals))
	for _, v := range vals {
		trimmed = append(trimmed, strings.Join(strings.Fields(strings.TrimSpace(v)), " "))
	}
	return strings.Join(trimmed, ",")
}

func ComputeSignature(
	method, path, rawQuery string,
	host string,
	headers http.Header,
	signedHeaders []string,
	payloadHash, amzDate, dateStamp, region, service, secretKey string,
) (string, error) {
	if path == "" {
		path = "/"
	}
	decodedPath, err := url.PathUnescape(path)
	if err != nil {
		decodedPath = path
	}
	canonURI := URIEncode(decodedPath, false)
	canonQuery := CanonicalQueryString(rawQuery)

	var canonHdrs strings.Builder
	for _, h := range signedHeaders {
		hl := strings.ToLower(h)
		var val string
		if hl == "host" {
			val = strings.TrimSpace(host)
		} else {
			vals := headers.Values(hl)
			if len(vals) == 0 {
				return "", fmt.Errorf("missing signed header %q", hl)
			}
			val = normalizeHeaderValue(vals)
		}
		canonHdrs.WriteString(hl)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(val)
		canonHdrs.WriteByte('\n')
	}

	canonReq := strings.Join([]string{
		strings.ToUpper(method),
		canonURI,
		canonQuery,
		canonHdrs.String(),
		strings.Join(signedHeaders, ";"),
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		SHA256Hex([]byte(canonReq)),
	}, "\n")

	key := SigningKey(secretKey, dateStamp, region, service)
	return hex.EncodeToString(hmacSHA256(key, []byte(stringToSign))), nil
}

// VerifyScope enforces that the SigV4 Credential scope matches the expected region and service.
func VerifyScope(auth *ParsedAuth, expectedRegion, expectedService string) error {
	if expectedService != "" && auth.Service != expectedService {
		return fmt.Errorf("unexpected SigV4 service %q (expected %q)", auth.Service, expectedService)
	}
	if expectedRegion != "" && auth.Region != expectedRegion {
		return fmt.Errorf("unexpected SigV4 region %q (expected %q)", auth.Region, expectedRegion)
	}
	return nil
}

// VerifyRequest validates an incoming AWS SigV4 HTTP request using constant-time comparison.
// Enforces mandatory signed headers (host, x-amz-date) and credential DateStamp == X-Amz-Date date.
func VerifyRequest(r *http.Request, auth *ParsedAuth, secretKey string, now time.Time, maxSkewSec int64) error {
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		return errors.New("missing x-amz-date header")
	}
	reqTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return errors.New("invalid x-amz-date format")
	}
	if len(amzDate) < 8 || auth.DateStamp != amzDate[:8] {
		return errors.New("credential date scope does not match x-amz-date")
	}
	hasHost, hasDate := false, false
	for _, h := range auth.SignedHeaders {
		if h == "host" {
			hasHost = true
		} else if h == "x-amz-date" {
			hasDate = true
		}
	}
	if !hasHost || !hasDate {
		return errors.New("SigV4 SignedHeaders must include both host and x-amz-date")
	}
	if maxSkewSec < 0 {
		return errors.New("invalid negative maxSkewSec")
	}
	if maxSkewSec > 0 {
		skew := now.UTC().Sub(reqTime).Seconds()
		if skew < 0 {
			skew = -skew
		}
		if int64(skew) > maxSkewSec {
			return fmt.Errorf("request timestamp skew too large (%.0fs)", skew)
		}
	}

	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = "UNSIGNED-PAYLOAD"
	}

	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	expected, err := ComputeSignature(
		r.Method,
		path,
		r.URL.RawQuery,
		r.Host,
		r.Header,
		auth.SignedHeaders,
		payloadHash,
		amzDate,
		auth.DateStamp,
		auth.Region,
		auth.Service,
		secretKey,
	)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(auth.Signature)) != 1 {
		return errors.New("SigV4 signature mismatch")
	}
	return nil
}

// SignRequest signs an outgoing HTTP request with AWS SigV4 (empty payload).
func SignRequest(req *http.Request, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
		req.Host = host
	}

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", EmptyPayloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	signedSet := map[string]struct{}{
		"host":                 {},
		"x-amz-date":           {},
		"x-amz-content-sha256": {},
	}
	if sessionToken != "" {
		signedSet["x-amz-security-token"] = struct{}{}
	}
	for k := range req.Header {
		kl := strings.ToLower(k)
		if kl == "range" || strings.HasPrefix(kl, "x-amz-") {
			signedSet[kl] = struct{}{}
		}
	}

	signedHeaders := make([]string, 0, len(signedSet))
	for k := range signedSet {
		signedHeaders = append(signedHeaders, k)
	}
	sort.Strings(signedHeaders)

	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	sig, _ := ComputeSignature(
		req.Method,
		path,
		req.URL.RawQuery,
		host,
		req.Header,
		signedHeaders,
		EmptyPayloadHash,
		amzDate,
		dateStamp,
		region,
		service,
		secretKey,
	)

	auth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s/%s/%s/aws4_request, SignedHeaders=%s, Signature=%s",
		accessKey, dateStamp, region, service, strings.Join(signedHeaders, ";"), sig,
	)
	req.Header.Set("Authorization", auth)
}
