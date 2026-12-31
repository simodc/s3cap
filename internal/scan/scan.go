package scan

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/simodc/s3cap/internal/sigv4"
)

type BucketInventory struct {
	Name                string         `json:"name"`
	TotalBytes          int64          `json:"total_bytes"`
	ObjectCount         int64          `json:"object_count"`
	LargestObjectBytes  int64          `json:"largest_object_bytes"`
	Truncated           bool           `json:"truncated"`
	DirectAccessBlocked bool           `json:"direct_access_blocked"`
	Policy              map[string]any `json:"-"`
	PolicyError         string         `json:"policy_error,omitempty"`
}

type IdentitySpec struct {
	Name             string           `json:"name"`
	Kind             string           `json:"kind"`
	ARN              string           `json:"arn"`
	Policies         []map[string]any `json:"policies"`
	TokenTTLMinutes  int              `json:"token_ttl_minutes,omitempty"`
	ViaProxy         bool             `json:"via_proxy,omitempty"`
	ProxyBudgetBytes int64            `json:"proxy_budget_bytes,omitempty"`
}

type Finding struct {
	Identity           string   `json:"identity"`
	Kind               string   `json:"kind"`
	ARN                string   `json:"arn"`
	ReadableBuckets    []string `json:"readable_buckets"`
	TotalBytes         int64    `json:"total_bytes"`
	ObjectCount        int64    `json:"object_count"`
	Truncated          bool     `json:"truncated"`
	DirectAccessBlocked bool    `json:"direct_access_blocked"`
	EgressBudgetBytes  *int64   `json:"egress_budget_bytes"`
	TokenTTLMinutes    int      `json:"token_ttl_minutes,omitempty"`
	DrainSeconds       float64  `json:"drain_seconds"`
	DrainBytesIn15m    int64    `json:"drain_bytes_in_15m"`
	RecommendedCap     int64    `json:"recommended_cap_bytes"`
	RiskLevel          string   `json:"risk_level"`
}

type Options struct {
	Demo              bool
	EndpointURL       string
	Region            string
	AccessKey         string
	SecretKey         string
	SessionToken      string
	Buckets           []string
	MaxKeysPerBucket  int
	SkipPolicy        bool
	BandwidthGbps     float64
	Format            string // table | json | markdown
	FailOnUnbounded   bool
	MaxBlastRadiusStr string
}

type listBucketsXML struct {
	Buckets []struct {
		Name string `xml:"Name"`
	} `xml:"Buckets>Bucket"`
}

type listObjectsV2XML struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key  string `xml:"Key"`
		Size int64  `xml:"Size"`
	} `xml:"Contents"`
}

func asSlice(v any) []any {
	if v == nil {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{v}
}

// wildcardMatch implements case-insensitive glob matching where '*' matches any sequence including '/'.
func wildcardMatch(pattern, target string) bool {
	p := strings.ToLower(pattern)
	t := strings.ToLower(target)
	pi, ti := 0, 0
	starIdx, matchIdx := -1, 0
	for ti < len(t) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]) {
			pi++
			ti++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ti
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ti = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func actionMatches(actions []any, want string) bool {
	for _, a := range actions {
		s, ok := a.(string)
		if !ok {
			continue
		}
		if s == "*" || strings.EqualFold(s, "s3:*") || strings.EqualFold(s, want) || wildcardMatch(s, want) {
			return true
		}
	}
	return false
}

func actionMatchesGetObject(actions []any) bool {
	return actionMatches(actions, "s3:getobject")
}

// actionMatchesAllObjectReads requires BOTH s3:GetObject and s3:GetObjectVersion to be covered
// so versioned buckets cannot be bypassed via ?versionId=.
func actionMatchesAllObjectReads(actions []any) bool {
	return actionMatches(actions, "s3:getobject") && actionMatches(actions, "s3:getobjectversion")
}

func resourceMatchesBucket(resources []any, bucket string) bool {
	t1 := "arn:aws:s3:::" + bucket + "/*"
	t2 := "arn:aws:s3:::" + bucket + "/any-object"
	for _, r := range resources {
		s, ok := r.(string)
		if !ok {
			continue
		}
		if s == "*" || s == t1 || wildcardMatch(s, t1) || wildcardMatch(s, t2) {
			return true
		}
	}
	return false
}

func PolicyAllowsGetObject(policies []map[string]any, bucket string) bool {
	allowed := false
	for _, doc := range policies {
		for _, rawStmt := range asSlice(doc["Statement"]) {
			stmt, ok := rawStmt.(map[string]any)
			if !ok {
				continue
			}
			effect, _ := stmt["Effect"].(string)
			if actionMatchesGetObject(asSlice(stmt["Action"])) && resourceMatchesBucket(asSlice(stmt["Resource"]), bucket) {
				if strings.EqualFold(effect, "Deny") {
					return false
				}
				if strings.EqualFold(effect, "Allow") {
					allowed = true
				}
			}
		}
	}
	return allowed
}

func BucketPolicyBlocksDirectAccess(policy map[string]any, bucket string) bool {
	if policy == nil {
		return false
	}
	for _, rawStmt := range asSlice(policy["Statement"]) {
		stmt, ok := rawStmt.(map[string]any)
		if !ok {
			continue
		}
		effect, _ := stmt["Effect"].(string)
		if !strings.EqualFold(effect, "Deny") {
			continue
		}
		if !actionMatchesAllObjectReads(asSlice(stmt["Action"])) || !resourceMatchesBucket(asSlice(stmt["Resource"]), bucket) {
			continue
		}
		if stmt["NotPrincipal"] != nil {
			return true
		}
		if cond, ok := stmt["Condition"].(map[string]any); ok {
			for op, mapping := range cond {
				opl := strings.ToLower(op)
				if strings.Contains(opl, "notequals") || strings.Contains(opl, "notlike") {
					if m, ok := mapping.(map[string]any); ok {
						for k := range m {
							switch strings.ToLower(k) {
							case "aws:principalarn", "aws:userid", "aws:sourcevpce", "aws:sourcevpc":
								return true
							}
						}
					}
				}
			}
		}
	}
	return false
}

func FormatBytes(n int64, truncated bool) string {
	suffix := ""
	if truncated {
		suffix = "+"
	}
	val := float64(n)
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	for _, u := range units {
		if val < 1024.0 || u == "PB" {
			if u == "B" {
				return fmt.Sprintf("%d B%s", n, suffix)
			}
			if val < 10 {
				return fmt.Sprintf("%.2f %s%s", val, u, suffix)
			}
			return fmt.Sprintf("%.1f %s%s", val, u, suffix)
		}
		val /= 1024.0
	}
	return fmt.Sprintf("%d B%s", n, suffix)
}

func FormatDuration(sec float64) string {
	if sec < 1 {
		return "<1s"
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", int(sec+0.5))
	}
	mins := sec / 60.0
	if mins < 60 {
		m := int(mins)
		s := int(sec-float64(m*60) + 0.5)
		if s > 0 {
			return fmt.Sprintf("%dm %ds", m, s)
		}
		return fmt.Sprintf("%dm", m)
	}
	hrs := mins / 60.0
	h := int(hrs)
	m := int(mins-float64(h*60) + 0.5)
	if m > 0 {
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dh", h)
}

func ParseByteSize(s string) (int64, error) {
	u := strings.ToUpper(strings.TrimSpace(s))
	mults := []struct {
		sfx string
		m   float64
	}{
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"B", 1},
	}
	for _, x := range mults {
		if strings.HasSuffix(u, x.sfx) {
			numS := strings.TrimSpace(strings.TrimSuffix(u, x.sfx))
			v, err := strconv.ParseFloat(numS, 64)
			if err != nil {
				return 0, err
			}
			return int64(v * x.m), nil
		}
	}
	return strconv.ParseInt(u, 10, 64)
}

func recommendCap(total int64, kind string) int64 {
	const gib = int64(1024 * 1024 * 1024)
	if total <= 0 {
		return 0
	}
	if total <= 5*gib {
		half := total / 2
		if half < 512*1024*1024 {
			return 512 * 1024 * 1024
		}
		return half
	}
	if kind == "role" {
		c := total / 20
		if c < 5*gib {
			c = 5 * gib
		}
		if c > 50*gib {
			c = 50 * gib
		}
		return c
	}
	c := total / 50
	if c < 2*gib {
		c = 2 * gib
	}
	if c > 20*gib {
		c = 20 * gib
	}
	return c
}

func Analyze(buckets []BucketInventory, identities []IdentitySpec, bwGbps float64) []Finding {
	if bwGbps <= 0 {
		bwGbps = 10.0
	}
	bytesPerSec := (bwGbps * 1e9) / 8.0
	bytesIn15m := int64(bytesPerSec * 900.0)

	var findings []Finding
	for _, id := range identities {
		var readable []BucketInventory
		for _, b := range buckets {
			if PolicyAllowsGetObject(id.Policies, b.Name) {
				readable = append(readable, b)
			}
		}
		var totalBytes, objCount int64
		trunc := false
		directBlocked := true
		var names []string
		for _, b := range readable {
			names = append(names, b.Name)
			totalBytes += b.TotalBytes
			objCount += b.ObjectCount
			if b.Truncated {
				trunc = true
			}
			if !b.DirectAccessBlocked {
				directBlocked = false
			}
		}

		var capPtr *int64
		effBytes := totalBytes
		if id.ViaProxy && directBlocked && id.ProxyBudgetBytes > 0 {
			c := id.ProxyBudgetBytes
			capPtr = &c
			if c < effBytes {
				effBytes = c
			}
		}

		drainSec := float64(effBytes) / bytesPerSec
		drain15 := effBytes
		if bytesIn15m < drain15 {
			drain15 = bytesIn15m
		}

		risk := "MEDIUM"
		switch {
		case len(readable) == 0:
			risk = "LOW"
		case capPtr != nil:
			risk = "PROTECTED"
		case totalBytes >= 500*1024*1024*1024:
			risk = "CRITICAL"
		case totalBytes >= 50*1024*1024*1024:
			risk = "HIGH"
		}

		findings = append(findings, Finding{
			Identity:            id.Name,
			Kind:                id.Kind,
			ARN:                 id.ARN,
			ReadableBuckets:     names,
			TotalBytes:          totalBytes,
			ObjectCount:         objCount,
			Truncated:           trunc,
			DirectAccessBlocked: directBlocked,
			EgressBudgetBytes:   capPtr,
			TokenTTLMinutes:     id.TokenTTLMinutes,
			DrainSeconds:        drainSec,
			DrainBytesIn15m:     drain15,
			RecommendedCap:      recommendCap(totalBytes, id.Kind),
			RiskLevel:           risk,
		})
	}

	rank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "PROTECTED": 4}
	sort.Slice(findings, func(i, j int) bool {
		if rank[findings[i].RiskLevel] != rank[findings[j].RiskLevel] {
			return rank[findings[i].RiskLevel] < rank[findings[j].RiskLevel]
		}
		if findings[i].TotalBytes != findings[j].TotalBytes {
			return findings[i].TotalBytes > findings[j].TotalBytes
		}
		return findings[i].Identity < findings[j].Identity
	})
	return findings
}

func DemoFixture() ([]BucketInventory, []IdentitySpec) {
	const gib = int64(1024 * 1024 * 1024)
	const tib = gib * 1024

	lockedPolicy := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Sid":       "DenyDirectReadsOutsideS3CapProxy",
				"Effect":    "Deny",
				"Principal": "*",
				"Action":    []any{"s3:GetObject", "s3:GetObjectVersion"},
				"Resource":  "arn:aws:s3:::acme-billing-exports/*",
				"Condition": map[string]any{
					"StringNotEquals": map[string]any{
						"aws:PrincipalArn": "arn:aws:iam::123456789012:role/s3cap-egress-proxy",
					},
				},
			},
		},
	}

	buckets := []BucketInventory{
		{
			Name:               "acme-model-weights-prod",
			TotalBytes:         3*tib + 430*gib,
			ObjectCount:        1840,
			LargestObjectBytes: 18*gib + 512*1024*1024,
		},
		{
			Name:               "acme-eval-datasets-staging",
			TotalBytes:         780 * gib,
			ObjectCount:        42910,
			LargestObjectBytes: 4*gib + 200*1024*1024,
		},
		{
			Name:                "acme-billing-exports",
			TotalBytes:          145 * gib,
			ObjectCount:         9120,
			LargestObjectBytes:  1*gib + 100*1024*1024,
			Policy:              lockedPolicy,
			DirectAccessBlocked: BucketPolicyBlocksDirectAccess(lockedPolicy, "acme-billing-exports"),
		},
	}

	identities := []IdentitySpec{
		{
			Name:            "ml-staging-dev",
			Kind:            "role",
			ARN:             "arn:aws:iam::123456789012:role/ml-staging-dev",
			TokenTTLMinutes: 15,
			Policies: []map[string]any{{
				"Statement": []any{map[string]any{
					"Effect": "Allow",
					"Action": []any{"s3:GetObject", "s3:ListBucket"},
					"Resource": []any{
						"arn:aws:s3:::acme-model-weights-prod/*",
						"arn:aws:s3:::acme-eval-datasets-staging/*",
					},
				}},
			}},
		},
		{
			Name:            "ci-eval-runner",
			Kind:            "role",
			ARN:             "arn:aws:iam::123456789012:role/ci-eval-runner",
			TokenTTLMinutes: 60,
			Policies: []map[string]any{{
				"Statement": []any{map[string]any{
					"Effect":   "Allow",
					"Action":   "s3:GetObject",
					"Resource": "arn:aws:s3:::acme-eval-datasets-staging/*",
				}},
			}},
		},
		{
			Name: "intern-notebook-key",
			Kind: "access_key",
			ARN:  "arn:aws:iam::123456789012:user/intern-notebook",
			Policies: []map[string]any{{
				"Statement": []any{map[string]any{
					"Effect":   "Allow",
					"Action":   "s3:*",
					"Resource": "*",
				}},
			}},
		},
		{
			Name:             "finance-export-reader",
			Kind:             "role",
			ARN:              "arn:aws:iam::123456789012:role/finance-export-reader",
			TokenTTLMinutes:  15,
			ViaProxy:         true,
			ProxyBudgetBytes: 5 * gib,
			Policies: []map[string]any{{
				"Statement": []any{map[string]any{
					"Effect":   "Allow",
					"Action":   "s3:GetObject",
					"Resource": "arn:aws:s3:::acme-billing-exports/*",
				}},
			}},
		},
	}
	return buckets, identities
}

func s3SignedGET(ctx context.Context, client *http.Client, rawURL, ak, sk, st, region string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	sigv4.SignRequest(req, ak, sk, st, region, "s3", time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

func bucketURL(endpoint, region, bucket string, q url.Values) string {
	var base string
	if endpoint != "" {
		base = strings.TrimRight(endpoint, "/")
		if bucket != "" {
			base += "/" + url.PathEscape(bucket)
		} else {
			base += "/"
		}
	} else if bucket != "" {
		base = fmt.Sprintf("https://%s.s3.%s.amazonaws.com/", bucket, region)
	} else {
		base = fmt.Sprintf("https://s3.%s.amazonaws.com/", region)
	}
	if len(q) > 0 {
		return base + "?" + q.Encode()
	}
	return base
}

func ScanLive(ctx context.Context, opts Options) ([]BucketInventory, []IdentitySpec, error) {
	ak := opts.AccessKey
	sk := opts.SecretKey
	st := opts.SessionToken
	region := opts.Region
	if ak == "" {
		ak = os.Getenv("AWS_ACCESS_KEY_ID")
	}
	if sk == "" {
		sk = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if st == "" {
		st = os.Getenv("AWS_SESSION_TOKEN")
	}
	if region == "" {
		region = os.Getenv("AWS_REGION")
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
	}
	if ak == "" || sk == "" {
		return nil, nil, fmt.Errorf("missing AWS credentials (set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, or run `s3cap scan --demo`)")
	}
	maxKeys := opts.MaxKeysPerBucket
	if maxKeys <= 0 {
		maxKeys = 50000
	}

	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	bucketNames := opts.Buckets
	if len(bucketNames) == 0 {
		code, body, err := s3SignedGET(ctx, client, bucketURL(opts.EndpointURL, region, "", nil), ak, sk, st, region)
		if err != nil {
			return nil, nil, fmt.Errorf("ListBuckets: %w", err)
		}
		if code != 200 {
			return nil, nil, fmt.Errorf("ListBuckets returned HTTP %d", code)
		}
		var parsed listBucketsXML
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, nil, fmt.Errorf("parse ListBuckets XML: %w", err)
		}
		for _, b := range parsed.Buckets {
			bucketNames = append(bucketNames, b.Name)
		}
	}

	var inventories []BucketInventory
	for _, name := range bucketNames {
		inv := BucketInventory{Name: name}
		cont := ""
		for {
			q := url.Values{}
			q.Set("list-type", "2")
			pageLimit := maxKeys - int(inv.ObjectCount)
			if pageLimit > 1000 {
				pageLimit = 1000
			}
			if pageLimit < 1 {
				pageLimit = 1
			}
			q.Set("max-keys", strconv.Itoa(pageLimit))
			if cont != "" {
				q.Set("continuation-token", cont)
			}
			code, body, err := s3SignedGET(ctx, client, bucketURL(opts.EndpointURL, region, name, q), ak, sk, st, region)
			if err != nil {
				return nil, nil, fmt.Errorf("ListObjectsV2(%s): %w", name, err)
			}
			if code != 200 {
				return nil, nil, fmt.Errorf("ListObjectsV2(%s) returned HTTP %d", name, code)
			}
			var page listObjectsV2XML
			if err := xml.Unmarshal(body, &page); err != nil {
				return nil, nil, fmt.Errorf("parse ListObjectsV2(%s): %w", name, err)
			}
			for _, obj := range page.Contents {
				inv.TotalBytes += obj.Size
				inv.ObjectCount++
				if obj.Size > inv.LargestObjectBytes {
					inv.LargestObjectBytes = obj.Size
				}
			}
			if int(inv.ObjectCount) >= maxKeys && page.IsTruncated {
				inv.Truncated = true
				break
			}
			if !page.IsTruncated || page.NextContinuationToken == "" {
				break
			}
			cont = page.NextContinuationToken
		}

		if !opts.SkipPolicy {
			pq := url.Values{}
			pq.Set("policy", "")
			code, body, err := s3SignedGET(ctx, client, bucketURL(opts.EndpointURL, region, name, pq), ak, sk, st, region)
			if err != nil {
				inv.PolicyError = err.Error()
			} else if code == 200 {
				var pol map[string]any
				if err := json.Unmarshal(body, &pol); err == nil {
					inv.Policy = pol
					inv.DirectAccessBlocked = BucketPolicyBlocksDirectAccess(pol, name)
				}
			} else if code == 403 {
				inv.PolicyError = "AccessDenied on GetBucketPolicy"
			}
		}
		inventories = append(inventories, inv)
	}

	keyPrefix := ak
	if len(keyPrefix) > 10 {
		keyPrefix = keyPrefix[:10]
	}
	resList := make([]any, 0, len(inventories))
	for _, b := range inventories {
		resList = append(resList, "arn:aws:s3:::"+b.Name+"/*")
	}
	identities := []IdentitySpec{{
		Name:            "caller:" + keyPrefix + " (list-observed)",
		Kind:            "caller_credentials",
		ARN:             "arn:aws:iam::caller:key/" + keyPrefix,
		TokenTTLMinutes: -1, // unknown for caller credentials without STS inspection
		Policies: []map[string]any{{
			"Statement": []any{map[string]any{
				"Effect":   "Allow",
				"Action":   "s3:GetObject",
				"Resource": resList,
			}},
		}},
	}}
	return inventories, identities, nil
}

func RenderTable(buckets []BucketInventory, findings []Finding, bwGbps float64, modeLabel string) string {
	var b strings.Builder
	var totalStorage, totalObjs int64
	for _, bk := range buckets {
		totalStorage += bk.TotalBytes
		totalObjs += bk.ObjectCount
	}
	var unbounded []Finding
	for _, f := range findings {
		if f.EgressBudgetBytes == nil && f.TotalBytes > 0 {
			unbounded = append(unbounded, f)
		}
	}

	fmt.Fprintf(&b, "s3cap scan  [%s]  (read-only, zero mutations)\n", modeLabel)
	b.WriteString(strings.Repeat("=", 88) + "\n")
	fmt.Fprintf(&b, "Buckets scanned: %d  |  Total objects: %d  |  Total volume: %s\n", len(buckets), totalObjs, FormatBytes(totalStorage, false))
	if len(unbounded) > 0 {
		top := unbounded[0]
		ttl := "static key (no expiry)"
		if top.TokenTTLMinutes < 0 {
			ttl = "TTL unknown (list-observed; GetObject not individually probed)"
		} else if top.TokenTTLMinutes > 0 {
			ttl = fmt.Sprintf("%dm TTL", top.TokenTTLMinutes)
		}
		fmt.Fprintf(&b, "\nHEADLINE: `%s` (%s) has %s of inventoried S3 volume with ZERO volume limits.\n", top.Identity, ttl, FormatBytes(top.TotalBytes, top.Truncated))
		fmt.Fprintf(&b, "          At %g Gbps, it drains %s in 15 min (full exfil in %s).\n", bwGbps, FormatBytes(top.DrainBytesIn15m, false), FormatDuration(top.DrainSeconds))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "%-10s %-22s %7s %14s %11s %10s %11s %13s\n",
		"RISK", "IDENTITY", "BUCKETS", "VOLUME", "VOLUME CAP", "DIRECT S3", fmt.Sprintf("DRAIN @%gG", bwGbps), "SUGGESTED CAP")
	b.WriteString(strings.Repeat("-", 104) + "\n")
	for _, f := range findings {
		capStr := "UNBOUNDED"
		sugStr := FormatBytes(f.RecommendedCap, false)
		if f.EgressBudgetBytes != nil {
			capStr = FormatBytes(*f.EgressBudgetBytes, false)
			sugStr = "-"
		}
		directStr := "OPEN"
		if f.DirectAccessBlocked {
			directStr = "DENY-PAT"
		}
		fmt.Fprintf(&b, "%-10s %-22s %7d %14s %11s %10s %11s %13s\n",
			f.RiskLevel, f.Identity, len(f.ReadableBuckets), FormatBytes(f.TotalBytes, f.Truncated),
			capStr, directStr, FormatDuration(f.DrainSeconds), sugStr)
	}
	b.WriteString("\nBucket Direct-Access Check (heuristic policy pattern check):\n")
	for _, bk := range buckets {
		status := "DIRECT ACCESS OPEN"
		if bk.DirectAccessBlocked {
			status = "POLICY PATTERN DETECTED (Deny GetObject+GetObjectVersion)"
		} else if bk.PolicyError != "" {
			status = "UNKNOWN (" + bk.PolicyError + ")"
		}
		fmt.Fprintf(&b, "  - %-32s %10s (%7d objs)  -> %s\n", bk.Name, FormatBytes(bk.TotalBytes, bk.Truncated), bk.ObjectCount, status)
	}
	if len(unbounded) > 0 {
		fmt.Fprintf(&b, "\nSummary: %d/%d identities have UNBOUNDED S3 read egress. AWS IAM has no native byte-download budget.\n", len(unbounded), len(findings))
	}
	return b.String()
}

func RenderJSON(buckets []BucketInventory, findings []Finding, bwGbps float64, modeLabel string) (string, error) {
	var totalBytes int64
	for _, bk := range buckets {
		totalBytes += bk.TotalBytes
	}
	unbounded := 0
	for _, f := range findings {
		if f.EgressBudgetBytes == nil && f.TotalBytes > 0 {
			unbounded++
		}
	}
	payload := map[string]any{
		"mode":           modeLabel,
		"bandwidth_gbps": bwGbps,
		"buckets":        buckets,
		"identities":     findings,
		"summary": map[string]any{
			"buckets_scanned":      len(buckets),
			"total_bytes":          totalBytes,
			"unbounded_identities": unbounded,
		},
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	return string(raw), err
}
