package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var envVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnvStrict expands ${VAR_NAME} placeholders using the process environment.
// Fails closed if any referenced variable is unset or empty.
func expandEnvStrict(val, field string) (string, error) {
	if !strings.Contains(val, "${") {
		return val, nil
	}
	var missing []string
	out := envVarRe.ReplaceAllStringFunc(val, func(match string) string {
		name := match[2 : len(match)-1]
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			missing = append(missing, name)
			return ""
		}
		return v
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("config field %s references unset/empty environment variable(s): %s", field, strings.Join(missing, ", "))
	}
	return out, nil
}

type Mode string

const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

type UpstreamConfig struct {
	Endpoint          string `yaml:"endpoint"`
	Region            string `yaml:"region"`
	AccessKey         string `yaml:"access_key"`
	SecretKey         string `yaml:"secret_key"`
	SessionToken      string `yaml:"session_token,omitempty"`
	AllowInsecureHTTP bool   `yaml:"allow_insecure_http,omitempty"`
}

type IdentityConfig struct {
	Name            string   `yaml:"name"`
	AccessKey       string   `yaml:"access_key"`
	SecretKey       string   `yaml:"secret_key"`
	BudgetBytes     int64    `yaml:"budget_bytes"`
	WindowSeconds   int64    `yaml:"window_seconds"`
	AllowedPrefixes []string `yaml:"allowed_prefixes"`
}

// hasDotSegment returns true if any slash-delimited segment of p is "." or "..".
func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// AllowsObjectPath enforces deny-by-default prefix authorization on an object path ("/bucket/key").
func (id IdentityConfig) AllowsObjectPath(upstreamPath string) bool {
	if len(id.AllowedPrefixes) == 0 || hasDotSegment(upstreamPath) {
		return false
	}
	trimmed := strings.TrimPrefix(upstreamPath, "/")
	for _, p := range id.AllowedPrefixes {
		if p == "*" {
			return true
		}
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// AllowsBucketList returns true if the identity has at least one allowed prefix inside bucket.
func (id IdentityConfig) AllowsBucketList(bucket string) bool {
	return id.AllowsBucketListPrefix(bucket, "")
}

// AllowsBucketListPrefix enforces intra-bucket prefix scoping on ListObjectsV2/ListObjects:
//   - If the identity has "*" or "<bucket>/", any listing inside <bucket> is allowed.
//   - If the identity is restricted to sub-prefixes like "<bucket>/team-a/", listing is ONLY
//     allowed when the requested query `prefix` falls inside an allowed prefix (e.g. "team-a/" or "team-a/sub/").
//     Listing without `prefix=` or with a sibling prefix ("team-b/") is denied (403).
func (id IdentityConfig) AllowsBucketListPrefix(bucket, queryPrefix string) bool {
	if bucket == "" || len(id.AllowedPrefixes) == 0 {
		return false
	}
	bucketPrefix := bucket + "/"
	reqFull := bucketPrefix + queryPrefix
	for _, p := range id.AllowedPrefixes {
		if p == "*" || p == bucketPrefix {
			return true
		}
		if strings.HasPrefix(p, bucketPrefix) && strings.HasPrefix(reqFull, p) {
			return true
		}
	}
	return false
}

type Config struct {
	Listen                 string           `yaml:"listen"`
	MetricsListen          string           `yaml:"metrics_listen,omitempty"`
	Mode                   Mode             `yaml:"mode"`
	SQLitePath             string           `yaml:"sqlite_path"`
	MaxClockSkewSeconds    int64            `yaml:"max_clock_skew_seconds,omitempty"`
	ShutdownTimeoutSeconds int              `yaml:"shutdown_timeout_seconds,omitempty"`
	VirtualHostDomains     []string         `yaml:"virtual_host_domains,omitempty"`
	Upstream               UpstreamConfig   `yaml:"upstream"`
	Identities             []IdentityConfig `yaml:"identities"`
}

func Load(path string) (*Config, error) {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "s3cap warning: config file %s has permissive mode %04o (recommend chmod 0600)\n", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse YAML config: %w", err)
	}
	if err := cfg.expandSecrets(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) expandSecrets() error {
	var err error
	if c.Upstream.AccessKey, err = expandEnvStrict(c.Upstream.AccessKey, "upstream.access_key"); err != nil {
		return err
	}
	if c.Upstream.SecretKey, err = expandEnvStrict(c.Upstream.SecretKey, "upstream.secret_key"); err != nil {
		return err
	}
	if c.Upstream.SessionToken, err = expandEnvStrict(c.Upstream.SessionToken, "upstream.session_token"); err != nil {
		return err
	}
	for i := range c.Identities {
		label := fmt.Sprintf("identities[%d]", i)
		if c.Identities[i].Name != "" {
			label = fmt.Sprintf("identities[%q]", c.Identities[i].Name)
		}
		if c.Identities[i].AccessKey, err = expandEnvStrict(c.Identities[i].AccessKey, label+".access_key"); err != nil {
			return err
		}
		if c.Identities[i].SecretKey, err = expandEnvStrict(c.Identities[i].SecretKey, label+".secret_key"); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = "127.0.0.1:9000"
	}
	if c.Mode == "" {
		c.Mode = ModeEnforce
	}
	if c.Mode != ModeObserve && c.Mode != ModeEnforce {
		return fmt.Errorf("invalid mode %q (must be 'observe' or 'enforce')", c.Mode)
	}
	if strings.TrimSpace(c.SQLitePath) == "" {
		c.SQLitePath = "./s3cap.db"
	}
	if c.MaxClockSkewSeconds < 0 {
		return fmt.Errorf("max_clock_skew_seconds cannot be negative (%d)", c.MaxClockSkewSeconds)
	}
	if c.MaxClockSkewSeconds == 0 {
		c.MaxClockSkewSeconds = 900
	}
	if c.ShutdownTimeoutSeconds <= 0 {
		c.ShutdownTimeoutSeconds = 15
	}
	for i, d := range c.VirtualHostDomains {
		c.VirtualHostDomains[i] = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
	}
	if strings.TrimSpace(c.Upstream.Endpoint) == "" {
		return fmt.Errorf("upstream.endpoint cannot be empty")
	}
	upURL, err := url.Parse(strings.TrimRight(c.Upstream.Endpoint, "/"))
	if err != nil {
		return fmt.Errorf("invalid upstream.endpoint: %w", err)
	}
	if upURL.Scheme != "https" && !(upURL.Scheme == "http" && c.Upstream.AllowInsecureHTTP) {
		return fmt.Errorf("upstream.endpoint must use https (set upstream.allow_insecure_http: true only for local dev/testing)")
	}
	if upURL.Path != "" && upURL.Path != "/" {
		return fmt.Errorf("upstream.endpoint must not contain a bucket/path component (%q)", upURL.Path)
	}
	if strings.TrimSpace(c.Upstream.Region) == "" {
		c.Upstream.Region = "us-east-1"
	}
	if len(c.Identities) == 0 {
		return fmt.Errorf("at least one identity must be configured")
	}
	seen := make(map[string]string, len(c.Identities))
	for i := range c.Identities {
		id := &c.Identities[i]
		if strings.TrimSpace(id.Name) == "" {
			return fmt.Errorf("identity name cannot be empty")
		}
		if strings.TrimSpace(id.AccessKey) == "" || strings.TrimSpace(id.SecretKey) == "" {
			return fmt.Errorf("identity %q must have access_key and secret_key", id.Name)
		}
		if id.WindowSeconds <= 0 {
			return fmt.Errorf("identity %q has invalid window_seconds=%d", id.Name, id.WindowSeconds)
		}
		if id.BudgetBytes < 0 {
			return fmt.Errorf("identity %q has negative budget_bytes", id.Name)
		}
		if len(id.AllowedPrefixes) == 0 {
			return fmt.Errorf("identity %q must configure at least one allowed_prefixes entry (deny-by-default)", id.Name)
		}
		for j, p := range id.AllowedPrefixes {
			norm := strings.TrimPrefix(strings.TrimSpace(p), "/")
			if norm == "" {
				return fmt.Errorf("identity %q has empty allowed_prefixes entry", id.Name)
			}
			if norm != "*" && !strings.Contains(norm, "/") {
				return fmt.Errorf("identity %q has invalid allowed_prefixes entry %q: must be '*' or include a '/' (e.g. 'bucket/' or 'bucket/prefix/')", id.Name, p)
			}
			if hasDotSegment(norm) {
				return fmt.Errorf("identity %q has invalid allowed_prefixes entry %q: dot-segments ('.' or '..') are not allowed", id.Name, p)
			}
			id.AllowedPrefixes[j] = norm
		}
		if prev, dup := seen[id.AccessKey]; dup {
			return fmt.Errorf("duplicate access_key %q (identities %q and %q)", id.AccessKey, prev, id.Name)
		}
		seen[id.AccessKey] = id.Name
	}
	return nil
}

func (c *Config) IdentityMap() map[string]IdentityConfig {
	out := make(map[string]IdentityConfig, len(c.Identities))
	for _, id := range c.Identities {
		out[id.AccessKey] = id
	}
	return out
}
