package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/simodc/s3cap/internal/config"
)

func TestLoadExpandsEnvVarsAndFailsClosedOnMissing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "s3cap.yaml")
	raw := `listen: "127.0.0.1:9000"
mode: enforce
sqlite_path: "./s3cap.db"
upstream:
  endpoint: "https://s3.us-east-1.amazonaws.com"
  region: "us-east-1"
  access_key: "${S3CAP_TEST_UP_AK}"
  secret_key: "${S3CAP_TEST_UP_SK}"
identities:
  - name: "ml-dev"
    access_key: "${S3CAP_TEST_ID_AK}"
    secret_key: "${S3CAP_TEST_ID_SK}"
    budget_bytes: 1048576
    window_seconds: 3600
    allowed_prefixes:
      - "models/"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing env vars MUST fail closed.
	if _, err := config.Load(cfgPath); err == nil {
		t.Fatalf("expected config.Load to fail closed when ${ENV_VAR} is unset")
	}

	t.Setenv("S3CAP_TEST_UP_AK", "UP_AK_VAL")
	t.Setenv("S3CAP_TEST_UP_SK", "UP_SK_VAL")
	t.Setenv("S3CAP_TEST_ID_AK", "ID_AK_VAL")
	t.Setenv("S3CAP_TEST_ID_SK", "ID_SK_VAL")

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("expected config.Load to succeed with env vars set: %v", err)
	}
	if cfg.Upstream.AccessKey != "UP_AK_VAL" || cfg.Upstream.SecretKey != "UP_SK_VAL" {
		t.Fatalf("unexpected upstream creds: %+v", cfg.Upstream)
	}
	if cfg.Identities[0].AccessKey != "ID_AK_VAL" || cfg.Identities[0].SecretKey != "ID_SK_VAL" {
		t.Fatalf("unexpected identity creds: %+v", cfg.Identities[0])
	}
}

func TestValidateRejectsAllowedPrefixesWithoutSlashOrWithDotSegments(t *testing.T) {
	baseCfg := func(prefixes []string) *config.Config {
		return &config.Config{
			Listen:     "127.0.0.1:9000",
			Mode:       config.ModeEnforce,
			SQLitePath: "./s3cap.db",
			Upstream: config.UpstreamConfig{
				Endpoint:  "https://s3.us-east-1.amazonaws.com",
				Region:    "us-east-1",
				AccessKey: "UP_AK",
				SecretKey: "UP_SK",
			},
			Identities: []config.IdentityConfig{{
				Name:            "svc",
				AccessKey:       "AK",
				SecretKey:       "SK",
				BudgetBytes:     1024,
				WindowSeconds:   60,
				AllowedPrefixes: prefixes,
			}},
		}
	}

	// Must reject bare bucket names without "/" (prevents sibling-bucket matching like "prod" -> "prod-secrets/...").
	for _, bad := range [][]string{
		{"prod"},
		{"/prod"},
		{"/"},
		{"prod/../other/"},
		{"prod/./team/"},
	} {
		if err := baseCfg(bad).Validate(); err == nil {
			t.Fatalf("expected Validate to reject allowed_prefixes=%v", bad)
		}
	}

	// Must accept "*" and explicit slash-delimited prefixes.
	for _, good := range [][]string{
		{"*"},
		{"prod/"},
		{"/prod/"},
		{"prod/team-a/"},
	} {
		if err := baseCfg(good).Validate(); err != nil {
			t.Fatalf("expected Validate to accept allowed_prefixes=%v, got %v", good, err)
		}
	}

	// Defense-in-depth: AllowsObjectPath must reject dot-segments even if called directly.
	id := config.IdentityConfig{AllowedPrefixes: []string{"shared/team-a/"}}
	if id.AllowsObjectPath("/shared/team-a/../team-b/secret") {
		t.Fatalf("AllowsObjectPath must reject '..' segment")
	}
	if id.AllowsObjectPath("/shared/team-a/./secret") {
		t.Fatalf("AllowsObjectPath must reject '.' segment")
	}
	if !id.AllowsObjectPath("/shared/team-a/ok.bin") {
		t.Fatalf("AllowsObjectPath should allow normal key under prefix")
	}
}
