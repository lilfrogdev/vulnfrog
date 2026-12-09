package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func writeHubYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadHubConfigOfflineFields(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
server:
  offline_bundle_path: "/srv/bundles/vulnfrog.tar.gz"
  airgap_mode: true
`,
		"direct": `
offline_bundle_path: "/srv/bundles/vulnfrog.tar.gz"
airgap_mode: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.OfflineBundlePath != "/srv/bundles/vulnfrog.tar.gz" {
				t.Errorf("OfflineBundlePath = %q", cfg.OfflineBundlePath)
			}
			if !cfg.AirgapMode {
				t.Error("AirgapMode = false, want true")
			}
		})
	}
}

func TestLoadHubConfigOfflineEnv(t *testing.T) {
	t.Setenv("VULNFROG_OFFLINE_BUNDLE", "/env/bundle.tar.gz")
	t.Setenv("VULNFROG_AIRGAP_MODE", "true")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OfflineBundlePath != "/env/bundle.tar.gz" {
		t.Errorf("OfflineBundlePath = %q", cfg.OfflineBundlePath)
	}
	if !cfg.AirgapMode {
		t.Error("AirgapMode = false, want true")
	}
}

func TestLoadHubConfigAirgapFalse(t *testing.T) {
	path := writeHubYAML(t, "airgap_mode: true\n")
	t.Setenv("VULNFROG_AIRGAP_MODE", "false")

	cfg, err := LoadHubConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AirgapMode {
		t.Error("AirgapMode = true, want env override false")
	}
}

func TestLoadHubConfigLogStoreDefaults(t *testing.T) {
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogStore.Driver != "parquet" {
		t.Errorf("LogStore.Driver = %q, want parquet", cfg.LogStore.Driver)
	}
	if cfg.LogStore.RetentionDays != 30 {
		t.Errorf("LogStore.RetentionDays = %d, want 30", cfg.LogStore.RetentionDays)
	}
	if cfg.LogStore.Dir != "" {
		t.Errorf("LogStore.Dir = %q, want empty for runtime default", cfg.LogStore.Dir)
	}
}

func TestLoadHubConfigLogStoreYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
server:
  log_store:
    driver: "s3"
    dir: "/var/log/vulnfrog"
    retention_days: 14
    clickhouse_url: "http://clickhouse:8123"
    clickhouse_db: "vulnfrog_logs"
    clickhouse_user: "logs"
    clickhouse_password: "secret"
    s3_endpoint: "http://minio:9000"
    s3_region: "us-west-2"
    s3_bucket: "vulnfrog"
    s3_prefix: "logs/"
    s3_access_key: "access"
    s3_secret_key: "secret"
`,
		"direct": `
log_store:
  driver: "s3"
  dir: "/var/log/vulnfrog"
  retention_days: 14
  clickhouse_url: "http://clickhouse:8123"
  clickhouse_db: "vulnfrog_logs"
  clickhouse_user: "logs"
  clickhouse_password: "secret"
  s3_endpoint: "http://minio:9000"
  s3_region: "us-west-2"
  s3_bucket: "vulnfrog"
  s3_prefix: "logs/"
  s3_access_key: "access"
  s3_secret_key: "secret"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.LogStore
			want := LogStoreConfig{
				Driver:             "s3",
				Dir:                "/var/log/vulnfrog",
				RetentionDays:      14,
				ClickHouseURL:      "http://clickhouse:8123",
				ClickHouseDB:       "vulnfrog_logs",
				ClickHouseUser:     "logs",
				ClickHousePassword: "secret",
				S3Endpoint:         "http://minio:9000",
				S3Region:           "us-west-2",
				S3Bucket:           "vulnfrog",
				S3Prefix:           "logs/",
				S3AccessKey:        "access",
				S3SecretKey:        "secret",
			}
			if got != want {
				t.Errorf("LogStore = %+v, want %+v", got, want)
			}
		})
	}
}

func TestLoadHubConfigLogStoreRetentionZeroOverridesDefault(t *testing.T) {
	cfg, err := LoadHubConfig(writeHubYAML(t, "log_store:\n  retention_days: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogStore.RetentionDays != 0 {
		t.Errorf("LogStore.RetentionDays = %d, want explicit 0", cfg.LogStore.RetentionDays)
	}
	if cfg.LogStore.Driver != "parquet" {
		t.Errorf("LogStore.Driver = %q, want default parquet", cfg.LogStore.Driver)
	}
}

func TestLoadHubConfigLogStoreEnv(t *testing.T) {
	t.Setenv("VULNFROG_LOG_DRIVER", "clickhouse")
	t.Setenv("VULNFROG_LOG_DIR", "/env/logs")
	t.Setenv("VULNFROG_LOG_RETENTION_DAYS", "7")
	t.Setenv("VULNFROG_CLICKHOUSE_URL", "http://env-clickhouse:8123")
	t.Setenv("VULNFROG_CLICKHOUSE_DB", "env_db")
	t.Setenv("VULNFROG_CLICKHOUSE_USER", "env_user")
	t.Setenv("VULNFROG_CLICKHOUSE_PASSWORD", "env_pass")
	t.Setenv("VULNFROG_S3_ENDPOINT", "http://env-s3:9000")
	t.Setenv("VULNFROG_S3_REGION", "eu-west-1")
	t.Setenv("VULNFROG_S3_BUCKET", "env-bucket")
	t.Setenv("VULNFROG_S3_PREFIX", "env/prefix")
	t.Setenv("VULNFROG_S3_ACCESS_KEY", "env-access")
	t.Setenv("VULNFROG_S3_SECRET_KEY", "env-secret")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := LogStoreConfig{
		Driver:             "clickhouse",
		Dir:                "/env/logs",
		RetentionDays:      7,
		ClickHouseURL:      "http://env-clickhouse:8123",
		ClickHouseDB:       "env_db",
		ClickHouseUser:     "env_user",
		ClickHousePassword: "env_pass",
		S3Endpoint:         "http://env-s3:9000",
		S3Region:           "eu-west-1",
		S3Bucket:           "env-bucket",
		S3Prefix:           "env/prefix",
		S3AccessKey:        "env-access",
		S3SecretKey:        "env-secret",
	}
	if cfg.LogStore != want {
		t.Errorf("LogStore = %+v, want %+v", cfg.LogStore, want)
	}
}

func TestLoadHubConfigLogStoreEnvRetentionZero(t *testing.T) {
	t.Setenv("VULNFROG_LOG_RETENTION_DAYS", "0")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogStore.RetentionDays != 0 {
		t.Errorf("LogStore.RetentionDays = %d, want 0 from env", cfg.LogStore.RetentionDays)
	}
}

func TestLoadHubConfigMalformedWrapperErrors(t *testing.T) {
	path := writeHubYAML(t, "server:\n  airgap_mode: \"not-a-bool\"\n")
	if _, err := LoadHubConfig(path); err == nil {
		t.Fatal("malformed server YAML should return an error instead of falling back")
	}
}

func TestLoadHubConfigDeclarativeEnvExpansion(t *testing.T) {
	t.Setenv("VULNFROG_TEST_HUB_SECRET", "s3cr3t")
	t.Setenv("VULNFROG_TEST_CHANNEL_TOKEN", "chan-token")

	cases := map[string]string{
		"nested": `
server:
  session_secret: "${VULNFROG_TEST_HUB_SECRET}"
  declarative:
    alert_channels:
      - name: "Slack"
        type: "slack"
        config:
          token: "${VULNFROG_TEST_CHANNEL_TOKEN}"
          fallback: "${VULNFROG_TEST_MISSING:-default-token}"
`,
		"top_level": `
server:
  session_secret: "${VULNFROG_TEST_HUB_SECRET}"
declarative:
  alert_channels:
    - name: "Slack"
      type: "slack"
      config:
        token: "${VULNFROG_TEST_CHANNEL_TOKEN}"
        fallback: "${VULNFROG_TEST_MISSING:-default-token}"
`,
		"direct": `
listen_addr: "${VULNFROG_TEST_LISTEN:-:9090}"
declarative:
  alert_channels:
    - name: "Slack"
      type: "slack"
      config:
        token: "${VULNFROG_TEST_CHANNEL_TOKEN}"
        fallback: "${VULNFROG_TEST_MISSING:-default-token}"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if name != "direct" && cfg.SessionSecret != "s3cr3t" {
				t.Errorf("SessionSecret = %q, want expanded value", cfg.SessionSecret)
			}
			if name == "direct" && cfg.ListenAddr != ":9090" {
				t.Errorf("ListenAddr = %q, want expanded fallback", cfg.ListenAddr)
			}
			if len(cfg.Declarative.AlertChannels) != 1 {
				t.Fatalf("alert channels = %d, want 1", len(cfg.Declarative.AlertChannels))
			}
			got := cfg.Declarative.AlertChannels[0].Config
			if got["token"] != "chan-token" {
				t.Errorf("token = %q, want chan-token", got["token"])
			}
			if got["fallback"] != "default-token" {
				t.Errorf("fallback = %q, want default-token", got["fallback"])
			}
		})
	}
}

var rateLimitEnvVars = []string{
	"VULNFROG_RATE_LIMIT_ENABLED",
	"VULNFROG_RATE_LIMIT_TRUSTED_PROXIES",
	"VULNFROG_RATE_LIMIT_MAX_BUCKETS",
	"VULNFROG_RATE_LIMIT_AUTH_PER_MINUTE",
	"VULNFROG_RATE_LIMIT_AUTH_BURST",
	"VULNFROG_RATE_LIMIT_PAIRING_PER_MINUTE",
	"VULNFROG_RATE_LIMIT_PAIRING_BURST",
	"VULNFROG_RATE_LIMIT_PUBLIC_PER_MINUTE",
	"VULNFROG_RATE_LIMIT_PUBLIC_BURST",
	"VULNFROG_RATE_LIMIT_AGENT_PER_MINUTE",
	"VULNFROG_RATE_LIMIT_AGENT_BURST",
	"VULNFROG_RATE_LIMIT_API_PER_MINUTE",
	"VULNFROG_RATE_LIMIT_API_BURST",
}

func clearRateLimitEnv(t *testing.T) {
	t.Helper()
	for _, key := range rateLimitEnvVars {
		t.Setenv(key, "")
	}
}

func TestLoadHubConfigRateLimitDefaults(t *testing.T) {
	clearRateLimitEnv(t)

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := RateLimitConfig{
		Enabled:    true,
		MaxBuckets: 16384,
		Auth:       RateLimitTierConfig{PerMinute: 20, Burst: 10},
		Pairing:    RateLimitTierConfig{PerMinute: 30, Burst: 15},
		Public:     RateLimitTierConfig{PerMinute: 120, Burst: 40},
		Agent:      RateLimitTierConfig{PerMinute: 300, Burst: 60},
		API:        RateLimitTierConfig{PerMinute: 240, Burst: 80},
	}
	if !reflect.DeepEqual(cfg.RateLimit, want) {
		t.Fatalf("RateLimit = %+v, want %+v", cfg.RateLimit, want)
	}
}

func TestLoadHubConfigRateLimitPartialYAML(t *testing.T) {
	clearRateLimitEnv(t)

	body := `
server:
  rate_limit:
    enabled: false
    trusted_proxies: ["10.0.0.0/8", "loopback"]
    max_buckets: 4096
    auth:
      per_minute: 5
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RateLimit.Enabled {
		t.Error("Enabled = true, want false from YAML")
	}
	if want := []string{"10.0.0.0/8", "loopback"}; !slices.Equal(cfg.RateLimit.TrustedProxies, want) {
		t.Errorf("TrustedProxies = %v, want %v", cfg.RateLimit.TrustedProxies, want)
	}
	if cfg.RateLimit.MaxBuckets != 4096 {
		t.Errorf("MaxBuckets = %d, want 4096", cfg.RateLimit.MaxBuckets)
	}
	if cfg.RateLimit.Auth != (RateLimitTierConfig{PerMinute: 5, Burst: 10}) {
		t.Errorf("Auth = %+v, want per_minute override with default burst", cfg.RateLimit.Auth)
	}
	if cfg.RateLimit.Pairing != (RateLimitTierConfig{PerMinute: 30, Burst: 15}) {
		t.Errorf("Pairing = %+v, want untouched defaults", cfg.RateLimit.Pairing)
	}
	if cfg.RateLimit.API != (RateLimitTierConfig{PerMinute: 240, Burst: 80}) {
		t.Errorf("API = %+v, want untouched defaults", cfg.RateLimit.API)
	}
}

func TestLoadHubConfigRateLimitEnv(t *testing.T) {
	clearRateLimitEnv(t)
	t.Setenv("VULNFROG_RATE_LIMIT_ENABLED", "false")
	t.Setenv("VULNFROG_RATE_LIMIT_TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.1, loopback")
	t.Setenv("VULNFROG_RATE_LIMIT_MAX_BUCKETS", "2048")
	t.Setenv("VULNFROG_RATE_LIMIT_AUTH_PER_MINUTE", "1")
	t.Setenv("VULNFROG_RATE_LIMIT_AUTH_BURST", "2")
	t.Setenv("VULNFROG_RATE_LIMIT_PAIRING_PER_MINUTE", "3")
	t.Setenv("VULNFROG_RATE_LIMIT_PAIRING_BURST", "4")
	t.Setenv("VULNFROG_RATE_LIMIT_PUBLIC_PER_MINUTE", "5")
	t.Setenv("VULNFROG_RATE_LIMIT_PUBLIC_BURST", "6")
	t.Setenv("VULNFROG_RATE_LIMIT_AGENT_PER_MINUTE", "7")
	t.Setenv("VULNFROG_RATE_LIMIT_AGENT_BURST", "8")
	t.Setenv("VULNFROG_RATE_LIMIT_API_PER_MINUTE", "9")
	t.Setenv("VULNFROG_RATE_LIMIT_API_BURST", "10")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := RateLimitConfig{
		Enabled:        false,
		TrustedProxies: []string{"10.0.0.0/8", "192.168.1.1", "loopback"},
		MaxBuckets:     2048,
		Auth:           RateLimitTierConfig{PerMinute: 1, Burst: 2},
		Pairing:        RateLimitTierConfig{PerMinute: 3, Burst: 4},
		Public:         RateLimitTierConfig{PerMinute: 5, Burst: 6},
		Agent:          RateLimitTierConfig{PerMinute: 7, Burst: 8},
		API:            RateLimitTierConfig{PerMinute: 9, Burst: 10},
	}
	if !reflect.DeepEqual(cfg.RateLimit, want) {
		t.Fatalf("RateLimit = %+v, want %+v", cfg.RateLimit, want)
	}
}

func TestLoadHubConfigRejectsRemovedHubSection(t *testing.T) {
	path := writeHubYAML(t, "hub:\n  listen_addr: \":8080\"\n")
	if _, err := LoadHubConfig(path); err == nil {
		t.Fatal("expected error for removed top-level hub: section")
	}
}
