package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeHubYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hub.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadHubConfigOfflineFields(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
hub:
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
hub:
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
	path := writeHubYAML(t, "hub:\n  airgap_mode: \"not-a-bool\"\n")
	if _, err := LoadHubConfig(path); err == nil {
		t.Fatal("malformed hub YAML should return an error instead of falling back")
	}
}
