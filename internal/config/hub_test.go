package config

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeHubYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadHubConfigLegacyDemoRejected(t *testing.T) {
	t.Run("wrapped true rejected", func(t *testing.T) {
		_, err := LoadHubConfig(writeHubYAML(t, "server:\n  demo: true\n  session_secret: \"0123456789abcdef0123456789abcdef\"\n"))
		if err == nil || !strings.Contains(err.Error(), "demo mode was removed") {
			t.Fatalf("LoadHubConfig(demo: true) err = %v, want removal error", err)
		}
	})
	t.Run("direct true rejected", func(t *testing.T) {
		_, err := LoadHubConfig(writeHubYAML(t, "demo: true\n"))
		if err == nil || !strings.Contains(err.Error(), "demo mode was removed") {
			t.Fatalf("LoadHubConfig(direct demo: true) err = %v, want removal error", err)
		}
	})
	t.Run("yaml false accepted", func(t *testing.T) {
		if _, err := LoadHubConfig(writeHubYAML(t, "server:\n  demo: false\n")); err != nil {
			t.Fatalf("LoadHubConfig(demo: false) err = %v", err)
		}
	})
	for _, raw := range []string{"true", "1", "yes", "invalid"} {
		t.Run("env "+raw+" rejected", func(t *testing.T) {
			t.Setenv("VULNFROG_DEMO", raw)
			_, err := LoadHubConfig("")
			if err == nil || !strings.Contains(err.Error(), "demo mode was removed") {
				t.Fatalf("LoadHubConfig(VULNFROG_DEMO=%q) err = %v, want removal error", raw, err)
			}
		})
	}
	for _, raw := range []string{"false", "0", "no", ""} {
		t.Run("env "+raw+" accepted", func(t *testing.T) {
			t.Setenv("VULNFROG_DEMO", raw)
			if _, err := LoadHubConfig(""); err != nil {
				t.Fatalf("LoadHubConfig(VULNFROG_DEMO=%q) err = %v", raw, err)
			}
		})
	}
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

func unsetHubBundlePubKey(t *testing.T) {
	t.Helper()
	t.Setenv("VULNFROG_BUNDLE_PUBKEY", "")
	if err := os.Unsetenv("VULNFROG_BUNDLE_PUBKEY"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadHubConfigOfflineBundlePubKey(t *testing.T) {
	unsetHubBundlePubKey(t)

	cases := map[string]struct {
		body string
		want string
	}{
		"wrapped": {
			body: "server:\n  offline_bundle_pubkey: \"/etc/vulnfrog/bundle.pub\"\n",
			want: "/etc/vulnfrog/bundle.pub",
		},
		"direct": {
			body: "offline_bundle_pubkey: \"/etc/vulnfrog/direct.pub\"\n",
			want: "/etc/vulnfrog/direct.pub",
		},
		"alias": {
			body: "server:\n  bundle_pubkey: \"/etc/vulnfrog/alias.pub\"\n",
			want: "/etc/vulnfrog/alias.pub",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.OfflineBundlePubKeyPath != tc.want {
				t.Errorf("OfflineBundlePubKeyPath = %q, want %q", cfg.OfflineBundlePubKeyPath, tc.want)
			}
		})
	}
}

func TestLoadHubConfigOfflineBundlePubKeyConflict(t *testing.T) {
	unsetHubBundlePubKey(t)
	body := "server:\n  offline_bundle_pubkey: /a.pub\n  bundle_pubkey: /b.pub\n"
	if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
		t.Fatal("expected error when both offline_bundle_pubkey and bundle_pubkey are set")
	}
}

func TestLoadHubConfigOfflineBundlePubKeyEnv(t *testing.T) {
	body := "server:\n  offline_bundle_pubkey: /yaml.pub\n"

	t.Run("sets", func(t *testing.T) {
		t.Setenv("VULNFROG_BUNDLE_PUBKEY", "/env.pub")
		cfg, err := LoadHubConfig(writeHubYAML(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OfflineBundlePubKeyPath != "/env.pub" {
			t.Errorf("OfflineBundlePubKeyPath = %q, want env override", cfg.OfflineBundlePubKeyPath)
		}
	})

	t.Run("expansion", func(t *testing.T) {
		unsetHubBundlePubKey(t)
		t.Setenv("VULNFROG_TEST_PUBKEY", "/expanded.pub")
		cfg, err := LoadHubConfig(writeHubYAML(t, "offline_bundle_pubkey: \"${VULNFROG_TEST_PUBKEY}\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OfflineBundlePubKeyPath != "/expanded.pub" {
			t.Errorf("OfflineBundlePubKeyPath = %q, want expanded value", cfg.OfflineBundlePubKeyPath)
		}
	})
}

func TestLoadHubConfigOfflineBundlePubKeyFailsClosed(t *testing.T) {
	cases := map[string]struct {
		body   string
		env    string
		envSet bool
	}{
		"unset_expansion":    {body: "server:\n  offline_bundle_pubkey: \"${UNSET_PUBKEY}\"\n"},
		"direct_expansion":   {body: "offline_bundle_pubkey: \"${UNSET_PUBKEY}\"\n"},
		"alias_expansion":    {body: "server:\n  bundle_pubkey: \"${UNSET_PUBKEY}\"\n"},
		"explicit_empty":     {body: "server:\n  offline_bundle_pubkey: \"\"\n"},
		"alias_empty":        {body: "server:\n  bundle_pubkey: \"\"\n"},
		"yaml_null":          {body: "server:\n  offline_bundle_pubkey:\n"},
		"yaml_tilde":         {body: "server:\n  offline_bundle_pubkey: ~\n"},
		"alias_null":         {body: "server:\n  bundle_pubkey: null\n"},
		"direct_null":        {body: "offline_bundle_pubkey:\n"},
		"yaml_alias_null":    {body: "defaults:\n  nil_key: &nil null\nserver:\n  offline_bundle_pubkey: *nil\n"},
		"yaml_merge_null":    {body: "defaults: &defs\n  bundle_pubkey: null\nserver:\n  <<: *defs\n"},
		"env_whitespace":     {body: "server:\n  offline_bundle_pubkey: /yaml.pub\n", env: "   ", envSet: true},
		"env_empty_override": {body: "server:\n  offline_bundle_pubkey: /yaml.pub\n", env: "", envSet: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			unsetHubBundlePubKey(t)
			t.Setenv("UNSET_PUBKEY", "")
			if err := os.Unsetenv("UNSET_PUBKEY"); err != nil {
				t.Fatal(err)
			}
			if tc.envSet {
				t.Setenv("VULNFROG_BUNDLE_PUBKEY", tc.env)
			}
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatalf("LoadHubConfig returned unexpected error before CLI merge: %v", err)
			}
			if !cfg.OfflineBundlePubKeyConfigured || strings.TrimSpace(cfg.OfflineBundlePubKeyPath) != "" {
				t.Fatalf("expected configured empty pubkey state, got configured=%v path=%q", cfg.OfflineBundlePubKeyConfigured, cfg.OfflineBundlePubKeyPath)
			}
			if err := cfg.ValidateOfflineBundlePubKey(); err == nil {
				t.Fatal("expected configured-but-empty offline_bundle_pubkey to fail closed")
			}
		})
	}
}

func TestLoadHubConfigOfflineBundlePubKeyUnsetEnvSucceeds(t *testing.T) {
	unsetHubBundlePubKey(t)
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatalf("LoadHubConfig with no pubkey configured: %v", err)
	}
	if cfg.OfflineBundlePubKeyConfigured || cfg.OfflineBundlePubKeyPath != "" {
		t.Fatalf("unexpected pubkey config: configured=%v path=%q", cfg.OfflineBundlePubKeyConfigured, cfg.OfflineBundlePubKeyPath)
	}
}

func TestLoadHubConfigOfflineBundlePubKeySameAliasValueAllowed(t *testing.T) {
	unsetHubBundlePubKey(t)
	body := "server:\n  offline_bundle_pubkey: /same.pub\n  bundle_pubkey: \" /same.pub \"\n"
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OfflineBundlePubKeyConfigured || cfg.OfflineBundlePubKeyPath != "/same.pub" {
		t.Fatalf("unexpected pubkey config: configured=%v path=%q", cfg.OfflineBundlePubKeyConfigured, cfg.OfflineBundlePubKeyPath)
	}
}

func unsetHubProofSigningKeyFile(t *testing.T) {
	t.Helper()
	t.Setenv("VULNFROG_PROOF_SIGNING_KEY_FILE", "")
	if err := os.Unsetenv("VULNFROG_PROOF_SIGNING_KEY_FILE"); err != nil {
		t.Fatal(err)
	}
}

func TestLoadHubConfigProofSigningKeyFile(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"wrapped": {
			body: "server:\n  proof_signing_key_file: \"/etc/vulnfrog/proof.key\"\n",
			want: "/etc/vulnfrog/proof.key",
		},
		"direct": {
			body: "proof_signing_key_file: \"/etc/vulnfrog/direct.key\"\n",
			want: "/etc/vulnfrog/direct.key",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			unsetHubProofSigningKeyFile(t)
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.ProofSigningKeyFileConfigured || cfg.ProofSigningKeyFile != tc.want {
				t.Errorf("proof signing key = configured:%v %q, want configured:true %q", cfg.ProofSigningKeyFileConfigured, cfg.ProofSigningKeyFile, tc.want)
			}
			if err := cfg.ValidateProofSigningKeyFile(); err != nil {
				t.Errorf("ValidateProofSigningKeyFile: %v", err)
			}
		})
	}
}

func TestLoadHubConfigProofSigningKeyFileEnvOverride(t *testing.T) {
	t.Setenv("VULNFROG_PROOF_SIGNING_KEY_FILE", "/env/proof.key")
	cfg, err := LoadHubConfig(writeHubYAML(t, "server:\n  proof_signing_key_file: /yaml.key\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ProofSigningKeyFileConfigured || cfg.ProofSigningKeyFile != "/env/proof.key" {
		t.Errorf("proof signing key = configured:%v %q, want env override", cfg.ProofSigningKeyFileConfigured, cfg.ProofSigningKeyFile)
	}
}

func TestLoadHubConfigProofSigningKeyFileEnvExpansion(t *testing.T) {
	unsetHubProofSigningKeyFile(t)
	t.Setenv("VULNFROG_TEST_PROOF_KEY", "/expanded/proof.key")
	cfg, err := LoadHubConfig(writeHubYAML(t, "server:\n  proof_signing_key_file: \"${VULNFROG_TEST_PROOF_KEY}\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProofSigningKeyFile != "/expanded/proof.key" {
		t.Errorf("ProofSigningKeyFile = %q, want expanded value", cfg.ProofSigningKeyFile)
	}
}

func TestLoadHubConfigProofSigningKeyFileFailsClosed(t *testing.T) {
	cases := map[string]struct {
		body   string
		env    string
		envSet bool
	}{
		"explicit_empty":     {body: "server:\n  proof_signing_key_file: \"\"\n"},
		"yaml_null":          {body: "server:\n  proof_signing_key_file:\n"},
		"unset_expansion":    {body: "server:\n  proof_signing_key_file: \"${UNSET_PROOF_KEY}\"\n"},
		"env_empty_override": {body: "server:\n  proof_signing_key_file: /yaml.key\n", env: "", envSet: true},
		"env_whitespace":     {body: "server:\n  proof_signing_key_file: /yaml.key\n", env: "   ", envSet: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			unsetHubProofSigningKeyFile(t)
			t.Setenv("UNSET_PROOF_KEY", "")
			if err := os.Unsetenv("UNSET_PROOF_KEY"); err != nil {
				t.Fatal(err)
			}
			if tc.envSet {
				t.Setenv("VULNFROG_PROOF_SIGNING_KEY_FILE", tc.env)
			}
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatalf("LoadHubConfig returned unexpected error: %v", err)
			}
			if !cfg.ProofSigningKeyFileConfigured || strings.TrimSpace(cfg.ProofSigningKeyFile) != "" {
				t.Fatalf("expected configured empty state, got configured=%v path=%q", cfg.ProofSigningKeyFileConfigured, cfg.ProofSigningKeyFile)
			}
			if err := cfg.ValidateProofSigningKeyFile(); err == nil {
				t.Fatal("expected configured-but-empty proof_signing_key_file to fail")
			}
		})
	}
}

func TestLoadHubConfigProofSigningKeyFileUnsetAllowed(t *testing.T) {
	unsetHubProofSigningKeyFile(t)
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatalf("LoadHubConfig with no signing key: %v", err)
	}
	if cfg.ProofSigningKeyFileConfigured || cfg.ProofSigningKeyFile != "" {
		t.Fatalf("unexpected signing key config: configured=%v path=%q", cfg.ProofSigningKeyFileConfigured, cfg.ProofSigningKeyFile)
	}
	if err := cfg.ValidateProofSigningKeyFile(); err != nil {
		t.Fatalf("unset proof_signing_key_file should not fail validation: %v", err)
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

func TestLoadHubConfigAllowHTTPBootstrap(t *testing.T) {
	t.Setenv("VULNFROG_ALLOW_HTTP_BOOTSTRAP", "")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowHTTPBootstrap {
		t.Fatal("AllowHTTPBootstrap = true, want default false")
	}

	t.Setenv("VULNFROG_ALLOW_HTTP_BOOTSTRAP", "yes")
	cfg, err = LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowHTTPBootstrap {
		t.Fatal("AllowHTTPBootstrap = false, want true from env")
	}

	t.Setenv("VULNFROG_ALLOW_HTTP_BOOTSTRAP", "")
	cfg, err = LoadHubConfig(writeHubYAML(t, "server:\n  allow_http_bootstrap: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AllowHTTPBootstrap {
		t.Fatal("AllowHTTPBootstrap = false, want true from YAML")
	}

	t.Setenv("VULNFROG_ALLOW_HTTP_BOOTSTRAP", "no")
	cfg, err = LoadHubConfig(writeHubYAML(t, "server:\n  allow_http_bootstrap: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowHTTPBootstrap {
		t.Fatal("AllowHTTPBootstrap = true, want false from env override")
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
				Parquet: ParquetLogStoreConfig{
					CompactMinFiles:     16,
					AutoCompactMinFiles: 32,
					CompactBatchMiB:     16,
				},
				S3: S3LogStoreConfig{
					Timeout:           60 * time.Second,
					ReconcileInterval: 30 * time.Second,
					UploadConcurrency: 4,
					UploadsPerPass:    32,
					PassBudget:        5 * time.Second,
				},
				ClickHouse: ClickHouseLogStoreConfig{
					Timeout: 30 * time.Second,
				},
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
		Parquet: ParquetLogStoreConfig{
			CompactMinFiles:     16,
			AutoCompactMinFiles: 32,
			CompactBatchMiB:     16,
		},
		S3: S3LogStoreConfig{
			Timeout:           60 * time.Second,
			ReconcileInterval: 30 * time.Second,
			UploadConcurrency: 4,
			UploadsPerPass:    32,
			PassBudget:        5 * time.Second,
		},
		ClickHouse: ClickHouseLogStoreConfig{
			Timeout: 30 * time.Second,
		},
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

var oidcEnvVars = []string{
	"VULNFROG_OIDC_ENABLED",
	"VULNFROG_OIDC_DISPLAY_NAME",
	"VULNFROG_OIDC_ISSUER_URL",
	"VULNFROG_OIDC_CLIENT_ID",
	"VULNFROG_OIDC_CLIENT_SECRET",
	"VULNFROG_OIDC_SCOPES",
	"VULNFROG_OIDC_ALLOWED_DOMAINS",
	"VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED",
	"VULNFROG_OIDC_GROUP_CLAIM",
	"VULNFROG_OIDC_GROUP_ROLE_MAP",
	"VULNFROG_OIDC_DEFAULT_ROLE",
	"VULNFROG_OIDC_AUTO_PROVISION",
	"VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN",
	"VULNFROG_OIDC_ALLOW_INSECURE_HTTP",
}

func clearOIDCEnv(t *testing.T) {
	t.Helper()
	for _, key := range oidcEnvVars {
		t.Setenv(key, "")
	}
}

func TestLoadHubConfigOIDCDefaults(t *testing.T) {
	clearOIDCEnv(t)

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := OIDCConfig{
		DisplayName:           "SSO",
		Scopes:                []string{"openid", "email", "profile"},
		EmailVerifiedRequired: true,
		AutoProvision:         true,
	}
	if !reflect.DeepEqual(cfg.OIDC, want) {
		t.Fatalf("OIDC = %+v, want %+v", cfg.OIDC, want)
	}
}

func TestLoadHubConfigOIDCYAML(t *testing.T) {
	clearOIDCEnv(t)

	body := `
server:
  oidc:
    enabled: true
    display_name: "Acme SSO"
    issuer_url: "https://id.example.com"
    client_id: "vulnfrog"
    scopes: ["openid", "email"]
    allowed_domains: ["@Example.COM", " Sub.Example.COM ", ""]
    group_claim: "groups"
    group_role_map:
      admins: "Admin"
    default_role: "Viewer"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	oidc := cfg.OIDC
	if !oidc.Enabled || oidc.DisplayName != "Acme SSO" || oidc.IssuerURL != "https://id.example.com" || oidc.ClientID != "vulnfrog" {
		t.Errorf("unexpected identity fields: %+v", oidc)
	}
	if !slices.Equal(oidc.Scopes, []string{"openid", "email"}) {
		t.Errorf("Scopes = %v", oidc.Scopes)
	}
	if !slices.Equal(oidc.AllowedDomains, []string{"example.com", "sub.example.com"}) {
		t.Errorf("AllowedDomains = %v", oidc.AllowedDomains)
	}
	if oidc.GroupClaim != "groups" {
		t.Errorf("GroupClaim = %q", oidc.GroupClaim)
	}
	if !reflect.DeepEqual(oidc.GroupRoleMap, map[string]string{"admins": "admin"}) {
		t.Errorf("GroupRoleMap = %v", oidc.GroupRoleMap)
	}
	if oidc.DefaultRole != "viewer" {
		t.Errorf("DefaultRole = %q, want viewer", oidc.DefaultRole)
	}
	if !oidc.EmailVerifiedRequired || !oidc.AutoProvision {
		t.Error("default booleans should stay true when omitted")
	}
}

func TestLoadHubConfigOIDCBooleanFalseOverridesDefault(t *testing.T) {
	clearOIDCEnv(t)

	body := `
server:
  oidc:
    email_verified_required: false
    auto_provision: false
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.EmailVerifiedRequired {
		t.Error("EmailVerifiedRequired = true, want explicit false")
	}
	if cfg.OIDC.AutoProvision {
		t.Error("AutoProvision = true, want explicit false")
	}
}

func TestLoadHubConfigOIDCClientSecretEnvExpansion(t *testing.T) {
	clearOIDCEnv(t)
	t.Setenv("VULNFROG_TEST_OIDC_SECRET", "shh-secret")

	body := `
server:
  oidc:
    enabled: true
    issuer_url: "https://id.example.com"
    client_id: "vulnfrog"
    client_secret: "${VULNFROG_TEST_OIDC_SECRET}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.ClientSecret != "shh-secret" {
		t.Errorf("ClientSecret = %q, want expanded value", cfg.OIDC.ClientSecret)
	}
}

func TestLoadHubConfigOIDCEnvOverrides(t *testing.T) {
	clearOIDCEnv(t)
	t.Setenv("VULNFROG_OIDC_ENABLED", "true")
	t.Setenv("VULNFROG_OIDC_DISPLAY_NAME", "Env SSO")
	t.Setenv("VULNFROG_OIDC_ISSUER_URL", "https://env.example.com")
	t.Setenv("VULNFROG_OIDC_CLIENT_ID", "env-client")
	t.Setenv("VULNFROG_OIDC_CLIENT_SECRET", "env-secret")
	t.Setenv("VULNFROG_OIDC_SCOPES", "openid, email ,groups")
	t.Setenv("VULNFROG_OIDC_ALLOWED_DOMAINS", "One.COM,@two.com")
	t.Setenv("VULNFROG_OIDC_EMAIL_VERIFIED_REQUIRED", "false")
	t.Setenv("VULNFROG_OIDC_GROUP_CLAIM", "groups")
	t.Setenv("VULNFROG_OIDC_GROUP_ROLE_MAP", `{"admins":"ADMIN","devs":"viewer"}`)
	t.Setenv("VULNFROG_OIDC_DEFAULT_ROLE", "Member")
	t.Setenv("VULNFROG_OIDC_DISABLE_PASSWORD_LOGIN", "true")
	t.Setenv("VULNFROG_OIDC_ALLOW_INSECURE_HTTP", "true")
	t.Setenv("VULNFROG_OIDC_AUTO_PROVISION", "false")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	oidc := cfg.OIDC
	if !oidc.Enabled || oidc.DisplayName != "Env SSO" || oidc.IssuerURL != "https://env.example.com" {
		t.Errorf("unexpected identity fields: %+v", oidc)
	}
	if oidc.ClientID != "env-client" || oidc.ClientSecret != "env-secret" {
		t.Errorf("unexpected client fields: %+v", oidc)
	}
	if !slices.Equal(oidc.Scopes, []string{"openid", "email", "groups"}) {
		t.Errorf("Scopes = %v", oidc.Scopes)
	}
	if !slices.Equal(oidc.AllowedDomains, []string{"one.com", "two.com"}) {
		t.Errorf("AllowedDomains = %v", oidc.AllowedDomains)
	}
	if oidc.EmailVerifiedRequired || oidc.AutoProvision {
		t.Errorf("booleans not overridden: %+v", oidc)
	}
	if !oidc.DisablePasswordLogin || !oidc.AllowInsecureHTTP {
		t.Errorf("boolean overrides missing: %+v", oidc)
	}
	if !reflect.DeepEqual(oidc.GroupRoleMap, map[string]string{"admins": "admin", "devs": "viewer"}) {
		t.Errorf("GroupRoleMap = %v", oidc.GroupRoleMap)
	}
	if oidc.DefaultRole != "member" {
		t.Errorf("DefaultRole = %q, want member", oidc.DefaultRole)
	}
}

func TestLoadHubConfigOIDCGroupRoleMapCSV(t *testing.T) {
	clearOIDCEnv(t)
	t.Setenv("VULNFROG_OIDC_ENABLED", "true")
	t.Setenv("VULNFROG_OIDC_ISSUER_URL", "https://id.example.com")
	t.Setenv("VULNFROG_OIDC_CLIENT_ID", "vulnfrog")
	t.Setenv("VULNFROG_OIDC_GROUP_ROLE_MAP", "admins=Admin, devs = viewer ,broken")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.OIDC.GroupRoleMap, map[string]string{"admins": "admin", "devs": "viewer"}) {
		t.Errorf("GroupRoleMap = %v", cfg.OIDC.GroupRoleMap)
	}
}

func TestLoadHubConfigOIDCValidationRejectsDisableWithoutEnable(t *testing.T) {
	clearOIDCEnv(t)

	path := writeHubYAML(t, "server:\n  oidc:\n    disable_password_login: true\n")
	if _, err := LoadHubConfig(path); err == nil {
		t.Fatal("disable_password_login without enabled should be rejected")
	}
}

func TestLoadHubConfigOIDCValidationRejectsPlainHTTPIssuer(t *testing.T) {
	clearOIDCEnv(t)

	for _, issuer := range []string{
		"http://id.example.com",
		"http://169.254.169.254/latest/meta-data",
		"https://metadata.google.internal",
	} {
		body := "server:\n  oidc:\n    enabled: true\n    issuer_url: " + issuer + "\n    client_id: vulnfrog\n"
		if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
			t.Fatalf("issuer_url %q should be rejected", issuer)
		}
	}
}

func TestLoadHubConfigOIDCValidationAllowsLoopbackHTTP(t *testing.T) {
	clearOIDCEnv(t)

	body := `
server:
  oidc:
    enabled: true
    issuer_url: "http://localhost:9000"
    client_id: "vulnfrog"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.IssuerURL != "http://localhost:9000" {
		t.Errorf("IssuerURL = %q", cfg.OIDC.IssuerURL)
	}
}

func TestLoadHubConfigOIDCValidationRequiresIssuerAndClient(t *testing.T) {
	clearOIDCEnv(t)

	missingIssuer := `
server:
  oidc:
    enabled: true
    client_id: "vulnfrog"
`
	if _, err := LoadHubConfig(writeHubYAML(t, missingIssuer)); err == nil {
		t.Fatal("missing issuer_url should be rejected")
	}

	missingClient := `
server:
  oidc:
    enabled: true
    issuer_url: "https://id.example.com"
`
	if _, err := LoadHubConfig(writeHubYAML(t, missingClient)); err == nil {
		t.Fatal("missing client_id should be rejected")
	}
}

func TestLoadHubConfigOIDCValidationRejectsInvalidRoles(t *testing.T) {
	clearOIDCEnv(t)

	badDefault := "server:\n  oidc:\n    default_role: \"superuser\"\n"
	if _, err := LoadHubConfig(writeHubYAML(t, badDefault)); err == nil {
		t.Fatal("invalid default_role should be rejected")
	}

	badGroup := "server:\n  oidc:\n    group_role_map:\n      admins: \"root\"\n"
	if _, err := LoadHubConfig(writeHubYAML(t, badGroup)); err == nil {
		t.Fatal("invalid group_role_map role should be rejected")
	}
}

func TestLoadHubConfigOIDCValidationRejectsInvalidDomain(t *testing.T) {
	clearOIDCEnv(t)

	body := "server:\n  oidc:\n    allowed_domains: [\"bad/domain.com\"]\n"
	if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
		t.Fatal("allowed_domains entry with invalid characters should be rejected")
	}
}

func TestLoadHubConfigAdvisoryDefaults(t *testing.T) {
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdvisoryRefreshInterval != 30*time.Minute {
		t.Errorf("AdvisoryRefreshInterval = %s, want 30m", cfg.AdvisoryRefreshInterval)
	}
	if cfg.EPSSSpikeThreshold != 0.20 {
		t.Errorf("EPSSSpikeThreshold = %v, want 0.20", cfg.EPSSSpikeThreshold)
	}
}

func TestLoadHubConfigAdvisoryYAML(t *testing.T) {
	cases := map[string]struct {
		body      string
		interval  time.Duration
		threshold float64
	}{
		"override": {
			body:     "server:\n  advisory_refresh_interval: \"15m\"\n  epss_spike_threshold: 0.5\n",
			interval: 15 * time.Minute, threshold: 0.5,
		},
		"disable_zero": {
			body:     "advisory_refresh_interval: \"0\"\n",
			interval: 0, threshold: 0.20,
		},
		"disable_zero_seconds": {
			body:     "server:\n  advisory_refresh_interval: \"0s\"\n",
			interval: 0, threshold: 0.20,
		},
		"threshold_min": {
			body:     "server:\n  epss_spike_threshold: 0.05\n",
			interval: 30 * time.Minute, threshold: 0.05,
		},
		"threshold_default": {
			body:     "server:\n  epss_spike_threshold: 0.20\n",
			interval: 30 * time.Minute, threshold: 0.20,
		},
		"threshold_one": {
			body:     "server:\n  epss_spike_threshold: 1.0\n",
			interval: 30 * time.Minute, threshold: 1.0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.AdvisoryRefreshInterval != tc.interval {
				t.Errorf("AdvisoryRefreshInterval = %s, want %s", cfg.AdvisoryRefreshInterval, tc.interval)
			}
			if cfg.EPSSSpikeThreshold != tc.threshold {
				t.Errorf("EPSSSpikeThreshold = %v, want %v", cfg.EPSSSpikeThreshold, tc.threshold)
			}
		})
	}
}

func TestLoadHubConfigAdvisoryYAMLEnvExpansion(t *testing.T) {
	t.Setenv("ADVISORY_INTERVAL", "10m")
	body := "server:\n  advisory_refresh_interval: \"${ADVISORY_INTERVAL}\"\n"
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdvisoryRefreshInterval != 10*time.Minute {
		t.Errorf("AdvisoryRefreshInterval = %s, want 10m", cfg.AdvisoryRefreshInterval)
	}
}

func TestLoadHubConfigAdvisoryEnv(t *testing.T) {
	t.Setenv("VULNFROG_ADVISORY_REFRESH_INTERVAL", "5m")
	t.Setenv("VULNFROG_EPSS_SPIKE_THRESHOLD", "0.35")
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdvisoryRefreshInterval != 5*time.Minute {
		t.Errorf("AdvisoryRefreshInterval = %s, want 5m", cfg.AdvisoryRefreshInterval)
	}
	if cfg.EPSSSpikeThreshold != 0.35 {
		t.Errorf("EPSSSpikeThreshold = %v, want 0.35", cfg.EPSSSpikeThreshold)
	}
}

func TestLoadHubConfigAdvisoryEnvDisablesRefresh(t *testing.T) {
	t.Setenv("VULNFROG_ADVISORY_REFRESH_INTERVAL", "0")
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdvisoryRefreshInterval != 0 {
		t.Errorf("AdvisoryRefreshInterval = %s, want 0", cfg.AdvisoryRefreshInterval)
	}
}

func TestLoadHubConfigAdvisoryRejectsInvalidValues(t *testing.T) {
	yamlCases := map[string]string{
		"negative_interval": "server:\n  advisory_refresh_interval: \"-5m\"\n",
		"invalid_interval":  "server:\n  advisory_refresh_interval: \"soon\"\n",
		"threshold_zero":    "server:\n  epss_spike_threshold: 0\n",
		"threshold_above":   "server:\n  epss_spike_threshold: 1.5\n",
		"threshold_below":   "server:\n  epss_spike_threshold: -0.1\n",
		"threshold_nan":     "server:\n  epss_spike_threshold: .nan\n",
		"threshold_inf":     "server:\n  epss_spike_threshold: .inf\n",
	}
	for name, body := range yamlCases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatal("expected invalid advisory config to be rejected")
			}
		})
	}

	t.Run("env_invalid_interval", func(t *testing.T) {
		t.Setenv("VULNFROG_ADVISORY_REFRESH_INTERVAL", "nope")
		if _, err := LoadHubConfig(""); err == nil {
			t.Fatal("expected invalid env duration to be rejected")
		}
	})
	t.Run("env_negative_interval", func(t *testing.T) {
		t.Setenv("VULNFROG_ADVISORY_REFRESH_INTERVAL", "-1m")
		if _, err := LoadHubConfig(""); err == nil {
			t.Fatal("expected negative env duration to be rejected")
		}
	})
	t.Run("env_invalid_threshold", func(t *testing.T) {
		t.Setenv("VULNFROG_EPSS_SPIKE_THRESHOLD", "not-a-number")
		if _, err := LoadHubConfig(""); err == nil {
			t.Fatal("expected invalid env float to be rejected")
		}
	})
	t.Run("env_threshold_above", func(t *testing.T) {
		t.Setenv("VULNFROG_EPSS_SPIKE_THRESHOLD", "1.1")
		if _, err := LoadHubConfig(""); err == nil {
			t.Fatal("expected out-of-range env threshold to be rejected")
		}
	})
	for _, bad := range []string{"0", "-0.1", "NaN", "+Inf"} {
		t.Run("env_threshold_"+bad, func(t *testing.T) {
			t.Setenv("VULNFROG_EPSS_SPIKE_THRESHOLD", bad)
			if _, err := LoadHubConfig(""); err == nil {
				t.Fatalf("expected env threshold %q to be rejected", bad)
			}
		})
	}
	for _, good := range []string{"0.05", "0.20", "1.0"} {
		t.Run("env_threshold_valid_"+good, func(t *testing.T) {
			t.Setenv("VULNFROG_EPSS_SPIKE_THRESHOLD", good)
			if _, err := LoadHubConfig(""); err != nil {
				t.Fatalf("expected env threshold %q to be accepted: %v", good, err)
			}
		})
	}
}

var tlsEnvVars = []string{
	"VULNFROG_AGENT_BINARY_DIR",
	"VULNFROG_TLS_MODE",
	"VULNFROG_TLS_DOMAINS",
	"VULNFROG_TLS_EMAIL",
	"VULNFROG_TLS_CACHE_DIR",
	"VULNFROG_TLS_HTTP_LISTEN_ADDR",
	"VULNFROG_TLS_DIRECTORY_URL",
	"VULNFROG_TLS_CERT_FILE",
	"VULNFROG_TLS_KEY_FILE",
	"VULNFROG_TLS_MIN_VERSION",
	"VULNFROG_TLS_OUTBOUND_MIN_VERSION",
	"VULNFROG_OFFLINE_BUNDLE_MAX_AGE",
}

func clearTLSEnv(t *testing.T) {
	t.Helper()
	for _, key := range tlsEnvVars {
		unsetEnv(t, key)
	}
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

func TestLoadHubConfigTLSDefaults(t *testing.T) {
	clearTLSEnv(t)

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := TLSConfig{Mode: "off", HTTPListenAddr: ":80", MinVersion: "1.2", OutboundMinVersion: "1.2"}
	if !reflect.DeepEqual(cfg.TLS, want) {
		t.Errorf("TLS = %+v, want %+v", cfg.TLS, want)
	}
	if cfg.AgentBinaryDir != "" {
		t.Errorf("AgentBinaryDir = %q, want empty", cfg.AgentBinaryDir)
	}
}

func TestLoadHubConfigTLSYAML(t *testing.T) {
	clearTLSEnv(t)

	body := `
server:
  agent_binary_dir: "/srv/vulnfrog/agents"
  tls:
    mode: "ACME"
    domains: ["Example.COM", " api.example.com ", "example.com"]
    email: "ops@example.com"
    cache_dir: "/var/lib/vulnfrog/acme"
    http_listen_addr: ":8081"
    directory_url: "https://acme.example.com/directory"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentBinaryDir != "/srv/vulnfrog/agents" {
		t.Errorf("AgentBinaryDir = %q", cfg.AgentBinaryDir)
	}
	want := TLSConfig{
		Mode:               "acme",
		Domains:            []string{"example.com", "api.example.com"},
		Email:              "ops@example.com",
		CacheDir:           "/var/lib/vulnfrog/acme",
		HTTPListenAddr:     ":8081",
		DirectoryURL:       "https://acme.example.com/directory",
		MinVersion:         "1.2",
		OutboundMinVersion: "1.2",
	}
	if !reflect.DeepEqual(cfg.TLS, want) {
		t.Errorf("TLS = %+v, want %+v", cfg.TLS, want)
	}
}

func TestLoadHubConfigTLSManualYAML(t *testing.T) {
	clearTLSEnv(t)

	body := `
server:
  tls:
    mode: "manual"
    cert_file: "/etc/vulnfrog/tls.crt"
    key_file: "/etc/vulnfrog/tls.key"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.Mode != "manual" || cfg.TLS.CertFile != "/etc/vulnfrog/tls.crt" || cfg.TLS.KeyFile != "/etc/vulnfrog/tls.key" {
		t.Errorf("TLS = %+v", cfg.TLS)
	}
}

func TestLoadHubConfigTLSEnvOverrides(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("VULNFROG_AGENT_BINARY_DIR", "/env/agents")
	t.Setenv("VULNFROG_TLS_MODE", "acme")
	t.Setenv("VULNFROG_TLS_DOMAINS", "One.COM, api.one.com ,one.com")
	t.Setenv("VULNFROG_TLS_EMAIL", "env@example.com")
	t.Setenv("VULNFROG_TLS_CACHE_DIR", "/env/acme")
	t.Setenv("VULNFROG_TLS_HTTP_LISTEN_ADDR", ":8081")
	t.Setenv("VULNFROG_TLS_DIRECTORY_URL", "http://localhost:14000/dir")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentBinaryDir != "/env/agents" {
		t.Errorf("AgentBinaryDir = %q", cfg.AgentBinaryDir)
	}
	want := TLSConfig{
		Mode:               "acme",
		Domains:            []string{"one.com", "api.one.com"},
		Email:              "env@example.com",
		CacheDir:           "/env/acme",
		HTTPListenAddr:     ":8081",
		DirectoryURL:       "http://localhost:14000/dir",
		MinVersion:         "1.2",
		OutboundMinVersion: "1.2",
	}
	if !reflect.DeepEqual(cfg.TLS, want) {
		t.Errorf("TLS = %+v, want %+v", cfg.TLS, want)
	}
}

func TestLoadHubConfigTLSEnvExpansion(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("VULNFROG_TEST_AGENT_BIN", "/expanded/agents")
	t.Setenv("VULNFROG_TEST_TLS_DOMAIN", "vulnfrog.example.com")

	body := `
server:
  agent_binary_dir: "${VULNFROG_TEST_AGENT_BIN}"
  tls:
    mode: "acme"
    domains: ["${VULNFROG_TEST_TLS_DOMAIN}"]
    cache_dir: "${VULNFROG_TEST_MISSING:-/fallback/acme}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentBinaryDir != "/expanded/agents" {
		t.Errorf("AgentBinaryDir = %q", cfg.AgentBinaryDir)
	}
	if !slices.Equal(cfg.TLS.Domains, []string{"vulnfrog.example.com"}) {
		t.Errorf("Domains = %v", cfg.TLS.Domains)
	}
	if cfg.TLS.CacheDir != "/fallback/acme" {
		t.Errorf("CacheDir = %q", cfg.TLS.CacheDir)
	}
}

func TestDefaultACMECacheDir(t *testing.T) {
	cases := map[string]string{
		"/var/lib/vulnfrog/vulnfrog.db": "/var/lib/vulnfrog/acme-certs",
		"vulnfrog.db":                   "acme-certs",
		"":                              "acme-certs",
		"  ":                            "acme-certs",
	}
	for dbPath, want := range cases {
		if got := DefaultACMECacheDir(dbPath); got != want {
			t.Errorf("DefaultACMECacheDir(%q) = %q, want %q", dbPath, got, want)
		}
	}
}

func TestValidateTLSConfigErrors(t *testing.T) {
	cases := map[string]TLSConfig{
		"invalid_mode":        {Mode: "bogus"},
		"acme_empty_domains":  {Mode: "acme"},
		"acme_empty_entry":    {Mode: "acme", Domains: []string{"example.com", ""}},
		"acme_wildcard":       {Mode: "acme", Domains: []string{"*.example.com"}},
		"acme_ip_literal":     {Mode: "acme", Domains: []string{"10.0.0.1"}},
		"acme_localhost":      {Mode: "acme", Domains: []string{"localhost"}},
		"acme_single_label":   {Mode: "acme", Domains: []string{"example"}},
		"acme_invalid_chars":  {Mode: "acme", Domains: []string{"bad_domain.com"}},
		"acme_trailing_dot":   {Mode: "acme", Domains: []string{"example.com."}},
		"acme_bad_email":      {Mode: "acme", Domains: []string{"example.com"}, Email: "not-an-email"},
		"acme_bad_listen":     {Mode: "acme", Domains: []string{"example.com"}, HTTPListenAddr: "no-port"},
		"acme_port_zero":      {Mode: "acme", Domains: []string{"example.com"}, HTTPListenAddr: ":0"},
		"acme_port_too_high":  {Mode: "acme", Domains: []string{"example.com"}, HTTPListenAddr: ":99999"},
		"acme_port_non_num":   {Mode: "acme", Domains: []string{"example.com"}, HTTPListenAddr: ":http"},
		"acme_bad_dir_url":    {Mode: "acme", Domains: []string{"example.com"}, DirectoryURL: "http://example.com/dir"},
		"acme_bad_scheme":     {Mode: "acme", Domains: []string{"example.com"}, DirectoryURL: "ftp://example.com/dir"},
		"manual_missing_key":  {Mode: "manual", CertFile: "/tmp/tls.crt"},
		"manual_missing_both": {Mode: "manual"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateTLSConfig(&cfg); err == nil {
				t.Fatalf("expected error for %+v", cfg)
			}
		})
	}
}

func TestParseOfflineBundleMaxAge(t *testing.T) {
	cases := map[string]struct {
		want    time.Duration
		wantErr bool
	}{
		"zero":         {want: 0},
		"zero_dur":     {want: 0},
		"valid":        {want: 24 * time.Hour},
		"trimmed":      {want: 48 * time.Hour},
		"empty":        {wantErr: true},
		"whitespace":   {wantErr: true},
		"negative":     {wantErr: true},
		"invalid":      {wantErr: true},
		"missing_unit": {wantErr: true},
		"days_unit":    {wantErr: true},
	}
	inputs := map[string]string{
		"zero":         "0",
		"zero_dur":     "0s",
		"valid":        "24h",
		"trimmed":      " 48h ",
		"empty":        "",
		"whitespace":   "   ",
		"negative":     "-1h",
		"invalid":      "soon",
		"missing_unit": "10",
		"days_unit":    "1d",
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := ParseOfflineBundleMaxAge(inputs[name])
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseOfflineBundleMaxAge(%q) = %s, want error", inputs[name], got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseOfflineBundleMaxAge(%q): %v", inputs[name], err)
			}
			if got != tc.want {
				t.Fatalf("ParseOfflineBundleMaxAge(%q) = %s, want %s", inputs[name], got, tc.want)
			}
		})
	}
}

func TestLoadHubConfigTLSMinVersionDefaults(t *testing.T) {
	clearTLSEnv(t)

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.MinVersion != "1.2" || cfg.TLS.OutboundMinVersion != "1.2" {
		t.Fatalf("TLS min versions = %q / %q, want 1.2 / 1.2", cfg.TLS.MinVersion, cfg.TLS.OutboundMinVersion)
	}
	if got, err := cfg.TLS.MinVersionUint16(); err != nil || got != tls.VersionTLS12 {
		t.Errorf("MinVersionUint16() = %#x, %v; want %#x", got, err, tls.VersionTLS12)
	}
	if got, err := cfg.TLS.OutboundMinVersionUint16(); err != nil || got != tls.VersionTLS12 {
		t.Errorf("OutboundMinVersionUint16() = %#x, %v; want %#x", got, err, tls.VersionTLS12)
	}
}

func TestLoadHubConfigTLSMinVersionYAML(t *testing.T) {
	clearTLSEnv(t)

	cases := map[string]struct {
		body     string
		inbound  string
		outbound string
	}{
		"wrapped": {
			body:     "server:\n  tls:\n    min_version: \"1.3\"\n    outbound_min_version: \"1.3\"\n",
			inbound:  "1.3",
			outbound: "1.3",
		},
		"direct": {
			body:     "tls:\n  min_version: \"1.2\"\n  outbound_min_version: \"1.3\"\n",
			inbound:  "1.2",
			outbound: "1.3",
		},
		"unquoted": {
			body:     "server:\n  tls:\n    min_version: 1.3\n    outbound_min_version: 1.3\n",
			inbound:  "1.3",
			outbound: "1.3",
		},
		"upper_mode_still_validates": {
			body:     "server:\n  tls:\n    mode: off\n    min_version: \"1.3\"\n",
			inbound:  "1.3",
			outbound: "1.2",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TLS.MinVersion != tc.inbound {
				t.Errorf("MinVersion = %q, want %q", cfg.TLS.MinVersion, tc.inbound)
			}
			if cfg.TLS.OutboundMinVersion != tc.outbound {
				t.Errorf("OutboundMinVersion = %q, want %q", cfg.TLS.OutboundMinVersion, tc.outbound)
			}
		})
	}
}

func TestLoadHubConfigTLSMinVersionEnvExpansion(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("VULNFROG_TEST_TLS_VERSION", "1.3")

	body := `
server:
  tls:
    min_version: "${VULNFROG_TEST_TLS_VERSION}"
    outbound_min_version: "${VULNFROG_TEST_TLS_VERSION}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.MinVersion != "1.3" || cfg.TLS.OutboundMinVersion != "1.3" {
		t.Fatalf("TLS min versions = %q / %q, want 1.3 / 1.3", cfg.TLS.MinVersion, cfg.TLS.OutboundMinVersion)
	}
}

func TestLoadHubConfigTLSMinVersionEnvOverridesYAML(t *testing.T) {
	clearTLSEnv(t)
	t.Setenv("VULNFROG_TLS_MIN_VERSION", "1.3")
	t.Setenv("VULNFROG_TLS_OUTBOUND_MIN_VERSION", "1.3")

	body := "server:\n  tls:\n    min_version: \"1.2\"\n    outbound_min_version: \"1.2\"\n"
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.MinVersion != "1.3" || cfg.TLS.OutboundMinVersion != "1.3" {
		t.Fatalf("TLS min versions = %q / %q, want env override 1.3 / 1.3", cfg.TLS.MinVersion, cfg.TLS.OutboundMinVersion)
	}
}

func TestLoadHubConfigTLSMinVersionRejectsInvalid(t *testing.T) {
	clearTLSEnv(t)

	yamlCases := map[string]string{
		"empty_min":            "server:\n  tls:\n    min_version: \"\"\n",
		"null_min":             "server:\n  tls:\n    min_version: null\n",
		"bogus_min":            "server:\n  tls:\n    min_version: \"1.1\"\n",
		"prefix_min":           "server:\n  tls:\n    min_version: \"TLS1.3\"\n",
		"empty_outbound":       "server:\n  tls:\n    outbound_min_version: \"\"\n",
		"bogus_outbound":       "server:\n  tls:\n    outbound_min_version: \"1.0\"\n",
		"mode_off_rejects_min": "server:\n  tls:\n    mode: off\n    min_version: \"1.9\"\n",
		"mode_off_rejects_out": "server:\n  tls:\n    mode: off\n    outbound_min_version: \"1.9\"\n",
	}
	for name, body := range yamlCases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatal("expected invalid TLS min version in YAML to be rejected")
			}
		})
	}

	for _, key := range []string{"VULNFROG_TLS_MIN_VERSION", "VULNFROG_TLS_OUTBOUND_MIN_VERSION"} {
		for _, bad := range []string{"", "1.1", "TLS1.3", " "} {
			t.Run(key+"_"+bad, func(t *testing.T) {
				t.Setenv(key, bad)
				if _, err := LoadHubConfig(""); err == nil {
					t.Fatalf("expected invalid %s=%q to be rejected", key, bad)
				}
			})
		}
	}
}

func TestValidateTLSConfigRejectsInvalidMinVersionsWhenOff(t *testing.T) {
	cases := map[string]TLSConfig{
		"invalid_min":      {Mode: "off", MinVersion: "1.1"},
		"invalid_outbound": {Mode: "off", OutboundMinVersion: "nope"},
		"invalid_min_acme": {Mode: "acme", Domains: []string{"example.com"}, MinVersion: "1.1"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateTLSConfig(&cfg); err == nil {
				t.Fatalf("expected error for %+v", cfg)
			}
		})
	}

	cfg := TLSConfig{Mode: "off"}
	if err := ValidateTLSConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != "1.2" || cfg.OutboundMinVersion != "1.2" {
		t.Fatalf("normalized min versions = %q / %q, want 1.2 / 1.2", cfg.MinVersion, cfg.OutboundMinVersion)
	}
}

func TestLoadHubConfigOfflineBundleMaxAge(t *testing.T) {
	clearTLSEnv(t)

	cases := map[string]struct {
		body string
		want time.Duration
	}{
		"wrapped": {
			body: "server:\n  offline_bundle_max_age: \"24h\"\n",
			want: 24 * time.Hour,
		},
		"direct": {
			body: "offline_bundle_max_age: \"48h\"\n",
			want: 48 * time.Hour,
		},
		"zero": {
			body: "server:\n  offline_bundle_max_age: \"0\"\n",
			want: 0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.OfflineBundleMaxAge != tc.want {
				t.Errorf("OfflineBundleMaxAge = %s, want %s", cfg.OfflineBundleMaxAge, tc.want)
			}
		})
	}

	t.Run("env_expansion", func(t *testing.T) {
		t.Setenv("VULNFROG_TEST_BUNDLE_AGE", "72h")
		cfg, err := LoadHubConfig(writeHubYAML(t, "server:\n  offline_bundle_max_age: \"${VULNFROG_TEST_BUNDLE_AGE}\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OfflineBundleMaxAge != 72*time.Hour {
			t.Errorf("OfflineBundleMaxAge = %s, want 72h", cfg.OfflineBundleMaxAge)
		}
	})

	t.Run("env_override", func(t *testing.T) {
		t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", "12h")
		cfg, err := LoadHubConfig(writeHubYAML(t, "server:\n  offline_bundle_max_age: \"24h\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.OfflineBundleMaxAge != 12*time.Hour {
			t.Errorf("OfflineBundleMaxAge = %s, want env override 12h", cfg.OfflineBundleMaxAge)
		}
	})

	t.Run("rejects_invalid_yaml", func(t *testing.T) {
		for _, body := range []string{
			"server:\n  offline_bundle_max_age: \"-1h\"\n",
			"server:\n  offline_bundle_max_age: \"soon\"\n",
			"server:\n  offline_bundle_max_age: \"\"\n",
			"server:\n  offline_bundle_max_age: null\n",
			"offline_bundle_max_age: null\n",
			"server:\n  offline_bundle_max_age: ~\n",
			"base: &age null\nserver:\n  offline_bundle_max_age: *age\n",
		} {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatalf("expected invalid offline_bundle_max_age to be rejected: %s", body)
			}
		}
	})

	t.Run("rejects_invalid_env", func(t *testing.T) {
		for _, bad := range []string{"", "-1h", "soon", " "} {
			t.Setenv("VULNFROG_OFFLINE_BUNDLE_MAX_AGE", bad)
			if _, err := LoadHubConfig(""); err == nil {
				t.Fatalf("expected invalid env offline_bundle_max_age %q to be rejected", bad)
			}
		}
	})
}

func TestValidateTLSConfigValid(t *testing.T) {
	cases := map[string]TLSConfig{
		"off":    {Mode: ""},
		"acme":   {Mode: "ACME", Domains: []string{"Example.COM", "example.com", "api.example.com"}, DirectoryURL: "http://127.0.0.1:14000/dir"},
		"manual": {Mode: "manual", CertFile: "/tmp/tls.crt", KeyFile: "/tmp/tls.key"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateTLSConfig(&cfg); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateBaseURL(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"https://vulnfrog.example.com", "https://vulnfrog.example.com"},
		{" http://localhost:8080/ ", "http://localhost:8080"},
	}
	for _, tc := range valid {
		got, err := ValidateBaseURL(tc.raw)
		if err != nil {
			t.Errorf("ValidateBaseURL(%q) error = %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidateBaseURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"ftp://vulnfrog.example.com",
		"https://",
		"https:///path",
		"https://vulnfrog.example.com/base",
		"https://vulnfrog.example.com/base/",
		"http:example.com",
		"https://user:pass@vulnfrog.example.com",
		"https://vulnfrog.example.com?token=1",
		"https://vulnfrog.example.com?",
		"https://vulnfrog.example.com#frag",
		"https://vulnfrog.example.com/#",
		"https://vulnfrog.example.com/a b",
		"https://vulnfrog.example.com/\tpath",
		"https://vulnfrog.example.com/\x7f",
	}
	for _, raw := range invalid {
		if got, err := ValidateBaseURL(raw); err == nil {
			t.Errorf("ValidateBaseURL(%q) = %q, want error", raw, got)
		}
	}
}

func TestHubConfigEffectiveBaseURL(t *testing.T) {
	cases := []struct {
		name string
		cfg  HubConfig
		want string
	}{
		{"public preferred", HubConfig{BaseURL: "http://base.example.com", PublicURL: "https://public.example.com"}, "https://public.example.com"},
		{"public trimmed", HubConfig{BaseURL: "http://base.example.com", PublicURL: "  https://public.example.com  "}, "https://public.example.com"},
		{"base fallback", HubConfig{BaseURL: "  http://base.example.com  "}, "http://base.example.com"},
		{"empty", HubConfig{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.EffectiveBaseURL(); got != tc.want {
				t.Errorf("EffectiveBaseURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadHubConfigMetricsListen(t *testing.T) {
	t.Setenv("VULNFROG_METRICS_LISTEN", "")

	cfg, err := LoadHubConfig(writeHubYAML(t, "server:\n  metrics_listen: \"127.0.0.1:9091\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetricsListenAddr != "127.0.0.1:9091" {
		t.Errorf("MetricsListenAddr = %q, want 127.0.0.1:9091", cfg.MetricsListenAddr)
	}

	t.Setenv("VULNFROG_METRICS_LISTEN", "[::1]:9092")
	cfg, err = LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetricsListenAddr != "[::1]:9092" {
		t.Errorf("MetricsListenAddr = %q, want env override [::1]:9092", cfg.MetricsListenAddr)
	}
}

func TestLoadHubConfigMetricsListenRejectsNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9091", "localhost:9091", "192.168.1.10:9091"} {
		t.Run("yaml_"+addr, func(t *testing.T) {
			t.Setenv("VULNFROG_METRICS_LISTEN", "")
			body := "server:\n  metrics_listen: \"" + addr + "\"\n"
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatalf("metrics_listen %q was accepted", addr)
			}
		})
		t.Run("env_"+addr, func(t *testing.T) {
			t.Setenv("VULNFROG_METRICS_LISTEN", addr)
			if _, err := LoadHubConfig(""); err == nil {
				t.Fatalf("VULNFROG_METRICS_LISTEN=%q was accepted", addr)
			}
		})
	}
}

func TestLoadHubConfigPublicURL(t *testing.T) {
	t.Setenv("VULNFROG_BASE_URL", "")
	t.Setenv("VULNFROG_PUBLIC_URL", "")

	t.Run("yaml public url", func(t *testing.T) {
		body := `
server:
  base_url: "http://internal.local:8080/"
  public_url: "https://vulnfrog.example.com/"
`
		cfg, err := LoadHubConfig(writeHubYAML(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.BaseURL != "http://internal.local:8080" {
			t.Errorf("BaseURL = %q, want trimmed base url", cfg.BaseURL)
		}
		if cfg.PublicURL != "https://vulnfrog.example.com" {
			t.Errorf("PublicURL = %q, want trimmed public url", cfg.PublicURL)
		}
		if got := cfg.EffectiveBaseURL(); got != "https://vulnfrog.example.com" {
			t.Errorf("EffectiveBaseURL() = %q, want public url", got)
		}
	})

	t.Run("env overrides yaml", func(t *testing.T) {
		t.Setenv("VULNFROG_PUBLIC_URL", " https://env.example.com/ ")
		body := "server:\n  public_url: \"https://yaml.example.com\"\n"
		cfg, err := LoadHubConfig(writeHubYAML(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PublicURL != "https://env.example.com" {
			t.Errorf("PublicURL = %q, want env override", cfg.PublicURL)
		}
		if got := cfg.EffectiveBaseURL(); got != "https://env.example.com" {
			t.Errorf("EffectiveBaseURL() = %q, want env public url", got)
		}
	})

	t.Run("falls back to base url", func(t *testing.T) {
		body := "server:\n  base_url: \"https://base.example.com/\"\n"
		cfg, err := LoadHubConfig(writeHubYAML(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PublicURL != "" {
			t.Errorf("PublicURL = %q, want empty", cfg.PublicURL)
		}
		if got := cfg.EffectiveBaseURL(); got != "https://base.example.com" {
			t.Errorf("EffectiveBaseURL() = %q, want base url", got)
		}
	})

	publicInvalidCases := map[string]string{
		"public ftp":      "server:\n  public_url: \"ftp://example.com\"\n",
		"public query":    "server:\n  public_url: \"https://example.com?token=1\"\n",
		"public userinfo": "server:\n  public_url: \"https://user:pass@example.com\"\n",
	}
	for name, body := range publicInvalidCases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadHubConfig(writeHubYAML(t, body))
			if err == nil || !strings.Contains(err.Error(), "public_url") {
				t.Fatalf("LoadHubConfig error = %v, want error mentioning public_url", err)
			}
		})
	}

	baseInvalidCases := map[string]struct {
		body string
		env  string
	}{
		"base fragment":     {body: "server:\n  base_url: \"https://example.com#frag\"\n"},
		"base missing host": {body: "server:\n  base_url: \"https://\"\n"},
		"env invalid base":  {env: "http://[bad]"},
	}
	for name, tc := range baseInvalidCases {
		t.Run(name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("VULNFROG_BASE_URL", tc.env)
			}
			cfg, err := LoadHubConfig(writeHubYAML(t, tc.body))
			if err != nil {
				t.Fatalf("LoadHubConfig returned error before CLI override: %v", err)
			}
			if err := cfg.ValidateBaseURLs(); err == nil || !strings.Contains(err.Error(), "base_url") {
				t.Fatalf("ValidateBaseURLs error = %v, want error mentioning base_url", err)
			}
		})
	}

	t.Run("invalid env public url", func(t *testing.T) {
		t.Setenv("VULNFROG_PUBLIC_URL", "ftp://example.com")
		_, err := LoadHubConfig("")
		if err == nil || !strings.Contains(err.Error(), "public_url") {
			t.Fatalf("LoadHubConfig error = %v, want invalid public_url error", err)
		}
	})
}

func TestLoadHubConfigTrustedProxiesValidation(t *testing.T) {
	t.Run("malformed yaml rejected", func(t *testing.T) {
		clearRateLimitEnv(t)
		body := `
server:
  rate_limit:
    trusted_proxies: ["10.0.0.0/8", "not-a-proxy"]
`
		_, err := LoadHubConfig(writeHubYAML(t, body))
		if err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
			t.Fatalf("LoadHubConfig error = %v, want invalid trusted_proxies error", err)
		}
	})

	t.Run("malformed cidr rejected", func(t *testing.T) {
		clearRateLimitEnv(t)
		body := `
server:
  rate_limit:
    trusted_proxies: ["10.0.0.0/99"]
`
		_, err := LoadHubConfig(writeHubYAML(t, body))
		if err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
			t.Fatalf("LoadHubConfig error = %v, want invalid trusted_proxies error", err)
		}
	})

	t.Run("malformed env rejected", func(t *testing.T) {
		clearRateLimitEnv(t)
		t.Setenv("VULNFROG_RATE_LIMIT_TRUSTED_PROXIES", "10.0.0.0/8, bogus")
		_, err := LoadHubConfig("")
		if err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
			t.Fatalf("LoadHubConfig error = %v, want invalid trusted_proxies error", err)
		}
	})

	t.Run("empty trusted proxies valid", func(t *testing.T) {
		clearRateLimitEnv(t)
		body := "server:\n  rate_limit:\n    trusted_proxies: []\n"
		cfg, err := LoadHubConfig(writeHubYAML(t, body))
		if err != nil {
			t.Fatalf("LoadHubConfig error = %v, want nil", err)
		}
		if len(cfg.RateLimit.TrustedProxies) != 0 {
			t.Fatalf("TrustedProxies = %v, want empty", cfg.RateLimit.TrustedProxies)
		}

		defaults, err := LoadHubConfig("")
		if err != nil {
			t.Fatalf("LoadHubConfig defaults error = %v, want nil", err)
		}
		if len(defaults.RateLimit.TrustedProxies) != 0 {
			t.Fatalf("default TrustedProxies = %v, want empty", defaults.RateLimit.TrustedProxies)
		}
	})
}

func TestOperationsConfigDefaults(t *testing.T) {
	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoCloseVerifiedCases {
		t.Error("AutoCloseVerifiedCases = true, want false")
	}
	if cfg.StaleSnapshotThreshold != time.Hour {
		t.Errorf("StaleSnapshotThreshold = %s, want 1h", cfg.StaleSnapshotThreshold)
	}
	if cfg.OfflineCheckInterval != 30*time.Second {
		t.Errorf("OfflineCheckInterval = %s, want 30s", cfg.OfflineCheckInterval)
	}
	if cfg.Analysis != (AnalysisConfig{Workers: 4, MaxPending: 128}) {
		t.Errorf("Analysis = %+v", cfg.Analysis)
	}
	if cfg.Delivery != (DeliveryConfig{Workers: 4, PollInterval: 5 * time.Second}) {
		t.Errorf("Delivery = %+v", cfg.Delivery)
	}
	if cfg.Retention.PruneInterval != 24*time.Hour || cfg.Retention.SnapshotPruneBudgetMiB != 16 {
		t.Errorf("Retention = %+v", cfg.Retention)
	}
	if cfg.Retention.HistoryDays != nil || cfg.Retention.SnapshotDays != nil {
		t.Errorf("retention day overrides = %v/%v, want nil", cfg.Retention.HistoryDays, cfg.Retention.SnapshotDays)
	}
	if cfg.EffectiveHistoryRetentionDays() != 30 || cfg.EffectiveSnapshotRetentionDays() != 30 {
		t.Errorf("effective retention = %d/%d, want 30/30", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
	}
	wantParquet := ParquetLogStoreConfig{CompactMinFiles: 16, AutoCompactMinFiles: 32, CompactBatchMiB: 16}
	if cfg.LogStore.Parquet != wantParquet {
		t.Errorf("LogStore.Parquet = %+v, want %+v", cfg.LogStore.Parquet, wantParquet)
	}
	wantS3 := S3LogStoreConfig{Timeout: 60 * time.Second, ReconcileInterval: 30 * time.Second, UploadConcurrency: 4, UploadsPerPass: 32, PassBudget: 5 * time.Second}
	if cfg.LogStore.S3 != wantS3 {
		t.Errorf("LogStore.S3 = %+v, want %+v", cfg.LogStore.S3, wantS3)
	}
	wantCH := ClickHouseLogStoreConfig{Timeout: 30 * time.Second}
	if cfg.LogStore.ClickHouse != wantCH {
		t.Errorf("LogStore.ClickHouse = %+v, want %+v", cfg.LogStore.ClickHouse, wantCH)
	}
	if err := cfg.ValidateOperations(); err != nil {
		t.Errorf("default config ValidateOperations: %v", err)
	}
}

func TestLoadHubConfigOperationsYAML(t *testing.T) {
	t.Setenv("OPS_STALE", "2h")
	t.Setenv("OPS_POLL", "12s")
	t.Setenv("OPS_CH_TIMEOUT", "45s")
	serverBody := `
server:
  auto_close_verified_cases: true
  stale_snapshot_threshold: "${OPS_STALE}"
  offline_check_interval: "45s"
  analysis:
    workers: 8
    max_pending: 256
  delivery:
    workers: 6
    poll_interval: "${OPS_POLL}"
  retention:
    prune_interval: "48h"
    snapshot_prune_budget_mib: 32
    history_days: 14
    snapshot_days: 0
  log_store:
    parquet:
      compact_min_files: 8
      auto_compact_min_files: 12
      compact_batch_mib: 32
    s3:
      timeout: "90s"
      reconcile_interval: "45s"
      upload_concurrency: 8
      uploads_per_pass: 64
      pass_budget: "10s"
    clickhouse:
      timeout: "${OPS_CH_TIMEOUT}"
      max_insert_rows: 500
`
	directBody := strings.Replace(serverBody, "\nserver:\n", "\n", 1)
	directBody = strings.ReplaceAll(directBody, "\n  ", "\n")
	for name, body := range map[string]string{"wrapped": serverBody, "direct": directBody} {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadHubConfig(writeHubYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.AutoCloseVerifiedCases {
				t.Error("AutoCloseVerifiedCases = false, want true")
			}
			if cfg.StaleSnapshotThreshold != 2*time.Hour {
				t.Errorf("StaleSnapshotThreshold = %s, want 2h", cfg.StaleSnapshotThreshold)
			}
			if cfg.OfflineCheckInterval != 45*time.Second {
				t.Errorf("OfflineCheckInterval = %s, want 45s", cfg.OfflineCheckInterval)
			}
			if cfg.Analysis != (AnalysisConfig{Workers: 8, MaxPending: 256}) {
				t.Errorf("Analysis = %+v", cfg.Analysis)
			}
			if cfg.Delivery != (DeliveryConfig{Workers: 6, PollInterval: 12 * time.Second}) {
				t.Errorf("Delivery = %+v", cfg.Delivery)
			}
			if cfg.Retention.PruneInterval != 48*time.Hour || cfg.Retention.SnapshotPruneBudgetMiB != 32 {
				t.Errorf("Retention = %+v", cfg.Retention)
			}
			if cfg.Retention.HistoryDays == nil || *cfg.Retention.HistoryDays != 14 {
				t.Errorf("HistoryDays = %v, want 14", cfg.Retention.HistoryDays)
			}
			if cfg.Retention.SnapshotDays == nil || *cfg.Retention.SnapshotDays != 0 {
				t.Errorf("SnapshotDays = %v, want explicit 0", cfg.Retention.SnapshotDays)
			}
			if cfg.EffectiveHistoryRetentionDays() != 14 || cfg.EffectiveSnapshotRetentionDays() != 0 {
				t.Errorf("effective retention = %d/%d, want 14/0", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
			}
			wantParquet := ParquetLogStoreConfig{CompactMinFiles: 8, AutoCompactMinFiles: 12, CompactBatchMiB: 32}
			if cfg.LogStore.Parquet != wantParquet {
				t.Errorf("LogStore.Parquet = %+v, want %+v", cfg.LogStore.Parquet, wantParquet)
			}
			wantS3 := S3LogStoreConfig{Timeout: 90 * time.Second, ReconcileInterval: 45 * time.Second, UploadConcurrency: 8, UploadsPerPass: 64, PassBudget: 10 * time.Second}
			if cfg.LogStore.S3 != wantS3 {
				t.Errorf("LogStore.S3 = %+v, want %+v", cfg.LogStore.S3, wantS3)
			}
			wantCH := ClickHouseLogStoreConfig{Timeout: 45 * time.Second, MaxInsertRows: 500}
			if cfg.LogStore.ClickHouse != wantCH {
				t.Errorf("LogStore.ClickHouse = %+v, want %+v", cfg.LogStore.ClickHouse, wantCH)
			}
		})
	}
}

func TestLoadHubConfigOperationsEnv(t *testing.T) {
	t.Setenv("VULNFROG_AUTO_CLOSE_VERIFIED_CASES", "yes")
	t.Setenv("VULNFROG_STALE_SNAPSHOT_THRESHOLD", "3h")
	t.Setenv("VULNFROG_OFFLINE_CHECK_INTERVAL", "20s")
	t.Setenv("VULNFROG_ANALYSIS_WORKERS", "6")
	t.Setenv("VULNFROG_ANALYSIS_MAX_PENDING", "64")
	t.Setenv("VULNFROG_DELIVERY_WORKERS", "7")
	t.Setenv("VULNFROG_DELIVERY_POLL_INTERVAL", "3s")
	t.Setenv("VULNFROG_PRUNE_INTERVAL", "12h")
	t.Setenv("VULNFROG_SNAPSHOT_PRUNE_BUDGET_MIB", "8")
	t.Setenv("VULNFROG_HISTORY_RETENTION_DAYS", "0")
	t.Setenv("VULNFROG_SNAPSHOT_RETENTION_DAYS", "5")
	t.Setenv("VULNFROG_PARQUET_COMPACT_MIN_FILES", "8")
	t.Setenv("VULNFROG_PARQUET_AUTO_COMPACT_MIN_FILES", "8")
	t.Setenv("VULNFROG_PARQUET_COMPACT_BATCH_MIB", "4")
	t.Setenv("VULNFROG_S3_TIMEOUT", "15s")
	t.Setenv("VULNFROG_S3_RECONCILE_INTERVAL", "10s")
	t.Setenv("VULNFROG_S3_UPLOAD_CONCURRENCY", "2")
	t.Setenv("VULNFROG_S3_UPLOADS_PER_PASS", "16")
	t.Setenv("VULNFROG_S3_PASS_BUDGET", "2s")
	t.Setenv("VULNFROG_CLICKHOUSE_TIMEOUT", "20s")
	t.Setenv("VULNFROG_CLICKHOUSE_MAX_INSERT_ROWS", "100")

	cfg, err := LoadHubConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoCloseVerifiedCases || cfg.StaleSnapshotThreshold != 3*time.Hour || cfg.OfflineCheckInterval != 20*time.Second {
		t.Errorf("top-level ops = %v/%s/%s", cfg.AutoCloseVerifiedCases, cfg.StaleSnapshotThreshold, cfg.OfflineCheckInterval)
	}
	if cfg.Analysis != (AnalysisConfig{Workers: 6, MaxPending: 64}) {
		t.Errorf("Analysis = %+v", cfg.Analysis)
	}
	if cfg.Delivery != (DeliveryConfig{Workers: 7, PollInterval: 3 * time.Second}) {
		t.Errorf("Delivery = %+v", cfg.Delivery)
	}
	if cfg.Retention.PruneInterval != 12*time.Hour || cfg.Retention.SnapshotPruneBudgetMiB != 8 {
		t.Errorf("Retention = %+v", cfg.Retention)
	}
	if cfg.Retention.HistoryDays == nil || *cfg.Retention.HistoryDays != 0 {
		t.Errorf("HistoryDays = %v, want explicit 0", cfg.Retention.HistoryDays)
	}
	if cfg.Retention.SnapshotDays == nil || *cfg.Retention.SnapshotDays != 5 {
		t.Errorf("SnapshotDays = %v, want 5", cfg.Retention.SnapshotDays)
	}
	if cfg.EffectiveHistoryRetentionDays() != 0 || cfg.EffectiveSnapshotRetentionDays() != 5 {
		t.Errorf("effective retention = %d/%d, want 0/5", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
	}
	if cfg.LogStore.Parquet != (ParquetLogStoreConfig{CompactMinFiles: 8, AutoCompactMinFiles: 8, CompactBatchMiB: 4}) {
		t.Errorf("LogStore.Parquet = %+v", cfg.LogStore.Parquet)
	}
	wantS3 := S3LogStoreConfig{Timeout: 15 * time.Second, ReconcileInterval: 10 * time.Second, UploadConcurrency: 2, UploadsPerPass: 16, PassBudget: 2 * time.Second}
	if cfg.LogStore.S3 != wantS3 {
		t.Errorf("LogStore.S3 = %+v, want %+v", cfg.LogStore.S3, wantS3)
	}
	if cfg.LogStore.ClickHouse != (ClickHouseLogStoreConfig{Timeout: 20 * time.Second, MaxInsertRows: 100}) {
		t.Errorf("LogStore.ClickHouse = %+v", cfg.LogStore.ClickHouse)
	}
}

func TestOperationsRetentionInheritance(t *testing.T) {
	ip := func(v int) *int { return &v }
	cfg := DefaultHubConfig()
	cfg.Retention.HistoryDays = ip(7)
	if cfg.EffectiveHistoryRetentionDays() != 7 || cfg.EffectiveSnapshotRetentionDays() != 7 {
		t.Fatalf("history override: history=%d snapshot=%d, want 7/7", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
	}
	cfg.Retention.HistoryDays = ip(0)
	if cfg.EffectiveHistoryRetentionDays() != 0 || cfg.EffectiveSnapshotRetentionDays() != 0 {
		t.Fatalf("history zero: history=%d snapshot=%d, want 0/0", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
	}
	cfg.Retention.SnapshotDays = ip(3)
	if cfg.EffectiveHistoryRetentionDays() != 0 || cfg.EffectiveSnapshotRetentionDays() != 3 {
		t.Fatalf("snapshot override: history=%d snapshot=%d, want 0/3", cfg.EffectiveHistoryRetentionDays(), cfg.EffectiveSnapshotRetentionDays())
	}

	cfg, err := LoadHubConfig(writeHubYAML(t, "retention:\n  history_days: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.HistoryDays == nil || *cfg.Retention.HistoryDays != 0 || cfg.EffectiveSnapshotRetentionDays() != 0 {
		t.Fatalf("yaml history_days 0: %v effective snapshot=%d", cfg.Retention.HistoryDays, cfg.EffectiveSnapshotRetentionDays())
	}

	cfg, err = LoadHubConfig(writeHubYAML(t, "retention:\n  snapshot_days: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Retention.SnapshotDays == nil || *cfg.Retention.SnapshotDays != 0 || cfg.EffectiveSnapshotRetentionDays() != 0 || cfg.EffectiveHistoryRetentionDays() != 30 {
		t.Fatalf("yaml snapshot_days 0: %v history=%d", cfg.Retention.SnapshotDays, cfg.EffectiveHistoryRetentionDays())
	}
}

func TestValidateOperationsRejectsOutOfBounds(t *testing.T) {
	ip := func(v int) *int { return &v }
	cases := []struct {
		name   string
		mutate func(*HubConfig)
	}{
		{"stale_low", func(c *HubConfig) { c.StaleSnapshotThreshold = 5*time.Minute - time.Second }},
		{"stale_high", func(c *HubConfig) { c.StaleSnapshotThreshold = 24*time.Hour + time.Second }},
		{"offline_low", func(c *HubConfig) { c.OfflineCheckInterval = 5*time.Second - time.Millisecond }},
		{"offline_high", func(c *HubConfig) { c.OfflineCheckInterval = 300*time.Second + time.Second }},
		{"analysis_workers_low", func(c *HubConfig) { c.Analysis.Workers = 0 }},
		{"analysis_workers_high", func(c *HubConfig) { c.Analysis.Workers = 65 }},
		{"analysis_max_pending_low", func(c *HubConfig) { c.Analysis.MaxPending = 0 }},
		{"analysis_max_pending_high", func(c *HubConfig) { c.Analysis.MaxPending = 4097 }},
		{"delivery_workers_low", func(c *HubConfig) { c.Delivery.Workers = 0 }},
		{"delivery_workers_high", func(c *HubConfig) { c.Delivery.Workers = 65 }},
		{"poll_low", func(c *HubConfig) { c.Delivery.PollInterval = 999 * time.Millisecond }},
		{"poll_high", func(c *HubConfig) { c.Delivery.PollInterval = 61 * time.Second }},
		{"prune_low", func(c *HubConfig) { c.Retention.PruneInterval = 14 * time.Minute }},
		{"prune_high", func(c *HubConfig) { c.Retention.PruneInterval = 169 * time.Hour }},
		{"budget_low", func(c *HubConfig) { c.Retention.SnapshotPruneBudgetMiB = 0 }},
		{"budget_high", func(c *HubConfig) { c.Retention.SnapshotPruneBudgetMiB = 129 }},
		{"history_negative", func(c *HubConfig) { c.Retention.HistoryDays = ip(-1) }},
		{"snapshot_negative", func(c *HubConfig) { c.Retention.SnapshotDays = ip(-1) }},
		{"retention_days_negative", func(c *HubConfig) { c.LogStore.RetentionDays = -1 }},
		{"compact_min_low", func(c *HubConfig) { c.LogStore.Parquet.CompactMinFiles = 3 }},
		{"compact_min_high", func(c *HubConfig) { c.LogStore.Parquet.CompactMinFiles = 4097 }},
		{"auto_compact_low", func(c *HubConfig) { c.LogStore.Parquet.AutoCompactMinFiles = 3 }},
		{"auto_compact_high", func(c *HubConfig) { c.LogStore.Parquet.AutoCompactMinFiles = 4097 }},
		{"auto_compact_below_min", func(c *HubConfig) {
			c.LogStore.Parquet.CompactMinFiles = 16
			c.LogStore.Parquet.AutoCompactMinFiles = 15
		}},
		{"compact_batch_low", func(c *HubConfig) { c.LogStore.Parquet.CompactBatchMiB = 0 }},
		{"compact_batch_high", func(c *HubConfig) { c.LogStore.Parquet.CompactBatchMiB = 129 }},
		{"s3_timeout_low", func(c *HubConfig) { c.LogStore.S3.Timeout = 4 * time.Second }},
		{"s3_timeout_high", func(c *HubConfig) { c.LogStore.S3.Timeout = 121 * time.Second }},
		{"s3_reconcile_low", func(c *HubConfig) { c.LogStore.S3.ReconcileInterval = 4 * time.Second }},
		{"s3_reconcile_high", func(c *HubConfig) { c.LogStore.S3.ReconcileInterval = 301 * time.Second }},
		{"s3_concurrency_low", func(c *HubConfig) { c.LogStore.S3.UploadConcurrency = 0 }},
		{"s3_concurrency_high", func(c *HubConfig) { c.LogStore.S3.UploadConcurrency = 17 }},
		{"s3_uploads_low", func(c *HubConfig) { c.LogStore.S3.UploadsPerPass = 0 }},
		{"s3_uploads_high", func(c *HubConfig) { c.LogStore.S3.UploadsPerPass = 257 }},
		{"s3_pass_budget_low", func(c *HubConfig) { c.LogStore.S3.PassBudget = 999 * time.Millisecond }},
		{"s3_pass_budget_high", func(c *HubConfig) { c.LogStore.S3.PassBudget = 61 * time.Second }},
		{"clickhouse_timeout_low", func(c *HubConfig) { c.LogStore.ClickHouse.Timeout = 4 * time.Second }},
		{"clickhouse_timeout_high", func(c *HubConfig) { c.LogStore.ClickHouse.Timeout = 121 * time.Second }},
		{"clickhouse_rows_negative", func(c *HubConfig) { c.LogStore.ClickHouse.MaxInsertRows = -1 }},
		{"clickhouse_rows_high", func(c *HubConfig) { c.LogStore.ClickHouse.MaxInsertRows = 10001 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultHubConfig()
			tc.mutate(&cfg)
			if err := cfg.ValidateOperations(); err == nil {
				t.Fatal("ValidateOperations accepted out-of-bounds config")
			}
		})
	}

	cfg := DefaultHubConfig()
	cfg.Analysis = AnalysisConfig{Workers: 1, MaxPending: 4096}
	cfg.Delivery = DeliveryConfig{Workers: 64, PollInterval: 60 * time.Second}
	cfg.Retention.PruneInterval = 168 * time.Hour
	cfg.Retention.HistoryDays = ip(0)
	cfg.Retention.SnapshotDays = ip(100000)
	cfg.LogStore.RetentionDays = 100000
	cfg.LogStore.ClickHouse.MaxInsertRows = 10000
	if err := cfg.ValidateOperations(); err != nil {
		t.Fatalf("boundary config rejected: %v", err)
	}
}

func TestLoadHubConfigOperationsRejectsInvalid(t *testing.T) {
	yamlCases := map[string]string{
		"bad_duration":        "server:\n  stale_snapshot_threshold: \"soon\"\n",
		"stale_low":           "server:\n  stale_snapshot_threshold: \"4m\"\n",
		"offline_high":        "server:\n  offline_check_interval: \"301s\"\n",
		"poll_low":            "server:\n  delivery:\n    poll_interval: \"500ms\"\n",
		"prune_high":          "server:\n  retention:\n    prune_interval: \"169h\"\n",
		"history_negative":    "server:\n  retention:\n    history_days: -1\n",
		"snapshot_negative":   "server:\n  retention:\n    snapshot_days: -1\n",
		"retention_negative":  "server:\n  log_store:\n    retention_days: -1\n",
		"workers_high":        "server:\n  analysis:\n    workers: 65\n",
		"auto_below_min":      "server:\n  log_store:\n    parquet:\n      compact_min_files: 16\n      auto_compact_min_files: 8\n",
		"batch_mib_low":       "server:\n  log_store:\n    parquet:\n      compact_batch_mib: 0\n",
		"s3_bad_duration":     "server:\n  log_store:\n    s3:\n      timeout: \"nope\"\n",
		"s3_concurrency_high": "server:\n  log_store:\n    s3:\n      upload_concurrency: 17\n",
		"s3_uploads_high":     "server:\n  log_store:\n    s3:\n      uploads_per_pass: 257\n",
		"ch_rows_high":        "server:\n  log_store:\n    clickhouse:\n      max_insert_rows: 10001\n",
		"ch_timeout_low":      "server:\n  log_store:\n    clickhouse:\n      timeout: \"1s\"\n",
	}
	for name, body := range yamlCases {
		t.Run("yaml_"+name, func(t *testing.T) {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatal("expected invalid YAML config to be rejected")
			}
		})
	}

	envCases := map[string]string{
		"VULNFROG_AUTO_CLOSE_VERIFIED_CASES":      "maybe",
		"VULNFROG_STALE_SNAPSHOT_THRESHOLD":       "soon",
		"VULNFROG_OFFLINE_CHECK_INTERVAL":         "-1s",
		"VULNFROG_ANALYSIS_WORKERS":               "many",
		"VULNFROG_ANALYSIS_MAX_PENDING":           "0",
		"VULNFROG_DELIVERY_WORKERS":               "65",
		"VULNFROG_DELIVERY_POLL_INTERVAL":         "500ms",
		"VULNFROG_PRUNE_INTERVAL":                 "10m",
		"VULNFROG_SNAPSHOT_PRUNE_BUDGET_MIB":      "129",
		"VULNFROG_HISTORY_RETENTION_DAYS":         "-1",
		"VULNFROG_SNAPSHOT_RETENTION_DAYS":        "x",
		"VULNFROG_PARQUET_COMPACT_MIN_FILES":      "3",
		"VULNFROG_PARQUET_AUTO_COMPACT_MIN_FILES": "4",
		"VULNFROG_PARQUET_COMPACT_BATCH_MIB":      "129",
		"VULNFROG_S3_TIMEOUT":                     "bad",
		"VULNFROG_S3_RECONCILE_INTERVAL":          "4s",
		"VULNFROG_S3_UPLOAD_CONCURRENCY":          "17",
		"VULNFROG_S3_UPLOADS_PER_PASS":            "257",
		"VULNFROG_S3_PASS_BUDGET":                 "0s",
		"VULNFROG_CLICKHOUSE_TIMEOUT":             "1s",
		"VULNFROG_CLICKHOUSE_MAX_INSERT_ROWS":     "10001",
	}
	for key, value := range envCases {
		t.Run("env_"+key, func(t *testing.T) {
			t.Setenv(key, value)
			_, err := LoadHubConfig("")
			if err == nil {
				t.Fatalf("expected invalid env %s=%q to be rejected", key, value)
			}
			if !strings.Contains(err.Error(), key) && !strings.Contains(err.Error(), "parquet") && !strings.Contains(err.Error(), "must") {
				t.Fatalf("unexpected error for %s: %v", key, err)
			}
		})
	}
}

func TestLoadHubConfigOperationsExpandsEnvScalars(t *testing.T) {
	t.Setenv("MY_WORKERS", "7")
	t.Setenv("MY_AUTO_CLOSE", "yes")
	t.Setenv("MY_POLL", "12s")
	t.Setenv("MY_TIMEOUT", "25s")
	body := `server:
  auto_close_verified_cases: "${MY_AUTO_CLOSE}"
  analysis:
    workers: "${MY_WORKERS}"
  delivery:
    workers: ${MY_WORKERS}
    poll_interval: "${MY_POLL}"
  log_store:
    s3:
      timeout: "${MY_TIMEOUT}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("LoadHubConfig: %v", err)
	}
	if !cfg.AutoCloseVerifiedCases {
		t.Error("AutoCloseVerifiedCases = false, want true")
	}
	if cfg.Analysis.Workers != 7 || cfg.Delivery.Workers != 7 {
		t.Errorf("workers = %d/%d, want 7/7", cfg.Analysis.Workers, cfg.Delivery.Workers)
	}
	if cfg.Delivery.PollInterval != 12*time.Second || cfg.LogStore.S3.Timeout != 25*time.Second {
		t.Errorf("durations = %s/%s, want 12s/25s", cfg.Delivery.PollInterval, cfg.LogStore.S3.Timeout)
	}
}

func TestLoadHubConfigOperationsRejectsFractionalYAMLNumbers(t *testing.T) {
	cases := map[string]string{
		"workers_float":        "server:\n  analysis:\n    workers: 2.5\n",
		"max_pending_float":    "server:\n  analysis:\n    max_pending: 10.0\n",
		"history_days_float":   "server:\n  retention:\n    history_days: -0.5\n",
		"snapshot_days_float":  "server:\n  retention:\n    snapshot_days: 0.5\n",
		"log_days_float":       "server:\n  log_store:\n    retention_days: 1.5\n",
		"s3_concurrency_float": "server:\n  log_store:\n    s3:\n      upload_concurrency: 2.5\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err == nil {
				t.Fatal("expected fractional YAML number to be rejected")
			}
		})
	}
}

func TestLoadHubConfigRetentionDaysValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		env, value string
	}{
		"env_malformed":         {"VULNFROG_LOG_RETENTION_DAYS", "abc"},
		"env_log_negative":      {"VULNFROG_LOG_RETENTION_DAYS", "-1"},
		"env_history_negative":  {"VULNFROG_HISTORY_RETENTION_DAYS", "-1"},
		"env_snapshot_negative": {"VULNFROG_SNAPSHOT_RETENTION_DAYS", "-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(tc.env, tc.value)
			if _, err := LoadHubConfig(""); err == nil {
				t.Fatalf("expected %s=%q to be rejected", tc.env, tc.value)
			}
		})
	}
	for name, body := range map[string]string{
		"yaml_log_large":      "server:\n  log_store:\n    retention_days: 999999\n",
		"yaml_history_large":  "server:\n  retention:\n    history_days: 999999\n",
		"yaml_snapshot_large": "server:\n  retention:\n    snapshot_days: 999999\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadHubConfig(writeHubYAML(t, body)); err != nil {
				t.Fatalf("expected large non-negative retention days to be accepted: %v", err)
			}
		})
	}
}
