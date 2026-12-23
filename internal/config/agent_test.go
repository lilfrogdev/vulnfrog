package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func writeAgentYAML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAgentLogDefaults(t *testing.T) {
	cfg := DefaultAgentConfig()
	if cfg.LogsEnabled {
		t.Error("LogsEnabled = true, want opt-in default false")
	}
	if cfg.LogsInterval != 60*time.Second {
		t.Errorf("LogsInterval = %s, want 60s", cfg.LogsInterval)
	}
}

func TestLoadAgentConfigLogsFlatYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  fim_paths:
    - "/etc/**/*.conf"
    - "/var/www/**/*"
  logs_enabled: true
  logs_interval: 30s
  log_cursor_file: "/var/lib/vulnfrog/logs.cursor"
`,
		"direct": `
fim_paths:
  - "/etc/**/*.conf"
  - "/var/www/**/*"
logs_enabled: true
logs_interval: 30s
log_cursor_file: "/var/lib/vulnfrog/logs.cursor"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			wantPaths := []string{"/etc/**/*.conf", "/var/www/**/*"}
			if !reflect.DeepEqual(cfg.FIMPaths, wantPaths) {
				t.Errorf("FIMPaths = %v, want %v", cfg.FIMPaths, wantPaths)
			}
			if !cfg.LogsEnabled {
				t.Error("LogsEnabled = false, want true")
			}
			if cfg.LogsInterval != 30*time.Second {
				t.Errorf("LogsInterval = %s, want 30s", cfg.LogsInterval)
			}
			if cfg.LogCursorFile != "/var/lib/vulnfrog/logs.cursor" {
				t.Errorf("LogCursorFile = %q", cfg.LogCursorFile)
			}
		})
	}
}

func TestLoadAgentConfigNestedLogsYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  logs:
    enabled: true
    interval: 90s
    cursor_file: "/var/lib/vulnfrog/cursor"
`,
		"direct": `
logs:
  enabled: true
  interval: 90s
  cursor_file: "/var/lib/vulnfrog/cursor"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.LogsEnabled {
				t.Error("LogsEnabled = false, want true")
			}
			if cfg.LogsInterval != 90*time.Second {
				t.Errorf("LogsInterval = %s, want 90s", cfg.LogsInterval)
			}
			if cfg.LogCursorFile != "/var/lib/vulnfrog/cursor" {
				t.Errorf("LogCursorFile = %q", cfg.LogCursorFile)
			}
		})
	}
}

func TestLoadAgentConfigLogsEnv(t *testing.T) {
	t.Setenv("VULNFROG_ENABLE_LOGS", "true")
	t.Setenv("VULNFROG_LOGS_INTERVAL", "15s")
	t.Setenv("VULNFROG_LOG_CURSOR_FILE", "/env/logs.cursor")
	t.Setenv("VULNFROG_FIM_PATHS", "/etc/**/*.conf, /opt/app/**/*.log")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.LogsEnabled {
		t.Error("LogsEnabled = false, want true")
	}
	if cfg.LogsInterval != 15*time.Second {
		t.Errorf("LogsInterval = %s, want 15s", cfg.LogsInterval)
	}
	if cfg.LogCursorFile != "/env/logs.cursor" {
		t.Errorf("LogCursorFile = %q", cfg.LogCursorFile)
	}
	wantPaths := []string{"/etc/**/*.conf", "/opt/app/**/*.log"}
	if !reflect.DeepEqual(cfg.FIMPaths, wantPaths) {
		t.Errorf("FIMPaths = %v, want %v", cfg.FIMPaths, wantPaths)
	}
}

func TestLoadAgentConfigLogsEnvDisable(t *testing.T) {
	t.Setenv("VULNFROG_ENABLE_LOGS", "false")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "logs:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogsEnabled {
		t.Error("LogsEnabled = true, want env override false")
	}
}

func TestAgentRuntimeDefaults(t *testing.T) {
	cfg := DefaultAgentConfig()
	if cfg.EBPFEnabled {
		t.Error("EBPFEnabled = true, want opt-in default false")
	}
	if cfg.RuntimeInterval != 30*time.Second {
		t.Errorf("RuntimeInterval = %s, want 30s", cfg.RuntimeInterval)
	}
}

func TestLoadAgentConfigRuntimeFlatYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  ebpf_enabled: true
  runtime_interval: 45s
`,
		"direct": `
ebpf_enabled: true
runtime_interval: 45s
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.EBPFEnabled {
				t.Error("EBPFEnabled = false, want true")
			}
			if cfg.RuntimeInterval != 45*time.Second {
				t.Errorf("RuntimeInterval = %s, want 45s", cfg.RuntimeInterval)
			}
		})
	}
}

func TestLoadAgentConfigNestedRuntimeYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  runtime:
    enabled: true
    interval: 20s
`,
		"direct": `
runtime:
  enabled: true
  interval: 20s
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.EBPFEnabled {
				t.Error("EBPFEnabled = false, want true")
			}
			if cfg.RuntimeInterval != 20*time.Second {
				t.Errorf("RuntimeInterval = %s, want 20s", cfg.RuntimeInterval)
			}
		})
	}
}

func TestLoadAgentConfigRuntimeEnv(t *testing.T) {
	t.Setenv("VULNFROG_ENABLE_EBPF", "true")
	t.Setenv("VULNFROG_RUNTIME_INTERVAL", "10s")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.EBPFEnabled {
		t.Error("EBPFEnabled = false, want true")
	}
	if cfg.RuntimeInterval != 10*time.Second {
		t.Errorf("RuntimeInterval = %s, want 10s", cfg.RuntimeInterval)
	}
}

func TestLoadAgentConfigRuntimeEnvDisable(t *testing.T) {
	t.Setenv("VULNFROG_ENABLE_EBPF", "false")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "runtime:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EBPFEnabled {
		t.Error("EBPFEnabled = true, want env override false")
	}
}

func TestExpandEnvVars(t *testing.T) {
	t.Setenv("VULNFROG_EXPAND_SET", "value")
	t.Setenv("VULNFROG_EXPAND_EMPTY", "")
	t.Setenv("VULNFROG_EXPAND_NESTED", "nested")

	cases := map[string]string{
		"plain":                        "literal",
		"set":                          "${VULNFROG_EXPAND_SET}",
		"unset":                        "${VULNFROG_EXPAND_MISSING}",
		"default when unset":           "${VULNFROG_EXPAND_MISSING:-fallback}",
		"default when empty":           "${VULNFROG_EXPAND_EMPTY:-fallback}",
		"no default when set":          "${VULNFROG_EXPAND_SET:-fallback}",
		"embedded":                     "pre-${VULNFROG_EXPAND_SET}-post",
		"literal dollar":               "cost is $$5",
		"unterminated variable":        "${VULNFROG_EXPAND_SET",
		"nested default when set":      "${VULNFROG_EXPAND_SET:-${VULNFROG_EXPAND_NESTED}}",
		"nested default when unset":    "${VULNFROG_EXPAND_MISSING:-${VULNFROG_EXPAND_NESTED}}",
		"nested default both unset":    "${VULNFROG_EXPAND_MISSING:-${VULNFROG_EXPAND_OTHER}}",
		"nested default deep fallback": "${VULNFROG_EXPAND_MISSING:-${VULNFROG_EXPAND_OTHER:-literal}}",
		"nested embedded":              "pre-${VULNFROG_EXPAND_MISSING:-${VULNFROG_EXPAND_NESTED}}-post",
	}
	want := map[string]string{
		"plain":                        "literal",
		"set":                          "value",
		"unset":                        "",
		"default when unset":           "fallback",
		"default when empty":           "fallback",
		"no default when set":          "value",
		"embedded":                     "pre-value-post",
		"literal dollar":               "cost is $5",
		"unterminated variable":        "${VULNFROG_EXPAND_SET",
		"nested default when set":      "value",
		"nested default when unset":    "nested",
		"nested default both unset":    "",
		"nested default deep fallback": "literal",
		"nested embedded":              "pre-nested-post",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if got := ExpandEnvVars(input); got != want[name] {
				t.Fatalf("ExpandEnvVars(%q) = %q, want %q", input, got, want[name])
			}
		})
	}
}

func TestLoadAgentConfigExpandsEnvInYAML(t *testing.T) {
	t.Setenv("VULNFROG_EXPAND_SERVER", "https://server.example")
	t.Setenv("VULNFROG_EXPAND_ROOT", "/opt")
	t.Setenv("VULNFROG_EXPAND_EMPTY_TAG", "")

	body := `
agent:
  server_url: "${VULNFROG_EXPAND_SERVER}"
  fim_paths:
    - "${VULNFROG_EXPAND_ROOT:-/etc}/**/*.conf"
    - "$${VULNFROG_EXPAND_SERVER}"
  tags:
    env: "${VULNFROG_EXPAND_EMPTY_TAG:-prod}"
    server: "${VULNFROG_EXPAND_SERVER}"
`
	cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://server.example" {
		t.Errorf("ServerURL = %q, want expanded value", cfg.ServerURL)
	}
	wantPaths := []string{"/opt/**/*.conf", "${VULNFROG_EXPAND_SERVER}"}
	if !reflect.DeepEqual(cfg.FIMPaths, wantPaths) {
		t.Errorf("FIMPaths = %v, want %v", cfg.FIMPaths, wantPaths)
	}
	if cfg.Tags["env"] != "prod" {
		t.Errorf("Tags[env] = %q, want prod", cfg.Tags["env"])
	}
	if cfg.Tags["server"] != "https://server.example" {
		t.Errorf("Tags[server] = %q, want expanded value", cfg.Tags["server"])
	}
}

func TestLoadAgentConfigEnrollTokenAlias(t *testing.T) {
	t.Setenv("VULNFROG_ENROLLMENT_TOKEN", "canonical")
	t.Setenv("VULNFROG_ENROLL_TOKEN", "alias")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EnrollmentToken != "alias" {
		t.Errorf("EnrollmentToken = %q, want alias to take precedence", cfg.EnrollmentToken)
	}
}

func TestLoadAgentConfigEnrollTokenAliasOnly(t *testing.T) {
	t.Setenv("VULNFROG_ENROLL_TOKEN", "alias-only")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EnrollmentToken != "alias-only" {
		t.Errorf("EnrollmentToken = %q, want alias value", cfg.EnrollmentToken)
	}
}

func TestLoadAgentConfigTagsEnv(t *testing.T) {
	t.Setenv("VULNFROG_TAGS", "env=prod, role = web ,,broken,=empty")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "tags:\n  region: eu\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"region": "eu", "env": "prod", "role": "web", "broken": ""}
	if !reflect.DeepEqual(cfg.Tags, want) {
		t.Errorf("Tags = %v, want %v", cfg.Tags, want)
	}
}

func TestLoadAgentConfigServerURLEnv(t *testing.T) {
	t.Setenv("VULNFROG_SERVER_URL", "https://server.example")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "server_url: \"https://yaml.example\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://server.example" {
		t.Errorf("ServerURL = %q, want env override", cfg.ServerURL)
	}
}

func TestLoadAgentConfigIgnoresLegacyHubURLEnv(t *testing.T) {
	t.Setenv("VULNFROG_HUB_URL", "https://legacy.example")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "http://127.0.0.1:8080" {
		t.Errorf("ServerURL = %q, want default; legacy VULNFROG_HUB_URL must be ignored", cfg.ServerURL)
	}
}

func TestLoadAgentConfigAgentTagsEnv(t *testing.T) {
	t.Setenv("VULNFROG_AGENT_TAGS", " env = prod ,role=web,pci,tier=,=empty,,")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "tags:\n  region: eu\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"region": "eu", "env": "prod", "role": "web", "pci": "", "tier": ""}
	if !reflect.DeepEqual(cfg.Tags, want) {
		t.Errorf("Tags = %v, want %v", cfg.Tags, want)
	}
}

func TestLoadAgentConfigAgentTagsEnvOverridesTagsEnv(t *testing.T) {
	t.Setenv("VULNFROG_TAGS", "env=staging,role=db")
	t.Setenv("VULNFROG_AGENT_TAGS", "env=prod,pci")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"env": "prod", "role": "db", "pci": ""}
	if !reflect.DeepEqual(cfg.Tags, want) {
		t.Errorf("Tags = %v, want %v", cfg.Tags, want)
	}
}

func TestLoadAgentConfigFIMPathsEnv(t *testing.T) {
	t.Setenv("VULNFROG_FIM_PATHS", "/etc/**/*.conf,/opt/app/**/*.log")

	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/**/*.conf", "/opt/app/**/*.log"}
	if !reflect.DeepEqual(cfg.FIMPaths, want) {
		t.Errorf("FIMPaths = %v, want %v", cfg.FIMPaths, want)
	}
}

func TestLoadAgentConfigMalformedYAMLErrors(t *testing.T) {
	if _, err := LoadAgentConfig(writeAgentYAML(t, "fim_paths: [unclosed\n")); err == nil {
		t.Fatal("malformed agent YAML should return an error")
	}
}

func TestLoadAgentConfigInvalidWrappedValueErrors(t *testing.T) {
	if _, err := LoadAgentConfig(writeAgentYAML(t, "agent:\n  interval: \"not-a-duration\"\n")); err == nil {
		t.Fatal("invalid wrapped agent value should return an error")
	}
}

func TestLoadAgentConfigCanaryPathsTopLevel(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  canary_paths:
    - "/etc/passwd"
    - "/var/www/*/web.config"
`,
		"direct": `
canary_paths:
  - "/etc/passwd"
  - "/var/www/*/web.config"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"/etc/passwd", "/var/www/*/web.config"}
			if !reflect.DeepEqual(cfg.CanaryPaths, want) {
				t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
			}
		})
	}
}

func TestLoadAgentConfigCanaryPathsNestedRuntime(t *testing.T) {
	cases := map[string]string{
		"wrapped": `
agent:
  runtime:
    canary_paths:
      - "/etc/passwd"
`,
		"direct": `
runtime:
  canary_paths:
    - "/etc/passwd"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"/etc/passwd"}
			if !reflect.DeepEqual(cfg.CanaryPaths, want) {
				t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
			}
		})
	}
}

func TestLoadAgentConfigCanaryPathsExpandsEnv(t *testing.T) {
	t.Setenv("VULNFROG_CANARY_ROOT", "/srv/canary")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, `
canary_paths:
  - "${VULNFROG_CANARY_ROOT}/etc/passwd"
  - "$${VULNFROG_CANARY_ROOT}/literal"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/srv/canary/etc/passwd", "${VULNFROG_CANARY_ROOT}/literal"}
	if !reflect.DeepEqual(cfg.CanaryPaths, want) {
		t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
	}
}

func TestLoadAgentConfigCanaryPathsEnvOverride(t *testing.T) {
	t.Setenv("VULNFROG_CANARY_PATHS", " /etc/passwd , ,/var/www/web.config ")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "canary_paths:\n  - \"/from/yaml\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/etc/passwd", "/var/www/web.config"}
	if !reflect.DeepEqual(cfg.CanaryPaths, want) {
		t.Errorf("CanaryPaths = %v, want %v", cfg.CanaryPaths, want)
	}
}

func TestLoadAgentConfigRejectsRemovedHubURLKey(t *testing.T) {
	for name, body := range map[string]string{
		"direct":  "hub_url: https://frog.example.com\n",
		"wrapped": "agent:\n  hub_url: https://frog.example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgentConfig(writeAgentYAML(t, body)); err == nil {
				t.Fatal("expected error for removed hub_url key")
			}
		})
	}
}

func TestAgentRetainProcessArgsDefaultsFalse(t *testing.T) {
	cfg := DefaultAgentConfig()
	if cfg.RetainProcessArgs {
		t.Error("RetainProcessArgs = true, want opt-in default false")
	}
}

func TestLoadAgentConfigRetainProcessArgsYAML(t *testing.T) {
	cfg, err := LoadAgentConfig(writeAgentYAML(t, "retain_process_args: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.RetainProcessArgs {
		t.Error("RetainProcessArgs = false, want true")
	}
}

func TestLoadAgentConfigRetainProcessArgsEnv(t *testing.T) {
	for _, value := range []string{"1", "true", "yes", "TRUE"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("VULNFROG_RETAIN_PROCESS_ARGS", value)
			cfg, err := LoadAgentConfig("")
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.RetainProcessArgs {
				t.Errorf("RetainProcessArgs = false for %q", value)
			}
		})
	}

	t.Run("disable overrides yaml", func(t *testing.T) {
		t.Setenv("VULNFROG_RETAIN_PROCESS_ARGS", "0")
		cfg, err := LoadAgentConfig(writeAgentYAML(t, "retain_process_args: true\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RetainProcessArgs {
			t.Error("RetainProcessArgs = true, want env override false")
		}
	})
}

func TestAgentTLSMinVersionDefaults(t *testing.T) {
	if got := DefaultAgentConfig().TLSMinVersion; got != "1.2" {
		t.Errorf("DefaultAgentConfig().TLSMinVersion = %q, want 1.2", got)
	}
	cfg, err := LoadAgentConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSMinVersion != "1.2" {
		t.Errorf("LoadAgentConfig(\"\").TLSMinVersion = %q, want 1.2", cfg.TLSMinVersion)
	}
}

func TestLoadAgentConfigTLSMinVersionYAML(t *testing.T) {
	t.Setenv("VULNFROG_TEST_AGENT_TLS_VERSION", "1.3")

	cases := map[string]struct {
		body string
		want string
	}{
		"wrapped_quoted": {
			body: "agent:\n  tls_min_version: \"1.3\"\n",
			want: "1.3",
		},
		"direct_quoted": {
			body: "tls_min_version: \"1.3\"\n",
			want: "1.3",
		},
		"wrapped_unquoted": {
			body: "agent:\n  tls_min_version: 1.3\n",
			want: "1.3",
		},
		"direct_unquoted": {
			body: "tls_min_version: 1.3\n",
			want: "1.3",
		},
		"wrapped_env_expansion": {
			body: "agent:\n  tls_min_version: \"${VULNFROG_TEST_AGENT_TLS_VERSION}\"\n",
			want: "1.3",
		},
		"direct_env_expansion": {
			body: "tls_min_version: \"${VULNFROG_TEST_AGENT_TLS_VERSION}\"\n",
			want: "1.3",
		},
		"explicit_1_2": {
			body: "agent:\n  tls_min_version: \"1.2\"\n",
			want: "1.2",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TLSMinVersion != tc.want {
				t.Errorf("TLSMinVersion = %q, want %q", cfg.TLSMinVersion, tc.want)
			}
		})
	}
}

func TestLoadAgentConfigTLSMinVersionEnvOverridesYAML(t *testing.T) {
	t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", "1.3")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, "agent:\n  tls_min_version: \"1.2\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSMinVersion != "1.3" {
		t.Errorf("TLSMinVersion = %q, want env override 1.3", cfg.TLSMinVersion)
	}
}

func TestLoadAgentConfigTLSMinVersionRejectsInvalid(t *testing.T) {
	yamlCases := map[string]string{
		"wrapped_empty":        "agent:\n  tls_min_version: \"\"\n",
		"direct_empty":         "tls_min_version: \"\"\n",
		"wrapped_null":         "agent:\n  tls_min_version: null\n",
		"direct_null":          "tls_min_version: null\n",
		"wrapped_tilde":        "agent:\n  tls_min_version: ~\n",
		"wrapped_bogus":        "agent:\n  tls_min_version: \"1.1\"\n",
		"direct_bogus":         "tls_min_version: \"TLS1.3\"\n",
		"wrapped_unquoted_bad": "agent:\n  tls_min_version: 1.1\n",
		"wrapped_missing_env":  "agent:\n  tls_min_version: \"${VULNFROG_TEST_UNSET_TLS_VERSION}\"\n",
	}
	for name, body := range yamlCases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgentConfig(writeAgentYAML(t, body)); err == nil {
				t.Fatalf("expected invalid tls_min_version to be rejected:\n%s", body)
			}
		})
	}

	for _, bad := range []string{"", "1.1", "TLS1.3", " "} {
		t.Run("env_"+bad, func(t *testing.T) {
			t.Setenv("VULNFROG_AGENT_TLS_MIN_VERSION", bad)
			if _, err := LoadAgentConfig(""); err == nil {
				t.Fatalf("expected invalid env VULNFROG_AGENT_TLS_MIN_VERSION=%q to be rejected", bad)
			}
		})
	}
}

func TestLoadAgentConfigTLSMinVersionYAMLMergeAndAlias(t *testing.T) {
	cases := map[string]struct {
		body    string
		want    string
		wantErr bool
	}{
		"alias_valid": {
			body: "version: &v \"1.3\"\nagent:\n  tls_min_version: *v\n",
			want: "1.3",
		},
		"direct_alias_valid": {
			body: "version: &v \"1.3\"\ntls_min_version: *v\n",
			want: "1.3",
		},
		"alias_null": {
			body:    "version: &v null\nagent:\n  tls_min_version: *v\n",
			wantErr: true,
		},
		"direct_alias_null": {
			body:    "version: &v null\ntls_min_version: *v\n",
			wantErr: true,
		},
		"alias_empty": {
			body:    "version: &v \"\"\nagent:\n  tls_min_version: *v\n",
			wantErr: true,
		},
		"merge_valid": {
			body: "defaults: &defs\n  tls_min_version: \"1.3\"\nagent:\n  <<: *defs\n",
			want: "1.3",
		},
		"merge_null": {
			body:    "defaults: &defs\n  tls_min_version: null\nagent:\n  <<: *defs\n",
			wantErr: true,
		},
		"quoted_merge_key_not_merge": {
			body: "agent:\n  \"<<\":\n    tls_min_version: \"1.3\"\n",
			want: "1.2",
		},
		"quoted_merge_key_with_space_not_merge": {
			body: "agent:\n  \"<< \":\n    tls_min_version: \"1.3\"\n",
			want: "1.2",
		},
		"direct_quoted_merge_key_not_merge": {
			body: "\"<<\":\n  tls_min_version: \"1.3\"\n",
			want: "1.2",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, tc.body))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for YAML:\n%s", tc.body)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadAgentConfig: %v", err)
			}
			if cfg.TLSMinVersion != tc.want {
				t.Errorf("TLSMinVersion = %q, want %q", cfg.TLSMinVersion, tc.want)
			}
		})
	}
}

func TestLoadAgentConfigNodePostureYAMLAndEnv(t *testing.T) {
	t.Setenv("VULNFROG_NODE_ROOT", "/srv/node")
	cases := map[string]string{
		"wrapped": `
agent:
  podman_socket: "/run/podman/podman.sock"
  node_posture: true
  node_name: "edge-01"
  host_root: "${VULNFROG_NODE_ROOT}"
`,
		"direct": `
podman_socket: "/run/podman/podman.sock"
node_posture: true
node_name: "edge-01"
host_root: "${VULNFROG_NODE_ROOT}"
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.PodmanSocket != "/run/podman/podman.sock" {
				t.Errorf("PodmanSocket = %q", cfg.PodmanSocket)
			}
			if !cfg.NodePosture {
				t.Error("NodePosture = false, want true")
			}
			if cfg.NodeName != "edge-01" {
				t.Errorf("NodeName = %q", cfg.NodeName)
			}
			if cfg.HostRoot != "/srv/node" {
				t.Errorf("HostRoot = %q, want env-expanded /srv/node", cfg.HostRoot)
			}
		})
	}

	t.Run("env overrides yaml", func(t *testing.T) {
		t.Setenv("VULNFROG_PODMAN_SOCKET", "/env/podman.sock")
		t.Setenv("VULNFROG_NODE_POSTURE", "true")
		t.Setenv("VULNFROG_NODE_NAME", "env-node")
		t.Setenv("VULNFROG_HOST_ROOT", "/env/root")
		cfg, err := LoadAgentConfig(writeAgentYAML(t, `
podman_socket: "/yaml/podman.sock"
node_posture: false
node_name: "yaml-node"
host_root: "/yaml/root"
`))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PodmanSocket != "/env/podman.sock" || !cfg.NodePosture || cfg.NodeName != "env-node" || cfg.HostRoot != "/env/root" {
			t.Fatalf("env override cfg = %+v", cfg)
		}
	})
}
