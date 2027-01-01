package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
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
	if !cfg.EBPFEnabled || cfg.EBPFExtendedProbes {
		t.Errorf("eBPF enabled/extended = %t/%t, want true/false", cfg.EBPFEnabled, cfg.EBPFExtendedProbes)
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

func TestAgentRuntimeYAMLPrecedence(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"{}", true},
		{"{runtime: {enabled: false}}", false},
		{"{ebpf_enabled: true, runtime: {enabled: false}}", false},
		{"{ebpf_enabled: false}", false},
		{"{ebpf_enabled: null}", false},
		{"{ebpf_enabled: null, runtime: {enabled: true}}", true},
		{"{ebpf_enabled: true, runtime: {enabled: null}}", true},
		{"{ebpf_enabled: false, runtime: {interval: 20s}}", false},
		{"{ebpf_enabled: false, runtime: {enabled: true}}", true},
	} {
		for _, raw := range []string{tc.body, "agent: " + tc.body} {
			cfg, err := ParseAgentConfigBytes([]byte(raw))
			if err != nil || cfg.EBPFEnabled != tc.want {
				t.Errorf("%s: enabled = %t, want %t, err = %v", raw, cfg.EBPFEnabled, tc.want, err)
			}
		}
	}
}

func TestLoadAgentConfigRuntimeEnvOverride(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"false", false}, {"0", false}, {"no", false}, {" NO ", false},
		{"true", true}, {"1", true}, {" YeS ", true},
	} {
		t.Setenv("VULNFROG_ENABLE_EBPF", tc.raw)
		body := "runtime: {enabled: true}"
		if tc.want {
			body = "runtime: {enabled: false}"
		}
		cfg, err := LoadAgentConfigFromBytesWithEnv([]byte(body))
		if err != nil || cfg.EBPFEnabled != tc.want {
			t.Errorf("%q: enabled = %t, want %t, err = %v", tc.raw, cfg.EBPFEnabled, tc.want, err)
		}
	}
	for _, raw := range []string{"maybe", "2", "on"} {
		t.Setenv("VULNFROG_ENABLE_EBPF", raw)
		if _, err := LoadAgentConfig(""); err == nil || !strings.Contains(err.Error(), "VULNFROG_ENABLE_EBPF") {
			t.Fatalf("invalid eBPF override %q: %v", raw, err)
		}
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
    - "/opt/$${VULNFROG_EXPAND_SERVER}"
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
	wantPaths := []string{"/opt/**/*.conf", "/opt/${VULNFROG_EXPAND_SERVER}"}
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
  - "/srv/$${VULNFROG_CANARY_ROOT}/literal"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/srv/canary/etc/passwd", "/srv/${VULNFROG_CANARY_ROOT}/literal"}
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

func TestAgentLogHardeningDefaults(t *testing.T) {
	cfg := DefaultAgentConfig()
	if !cfg.JournaldFallback {
		t.Error("JournaldFallback = false, want true")
	}
	if cfg.LogMaxBytes != int64(512<<10) || DefaultLogMaxBytes != int64(512<<10) {
		t.Errorf("LogMaxBytes = %d, want %d", cfg.LogMaxBytes, int64(512<<10))
	}
	if cfg.LogMaxEvents != 200 || DefaultLogMaxEvents != 200 {
		t.Errorf("LogMaxEvents = %d, want 200", cfg.LogMaxEvents)
	}
	if MinLogMaxBytes != int64(4<<10) || MaxLogMaxBytes != int64(1<<20) {
		t.Errorf("log byte bounds = [%d, %d]", MinLogMaxBytes, MaxLogMaxBytes)
	}
	if MinLogMaxEvents != 1 || MaxLogMaxEvents != 500 {
		t.Errorf("log event bounds = [%d, %d]", MinLogMaxEvents, MaxLogMaxEvents)
	}
	if !cfg.UseDefaultTLSPaths {
		t.Error("UseDefaultTLSPaths = false, want true")
	}
	if !reflect.DeepEqual(cfg.TLSPaths, DefaultAgentTLSPaths) {
		t.Errorf("TLSPaths = %v, want defaults %v", cfg.TLSPaths, DefaultAgentTLSPaths)
	}
	if cfg.HasExplicitTLSPaths() {
		t.Error("HasExplicitTLSPaths = true for default config")
	}
	if ManagedAgentStateDir != "/var/lib/vulnfrog-agent" || ManagedAgentTokenPath != "/var/lib/vulnfrog-agent/agent.token" {
		t.Errorf("managed agent paths = %q, %q", ManagedAgentStateDir, ManagedAgentTokenPath)
	}
}

func TestLoadAgentConfigLogHardeningYAML(t *testing.T) {
	cases := map[string]string{
		"wrapped_flat": `
agent:
  auth_log_paths:
    - "/var/log/auth.log"
    - "/var/log/auth.log"
  audit_log_paths: ["/var/log/audit/audit.log"]
  firewall_log_paths: ["/var/log/ufw.log"]
  journald_fallback: false
  log_max_bytes: 65536
  log_max_events: 50
`,
		"direct_flat": `
auth_log_paths: ["/var/log/auth.log"]
audit_log_paths: ["/var/log/audit/audit.log"]
firewall_log_paths: ["/var/log/ufw.log"]
journald_fallback: false
log_max_bytes: 65536
log_max_events: 50
`,
		"wrapped_nested": `
agent:
  logs:
    auth_paths: ["/var/log/auth.log"]
    audit_paths: ["/var/log/audit/audit.log"]
    firewall_paths: ["/var/log/ufw.log"]
    journald_fallback: false
    max_bytes: 65536
    max_events: 50
`,
		"direct_nested": `
logs:
  auth_paths: ["/var/log/auth.log"]
  audit_paths: ["/var/log/audit/audit.log"]
  firewall_paths: ["/var/log/ufw.log"]
  journald_fallback: false
  max_bytes: 65536
  max_events: 50
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) {
				t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
			}
			if !reflect.DeepEqual(cfg.AuditLogPaths, []string{"/var/log/audit/audit.log"}) {
				t.Errorf("AuditLogPaths = %v", cfg.AuditLogPaths)
			}
			if !reflect.DeepEqual(cfg.FirewallLogPaths, []string{"/var/log/ufw.log"}) {
				t.Errorf("FirewallLogPaths = %v", cfg.FirewallLogPaths)
			}
			if cfg.JournaldFallback {
				t.Error("JournaldFallback = true, want explicit YAML false")
			}
			if cfg.LogMaxBytes != 65536 {
				t.Errorf("LogMaxBytes = %d, want 65536", cfg.LogMaxBytes)
			}
			if cfg.LogMaxEvents != 50 {
				t.Errorf("LogMaxEvents = %d, want 50", cfg.LogMaxEvents)
			}
		})
	}
}

func TestLoadAgentConfigTLSPathsDefaultsOptOut(t *testing.T) {
	cases := map[string]struct {
		body       string
		wantPaths  []string
		wantUse    bool
		wantExists bool
	}{
		"omitted": {
			body:       "server_url: https://example.test\n",
			wantPaths:  DefaultAgentTLSPaths,
			wantUse:    true,
			wantExists: false,
		},
		"empty_inherits_defaults": {
			body:       "tls_paths: []\n",
			wantPaths:  DefaultAgentTLSPaths,
			wantUse:    true,
			wantExists: false,
		},
		"opt_out": {
			body:       "use_default_tls_paths: false\n",
			wantPaths:  nil,
			wantUse:    false,
			wantExists: false,
		},
		"opt_out_empty": {
			body:       "use_default_tls_paths: false\ntls_paths: []\n",
			wantPaths:  nil,
			wantUse:    false,
			wantExists: false,
		},
		"explicit_paths": {
			body:       "tls_paths: [\"/etc/custom.pem\"]\n",
			wantPaths:  []string{"/etc/custom.pem"},
			wantUse:    true,
			wantExists: true,
		},
		"explicit_paths_with_opt_out": {
			body:       "use_default_tls_paths: false\ntls_paths: [\"/etc/custom.pem\"]\n",
			wantPaths:  []string{"/etc/custom.pem"},
			wantUse:    false,
			wantExists: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadAgentConfig(writeAgentYAML(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cfg.TLSPaths, tc.wantPaths) {
				t.Errorf("TLSPaths = %v, want %v", cfg.TLSPaths, tc.wantPaths)
			}
			if cfg.UseDefaultTLSPaths != tc.wantUse {
				t.Errorf("UseDefaultTLSPaths = %v, want %v", cfg.UseDefaultTLSPaths, tc.wantUse)
			}
			if cfg.HasExplicitTLSPaths() != tc.wantExists {
				t.Errorf("HasExplicitTLSPaths = %v, want %v", cfg.HasExplicitTLSPaths(), tc.wantExists)
			}
		})
	}
}

func TestAgentConfigTLSHelperMethods(t *testing.T) {
	cfg := DefaultAgentConfig()
	cfg.SetUseDefaultTLSPaths(false)
	if cfg.UseDefaultTLSPaths || cfg.TLSPaths != nil {
		t.Fatalf("opt out cfg = %+v", cfg)
	}
	cfg.SetExplicitTLSPaths([]string{"/etc/a.pem", "/etc/b.pem"})
	if !cfg.HasExplicitTLSPaths() || !reflect.DeepEqual(cfg.TLSPaths, []string{"/etc/a.pem", "/etc/b.pem"}) {
		t.Fatalf("explicit cfg = %+v", cfg)
	}
	cfg.SetUseDefaultTLSPaths(true)
	if !cfg.UseDefaultTLSPaths || !reflect.DeepEqual(cfg.TLSPaths, []string{"/etc/a.pem", "/etc/b.pem"}) {
		t.Fatalf("explicit paths changed by default toggle: %+v", cfg)
	}
	cfg.SetExplicitTLSPaths(nil)
	if cfg.HasExplicitTLSPaths() || !reflect.DeepEqual(cfg.TLSPaths, DefaultAgentTLSPaths) {
		t.Fatalf("empty explicit paths cfg = %+v", cfg)
	}
	cfg.SetUseDefaultTLSPaths(false)
	if cfg.TLSPaths != nil {
		t.Fatalf("TLSPaths = %v, want nil", cfg.TLSPaths)
	}
}

func TestLoadAgentConfigLogHardeningEnv(t *testing.T) {
	t.Setenv("VULNFROG_AUTH_LOG_PATHS", "/env/auth.log, /env/secure")
	t.Setenv("VULNFROG_AUDIT_LOG_PATHS", "/env/audit.log")
	t.Setenv("VULNFROG_FIREWALL_LOG_PATHS", "/env/firewall.log")
	t.Setenv("VULNFROG_JOURNALD_FALLBACK", "false")
	t.Setenv("VULNFROG_LOG_MAX_BYTES", "131072")
	t.Setenv("VULNFROG_LOG_MAX_EVENTS", "25")
	t.Setenv("VULNFROG_USE_DEFAULT_TLS_PATHS", "false")

	cfg, err := LoadAgentConfig(writeAgentYAML(t, `
auth_log_paths: ["/yaml/auth.log"]
journald_fallback: true
log_max_bytes: 4096
log_max_events: 5
`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/env/auth.log", "/env/secure"}) {
		t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
	}
	if !reflect.DeepEqual(cfg.AuditLogPaths, []string{"/env/audit.log"}) {
		t.Errorf("AuditLogPaths = %v", cfg.AuditLogPaths)
	}
	if !reflect.DeepEqual(cfg.FirewallLogPaths, []string{"/env/firewall.log"}) {
		t.Errorf("FirewallLogPaths = %v", cfg.FirewallLogPaths)
	}
	if cfg.JournaldFallback {
		t.Error("JournaldFallback = true, want env false")
	}
	if cfg.LogMaxBytes != 131072 {
		t.Errorf("LogMaxBytes = %d, want 131072", cfg.LogMaxBytes)
	}
	if cfg.LogMaxEvents != 25 {
		t.Errorf("LogMaxEvents = %d, want 25", cfg.LogMaxEvents)
	}
	if cfg.UseDefaultTLSPaths || cfg.TLSPaths != nil {
		t.Errorf("TLS opt-out got UseDefaultTLSPaths=%v TLSPaths=%v", cfg.UseDefaultTLSPaths, cfg.TLSPaths)
	}
}

func TestLoadAgentConfigLogEnvBooleanValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"true", true},
		{"1", true},
		{"yes", true},
		{"TRUE", true},
		{"false", false},
		{"0", false},
		{"no", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Setenv("VULNFROG_JOURNALD_FALLBACK", tc.raw)
			cfg, err := LoadAgentConfig("")
			if err != nil {
				t.Fatal(err)
			}
			if cfg.JournaldFallback != tc.want {
				t.Errorf("JournaldFallback = %v, want %v", cfg.JournaldFallback, tc.want)
			}
		})
	}
}

func TestLoadAgentConfigRejectsInvalidLogSettings(t *testing.T) {
	yamlCases := map[string]string{
		"auth_relative":           "auth_log_paths: [\"var/log/auth.log\"]\n",
		"auth_glob":               "auth_log_paths: [\"/var/log/*.log\"]\n",
		"audit_traversal":         "audit_log_paths: [\"/var/log/../etc/passwd\"]\n",
		"firewall_root":           "firewall_log_paths: [\"/\"]\n",
		"firewall_backslash":      "firewall_log_paths: [\"/var\\\\log\\\\ufw.log\"]\n",
		"nested_auth_relative":    "logs:\n  auth_paths: [\"auth.log\"]\n",
		"cursor_relative":         "log_cursor_file: \"logs.cursor\"\n",
		"cursor_root":             "log_cursor_file: \"/\"\n",
		"cursor_glob":             "log_cursor_file: \"/var/lib/vulnfrog/*.cursor\"\n",
		"nested_cursor_traversal": "logs:\n  cursor_file: \"/var/lib/../../etc/cursor\"\n",
		"max_bytes_zero":          "log_max_bytes: 0\n",
		"max_bytes_low":           "log_max_bytes: 4095\n",
		"max_bytes_high":          "log_max_bytes: 1048577\n",
		"nested_max_bytes_low":    "logs:\n  max_bytes: 1024\n",
		"max_events_zero":         "log_max_events: 0\n",
		"max_events_negative":     "log_max_events: -1\n",
		"max_events_high":         "log_max_events: 501\n",
		"nested_max_events_high":  "logs:\n  max_events: 501\n",
	}
	for name, body := range yamlCases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgentConfig(writeAgentYAML(t, body)); err == nil {
				t.Fatalf("expected error for YAML:\n%s", body)
			}
		})
	}

	t.Run("parse bytes validates", func(t *testing.T) {
		if _, err := ParseAgentConfigBytes([]byte("auth_log_paths: [\"relative.log\"]\n")); err == nil {
			t.Fatal("ParseAgentConfigBytes should reject invalid log path")
		}
		if _, err := ParseAgentConfigBytes([]byte("log_max_bytes: 0\n")); err == nil {
			t.Fatal("ParseAgentConfigBytes should reject out of range log_max_bytes")
		}
	})
}

func TestLoadAgentConfigRejectsInvalidLogEnv(t *testing.T) {
	cases := map[string]map[string]string{
		"auth_path_invalid":     {"VULNFROG_AUTH_LOG_PATHS": "relative/auth.log"},
		"journald_bool_invalid": {"VULNFROG_JOURNALD_FALLBACK": "maybe"},
		"tls_defaults_invalid":  {"VULNFROG_USE_DEFAULT_TLS_PATHS": "sometimes"},
		"log_bytes_parse":       {"VULNFROG_LOG_MAX_BYTES": "not-a-number"},
		"log_bytes_low":         {"VULNFROG_LOG_MAX_BYTES": "1024"},
		"log_bytes_high":        {"VULNFROG_LOG_MAX_BYTES": "2097152"},
		"log_events_parse":      {"VULNFROG_LOG_MAX_EVENTS": "many"},
		"log_events_zero":       {"VULNFROG_LOG_MAX_EVENTS": "0"},
		"log_events_high":       {"VULNFROG_LOG_MAX_EVENTS": "501"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := LoadAgentConfig(""); err == nil {
				t.Fatalf("expected env validation error for %v", env)
			}
		})
	}
}

func TestLoadAgentConfigExpandsEnvInLogPaths(t *testing.T) {
	t.Setenv("VULNFROG_LOG_ROOT", "/var/log")
	cfg, err := LoadAgentConfig(writeAgentYAML(t, `
agent:
  auth_log_paths:
    - "${VULNFROG_LOG_ROOT}/auth.log"
    - "/literal/$${VULNFROG_LOG_ROOT}/auth.log"
  logs:
    audit_paths: ["${VULNFROG_LOG_ROOT:-/fallback}/audit.log"]
    firewall_paths: ["${VULNFROG_LOG_ROOT}/ufw.log"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log", "/literal/${VULNFROG_LOG_ROOT}/auth.log"}) {
		t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
	}
	if !reflect.DeepEqual(cfg.AuditLogPaths, []string{"/var/log/audit.log"}) {
		t.Errorf("AuditLogPaths = %v", cfg.AuditLogPaths)
	}
	if !reflect.DeepEqual(cfg.FirewallLogPaths, []string{"/var/log/ufw.log"}) {
		t.Errorf("FirewallLogPaths = %v", cfg.FirewallLogPaths)
	}
}

func TestParseAgentConfigBytesDoesNotApplyEnvOverrides(t *testing.T) {
	t.Setenv("VULNFROG_ENABLE_LOGS", "true")
	t.Setenv("VULNFROG_JOURNALD_FALLBACK", "false")
	t.Setenv("VULNFROG_LOG_MAX_BYTES", "8192")
	t.Setenv("VULNFROG_LOG_MAX_EVENTS", "10")
	cfg, err := ParseAgentConfigBytes([]byte("logs_enabled: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogsEnabled {
		t.Error("LogsEnabled = true, want YAML false without env override")
	}
	if !cfg.JournaldFallback {
		t.Error("JournaldFallback = false, want default true without env override")
	}
	if cfg.LogMaxBytes != DefaultLogMaxBytes || cfg.LogMaxEvents != DefaultLogMaxEvents {
		t.Errorf("Log limits = (%d, %d), want defaults", cfg.LogMaxBytes, cfg.LogMaxEvents)
	}
}

func TestLoadAgentConfigRejectsInvalidSharedPaths(t *testing.T) {
	yamlCases := map[string]string{
		"fim_relative":         "fim_paths: [\"etc/**/*.conf\"]\n",
		"tls_relative":         "tls_paths: [\"etc/cert.pem\"]\n",
		"canary_relative":      "canary_paths: [\"etc/passwd\"]\n",
		"docker_relative":      "docker_socket: \"var/run/docker.sock\"\n",
		"podman_relative":      "podman_socket: \"run/podman/podman.sock\"\n",
		"tls_endpoint_invalid": "tls_endpoints: [\"hub.example.com:0\"]\n",
		"nested_auth_relative": "agent:\n  logs:\n    auth_paths: [\"var/log/auth.log\"]\n",
	}
	for name, body := range yamlCases {
		t.Run("yaml_"+name, func(t *testing.T) {
			if _, err := LoadAgentConfig(writeAgentYAML(t, body)); err == nil {
				t.Fatalf("expected YAML validation error:\n%s", body)
			}
		})
	}
	envCases := map[string]struct{ name, value string }{
		"fim_relative":         {"VULNFROG_FIM_PATHS", "etc/**/*.conf"},
		"tls_relative":         {"VULNFROG_TLS_PATHS", "etc/cert.pem"},
		"canary_relative":      {"VULNFROG_CANARY_PATHS", "etc/passwd"},
		"docker_relative":      {"VULNFROG_DOCKER_SOCKET", "var/run/docker.sock"},
		"podman_relative":      {"VULNFROG_PODMAN_SOCKET", "run/podman/podman.sock"},
		"tls_endpoint_invalid": {"VULNFROG_TLS_ENDPOINTS", "hub.example.com:0"},
	}
	for name, tc := range envCases {
		t.Run("env_"+name, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			if _, err := LoadAgentConfig(""); err == nil {
				t.Fatalf("expected env validation error for %s=%q", tc.name, tc.value)
			}
		})
	}
}

func indentPEMBlock(pemText string) string {
	lines := strings.Split(strings.TrimSpace(pemText), "\n")
	for i := range lines {
		lines[i] = "    " + lines[i]
	}
	return strings.Join(lines, "\n")
}

func TestAgentAutoUpgradeDefaults(t *testing.T) {
	cfg := DefaultAgentConfig()
	if cfg.AutoUpgrade {
		t.Error("AutoUpgrade = true, want opt-in default false")
	}
	if cfg.AutoUpgradeWave != "standard" {
		t.Errorf("AutoUpgradeWave = %q, want standard", cfg.AutoUpgradeWave)
	}
	if cfg.UpgradePubKey != "" || cfg.UpgradePubKeyConfigured {
		t.Errorf("unexpected upgrade pubkey defaults: %q configured=%v", cfg.UpgradePubKey, cfg.UpgradePubKeyConfigured)
	}
}

func TestLoadAgentConfigAutoUpgradeAndWave(t *testing.T) {
	t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "")
	cfg, err := LoadAgentConfig(writeAgentYAML(t, `
agent:
  auto_upgrade: true
  auto_upgrade_wave: " Canary "
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoUpgrade || cfg.AutoUpgradeWave != "canary" {
		t.Errorf("cfg = auto_upgrade:%v wave:%q", cfg.AutoUpgrade, cfg.AutoUpgradeWave)
	}

	cfg, err = LoadAgentConfig(writeAgentYAML(t, "agent:\n  auto_upgrade: true\n  auto_upgrade_wave: \"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpgradeWave != "standard" {
		t.Errorf("empty wave = %q, want standard", cfg.AutoUpgradeWave)
	}

	t.Setenv("VULNFROG_AUTO_UPGRADE", "false")
	cfg, err = LoadAgentConfig(writeAgentYAML(t, "auto_upgrade: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpgrade {
		t.Error("AutoUpgrade = true after kill switch false")
	}
	for _, off := range []string{"0", "no", "NO"} {
		t.Setenv("VULNFROG_AUTO_UPGRADE", off)
		cfg, err = LoadAgentConfig(writeAgentYAML(t, "auto_upgrade: true\n"))
		if err != nil {
			t.Fatalf("kill switch %q: %v", off, err)
		}
		if cfg.AutoUpgrade {
			t.Errorf("AutoUpgrade = true after kill switch %q", off)
		}
	}
	for _, on := range []string{"true", "1", "yes"} {
		t.Setenv("VULNFROG_AUTO_UPGRADE", on)
		_, err := LoadAgentConfig(writeAgentYAML(t, "auto_upgrade: false\n"))
		if err == nil || err.Error() != "VULNFROG_AUTO_UPGRADE cannot enable auto_upgrade via environment; set auto_upgrade: true in agent.yaml" {
			t.Errorf("enable via env %q error = %v", on, err)
		}
	}
	t.Setenv("VULNFROG_AUTO_UPGRADE", "maybe")
	if _, err := LoadAgentConfig(writeAgentYAML(t, "auto_upgrade: false\n")); err == nil {
		t.Error("expected invalid VULNFROG_AUTO_UPGRADE bool error")
	}
	t.Setenv("VULNFROG_AUTO_UPGRADE", "")

	t.Setenv("MY_WAVE", "late")
	cfg, err = LoadAgentConfig(writeAgentYAML(t, "auto_upgrade_wave: \"${MY_WAVE}\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpgradeWave != "late" {
		t.Errorf("expanded wave = %q, want late", cfg.AutoUpgradeWave)
	}
	t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "CANARY")
	cfg, err = LoadAgentConfig(writeAgentYAML(t, "auto_upgrade_wave: late\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpgradeWave != "canary" {
		t.Errorf("env wave = %q, want canary", cfg.AutoUpgradeWave)
	}
	t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "sometimes")
	if _, err := LoadAgentConfig(writeAgentYAML(t, "auto_upgrade_wave: standard\n")); err == nil {
		t.Error("expected invalid env wave rejection")
	}
	if _, err := ParseAgentConfigBytes([]byte("auto_upgrade_wave: often\n")); err == nil {
		t.Error("expected invalid YAML wave rejection")
	}
}

func TestLoadAgentConfigUpgradePubKey(t *testing.T) {
	_, pubPEM, _, err := keymaterial.GenerateP256KeyPair("test")
	if err != nil {
		t.Fatal(err)
	}
	pemBlock := strings.TrimSpace(string(pubPEM))

	raw := []byte("agent:\n  upgrade_pubkey: |-\n" + indentPEMBlock(pemBlock) + "\n")
	cfg, err := LoadAgentConfigFromBytesWithEnv(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != pemBlock {
		t.Errorf("inline PEM config: configured=%v pubkey=%q", cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
	}

	t.Setenv("PUB_DIR", "/etc/vulnfrog")
	cfg, err = LoadAgentConfigFromBytesWithEnv([]byte("upgrade_pubkey: ${PUB_DIR}/release.pub\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != "/etc/vulnfrog/release.pub" {
		t.Errorf("path config: configured=%v pubkey=%q", cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
	}

	emptyCases := map[string]string{
		"empty":      "upgrade_pubkey: \"\"\n",
		"blank":      "upgrade_pubkey: \"   \"\n",
		"null":       "upgrade_pubkey:\n",
		"tilde":      "upgrade_pubkey: ~\n",
		"unset_var":  "upgrade_pubkey: ${UNSET_UPGRADE_PUBKEY_FOR_TEST}\n",
		"merge_null": "defaults: &d\n  upgrade_pubkey: null\nagent:\n  <<: *d\n",
	}
	for name, body := range emptyCases {
		t.Run("empty_"+name, func(t *testing.T) {
			_, err := LoadAgentConfigFromBytesWithEnv([]byte(body))
			if err == nil || err.Error() != "agent: upgrade_pubkey is configured but empty" {
				t.Fatalf("error = %v, want configured but empty", err)
			}
		})
	}

	invalidCases := map[string]string{
		"relative":    "upgrade_pubkey: etc/release.pub\n",
		"tmp":         "upgrade_pubkey: /tmp/release.pub\n",
		"home":        "upgrade_pubkey: /home/user/release.pub\n",
		"root":        "upgrade_pubkey: /root/release.pub\n",
		"agent_state": "upgrade_pubkey: /var/lib/vulnfrog-agent/release.pub\n",
		"hub_state":   "upgrade_pubkey: /var/lib/vulnfrog/release.pub\n",
		"bad_pem":     "upgrade_pubkey: \"-----BEGIN PUBLIC KEY-----\\nbad\\n-----END PUBLIC KEY-----\"\n",
		"dotdot":      "upgrade_pubkey: /etc/../tmp/release.pub\n",
	}
	for name, body := range invalidCases {
		t.Run("invalid_"+name, func(t *testing.T) {
			if _, err := LoadAgentConfigFromBytesWithEnv([]byte(body)); err == nil {
				t.Fatalf("expected validation error for:\n%s", body)
			}
		})
	}

	t.Setenv("VULNFROG_RELEASE_PUBKEY", "/etc/vulnfrog/env-release.pub")
	cfg, err = LoadAgentConfigFromBytesWithEnv([]byte("upgrade_pubkey: /etc/vulnfrog/yaml-release.pub\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != "/etc/vulnfrog/env-release.pub" {
		t.Errorf("env override: configured=%v pubkey=%q", cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
	}
	for _, empty := range []string{"", "   "} {
		t.Setenv("VULNFROG_RELEASE_PUBKEY", empty)
		_, err := LoadAgentConfigFromBytesWithEnv([]byte("upgrade_pubkey: /etc/vulnfrog/yaml-release.pub\n"))
		if err == nil || err.Error() != "agent: upgrade_pubkey is configured but empty" {
			t.Errorf("empty env %q error = %v", empty, err)
		}
	}
	t.Setenv("VULNFROG_RELEASE_PUBKEY", "/etc/vulnfrog/env-release.pub")
	if err := os.Unsetenv("VULNFROG_RELEASE_PUBKEY"); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadAgentConfigFromBytesWithEnv([]byte("server_url: https://hub.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UpgradePubKeyConfigured || cfg.UpgradePubKey != "" {
		t.Errorf("unset pubkey: configured=%v pubkey=%q", cfg.UpgradePubKeyConfigured, cfg.UpgradePubKey)
	}
}

func TestValidatorsAutoUpgradeWaveAndPubKey(t *testing.T) {
	for raw, want := range map[string]string{"canary": "canary", " Standard ": "standard", "LATE": "late"} {
		got, err := ValidateAutoUpgradeWave(raw)
		if err != nil || got != want {
			t.Errorf("ValidateAutoUpgradeWave(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "   ", "nightly"} {
		if _, err := ValidateAutoUpgradeWave(raw); err == nil {
			t.Errorf("ValidateAutoUpgradeWave(%q) unexpectedly succeeded", raw)
		}
	}
	gotPath, err := ValidateUpgradePubKey(" /etc/vulnfrog//release.pub ")
	if err != nil || gotPath != "/etc/vulnfrog/release.pub" {
		t.Errorf("ValidateUpgradePubKey path = %q, %v", gotPath, err)
	}
	_, pubPEM, _, err := keymaterial.GenerateP256KeyPair("validator")
	if err != nil {
		t.Fatal(err)
	}
	gotPEM, err := ValidateUpgradePubKey(" \n" + string(pubPEM) + " ")
	if err != nil || gotPEM != strings.TrimSpace(string(pubPEM)) {
		t.Errorf("ValidateUpgradePubKey PEM = %q, %v", gotPEM, err)
	}
	for _, raw := range []string{"", "   ", "/tmp/release.pub", "/root/release.pub", "relative.pub", "not-a-pem"} {
		if _, err := ValidateUpgradePubKey(raw); err == nil {
			t.Errorf("ValidateUpgradePubKey(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestLoadAgentConfigFromBytesWithEnvAppliesEnv(t *testing.T) {
	t.Setenv("VULNFROG_AUTO_UPGRADE", "false")
	t.Setenv("VULNFROG_AUTO_UPGRADE_WAVE", "late")
	raw := []byte("agent:\n  auto_upgrade: true\n  server_url: https://hub.example\n")
	cfg, err := LoadAgentConfigFromBytesWithEnv(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpgrade || cfg.AutoUpgradeWave != "late" || cfg.ServerURL != "https://hub.example" {
		t.Errorf("cfg = auto_upgrade:%v wave:%q server:%q", cfg.AutoUpgrade, cfg.AutoUpgradeWave, cfg.ServerURL)
	}
	fileCfg, err := LoadAgentConfig(writeAgentYAML(t, string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, fileCfg) {
		t.Errorf("bytes loader differs from file loader: %+v vs %+v", cfg, fileCfg)
	}
}

func TestAgentPostureOptInsDefaultFalse(t *testing.T) {
	cfg := DefaultAgentConfig()
	if cfg.ProcessExeInspection || cfg.ContainerPreloadCheck {
		t.Fatalf("posture opt-ins enabled by default: exe=%v preload=%v", cfg.ProcessExeInspection, cfg.ContainerPreloadCheck)
	}
}

func TestLoadAgentConfigPostureOptInsYAMLAndEnv(t *testing.T) {
	cfg, err := LoadAgentConfig(writeAgentYAML(t, "process_exe_inspection: true\ncontainer_preload_check: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ProcessExeInspection || !cfg.ContainerPreloadCheck {
		t.Fatalf("YAML opt-ins not loaded: exe=%v preload=%v", cfg.ProcessExeInspection, cfg.ContainerPreloadCheck)
	}

	t.Setenv("VULNFROG_PROCESS_EXE_INSPECTION", "false")
	t.Setenv("VULNFROG_CONTAINER_PRELOAD_CHECK", "0")
	cfg, err = LoadAgentConfig(writeAgentYAML(t, "process_exe_inspection: true\ncontainer_preload_check: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProcessExeInspection || cfg.ContainerPreloadCheck {
		t.Fatalf("env overrides did not disable opt-ins: exe=%v preload=%v", cfg.ProcessExeInspection, cfg.ContainerPreloadCheck)
	}

	t.Setenv("VULNFROG_PROCESS_EXE_INSPECTION", "not-a-bool")
	if _, err := LoadAgentConfig(""); err == nil {
		t.Fatal("invalid VULNFROG_PROCESS_EXE_INSPECTION accepted")
	}
	t.Setenv("VULNFROG_PROCESS_EXE_INSPECTION", "")
	t.Setenv("VULNFROG_CONTAINER_PRELOAD_CHECK", "maybe")
	if _, err := LoadAgentConfig(""); err == nil {
		t.Fatal("invalid VULNFROG_CONTAINER_PRELOAD_CHECK accepted")
	}
}

func TestAgentProvisionPostureOptInsAndDefaultRenderStable(t *testing.T) {
	out, err := RenderAgentYAMLFromSpec(AgentProvisionSpec{}, AgentProvisionValidationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "process_exe_inspection") || strings.Contains(string(out), "container_preload_check") {
		t.Fatalf("default rendered YAML changed when posture fields nil:\n%s", out)
	}

	trueVal := true
	spec := AgentProvisionSpec{ProcessExeInspection: &trueVal, ContainerPreloadCheck: &trueVal}
	if !spec.HasConfigOverrides() {
		t.Fatal("posture opt-ins not counted as config overrides")
	}
	out, err = RenderAgentYAMLFromSpec(spec, AgentProvisionValidationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseAgentConfigBytes(out)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ProcessExeInspection || !cfg.ContainerPreloadCheck {
		t.Fatalf("rendered opt-ins not applied: %+v", cfg)
	}
	merged, got, err := MergeAgentYAML([]byte("server_url: https://hub.example.com\n"), spec, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !got.ProcessExeInspection || !got.ContainerPreloadCheck || !strings.Contains(string(merged), "process_exe_inspection: true") {
		t.Fatalf("merged opt-ins not applied: cfg=%+v yaml=%s", got, merged)
	}
}
