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
