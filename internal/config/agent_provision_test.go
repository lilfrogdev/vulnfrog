package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
)

func agentTestPtr[T any](v T) *T { return &v }

func TestParseAgentLogPath(t *testing.T) {
	valid := map[string]AgentLogPathEntry{
		"auth=/var/log/auth.log":             {Kind: "auth", Path: "/var/log/auth.log"},
		" AUDIT = /var/log/audit.log ":       {Kind: "audit", Path: "/var/log/audit.log"},
		"firewall=/var/log//ufw.log":         {Kind: "firewall", Path: "/var/log/ufw.log"},
		"FireWall=/var/log/ufw.log/":         {Kind: "firewall", Path: "/var/log/ufw.log"},
		"auth=/var/log/auth.log=with=equals": {Kind: "auth", Path: "/var/log/auth.log=with=equals"},
	}
	for raw, want := range valid {
		t.Run("valid_"+raw, func(t *testing.T) {
			got, err := ParseAgentLogPath(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("ParseAgentLogPath(%q) = %+v, want %+v", raw, got, want)
			}
		})
	}
	for _, raw := range []string{
		"/var/log/auth.log",
		"system=/var/log/syslog",
		"= /var/log/auth.log",
		"auth=",
		"auth=relative/auth.log",
		"auth=/var/log/*.log",
		"auth=/var/log/../etc/passwd",
	} {
		t.Run("invalid_"+raw, func(t *testing.T) {
			if _, err := ParseAgentLogPath(raw); err == nil {
				t.Fatalf("ParseAgentLogPath(%q) unexpectedly succeeded", raw)
			}
		})
	}
}

func TestValidateAbsolutePOSIXPath(t *testing.T) {
	valid := []struct {
		raw        string
		allowGlobs bool
		want       string
	}{
		{raw: " /var/log//auth.log/ ", want: "/var/log/auth.log"},
		{raw: "/etc/nginx/**/*.conf", allowGlobs: true, want: "/etc/nginx/**/*.conf"},
		{raw: "/var/log/[ab].log", allowGlobs: true, want: "/var/log/[ab].log"},
		{raw: "/var/log/?.log", allowGlobs: true, want: "/var/log/?.log"},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.raw, func(t *testing.T) {
			got, err := ValidateAbsolutePOSIXPath("path", tc.raw, tc.allowGlobs)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}

	invalid := []struct {
		raw        string
		allowGlobs bool
		wantHint   string
	}{
		{raw: ""},
		{raw: "   "},
		{raw: "relative/path"},
		{raw: "C:/Windows/System32", wantHint: "MSYS_NO_PATHCONV=1"},
		{raw: "/var/log/auth.log\\extra"},
		{raw: "/var/log/auth\x00.log"},
		{raw: "/var/log/auth\n.log"},
		{raw: "/var/log/../etc/passwd"},
		{raw: "/"},
		{raw: "//"},
		{raw: "/var/log/*.log"},
		{raw: "/var/log/?.log", allowGlobs: false},
		{raw: "/var/log/[ab].log", allowGlobs: false},
	}
	for _, tc := range invalid {
		t.Run("invalid_"+tc.raw, func(t *testing.T) {
			_, err := ValidateAbsolutePOSIXPath("path", tc.raw, tc.allowGlobs)
			if err == nil {
				t.Fatalf("path %q unexpectedly valid", tc.raw)
			}
			if tc.wantHint != "" && !strings.Contains(err.Error(), tc.wantHint) {
				t.Errorf("error %q missing hint %q", err.Error(), tc.wantHint)
			}
		})
	}
}

func TestValidateManagedLogCursorPath(t *testing.T) {
	valid := map[string]string{
		"/var/lib/vulnfrog-agent/logs.cursor.json":   "/var/lib/vulnfrog-agent/logs.cursor.json",
		"/var/lib/vulnfrog-agent//logs/cursor.json/": "/var/lib/vulnfrog-agent/logs/cursor.json",
	}
	for raw, want := range valid {
		got, err := ValidateManagedLogCursorPath(raw)
		if err != nil {
			t.Fatalf("ValidateManagedLogCursorPath(%q): %v", raw, err)
		}
		if got != want {
			t.Errorf("ValidateManagedLogCursorPath(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{
		"/var/lib/vulnfrog/logs.cursor",
		"/var/lib/vulnfrog-agent",
		"/var/lib/vulnfrog-agent/",
		"/var/lib/vulnfrog-agent/agent.token",
		"/var/lib/vulnfrog-agent/agent.token.pending",
		"/var/lib/vulnfrog-agent/../vulnfrog/logs.cursor",
		"logs.cursor",
		"/var/lib/vulnfrog-agent/*.cursor",
	} {
		if _, err := ValidateManagedLogCursorPath(raw); err == nil {
			t.Errorf("ValidateManagedLogCursorPath(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestValidateTLSEndpoint(t *testing.T) {
	valid := map[string]string{
		"hub.example.com":        "hub.example.com",
		"hub.example.com:443":    "hub.example.com:443",
		"127.0.0.1:8443":         "127.0.0.1:8443",
		"[::1]":                  "[::1]",
		"[::1]:443":              "[::1]:443",
		"  hub.example.com:443 ": "hub.example.com:443",
	}
	for raw, want := range valid {
		got, err := ValidateTLSEndpoint(raw)
		if err != nil {
			t.Fatalf("ValidateTLSEndpoint(%q): %v", raw, err)
		}
		if got != want {
			t.Errorf("ValidateTLSEndpoint(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, raw := range []string{
		"",
		"   ",
		"hub example.com",
		":443",
		"hub.example.com:0",
		"hub.example.com:65536",
		"hub.example.com:http",
		"hub.example.com:443:extra",
		"::1",
		"[::1",
		"[bad]",
		"hub.example.com\t:443",
		"hub\x00.example.com",
	} {
		if _, err := ValidateTLSEndpoint(raw); err == nil {
			t.Errorf("ValidateTLSEndpoint(%q) unexpectedly succeeded", raw)
		}
	}
}

func validAgentProvisionSpec() AgentProvisionSpec {
	return AgentProvisionSpec{
		ServerURL:          agentTestPtr("https://hub.example.com"),
		TLSMinVersion:      agentTestPtr(" 1.3 "),
		Tags:               map[string]string{"env": "prod"},
		EnableLogs:         agentTestPtr(true),
		EnableEBPF:         agentTestPtr(true),
		FIMPaths:           &[]string{"/var/www//**/*", "/var/www/**/*"},
		CanaryPaths:        &[]string{"/etc/passwd", "/etc/passwd/"},
		AuthLogPaths:       &[]string{"/var/log//auth.log", "/var/log/auth.log"},
		AuditLogPaths:      &[]string{"/var/log/audit/audit.log"},
		FirewallLogPaths:   &[]string{"/var/log/ufw.log"},
		Interval:           agentTestPtr(5 * time.Minute),
		InventoryInterval:  agentTestPtr(60 * time.Minute),
		Heartbeat:          agentTestPtr(60 * time.Second),
		LogsInterval:       agentTestPtr(30 * time.Second),
		LogCursorFile:      agentTestPtr("/var/lib/vulnfrog-agent/logs.cursor.json"),
		JournaldFallback:   agentTestPtr(false),
		LogMaxBytes:        agentTestPtr(int64(65536)),
		LogMaxEvents:       agentTestPtr(50),
		RuntimeInterval:    agentTestPtr(20 * time.Second),
		TLSPaths:           &[]string{"/etc/ssl/**/*.pem", "/etc/ssl/certs/vulnfrog-*.pem"},
		TLSEndpoints:       &[]string{"hub.example.com:443", " hub.example.com:443 "},
		UseDefaultTLSPaths: agentTestPtr(false),
		DockerSocket:       agentTestPtr("/var/run//docker.sock"),
		PodmanSocket:       agentTestPtr("/run/podman/podman.sock"),
		RetainProcessArgs:  agentTestPtr(true),
	}
}

func TestAgentProvisionSpecValidate(t *testing.T) {
	spec := validAgentProvisionSpec()
	got, err := spec.Validate(AgentProvisionValidationOptions{ManagedCursorContainment: true})
	if err != nil {
		t.Fatal(err)
	}
	if *got.TLSMinVersion != "1.3" {
		t.Errorf("TLSMinVersion = %q, want 1.3", *got.TLSMinVersion)
	}
	if !reflect.DeepEqual(*got.FIMPaths, []string{"/var/www/**/*"}) {
		t.Errorf("FIMPaths = %v", *got.FIMPaths)
	}
	if !reflect.DeepEqual(*got.CanaryPaths, []string{"/etc/passwd"}) {
		t.Errorf("CanaryPaths = %v", *got.CanaryPaths)
	}
	if !reflect.DeepEqual(*got.AuthLogPaths, []string{"/var/log/auth.log"}) {
		t.Errorf("AuthLogPaths = %v", *got.AuthLogPaths)
	}
	if !reflect.DeepEqual(*got.TLSEndpoints, []string{"hub.example.com:443"}) {
		t.Errorf("TLSEndpoints = %v", *got.TLSEndpoints)
	}
	if *got.DockerSocket != "/var/run/docker.sock" {
		t.Errorf("DockerSocket = %q", *got.DockerSocket)
	}
	if *got.LogCursorFile != "/var/lib/vulnfrog-agent/logs.cursor.json" {
		t.Errorf("LogCursorFile = %q", *got.LogCursorFile)
	}

	t.Run("outside cursor allowed when unmanaged", func(t *testing.T) {
		spec := validAgentProvisionSpec()
		spec.LogCursorFile = agentTestPtr("/var/lib/vulnfrog/logs.cursor")
		got, err := spec.Validate(AgentProvisionValidationOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if *got.LogCursorFile != "/var/lib/vulnfrog/logs.cursor" {
			t.Errorf("LogCursorFile = %q", *got.LogCursorFile)
		}
	})

	t.Run("outside cursor rejected when managed", func(t *testing.T) {
		spec := validAgentProvisionSpec()
		spec.LogCursorFile = agentTestPtr("/var/lib/vulnfrog/logs.cursor")
		if _, err := spec.Validate(AgentProvisionValidationOptions{ManagedCursorContainment: true}); err == nil {
			t.Fatal("expected managed cursor containment error")
		}
	})

	mutations := map[string]func(*AgentProvisionSpec){
		"tls_min_invalid":      func(s *AgentProvisionSpec) { s.TLSMinVersion = agentTestPtr("1.1") },
		"tag_control":          func(s *AgentProvisionSpec) { s.Tags = map[string]string{"env": "bad\nvalue"} },
		"canary_relative":      func(s *AgentProvisionSpec) { s.CanaryPaths = &[]string{"etc/passwd"} },
		"fim_relative":         func(s *AgentProvisionSpec) { s.FIMPaths = &[]string{"var/www"} },
		"tls_path_backslash":   func(s *AgentProvisionSpec) { s.TLSPaths = &[]string{"/etc/ssl\\cert.pem"} },
		"auth_log_glob":        func(s *AgentProvisionSpec) { s.AuthLogPaths = &[]string{"/var/log/*.log"} },
		"audit_log_relative":   func(s *AgentProvisionSpec) { s.AuditLogPaths = &[]string{"audit.log"} },
		"firewall_root":        func(s *AgentProvisionSpec) { s.FirewallLogPaths = &[]string{"/"} },
		"docker_glob":          func(s *AgentProvisionSpec) { s.DockerSocket = agentTestPtr("/var/run/*.sock") },
		"podman_relative":      func(s *AgentProvisionSpec) { s.PodmanSocket = agentTestPtr("podman.sock") },
		"tls_endpoint_invalid": func(s *AgentProvisionSpec) { s.TLSEndpoints = &[]string{"hub.example.com:0"} },
		"interval_zero":        func(s *AgentProvisionSpec) { s.Interval = agentTestPtr(time.Duration(0)) },
		"inventory_negative":   func(s *AgentProvisionSpec) { s.InventoryInterval = agentTestPtr(-time.Minute) },
		"heartbeat_zero":       func(s *AgentProvisionSpec) { s.Heartbeat = agentTestPtr(time.Duration(0)) },
		"logs_interval_zero":   func(s *AgentProvisionSpec) { s.LogsInterval = agentTestPtr(time.Duration(0)) },
		"runtime_negative":     func(s *AgentProvisionSpec) { s.RuntimeInterval = agentTestPtr(-time.Second) },
		"log_bytes_low":        func(s *AgentProvisionSpec) { s.LogMaxBytes = agentTestPtr(MinLogMaxBytes - 1) },
		"log_bytes_high":       func(s *AgentProvisionSpec) { s.LogMaxBytes = agentTestPtr(MaxLogMaxBytes + 1) },
		"log_events_low":       func(s *AgentProvisionSpec) { s.LogMaxEvents = agentTestPtr(0) },
		"log_events_high":      func(s *AgentProvisionSpec) { s.LogMaxEvents = agentTestPtr(MaxLogMaxEvents + 1) },
		"cursor_token":         func(s *AgentProvisionSpec) { s.LogCursorFile = agentTestPtr(ManagedAgentTokenPath) },
	}
	for name, mutate := range mutations {
		t.Run("invalid_"+name, func(t *testing.T) {
			spec := validAgentProvisionSpec()
			mutate(&spec)
			if _, err := spec.Validate(AgentProvisionValidationOptions{ManagedCursorContainment: true}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestAgentProvisionSpecHasConfigOverrides(t *testing.T) {
	if (AgentProvisionSpec{}).HasConfigOverrides() {
		t.Error("empty spec HasConfigOverrides = true")
	}
	if (AgentProvisionSpec{ServerURL: agentTestPtr("https://hub.example.com"), ReplaceConfig: true}).HasConfigOverrides() {
		t.Error("ServerURL/ReplaceConfig should not count as config overrides")
	}
	cases := map[string]AgentProvisionSpec{
		"tags_empty":          {Tags: map[string]string{}},
		"enable_logs_false":   {EnableLogs: agentTestPtr(false)},
		"enable_ebpf":         {EnableEBPF: agentTestPtr(true)},
		"tls_min":             {TLSMinVersion: agentTestPtr("1.3")},
		"fim_paths":           {FIMPaths: &[]string{}},
		"canary_paths":        {CanaryPaths: &[]string{}},
		"auth_log_paths":      {AuthLogPaths: &[]string{}},
		"audit_log_paths":     {AuditLogPaths: &[]string{}},
		"firewall_log_paths":  {FirewallLogPaths: &[]string{}},
		"interval":            {Interval: agentTestPtr(time.Minute)},
		"inventory_interval":  {InventoryInterval: agentTestPtr(time.Minute)},
		"heartbeat":           {Heartbeat: agentTestPtr(time.Second)},
		"logs_interval":       {LogsInterval: agentTestPtr(time.Second)},
		"log_cursor_file":     {LogCursorFile: agentTestPtr("/var/lib/vulnfrog-agent/cursor")},
		"journald_fallback":   {JournaldFallback: agentTestPtr(false)},
		"log_max_bytes":       {LogMaxBytes: agentTestPtr(DefaultLogMaxBytes)},
		"log_max_events":      {LogMaxEvents: agentTestPtr(DefaultLogMaxEvents)},
		"runtime_interval":    {RuntimeInterval: agentTestPtr(time.Second)},
		"tls_paths":           {TLSPaths: &[]string{}},
		"tls_endpoints":       {TLSEndpoints: &[]string{}},
		"use_default_tls":     {UseDefaultTLSPaths: agentTestPtr(false)},
		"docker_socket":       {DockerSocket: agentTestPtr("/var/run/docker.sock")},
		"podman_socket":       {PodmanSocket: agentTestPtr("/run/podman/podman.sock")},
		"retain_process_args": {RetainProcessArgs: agentTestPtr(false)},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if !spec.HasConfigOverrides() {
				t.Errorf("%s HasConfigOverrides = false, want true", name)
			}
		})
	}
}

func TestRenderAgentYAMLFromSpec(t *testing.T) {
	t.Run("defaults baseline", func(t *testing.T) {
		out, err := RenderAgentYAMLFromSpec(AgentProvisionSpec{}, AgentProvisionValidationOptions{})
		if err != nil {
			t.Fatal(err)
		}
		text := string(out)
		for _, want := range []string{
			"server_url:",
			"interval: 5m",
			"inventory_interval: 60m",
			"logs_enabled: false",
			"ebpf_enabled: true",
			"retain_process_args: false",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("rendered YAML missing %q:\n%s", want, text)
			}
		}
		cfg, err := ParseAgentConfigBytes(out)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Interval != 5*time.Minute || cfg.InventoryInterval != 60*time.Minute {
			t.Errorf("interval/inventory = %s/%s", cfg.Interval, cfg.InventoryInterval)
		}
	})

	t.Run("explicit fields", func(t *testing.T) {
		spec := validAgentProvisionSpec()
		spec.LogCursorFile = agentTestPtr("/var/lib/vulnfrog-agent/logs.cursor.json")
		out, err := RenderAgentYAMLFromSpec(spec, AgentProvisionValidationOptions{ManagedCursorContainment: true})
		if err != nil {
			t.Fatal(err)
		}
		text := string(out)
		if !strings.Contains(text, "auth_log_paths:\n  - /var/log/auth.log") {
			t.Errorf("expected 2-space indented block sequence, got:\n%s", text)
		}
		cfg, err := ParseAgentConfigBytes(out)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ServerURL != "https://hub.example.com" || cfg.TLSMinVersion != "1.3" {
			t.Errorf("server/tls = %q/%q", cfg.ServerURL, cfg.TLSMinVersion)
		}
		if !cfg.LogsEnabled || !cfg.EBPFEnabled || !cfg.RetainProcessArgs {
			t.Errorf("flags not preserved: %+v", cfg)
		}
		if cfg.JournaldFallback {
			t.Error("JournaldFallback = true, want false")
		}
		if cfg.LogMaxBytes != 65536 || cfg.LogMaxEvents != 50 {
			t.Errorf("log limits = %d/%d", cfg.LogMaxBytes, cfg.LogMaxEvents)
		}
		if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) {
			t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
		}
		if !reflect.DeepEqual(cfg.TLSEndpoints, []string{"hub.example.com:443"}) {
			t.Errorf("TLSEndpoints = %v", cfg.TLSEndpoints)
		}
		if cfg.UseDefaultTLSPaths {
			t.Error("UseDefaultTLSPaths = true, want false")
		}
		if !reflect.DeepEqual(cfg.TLSPaths, []string{"/etc/ssl/**/*.pem", "/etc/ssl/certs/vulnfrog-*.pem"}) {
			t.Errorf("TLSPaths = %v", cfg.TLSPaths)
		}
		if cfg.Tags["env"] != "prod" {
			t.Errorf("Tags = %v", cfg.Tags)
		}
		if cfg.LogsInterval != 30*time.Second || cfg.RuntimeInterval != 20*time.Second || cfg.Heartbeat != 60*time.Second {
			t.Errorf("durations = %s/%s/%s", cfg.LogsInterval, cfg.RuntimeInterval, cfg.Heartbeat)
		}
	})

	t.Run("invalid spec", func(t *testing.T) {
		spec := validAgentProvisionSpec()
		spec.Interval = agentTestPtr(time.Duration(0))
		if _, err := RenderAgentYAMLFromSpec(spec, AgentProvisionValidationOptions{}); err == nil {
			t.Fatal("expected render validation error")
		}
	})
}

func TestMergeAgentYAMLFlatPreservesCommentsAndUnrelatedKeys(t *testing.T) {
	existing := `# agent config header
server_url: https://old.example.com
# keep custom field
custom_flag: keep-me
interval: 5m # keep cadence comment
tags:
  region: eu
  env: staging
logs_enabled: false
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		ServerURL:  agentTestPtr("https://new.example.com"),
		Interval:   agentTestPtr(2 * time.Minute),
		EnableLogs: agentTestPtr(true),
		Tags:       map[string]string{"env": "prod", "tier": "edge"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{
		"# agent config header",
		"# keep custom field",
		"custom_flag: keep-me",
		"# keep cadence comment",
		"tags:",
		"  region: eu",
		"  env: prod",
		"  tier: edge",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "env: staging") {
		t.Errorf("stale tag value remained:\n%s", text)
	}
	customIdx := strings.Index(text, "custom_flag")
	intervalIdx := strings.Index(text, "interval:")
	if customIdx < 0 || intervalIdx < 0 || customIdx > intervalIdx {
		t.Errorf("key order not preserved:\n%s", text)
	}
	if cfg.ServerURL != "https://new.example.com" || cfg.Interval != 2*time.Minute || !cfg.LogsEnabled {
		t.Errorf("parsed cfg = %+v", cfg)
	}
	wantTags := map[string]string{"region": "eu", "env": "prod", "tier": "edge"}
	if !reflect.DeepEqual(cfg.Tags, wantTags) {
		t.Errorf("Tags = %v, want %v", cfg.Tags, wantTags)
	}
}

func TestMergeAgentYAMLWrappedNestedUnderscoreReconciliation(t *testing.T) {
	existing := `# wrapped header
agent:
  logs_enabled: false
  logs_interval: 10s
  logs:
    enabled: false
    interval: 30s
  ebpf_enabled: false
  runtime_interval: 5s
  runtime:
    enabled: false
    interval: 20s
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		EnableLogs:       agentTestPtr(true),
		LogsInterval:     agentTestPtr(45 * time.Second),
		AuthLogPaths:     &[]string{"/var/log/auth.log"},
		JournaldFallback: agentTestPtr(false),
		LogMaxBytes:      agentTestPtr(int64(65536)),
		LogMaxEvents:     agentTestPtr(100),
		EnableEBPF:       agentTestPtr(true),
		RuntimeInterval:  agentTestPtr(40 * time.Second),
		CanaryPaths:      &[]string{"/etc/passwd"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "# wrapped header") {
		t.Errorf("wrapped header comment lost:\n%s", text)
	}
	for _, forbidden := range []string{"logs_enabled:", "logs_interval:", "ebpf_enabled:", "runtime_interval:", "    auth_paths:", "    max_bytes:", "    canary_paths:"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("unexpected %q in merged YAML:\n%s", forbidden, text)
		}
	}
	for _, want := range []string{"  auth_log_paths:", "  journald_fallback: false", "  log_max_bytes: 65536", "  log_max_events: 100", "  canary_paths:"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
	if !cfg.LogsEnabled || cfg.LogsInterval != 45*time.Second || cfg.JournaldFallback {
		t.Errorf("log cfg = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) {
		t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
	}
	if cfg.LogMaxBytes != 65536 || cfg.LogMaxEvents != 100 {
		t.Errorf("log limits = %d/%d", cfg.LogMaxBytes, cfg.LogMaxEvents)
	}
	if !cfg.EBPFEnabled || cfg.RuntimeInterval != 40*time.Second {
		t.Errorf("runtime cfg = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.CanaryPaths, []string{"/etc/passwd"}) {
		t.Errorf("CanaryPaths = %v", cfg.CanaryPaths)
	}

	t.Run("flat key stays flat when nested lacks subkey", func(t *testing.T) {
		existing := "logs:\n  interval: 30s\nlogs_enabled: true\n"
		out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
			EnableLogs:   agentTestPtr(false),
			LogsInterval: agentTestPtr(20 * time.Second),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		text := string(out)
		if strings.Contains(text, "    enabled:") {
			t.Errorf("should not add nested enabled:\n%s", text)
		}
		if !strings.Contains(text, "logs_enabled: false") {
			t.Errorf("flat logs_enabled not updated:\n%s", text)
		}
		if cfg.LogsEnabled || cfg.LogsInterval != 20*time.Second {
			t.Errorf("cfg = %+v", cfg)
		}
	})
}

func TestMergeAgentYAMLEmptyExistingAndReplaceConfig(t *testing.T) {
	out, cfg, err := MergeAgentYAML(nil, AgentProvisionSpec{
		ServerURL:    agentTestPtr("https://hub.example.com"),
		EnableLogs:   agentTestPtr(true),
		LogsInterval: agentTestPtr(45 * time.Second),
		AuthLogPaths: &[]string{"/var/log/auth.log"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("empty merge produced no YAML")
	}
	if cfg.ServerURL != "https://hub.example.com" || !cfg.LogsEnabled || cfg.LogsInterval != 45*time.Second {
		t.Errorf("cfg = %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) {
		t.Errorf("AuthLogPaths = %v", cfg.AuthLogPaths)
	}

	existing := "custom_flag: keep-me\nserver_url: https://old.example.com\n"
	out, cfg, err = MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		ServerURL:     agentTestPtr("https://replaced.example.com"),
		ReplaceConfig: true,
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "custom_flag") {
		t.Errorf("ReplaceConfig kept unrelated key:\n%s", out)
	}
	if cfg.ServerURL != "https://replaced.example.com" || cfg.InventoryInterval != 60*time.Minute {
		t.Errorf("replaced cfg = %+v", cfg)
	}

	if _, _, err := MergeAgentYAML([]byte("server_url: [unterminated\n"), AgentProvisionSpec{}, AgentMergeOptions{}); err == nil {
		t.Fatal("expected invalid existing YAML error")
	}
	if _, _, err := MergeAgentYAML(nil, AgentProvisionSpec{Interval: agentTestPtr(time.Duration(0))}, AgentMergeOptions{}); err == nil {
		t.Fatal("expected invalid spec error")
	}
}

func TestMergeAgentYAMLCursorContainment(t *testing.T) {
	spec := AgentProvisionSpec{LogCursorFile: agentTestPtr("/var/lib/vulnfrog/logs.cursor")}
	if _, _, err := MergeAgentYAML(nil, spec, AgentMergeOptions{ManagedCursorContainment: true}); err == nil {
		t.Fatal("expected managed cursor containment error")
	}
	out, cfg, err := MergeAgentYAML(nil, spec, AgentMergeOptions{ManagedCursorContainment: false})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogCursorFile != "/var/lib/vulnfrog/logs.cursor" || len(out) == 0 {
		t.Errorf("cfg = %+v", cfg)
	}
	managed := AgentProvisionSpec{LogCursorFile: agentTestPtr("/var/lib/vulnfrog-agent/logs.cursor.json")}
	_, cfg, err = MergeAgentYAML(nil, managed, AgentMergeOptions{ManagedCursorContainment: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogCursorFile != "/var/lib/vulnfrog-agent/logs.cursor.json" {
		t.Errorf("LogCursorFile = %q", cfg.LogCursorFile)
	}
}

func TestMergeAgentYAMLTLSMinVersionGuard(t *testing.T) {
	t.Run("preserves existing 1.3 when unset", func(t *testing.T) {
		out, cfg, err := MergeAgentYAML([]byte("tls_min_version: \"1.3\"\n"), AgentProvisionSpec{
			ServerURL: agentTestPtr("https://hub.example.com"),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Errorf("TLSMinVersion = %q, want 1.3", cfg.TLSMinVersion)
		}
		if !strings.Contains(string(out), "1.3") {
			t.Errorf("output lost tls_min_version:\n%s", out)
		}
	})

	t.Run("refuses downgrade 1.3 to 1.2", func(t *testing.T) {
		_, _, err := MergeAgentYAML([]byte("agent:\n  tls_min_version: \"1.3\"\n"), AgentProvisionSpec{
			TLSMinVersion: agentTestPtr("1.2"),
		}, AgentMergeOptions{})
		if err == nil || err.Error() != "refusing to downgrade existing agent tls_min_version from 1.3 to 1.2" {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("allows downgrade when opted in", func(t *testing.T) {
		_, cfg, err := MergeAgentYAML([]byte("agent:\n  tls_min_version: \"1.3\"\n"), AgentProvisionSpec{
			TLSMinVersion: agentTestPtr("1.2"),
		}, AgentMergeOptions{AllowTLSDowngrade: true})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSMinVersion != "1.2" {
			t.Errorf("TLSMinVersion = %q, want 1.2", cfg.TLSMinVersion)
		}
	})

	t.Run("explicit 1.3 stays 1.3", func(t *testing.T) {
		_, cfg, err := MergeAgentYAML([]byte("tls_min_version: \"1.3\"\n"), AgentProvisionSpec{
			TLSMinVersion: agentTestPtr("1.3"),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Errorf("TLSMinVersion = %q, want 1.3", cfg.TLSMinVersion)
		}
	})

	t.Run("upgrade default 1.2 to 1.3", func(t *testing.T) {
		_, cfg, err := MergeAgentYAML([]byte("server_url: https://hub.example.com\n"), AgentProvisionSpec{
			TLSMinVersion: agentTestPtr("1.3"),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Errorf("TLSMinVersion = %q, want 1.3", cfg.TLSMinVersion)
		}
	})

	t.Run("replace config preserves 1.3 when unset", func(t *testing.T) {
		out, cfg, err := MergeAgentYAML([]byte("custom_flag: keep-me\ntls_min_version: \"1.3\"\n"), AgentProvisionSpec{
			ServerURL:     agentTestPtr("https://hub.example.com"),
			ReplaceConfig: true,
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSMinVersion != "1.3" {
			t.Errorf("TLSMinVersion = %q, want 1.3", cfg.TLSMinVersion)
		}
		if strings.Contains(string(out), "custom_flag") || !strings.Contains(string(out), "1.3") {
			t.Errorf("unexpected replace output:\n%s", out)
		}
	})

	t.Run("invalid existing tls version errors", func(t *testing.T) {
		if _, _, err := MergeAgentYAML([]byte("tls_min_version: \"1.1\"\n"), AgentProvisionSpec{}, AgentMergeOptions{}); err == nil {
			t.Fatal("expected invalid existing TLS version error")
		}
	})
}

func TestMergeAgentYAMLDoesNotMutateSharedAliases(t *testing.T) {
	existing := `defaults:
  logs: &shared_logs
    enabled: false
    interval: 10s
    auth_paths: ["/var/log/auth.log"]
  tags: &shared_tags
    env: dev
    region: eu
agent:
  logs: *shared_logs
  tags: *shared_tags
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		EnableLogs:   agentTestPtr(true),
		LogsInterval: agentTestPtr(30 * time.Second),
		AuthLogPaths: &[]string{"/var/log/new-auth.log"},
		Tags:         map[string]string{"env": "prod", "tier": "edge"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "&shared_logs") || !strings.Contains(text, "&shared_tags") {
		t.Errorf("shared anchors removed from output:\n%s", text)
	}
	if strings.Contains(text, "*shared_logs") || strings.Contains(text, "*shared_tags") {
		t.Errorf("aliases should be detached before mutation:\n%s", text)
	}
	var doc struct {
		Defaults struct {
			Logs struct {
				Enabled   bool     `yaml:"enabled"`
				Interval  string   `yaml:"interval"`
				AuthPaths []string `yaml:"auth_paths"`
			} `yaml:"logs"`
			Tags map[string]string `yaml:"tags"`
		} `yaml:"defaults"`
		Agent struct {
			Logs struct {
				Enabled   bool     `yaml:"enabled"`
				Interval  string   `yaml:"interval"`
				AuthPaths []string `yaml:"auth_paths"`
			} `yaml:"logs"`
			Tags map[string]string `yaml:"tags"`
		} `yaml:"agent"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Defaults.Logs.Enabled || doc.Defaults.Logs.Interval != "10s" || !reflect.DeepEqual(doc.Defaults.Logs.AuthPaths, []string{"/var/log/auth.log"}) {
		t.Errorf("shared logs anchor mutated: %+v", doc.Defaults.Logs)
	}
	if !reflect.DeepEqual(doc.Defaults.Tags, map[string]string{"env": "dev", "region": "eu"}) {
		t.Errorf("shared tags anchor mutated: %v", doc.Defaults.Tags)
	}
	if !doc.Agent.Logs.Enabled || doc.Agent.Logs.Interval != "30s" || !reflect.DeepEqual(doc.Agent.Logs.AuthPaths, []string{"/var/log/new-auth.log"}) {
		t.Errorf("agent logs not updated: %+v", doc.Agent.Logs)
	}
	wantTags := map[string]string{"env": "prod", "region": "eu", "tier": "edge"}
	if !reflect.DeepEqual(doc.Agent.Tags, wantTags) || !reflect.DeepEqual(cfg.Tags, wantTags) {
		t.Errorf("tags = doc %v cfg %v, want %v", doc.Agent.Tags, cfg.Tags, wantTags)
	}
	if !cfg.LogsEnabled || cfg.LogsInterval != 30*time.Second || !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/new-auth.log"}) {
		t.Errorf("logs cfg not updated: %+v", cfg)
	}
}

func TestMergeAgentYAMLMergeKeyOverrides(t *testing.T) {
	t.Run("nested logs merge key", func(t *testing.T) {
		existing := `log_defaults: &log_defaults
  enabled: false
  interval: 10s
  auth_paths: ["/var/log/auth.log"]
  max_bytes: 4096
agent:
  logs_enabled: false
  logs:
    <<: *log_defaults
`
		out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
			EnableLogs:   agentTestPtr(true),
			LogsInterval: agentTestPtr(45 * time.Second),
			LogMaxBytes:  agentTestPtr(int64(65536)),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.LogsEnabled || cfg.LogsInterval != 45*time.Second || cfg.LogMaxBytes != 65536 {
			t.Errorf("logs cfg = %+v", cfg)
		}
		if !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) {
			t.Errorf("merged AuthLogPaths = %v", cfg.AuthLogPaths)
		}
		text := string(out)
		if strings.Contains(text, "logs_enabled:") {
			t.Errorf("stale flat logs_enabled remained:\n%s", text)
		}
		for _, want := range []string{"<<: *log_defaults", "enabled: true", "interval: 45s", "max_bytes: 65536"} {
			if !strings.Contains(text, want) {
				t.Errorf("merged YAML missing %q:\n%s", want, text)
			}
		}
	})

	t.Run("root merge key", func(t *testing.T) {
		existing := `defaults: &defaults
  server_url: https://old.example.com
  logs_enabled: false
agent:
  <<: *defaults
`
		_, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
			ServerURL:  agentTestPtr("https://new.example.com"),
			EnableLogs: agentTestPtr(true),
		}, AgentMergeOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ServerURL != "https://new.example.com" || !cfg.LogsEnabled {
			t.Errorf("root merge cfg = %+v", cfg)
		}
	})
}

func TestMergeAgentYAMLNestedAliasedSections(t *testing.T) {
	existing := `defaults:
  logs: &logs_anchor
    enabled: false
    interval: 10s
    auth_paths: ["/var/log/auth.log"]
  tags: &tags_anchor
    env: dev
    region: eu
  agent: &agent_anchor
    server_url: https://old.example.com
    logs: *logs_anchor
    tags: *tags_anchor
agent: *agent_anchor
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		ServerURL:    agentTestPtr("https://new.example.com"),
		EnableLogs:   agentTestPtr(true),
		LogsInterval: agentTestPtr(30 * time.Second),
		Tags:         map[string]string{"env": "prod", "tier": "edge"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"&agent_anchor", "&logs_anchor", "&tags_anchor", "agent_anchor"} {
		if !strings.Contains(text, want) {
			t.Errorf("combined output missing %q:\n%s", want, text)
		}
	}
	type logsDoc struct {
		Enabled   bool     `yaml:"enabled"`
		Interval  string   `yaml:"interval"`
		AuthPaths []string `yaml:"auth_paths"`
	}
	type agentDoc struct {
		ServerURL string            `yaml:"server_url"`
		Logs      logsDoc           `yaml:"logs"`
		Tags      map[string]string `yaml:"tags"`
	}
	var doc struct {
		Defaults struct {
			Agent agentDoc `yaml:"agent"`
		} `yaml:"defaults"`
		Agent agentDoc `yaml:"agent"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	wantAnchorAgent := agentDoc{
		ServerURL: "https://old.example.com",
		Logs:      logsDoc{Enabled: false, Interval: "10s", AuthPaths: []string{"/var/log/auth.log"}},
		Tags:      map[string]string{"env": "dev", "region": "eu"},
	}
	if !reflect.DeepEqual(doc.Defaults.Agent, wantAnchorAgent) {
		t.Errorf("anchored defaults mutated: got %+v, want %+v", doc.Defaults.Agent, wantAnchorAgent)
	}
	if doc.Agent.ServerURL != "https://new.example.com" || !doc.Agent.Logs.Enabled || doc.Agent.Logs.Interval != "30s" || !reflect.DeepEqual(doc.Agent.Logs.AuthPaths, []string{"/var/log/auth.log"}) {
		t.Errorf("aliased agent not updated: %+v", doc.Agent)
	}
	wantTags := map[string]string{"env": "prod", "region": "eu", "tier": "edge"}
	if !reflect.DeepEqual(doc.Agent.Tags, wantTags) || !reflect.DeepEqual(cfg.Tags, wantTags) {
		t.Errorf("agent tags = doc %v cfg %v, want %v", doc.Agent.Tags, cfg.Tags, wantTags)
	}
	if cfg.ServerURL != "https://new.example.com" {
		t.Errorf("cfg.ServerURL = %q", cfg.ServerURL)
	}
	if !cfg.LogsEnabled || cfg.LogsInterval != 30*time.Second {
		t.Errorf("cfg logs = %+v", cfg)
	}
}

func TestAgentProvisionRuntimeOptOut(t *testing.T) {
	spec := AgentProvisionSpec{EnableEBPF: agentTestPtr(false)}
	out, err := RenderAgentYAMLFromSpec(spec, AgentProvisionValidationOptions{})
	if err != nil || !strings.Contains(string(out), "runtime:\n  enabled: false") || strings.Contains(string(out), "ebpf_enabled:") {
		t.Fatalf("fresh opt-out: %v\n%s", err, out)
	}
	existing := `defaults: &defaults
  runtime: {enabled: true, interval: 20s}
  logs: {enabled: false, interval: 15s}
agent:
  <<: *defaults
  ebpf_enabled: true
`
	spec.EnableLogs = agentTestPtr(true)
	out, cfg, err := MergeAgentYAML([]byte(existing), spec, AgentMergeOptions{})
	if err != nil || cfg.EBPFEnabled || !cfg.LogsEnabled || cfg.RuntimeInterval != 20*time.Second || cfg.LogsInterval != 15*time.Second || strings.Contains(string(out), "ebpf_enabled:") {
		t.Fatalf("merged opt-out: %v\n%s", err, out)
	}
	var doc struct {
		Defaults struct {
			Runtime agentRuntimeYAML
			Logs    agentLogsYAML
		}
	}
	if err := yaml.Unmarshal(out, &doc); err != nil || doc.Defaults.Runtime.Enabled == nil || !*doc.Defaults.Runtime.Enabled || doc.Defaults.Logs.Enabled == nil || *doc.Defaults.Logs.Enabled {
		t.Fatalf("shared defaults changed: %v\n%s", err, out)
	}
	spec.EnableEBPF = agentTestPtr(true)
	out, cfg, err = MergeAgentYAML(out, spec, AgentMergeOptions{})
	if err != nil || !cfg.EBPFEnabled || strings.Contains(string(out), "ebpf_enabled:") {
		t.Fatalf("re-enable: %v\n%s", err, out)
	}

	t.Run("tag-only merge keeps inherited sections attached to anchor", func(t *testing.T) {
		out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{Tags: map[string]string{"env": "prod"}}, AgentMergeOptions{})
		if err != nil || !cfg.EBPFEnabled || cfg.LogsEnabled || cfg.Tags["env"] != "prod" {
			t.Fatalf("tag-only merge: cfg=%+v err=%v\n%s", cfg, err, out)
		}
		_, agentSection, ok := strings.Cut(string(out), "\nagent:\n")
		if !ok || strings.Contains(agentSection, "\n  runtime:") || strings.Contains(agentSection, "\n  logs:") {
			t.Fatalf("tag-only merge materialized untouched inherited sections:\n%s", out)
		}
	})

	for name, body := range map[string]string{
		"null runtime":            "ebpf_enabled: true\nruntime: null\n",
		"aliased null runtime":    "empty: &empty null\nebpf_enabled: true\nruntime: *empty\n",
		"inherited flat ebpf":     "defaults: &d\n  ebpf_enabled: true\nagent:\n  <<: *d\n",
		"flat with runtime block": "ebpf_enabled: true\nruntime:\n  interval: 15s\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, cfg, err := MergeAgentYAML([]byte(body), AgentProvisionSpec{EnableEBPF: agentTestPtr(false)}, AgentMergeOptions{})
			if err != nil || cfg.EBPFEnabled || !strings.Contains(string(out), "enabled: false") {
				t.Fatalf("%s: cfg=%+v err=%v\n%s", name, cfg, err, out)
			}
			if name != "inherited flat ebpf" && strings.Contains(string(out), "ebpf_enabled:") {
				t.Fatalf("%s: leftover ebpf_enabled:\n%s", name, out)
			}
		})
	}

	t.Run("inherited logs preserves auth_paths", func(t *testing.T) {
		body := "defaults: &d\n  logs:\n    enabled: false\n    interval: 10s\n    auth_paths: [\"/var/log/auth.log\"]\nagent:\n  <<: *d\n"
		out, cfg, err := MergeAgentYAML([]byte(body), AgentProvisionSpec{EnableLogs: agentTestPtr(true), LogsInterval: agentTestPtr(45 * time.Second)}, AgentMergeOptions{})
		if err != nil || !cfg.LogsEnabled || cfg.LogsInterval != 45*time.Second || !reflect.DeepEqual(cfg.AuthLogPaths, []string{"/var/log/auth.log"}) || strings.Contains(string(out), "logs_enabled:") {
			t.Fatalf("inherited logs: cfg=%+v err=%v\n%s", cfg, err, out)
		}
	})

	for name, body := range map[string]string{
		"anchored runtime aliased by logs":        "runtime: &both\n  enabled: true\n  interval: 30s\nlogs: *both\n",
		"anchored flat ebpf aliased by logs":      "ebpf_enabled: &both true\nlogs_enabled: *both\n",
		"anchored leaf bool aliased by logs":      "runtime:\n  enabled: &b true\nlogs:\n  enabled: *b\n",
		"anchored runtime merged into logs":       "runtime: &both\n  enabled: true\n  interval: 30s\nlogs:\n  <<: *both\n",
		"anchored null runtime aliased elsewhere": "runtime: &empty null\ncustom: *empty\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, cfg, err := MergeAgentYAML([]byte(body), AgentProvisionSpec{EnableEBPF: agentTestPtr(false)}, AgentMergeOptions{})
			if err != nil {
				t.Fatalf("%s: %v\n%s", name, err, out)
			}
			if cfg.EBPFEnabled {
				t.Fatalf("%s: EBPFEnabled = true, want false\n%s", name, out)
			}
			if name != "anchored null runtime aliased elsewhere" && !cfg.LogsEnabled {
				t.Fatalf("%s: opt-out clobbered aliased logs_enabled:\n%s", name, out)
			}
		})
	}

	t.Run("anchored deleted ebpf key preserves alias", func(t *testing.T) {
		body := "&field ebpf_enabled: true\ntags:\n  collector: *field\n"
		out, cfg, err := MergeAgentYAML([]byte(body), AgentProvisionSpec{EnableEBPF: agentTestPtr(false)}, AgentMergeOptions{})
		if err != nil || cfg.EBPFEnabled || cfg.Tags["collector"] != "ebpf_enabled" {
			t.Fatalf("anchored ebpf key: cfg=%+v err=%v\n%s", cfg, err, out)
		}
	})

	t.Run("anchored deleted logs key preserves alias", func(t *testing.T) {
		body := "logs:\n  enabled: false\n&lk logs_enabled: false\ntags:\n  src: *lk\n"
		out, cfg, err := MergeAgentYAML([]byte(body), AgentProvisionSpec{EnableLogs: agentTestPtr(true)}, AgentMergeOptions{})
		if err != nil || !cfg.LogsEnabled || cfg.Tags["src"] != "logs_enabled" {
			t.Fatalf("anchored logs key: cfg=%+v err=%v\n%s", cfg, err, out)
		}
	})
}

func TestMergeAgentYAMLInheritedTagsViaMergeKey(t *testing.T) {
	existing := `defaults: &d
  tags:
    env: prod
    team: sec
agent:
  <<: *d
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{
		Tags: map[string]string{"role": "web"},
	}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"<<: *d", "env: prod", "team: sec", "role: web"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
	wantTags := map[string]string{"env": "prod", "team": "sec", "role": "web"}
	if !reflect.DeepEqual(cfg.Tags, wantTags) {
		t.Errorf("cfg.Tags = %v, want %v", cfg.Tags, wantTags)
	}
	if err := models.ValidateHostTags(cfg.Tags); err != nil {
		t.Errorf("ValidateHostTags: %v", err)
	}
	var doc struct {
		Defaults struct {
			Tags map[string]string `yaml:"tags"`
		} `yaml:"defaults"`
		Agent struct {
			Tags map[string]string `yaml:"tags"`
		} `yaml:"agent"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(doc.Defaults.Tags, map[string]string{"env": "prod", "team": "sec"}) {
		t.Errorf("defaults anchor tags mutated: %v", doc.Defaults.Tags)
	}
	if !reflect.DeepEqual(doc.Agent.Tags, wantTags) {
		t.Errorf("agent tags = %v, want %v", doc.Agent.Tags, wantTags)
	}
}

func TestMergeAgentYAMLRejectsMergedTagOverflow(t *testing.T) {
	var b strings.Builder
	b.WriteString("tags:\n")
	for i := 0; i < 32; i++ {
		fmt.Fprintf(&b, "  k%02d: v\n", i)
	}
	existing := []byte(b.String())
	if _, _, err := MergeAgentYAML(existing, AgentProvisionSpec{Tags: map[string]string{"extra": "x"}}, AgentMergeOptions{}); err == nil {
		t.Fatal("expected merged tag limit error")
	}
	_, cfg, err := MergeAgentYAML(existing, AgentProvisionSpec{Tags: map[string]string{"k00": "updated"}}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tags) != 32 || cfg.Tags["k00"] != "updated" {
		t.Errorf("tags = %v", cfg.Tags)
	}
}

func TestMergeAgentYAMLInheritedRootAgentWrapper(t *testing.T) {
	existing := `defaults: &d
  agent:
    server_url: https://hub.example
    tls_min_version: "1.3"
<<: *d
`
	out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{EnableLogs: agentTestPtr(true)}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerURL != "https://hub.example" || cfg.TLSMinVersion != "1.3" || !cfg.LogsEnabled {
		t.Errorf("cfg = %+v", cfg)
	}
	text := string(out)
	for _, want := range []string{"server_url: https://hub.example", `tls_min_version: "1.3"`, "logs_enabled: true"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
}

func TestMergeAgentYAMLPreservesTagEnvExpressions(t *testing.T) {
	t.Setenv("VULNFROG_ENV_TAG", "prod")
	cases := map[string]string{
		"existing":   "tags:\n  env: ${VULNFROG_ENV_TAG}\n  team: sec\n",
		"inherited":  "defaults: &d\n  tags:\n    env: ${VULNFROG_ENV_TAG}\n    team: sec\nagent:\n  <<: *d\n",
		"tags merge": "defaults: &t\n  env: ${VULNFROG_ENV_TAG}\n  team: sec\nagent:\n  tags:\n    <<: *t\n",
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			out, cfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{Tags: map[string]string{"role": "web"}}, AgentMergeOptions{})
			if err != nil {
				t.Fatal(err)
			}
			text := string(out)
			if !strings.Contains(text, "${VULNFROG_ENV_TAG}") {
				t.Errorf("output expanded tag env expression:\n%s", text)
			}
			want := map[string]string{"env": "prod", "team": "sec", "role": "web"}
			if !reflect.DeepEqual(cfg.Tags, want) {
				t.Errorf("Tags = %v, want %v", cfg.Tags, want)
			}
		})
	}
}

func TestCloneYAMLNodeRejectsCycles(t *testing.T) {
	a := &yaml.Node{Kind: yaml.AliasNode}
	b := &yaml.Node{Kind: yaml.AliasNode}
	a.Alias, b.Alias = b, a
	if _, err := cloneYAMLNode(a, map[*yaml.Node]bool{}, 0); err == nil {
		t.Fatal("expected cyclic alias error")
	}
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = []*yaml.Node{m}
	if _, err := cloneYAMLNode(m, map[*yaml.Node]bool{}, 0); err == nil {
		t.Fatal("expected cyclic node error")
	}
}

func TestParseAndMergePropagateDeepMergeErrors(t *testing.T) {
	var b strings.Builder
	b.WriteString("m0: &m0\n  tls_paths:\n    - relative/cert.pem\n")
	for i := 1; i <= 66; i++ {
		fmt.Fprintf(&b, "m%d: &m%d\n  <<: *m%d\n", i, i, i-1)
	}
	b.WriteString("agent:\n  <<: *m66\n")
	raw := []byte(b.String())
	if _, err := ParseAgentConfigBytes(raw); err == nil {
		t.Fatal("ParseAgentConfigBytes suppressed depth error on deep merge chain")
	}
	var mb strings.Builder
	mb.WriteString("l0: &l0\n  enabled: false\n")
	for i := 1; i <= 66; i++ {
		fmt.Fprintf(&mb, "l%d: &l%d\n  <<: *l%d\n", i, i, i-1)
	}
	mb.WriteString("logs:\n  <<: *l66\n")
	if _, _, err := MergeAgentYAML([]byte(mb.String()), AgentProvisionSpec{EnableLogs: agentTestPtr(true)}, AgentMergeOptions{}); err == nil {
		t.Fatal("MergeAgentYAML suppressed depth error on nested merge chain")
	}
}

func TestAgentProvisionSpecAutoUpgradeValidation(t *testing.T) {
	spec := AgentProvisionSpec{
		AutoUpgrade:     agentTestPtr(true),
		AutoUpgradeWave: agentTestPtr(" Canary "),
		UpgradePubKey:   agentTestPtr("/etc/vulnfrog//release.pub"),
	}
	out, err := spec.Validate(AgentProvisionValidationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !*out.AutoUpgrade || *out.AutoUpgradeWave != "canary" || *out.UpgradePubKey != "/etc/vulnfrog/release.pub" {
		t.Errorf("validated = auto:%v wave:%q pubkey:%q", *out.AutoUpgrade, *out.AutoUpgradeWave, *out.UpgradePubKey)
	}

	badWaves := []string{"", "  ", "nightly"}
	for _, wave := range badWaves {
		if _, err := (AgentProvisionSpec{AutoUpgradeWave: agentTestPtr(wave)}).Validate(AgentProvisionValidationOptions{}); err == nil {
			t.Errorf("wave %q unexpectedly accepted", wave)
		}
	}
	badKeys := []string{"", "  ", "relative.pub", "/tmp/release.pub", "/home/u/release.pub", "/root/release.pub", "-----BEGIN PUBLIC KEY-----\nbad\n-----END PUBLIC KEY-----"}
	for _, key := range badKeys {
		if _, err := (AgentProvisionSpec{UpgradePubKey: agentTestPtr(key)}).Validate(AgentProvisionValidationOptions{}); err == nil {
			t.Errorf("pubkey %q unexpectedly accepted", key)
		}
	}
	_, pubPEM, _, err := keymaterial.GenerateP256KeyPair("provision")
	if err != nil {
		t.Fatal(err)
	}
	trimmedPEM := strings.TrimSpace(string(pubPEM))
	out, err = (AgentProvisionSpec{UpgradePubKey: agentTestPtr(" \n" + string(pubPEM) + " ")}).Validate(AgentProvisionValidationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if *out.UpgradePubKey != trimmedPEM {
		t.Errorf("validated inline PEM = %q", *out.UpgradePubKey)
	}
}

func TestMergeAndRenderAgentYAMLUpgradePolicy(t *testing.T) {
	_, pubPEM, _, err := keymaterial.GenerateP256KeyPair("provision-merge")
	if err != nil {
		t.Fatal(err)
	}
	trimmedPEM := strings.TrimSpace(string(pubPEM))
	spec := AgentProvisionSpec{
		AutoUpgrade:     agentTestPtr(true),
		AutoUpgradeWave: agentTestPtr("late"),
		UpgradePubKey:   agentTestPtr(trimmedPEM),
	}

	out, cfg, err := MergeAgentYAML([]byte("server_url: https://hub.example\n"), spec, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"auto_upgrade: true", "auto_upgrade_wave: late", "upgrade_pubkey: |-"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged YAML missing %q:\n%s", want, text)
		}
	}
	if !cfg.AutoUpgrade || cfg.AutoUpgradeWave != "late" || cfg.UpgradePubKey != trimmedPEM || !cfg.UpgradePubKeyConfigured {
		t.Errorf("merged cfg = auto:%v wave:%q pubkeyConfigured:%v", cfg.AutoUpgrade, cfg.AutoUpgradeWave, cfg.UpgradePubKeyConfigured)
	}

	rendered, err := RenderAgentYAMLFromSpec(AgentProvisionSpec{
		AutoUpgrade:     agentTestPtr(true),
		AutoUpgradeWave: agentTestPtr("canary"),
		UpgradePubKey:   agentTestPtr("/etc/vulnfrog/release.pub"),
	}, AgentProvisionValidationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	renderedCfg, err := ParseAgentConfigBytes(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if !renderedCfg.AutoUpgrade || renderedCfg.AutoUpgradeWave != "canary" || renderedCfg.UpgradePubKey != "/etc/vulnfrog/release.pub" || !renderedCfg.UpgradePubKeyConfigured {
		t.Errorf("rendered cfg = auto:%v wave:%q pubkey:%q configured:%v", renderedCfg.AutoUpgrade, renderedCfg.AutoUpgradeWave, renderedCfg.UpgradePubKey, renderedCfg.UpgradePubKeyConfigured)
	}

	existing := "auto_upgrade: true\nauto_upgrade_wave: canary\nupgrade_pubkey: /etc/vulnfrog/existing.pub\n"
	mergedOut, mergedCfg, err := MergeAgentYAML([]byte(existing), AgentProvisionSpec{EnableLogs: agentTestPtr(true)}, AgentMergeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mergedOut), "upgrade_pubkey: /etc/vulnfrog/existing.pub") {
		t.Errorf("existing pubkey not preserved:\n%s", mergedOut)
	}
	if !mergedCfg.AutoUpgrade || mergedCfg.AutoUpgradeWave != "canary" || mergedCfg.UpgradePubKey != "/etc/vulnfrog/existing.pub" || !mergedCfg.UpgradePubKeyConfigured {
		t.Errorf("preserved cfg = %+v", mergedCfg)
	}
}
