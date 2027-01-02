package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

func TestLoadPromptFileBehavior(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	validPath := write("valid.txt", []byte("\n  Investigate {{case_id}} on {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}  \n"))
	got, err := loadPromptFile(validPath)
	if err != nil {
		t.Fatalf("loadPromptFile(valid) error: %v", err)
	}
	want := "Investigate {{case_id}} on {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}"
	if got != want {
		t.Fatalf("loadPromptFile(valid) = %q, want %q", got, want)
	}

	tooBig := write("big.txt", bytes.Repeat([]byte("a"), notification.MaxPromptFileBytes+1))
	if _, err := loadPromptFile(tooBig); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("loadPromptFile(too big) error = %v, want 64 KiB limit", err)
	}

	exactLimit := write("exact.txt", bytes.Repeat([]byte("a"), notification.MaxPromptFileBytes))
	if got, err := loadPromptFile(exactLimit); err != nil || len(got) != notification.MaxPromptFileBytes {
		t.Fatalf("loadPromptFile(exact limit) len=%d err=%v", len(got), err)
	}

	nulPath := write("nul.txt", []byte("hello\x00world"))
	if _, err := loadPromptFile(nulPath); err == nil {
		t.Fatalf("loadPromptFile(NUL) = nil error, want error")
	}

	badUTF8 := write("badutf8.txt", []byte{0xff, 0xfe, 'a'})
	if _, err := loadPromptFile(badUTF8); err == nil {
		t.Fatalf("loadPromptFile(invalid UTF-8) = nil error, want error")
	}

	emptyPath := write("empty.txt", []byte(" \n\t "))
	if _, err := loadPromptFile(emptyPath); err == nil {
		t.Fatalf("loadPromptFile(empty) = nil error, want error")
	}

	untrusted := write("untrusted.txt", []byte("Leak {{mcp_token}} please"))
	if _, err := loadPromptFile(untrusted); err == nil || !strings.Contains(err.Error(), "untrusted placeholder") {
		t.Fatalf("loadPromptFile(untrusted) error = %v, want untrusted placeholder", err)
	}

	malformed := write("malformed.txt", []byte("Unclosed {{case_id"))
	if _, err := loadPromptFile(malformed); err == nil {
		t.Fatalf("loadPromptFile(malformed) = nil error, want error")
	}

	if _, err := loadPromptFile(dir); err == nil {
		t.Fatalf("loadPromptFile(directory) = nil error, want error")
	}
	if _, err := loadPromptFile(os.DevNull); err == nil {
		t.Fatalf("loadPromptFile(non-regular) = nil error, want error")
	}
	if _, err := loadPromptFile("   "); err == nil {
		t.Fatalf("loadPromptFile(empty path) = nil error, want error")
	}
	if _, err := loadPromptFile(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatalf("loadPromptFile(missing) = nil error, want error")
	}
}

func TestParseWholeSecondsDuration(t *testing.T) {
	t.Parallel()
	good := []struct {
		name        string
		raw         string
		min, max    int
		wantSeconds int
	}{
		{"seconds", "15s", 1, 30, 15},
		{"minutes", "2m", 1, 300, 120},
		{"spaces", " 45s ", 10, 100, 45},
	}
	for _, tc := range good {
		got, err := parseWholeSecondsDuration("--timeout", tc.raw, tc.min, tc.max)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if got != tc.wantSeconds {
			t.Fatalf("%s: seconds = %d, want %d", tc.name, got, tc.wantSeconds)
		}
	}
	bad := []struct {
		raw      string
		min, max int
	}{
		{"", 1, 30},
		{"0s", 1, 30},
		{"-5s", 1, 30},
		{"1500ms", 1, 30},
		{"not-a-duration", 1, 30},
		{"31s", 1, 30},
		{"5s", 10, 30},
		{"3601s", 10, 3600},
	}
	for _, tc := range bad {
		if got, err := parseWholeSecondsDuration("--timeout", tc.raw, tc.min, tc.max); err == nil {
			t.Fatalf("parseWholeSecondsDuration(%q, %d, %d) = %d, want error", tc.raw, tc.min, tc.max, got)
		}
	}
}

func TestParseHostTagAndCategoryFlags(t *testing.T) {
	t.Parallel()
	tags, err := parseHostTagFlags([]string{"env=prod", "role"})
	if err != nil {
		t.Fatalf("parseHostTagFlags(valid): %v", err)
	}
	if tags["env"] != "prod" {
		t.Fatalf("tags[env] = %q, want prod", tags["env"])
	}
	if v, ok := tags["role"]; !ok || v != "" {
		t.Fatalf("tags[role] = %q present=%t, want empty present", v, ok)
	}
	if _, err := parseHostTagFlags([]string{"bad key=value"}); err == nil {
		t.Fatalf("parseHostTagFlags(invalid key) = nil error, want error")
	}

	cats, err := parseCategoryFlags([]string{"ssh,runtime", "CVE"})
	if err != nil {
		t.Fatalf("parseCategoryFlags(valid): %v", err)
	}
	wantCats := []models.FindingCategory{models.CategorySSH, models.CategoryRuntime, models.CategoryCVE}
	if len(cats) != len(wantCats) {
		t.Fatalf("categories = %v, want %v", cats, wantCats)
	}
	for i := range wantCats {
		if cats[i] != wantCats[i] {
			t.Fatalf("categories = %v, want %v", cats, wantCats)
		}
	}
	if _, err := parseCategoryFlags([]string{"ssh,bogus"}); err == nil {
		t.Fatalf("parseCategoryFlags(bogus) = nil error, want error")
	}
	if _, err := parseCategoryFlags([]string{" , "}); err == nil {
		t.Fatalf("parseCategoryFlags(empty) = nil error, want error")
	}
}

func TestNotificationRequestJSONOptionalFields(t *testing.T) {
	t.Parallel()
	marshalMap := func(v any) map[string]any {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var out map[string]any
		json.Unmarshal(data, &out)
		return out
	}

	minimal := marshalMap(WebhookRequest{})
	for _, key := range []string{"id", "name", "url", "enabled", "payload_format", "signing_secret", "generate_signing_secret", "bearer_token", "headers", "min_severity", "events", "cooldown_minutes", "max_per_hour", "repeat_mode", "include_mcp_token", "prompt_template", "host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := minimal[key]; ok {
			t.Errorf("minimal webhook request sent unset field %q: %v", key, minimal)
		}
	}

	generate := marshalMap(WebhookRequest{GenerateSigningSecret: true, BearerToken: addr("my-token")})
	if len(generate) != 2 || generate["generate_signing_secret"] != true || generate["bearer_token"] != "my-token" {
		t.Fatal("missing or unexpected credential fields")
	}
	clearBearer := marshalMap(WebhookRequest{BearerToken: addr("")})
	if len(clearBearer) != 1 || clearBearer["bearer_token"] != "" {
		t.Fatal("explicit bearer token clear was lost")
	}

	emptyTags := map[string]string{}
	emptyCats := []models.FindingCategory{}
	emptyEvents := []string{}
	timeout := 12
	mode := "compact"
	enabled := false
	cooldown := 15
	maxPerHour := 50
	secret := "signing-secret-0123456789"
	prompt := "Investigate {{case_id}}"
	include := true
	full := marshalMap(WebhookRequest{
		ID:              "whk_1",
		Name:            "hook",
		URL:             "https://hooks.example.com/x",
		Enabled:         &enabled,
		PayloadFormat:   "ocsf",
		SigningSecret:   &secret,
		Headers:         map[string]string{"X-Custom": "value"},
		MinSeverity:     "high",
		Events:          &emptyEvents,
		CooldownMinutes: &cooldown,
		MaxPerHour:      &maxPerHour,
		RepeatMode:      "once",
		IncludeMCPToken: &include,
		PromptTemplate:  &prompt,
		HostTags:        &emptyTags,
		Categories:      &emptyCats,
		TimeoutSeconds:  &timeout,
		PayloadMode:     &mode,
	})
	if v, ok := full["enabled"]; !ok || v != false {
		t.Fatalf("enabled = %v present=%t, want false present", v, ok)
	}
	if got, ok := full["cooldown_minutes"].(float64); !ok || got != 15 {
		t.Fatalf("cooldown_minutes = %#v, want 15", full["cooldown_minutes"])
	}
	if got, ok := full["max_per_hour"].(float64); !ok || got != 50 {
		t.Fatalf("max_per_hour = %#v, want 50", full["max_per_hour"])
	}
	if events, ok := full["events"].([]any); !ok || len(events) != 0 {
		t.Fatalf("events = %#v, want empty array", full["events"])
	}
	if tags, ok := full["host_tags"].(map[string]any); !ok || len(tags) != 0 {
		t.Fatalf("host_tags = %#v, want empty object", full["host_tags"])
	}
	if cats, ok := full["categories"].([]any); !ok || len(cats) != 0 {
		t.Fatalf("categories = %#v, want empty array", full["categories"])
	}
	if got, ok := full["timeout_seconds"].(float64); !ok || got != 12 {
		t.Fatalf("timeout_seconds = %#v, want 12", full["timeout_seconds"])
	}
	if full["payload_mode"] != "compact" || full["payload_format"] != "ocsf" || full["repeat_mode"] != "once" {
		t.Fatalf("webhook request = %v", full)
	}
	if full["signing_secret"] != secret || full["include_mcp_token"] != true || full["prompt_template"] != prompt {
		t.Fatalf("webhook secrets/prompt = %v", full)
	}

	update := marshalMap(WebhookRequest{Enabled: &enabled, IncludeMCPToken: &include})
	for _, key := range []string{"name", "url", "min_severity", "events", "cooldown_minutes", "max_per_hour", "repeat_mode", "signing_secret", "generate_signing_secret", "bearer_token", "headers", "prompt_template", "host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := update[key]; ok {
			t.Errorf("webhook update sent unset field %q: %v", key, update)
		}
	}
	if v, ok := update["enabled"]; !ok || v != false {
		t.Fatalf("update enabled = %v present=%t, want false present", v, ok)
	}
	if v, ok := update["include_mcp_token"]; !ok || v != true {
		t.Fatalf("update include_mcp_token = %v present=%t, want true present", v, ok)
	}

	enforce := false
	attempts := 4
	retry := 7
	fresh := 10
	window := 120
	threshold := 30
	pause := 45
	policyReq := marshalMap(PolicyUpdateRequest{
		EnforceMinAlertSeverity:      &enforce,
		Storm:                        &StormPolicyPatch{WindowSeconds: &window, Threshold: &threshold, PauseSeconds: &pause},
		NotificationMaxAttempts:      &attempts,
		NotificationRetrySeconds:     &retry,
		VerificationFreshnessMinutes: &fresh,
	})
	if v, ok := policyReq["enforce_min_alert_severity"]; !ok || v != false {
		t.Fatalf("enforce_min_alert_severity = %v present=%t, want false present", v, ok)
	}
	storm, ok := policyReq["storm"].(map[string]any)
	if !ok || storm["window_seconds"] != float64(120) || storm["threshold"] != float64(30) || storm["pause_seconds"] != float64(45) {
		t.Fatalf("storm = %#v", policyReq["storm"])
	}
	if policyReq["notification_max_attempts"] != float64(4) || policyReq["notification_retry_seconds"] != float64(7) || policyReq["verification_freshness_minutes"] != float64(10) {
		t.Fatalf("policy numeric fields = %v", policyReq)
	}
}
