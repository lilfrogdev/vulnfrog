package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type policyE2EHarness struct {
	app    *cliApp
	out    bytes.Buffer
	errOut bytes.Buffer
	base   []string
	store  *sqlite.SQLiteStore
}

func newPolicyE2EHarness(t *testing.T) *policyE2EHarness {
	t.Helper()
	st := testdb.OpenMemory(t, cliTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	ctx := context.Background()
	seedCLIAdminUser(t, st, models.DefaultWorkspaceID)
	_, rawKey, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "policy-e2e", []string{auth.ScopeRead, auth.ScopeWrite}, nil)
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	server := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
		DisableOutboxWorkers:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	h := &policyE2EHarness{
		store: st,
		base:  []string{"--url", ts.URL, "--key", rawKey},
	}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	return h
}

func (h *policyE2EHarness) run(args ...string) (int, string, string) {
	h.out.Reset()
	h.errOut.Reset()
	full := append(args, h.base...)
	code := h.app.run(full)
	return code, h.out.String(), h.errOut.String()
}

func (h *policyE2EHarness) storedCanaryPaths(t *testing.T) []string {
	t.Helper()
	policy, err := h.store.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("load stored policy: %v", err)
	}
	return policy.CanaryPaths
}

func decodePolicyJSON(t *testing.T, out string) models.Policy {
	t.Helper()
	var resp struct {
		Policy models.Policy `json:"policy"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode policy JSON: %v\n%s", err, out)
	}
	return resp.Policy
}

func requireCanaryPaths(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("canary paths = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("canary paths = %#v, want %#v", got, want)
		}
	}
}

func TestPolicyCanaryPathsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	want := []string{"/etc/secret", "/root/trap"}

	code, out, errOut := h.run("policy", "set", "--canary-path", "/etc/secret", "--canary-path", "/root/trap")
	if code != 0 {
		t.Fatalf("set exit = %d, stderr = %s", code, errOut)
	}
	if !strings.Contains(out, "Policy updated") || !strings.Contains(out, "Canary paths:") {
		t.Fatalf("set output missing update confirmation:\n%s", out)
	}
	requireCanaryPaths(t, h.storedCanaryPaths(t), want)

	code, out, errOut = h.run("policy", "get")
	if code != 0 {
		t.Fatalf("get exit = %d, stderr = %s", code, errOut)
	}
	if !strings.Contains(out, "/etc/secret") || !strings.Contains(out, "/root/trap") {
		t.Fatalf("get output missing canary paths:\n%s", out)
	}

	code, out, errOut = h.run("policy", "set", "--canary-paths", "/etc/secret,/root/trap", "--json")
	if code != 0 {
		t.Fatalf("set --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, want)
	requireCanaryPaths(t, h.storedCanaryPaths(t), want)

	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, want)

	wantCSV := []string{"/etc/one", "/etc/two"}
	code, out, errOut = h.run("policy", "set", "--canary-path", "/etc/one,/etc/two")
	if code != 0 {
		t.Fatalf("set comma --canary-path exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, h.storedCanaryPaths(t), wantCSV)
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, wantCSV)

	code, _, errOut = h.run("policy", "set", "--canary-paths", "")
	if code != 0 {
		t.Fatalf("clear exit = %d, stderr = %s", code, errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("stored canary paths after clear = %#v, want empty", got)
	}
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json after clear exit = %d, stderr = %s", code, errOut)
	}
	cleared := decodePolicyJSON(t, out).CanaryPaths
	if cleared == nil || len(cleared) != 0 {
		t.Fatalf("get --json after clear canary_paths = %#v, want empty array:\n%s", cleared, out)
	}

	code, _, errOut = h.run("policy", "--canary-path", "/etc/secret")
	if code != 2 {
		t.Fatalf("policy --canary-path exit = %d, want 2; stderr = %s", code, errOut)
	}
	if !strings.Contains(errOut, "policy update flags require 'vulnfrog policy set'") {
		t.Fatalf("policy --canary-path stderr = %q", errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("policy --canary-path mutated stored canary paths: %#v", got)
	}

	saved := []string{"/etc/saved"}
	code, _, errOut = h.run("policy", "set", "--canary-path", "/etc/saved")
	if code != 0 {
		t.Fatalf("set saved exit = %d, stderr = %s", code, errOut)
	}
	for _, bad := range []string{"relative/path", "C:/Program Files/Git/etc/secret"} {
		code, _, errOut = h.run("policy", "set", "--canary-path", bad)
		if code != 2 {
			t.Fatalf("invalid canary path %q exit = %d, want 2; stderr = %s", bad, code, errOut)
		}
		requireCanaryPaths(t, h.storedCanaryPaths(t), saved)
	}
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("final get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, saved)

	code, _, errOut = h.run("policy", "set", "--canary-path", "")
	if code != 0 {
		t.Fatalf("clear via --canary-path empty exit = %d, stderr = %s", code, errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("stored canary paths after --canary-path clear = %#v, want empty", got)
	}
}

func (h *policyE2EHarness) storedPolicy(t *testing.T) *models.Policy {
	t.Helper()
	policy, err := h.store.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("load stored policy: %v", err)
	}
	return policy
}

func (h *policyE2EHarness) storedWebhooks(t *testing.T) []models.Webhook {
	t.Helper()
	webhooks, err := h.store.ListWebhooks(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list stored webhooks: %v", err)
	}
	return webhooks
}

func writePromptFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prompt.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write prompt file: %v", err)
	}
	return p
}

func findWebhook(t *testing.T, webhooks []models.Webhook, id string) models.Webhook {
	t.Helper()
	for _, wh := range webhooks {
		if wh.ID == id {
			return wh
		}
	}
	t.Fatalf("webhook %s not found in %#v", id, webhooks)
	return models.Webhook{}
}

func TestWebhookRoutingOptionsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)

	code, out, errOut := h.run("webhooks", "add",
		"--name", "Hook", "--url", "https://hooks.example.com/x",
		"--format", "compact", "--min-severity", "medium", "--secret", "sig-secret-0123456789",
		"--header", "X-Custom=value",
		"--host-tag", "env=prod", "--host-tag", "role",
		"--category", "ssh", "--category", "cve",
		"--cooldown", "15", "--max-per-hour", "25", "--repeat-mode", "once",
		"--events", "case.opened,case.verified",
		"--timeout", "12s", "--payload-mode", "compact", "--disabled", "--json")
	if code != 0 {
		t.Fatalf("create webhook exit = %d, stderr = %s", code, errOut)
	}
	var created struct {
		Webhook models.Webhook `json:"webhook"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("decode webhook JSON: %v\n%s", err, out)
	}
	hookID := created.Webhook.ID
	hook := findWebhook(t, h.storedWebhooks(t), hookID)
	if hook.Name != "Hook" || hook.Enabled || hook.MinSeverity != models.SeverityMedium || hook.PayloadFormat != models.WebhookFormatCompact {
		t.Fatalf("stored webhook = %+v", hook)
	}
	if hook.CooldownMinutes != 15 || hook.MaxPerHour != 25 || hook.RepeatMode != models.WebhookRepeatOnce {
		t.Fatalf("stored webhook controls = cooldown %d max %d repeat %q", hook.CooldownMinutes, hook.MaxPerHour, hook.RepeatMode)
	}
	if len(hook.Events) != 2 || hook.Events[0] != models.WebhookEventCaseOpened || hook.Events[1] != models.WebhookEventCaseVerified {
		t.Fatalf("stored webhook events = %#v", hook.Events)
	}
	if hook.SigningSecret != "sig-secret-0123456789" || hook.Headers["X-Custom"] != "value" {
		t.Fatalf("stored webhook secrets = secret %q headers %#v", hook.SigningSecret, hook.Headers)
	}
	if len(hook.RouteOptions.HostTags) != 2 || hook.RouteOptions.HostTags["env"] != "prod" || hook.RouteOptions.HostTags["role"] != "" {
		t.Fatalf("webhook host tags = %#v", hook.RouteOptions.HostTags)
	}
	if len(hook.RouteOptions.Categories) != 2 || hook.RouteOptions.Categories[0] != models.CategorySSH || hook.RouteOptions.Categories[1] != models.CategoryCVE {
		t.Fatalf("webhook categories = %#v", hook.RouteOptions.Categories)
	}
	if hook.RouteOptions.TimeoutSeconds == nil || *hook.RouteOptions.TimeoutSeconds != 12 || hook.RouteOptions.PayloadMode != "compact" {
		t.Fatalf("webhook route = %+v", hook.RouteOptions)
	}

	code, _, errOut = h.run("webhooks", "update", hookID, "--timeout", "25s", "--enabled=false", "--json")
	if code != 0 {
		t.Fatalf("update webhook exit = %d, stderr = %s", code, errOut)
	}
	hook = findWebhook(t, h.storedWebhooks(t), hookID)
	if hook.Enabled || hook.RouteOptions.TimeoutSeconds == nil || *hook.RouteOptions.TimeoutSeconds != 25 {
		t.Fatalf("updated webhook = %+v route=%+v", hook, hook.RouteOptions)
	}
	if hook.Name != "Hook" || hook.PayloadFormat != models.WebhookFormatCompact || hook.CooldownMinutes != 15 ||
		hook.MaxPerHour != 25 || hook.RepeatMode != models.WebhookRepeatOnce || hook.SigningSecret != "sig-secret-0123456789" ||
		hook.RouteOptions.PayloadMode != "compact" || len(hook.Events) != 2 || len(hook.RouteOptions.HostTags) != 2 ||
		len(hook.RouteOptions.Categories) != 2 {
		t.Fatalf("update mutated omitted fields: %+v", hook)
	}

	code, _, errOut = h.run("webhooks", "update", hookID, "--clear-host-tags", "--clear-categories", "--json")
	if code != 0 {
		t.Fatalf("clear webhook routing exit = %d, stderr = %s", code, errOut)
	}
	hook = findWebhook(t, h.storedWebhooks(t), hookID)
	if len(hook.RouteOptions.HostTags) != 0 || len(hook.RouteOptions.Categories) != 0 {
		t.Fatalf("cleared routing = tags %#v categories %#v", hook.RouteOptions.HostTags, hook.RouteOptions.Categories)
	}
	if hook.Name != "Hook" || hook.RouteOptions.PayloadMode != "compact" || hook.RouteOptions.TimeoutSeconds == nil || *hook.RouteOptions.TimeoutSeconds != 25 {
		t.Fatalf("clear mutated omitted fields: %+v", hook)
	}

	code, _, errOut = h.run("webhooks", "update", hookID, "--host-tag", "team=core", "--category", "logs", "--cooldown", "30", "--json")
	if code != 0 {
		t.Fatalf("re-add webhook routing exit = %d, stderr = %s", code, errOut)
	}
	hook = findWebhook(t, h.storedWebhooks(t), hookID)
	if hook.RouteOptions.HostTags["team"] != "core" || len(hook.RouteOptions.Categories) != 1 || hook.RouteOptions.Categories[0] != models.CategoryLogs || hook.CooldownMinutes != 30 {
		t.Fatalf("re-added routing = %+v", hook.RouteOptions)
	}
}

func TestWebhookPromptFileAndControlsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	promptPath := writePromptFile(t, "Case {{case_id}} at {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}")
	promptText := "Case {{case_id}} at {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}"

	code, out, errOut := h.run("webhooks", "add",
		"--name", "hook", "--url", "https://hooks.example.com/vulnfrog",
		"--secret", "sig-secret-0123456789",
		"--events", "runtime.alert,finding.critical",
		"--cooldown", "20", "--max-per-hour", "4", "--min-severity", "high",
		"--host-tag", "env=prod", "--category", "ssh",
		"--timeout", "15s", "--payload-mode", "compact",
		"--prompt-file", promptPath, "--json")
	if code != 0 {
		t.Fatalf("create webhook exit = %d, stderr = %s", code, errOut)
	}
	var created struct {
		Webhook models.Webhook `json:"webhook"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("decode webhook JSON: %v\n%s", err, out)
	}
	hookID := created.Webhook.ID
	wh := findWebhook(t, h.storedWebhooks(t), hookID)
	if wh.PromptTemplate != promptText || wh.SigningSecret != "sig-secret-0123456789" {
		t.Fatalf("stored webhook prompt/secrets = %q %q", wh.PromptTemplate, wh.SigningSecret)
	}
	if strings.Contains(wh.PromptTemplate, promptPath) {
		t.Fatalf("webhook prompt leaked file path %q", promptPath)
	}

	newPromptPath := writePromptFile(t, "Updated {{case_id}} {{event}}")
	code, _, errOut = h.run("webhooks", "update", hookID,
		"--prompt-file", newPromptPath, "--repeat-mode", "once", "--include-mcp-token=true", "--json")
	if code != 0 {
		t.Fatalf("update webhook prompt exit = %d, stderr = %s", code, errOut)
	}
	wh = findWebhook(t, h.storedWebhooks(t), hookID)
	if wh.PromptTemplate != "Updated {{case_id}} {{event}}" || wh.RepeatMode != models.WebhookRepeatOnce || !wh.IncludeMCPToken {
		t.Fatalf("updated webhook = prompt %q repeat %q mcp %t", wh.PromptTemplate, wh.RepeatMode, wh.IncludeMCPToken)
	}
	if wh.Name != "hook" || wh.SigningSecret != "sig-secret-0123456789" || wh.CooldownMinutes != 20 || wh.MaxPerHour != 4 ||
		len(wh.Events) != 2 || len(wh.RouteOptions.HostTags) != 1 || len(wh.RouteOptions.Categories) != 1 {
		t.Fatalf("prompt update mutated omitted fields: %+v", wh)
	}
}

func TestPolicyNotificationOptionsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)

	code, out, errOut := h.run("policy", "set",
		"--enforce-min-alert-severity",
		"--storm-window", "120s", "--storm-threshold", "30", "--storm-pause", "45s",
		"--notification-max-attempts", "4", "--notification-retry-seconds", "7",
		"--verification-freshness-minutes", "10", "--json")
	if code != 0 {
		t.Fatalf("policy set options exit = %d, stderr = %s", code, errOut)
	}
	policy := decodePolicyJSON(t, out)
	if !policy.EnforceMinAlertSeverity {
		t.Fatalf("enforce_min_alert_severity = false, want true")
	}
	if policy.Storm == nil || policy.Storm.WindowSeconds != 120 || policy.Storm.Threshold != 30 || policy.Storm.PauseSeconds != 45 {
		t.Fatalf("storm = %+v, want 120/30/45", policy.Storm)
	}
	if policy.NotificationMaxAttempts == nil || *policy.NotificationMaxAttempts != 4 {
		t.Fatalf("notification_max_attempts = %v, want 4", policy.NotificationMaxAttempts)
	}
	if policy.NotificationRetrySeconds == nil || *policy.NotificationRetrySeconds != 7 {
		t.Fatalf("notification_retry_seconds = %v, want 7", policy.NotificationRetrySeconds)
	}
	if policy.VerificationFreshnessMinutes == nil || *policy.VerificationFreshnessMinutes != 10 {
		t.Fatalf("verification_freshness_minutes = %v, want 10", policy.VerificationFreshnessMinutes)
	}
	stored := h.storedPolicy(t)
	if !stored.EnforceMinAlertSeverity || stored.Storm == nil || stored.Storm.WindowSeconds != 120 ||
		stored.NotificationMaxAttempts == nil || *stored.NotificationMaxAttempts != 4 ||
		stored.NotificationRetrySeconds == nil || *stored.NotificationRetrySeconds != 7 ||
		stored.VerificationFreshnessMinutes == nil || *stored.VerificationFreshnessMinutes != 10 {
		t.Fatalf("stored policy = %+v", stored)
	}

	code, out, errOut = h.run("policy", "get")
	if code != 0 {
		t.Fatalf("policy get exit = %d, stderr = %s", code, errOut)
	}
	for _, want := range []string{"Enforce min alert severity: yes", "Storm", "120s", "30", "45s", "Notification max attempts: 4", "Notification retry:   7s", "Verification freshness: 600s"} {
		if !strings.Contains(out, want) {
			t.Fatalf("policy get output missing %q:\n%s", want, out)
		}
	}

	code, out, errOut = h.run("policy", "set", "--storm-threshold", "40", "--json")
	if code != 0 {
		t.Fatalf("partial storm update exit = %d, stderr = %s", code, errOut)
	}
	policy = decodePolicyJSON(t, out)
	if policy.Storm == nil || policy.Storm.WindowSeconds != 120 || policy.Storm.Threshold != 40 || policy.Storm.PauseSeconds != 45 {
		t.Fatalf("partial storm update = %+v, want 120/40/45", policy.Storm)
	}

	code, out, errOut = h.run("policy", "set", "--enforce-min-alert-severity=false", "--json")
	if code != 0 {
		t.Fatalf("disable enforce-min-alert-severity exit = %d, stderr = %s", code, errOut)
	}
	if decodePolicyJSON(t, out).EnforceMinAlertSeverity {
		t.Fatalf("enforce_min_alert_severity = true after explicit false")
	}
	if h.storedPolicy(t).EnforceMinAlertSeverity {
		t.Fatalf("stored enforce_min_alert_severity = true after explicit false")
	}

	promptPath := writePromptFile(t, "Run {{case_id}} for {{resource_uri}}")
	code, out, errOut = h.run("policy", "set", "--prompt-file", promptPath, "--json")
	if code != 0 {
		t.Fatalf("policy set prompt-file exit = %d, stderr = %s", code, errOut)
	}
	if got := decodePolicyJSON(t, out).DefaultTriagePrompt; got != "Run {{case_id}} for {{resource_uri}}" {
		t.Fatalf("default_triage_prompt = %q", got)
	}
	storedPrompt := h.storedPolicy(t).DefaultTriagePrompt
	if storedPrompt != "Run {{case_id}} for {{resource_uri}}" || strings.Contains(storedPrompt, promptPath) {
		t.Fatalf("stored default_triage_prompt = %q (path %q)", storedPrompt, promptPath)
	}

	code, _, errOut = h.run("policy", "set", "--default-triage-prompt", "inline", "--prompt-file", promptPath)
	if code != 2 {
		t.Fatalf("prompt flag mutual exclusion exit = %d, want 2; stderr = %s", code, errOut)
	}
	if got := h.storedPolicy(t).DefaultTriagePrompt; got != "Run {{case_id}} for {{resource_uri}}" {
		t.Fatalf("mutual exclusion mutated prompt to %q", got)
	}

	badPromptPath := writePromptFile(t, "Leak {{mcp_token}}")
	code, _, errOut = h.run("policy", "set", "--prompt-file", badPromptPath)
	if code != 2 {
		t.Fatalf("untrusted prompt file exit = %d, want 2; stderr = %s", code, errOut)
	}
	if got := h.storedPolicy(t).DefaultTriagePrompt; got != "Run {{case_id}} for {{resource_uri}}" {
		t.Fatalf("invalid prompt file mutated prompt to %q", got)
	}

	before := h.storedPolicy(t)
	badPolicySets := [][]string{
		{"policy", "set", "--verification-freshness-minutes", "20"},
		{"policy", "set", "--notification-max-attempts", "11"},
		{"policy", "set", "--notification-retry-seconds", "0"},
		{"policy", "set", "--storm-window", "5s"},
		{"policy", "set", "--storm-threshold", "1"},
		{"policy", "set", "--storm-pause", "5s"},
		{"policy", "set", "--prompt-file", filepath.Join(t.TempDir(), "missing.txt")},
	}
	for _, args := range badPolicySets {
		code, _, errOut = h.run(args...)
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2; stderr = %s", args, code, errOut)
		}
	}
	after := h.storedPolicy(t)
	if after.EnforceMinAlertSeverity != before.EnforceMinAlertSeverity ||
		after.Storm == nil || before.Storm == nil || *after.Storm != *before.Storm ||
		after.DefaultTriagePrompt != before.DefaultTriagePrompt ||
		(after.NotificationMaxAttempts == nil) != (before.NotificationMaxAttempts == nil) ||
		(after.NotificationRetrySeconds == nil) != (before.NotificationRetrySeconds == nil) ||
		(after.VerificationFreshnessMinutes == nil) != (before.VerificationFreshnessMinutes == nil) {
		t.Fatalf("invalid policy sets mutated stored policy: before=%+v after=%+v", before, after)
	}
}

func writeScanExceptionsTestFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "exceptions.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write exceptions file: %v", err)
	}
	return p
}

func TestPolicyCustomizationFlagsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	exFile := writeScanExceptionsTestFile(t, "exceptions:\n  - id: EX-1\n    rule_id: CVE-2026-0001\n    package_name: openssl\n    ecosystem: rpm\n    reason: risk accepted\n    expires_at: "+expires.Format(time.RFC3339)+"\n")
	code, out, errOut := h.run("policy", "set",
		"--scan-fail-on", " Medium ", "--scan-fail-on-kev", "--scan-fail-on-unknown=false", "--scan-exceptions-file", exFile,
		"--sla-kev-days", "5", "--sla-critical-days", "10", "--sla-high-days", "12", "--sla-medium-days", "20", "--sla-low-days", "30", "--sla-due-soon-days", "2",
		"--additional-sensitive-port", "8888,5432", "--additional-sensitive-port", "8888",
		"--ssh-failed-threshold", "4", "--ssh-quiet-hours", "6", "--require-suppression-reason", "--max-suppression-hours", "24", "--json")
	if code != 0 {
		t.Fatalf("policy set flags exit=%d stderr=%s", code, errOut)
	}
	p := decodePolicyJSON(t, out)
	if p.ScanGate == nil || p.ScanGate.FailOn != models.SeverityMedium || !p.ScanGate.FailOnKEV || p.ScanGate.FailOnUnknown || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("scan_gate = %+v", p.ScanGate)
	}
	if ex := p.ScanGate.Exceptions[0]; ex.ID != "EX-1" || ex.RuleID != "CVE-2026-0001" || ex.PackageName != "openssl" || ex.Ecosystem != "rpm" || ex.Reason != "risk accepted" || !ex.ExpiresAt.Equal(expires) {
		t.Fatalf("scan exception = %+v, want expires %v", ex, expires)
	}
	if p.SLADays == nil || *p.SLADays != (models.SLAPolicy{KEV: 5, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 2}) {
		t.Fatalf("sla_days = %+v", p.SLADays)
	}
	if len(p.AdditionalSensitivePorts) != 2 || p.AdditionalSensitivePorts[0] != 5432 || p.AdditionalSensitivePorts[1] != 8888 {
		t.Fatalf("additional_sensitive_ports = %v", p.AdditionalSensitivePorts)
	}
	if p.SSHFailedThreshold == nil || *p.SSHFailedThreshold != 4 || p.SSHQuietHours == nil || *p.SSHQuietHours != 6 || !p.RequireSuppressionReason || p.MaxSuppressionHours == nil || *p.MaxSuppressionHours != 24 {
		t.Fatalf("customization policy options = %+v", p.PolicyOptions)
	}
	stored := h.storedPolicy(t)
	if stored.ScanGate == nil || stored.SLADays == nil || stored.SSHFailedThreshold == nil || *stored.SSHFailedThreshold != 4 || !stored.RequireSuppressionReason || stored.MaxSuppressionHours == nil || *stored.MaxSuppressionHours != 24 {
		t.Fatalf("stored policy = %+v", stored)
	}

	code, out, errOut = h.run("policy", "set", "--sla-high-days", "15", "--scan-fail-on", "low", "--json")
	if code != 0 {
		t.Fatalf("partial policy set exit=%d stderr=%s", code, errOut)
	}
	p = decodePolicyJSON(t, out)
	if p.SLADays == nil || p.SLADays.High != 15 || p.SLADays.KEV != 5 || p.SLADays.DueSoon != 2 || p.ScanGate == nil || p.ScanGate.FailOn != models.SeverityLow || !p.ScanGate.FailOnKEV || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("partial policy set clobbered fields: %+v", p)
	}

	listFile := writeScanExceptionsTestFile(t, "- id: EX-2\n  rule_id: CVE-2026-0002\n  package_name: curl\n  ecosystem: deb\n  reason: mitigated\n  expires_at: "+expires.Add(time.Hour).Format(time.RFC3339)+"\n")
	code, out, errOut = h.run("policy", "set", "--scan-exceptions-file", listFile, "--json")
	if code != 0 {
		t.Fatalf("list exceptions file exit=%d stderr=%s", code, errOut)
	}
	p = decodePolicyJSON(t, out)
	if p.ScanGate == nil || len(p.ScanGate.Exceptions) != 1 || p.ScanGate.Exceptions[0].ID != "EX-2" {
		t.Fatalf("list exceptions update = %+v", p.ScanGate)
	}

	emptyFile := writeScanExceptionsTestFile(t, "exceptions: []\n")
	code, out, errOut = h.run("policy", "set", "--scan-exceptions-file", emptyFile, "--additional-sensitive-port", "", "--json")
	if code != 0 {
		t.Fatalf("clear flags exit=%d stderr=%s", code, errOut)
	}
	p = decodePolicyJSON(t, out)
	if p.ScanGate == nil || len(p.ScanGate.Exceptions) != 0 || len(p.AdditionalSensitivePorts) != 0 {
		t.Fatalf("clear flags result = scan_gate %+v ports %v", p.ScanGate, p.AdditionalSensitivePorts)
	}

	code, out, errOut = h.run("policy", "get")
	if code != 0 {
		t.Fatalf("policy get exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"Scan gate:", "fail_on=low", "SLA days:", "Additional sensitive ports:", "SSH failed threshold: 4", "SSH quiet hours: 6h", "Require suppression reason: yes", "Max suppression hours: 24"} {
		if !strings.Contains(out, want) {
			t.Fatalf("policy get output missing %q:\n%s", want, out)
		}
	}

	before := h.storedPolicy(t)
	badEx := writeScanExceptionsTestFile(t, "- id: EX-OLD\n  rule_id: CVE-2026-0001\n  package_name: openssl\n  ecosystem: rpm\n  reason: old\n  expires_at: "+time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)+"\n")
	unknownEx := writeScanExceptionsTestFile(t, "- id: EX-UNK\n  rule_id: CVE-2026-0001\n  package_name: openssl\n  ecosystem: rpm\n  reason: ok\n  expires_at: "+expires.Format(time.RFC3339)+"\n  bogus: true\n")
	oversizeEx := writeScanExceptionsTestFile(t, strings.Repeat("a", (64<<10)+1))
	badSets := [][]string{
		{"policy", "set", "--scan-fail-on", "extreme"},
		{"policy", "set", "--scan-exceptions-file", badEx},
		{"policy", "set", "--scan-exceptions-file", unknownEx},
		{"policy", "set", "--scan-exceptions-file", oversizeEx},
		{"policy", "set", "--sla-kev-days", "0"},
		{"policy", "set", "--sla-due-soon-days", "366"},
		{"policy", "set", "--additional-sensitive-port", "70000"},
		{"policy", "set", "--additional-sensitive-port", "notaport"},
		{"policy", "set", "--ssh-failed-threshold", "0"},
		{"policy", "set", "--ssh-quiet-hours", "169"},
		{"policy", "set", "--max-suppression-hours", "8761"},
	}
	for _, args := range badSets {
		code, _, errOut = h.run(args...)
		if code != 2 || strings.TrimSpace(errOut) == "" {
			t.Fatalf("%v exit=%d stderr=%q", args, code, errOut)
		}
	}
	after := h.storedPolicy(t)
	if !reflect.DeepEqual(before.ScanGate, after.ScanGate) || !reflect.DeepEqual(before.SLADays, after.SLADays) || !reflect.DeepEqual(before.AdditionalSensitivePorts, after.AdditionalSensitivePorts) ||
		(before.SSHFailedThreshold == nil) != (after.SSHFailedThreshold == nil) || *before.SSHFailedThreshold != *after.SSHFailedThreshold ||
		(before.SSHQuietHours == nil) != (after.SSHQuietHours == nil) || *before.SSHQuietHours != *after.SSHQuietHours ||
		before.RequireSuppressionReason != after.RequireSuppressionReason || (before.MaxSuppressionHours == nil) != (after.MaxSuppressionHours == nil) || *before.MaxSuppressionHours != *after.MaxSuppressionHours {
		t.Fatalf("invalid policy sets mutated stored policy: before=%+v after=%+v", before, after)
	}

	code, _, errOut = h.run("policy", "--scan-fail-on", "medium")
	if code != 2 || !strings.Contains(errOut, "policy update flags require 'vulnfrog policy set'") {
		t.Fatalf("policy get with update flag exit=%d stderr=%s", code, errOut)
	}
}

func TestCompliancePOAMColumnsIncludeVerifiedE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	code, out, errOut := h.run("compliance", "poam", "--columns", "poam_id,asset_identifier,severity", "--include-verified")
	if code != 0 {
		t.Fatalf("poam columns exit=%d stderr=%s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || lines[0] != "POA&M ID,Asset Identifier,Severity" {
		t.Fatalf("poam custom header = %q, want %q", lines, "POA&M ID,Asset Identifier,Severity")
	}
	code, out, errOut = h.run("compliance", "oscal", "--include-verified")
	if code != 0 || !strings.Contains(out, "assessment-results") {
		t.Fatalf("oscal include-verified exit=%d stderr=%s out=%s", code, errOut, out)
	}
	code, _, errOut = h.run("policy", "set", "--sla-high-days", "15")
	if code != 0 {
		t.Fatalf("set custom SLA exit=%d stderr=%s", code, errOut)
	}
	code, out, errOut = h.run("compliance", "summary")
	if code != 0 || !strings.Contains(out, "Custom SLAs active:") {
		t.Fatalf("compliance summary custom SLA exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, args := range [][]string{
		{"compliance", "summary", "--columns", "poam_id"},
		{"compliance", "summary", "--include-verified"},
		{"compliance", "oscal", "--columns", "poam_id"},
		{"compliance", "poam", "--columns", "bogus"},
		{"compliance", "poam", "--columns", "poam_id,poam_id"},
		{"compliance", "poam", "--columns", "poam_id,,severity"},
	} {
		code, _, errOut = h.run(args...)
		if code != 2 || strings.TrimSpace(errOut) == "" {
			t.Fatalf("%v exit=%d stderr=%q", args, code, errOut)
		}
	}
}

func TestPolicyScanExceptionsFIFORejectsImmediately(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("mkfifo is unavailable on Windows")
	}
	h := newPolicyE2EHarness(t)
	fifo := filepath.Join(t.TempDir(), "exceptions.fifo")
	if out, err := exec.Command("mkfifo", fifo).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v (%s)", err, string(out))
	}
	type result struct {
		code   int
		errOut string
	}
	done := make(chan result, 1)
	go func() {
		code, _, errOut := h.run("policy", "set", "--scan-exceptions-file", fifo)
		done <- result{code, errOut}
	}()
	select {
	case r := <-done:
		if r.code != 2 || strings.TrimSpace(r.errOut) == "" {
			t.Fatalf("fifo scan exceptions exit=%d stderr=%q", r.code, r.errOut)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan exceptions FIFO loader hung")
	}
}

func TestDeclPolicyFromModelStripsExpiredRuntimeExceptions(t *testing.T) {
	now := time.Now().UTC()
	expired := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)
	uid := uint32(0)
	p := models.DefaultPolicy(models.DefaultWorkspaceID)
	p.RuntimeExceptions = []models.RuntimeException{
		{ID: "rex-expired", RuleID: "runtime-memfd-exec", ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid, CgroupUnit: "qemu-guest-agent.service", HostIDs: []string{"h1"}, Reason: "old", ExpiresAt: &expired},
		{ID: "rex-active", RuleID: "runtime-memfd-exec", ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid, CgroupUnit: "qemu-guest-agent.service", HostIDs: []string{"h1"}, Reason: "active", ExpiresAt: &future},
	}
	decl := declPolicyFromModel(p)
	if decl.RuntimeExceptions == nil || len(*decl.RuntimeExceptions) != 1 || (*decl.RuntimeExceptions)[0].ID != "rex-active" {
		t.Fatalf("exported runtime_exceptions = %+v, want only rex-active", decl.RuntimeExceptions)
	}
	applied := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := config.ApplyDeclarativePolicy(&applied, decl, now); err != nil {
		t.Fatalf("exported policy failed declarative apply: %v", err)
	}
}
