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
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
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

func (h *policyE2EHarness) storedAlertChannels(t *testing.T) []models.AlertChannel {
	t.Helper()
	channels, err := h.store.ListAlertChannels(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list stored alert channels: %v", err)
	}
	return channels
}

func (h *policyE2EHarness) storedWakeups(t *testing.T) []models.AgentWakeup {
	t.Helper()
	wakeups, err := h.store.ListAgentWakeups(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list stored wakeups: %v", err)
	}
	return wakeups
}

func writePromptFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prompt.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write prompt file: %v", err)
	}
	return p
}

func findAlertChannel(t *testing.T, channels []models.AlertChannel, id string) models.AlertChannel {
	t.Helper()
	for _, ch := range channels {
		if ch.ID == id {
			return ch
		}
	}
	t.Fatalf("alert channel %s not found in %#v", id, channels)
	return models.AlertChannel{}
}

func findWakeup(t *testing.T, wakeups []models.AgentWakeup, id string) models.AgentWakeup {
	t.Helper()
	for _, wk := range wakeups {
		if wk.ID == id {
			return wk
		}
	}
	t.Fatalf("wakeup %s not found in %#v", id, wakeups)
	return models.AgentWakeup{}
}

func TestAlertChannelRoutingOptionsE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)

	code, out, errOut := h.run("alert", "create",
		"--name", "Mail", "--type", "email",
		"--smtp-host", "smtp.example.com", "--smtp-port", "587",
		"--from", "alerts@example.com", "--to", "ops@example.com",
		"--min-severity", "medium", "--enabled=false",
		"--host-tag", "env=prod", "--host-tag", "role",
		"--category", "ssh", "--category", "cve",
		"--cooldown", "15", "--timeout", "12s", "--require-starttls", "--json")
	if code != 0 {
		t.Fatalf("create email channel exit = %d, stderr = %s", code, errOut)
	}
	var emailResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	if err := json.Unmarshal([]byte(out), &emailResp); err != nil {
		t.Fatalf("decode email channel JSON: %v\n%s", err, out)
	}
	emailID := emailResp.Channel.ID
	email := findAlertChannel(t, h.storedAlertChannels(t), emailID)
	if email.Name != "Mail" || email.Type != models.AlertChannelEmail || email.Enabled || email.MinSeverity != models.SeverityMedium {
		t.Fatalf("stored email channel = %+v", email)
	}
	if len(email.HostTags) != 2 || email.HostTags["env"] != "prod" {
		t.Fatalf("email host tags = %#v", email.HostTags)
	}
	if v, ok := email.HostTags["role"]; !ok || v != "" {
		t.Fatalf("email host tags role = %q present=%t", v, ok)
	}
	if len(email.Categories) != 2 || email.Categories[0] != models.CategorySSH || email.Categories[1] != models.CategoryCVE {
		t.Fatalf("email categories = %#v", email.Categories)
	}
	if email.CooldownMinutes == nil || *email.CooldownMinutes != 15 {
		t.Fatalf("email cooldown = %v, want 15", email.CooldownMinutes)
	}
	if email.TimeoutSeconds == nil || *email.TimeoutSeconds != 12 {
		t.Fatalf("email timeout = %v, want 12", email.TimeoutSeconds)
	}
	if email.Config["require_starttls"] != "true" || email.Config["smtp_host"] != "smtp.example.com" {
		t.Fatalf("email config = %#v", email.Config)
	}

	code, out, errOut = h.run("alert", "create",
		"--name", "Hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x",
		"--host-tag", "env=prod", "--category", "runtime", "--cooldown", "0",
		"--timeout", "20s", "--payload-mode", "compact", "--json")
	if code != 0 {
		t.Fatalf("create webhook channel exit = %d, stderr = %s", code, errOut)
	}
	var hookResp struct {
		Channel models.AlertChannel `json:"channel"`
	}
	if err := json.Unmarshal([]byte(out), &hookResp); err != nil {
		t.Fatalf("decode webhook channel JSON: %v\n%s", err, out)
	}
	hookID := hookResp.Channel.ID
	hook := findAlertChannel(t, h.storedAlertChannels(t), hookID)
	if hook.PayloadMode != "compact" || hook.TimeoutSeconds == nil || *hook.TimeoutSeconds != 20 {
		t.Fatalf("stored webhook route = %+v", hook.RouteOptions)
	}
	if hook.CooldownMinutes == nil || *hook.CooldownMinutes != 0 {
		t.Fatalf("stored webhook cooldown = %v, want 0", hook.CooldownMinutes)
	}
	if hook.Config["url"] != "https://hooks.example.com/x" {
		t.Fatalf("stored webhook config = %#v", hook.Config)
	}

	code, _, errOut = h.run("alert", "create", "--id", hookID, "--timeout", "25s", "--enabled=false", "--json")
	if code != 0 {
		t.Fatalf("update webhook timeout exit = %d, stderr = %s", code, errOut)
	}
	hook = findAlertChannel(t, h.storedAlertChannels(t), hookID)
	if hook.Name != "Hook" || hook.Type != models.AlertChannelWebhook || hook.Enabled {
		t.Fatalf("updated webhook identity = %+v", hook)
	}
	if hook.PayloadMode != "compact" || hook.TimeoutSeconds == nil || *hook.TimeoutSeconds != 25 {
		t.Fatalf("updated webhook route = %+v", hook.RouteOptions)
	}
	if hook.HostTags["env"] != "prod" || len(hook.Categories) != 1 || hook.Categories[0] != models.CategoryRuntime {
		t.Fatalf("updated webhook routing = tags %#v categories %#v", hook.HostTags, hook.Categories)
	}
	if hook.CooldownMinutes == nil || *hook.CooldownMinutes != 0 || hook.Config["url"] != "https://hooks.example.com/x" {
		t.Fatalf("updated webhook cooldown=%v config=%#v", hook.CooldownMinutes, hook.Config)
	}

	code, _, errOut = h.run("alert", "create", "--id", hookID,
		"--clear-host-tags", "--clear-categories", "--inherit-cooldown", "--json")
	if code != 0 {
		t.Fatalf("clear webhook routing exit = %d, stderr = %s", code, errOut)
	}
	hook = findAlertChannel(t, h.storedAlertChannels(t), hookID)
	if len(hook.HostTags) != 0 || len(hook.Categories) != 0 {
		t.Fatalf("cleared routing = tags %#v categories %#v", hook.HostTags, hook.Categories)
	}
	if hook.CooldownMinutes != nil {
		t.Fatalf("inherited cooldown = %v, want nil", *hook.CooldownMinutes)
	}
	if hook.Name != "Hook" || hook.Type != models.AlertChannelWebhook || hook.PayloadMode != "compact" ||
		hook.TimeoutSeconds == nil || *hook.TimeoutSeconds != 25 {
		t.Fatalf("clear mutated omitted fields: %+v", hook)
	}

	code, _, errOut = h.run("alert", "create", "--id", hookID,
		"--host-tag", "team=core", "--category", "logs", "--cooldown", "30", "--json")
	if code != 0 {
		t.Fatalf("re-add webhook routing exit = %d, stderr = %s", code, errOut)
	}
	hook = findAlertChannel(t, h.storedAlertChannels(t), hookID)
	if hook.HostTags["team"] != "core" || len(hook.Categories) != 1 || hook.Categories[0] != models.CategoryLogs {
		t.Fatalf("re-added routing = tags %#v categories %#v", hook.HostTags, hook.Categories)
	}
	if hook.CooldownMinutes == nil || *hook.CooldownMinutes != 30 {
		t.Fatalf("re-added cooldown = %v, want 30", hook.CooldownMinutes)
	}
}

func TestWakeupRoutingAndPromptFileE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	promptPath := writePromptFile(t, "Case {{case_id}} at {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}")
	promptText := "Case {{case_id}} at {{resource_uri}} sev {{severity}} event {{event}} ws {{workspace_id}} mcp {{mcp_resource}}"

	code, out, errOut := h.run("wakeup", "create",
		"--name", "hook", "--type", "agent_webhook",
		"--target-url", "https://hooks.example.com/vulnfrog",
		"--token", "tok-1", "--secret", "sig-secret-0123456789", "--auth-header", "Bearer abc",
		"--events", "runtime_detection,finding_opened",
		"--cooldown", "20", "--max-per-hour", "4", "--min-severity", "high",
		"--host-tag", "env=prod", "--host-tag", "flag",
		"--category", "ssh", "--category", "runtime",
		"--timeout", "15s", "--payload-mode", "compact",
		"--prompt-file", promptPath, "--json")
	if code != 0 {
		t.Fatalf("create wakeup exit = %d, stderr = %s", code, errOut)
	}
	var created struct {
		Wakeup models.AgentWakeup `json:"wakeup"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("decode wakeup JSON: %v\n%s", err, out)
	}
	wakeupID := created.Wakeup.ID
	wk := findWakeup(t, h.storedWakeups(t), wakeupID)
	if wk.Name != "hook" || wk.TargetType != models.WakeupTargetAgentWebhook || !wk.Enabled || wk.MinSeverity != models.SeverityHigh {
		t.Fatalf("stored wakeup = %+v", wk)
	}
	if wk.PayloadMode != "compact" || wk.TimeoutSeconds == nil || *wk.TimeoutSeconds != 15 {
		t.Fatalf("stored wakeup route = %+v", wk.RouteOptions)
	}
	if len(wk.HostTags) != 2 || wk.HostTags["env"] != "prod" {
		t.Fatalf("stored wakeup host tags = %#v", wk.HostTags)
	}
	if v, ok := wk.HostTags["flag"]; !ok || v != "" {
		t.Fatalf("stored wakeup host tag flag = %q present=%t", v, ok)
	}
	if len(wk.Categories) != 2 || wk.Categories[0] != models.CategorySSH || wk.Categories[1] != models.CategoryRuntime {
		t.Fatalf("stored wakeup categories = %#v", wk.Categories)
	}
	if wk.CooldownMinutes != 20 || wk.MaxPerHour != 4 {
		t.Fatalf("stored wakeup cooldown=%d max=%d", wk.CooldownMinutes, wk.MaxPerHour)
	}
	if len(wk.Events) != 2 || wk.Events[0] != models.WakeupEventRuntimeDetection || wk.Events[1] != models.WakeupEventFindingOpened {
		t.Fatalf("stored wakeup events = %#v", wk.Events)
	}
	if wk.Config["token"] != "tok-1" || wk.Config["secret"] != "sig-secret-0123456789" || wk.Config["auth_header"] != "Bearer abc" {
		t.Fatalf("stored wakeup secrets = %#v", wk.Config)
	}
	if wk.Config["prompt_template"] != promptText {
		t.Fatalf("stored wakeup prompt = %q, want %q", wk.Config["prompt_template"], promptText)
	}
	for _, value := range wk.Config {
		if strings.Contains(value, promptPath) {
			t.Fatalf("wakeup config leaked operator prompt path %q: %#v", promptPath, wk.Config)
		}
	}

	code, _, errOut = h.run("wakeup", "create", "--id", wakeupID, "--timeout", "22s", "--json")
	if code != 0 {
		t.Fatalf("update wakeup timeout exit = %d, stderr = %s", code, errOut)
	}
	wk = findWakeup(t, h.storedWakeups(t), wakeupID)
	if wk.TimeoutSeconds == nil || *wk.TimeoutSeconds != 22 {
		t.Fatalf("updated wakeup timeout = %v, want 22", wk.TimeoutSeconds)
	}
	if wk.Name != "hook" || wk.TargetType != models.WakeupTargetAgentWebhook || wk.PayloadMode != "compact" ||
		wk.CooldownMinutes != 20 || wk.MaxPerHour != 4 || len(wk.HostTags) != 2 || len(wk.Categories) != 2 ||
		len(wk.Events) != 2 || wk.Config["token"] != "tok-1" || wk.Config["secret"] != "sig-secret-0123456789" ||
		wk.Config["auth_header"] != "Bearer abc" || wk.Config["url"] != "https://hooks.example.com/vulnfrog" ||
		wk.Config["prompt_template"] != promptText {
		t.Fatalf("wakeup timeout update mutated omitted fields: %+v", wk)
	}

	newPromptPath := writePromptFile(t, "Updated {{case_id}} {{event}}")
	code, _, errOut = h.run("wakeup", "create", "--id", wakeupID, "--prompt-file", newPromptPath, "--json")
	if code != 0 {
		t.Fatalf("update wakeup prompt-file exit = %d, stderr = %s", code, errOut)
	}
	wk = findWakeup(t, h.storedWakeups(t), wakeupID)
	if wk.Config["prompt_template"] != "Updated {{case_id}} {{event}}" {
		t.Fatalf("updated wakeup prompt = %q", wk.Config["prompt_template"])
	}
	if wk.Config["token"] != "tok-1" || wk.PayloadMode != "compact" || len(wk.HostTags) != 2 {
		t.Fatalf("wakeup prompt update mutated omitted fields: %+v", wk)
	}

	code, _, errOut = h.run("wakeup", "create", "--id", wakeupID,
		"--clear-host-tags", "--clear-categories", "--timeout", "9s", "--json")
	if code != 0 {
		t.Fatalf("clear wakeup routing exit = %d, stderr = %s", code, errOut)
	}
	wk = findWakeup(t, h.storedWakeups(t), wakeupID)
	if len(wk.HostTags) != 0 || len(wk.Categories) != 0 {
		t.Fatalf("cleared wakeup routing = tags %#v categories %#v", wk.HostTags, wk.Categories)
	}
	if wk.TimeoutSeconds == nil || *wk.TimeoutSeconds != 9 {
		t.Fatalf("cleared wakeup timeout = %v, want 9", wk.TimeoutSeconds)
	}
	if wk.Name != "hook" || wk.PayloadMode != "compact" || wk.CooldownMinutes != 20 || wk.MaxPerHour != 4 ||
		len(wk.Events) != 2 || wk.Config["token"] != "tok-1" || wk.Config["secret"] != "sig-secret-0123456789" ||
		wk.Config["auth_header"] != "Bearer abc" || wk.Config["prompt_template"] != "Updated {{case_id}} {{event}}" {
		t.Fatalf("wakeup clear mutated omitted fields: %+v", wk)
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

func TestAlertDiscordUpdateResolvesTypeE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	code, out, errOut := h.run("alert", "create", "--name", "Discord", "--type", "discord", "--webhook-url", "https://hooks.example.com/discord-a", "--json")
	if code != 0 {
		t.Fatalf("create discord channel exit = %d, stderr = %s", code, errOut)
	}
	var created struct {
		Channel models.AlertChannel `json:"channel"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("decode discord channel JSON: %v\n%s", err, out)
	}
	id := created.Channel.ID
	code, out, errOut = h.run("alert", "create", "--id", id, "--webhook-url", "https://hooks.example.com/discord-b", "--json")
	if code != 0 {
		t.Fatalf("update discord channel exit = %d, stderr = %s", code, errOut)
	}
	var updated struct {
		Channel models.AlertChannel `json:"channel"`
	}
	if err := json.Unmarshal([]byte(out), &updated); err != nil {
		t.Fatalf("decode updated discord channel JSON: %v\n%s", err, out)
	}
	stored := findAlertChannel(t, h.storedAlertChannels(t), id)
	if stored.Type != models.AlertChannelDiscord {
		t.Fatalf("stored discord type = %q, want discord", stored.Type)
	}
	if stored.Config["webhook_url"] != "https://hooks.example.com/discord-b" {
		t.Fatalf("stored discord config = %#v", stored.Config)
	}
	if _, ok := stored.Config["url"]; ok {
		t.Fatalf("discord update wrote url config key: %#v", stored.Config)
	}
	if got := updated.Channel.Config["webhook_url"]; got == "" || got == stored.Config["webhook_url"] || !strings.HasPrefix(got, "****") {
		t.Fatalf("returned discord webhook_url = %q, want masked value", got)
	}
	if _, ok := updated.Channel.Config["url"]; ok {
		t.Fatalf("returned discord channel included url config key: %#v", updated.Channel.Config)
	}
	code, _, errOut = h.run("alert", "create", "--id", "ach_missing", "--webhook-url", "https://hooks.example.com/missing")
	if code != 2 || !strings.Contains(errOut, "alert channel ach_missing not found; pass --type to create or update") {
		t.Fatalf("missing channel update exit = %d, stderr = %q", code, errOut)
	}
}

func TestNotificationLocalValidationE2E(t *testing.T) {
	t.Parallel()
	h := newPolicyE2EHarness(t)
	dir := t.TempDir()
	promptPath := filepath.Join(dir, "prompt.txt")
	if err := os.WriteFile(promptPath, []byte("Check {{case_id}}"), 0o600); err != nil {
		t.Fatalf("write prompt file: %v", err)
	}
	tooBigPath := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(tooBigPath, bytes.Repeat([]byte("a"), notification.MaxPromptFileBytes+1), 0o600); err != nil {
		t.Fatalf("write big prompt file: %v", err)
	}
	nulPath := filepath.Join(dir, "nul.txt")
	if err := os.WriteFile(nulPath, []byte("a\x00b"), 0o600); err != nil {
		t.Fatalf("write NUL prompt file: %v", err)
	}
	badUTF8Path := filepath.Join(dir, "badutf8.txt")
	if err := os.WriteFile(badUTF8Path, []byte{0xff, 0xfe}, 0o600); err != nil {
		t.Fatalf("write invalid UTF-8 prompt file: %v", err)
	}

	cases := [][]string{
		{"alert", "create", "--name", "hook", "--type", "slack", "--webhook-url", "https://hooks.example.com/x", "--payload-mode", "compact"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--host-tag", "env=prod", "--clear-host-tags"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--category", "ssh", "--clear-categories"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--cooldown", "10", "--inherit-cooldown"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--host-tag", "bad key=1"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--category", "bogus"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--timeout", "1500ms"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--payload-mode", "weird"},
		{"alert", "create", "--name", "hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x", "--cooldown", "-1"},
		{"wakeup", "create", "--name", "wk", "--type", "hermes", "--target-url", "https://hooks.example.com/w", "--payload-mode", "compact"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-file", promptPath, "--prompt-template", "inline"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--host-tag", "env=prod", "--clear-host-tags"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--category", "ssh", "--clear-categories"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--host-tag", "bad key=1"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--category", "bogus"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--timeout", "31s"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-template", "bad {{mcp_token}}"},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-file", tooBigPath},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-file", nulPath},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-file", badUTF8Path},
		{"wakeup", "create", "--name", "wk", "--type", "agent_webhook", "--target-url", "https://hooks.example.com/w", "--prompt-file", dir},
	}
	for _, args := range cases {
		code, _, errOut := h.run(args...)
		if code != 2 {
			t.Fatalf("%v exit = %d, want 2; stdout/err = %s", args, code, errOut)
		}
		if strings.TrimSpace(errOut) == "" {
			t.Fatalf("%v exit = 2 with empty stderr", args)
		}
	}
	if got := len(h.storedAlertChannels(t)); got != 0 {
		t.Fatalf("invalid alert creates saved %d channels", got)
	}
	if got := len(h.storedWakeups(t)); got != 0 {
		t.Fatalf("invalid wakeup creates saved %d wakeups", got)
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
