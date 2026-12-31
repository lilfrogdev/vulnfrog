package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
	"gopkg.in/yaml.v3"
)

func newConfigE2EHarness(t *testing.T) *policyE2EHarness {
	t.Helper()
	h := newPolicyE2EHarness(t)
	a := auth.NewLocalAdminAuth(h.store, "test-session-secret", false)
	_, rawKey, err := a.CreateAPIKey(context.Background(), models.DefaultWorkspaceID, "config-admin", []string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("create admin api key: %v", err)
	}
	h.base = []string{"--url", h.base[1], "--key", rawKey}
	return h
}

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "declarative.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	return p
}

func writeConfigStruct(t *testing.T, decl config.DeclarativeConfig) string {
	t.Helper()
	raw, err := yaml.Marshal(decl)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	return writeConfigFile(t, string(raw))
}

func seedConfigResources(t *testing.T, h *policyE2EHarness) {
	t.Helper()
	if code, _, errOut := h.run("policy", "set", "--scan-fail-on", "medium", "--scan-fail-on-kev", "--scan-fail-on-unknown=false",
		"--sla-kev-days", "5", "--sla-critical-days", "10", "--sla-high-days", "12", "--sla-due-soon-days", "2",
		"--additional-sensitive-port", "8080", "--ssh-failed-threshold", "4", "--ssh-quiet-hours", "6", "--require-suppression-reason", "--max-suppression-hours", "48"); code != 0 {
		t.Fatalf("policy set exit=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := h.run("role", "create", "--name", "Ops", "--description", "operations", "--permissions", "hosts:read,findings:read"); code != 0 {
		t.Fatalf("role create exit=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := h.run("webhooks", "add", "--name", "Hook", "--url", "https://hooks.example.com/x",
		"--secret", "hook-secret-0123456789", "--host-tag", "env=prod", "--category", "cve", "--category", "ssh", "--timeout", "12s", "--payload-mode", "compact"); code != 0 {
		t.Fatalf("webhook add exit=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := h.run("webhooks", "add", "--name", "Agent Hook", "--url", "https://agent.example.com/hook",
		"--secret", "agent-signing-secret-0123456789", "--header", "Authorization=Bearer tok",
		"--events", "case.opened,runtime.alert", "--host-tag", "env=prod", "--category", "runtime", "--cooldown", "15", "--max-per-hour", "3"); code != 0 {
		t.Fatalf("agent webhook add exit=%d stderr=%s", code, errOut)
	}
}
func TestConfigExportDeterministicAndSecretFree(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, out, errOut := h.run("config", "export")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	code2, out2, errOut := h.run("config", "export")
	if code2 != 0 || out != out2 {
		t.Fatalf("export not deterministic: exit=%d stderr=%s\nfirst:\n%s\nsecond:\n%s", code2, errOut, out, out2)
	}
	for _, leak := range []string{"hook-secret-0123456789", "agent-signing-secret-0123456789", "Bearer tok"} {
		if strings.Contains(out, leak) {
			t.Fatalf("export leaked %q:\n%s", leak, out)
		}
	}
	var decl config.DeclarativeConfig
	if err := yaml.Unmarshal([]byte(out), &decl); err != nil {
		t.Fatalf("decode exported yaml: %v\n%s", err, out)
	}
	if len(decl.Workspaces) != 1 || decl.Workspaces[0].Policy == nil || decl.Workspaces[0].Policy.SLADays == nil {
		t.Fatalf("exported workspaces = %+v", decl.Workspaces)
	}
	if len(decl.Roles) != 1 || decl.Roles[0].Name != "Ops" || len(decl.Webhooks) != 2 {
		t.Fatalf("exported resources = %+v", decl)
	}
	outPath := filepath.Join(t.TempDir(), "export.yaml")
	code, stdout, errOut := h.run("config", "export", "--out", outPath)
	if code != 0 || stdout != "" {
		t.Fatalf("export --out exit=%d stdout=%q stderr=%s", code, stdout, errOut)
	}
	info, err := os.Stat(outPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export file mode=%v err=%v", info, err)
	}
	raw, _ := os.ReadFile(outPath)
	if string(raw) != out {
		t.Fatalf("--out content differs from stdout export")
	}
	code, jsonOut, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export --json exit=%d stderr=%s", code, errOut)
	}
	var jsonDecl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(jsonOut), &jsonDecl); err != nil {
		t.Fatalf("decode exported json: %v\n%s", err, jsonOut)
	}
	if len(jsonDecl.Webhooks) != 2 {
		t.Fatalf("json export missing webhooks: %+v", jsonDecl)
	}
}
func TestConfigExportWorkspaceFilterAndForbiddenFallback(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	code, out, errOut := h.run("config", "export", "--workspace", models.DefaultWorkspaceID)
	if code != 0 {
		t.Fatalf("export --workspace exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "workspaces:") || strings.Contains(out, "ws_other") {
		t.Fatalf("unexpected workspace export:\n%s", out)
	}
	code, _, errOut = h.run("config", "export", "--workspace", "ws_missing")
	if code == 0 || strings.TrimSpace(errOut) == "" {
		t.Fatalf("missing workspace export exit=%d stderr=%s", code, errOut)
	}
}

func TestConfigValidateAndApplyRoundTripIdempotent(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, exported, errOut := h.run("config", "export")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	file := writeConfigFile(t, exported)
	code, out, errOut := h.run("config", "validate", "--file", file)
	if code != 0 || !strings.Contains(out, "valid:") {
		t.Fatalf("validate exit=%d out=%q stderr=%s", code, out, errOut)
	}
	code, jsonOut, errOut := h.run("config", "validate", "--file", file, "--json")
	if code != 0 {
		t.Fatalf("validate --json exit=%d stderr=%s", code, errOut)
	}
	var validResp map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &validResp); err != nil || validResp["valid"] != true || validResp["workspaces"] == nil || validResp["webhooks"] == nil {
		t.Fatalf("validate json = %s err=%v", jsonOut, err)
	}

	beforePolicy := h.storedPolicy(t)
	beforeWebhooks := h.storedWebhooks(t)
	beforeRoles, err := h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut = h.run("config", "apply", "--file", file, "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"created: 0", "updated: 0", "failed: 0", "dry_run: true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, out)
		}
	}
	afterPolicy := h.storedPolicy(t)
	afterWebhooks := h.storedWebhooks(t)
	afterRoles, _ := h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	if !afterPolicy.UpdatedAt.Equal(beforePolicy.UpdatedAt) || len(afterRoles) != len(beforeRoles) || len(afterWebhooks) != len(beforeWebhooks) {
		t.Fatalf("dry-run mutated state")
	}
	for i := range beforeWebhooks {
		if afterWebhooks[i].UpdatedAt != beforeWebhooks[i].UpdatedAt {
			t.Fatalf("dry-run mutated webhook %s", beforeWebhooks[i].Name)
		}
	}

	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("apply exported exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	for _, want := range []string{"created: 0", "updated: 0", "failed: 0", "dry_run: false"} {
		if !strings.Contains(out, want) {
			t.Fatalf("apply output missing %q:\n%s", want, out)
		}
	}
	afterPolicy = h.storedPolicy(t)
	afterWebhooks = h.storedWebhooks(t)
	if !afterPolicy.UpdatedAt.Equal(beforePolicy.UpdatedAt) {
		t.Fatalf("idempotent apply mutated policy")
	}
	for i := range beforeWebhooks {
		if afterWebhooks[i].UpdatedAt != beforeWebhooks[i].UpdatedAt {
			t.Fatalf("idempotent apply mutated webhook %s", beforeWebhooks[i].Name)
		}
	}
	hook := findWebhook(t, afterWebhooks, findWebhookByName(t, afterWebhooks, "Hook").ID)
	agent := findWebhook(t, afterWebhooks, findWebhookByName(t, afterWebhooks, "Agent Hook").ID)
	if hook.SigningSecret != "hook-secret-0123456789" || agent.SigningSecret != "agent-signing-secret-0123456789" || agent.Headers["Authorization"] != "Bearer tok" {
		t.Fatalf("round-trip lost secrets: hook=%q agent=%q headers=%v", hook.SigningSecret, agent.SigningSecret, agent.Headers)
	}
	code, out, errOut = h.run("config", "apply", "--file", file, "--json")
	if code != 0 {
		t.Fatalf("apply --json exit=%d stderr=%s", code, errOut)
	}
	var applyResp struct {
		DryRun    bool `json:"dry_run"`
		Created   int  `json:"created"`
		Updated   int  `json:"updated"`
		Unchanged int  `json:"unchanged"`
		Failed    int  `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &applyResp); err != nil || applyResp.Created != 0 || applyResp.Updated != 0 || applyResp.Failed != 0 || applyResp.DryRun {
		t.Fatalf("apply json = %s err=%v", out, err)
	}
}

func findWebhookByName(t *testing.T, webhooks []models.Webhook, name string) models.Webhook {
	t.Helper()
	for _, wh := range webhooks {
		if wh.Name == name {
			return wh
		}
	}
	t.Fatalf("webhook %s not found in %+v", name, webhooks)
	return models.Webhook{}
}
func TestConfigValidateRejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	invalid := map[string]string{
		"bad canary":          "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      canary_paths:\n        - relative/path\n",
		"bad webhook url":     "webhooks:\n  - workspace: ws_default\n    name: W\n    url: not-a-url\n",
		"bad webhook event":   "webhooks:\n  - workspace: ws_default\n    name: W\n    url: https://hooks.example.com/hook\n    events:\n      - bogus.event\n",
		"prompt placeholder":  "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      default_triage_prompt: leak {{mcp_token}}\n",
		"unknown field":       "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      made_up: true\n",
		"invalid scan failon": "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      scan_gate:\n        fail_on: extreme\n",
	}
	for name, content := range invalid {
		t.Run(name, func(t *testing.T) {
			file := writeConfigFile(t, content)
			code, _, errOut := h.run("config", "validate", "--file", file)
			if code != 2 || strings.TrimSpace(errOut) == "" {
				t.Fatalf("invalid config exit=%d stderr=%q", code, errOut)
			}
			code, _, _ = h.run("config", "export")
			if code != 0 {
				t.Fatalf("server unavailable")
			}
		})
	}
	big := writeConfigFile(t, strings.Repeat("a", (1<<20)+1))
	if code, _, _ := h.run("config", "validate", "--file", big); code != 2 {
		t.Fatalf("oversize config exit=%d", code)
	}
	if code, _, _ := h.run("config", "validate", "--file", t.TempDir()); code != 2 {
		t.Fatalf("directory config exit=%d", code)
	}
}
func TestConfigApplyCreatesUpdatesPreservesAndRejectsMaskedNew(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, exported, _ := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export")
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatal(err)
	}
	decl.Roles[0].Description = "updated operations"
	decl.Webhooks = append(decl.Webhooks, config.DeclarativeWebhook{
		Workspace: models.DefaultWorkspaceID, Name: "New Hook", URL: "https://hooks.example.com/new",
		SigningSecret: "new-secret-0123456789", MinSeverity: "low",
		Events:       []string{models.WebhookEventFindingCritical},
		RouteOptions: &models.NotificationRouteOptions{Categories: []models.FindingCategory{models.CategoryCVE, models.CategorySSH}},
	})
	decl.Webhooks = append(decl.Webhooks, config.DeclarativeWebhook{
		Workspace: models.DefaultWorkspaceID, Name: "New Agent", URL: "https://hermes.example.com/hook",
		SigningSecret: "hermes-secret-0123456789", MinSeverity: "high",
		Events: []string{models.WebhookEventFindingCritical}, RepeatMode: models.WebhookRepeatOnce,
	})
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file, "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	if !strings.Contains(out, "created: 2") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") || !strings.Contains(out, "dry_run: true") {
		t.Fatalf("unexpected dry-run summary:\n%s", out)
	}
	if len(h.storedWebhooks(t)) != 2 {
		t.Fatalf("dry-run created webhooks")
	}
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("apply create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	if !strings.Contains(out, "created: 2") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("unexpected apply summary:\n%s", out)
	}
	roles, _ := h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	var found bool
	for _, r := range roles {
		if r.Name == "Ops" && r.Description == "updated operations" {
			found = true
		}
	}
	if !found {
		t.Fatalf("role not updated: %+v", roles)
	}
	webhooks := h.storedWebhooks(t)
	if len(webhooks) != 4 {
		t.Fatalf("stored webhooks = %d, want 4", len(webhooks))
	}
	newHook := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "New Hook").ID)
	newAgent := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "New Agent").ID)
	if newHook.SigningSecret != "new-secret-0123456789" || len(newHook.RouteOptions.Categories) != 2 {
		t.Fatalf("new hook = %+v", newHook)
	}
	if newAgent.SigningSecret != "hermes-secret-0123456789" || newAgent.RepeatMode != models.WebhookRepeatOnce {
		t.Fatalf("new agent = %+v", newAgent)
	}

	for i := range decl.Webhooks {
		switch decl.Webhooks[i].Name {
		case "New Hook":
			decl.Webhooks[i].URL = "https://hooks.example.com/new-updated"
			decl.Webhooks[i].Enabled = addr(false)
		case "New Agent":
			decl.Webhooks[i].URL = "https://hermes.example.com/hook-updated"
			decl.Webhooks[i].RepeatMode = models.WebhookRepeatCooldown
			decl.Webhooks[i].CooldownMinutes = addr(20)
		}
	}
	file = writeConfigStruct(t, decl)
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "failed: 0") {
		t.Fatalf("update existing apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	webhooks = h.storedWebhooks(t)
	newHook = findWebhook(t, webhooks, findWebhookByName(t, webhooks, "New Hook").ID)
	newAgent = findWebhook(t, webhooks, findWebhookByName(t, webhooks, "New Agent").ID)
	if newHook.Enabled || newHook.URL != "https://hooks.example.com/new-updated" || newHook.SigningSecret != "new-secret-0123456789" {
		t.Fatalf("updated hook = %+v", newHook)
	}
	if newAgent.URL != "https://hermes.example.com/hook-updated" || newAgent.SigningSecret != "hermes-secret-0123456789" || newAgent.CooldownMinutes != 20 {
		t.Fatalf("updated agent = %+v", newAgent)
	}

	reduced := decl
	reduced.Roles = nil
	reduced.Webhooks = nil
	file = writeConfigStruct(t, reduced)
	code, _, errOut = h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("apply without roles/webhooks exit=%d stderr=%s", code, errOut)
	}
	if len(h.storedWebhooks(t)) != 4 {
		t.Fatalf("absent webhooks were deleted: %+v", h.storedWebhooks(t))
	}
	roles, _ = h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	if len(roles) < 5 {
		t.Fatalf("absent roles deleted: %+v", roles)
	}

	bad := decl
	bad.Roles = append([]config.DeclarativeRole{}, decl.Roles...)
	bad.Roles[0].Description = "must-not-write"
	bad.Webhooks = append(append([]config.DeclarativeWebhook{}, decl.Webhooks...), config.DeclarativeWebhook{
		Workspace: models.DefaultWorkspaceID, Name: "Masked New", URL: "https://hooks.example.com/m",
		SigningSecret: "********",
	})
	badFile := writeConfigStruct(t, bad)
	if code, _, _ := h.run("config", "apply", "--file", badFile); code != 2 {
		t.Fatalf("masked new webhook exit=%d, want 2", code)
	}
	roles, _ = h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	for _, r := range roles {
		if r.Name == "Ops" && r.Description != "updated operations" {
			t.Fatalf("rejected apply wrote role description %q", r.Description)
		}
	}
	for _, wh := range h.storedWebhooks(t) {
		if wh.Name == "Masked New" {
			t.Fatalf("rejected apply created masked webhook")
		}
	}
}
func TestConfigApplyCreatesUpdatesResourcesAndPolicy(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	decl := config.DeclarativeConfig{
		Workspaces: []config.DeclarativeWorkspace{{
			ID: "ws_default", Name: "Default",
			Policy: &config.DeclarativePolicy{
				MinAlertSeverity: addr("medium"), ComplianceBaseline: addr(models.BaselineSTIG),
				SLADays:                  &config.DeclarativeSLAPolicy{KEV: addr(3), High: addr(20)},
				AdditionalSensitivePorts: &[]int{8443}, SSHFailedThreshold: addr(5), RequireSuppressionReason: addr(true), MaxSuppressionHours: addr(24),
			},
		}},
		Roles: []config.DeclarativeRole{
			{Workspace: "ws_default", Name: "Reviewer", Description: "reviews", Permissions: []string{"hosts:read"}},
			{Workspace: "ws_default", Name: "Auditor", Description: "audits", Permissions: []string{"logs:read"}},
		},
		Webhooks: []config.DeclarativeWebhook{
			{
				Workspace: "ws_default", Name: "Ops Hook", URL: "https://hooks.example.com/ops",
				MinSeverity: "high", SigningSecret: "ops-secret-0123456789",
			},
			{
				Workspace: "ws_default", Name: "Runtime Hook", URL: "https://hooks.example.com/runtime",
				MinSeverity: "critical", SigningSecret: "runtime-secret-0123456789",
				Events: []string{models.WebhookEventRuntimeAlert},
			},
		},
	}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("apply resources exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	if !strings.Contains(out, "created: 4") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("unexpected apply summary:\n%s", out)
	}
	ctx := context.Background()
	policy, err := h.store.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil || policy.ComplianceBaseline != models.BaselineSTIG || policy.MinAlertSeverity != models.SeverityMedium || policy.SLADays == nil || policy.SLADays.KEV != 3 || policy.SLADays.High != 20 || len(policy.AdditionalSensitivePorts) != 1 || policy.AdditionalSensitivePorts[0] != 8443 || policy.SSHFailedThreshold == nil || *policy.SSHFailedThreshold != 5 || !policy.RequireSuppressionReason || policy.MaxSuppressionHours == nil || *policy.MaxSuppressionHours != 24 {
		t.Fatalf("applied policy = %+v err=%v", policy, err)
	}
	if len(h.storedWebhooks(t)) != 2 {
		t.Fatalf("stored webhooks = %+v", h.storedWebhooks(t))
	}
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "created: 0") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("second apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	code, out, errOut = h.run("policy", "get")
	if code != 0 || !strings.Contains(out, "Scan gate:") || !strings.Contains(out, "SLA days:") || !strings.Contains(out, "SSH failed threshold: 5") {
		t.Fatalf("policy get display exit=%d stderr=%s out=%s", code, errOut, out)
	}
}
func TestConfigApplyReportsPartialFailure(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	targetURL, err := url.Parse(h.base[1])
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	proxyHandler := httputil.NewSingleHostReverseProxy(targetURL)
	var writes atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if writes.Add(1) == 2 {
				http.Error(w, "injected write failure", http.StatusInternalServerError)
				return
			}
		}
		proxyHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	h.base[1] = proxy.URL
	decl := config.DeclarativeConfig{Roles: []config.DeclarativeRole{
		{Workspace: "ws_default", Name: "FirstRole", Description: "first", Permissions: []string{"hosts:read"}},
		{Workspace: "ws_default", Name: "SecondRole", Description: "second", Permissions: []string{"findings:read"}},
	}}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 1 {
		t.Fatalf("partial failure exit=%d, want 1; stdout=%s stderr=%s", code, out, errOut)
	}
	if !strings.Contains(out, "created: 1") || !strings.Contains(out, "failed: 1") || !strings.Contains(errOut, "partial failure") {
		t.Fatalf("partial failure output stdout=%q stderr=%q", out, errOut)
	}
	roles, _ := h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	first, second := false, false
	for _, r := range roles {
		if r.Name == "FirstRole" {
			first = true
		}
		if r.Name == "SecondRole" {
			second = true
		}
	}
	if !first || second {
		t.Fatalf("unexpected partial apply roles: first=%t second=%t", first, second)
	}
}

func TestConfigApplyRejectsDuplicatesBeforeWrites(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	beforeRoles, err := h.store.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	beforeWebhooks := len(h.storedWebhooks(t))
	beforeWorkspaces, err := h.store.ListWorkspaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]config.DeclarativeConfig{
		"roles": {Roles: []config.DeclarativeRole{
			{Workspace: "ws_default", Name: "Dup", Permissions: []string{"hosts:read"}},
			{Workspace: "ws_default", Name: "dup", Permissions: []string{"findings:read"}},
		}},
		"webhooks": {Webhooks: []config.DeclarativeWebhook{
			{Workspace: "ws_default", Name: "Dup", URL: "https://hooks.example.com/a"},
			{Workspace: "ws_default", Name: "dup", URL: "https://hooks.example.com/b"},
		}},
		"workspaces": {Workspaces: []config.DeclarativeWorkspace{
			{ID: "ws_dup", Name: "Dup"},
			{ID: "ws_dup", Name: "Dup Two"},
		}},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			file := writeConfigStruct(t, decl)
			code, out, errOut := h.run("config", "apply", "--file", file)
			if code != 2 || !strings.Contains(strings.ToLower(errOut), "duplicate") {
				t.Fatalf("duplicate %s exit=%d stdout=%s stderr=%s", name, code, out, errOut)
			}
		})
	}
	afterRoles, _ := h.store.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
	afterWorkspaces, _ := h.store.ListWorkspaces(ctx)
	if len(afterRoles) != len(beforeRoles) || len(h.storedWebhooks(t)) != beforeWebhooks || len(afterWorkspaces) != len(beforeWorkspaces) {
		t.Fatalf("duplicate preflight rejection mutated resources")
	}
	for _, ws := range afterWorkspaces {
		if ws.ID == "ws_dup" {
			t.Fatalf("duplicate workspace was created")
		}
	}
}
func TestConfigApplyClearsScanExceptions(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	exFile := writeConfigFile(t, "exceptions:\n  - id: EX-1\n    rule_id: CVE-2026-0001\n    package_name: openssl\n    ecosystem: rpm\n    reason: risk accepted\n    expires_at: "+expires.Format(time.RFC3339)+"\n")
	if code, _, errOut := h.run("policy", "set", "--scan-exceptions-file", exFile); code != 0 {
		t.Fatalf("policy set exit=%d stderr=%s", code, errOut)
	}
	if before := h.storedPolicy(t); before.ScanGate == nil || len(before.ScanGate.Exceptions) != 1 {
		t.Fatalf("seed policy scan gate = %+v", before.ScanGate)
	}
	decl := config.DeclarativeConfig{Workspaces: []config.DeclarativeWorkspace{{
		ID: models.DefaultWorkspaceID, Name: "Default",
		Policy: &config.DeclarativePolicy{ScanGate: &config.DeclarativeScanGatePolicy{Exceptions: &[]models.ScanException{}}},
	}}}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file, "--json")
	if code != 0 {
		t.Fatalf("clear exceptions exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var resp struct {
		Created   int `json:"created"`
		Updated   int `json:"updated"`
		Unchanged int `json:"unchanged"`
		Failed    int `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Updated != 1 || resp.Failed != 0 {
		t.Fatalf("clear exceptions result = %s err=%v", out, err)
	}
	after := h.storedPolicy(t)
	if after.ScanGate == nil || len(after.ScanGate.Exceptions) != 0 {
		t.Fatalf("scan exceptions were not cleared: %+v", after.ScanGate)
	}
	stamp := after.UpdatedAt
	code, out, errOut = h.run("config", "apply", "--file", file, "--json")
	if code != 0 {
		t.Fatalf("second apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	resp = struct {
		Created   int `json:"created"`
		Updated   int `json:"updated"`
		Unchanged int `json:"unchanged"`
		Failed    int `json:"failed"`
	}{}
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("second apply result = %s err=%v", out, err)
	}
	if again := h.storedPolicy(t); !again.UpdatedAt.Equal(stamp) {
		t.Fatalf("second apply mutated policy")
	}
}

func TestConfigApplyReplacesSecretWithSameMaskedSuffix(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, exported, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatal(err)
	}
	const newHookSecret = "rotated-hook-secret-6789"
	const newAgentSecret = "rotated-agent-secret-6789"
	v := 0
	for i := range decl.Webhooks {
		switch decl.Webhooks[i].Name {
		case "Hook":
			decl.Webhooks[i].SigningSecret = newHookSecret
			v++
		case "Agent Hook":
			decl.Webhooks[i].SigningSecret = newAgentSecret
			v++
		}
	}
	if v != 2 {
		t.Fatalf("updated %d webhooks, want 2", v)
	}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "updated: 2") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("secret replacement exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	webhooks := h.storedWebhooks(t)
	if got := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Hook").ID).SigningSecret; got != newHookSecret {
		t.Fatalf("hook secret = %q, want %q", got, newHookSecret)
	}
	if got := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Agent Hook").ID).SigningSecret; got != newAgentSecret {
		t.Fatalf("agent secret = %q, want %q", got, newAgentSecret)
	}
}
func TestConfigExportMasksSecretsAndSanitizesURLs(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	now := time.Now().UTC()
	hook := models.Webhook{
		ID: "whk_export", WorkspaceID: models.DefaultWorkspaceID, Name: "Web", Enabled: true,
		URL:           "https://user:pass@hooks.example.com/hook?access_token=abc&foo=bar#frag",
		PayloadFormat: models.WebhookFormatNative, SigningSecret: "webhook-secret-value-0123",
		Headers:     map[string]string{"Authorization": "Bearer header-token-secret", "X-Custom": "custom-value"},
		MinSeverity: models.SeverityHigh, Events: webhooks.DefaultEvents(),
		CooldownMinutes: webhooks.DefaultCooldownMinutes, MaxPerHour: webhooks.DefaultMaxPerHour,
		RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now,
	}
	if err := h.store.UpsertWebhook(ctx, hook); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}
	code, out, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	for _, leak := range []string{"user:pass", "access_token=abc", "webhook-secret-value-0123", "header-token-secret"} {
		if strings.Contains(out, leak) {
			t.Fatalf("export leaked %q:\n%s", leak, out)
		}
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(out), &decl); err != nil {
		t.Fatalf("decode export: %v\n%s", err, out)
	}
	if len(decl.Webhooks) != 1 {
		t.Fatalf("exported webhooks = %+v", decl.Webhooks)
	}
	exported := decl.Webhooks[0]
	if !strings.Contains(exported.URL, "access_token=REDACTED") || exported.Headers["X-Custom"] != "custom-value" {
		t.Fatalf("exported webhook = %+v", exported)
	}
	if !strings.HasPrefix(exported.SigningSecret, "****") || !strings.HasPrefix(exported.Headers["Authorization"], "****") {
		t.Fatalf("exported webhook secrets not masked: %+v", exported)
	}
}
func TestSanitizeExportURL(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"https://user:pass@example.com/hook?token=abc&x=1#frag": "https://example.com/hook",
		"https://example.com/hook":                              "https://example.com/hook",
		"https://example.com":                                   "https://example.com",
		"****abcd":                                              "",
		"********":                                              "",
		"://bad url":                                            "",
		"/relative/path":                                        "",
		"":                                                      "",
	}
	for raw, want := range cases {
		if got := sanitizeExportURL(raw); got != want {
			t.Fatalf("sanitizeExportURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestConfigApplyMasksSecretsFromServerRoundTrip(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, out, _ := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatal("export")
	}
	decl := config.DeclarativeConfig{}
	if err := json.Unmarshal([]byte(out), &decl); err != nil {
		t.Fatal(err)
	}
	for i := range decl.Webhooks {
		if decl.Webhooks[i].Name == "Hook" {
			decl.Webhooks[i].SigningSecret = "********"
		}
		if decl.Webhooks[i].Name == "Agent Hook" {
			decl.Webhooks[i].SigningSecret = "********"
			if decl.Webhooks[i].Headers == nil {
				decl.Webhooks[i].Headers = map[string]string{}
			}
			decl.Webhooks[i].Headers["Authorization"] = "********"
		}
	}
	file := writeConfigStruct(t, decl)
	code, applyOut, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(applyOut, "updated: 0") || !strings.Contains(applyOut, "failed: 0") {
		t.Fatalf("masked round-trip exit=%d stdout=%s stderr=%s", code, applyOut, errOut)
	}
	webhooks := h.storedWebhooks(t)
	if got := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Hook").ID).SigningSecret; got != "hook-secret-0123456789" {
		t.Fatalf("hook secret lost: %q", got)
	}
	agent := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Agent Hook").ID)
	if agent.SigningSecret != "agent-signing-secret-0123456789" || agent.Headers["Authorization"] != "Bearer tok" {
		t.Fatalf("agent secrets lost: secret=%q headers=%v", agent.SigningSecret, agent.Headers)
	}
}
func TestConfigApplyClearsPolicyBooleansAndPorts(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	if code, _, errOut := h.run("policy", "set", "--enforce-min-alert-severity", "--require-suppression-reason", "--additional-sensitive-port", "8080"); code != 0 {
		t.Fatalf("seed policy exit=%d stderr=%s", code, errOut)
	}
	file := writeConfigFile(t, "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      enforce_min_alert_severity: false\n      require_suppression_reason: false\n      additional_sensitive_ports: []\n")
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("clear policy apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	p := h.storedPolicy(t)
	if p.EnforceMinAlertSeverity || p.RequireSuppressionReason || len(p.AdditionalSensitivePorts) != 0 {
		t.Fatalf("explicit clears not applied: %+v", p)
	}
}

func TestConfigApplyUpdatesSLAWithExpiredScanException(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	base := models.DefaultPolicy(models.DefaultWorkspaceID)
	base.ScanGate = &models.ScanGatePolicy{
		FailOn: models.SeverityHigh, FailOnUnknown: true,
		Exceptions: []models.ScanException{{ID: "EX-OLD", RuleID: "CVE-2026-0001", PackageName: "openssl", Ecosystem: "rpm", Reason: "old", ExpiresAt: time.Now().UTC().Add(-time.Hour)}},
	}
	if err := h.store.UpsertPolicy(ctx, base); err != nil {
		t.Fatalf("seed expired scan exception: %v", err)
	}
	slaFile := writeConfigStruct(t, config.DeclarativeConfig{Workspaces: []config.DeclarativeWorkspace{{
		ID: models.DefaultWorkspaceID, Name: "Default",
		Policy: &config.DeclarativePolicy{SLADays: &config.DeclarativeSLAPolicy{High: addr(15)}},
	}}})
	if code, out, errOut := h.run("config", "apply", "--file", slaFile); code != 0 {
		t.Fatalf("sla apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	p := h.storedPolicy(t)
	if p.SLADays == nil || p.SLADays.High != 15 || p.ScanGate == nil || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("sla update with expired exception = %+v", p)
	}
	gateFile := writeConfigStruct(t, config.DeclarativeConfig{Workspaces: []config.DeclarativeWorkspace{{
		ID: models.DefaultWorkspaceID, Name: "Default",
		Policy: &config.DeclarativePolicy{ScanGate: &config.DeclarativeScanGatePolicy{FailOn: addr("low")}},
	}}})
	if code, out, errOut := h.run("config", "apply", "--file", gateFile); code != 0 {
		t.Fatalf("scan gate apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	p = h.storedPolicy(t)
	if p.ScanGate == nil || p.ScanGate.FailOn != models.SeverityLow || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("scan gate update with expired exception = %+v", p.ScanGate)
	}
}

func TestConfigApplyPreservesExportedURLCredentials(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	const (
		webURL   = "https://hooks.example.com/hook?access_token=abc&foo=bar#frag"
		agentURL = "https://hermes.example.com/hook?token=abc#frag"
	)
	now := time.Now().UTC()
	for _, hook := range []models.Webhook{
		{ID: "whk_url", WorkspaceID: models.DefaultWorkspaceID, Name: "Web", Enabled: true, URL: webURL,
			PayloadFormat: models.WebhookFormatNative, SigningSecret: "hook-secret-0123456789",
			MinSeverity: models.SeverityHigh, Events: webhooks.DefaultEvents(), CooldownMinutes: 30, MaxPerHour: 10,
			RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now},
		{ID: "whk_agent", WorkspaceID: models.DefaultWorkspaceID, Name: "Agent", Enabled: true, URL: agentURL,
			PayloadFormat: models.WebhookFormatNative, SigningSecret: "agent-secret-0123456789",
			MinSeverity: models.SeverityHigh, Events: webhooks.DefaultEvents(), CooldownMinutes: 30, MaxPerHour: 10,
			RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now},
	} {
		if err := h.store.UpsertWebhook(ctx, hook); err != nil {
			t.Fatalf("seed webhook %s: %v", hook.Name, err)
		}
	}
	code, exported, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "updated: 0") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("roundtrip apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	for i := range decl.Webhooks {
		decl.Webhooks[i].Enabled = addr(false)
	}
	file = writeConfigStruct(t, decl)
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "failed: 0") || strings.Contains(out, "updated: 0") {
		t.Fatalf("update apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, wh := range h.storedWebhooks(t) {
		switch wh.ID {
		case "whk_url":
			if wh.URL != webURL {
				t.Fatalf("webhook url credentials lost: %s", wh.URL)
			}
		case "whk_agent":
			if wh.URL != agentURL {
				t.Fatalf("agent webhook url credentials lost: %s", wh.URL)
			}
		}
	}
}
func TestConfigApplyAllowsSecretMatchingOldSentinel(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, exported, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("p", 32)
	for i := range decl.Webhooks {
		if decl.Webhooks[i].Name == "Hook" {
			decl.Webhooks[i].SigningSecret = secret
		}
	}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "failed: 0") {
		t.Fatalf("explicit secret apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	webhooks := h.storedWebhooks(t)
	if got := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Hook").ID).SigningSecret; got != secret {
		t.Fatalf("hook secret = %q, want %q", got, secret)
	}
}
func TestConfigApplyRejectsUncreatableWorkspaceBeforeWrites(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	for _, badID := range []string{"bad_ws", "ws_Bad"} {
		t.Run(badID, func(t *testing.T) {
			decl := config.DeclarativeConfig{
				Workspaces: []config.DeclarativeWorkspace{
					{ID: models.DefaultWorkspaceID, Name: "Default"},
					{ID: badID, Name: "Bad"},
				},
				Roles: []config.DeclarativeRole{{Workspace: models.DefaultWorkspaceID, Name: "MustNotExist", Description: "x", Permissions: []string{"hosts:read"}}},
			}
			file := writeConfigStruct(t, decl)
			code, _, errOut := h.run("config", "apply", "--file", file)
			if code != 2 || !strings.Contains(errOut, "cannot be created") {
				t.Fatalf("bad workspace apply exit=%d stderr=%s", code, errOut)
			}
			roles, err := h.store.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range roles {
				if r.Name == "MustNotExist" {
					t.Fatalf("invalid workspace preflight wrote role %+v", r)
				}
			}
			workspaces, err := h.store.ListWorkspaces(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(workspaces) != 1 {
				t.Fatalf("invalid workspace preflight wrote workspace: %+v", workspaces)
			}
		})
	}
}

func TestConfigApplyExportedIdempotentAndSecretRotation(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	code, exported, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatal(err)
	}
	type applyResp struct {
		Created   int `json:"created"`
		Updated   int `json:"updated"`
		Unchanged int `json:"unchanged"`
		Failed    int `json:"failed"`
	}
	apply := func(t *testing.T, file string) applyResp {
		t.Helper()
		code, out, errOut := h.run("config", "apply", "--file", file, "--json")
		if code != 0 {
			t.Fatalf("apply exit=%d stderr=%s stdout=%s", code, errOut, out)
		}
		var resp applyResp
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode apply result: %v\n%s", err, out)
		}
		return resp
	}
	file := writeConfigStruct(t, decl)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("apply exported #1 = %+v", resp)
	}
	beforePolicy, beforeWebhooks := h.storedPolicy(t), h.storedWebhooks(t)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("apply exported #2 = %+v", resp)
	}
	if !h.storedPolicy(t).UpdatedAt.Equal(beforePolicy.UpdatedAt) {
		t.Fatalf("exported reapply mutated policy")
	}
	for i := range beforeWebhooks {
		if h.storedWebhooks(t)[i].UpdatedAt != beforeWebhooks[i].UpdatedAt {
			t.Fatalf("exported reapply mutated webhook %s", beforeWebhooks[i].Name)
		}
	}
	const rotated = "rotated-hook-secret-6789"
	for i := range decl.Webhooks {
		if decl.Webhooks[i].Name == "Hook" {
			decl.Webhooks[i].SigningSecret = rotated
		}
	}
	file = writeConfigStruct(t, decl)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 1 || resp.Failed != 0 {
		t.Fatalf("same-suffix rotation apply = %+v", resp)
	}
	webhooks := h.storedWebhooks(t)
	if got := findWebhook(t, webhooks, findWebhookByName(t, webhooks, "Hook").ID).SigningSecret; got != rotated {
		t.Fatalf("rotated secret = %q, want %q", got, rotated)
	}
}
func TestConfigApplyRejectsWorkspaceNameConflictBeforeWrites(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	decl := config.DeclarativeConfig{
		Workspaces: []config.DeclarativeWorkspace{
			{ID: models.DefaultWorkspaceID, Name: "Default", Policy: &config.DeclarativePolicy{CertWarnDays: addr(31)}},
			{ID: "ws_other", Name: "  default "},
		},
		Roles: []config.DeclarativeRole{{Workspace: models.DefaultWorkspaceID, Name: "MustNotExist", Description: "x", Permissions: []string{"hosts:read"}}},
	}
	file := writeConfigStruct(t, decl)
	code, _, errOut := h.run("config", "apply", "--file", file)
	if code != 2 || !strings.Contains(errOut, "cannot be created") {
		t.Fatalf("workspace conflict exit=%d stderr=%s", code, errOut)
	}
	workspaces, err := h.store.ListWorkspaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(workspaces) != 1 {
		t.Fatalf("conflict preflight created workspace: %+v", workspaces)
	}
	roles, _ := h.store.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
	for _, r := range roles {
		if r.Name == "MustNotExist" {
			t.Fatalf("conflict preflight wrote role %+v", r)
		}
	}
	if p := h.storedPolicy(t); p.CertWarnDays == 31 {
		t.Fatalf("conflict preflight mutated policy")
	}
}

func TestConfigExportFiltersExpiredScanExceptionsAndReappliesUnchanged(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	base := models.DefaultPolicy(models.DefaultWorkspaceID)
	expired := models.ScanException{ID: "EX-OLD", RuleID: "CVE-2026-0001", PackageName: "openssl", Ecosystem: "rpm", Reason: "old", ExpiresAt: time.Now().UTC().Add(-time.Hour)}
	base.ScanGate = &models.ScanGatePolicy{FailOn: models.SeverityHigh, FailOnUnknown: true, Exceptions: []models.ScanException{expired}}
	if err := h.store.UpsertPolicy(ctx, base); err != nil {
		t.Fatal(err)
	}
	code, exported, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	if strings.Contains(exported, "EX-OLD") {
		t.Fatalf("export included expired exception:\n%s", exported)
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(exported), &decl); err != nil {
		t.Fatal(err)
	}
	if len(decl.Workspaces) != 1 || decl.Workspaces[0].Policy == nil || decl.Workspaces[0].Policy.ScanGate == nil {
		t.Fatalf("exported policy = %+v", decl.Workspaces)
	}
	if ex := decl.Workspaces[0].Policy.ScanGate.Exceptions; ex != nil && len(*ex) != 0 {
		t.Fatalf("exported exceptions = %+v, want omitted", *ex)
	}
	before := h.storedPolicy(t)
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file, "--json")
	if code != 0 {
		t.Fatalf("reapply exported exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var resp struct {
		Created   int `json:"created"`
		Updated   int `json:"updated"`
		Unchanged int `json:"unchanged"`
		Failed    int `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("reapply exported result = %s err=%v", out, err)
	}
	after := h.storedPolicy(t)
	if !after.UpdatedAt.Equal(before.UpdatedAt) || after.ScanGate == nil || len(after.ScanGate.Exceptions) != 1 {
		t.Fatalf("expired exception reapply mutated policy = %+v", after)
	}
	active := models.ScanException{ID: "EX-ACTIVE", RuleID: "CVE-2026-0002", PackageName: "curl", Ecosystem: "rpm", Reason: "accepted", ExpiresAt: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)}
	base.ScanGate.Exceptions = []models.ScanException{active, expired}
	if err := h.store.UpsertPolicy(ctx, base); err != nil {
		t.Fatal(err)
	}
	code, exported, errOut = h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export active exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(exported, "EX-ACTIVE") || strings.Contains(exported, "EX-OLD") {
		t.Fatalf("export filter failed:\n%s", exported)
	}
}

func TestConfigApplyPolicyPatchPreservesConcurrentUnrelatedField(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	if code, _, errOut := h.run("policy", "set", "--heartbeat-offline", "30", "--cert-warn-days", "14"); code != 0 {
		t.Fatalf("seed policy exit=%d stderr=%s", code, errOut)
	}
	targetURL, err := url.Parse(h.base[1])
	if err != nil {
		t.Fatal(err)
	}
	proxyHandler := httputil.NewSingleHostReverseProxy(targetURL)
	var policyGets atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/policy" && policyGets.Add(1) == 2 {
			ctx := context.Background()
			if p, err := h.store.GetPolicy(ctx, models.DefaultWorkspaceID); err == nil {
				p.HeartbeatOfflineMins = 99
				_ = h.store.UpsertPolicy(ctx, *p)
			}
		}
		proxyHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	h.base[1] = proxy.URL
	decl := config.DeclarativeConfig{Workspaces: []config.DeclarativeWorkspace{{
		ID: models.DefaultWorkspaceID, Name: "Default",
		Policy: &config.DeclarativePolicy{CertWarnDays: addr(21)},
	}}}
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("config apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	after := h.storedPolicy(t)
	if after.CertWarnDays != 21 {
		t.Fatalf("cert_warn_days = %d, want 21", after.CertWarnDays)
	}
	if after.HeartbeatOfflineMins != 99 {
		t.Fatalf("concurrent heartbeat_offline_mins overwritten: got %d, want 99", after.HeartbeatOfflineMins)
	}
}

func TestConfigApplyRejectsUnsetSecretOnExistingResourceAndWorkspaceNameConflict(t *testing.T) {
	h := newConfigE2EHarness(t)
	seedConfigResources(t, h)
	const unsetVar = "VULNFROG_E2E_UNSET_EXISTING_SECRET"
	t.Setenv(unsetVar, "tmp")
	_ = os.Unsetenv(unsetVar)

	unsetFile := writeConfigFile(t, "webhooks:\n  - workspace: ws_default\n    name: Hook\n    url: https://hooks.example.com/x\n    enabled: false\n    signing_secret: \"${"+unsetVar+"}\"\n")
	if code, _, errOut := h.run("config", "apply", "--file", unsetFile); code != 2 || !strings.Contains(errOut, "unresolved masked secret") {
		t.Fatalf("unset secret on existing resource exit=%d stderr=%s", code, errOut)
	}
	for _, wh := range h.storedWebhooks(t) {
		if wh.Name == "Hook" && (!wh.Enabled || wh.SigningSecret != "hook-secret-0123456789") {
			t.Fatalf("existing webhook mutated despite unset secret: %+v", wh)
		}
	}

	aliasFile := writeConfigFile(t, "workspaces:\n  - id: ws_default\n    slug: primary_slug\n    name: PrimaryAlias\nwebhooks:\n  - workspace: ws_primary_slug\n    name: Hook\n    url: https://hooks.example.com/x\n    enabled: false\n    signing_secret: \"********\"\n")
	if code, out, errOut := h.run("config", "apply", "--file", aliasFile); code != 0 || !strings.Contains(out, "failed: 0") {
		t.Fatalf("declared alias secret preservation exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, wh := range h.storedWebhooks(t) {
		if wh.Name == "Hook" && (wh.Enabled || wh.SigningSecret != "hook-secret-0123456789") {
			t.Fatalf("declared alias update lost secret or enabled state: %+v", wh)
		}
	}

	targetURL, err := url.Parse(h.base[1])
	if err != nil {
		t.Fatal(err)
	}
	proxyHandler := httputil.NewSingleHostReverseProxy(targetURL)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/workspaces" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"workspaces":[{"id":"ws_default","name":"Default"},{"id":"ws_beta","name":"Beta"}]}`))
			return
		}
		proxyHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	h.base[1] = proxy.URL
	conflictFile := writeConfigFile(t, "workspaces:\n  - id: ws_default\n    name: Beta\n")
	if code, _, errOut := h.run("config", "apply", "--file", conflictFile); code != 2 || !strings.Contains(errOut, "already used") {
		t.Fatalf("existing workspace live-name conflict exit=%d stderr=%s", code, errOut)
	}
}
