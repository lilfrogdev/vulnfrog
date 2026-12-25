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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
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
	if code, _, errOut := h.run("alert", "create", "--name", "Hook", "--type", "webhook", "--webhook-url", "https://hooks.example.com/x",
		"--secret", "hook-secret-0123456789", "--host-tag", "env=prod", "--category", "cve", "--category", "ssh", "--timeout", "12s", "--payload-mode", "compact"); code != 0 {
		t.Fatalf("alert create exit=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := h.run("wakeup", "create", "--name", "Agent Hook", "--type", "agent_webhook", "--target-url", "https://agent.example.com/hook",
		"--token", "wakeup-token-secret", "--secret", "wakeup-secret-0123456789", "--auth-header", "Bearer tok",
		"--host-tag", "env=prod", "--category", "runtime", "--cooldown", "15", "--max-per-hour", "3"); code != 0 {
		t.Fatalf("wakeup create exit=%d stderr=%s", code, errOut)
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
	for _, leak := range []string{"hook-secret-0123456789", "wakeup-token-secret", "wakeup-secret-0123456789", "Bearer tok", "routing_key", "password"} {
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
	if len(decl.Roles) != 1 || decl.Roles[0].Name != "Ops" || len(decl.AlertChannels) != 1 || len(decl.Wakeups) != 1 {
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
	if len(jsonDecl.Wakeups) != 1 || len(jsonDecl.AlertChannels) != 1 {
		t.Fatalf("json export missing resources: %+v", jsonDecl)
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
	if err := json.Unmarshal([]byte(jsonOut), &validResp); err != nil || validResp["valid"] != true || validResp["workspaces"] == nil {
		t.Fatalf("validate json = %s err=%v", jsonOut, err)
	}

	beforePolicy := h.storedPolicy(t)
	beforeChannels := h.storedAlertChannels(t)
	beforeWakeups := h.storedWakeups(t)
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
	afterChannels := h.storedAlertChannels(t)
	afterWakeups := h.storedWakeups(t)
	afterRoles, _ := h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	if !afterPolicy.UpdatedAt.Equal(beforePolicy.UpdatedAt) || len(afterRoles) != len(beforeRoles) || len(afterChannels) != len(beforeChannels) || len(afterWakeups) != len(beforeWakeups) {
		t.Fatalf("dry-run mutated state")
	}
	if afterChannels[0].UpdatedAt != beforeChannels[0].UpdatedAt || afterWakeups[0].UpdatedAt != beforeWakeups[0].UpdatedAt {
		t.Fatalf("dry-run mutated channel/wakeup")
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
	afterChannels = h.storedAlertChannels(t)
	afterWakeups = h.storedWakeups(t)
	if !afterPolicy.UpdatedAt.Equal(beforePolicy.UpdatedAt) || afterChannels[0].UpdatedAt != beforeChannels[0].UpdatedAt || afterWakeups[0].UpdatedAt != beforeWakeups[0].UpdatedAt {
		t.Fatalf("idempotent apply mutated state")
	}
	if afterChannels[0].Config["secret"] != "hook-secret-0123456789" || afterWakeups[0].Config["token"] != "wakeup-token-secret" || afterWakeups[0].Config["secret"] != "wakeup-secret-0123456789" || afterWakeups[0].Config["auth_header"] != "Bearer tok" {
		t.Fatalf("round-trip lost secrets: channel=%v wakeup=%v", afterChannels[0].Config, afterWakeups[0].Config)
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

func TestConfigValidateRejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	invalid := map[string]string{
		"bad canary":          "workspaces:\n  - id: ws_default\n    name: Default\n    policy:\n      canary_paths:\n        - relative/path\n",
		"openclaw mcp token":  "wakeups:\n  - workspace: ws_default\n    name: W\n    target_type: openclaw\n    include_mcp_token: true\n    config:\n      url: https://hooks.example.com/hook\n",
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
	decl.AlertChannels = append(decl.AlertChannels, config.DeclarativeAlertChannel{
		Workspace: models.DefaultWorkspaceID, Name: "New Hook", Type: "webhook", MinSeverity: "low",
		Config:     map[string]string{"url": "https://hooks.example.com/new", "secret": "new-secret-0123456789"},
		Categories: &[]models.FindingCategory{models.CategoryCVE, models.CategorySSH},
	})
	decl.Wakeups = append(decl.Wakeups, config.DeclarativeWakeup{
		Workspace: models.DefaultWorkspaceID, Name: "New Wakeup", TargetType: "hermes", MinSeverity: "high",
		Events: []string{models.WakeupEventFindingOpened}, RepeatMode: models.WakeupRepeatOnce,
		Config: map[string]string{"url": "https://hermes.example.com/hook", "token": "hermes-token-secret"},
	})
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file, "--dry-run")
	if code != 0 {
		t.Fatalf("dry-run create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	if !strings.Contains(out, "created: 2") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") || !strings.Contains(out, "dry_run: true") {
		t.Fatalf("unexpected dry-run summary:\n%s", out)
	}
	if len(h.storedAlertChannels(t)) != 1 || len(h.storedWakeups(t)) != 1 {
		t.Fatalf("dry-run created resources")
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
	found = false
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "New Hook" && ch.Config["secret"] == "new-secret-0123456789" {
			found = true
		}
	}
	if !found {
		t.Fatalf("new channel missing secret: %+v", h.storedAlertChannels(t))
	}
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "created: 0") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("second create apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}

	// Updating an existing channel/wakeup without restating secrets preserves them.
	decl.AlertChannels[1].Config = map[string]string{"url": "https://hooks.example.com/new-updated"}
	decl.AlertChannels[1].Enabled = addr(false)
	decl.Wakeups[1].Config = map[string]string{"url": "https://hermes.example.com/hook-updated"}
	decl.Wakeups[1].RepeatMode = models.WakeupRepeatCooldown
	decl.Wakeups[1].CooldownMinutes = addr(20)
	file = writeConfigStruct(t, decl)
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "updated: 2") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("update existing apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "New Hook" && (ch.Enabled || ch.Config["url"] != "https://hooks.example.com/new-updated" || ch.Config["secret"] != "new-secret-0123456789") {
			t.Fatalf("updated channel = %+v", ch)
		}
	}
	for _, wk := range h.storedWakeups(t) {
		if wk.Name == "New Wakeup" && (wk.Config["url"] != "https://hermes.example.com/hook-updated" || wk.Config["token"] != "hermes-token-secret" || wk.CooldownMinutes != 20) {
			t.Fatalf("updated wakeup = %+v", wk)
		}
	}
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "created: 0") || !strings.Contains(out, "updated: 0") {
		t.Fatalf("third apply exit=%d stderr=%s stdout=%s", code, errOut, out)
	}

	// Absent resources are never deleted.
	reduced := decl
	reduced.Roles = nil
	reduced.Wakeups = nil
	file = writeConfigStruct(t, reduced)
	code, _, errOut = h.run("config", "apply", "--file", file)
	if code != 0 {
		t.Fatalf("apply without roles/wakeups exit=%d stderr=%s", code, errOut)
	}
	if len(h.storedWakeups(t)) != 2 {
		t.Fatalf("absent wakeups were deleted: %+v", h.storedWakeups(t))
	}
	roles, _ = h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	if len(roles) < 5 {
		t.Fatalf("absent roles deleted: %+v", roles)
	}

	// Unresolved masked secret on a newly created resource rejects before any write.
	bad := decl
	bad.Roles = append([]config.DeclarativeRole{}, decl.Roles...)
	bad.Roles[0].Description = "must-not-write"
	bad.AlertChannels = append(append([]config.DeclarativeAlertChannel{}, decl.AlertChannels...), config.DeclarativeAlertChannel{
		Workspace: models.DefaultWorkspaceID, Name: "Masked New", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/m", "secret": "********"},
	})
	badFile := writeConfigStruct(t, bad)
	if code, _, _ := h.run("config", "apply", "--file", badFile); code != 2 {
		t.Fatalf("masked new channel exit=%d, want 2", code)
	}
	roles, _ = h.store.ListWorkspaceRoles(context.Background(), models.DefaultWorkspaceID)
	for _, r := range roles {
		if r.Name == "Ops" && r.Description != "updated operations" {
			t.Fatalf("rejected apply wrote role description %q", r.Description)
		}
	}
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "Masked New" {
			t.Fatalf("rejected apply created masked channel")
		}
	}
	bad.Wakeups = append(append([]config.DeclarativeWakeup{}, decl.Wakeups...), config.DeclarativeWakeup{
		Workspace: models.DefaultWorkspaceID, Name: "Masked Wakeup", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/hook", "token": "****"},
	})
	badFile = writeConfigStruct(t, bad)
	if code, _, _ := h.run("config", "apply", "--file", badFile); code != 2 {
		t.Fatalf("masked new wakeup exit=%d, want 2", code)
	}
	for _, wk := range h.storedWakeups(t) {
		if wk.Name == "Masked Wakeup" {
			t.Fatalf("rejected apply created masked wakeup")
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
		AlertChannels: []config.DeclarativeAlertChannel{{
			Workspace: "ws_default", Name: "Email", Type: "email", MinSeverity: "high",
			Config: map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587", "from": "a@example.com", "to": "b@example.com", "password": "smtp-secret"},
		}},
		Wakeups: []config.DeclarativeWakeup{{
			Workspace: "ws_default", Name: "Hermes", TargetType: "hermes", MinSeverity: "critical",
			Config: map[string]string{"url": "https://hermes.example.com/hook", "secret": "hermes-secret-0123456789"},
		}},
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
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "created: 0") || !strings.Contains(out, "updated: 1") || !strings.Contains(out, "failed: 0") {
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
	beforeChannels := h.storedAlertChannels(t)
	beforeWakeups := h.storedWakeups(t)
	beforeWorkspaces, err := h.store.ListWorkspaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]config.DeclarativeConfig{
		"roles": {Roles: []config.DeclarativeRole{
			{Workspace: "ws_default", Name: "Dup", Permissions: []string{"hosts:read"}},
			{Workspace: "ws_default", Name: "dup", Permissions: []string{"findings:read"}},
		}},
		"alert channels": {AlertChannels: []config.DeclarativeAlertChannel{
			{Workspace: "ws_default", Name: "Dup", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/a"}},
			{Workspace: "ws_default", Name: "dup", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/b"}},
		}},
		"wakeups": {Wakeups: []config.DeclarativeWakeup{
			{Workspace: "ws_default", Name: "Dup", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/a"}},
			{Workspace: "ws_default", Name: "dup", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/b"}},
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
	if len(afterRoles) != len(beforeRoles) || len(h.storedAlertChannels(t)) != len(beforeChannels) || len(h.storedWakeups(t)) != len(beforeWakeups) || len(afterWorkspaces) != len(beforeWorkspaces) {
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
	const newChannelSecret = "rotated-channel-secret-6789"
	const newWakeupSecret = "rotated-wakeup-secret-6789"
	const newWakeupToken = "completely-new-token-secret"
	decl.AlertChannels[0].Config["secret"] = newChannelSecret
	decl.Wakeups[0].Config["secret"] = newWakeupSecret
	decl.Wakeups[0].Config["token"] = newWakeupToken
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "updated: 2") || !strings.Contains(out, "failed: 0") {
		t.Fatalf("secret replacement exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	var channelSecret, wakeupSecret, wakeupToken string
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "Hook" {
			channelSecret = ch.Config["secret"]
		}
	}
	for _, wk := range h.storedWakeups(t) {
		if wk.Name == "Agent Hook" {
			wakeupSecret = wk.Config["secret"]
			wakeupToken = wk.Config["token"]
		}
	}
	if channelSecret != newChannelSecret || wakeupSecret != newWakeupSecret || wakeupToken != newWakeupToken {
		t.Fatalf("secrets not replaced: channel=%q wakeup=%q token=%q", channelSecret, wakeupSecret, wakeupToken)
	}
}

func TestConfigExportAllowlistsAndSanitizesURLs(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	const extra = "EXTRA_LEAK_XYZ"
	channels := []models.AlertChannel{
		{ID: "ach_discord", WorkspaceID: models.DefaultWorkspaceID, Name: "ChDiscord", Type: models.AlertChannelDiscord, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"webhook_url": "https://discord.com/api/webhooks/1/channel-secret", "extra": extra}},
		{ID: "ach_slack", WorkspaceID: models.DefaultWorkspaceID, Name: "ChSlack", Type: models.AlertChannelSlack, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"webhook_url": "https://hooks.slack.com/services/T/B/channel-secret", "extra": extra}},
		{ID: "ach_telegram", WorkspaceID: models.DefaultWorkspaceID, Name: "ChTelegram", Type: models.AlertChannelTelegram, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"bot_token": "telegram-token-secret", "chat_id": "-100123", "api_base": "https://telegram.example.com:8443/bot?token=abc#frag", "extra": extra}},
		{ID: "ach_pagerduty", WorkspaceID: models.DefaultWorkspaceID, Name: "ChPagerDuty", Type: models.AlertChannelPagerDuty, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"routing_key": "pagerduty-key-secret", "endpoint": "https://events.pagerduty.com/v2/enqueue?api_key=abc#frag", "extra": extra}},
		{ID: "ach_email", WorkspaceID: models.DefaultWorkspaceID, Name: "ChEmail", Type: models.AlertChannelEmail, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587", "from": "a@example.com", "to": "b@example.com", "username": "mailer", "password": "smtp-password-secret", "require_starttls": "true", "extra": extra}},
		{ID: "ach_webhook", WorkspaceID: models.DefaultWorkspaceID, Name: "ChWebhook", Type: models.AlertChannelWebhook, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://hooks.example.com/hook?access_token=abc&foo=bar#frag", "secret": "webhook-secret-value", "extra": extra}},
	}
	for _, ch := range channels {
		if err := h.store.UpsertAlertChannel(ctx, ch); err != nil {
			t.Fatalf("seed channel %s: %v", ch.Name, err)
		}
	}
	wakeups := []models.AgentWakeup{
		{ID: "wkp_openclaw", WorkspaceID: models.DefaultWorkspaceID, Name: "WkOpenClaw", TargetType: models.WakeupTargetOpenClaw, Enabled: true, MinSeverity: models.SeverityHigh, Events: []string{models.WakeupEventFindingOpened}, CooldownMinutes: 30, MaxPerHour: 10, RepeatMode: models.WakeupRepeatCooldown, Config: map[string]string{"url": "https://user:pass@openclaw.example.com/hooks/agent?token=abc#frag", "agent_id": "main", "wake_mode": "now", "endpoint_mode": "agent", "deliver": "true", "prompt_template": "Alert {{title}}", "token": "openclaw-token-secret", "secret": "openclaw-hmac-secret", "extra": extra}},
		{ID: "wkp_hermes", WorkspaceID: models.DefaultWorkspaceID, Name: "WkHermes", TargetType: models.WakeupTargetHermes, Enabled: true, MinSeverity: models.SeverityHigh, Events: []string{models.WakeupEventFindingOpened}, CooldownMinutes: 30, MaxPerHour: 10, RepeatMode: models.WakeupRepeatCooldown, Config: map[string]string{"url": "https://hermes.example.com/hook?token=abc#frag", "prompt_template": "Hermes {{title}}", "token": "hermes-token-secret", "extra": extra}},
		{ID: "wkp_agent", WorkspaceID: models.DefaultWorkspaceID, Name: "WkAgent", TargetType: models.WakeupTargetAgentWebhook, Enabled: true, MinSeverity: models.SeverityHigh, Events: []string{models.WakeupEventFindingOpened}, CooldownMinutes: 30, MaxPerHour: 10, RepeatMode: models.WakeupRepeatCooldown, Config: map[string]string{"url": "https://user:pass@agent.example.com/hook?key=abc#frag", "prompt_template": "Agent {{title}}", "secret": "agent-hmac-secret", "auth_header": "Bearer tok", "extra": extra}},
	}
	for _, wk := range wakeups {
		if err := h.store.UpsertAgentWakeup(ctx, wk); err != nil {
			t.Fatalf("seed wakeup %s: %v", wk.Name, err)
		}
	}
	code, out, errOut := h.run("config", "export", "--json")
	if code != 0 {
		t.Fatalf("export exit=%d stderr=%s", code, errOut)
	}
	for _, leak := range []string{extra, "user:pass", "REDACTED", "password", "bot_token", "routing_key", "channel-secret", "openclaw-token-secret", "hermes-token-secret", "webhook-secret-value", "api_key=abc", "token=abc", "#frag"} {
		if strings.Contains(out, leak) {
			t.Fatalf("export leaked %q:\n%s", leak, out)
		}
	}
	var decl config.DeclarativeConfig
	if err := json.Unmarshal([]byte(out), &decl); err != nil {
		t.Fatalf("decode export: %v\n%s", err, out)
	}
	wantChannels := map[string]map[string]string{
		"ChDiscord":   {},
		"ChSlack":     {},
		"ChTelegram":  {"chat_id": "-100123", "api_base": "https://telegram.example.com:8443/bot"},
		"ChPagerDuty": {"endpoint": "https://events.pagerduty.com/v2/enqueue"},
		"ChEmail":     {"smtp_host": "smtp.example.com", "smtp_port": "587", "from": "a@example.com", "to": "b@example.com", "username": "mailer", "require_starttls": "true"},
		"ChWebhook":   {"url": "https://hooks.example.com/hook"},
	}
	if len(decl.AlertChannels) != len(wantChannels) {
		t.Fatalf("exported channels = %+v", decl.AlertChannels)
	}
	for _, ch := range decl.AlertChannels {
		want, ok := wantChannels[ch.Name]
		if !ok || !reflect.DeepEqual(ch.Config, want) {
			t.Fatalf("channel %s config = %#v, want %#v", ch.Name, ch.Config, want)
		}
	}
	wantWakeups := map[string]map[string]string{
		"WkOpenClaw": {"url": "https://openclaw.example.com/hooks/agent", "agent_id": "main", "wake_mode": "now", "endpoint_mode": "agent", "deliver": "true", "prompt_template": "Alert {{title}}"},
		"WkHermes":   {"url": "https://hermes.example.com/hook", "prompt_template": "Hermes {{title}}"},
		"WkAgent":    {"url": "https://agent.example.com/hook", "prompt_template": "Agent {{title}}"},
	}
	if len(decl.Wakeups) != len(wantWakeups) {
		t.Fatalf("exported wakeups = %+v", decl.Wakeups)
	}
	for _, wk := range decl.Wakeups {
		want, ok := wantWakeups[wk.Name]
		if !ok || !reflect.DeepEqual(wk.Config, want) {
			t.Fatalf("wakeup %s config = %#v, want %#v", wk.Name, wk.Config, want)
		}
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
	// Manually mask existing secrets to exercise server-side redacted round-trip preservation.
	decl.AlertChannels[0].Config["secret"] = "********"
	decl.Wakeups[0].Config["token"] = "****"
	decl.Wakeups[0].Config["secret"] = "****"
	decl.Wakeups[0].Config["auth_header"] = "****"
	// Channel secret is now masked but DNS/URL is unchanged; wakeup secret values must resolve against existing.
	file := writeConfigStruct(t, decl)
	code, applyOut, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(applyOut, "updated: 0") || !strings.Contains(applyOut, "failed: 0") {
		t.Fatalf("masked round-trip exit=%d stdout=%s stderr=%s", code, applyOut, errOut)
	}
	channels := h.storedAlertChannels(t)
	wakeups := h.storedWakeups(t)
	if channels[0].Config["secret"] != "hook-secret-0123456789" {
		t.Fatalf("channel secret lost: %v", channels[0].Config)
	}
	if wakeups[0].Config["token"] != "wakeup-token-secret" || wakeups[0].Config["secret"] != "wakeup-secret-0123456789" || wakeups[0].Config["auth_header"] != "Bearer tok" {
		t.Fatalf("wakeup secrets lost: %v", wakeups[0].Config)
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
		webURL     = "https://hooks.example.com/hook?access_token=abc&foo=bar#frag"
		apiBase    = "https://telegram.example.com:8443/bot?token=abc#frag"
		pdEndpoint = "https://events.pagerduty.com/v2/enqueue?api_key=abc#frag"
		wakeupURL  = "https://hermes.example.com/hook?token=abc#frag"
	)
	channels := []models.AlertChannel{
		{ID: "ach_url", WorkspaceID: models.DefaultWorkspaceID, Name: "Web", Type: models.AlertChannelWebhook, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": webURL, "secret": "hook-secret-0123456789"}},
		{ID: "ach_api", WorkspaceID: models.DefaultWorkspaceID, Name: "Telegram", Type: models.AlertChannelTelegram, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"bot_token": "telegram-token-secret", "chat_id": "-100123", "api_base": apiBase}},
		{ID: "ach_endpoint", WorkspaceID: models.DefaultWorkspaceID, Name: "PagerDuty", Type: models.AlertChannelPagerDuty, Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"routing_key": "pagerduty-key-secret", "endpoint": pdEndpoint}},
	}
	for _, ch := range channels {
		if err := h.store.UpsertAlertChannel(ctx, ch); err != nil {
			t.Fatalf("seed channel %s: %v", ch.Name, err)
		}
	}
	wakeups := []models.AgentWakeup{{ID: "wkp_url", WorkspaceID: models.DefaultWorkspaceID, Name: "Hermes", TargetType: models.WakeupTargetHermes, Enabled: true, MinSeverity: models.SeverityHigh, Events: []string{models.WakeupEventFindingOpened}, CooldownMinutes: 30, MaxPerHour: 10, RepeatMode: models.WakeupRepeatCooldown, Config: map[string]string{"url": wakeupURL, "prompt_template": "Hi {{case_id}}", "token": "hermes-token-secret"}}}
	for _, wk := range wakeups {
		if err := h.store.UpsertAgentWakeup(ctx, wk); err != nil {
			t.Fatalf("seed wakeup %s: %v", wk.Name, err)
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
	for i := range decl.AlertChannels {
		decl.AlertChannels[i].Enabled = addr(false)
	}
	decl.Wakeups[0].MinSeverity = "low"
	file = writeConfigStruct(t, decl)
	code, out, errOut = h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "failed: 0") || strings.Contains(out, "updated: 0") {
		t.Fatalf("update apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, ch := range h.storedAlertChannels(t) {
		switch ch.ID {
		case "ach_url":
			if ch.Config["url"] != webURL {
				t.Fatalf("webhook url credentials lost: %v", ch.Config)
			}
		case "ach_api":
			if ch.Config["api_base"] != apiBase {
				t.Fatalf("telegram api_base credentials lost: %v", ch.Config)
			}
		case "ach_endpoint":
			if ch.Config["endpoint"] != pdEndpoint {
				t.Fatalf("pagerduty endpoint credentials lost: %v", ch.Config)
			}
		}
	}
	for _, wk := range h.storedWakeups(t) {
		if wk.ID == "wkp_url" && wk.Config["url"] != wakeupURL {
			t.Fatalf("wakeup url credentials lost: %v", wk.Config)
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
	decl.AlertChannels[0].Config["secret"] = secret
	decl.Wakeups[0].Config["token"] = secret
	decl.Wakeups[0].Config["secret"] = secret
	file := writeConfigStruct(t, decl)
	code, out, errOut := h.run("config", "apply", "--file", file)
	if code != 0 || !strings.Contains(out, "failed: 0") {
		t.Fatalf("sentinel secret apply exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	if got := h.storedAlertChannels(t)[0].Config["secret"]; got != secret {
		t.Fatalf("channel secret = %q, want 32 p", got)
	}
	wk := h.storedWakeups(t)[0]
	if wk.Config["token"] != secret || wk.Config["secret"] != secret {
		t.Fatalf("wakeup secrets = %v", wk.Config)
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

func TestConfigApplyExportedIdempotentAndExplicitSecretNoop(t *testing.T) {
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
	beforePolicy, beforeChannels, beforeWakeups := h.storedPolicy(t), h.storedAlertChannels(t), h.storedWakeups(t)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("apply exported #2 = %+v", resp)
	}
	if !h.storedPolicy(t).UpdatedAt.Equal(beforePolicy.UpdatedAt) || h.storedAlertChannels(t)[0].UpdatedAt != beforeChannels[0].UpdatedAt || h.storedWakeups(t)[0].UpdatedAt != beforeWakeups[0].UpdatedAt {
		t.Fatalf("exported reapply mutated state")
	}
	decl.AlertChannels[0].Config["secret"] = "hook-secret-0123456789"
	file = writeConfigStruct(t, decl)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("explicit matching secret apply = %+v", resp)
	}
	const rotated = "rotated-channel-secret-6789"
	decl.AlertChannels[0].Config["secret"] = rotated
	file = writeConfigStruct(t, decl)
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 1 || resp.Failed != 0 {
		t.Fatalf("same-suffix rotation apply = %+v", resp)
	}
	if got := h.storedAlertChannels(t)[0].Config["secret"]; got != rotated {
		t.Fatalf("rotated secret = %q, want %q", got, rotated)
	}
	if resp := apply(t, file); resp.Created != 0 || resp.Updated != 0 || resp.Failed != 0 || resp.Unchanged == 0 {
		t.Fatalf("reapply rotated secret = %+v", resp)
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

	unsetFile := writeConfigFile(t, "alert_channels:\n  - workspace: ws_default\n    name: Hook\n    type: webhook\n    enabled: false\n    config:\n      url: https://hooks.example.com/x\n      secret: \"${"+unsetVar+"}\"\n")
	if code, _, errOut := h.run("config", "apply", "--file", unsetFile); code != 2 || !strings.Contains(errOut, "unresolved masked secret") {
		t.Fatalf("unset secret on existing resource exit=%d stderr=%s", code, errOut)
	}
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "Hook" && (!ch.Enabled || ch.Config["secret"] != "hook-secret-0123456789") {
			t.Fatalf("existing channel mutated despite unset secret: %+v", ch)
		}
	}

	aliasFile := writeConfigFile(t, "workspaces:\n  - id: ws_default\n    slug: primary_slug\n    name: PrimaryAlias\nalert_channels:\n  - workspace: ws_primary_slug\n    name: Hook\n    type: webhook\n    enabled: false\n    config:\n      url: https://hooks.example.com/x\n      secret: \"****\"\n")
	if code, out, errOut := h.run("config", "apply", "--file", aliasFile); code != 0 || !strings.Contains(out, "failed: 0") {
		t.Fatalf("declared alias secret preservation exit=%d stdout=%s stderr=%s", code, out, errOut)
	}
	for _, ch := range h.storedAlertChannels(t) {
		if ch.Name == "Hook" && (ch.Enabled || ch.Config["secret"] != "hook-secret-0123456789") {
			t.Fatalf("declared alias update lost secret or enabled state: %+v", ch)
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
