package config

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"gopkg.in/yaml.v3"
)

var configTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) { return sqlite.Open(path) })

func openDeclarativeStore(t *testing.T) *sqlite.SQLiteStore {
	t.Helper()
	return testdb.OpenMemory(t, configTestDBTemplate, sqlite.Open)
}

func assertReconcileReport(t *testing.T, report *ReconcileReport) {
	t.Helper()
	if report.WorkspacesEnsured != 1 ||
		report.PoliciesApplied != 1 ||
		report.RolesReconciled != 1 ||
		report.WebhooksUpserted != 2 {
		t.Fatalf("unexpected report counts: %+v", *report)
	}
	if len(report.Actions) != 5 {
		t.Fatalf("actions = %d, want 5: %+v", len(report.Actions), report.Actions)
	}
	for _, action := range report.Actions {
		if action.WorkspaceID == "" || action.Action == "" ||
			action.ResourceType == "" || action.ResourceID == "" || action.Message == "" {
			t.Fatalf("incomplete audit action: %+v", action)
		}
	}
}

func countWorkspaceName(t *testing.T, st *sqlite.SQLiteStore, name string) int {
	t.Helper()
	workspaces, err := st.ListWorkspaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ws := range workspaces {
		if ws.Name == name {
			n++
		}
	}
	return n
}

func TestReconcileDeclarativeEndToEnd(t *testing.T) {
	t.Setenv("WEBHOOK_SIGNING_SECRET", "  hook-signing-secret-0123456789  ")
	t.Setenv("WEBHOOK_AUTH_TOKEN", "header-token-secret")

	body := `
server:
  session_secret: "local-secret"
declarative:
  workspaces:
    - name: "Acme"
      policy:
        min_alert_severity: "medium"
        alert_cooldown_minutes: 15
        cert_warn_days: 21
        cert_high_days: 10
        heartbeat_offline_mins: 7
        enable_osv: false
        fedramp_mode: true
        compliance_baseline: "fedramp_moderate"
        runtime_allowlist:
          - " /usr/bin/bash "
          - "/usr/bin/bash"
          - ""
          - "/usr/bin/curl"
  roles:
    - workspace: "Acme"
      name: "responder"
      description: "Incident responders"
      permissions:
        - "hosts:read"
        - "findings:read"
        - "hosts:read"
  webhooks:
    - workspace: "Acme"
      name: "Primary Hook"
      url: "https://hooks.example.com/primary"
      signing_secret: "${WEBHOOK_SIGNING_SECRET}"
      headers:
        Authorization: "Bearer ${WEBHOOK_AUTH_TOKEN}"
        X-Trace: "trace-1"
      min_severity: "high"
      events: ["finding.critical", "case.opened"]
      cooldown_minutes: 15
      max_per_hour: 5
      repeat_mode: "once"
      prompt_template: "Investigate {{case_id}}"
      route_options:
        host_tags:
          env: "prod"
        categories: ["cve"]
        timeout_seconds: 12
        payload_mode: "compact"
    - workspace: "Acme"
      name: "Token Hook"
      url: "https://agent.example.com/hook"
      include_mcp_token: true
      min_severity: "high"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}
	if cfg.SessionSecret != "local-secret" {
		t.Fatalf("SessionSecret = %q, want local-secret", cfg.SessionSecret)
	}
	if len(cfg.Declarative.Webhooks) != 2 {
		t.Fatalf("declarative webhooks = %d, want 2", len(cfg.Declarative.Webhooks))
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()

	report, err := ReconcileDeclarative(ctx, st, cfg.Declarative)
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	assertReconcileReport(t, report)
	assertActionsHaveNoSecrets(t, report, "hook-signing-secret-0123456789", "header-token-secret")

	ws, err := st.GetWorkspaceByName(ctx, "Acme")
	if err != nil {
		t.Fatalf("get workspace: %v", err)
	}
	if ws.ID != "ws_acme" {
		t.Fatalf("workspace id = %q, want ws_acme", ws.ID)
	}

	policy, err := st.GetPolicy(ctx, ws.ID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if policy.MinAlertSeverity != models.SeverityMedium ||
		policy.AlertCooldownMinutes != 15 ||
		policy.CertWarnDays != 21 ||
		policy.CertHighDays != 10 ||
		policy.HeartbeatOfflineMins != 7 ||
		policy.EnableOSV ||
		!policy.FedRAMPMode ||
		policy.ComplianceBaseline != models.BaselineFedRAMPModerate {
		t.Fatalf("unexpected policy: %+v", *policy)
	}
	if want := []string{"/usr/bin/bash", "/usr/bin/curl"}; !slices.Equal(policy.RuntimeAllowlist, want) {
		t.Fatalf("runtime allowlist = %v, want %v", policy.RuntimeAllowlist, want)
	}

	role, err := st.GetWorkspaceRoleByName(ctx, ws.ID, "responder")
	if err != nil {
		t.Fatalf("get role: %v", err)
	}
	if role.Description != "Incident responders" {
		t.Errorf("role description = %q", role.Description)
	}
	if want := []string{"findings:read", "hosts:read"}; !slices.Equal(role.Permissions, want) {
		t.Errorf("role permissions = %v, want %v", role.Permissions, want)
	}

	webhookList, err := st.ListWebhooks(ctx, ws.ID)
	if err != nil {
		t.Fatalf("list webhooks: %v", err)
	}
	if len(webhookList) != 2 {
		t.Fatalf("webhooks = %d, want 2", len(webhookList))
	}
	primary := findWebhookByName(webhookList, "Primary Hook")
	if primary == nil {
		t.Fatal("Primary Hook not found")
	}
	if primary.Enabled != true ||
		primary.PayloadFormat != models.WebhookFormatNative ||
		primary.MinSeverity != models.SeverityHigh ||
		primary.CooldownMinutes != 15 ||
		primary.MaxPerHour != 5 ||
		primary.RepeatMode != models.WebhookRepeatOnce ||
		primary.IncludeMCPToken ||
		primary.PromptTemplate != "Investigate {{case_id}}" {
		t.Errorf("unexpected Primary Hook: %+v", *primary)
	}
	if got := primary.SigningSecret; got != "hook-signing-secret-0123456789" {
		t.Errorf("SigningSecret = %q, want trimmed expanded secret", got)
	}
	if !primary.SigningSecretConfigured {
		t.Error("SigningSecretConfigured = false, want true")
	}
	if got := primary.Headers["Authorization"]; got != "Bearer header-token-secret" {
		t.Errorf("Authorization header = %q, want expanded value", got)
	}
	if got := primary.Headers["X-Trace"]; got != "trace-1" {
		t.Errorf("X-Trace header = %q, want trace-1", got)
	}
	if want := []string{models.WebhookEventFindingCritical, models.WebhookEventCaseOpened}; !slices.Equal(primary.Events, want) {
		t.Errorf("Primary Hook events = %v, want %v", primary.Events, want)
	}
	if primary.RouteOptions.HostTags["env"] != "prod" ||
		!slices.Equal(primary.RouteOptions.Categories, []models.FindingCategory{models.CategoryCVE}) ||
		primary.RouteOptions.TimeoutSeconds == nil || *primary.RouteOptions.TimeoutSeconds != 12 ||
		primary.RouteOptions.PayloadMode != "compact" {
		t.Errorf("unexpected route options: %+v", primary.RouteOptions)
	}
	if primary.DelegatedByType != "" || primary.DelegatedByUserID != "" ||
		primary.DelegatedByKeyID != "" || len(primary.DelegatedPerms) != 0 {
		t.Errorf("unexpected Primary Hook delegation: type=%q user=%q key=%q perms=%v",
			primary.DelegatedByType, primary.DelegatedByUserID, primary.DelegatedByKeyID, primary.DelegatedPerms)
	}

	tokenHook := findWebhookByName(webhookList, "Token Hook")
	if tokenHook == nil {
		t.Fatal("Token Hook not found")
	}
	if !tokenHook.IncludeMCPToken ||
		tokenHook.Enabled != true ||
		tokenHook.PayloadFormat != models.WebhookFormatNative ||
		tokenHook.MinSeverity != models.SeverityHigh ||
		tokenHook.CooldownMinutes != notification.DefaultWebhookCooldownMinutes ||
		tokenHook.MaxPerHour != notification.DefaultWebhookMaxPerHour ||
		tokenHook.RepeatMode != models.WebhookRepeatCooldown {
		t.Errorf("unexpected Token Hook: %+v", *tokenHook)
	}
	if !slices.Equal(tokenHook.Events, notification.DefaultWebhookEvents()) {
		t.Errorf("Token Hook events = %v, want defaults", tokenHook.Events)
	}
	if tokenHook.SigningSecret != "" || tokenHook.SigningSecretConfigured {
		t.Errorf("Token Hook unexpected signing secret state: %+v", *tokenHook)
	}
	if tokenHook.DelegatedByType != models.WebhookDelegatorDeclarative ||
		tokenHook.DelegatedByUserID != "" ||
		tokenHook.DelegatedByKeyID != "" ||
		!slices.Equal(tokenHook.DelegatedPerms, models.ReadOnlyPermissions()) {
		t.Errorf("unexpected Token Hook delegation: type=%q user=%q key=%q perms=%v",
			tokenHook.DelegatedByType, tokenHook.DelegatedByUserID, tokenHook.DelegatedByKeyID, tokenHook.DelegatedPerms)
	}

	firstRoleID := role.ID
	firstPrimaryID := primary.ID
	firstTokenID := tokenHook.ID

	report, err = ReconcileDeclarative(ctx, st, cfg.Declarative)
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	assertReconcileReport(t, report)

	if got := countWorkspaceName(t, st, "Acme"); got != 1 {
		t.Fatalf("Acme workspaces = %d, want 1", got)
	}
	ws2, err := st.GetWorkspaceByName(ctx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if ws2.ID != ws.ID {
		t.Errorf("workspace id changed: %q -> %q", ws.ID, ws2.ID)
	}

	roles, err := st.ListWorkspaceRoles(ctx, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	responderCount := 0
	for _, r := range roles {
		if r.Name == "responder" {
			responderCount++
		}
	}
	if responderCount != 1 {
		t.Fatalf("responder roles = %d, want 1", responderCount)
	}
	role2, err := st.GetWorkspaceRoleByName(ctx, ws.ID, "responder")
	if err != nil {
		t.Fatal(err)
	}
	if role2.ID != firstRoleID {
		t.Errorf("role id changed: %q -> %q", firstRoleID, role2.ID)
	}

	webhooks2, err := st.ListWebhooks(ctx, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(webhooks2) != 2 {
		t.Fatalf("webhooks after second reconcile = %d, want 2", len(webhooks2))
	}
	if got := findWebhookByName(webhooks2, "Primary Hook"); got == nil || got.ID != firstPrimaryID || got.SigningSecret != "hook-signing-secret-0123456789" || got.Headers["Authorization"] != "Bearer header-token-secret" {
		t.Errorf("Primary Hook not idempotent: %+v", got)
	}
	if got := findWebhookByName(webhooks2, "Token Hook"); got == nil || got.ID != firstTokenID || !got.IncludeMCPToken || got.DelegatedByType != models.WebhookDelegatorDeclarative {
		t.Errorf("Token Hook not idempotent: %+v", got)
	}
}

func TestReconcileDeclarativeRoleUpdateIsIdempotent(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()

	decl := DeclarativeConfig{
		Roles: []DeclarativeRole{{
			Name:        "responder",
			Description: "Incident responders",
			Permissions: []string{"hosts:read", "findings:read"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	role, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, "responder")
	if err != nil {
		t.Fatalf("get role: %v", err)
	}

	decl.Roles[0].Description = "Updated responders"
	decl.Roles[0].Permissions = []string{"findings:read"}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	updated, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, "responder")
	if err != nil {
		t.Fatalf("get updated role: %v", err)
	}
	if updated.ID != role.ID {
		t.Fatalf("role id changed: %q -> %q", role.ID, updated.ID)
	}
	if updated.Description != "Updated responders" {
		t.Errorf("description = %q, want updated value", updated.Description)
	}
	if want := []string{"findings:read"}; !slices.Equal(updated.Permissions, want) {
		t.Errorf("permissions = %v, want %v", updated.Permissions, want)
	}

	roles, err := st.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range roles {
		if r.Name == "responder" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("responder roles = %d, want 1", n)
	}
}

func TestReconcileDeclarativeValidationErrors(t *testing.T) {
	cases := map[string]DeclarativeConfig{
		"invalid_payload_format": {
			Webhooks: []DeclarativeWebhook{{
				Name:          "Bad",
				URL:           "https://hooks.example.com/bad",
				PayloadFormat: "carrier_pigeon",
			}},
		},
		"reserved_system_role": {
			Roles: []DeclarativeRole{{
				Name:        "admin",
				Permissions: []string{"hosts:read"},
			}},
		},
		"ssrf_metadata_webhook": {
			Webhooks: []DeclarativeWebhook{{
				Name: "Bad",
				URL:  "http://169.254.169.254/latest",
			}},
		},
		"reserved_header": {
			Webhooks: []DeclarativeWebhook{{
				Name:    "BadHeader",
				URL:     "https://hooks.example.com/hook",
				Headers: map[string]string{"X-Vulnfrog-Signature": "forged"},
			}},
		},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			st := openDeclarativeStore(t)
			if _, err := ReconcileDeclarative(context.Background(), st, decl); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestReconcileDeclarativeValidationFailureWritesNothing(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()

	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name:   "Acme",
			Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")},
		}},
		Roles: []DeclarativeRole{{
			Workspace:   "Acme",
			Name:        "responder",
			Permissions: []string{"hosts:read"},
		}},
		Webhooks: []DeclarativeWebhook{
			{
				Workspace: "Acme",
				Name:      "Good",
				URL:       "https://hooks.example.com/good",
			},
			{
				Workspace: "Acme",
				Name:      "Bad",
				URL:       "http://169.254.169.254/latest",
			},
		},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err == nil {
		t.Fatal("expected validation error")
	}

	if got := countWorkspaceName(t, st, "Acme"); got != 0 {
		t.Fatalf("Acme workspaces = %d, want 0", got)
	}
	if _, err := st.GetPolicy(ctx, "ws_acme"); !errors.Is(err, models.ErrNotFound) {
		t.Fatalf("policy lookup error = %v, want ErrNotFound", err)
	}
	roles, err := st.ListWorkspaceRoles(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if role.Name == "responder" {
			t.Fatalf("role responder was written despite validation failure")
		}
	}
	webhookList, err := st.ListWebhooks(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(webhookList) != 0 {
		t.Fatalf("webhooks = %d, want 0", len(webhookList))
	}
}

func TestReconcileDeclarativePreservesSecretsWhenUnset(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()

	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "Hook",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: "hook-signing-secret-16b",
			Headers: map[string]string{
				"Authorization": "Bearer header-secret-value",
				"X-Trace":       "trace-old",
			},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}

	decl.Webhooks[0].SigningSecret = ""
	decl.Webhooks[0].Headers = map[string]string{
		"Authorization": "",
		"X-Trace":       "trace-new",
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}

	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	hook := findWebhookByName(list, "Hook")
	if hook == nil {
		t.Fatal("Hook webhook not found")
	}
	if hook.SigningSecret != "hook-signing-secret-16b" {
		t.Errorf("SigningSecret = %q, want preserved secret", hook.SigningSecret)
	}
	if hook.Headers["Authorization"] != "Bearer header-secret-value" {
		t.Errorf("Authorization = %q, want preserved header secret", hook.Headers["Authorization"])
	}
	if hook.Headers["X-Trace"] != "trace-new" {
		t.Errorf("X-Trace = %q, want trace-new", hook.Headers["X-Trace"])
	}
}

func strPtr(s string) *string {
	return &s
}

func assertActionsHaveNoSecrets(t *testing.T, report *ReconcileReport, secrets ...string) {
	t.Helper()
	for _, action := range report.Actions {
		for _, secret := range secrets {
			if strings.Contains(action.Message, secret) {
				t.Fatalf("audit action message leaked secret %q: %+v", secret, action)
			}
		}
	}
}

func TestReconcileDeclarativeTriagePromptAndCanaryPaths(t *testing.T) {
	t.Setenv("TRIAGE_ORG", "Acme Security")
	t.Setenv("CANARY_ROOT", "/srv/canary")

	body := `
declarative:
  workspaces:
    - name: "Acme"
      policy:
        default_triage_prompt: |
          You are the triage agent for ${TRIAGE_ORG}.
          Keep responses concise.
        canary_paths:
          - " ${CANARY_ROOT}//etc/passwd "
          - "/srv/canary/etc/passwd"
          - "/srv/canary/../canary/var/log/app.log"
          - ""
          - "/srv/canary/etc/shadow"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	report, err := ReconcileDeclarative(ctx, st, cfg.Declarative)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	policy, err := st.GetPolicy(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	wantPrompt := "You are the triage agent for Acme Security.\nKeep responses concise."
	if policy.DefaultTriagePrompt != wantPrompt {
		t.Errorf("DefaultTriagePrompt = %q, want %q", policy.DefaultTriagePrompt, wantPrompt)
	}
	wantPaths := []string{"/srv/canary/etc/passwd", "/srv/canary/var/log/app.log", "/srv/canary/etc/shadow"}
	if !slices.Equal(policy.CanaryPaths, wantPaths) {
		t.Errorf("CanaryPaths = %v, want %v", policy.CanaryPaths, wantPaths)
	}
	assertActionsHaveNoSecrets(t, report, "Acme Security")
}

func TestDeclarativeFapolicydPolicy(t *testing.T) {
	t.Setenv("FAPOLICYD_STANCE", " Required ")

	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name:   "Acme",
			Policy: &DeclarativePolicy{FapolicydPolicy: strPtr(" ${FAPOLICYD_STANCE} ")},
		}},
	}
	expandDeclarative(&decl)

	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := ApplyDeclarativePolicy(&policy, decl.Workspaces[0].Policy, time.Now().UTC()); err != nil {
		t.Fatalf("apply valid fapolicyd_policy: %v", err)
	}
	if policy.FapolicydPolicy != models.FapolicydPolicyRequired {
		t.Fatalf("fapolicyd_policy = %q, want %q", policy.FapolicydPolicy, models.FapolicydPolicyRequired)
	}

	policy = models.DefaultPolicy(models.DefaultWorkspaceID)
	err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{FapolicydPolicy: strPtr("sometimes")}, time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "invalid fapolicyd_policy") {
		t.Fatalf("invalid fapolicyd_policy error = %v", err)
	}
}

func TestReconcileDeclarativeWebhookRepeatMode(t *testing.T) {
	t.Setenv("WEBHOOK_REPEAT_MODE", "ONCE")
	body := `
declarative:
  webhooks:
    - name: "Once"
      url: "https://hooks.example.com/hook"
      repeat_mode: "${WEBHOOK_REPEAT_MODE}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, cfg.Declarative); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list webhooks: %v", err)
	}
	hook := findWebhookByName(list, "Once")
	if hook == nil {
		t.Fatal("Once webhook not found")
	}
	if hook.RepeatMode != models.WebhookRepeatOnce {
		t.Errorf("RepeatMode = %q, want %q", hook.RepeatMode, models.WebhookRepeatOnce)
	}
}

func TestReconcileDeclarativeWebhookRepeatModeDefaultsToCooldown(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name: "Default",
			URL:  "https://hooks.example.com/hook",
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list webhooks: %v", err)
	}
	hook := findWebhookByName(list, "Default")
	if hook == nil {
		t.Fatal("Default webhook not found")
	}
	if hook.RepeatMode != models.WebhookRepeatCooldown {
		t.Errorf("RepeatMode = %q, want %q", hook.RepeatMode, models.WebhookRepeatCooldown)
	}
	if hook.CooldownMinutes != notification.DefaultWebhookCooldownMinutes || hook.MaxPerHour != notification.DefaultWebhookMaxPerHour {
		t.Errorf("defaults = cooldown %d max %d, want %d/%d", hook.CooldownMinutes, hook.MaxPerHour, notification.DefaultWebhookCooldownMinutes, notification.DefaultWebhookMaxPerHour)
	}
	if hook.PayloadFormat != models.WebhookFormatNative || !hook.Enabled || hook.MinSeverity != models.SeverityHigh {
		t.Errorf("unexpected defaults: %+v", *hook)
	}
	if !slices.Equal(hook.Events, notification.DefaultWebhookEvents()) {
		t.Errorf("Events = %v, want default events", hook.Events)
	}
}

func TestReconcileDeclarativeInvalidRepeatMode(t *testing.T) {
	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:       "Bad",
			URL:        "https://hooks.example.com/hook",
			RepeatMode: "sometimes",
		}},
	}
	_, err := ReconcileDeclarative(context.Background(), st, decl)
	if err == nil || !strings.Contains(err.Error(), "repeat_mode") {
		t.Fatalf("error = %v, want invalid repeat_mode error", err)
	}
}

func TestReconcileDeclarativeRejectsMappedMetadataEgress(t *testing.T) {
	cases := map[string]DeclarativeConfig{
		"mapped_v4": {Webhooks: []DeclarativeWebhook{{
			Name: "Bad",
			URL:  "http://[::ffff:169.254.169.254]/",
		}}},
		"mapped_v6": {Webhooks: []DeclarativeWebhook{{
			Name: "BadMetadata",
			URL:  "http://[::ffff:a9fe:a9fe]/latest",
		}}},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			st := openDeclarativeStore(t)
			if _, err := ReconcileDeclarative(context.Background(), st, decl); err == nil {
				t.Fatal("expected metadata egress rejection")
			}
		})
	}
}

func TestReconcileDeclarativeRejectsMaskedWebhookSecrets(t *testing.T) {
	cases := map[string]DeclarativeConfig{
		"signing_secret": {Webhooks: []DeclarativeWebhook{{
			Name:          "Masked",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: secret.Masked,
		}}},
		"sensitive_header": {Webhooks: []DeclarativeWebhook{{
			Name:    "MaskedHeader",
			URL:     "https://hooks.example.com/hook",
			Headers: map[string]string{"Authorization": "****oken"},
		}}},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			st := openDeclarativeStore(t)
			_, err := ReconcileDeclarative(context.Background(), st, decl)
			if err == nil || !strings.Contains(err.Error(), "unresolved") {
				t.Fatalf("error = %v, want unresolved masked secret", err)
			}
		})
	}
}

func TestReconcileDeclarativeRejectsShortHMACSecrets(t *testing.T) {
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "ShortSecret",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: "short-secret",
		}},
	}
	st := openDeclarativeStore(t)
	_, err := ReconcileDeclarative(context.Background(), st, decl)
	if err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("error = %v, want HMAC secret length error", err)
	}
}

func TestReconcileDeclarativeAcceptsEmptyOrLongHMACSecrets(t *testing.T) {
	long := strings.Repeat("s", 16)
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{
			{Name: "EmptySecret", URL: "https://hooks.example.com/empty"},
			{Name: "LongSecret", URL: "https://hooks.example.com/secret", SigningSecret: long},
		},
	}
	st := openDeclarativeStore(t)
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	list, err := st.ListWebhooks(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if empty := findWebhookByName(list, "EmptySecret"); empty == nil || empty.SigningSecret != "" || empty.SigningSecretConfigured {
		t.Fatalf("EmptySecret = %+v, want unset secret", empty)
	}
	preserved := findWebhookByName(list, "LongSecret")
	if preserved == nil {
		t.Fatal("LongSecret webhook not found")
	}
	if preserved.SigningSecret != long {
		t.Errorf("LongSecret SigningSecret = %q, want preserved", preserved.SigningSecret)
	}
}

func TestPreserveEmptySensitiveHeaders(t *testing.T) {
	got := preserveEmptySensitiveHeaders(map[string]string{
		"Authorization": "",
		"X-Trace":       "",
	}, map[string]string{
		"Authorization": "Bearer existing-secret",
	})
	if got["Authorization"] != "Bearer existing-secret" {
		t.Errorf("Authorization = %q, want preserved", got["Authorization"])
	}
	if got["X-Trace"] != "" {
		t.Errorf("X-Trace = %q, want empty", got["X-Trace"])
	}
	if preserveEmptySensitiveHeaders(nil, map[string]string{"Authorization": "x"}) != nil {
		t.Error("nil incoming headers should stay nil")
	}
}

func TestReconcileDeclarativeDefaultAlertSeverityInheritance(t *testing.T) {
	t.Setenv("WORKSPACE_DEFAULT_ALERT_SEVERITY", "critical")
	body := `
declarative:
  workspaces:
    - name: "Acme"
      policy:
        default_alert_severity: "${WORKSPACE_DEFAULT_ALERT_SEVERITY}"
  webhooks:
    - workspace: "Acme"
      name: "Inherited"
      url: "https://hooks.example.com/inherited"
      events: ["finding.critical", "cve.kev", "case.opened"]
    - workspace: "Acme"
      name: "Explicit"
      url: "https://hooks.example.com/explicit"
      min_severity: "low"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, cfg.Declarative); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	policy, err := st.GetPolicy(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if policy.DefaultAlertSeverity != models.SeverityCritical {
		t.Fatalf("DefaultAlertSeverity = %q, want %q", policy.DefaultAlertSeverity, models.SeverityCritical)
	}

	list, err := st.ListWebhooks(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("list webhooks: %v", err)
	}
	inherited := findWebhookByName(list, "Inherited")
	if inherited == nil || inherited.MinSeverity != models.SeverityCritical {
		t.Fatalf("inherited webhook = %+v, want min severity critical", inherited)
	}
	wantEvents := []string{models.WebhookEventFindingCritical, models.WebhookEventCVEKEV, models.WebhookEventCaseOpened}
	if !slices.Equal(inherited.Events, wantEvents) {
		t.Errorf("Inherited events = %v, want %v", inherited.Events, wantEvents)
	}
	explicit := findWebhookByName(list, "Explicit")
	if explicit == nil || explicit.MinSeverity != models.SeverityLow {
		t.Fatalf("explicit webhook = %+v, want min severity low", explicit)
	}
}

func TestReconcileDeclarativeDefaultAlertSeverityFromStoredPolicy(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()

	policy, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	policy.DefaultAlertSeverity = models.SeverityMedium
	if err := st.UpsertPolicy(ctx, *policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}

	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name: "Stored",
			URL:  "https://hooks.example.com/hook",
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list webhooks: %v", err)
	}
	hook := findWebhookByName(list, "Stored")
	if hook == nil || hook.MinSeverity != models.SeverityMedium {
		t.Fatalf("stored policy webhook = %+v, want min severity medium", hook)
	}
}

func TestDeclarativeDefaultAlertSeverityRejectsInvalid(t *testing.T) {
	for _, invalid := range []string{"info", "unknown", " ", ""} {
		name := invalid
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			policy := models.DefaultPolicy(models.DefaultWorkspaceID)
			err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{DefaultAlertSeverity: strPtr(invalid)}, time.Now().UTC())
			if err == nil || !strings.Contains(err.Error(), "invalid default_alert_severity") {
				t.Fatalf("error = %v, want invalid default_alert_severity", err)
			}
		})
	}

	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name:   "Acme",
			Policy: &DeclarativePolicy{DefaultAlertSeverity: strPtr("info")},
		}},
	}
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err == nil {
		t.Fatal("expected invalid default_alert_severity to fail reconciliation")
	}
}

func TestReconcileDeclarativeValidatesRuntimeAllowlistGlobs(t *testing.T) {
	ctx := context.Background()
	bad := []string{"/dev/shm/*", "*", "runtime-memfd-exec:/dev/shm/*"}
	for _, entry := range bad {
		allowlist := []string{entry}
		decl := DeclarativeConfig{Workspaces: []DeclarativeWorkspace{{
			Name:   "GlobBad",
			Policy: &DeclarativePolicy{RuntimeAllowlist: &allowlist},
		}}}
		if _, err := ReconcileDeclarative(ctx, openDeclarativeStore(t), decl); err == nil {
			t.Errorf("ReconcileDeclarative accepted broad allowlist %q", entry)
		}
	}

	allowlist := []string{"runtime-memfd-exec:/dev/shm/hstgr.*/f"}
	decl := DeclarativeConfig{Workspaces: []DeclarativeWorkspace{{
		Name:   "GlobGood",
		Policy: &DeclarativePolicy{RuntimeAllowlist: &allowlist},
	}}}
	st := openDeclarativeStore(t)
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("ReconcileDeclarative rejected valid scoped glob: %v", err)
	}
	ws, err := st.GetWorkspaceByName(ctx, "GlobGood")
	if err != nil {
		t.Fatalf("get workspace: %v", err)
	}
	policy, err := st.GetPolicy(ctx, ws.ID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if want := []string{"runtime-memfd-exec:/dev/shm/hstgr.*/f"}; !slices.Equal(policy.RuntimeAllowlist, want) {
		t.Fatalf("runtime allowlist = %v, want %v", policy.RuntimeAllowlist, want)
	}
}

func TestDeclarativeWebhookIncludeMCPTokenRequiresHTTPS(t *testing.T) {
	now := time.Now().UTC()
	httpToken := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:            "TokenHTTP",
			URL:             "http://hooks.example.com/hook",
			IncludeMCPToken: true,
		}},
	}
	if err := ValidateDeclarativeConfig(httpToken, now); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("non-HTTPS token webhook error = %v, want HTTPS requirement", err)
	}
	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, httpToken); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("ReconcileDeclarative error = %v, want HTTPS requirement", err)
	}
	if list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID); err != nil || len(list) != 0 {
		t.Fatalf("webhooks written despite HTTPS rejection: %v err=%v", list, err)
	}

	httpsToken := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:            "TokenHTTPS",
			URL:             "https://hooks.example.com/hook",
			IncludeMCPToken: true,
		}},
	}
	if err := ValidateDeclarativeConfig(httpsToken, now); err != nil {
		t.Fatalf("HTTPS token webhook rejected offline: %v", err)
	}
	if _, err := ReconcileDeclarative(ctx, st, httpsToken); err != nil {
		t.Fatalf("reconcile HTTPS token webhook: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	hook := findWebhookByName(list, "TokenHTTPS")
	if hook == nil || !hook.IncludeMCPToken {
		t.Fatalf("TokenHTTPS = %+v, want include_mcp_token true", hook)
	}
	if hook.DelegatedByType != models.WebhookDelegatorDeclarative ||
		!slices.Equal(hook.DelegatedPerms, models.ReadOnlyPermissions()) {
		t.Fatalf("delegation = type %q perms %v, want declarative read-only", hook.DelegatedByType, hook.DelegatedPerms)
	}
}

func TestExportDeclarativeWebhookMasksSecrets(t *testing.T) {
	original := models.Webhook{
		ID:              "whk_export",
		WorkspaceID:     "ws_acme",
		Name:            "Hook",
		URL:             "https://user:supersecret@hooks.example.com/path?token=query-secret-value&mode=1",
		Enabled:         true,
		PayloadFormat:   models.WebhookFormatCompact,
		SigningSecret:   "signing-secret-0123456789",
		Headers:         map[string]string{"Authorization": "Bearer header-secret-0123456789", "X-Api-Key": "api-key-secret", "X-Trace": "trace-value"},
		MinSeverity:     models.SeverityHigh,
		Events:          []string{models.WebhookEventCaseOpened},
		CooldownMinutes: 15,
		MaxPerHour:      5,
		RepeatMode:      models.WebhookRepeatOnce,
		PromptTemplate:  "Investigate {{case_id}}",
		RouteOptions: models.RouteOptions{
			HostTags:       map[string]string{"env": "prod"},
			Categories:     []models.FindingCategory{models.CategoryCVE},
			TimeoutSeconds: intPtr(12),
			PayloadMode:    "compact",
		},
	}
	exported := ExportDeclarativeWebhook(original)
	if exported.Workspace != "ws_acme" || exported.Name != "Hook" {
		t.Fatalf("exported identity = %+v", exported)
	}
	if exported.Enabled == nil || !*exported.Enabled || exported.PayloadFormat != "compact" || exported.MinSeverity != "high" {
		t.Fatalf("exported scalar fields = %+v", exported)
	}
	if exported.CooldownMinutes == nil || *exported.CooldownMinutes != 15 || exported.MaxPerHour == nil || *exported.MaxPerHour != 5 {
		t.Fatalf("exported limits = %+v", exported)
	}
	if exported.RepeatMode != models.WebhookRepeatOnce || exported.PromptTemplate != "Investigate {{case_id}}" {
		t.Fatalf("exported mode/prompt = %+v", exported)
	}
	if !slices.Equal(exported.Events, original.Events) {
		t.Errorf("exported events = %v, want %v", exported.Events, original.Events)
	}
	if exported.RouteOptions == nil || exported.RouteOptions.HostTags["env"] != "prod" ||
		!slices.Equal(exported.RouteOptions.Categories, []models.FindingCategory{models.CategoryCVE}) ||
		exported.RouteOptions.TimeoutSeconds == nil || *exported.RouteOptions.TimeoutSeconds != 12 ||
		exported.RouteOptions.PayloadMode != "compact" {
		t.Fatalf("exported route options = %+v", exported.RouteOptions)
	}
	if want := secret.Mask(original.SigningSecret, 4); exported.SigningSecret != want {
		t.Errorf("SigningSecret = %q, want masked %q", exported.SigningSecret, want)
	}
	if want := secret.Mask(original.Headers["Authorization"], 4); exported.Headers["Authorization"] != want {
		t.Errorf("Authorization = %q, want masked %q", exported.Headers["Authorization"], want)
	}
	if want := secret.Mask(original.Headers["X-Api-Key"], 4); exported.Headers["X-Api-Key"] != want {
		t.Errorf("X-Api-Key = %q, want masked %q", exported.Headers["X-Api-Key"], want)
	}
	if exported.Headers["X-Trace"] != "trace-value" {
		t.Errorf("X-Trace = %q, want unchanged", exported.Headers["X-Trace"])
	}

	rawDecl := DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
		Workspace:     original.WorkspaceID,
		Name:          original.Name,
		URL:           original.URL,
		Enabled:       boolPtr(true),
		SigningSecret: original.SigningSecret,
		Headers:       map[string]string{"Authorization": original.Headers["Authorization"], "X-Api-Key": original.Headers["X-Api-Key"], "X-Trace": original.Headers["X-Trace"]},
	}}}
	safeDecl := ExportDeclarativeConfig(rawDecl)
	if rawDecl.Webhooks[0].SigningSecret != original.SigningSecret {
		t.Error("ExportDeclarativeConfig mutated input signing secret")
	}
	rawYAML, err := yaml.Marshal(DeclarativeConfig{Webhooks: []DeclarativeWebhook{exported}})
	if err != nil {
		t.Fatalf("marshal exported webhook: %v", err)
	}
	safeYAML, err := yaml.Marshal(safeDecl)
	if err != nil {
		t.Fatalf("marshal safe declarative config: %v", err)
	}
	for _, leak := range []string{
		original.SigningSecret, "header-secret-0123456789", "api-key-secret",
		"supersecret", "query-secret-value",
	} {
		if strings.Contains(string(rawYAML), leak) {
			t.Errorf("exported webhook yaml leaked %q: %s", leak, rawYAML)
		}
		if strings.Contains(string(safeYAML), leak) {
			t.Errorf("safe declarative yaml leaked %q: %s", leak, safeYAML)
		}
	}
	safeHook := safeDecl.Webhooks[0]
	if safeHook.SigningSecret != secret.Mask(original.SigningSecret, 4) ||
		safeHook.Headers["Authorization"] != secret.Mask(original.Headers["Authorization"], 4) ||
		strings.Contains(safeHook.URL, "supersecret") || strings.Contains(safeHook.URL, "query-secret-value") {
		t.Fatalf("ExportDeclarativeConfig did not mask secrets: %+v", safeHook)
	}
}

func TestExportDeclarativeConfigRoundTripPreservesSecrets(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	raw := DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
		Workspace:     models.DefaultWorkspaceID,
		Name:          "RoundTrip",
		URL:           "https://hooks.example.com/hook",
		SigningSecret: "signing-secret-0123456789",
		Headers:       map[string]string{"Authorization": "Bearer header-secret-0123456789", "X-Trace": "trace-value"},
	}}}
	if _, err := ReconcileDeclarative(ctx, st, raw); err != nil {
		t.Fatalf("seed reconcile: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	hook := findWebhookByName(list, "RoundTrip")
	if hook == nil {
		t.Fatal("RoundTrip webhook not found")
	}
	exported := ExportDeclarativeWebhook(*hook)
	exportedDecl := ExportDeclarativeConfig(DeclarativeConfig{Webhooks: []DeclarativeWebhook{exported}})
	if err := ValidateDeclarativeConfig(exportedDecl, time.Now().UTC()); err != nil {
		t.Fatalf("exported config rejected offline: %v", err)
	}
	if _, err := ReconcileDeclarative(ctx, st, exportedDecl); err != nil {
		t.Fatalf("apply exported config: %v", err)
	}
	list, err = st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	updated := findWebhookByName(list, "RoundTrip")
	if updated == nil || updated.ID != hook.ID {
		t.Fatalf("RoundTrip webhook after round trip = %+v, want id %q", updated, hook.ID)
	}
	if updated.SigningSecret != "signing-secret-0123456789" {
		t.Errorf("SigningSecret = %q, want preserved raw secret", updated.SigningSecret)
	}
	if updated.Headers["Authorization"] != "Bearer header-secret-0123456789" {
		t.Errorf("Authorization = %q, want preserved raw header", updated.Headers["Authorization"])
	}
	if updated.Headers["X-Trace"] != "trace-value" {
		t.Errorf("X-Trace = %q, want trace-value", updated.Headers["X-Trace"])
	}
}

func TestReconcileDeclarativeRoleExpansionRevokesPendingInvites(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	now := time.Now().UTC()

	initial := DeclarativeConfig{
		Roles: []DeclarativeRole{
			{
				Name:        "responder",
				Description: "Incident responders",
				Permissions: []string{models.PermHostsRead},
			},
			{
				Name:        "auditor",
				Description: "Auditors",
				Permissions: []string{models.PermLogsRead},
			},
		},
	}
	if _, err := ReconcileDeclarative(ctx, st, initial); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	responder, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, "responder")
	if err != nil {
		t.Fatalf("get responder role: %v", err)
	}
	auditor, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, "auditor")
	if err != nil {
		t.Fatalf("get auditor role: %v", err)
	}

	if err := st.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: models.DefaultWorkspaceID,
		Email:       "pending-responder@example.com",
		RoleID:      responder.ID,
		TokenHash:   "decl_inv_pending_responder",
		TokenPrefix: "vfi_decl",
		InvitedBy:   "usr_admin",
		ExpiresAt:   now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create pending responder invite: %v", err)
	}
	if err := st.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: models.DefaultWorkspaceID,
		Email:       "pending-auditor@example.com",
		RoleID:      auditor.ID,
		TokenHash:   "decl_inv_pending_auditor",
		TokenPrefix: "vfi_decl",
		InvitedBy:   "usr_admin",
		ExpiresAt:   now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create pending auditor invite: %v", err)
	}

	expanded := DeclarativeConfig{
		Roles: []DeclarativeRole{
			{
				Name:        "responder",
				Description: "Incident responders",
				Permissions: []string{models.PermHostsRead, models.PermFindingsRead},
			},
		},
	}
	if _, err := ReconcileDeclarative(ctx, st, expanded); err != nil {
		t.Fatalf("declarative role expansion failed with active invite: %v", err)
	}

	updated, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, "responder")
	if err != nil {
		t.Fatalf("get expanded responder role: %v", err)
	}
	if !slices.Equal(updated.Permissions, []string{models.PermFindingsRead, models.PermHostsRead}) {
		t.Fatalf("expanded responder permissions = %v", updated.Permissions)
	}
	if _, err := st.GetWorkspaceInviteByHash(ctx, "decl_inv_pending_responder"); !errors.Is(err, models.ErrNotFound) {
		t.Fatalf("pending responder invite after expansion = %v, want ErrNotFound", err)
	}
	if _, err := st.GetWorkspaceInviteByHash(ctx, "decl_inv_pending_auditor"); err != nil {
		t.Fatalf("unrelated auditor invite should remain intact: %v", err)
	}
}

func boolPtr(v bool) *bool {
	return &v
}

func intPtr(v int) *int {
	return &v
}

func TestDeclarativePolicyOptionsMergeAndValidation(t *testing.T) {
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	ports := []int{8443, 22, 8443}
	exceptions := []models.ScanException{{
		ID:          "ex-1",
		RuleID:      "CVE-2026-0001",
		PackageName: "openssl",
		Ecosystem:   "deb",
		Reason:      "Mitigated by vendor patch window",
		ExpiresAt:   expires,
	}}
	spec := &DeclarativePolicy{
		EnforceMinAlertSeverity:      boolPtr(true),
		Storm:                        &DeclarativeStormPolicy{Threshold: intPtr(50)},
		ScanGate:                     &DeclarativeScanGatePolicy{FailOn: strPtr("medium"), FailOnKEV: boolPtr(true), FailOnUnknown: boolPtr(true), Exceptions: &exceptions},
		SLADays:                      &DeclarativeSLAPolicy{KEV: intPtr(10), DueSoon: intPtr(5)},
		AdditionalSensitivePorts:     &ports,
		SSHFailedThreshold:           intPtr(25),
		SSHQuietHours:                intPtr(48),
		RequireSuppressionReason:     boolPtr(true),
		MaxSuppressionHours:          intPtr(72),
		VerificationFreshnessMinutes: intPtr(5),
		NotificationMaxAttempts:      intPtr(3),
		NotificationRetrySeconds:     intPtr(10),
	}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := ApplyDeclarativePolicy(&policy, spec, now); err != nil {
		t.Fatalf("apply policy options: %v", err)
	}
	if !policy.EnforceMinAlertSeverity || !policy.RequireSuppressionReason {
		t.Fatalf("bool policy options not applied: %+v", policy.PolicyOptions)
	}
	if policy.Storm == nil || policy.Storm.WindowSeconds != 60 || policy.Storm.Threshold != 50 || policy.Storm.PauseSeconds != 900 {
		t.Fatalf("merged storm = %+v", policy.Storm)
	}
	if policy.SLADays == nil || policy.SLADays.KEV != 10 || policy.SLADays.Critical != 30 || policy.SLADays.DueSoon != 5 {
		t.Fatalf("merged sla = %+v", policy.SLADays)
	}
	if policy.ScanGate == nil || policy.ScanGate.FailOn != models.SeverityMedium || !policy.ScanGate.FailOnKEV || !policy.ScanGate.FailOnUnknown || len(policy.ScanGate.Exceptions) != 1 {
		t.Fatalf("scan gate = %+v", policy.ScanGate)
	}
	if want := []int{22, 8443}; !slices.Equal(policy.AdditionalSensitivePorts, want) {
		t.Fatalf("ports = %v, want %v", policy.AdditionalSensitivePorts, want)
	}
	if *policy.SSHFailedThreshold != 25 || *policy.SSHQuietHours != 48 || *policy.MaxSuppressionHours != 72 ||
		*policy.VerificationFreshnessMinutes != 5 || *policy.NotificationMaxAttempts != 3 || *policy.NotificationRetrySeconds != 10 {
		t.Fatalf("int policy options = %+v", policy.PolicyOptions)
	}

	partial := &DeclarativePolicy{
		Storm:   &DeclarativeStormPolicy{WindowSeconds: intPtr(120)},
		SLADays: &DeclarativeSLAPolicy{Critical: intPtr(45)},
	}
	if err := ApplyDeclarativePolicy(&policy, partial, now); err != nil {
		t.Fatalf("apply partial options: %v", err)
	}
	if policy.Storm.Threshold != 50 || policy.Storm.WindowSeconds != 120 || policy.Storm.PauseSeconds != 900 {
		t.Fatalf("partial storm = %+v", policy.Storm)
	}
	if policy.SLADays.KEV != 10 || policy.SLADays.Critical != 45 || policy.SLADays.DueSoon != 5 {
		t.Fatalf("partial sla = %+v", policy.SLADays)
	}
	if *policy.SSHFailedThreshold != 25 || len(policy.AdditionalSensitivePorts) != 2 {
		t.Fatalf("omitted options were not preserved: %+v", policy.PolicyOptions)
	}

	badCases := map[string]*DeclarativePolicy{
		"storm_zero":               {Storm: &DeclarativeStormPolicy{WindowSeconds: intPtr(0)}},
		"storm_threshold_low":      {Storm: &DeclarativeStormPolicy{Threshold: intPtr(1)}},
		"storm_pause_high":         {Storm: &DeclarativeStormPolicy{PauseSeconds: intPtr(86401)}},
		"scan_gate_bad_fail_on":    {ScanGate: &DeclarativeScanGatePolicy{FailOn: strPtr("bogus")}},
		"scan_gate_bad_exception":  {ScanGate: &DeclarativeScanGatePolicy{Exceptions: &[]models.ScanException{{ID: "ex", RuleID: "CVE-1", PackageName: "p", Ecosystem: "deb", Reason: "ok", ExpiresAt: now.Add(-time.Hour)}}}},
		"sla_zero":                 {SLADays: &DeclarativeSLAPolicy{KEV: intPtr(0)}},
		"sla_due_soon_zero":        {SLADays: &DeclarativeSLAPolicy{DueSoon: intPtr(0)}},
		"bad_sensitive_port":       {AdditionalSensitivePorts: &[]int{70000}},
		"ssh_failed_zero":          {SSHFailedThreshold: intPtr(0)},
		"ssh_quiet_zero":           {SSHQuietHours: intPtr(0)},
		"max_suppression_negative": {MaxSuppressionHours: intPtr(-1)},
		"freshness_zero":           {VerificationFreshnessMinutes: intPtr(0)},
		"freshness_high":           {VerificationFreshnessMinutes: intPtr(16)},
		"max_attempts_zero":        {NotificationMaxAttempts: intPtr(0)},
		"max_attempts_high":        {NotificationMaxAttempts: intPtr(11)},
		"retry_seconds_zero":       {NotificationRetrySeconds: intPtr(0)},
		"retry_seconds_high":       {NotificationRetrySeconds: intPtr(301)},
	}
	for name, spec := range badCases {
		t.Run(name, func(t *testing.T) {
			p := models.DefaultPolicy(models.DefaultWorkspaceID)
			if err := ApplyDeclarativePolicy(&p, spec, now); err == nil {
				t.Fatalf("expected validation error for %+v", spec)
			}
		})
	}
}

func TestDeclarativeSharedValidationParity(t *testing.T) {
	now := time.Now().UTC()
	policyCases := map[string]*DeclarativePolicy{
		"invalid_canary_relative": {CanaryPaths: &[]string{"relative/path"}},
		"invalid_canary_root":     {CanaryPaths: &[]string{"/"}},
		"invalid_allowlist":       {RuntimeAllowlist: &[]string{"*"}},
		"untrusted_policy_prompt": {DefaultTriagePrompt: strPtr("{{untrusted}}")},
	}
	for name, spec := range policyCases {
		t.Run(name, func(t *testing.T) {
			p := models.DefaultPolicy(models.DefaultWorkspaceID)
			if err := ApplyDeclarativePolicy(&p, spec, now); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	webhookCases := map[string]DeclarativeConfig{
		"untrusted_webhook_prompt": {
			Webhooks: []DeclarativeWebhook{{
				Name:           "BadPrompt",
				URL:            "https://hooks.example.com/hook",
				PromptTemplate: "{{untrusted}}",
			}},
		},
		"webhook_http_mcp_token": {
			Webhooks: []DeclarativeWebhook{{
				Name:            "Token",
				URL:             "http://hooks.example.com/hook",
				IncludeMCPToken: true,
			}},
		},
		"webhook_bad_payload_format": {
			Webhooks: []DeclarativeWebhook{{
				Name:          "BadFormat",
				URL:           "https://hooks.example.com/hook",
				PayloadFormat: "tiny",
			}},
		},
		"webhook_bad_payload_mode": {
			Webhooks: []DeclarativeWebhook{{
				Name:         "BadMode",
				URL:          "https://hooks.example.com/hook",
				RouteOptions: &models.NotificationRouteOptions{PayloadMode: "tiny"},
			}},
		},
		"webhook_bad_categories": {
			Webhooks: []DeclarativeWebhook{{
				Name:         "BadCats",
				URL:          "https://hooks.example.com/hook",
				RouteOptions: &models.NotificationRouteOptions{Categories: []models.FindingCategory{"nope"}},
			}},
		},
		"webhook_bad_timeout": {
			Webhooks: []DeclarativeWebhook{{
				Name:         "BadTimeout",
				URL:          "https://hooks.example.com/hook",
				RouteOptions: &models.NotificationRouteOptions{TimeoutSeconds: intPtr(0)},
			}},
		},
		"webhook_bad_cooldown": {
			Webhooks: []DeclarativeWebhook{{
				Name:            "BadCooldown",
				URL:             "https://hooks.example.com/hook",
				CooldownMinutes: intPtr(43201),
			}},
		},
		"webhook_bad_event": {
			Webhooks: []DeclarativeWebhook{{
				Name:   "BadEvent",
				URL:    "https://hooks.example.com/hook",
				Events: []string{"not.an.event"},
			}},
		},
		"webhook_negative_max_per_hour": {
			Webhooks: []DeclarativeWebhook{{
				Name:       "BadRate",
				URL:        "https://hooks.example.com/hook",
				MaxPerHour: intPtr(-1),
			}},
		},
	}
	for name, decl := range webhookCases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReconcileDeclarative(ctx, st, decl); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}

	valid := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name: "Acme",
			Policy: &DeclarativePolicy{
				ScanGate: &DeclarativeScanGatePolicy{FailOn: strPtr("high")},
				SLADays:  &DeclarativeSLAPolicy{KEV: intPtr(15)},
				Storm:    &DeclarativeStormPolicy{Threshold: intPtr(20)},
			},
		}},
		Roles: []DeclarativeRole{{Workspace: "Acme", Name: "responder", Permissions: []string{"hosts:read"}}},
		Webhooks: []DeclarativeWebhook{{
			Workspace:    "Acme",
			Name:         "Webhook",
			URL:          "https://hooks.example.com/hook",
			RouteOptions: &models.NotificationRouteOptions{PayloadMode: "compact", HostTags: map[string]string{"env": "prod"}},
		}},
	}
	if err := ValidateDeclarativeConfig(valid, now); err != nil {
		t.Fatalf("valid config rejected offline: %v", err)
	}
	invalid := DeclarativeConfig{Workspaces: []DeclarativeWorkspace{{
		Name:   "Bad",
		Policy: &DeclarativePolicy{SLADays: &DeclarativeSLAPolicy{KEV: intPtr(0)}},
	}}}
	if err := ValidateDeclarativeConfig(invalid, now); err == nil {
		t.Fatal("invalid config accepted offline")
	}
}

func TestReconcileDeclarativePreservesOmittedRouteAndThreshold(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	cats := []models.FindingCategory{models.CategoryCVE}
	tags := map[string]string{"env": "prod"}
	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name:   "Acme",
			Policy: &DeclarativePolicy{DefaultAlertSeverity: strPtr("high")},
		}},
		Webhooks: []DeclarativeWebhook{{
			Workspace:       "Acme",
			Name:            "Hook",
			URL:             "https://hooks.example.com/hook",
			PayloadFormat:   "compact",
			SigningSecret:   "hook-signing-secret-16b",
			Headers:         map[string]string{"Authorization": "Bearer stored-value", "X-Trace": "old"},
			MinSeverity:     "low",
			Events:          []string{models.WebhookEventCaseOpened},
			CooldownMinutes: intPtr(5),
			MaxPerHour:      intPtr(3),
			RepeatMode:      "once",
			PromptTemplate:  "Investigate {{case_id}}",
			RouteOptions: &models.NotificationRouteOptions{
				HostTags:       tags,
				Categories:     cats,
				TimeoutSeconds: intPtr(15),
				PayloadMode:    "compact",
			},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	decl.Workspaces[0].Policy.DefaultAlertSeverity = strPtr("critical")
	w := &decl.Webhooks[0]
	w.PayloadFormat = ""
	w.SigningSecret = ""
	w.Headers = nil
	w.MinSeverity = ""
	w.Events = nil
	w.CooldownMinutes = nil
	w.MaxPerHour = nil
	w.RepeatMode = ""
	w.PromptTemplate = ""
	w.RouteOptions = nil
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("update reconcile: %v", err)
	}

	list, err := st.ListWebhooks(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	hook := findWebhookByName(list, "Hook")
	if hook == nil {
		t.Fatal("Hook webhook not found")
	}
	if hook.PayloadFormat != models.WebhookFormatCompact ||
		hook.SigningSecret != "hook-signing-secret-16b" ||
		hook.Headers["Authorization"] != "Bearer stored-value" ||
		hook.Headers["X-Trace"] != "old" ||
		hook.MinSeverity != models.SeverityLow ||
		!slices.Equal(hook.Events, []string{models.WebhookEventCaseOpened}) ||
		hook.CooldownMinutes != 5 ||
		hook.MaxPerHour != 3 ||
		hook.RepeatMode != models.WebhookRepeatOnce ||
		hook.PromptTemplate != "Investigate {{case_id}}" {
		t.Fatalf("webhook omitted fields not preserved: %+v", *hook)
	}
	if hook.RouteOptions.HostTags["env"] != "prod" ||
		!slices.Equal(hook.RouteOptions.Categories, cats) ||
		hook.RouteOptions.TimeoutSeconds == nil || *hook.RouteOptions.TimeoutSeconds != 15 ||
		hook.RouteOptions.PayloadMode != "compact" {
		t.Fatalf("webhook route options not preserved: %+v", hook.RouteOptions)
	}

	decl.Webhooks[0].RouteOptions = &models.NotificationRouteOptions{
		HostTags:   map[string]string{},
		Categories: []models.FindingCategory{},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("clear selectors reconcile: %v", err)
	}
	list, err = st.ListWebhooks(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	hook = findWebhookByName(list, "Hook")
	if hook == nil || len(hook.RouteOptions.HostTags) != 0 || len(hook.RouteOptions.Categories) != 0 ||
		hook.RouteOptions.TimeoutSeconds == nil || *hook.RouteOptions.TimeoutSeconds != 15 ||
		hook.RouteOptions.PayloadMode != "compact" {
		t.Fatalf("explicit empty route fields not cleared or omitted fields lost: %+v", hook)
	}
}

func TestReconcileDeclarativeRedactedRoundTripSafety(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	rawURL := "https://hooks.example.com/hook?token=url-secret-value"
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "RoundTrip",
			URL:           rawURL,
			SigningSecret: "signing-secret-0123456789",
			Headers:       map[string]string{"Authorization": "Bearer header-secret-0123456789", "X-Trace": "trace-value"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	stored := findWebhookByName(list, "RoundTrip")
	if stored == nil {
		t.Fatal("RoundTrip webhook not found")
	}
	exported := ExportDeclarativeWebhook(*stored)
	if strings.Contains(exported.URL, "url-secret-value") || !strings.Contains(exported.URL, "REDACTED") {
		t.Fatalf("exported URL not sanitized: %q", exported.URL)
	}
	if exported.SigningSecret != secret.Mask("signing-secret-0123456789", 4) {
		t.Fatalf("exported SigningSecret = %q, want masked", exported.SigningSecret)
	}
	if exported.Headers["Authorization"] != secret.Mask("Bearer header-secret-0123456789", 4) {
		t.Fatalf("exported Authorization = %q, want masked", exported.Headers["Authorization"])
	}
	decl.Webhooks[0] = exported
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("masked update reconcile: %v", err)
	}
	list, err = st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	updated := findWebhookByName(list, "RoundTrip")
	if updated == nil || updated.SigningSecret != "signing-secret-0123456789" ||
		updated.Headers["Authorization"] != "Bearer header-secret-0123456789" ||
		updated.URL != rawURL {
		t.Fatalf("masked round trip lost secrets: %+v", updated)
	}

	decl.Webhooks[0].SigningSecret = "****wrong"
	if _, err := ReconcileDeclarative(ctx, st, decl); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("mismatched masked secret error = %v, want unresolved", err)
	}
	decl.Webhooks[0].SigningSecret = secret.Masked
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("masked sentinel secret should preserve existing: %v", err)
	}
	list, err = st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if got := findWebhookByName(list, "RoundTrip"); got == nil || got.SigningSecret != "signing-secret-0123456789" {
		t.Fatalf("masked sentinel secret was not preserved: %+v", got)
	}

	newDecl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "NewMasked",
			URL:           "https://hooks.example.com/new",
			SigningSecret: secret.Masked,
			Headers:       map[string]string{"Authorization": secret.Masked},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, newDecl); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("new masked secret error = %v, want unresolved", err)
	}
	list, err = st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if findWebhookByName(list, "NewMasked") != nil {
		t.Fatal("NewMasked webhook written despite masked secret rejection")
	}
}

func TestReconcileDeclarativeCompliancePolicyChangedWorkspaces(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			ID:     "ws_acme",
			Name:   "Acme",
			Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")},
		}},
	}
	report, err := ReconcileDeclarative(ctx, st, decl)
	if err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	if len(report.CompliancePolicyChangedWorkspaces) != 0 {
		t.Fatalf("non-compliance policy change reported: %v", report.CompliancePolicyChangedWorkspaces)
	}

	decl.Workspaces[0].Policy = &DeclarativePolicy{ComplianceBaseline: strPtr("fedramp_moderate")}
	report, err = ReconcileDeclarative(ctx, st, decl)
	if err != nil {
		t.Fatalf("compliance reconcile: %v", err)
	}
	if want := []string{"ws_acme"}; !slices.Equal(report.CompliancePolicyChangedWorkspaces, want) {
		t.Fatalf("compliance changed = %v, want %v", report.CompliancePolicyChangedWorkspaces, want)
	}

	report, err = ReconcileDeclarative(ctx, st, decl)
	if err != nil {
		t.Fatalf("unchanged reconcile: %v", err)
	}
	if len(report.CompliancePolicyChangedWorkspaces) != 0 {
		t.Fatalf("unchanged compliance policy reported: %v", report.CompliancePolicyChangedWorkspaces)
	}

	decl.Workspaces[0].Policy = &DeclarativePolicy{ComplianceBaseline: strPtr("fedramp_moderate"), CertWarnDays: intPtr(21)}
	report, err = ReconcileDeclarative(ctx, st, decl)
	if err != nil {
		t.Fatalf("cert window reconcile: %v", err)
	}
	if want := []string{"ws_acme"}; !slices.Equal(report.CompliancePolicyChangedWorkspaces, want) {
		t.Fatalf("cert change not reported: %v", report.CompliancePolicyChangedWorkspaces)
	}
}

func TestExpandDeclarativeNewStringFields(t *testing.T) {
	t.Setenv("SCAN_FAIL_ON", "medium")
	t.Setenv("SCAN_REASON", "approved exception")
	t.Setenv("SCAN_PKG", "openssl")
	t.Setenv("ROUTE_MODE", "compact")
	t.Setenv("HOST_ENV", "prod")
	t.Setenv("HOOK_NAME", "Expanded Hook")
	t.Setenv("WEBHOOK_HOST", "hooks.example.com")
	t.Setenv("PAYLOAD_FORMAT", "compact")
	t.Setenv("MIN_SEVERITY", "high")
	t.Setenv("REPEAT_MODE", "once")
	t.Setenv("PROMPT_REF", "Investigate {{case_id}}")
	t.Setenv("SIGNING_SECRET", "expanded-signing-secret-16")
	t.Setenv("HEADER_TOKEN", "header-token-value")
	t.Setenv("EVENT_NAME", "case.opened")
	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			Name: "Acme",
			Policy: &DeclarativePolicy{ScanGate: &DeclarativeScanGatePolicy{
				FailOn: strPtr("${SCAN_FAIL_ON}"),
				Exceptions: &[]models.ScanException{{
					ID:          "ex-${SCAN_PKG}",
					RuleID:      "CVE-1",
					PackageName: "${SCAN_PKG}",
					Ecosystem:   "deb",
					Reason:      "${SCAN_REASON}",
				}},
			}},
		}},
		Webhooks: []DeclarativeWebhook{{
			Workspace:      "Acme",
			Name:           "${HOOK_NAME}",
			URL:            "https://${WEBHOOK_HOST}/hook",
			PayloadFormat:  "${PAYLOAD_FORMAT}",
			SigningSecret:  "${SIGNING_SECRET}",
			Headers:        map[string]string{"Authorization": "Bearer ${HEADER_TOKEN}", "X-Env": "${HOST_ENV}"},
			MinSeverity:    "${MIN_SEVERITY}",
			Events:         []string{"${EVENT_NAME}"},
			RepeatMode:     "${REPEAT_MODE}",
			PromptTemplate: "${PROMPT_REF}",
			RouteOptions: &models.NotificationRouteOptions{
				PayloadMode: "${ROUTE_MODE}",
				HostTags:    map[string]string{"env": "${HOST_ENV}"},
			},
		}},
	}
	ExpandDeclarative(&decl)
	sg := decl.Workspaces[0].Policy.ScanGate
	if *sg.FailOn != "medium" || (*sg.Exceptions)[0].ID != "ex-openssl" || (*sg.Exceptions)[0].PackageName != "openssl" || (*sg.Exceptions)[0].Reason != "approved exception" {
		t.Fatalf("scan gate strings not expanded: %+v", (*sg.Exceptions)[0])
	}
	w := decl.Webhooks[0]
	if w.Name != "Expanded Hook" || w.URL != "https://hooks.example.com/hook" ||
		w.PayloadFormat != "compact" || w.MinSeverity != "high" || w.RepeatMode != "once" ||
		w.PromptTemplate != "Investigate {{case_id}}" || w.SigningSecret != "expanded-signing-secret-16" {
		t.Fatalf("webhook strings not expanded: %+v", w)
	}
	if w.Headers["Authorization"] != "Bearer header-token-value" || w.Headers["X-Env"] != "prod" {
		t.Fatalf("webhook headers not expanded: %+v", w.Headers)
	}
	if !slices.Equal(w.Events, []string{"case.opened"}) {
		t.Fatalf("webhook events not expanded: %v", w.Events)
	}
	if w.RouteOptions == nil || w.RouteOptions.PayloadMode != "compact" || w.RouteOptions.HostTags["env"] != "prod" {
		t.Fatalf("webhook route options not expanded: %+v", w.RouteOptions)
	}
}

func TestDeclarativeScanGateExplicitEmptyExceptionsClears(t *testing.T) {
	now := time.Now().UTC()
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.ScanGate = &models.ScanGatePolicy{
		FailOn:        models.SeverityHigh,
		FailOnUnknown: true,
		Exceptions: []models.ScanException{{
			ID:          "ex-1",
			RuleID:      "CVE-2026-0001",
			PackageName: "openssl",
			Ecosystem:   "deb",
			Reason:      "Mitigated by vendor patch window",
			ExpiresAt:   now.Add(24 * time.Hour),
		}},
	}
	empty := []models.ScanException{}
	if err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{ScanGate: &DeclarativeScanGatePolicy{Exceptions: &empty}}, now); err != nil {
		t.Fatalf("apply explicit empty exceptions: %v", err)
	}
	if policy.ScanGate == nil || policy.ScanGate.Exceptions == nil || len(policy.ScanGate.Exceptions) != 0 {
		t.Fatalf("scan gate exceptions = %#v, want non-nil empty slice", policy.ScanGate)
	}
}

func TestDeclarativeScanGatePartialDefaultsFailOnUnknown(t *testing.T) {
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{ScanGate: &DeclarativeScanGatePolicy{FailOn: strPtr("critical")}}, time.Now().UTC()); err != nil {
		t.Fatalf("apply partial scan gate: %v", err)
	}
	sg := policy.ScanGate
	if sg == nil || sg.FailOn != models.SeverityCritical || !sg.FailOnUnknown || sg.FailOnKEV {
		t.Fatalf("partial scan gate = %+v, want fail_on critical, fail_on_unknown true", sg)
	}
}

func TestReconcileDeclarativePreservesDisabledEnabledOnUpdate(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:    "Hook",
			URL:     "https://hooks.example.com/hook",
			Enabled: boolPtr(false),
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	decl.Webhooks[0].Enabled = nil
	decl.Webhooks[0].MinSeverity = "low"
	decl.Webhooks = append(decl.Webhooks, DeclarativeWebhook{
		Name: "NewHook",
		URL:  "https://hooks.example.com/new",
	})
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("update reconcile: %v", err)
	}

	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if hook := findWebhookByName(list, "Hook"); hook == nil || hook.Enabled || hook.MinSeverity != models.SeverityLow {
		t.Fatalf("disabled webhook was reactivated or not updated: %+v", hook)
	}
	if newHook := findWebhookByName(list, "NewHook"); newHook == nil || !newHook.Enabled {
		t.Fatalf("new webhook with omitted enabled not enabled by default: %+v", newHook)
	}
}

type declarativeFailingStore struct {
	*sqlite.SQLiteStore
	failOp string
}

func (s declarativeFailingStore) CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	if s.failOp == "role" {
		return errors.New("injected role failure")
	}
	return s.SQLiteStore.CreateWorkspaceRole(ctx, role)
}

func (s declarativeFailingStore) UpsertWebhook(ctx context.Context, webhook models.Webhook) error {
	if s.failOp == "webhook" {
		return errors.New("injected webhook failure")
	}
	return s.SQLiteStore.UpsertWebhook(ctx, webhook)
}

type declarativeCancelStore struct {
	*sqlite.SQLiteStore
	cancel context.CancelFunc
}

func (s declarativeCancelStore) CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	s.cancel()
	return ctx.Err()
}

func TestReconcileDeclarativeRollsBackPolicyAfterContextCancel(t *testing.T) {
	ctx := context.Background()
	st := openDeclarativeStore(t)
	initial := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			ID:     "ws_acme",
			Name:   "Acme",
			Policy: &DeclarativePolicy{ComplianceBaseline: strPtr("standard")},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, initial); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	updated := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{{
			ID:     "ws_acme",
			Name:   "Acme",
			Policy: &DeclarativePolicy{ComplianceBaseline: strPtr("fedramp_moderate")},
		}},
		Roles: []DeclarativeRole{{
			Workspace:   "ws_acme",
			Name:        "responder",
			Permissions: []string{"hosts:read"},
		}},
	}
	report, err := ReconcileDeclarative(runCtx, declarativeCancelStore{SQLiteStore: st, cancel: cancel}, updated)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if report.PreviousPolicies == nil || report.PreviousPolicies["ws_acme"].ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("previous policies = %+v, want ws_acme standard baseline", report.PreviousPolicies)
	}
	after, err := st.GetPolicy(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("get policy after rolled back cancel: %v", err)
	}
	if after.ComplianceBaseline != models.BaselineStandard {
		t.Fatalf("policy not rolled back after cancel: baseline = %q, want %q", after.ComplianceBaseline, models.BaselineStandard)
	}
}

func TestDeclarativeRejectsDuplicateWorkspaceNamesBeforeWrites(t *testing.T) {
	decl := DeclarativeConfig{
		Workspaces: []DeclarativeWorkspace{
			{ID: "ws_a", Name: "Prod", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}},
			{ID: "ws_b", Name: "prod", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("high")}},
		},
	}
	if err := ValidateDeclarativeConfig(decl, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "duplicate workspace name") {
		t.Fatalf("ValidateDeclarativeConfig error = %v, want duplicate workspace name", err)
	}
	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, decl); err == nil || !strings.Contains(err.Error(), "duplicate workspace name") {
		t.Fatalf("ReconcileDeclarative error = %v, want duplicate workspace name", err)
	}
	for _, wsID := range []string{"ws_a", "ws_b"} {
		if _, err := st.GetWorkspace(ctx, wsID); !errors.Is(err, models.ErrNotFound) {
			t.Fatalf("workspace %s written despite duplicate name error: %v", wsID, err)
		}
	}
}

func TestReconcileDeclarativeRollsBackPolicyOnLaterWriteFailure(t *testing.T) {
	ctx := context.Background()
	for _, failOp := range []string{"role", "webhook"} {
		t.Run(failOp, func(t *testing.T) {
			st := openDeclarativeStore(t)
			initial := DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{
					ID:     "ws_acme",
					Name:   "Acme",
					Policy: &DeclarativePolicy{ComplianceBaseline: strPtr("standard")},
				}},
			}
			if _, err := ReconcileDeclarative(ctx, st, initial); err != nil {
				t.Fatalf("initial reconcile: %v", err)
			}
			updated := DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{
					ID:     "ws_acme",
					Name:   "Acme",
					Policy: &DeclarativePolicy{ComplianceBaseline: strPtr("fedramp_moderate")},
				}},
				Roles: []DeclarativeRole{{
					Workspace:   "ws_acme",
					Name:        "responder",
					Permissions: []string{"hosts:read"},
				}},
				Webhooks: []DeclarativeWebhook{{
					Workspace: "ws_acme",
					Name:      "Hook",
					URL:       "https://hooks.example.com/hook",
				}},
			}
			report, err := ReconcileDeclarative(ctx, declarativeFailingStore{SQLiteStore: st, failOp: failOp}, updated)
			if err == nil || !strings.Contains(err.Error(), "injected "+failOp+" failure") {
				t.Fatalf("error = %v, want injected %s failure", err, failOp)
			}
			if report.PreviousPolicies == nil || report.PreviousPolicies["ws_acme"].ComplianceBaseline != models.BaselineStandard {
				t.Fatalf("previous policies = %+v, want ws_acme standard baseline", report.PreviousPolicies)
			}
			after, err := st.GetPolicy(ctx, "ws_acme")
			if err != nil {
				t.Fatalf("get policy after rollback: %v", err)
			}
			if after.ComplianceBaseline != models.BaselineStandard {
				t.Fatalf("policy not rolled back: baseline = %q, want %q", after.ComplianceBaseline, models.BaselineStandard)
			}
		})
	}
}

func TestDeclarativeRejectsDuplicateDeclarationsBeforeWrites(t *testing.T) {
	cases := map[string]struct {
		decl DeclarativeConfig
		want string
	}{
		"workspace": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{
					{ID: "ws_acme", Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}},
					{ID: "WS_ACME", Name: "Acme Two"},
				},
			},
			want: "duplicate workspace",
		},
		"role": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}}},
				Roles: []DeclarativeRole{
					{Workspace: "Acme", Name: "Responder", Permissions: []string{"hosts:read"}},
					{Workspace: "Acme", Name: "responder", Permissions: []string{"findings:read"}},
				},
			},
			want: "duplicate role",
		},
		"webhook": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}}},
				Webhooks: []DeclarativeWebhook{
					{Workspace: "Acme", Name: "Hook", URL: "https://hooks.example.com/hook"},
					{Workspace: "Acme", Name: " hook ", URL: "https://hooks.example.com/hook2"},
				},
			},
			want: "duplicate webhook",
		},
		"webhook_other_workspace_allowed": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{
					{Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}},
					{Name: "Beta", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}},
				},
				Webhooks: []DeclarativeWebhook{
					{Workspace: "Acme", Name: "Hook", URL: "https://hooks.example.com/hook"},
					{Workspace: "Beta", Name: "Hook", URL: "https://hooks.example.com/hook2"},
				},
			},
			want: "",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.want == "" {
				if err := ValidateDeclarativeConfig(tc.decl, time.Now().UTC()); err != nil {
					t.Fatalf("ValidateDeclarativeConfig error = %v, want nil", err)
				}
				return
			}
			if err := ValidateDeclarativeConfig(tc.decl, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateDeclarativeConfig error = %v, want %q", err, tc.want)
			}
			st := openDeclarativeStore(t)
			ctx := context.Background()
			if _, err := ReconcileDeclarative(ctx, st, tc.decl); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ReconcileDeclarative error = %v, want %q", err, tc.want)
			}
			if _, err := st.GetWorkspace(ctx, "ws_acme"); !errors.Is(err, models.ErrNotFound) {
				t.Fatalf("workspace written despite duplicate validation error: %v", err)
			}
		})
	}
}

func TestValidateDeclarativeConfigOfflineParity(t *testing.T) {
	now := time.Now().UTC()
	for _, ref := range []string{"ws_default", "default"} {
		decl := DeclarativeConfig{
			Roles: []DeclarativeRole{{Workspace: ref, Name: "responder", Permissions: []string{"hosts:read"}}},
		}
		if err := ValidateDeclarativeConfig(decl, now); err != nil {
			t.Fatalf("explicit default workspace ref %q rejected offline: %v", ref, err)
		}
	}

	httpToken := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:            "TokenHTTP",
			URL:             "http://hooks.example.com/hook",
			IncludeMCPToken: true,
		}},
	}
	if err := ValidateDeclarativeConfig(httpToken, now); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("non-HTTPS token-bearing webhook error = %v, want HTTPS requirement", err)
	}

	secretValue := strings.Repeat("s", 16)
	padded := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "PaddedSecret",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: "  " + secretValue + "  ",
		}},
	}
	if err := ValidateDeclarativeConfig(padded, now); err != nil {
		t.Fatalf("whitespace-padded signing secret rejected offline: %v", err)
	}
	shortPadded := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "ShortPadded",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: "  " + strings.Repeat("s", 15) + "  ",
		}},
	}
	if err := ValidateDeclarativeConfig(shortPadded, now); err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("short padded secret error = %v, want trimmed HMAC length error", err)
	}

	st := openDeclarativeStore(t)
	headerSecret := "header-secret-token-123"
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:          "PaddedSecret",
			URL:           "https://hooks.example.com/hook",
			SigningSecret: "  " + secretValue + "  ",
			Headers:       map[string]string{"Authorization": "\t" + headerSecret + "\n"},
		}},
	}
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err != nil {
		t.Fatalf("reconcile padded secrets: %v", err)
	}
	list, err := st.ListWebhooks(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	hook := findWebhookByName(list, "PaddedSecret")
	if hook == nil {
		t.Fatal("PaddedSecret webhook not found")
	}
	if got := hook.SigningSecret; got != secretValue {
		t.Errorf("SigningSecret = %q, want trimmed %q", got, secretValue)
	}
	if got := hook.Headers["Authorization"]; got != headerSecret {
		t.Errorf("Authorization = %q, want trimmed %q", got, headerSecret)
	}
}

func TestDeclarativePolicyUpdateIgnoresExpiredInheritedExceptions(t *testing.T) {
	now := time.Now().UTC()
	expired := []models.ScanException{{
		ID:          "ex-expired",
		RuleID:      "CVE-2026-0001",
		PackageName: "openssl",
		Ecosystem:   "deb",
		Reason:      "Expired exception",
		ExpiresAt:   now.Add(-time.Hour),
	}}
	cases := map[string]*DeclarativePolicy{
		"sla_days": {SLADays: &DeclarativeSLAPolicy{KEV: intPtr(15)}},
		"scan_gate_fail_on": {
			ScanGate: &DeclarativeScanGatePolicy{FailOn: strPtr("critical")},
		},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			st := openDeclarativeStore(t)
			ctx := context.Background()
			policy, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatalf("get policy: %v", err)
			}
			policy.ScanGate = &models.ScanGatePolicy{FailOn: models.SeverityHigh, FailOnUnknown: true, Exceptions: expired}
			if err := st.UpsertPolicy(ctx, *policy); err != nil {
				t.Fatalf("seed expired exception policy: %v", err)
			}
			decl := DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{
					ID:     models.DefaultWorkspaceID,
					Name:   "Default",
					Policy: spec,
				}},
			}
			if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
				t.Fatalf("policy update with expired inherited exception failed: %v", err)
			}
			updated, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatalf("get updated policy: %v", err)
			}
			if name == "sla_days" {
				if updated.SLADays == nil || updated.SLADays.KEV != 15 {
					t.Fatalf("sla_days = %+v, want kev 15", updated.SLADays)
				}
			} else {
				if updated.ScanGate == nil || updated.ScanGate.FailOn != models.SeverityCritical {
					t.Fatalf("scan_gate = %+v, want fail_on critical", updated.ScanGate)
				}
			}
			if updated.ScanGate == nil || len(updated.ScanGate.Exceptions) != 1 || updated.ScanGate.Exceptions[0].ID != "ex-expired" {
				t.Fatalf("inherited exception lost: %+v", updated.ScanGate)
			}
		})
	}
}

func TestDeclarativeRejectsWorkspaceAliasConflictsBeforeWrites(t *testing.T) {
	cases := map[string]DeclarativeConfig{
		"name_matches_later_id": {Workspaces: []DeclarativeWorkspace{
			{ID: "ws_a", Name: "ws_b"},
			{ID: "ws_b", Name: "Beta"},
		}},
		"later_name_matches_earlier_id": {Workspaces: []DeclarativeWorkspace{
			{ID: "ws_b", Name: "Beta"},
			{ID: "ws_a", Name: "ws_b"},
		}},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateDeclarativeConfig(decl, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "alias") {
				t.Fatalf("ValidateDeclarativeConfig error = %v, want alias conflict", err)
			}
			st := openDeclarativeStore(t)
			ctx := context.Background()
			if _, err := ReconcileDeclarative(ctx, st, decl); err == nil || !strings.Contains(err.Error(), "alias") {
				t.Fatalf("ReconcileDeclarative error = %v, want alias conflict", err)
			}
			for _, wsID := range []string{"ws_a", "ws_b"} {
				if _, err := st.GetWorkspace(ctx, wsID); !errors.Is(err, models.ErrNotFound) {
					t.Fatalf("workspace %s written despite alias conflict: %v", wsID, err)
				}
			}
		})
	}
}

func TestExpandDeclarativeRejectsUnsetSecretEnvRefs(t *testing.T) {
	const (
		unsetSecretVar = "VULNFROG_TEST_DECLARATIVE_UNSET_SECRET"
		unsetHeaderVar = "VULNFROG_TEST_DECLARATIVE_UNSET_HEADER"
		unsetURLVar    = "VULNFROG_TEST_DECLARATIVE_UNSET_URL"
	)
	for _, name := range []string{unsetSecretVar, unsetHeaderVar, unsetURLVar} {
		t.Setenv(name, "placeholder")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]struct {
		decl DeclarativeConfig
		want string
	}{
		"webhook_signing_secret": {
			decl: DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
				Name:          "Hook",
				URL:           "https://hooks.example.com/hook",
				SigningSecret: "${" + unsetSecretVar + "}",
			}}},
			want: "unresolved",
		},
		"webhook_sensitive_header": {
			decl: DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
				Name:    "HookHeader",
				URL:     "https://hooks.example.com/hook",
				Headers: map[string]string{"Authorization": "Bearer ${" + unsetHeaderVar + "}"},
			}}},
			want: "unresolved",
		},
		"webhook_url_unset_env": {
			decl: DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
				Name: "HookURL",
				URL:  "https://${" + unsetURLVar + "}/hook",
			}}},
		},
		"webhook_empty_fallback": {
			decl: DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
				Name:          "HookEmptyFB",
				URL:           "https://hooks.example.com/hook",
				SigningSecret: "${" + unsetSecretVar + ":-}",
			}}},
			want: "unresolved",
		},
		"webhook_nested_unset_fallback": {
			decl: DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
				Name:          "HookNestedFB",
				URL:           "https://hooks.example.com/hook",
				SigningSecret: "${" + unsetSecretVar + ":-${" + unsetSecretVar + ":-}}",
			}}},
			want: "unresolved",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			decl := tc.decl
			expandDeclarative(&decl)
			err := ValidateDeclarativeConfig(decl, time.Now().UTC())
			if err == nil {
				t.Fatal("ValidateDeclarativeConfig accepted unresolved env secret")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateDeclarativeConfig error = %v, want %q", err, tc.want)
			}
			st := openDeclarativeStore(t)
			ctx := context.Background()
			if _, err := ReconcileDeclarative(ctx, st, decl); err == nil {
				t.Fatal("ReconcileDeclarative accepted unresolved env secret")
			}
			list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 0 {
				t.Fatalf("webhooks written despite unresolved env secret: %+v", list)
			}
		})
	}
}

func TestExpandDeclarativeUnsetNonSecretEnvExpandsNormally(t *testing.T) {
	const unsetVar = "VULNFROG_TEST_DECLARATIVE_UNSET_NONSECRET"
	t.Setenv(unsetVar, "placeholder")
	if err := os.Unsetenv(unsetVar); err != nil {
		t.Fatal(err)
	}
	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{{
			Name:           "Hook",
			URL:            "https://hooks.example.com/hook",
			SigningSecret:  "${" + unsetVar + "}",
			Headers:        map[string]string{"Authorization": "Bearer ${" + unsetVar + "}", "X-Trace": "trace-${" + unsetVar + "}"},
			PromptTemplate: "Investigate ${" + unsetVar + "}",
		}},
	}
	ExpandDeclarative(&decl)
	w := decl.Webhooks[0]
	if w.SigningSecret != secret.MaskedPrefix+"unresolved_env" {
		t.Fatalf("SigningSecret = %q, want unresolved marker", w.SigningSecret)
	}
	if w.Headers["Authorization"] != secret.MaskedPrefix+"unresolved_env" {
		t.Fatalf("Authorization = %q, want unresolved marker", w.Headers["Authorization"])
	}
	if w.Headers["X-Trace"] != "trace-" {
		t.Fatalf("X-Trace = %q, want normal env expansion", w.Headers["X-Trace"])
	}
	if w.PromptTemplate != "Investigate " {
		t.Fatalf("PromptTemplate = %q, want normal env expansion", w.PromptTemplate)
	}
}

func TestExpandDeclarativeSecretEnvFallbackAndExistingResource(t *testing.T) {
	const (
		setVar   = "VULNFROG_TEST_SET_SECRET"
		unsetVar = "VULNFROG_TEST_UNSET_SECRET"
	)
	t.Setenv(setVar, "primary-secret-value")
	t.Setenv(unsetVar, "tmp")
	if err := os.Unsetenv(unsetVar); err != nil {
		t.Fatal(err)
	}

	decl := DeclarativeConfig{
		Webhooks: []DeclarativeWebhook{
			{
				Name:          "WithDefault",
				URL:           "https://hooks.example.com/default",
				SigningSecret: "${" + unsetVar + ":-fallback-signing-secret-16}",
				Headers:       map[string]string{"Authorization": "Bearer ${" + unsetVar + ":-fallback-header-token}"},
			},
			{
				Name:          "PrimarySet",
				URL:           "https://hooks.example.com/primary",
				SigningSecret: "${" + setVar + ":-${" + unsetVar + "}}",
			},
		},
	}
	ExpandDeclarative(&decl)
	if got := decl.Webhooks[0].SigningSecret; got != "fallback-signing-secret-16" {
		t.Fatalf("fallback SigningSecret = %q, want fallback", got)
	}
	if got := decl.Webhooks[0].Headers["Authorization"]; got != "Bearer fallback-header-token" {
		t.Fatalf("fallback Authorization = %q, want fallback", got)
	}
	if got := decl.Webhooks[1].SigningSecret; got != "primary-secret-value" {
		t.Fatalf("primary SigningSecret = %q, want primary-secret-value", got)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("seed reconcile: %v", err)
	}
	list, err := st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	seeded := findWebhookByName(list, "WithDefault")
	if seeded == nil || seeded.SigningSecret != "fallback-signing-secret-16" ||
		seeded.Headers["Authorization"] != "Bearer fallback-header-token" {
		t.Fatalf("seeded WithDefault webhook = %+v", seeded)
	}

	update := DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
		Name:          "WithDefault",
		URL:           "https://hooks.example.com/default",
		SigningSecret: "${" + unsetVar + "}",
	}}}
	ExpandDeclarative(&update)
	if err := ValidateDeclarativeConfig(update, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("existing resource unset secret error = %v, want unresolved masked secret", err)
	}
	if _, err := ReconcileDeclarative(ctx, st, update); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("existing resource reconcile error = %v, want unresolved masked secret", err)
	}
	list, err = st.ListWebhooks(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if got := findWebhookByName(list, "WithDefault"); got == nil || got.SigningSecret != "fallback-signing-secret-16" {
		t.Fatalf("existing webhook secret changed after unresolved update: %+v", got)
	}

	for _, expr := range []string{"${" + unsetVar + ":-}", "${" + unsetVar + ":-${" + unsetVar + ":-}}"} {
		emptyFB := DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
			Name:          "EmptyFB",
			URL:           "https://hooks.example.com/empty-fb",
			SigningSecret: expr,
		}}}
		ExpandDeclarative(&emptyFB)
		if err := ValidateDeclarativeConfig(emptyFB, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved") {
			t.Fatalf("empty fallback %q error = %v, want unresolved masked secret", expr, err)
		}
	}
	headerUnset := DeclarativeConfig{Webhooks: []DeclarativeWebhook{{
		Name:    "HeaderUnset",
		URL:     "https://hooks.example.com/header",
		Headers: map[string]string{"Authorization": "${" + unsetVar + "}"},
	}}}
	ExpandDeclarative(&headerUnset)
	if err := ValidateDeclarativeConfig(headerUnset, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("header unset password error = %v, want unresolved masked secret", err)
	}
}

func TestDeclarativeRuntimeExceptionsAndProviderAgents(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	expires := now.Add(2 * time.Hour)
	uid := uint32(0)
	ex := models.RuntimeException{
		ID: "rex-acme", RuleID: ebpf.RuleMemfdExec, ExeGlob: "/dev/shm/hstgr.*/f",
		UID: &uid, ParentExe: "/usr/sbin/qemu-ga", CgroupUnit: "qemu-guest-agent.service",
		HostIDs: []string{"h-1"}, Reason: "hostinger monitor", ExpiresAt: &expires,
	}
	exceptions := []models.RuntimeException{ex}
	spec := &DeclarativePolicy{
		MaxSuppressionHours:      intPtr(24),
		AllowKnownProviderAgents: boolPtr(false),
		RuntimeExceptions:        &exceptions,
	}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := ApplyDeclarativePolicy(&policy, spec, now); err != nil {
		t.Fatalf("apply runtime exceptions: %v", err)
	}
	if policy.AllowKnownProviderAgents == nil || *policy.AllowKnownProviderAgents {
		t.Fatalf("allow_known_provider_agents = %v, want false", policy.AllowKnownProviderAgents)
	}
	if len(policy.RuntimeExceptions) != 1 || policy.RuntimeExceptions[0].ID != "rex-acme" || policy.RuntimeExceptions[0].RuleID != ebpf.RuleMemfdExec {
		t.Fatalf("runtime_exceptions = %+v", policy.RuntimeExceptions)
	}

	empty := []models.RuntimeException{}
	if err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{RuntimeExceptions: &empty}, now); err != nil {
		t.Fatalf("clear runtime exceptions: %v", err)
	}
	if policy.RuntimeExceptions != nil {
		t.Fatalf("runtime_exceptions not cleared: %+v", policy.RuntimeExceptions)
	}
	if policy.AllowKnownProviderAgents == nil || *policy.AllowKnownProviderAgents {
		t.Fatalf("omitted allow_known_provider_agents changed policy: %v", policy.AllowKnownProviderAgents)
	}

	policy.AllowKnownProviderAgents = nil
	policy.RuntimeExceptions = []models.RuntimeException{ex}
	for name, bad := range map[string][]models.RuntimeException{
		"weak_shm_glob":     {{RuleID: ebpf.RuleMemfdExec, ExeGlob: "/dev/shm/*", Reason: "weak"}},
		"weak_provenance":   {{RuleID: ebpf.RuleMemfdExec, ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid, CgroupUnit: "qemu-guest-agent.service", Reason: "missing host scope"}},
		"canary_rule":       {{RuleID: ebpf.RuleCanaryAccess, ExeGlob: "/usr/bin/job", Reason: "cannot suppress canary"}},
		"attack_chain_rule": {{RuleID: ebpf.RuleAgenticAttackChain, ExeGlob: "/usr/bin/job", Reason: "cannot suppress chain"}},
	} {
		t.Run(name, func(t *testing.T) {
			list := bad
			if err := ApplyDeclarativePolicy(&policy, &DeclarativePolicy{RuntimeExceptions: &list}, now); err == nil {
				t.Fatalf("accepted invalid runtime exception %+v", list)
			}
			if len(policy.RuntimeExceptions) != 1 || policy.RuntimeExceptions[0].ID != ex.ID {
				t.Fatalf("failed validation mutated policy: %+v", policy.RuntimeExceptions)
			}
		})
	}
}

func TestExpandDeclarativeRuntimeExceptions(t *testing.T) {
	t.Setenv("REX_ID", "rex-expanded")
	t.Setenv("REX_RULE", ebpf.RuleMemfdExec)
	t.Setenv("REX_EXE_GLOB", "/dev/shm/hstgr.*/f")
	t.Setenv("REX_ARGS", "worker --status")
	t.Setenv("REX_PARENT", "/usr/sbin/qemu-ga")
	t.Setenv("REX_CGROUP", "qemu-guest-agent.service")
	t.Setenv("REX_REASON", "expanded reason")
	t.Setenv("REX_HOST_ID", "h-1")
	t.Setenv("REX_TAG_KEY", "role")
	t.Setenv("REX_TAG_VAL", "kvm")
	uid := uint32(0)
	exceptions := []models.RuntimeException{{
		ID: "${REX_ID}", RuleID: "${REX_RULE}", ExeGlob: "${REX_EXE_GLOB}", ArgsExact: "${REX_ARGS}",
		UID: &uid, ParentExe: "${REX_PARENT}", CgroupUnit: "${REX_CGROUP}",
		HostIDs: []string{"${REX_HOST_ID}"}, HostTags: map[string]string{"${REX_TAG_KEY}": "${REX_TAG_VAL}"},
		Reason: "${REX_REASON}",
	}}
	decl := DeclarativeConfig{Workspaces: []DeclarativeWorkspace{{
		ID: "ws_acme", Name: "Acme",
		Policy: &DeclarativePolicy{RuntimeExceptions: &exceptions},
	}}}
	ExpandDeclarative(&decl)
	got := (*decl.Workspaces[0].Policy.RuntimeExceptions)[0]
	if got.ID != "rex-expanded" || got.RuleID != ebpf.RuleMemfdExec || got.ExeGlob != "/dev/shm/hstgr.*/f" ||
		got.ArgsExact != "worker --status" || got.ParentExe != "/usr/sbin/qemu-ga" || got.CgroupUnit != "qemu-guest-agent.service" ||
		got.Reason != "expanded reason" || !slices.Equal(got.HostIDs, []string{"h-1"}) || got.HostTags["role"] != "kvm" {
		t.Fatalf("expanded runtime exception = %+v", got)
	}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	if err := ApplyDeclarativePolicy(&policy, decl.Workspaces[0].Policy, time.Now().UTC()); err != nil {
		t.Fatalf("apply expanded runtime exception: %v", err)
	}
	if len(policy.RuntimeExceptions) != 1 || policy.RuntimeExceptions[0].ID != "rex-expanded" {
		t.Fatalf("applied runtime exceptions = %+v", policy.RuntimeExceptions)
	}

	// Omitted IDs are deterministic across repeated applies, and tightening max_suppression_hours validates existing exceptions.
	noID := []models.RuntimeException{{
		RuleID: ebpf.RuleMemfdExec, ExeGlob: "/dev/shm/hstgr.*/f", UID: &uid,
		CgroupUnit: "qemu-guest-agent.service", HostIDs: []string{"h-1"}, Reason: "provider monitor",
	}}
	p1 := models.DefaultPolicy(models.DefaultWorkspaceID)
	p2 := models.DefaultPolicy(models.DefaultWorkspaceID)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	if err := ApplyDeclarativePolicy(&p1, &DeclarativePolicy{RuntimeExceptions: &noID}, now); err != nil {
		t.Fatalf("first apply omitted-id exception: %v", err)
	}
	if err := ApplyDeclarativePolicy(&p2, &DeclarativePolicy{RuntimeExceptions: &noID}, now); err != nil {
		t.Fatalf("second apply omitted-id exception: %v", err)
	}
	if p1.RuntimeExceptions[0].ID != p2.RuntimeExceptions[0].ID {
		t.Fatalf("omitted-id declarative apply non-idempotent: %q vs %q", p1.RuntimeExceptions[0].ID, p2.RuntimeExceptions[0].ID)
	}
	limit := 24
	if err := ApplyDeclarativePolicy(&p1, &DeclarativePolicy{MaxSuppressionHours: &limit}, now); err == nil {
		t.Fatal("accepted max_suppression_hours tightening with non-expiring runtime exception")
	}
}
