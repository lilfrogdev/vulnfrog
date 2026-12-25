package config

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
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
		report.AlertChannelsUpserted != 1 ||
		report.WakeupsUpserted != 2 {
		t.Fatalf("unexpected report counts: %+v", *report)
	}
	if len(report.Actions) != 6 {
		t.Fatalf("actions = %d, want 6: %+v", len(report.Actions), report.Actions)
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
	t.Setenv("PAGERDUTY_ROUTING_KEY", "pd-routing-key")
	t.Setenv("OPENCLAW_TOKEN", "openclaw-token")
	t.Setenv("HERMES_SECRET", "hermes-secret-16b")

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
  alert_channels:
    - workspace: "Acme"
      name: "PagerDuty"
      type: "pagerduty"
      min_severity: "critical"
      config:
        routing_key: "${PAGERDUTY_ROUTING_KEY}"
  wakeups:
    - workspace: "Acme"
      name: "OpenClaw"
      target_type: "openclaw"
      include_mcp_token: true
      min_severity: "high"
      events: ["runtime_detection"]
      config:
        url: "https://openclaw.example.com/hooks/agent"
        token: "${OPENCLAW_TOKEN}"
    - workspace: "Acme"
      name: "Hermes"
      target_type: "hermes"
      min_severity: "high"
      config:
        url: "https://hermes.example.com/hook"
        secret: "${HERMES_SECRET}"
`
	cfg, err := LoadHubConfig(writeHubYAML(t, body))
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}
	if cfg.SessionSecret != "local-secret" {
		t.Fatalf("SessionSecret = %q, want local-secret", cfg.SessionSecret)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()

	report, err := ReconcileDeclarative(ctx, st, cfg.Declarative)
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	assertReconcileReport(t, report)
	assertActionsHaveNoSecrets(t, report, "pd-routing-key", "openclaw-token", "hermes-secret-16b")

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

	channels, err := st.ListAlertChannels(ctx, ws.ID)
	if err != nil {
		t.Fatalf("list alert channels: %v", err)
	}
	if len(channels) != 1 {
		t.Fatalf("alert channels = %d, want 1", len(channels))
	}
	if channels[0].Type != models.AlertChannelPagerDuty ||
		channels[0].MinSeverity != models.SeverityCritical ||
		!channels[0].Enabled {
		t.Errorf("unexpected alert channel: %+v", channels[0])
	}
	if got := channels[0].Config["routing_key"]; got != "pd-routing-key" {
		t.Errorf("routing_key = %q, want expanded key", got)
	}

	wakeupList, err := st.ListAgentWakeups(ctx, ws.ID)
	if err != nil {
		t.Fatalf("list wakeups: %v", err)
	}
	if len(wakeupList) != 2 {
		t.Fatalf("wakeups = %d, want 2", len(wakeupList))
	}
	openClaw := findWakeupByName(wakeupList, "OpenClaw")
	if openClaw == nil {
		t.Fatal("OpenClaw wakeup not found")
	}
	if openClaw.TargetType != models.WakeupTargetOpenClaw ||
		!openClaw.IncludeMCPToken ||
		openClaw.MinSeverity != models.SeverityHigh ||
		openClaw.CooldownMinutes != 30 ||
		openClaw.MaxPerHour != 10 ||
		!openClaw.Enabled {
		t.Errorf("unexpected OpenClaw wakeup: %+v", *openClaw)
	}
	if got := openClaw.Config["token"]; got != "openclaw-token" {
		t.Errorf("OpenClaw token = %q, want expanded token", got)
	}
	if want := []string{models.WakeupEventRuntimeDetection}; !slices.Equal(openClaw.Events, want) {
		t.Errorf("OpenClaw events = %v, want %v", openClaw.Events, want)
	}
	if openClaw.DelegatedByType != models.WakeupDelegatorDeclarative ||
		openClaw.DelegatedByUserID != "" ||
		openClaw.DelegatedByKeyID != "" ||
		!slices.Equal(openClaw.DelegatedPerms, models.ReadOnlyPermissions()) {
		t.Errorf("unexpected OpenClaw delegation: type=%q user=%q key=%q perms=%v",
			openClaw.DelegatedByType, openClaw.DelegatedByUserID, openClaw.DelegatedByKeyID, openClaw.DelegatedPerms)
	}

	hermes := findWakeupByName(wakeupList, "Hermes")
	if hermes == nil {
		t.Fatal("Hermes wakeup not found")
	}
	if hermes.TargetType != models.WakeupTargetHermes || hermes.IncludeMCPToken {
		t.Errorf("unexpected Hermes wakeup: %+v", *hermes)
	}
	if got := hermes.Config["secret"]; got != "hermes-secret-16b" {
		t.Errorf("Hermes secret = %q, want expanded secret", got)
	}
	if hermes.DelegatedByType != "" || len(hermes.DelegatedPerms) != 0 {
		t.Errorf("Hermes delegation = type=%q perms=%v, want empty", hermes.DelegatedByType, hermes.DelegatedPerms)
	}

	firstRoleID := role.ID
	firstChannelID := channels[0].ID
	firstOpenClawID := openClaw.ID
	firstHermesID := hermes.ID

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

	channels2, err := st.ListAlertChannels(ctx, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(channels2) != 1 || channels2[0].ID != firstChannelID {
		t.Fatalf("alert channel not idempotent: %+v", channels2)
	}
	if got := channels2[0].Config["routing_key"]; got != "pd-routing-key" {
		t.Errorf("routing_key after second reconcile = %q", got)
	}

	wakeups2, err := st.ListAgentWakeups(ctx, ws.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(wakeups2) != 2 {
		t.Fatalf("wakeups after second reconcile = %d, want 2", len(wakeups2))
	}
	if got := findWakeupByName(wakeups2, "OpenClaw"); got == nil || got.ID != firstOpenClawID {
		t.Errorf("OpenClaw wakeup not idempotent: %+v", got)
	}
	if got := findWakeupByName(wakeups2, "Hermes"); got == nil || got.ID != firstHermesID {
		t.Errorf("Hermes wakeup not idempotent: %+v", got)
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
		"invalid_channel_type": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name: "Bad",
				Type: "carrier_pigeon",
			}},
		},
		"reserved_system_role": {
			Roles: []DeclarativeRole{{
				Name:        "admin",
				Permissions: []string{"hosts:read"},
			}},
		},
		"ssrf_metadata_wakeup": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "Bad",
				TargetType: "hermes",
				Config:     map[string]string{"url": "http://169.254.169.254/latest"},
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
		AlertChannels: []DeclarativeAlertChannel{{
			Workspace: "Acme",
			Name:      "PagerDuty",
			Type:      "pagerduty",
			Config:    map[string]string{"routing_key": "pd-key"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Workspace:  "Acme",
			Name:       "Bad",
			TargetType: "hermes",
			Config:     map[string]string{"url": "http://169.254.169.254/latest"},
		}},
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
	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(channels) != 0 {
		t.Fatalf("alert channels = %d, want 0", len(channels))
	}
	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if len(wakeups) != 0 {
		t.Fatalf("wakeups = %d, want 0", len(wakeups))
	}
}

func TestReconcileDeclarativePreservesSecretsWhenUnset(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()

	decl := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{{
			Name:   "PagerDuty",
			Type:   "pagerduty",
			Config: map[string]string{"routing_key": "pd-secret"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Name:       "Hermes",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "secret": "hermes-secret-16b"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}

	decl.AlertChannels[0].Config = map[string]string{"routing_key": ""}
	decl.Wakeups[0].Config = map[string]string{"url": "https://hermes.example.com/hook", "secret": ""}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}

	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	channel := findAlertChannelByName(channels, "PagerDuty")
	if channel == nil {
		t.Fatal("PagerDuty channel not found")
	}
	if got := channel.Config["routing_key"]; got != "pd-secret" {
		t.Errorf("routing_key = %q, want preserved secret", got)
	}

	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	hermes := findWakeupByName(wakeups, "Hermes")
	if hermes == nil {
		t.Fatal("Hermes wakeup not found")
	}
	if got := hermes.Config["secret"]; got != "hermes-secret-16b" {
		t.Errorf("secret = %q, want preserved secret", got)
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
          - "/"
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
	if err := applyDeclarativePolicy(&policy, decl.Workspaces[0].Policy); err != nil {
		t.Fatalf("apply valid fapolicyd_policy: %v", err)
	}
	if policy.FapolicydPolicy != models.FapolicydPolicyRequired {
		t.Fatalf("fapolicyd_policy = %q, want %q", policy.FapolicydPolicy, models.FapolicydPolicyRequired)
	}

	policy = models.DefaultPolicy(models.DefaultWorkspaceID)
	err := applyDeclarativePolicy(&policy, &DeclarativePolicy{FapolicydPolicy: strPtr("sometimes")})
	if err == nil || !strings.Contains(err.Error(), "invalid fapolicyd_policy") {
		t.Fatalf("invalid fapolicyd_policy error = %v", err)
	}
}

func TestReconcileDeclarativeWakeupRepeatMode(t *testing.T) {
	t.Setenv("WAKEUP_REPEAT_MODE", "ONCE")
	body := `
declarative:
  wakeups:
    - name: "Once"
      target_type: "hermes"
      repeat_mode: "${WAKEUP_REPEAT_MODE}"
      config:
        url: "https://hermes.example.com/hook"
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
	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list wakeups: %v", err)
	}
	wakeup := findWakeupByName(wakeups, "Once")
	if wakeup == nil {
		t.Fatal("Once wakeup not found")
	}
	if wakeup.RepeatMode != models.WakeupRepeatOnce {
		t.Errorf("RepeatMode = %q, want %q", wakeup.RepeatMode, models.WakeupRepeatOnce)
	}
}

func TestReconcileDeclarativeWakeupRepeatModeDefaultsToCooldown(t *testing.T) {
	st := openDeclarativeStore(t)
	ctx := context.Background()
	decl := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "Default",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list wakeups: %v", err)
	}
	wakeup := findWakeupByName(wakeups, "Default")
	if wakeup == nil {
		t.Fatal("Default wakeup not found")
	}
	if wakeup.RepeatMode != models.WakeupRepeatCooldown {
		t.Errorf("RepeatMode = %q, want %q", wakeup.RepeatMode, models.WakeupRepeatCooldown)
	}
}

func TestReconcileDeclarativeInvalidRepeatMode(t *testing.T) {
	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "Bad",
			TargetType: "hermes",
			RepeatMode: "sometimes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook"},
		}},
	}
	_, err := ReconcileDeclarative(context.Background(), st, decl)
	if err == nil || !strings.Contains(err.Error(), "repeat_mode") {
		t.Fatalf("error = %v, want invalid repeat_mode error", err)
	}
}

func TestReconcileDeclarativeRejectsMappedMetadataEgress(t *testing.T) {
	const mapped = "http://[::ffff:169.254.169.254]/"
	cases := map[string]DeclarativeConfig{
		"wakeup": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "Bad",
				TargetType: "hermes",
				Config:     map[string]string{"url": mapped},
			}},
		},
		"webhook": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:   "Hook",
				Type:   "webhook",
				Config: map[string]string{"url": mapped},
			}},
		},
		"discord": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:   "Discord",
				Type:   "discord",
				Config: map[string]string{"webhook_url": mapped},
			}},
		},
		"telegram": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:   "Telegram",
				Type:   "telegram",
				Config: map[string]string{"bot_token": "t", "chat_id": "1", "api_base": mapped},
			}},
		},
		"pagerduty": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:   "PagerDuty",
				Type:   "pagerduty",
				Config: map[string]string{"routing_key": "rk", "endpoint": mapped},
			}},
		},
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

func TestReconcileDeclarativeRejectsMaskedAlertSecrets(t *testing.T) {
	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{{
			Name:   "PagerDuty",
			Type:   "pagerduty",
			Config: map[string]string{"routing_key": "********"},
		}},
	}
	_, err := ReconcileDeclarative(context.Background(), st, decl)
	if err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("error = %v, want unresolved masked secret", err)
	}
}

func TestReconcileDeclarativeRejectsMaskedWakeupSecrets(t *testing.T) {
	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "Masked",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "token": "****oken"},
		}},
	}
	_, err := ReconcileDeclarative(context.Background(), st, decl)
	if err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("error = %v, want unresolved masked secret", err)
	}
}

func TestReconcileDeclarativeRejectsShortHMACSecrets(t *testing.T) {
	cases := map[string]DeclarativeConfig{
		"webhook_channel_secret": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:   "Hook",
				Type:   "webhook",
				Config: map[string]string{"url": "https://hooks.example.com/hook", "secret": "short-secret"},
			}},
		},
		"wakeup_secret": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "ShortSecret",
				TargetType: "hermes",
				Config:     map[string]string{"url": "https://hermes.example.com/hook", "secret": "short-secret"},
			}},
		},
		"wakeup_webhook_secret": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "ShortWebhookSecret",
				TargetType: "hermes",
				Config:     map[string]string{"url": "https://hermes.example.com/hook", "webhook_secret": "short-secret"},
			}},
		},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			st := openDeclarativeStore(t)
			_, err := ReconcileDeclarative(context.Background(), st, decl)
			if err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
				t.Fatalf("error = %v, want HMAC secret length error", err)
			}
		})
	}
}

func TestReconcileDeclarativeAcceptsEmptyOrLongHMACSecrets(t *testing.T) {
	long := strings.Repeat("s", 16)
	decl := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{
			{Name: "Empty", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/empty"}},
			{Name: "Long", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/long", "secret": long}},
		},
		Wakeups: []DeclarativeWakeup{
			{Name: "EmptySecret", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/empty"}},
			{Name: "LongSecret", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/secret", "secret": long}},
			{Name: "LongWebhookSecret", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/webhook", "webhook_secret": strings.Repeat("w", 32)}},
		},
	}
	st := openDeclarativeStore(t)
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	wakeups, err := st.ListAgentWakeups(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	preserved := findWakeupByName(wakeups, "LongSecret")
	if preserved == nil {
		t.Fatal("LongSecret wakeup not found")
	}
	if got := preserved.Config["secret"]; got != long {
		t.Errorf("LongSecret secret = %q, want preserved", got)
	}
}

func TestMergePreservingDeclarativeSecretsSentinels(t *testing.T) {
	existing := map[string]string{
		"routing_key": "real-routing-key",
		"secret":      "real-secret-16bytes",
		"token":       "real-token",
	}
	merged := mergePreservingDeclarativeSecrets(map[string]string{
		"routing_key": "",
		"secret":      "********",
		"token":       "****oken",
	}, existing)
	if merged["routing_key"] != "real-routing-key" {
		t.Errorf("routing_key = %q, want preserved", merged["routing_key"])
	}
	if merged["secret"] != "real-secret-16bytes" {
		t.Errorf("secret = %q, want preserved", merged["secret"])
	}
	if merged["token"] != "real-token" {
		t.Errorf("token = %q, want preserved", merged["token"])
	}

	cleared := mergePreservingDeclarativeSecrets(map[string]string{"url": ""}, map[string]string{"url": "https://old.example"})
	if cleared["url"] != "" {
		t.Errorf("non-secret url = %q, want cleared", cleared["url"])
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
  alert_channels:
    - workspace: "Acme"
      name: "Inherited"
      type: "pagerduty"
      config:
        routing_key: "pd-key"
    - workspace: "Acme"
      name: "Explicit"
      type: "pagerduty"
      min_severity: "low"
      config:
        routing_key: "pd-key-2"
  wakeups:
    - workspace: "Acme"
      name: "Inherited"
      target_type: "hermes"
      events: ["kev_promoted", "epss_spike"]
      config:
        url: "https://hermes.example.com/hook"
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

	channels, err := st.ListAlertChannels(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("list channels: %v", err)
	}
	inherited := findAlertChannelByName(channels, "Inherited")
	if inherited == nil || inherited.MinSeverity != models.SeverityCritical {
		t.Fatalf("inherited channel = %+v, want min severity critical", inherited)
	}
	explicit := findAlertChannelByName(channels, "Explicit")
	if explicit == nil || explicit.MinSeverity != models.SeverityLow {
		t.Fatalf("explicit channel = %+v, want min severity low", explicit)
	}

	wakeups, err := st.ListAgentWakeups(ctx, "ws_acme")
	if err != nil {
		t.Fatalf("list wakeups: %v", err)
	}
	wakeup := findWakeupByName(wakeups, "Inherited")
	if wakeup == nil {
		t.Fatal("Inherited wakeup not found")
	}
	if wakeup.MinSeverity != models.SeverityCritical {
		t.Errorf("wakeup MinSeverity = %q, want %q", wakeup.MinSeverity, models.SeverityCritical)
	}
	wantEvents := []string{models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike}
	if !slices.Equal(wakeup.Events, wantEvents) {
		t.Errorf("wakeup Events = %v, want %v", wakeup.Events, wantEvents)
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
		AlertChannels: []DeclarativeAlertChannel{{
			Name:   "Stored",
			Type:   "pagerduty",
			Config: map[string]string{"routing_key": "pd-key"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Name:       "Stored",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list channels: %v", err)
	}
	channel := findAlertChannelByName(channels, "Stored")
	if channel == nil || channel.MinSeverity != models.SeverityMedium {
		t.Fatalf("stored policy channel = %+v, want min severity medium", channel)
	}

	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list wakeups: %v", err)
	}
	wakeup := findWakeupByName(wakeups, "Stored")
	if wakeup == nil || wakeup.MinSeverity != models.SeverityMedium {
		t.Fatalf("stored policy wakeup = %+v, want min severity medium", wakeup)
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
			err := applyDeclarativePolicy(&policy, &DeclarativePolicy{DefaultAlertSeverity: strPtr(invalid)})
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

func TestDeclarativeEmailChannelValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     map[string]string
		wantErr bool
	}{
		{"valid public relay", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587", "require_starttls": "true"}, false},
		{"valid private relay", map[string]string{"smtp_host": "10.0.0.10", "smtp_port": "2525", "require_starttls": "false"}, false},
		{"valid loopback relay", map[string]string{"smtp_host": "127.0.0.1", "smtp_port": "1025"}, false},
		{"valid port only", map[string]string{"smtp_port": "587"}, false},
		{"reject metadata ip", map[string]string{"smtp_host": "169.254.169.254"}, true},
		{"reject metadata hostname", map[string]string{"smtp_host": "metadata.google.internal"}, true},
		{"reject scheme", map[string]string{"smtp_host": "smtps://smtp.example.com"}, true},
		{"reject path", map[string]string{"smtp_host": "smtp.example.com/path"}, true},
		{"reject userinfo", map[string]string{"smtp_host": "user@smtp.example.com"}, true},
		{"reject invalid port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "99999"}, true},
		{"reject invalid port only", map[string]string{"smtp_port": "notaport"}, true},
		{"reject invalid require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "sometimes"}, true},
		{"reject control smtp_host", map[string]string{"smtp_host": "smtp.example.com\r\n"}, true},
		{"reject control smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587\n"}, true},
		{"reject control require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "true\r\n"}, true},
		{"reject masked prefix smtp_host", map[string]string{"smtp_host": "****smtp.example.com"}, true},
		{"reject masked smtp_host", map[string]string{"smtp_host": secret.Masked}, true},
		{"reject masked prefix smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "****\r\n"}, true},
		{"reject masked smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": secret.Masked}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDeclarativeAlertChannel("Email", models.AlertChannelEmail, tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("validateDeclarativeAlertChannel(%v) = nil, want error", tc.cfg)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateDeclarativeAlertChannel(%v) = %v, want nil", tc.cfg, err)
			}
		})
	}
}

func TestReconcileDeclarativeEmailChannel(t *testing.T) {
	st := openDeclarativeStore(t)
	decl := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{{
			Name: "Email",
			Type: "email",
			Config: map[string]string{
				"smtp_host":        "smtp.example.com",
				"smtp_port":        "587",
				"require_starttls": "true",
				"from":             "alerts@example.com",
				"to":               "ops@example.com",
			},
		}},
	}
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err != nil {
		t.Fatalf("ReconcileDeclarative: %v", err)
	}
	channels, err := st.ListAlertChannels(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	ch := findAlertChannelByName(channels, "Email")
	if ch == nil {
		t.Fatal("Email channel not found")
	}
	if ch.Type != models.AlertChannelEmail || ch.Config["smtp_host"] != "smtp.example.com" || ch.Config["require_starttls"] != "true" {
		t.Fatalf("stored email channel = %+v", ch)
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
