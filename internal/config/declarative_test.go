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
      min_severity: "high"
      events: ["runtime_detection"]
      config:
        url: "https://openclaw.example.com/hooks/agent"
        token: "${OPENCLAW_TOKEN}"
    - workspace: "Acme"
      name: "Hermes"
      target_type: "hermes"
      include_mcp_token: true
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
		openClaw.IncludeMCPToken ||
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
	if openClaw.DelegatedByType != "" || openClaw.DelegatedByUserID != "" ||
		openClaw.DelegatedByKeyID != "" || len(openClaw.DelegatedPerms) != 0 {
		t.Errorf("unexpected OpenClaw delegation: type=%q user=%q key=%q perms=%v",
			openClaw.DelegatedByType, openClaw.DelegatedByUserID, openClaw.DelegatedByKeyID, openClaw.DelegatedPerms)
	}

	hermes := findWakeupByName(wakeupList, "Hermes")
	if hermes == nil {
		t.Fatal("Hermes wakeup not found")
	}
	if hermes.TargetType != models.WakeupTargetHermes || !hermes.IncludeMCPToken {
		t.Errorf("unexpected Hermes wakeup: %+v", *hermes)
	}
	if got := hermes.Config["secret"]; got != "hermes-secret-16b" {
		t.Errorf("Hermes secret = %q, want expanded secret", got)
	}
	if hermes.DelegatedByType != models.WakeupDelegatorDeclarative ||
		hermes.DelegatedByUserID != "" ||
		hermes.DelegatedByKeyID != "" ||
		!slices.Equal(hermes.DelegatedPerms, models.ReadOnlyPermissions()) {
		t.Errorf("unexpected Hermes delegation: type=%q user=%q key=%q perms=%v",
			hermes.DelegatedByType, hermes.DelegatedByUserID, hermes.DelegatedByKeyID, hermes.DelegatedPerms)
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
	wakeupCases := map[string]DeclarativeConfig{
		"untrusted_wakeup_prompt": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "BadPrompt",
				TargetType: "hermes",
				Config:     map[string]string{"url": "https://hermes.example.com/hook", "prompt_template": "{{untrusted}}"},
			}},
		},
		"openclaw_include_mcp_token": {
			Wakeups: []DeclarativeWakeup{{
				Name:            "OpenClaw",
				TargetType:      "openclaw",
				IncludeMCPToken: boolPtr(true),
				Config:          map[string]string{"url": "https://openclaw.example.com/hooks/agent"},
			}},
		},
		"wakeup_compact_hermes": {
			Wakeups: []DeclarativeWakeup{{
				Name:        "Compacted",
				TargetType:  "hermes",
				PayloadMode: strPtr("compact"),
				Config:      map[string]string{"url": "https://hermes.example.com/hook"},
			}},
		},
		"wakeup_bad_categories": {
			Wakeups: []DeclarativeWakeup{{
				Name:       "BadCats",
				TargetType: "hermes",
				Categories: &[]models.FindingCategory{"nope"},
				Config:     map[string]string{"url": "https://hermes.example.com/hook"},
			}},
		},
		"wakeup_bad_timeout": {
			Wakeups: []DeclarativeWakeup{{
				Name:           "BadTimeout",
				TargetType:     "hermes",
				TimeoutSeconds: intPtr(0),
				Config:         map[string]string{"url": "https://hermes.example.com/hook"},
			}},
		},
	}
	for name, decl := range wakeupCases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReconcileDeclarative(ctx, st, decl); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}

	channelCases := map[string]DeclarativeConfig{
		"channel_compact_slack": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:        "Slack",
				Type:        "slack",
				PayloadMode: strPtr("compact"),
				Config:      map[string]string{"webhook_url": "https://hooks.slack.com/services/x"},
			}},
		},
		"channel_bad_payload_mode": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:        "Hook",
				Type:        "webhook",
				PayloadMode: strPtr("tiny"),
				Config:      map[string]string{"url": "https://hooks.example.com/hook"},
			}},
		},
		"channel_bad_categories": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:       "Hook",
				Type:       "webhook",
				Categories: &[]models.FindingCategory{"nope"},
				Config:     map[string]string{"url": "https://hooks.example.com/hook"},
			}},
		},
		"channel_bad_cooldown": {
			AlertChannels: []DeclarativeAlertChannel{{
				Name:            "Hook",
				Type:            "webhook",
				CooldownMinutes: intPtr(43201),
				Config:          map[string]string{"url": "https://hooks.example.com/hook"},
			}},
		},
	}
	for name, decl := range channelCases {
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
		AlertChannels: []DeclarativeAlertChannel{{
			Workspace:   "Acme",
			Name:        "Hook",
			Type:        "webhook",
			PayloadMode: strPtr("compact"),
			Config:      map[string]string{"url": "https://hooks.example.com/hook"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Workspace:   "Acme",
			Name:        "Webhook",
			TargetType:  "agent_webhook",
			PayloadMode: strPtr("compact"),
			Config:      map[string]string{"url": "https://agent.example.com/hook"},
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
		AlertChannels: []DeclarativeAlertChannel{{
			Workspace:       "Acme",
			Name:            "Hook",
			Type:            "webhook",
			MinSeverity:     "low",
			HostTags:        &tags,
			Categories:      &cats,
			CooldownMinutes: intPtr(5),
			TimeoutSeconds:  intPtr(15),
			PayloadMode:     strPtr("compact"),
			Config:          map[string]string{"url": "https://hooks.example.com/hook"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Workspace:       "Acme",
			Name:            "Hermes",
			TargetType:      "hermes",
			MinSeverity:     "critical",
			Events:          []string{models.WakeupEventRuntimeDetection},
			CooldownMinutes: intPtr(5),
			MaxPerHour:      intPtr(3),
			RepeatMode:      "once",
			HostTags:        &tags,
			Categories:      &cats,
			TimeoutSeconds:  intPtr(15),
			PayloadMode:     strPtr("standard"),
			Config:          map[string]string{"url": "https://hermes.example.com/hook"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	decl.Workspaces[0].Policy.DefaultAlertSeverity = strPtr("critical")
	decl.AlertChannels[0].MinSeverity = ""
	decl.AlertChannels[0].HostTags = nil
	decl.AlertChannels[0].Categories = nil
	decl.AlertChannels[0].CooldownMinutes = nil
	decl.AlertChannels[0].TimeoutSeconds = nil
	decl.AlertChannels[0].PayloadMode = nil
	decl.AlertChannels[0].Config = nil
	decl.Wakeups[0].MinSeverity = ""
	decl.Wakeups[0].Events = nil
	decl.Wakeups[0].CooldownMinutes = nil
	decl.Wakeups[0].MaxPerHour = nil
	decl.Wakeups[0].RepeatMode = ""
	decl.Wakeups[0].HostTags = nil
	decl.Wakeups[0].Categories = nil
	decl.Wakeups[0].TimeoutSeconds = nil
	decl.Wakeups[0].PayloadMode = nil
	decl.Wakeups[0].Config = nil
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("update reconcile: %v", err)
	}

	channels, err := st.ListAlertChannels(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	channel := findAlertChannelByName(channels, "Hook")
	if channel == nil {
		t.Fatal("Hook channel not found")
	}
	if channel.MinSeverity != models.SeverityLow || channel.CooldownMinutes == nil || *channel.CooldownMinutes != 5 ||
		channel.TimeoutSeconds == nil || *channel.TimeoutSeconds != 15 || channel.PayloadMode != "compact" ||
		channel.HostTags["env"] != "prod" || !slices.Equal(channel.Categories, cats) ||
		channel.Config["url"] != "https://hooks.example.com/hook" {
		t.Fatalf("channel omitted fields not preserved: %+v", channel)
	}

	wakeups, err := st.ListAgentWakeups(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	wakeup := findWakeupByName(wakeups, "Hermes")
	if wakeup == nil {
		t.Fatal("Hermes wakeup not found")
	}
	if wakeup.MinSeverity != models.SeverityCritical || wakeup.CooldownMinutes != 5 || wakeup.MaxPerHour != 3 ||
		wakeup.RepeatMode != models.WakeupRepeatOnce || !slices.Equal(wakeup.Events, []string{models.WakeupEventRuntimeDetection}) ||
		wakeup.HostTags["env"] != "prod" || !slices.Equal(wakeup.Categories, cats) ||
		wakeup.TimeoutSeconds == nil || *wakeup.TimeoutSeconds != 15 || wakeup.PayloadMode != "standard" {
		t.Fatalf("wakeup omitted fields not preserved: %+v", *wakeup)
	}

	emptyTags := map[string]string{}
	emptyCats := []models.FindingCategory{}
	decl.AlertChannels[0].HostTags = &emptyTags
	decl.AlertChannels[0].Categories = &emptyCats
	decl.Wakeups[0].HostTags = &emptyTags
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("clear selectors reconcile: %v", err)
	}
	channels, err = st.ListAlertChannels(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	channel = findAlertChannelByName(channels, "Hook")
	if channel == nil || len(channel.HostTags) != 0 || len(channel.Categories) != 0 || channel.CooldownMinutes == nil || *channel.CooldownMinutes != 5 {
		t.Fatalf("explicit empty route fields were not cleared: %+v", channel)
	}
	wakeups, err = st.ListAgentWakeups(ctx, "ws_acme")
	if err != nil {
		t.Fatal(err)
	}
	wakeup = findWakeupByName(wakeups, "Hermes")
	if wakeup == nil || len(wakeup.HostTags) != 0 || !slices.Equal(wakeup.Categories, cats) {
		t.Fatalf("wakeup explicit empty host_tags not cleared or omitted categories lost: %+v", wakeup)
	}
}

func TestReconcileDeclarativeRedactedRoundTripSafety(t *testing.T) {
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
		t.Fatalf("initial reconcile: %v", err)
	}
	decl.AlertChannels[0].Config = map[string]string{"routing_key": secret.Masked}
	decl.Wakeups[0].Config = map[string]string{"url": "https://hermes.example.com/hook", "secret": secret.Mask("hermes-secret-16b", 4)}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("masked update reconcile: %v", err)
	}
	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if ch := findAlertChannelByName(channels, "PagerDuty"); ch == nil || ch.Config["routing_key"] != "pd-secret" {
		t.Fatalf("masked channel secret was not preserved: %+v", ch)
	}
	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if wk := findWakeupByName(wakeups, "Hermes"); wk == nil || wk.Config["secret"] != "hermes-secret-16b" {
		t.Fatalf("masked wakeup secret was not preserved: %+v", wk)
	}

	decl.AlertChannels[0].Config = map[string]string{"routing_key": secret.Masked, "token": secret.Masked}
	if _, err := ReconcileDeclarative(ctx, st, decl); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("masked secret without existing value error = %v", err)
	}

	newDecl := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{{
			Name:   "NewMasked",
			Type:   "pagerduty",
			Config: map[string]string{"routing_key": secret.Masked},
		}},
		Wakeups: []DeclarativeWakeup{{
			Name:       "NewMasked",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "token": secret.Masked},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, newDecl); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("new masked secret error = %v", err)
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
		AlertChannels: []DeclarativeAlertChannel{{
			Name:        "Hook",
			Type:        "webhook",
			PayloadMode: strPtr("${ROUTE_MODE}"),
			HostTags:    &map[string]string{"env": "${HOST_ENV}"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Name:        "Hermes",
			TargetType:  "hermes",
			PayloadMode: strPtr("${ROUTE_MODE}"),
			HostTags:    &map[string]string{"env": "${HOST_ENV}"},
		}},
	}
	ExpandDeclarative(&decl)
	sg := decl.Workspaces[0].Policy.ScanGate
	if *sg.FailOn != "medium" || (*sg.Exceptions)[0].ID != "ex-openssl" || (*sg.Exceptions)[0].PackageName != "openssl" || (*sg.Exceptions)[0].Reason != "approved exception" {
		t.Fatalf("scan gate strings not expanded: %+v", (*sg.Exceptions)[0])
	}
	if *decl.AlertChannels[0].PayloadMode != "compact" || (*decl.AlertChannels[0].HostTags)["env"] != "prod" {
		t.Fatalf("channel strings not expanded: %+v", decl.AlertChannels[0])
	}
	if *decl.Wakeups[0].PayloadMode != "compact" || (*decl.Wakeups[0].HostTags)["env"] != "prod" {
		t.Fatalf("wakeup strings not expanded: %+v", decl.Wakeups[0])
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
		AlertChannels: []DeclarativeAlertChannel{{
			Name:    "Hook",
			Type:    "webhook",
			Enabled: boolPtr(false),
			Config:  map[string]string{"url": "https://hooks.example.com/hook"},
		}},
		Wakeups: []DeclarativeWakeup{{
			Name:       "Wake",
			TargetType: "hermes",
			Enabled:    boolPtr(false),
			Config:     map[string]string{"url": "https://hermes.example.com/hook"},
		}},
	}
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	decl.AlertChannels[0].Enabled = nil
	decl.AlertChannels[0].MinSeverity = "low"
	decl.AlertChannels = append(decl.AlertChannels, DeclarativeAlertChannel{
		Name:   "NewHook",
		Type:   "webhook",
		Config: map[string]string{"url": "https://hooks.example.com/new"},
	})
	decl.Wakeups[0].Enabled = nil
	decl.Wakeups[0].MinSeverity = "low"
	decl.Wakeups = append(decl.Wakeups, DeclarativeWakeup{
		Name:       "NewWake",
		TargetType: "hermes",
		Config:     map[string]string{"url": "https://hermes.example.com/new"},
	})
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("update reconcile: %v", err)
	}

	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if hook := findAlertChannelByName(channels, "Hook"); hook == nil || hook.Enabled {
		t.Fatalf("disabled channel was reactivated: %+v", hook)
	}
	if newHook := findAlertChannelByName(channels, "NewHook"); newHook == nil || !newHook.Enabled {
		t.Fatalf("new channel with omitted enabled not enabled by default: %+v", newHook)
	}
	wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if wake := findWakeupByName(wakeups, "Wake"); wake == nil || wake.Enabled {
		t.Fatalf("disabled wakeup was reactivated: %+v", wake)
	}
	if newWake := findWakeupByName(wakeups, "NewWake"); newWake == nil || !newWake.Enabled {
		t.Fatalf("new wakeup with omitted enabled not enabled by default: %+v", newWake)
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

func (s declarativeFailingStore) UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error {
	if s.failOp == "channel" {
		return errors.New("injected channel failure")
	}
	return s.SQLiteStore.UpsertAlertChannel(ctx, ch)
}

func (s declarativeFailingStore) UpsertAgentWakeup(ctx context.Context, wakeup models.AgentWakeup) error {
	if s.failOp == "wakeup" {
		return errors.New("injected wakeup failure")
	}
	return s.SQLiteStore.UpsertAgentWakeup(ctx, wakeup)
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
	for _, failOp := range []string{"role", "channel", "wakeup"} {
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
				AlertChannels: []DeclarativeAlertChannel{{
					Workspace: "ws_acme",
					Name:      "Hook",
					Type:      "webhook",
					Config:    map[string]string{"url": "https://hooks.example.com/hook"},
				}},
				Wakeups: []DeclarativeWakeup{{
					Workspace:  "ws_acme",
					Name:       "Wake",
					TargetType: "hermes",
					Config:     map[string]string{"url": "https://hermes.example.com/hook"},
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
		"channel": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}}},
				AlertChannels: []DeclarativeAlertChannel{
					{Workspace: "Acme", Name: "Hook", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/hook"}},
					{Workspace: "Acme", Name: " hook ", Type: "webhook", Config: map[string]string{"url": "https://hooks.example.com/hook2"}},
				},
			},
			want: "duplicate alert channel",
		},
		"wakeup": {
			decl: DeclarativeConfig{
				Workspaces: []DeclarativeWorkspace{{Name: "Acme", Policy: &DeclarativePolicy{MinAlertSeverity: strPtr("medium")}}},
				Wakeups: []DeclarativeWakeup{
					{Workspace: "Acme", Name: "Wake", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/hook"}},
					{Workspace: "Acme", Name: " wake ", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/hook2"}},
				},
			},
			want: "duplicate wakeup",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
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
		Wakeups: []DeclarativeWakeup{{
			Name:            "TokenHTTP",
			TargetType:      "hermes",
			IncludeMCPToken: boolPtr(true),
			Config:          map[string]string{"url": "http://hermes.example.com/hook"},
		}},
	}
	if err := ValidateDeclarativeConfig(httpToken, now); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("non-HTTPS token-bearing wakeup error = %v, want HTTPS requirement", err)
	}

	secretValue := strings.Repeat("s", 16)
	padded := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "PaddedSecret",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "secret": "  " + secretValue + "  "},
		}},
	}
	if err := ValidateDeclarativeConfig(padded, now); err != nil {
		t.Fatalf("whitespace-padded wakeup secret rejected offline: %v", err)
	}
	shortPadded := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "ShortPadded",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "secret": "  " + strings.Repeat("s", 15) + "  "},
		}},
	}
	if err := ValidateDeclarativeConfig(shortPadded, now); err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("short padded secret error = %v, want trimmed HMAC length error", err)
	}

	st := openDeclarativeStore(t)
	webhookSecret := strings.Repeat("w", 20)
	decl := DeclarativeConfig{
		Wakeups: []DeclarativeWakeup{{
			Name:       "PaddedSecret",
			TargetType: "hermes",
			Config: map[string]string{
				"url":            "https://hermes.example.com/hook",
				"secret":         "  " + secretValue + "  ",
				"webhook_secret": "\t" + webhookSecret + "\n",
			},
		}},
	}
	if _, err := ReconcileDeclarative(context.Background(), st, decl); err != nil {
		t.Fatalf("reconcile padded secrets: %v", err)
	}
	wakeups, err := st.ListAgentWakeups(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	wakeup := findWakeupByName(wakeups, "PaddedSecret")
	if wakeup == nil {
		t.Fatal("PaddedSecret wakeup not found")
	}
	if got := wakeup.Config["secret"]; got != secretValue {
		t.Errorf("secret = %q, want trimmed %q", got, secretValue)
	}
	if got := wakeup.Config["webhook_secret"]; got != webhookSecret {
		t.Errorf("webhook_secret = %q, want trimmed %q", got, webhookSecret)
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
		unsetTokenVar  = "VULNFROG_TEST_DECLARATIVE_UNSET_TOKEN"
	)
	for _, name := range []string{unsetSecretVar, unsetTokenVar} {
		t.Setenv(name, "placeholder")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]DeclarativeConfig{
		"alert_channel_routing_key": {AlertChannels: []DeclarativeAlertChannel{{
			Name:   "PagerDuty",
			Type:   "pagerduty",
			Config: map[string]string{"routing_key": "${" + unsetSecretVar + "}"},
		}}},
		"wakeup_token": {Wakeups: []DeclarativeWakeup{{
			Name:       "Hermes",
			TargetType: "hermes",
			Config:     map[string]string{"url": "https://hermes.example.com/hook", "token": "${" + unsetTokenVar + "}"},
		}}},
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			expandDeclarative(&decl)
			if err := ValidateDeclarativeConfig(decl, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
				t.Fatalf("ValidateDeclarativeConfig error = %v, want unresolved masked secret", err)
			}
			st := openDeclarativeStore(t)
			ctx := context.Background()
			if _, err := ReconcileDeclarative(ctx, st, decl); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
				t.Fatalf("ReconcileDeclarative error = %v, want unresolved masked secret", err)
			}
			channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if len(channels) != 0 {
				t.Fatalf("alert channels written despite unresolved env secret: %+v", channels)
			}
			wakeups, err := st.ListAgentWakeups(ctx, models.DefaultWorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if len(wakeups) != 0 {
				t.Fatalf("wakeups written despite unresolved env secret: %+v", wakeups)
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
		AlertChannels: []DeclarativeAlertChannel{{
			Name: "PagerDuty",
			Type: "pagerduty",
			Config: map[string]string{
				"routing_key": "${" + unsetVar + "}",
				"endpoint":    "https://${" + unsetVar + "}.example.com",
			},
		}},
	}
	ExpandDeclarative(&decl)
	cfg := decl.AlertChannels[0].Config
	if got := cfg["routing_key"]; got != secret.MaskedPrefix+"unresolved_env" {
		t.Fatalf("routing_key = %q, want unresolved marker", got)
	}
	if got := cfg["endpoint"]; got != "https://.example.com" {
		t.Fatalf("endpoint = %q, want normal env expansion", got)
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
		AlertChannels: []DeclarativeAlertChannel{
			{Name: "WithDefault", Type: "pagerduty", Config: map[string]string{"routing_key": "${" + unsetVar + ":-fallback-routing-key}"}},
			{Name: "PrimarySet", Type: "pagerduty", Config: map[string]string{"routing_key": "${" + setVar + ":-${" + unsetVar + "}}"}},
		},
	}
	ExpandDeclarative(&decl)
	if got := decl.AlertChannels[0].Config["routing_key"]; got != "fallback-routing-key" {
		t.Fatalf("fallback routing_key = %q, want fallback-routing-key", got)
	}
	if got := decl.AlertChannels[1].Config["routing_key"]; got != "primary-secret-value" {
		t.Fatalf("primary routing_key = %q, want primary-secret-value", got)
	}

	st := openDeclarativeStore(t)
	ctx := context.Background()
	if _, err := ReconcileDeclarative(ctx, st, decl); err != nil {
		t.Fatalf("seed reconcile: %v", err)
	}
	update := DeclarativeConfig{
		AlertChannels: []DeclarativeAlertChannel{
			{Name: "WithDefault", Type: "pagerduty", Config: map[string]string{"routing_key": "${" + unsetVar + "}"}},
		},
	}
	ExpandDeclarative(&update)
	if _, err := ReconcileDeclarative(ctx, st, update); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("existing resource unset secret error = %v, want unresolved masked secret", err)
	}
	for _, expr := range []string{"${" + unsetVar + ":-}", "${" + unsetVar + ":-${" + unsetVar + ":-}}"} {
		emptyFB := DeclarativeConfig{AlertChannels: []DeclarativeAlertChannel{{Name: "EmptyFB", Type: "pagerduty", Config: map[string]string{"routing_key": expr}}}}
		ExpandDeclarative(&emptyFB)
		if err := ValidateDeclarativeConfig(emptyFB, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
			t.Fatalf("empty fallback %q error = %v, want unresolved masked secret", expr, err)
		}
	}
	wkUnset := DeclarativeConfig{Wakeups: []DeclarativeWakeup{{Name: "WkPass", TargetType: "hermes", Config: map[string]string{"url": "https://hermes.example.com/hook", "password": "${" + unsetVar + "}"}}}}
	ExpandDeclarative(&wkUnset)
	if err := ValidateDeclarativeConfig(wkUnset, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "unresolved masked secret") {
		t.Fatalf("wakeup unset password error = %v, want unresolved masked secret", err)
	}
}
