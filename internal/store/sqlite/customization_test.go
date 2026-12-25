package sqlite

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"gopkg.in/yaml.v3"
)

func customizationIntPtr(v int) *int { return &v }

func openV23LegacyDatabase(t *testing.T, path string) *sql.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open legacy v23 db: %v", err)
	}
	raw.SetMaxOpenConns(1)
	raw.SetMaxIdleConns(1)
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	ctx := context.Background()
	for _, m := range migrations {
		if m.version >= 24 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				raw.Close()
				t.Fatalf("begin post-migrate v%d: %v", m.version, err)
			}
			if err := m.postMigrate(ctx, tx); err != nil {
				tx.Rollback()
				raw.Close()
				t.Fatalf("post-migrate v%d: %v", m.version, err)
			}
			if err := tx.Commit(); err != nil {
				raw.Close()
				t.Fatalf("commit post-migrate v%d: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	return raw
}

func TestCustomizationMigrationV23ToV24Upgrade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v23-upgrade.db")
	raw := openV23LegacyDatabase(t, path)
	stamp := formatTime(ts(2026, 4, 1, 8, 0, 0))

	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_v23', 'V23', ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, updated_at)
		 VALUES('ws_v23', 'critical', 'medium', 45, 21, 10, 9, 1, ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert v23 policy: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO alert_channels(id, workspace_id, name, channel_type, enabled, min_severity, config_json, created_at, updated_at)
		 VALUES('ch_v23', 'ws_v23', 'Legacy Webhook', 'webhook', 1, 'high', ?, ?, ?)`,
		`{"url":"https://legacy.invalid"}`, stamp, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert v23 alert channel: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO agent_wakeups(id, workspace_id, name, target_type, enabled, min_severity, events_json, cooldown_minutes, max_per_hour, include_mcp_token, repeat_mode, config_json, created_at, updated_at)
		 VALUES('wkp_v23', 'ws_v23', 'Legacy Wakeup', 'openclaw', 1, 'high', '["finding_opened"]', 30, 10, 0, 'cooldown', ?, ?, ?)`,
		`{"channel":"legacy"}`, stamp, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert v23 wakeup: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms)
		 VALUES('ws_v23', 'case_v23', 'host_v23', ?, 1, 'package', '{"kind":"package","package_name":"openssl"}', 'open', 'high', 1, ?, 1000, 1000, 1000)`,
		caseTestHash("legacy-key"), caseTestHash("legacy-member")); err != nil {
		raw.Close()
		t.Fatalf("insert v23 case: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close legacy raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded store: %v", err)
	}
	defer s.Close()
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != 24 {
		t.Fatalf("upgraded schema version = %d (err=%v), want 24", version, err)
	}

	policy, err := s.GetPolicy(ctx, "ws_v23")
	if err != nil {
		t.Fatalf("get upgraded policy: %v", err)
	}
	if policy.MinAlertSeverity != models.SeverityCritical || policy.DefaultAlertSeverity != models.SeverityMedium ||
		policy.AlertCooldownMinutes != 45 || policy.CertWarnDays != 21 || policy.CertHighDays != 10 ||
		policy.HeartbeatOfflineMins != 9 || !policy.EnableOSV {
		t.Fatalf("upgraded policy base fields = %+v", policy)
	}
	if policy.EnforceMinAlertSeverity || policy.Storm != nil || policy.ScanGate != nil || policy.SLADays != nil ||
		len(policy.AdditionalSensitivePorts) != 0 || policy.SSHFailedThreshold != nil || policy.SSHQuietHours != nil ||
		policy.RequireSuppressionReason || policy.MaxSuppressionHours != nil || policy.VerificationFreshnessMinutes != nil ||
		policy.NotificationMaxAttempts != nil || policy.NotificationRetrySeconds != nil {
		t.Fatalf("upgraded policy optional defaults = %+v", policy)
	}

	channel, err := s.GetAlertChannel(ctx, "ws_v23", "ch_v23")
	if err != nil {
		t.Fatalf("get upgraded alert channel: %v", err)
	}
	if channel.Name != "Legacy Webhook" || channel.Type != models.AlertChannelWebhook || !channel.Enabled ||
		!reflect.DeepEqual(channel.Config, map[string]string{"url": "https://legacy.invalid"}) {
		t.Fatalf("upgraded alert channel = %+v", channel)
	}
	if !reflect.DeepEqual(channel.RouteOptions, models.RouteOptions{}) || channel.CooldownMinutes != nil {
		t.Fatalf("upgraded alert channel route defaults = %+v cooldown=%v", channel.RouteOptions, channel.CooldownMinutes)
	}

	wakeup, err := s.GetAgentWakeup(ctx, "ws_v23", "wkp_v23")
	if err != nil {
		t.Fatalf("get upgraded wakeup: %v", err)
	}
	if wakeup.Name != "Legacy Wakeup" || wakeup.TargetType != models.WakeupTargetOpenClaw ||
		!reflect.DeepEqual(wakeup.Config, map[string]string{"channel": "legacy"}) {
		t.Fatalf("upgraded wakeup = %+v", wakeup)
	}
	if !reflect.DeepEqual(wakeup.RouteOptions, models.RouteOptions{}) {
		t.Fatalf("upgraded wakeup route defaults = %+v", wakeup.RouteOptions)
	}

	gotCase, err := s.GetCase(ctx, "ws_v23", "case_v23")
	if err != nil {
		t.Fatalf("get upgraded case: %v", err)
	}
	if gotCase.Kind != models.CaseKindPackage || gotCase.State != models.CaseStateOpen ||
		gotCase.Target.PackageName != "openssl" || gotCase.RouteInputsHash != "" {
		t.Fatalf("upgraded case = %+v", gotCase)
	}
}

func TestCustomizationTypedPersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t1 := ts(2026, 5, 2, 9, 0, 0)
	t2 := ts(2026, 5, 2, 10, 0, 0)

	policy := models.DefaultPolicy(ws)
	policy.MinAlertSeverity = models.SeverityCritical
	policy.AlertCooldownMinutes = 25
	policy.EnforceMinAlertSeverity = true
	policy.Storm = &models.StormPolicy{WindowSeconds: 300, Threshold: 20, PauseSeconds: 900}
	policy.ScanGate = &models.ScanGatePolicy{
		FailOn:        models.SeverityCritical,
		FailOnKEV:     true,
		FailOnUnknown: true,
		Exceptions: []models.ScanException{{
			ID: "exc_1", RuleID: "rule_1", PackageName: "openssl", Ecosystem: "Ubuntu",
			Reason: "approved waiver", ExpiresAt: ts(2027, 1, 2, 3, 4, 5),
		}},
	}
	policy.SLADays = &models.SLAPolicy{KEV: 1, Critical: 7, High: 14, Medium: 30, Low: 60, DueSoon: 2}
	policy.AdditionalSensitivePorts = []int{22, 3389, 5432}
	policy.SSHFailedThreshold = customizationIntPtr(5)
	policy.SSHQuietHours = customizationIntPtr(24)
	policy.RequireSuppressionReason = true
	policy.MaxSuppressionHours = customizationIntPtr(72)
	policy.VerificationFreshnessMinutes = customizationIntPtr(15)
	policy.NotificationMaxAttempts = customizationIntPtr(4)
	policy.NotificationRetrySeconds = customizationIntPtr(30)
	policy.UpdatedAt = t2
	if err := s.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	gotPolicy, err := s.GetPolicy(ctx, ws)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if !reflect.DeepEqual(gotPolicy, &policy) {
		t.Fatalf("policy round-trip mismatch\n got=%+v\nwant=%+v", gotPolicy, policy)
	}
	var rawOptions string
	if err := s.db.QueryRowContext(ctx, `SELECT options_json FROM policies WHERE workspace_id = ?`, ws).Scan(&rawOptions); err != nil {
		t.Fatalf("query policy options_json: %v", err)
	}
	var optionKeys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawOptions), &optionKeys); err != nil {
		t.Fatalf("policy options_json invalid %q: %v", rawOptions, err)
	}
	for _, key := range []string{"enforce_min_alert_severity", "storm", "scan_gate", "sla_days", "additional_sensitive_ports",
		"ssh_failed_threshold", "ssh_quiet_hours", "require_suppression_reason", "max_suppression_hours",
		"verification_freshness_minutes", "notification_max_attempts", "notification_retry_seconds"} {
		if _, ok := optionKeys[key]; !ok {
			t.Fatalf("policy options_json missing %q: %s", key, rawOptions)
		}
	}

	channel := models.AlertChannel{
		ID: "chan_custom", WorkspaceID: ws, Name: "Custom Webhook", Type: models.AlertChannelWebhook,
		Enabled: true, MinSeverity: models.SeverityHigh,
		RouteOptions: models.RouteOptions{
			HostTags:       map[string]string{"env": "prod"},
			Categories:     []models.FindingCategory{models.CategoryExposure, models.CategoryCVE},
			TimeoutSeconds: customizationIntPtr(20),
			PayloadMode:    "compact",
		},
		CooldownMinutes: customizationIntPtr(10),
		Config:          map[string]string{"url": "https://example.invalid/hook"},
		CreatedAt:       t1, UpdatedAt: t2,
	}
	if err := s.UpsertAlertChannel(ctx, channel); err != nil {
		t.Fatalf("upsert alert channel: %v", err)
	}
	gotChannel, err := s.GetAlertChannel(ctx, ws, channel.ID)
	if err != nil {
		t.Fatalf("get alert channel: %v", err)
	}
	if !reflect.DeepEqual(gotChannel, &channel) {
		t.Fatalf("alert channel round-trip mismatch\n got=%+v\nwant=%+v", gotChannel, channel)
	}
	channels, err := s.ListAlertChannels(ctx, ws)
	if err != nil || len(channels) != 1 || !reflect.DeepEqual(channels[0], channel) {
		t.Fatalf("list alert channels = %+v, %v; want %+v", channels, err, channel)
	}
	var configJSON, routeJSON string
	if err := s.db.QueryRowContext(ctx, `SELECT config_json, route_json FROM alert_channels WHERE id = ?`, channel.ID).Scan(&configJSON, &routeJSON); err != nil {
		t.Fatalf("query alert channel json columns: %v", err)
	}
	var configMap, routeMap map[string]any
	if err := json.Unmarshal([]byte(configJSON), &configMap); err != nil {
		t.Fatalf("config_json invalid %q: %v", configJSON, err)
	}
	if !reflect.DeepEqual(configMap, map[string]any{"url": "https://example.invalid/hook"}) {
		t.Fatalf("config_json leaked route fields: %s", configJSON)
	}
	if err := json.Unmarshal([]byte(routeJSON), &routeMap); err != nil {
		t.Fatalf("route_json invalid %q: %v", routeJSON, err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode", "cooldown_minutes"} {
		if _, ok := routeMap[key]; !ok {
			t.Fatalf("route_json missing top-level %q: %s", key, routeJSON)
		}
	}
	assertAlertChannelTopLevelSerialization(t, channel)

	wakeup := models.AgentWakeup{
		ID: "wkp_custom", WorkspaceID: ws, Name: "Custom Wakeup", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, MinSeverity: models.SeverityHigh,
		Events: []string{models.WakeupEventFindingOpened}, CooldownMinutes: 45, MaxPerHour: 7,
		IncludeMCPToken: false, RepeatMode: models.WakeupRepeatCooldown,
		RouteOptions: models.RouteOptions{
			HostTags:       map[string]string{"tier": "edge"},
			Categories:     []models.FindingCategory{models.CategorySSH},
			TimeoutSeconds: customizationIntPtr(12),
			PayloadMode:    "minimal",
		},
		Config:    map[string]string{"destination": "https://wakeup.invalid"},
		CreatedAt: t1, UpdatedAt: t2,
		DelegatedPerms: []string{},
	}
	if err := s.UpsertAgentWakeup(ctx, wakeup); err != nil {
		t.Fatalf("upsert wakeup: %v", err)
	}
	gotWakeup, err := s.GetAgentWakeup(ctx, ws, wakeup.ID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	if !reflect.DeepEqual(gotWakeup, &wakeup) {
		t.Fatalf("wakeup round-trip mismatch\n got=%+v\nwant=%+v", gotWakeup, wakeup)
	}
	wakeups, err := s.ListAgentWakeups(ctx, ws)
	if err != nil || len(wakeups) != 1 || !reflect.DeepEqual(wakeups[0], wakeup) {
		t.Fatalf("list wakeups = %+v, %v; want %+v", wakeups, err, wakeup)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT config_json, route_json FROM agent_wakeups WHERE id = ?`, wakeup.ID).Scan(&configJSON, &routeJSON); err != nil {
		t.Fatalf("query wakeup json columns: %v", err)
	}
	configMap = nil
	var wakeupRouteMap map[string]any
	if err := json.Unmarshal([]byte(configJSON), &configMap); err != nil {
		t.Fatalf("wakeup config_json invalid %q: %v", configJSON, err)
	}
	if !reflect.DeepEqual(configMap, map[string]any{"destination": "https://wakeup.invalid"}) {
		t.Fatalf("wakeup config_json leaked route fields: %s", configJSON)
	}
	if err := json.Unmarshal([]byte(routeJSON), &wakeupRouteMap); err != nil {
		t.Fatalf("wakeup route_json invalid %q: %v", routeJSON, err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := wakeupRouteMap[key]; !ok {
			t.Fatalf("wakeup route_json missing top-level %q: %s", key, routeJSON)
		}
	}
	assertWakeupTopLevelSerialization(t, wakeup)

	const hostID = "host_route_hash"
	mustHost(t, s, ws, hostID, hostID)
	c := makeCaseForReconcile(ws, hostID, "case_route_hash", "key-route-hash")
	c.RouteInputsHash = "sha256:first"
	applyInitialReconcile(t, s, ws, hostID, []models.Case{c}, nil)
	gotCase, err := s.GetCase(ctx, ws, c.ID)
	if err != nil || gotCase.RouteInputsHash != "sha256:first" || gotCase.Version != 1 {
		t.Fatalf("inserted case route hash = %+v, %v", gotCase, err)
	}

	updated := c
	updated.Version = 1
	updated.Severity = models.SeverityCritical
	updated.RouteInputsHash = "sha256:second"
	applyInitialReconcile(t, s, ws, hostID, []models.Case{updated}, nil)
	gotCase, err = s.GetCase(ctx, ws, c.ID)
	if err != nil || gotCase.RouteInputsHash != "sha256:second" || gotCase.Version != 2 || gotCase.Severity != models.SeverityCritical {
		t.Fatalf("updated case route hash = %+v, %v", gotCase, err)
	}

	preserved := updated
	preserved.Version = 2
	preserved.RouteInputsHash = ""
	applyInitialReconcile(t, s, ws, hostID, []models.Case{preserved}, nil)
	gotCase, err = s.GetCase(ctx, ws, c.ID)
	if err != nil || gotCase.RouteInputsHash != "sha256:second" || gotCase.Version != 3 {
		t.Fatalf("preserved case route hash = %+v, %v", gotCase, err)
	}
	listed, err := s.ListCases(ctx, ws, store.CaseFilter{HostID: hostID})
	if err != nil || len(listed) != 1 || listed[0].RouteInputsHash != "sha256:second" {
		t.Fatalf("listed case route hash = %+v, %v", listed, err)
	}
	var rawHash string
	if err := s.db.QueryRowContext(ctx, `SELECT route_inputs_hash FROM cases WHERE workspace_id = ? AND id = ?`, ws, c.ID).Scan(&rawHash); err != nil || rawHash != "sha256:second" {
		t.Fatalf("stored route_inputs_hash = %q, err=%v", rawHash, err)
	}
}

func assertAlertChannelTopLevelSerialization(t *testing.T, channel models.AlertChannel) {
	t.Helper()
	jsonRaw, err := json.Marshal(channel)
	if err != nil {
		t.Fatalf("marshal alert channel json: %v", err)
	}
	var jsonMap map[string]any
	if err := json.Unmarshal(jsonRaw, &jsonMap); err != nil {
		t.Fatalf("unmarshal alert channel json: %v", err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode", "cooldown_minutes", "config"} {
		if _, ok := jsonMap[key]; !ok {
			t.Fatalf("alert channel json missing top-level %q: %s", key, jsonRaw)
		}
	}
	if _, ok := jsonMap["RouteOptions"]; ok {
		t.Fatalf("alert channel json nested route options: %s", jsonRaw)
	}
	config := jsonMap["config"].(map[string]any)
	if _, ok := config["host_tags"]; ok || len(config) != 1 {
		t.Fatalf("alert channel json config leaked route fields: %s", jsonRaw)
	}
	yamlRaw, err := yaml.Marshal(channel)
	if err != nil {
		t.Fatalf("marshal alert channel yaml: %v", err)
	}
	var yamlMap map[string]any
	if err := yaml.Unmarshal(yamlRaw, &yamlMap); err != nil {
		t.Fatalf("unmarshal alert channel yaml: %v", err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode", "cooldown_minutes", "config"} {
		if _, ok := yamlMap[key]; !ok {
			t.Fatalf("alert channel yaml missing top-level %q: %s", key, yamlRaw)
		}
	}
	if _, ok := yamlMap["routeoptions"]; ok {
		t.Fatalf("alert channel yaml nested route options: %s", yamlRaw)
	}
	yamlConfig := yamlMap["config"].(map[string]any)
	if _, ok := yamlConfig["host_tags"]; ok || len(yamlConfig) != 1 {
		t.Fatalf("alert channel yaml config leaked route fields: %s", yamlRaw)
	}
}

func assertWakeupTopLevelSerialization(t *testing.T, wakeup models.AgentWakeup) {
	t.Helper()
	jsonRaw, err := json.Marshal(wakeup)
	if err != nil {
		t.Fatalf("marshal wakeup json: %v", err)
	}
	var jsonMap map[string]any
	if err := json.Unmarshal(jsonRaw, &jsonMap); err != nil {
		t.Fatalf("unmarshal wakeup json: %v", err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := jsonMap[key]; !ok {
			t.Fatalf("wakeup json missing top-level %q: %s", key, jsonRaw)
		}
	}
	if _, ok := jsonMap["RouteOptions"]; ok {
		t.Fatalf("wakeup json nested route options: %s", jsonRaw)
	}
	config := jsonMap["config"].(map[string]any)
	if _, ok := config["host_tags"]; ok || len(config) != 1 {
		t.Fatalf("wakeup json config leaked route fields: %s", jsonRaw)
	}
	yamlRaw, err := yaml.Marshal(wakeup)
	if err != nil {
		t.Fatalf("marshal wakeup yaml: %v", err)
	}
	var yamlMap map[string]any
	if err := yaml.Unmarshal(yamlRaw, &yamlMap); err != nil {
		t.Fatalf("unmarshal wakeup yaml: %v", err)
	}
	for _, key := range []string{"host_tags", "categories", "timeout_seconds", "payload_mode"} {
		if _, ok := yamlMap[key]; !ok {
			t.Fatalf("wakeup yaml missing top-level %q: %s", key, yamlRaw)
		}
	}
	if _, ok := yamlMap["routeoptions"]; ok {
		t.Fatalf("wakeup yaml nested route options: %s", yamlRaw)
	}
}

func TestCustomizationCorruptJSONFailsSafely(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID

	policy := models.DefaultPolicy(ws)
	if err := s.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	for _, raw := range []string{"", "{}"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE policies SET options_json = ? WHERE workspace_id = ?`, raw, ws); err != nil {
			t.Fatalf("set policy options_json %q: %v", raw, err)
		}
		got, err := s.GetPolicy(ctx, ws)
		if err != nil {
			t.Fatalf("get policy with %q options: %v", raw, err)
		}
		if got.EnforceMinAlertSeverity || got.Storm != nil || got.ScanGate != nil || got.SLADays != nil ||
			got.SSHFailedThreshold != nil || got.NotificationMaxAttempts != nil {
			t.Fatalf("policy options %q decoded non-zero: %+v", raw, got)
		}
	}
	for _, raw := range []string{"{", "not-json", `{"unknown":1}`, "null", `{"storm":{"threshold":1}} trailing`} {
		if _, err := s.db.ExecContext(ctx, `UPDATE policies SET options_json = ? WHERE workspace_id = ?`, raw, ws); err != nil {
			t.Fatalf("set corrupt policy options_json %q: %v", raw, err)
		}
		if _, err := s.GetPolicy(ctx, ws); err == nil {
			t.Fatalf("get policy with corrupt options_json %q succeeded", raw)
		}
	}

	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
		ID: "chan_corrupt", WorkspaceID: ws, Name: "Channel", Type: models.AlertChannelWebhook,
		Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://example.invalid"},
	}); err != nil {
		t.Fatalf("upsert alert channel: %v", err)
	}
	for _, raw := range []string{"", "{}"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE alert_channels SET route_json = ? WHERE id = ?`, raw, "chan_corrupt"); err != nil {
			t.Fatalf("set alert route_json %q: %v", raw, err)
		}
		got, err := s.GetAlertChannel(ctx, ws, "chan_corrupt")
		if err != nil {
			t.Fatalf("get alert channel with %q route: %v", raw, err)
		}
		if !reflect.DeepEqual(got.RouteOptions, models.RouteOptions{}) || got.CooldownMinutes != nil {
			t.Fatalf("alert route %q decoded non-zero: %+v", raw, got)
		}
		if list, err := s.ListAlertChannels(ctx, ws); err != nil || len(list) != 1 || !reflect.DeepEqual(list[0].RouteOptions, models.RouteOptions{}) {
			t.Fatalf("list alert channels with %q route = %+v, %v", raw, list, err)
		}
	}
	for _, raw := range []string{"{", `{"cooldown_minutes":"bad"}`, `{"unknown":1}`} {
		if _, err := s.db.ExecContext(ctx, `UPDATE alert_channels SET route_json = ? WHERE id = ?`, raw, "chan_corrupt"); err != nil {
			t.Fatalf("set corrupt alert route_json %q: %v", raw, err)
		}
		if _, err := s.GetAlertChannel(ctx, ws, "chan_corrupt"); err == nil {
			t.Fatalf("get alert channel with corrupt route_json %q succeeded", raw)
		}
		if _, err := s.ListAlertChannels(ctx, ws); err == nil {
			t.Fatalf("list alert channels with corrupt route_json %q succeeded", raw)
		}
	}

	if err := s.UpsertAgentWakeup(ctx, models.AgentWakeup{
		ID: "wkp_corrupt", WorkspaceID: ws, Name: "Wakeup", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"destination": "https://wakeup.invalid"},
	}); err != nil {
		t.Fatalf("upsert wakeup: %v", err)
	}
	for _, raw := range []string{"", "{}"} {
		if _, err := s.db.ExecContext(ctx, `UPDATE agent_wakeups SET route_json = ? WHERE id = ?`, raw, "wkp_corrupt"); err != nil {
			t.Fatalf("set wakeup route_json %q: %v", raw, err)
		}
		got, err := s.GetAgentWakeup(ctx, ws, "wkp_corrupt")
		if err != nil {
			t.Fatalf("get wakeup with %q route: %v", raw, err)
		}
		if !reflect.DeepEqual(got.RouteOptions, models.RouteOptions{}) {
			t.Fatalf("wakeup route %q decoded non-zero: %+v", raw, got)
		}
		if list, err := s.ListAgentWakeups(ctx, ws); err != nil || len(list) != 1 || !reflect.DeepEqual(list[0].RouteOptions, models.RouteOptions{}) {
			t.Fatalf("list wakeups with %q route = %+v, %v", raw, list, err)
		}
	}
	for _, raw := range []string{"{", "not-json", `{"unknown":1}`} {
		if _, err := s.db.ExecContext(ctx, `UPDATE agent_wakeups SET route_json = ? WHERE id = ?`, raw, "wkp_corrupt"); err != nil {
			t.Fatalf("set corrupt wakeup route_json %q: %v", raw, err)
		}
		if _, err := s.GetAgentWakeup(ctx, ws, "wkp_corrupt"); err == nil {
			t.Fatalf("get wakeup with corrupt route_json %q succeeded", raw)
		}
		if _, err := s.ListAgentWakeups(ctx, ws); err == nil {
			t.Fatalf("list wakeups with corrupt route_json %q succeeded", raw)
		}
	}
}

func TestCustomizationClearPopulatedRoutesAndPolicyMarshalError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID

	timeout := 15
	cooldown := 30
	if err := s.UpsertAlertChannel(ctx, models.AlertChannel{
		ID: "chan_clear_pop", WorkspaceID: ws, Name: "Populated", Type: models.AlertChannelWebhook,
		Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://example.invalid"},
		RouteOptions: models.RouteOptions{
			HostTags: map[string]string{"env": "prod"}, Categories: []models.FindingCategory{models.CategoryCVE},
			TimeoutSeconds: &timeout, PayloadMode: "compact",
		},
		CooldownMinutes: &cooldown,
	}); err != nil {
		t.Fatalf("upsert alert channel: %v", err)
	}
	fetchedCh, err := s.GetAlertChannel(ctx, ws, "chan_clear_pop")
	if err != nil {
		t.Fatalf("get alert channel: %v", err)
	}
	fetchedCh.ClearRouteOptions = true
	if err := s.UpsertAlertChannel(ctx, *fetchedCh); err != nil {
		t.Fatalf("clear populated alert channel: %v", err)
	}
	clearedCh, err := s.GetAlertChannel(ctx, ws, "chan_clear_pop")
	if err != nil {
		t.Fatalf("get cleared alert channel: %v", err)
	}
	if !reflect.DeepEqual(clearedCh.RouteOptions, models.RouteOptions{}) || clearedCh.CooldownMinutes != nil {
		t.Fatalf("populated alert route not cleared: %+v", clearedCh)
	}

	if err := s.UpsertAgentWakeup(ctx, models.AgentWakeup{
		ID: "wkp_clear_pop", WorkspaceID: ws, Name: "Populated", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"destination": "https://wakeup.invalid"},
		RouteOptions: models.RouteOptions{
			HostTags: map[string]string{"tier": "web"}, Categories: []models.FindingCategory{models.CategorySSH},
			TimeoutSeconds: &timeout, PayloadMode: "summary",
		},
	}); err != nil {
		t.Fatalf("upsert wakeup: %v", err)
	}
	fetchedWkp, err := s.GetAgentWakeup(ctx, ws, "wkp_clear_pop")
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	fetchedWkp.ClearRouteOptions = true
	if err := s.UpsertAgentWakeup(ctx, *fetchedWkp); err != nil {
		t.Fatalf("clear populated wakeup: %v", err)
	}
	clearedWkp, err := s.GetAgentWakeup(ctx, ws, "wkp_clear_pop")
	if err != nil {
		t.Fatalf("get cleared wakeup: %v", err)
	}
	if !reflect.DeepEqual(clearedWkp.RouteOptions, models.RouteOptions{}) {
		t.Fatalf("populated wakeup route not cleared: %+v", clearedWkp)
	}

	badPolicy := models.DefaultPolicy(ws)
	badPolicy.ScanGate = &models.ScanGatePolicy{
		FailOn: models.SeverityHigh,
		Exceptions: []models.ScanException{{
			ID: "ex_bad", RuleID: "r1", ExpiresAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		}},
	}
	if err := s.UpsertPolicy(ctx, badPolicy); err == nil {
		t.Fatal("UpsertPolicy accepted unserializable exception expiry")
	}
	if _, err := s.GetPolicy(ctx, ws); err != nil {
		t.Fatalf("GetPolicy failed after rejected marshal: %v", err)
	}
}

func TestSetSnapshotPruneByteBudgetBoundsAndBatching(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	if got := s.SnapshotPruneByteBudget(); got != DefaultSnapshotPruneByteBudget {
		t.Fatalf("default SnapshotPruneByteBudget = %d, want %d", got, DefaultSnapshotPruneByteBudget)
	}
	for _, invalid := range []int64{0, -1, MinSnapshotPruneByteBudget - 1, MaxSnapshotPruneByteBudget + 1, 1 << 40} {
		if err := s.SetSnapshotPruneByteBudget(invalid); err == nil {
			t.Fatalf("SetSnapshotPruneByteBudget(%d) succeeded, want error", invalid)
		}
		if got := s.SnapshotPruneByteBudget(); got != DefaultSnapshotPruneByteBudget {
			t.Fatalf("budget changed after invalid set to %d", got)
		}
	}
	for _, valid := range []int64{MinSnapshotPruneByteBudget, MaxSnapshotPruneByteBudget, DefaultSnapshotPruneByteBudget} {
		if err := s.SetSnapshotPruneByteBudget(valid); err != nil {
			t.Fatalf("SetSnapshotPruneByteBudget(%d): %v", valid, err)
		}
		if got := s.SnapshotPruneByteBudget(); got != valid {
			t.Fatalf("SnapshotPruneByteBudget = %d, want %d", got, valid)
		}
	}

	if err := s.SetSnapshotPruneByteBudget(MinSnapshotPruneByteBudget); err != nil {
		t.Fatalf("set min budget: %v", err)
	}
	const ws = models.DefaultWorkspaceID
	const hostID = "host_set_budget"
	mustHost(t, s, ws, hostID, hostID)
	now := ts(2026, 8, 1, 0, 0, 0)
	old := now.AddDate(0, 0, -90)
	payload := strings.Repeat("b", 600<<10)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin insert: %v", err)
	}
	for i := 0; i < 2; i++ {
		stamp := formatTime(old.Add(time.Duration(i) * time.Minute))
		if _, err := tx.ExecContext(ctx, `INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, ?)`,
			fmt.Sprintf("snap_set_budget_old_%d", i), ws, hostID, stamp, stamp, payload); err != nil {
			tx.Rollback()
			t.Fatalf("insert old snapshot %d: %v", i, err)
		}
	}
	latestStamp := formatTime(now)
	if _, err := tx.ExecContext(ctx, `INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, '{}')`,
		"snap_set_budget_latest", ws, hostID, latestStamp, latestStamp); err != nil {
		tx.Rollback()
		t.Fatalf("insert latest snapshot: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_set_budget_latest' WHERE workspace_id = ? AND id = ?`, ws, hostID); err != nil {
		tx.Rollback()
		t.Fatalf("pin latest snapshot: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit snapshots: %v", err)
	}

	var batches []int64
	s.onPruneBatch = func(deleted, batchBytes int64) {
		batches = append(batches, batchBytes)
	}
	pruned, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{SnapshotDays: 30}, now)
	if err != nil {
		t.Fatalf("prune snapshots: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned = %d, want 2", pruned)
	}
	if len(batches) < 2 {
		t.Fatalf("prune batches = %v, want at least 2 under min budget", batches)
	}
	for _, batchBytes := range batches {
		if batchBytes <= 0 || batchBytes > MinSnapshotPruneByteBudget {
			t.Fatalf("prune batch bytes = %d, want within (0,%d]", batchBytes, MinSnapshotPruneByteBudget)
		}
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_set_budget_latest"); err != nil {
		t.Fatalf("latest snapshot missing after prune: %v", err)
	}
}

func TestPruneExpiredHistoryWithOptionsIndependentRetention(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 9, 1, 0, 0, 0)
	old := now.AddDate(0, 0, -60)
	recent := now.AddDate(0, 0, -1)

	mustHost(t, s, ws, "h_opt_snap", "h_opt_snap")
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_opt_old", WorkspaceID: ws, HostID: "h_opt_snap",
		CollectedAt: old, CreatedAt: old,
	}); err != nil {
		t.Fatalf("create old snapshot: %v", err)
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_opt_latest", WorkspaceID: ws, HostID: "h_opt_snap",
		CollectedAt: recent, CreatedAt: recent,
	}); err != nil {
		t.Fatalf("create latest snapshot: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_opt_latest' WHERE workspace_id = ? AND id = 'h_opt_snap'`, ws); err != nil {
		t.Fatalf("pin latest snapshot: %v", err)
	}

	acceptJobForTest(t, s, ws, "h_opt_job", "snap_opt_job_old", old)
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: "h_opt_job"},
		models.Snapshot{ID: "snap_opt_job_new", CreatedAt: recent, CollectedAt: recent}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept newer job snapshot: %v", err)
	}

	if err := s.CreateDriftEvents(ctx, []models.DriftEvent{
		{ID: "drift_opt_old", WorkspaceID: ws, HostID: "h_opt_snap", Kind: "port_opened", Severity: models.SeverityHigh, Title: "old", CreatedAt: old},
		{ID: "drift_opt_recent", WorkspaceID: ws, HostID: "h_opt_snap", Kind: "port_opened", Severity: models.SeverityHigh, Title: "recent", CreatedAt: recent},
	}); err != nil {
		t.Fatalf("create drift events: %v", err)
	}
	for _, recorded := range []time.Time{old, recent} {
		if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: recorded, PostureScore: 90}); err != nil {
			t.Fatalf("record posture history: %v", err)
		}
	}
	for _, item := range []models.DeliveryOutboxItem{
		{ID: "outbox_opt_old", WorkspaceID: ws, Kind: models.DeliveryKindAlert, DedupeKey: "old", PayloadJSON: `{}`, Status: models.DeliveryStatusDelivered, CreatedAt: old, UpdatedAt: old, NextAttemptAt: old, DeliveredAt: &old},
		{ID: "outbox_opt_recent", WorkspaceID: ws, Kind: models.DeliveryKindAlert, DedupeKey: "recent", PayloadJSON: `{}`, Status: models.DeliveryStatusDelivered, CreatedAt: recent, UpdatedAt: recent, NextAttemptAt: recent, DeliveredAt: &recent},
	} {
		if _, err := s.EnqueueDelivery(ctx, item); err != nil {
			t.Fatalf("enqueue delivery %s: %v", item.ID, err)
		}
	}

	count := func(table string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	deliveryCount := func(id string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE id = ?`, id).Scan(&n); err != nil {
			t.Fatalf("count delivery %s: %v", id, err)
		}
		return n
	}

	if n, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{}, now); err != nil || n != 0 {
		t.Fatalf("zero retention prune = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: -1, SnapshotDays: -1}, now); err != nil || n != 0 {
		t.Fatalf("negative retention prune = (%d, %v), want (0, nil)", n, err)
	}
	if count("snapshots") != 4 || count("drift_events") != 2 || count("posture_history") != 2 || deliveryCount("outbox_opt_old") != 1 {
		t.Fatalf("zero retention modified data")
	}

	pruned, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: 30, SnapshotDays: 0}, now)
	if err != nil {
		t.Fatalf("history-only prune: %v", err)
	}
	if pruned != 3 {
		t.Fatalf("history-only pruned = %d, want 3", pruned)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_opt_old"); err != nil {
		t.Fatalf("history-only prune deleted snapshot: %v", err)
	}
	if count("drift_events") != 1 || count("posture_history") != 1 || deliveryCount("outbox_opt_old") != 0 || deliveryCount("outbox_opt_recent") != 1 {
		t.Fatalf("history-only prune counts drift=%d posture=%d outbox_old=%d outbox_recent=%d",
			count("drift_events"), count("posture_history"), deliveryCount("outbox_opt_old"), deliveryCount("outbox_opt_recent"))
	}

	pruned, err = s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{HistoryDays: 0, SnapshotDays: 30}, now)
	if err != nil {
		t.Fatalf("snapshot-only prune: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("snapshot-only pruned = %d, want 1", pruned)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_opt_old"); err == nil {
		t.Fatal("snapshot-only prune kept old snapshot")
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_opt_latest"); err != nil {
		t.Fatalf("snapshot-only prune deleted latest snapshot: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_opt_job_old"); err != nil {
		t.Fatalf("snapshot-only prune deleted pending job snapshot: %v", err)
	}
	if count("drift_events") != 1 || count("posture_history") != 1 {
		t.Fatalf("snapshot-only prune touched history: drift=%d posture=%d", count("drift_events"), count("posture_history"))
	}
	if n, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{}, now); err != nil || n != 0 {
		t.Fatalf("second zero retention prune = (%d, %v), want (0, nil)", n, err)
	}
}

func customizationPackages(seed string) []models.PackageInfo {
	return []models.PackageInfo{
		{Name: "openssl", Version: "3.0." + seed, Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "curl", Version: "8.0." + seed, Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
}

func customizationContainerPackages(seed string) []models.ContainerPackageInfo {
	return []models.ContainerPackageInfo{{
		ContainerID: "c-" + seed, ContainerName: "app-" + seed, Image: "app:" + seed,
		Name: "musl", Version: "1.2." + seed, Ecosystem: "Alpine", Manager: "apk",
	}}
}

func createCustomizationSnapshot(t *testing.T, s *SQLiteStore, ws, hostID string, at time.Time, packages []models.PackageInfo, containers []models.ContainerPackageInfo) {
	t.Helper()
	mustHost(t, s, ws, hostID, hostID)
	if err := s.CreateSnapshot(context.Background(), models.Snapshot{
		ID: "snap_" + hostID, WorkspaceID: ws, HostID: hostID, CollectedAt: at, CreatedAt: at,
		Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}, Packages: packages, ContainerPackages: containers},
	}); err != nil {
		t.Fatalf("create snapshot for %s: %v", hostID, err)
	}
}

func TestCustomizationLatestSnapshotCacheReuseAndIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 1, 12, 0, 0)
	pkgs := customizationPackages("same")
	cpkgs := customizationContainerPackages("same")
	hosts := []string{"h_cache_a", "h_cache_b"}
	for _, hostID := range hosts {
		createCustomizationSnapshot(t, s, ws, hostID, now, pkgs, cpkgs)
	}

	out, cache, err := s.getLatestSnapshotsWithCache(ctx, ws, hosts)
	if err != nil {
		t.Fatalf("get latest snapshots: %v", err)
	}
	if len(out) != len(hosts) {
		t.Fatalf("snapshots = %d, want %d", len(out), len(hosts))
	}
	if cache.packagesMisses != 1 || cache.packagesHits != 1 || cache.containerPackagesMisses != 1 || cache.containerPackagesHits != 1 {
		t.Fatalf("cache counters packages=(%d,%d) container=(%d,%d), want misses=1 hits=1 each",
			cache.packagesMisses, cache.packagesHits, cache.containerPackagesMisses, cache.containerPackagesHits)
	}
	if len(cache.packages) != 1 || len(cache.containerPackages) != 1 || cache.encodedBytes <= 0 || cache.decodedBytes <= 0 {
		t.Fatalf("cache state = packages:%d container:%d encoded:%d decoded:%d", len(cache.packages), len(cache.containerPackages), cache.encodedBytes, cache.decodedBytes)
	}
	for _, hostID := range hosts {
		snap := out[hostID]
		if snap == nil || !reflect.DeepEqual(snap.Facts.Packages, pkgs) || !reflect.DeepEqual(snap.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("snapshot %s facts mismatch: %+v", hostID, snap)
		}
	}

	a, b := out["h_cache_a"], out["h_cache_b"]
	a.Facts.Packages[0].Name = "mutated"
	a.Facts.ContainerPackages[0].Name = "mutated"
	if b.Facts.Packages[0].Name != "openssl" || b.Facts.ContainerPackages[0].Name != "musl" {
		t.Fatalf("mutation leaked between hosts: packages=%q container=%q", b.Facts.Packages[0].Name, b.Facts.ContainerPackages[0].Name)
	}
	again, cache2, err := s.getLatestSnapshotsWithCache(ctx, ws, hosts)
	if err != nil {
		t.Fatalf("get latest snapshots again: %v", err)
	}
	if again["h_cache_a"].Facts.Packages[0].Name != "openssl" || again["h_cache_a"].Facts.ContainerPackages[0].Name != "musl" {
		t.Fatalf("returned mutation persisted into next call")
	}
	if cache2.packagesHits != 1 || cache2.containerPackagesHits != 1 || cache2.packagesMisses != 1 || cache2.containerPackagesMisses != 1 {
		t.Fatalf("second call cache counters packages=(%d,%d) container=(%d,%d)", cache2.packagesMisses, cache2.packagesHits, cache2.containerPackagesMisses, cache2.containerPackagesHits)
	}
}

func TestCustomizationLatestSnapshotCacheRejectsCorruptBlock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 2, 12, 0, 0)
	pkgs := customizationPackages("corrupt")
	createCustomizationSnapshot(t, s, ws, "h_cache_good", now, pkgs, nil)
	createCustomizationSnapshot(t, s, ws, "h_cache_bad", now, pkgs, nil)
	res, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_inventory_blocks SET payload_blob = ? WHERE workspace_id = ? AND host_id = 'h_cache_bad' AND kind = ?`,
		[]byte{0}, ws, models.InventoryBlockKindPackages)
	if err != nil {
		t.Fatalf("corrupt inventory block: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("corrupted rows = %d, want 1", n)
	}
	if _, err := s.GetLatestSnapshots(ctx, ws, []string{"h_cache_bad"}); err == nil {
		t.Fatal("GetLatestSnapshots accepted corrupt block")
	}
	if _, err := s.GetLatestSnapshots(ctx, ws, []string{"h_cache_good", "h_cache_bad"}); err == nil {
		t.Fatal("GetLatestSnapshots accepted corrupt block alongside valid same-digest block")
	}

	raw, digest, err := models.CanonicalPackagesJSON(pkgs)
	if err != nil {
		t.Fatalf("canonical packages: %v", err)
	}
	blob, rawLen, _, err := compressZlibV1(raw)
	if err != nil {
		t.Fatalf("compress packages: %v", err)
	}
	good := storedInventoryBlock{codec: inventoryBlockCodecZlibV1, rawLen: int64(rawLen), blob: blob}
	cache := newLatestSnapshotInventoryCache()
	if _, err := cache.decodePackages(digest, good); err != nil {
		t.Fatalf("decode valid block: %v", err)
	}
	bad := good
	bad.blob = append([]byte(nil), blob...)
	bad.blob[0] ^= 0xff
	if _, err := cache.decodePackages(digest, bad); err == nil {
		t.Fatal("cache accepted corrupt block with same digest as valid entry")
	}
	if cache.packagesMisses != 2 || cache.packagesHits != 0 || len(cache.packages) != 1 {
		t.Fatalf("cache after corrupt lookup = misses:%d hits:%d entries:%d", cache.packagesMisses, cache.packagesHits, len(cache.packages))
	}
	got, err := cache.decodePackages(digest, good)
	if err != nil || !reflect.DeepEqual(got, pkgs) || cache.packagesHits != 1 {
		t.Fatalf("valid cache entry after corrupt miss = packages:%v err:%v hits:%d", got, err, cache.packagesHits)
	}
}

func customizationIncompressiblePackages(seed int64, count, randomBytes int) []models.PackageInfo {
	rng := rand.New(rand.NewSource(seed))
	buf := make([]byte, randomBytes)
	packages := make([]models.PackageInfo, 0, count)
	for i := 0; i < count; i++ {
		_, _ = rng.Read(buf)
		packages = append(packages, models.PackageInfo{
			Name:      base64.RawStdEncoding.EncodeToString(buf),
			Version:   "1.0.0",
			Ecosystem: "Ubuntu",
			Manager:   "dpkg",
		})
	}
	return packages
}

func customizationCompressiblePackages(seed, count, nameLen int) []models.PackageInfo {
	packages := make([]models.PackageInfo, count)
	for i := range packages {
		packages[i] = models.PackageInfo{
			Name:      fmt.Sprintf("%02d-%05d-", seed, i) + strings.Repeat("a", nameLen),
			Version:   "1.0.0",
			Ecosystem: "Ubuntu",
			Manager:   "dpkg",
		}
	}
	return packages
}

func TestCustomizationLatestSnapshotCacheBounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 3, 12, 0, 0)
	hosts := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		hostID := fmt.Sprintf("h_cache_bound_%02d", i)
		hosts = append(hosts, hostID)
		createCustomizationSnapshot(t, s, ws, hostID, now,
			[]models.PackageInfo{{Name: fmt.Sprintf("pkg-%d", i), Version: "1.0", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			[]models.ContainerPackageInfo{{ContainerID: fmt.Sprintf("c-%d", i), ContainerName: fmt.Sprintf("app-%d", i), Name: fmt.Sprintf("cpkg-%d", i), Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}})
	}
	out, cache, err := s.getLatestSnapshotsWithCache(ctx, ws, hosts)
	if err != nil {
		t.Fatalf("get latest snapshots for bounds: %v", err)
	}
	if len(out) != len(hosts) {
		t.Fatalf("snapshots = %d, want %d", len(out), len(hosts))
	}
	if len(cache.packages) != latestSnapshotCacheMaxEntriesPerKind || len(cache.containerPackages) != latestSnapshotCacheMaxEntriesPerKind {
		t.Fatalf("cache entries packages=%d container=%d, want cap %d", len(cache.packages), len(cache.containerPackages), latestSnapshotCacheMaxEntriesPerKind)
	}
	if cache.packagesMisses != len(hosts) || cache.containerPackagesMisses != len(hosts) || cache.packagesHits != 0 || cache.containerPackagesHits != 0 {
		t.Fatalf("cache counters packages=(%d,%d) container=(%d,%d)", cache.packagesMisses, cache.packagesHits, cache.containerPackagesMisses, cache.containerPackagesHits)
	}

	encodedCache := newLatestSnapshotInventoryCache()
	var encodedBlocks [2]storedInventoryBlock
	var encodedDigests [2]string
	for i := 0; i < 2; i++ {
		pkgs := customizationIncompressiblePackages(int64(100+i), 8000, 144)
		raw, digest, err := models.CanonicalPackagesJSON(pkgs)
		if err != nil {
			t.Fatalf("canonical encoded test packages %d: %v", i, err)
		}
		blob, rawLen, _, err := compressZlibV1(raw)
		if err != nil {
			t.Fatalf("compress encoded test packages %d: %v", i, err)
		}
		if len(blob) > latestSnapshotCacheMaxEncodedBytes {
			t.Fatalf("test block %d encoded size %d exceeds cache max %d", i, len(blob), latestSnapshotCacheMaxEncodedBytes)
		}
		encodedBlocks[i] = storedInventoryBlock{codec: inventoryBlockCodecZlibV1, rawLen: int64(rawLen), blob: blob}
		encodedDigests[i] = digest
		decoded, err := encodedCache.decodePackages(digest, encodedBlocks[i])
		if err != nil || len(decoded) != len(pkgs) {
			t.Fatalf("decode encoded test packages %d: len=%d err=%v", i, len(decoded), err)
		}
	}
	if len(encodedBlocks[0].blob)+len(encodedBlocks[1].blob) <= latestSnapshotCacheMaxEncodedBytes {
		t.Fatalf("encoded test blocks %d+%d do not exceed cache max %d", len(encodedBlocks[0].blob), len(encodedBlocks[1].blob), latestSnapshotCacheMaxEncodedBytes)
	}
	if len(encodedCache.packages) != 1 || encodedCache.encodedBytes != int64(len(encodedBlocks[0].blob)) ||
		encodedCache.encodedBytes > latestSnapshotCacheMaxEncodedBytes || encodedCache.packagesMisses != 2 {
		t.Fatalf("encoded cache state entries=%d bytes=%d misses=%d, want 1 entry with %d bytes",
			len(encodedCache.packages), encodedCache.encodedBytes, encodedCache.packagesMisses, len(encodedBlocks[0].blob))
	}
	if _, ok := encodedCache.packages[encodedDigests[1]]; ok {
		t.Fatal("second encoded block exceeded byte budget but was cached")
	}

	decodedCache := newLatestSnapshotInventoryCache()
	type decodedBlock struct {
		digest string
		rawLen int64
		pkgs   []models.PackageInfo
	}
	var blocks [2]decodedBlock
	for i := 0; i < 2; i++ {
		pkgs := customizationCompressiblePackages(i, 10000, 720)
		raw, digest, err := models.CanonicalPackagesJSON(pkgs)
		if err != nil {
			t.Fatalf("canonical decoded test packages %d: %v", i, err)
		}
		if len(raw) > maxDecodedInventoryBlockBytes {
			t.Fatalf("decoded test block %d raw length %d exceeds block cap %d", i, len(raw), maxDecodedInventoryBlockBytes)
		}
		blob, rawLen, _, err := compressZlibV1(raw)
		if err != nil {
			t.Fatalf("compress decoded test packages %d: %v", i, err)
		}
		block := storedInventoryBlock{codec: inventoryBlockCodecZlibV1, rawLen: int64(rawLen), blob: blob}
		decoded, err := decodedCache.decodePackages(digest, block)
		if err != nil || len(decoded) != len(pkgs) {
			t.Fatalf("decode decoded test packages %d: len=%d err=%v", i, len(decoded), err)
		}
		blocks[i] = decodedBlock{digest: digest, rawLen: int64(rawLen), pkgs: decoded}
	}
	rawTotal := blocks[0].rawLen + blocks[1].rawLen
	if rawTotal >= latestSnapshotCacheMaxDecodedBytes {
		t.Fatalf("decoded test raw total %d does not fit under raw cache cap %d", rawTotal, latestSnapshotCacheMaxDecodedBytes)
	}
	firstEntry, ok := decodedCache.packages[blocks[0].digest]
	if !ok {
		t.Fatal("first Go-memory-heavy block was not cached")
	}
	if estimatePackagesBytes(blocks[0].rawLen, firstEntry.decoded.packages)+estimatePackagesBytes(blocks[1].rawLen, blocks[1].pkgs) <= latestSnapshotCacheMaxDecodedBytes {
		t.Fatal("decoded test blocks do not exceed the Go-memory cache cap")
	}
	wantDecoded := int64(cap(firstEntry.decoded.packages)) * int64(unsafe.Sizeof(models.PackageInfo{}))
	for _, p := range firstEntry.decoded.packages {
		wantDecoded += int64(len(p.Name) + len(p.Version) + len(p.Arch) + len(p.Ecosystem) + len(p.Manager) + len(p.Source) + len(p.Origin))
	}
	wantDecoded = max(wantDecoded, blocks[0].rawLen)
	if decodedCache.decodedBytes != wantDecoded || wantDecoded <= blocks[0].rawLen {
		t.Fatalf("decoded cache bytes = %d, want %d (> raw %d)", decodedCache.decodedBytes, wantDecoded, blocks[0].rawLen)
	}
	if len(decodedCache.packages) != 1 || decodedCache.packagesMisses != 2 || decodedCache.packagesHits != 0 {
		t.Fatalf("decoded cache state entries=%d misses=%d hits=%d, want 1 entry and 2 misses", len(decodedCache.packages), decodedCache.packagesMisses, decodedCache.packagesHits)
	}
	if decodedCache.decodedBytes > latestSnapshotCacheMaxDecodedBytes {
		t.Fatalf("decoded cache bytes = %d exceeds %d", decodedCache.decodedBytes, latestSnapshotCacheMaxDecodedBytes)
	}
	if _, ok := decodedCache.packages[blocks[1].digest]; ok {
		t.Fatal("second Go-memory-heavy block was cached even though Go memory exceeded the 16 MiB cap")
	}
	if decodedCache.encodedBytes > latestSnapshotCacheMaxEncodedBytes {
		t.Fatalf("decoded cache encoded bytes = %d exceeds %d", decodedCache.encodedBytes, latestSnapshotCacheMaxEncodedBytes)
	}
}

func TestPruneExpiredHistoryWithMaxIntRetentionKeepsRecentData(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 9, 1, 0, 0, 0)
	old := now.AddDate(0, 0, -60)
	recent := now.AddDate(0, 0, -1)
	mustHost(t, s, ws, "h_maxint", "h_maxint")
	for id, at := range map[string]time.Time{"snap_maxint_old": old, "snap_maxint_recent": recent, "snap_maxint_latest": now} {
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: id, WorkspaceID: ws, HostID: "h_maxint", CollectedAt: at, CreatedAt: at,
		}); err != nil {
			t.Fatalf("create snapshot %s: %v", id, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_maxint_latest' WHERE workspace_id = ? AND id = 'h_maxint'`, ws); err != nil {
		t.Fatalf("pin latest snapshot: %v", err)
	}
	for id, at := range map[string]time.Time{"drift_maxint_old": old, "drift_maxint_recent": recent} {
		if err := s.CreateDriftEvents(ctx, []models.DriftEvent{{
			ID: id, WorkspaceID: ws, HostID: "h_maxint", Kind: "port_opened",
			Severity: models.SeverityHigh, Title: id, CreatedAt: at,
		}}); err != nil {
			t.Fatalf("create drift %s: %v", id, err)
		}
	}
	for _, at := range []time.Time{old, recent} {
		if err := s.RecordPostureHistory(ctx, models.PosturePoint{WorkspaceID: ws, RecordedAt: at, PostureScore: 90}); err != nil {
			t.Fatalf("record posture: %v", err)
		}
	}
	pruned, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{
		HistoryDays:  math.MaxInt,
		SnapshotDays: math.MaxInt,
	}, now)
	if err != nil {
		t.Fatalf("max int retention prune: %v", err)
	}
	if pruned != 0 {
		t.Fatalf("max int retention pruned = %d, want 0", pruned)
	}
	for id, table := range map[string]string{
		"snap_maxint_old": "snapshots", "snap_maxint_recent": "snapshots", "snap_maxint_latest": "snapshots",
		"drift_maxint_old": "drift_events", "drift_maxint_recent": "drift_events",
	} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE id = ?`, id).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s %s rows = %d, err=%v, want 1", table, id, n, err)
		}
	}
	var posture int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM posture_history WHERE workspace_id = ?`, ws).Scan(&posture); err != nil || posture != 2 {
		t.Fatalf("posture_history rows = %d, err=%v, want 2", posture, err)
	}
}

func TestCustomizationRoutePersistencePreservesStoredOptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	route := models.RouteOptions{
		HostTags:       map[string]string{"env": "prod"},
		Categories:     []models.FindingCategory{models.CategoryExposure, models.CategoryCVE},
		TimeoutSeconds: customizationIntPtr(20),
		PayloadMode:    "compact",
	}
	channel := models.AlertChannel{
		ID: "chan_route_preserve", WorkspaceID: ws, Name: "Route", Type: models.AlertChannelWebhook,
		Enabled: true, MinSeverity: models.SeverityHigh, Config: map[string]string{"url": "https://example.invalid"},
		RouteOptions: route, CooldownMinutes: customizationIntPtr(10),
	}
	if err := s.UpsertAlertChannel(ctx, channel); err != nil {
		t.Fatalf("upsert initial channel: %v", err)
	}
	preserved := channel
	preserved.Name = "Route Renamed"
	preserved.RouteOptions = models.RouteOptions{}
	preserved.CooldownMinutes = nil
	if err := s.UpsertAlertChannel(ctx, preserved); err != nil {
		t.Fatalf("upsert channel preserving route: %v", err)
	}
	got, err := s.GetAlertChannel(ctx, ws, channel.ID)
	if err != nil {
		t.Fatalf("get channel: %v", err)
	}
	if got.Name != "Route Renamed" || !reflect.DeepEqual(got.RouteOptions, route) || got.CooldownMinutes == nil || *got.CooldownMinutes != 10 {
		t.Fatalf("zero-route upsert did not preserve route: %+v", got)
	}
	updated := preserved
	updated.RouteOptions = models.RouteOptions{PayloadMode: "full"}
	if err := s.UpsertAlertChannel(ctx, updated); err != nil {
		t.Fatalf("upsert channel updating route: %v", err)
	}
	got, err = s.GetAlertChannel(ctx, ws, channel.ID)
	if err != nil {
		t.Fatalf("get updated channel: %v", err)
	}
	if !reflect.DeepEqual(got.RouteOptions, models.RouteOptions{PayloadMode: "full"}) || got.CooldownMinutes != nil {
		t.Fatalf("route update = %+v cooldown=%v", got.RouteOptions, got.CooldownMinutes)
	}
	cleared := preserved
	cleared.RouteOptions = models.RouteOptions{ClearRouteOptions: true}
	if err := s.UpsertAlertChannel(ctx, cleared); err != nil {
		t.Fatalf("upsert channel clearing route: %v", err)
	}
	got, err = s.GetAlertChannel(ctx, ws, channel.ID)
	if err != nil {
		t.Fatalf("get cleared channel: %v", err)
	}
	if !reflect.DeepEqual(got.RouteOptions, models.RouteOptions{}) || got.CooldownMinutes != nil {
		t.Fatalf("route clear = %+v cooldown=%v", got.RouteOptions, got.CooldownMinutes)
	}
	if err := s.UpsertAlertChannel(ctx, channel); err != nil {
		t.Fatalf("restore channel route: %v", err)
	}
	emptyField := channel
	emptyField.RouteOptions = models.RouteOptions{HostTags: map[string]string{}}
	emptyField.CooldownMinutes = nil
	if err := s.UpsertAlertChannel(ctx, emptyField); err != nil {
		t.Fatalf("upsert channel with empty route map: %v", err)
	}
	got, err = s.GetAlertChannel(ctx, ws, channel.ID)
	if err != nil || !reflect.DeepEqual(got.RouteOptions, models.RouteOptions{}) {
		t.Fatalf("empty route map did not clear route: %+v, %v", got, err)
	}

	wakeup := models.AgentWakeup{
		ID: "wkp_route_preserve", WorkspaceID: ws, Name: "Wakeup", TargetType: models.WakeupTargetOpenClaw,
		Enabled: true, MinSeverity: models.SeverityHigh, Events: []string{models.WakeupEventFindingOpened},
		CooldownMinutes: 5, MaxPerHour: 3, Config: map[string]string{"destination": "https://wakeup.invalid"},
		RouteOptions: route,
	}
	if err := s.UpsertAgentWakeup(ctx, wakeup); err != nil {
		t.Fatalf("upsert initial wakeup: %v", err)
	}
	wakeupPreserved := wakeup
	wakeupPreserved.Name = "Wakeup Renamed"
	wakeupPreserved.RouteOptions = models.RouteOptions{}
	if err := s.UpsertAgentWakeup(ctx, wakeupPreserved); err != nil {
		t.Fatalf("upsert wakeup preserving route: %v", err)
	}
	gotWakeup, err := s.GetAgentWakeup(ctx, ws, wakeup.ID)
	if err != nil {
		t.Fatalf("get wakeup: %v", err)
	}
	if gotWakeup.Name != "Wakeup Renamed" || !reflect.DeepEqual(gotWakeup.RouteOptions, route) {
		t.Fatalf("zero-route wakeup upsert did not preserve route: %+v", gotWakeup)
	}
	wakeupUpdated := wakeupPreserved
	wakeupUpdated.RouteOptions = models.RouteOptions{Categories: []models.FindingCategory{models.CategorySSH}}
	if err := s.UpsertAgentWakeup(ctx, wakeupUpdated); err != nil {
		t.Fatalf("upsert wakeup updating route: %v", err)
	}
	gotWakeup, err = s.GetAgentWakeup(ctx, ws, wakeup.ID)
	if err != nil || !reflect.DeepEqual(gotWakeup.RouteOptions, wakeupUpdated.RouteOptions) {
		t.Fatalf("wakeup route update = %+v, %v; want %+v", gotWakeup, err, wakeupUpdated.RouteOptions)
	}
	wakeupCleared := wakeupPreserved
	wakeupCleared.RouteOptions = models.RouteOptions{ClearRouteOptions: true}
	if err := s.UpsertAgentWakeup(ctx, wakeupCleared); err != nil {
		t.Fatalf("upsert wakeup clearing route: %v", err)
	}
	gotWakeup, err = s.GetAgentWakeup(ctx, ws, wakeup.ID)
	if err != nil || !reflect.DeepEqual(gotWakeup.RouteOptions, models.RouteOptions{}) {
		t.Fatalf("wakeup route clear = %+v, %v", gotWakeup, err)
	}
}

func TestConcurrentSnapshotPruneByteBudgetAndPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustHost(t, s, ws, "h_budget_race", "h_budget_race")
	now := ts(2026, 9, 1, 0, 0, 0)
	old := now.AddDate(0, 0, -60)
	for i := 0; i < 4; i++ {
		at := old.Add(time.Duration(i) * time.Minute)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: fmt.Sprintf("snap_budget_race_old_%d", i), WorkspaceID: ws, HostID: "h_budget_race",
			CollectedAt: at, CreatedAt: at,
		}); err != nil {
			t.Fatalf("create old snapshot %d: %v", i, err)
		}
	}
	recent := now.Add(-time.Hour)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_budget_race_recent", WorkspaceID: ws, HostID: "h_budget_race",
		CollectedAt: recent, CreatedAt: recent,
	}); err != nil {
		t.Fatalf("create recent snapshot: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_budget_race_recent' WHERE workspace_id = ? AND id = 'h_budget_race'`, ws); err != nil {
		t.Fatalf("pin recent snapshot: %v", err)
	}
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			budget := int64(MinSnapshotPruneByteBudget)
			if i%2 == 1 {
				budget = MaxSnapshotPruneByteBudget
			}
			if err := s.SetSnapshotPruneByteBudget(budget); err != nil {
				errCh <- err
				return
			}
			_ = s.SnapshotPruneByteBudget()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if _, err := s.PruneExpiredHistoryWithOptions(ctx, store.HistoryRetentionOptions{SnapshotDays: 30, HistoryDays: 30}, now); err != nil {
				errCh <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent budget/prune: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_budget_race_recent"); err != nil {
		t.Fatalf("recent snapshot missing after concurrent prune: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := s.GetSnapshot(ctx, ws, fmt.Sprintf("snap_budget_race_old_%d", i)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("old snapshot %d error = %v, want ErrNotFound", i, err)
		}
	}
}

func TestCustomizationGetLatestSnapshotsConcurrent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 10, 4, 12, 0, 0)
	pkgs := customizationPackages("concurrent")
	cpkgs := customizationContainerPackages("concurrent")
	hosts := []string{"h_conc_0", "h_conc_1", "h_conc_2", "h_conc_3"}
	for _, hostID := range hosts {
		createCustomizationSnapshot(t, s, ws, hostID, now, pkgs, cpkgs)
	}

	const workers = 6
	const iterations = 5
	var wg sync.WaitGroup
	errs := make(chan error, workers*iterations)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iter := 0; iter < iterations; iter++ {
				out, err := s.GetLatestSnapshots(ctx, ws, hosts)
				if err != nil {
					errs <- err
					return
				}
				if len(out) != len(hosts) {
					errs <- fmt.Errorf("worker %d iteration %d snapshots=%d want %d", worker, iter, len(out), len(hosts))
					return
				}
				for _, hostID := range hosts {
					snap := out[hostID]
					if snap == nil || snap.Facts.Packages[0].Name != "openssl" || snap.Facts.ContainerPackages[0].Name != "musl" {
						errs <- fmt.Errorf("worker %d iteration %d host %s unexpected snapshot", worker, iter, hostID)
						return
					}
				}
				out[hosts[0]].Facts.Packages[0].Name = "mutated"
				out[hosts[0]].Facts.ContainerPackages[0].Name = "mutated"
				for _, hostID := range hosts[1:] {
					if out[hostID].Facts.Packages[0].Name != "openssl" || out[hostID].Facts.ContainerPackages[0].Name != "musl" {
						errs <- fmt.Errorf("worker %d iteration %d mutation leaked to %s", worker, iter, hostID)
						return
					}
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	final, err := s.GetLatestSnapshots(ctx, ws, hosts)
	if err != nil {
		t.Fatalf("final GetLatestSnapshots: %v", err)
	}
	for _, hostID := range hosts {
		if final[hostID].Facts.Packages[0].Name != "openssl" || final[hostID].Facts.ContainerPackages[0].Name != "musl" {
			t.Fatalf("final snapshot %s mutated: %+v", hostID, final[hostID].Facts)
		}
	}
}
