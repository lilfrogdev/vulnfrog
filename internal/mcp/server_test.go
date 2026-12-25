package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestUpdatePolicyFapolicyd(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	for _, policy := range []string{
		models.FapolicydPolicyOff,
		models.FapolicydPolicyAuto,
		models.FapolicydPolicyRequired,
	} {
		result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
			"fapolicyd_policy": " " + strings.ToUpper(policy) + " ",
		})
		if isErr {
			t.Fatalf("update_policy %q error: %s", policy, text)
		}
		if got := asMap(t, result["policy"])["fapolicyd_policy"]; got != policy {
			t.Errorf("policy fapolicyd_policy = %v, want %q", got, policy)
		}
	}

	_, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"fapolicyd_policy": "sometimes",
	})
	if !isErr || !strings.Contains(text, "invalid fapolicyd_policy") {
		t.Fatalf("invalid fapolicyd_policy error = %q, isErr = %v", text, isErr)
	}
}

func TestGetPolicyFillsDefaultAlertSeverity(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	ctx := context.Background()
	if err := st.UpsertPolicy(ctx, models.Policy{WorkspaceID: models.DefaultWorkspaceID}); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	token := createKey(t, a, "reader", auth.ScopeRead)

	result, text, isErr := callTool(t, s, token, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy error: %s", text)
	}
	if got := asMap(t, result["policy"])["default_alert_severity"]; got != string(models.SeverityHigh) {
		t.Errorf("default_alert_severity = %v, want high", got)
	}
}

func TestDefaultAlertSeverityInheritance(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	ctx := context.Background()
	writer := createKey(t, a, "policy-writer", models.PermComplianceRead, models.PermCompliancePolicy, models.PermAlertsWrite)

	result, text, isErr := callTool(t, s, writer, "update_policy", map[string]any{
		"default_alert_severity": " Medium ",
	})
	if isErr {
		t.Fatalf("update_policy default_alert_severity error: %s", text)
	}
	if got := asMap(t, result["policy"])["default_alert_severity"]; got != string(models.SeverityMedium) {
		t.Errorf("policy default_alert_severity = %v, want medium", got)
	}
	stored, err := s.store.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if stored.DefaultAlertSeverity != models.SeverityMedium {
		t.Errorf("stored default_alert_severity = %q, want medium", stored.DefaultAlertSeverity)
	}

	_, text, isErr = callTool(t, s, writer, "update_policy", map[string]any{
		"default_alert_severity": "urgent",
	})
	if !isErr || !strings.Contains(text, "invalid default_alert_severity") {
		t.Errorf("invalid default_alert_severity error = %q isError = %v", text, isErr)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "Inherited webhook", "type": "webhook", "enabled": true,
		"config": map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel inherited error: %s", text)
	}
	if got := asMap(t, result["channel"])["min_severity"]; got != string(models.SeverityMedium) {
		t.Errorf("inherited channel min_severity = %v, want medium", got)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "Explicit webhook", "type": "webhook", "enabled": true, "min_severity": "low",
		"config": map[string]string{"url": "https://example.com/hook2"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel explicit error: %s", text)
	}
	if got := asMap(t, result["channel"])["min_severity"]; got != string(models.SeverityLow) {
		t.Errorf("explicit channel min_severity = %v, want low", got)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "Inherited wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("upsert_wakeup inherited error: %s", text)
	}
	if got := asMap(t, result["wakeup"])["min_severity"]; got != string(models.SeverityMedium) {
		t.Errorf("inherited wakeup min_severity = %v, want medium", got)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "Explicit wakeup", "target_type": "agent_webhook", "min_severity": "critical",
		"events": []string{models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike},
		"config": map[string]string{"url": "https://hooks.example.com/wake2"},
	})
	if isErr {
		t.Fatalf("upsert_wakeup explicit error: %s", text)
	}
	wakeup := asMap(t, result["wakeup"])
	if got := wakeup["min_severity"]; got != string(models.SeverityCritical) {
		t.Errorf("explicit wakeup min_severity = %v, want critical", got)
	}
	if events := asStrings(t, wakeup["events"]); len(events) != 2 {
		t.Errorf("wakeup events = %v, want kev_promoted and epss_spike", events)
	}

	result, text, isErr = callTool(t, s, writer, "get_policy", map[string]any{})
	if isErr {
		t.Fatalf("get_policy error: %s", text)
	}
	if got := asMap(t, result["policy"])["default_alert_severity"]; got != string(models.SeverityMedium) {
		t.Errorf("persisted default_alert_severity = %v, want medium", got)
	}
}

func TestGetFleetOverviewAnalysisPending(t *testing.T) {
	t.Parallel()
	base, st, a := newTestServer(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, host := range []models.Host{
		{ID: "hst_web", WorkspaceID: models.DefaultWorkspaceID, Hostname: "web-1", Tags: map[string]string{"role": "web", "env": "prod"}, Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now},
		{ID: "hst_db", WorkspaceID: models.DefaultWorkspaceID, Hostname: "db-1", Tags: map[string]string{"role": "db", "env": "prod"}, Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now},
	} {
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("seed host %s: %v", host.ID, err)
		}
	}

	pending := 0
	var gotWorkspace string
	var gotHosts []string
	var gotHostsNil bool
	s := NewServer(Options{
		Store: st,
		Auth:  a,
		AnalysisPending: func(workspaceID string, hostIDs []string) int {
			gotWorkspace = workspaceID
			gotHostsNil = hostIDs == nil
			gotHosts = append([]string(nil), hostIDs...)
			return pending
		},
	})
	token := createKey(t, a, "fleet-reader", models.PermHostsRead)

	pending = 3
	result, text, isErr := callTool(t, s, token, "get_fleet_overview", map[string]any{})
	if isErr {
		t.Fatalf("get_fleet_overview error: %s", text)
	}
	if result["analysis_pending"] != float64(3) {
		t.Errorf("analysis_pending = %v, want 3", result["analysis_pending"])
	}
	if gotWorkspace != models.DefaultWorkspaceID {
		t.Errorf("callback workspace = %q, want %q", gotWorkspace, models.DefaultWorkspaceID)
	}
	if !gotHostsNil || len(gotHosts) != 0 {
		t.Errorf("unfiltered callback host IDs = %v (nil=%v), want nil workspace scope", gotHosts, gotHostsNil)
	}

	pending = 1
	result, text, isErr = callTool(t, s, token, "get_fleet_overview", map[string]any{"tags": map[string]string{"role": "web"}})
	if isErr {
		t.Fatalf("get_fleet_overview filtered error: %s", text)
	}
	if result["analysis_pending"] != float64(1) {
		t.Errorf("filtered analysis_pending = %v, want 1", result["analysis_pending"])
	}
	if gotHostsNil || len(gotHosts) != 1 || gotHosts[0] != "hst_web" {
		t.Errorf("filtered callback host IDs = %v (nil=%v), want [hst_web]", gotHosts, gotHostsNil)
	}

	pending = 0
	result, text, isErr = callTool(t, s, token, "get_fleet_overview", map[string]any{"tags": map[string]string{"role": "stage"}})
	if isErr {
		t.Fatalf("get_fleet_overview unmatched error: %s", text)
	}
	if _, ok := result["analysis_pending"]; ok {
		t.Errorf("analysis_pending = %v, want omitted when zero", result["analysis_pending"])
	}
	if gotHostsNil || len(gotHosts) != 0 {
		t.Errorf("unmatched callback host IDs = %v (nil=%v), want non-nil empty slice", gotHosts, gotHostsNil)
	}

	result, text, isErr = callTool(t, base, token, "get_fleet_overview", map[string]any{})
	if isErr {
		t.Fatalf("get_fleet_overview without callback error: %s", text)
	}
	if _, ok := result["analysis_pending"]; ok {
		t.Errorf("analysis_pending = %v, want omitted without callback", result["analysis_pending"])
	}
}

func TestUpsertByIDPreservesMinSeverity(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	writer := createKey(t, a, "alerts-writer", models.PermAlertsWrite)

	result, text, isErr := callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"name": "Critical hook", "type": "webhook", "enabled": true, "min_severity": "critical",
		"config": map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel create error: %s", text)
	}
	channelID, _ := asMap(t, result["channel"])["id"].(string)
	if channelID == "" {
		t.Fatal("created channel has no id")
	}

	result, text, isErr = callTool(t, s, writer, "upsert_alert_channel", map[string]any{
		"id": channelID, "name": "Critical hook", "type": "webhook", "enabled": true,
		"config": map[string]string{"url": "https://example.com/hook"},
	})
	if isErr {
		t.Fatalf("upsert_alert_channel update error: %s", text)
	}
	if got := asMap(t, result["channel"])["min_severity"]; got != string(models.SeverityCritical) {
		t.Errorf("channel update clobbered min_severity to %v, want critical", got)
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"name": "Critical wakeup", "target_type": "agent_webhook", "min_severity": "critical",
		"config": map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("upsert_wakeup create error: %s", text)
	}
	wakeupID, _ := asMap(t, result["wakeup"])["id"].(string)
	if wakeupID == "" {
		t.Fatal("created wakeup has no id")
	}

	result, text, isErr = callTool(t, s, writer, "upsert_wakeup", map[string]any{
		"id": wakeupID, "name": "Critical wakeup", "target_type": "agent_webhook",
		"config": map[string]string{"url": "https://hooks.example.com/wake"},
	})
	if isErr {
		t.Fatalf("upsert_wakeup update error: %s", text)
	}
	if got := asMap(t, result["wakeup"])["min_severity"]; got != string(models.SeverityCritical) {
		t.Errorf("wakeup update clobbered min_severity to %v, want critical", got)
	}
}

func TestMCPContextAuthAndCompactJSON(t *testing.T) {
	t.Parallel()
	s, _, a := newTestServer(t)
	token := createKey(t, a, "reader", models.PermHostsRead)

	_, text, isErr := callTool(t, s, token, "list_hosts", map[string]any{})
	if isErr {
		t.Fatalf("list_hosts error: %s", text)
	}
	if strings.Contains(text, "\n  ") {
		t.Fatalf("MCP tool output is pretty-printed, want compact JSON: %q", text)
	}

	agentCtx := auth.WithPrincipal(context.Background(), &auth.Principal{Kind: auth.PrincipalAgent, ID: "hst_1", HostID: "hst_1", WorkspaceID: models.DefaultWorkspaceID})
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)).WithContext(agentCtx)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent context principal status = %d, want 401", rec.Code)
	}
}
