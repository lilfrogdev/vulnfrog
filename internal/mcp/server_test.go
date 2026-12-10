package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestUpdatePolicyFapolicyd(t *testing.T) {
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

func TestUpsertByIDPreservesMinSeverity(t *testing.T) {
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
