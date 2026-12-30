package api_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

type customizationPolicyResponse struct {
	Policy models.Policy `json:"policy"`
}

func customizationScanExceptionBody(id, ruleID, pkg, eco, reason string, expires time.Time) map[string]any {
	return map[string]any{
		"id": id, "rule_id": ruleID, "package_name": pkg, "ecosystem": eco,
		"reason": reason, "expires_at": expires,
	}
}

func TestPolicyCustomizationPresenceAwareUpdatesAndValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	expires := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	validPut := map[string]any{
		"scan_gate": map[string]any{
			"fail_on":         "medium",
			"fail_on_kev":     true,
			"fail_on_unknown": false,
			"exceptions":      []any{customizationScanExceptionBody("EX-1", "CVE-2026-0001", "openssl", "rpm", "risk accepted", expires)},
		},
		"sla_days":                   map[string]any{"kev": 5, "critical": 10, "high": 12, "medium": 20, "low": 30, "due_soon": 2},
		"additional_sensitive_ports": []int{8888, 5432, 8888},
		"ssh_failed_threshold":       3,
		"ssh_quiet_hours":            6,
		"require_suppression_reason": true,
		"max_suppression_hours":      24,
	}
	var got customizationPolicyResponse
	resp := env.request(http.MethodPut, "/api/v1/policy", validPut, "", &got)
	requireStatus(t, resp, http.StatusOK)
	p := got.Policy
	if p.ScanGate == nil || p.ScanGate.FailOn != models.SeverityMedium || !p.ScanGate.FailOnKEV || p.ScanGate.FailOnUnknown || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("scan_gate = %+v", p.ScanGate)
	}
	if ex := p.ScanGate.Exceptions[0]; ex.ID != "EX-1" || ex.RuleID != "CVE-2026-0001" || ex.PackageName != "openssl" || ex.Ecosystem != "rpm" || ex.Reason != "risk accepted" || !ex.ExpiresAt.Equal(expires) {
		t.Fatalf("scan exception = %+v, want expiry %v", ex, expires)
	}
	if p.SLADays == nil || *p.SLADays != (models.SLAPolicy{KEV: 5, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 2}) {
		t.Fatalf("sla_days = %+v", p.SLADays)
	}
	if len(p.AdditionalSensitivePorts) != 2 || p.AdditionalSensitivePorts[0] != 5432 || p.AdditionalSensitivePorts[1] != 8888 {
		t.Fatalf("additional_sensitive_ports = %v", p.AdditionalSensitivePorts)
	}
	if p.SSHFailedThreshold == nil || *p.SSHFailedThreshold != 3 || p.SSHQuietHours == nil || *p.SSHQuietHours != 6 {
		t.Fatalf("ssh controls = threshold %v quiet %v", p.SSHFailedThreshold, p.SSHQuietHours)
	}
	if !p.RequireSuppressionReason || p.MaxSuppressionHours == nil || *p.MaxSuppressionHours != 24 {
		t.Fatalf("suppression controls = %+v", p.PolicyOptions)
	}

	got = customizationPolicyResponse{}
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{
		"scan_gate": map[string]any{"fail_on": "low"},
		"sla_days":  map[string]any{"high": 15},
	}, "", &got)
	requireStatus(t, resp, http.StatusOK)
	p = got.Policy
	if p.ScanGate == nil || p.ScanGate.FailOn != models.SeverityLow || !p.ScanGate.FailOnKEV || p.ScanGate.FailOnUnknown || len(p.ScanGate.Exceptions) != 1 {
		t.Fatalf("partial scan_gate patch clobbered fields: %+v", p.ScanGate)
	}
	if p.SLADays == nil || p.SLADays.High != 15 || p.SLADays.KEV != 5 || p.SLADays.Critical != 10 || p.SLADays.Medium != 20 || p.SLADays.Low != 30 || p.SLADays.DueSoon != 2 {
		t.Fatalf("partial sla_days patch clobbered fields: %+v", p.SLADays)
	}
	if len(p.AdditionalSensitivePorts) != 2 || p.SSHFailedThreshold == nil || *p.SSHFailedThreshold != 3 || !p.RequireSuppressionReason {
		t.Fatalf("unrelated patch clobbered policy fields: %+v", p.PolicyOptions)
	}

	got = customizationPolicyResponse{}
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{
		"scan_gate": map[string]any{"exceptions": []any{}},
	}, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Policy.ScanGate == nil || len(got.Policy.ScanGate.Exceptions) != 0 || got.Policy.ScanGate.FailOn != models.SeverityLow || !got.Policy.ScanGate.FailOnKEV {
		t.Fatalf("exceptions clear failed: %+v", got.Policy.ScanGate)
	}

	got = customizationPolicyResponse{}
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"canary_paths": []string{"/etc/secret"}}, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Policy.ScanGate == nil || got.Policy.SLADays == nil || len(got.Policy.AdditionalSensitivePorts) != 2 {
		t.Fatalf("omitted fields were not preserved: %+v", got.Policy.PolicyOptions)
	}

	got = customizationPolicyResponse{}
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{
		"scan_gate":                  nil,
		"sla_days":                   nil,
		"additional_sensitive_ports": nil,
		"ssh_failed_threshold":       nil,
		"ssh_quiet_hours":            nil,
		"require_suppression_reason": false,
		"max_suppression_hours":      nil,
	}, "", &got)
	requireStatus(t, resp, http.StatusOK)
	p = got.Policy
	if p.ScanGate != nil || p.SLADays != nil || p.AdditionalSensitivePorts != nil || p.SSHFailedThreshold != nil || p.SSHQuietHours != nil || p.RequireSuppressionReason || p.MaxSuppressionHours != nil {
		t.Fatalf("null fields were not cleared: %+v", p.PolicyOptions)
	}

	future := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	tooMany := make([]any, 201)
	for i := range tooMany {
		tooMany[i] = customizationScanExceptionBody(fmt.Sprintf("EX-%d", i), "CVE-2026-0001", "openssl", "rpm", "risk", future)
	}
	validPorts := make([]int, 0, 129)
	for port := 1000; port < 1129; port++ {
		validPorts = append(validPorts, port)
	}
	invalidBodies := []map[string]any{
		{"scan_gate": map[string]any{"fail_on": "extreme"}},
		{"scan_gate": map[string]any{"exceptions": tooMany}},
		{"scan_gate": map[string]any{"exceptions": []any{customizationScanExceptionBody("EX-OLD", "CVE-2026-0001", "openssl", "rpm", "risk", time.Now().UTC().Add(-time.Hour))}}},
		{"scan_gate": map[string]any{"exceptions": []any{customizationScanExceptionBody("EX-FAR", "CVE-2026-0001", "openssl", "rpm", "risk", time.Now().UTC().Add(366*24*time.Hour))}}},
		{"scan_gate": map[string]any{"exceptions": []any{customizationScanExceptionBody("EX-NOREASON", "CVE-2026-0001", "openssl", "rpm", "", future)}}},
		{"scan_gate": map[string]any{"exceptions": []any{customizationScanExceptionBody("EX-WILD", "CVE-*", "openssl", "rpm", "risk", future)}}},
		{"scan_gate": map[string]any{"exceptions": []any{customizationScanExceptionBody("EX-WILDPKG", "CVE-2026-0001", "open*", "rpm", "risk", future)}}},
		{"scan_gate": map[string]any{"exceptions": []any{
			customizationScanExceptionBody("EX-DUP", "CVE-2026-0001", "openssl", "rpm", "risk", future),
			customizationScanExceptionBody("EX-DUP", "CVE-2026-0002", "openssl", "rpm", "risk", future),
		}}},
		{"sla_days": map[string]any{"kev": 0}},
		{"sla_days": map[string]any{"critical": 3651}},
		{"sla_days": map[string]any{"due_soon": 0}},
		{"sla_days": map[string]any{"due_soon": 366}},
		{"additional_sensitive_ports": []int{0}},
		{"additional_sensitive_ports": []int{65536}},
		{"additional_sensitive_ports": validPorts},
		{"ssh_failed_threshold": 0},
		{"ssh_failed_threshold": 10001},
		{"ssh_quiet_hours": 0},
		{"ssh_quiet_hours": 169},
		{"max_suppression_hours": -1},
		{"max_suppression_hours": 8761},
	}
	for i, body := range invalidBodies {
		resp = env.request(http.MethodPut, "/api/v1/policy", body, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid body %d status=%d body=%v", i, resp.StatusCode, body)
		}
	}
	var fetched customizationPolicyResponse
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &fetched)
	requireStatus(t, resp, http.StatusOK)
	if fetched.Policy.ScanGate != nil || fetched.Policy.SLADays != nil || fetched.Policy.AdditionalSensitivePorts != nil || fetched.Policy.SSHFailedThreshold != nil || fetched.Policy.SSHQuietHours != nil || fetched.Policy.MaxSuppressionHours != nil || fetched.Policy.RequireSuppressionReason {
		t.Fatalf("invalid updates mutated stored policy: %+v", fetched.Policy.PolicyOptions)
	}
}

func TestPolicyCustomizationReconcileUsesSharedService(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	ctx := context.Background()
	openCompliance := func() int {
		t.Helper()
		findings, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
			HostID: hostID, Category: models.CategoryCompliance, Status: models.FindingStatusOpen,
		})
		if err != nil {
			t.Fatalf("list compliance findings: %v", err)
		}
		return len(findings)
	}
	clearFindings := func() {
		t.Helper()
		if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, []models.Finding{}, time.Now().UTC()); err != nil {
			t.Fatalf("clear findings: %v", err)
		}
	}
	if openCompliance() == 0 {
		t.Fatal("expected compliance findings after ingest")
	}
	clearFindings()
	if openCompliance() != 0 {
		t.Fatal("compliance findings were not cleared")
	}

	resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 7}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if openCompliance() != 0 {
		t.Fatal("non-compliance policy change unexpectedly reconciled compliance findings")
	}

	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"sla_days": map[string]any{"high": 10}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if openCompliance() == 0 {
		t.Fatal("sla_days change did not trigger shared compliance reconciliation")
	}

	clearFindings()
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"additional_sensitive_ports": []int{8888}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if openCompliance() == 0 {
		t.Fatal("additional_sensitive_ports change did not trigger shared compliance reconciliation")
	}

	clearFindings()
	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"scan_gate": map[string]any{"fail_on": "medium"}}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if openCompliance() != 0 {
		t.Fatal("scan_gate change unexpectedly reconciled compliance findings")
	}
}

func TestPolicyCustomizationSuppressionControls(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, _ := env.enrollHost()
	now := time.Now().UTC()
	if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID: "fnd_custom_suppress", Fingerprint: "fp-custom-suppress", RuleID: analyzer.RuleExposureSensitive,
		Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Suppression target", FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{
		"require_suppression_reason": true,
		"max_suppression_hours":      24,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	cases := []struct {
		name   string
		body   map[string]any
		status int
	}{
		{name: "missing reason", body: map[string]any{"fingerprint": "fp-custom-suppress", "expires_hours": 1}, status: http.StatusBadRequest},
		{name: "missing expires", body: map[string]any{"fingerprint": "fp-custom-suppress", "reason": "risk accepted"}, status: http.StatusBadRequest},
		{name: "expires over max", body: map[string]any{"fingerprint": "fp-custom-suppress", "reason": "risk accepted", "expires_hours": 25}, status: http.StatusBadRequest},
		{name: "negative expires", body: map[string]any{"fingerprint": "fp-custom-suppress", "reason": "risk accepted", "expires_hours": -1}, status: http.StatusBadRequest},
		{name: "valid", body: map[string]any{"fingerprint": "fp-custom-suppress", "reason": "risk accepted", "expires_hours": 24}, status: http.StatusOK},
	}
	for _, tc := range cases {
		resp = env.request(http.MethodPost, "/api/v1/findings/suppress", tc.body, "", nil)
		if resp.StatusCode != tc.status {
			t.Fatalf("%s status=%d want %d", tc.name, resp.StatusCode, tc.status)
		}
	}

	resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{
		"require_suppression_reason": false,
		"max_suppression_hours":      nil,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{"fingerprint": "fp-custom-suppress"}, "", nil)
	requireStatus(t, resp, http.StatusOK)
}

func customizationSARIF(ruleID, score string, failed bool) map[string]any {
	run := map[string]any{
		"tool": map[string]any{"driver": map[string]any{
			"name": "trivy",
			"rules": []map[string]any{{
				"id": ruleID, "properties": map[string]any{"security-severity": score},
			}},
		}},
		"results": []map[string]any{{
			"ruleId": ruleID, "ruleIndex": 0, "level": "error",
			"message":    map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.7"},
			"properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"},
		}},
	}
	if failed {
		run["invocations"] = []map[string]any{{"executionSuccessful": false}}
	}
	return map[string]any{"version": "2.1.0", "runs": []map[string]any{run}}
}

func customizationScanBody(policy map[string]any, ruleID, score string, failed bool) map[string]any {
	body := map[string]any{"format": "trivy-sarif", "report": customizationSARIF(ruleID, score, failed)}
	if policy != nil {
		body["policy"] = policy
	}
	return body
}

func postCustomizationScan(t *testing.T, env *testEnv, body map[string]any) (externalscan.EvaluateResponse, []byte) {
	t.Helper()
	resp, raw := env.doJSON(http.MethodPost, "/api/v1/scans/evaluate", body, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scan status=%d body=%s", resp.StatusCode, raw)
	}
	var out externalscan.EvaluateResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode scan response: %v body=%s", err, raw)
	}
	return out, raw
}

func newCustomPolicyEnv(t *testing.T, triage *analyzer.TriageEngine, ls logstore.LogStore, now *time.Time) *testEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	opts := api.Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Triage:                 triage,
		LogStore:               ls,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	}
	if now != nil {
		opts.Now = func() time.Time { return *now }
	}
	server := api.NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	env := &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
	env.setupAdmin()
	return env
}

func TestScanEvaluateCustomizationPrecedenceExceptionsAndInvariants(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	expires := now.Add(48 * time.Hour)

	t.Run("builtin defaults and workspace precedence", func(t *testing.T) {
		env := newCustomPolicyEnv(t, nil, &lifecycleLogStore{}, &now)
		resp, raw := postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-1000", "5.0", false))
		if resp.EffectivePolicy == nil || *resp.EffectivePolicy != (externalscan.EffectivePolicy{FailOn: models.SeverityHigh, FailOnKEV: false, FailOnUnknown: true}) {
			t.Fatalf("builtin effective policy = %+v", resp.EffectivePolicy)
		}
		if resp.Decision != externalscan.DecisionPass {
			t.Fatalf("builtin medium decision = %q body=%s", resp.Decision, raw)
		}
		if !bytes.Contains(raw, []byte(`"effective_policy"`)) {
			t.Fatalf("scan response missing effective_policy: %s", raw)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-1001", "5.0", true))
		if resp.Complete || resp.Decision != externalscan.DecisionFail {
			t.Fatalf("builtin incomplete fail_on_unknown=true resp=%+v", resp)
		}

		gate := map[string]any{
			"fail_on": "critical", "fail_on_kev": true, "fail_on_unknown": false,
			"exceptions": []any{customizationScanExceptionBody("EX-ACTIVE", "CVE-2026-1002", "openssl", "rpm", "risk accepted", expires)},
		}
		putResp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"scan_gate": gate}, "", nil)
		requireStatus(t, putResp, http.StatusOK)

		resp, _ = postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-1002", "7.5", false))
		if resp.EffectivePolicy == nil || *resp.EffectivePolicy != (externalscan.EffectivePolicy{FailOn: models.SeverityCritical, FailOnKEV: true, FailOnUnknown: false}) {
			t.Fatalf("workspace effective policy = %+v", resp.EffectivePolicy)
		}
		if resp.Decision != externalscan.DecisionPass || len(resp.ExceptionsApplied) != 0 {
			t.Fatalf("workspace critical threshold resp=%+v", resp)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-1003", "7.5", true))
		if resp.Decision != externalscan.DecisionUnknown {
			t.Fatalf("workspace incomplete fail_on_unknown=false decision=%q", resp.Decision)
		}

		resp, raw = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on": "high"}, "CVE-2026-1002", "7.5", false))
		if resp.EffectivePolicy == nil || resp.EffectivePolicy.FailOn != models.SeverityHigh || !resp.EffectivePolicy.FailOnKEV || resp.EffectivePolicy.FailOnUnknown {
			t.Fatalf("explicit fail_on effective policy = %+v", resp.EffectivePolicy)
		}
		if resp.Decision != externalscan.DecisionPass || len(resp.ExceptionsApplied) != 1 || resp.ExceptionsApplied[0].ExceptionID != "EX-ACTIVE" {
			t.Fatalf("explicit fail_on with active exception resp=%+v body=%s", resp, raw)
		}
		if !bytes.Contains(raw, []byte(`"exceptions_applied"`)) {
			t.Fatalf("scan response missing exceptions_applied: %s", raw)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on_unknown": true}, "CVE-2026-1003", "7.5", true))
		if resp.Decision != externalscan.DecisionFail {
			t.Fatalf("explicit fail_on_unknown=true decision=%q", resp.Decision)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on": "high", "fail_on_kev": false}, "CVE-2026-1002", "7.5", false))
		if resp.EffectivePolicy == nil || resp.EffectivePolicy.FailOnKEV || len(resp.ExceptionsApplied) != 1 || resp.Decision != externalscan.DecisionPass {
			t.Fatalf("explicit false override resp=%+v", resp)
		}

		var audit models.LogQueryResult
		auditResp := env.request(http.MethodGet, "/api/v1/audit?action=scans.evaluate", nil, "", &audit)
		requireStatus(t, auditResp, http.StatusOK)
		found := false
		for _, event := range audit.Events {
			if strings.Contains(event.Message, "fail_on=high fail_on_kev=false fail_on_unknown=false exceptions_applied=1") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("audit summary missing effective policy fields: %+v", audit.Events)
		}
	})

	t.Run("active and expired exceptions", func(t *testing.T) {
		localNow := now
		env := newCustomPolicyEnv(t, nil, &lifecycleLogStore{}, &localNow)
		gate := map[string]any{
			"fail_on": "high", "fail_on_kev": false, "fail_on_unknown": true,
			"exceptions": []any{customizationScanExceptionBody("EX-1", "CVE-2026-2000", "openssl", "rpm", "risk accepted", localNow.Add(48*time.Hour))},
		}
		putResp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"scan_gate": gate}, "", nil)
		requireStatus(t, putResp, http.StatusOK)

		resp, _ := postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-2000", "7.5", false))
		if resp.Decision != externalscan.DecisionPass || len(resp.ExceptionsApplied) != 1 || resp.ExceptionsApplied[0].ExceptionID != "EX-1" {
			t.Fatalf("active exception resp=%+v", resp)
		}
		localNow = localNow.Add(72 * time.Hour)
		resp, _ = postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-2000", "7.5", false))
		if resp.Decision != externalscan.DecisionFail || len(resp.Violations) != 1 || len(resp.ExceptionsApplied) != 0 {
			t.Fatalf("expired exception resp=%+v", resp)
		}
	})

	t.Run("kev and incomplete invariants", func(t *testing.T) {
		triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
			OfflineOnly: true,
			StaticAdvisories: map[string]models.TriageAdvisory{
				"CVE-2026-0001": {ID: "CVE-2026-0001", Summary: "known exploited", Severity: models.SeverityCritical, KEV: true},
			},
		})
		localNow := now
		env := newCustomPolicyEnv(t, triage, &lifecycleLogStore{}, &localNow)
		gate := map[string]any{
			"fail_on": "critical", "fail_on_kev": true, "fail_on_unknown": true,
			"exceptions": []any{
				customizationScanExceptionBody("EX-KEV", "CVE-2026-0001", "openssl", "rpm", "risk accepted", localNow.Add(48*time.Hour)),
				customizationScanExceptionBody("EX-INCOMPLETE", "CVE-2026-0003", "openssl", "rpm", "risk accepted", localNow.Add(48*time.Hour)),
			},
		}
		putResp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{"scan_gate": gate}, "", nil)
		requireStatus(t, putResp, http.StatusOK)

		resp, _ := postCustomizationScan(t, env, customizationScanBody(nil, "CVE-2026-0001", "5.0", false))
		if resp.Decision != externalscan.DecisionFail || len(resp.Violations) != 1 || !resp.Violations[0].KEV || len(resp.ExceptionsApplied) != 0 {
			t.Fatalf("kev invariant resp=%+v", resp)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on": "medium", "fail_on_kev": false}, "CVE-2026-0001", "5.0", false))
		if resp.EffectivePolicy == nil || resp.EffectivePolicy.FailOnKEV || resp.EffectivePolicy.FailOn != models.SeverityMedium {
			t.Fatalf("kev override effective policy = %+v", resp.EffectivePolicy)
		}
		if resp.Decision != externalscan.DecisionPass || len(resp.ExceptionsApplied) != 1 {
			t.Fatalf("kev override resp=%+v", resp)
		}

		resp, _ = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on": "high"}, "CVE-2026-0003", "7.5", true))
		if resp.Complete || len(resp.Violations) != 0 || len(resp.ExceptionsApplied) != 1 || resp.Decision != externalscan.DecisionFail {
			t.Fatalf("incomplete exception invariant resp=%+v", resp)
		}
		resp, _ = postCustomizationScan(t, env, customizationScanBody(map[string]any{"fail_on": "high", "fail_on_unknown": false}, "CVE-2026-0003", "7.5", true))
		if resp.Complete || len(resp.Violations) != 0 || len(resp.ExceptionsApplied) != 1 || resp.Decision != externalscan.DecisionUnknown {
			t.Fatalf("incomplete fail_on_unknown=false resp=%+v", resp)
		}
	})
}

func customizationOSCALProps(t *testing.T, body []byte) map[string]string {
	t.Helper()
	var doc struct {
		AssessmentResults struct {
			Metadata struct {
				Props []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"props"`
			} `json:"metadata"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode oscal: %v", err)
	}
	props := make(map[string]string, len(doc.AssessmentResults.Metadata.Props))
	for _, prop := range doc.AssessmentResults.Metadata.Props {
		props[prop.Name] = prop.Value
	}
	return props
}

func TestCustomSLAPolicyComplianceOutputsAndColumns(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	type summaryResponse struct {
		models.ComplianceSummary
		SLASchedule models.SLAPolicy `json:"sla_schedule"`
		CustomSLAs  bool             `json:"custom_slas"`
	}
	var defaultSummary summaryResponse
	resp := env.request(http.MethodGet, "/api/v1/compliance/summary", nil, "", &defaultSummary)
	requireStatus(t, resp, http.StatusOK)
	if defaultSummary.SLASchedule != notification.DefaultSLAPolicy() || defaultSummary.CustomSLAs {
		t.Fatalf("default summary SLA = %+v custom=%t", defaultSummary.SLASchedule, defaultSummary.CustomSLAs)
	}

	customSLA := models.SLAPolicy{KEV: 5, Critical: 10, High: 12, Medium: 20, Low: 30, DueSoon: 2}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"sla_days": map[string]any{"kev": 5, "critical": 10, "high": 12, "medium": 20, "low": 30, "due_soon": 2},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	var customSummary summaryResponse
	resp = env.request(http.MethodGet, "/api/v1/compliance/summary", nil, "", &customSummary)
	requireStatus(t, resp, http.StatusOK)
	if customSummary.SLASchedule != customSLA || !customSummary.CustomSLAs {
		t.Fatalf("custom summary SLA = %+v custom=%t", customSummary.SLASchedule, customSummary.CustomSLAs)
	}

	firstSeen := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	seeded, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{{
		ID: "fnd_custom_sla_high", Fingerprint: "fp-custom-sla-high", RuleID: analyzer.RuleExposureSensitive,
		Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Title: "Custom SLA high finding", FirstSeenAt: firstSeen, LastSeenAt: firstSeen,
	}}, firstSeen)
	if err != nil || len(seeded) != 1 {
		t.Fatalf("seed custom SLA finding: %v (%d)", err, len(seeded))
	}
	var listing struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	var slaFinding models.Finding
	for _, finding := range listing.Findings {
		if finding.ID == "fnd_custom_sla_high" {
			slaFinding = finding
			break
		}
	}
	if slaFinding.ID == "" || slaFinding.SLADays != 12 || slaFinding.SLADueAt == nil || !slaFinding.SLADueAt.Equal(firstSeen.Add(12*24*time.Hour)) {
		t.Fatalf("findings custom SLA = %+v", slaFinding)
	}

	resp, defaultCSV := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv", nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, projectedDefaultCSV := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?columns=poam_id,controls,weakness_name,asset_identifier,severity,kev,original_detection_date,scheduled_completion_date,sla_status,status,remediation_plan,deviation_rationale", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Equal(defaultCSV, projectedDefaultCSV) {
		t.Fatalf("explicit default columns changed CSV bytes:\ndefault=%s\nprojected=%s", defaultCSV, projectedDefaultCSV)
	}
	records, err := csv.NewReader(bytes.NewReader(defaultCSV)).ReadAll()
	if err != nil {
		t.Fatalf("parse default CSV: %v", err)
	}
	expectedPOAM := "POAM-" + strings.ToUpper(slaFinding.Fingerprint[:8])
	found := false
	for _, row := range records[1:] {
		if row[0] == expectedPOAM {
			found = true
			if want := firstSeen.Add(12 * 24 * time.Hour).Format("2006-01-02"); row[7] != want {
				t.Fatalf("custom SLA POAM date = %q, want %q", row[7], want)
			}
		}
	}
	if !found {
		t.Fatalf("custom SLA finding %s missing from POAM CSV", expectedPOAM)
	}

	resp, csvBody := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?columns=Poam_ID,SEVERITY", nil, "")
	requireStatus(t, resp, http.StatusOK)
	projected, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse projected CSV: %v", err)
	}
	if len(projected) <= 1 || len(projected[0]) != 2 || strings.Join(projected[0], ",") != "POA&M ID,Severity" {
		t.Fatalf("projected CSV header/rows = %v", projected)
	}
	for _, row := range projected[1:] {
		if len(row) != 2 {
			t.Fatalf("projected CSV row width = %d, want 2", len(row))
		}
	}

	resp, csvBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?columns=poam_id&columns=controls", nil, "")
	requireStatus(t, resp, http.StatusOK)
	repeated, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil || len(repeated) <= 1 || strings.Join(repeated[0], ",") != "POA&M ID,Controls" {
		t.Fatalf("repeated columns CSV = %v err=%v", repeated, err)
	}

	for _, path := range []string{
		"/api/v1/compliance/poam.csv?columns=poam_id,bogus",
		"/api/v1/compliance/poam.csv?columns=poam_id&columns=poam_id",
		"/api/v1/compliance/poam.csv?columns=poam_id,",
		"/api/v1/compliance/poam.csv?columns=",
	} {
		resp, _ = env.rawRequest(http.MethodGet, path, nil, "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status=%d, want 400", path, resp.StatusCode)
		}
	}

	_, exportOnly := createTestAPIKey(t, env, "customization-export-only", []string{models.PermComplianceExport})
	_, findingsOnly := createTestAPIKey(t, env, "customization-findings-only", []string{models.PermFindingsRead})
	_, exportFindings := createTestAPIKey(t, env, "customization-export-findings", []string{models.PermComplianceExport, models.PermFindingsRead})
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, exportOnly)
	requireStatus(t, resp, http.StatusForbidden)
	if !bytes.Contains(raw, []byte(models.PermFindingsRead)) {
		t.Fatalf("export-only forbidden response = %s", raw)
	}
	resp, raw = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, findingsOnly)
	requireStatus(t, resp, http.StatusForbidden)
	if !bytes.Contains(raw, []byte(models.PermComplianceExport)) {
		t.Fatalf("findings-only forbidden response = %s", raw)
	}
	resp, csvBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true&columns=poam_id,status", nil, exportFindings)
	requireStatus(t, resp, http.StatusOK)
	verifiedProjected, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil || len(verifiedProjected) <= 1 || strings.Join(verifiedProjected[0], ",") != "POA&M ID,Status" {
		t.Fatalf("include_verified projected CSV = %v err=%v", verifiedProjected, err)
	}

	resp, oscalBody := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json", nil, "")
	requireStatus(t, resp, http.StatusOK)
	props := customizationOSCALProps(t, oscalBody)
	for key, want := range map[string]string{
		"sla-custom": "true", "sla-kev-days": "5", "sla-critical-days": "10", "sla-high-days": "12",
		"sla-medium-days": "20", "sla-low-days": "30", "sla-due-soon-days": "2",
	} {
		if props[key] != want {
			t.Fatalf("oscal prop %s = %q, want %q", key, props[key], want)
		}
	}

	var paths models.AttackPathsResponse
	resp = env.request(http.MethodGet, "/api/v1/attack-paths", nil, "", &paths)
	requireStatus(t, resp, http.StatusOK)
	if len(paths.Paths) == 0 {
		t.Fatal("expected attack paths with custom SLA policy")
	}
}

func TestAgentLogsPolicyCustomizationThresholdAndQuietHours(t *testing.T) {
	t.Parallel()
	t.Run("ssh failed threshold", func(t *testing.T) {
		env := newLogTestEnv(t)
		env.setupAdmin()
		_, agentToken := env.enrollHost()

		resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 3}, "", nil)
		requireStatus(t, resp, http.StatusOK)

		var below struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
			"events": sshFailureEvents("prod-1", "203.0.113.50", 2),
		}, agentToken, &below)
		requireStatus(t, resp, http.StatusOK)
		if below.FindingsCreated != 0 {
			t.Fatalf("two failures created %d findings, want 0", below.FindingsCreated)
		}

		var atThreshold struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
			"events": sshFailureEvents("prod-1", "203.0.113.51", 3),
		}, agentToken, &atThreshold)
		requireStatus(t, resp, http.StatusOK)
		if atThreshold.FindingsCreated != 1 {
			t.Fatalf("three failures created %d findings, want 1", atThreshold.FindingsCreated)
		}
	})

	t.Run("ssh failed threshold aggregates across batches", func(t *testing.T) {
		env := newLogTestEnv(t)
		env.setupAdmin()
		hostID, agentToken := env.enrollHost()

		resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 600}, "", nil)
		requireStatus(t, resp, http.StatusOK)

		var first struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
			"events": sshFailureEvents("prod-1", "203.0.113.77", 300),
		}, agentToken, &first)
		requireStatus(t, resp, http.StatusOK)
		if first.FindingsCreated != 0 {
			t.Fatalf("first 300 failures created %d findings, want 0", first.FindingsCreated)
		}

		var second struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
			"events": sshFailureEvents("prod-1", "203.0.113.77", 300),
		}, agentToken, &second)
		requireStatus(t, resp, http.StatusOK)
		if second.FindingsCreated != 1 {
			t.Fatalf("second 300 failures created %d findings, want 1", second.FindingsCreated)
		}

		findings, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
			HostID: hostID, Category: models.CategoryLogs, Status: models.FindingStatusOpen,
		})
		if err != nil {
			t.Fatalf("list log findings: %v", err)
		}
		if len(findings) != 1 || findings[0].RuleID != analyzer.RuleLogsSSHBruteforce || !strings.Contains(findings[0].Title, "203.0.113.77") {
			t.Fatalf("cross-batch ssh findings = %+v", findings)
		}
	})

	t.Run("ssh quiet hours auto resolve", func(t *testing.T) {
		ls := &lifecycleLogStore{}
		env, _ := newFindingLifecycleEnv(t, ls)
		hostID, agentToken := env.enrollHost()
		now := time.Now().UTC()
		finding := seedStaleBruteforceFinding(t, env.store, hostID, "203.0.113.60", now.Add(-2*time.Hour))
		setHostPostureForFindings(t, env.store, hostID, []models.Finding{{
			Category: models.CategoryLogs, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		}})

		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now, "facts": sshClosedSnapshotFacts()}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		got, err := env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
		if err != nil {
			t.Fatalf("load finding: %v", err)
		}
		if got.Status != models.FindingStatusOpen {
			t.Fatalf("default 24h quiet window resolved 2h old finding: %+v", got)
		}

		resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_quiet_hours": 1}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"collected_at": now.Add(time.Minute), "facts": sshClosedSnapshotFacts()}, agentToken, nil)
		requireStatus(t, resp, http.StatusOK)
		got, err = env.store.GetFinding(context.Background(), models.DefaultWorkspaceID, finding.ID)
		if err != nil {
			t.Fatalf("load finding: %v", err)
		}
		if got.Status != models.FindingStatusResolved || got.ResolvedAt == nil {
			t.Fatalf("1h quiet window did not resolve stale finding: %+v", got)
		}
	})
}
func TestAgentLogsSSHBurstWindowGuards(t *testing.T) {
	t.Parallel()
	t.Run("stale ssh_failed events do not trigger", func(t *testing.T) {
		t.Parallel()
		env := newCustomPolicyEnv(t, nil, &lifecycleLogStore{}, nil)
		_, agentToken := env.enrollHost()
		resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 3}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		stale := sshFailureEvents("prod-1", "203.0.113.70", 3)
		for i := range stale {
			stale[i].ID = fmt.Sprintf("log_stale_%d", i)
			stale[i].Timestamp = time.Now().UTC().Add(-20 * time.Minute)
		}
		var out struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": stale}, agentToken, &out)
		requireStatus(t, resp, http.StatusOK)
		if out.FindingsCreated != 0 {
			t.Fatalf("stale ssh failures created %d findings, want 0", out.FindingsCreated)
		}
	})

	t.Run("duplicate event ids do not trigger", func(t *testing.T) {
		t.Parallel()
		env := newCustomPolicyEnv(t, nil, &lifecycleLogStore{}, nil)
		_, agentToken := env.enrollHost()
		resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 3}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		duplicate := sshFailureEvents("prod-1", "203.0.113.73", 3)
		for i := range duplicate {
			duplicate[i].ID = "log_duplicate_same_id"
			duplicate[i].Timestamp = time.Now().UTC()
		}
		var out struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": duplicate}, agentToken, &out)
		requireStatus(t, resp, http.StatusOK)
		if out.FindingsCreated != 0 {
			t.Fatalf("duplicate ssh event ids created %d findings, want 0", out.FindingsCreated)
		}
	})

	t.Run("historical ip absent from current batch is not re-emitted", func(t *testing.T) {
		t.Parallel()
		ls := &lifecycleLogStore{}
		env := newCustomPolicyEnv(t, nil, ls, nil)
		hostID, agentToken := env.enrollHost()
		resp := env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"ssh_failed_threshold": 3}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		now := time.Now().UTC()
		seeded := make([]models.SecurityLogEvent, 0, 3)
		for i := 0; i < 3; i++ {
			seeded = append(seeded, models.SecurityLogEvent{
				ID: fmt.Sprintf("log_historical_%d", i), WorkspaceID: models.DefaultWorkspaceID, HostID: hostID, Hostname: "prod-1",
				Timestamp: now.Add(-5 * time.Minute), Source: "auth", Category: "ssh_failed",
				Severity: models.SeverityMedium, Actor: "root", SrcIP: "203.0.113.71", Message: "Failed password for root",
			})
		}
		if err := ls.Append(context.Background(), models.DefaultWorkspaceID, seeded); err != nil {
			t.Fatalf("seed historical events: %v", err)
		}
		events := sshFailureEvents("prod-1", "203.0.113.72", 1)
		events[0].ID = "log_current_other_ip"
		events[0].Timestamp = now
		var out struct {
			FindingsCreated int `json:"findings_created"`
		}
		resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": events}, agentToken, &out)
		requireStatus(t, resp, http.StatusOK)
		if out.FindingsCreated != 0 {
			t.Fatalf("historical ip re-emitted %d findings, want 0", out.FindingsCreated)
		}
		if len(ls.recentQueries()) == 0 {
			t.Fatal("expected ssh burst window backfill query")
		}
	})
}

func TestPolicyCustomizationReconcilesPostureFindings(t *testing.T) {
	t.Parallel()
	t.Run("additional_sensitive_ports", func(t *testing.T) {
		env := newTestEnv(t)
		env.setupAdmin()
		hostID, token := env.enrollHost()
		facts := testSnapshotFacts()
		facts.Ports = append(facts.Ports, models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8443, Process: "nginx", Public: true})
		now := time.Now().UTC()
		facts.CollectorReports = map[string]models.CollectorReport{
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: now},
		}
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
		requireStatus(t, resp, http.StatusOK)

		findExposure := func() []models.Finding {
			t.Helper()
			rows, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
				HostID: hostID, Category: models.CategoryExposure, Status: models.FindingStatusOpen,
			})
			if err != nil {
				t.Fatalf("list exposure findings: %v", err)
			}
			var out []models.Finding
			for _, f := range rows {
				if f.Port == 8443 {
					out = append(out, f)
				}
			}
			return out
		}
		for _, f := range findExposure() {
			if f.RuleID == analyzer.RuleExposureSensitive {
				t.Fatalf("port 8443 unexpectedly sensitive before policy update: %+v", f)
			}
		}
		resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"additional_sensitive_ports": []int{8443}}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		for _, f := range findExposure() {
			if f.RuleID == analyzer.RuleExposureSensitive {
				t.Fatalf("policy update reconciled exposure before snapshot ingest: %+v", f)
			}
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
		requireStatus(t, resp, http.StatusOK)
		after := findExposure()
		if len(after) != 1 || after[0].RuleID != analyzer.RuleExposureSensitive || after[0].Severity != models.SeverityCritical || after[0].Port != 8443 {
			t.Fatalf("port 8443 findings after ingest = %+v", after)
		}
	})

	t.Run("cert_warn_days", func(t *testing.T) {
		env := newTestEnv(t)
		env.setupAdmin()
		hostID, token := env.enrollHost()
		facts := testSnapshotFacts()
		now := time.Now().UTC().Truncate(time.Second)
		facts.TLSCerts = []models.TLSCertInfo{{
			Source: "file", Target: "/etc/ssl/prod.pem", Subject: "CN=prod-1", Issuer: "CN=test-ca",
			NotBefore: now.Add(-90 * 24 * time.Hour), NotAfter: now.Add(20 * 24 * time.Hour), DaysRemaining: 20,
		}}
		resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
		requireStatus(t, resp, http.StatusOK)

		findTLSEscaping := func() []models.Finding {
			t.Helper()
			rows, err := env.store.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{
				HostID: hostID, Category: models.CategoryTLS, Status: models.FindingStatusOpen,
			})
			if err != nil {
				t.Fatalf("list tls findings: %v", err)
			}
			var out []models.Finding
			for _, f := range rows {
				if f.RuleID == analyzer.RuleTLSExpiringSoon {
					out = append(out, f)
				}
			}
			return out
		}
		if before := findTLSEscaping(); len(before) != 0 {
			t.Fatalf("tls-expiring-soon unexpectedly present before policy update: %+v", before)
		}
		resp = env.request(http.MethodPatch, "/api/v1/policy", map[string]any{"cert_warn_days": 30}, "", nil)
		requireStatus(t, resp, http.StatusOK)
		if afterUpdate := findTLSEscaping(); len(afterUpdate) != 0 {
			t.Fatalf("policy update reconciled TLS before snapshot ingest: %+v", afterUpdate)
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
		requireStatus(t, resp, http.StatusOK)
		after := findTLSEscaping()
		if len(after) != 1 || after[0].RuleID != analyzer.RuleTLSExpiringSoon || after[0].Severity != models.SeverityMedium {
			t.Fatalf("tls-expiring-soon findings after ingest = %+v", after)
		}
	})
}

func TestPolicyUpdateReconcilesComplianceWithoutTouchingOtherTimestamps(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	ctx := context.Background()
	seededAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	mk := func(id, fp, ruleID string, category models.FindingCategory) models.Finding {
		return models.Finding{
			ID: id, Fingerprint: fp, RuleID: ruleID, Category: category, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: id, FirstSeenAt: seededAt, LastSeenAt: seededAt,
		}
	}
	seeded := []models.Finding{
		mk("fnd_keep_cve", "fp-keep-cve", analyzer.RuleCVEPackage, models.CategoryCVE),
		mk("fnd_keep_fim", "fp-keep-fim", "fim.checksum", models.CategoryFIM),
		mk("fnd_keep_exposure", "fp-keep-exposure", analyzer.RuleExposureSensitive, models.CategoryExposure),
		mk("fnd_keep_tls", "fp-keep-tls", analyzer.RuleTLSExpired, models.CategoryTLS),
	}
	for i := range seeded {
		seeded[i].WorkspaceID = models.DefaultWorkspaceID
		seeded[i].HostID = hostID
		seeded[i].Hostname = "prod-1"
	}
	if _, err := env.store.ReplaceHostFindings(ctx, models.DefaultWorkspaceID, hostID, seeded, seededAt); err != nil {
		t.Fatalf("seed findings: %v", err)
	}

	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"compliance_baseline": models.BaselineFedRAMPHigh,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	rows, err := env.store.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	byID := make(map[string]models.Finding, len(rows))
	complianceOpen := 0
	for _, f := range rows {
		byID[f.ID] = f
		if f.Category == models.CategoryCompliance && f.Status == models.FindingStatusOpen {
			complianceOpen++
		}
	}
	if complianceOpen == 0 {
		t.Fatal("policy update did not reconcile compliance findings")
	}
	for _, id := range []string{"fnd_keep_cve", "fnd_keep_fim", "fnd_keep_exposure", "fnd_keep_tls"} {
		got, ok := byID[id]
		if !ok || got.Status != models.FindingStatusOpen || !got.LastSeenAt.Equal(seededAt) {
			t.Fatalf("finding %s mutated by compliance reconcile: %+v", id, got)
		}
	}
}

func TestAlertChannelIdenticalResubmitReturnsUnchanged(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	const secretA = "first-secret-value-1234"
	const secretB = "other-secret-value-1234"
	body := func(secret string) map[string]any {
		return map[string]any{
			"name": "noop-hook", "type": "webhook", "enabled": true, "min_severity": "high",
			"host_tags": map[string]string{"env": "prod"},
			"config":    map[string]string{"url": "https://example.com/hook", "secret": secret},
		}
	}
	type channelResponse struct {
		Channel   models.AlertChannel `json:"channel"`
		Unchanged bool                `json:"unchanged"`
	}
	var created channelResponse
	resp := env.request(http.MethodPost, "/api/v1/alert-channels", body(secretA), "", &created)
	requireStatus(t, resp, http.StatusOK)
	if created.Channel.ID == "" {
		t.Fatal("alert channel was not created")
	}

	var noop channelResponse
	resp = env.request(http.MethodPut, "/api/v1/alert-channels/"+created.Channel.ID, body(secretA), "", &noop)
	requireStatus(t, resp, http.StatusOK)
	if !noop.Unchanged {
		t.Fatal("identical alert channel resubmit did not return unchanged=true")
	}

	var updated channelResponse
	resp = env.request(http.MethodPut, "/api/v1/alert-channels/"+created.Channel.ID, body(secretB), "", &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.Unchanged {
		t.Fatal("rotated alert channel secret was treated as unchanged")
	}
	stored, err := env.store.GetAlertChannel(context.Background(), models.DefaultWorkspaceID, created.Channel.ID)
	if err != nil {
		t.Fatalf("load alert channel: %v", err)
	}
	if stored.Config["secret"] != secretB {
		t.Fatalf("stored alert channel secret = %q, want rotated secret", stored.Config["secret"])
	}
}
