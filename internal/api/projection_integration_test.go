package api_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type projectionTestEnv struct {
	*casesTestEnv
	hostID     string
	agentToken string
	caseID     string
	caseToken  string
	caseVer    int64
}

func projectionRuntimeFacts(version string, at time.Time) models.SnapshotFacts {
	facts := caseTestFacts(version)
	facts.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 4242, Process: "openssl", Public: true}}
	facts.Firewall = models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow", Rules: []models.FirewallRule{}}
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: version, Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"}}
	facts.Processes = []models.ProcessInfo{{PID: 4242, Comm: "openssl"}}
	facts.LoadedLibraries = []models.LoadedLibrary{{
		PID: 4242, ProcessStart: 100, SONAME: "libssl.so.3", BuildID: "build-projection",
		PackageName: "openssl", Version: version, Architecture: "amd64", Provenance: "dpkg_owner",
	}}
	facts.CollectorReports = map[string]models.CollectorReport{
		"host":             {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
		"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
		"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
		"processes":        {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, StartedAt: at, CollectedAt: at},
	}
	facts.EvidenceEpoch = "epoch-projection-1"
	facts.CollectionMode = models.CollectionModeStandard
	return facts
}

func newProjectionTestEnv(t *testing.T, reg *metrics.Registry) *projectionTestEnv {
	t.Helper()
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(o *api.Options) {
		if reg != nil {
			o.Metrics = reg
		}
	})
	hostID, agentToken := env.enrollNamedHost("case-host")

	wakeSrv, wakeRec := newRequestRecorder(t)
	env.wakeRec = wakeRec
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":              "projection-agent",
		"events":            []string{models.WebhookEventCaseOpened},
		"enabled":           true,
		"min_severity":      "info",
		"cooldown_minutes":  0,
		"max_per_hour":      0,
		"include_mcp_token": true,
		"url":               wakeSrv.URL,
	}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	now := time.Now().UTC()
	facts := projectionRuntimeFacts("3.0.0", now)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at":   now,
		"evidence_epoch": facts.EvidenceEpoch,
		"facts":          facts,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()
	if err := env.logs.Append(context.Background(), models.DefaultWorkspaceID, []models.SecurityLogEvent{{
		ID:          "log_projection_runtime",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "case-host",
		Timestamp:   time.Now().UTC(),
		Source:      "ebpf",
		Category:    "process",
		Severity:    models.SeverityCritical,
		Process:     "openssl",
		Message:     "runtime reverse shell",
		Fields: map[string]string{
			"kind":            "process_exec",
			"rule_id":         analyzer.RuleRuntimeReverseShell,
			"rule_title":      "Reverse shell",
			"comm":            "openssl",
			"pid":             "4242",
			"mitre_technique": "T1059",
		},
	}}); err != nil {
		t.Fatalf("append runtime event: %v", err)
	}

	var caseToken string
	env.processOutboxUntil(t, 8*time.Second, func() bool {
		for _, req := range wakeRec.all() {
			if token := req.header.Get("X-Vulnfrog-MCP-Token"); token != "" {
				caseToken = token
				return true
			}
		}
		return false
	})
	if caseToken == "" {
		t.Fatal("webhook did not deliver a case-scoped token")
	}
	c := env.findPackageCase("", "openssl")
	return &projectionTestEnv{
		casesTestEnv: env,
		hostID:       hostID,
		agentToken:   agentToken,
		caseID:       c.ID,
		caseToken:    caseToken,
		caseVer:      c.Version,
	}
}

func projectionScanRequest() map[string]any {
	report := map[string]any{
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name":  "trivy",
				"rules": []map[string]any{{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}}},
			}},
			"results": []map[string]any{{
				"ruleId":    "CVE-2025-0001",
				"ruleIndex": 0,
				"level":     "error",
				"message":   map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.7\nFixed Version: 3.0.8"},
				"properties": map[string]any{
					"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64",
				},
			}},
		}},
	}
	return map[string]any{
		"format": "trivy-sarif",
		"policy": map[string]any{"fail_on": "high"},
		"report": report,
	}
}

func TestLeafHandlersAuthAndCaseTokenRejection(t *testing.T) {
	t.Parallel()
	env := newProjectionTestEnv(t, nil)
	scanReq := projectionScanRequest()

	resp, raw := env.doJSON(http.MethodPost, "/api/v1/scans/evaluate", scanReq, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if len(raw) == 0 {
		t.Fatal("empty scan evaluate response")
	}
	resp, raw = env.doJSON(http.MethodGet, "/api/v1/crypto/cbom", nil, "", nil)
	requireStatus(t, resp, http.StatusOK)
	if len(raw) == 0 {
		t.Fatal("empty cbom response")
	}

	_, apiKey := createTestAPIKey(t, env.testEnv, "leaf-key", []string{models.PermScansEvaluate, models.PermComplianceExport, models.PermHostsRead})
	resp = env.request(http.MethodPost, "/api/v1/scans/evaluate", scanReq, apiKey, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodGet, "/api/v1/crypto/cbom", nil, apiKey, nil)
	requireStatus(t, resp, http.StatusOK)

	env.createRole(t, models.DefaultWorkspaceID, "leaf-no-perms", []string{models.PermHostsRead})
	noPermClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "leaf-no-perms@example.com", "leaf-no-perms")
	resp, _ = env.rawRequestWithClient(noPermClient, http.MethodPost, "/api/v1/scans/evaluate", scanReq, "")
	requireStatus(t, resp, http.StatusForbidden)
	resp, _ = env.rawRequestWithClient(noPermClient, http.MethodGet, "/api/v1/crypto/cbom", nil, "")
	requireStatus(t, resp, http.StatusForbidden)

	env.createRole(t, models.DefaultWorkspaceID, "leaf-export-only", []string{models.PermComplianceExport})
	exportOnlyClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "leaf-export-only@example.com", "leaf-export-only")
	resp, _ = env.rawRequestWithClient(exportOnlyClient, http.MethodGet, "/api/v1/crypto/cbom", nil, "")
	requireStatus(t, resp, http.StatusForbidden)

	resp, _ = env.doJSON(http.MethodPost, "/api/v1/scans/evaluate", scanReq, env.caseToken, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp, _ = env.doJSON(http.MethodGet, "/api/v1/crypto/cbom", nil, env.caseToken, nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestRuntimeRedactedProjectionAndMetrics(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	env := newProjectionTestEnv(t, reg)

	env.createRole(t, models.DefaultWorkspaceID, "projection-no-runtime", []string{models.PermHostsRead, models.PermFindingsRead})
	noRuntimeClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "no-runtime@example.com", "projection-no-runtime")
	env.createRole(t, models.DefaultWorkspaceID, "projection-runtime", []string{models.PermHostsRead, models.PermFindingsRead, models.PermRuntimeRead})
	runtimeClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "runtime@example.com", "projection-runtime")

	resp, noRuntimeTriage := env.rawRequestWithClient(noRuntimeClient, http.MethodPost, "/api/v1/triage", map[string]any{"package": "openssl"}, "")
	requireStatus(t, resp, http.StatusOK)
	resp, runtimeTriage := env.rawRequestWithClient(runtimeClient, http.MethodPost, "/api/v1/triage", map[string]any{"package": "openssl"}, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Equal(bytes.TrimSpace(noRuntimeTriage), bytes.TrimSpace(runtimeTriage)) {
		t.Fatalf("triage was not runtime-projected: %s", runtimeTriage)
	}
	if strings.Contains(string(noRuntimeTriage), "verified_loaded_library") {
		t.Fatalf("no-runtime triage leaked loaded library evidence: %s", noRuntimeTriage)
	}
	if !strings.Contains(string(runtimeTriage), "verified_loaded_library") {
		t.Fatalf("runtime triage missing loaded library reachability: %s", runtimeTriage)
	}
	var noRuntimeTriageOut struct {
		Hosts []models.TriageHostResult `json:"hosts"`
	}
	if err := json.Unmarshal(noRuntimeTriage, &noRuntimeTriageOut); err != nil {
		t.Fatalf("decode no-runtime triage: %v: %s", err, noRuntimeTriage)
	}
	var noRuntimeTriageDecisions []*models.ReachabilityDecision
	for i := range noRuntimeTriageOut.Hosts {
		noRuntimeTriageDecisions = append(noRuntimeTriageDecisions, noRuntimeTriageOut.Hosts[i].Reachability)
	}
	assertReachabilityUnknown(t, "no-runtime triage", noRuntimeTriageDecisions)

	resp, noRuntimePaths := env.rawRequestWithClient(noRuntimeClient, http.MethodGet, "/api/v1/attack-paths", nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, runtimePaths := env.rawRequestWithClient(runtimeClient, http.MethodGet, "/api/v1/attack-paths", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Equal(bytes.TrimSpace(noRuntimePaths), bytes.TrimSpace(runtimePaths)) {
		t.Fatalf("attack paths were not runtime-projected: %s", runtimePaths)
	}
	if strings.Contains(string(noRuntimePaths), "runtime_signal") || strings.Contains(string(noRuntimePaths), analyzer.RuleRuntimeReverseShell) {
		t.Fatalf("no-runtime attack paths leaked runtime signal: %s", noRuntimePaths)
	}
	if !strings.Contains(string(runtimePaths), "runtime_signal") || !strings.Contains(string(runtimePaths), analyzer.RuleRuntimeReverseShell) {
		t.Fatalf("runtime attack paths missing runtime signal: %s", runtimePaths)
	}
	var noRuntimePathsOut models.AttackPathsResponse
	if err := json.Unmarshal(noRuntimePaths, &noRuntimePathsOut); err != nil {
		t.Fatalf("decode no-runtime attack paths: %v: %s", err, noRuntimePaths)
	}
	var noRuntimePathDecisions []*models.ReachabilityDecision
	for i := range noRuntimePathsOut.Paths {
		noRuntimePathDecisions = append(noRuntimePathDecisions, noRuntimePathsOut.Paths[i].Reachability)
	}
	assertReachabilityUnknown(t, "no-runtime attack paths", noRuntimePathDecisions)

	resp, noRuntimeRisk := env.rawRequestWithClient(noRuntimeClient, http.MethodGet, "/api/v1/hosts/"+env.hostID+"/risk-graph", nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, runtimeRisk := env.rawRequestWithClient(runtimeClient, http.MethodGet, "/api/v1/hosts/"+env.hostID+"/risk-graph", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if bytes.Equal(bytes.TrimSpace(noRuntimeRisk), bytes.TrimSpace(runtimeRisk)) {
		t.Fatalf("risk graph was not runtime-projected: %s", runtimeRisk)
	}
	if strings.Contains(string(noRuntimeRisk), "runtime_signal") || strings.Contains(string(noRuntimeRisk), analyzer.RuleRuntimeReverseShell) {
		t.Fatalf("no-runtime risk graph leaked runtime signal: %s", noRuntimeRisk)
	}
	if !strings.Contains(string(runtimeRisk), "runtime_signal") {
		t.Fatalf("runtime risk graph missing runtime signal: %s", runtimeRisk)
	}
	var noRuntimeRiskOut models.HostRiskExplanation
	if err := json.Unmarshal(noRuntimeRisk, &noRuntimeRiskOut); err != nil {
		t.Fatalf("decode no-runtime risk graph: %v: %s", err, noRuntimeRisk)
	}
	var noRuntimeRiskDecisions []*models.ReachabilityDecision
	for i := range noRuntimeRiskOut.AttackPaths {
		noRuntimeRiskDecisions = append(noRuntimeRiskDecisions, noRuntimeRiskOut.AttackPaths[i].Reachability)
	}
	assertReachabilityUnknown(t, "no-runtime risk graph", noRuntimeRiskDecisions)

	resp, noRuntimeCaseRaw := env.rawRequestWithClient(noRuntimeClient, http.MethodGet, "/api/v1/cases/"+env.caseID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, runtimeCaseRaw := env.rawRequestWithClient(runtimeClient, http.MethodGet, "/api/v1/cases/"+env.caseID, nil, "")
	requireStatus(t, resp, http.StatusOK)
	var noRuntimeCase, runtimeCase struct {
		AttackPaths []models.AttackPath `json:"attack_paths"`
	}
	if err := json.Unmarshal(noRuntimeCaseRaw, &noRuntimeCase); err != nil {
		t.Fatalf("decode no-runtime case: %v: %s", err, noRuntimeCaseRaw)
	}
	if err := json.Unmarshal(runtimeCaseRaw, &runtimeCase); err != nil {
		t.Fatalf("decode runtime case: %v: %s", err, runtimeCaseRaw)
	}
	if len(runtimeCase.AttackPaths) == 0 {
		t.Fatalf("runtime case missing attack paths: %s", runtimeCaseRaw)
	}
	noRuntimePathsJSON, _ := json.Marshal(noRuntimeCase.AttackPaths)
	runtimePathsJSON, _ := json.Marshal(runtimeCase.AttackPaths)
	if bytes.Equal(noRuntimePathsJSON, runtimePathsJSON) {
		t.Fatalf("case attack paths were not runtime-projected: %s", runtimeCaseRaw)
	}
	for _, path := range noRuntimeCase.AttackPaths {
		if path.Reachability != nil && len(path.Reachability.EvidenceHashes) > 0 {
			t.Fatalf("no-runtime case leaked reachability evidence hashes: %+v", path.Reachability)
		}
	}

	scanResp, scanRaw := env.doJSON(http.MethodPost, "/api/v1/scans/evaluate", projectionScanRequest(), "", nil)
	requireStatus(t, scanResp, http.StatusOK)
	var scanOut struct {
		Decision string `json:"decision"`
	}
	if err := json.Unmarshal(scanRaw, &scanOut); err != nil {
		t.Fatalf("decode scan response: %v: %s", err, scanRaw)
	}
	if scanOut.Decision == "" {
		t.Fatalf("scan response missing decision: %s", scanRaw)
	}
	if got := metricSample(t, reg, `vulnfrog_external_scans_total{outcome="`+scanOut.Decision+`"}`); got < 1 {
		t.Fatalf("external scan decision metric = %v, want >= 1", got)
	}
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/scans/evaluate", map[string]any{"format": "bogus"}, "", nil)
	requireStatus(t, resp, http.StatusUnprocessableEntity)
	if got := metricSample(t, reg, `vulnfrog_external_scans_total{outcome="error"}`); got < 1 {
		t.Fatalf("external scan error metric = %v, want >= 1", got)
	}

	if got := metricSample(t, reg, `vulnfrog_snapshots_total{outcome="accepted"}`); got < 1 {
		t.Fatalf("accepted snapshot metric = %v, want >= 1", got)
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": map[string]any{"evidence_epoch": strings.Repeat("x", models.MaxEvidenceEpochLen+1)},
	}, env.agentToken, nil)
	requireStatus(t, resp, http.StatusBadRequest)
	if got := metricSample(t, reg, `vulnfrog_snapshots_total{outcome="rejected"}`); got < 1 {
		t.Fatalf("rejected snapshot metric = %v, want >= 1", got)
	}
	if got := metricSample(t, reg, `vulnfrog_collector_reports_total{collector="packages",status="complete"}`); got < 1 {
		t.Fatalf("packages collector metric = %v, want >= 1", got)
	}
	if got := metricSample(t, reg, `vulnfrog_collector_reports_total{collector="loaded_libraries",status="complete"}`); got < 1 {
		t.Fatalf("loaded_libraries collector metric = %v, want >= 1", got)
	}
	if got := metricPrefixSum(t, reg, "vulnfrog_reachability_total{"); got < 1 {
		t.Fatalf("reachability metrics total = %v, want >= 1", got)
	}

	changeBody := map[string]any{
		"phase":                 "proposed",
		"kind":                  "commit",
		"repository_ref":        "github.com/acme/app",
		"change_ref":            "refs/heads/fix-projection",
		"commit_digest":         "sha1:" + strings.Repeat("c", 40),
		"artifact_digest":       "sha256:" + strings.Repeat("d", 64),
		"expected_case_version": env.caseVer,
	}
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+env.caseID+"/changes", changeBody, "", map[string]string{"Idempotency-Key": "projection-proposed"})
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+env.caseID+"/changes", changeBody, "", map[string]string{"Idempotency-Key": "projection-proposed"})
	requireStatus(t, resp, http.StatusOK)
	if got := metricSample(t, reg, `vulnfrog_case_transitions_total{state="change_proposed"}`); got != 1 {
		t.Fatalf("case transition metric = %v, want 1 (idempotent replay must not increment)", got)
	}
}

func assertReachabilityUnknown(t *testing.T, label string, decisions []*models.ReachabilityDecision) {
	t.Helper()
	found := false
	for _, decision := range decisions {
		if decision == nil {
			continue
		}
		found = true
		if decision.State == models.NotObserved {
			t.Fatalf("%s returned not_observed reachability: %+v", label, *decision)
		}
		if decision.State != models.Unknown {
			t.Fatalf("%s reachability state = %q, want unknown: %+v", label, decision.State, *decision)
		}
	}
	if !found {
		t.Fatalf("%s returned no reachability decisions", label)
	}
}

func TestAttackPathsLimitPreservesProjectedTotals(t *testing.T) {
	t.Parallel()
	env := newProjectionTestEnv(t, nil)

	env.createRole(t, models.DefaultWorkspaceID, "paths-no-runtime", []string{models.PermHostsRead, models.PermFindingsRead})
	noRuntimeClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "paths-no-runtime@example.com", "paths-no-runtime")

	_, secondAgentToken := env.enrollNamedHost("second-host")
	now := time.Now().UTC()
	facts := projectionRuntimeFacts("3.0.0", now)
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at":   now,
		"evidence_epoch": facts.EvidenceEpoch,
		"facts":          facts,
	}, secondAgentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	resp, raw := env.rawRequestWithClient(noRuntimeClient, http.MethodGet, "/api/v1/attack-paths?limit=1", nil, "")
	requireStatus(t, resp, http.StatusOK)
	var out models.AttackPathsResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode limited attack paths: %v: %s", err, raw)
	}
	if out.TotalPaths <= 1 {
		t.Fatalf("total_paths = %d, want > 1 across all authorized paths: %s", out.TotalPaths, raw)
	}
	if len(out.Paths) != 1 {
		t.Fatalf("len(paths) = %d, want 1: %s", len(out.Paths), raw)
	}
	if out.Paths[0].Reachability != nil && out.Paths[0].Reachability.State == models.NotObserved {
		t.Fatalf("limited no-runtime attack path returned not_observed: %+v", out.Paths[0].Reachability)
	}
}

func TestAnalysisQueueDepthMetricAcrossWorkspaces(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	env := newCasesTestEnvWithStoreWrapper(t, nil, func(o *api.Options) {
		o.Metrics = reg
		o.DisableAnalysisWorkers = true
	})
	_, agentTokenA := env.enrollNamedHost("queue-host-a")

	wsB := env.createWorkspace(t, "Queue Team", "queue-team")
	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": "queue-b"}, "", wsB, &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	var enrollResp struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "queue-host-b",
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.6"},
	}, "", &enrollResp)
	requireStatus(t, resp, http.StatusOK)
	agentTokenB := enrollResp.AgentToken

	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": caseTestFacts("3.0.0")}, agentTokenA, nil)
	requireStatus(t, resp, http.StatusAccepted)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": caseTestFacts("3.0.0")}, agentTokenB, nil)
	requireStatus(t, resp, http.StatusAccepted)
	if got := metricSample(t, reg, "vulnfrog_analysis_queue_depth"); got != 2 {
		t.Fatalf("analysis queue depth = %v, want 2 across workspaces", got)
	}

	if _, err := env.store.LeaseAnalysisJob(context.Background(), time.Now().UTC(), time.Minute); err != nil {
		t.Fatalf("lease analysis job: %v", err)
	}
	_, agentTokenC := env.enrollNamedHost("queue-host-c")
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot?async=1", map[string]any{"facts": caseTestFacts("3.0.0")}, agentTokenC, nil)
	requireStatus(t, resp, http.StatusAccepted)
	if got := metricSample(t, reg, "vulnfrog_analysis_queue_depth"); got != 3 {
		t.Fatalf("analysis queue depth = %v, want 3 (pending + running across workspaces)", got)
	}
}

func complianceScoreFacts(now time.Time) models.SnapshotFacts {
	facts := projectionRuntimeFacts("3.0.0", now)
	facts.Compliance = &models.CompliancePosture{
		FIPSEnabled:        true,
		AuditdActive:       true,
		AuditRuleCount:     10,
		MACFramework:       "apparmor",
		MACMode:            "enforcing",
		TimeSyncActive:     true,
		AutoUpdatesEnabled: true,
		FapolicydMode:      "enforcing",
		FapolicydIntegrity: "sha256",
		ExtraUID0Accounts:  []string{"root", "backdoor"},
	}
	return facts
}

func pathScores(paths []models.AttackPath) map[string]int {
	out := make(map[string]int, len(paths))
	for _, path := range paths {
		out[path.ID] = path.Score
	}
	return out
}

func assertHiddenComplianceScoreDelta(t *testing.T, label string, without, with []models.AttackPath) {
	t.Helper()
	if len(without) == 0 {
		t.Fatalf("%s returned no attack paths", label)
	}
	noScores := pathScores(without)
	withScores := pathScores(with)
	for id, base := range noScores {
		got, ok := withScores[id]
		if !ok {
			t.Fatalf("%s compliance-authorized response missing path %s", label, id)
		}
		if got != base+10 {
			t.Fatalf("%s path %s score with compliance:read = %d, want %d (+10 hidden compliance amplifier)", label, id, got, base+10)
		}
	}
}

func TestHiddenComplianceDoesNotAffectGraphScoresAndRiskGraphRequiresFindingsRead(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("compliance-score-host")
	now := time.Now().UTC()
	facts := complianceScoreFacts(now)
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"collected_at":   now,
		"evidence_epoch": facts.EvidenceEpoch,
		"facts":          facts,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	env.createRole(t, models.DefaultWorkspaceID, "proj-no-compliance", []string{models.PermHostsRead, models.PermFindingsRead})
	noComplianceClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "no-compliance@example.com", "proj-no-compliance")
	env.createRole(t, models.DefaultWorkspaceID, "proj-with-compliance", []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead})
	complianceClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "with-compliance@example.com", "proj-with-compliance")
	env.createRole(t, models.DefaultWorkspaceID, "proj-hosts-only", []string{models.PermHostsRead})
	hostsOnlyClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "hosts-only@example.com", "proj-hosts-only")

	resp, _ = env.rawRequestWithClient(hostsOnlyClient, http.MethodGet, "/api/v1/hosts/"+hostID+"/risk-graph", nil, "")
	requireStatus(t, resp, http.StatusForbidden)

	resp, noCompRiskRaw := env.rawRequestWithClient(noComplianceClient, http.MethodGet, "/api/v1/hosts/"+hostID+"/risk-graph", nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, compRiskRaw := env.rawRequestWithClient(complianceClient, http.MethodGet, "/api/v1/hosts/"+hostID+"/risk-graph", nil, "")
	requireStatus(t, resp, http.StatusOK)
	var noCompRisk, compRisk models.HostRiskExplanation
	if err := json.Unmarshal(noCompRiskRaw, &noCompRisk); err != nil {
		t.Fatalf("decode no-compliance risk graph: %v: %s", err, noCompRiskRaw)
	}
	if err := json.Unmarshal(compRiskRaw, &compRisk); err != nil {
		t.Fatalf("decode compliance risk graph: %v: %s", err, compRiskRaw)
	}
	assertHiddenComplianceScoreDelta(t, "risk-graph", noCompRisk.AttackPaths, compRisk.AttackPaths)

	resp, noCompPathsRaw := env.rawRequestWithClient(noComplianceClient, http.MethodGet, "/api/v1/attack-paths", nil, "")
	requireStatus(t, resp, http.StatusOK)
	resp, compPathsRaw := env.rawRequestWithClient(complianceClient, http.MethodGet, "/api/v1/attack-paths", nil, "")
	requireStatus(t, resp, http.StatusOK)
	var noCompPaths, compPaths models.AttackPathsResponse
	if err := json.Unmarshal(noCompPathsRaw, &noCompPaths); err != nil {
		t.Fatalf("decode no-compliance attack paths: %v: %s", err, noCompPathsRaw)
	}
	if err := json.Unmarshal(compPathsRaw, &compPaths); err != nil {
		t.Fatalf("decode compliance attack paths: %v: %s", err, compPathsRaw)
	}
	assertHiddenComplianceScoreDelta(t, "attack-paths", noCompPaths.Paths, compPaths.Paths)
}

func metricSample(t *testing.T, reg *metrics.Registry, sample string) float64 {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.Write(bufio.NewWriter(&buf)); err != nil {
		t.Fatalf("write metrics: %v", err)
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == sample {
			v, err := strconv.ParseFloat(fields[1], 64)
			if err != nil {
				t.Fatalf("parse metric %q: %v", sample, err)
			}
			return v
		}
	}
	return 0
}

func metricPrefixSum(t *testing.T, reg *metrics.Registry, prefix string) float64 {
	t.Helper()
	var buf bytes.Buffer
	if err := reg.Write(bufio.NewWriter(&buf)); err != nil {
		t.Fatalf("write metrics: %v", err)
	}
	var total float64
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.HasPrefix(fields[0], prefix) {
			v, err := strconv.ParseFloat(fields[1], 64)
			if err != nil {
				t.Fatalf("parse metric line %q: %v", line, err)
			}
			total += v
		}
	}
	return total
}
