package api_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func newAirgapTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	server := api.NewServer(api.Options{Store: st, Auth: a, AirgapMode: true, AllowHTTPBootstrap: true})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &testEnv{t: t, server: ts, client: &http.Client{Jar: jar}, store: st, auth: a}
}

func testCompliancePosture() models.CompliancePosture {
	aslr := 0
	return models.CompliancePosture{
		FIPSEnabled:        false,
		CryptoPolicy:       "DEFAULT:NO-FIPS",
		AuditdActive:       false,
		MACFramework:       "none",
		MACMode:            "disabled",
		Sysctls:            models.SysctlHardening{ASLR: &aslr},
		TimeSyncActive:     false,
		AutoUpdatesEnabled: false,
	}
}

func ingestComplianceSnapshot(t *testing.T, env *testEnv, token string, posture models.CompliancePosture) {
	t.Helper()
	facts := testSnapshotFacts()
	facts.Compliance = &posture
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": facts}, token, nil)
	requireStatus(t, resp, http.StatusOK)
}

func seedOtherWorkspace(t *testing.T, env *testEnv) {
	t.Helper()
	ctx := context.Background()
	const workspaceID = "ws_other"
	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: workspaceID, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	now := time.Now().UTC()
	host := models.Host{
		ID:              "hst_other",
		WorkspaceID:     workspaceID,
		Hostname:        "other-host",
		Status:          models.HostStatusOnline,
		PostureScore:    50,
		LastHeartbeatAt: now,
		CreatedAt:       now,
	}
	if err := env.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("seed other host: %v", err)
	}
	posture := testCompliancePosture()
	snap := models.Snapshot{
		ID:          "snp_other",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		CreatedAt:   now,
		Facts:       models.SnapshotFacts{Compliance: &posture},
	}
	if err := env.store.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("seed other snapshot: %v", err)
	}
	finding := models.Finding{
		ID:          "fnd_other",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		SnapshotID:  snap.ID,
		Fingerprint: "fp-other-leak",
		RuleID:      "other-rule",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Other workspace exposure",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.ReplaceHostFindings(ctx, workspaceID, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("seed other findings: %v", err)
	}
}

func TestHealthReportsFIPSAndAirgapBooleans(t *testing.T) {
	t.Parallel()
	type health struct {
		Status            string `json:"status"`
		FIPSBuild         bool   `json:"fips_build"`
		FIPSEnabled       bool   `json:"fips_enabled"`
		FIPSEnforced      bool   `json:"fips_enforced"`
		FIPSModuleVersion string `json:"fips_module_version"`
		AirgapMode        bool   `json:"airgap_mode"`
	}

	checkFIPS := func(t *testing.T, got health) {
		t.Helper()
		if got.FIPSBuild != version.IsFIPS() {
			t.Fatalf("fips_build = %t, want %t", got.FIPSBuild, version.IsFIPS())
		}
		if got.FIPSEnabled != version.FIPSEnabled() {
			t.Fatalf("fips_enabled = %t, want %t", got.FIPSEnabled, version.FIPSEnabled())
		}
		if got.FIPSEnforced != version.FIPSEnforced() {
			t.Fatalf("fips_enforced = %t, want %t", got.FIPSEnforced, version.FIPSEnforced())
		}
		if got.FIPSModuleVersion != version.FIPSModuleVersion() {
			t.Fatalf("fips_module_version = %q, want %q", got.FIPSModuleVersion, version.FIPSModuleVersion())
		}
	}

	env := newTestEnv(t)
	var got health
	resp := env.request(http.MethodGet, "/api/v1/health", nil, "", &got)
	requireStatus(t, resp, http.StatusOK)
	if got.Status != "ok" || got.FIPSBuild != version.IsFIPS() || got.AirgapMode {
		t.Fatalf("unexpected health response: %+v", got)
	}
	checkFIPS(t, got)

	airgap := newAirgapTestEnv(t)
	var hardened health
	resp = airgap.request(http.MethodGet, "/api/v1/health", nil, "", &hardened)
	requireStatus(t, resp, http.StatusOK)
	if !hardened.AirgapMode || hardened.FIPSBuild != version.IsFIPS() {
		t.Fatalf("unexpected airgap health response: %+v", hardened)
	}
	checkFIPS(t, hardened)
}

func TestComplianceSummaryEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())
	seedOtherWorkspace(t, env)

	var summary models.ComplianceSummary
	resp := env.request(http.MethodGet, "/api/v1/compliance/summary", nil, "", &summary)
	requireStatus(t, resp, http.StatusOK)

	if summary.Baseline != models.BaselineStandard {
		t.Fatalf("baseline = %q, want %q", summary.Baseline, models.BaselineStandard)
	}
	if summary.TotalHosts != 1 || len(summary.HostMatrix) != 1 {
		t.Fatalf("workspace isolation failed, hosts=%d matrix=%d", summary.TotalHosts, len(summary.HostMatrix))
	}
	row := summary.HostMatrix[0]
	if row.HostID != hostID || !row.Collected || row.FIPSEnabled {
		t.Fatalf("unexpected host matrix row: %+v", row)
	}
	if row.TotalChecks != 6 || row.PassCount != 0 {
		t.Fatalf("unexpected host matrix checks: %+v", row)
	}
	families := make([]string, 0, len(summary.ControlFamilies))
	for _, family := range summary.ControlFamilies {
		families = append(families, family.Family)
	}
	if strings.Join(families, ",") != "AC,AU,CM,IA,RA,SC,SI" {
		t.Fatalf("unexpected control families: %v", families)
	}
	if summary.SLA.TotalOpen == 0 || len(summary.SLAItems) == 0 {
		t.Fatalf("expected SLA findings: %+v", summary.SLA)
	}
	if summary.SLA.TotalOpen != len(summary.SLAItems) {
		t.Fatalf("SLA total %d does not match items %d", summary.SLA.TotalOpen, len(summary.SLAItems))
	}
	for _, item := range summary.SLAItems {
		if item.Hostname == "other-host" {
			t.Fatalf("other workspace finding leaked into SLA items: %+v", item)
		}
		if len(item.Controls) == 0 || item.SLADays <= 0 || item.SLAStatus == "" {
			t.Fatalf("unexpected SLA item: %+v", item)
		}
	}

	anon := &http.Client{}
	resp, _ = env.rawRequestWithClient(anon, http.MethodGet, "/api/v1/compliance/summary", nil, "")
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestCompliancePOAMCSVEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	var listing struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	var target models.Finding
	for _, finding := range listing.Findings {
		if finding.Status == models.FindingStatusOpen && finding.SLADays > 0 {
			target = finding
			break
		}
	}
	if target.Fingerprint == "" {
		t.Fatal("expected an SLA-eligible finding to suppress")
	}

	const rationale = "compensating control verified by auditor"
	resp = env.request(http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint": target.Fingerprint,
		"reason":      rationale,
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp, body := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != "text/csv; charset=utf-8" {
		t.Fatalf("content type = %q", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="vulnfrog-poam.csv"` {
		t.Fatalf("content disposition = %q", got)
	}

	records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	wantHeader := "POA&M ID,Controls,Weakness Name,Asset Identifier,Severity,KEV,Original Detection Date,Scheduled Completion Date,SLA Status,Status,Remediation Plan,Deviation Rationale"
	if len(records) == 0 || strings.Join(records[0], ",") != wantHeader {
		t.Fatalf("unexpected csv header: %v", records[0])
	}

	poamID := "POAM-" + strings.ToUpper(target.Fingerprint)
	if len(target.Fingerprint) > 8 {
		poamID = "POAM-" + strings.ToUpper(target.Fingerprint[:8])
	}
	found := false
	for _, record := range records[1:] {
		if record[0] != poamID {
			continue
		}
		found = true
		if record[11] != rationale {
			t.Fatalf("deviation rationale = %q, want %q", record[11], rationale)
		}
		if record[9] != string(models.FindingStatusSuppressed) {
			t.Fatalf("suppressed row status = %q", record[9])
		}
	}
	if !found {
		t.Fatalf("suppressed finding %s missing from POA&M", poamID)
	}
}

func TestComplianceOSCALEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	resp, body := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type = %q", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="vulnfrog-oscal-assessment-results.json"` {
		t.Fatalf("content disposition = %q", got)
	}

	var doc struct {
		AssessmentResults struct {
			UUID     string `json:"uuid"`
			Metadata struct {
				OSCALVersion string `json:"oscal-version"`
			} `json:"metadata"`
			Results []json.RawMessage `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode oscal: %v", err)
	}
	if doc.AssessmentResults.UUID == "" {
		t.Fatal("oscal assessment-results missing uuid")
	}
	if doc.AssessmentResults.Metadata.OSCALVersion != "1.1.2" {
		t.Fatalf("oscal version = %q", doc.AssessmentResults.Metadata.OSCALVersion)
	}
	if len(doc.AssessmentResults.Results) == 0 {
		t.Fatal("oscal assessment-results missing results")
	}
}

func oscalObservationCount(t *testing.T, body []byte) int {
	t.Helper()
	var doc struct {
		AssessmentResults struct {
			Results []struct {
				Observations []json.RawMessage `json:"observations"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode oscal: %v", err)
	}
	count := 0
	for _, result := range doc.AssessmentResults.Results {
		count += len(result.Observations)
	}
	return count
}

func TestComplianceExportPermissionBoundaries(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()
	ingestComplianceSnapshot(t, env, agentToken, testCompliancePosture())

	var listing struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	var complianceFinding, visibleFinding models.Finding
	for _, finding := range listing.Findings {
		if finding.Status != models.FindingStatusOpen || finding.SLADays <= 0 {
			continue
		}
		if finding.Category == models.CategoryCompliance && complianceFinding.ID == "" {
			complianceFinding = finding
			continue
		}
		switch finding.Category {
		case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH,
			models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS:
			if visibleFinding.ID == "" {
				visibleFinding = finding
			}
		}
	}
	if complianceFinding.ID == "" || visibleFinding.ID == "" {
		t.Fatalf("missing fixture findings: compliance=%+v visible=%+v", complianceFinding, visibleFinding)
	}

	_, exportOnly := createTestAPIKey(t, env, "compliance-export-only", []string{models.PermComplianceExport})

	csvHasCell := func(rows [][]string, want string) bool {
		for _, row := range rows {
			for _, cell := range row {
				if strings.Contains(cell, want) {
					return true
				}
			}
		}
		return false
	}
	var jsonHasString func(v any, want string) bool
	jsonHasString = func(v any, want string) bool {
		switch x := v.(type) {
		case string:
			return strings.Contains(x, want)
		case []any:
			for _, item := range x {
				if jsonHasString(item, want) {
					return true
				}
			}
		case map[string]any:
			for _, item := range x {
				if jsonHasString(item, want) {
					return true
				}
			}
		}
		return false
	}
	oscalHasString := func(body []byte, want string) bool {
		var parsed any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("decode oscal: %v", err)
		}
		return jsonHasString(parsed, want)
	}

	resp, csvBody := env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv", nil, exportOnly)
	requireStatus(t, resp, http.StatusOK)
	records, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse default POA&M: %v", err)
	}
	if len(records) <= 1 || !csvHasCell(records, visibleFinding.Title) {
		t.Fatalf("default POA&M for compliance:export-only missing findings rows: %s", csvBody)
	}

	resp, oscalBody := env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json", nil, exportOnly)
	requireStatus(t, resp, http.StatusOK)
	if count := oscalObservationCount(t, oscalBody); count == 0 {
		t.Fatalf("default OSCAL for compliance:export-only missing findings: %s", oscalBody)
	}
	if !oscalHasString(oscalBody, visibleFinding.Title) {
		t.Fatalf("default OSCAL for compliance:export-only missing visible finding %q", visibleFinding.Title)
	}

	for _, path := range []string{
		"/api/v1/compliance/poam.csv?include_verified=true",
		"/api/v1/compliance/oscal.json?include_verified=true",
	} {
		resp, body := env.rawRequest(http.MethodGet, path, nil, exportOnly)
		requireStatus(t, resp, http.StatusForbidden)
		if !bytes.Contains(body, []byte(models.PermFindingsRead)) {
			t.Fatalf("%s forbidden response missing %s: %s", path, models.PermFindingsRead, body)
		}
	}

	_, exportFindings := createTestAPIKey(t, env, "compliance-export-findings", []string{
		models.PermComplianceExport, models.PermFindingsRead,
	})
	resp, csvBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, exportFindings)
	requireStatus(t, resp, http.StatusOK)
	projectedRecords, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse projected POA&M: %v", err)
	}
	if !csvHasCell(projectedRecords, visibleFinding.Title) {
		t.Fatalf("projected POA&M missing visible finding %q: %s", visibleFinding.Title, csvBody)
	}
	for _, forbidden := range []string{complianceFinding.ID, complianceFinding.Fingerprint, complianceFinding.Title} {
		if csvHasCell(projectedRecords, forbidden) {
			t.Fatalf("projected POA&M leaked hidden compliance finding %q: %s", forbidden, csvBody)
		}
	}

	resp, oscalBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, exportFindings)
	requireStatus(t, resp, http.StatusOK)
	if !oscalHasString(oscalBody, visibleFinding.Title) {
		t.Fatalf("projected OSCAL missing visible finding %q: %s", visibleFinding.Title, oscalBody)
	}
	for _, forbidden := range []string{complianceFinding.ID, complianceFinding.Fingerprint, complianceFinding.Title} {
		if oscalHasString(oscalBody, forbidden) {
			t.Fatalf("projected OSCAL leaked hidden compliance finding %q: %s", forbidden, oscalBody)
		}
	}

	_, exportCompliance := createTestAPIKey(t, env, "compliance-export-full", []string{
		models.PermComplianceExport, models.PermFindingsRead, models.PermComplianceRead,
	})
	resp, csvBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, exportCompliance)
	requireStatus(t, resp, http.StatusOK)
	fullRecords, err := csv.NewReader(bytes.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatalf("parse compliance-authorized POA&M: %v", err)
	}
	if !csvHasCell(fullRecords, complianceFinding.Title) {
		t.Fatalf("compliance-authorized POA&M missing compliance finding %q: %s", complianceFinding.Title, csvBody)
	}
	resp, oscalBody = env.rawRequest(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, exportCompliance)
	requireStatus(t, resp, http.StatusOK)
	if !oscalHasString(oscalBody, complianceFinding.Title) {
		t.Fatalf("compliance-authorized OSCAL missing compliance finding %q: %s", complianceFinding.Title, oscalBody)
	}
}

func TestComplianceIncludeVerifiedClosureProjection(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	hostID, agentToken := env.enrollNamedHost("compliance-closure-host")
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	c := env.findPackageCase("", "openssl")
	resp, _ = env.doJSON(http.MethodPost, "/api/v1/cases/"+c.ID+"/changes", caseDeployChangeBody(c.Version), "", map[string]string{"Idempotency-Key": "compliance-closure-deploy"})
	requireStatus(t, resp, http.StatusOK)
	var hb struct {
		EvidenceEpoch string `json:"evidence_epoch"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{"agent_version": "0.1.0"}, agentToken, &hb)
	requireStatus(t, resp, http.StatusOK)
	startedAt := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	collectedAt := time.Now().UTC()
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", freshSnapshotBody("3.0.1", hb.EvidenceEpoch, startedAt, collectedAt), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	env.srv.WaitBackground()

	proofs, err := env.store.ListCaseProofs(context.Background(), models.DefaultWorkspaceID, c.ID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("proofs = %+v, err=%v, want 1 closure proof", proofs, err)
	}
	payloadHash := "sha256:" + proofs[0].PayloadHashHex

	now := time.Now().UTC()
	hidden := models.Finding{
		ID:          "fnd_closure_hidden_compliance",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		Hostname:    "compliance-closure-host",
		Fingerprint: "fp-closure-hidden-compliance-0001",
		RuleID:      analyzer.RuleComplianceFIPSDisabled,
		Category:    models.CategoryCompliance,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Hidden closure compliance finding",
		Description: "Restricted compliance export member",
		Evidence:    map[string]any{"package": "openssl", "ecosystem": "Ubuntu", "manager": "apt"},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := env.store.UpsertFindings(context.Background(), models.DefaultWorkspaceID, hostID, []models.Finding{hidden}, now); err != nil {
		t.Fatalf("insert hidden compliance finding: %v", err)
	}

	_, projected := createTestAPIKey(t, env.testEnv, "closure-projected", []string{
		models.PermComplianceExport, models.PermFindingsRead,
	})
	resp, raw := env.doJSON(http.MethodGet, "/api/v1/compliance/poam.csv?include_verified=true", nil, projected, nil)
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Contains(raw, []byte(c.ID)) || !bytes.Contains(raw, []byte(payloadHash)) {
		t.Fatalf("projected POA&M missing verified closure: %s", raw)
	}
	for _, forbidden := range []string{hidden.ID, hidden.Fingerprint, hidden.Title} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("projected POA&M leaked hidden compliance closure %q: %s", forbidden, raw)
		}
	}
	resp, raw = env.doJSON(http.MethodGet, "/api/v1/compliance/oscal.json?include_verified=true", nil, projected, nil)
	requireStatus(t, resp, http.StatusOK)
	if !bytes.Contains(raw, []byte(c.ID)) || !bytes.Contains(raw, []byte(payloadHash)) {
		t.Fatalf("projected OSCAL missing verified closure: %s", raw)
	}
	for _, forbidden := range []string{hidden.ID, hidden.Fingerprint, hidden.Title} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("projected OSCAL leaked hidden compliance closure %q: %s", forbidden, raw)
		}
	}
}

func TestPolicyComplianceBaselineValidationAndReconcile(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	type findingsResponse struct {
		Findings []models.Finding `json:"findings"`
	}
	var listing findingsResponse
	resp := env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)

	var fipsBefore models.Finding
	nonCompliance := map[string]models.Finding{}
	for _, finding := range listing.Findings {
		switch {
		case finding.RuleID == analyzer.RuleComplianceFIPSDisabled:
			fipsBefore = finding
		case finding.Category != models.CategoryCompliance:
			nonCompliance[finding.Fingerprint] = finding
		}
	}
	if fipsBefore.Fingerprint == "" {
		t.Fatalf("missing %s finding", analyzer.RuleComplianceFIPSDisabled)
	}
	if fipsBefore.Severity != models.SeverityInfo {
		t.Fatalf("baseline fips severity = %s, want info", fipsBefore.Severity)
	}
	if len(nonCompliance) == 0 {
		t.Fatal("expected non-compliance findings to preserve")
	}

	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"compliance_baseline": "not_a_baseline",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var policyResponse struct {
		Policy models.Policy `json:"policy"`
	}
	resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"fedramp_mode":        true,
		"compliance_baseline": models.BaselineFedRAMPHigh,
	}, "", &policyResponse)
	requireStatus(t, resp, http.StatusOK)
	if !policyResponse.Policy.FedRAMPMode || policyResponse.Policy.ComplianceBaseline != models.BaselineFedRAMPHigh {
		t.Fatalf("policy not persisted: %+v", policyResponse.Policy)
	}
	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &policyResponse)
	requireStatus(t, resp, http.StatusOK)
	if !policyResponse.Policy.FedRAMPMode || policyResponse.Policy.ComplianceBaseline != models.BaselineFedRAMPHigh {
		t.Fatalf("policy not stored: %+v", policyResponse.Policy)
	}

	resp = env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	var fipsAfter models.Finding
	fipsCount := 0
	after := map[string]models.Finding{}
	for _, finding := range listing.Findings {
		if finding.RuleID == analyzer.RuleComplianceFIPSDisabled {
			fipsAfter = finding
			fipsCount++
		}
		after[finding.Fingerprint] = finding
	}
	if fipsCount != 1 {
		t.Fatalf("fips finding count = %d, want 1", fipsCount)
	}
	if fipsAfter.Severity != models.SeverityHigh {
		t.Fatalf("reconciled fips severity = %s, want high", fipsAfter.Severity)
	}
	if !fipsAfter.FirstSeenAt.Equal(fipsBefore.FirstSeenAt) {
		t.Fatalf("fips first seen changed: %s -> %s", fipsBefore.FirstSeenAt, fipsAfter.FirstSeenAt)
	}
	for fingerprint := range nonCompliance {
		if _, ok := after[fingerprint]; !ok {
			t.Fatalf("non-compliance finding %s was dropped during reconcile", fingerprint)
		}
	}
}

func TestFindingsExposeComplianceEnrichment(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	_, token := env.enrollHost()
	ingestComplianceSnapshot(t, env, token, testCompliancePosture())

	var listing struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := env.request(http.MethodGet, "/api/v1/findings", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)

	checked := 0
	for _, finding := range listing.Findings {
		if finding.Status != models.FindingStatusOpen || finding.Severity == models.SeverityInfo {
			continue
		}
		if len(finding.Controls) == 0 {
			t.Fatalf("finding %s missing controls", finding.RuleID)
		}
		if finding.SLADays <= 0 || finding.SLADueAt == nil || finding.SLAStatus == "" {
			t.Fatalf("finding %s missing SLA fields: %+v", finding.RuleID, finding)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("expected open non-info findings")
	}
}

func TestFastSnapshotCarriesForwardComplianceFacts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, token := env.enrollHost()
	posture := testCompliancePosture()
	ingestComplianceSnapshot(t, env, token, posture)

	fast := testSnapshotFacts()
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         fast,
		"snapshot_mode": models.SnapshotModeFast,
	}, token, nil)
	requireStatus(t, resp, http.StatusOK)

	var detail api.HostDetailResponse
	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.LatestSnapshot == nil || detail.LatestSnapshot.Facts.Compliance == nil {
		t.Fatal("fast snapshot did not carry forward compliance facts")
	}
	carried := detail.LatestSnapshot.Facts.Compliance
	if carried.FIPSEnabled != posture.FIPSEnabled || carried.AuditdActive != posture.AuditdActive ||
		carried.MACFramework != posture.MACFramework || carried.AutoUpdatesEnabled != posture.AutoUpdatesEnabled {
		t.Fatalf("carried compliance facts differ: %+v", carried)
	}
	if !hasFindingRule(detail.Findings, analyzer.RuleComplianceFIPSDisabled) {
		t.Fatalf("compliance finding missing after fast snapshot: %+v", detail.Findings)
	}

	broken := testSnapshotFacts()
	broken.Collectors = []models.CollectorStatus{{Name: "compliance", OK: false, Error: "timeout"}}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         broken,
		"snapshot_mode": models.SnapshotModeFull,
	}, token, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodGet, "/api/v1/hosts/"+hostID, nil, "", &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.LatestSnapshot == nil || detail.LatestSnapshot.Facts.Compliance == nil {
		t.Fatal("failed compliance collector did not carry forward compliance facts")
	}
}

func hasFindingRule(findings []models.Finding, ruleID string) bool {
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			return true
		}
	}
	return false
}
