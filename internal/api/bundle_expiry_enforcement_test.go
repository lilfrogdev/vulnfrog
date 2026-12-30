package api

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var oscalKEVTruePattern = regexp.MustCompile(`(?s)"name": "kev",\s+"value": "true"`)

func expiryEnforcementBundleBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"generated_at": "2026-01-01T00:00:00Z",
		"advisories": []map[string]any{{
			"id":       "CVE-2025-7777",
			"summary":  "offline bundle expiry verification advisory",
			"severity": "critical",
			"affected_packages": []map[string]any{{
				"name":       "nginx",
				"ecosystem":  "Ubuntu:24.04",
				"introduced": "0",
				"fixed":      "1.24.1",
			}},
		}},
		"kev_cves":    map[string]string{"CVE-2025-7777": "2025-01-01"},
		"epss_scores": map[string]any{"CVE-2025-7777": map[string]any{"score": 0.91, "percentile": 0.99}},
	})
	if err != nil {
		t.Fatalf("marshal expiry bundle: %v", err)
	}
	return raw
}

func expiryEnforcementFinding(host models.Host, snap models.Snapshot, now time.Time) models.Finding {
	return models.Finding{
		ID:          "fnd_expiry",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		SnapshotID:  snap.ID,
		Fingerprint: "fp-expiry",
		RuleID:      analyzer.RuleCVEPackage,
		Category:    models.CategoryCVE,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Vulnerable package: nginx 1.24.0",
		CVEIDs:      []string{"CVE-2025-7777"},
		Evidence: map[string]any{
			"package":   "nginx",
			"version":   "1.24.0",
			"ecosystem": "Ubuntu:24.04",
			"exposed":   true,
			"running":   true,
		},
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
}

func expiryFindingIndex(findings []models.Finding, cveID string) (int, bool) {
	for i, finding := range findings {
		for _, cve := range finding.CVEIDs {
			if strings.EqualFold(cve, cveID) {
				return i, true
			}
		}
	}
	return -1, false
}

func expiryGraphNode(resp models.HostRiskExplanation, cveID string) (models.GraphNode, bool) {
	id := "cve:" + strings.ToUpper(cveID)
	for _, node := range resp.Nodes {
		if node.ID == id {
			return node, true
		}
	}
	return models.GraphNode{}, false
}

func TestOfflineBundleExpiryEnforcementAcrossSurfaces(t *testing.T) {
	t.Parallel()
	const cveID = "CVE-2025-7777"
	ctx := context.Background()
	priv := newScanSigningKey(t)
	bundleData := expiryEnforcementBundleBytes(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	writeScanSignedBundle(t, priv, bundlePath, bundleData, signedAt)

	var nowMu sync.Mutex
	now := signedAt.Add(10 * time.Minute)
	currentNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	setNow := func(at time.Time) {
		nowMu.Lock()
		now = at
		nowMu.Unlock()
	}

	var outbound atomic.Int64
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outbound.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"unexpected outbound request in airgap mode"}`))
	}))
	t.Cleanup(mockServer.Close)

	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)

	osvClient := analyzer.NewOSVClient(mockServer.URL, mockServer.Client())
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		OSV:         osvClient,
		HTTPClient:  mockServer.Client(),
		KEVURL:      mockServer.URL + "/kev.json",
		EPSSBaseURL: mockServer.URL + "/epss",
		OfflineOnly: true,
	})
	s := NewServer(Options{
		Store:                  st,
		Auth:                   auth.NewLocalAdminAuth(st, "test-session-secret", false),
		Analyzer:               analyzer.New(osvClient),
		Triage:                 triage,
		OSVClient:              osvClient,
		AirgapMode:             true,
		OfflineBundlePath:      bundlePath,
		OfflineBundlePubKey:    &priv.PublicKey,
		OfflineBundleMaxAge:    maxAge,
		Now:                    currentNow,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("load signed bundle: %v", err)
	}

	assertNoOutbound := func(phase string) {
		t.Helper()
		if got := outbound.Load(); got != 0 {
			t.Fatalf("%s: airgap mode made %d outbound HTTP request(s)", phase, got)
		}
	}
	assertNoOutbound("bundle load")

	host := models.Host{
		ID:              "hst_expiry",
		WorkspaceID:     models.DefaultWorkspaceID,
		Hostname:        "expiry-host",
		Status:          models.HostStatusOnline,
		Distro:          "ubuntu",
		DistroVersion:   "24.04",
		CreatedAt:       currentNow(),
		LastHeartbeatAt: currentNow(),
	}
	snap := models.Snapshot{
		ID:          "snap_expiry",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      host.ID,
		CollectedAt: currentNow(),
		CreatedAt:   currentNow(),
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname:      "expiry-host",
				OS:            "linux",
				Distro:        "ubuntu",
				DistroVersion: "24.04",
				Kernel:        "6.8",
				Arch:          "amd64",
			},
			Ports: []models.ListeningSocket{{
				Protocol:    "tcp",
				BindAddress: "0.0.0.0",
				Port:        443,
				Process:     "nginx",
				Public:      true,
			}},
			Firewall: models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "allow", Rules: []models.FirewallRule{}},
			SSH:      models.SSHConfig{Present: false},
			Docker:   models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
			Packages: []models.PackageInfo{
				{Name: "nginx", Version: "1.24.0", Ecosystem: "Ubuntu", Manager: "apt"},
			},
			TLSCerts: []models.TLSCertInfo{},
		},
	}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	snapshots := map[string]*models.Snapshot{host.ID: &snap}

	verifyUsable := func(phase string) {
		t.Helper()
		if !s.hasVerifiedOfflineBundle() {
			t.Fatalf("%s: hasVerifiedOfflineBundle = false, want true", phase)
		}
		if !s.osvOutcomeRecorded(&policy, nil, false) {
			t.Fatalf("%s: osvOutcomeRecorded(hasPackages=false) = false, want true", phase)
		}
		if !s.isKEV(cveID) {
			t.Fatalf("%s: isKEV = false, want true", phase)
		}
		if score, ok := s.triage.EPSSScore(cveID); !ok || math.Abs(score-0.91) > 1e-9 {
			t.Fatalf("%s: EPSSScore = %v, %t; want 0.91, true", phase, score, ok)
		}
		if s.triage.OfflineBundle() == nil {
			t.Fatalf("%s: OfflineBundle = nil, want usable bundle", phase)
		}
		batch := s.triage.LookupEPSSBatch(ctx, []string{cveID}, false)
		if score := batch[cveID].Score; math.Abs(score-0.91) > 1e-9 {
			t.Fatalf("%s: LookupEPSSBatch = %v, want 0.91", phase, score)
		}
		advisory, err := s.osvClient.GetAdvisory(ctx, cveID)
		if err != nil || advisory == nil || !advisory.KEV || math.Abs(advisory.EPSSScore-0.91) > 1e-9 {
			t.Fatalf("%s: GetAdvisory = %+v, %v", phase, advisory, err)
		}
		vulns, err := s.osvClient.QueryBatch(ctx, []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Ecosystem: "Ubuntu:24.04"}})
		if err != nil || len(vulns["nginx@1.24.0"]) == 0 {
			t.Fatalf("%s: QueryBatch = %+v, %v; want bundled vulnerability", phase, vulns, err)
		}
		triageResp, err := s.triage.Evaluate(ctx, models.TriageRequest{CVEID: cveID, Package: "nginx", VersionLT: "1.24.1"}, nil)
		if err != nil || triageResp.Advisory == nil || !triageResp.Advisory.KEV || math.Abs(triageResp.Advisory.EPSSScore-0.91) > 1e-9 {
			t.Fatalf("%s: triage Evaluate = %+v, %v", phase, triageResp, err)
		}
		analysis := s.analyzer.AnalyzeWithOptions(ctx, models.DefaultWorkspaceID, host, snap, nil, policy, nil, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true})
		if _, ok := expiryFindingIndex(analysis.Findings, cveID); !ok {
			t.Fatalf("%s: durable analysis findings missing %s", phase, cveID)
		}
		s.stampLocalAdvisoryEvidence(analysis.Findings)
		idx, ok := expiryFindingIndex(analysis.Findings, cveID)
		if !ok || !analysis.Findings[idx].KEV || !evidenceBool(analysis.Findings[idx].Evidence, "kev") {
			t.Fatalf("%s: stampLocalAdvisoryEvidence did not stamp KEV: %+v", phase, analysis.Findings[idx])
		}
		if score, _ := analysis.Findings[idx].Evidence["epss_score"].(float64); math.Abs(score-0.91) > 1e-9 {
			t.Fatalf("%s: stampLocalAdvisoryEvidence epss_score = %v, want 0.91", phase, analysis.Findings[idx].Evidence["epss_score"])
		}
		summary := compliance.BuildSummary([]models.Host{host}, snapshots, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, policy, currentNow(), s.isKEV)
		if summary.SLA.KEVOpen != 1 {
			t.Fatalf("%s: compliance KEVOpen = %d, want 1", phase, summary.SLA.KEVOpen)
		}
		rows := compliance.BuildPOAMRows([]models.Host{host}, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, currentNow(), s.isKEV)
		if !poamHasKEV(rows) {
			t.Fatalf("%s: POAM rows did not mark KEV: %+v", phase, rows)
		}
		oscal, err := compliance.BuildOSCALAssessmentResults([]models.Host{host}, snapshots, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, policy, currentNow(), s.isKEV)
		if err != nil || !oscalKEVTruePattern.Match(oscal) {
			t.Fatalf("%s: OSCAL did not mark KEV: %v", phase, err)
		}
		enriched := []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}
		s.enrichFindings(enriched)
		if !enriched[0].KEV {
			t.Fatalf("%s: findings enrichment did not mark KEV", phase)
		}
		graphFindings := []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}
		s.enrichFindings(graphFindings)
		freshSnap := snap
		freshSnap.CreatedAt = currentNow()
		freshSnap.CollectedAt = currentNow()
		explanation := analyzer.BuildHostRiskExplanation(analyzer.GraphHostInput{Host: host, Snapshot: &freshSnap, Findings: graphFindings}, s.graphOptions())
		node, ok := expiryGraphNode(explanation, cveID)
		if !ok {
			t.Fatalf("%s: graph missing %s node", phase, cveID)
		}
		if node.Metadata["kev"] != true {
			t.Fatalf("%s: graph node metadata missing kev: %+v", phase, node.Metadata)
		}
		if score, _ := node.Metadata["epss_score"].(float64); math.Abs(score-0.91) > 1e-9 {
			t.Fatalf("%s: graph node metadata epss_score = %v, want 0.91", phase, node.Metadata["epss_score"])
		}
		assertNoOutbound(phase)
	}
	verifyUsable("fresh bundle")

	outbound.Store(0)
	setNow(signedAt.Add(maxAge + time.Minute))

	if s.isKEV(cveID) {
		t.Fatal("expired bundle: isKEV = true, want false")
	}
	if _, ok := s.triage.EPSSScore(cveID); ok {
		t.Fatal("expired bundle: EPSSScore returned a value, want not found")
	}
	if s.triage.OfflineBundle() != nil {
		t.Fatal("expired bundle: OfflineBundle returned expired bundle")
	}
	if batch := s.triage.LookupEPSSBatch(ctx, []string{cveID}, false); len(batch) != 0 {
		t.Fatalf("expired bundle: LookupEPSSBatch = %+v, want empty", batch)
	}
	if advisory, err := s.osvClient.GetAdvisory(ctx, cveID); err == nil || advisory != nil {
		t.Fatalf("expired bundle: GetAdvisory = %+v, %v; want unavailable error", advisory, err)
	}
	if vulns, err := s.osvClient.QueryBatch(ctx, []models.PackageInfo{{Name: "nginx", Version: "1.24.0", Ecosystem: "Ubuntu:24.04"}}); err == nil || len(vulns) != 0 {
		t.Fatalf("expired bundle: QueryBatch = %+v, %v; want empty map and expiry error", vulns, err)
	}
	if _, err := s.triage.Evaluate(ctx, models.TriageRequest{CVEID: cveID}, nil); err == nil {
		t.Fatal("expired bundle: triage Evaluate without package succeeded, want unavailable error")
	}
	triageResp, err := s.triage.Evaluate(ctx, models.TriageRequest{CVEID: cveID, Package: "nginx", VersionLT: "1.24.1"}, nil)
	if err != nil {
		t.Fatalf("expired bundle: triage Evaluate fallback failed: %v", err)
	}
	if triageResp.Advisory == nil || triageResp.Advisory.KEV || triageResp.Advisory.EPSSScore != 0 || triageResp.Advisory.Source == "offline_bundle" {
		t.Fatalf("expired bundle: triage advisory leaked expired bundle data: %+v", triageResp.Advisory)
	}
	hasUnavailableWarning := false
	for _, warning := range triageResp.Warnings {
		if strings.Contains(warning, cveID) {
			hasUnavailableWarning = true
			break
		}
	}
	if !hasUnavailableWarning {
		t.Fatalf("expired bundle: triage warnings = %+v, want unavailable advisory warning", triageResp.Warnings)
	}
	analysis := s.analyzer.AnalyzeWithOptions(ctx, models.DefaultWorkspaceID, host, snap, nil, policy, nil, analyzer.AnalyzeOptions{SkipAttackSurface: true, SkipDrift: true})
	if !analysis.OSVFailed {
		t.Fatal("expired bundle: durable analysis OSVFailed = false, want true so open CVE findings are preserved")
	}
	if _, ok := expiryFindingIndex(analysis.Findings, cveID); ok {
		t.Fatalf("expired bundle: durable analysis still produced %s finding", cveID)
	}
	priorFinding := expiryEnforcementFinding(host, snap, currentNow())
	priorFinding.RuleID = "osv_vuln"
	openByFP := map[string]models.Finding{priorFinding.Fingerprint: priorFinding}
	analyzer.CarryForwardUnverifiedFindings(&analysis, snap.Facts, openByFP, true, analysis.OSVFailed)
	if _, ok := expiryFindingIndex(analysis.Findings, cveID); !ok {
		t.Fatalf("expired bundle: CarryForwardUnverifiedFindings dropped prior open %s finding", cveID)
	}
	stamped := []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}
	s.stampLocalAdvisoryEvidence(stamped)
	if stamped[0].KEV || evidenceBool(stamped[0].Evidence, "kev") {
		t.Fatalf("expired bundle: stampLocalAdvisoryEvidence marked KEV: %+v", stamped[0])
	}
	if _, ok := stamped[0].Evidence["epss_score"]; ok {
		t.Fatalf("expired bundle: stampLocalAdvisoryEvidence stamped EPSS: %+v", stamped[0].Evidence)
	}
	summary := compliance.BuildSummary([]models.Host{host}, snapshots, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, policy, currentNow(), s.isKEV)
	if summary.SLA.KEVOpen != 0 {
		t.Fatalf("expired bundle: compliance KEVOpen = %d, want 0", summary.SLA.KEVOpen)
	}
	if rows := compliance.BuildPOAMRows([]models.Host{host}, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, currentNow(), s.isKEV); poamHasKEV(rows) {
		t.Fatalf("expired bundle: POAM rows still mark KEV: %+v", rows)
	}
	oscal, err := compliance.BuildOSCALAssessmentResults([]models.Host{host}, snapshots, []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}, policy, currentNow(), s.isKEV)
	if err != nil || oscalKEVTruePattern.Match(oscal) {
		t.Fatalf("expired bundle: OSCAL still marks KEV: %v", err)
	}
	enriched := []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}
	s.enrichFindings(enriched)
	if enriched[0].KEV {
		t.Fatal("expired bundle: findings enrichment still marks KEV")
	}
	graphFindings := []models.Finding{expiryEnforcementFinding(host, snap, currentNow())}
	s.enrichFindings(graphFindings)
	freshSnap := snap
	freshSnap.CreatedAt = currentNow()
	freshSnap.CollectedAt = currentNow()
	explanation := analyzer.BuildHostRiskExplanation(analyzer.GraphHostInput{Host: host, Snapshot: &freshSnap, Findings: graphFindings}, s.graphOptions())
	node, ok := expiryGraphNode(explanation, cveID)
	if !ok {
		t.Fatalf("expired bundle: graph missing %s node", cveID)
	}
	if node.Metadata["kev"] == true {
		t.Fatalf("expired bundle: graph node still marks kev: %+v", node.Metadata)
	}
	if _, ok := node.Metadata["epss_score"]; ok {
		t.Fatalf("expired bundle: graph node still marks epss_score: %+v", node.Metadata)
	}
	if s.hasVerifiedOfflineBundle() {
		t.Fatal("expired bundle: hasVerifiedOfflineBundle = true, want false")
	}
	if s.osvOutcomeRecorded(&policy, nil, false) {
		t.Fatal("expired bundle: osvOutcomeRecorded(hasPackages=false) = true, want false")
	}
	assertNoOutbound("expired bundle")

	writeScanSignedBundle(t, priv, bundlePath, bundleData, currentNow())
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("re-signed bundle reload: %v", err)
	}
	verifyUsable("re-signed bundle")
}

func poamHasKEV(rows []models.ComplianceSLAItem) bool {
	for _, row := range rows {
		if row.FindingID == "fnd_expiry" && row.KEV {
			return true
		}
	}
	return false
}
