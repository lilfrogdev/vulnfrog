package analyzer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVPrunedUnresolvedLegacySuppression(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	host := models.Host{ID: "pruned-leg-host", Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"}
	legFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
	sup := models.Suppression{ID: "sup-pruned-leg", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legFP}
	prevLeg := models.Finding{
		Fingerprint: legFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusSuppressed, Suppression: &sup,
		CVEIDs:   []string{"CVE-2026-7901"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned"},
	}
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}
	res := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"widget@1.0": {{ID: "USN-7902", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7902"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-cur", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{legFP: prevLeg}, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true,
		Suppressions: []models.Suppression{sup}, ApplySuppressions: true, SuppressionNow: now,
	})
	var gotUb *models.Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == RuleCVEPackage {
			gotUb = &res.Findings[i]
		}
	}
	if gotUb == nil || gotUb.Status != models.FindingStatusOpen || gotUb.Fingerprint == legFP {
		t.Fatalf("pruned legacy suppression leaked onto Ubuntu finding: %+v", res.Findings)
	}

	// Nonnil SnapshotPackages containing only another snapshot must still fall back to matching PreviousSnapshotID.
	ngFP := Fingerprint(host.ID, RuleCVEPackage, "package", "nginx", "")
	ngPrev := models.Finding{
		Fingerprint: ngFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-7903"},
		Evidence: map[string]any{"package": "nginx", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-prev"},
	}
	ngFacts2 := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "pruned-leg-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "2.0", Ecosystem: "Linux"}},
	}
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"OSV-FB-2","summary":"partial","aliases":["CVE-2026-7904"],"database_specific":{"severity":"MEDIUM"}}],"next_page_token":"tok"}]}`))
	}))
	defer pagSrv.Close()
	ngRes := New(NewOSVClient(pagSrv.URL, pagSrv.Client())).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ng2", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: ngFacts2}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	CarryForwardUnverifiedFindingsWithOptions(&ngRes, ngFacts2, map[string]models.Finding{ngFP: ngPrev}, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVFailed: ngRes.OSVFailed, OSVEvaluated: ngRes.OSVEvaluated,
		PreviousSnapshotID: "snap-prev", PreviousPackages: []models.PackageInfo{{Name: "nginx", Version: "1.0"}},
		SnapshotPackages: map[string][]models.PackageInfo{"snap-other": {}},
	})
	var ngCVEs []models.Finding
	for _, f := range ngRes.Findings {
		if f.RuleID == RuleCVEPackage {
			ngCVEs = append(ngCVEs, f)
		}
	}
	if len(ngCVEs) != 1 || ngCVEs[0].Fingerprint != ngFP || ngCVEs[0].Evidence["version"] != "1.0" {
		t.Fatalf("SnapshotPackages miss fallback findings = %+v, want sole carried v1.0", ngCVEs)
	}

	// Pruned legacy suppression with manager:"dpkg" from Ubuntu 22.04 must not infer 24.04 and suppress 24.04.
	prevMgrLeg := prevLeg
	prevMgrLeg.Evidence = map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "manager": "dpkg", "evidence_snapshot_id": "snap-pruned-22"}
	resMgr := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"widget@1.0": {{ID: "USN-7905", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7905"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-cur2", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&resMgr, facts, map[string]models.Finding{legFP: prevMgrLeg}, CarryForwardOptions{
		Host: host, ReferenceNow: now, OSVEvaluated: true,
		Suppressions: []models.Suppression{sup}, ApplySuppressions: true, SuppressionNow: now,
	})
	var gotMgrUb *models.Finding
	for i := range resMgr.Findings {
		if resMgr.Findings[i].RuleID == RuleCVEPackage {
			gotMgrUb = &resMgr.Findings[i]
		}
	}
	if gotMgrUb == nil || gotMgrUb.Status != models.FindingStatusOpen || gotMgrUb.Fingerprint == legFP {
		t.Fatalf("pruned manager:dpkg legacy suppression leaked onto Ubuntu 24.04: %+v", resMgr.Findings)
	}
}

func TestOSVCoinstalledCleanV2Disambiguation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "coinst-host", Hostname: "coinst", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		return models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              pkgs,
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
	}
	v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	// Scan 1: sole v1 vulnerable and suppressed.
	f1 := mkFacts(v1Pkg)
	r1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-CO-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s1", HostID: host.ID, Facts: f1, CreatedAt: now}, nil, policy, nil)
	v1Fnd := mustRule(t, r1.Findings, RuleCVEPackage)
	sup := models.Suppression{ID: "sup-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Fnd.Fingerprint, CreatedAt: now}
	// Scan 2: clean v2 installed alongside vulnerable v1; v1 keeps its primary fingerprint AND preserves version_disambiguated.
	f2 := mkFacts(v1Pkg, v2Pkg)
	r2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-CO-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s2", HostID: host.ID, Facts: f2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&r2, f2, map[string]models.Finding{v1Fnd.Fingerprint: v1Fnd}, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		PreviousPackages: f1.Packages, PreviousSnapshotID: "s1", PreviousDistroVersion: "24.04",
	})
	v1Co := mustRule(t, r2.Findings, RuleCVEPackage)
	if v1Co.Fingerprint != v1Fnd.Fingerprint || !evidenceBool(v1Co.Evidence, "version_disambiguated") {
		t.Fatalf("scan 2 coinstalled v1 = fp:%q verDisambig:%v, want fp:%q verDisambig:true", v1Co.Fingerprint, v1Co.Evidence["version_disambiguated"], v1Fnd.Fingerprint)
	}
	// Scan 3: v1 removed as v2 becomes vulnerable; v2 must NOT inherit v1's primary fingerprint or suppression.
	f3 := mkFacts(v2Pkg)
	r3 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-CO-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s3", HostID: host.ID, Facts: f3, CreatedAt: now.Add(2 * time.Minute)}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&r3, f3, map[string]models.Finding{v1Co.Fingerprint: v1Co}, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		PreviousPackages: f2.Packages, PreviousSnapshotID: "s2", PreviousDistroVersion: "24.04",
	})
	v2Fnd := mustRule(t, r3.Findings, RuleCVEPackage)
	if v2Fnd.Fingerprint == v1Fnd.Fingerprint || v2Fnd.Status != models.FindingStatusOpen {
		t.Fatalf("scan 3 v2 inherited v1 suppression: fp=%q status=%q (v1 fp=%q)", v2Fnd.Fingerprint, v2Fnd.Status, v1Fnd.Fingerprint)
	}
}

func TestOSVPaginatedV2AfterCoinstalled(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "co-inc-host", Hostname: "co-inc", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		return models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              pkgs,
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
	}
	v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	// Scenario A: Suppress vulnerable v1 alongside clean v2, remove v1, then return paginated positive for v2.
	fCo := mkFacts(v1Pkg, v2Pkg)
	rCo := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-COINC-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8841"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "sc1", HostID: host.ID, Facts: fCo, CreatedAt: now}, nil, policy, nil)
	v1Co := mustRule(t, rCo.Findings, RuleCVEPackage)
	supCo := models.Suppression{ID: "sup-v1-co", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Co.Fingerprint, CreatedAt: now}
	fV2 := mkFacts(v2Pkg)
	rPagV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-COINC-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8842"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "sc2", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{supCo})
	rPagV2.OSVFailed = true
	rPagV2.OSVEvaluated = false
	rPagV2.IncompleteOSVPackages = map[string]struct{}{OSVPackageCacheKey(v2Pkg): {}}
	CarryForwardUnverifiedFindingsWithOptions(&rPagV2, fV2, map[string]models.Finding{v1Co.Fingerprint: v1Co}, CarryForwardOptions{
		Host: host, OSVFailed: true, OSVEvaluated: false, Suppressions: []models.Suppression{supCo}, ApplySuppressions: true,
		PreviousPackages: fCo.Packages, PreviousSnapshotID: "sc1", PreviousDistroVersion: "24.04",
	})
	pagCVEs := ruleFindings(rPagV2.Findings, RuleCVEPackage)
	foundOpenV2 := false
	for _, f := range pagCVEs {
		if f.Evidence["version"] == "2.0" && f.Status == models.FindingStatusOpen && f.Fingerprint != v1Co.Fingerprint {
			foundOpenV2 = true
		}
	}
	if !foundOpenV2 || len(pagCVEs) != 2 {
		t.Fatalf("paginated v2 after v1+v2 coinstall = %+v, want open v2 and separately carried v1", pagCVEs)
	}

	// Scenario B: Suppress sole v1, fail OSV scans with v1+v2 then sole v2, then detect v2; carried v1 must acquire version_disambiguated.
	fSole1 := mkFacts(v1Pkg)
	rSole1 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-SOL-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8843"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "ss1", HostID: host.ID, Facts: fSole1, CreatedAt: now}, nil, policy, nil)
	v1Sole := mustRule(t, rSole1.Findings, RuleCVEPackage)
	supSole := models.Suppression{ID: "sup-v1-sole", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: v1Sole.Fingerprint, CreatedAt: now}
	rFailCo := AnalysisResult{OSVFailed: true}
	CarryForwardUnverifiedFindingsWithOptions(&rFailCo, fCo, map[string]models.Finding{v1Sole.Fingerprint: v1Sole}, CarryForwardOptions{
		Host: host, OSVFailed: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
		PreviousPackages: fSole1.Packages, PreviousSnapshotID: "ss1", PreviousDistroVersion: "24.04",
	})
	carriedCo := mustRule(t, rFailCo.Findings, RuleCVEPackage)
	if !evidenceBool(carriedCo.Evidence, "version_disambiguated") {
		t.Fatalf("carried v1 during failed v1+v2 scan missing version_disambiguated: %+v", carriedCo.Evidence)
	}
	rFailV2 := AnalysisResult{OSVFailed: true}
	CarryForwardUnverifiedFindingsWithOptions(&rFailV2, fV2, map[string]models.Finding{carriedCo.Fingerprint: carriedCo}, CarryForwardOptions{
		Host: host, OSVFailed: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
		PreviousPackages: fCo.Packages, PreviousSnapshotID: "ss2", PreviousDistroVersion: "24.04",
	})
	carriedV2 := mustRule(t, rFailV2.Findings, RuleCVEPackage)
	rOKV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-SOL-2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8844"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "ss4", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(3 * time.Minute)}, nil, policy, []models.Suppression{supSole})
	CarryForwardUnverifiedFindingsWithOptions(&rOKV2, fV2, map[string]models.Finding{carriedV2.Fingerprint: carriedV2}, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{supSole}, ApplySuppressions: true,
		PreviousPackages: fV2.Packages, PreviousSnapshotID: "ss3", PreviousDistroVersion: "24.04",
	})
	gotV2 := mustRule(t, rOKV2.Findings, RuleCVEPackage)
	if gotV2.Fingerprint == v1Sole.Fingerprint || gotV2.Status != models.FindingStatusOpen {
		t.Fatalf("v2 after failed coinstalled scans inherited v1 suppression: fp=%q status=%q", gotV2.Fingerprint, gotV2.Status)
	}
}

func TestOSVPrunedLegacyDebianPPASuppression(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "pruned-ppa-host", Hostname: "pruned-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	offPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{offPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	legacyFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
	prunedHist := models.Finding{
		ID: "f-pruned-ppa", HostID: host.ID, SnapshotID: "snap-pruned", Fingerprint: legacyFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusResolved,
		CVEIDs:   []string{"CVE-2026-8850"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-pruned"},
	}
	sup := models.Suppression{ID: "sup-pruned-ppa", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legacyFP, CreatedAt: now}
	res := New(&fakeOSV{vulns: map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-8851", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8851"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-off", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, nil, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		SuppressedHistory: map[string]models.Finding{legacyFP: prunedHist},
	})
	got := mustRule(t, res.Findings, RuleCVEPackage)
	if got.Fingerprint == legacyFP || got.Status != models.FindingStatusOpen {
		t.Fatalf("official Debian widget inherited pruned legacy PPA suppression: fp=%q status=%q", got.Fingerprint, got.Status)
	}
}

func TestOSVSnapshotPackagesCoinstallation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "snap-co-host", Hostname: "snap-co", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	v1Pkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	v2Pkg := models.PackageInfo{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	mkFacts := func(pkgs ...models.PackageInfo) models.SnapshotFacts {
		return models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
			Packages:              pkgs,
			CollectorReports: map[string]models.CollectorReport{
				"packages":  lane4aKernelTestReport(now),
				"ports":     lane4aKernelTestReport(now),
				"processes": lane4aKernelTestReport(now),
			},
		}
	}
	legacyV1FP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "ubuntu:24.04")
	legacyV1 := models.Finding{
		ID: "f-leg-v1", HostID: host.ID, SnapshotID: "s-co", Fingerprint: legacyV1FP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8901"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04", "evidence_snapshot_id": "s-co"},
	}
	sup := models.Suppression{ID: "sup-leg-v1", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID, Fingerprint: legacyV1FP, CreatedAt: now}
	// (a) Direct v2-only rescan with empty PreviousPackages (async/reeval) must see v1+v2 in SnapshotPackages["s-co"] and not suppress v2.
	fV2 := mkFacts(v2Pkg)
	rV2 := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@2.0": {{ID: "USN-8902", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8902"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v2", HostID: host.ID, Facts: fV2, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&rV2, fV2, map[string]models.Finding{legacyV1FP: legacyV1}, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
		SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
	})
	gotV2 := mustRule(t, rV2.Findings, RuleCVEPackage)
	if gotV2.Fingerprint == legacyV1FP || gotV2.Status != models.FindingStatusOpen {
		t.Fatalf("v2 inherited legacy SnapshotPackages coinstalled v1 suppression: fp=%q status=%q", gotV2.Fingerprint, gotV2.Status)
	}
	// (b) Authoritative v1-only rescan must stamp version_disambiguated from SnapshotPackages["s-co"] on both matched previous and restored history.
	fV1 := mkFacts(v1Pkg)
	rV1Match := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-8901", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v1m", HostID: host.ID, Facts: fV1, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&rV1Match, fV1, map[string]models.Finding{legacyV1FP: legacyV1}, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
		SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
	})
	gotV1Match := mustRule(t, rV1Match.Findings, RuleCVEPackage)
	if !evidenceBool(gotV1Match.Evidence, "version_disambiguated") {
		t.Fatalf("matched v1-only rescan lost historical version_disambiguated: %+v", gotV1Match.Evidence)
	}
	legacyV1Res := legacyV1
	legacyV1Res.Status = models.FindingStatusResolved
	rV1Hist := New(&fakeOSV{vulns: map[string][]Vulnerability{"curl@1.0": {{ID: "USN-8901", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"}}}}}).
		Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-v1h", HostID: host.ID, Facts: fV1, CreatedAt: now.Add(time.Minute)}, nil, policy, []models.Suppression{sup})
	CarryForwardUnverifiedFindingsWithOptions(&rV1Hist, fV1, nil, CarryForwardOptions{
		Host: host, OSVEvaluated: true, Suppressions: []models.Suppression{sup}, ApplySuppressions: true,
		SuppressedHistory:      map[string]models.Finding{legacyV1FP: legacyV1Res},
		SnapshotPackages:       map[string][]models.PackageInfo{"s-co": {v1Pkg, v2Pkg}},
		SnapshotDistroVersions: map[string]string{"s-co": "24.04"},
	})
	gotV1Hist := mustRule(t, rV1Hist.Findings, RuleCVEPackage)
	if !evidenceBool(gotV1Hist.Evidence, "version_disambiguated") {
		t.Fatalf("restored v1-only rescan lost historical version_disambiguated: %+v", gotV1Hist.Evidence)
	}
}

func TestOSVPrunedMixedOriginLegacyDebianPPA(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "ambig-ppa-host", Hostname: "ambig-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()
	client := NewOSVClient(srv.URL, srv.Client())
	ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	offPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
	curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{curlPkg, ppaPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	// (a) Pruned snapshot on open legacy Debian:12 PPA finding must still retain finding against unevaluated PPA widget.
	prunedFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
	prunedPrev := models.Finding{
		ID: "f-pruned-open", HostID: host.ID, SnapshotID: "snap-gone", Fingerprint: prunedFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8910"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "arch": "i386", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-gone"},
	}
	resPruned := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-p", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
	CarryForwardUnverifiedFindingsWithOptions(&resPruned, facts, map[string]models.Finding{prunedFP: prunedPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: resPruned.OSVEvaluated, OSVFailed: resPruned.OSVFailed, OSVUnavailable: resPruned.OSVUnavailable,
	})
	if got := ruleFindings(resPruned.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != prunedFP {
		t.Fatalf("pruned open legacy PPA finding on live rescan = %+v, want conservatively retained", got)
	}
	// (b) Archless legacy finding with mixed official + PPA historical candidates is ambiguous and retained when official sibling is removed.
	mixedPrev := prunedPrev
	mixedPrev.ID = "f-mixed-open"
	mixedPrev.SnapshotID = "snap-mixed"
	mixedPrev.Evidence = map[string]any{"package": "widget", "version": "1.0", "ecosystem": "Debian:12", "evidence_snapshot_id": "snap-mixed"}
	resMixed := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-m", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
	CarryForwardUnverifiedFindingsWithOptions(&resMixed, facts, map[string]models.Finding{prunedFP: mixedPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: resMixed.OSVEvaluated, OSVFailed: resMixed.OSVFailed, OSVUnavailable: resMixed.OSVUnavailable,
		SnapshotPackages:       map[string][]models.PackageInfo{"snap-mixed": {offPkg, ppaPkg}},
		SnapshotDistroVersions: map[string]string{"snap-mixed": "12"},
	})
	if got := ruleFindings(resMixed.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != prunedFP {
		t.Fatalf("mixed-origin archless legacy finding after official removal = %+v, want retained", got)
	}
}

func TestOSVPrunedBlankEcosystemLegacyFinding(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "blank-ppa-host", Hostname: "blank-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "pkg-gen-a" {
					results[i] = map[string]any{"vulns": []map[string]any{{"id": "OSV-GEN-D"}}}
				} else if q.Package.Name == "pkg-gen-b" {
					results[i] = map[string]any{"vulns": []map[string]any{{
						"id": "OSV-GEN-B", "summary": "inline b",
						"database_specific": map[string]any{"severity": "LOW"},
					}}}
				} else {
					results[i] = map[string]any{}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			return
		}
		if r.URL.Path == "/v1/vulns/OSV-GEN-D" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "OSV-GEN-D", "summary": "gen detail",
				"database_specific": map[string]any{"severity": "HIGH"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	client := NewOSVClient(srv.URL, srv.Client())
	ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{curlPkg, ppaPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	blankFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
	blankPrev := models.Finding{
		ID: "f-blank-ppa", HostID: host.ID, SnapshotID: "snap-pruned-blank", Fingerprint: blankFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8930"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned-blank"},
	}
	res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-bp", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{blankFP: blankPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
	})
	if got := ruleFindings(res.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != blankFP {
		t.Fatalf("pruned blank-eco legacy finding with unevaluated PPA widget = %+v, want conservatively retained", got)
	}

	// Evicting package history after reading cached rawDetails must invalidate rawDetails.hasGen even while detailEpochs remains valid.
	genClient := NewOSVClient(srv.URL, srv.Client())
	genClient.maxCacheEntries = 1
	pkgGenA := models.PackageInfo{Name: "pkg-gen-a", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	pkgGenB := models.PackageInfo{Name: "pkg-gen-b", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	if _, err := genClient.QueryBatch(context.Background(), []models.PackageInfo{pkgGenA}); err != nil {
		t.Fatalf("populate pkgGenA: %v", err)
	}
	cachedDetail, err := genClient.fetchDetailWithExpiry(context.Background(), "OSV-GEN-D")
	if err != nil || !cachedDetail.detailCacheable || cachedDetail.rawGen == 0 {
		t.Fatalf("fetchDetailWithExpiry cached raw = %+v err=%v, want detailCacheable with non-zero rawGen", cachedDetail, err)
	}
	if _, err := genClient.QueryBatch(context.Background(), []models.PackageInfo{pkgGenB}); err != nil {
		t.Fatalf("evict pkgGenA with pkgGenB: %v", err)
	}
	genClient.mu.RLock()
	epValid := genClient.detailEpochs.validOrdinary("OSV-GEN-D", cachedDetail.ep)
	genStillValid := genClient.rawDetails.hasGen("OSV-GEN-D", cachedDetail.rawGen, time.Now())
	genClient.mu.RUnlock()
	if !epValid || genStillValid {
		t.Fatalf("post-eviction rawDetails check = epValid:%t genStillValid:%t, want epValid:true genStillValid:false", epValid, genStillValid)
	}
}

func TestOSVManagerDpkgPrunedPPAAndBlankIdentity(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "dpkg-ppa-host", Hostname: "dpkg-ppa", OS: "linux", Distro: "debian", DistroVersion: "12"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()
	client := NewOSVClient(srv.URL, srv.Client())
	ppaV1 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	ppaV2 := models.PackageInfo{Name: "widget", Version: "2.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	fedV1 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "x86_64", Ecosystem: "Fedora:40", Manager: "rpm"}
	curlPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}

	// (a) Pruned legacy finding with blank ecosystem and manager:dpkg must survive live OSV skip of matching PPA.
	facts1 := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{curlPkg, ppaV1},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	mgrFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "dpkg")
	mgrPrev := models.Finding{
		ID: "f-mgr-dpkg", HostID: host.ID, SnapshotID: "snap-pruned-dpkg", Fingerprint: mgrFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8940"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "manager": "dpkg", "evidence_snapshot_id": "snap-pruned-dpkg"},
	}
	res1 := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-dp1", HostID: host.ID, Facts: facts1, CreatedAt: now}, nil, policy, nil)
	CarryForwardUnverifiedFindingsWithOptions(&res1, facts1, map[string]models.Finding{mgrFP: mgrPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: res1.OSVEvaluated, OSVFailed: res1.OSVFailed, OSVUnavailable: res1.OSVUnavailable,
	})
	if got := ruleFindings(res1.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != mgrFP {
		t.Fatalf("pruned manager:dpkg PPA finding on live rescan = %+v, want retained", got)
	}

	// (b) Pruned blank-identity PPA widget@1.0 upgraded to unevaluated PPA widget@2.0 alongside clean Fedora widget@1.0.
	facts2 := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{fedV1, ppaV2},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	blankFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "")
	blankPrev := models.Finding{
		ID: "f-blank-up", HostID: host.ID, SnapshotID: "snap-pruned-up", Fingerprint: blankFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8941"},
		Evidence: map[string]any{"package": "widget", "version": "1.0", "ecosystem": "", "evidence_snapshot_id": "snap-pruned-up"},
	}
	res2 := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-dp2", HostID: host.ID, Facts: facts2, CreatedAt: now}, nil, policy, nil)
	CarryForwardUnverifiedFindingsWithOptions(&res2, facts2, map[string]models.Finding{blankFP: blankPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: res2.OSVEvaluated, OSVFailed: res2.OSVFailed, OSVUnavailable: res2.OSVUnavailable,
	})
	if got := ruleFindings(res2.Findings, RuleCVEPackage); len(got) != 1 || got[0].Fingerprint != blankFP {
		t.Fatalf("pruned blank PPA widget@1->2 alongside clean Fedora widget@1 = %+v, want retained", got)
	}
}
