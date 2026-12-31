package analyzer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVRPMRedHatRHELEquivalentVersions(t *testing.T) {
	t.Parallel()
	rpmNow := time.Now().UTC()
	rpmHost := models.Host{ID: "rpm-merge-host", Hostname: "rpm-merge-host", Distro: "rhel", DistroVersion: "9"}
	q := &fakeOSV{vulns: map[string][]Vulnerability{
		"curl@0:1.0":    {{ID: "RHSA-7721", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7721"}}},
		"curl@1.0":      {{ID: "RHSA-7722", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7722"}}},
		"openssl@0:1.0": {{ID: "RHSA-7723", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7723"}}},
		"openssl@1.0":   {{ID: "RHSA-7724", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7724"}}},
	}}
	runOrder := func(pkgs []models.PackageInfo) (models.Finding, models.Finding) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "rpm-merge-host", Distro: "rhel", DistroVersion: "9"},
			Packages: pkgs,
			LoadedLibraries: []models.LoadedLibrary{{
				PID: 420, ProcessStart: 10, PackageName: "openssl", Version: "1.0", Architecture: "x86_64", Provenance: "verified_package_owner",
			}},
			Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 420, Process: "httpd", Public: true}},
			Firewall: models.FirewallPosture{Backend: "nftables", Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
				"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
				"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
				"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: rpmNow},
			},
		}
		res := New(q).Analyze(context.Background(), models.DefaultWorkspaceID, rpmHost, models.Snapshot{ID: "s-rpm", HostID: rpmHost.ID, CreatedAt: rpmNow, CollectedAt: rpmNow, Facts: facts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		var curlF, sslF []models.Finding
		for _, f := range res.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			switch f.Evidence["package"] {
			case "curl":
				curlF = append(curlF, f)
			case "openssl":
				sslF = append(sslF, f)
			}
		}
		if len(curlF) != 1 || len(sslF) != 1 {
			t.Fatalf("merged RPM findings curl=%d openssl=%d, want 1/1", len(curlF), len(sslF))
		}
		return curlF[0], sslF[0]
	}
	pkgsA := []models.PackageInfo{
		{Name: "curl", Version: "0:1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
		{Name: "curl", Version: "1.0", Arch: "x86_64", Ecosystem: "RHEL", Manager: "rpm"},
		{Name: "openssl", Version: "0:1.0", Arch: "i686", Ecosystem: "Red Hat", Manager: "rpm"},
		{Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"},
	}
	pkgsB := []models.PackageInfo{pkgsA[1], pkgsA[0], pkgsA[3], pkgsA[2]}
	curlA, sslA := runOrder(pkgsA)
	curlB, sslB := runOrder(pkgsB)
	if curlA.Fingerprint != curlB.Fingerprint || len(curlA.CVEIDs) != 2 {
		t.Fatalf("curl merge order mismatch or lost CVE: A=%+v B=%+v", curlA, curlB)
	}
	if sslA.Fingerprint != sslB.Fingerprint || sslA.Reachability == nil || sslA.Reachability.State != models.Reachable {
		t.Fatalf("openssl reachability = %+v, want reachable", sslA.Reachability)
	}
}

func TestOSVLinkedMergedCandidateEcosystemTitle(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	rpmHost := models.Host{ID: "rpm-link-host", Hostname: "rpm-link-host", Distro: "rhel", DistroVersion: "9"}
	rpmFacts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "rpm-link-host", Distro: "rhel", DistroVersion: "9"},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "0:1.0", Arch: "i686", Ecosystem: "Red Hat", Manager: "rpm"},
			{Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "RHEL", Manager: "rpm"},
			{Name: "widget", Version: "0:1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "widget", Version: "1", Arch: "x86_64", Ecosystem: "RHEL:9", Manager: "rpm"},
		},
		LoadedLibraries: []models.LoadedLibrary{{
			PID: 501, ProcessStart: 12, PackageName: "openssl", Version: "1.0", Architecture: "x86_64", Provenance: "verified_package_owner",
		}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 501, Process: "httpd", Public: true}},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		},
	}
	q := &fakeOSV{vulns: map[string][]Vulnerability{
		"openssl@0:1.0": {{ID: "RHSA-7821", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7821"}}},
		"openssl@1.0":   {{ID: "RHSA-7822", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7822"}}},
		"widget@0:1":    {{ID: "RHSA-7823", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7823"}}},
		"widget@1":      {{ID: "RHSA-7824", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7824"}}},
	}}
	rpmRes := New(q).Analyze(context.Background(), models.DefaultWorkspaceID, rpmHost, models.Snapshot{ID: "s-rpmlink", HostID: rpmHost.ID, CreatedAt: now, CollectedAt: now, Facts: rpmFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var sslCVE, sslTox *models.Finding
	var widgetCount int
	for i := range rpmRes.Findings {
		f := &rpmRes.Findings[i]
		switch {
		case f.RuleID == RuleCVEPackage && f.Evidence["package"] == "openssl":
			sslCVE = f
		case f.RuleID == RuleToxicPublicService && f.Evidence["package"] == "openssl":
			sslTox = f
		case f.RuleID == RuleCVEPackage && f.Evidence["package"] == "widget":
			widgetCount++
		}
	}
	if sslCVE == nil || sslTox == nil {
		t.Fatalf("missing openssl CVE or toxic finding: cve=%+v tox=%+v", sslCVE, sslTox)
	}
	_, _, _, cvePID := models.ExtractFindingProductIdentity(*sslCVE)
	_, _, _, toxPID := models.ExtractFindingProductIdentity(*sslTox)
	if cvePID != "pkg:rhel/openssl@1.0" || toxPID != "pkg:rhel/openssl@1.0" || !strings.Contains(sslCVE.Title, "openssl 1.0") {
		t.Fatalf("linked candidate mismatch: cvePID=%q toxPID=%q title=%q", cvePID, toxPID, sslCVE.Title)
	}
	if widgetCount != 1 {
		t.Fatalf("Red Hat:9 + RHEL:9 widget findings = %d, want 1", widgetCount)
	}

	// Blank-eco dpkg widget@1 and debian widget@2 on Ubuntu 24.04 must produce distinct fingerprints.
	ubHost := models.Host{ID: "ub-mgr-host", Hostname: "ub-mgr-host", Distro: "ubuntu", DistroVersion: "24.04"}
	ubFacts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "ub-mgr-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "1", Arch: "amd64", Manager: "dpkg"},
			{Name: "widget", Version: "2", Arch: "amd64", Manager: "debian"},
		},
	}
	ubRes := New(&fakeOSV{vulns: map[string][]Vulnerability{
		"widget@1": {{ID: "USN-7831", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7831"}}},
		"widget@2": {{ID: "DSA-7832", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7832"}}},
	}}).Analyze(context.Background(), models.DefaultWorkspaceID, ubHost, models.Snapshot{ID: "s-ubmgr", HostID: ubHost.ID, CreatedAt: now, CollectedAt: now, Facts: ubFacts}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	var ubCVEs []models.Finding
	for _, f := range ubRes.Findings {
		if f.RuleID == RuleCVEPackage {
			ubCVEs = append(ubCVEs, f)
		}
	}
	if len(ubCVEs) != 2 || ubCVEs[0].Fingerprint == ubCVEs[1].Fingerprint {
		t.Fatalf("blank-eco dpkg/debian widget findings = %+v, want 2 distinct fingerprints", ubCVEs)
	}
}

func TestOSVQualifiedFedoraCentOSNoCrossMatch(t *testing.T) {
	t.Parallel()
	if osvEcosystemMatches("Fedora:9", "CentOS:9") || osvEcosystemMatches("Fedora:9", "Red Hat:9") || osvEcosystemMatches("CentOS:9", "Red Hat:9") {
		t.Fatal("qualified Fedora/CentOS/Red Hat ecosystems must not cross-match")
	}
	if !osvEcosystemMatches("Fedora:40", "Fedora:40") || !osvEcosystemMatches("Red Hat:9", "RHEL:9") {
		t.Fatal("matching Fedora:40 or Red Hat:9/RHEL:9 must match")
	}
	if !osvEcosystemMatches("Fedora", "Fedora:40") || osvEcosystemMatches("Fedora", "Red Hat:9") ||
		!osvEcosystemMatches("CentOS", "CentOS:9") || osvEcosystemMatches("CentOS", "Red Hat:9") {
		t.Fatal("unqualified Fedora/CentOS must match their own distro and not Red Hat:9")
	}
	now := time.Now().UTC()
	host := models.Host{ID: "tp-bundle-host", Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"}
	bundle := &OfflineBundle{
		Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-7920", Severity: models.SeverityHigh, Summary: "wildcard",
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Fixed: "2.0"}},
		}},
	}
	bundle.index()
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)
	tpPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	factsAlone := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{tpPkg},
	}
	factsColl := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "tp-bundle-host", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{
			tpPkg,
			{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "zlib", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	}
	resAlone := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-alone", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: factsAlone}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	resColl := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-coll", HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: factsColl}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
	findWidget := func(fs []models.Finding) *models.Finding {
		for i := range fs {
			if fs[i].RuleID == RuleCVEPackage && fs[i].Evidence["package"] == "widget" {
				return &fs[i]
			}
		}
		return nil
	}
	wAlone, wColl := findWidget(resAlone.Findings), findWidget(resColl.Findings)
	if wAlone == nil || wColl == nil || wAlone.Fingerprint != wColl.Fingerprint || wAlone.Evidence["ecosystem"] != models.EcosystemThirdParty || wColl.Evidence["ecosystem"] != models.EcosystemThirdParty {
		t.Fatalf("third-party wildcard bundle consistency: alone=%+v coll=%+v, want identical ThirdParty identity", wAlone, wColl)
	}

	// Removing wildcard bundle and rescanning with live OSV enabled must preserve unevaluated lp-ppa-test finding (solo or mixed).
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{}]}`))
	}))
	defer liveSrv.Close()
	liveClient := NewOSVClient(liveSrv.URL, liveSrv.Client())
	liveClient.SetOfflineBundle(nil, false)
	for _, tc := range []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{"solo_third_party", factsAlone},
		{"mixed_official_and_third_party", factsColl},
	} {
		f := tc.facts
		f.CollectorReports = map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion, CollectedAt: now},
		}
		liveRes := New(liveClient).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-live-" + tc.name, HostID: host.ID, CreatedAt: now, CollectedAt: now, Facts: f}, nil, models.DefaultPolicy(models.DefaultWorkspaceID), nil)
		CarryForwardUnverifiedFindingsWithOptions(&liveRes, f, map[string]models.Finding{wAlone.Fingerprint: *wAlone}, CarryForwardOptions{
			Host: host, ReferenceNow: now, CheckFreshness: true,
			OSVFailed: liveRes.OSVFailed, OSVEvaluated: liveRes.OSVEvaluated, OSVUnavailable: liveRes.OSVUnavailable,
		})
		if findWidget(liveRes.Findings) == nil {
			t.Fatalf("%s: removing bundle and rescanning with live OSV dropped unevaluated third-party finding", tc.name)
		}
	}
}

func TestOSVBareFedoraCentOSPreserveDistroNames(t *testing.T) {
	t.Parallel()
	if normalizeEcosystem("Fedora") != "Fedora" || normalizeEcosystem("fedora:40") != "Fedora:40" ||
		normalizeEcosystem("CentOS") != "CentOS" || normalizeEcosystem("centos:9") != "CentOS:9" {
		t.Fatalf("normalizeEcosystem bare Fedora/CentOS = (%q,%q,%q,%q)", normalizeEcosystem("Fedora"), normalizeEcosystem("fedora:40"), normalizeEcosystem("CentOS"), normalizeEcosystem("centos:9"))
	}
	fedPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Fedora", Manager: "rpm"}
	cenPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "CentOS", Manager: "rpm"}
	rhPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Ecosystem: "Red Hat", Manager: "rpm"}
	if OSVPackageCacheKey(fedPkg) == OSVPackageCacheKey(rhPkg) || OSVPackageCacheKey(cenPkg) == OSVPackageCacheKey(rhPkg) || OSVPackageCacheKey(fedPkg) == OSVPackageCacheKey(cenPkg) {
		t.Fatalf("Fedora/CentOS/Red Hat cache keys collided: fed=%q cen=%q rh=%q", OSVPackageCacheKey(fedPkg), OSVPackageCacheKey(cenPkg), OSVPackageCacheKey(rhPkg))
	}
	bundle := &OfflineBundle{
		GeneratedAt: time.Now(),
		Advisories: []models.TriageAdvisory{
			{ID: "FEDORA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8810"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Fedora:40", Introduced: "0", Fixed: "2.0"}}},
			{ID: "CENTOS-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8811"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "CentOS:9", Introduced: "0", Fixed: "2.0"}}},
			{ID: "RHSA-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8812"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	_, fedOutcomes, _, err := bundle.QueryBatchReport(context.Background(), []models.PackageInfo{fedPkg, cenPkg})
	if err != nil || len(fedOutcomes) != 2 ||
		len(fedOutcomes[0].Vulns) != 1 || fedOutcomes[0].Vulns[0].ID != "FEDORA-1" ||
		len(fedOutcomes[1].Vulns) != 1 || fedOutcomes[1].Vulns[0].ID != "CENTOS-1" {
		t.Fatalf("bare Fedora/CentOS bundle lookup = %+v err=%v", fedOutcomes, err)
	}
}

func TestOSVHeadRawDebianPPAFindingMixedRescan(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "ppa-live-host", Hostname: "ppa-live", OS: "linux", Distro: "debian", DistroVersion: "12"}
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
	ppaPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	offPkg := models.PackageInfo{Name: "curl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "Debian"}
	// Mixed official + PPA live-only rescan must preserve HEAD-persisted raw Debian:12 PPA finding via historical origin.
	mixedFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{offPkg, ppaPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	mixedRes := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-mix", HostID: host.ID, Facts: mixedFacts, CreatedAt: now}, nil, policy, nil)
	headPPAFP := Fingerprint(host.ID, RuleCVEPackage, "package", "widget", "debian:12")
	headPPA := models.Finding{
		ID: "f-head-ppa", HostID: host.ID, SnapshotID: "s-prev", Fingerprint: headPPAFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs: []string{"CVE-2026-8820"},
		Evidence: map[string]any{
			"package": "widget", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12",
			"evidence_snapshot_id": "s-prev",
		},
	}
	CarryForwardUnverifiedFindingsWithOptions(&mixedRes, mixedFacts, map[string]models.Finding{headPPAFP: headPPA}, CarryForwardOptions{
		Host: host, OSVEvaluated: mixedRes.OSVEvaluated, OSVFailed: mixedRes.OSVFailed, OSVUnavailable: mixedRes.OSVUnavailable,
		SnapshotPackages:       map[string][]models.PackageInfo{"s-prev": {offPkg, ppaPkg}},
		SnapshotDistroVersions: map[string]string{"s-prev": "12"},
	})
	gotPPA := ruleFindings(mixedRes.Findings, RuleCVEPackage)
	if len(gotPPA) != 1 || gotPPA[0].Fingerprint != headPPAFP || gotPPA[0].Evidence["osv_ecosystem"] != models.EcosystemThirdParty {
		t.Fatalf("mixed live rescan HEAD PPA findings = %+v, want preserved with osv_ecosystem=ThirdParty", gotPPA)
	}

	// Removing official curl leaving only unrelated PPA widget must NOT set OSVUnavailable and must resolve curl.
	onlyPPAFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{ppaPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	onlyPPARes := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ppa-only", HostID: host.ID, Facts: onlyPPAFacts, CreatedAt: now}, nil, policy, nil)
	if onlyPPARes.OSVUnavailable {
		t.Fatal("filtered-only live OSV batch must not set OSVUnavailable")
	}
	offFP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "debian:12")
	offPrev := models.Finding{
		ID: "f-off-curl", HostID: host.ID, SnapshotID: "s-prev", Fingerprint: offFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8821"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "evidence_snapshot_id": "s-prev"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&onlyPPARes, onlyPPAFacts, map[string]models.Finding{offFP: offPrev, headPPAFP: headPPA}, CarryForwardOptions{
		Host: host, OSVEvaluated: onlyPPARes.OSVEvaluated, OSVFailed: onlyPPARes.OSVFailed, OSVUnavailable: onlyPPARes.OSVUnavailable,
		SnapshotPackages:       map[string][]models.PackageInfo{"s-prev": {offPkg, ppaPkg}},
		SnapshotDistroVersions: map[string]string{"s-prev": "12"},
	})
	onlyPPACVEs := ruleFindings(onlyPPARes.Findings, RuleCVEPackage)
	if len(onlyPPACVEs) != 1 || onlyPPACVEs[0].Fingerprint != headPPAFP {
		t.Fatalf("filtered-only live batch CVEs = %+v, want only PPA widget preserved and removed curl resolved", onlyPPACVEs)
	}
}

func TestOSVToxicFindingsPersistReleaseQualifiedEcosystem(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "tox-eco-host", Hostname: "tox-eco", OS: "linux", Distro: "ubuntu", DistroVersion: "22.04"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "22.04"},
		Packages:              []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		Ports:                 []models.ListeningSocket{{Port: 80, Protocol: "tcp", BindAddress: "0.0.0.0", Process: "nginx", PID: 42, Public: true}},
		Firewall:              models.FirewallPosture{Active: true, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	res := New(&fakeOSV{vulns: map[string][]Vulnerability{"nginx@1.0": {{ID: "USN-TOX-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8830"}}}}}).
		AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-tox", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil, AnalyzeOptions{ReferenceNow: now})
	tox := mustRule(t, res.Findings, RuleToxicPublicService)
	if tox.Evidence["ecosystem"] != "Ubuntu" || tox.Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
		t.Fatalf("emitted toxic evidence = %+v, want ecosystem=Ubuntu and osv_ecosystem=Ubuntu:22.04", tox.Evidence)
	}
	// Legacy toxic finding without ecosystem/osv_ecosystem recovered from raw Ubuntu 22.04 inventory must persist Ubuntu:22.04.
	legToxFP := Fingerprint(host.ID, RuleToxicPublicService, "service", "nginx", "80")
	legTox := models.Finding{
		ID: "f-leg-tox", HostID: host.ID, SnapshotID: "s-tox", Fingerprint: legToxFP,
		RuleID: RuleToxicPublicService, Category: models.CategoryToxicCombo, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8830"},
		Evidence: map[string]any{"package": "nginx", "version": "1.0", "port": 80, "evidence_snapshot_id": "s-tox"},
	}
	emptyRes := AnalysisResult{OSVFailed: true}
	CarryForwardUnverifiedFindingsWithOptions(&emptyRes, facts, map[string]models.Finding{legToxFP: legTox}, CarryForwardOptions{
		Host: host, OSVFailed: true,
		SnapshotPackages:       map[string][]models.PackageInfo{"s-tox": facts.Packages},
		SnapshotDistroVersions: map[string]string{"s-tox": "22.04"},
	})
	carriedTox := mustRule(t, emptyRes.Findings, RuleToxicPublicService)
	if carriedTox.Evidence["osv_ecosystem"] != "Ubuntu:22.04" {
		t.Fatalf("carried legacy toxic osv_ecosystem = %v, want Ubuntu:22.04", carriedTox.Evidence["osv_ecosystem"])
	}
}

func TestOSVFilteredOnlyMultiArchPPACollision(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "ppa-coll-host", Hostname: "ppa-coll", OS: "linux", Distro: "debian", DistroVersion: "12"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected live OSV request for filtered-only PPA batch: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := NewOSVClient(srv.URL, srv.Client())
	ppaAmd := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	ppa386 := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}
	_, rep, err := client.QueryBatchReport(context.Background(), []models.PackageInfo{ppaAmd, ppa386})
	if err != nil || rep.PackageKeyCollision || rep.Incomplete() {
		t.Fatalf("filtered-only dual-arch PPA report = %+v err=%v, want non-collision complete", rep, err)
	}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:              []models.PackageInfo{ppaAmd, ppa386},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-ppac", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
	if res.OSVFailed || res.OSVUnavailable {
		t.Fatalf("filtered-only dual-arch PPA flags = failed:%t unavailable:%t, want both false", res.OSVFailed, res.OSVUnavailable)
	}
	offFP := Fingerprint(host.ID, RuleCVEPackage, "package", "curl", "debian:12")
	offPrev := models.Finding{
		ID: "f-off-rm", HostID: host.ID, SnapshotID: "s-old", Fingerprint: offFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8860"},
		Evidence: map[string]any{"package": "curl", "version": "1.0", "arch": "amd64", "ecosystem": "Debian:12", "osv_ecosystem": "Debian:12"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{offFP: offPrev}, CarryForwardOptions{
		Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
	})
	if got := ruleFindings(res.Findings, RuleCVEPackage); len(got) != 0 {
		t.Fatalf("removed official curl remained under dual-arch PPA inventory: %+v", got)
	}
}

func TestOSVLinuxMetaExcludedTrackedUnevaluated(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "meta-excl-host", Hostname: "meta-excl", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"}
	policy := models.DefaultPolicy(models.DefaultWorkspaceID)
	policy.EnableOSV = true
	bundle := &OfflineBundle{
		GeneratedAt: now,
		Advisories: []models.TriageAdvisory{{
			ID: "USN-UNREL", Severity: models.SeverityLow, Aliases: []string{"CVE-2026-8920"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "zlib", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}},
		}},
	}
	client := NewOSVClient("http://127.0.0.1:1", nil)
	client.SetOfflineBundle(bundle, true)
	metaPkg := models.PackageInfo{Name: "linux-oracle", Version: "6.8.0-1010", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"}
	zlibPkg := models.PackageInfo{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	facts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: host.Hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              []models.PackageInfo{metaPkg, zlibPkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  lane4aKernelTestReport(now),
			"ports":     lane4aKernelTestReport(now),
			"processes": lane4aKernelTestReport(now),
		},
	}
	res := New(client).Analyze(context.Background(), models.DefaultWorkspaceID, host, models.Snapshot{ID: "s-meta", HostID: host.ID, Facts: facts, CreatedAt: now}, nil, policy, nil)
	prevFP := Fingerprint(host.ID, RuleCVEPackage, "package", "linux-oracle", "ubuntu:24.04")
	prev := models.Finding{
		ID: "f-linux-oracle", HostID: host.ID, SnapshotID: "s-old", Fingerprint: prevFP,
		RuleID: RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		CVEIDs:   []string{"CVE-2026-8921"},
		Evidence: map[string]any{"package": "linux-oracle", "version": "6.8.0-1010", "ecosystem": "Ubuntu:24.04", "osv_ecosystem": "Ubuntu:24.04"},
	}
	CarryForwardUnverifiedFindingsWithOptions(&res, facts, map[string]models.Finding{prevFP: prev}, CarryForwardOptions{
		Host: host, OSVEvaluated: res.OSVEvaluated, OSVFailed: res.OSVFailed, OSVUnavailable: res.OSVUnavailable,
	})
	foundOracle := false
	for _, f := range ruleFindings(res.Findings, RuleCVEPackage) {
		if f.Fingerprint == prevFP {
			foundOracle = true
		}
	}
	if !foundOracle {
		t.Fatalf("linux-oracle switched to linux-meta-oracle was dropped despite bundle-excluded source: %+v", ruleFindings(res.Findings, RuleCVEPackage))
	}
}
