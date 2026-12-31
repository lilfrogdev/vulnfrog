package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVRegressR79ToR88(t *testing.T) {
	t.Parallel()
	nowHyb := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)

	kCollPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
	}
	kCollSnap := models.Snapshot{
		ID: "snap-kcoll", CreatedAt: nowHyb,
		Facts: lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", kCollPkgs),
	}

	r75CollPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
	}
	r75CollFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "r75-coll-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              r75CollPkgs,
		CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}

	r76KernPkgs := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.123-1"),
	}
	r76KernFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", r76KernPkgs)

	r78RPMFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "rhel9-r78", Distro: "rhel", DistroVersion: "9"},
		Packages: []models.PackageInfo{
			{Name: "rpmreintro", Version: "0:1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "rpmreintro", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
		CollectorReports: map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}

	// R79 #1: Unmatched live binary [0,6.1.118-1) + peer linux [6.1.122-1,inf) merged with bundled binary [0,6.1.121-1) must retain peer reintroduction across cold & cached runs.
	r79PeerBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R79-UNMATCHED-PEER", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7901"},
			AffectedPackages: []models.AdvisoryAffectedPackage{
				{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r79 peer bundle: %v", err)
	}
	r79PeerBundle, err := ParseOfflineBundle(r79PeerBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r79 peer: %v", err)
	}
	r79PeerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "linux-image-6.1.0-27-amd64" && q.Version == "6.1.119-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R79-UNMATCHED-PEER", "summary": "unmatched live binary with peer linux reintro",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{
						{
							"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.118-1"}}}},
						},
						{
							"package": map[string]any{"name": "linux", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "6.1.122-1"}}}},
						},
					},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r79PeerSrv.Close()
	r79PeerClient := NewOSVClient(r79PeerSrv.URL, r79PeerSrv.Client())
	r79PeerClient.SetOfflineBundle(r79PeerBundle, false)
	for pass := 0; pass < 2; pass++ {
		res := New(r79PeerClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-peer-host", Distro: "debian", DistroVersion: "12"}, models.Snapshot{ID: "snap-r79-peer", CreatedAt: nowHyb, Facts: r76KernFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var kf *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				kf = &res.Findings[i]
				break
			}
		}
		if kf == nil {
			t.Fatalf("pass %d: expected running kernel CVE finding, got %+v", pass, res.Findings)
		}
		if kf.RemediationCmd == "sudo reboot" {
			t.Fatalf("pass %d: unmatched live peer reintro falsely recommended sudo reboot: %+v", pass, kf)
		}
		if _, hasFixes := kf.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("pass %d: unmatched live peer reintro falsely emitted advisory_fixes: %+v", pass, kf.Evidence)
		}
		if nonMono, _ := kf.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("pass %d: unmatched live peer reintro missing fix_non_monotonic=true: %+v", pass, kf.Evidence)
		}
	}

	// R79 #3: Equivalent RPM versions split across matched 0:1.0-1 [0,2.0-1) and unmatched 1.0-1 [3.0-1,inf) must preserve fix_non_monotonic.
	r79SplitRPMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "rpmreintro" && q.Version == "0:1.0-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "CVE-2026-7903", "summary": "rpm matched epoch",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0-1"}}}},
					}},
				}}}
			} else if q.Package.Name == "rpmreintro" && q.Version == "1.0-1" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "CVE-2026-7903", "summary": "rpm unmatched reintro",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "rpmreintro", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "3.0-1"}}}},
					}},
				}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r79SplitRPMSrv.Close()
	r79SplitRPMClient := NewOSVClient(r79SplitRPMSrv.URL, r79SplitRPMSrv.Client())
	for pass := 0; pass < 2; pass++ {
		res := New(r79SplitRPMClient).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "rhel9-r79", Distro: "rhel", DistroVersion: "9"}, models.Snapshot{ID: "snap-r79-rpm", CreatedAt: nowHyb, Facts: r78RPMFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var rf *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "rpmreintro" {
				rf = &res.Findings[i]
				break
			}
		}
		if rf == nil {
			t.Fatalf("pass %d: expected rpmreintro finding, got %+v", pass, res.Findings)
		}
		if nonMono, _ := rf.Evidence["fix_non_monotonic"].(bool); !nonMono {
			t.Fatalf("pass %d: split equivalent RPM versions lost unmatched reintroduction: %+v", pass, rf.Evidence)
		}
	}

	// R79 #5: Direct New(bundle) must isolate colliding ecosystems via QueryBatchOSVReport without setting OSVFailed.
	r79CollBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "USN-R79-COLL", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7905"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "foo", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2"}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal r79 coll bundle: %v", err)
	}
	r79CollBundle, err := ParseOfflineBundle(r79CollBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r79 coll: %v", err)
	}
	r79CollRes := New(r79CollBundle).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-coll-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-coll", CreatedAt: nowHyb, Facts: r75CollFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r79CollRes.OSVFailed {
		t.Fatalf("direct New(bundle) colliding ecosystems set OSVFailed=true")
	}
	var r79CollCVEs []models.Finding
	for _, f := range r79CollRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r79CollCVEs = append(r79CollCVEs, f)
		}
	}
	if len(r79CollCVEs) != 1 || r79CollCVEs[0].Evidence["ecosystem"] != "Ubuntu:24.04" {
		t.Fatalf("direct New(bundle) colliding ecosystems CVE findings = %+v, want sole Ubuntu:24.04 finding", r79CollCVEs)
	}

	// R79 #6: Unmatched arm64 bar@1 outcome on amd64-only inventory must neither suppress coarse fallback nor invent an arm64 target.
	r79BarPkgs := []models.PackageInfo{
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
		{Name: "bar", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	r79BarFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"},
		Packages:              r79BarPkgs,
		CollectorReports:      map[string]models.CollectorReport{"packages": lane4aKernelTestReport(nowHyb)},
	}
	r79EmptyArmRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"bar@1": {{ID: "USN-BAR-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7906"}}}},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				{Name: "bar", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	r79EmptyArmRes := New(r79EmptyArmRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-bar1", CreatedAt: nowHyb, Facts: r79BarFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	foundBarCoarse := false
	for _, f := range r79EmptyArmRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "bar" && f.Evidence["arch"] == "amd64" {
			foundBarCoarse = true
		}
	}
	if !foundBarCoarse {
		t.Fatalf("empty unmatched arm64 bar@1 suppressed amd64 coarse fallback: %+v", r79EmptyArmRes.Findings)
	}
	r79PosArmRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				{Name: "bar", Version: "1", Arch: "arm64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-BAR-ARM", Severity: models.SeverityHigh}}},
			},
		},
	}
	r79PosArmRes := New(r79PosArmRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r79-bar-host", Distro: "ubuntu", DistroVersion: "24.04"}, models.Snapshot{ID: "snap-r79-bar2", CreatedAt: nowHyb, Facts: r79BarFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r79PosArmRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "bar" {
			t.Fatalf("positive unmatched arm64 outcome invented uninstalled bar target: %+v", f)
		}
	}

	// R79 #7: Archless positive linux@6.1.119-1 outcome must merge into confirmed running kernel alias instead of emitting a separate linux finding.
	r79ArchlessSrcRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "foo", Version: "1", Arch: "amd64", Ecosystem: "Alpine:v3.20"},
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KBIN-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7907"}}}},
				{Name: "linux", Version: "6.1.119-1", Arch: "", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-KSRC-R79", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-7908"}}}},
			},
		},
	}
	r79ArchlessRes := New(r79ArchlessSrcRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "kcoll-host", Distro: "debian", DistroVersion: "12"}, kCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r79KernCVEs []string
	for _, f := range r79ArchlessRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if f.Evidence["package"] == "linux" {
			t.Fatalf("archless linux source outcome emitted separate linux finding: %+v", f)
		}
		if f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r79KernCVEs = append(r79KernCVEs, f.CVEIDs...)
		}
	}
	if !slices.Contains(r79KernCVEs, "CVE-2026-7907") || !slices.Contains(r79KernCVEs, "CVE-2026-7908") {
		t.Fatalf("archless linux source outcome CVEs on running kernel = %+v, want both CVE-2026-7907 and CVE-2026-7908", r79KernCVEs)
	}

	// R79 #8: Successful negative SEMVER comparison for standalone versions:["1.0.0-1"] below fix 1.0.0 must not fall through to Debian ordering.
	r79SemRanges := []versionRange{
		{introduced: "0", fixed: "1.0.0", ecosystem: "Debian:12", rangeType: "SEMVER"},
		{versions: []string{"1.0.0-1"}, ecosystem: "Debian:12"},
	}
	if hasAffectedVersionAtOrAbove("Debian:12", "semver", r79SemRanges, "1.0.0") {
		t.Fatal("SEMVER [0,1.0.0) + standalone versions:[1.0.0-1] falsely flagged fix_non_monotonic via Debian fallback")
	}

	// R79 #9: Direct OfflineBundle.QueryBatchOSVReport must filter linux-meta packages identically to OSVClient.
	r79MetaBundleRaw, err := json.Marshal(OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "USN-META-R79", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-oracle", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "9.0"}}},
			{ID: "USN-ZLIB-R79", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "zlib", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
		},
	})
	if err != nil {
		t.Fatalf("marshal r79 meta bundle: %v", err)
	}
	r79MetaBundle, err := ParseOfflineBundle(r79MetaBundleRaw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle r79 meta: %v", err)
	}
	r79MetaOut, r79MetaRep, r79MetaErr := r79MetaBundle.QueryBatchOSVReport(context.Background(), []models.PackageInfo{
		{Name: "linux-oracle", Version: "6.8.0-1010", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Source: "linux-meta-oracle"},
		{Name: "zlib", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	})
	if r79MetaErr != nil || r79MetaRep.FilteredPackageCount != 1 || len(r79MetaOut["linux-oracle@6.8.0-1010"]) != 0 || len(r79MetaOut["zlib@1.0"]) != 1 {
		t.Fatalf("direct bundle QueryBatchOSVReport linux-meta filter = (out:%+v, rep:%+v, err:%v), want linux-oracle filtered and zlib matched", r79MetaOut, r79MetaRep, r79MetaErr)
	}

	// R80 #3: Collision coverage and target selection must use consistent canonical ecosystem and RPM-version keys while preserving inventory spelling.
	r80CollSnap := models.Snapshot{
		ID: "snap-r80-coll", HostID: "r80-coll-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
		},
	}
	r80CollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9", Vulns: []Vulnerability{{ID: "RHSA-R80-3", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8003"}}}},
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	r80CollRes := New(r80CollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r80-coll-host", Distro: "rhel", DistroVersion: "9.4"}, r80CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r80CollRes.OSVFailed {
		t.Fatalf("r80 colliding RHEL:9/1-1 alias outcome marked OSVFailed=true (incomplete=%+v)", r80CollRes.IncompleteOSVPackages)
	}
	var r80CollCVEs []models.Finding
	for _, f := range r80CollRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r80CollCVEs = append(r80CollCVEs, f)
		}
	}
	if len(r80CollCVEs) != 1 || !slices.Contains(r80CollCVEs[0].CVEIDs, "CVE-2026-8003") || r80CollCVEs[0].Evidence["version"] != "0:1-1" || r80CollCVEs[0].Evidence["ecosystem"] != "Red Hat:9" {
		t.Fatalf("r80 colliding RHEL:9/1-1 findings = %+v, want 1 CVE-2026-8003 preserving 0:1-1 and Red Hat:9", r80CollCVEs)
	}

	// R80 #4: Positive PerPackage outcome with empty coarse map and PackageKeyCollision=false must emit findings.
	r80NonCollSnap := models.Snapshot{
		ID: "snap-r80-noncoll", HostID: "r80-noncoll-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{
				{Name: "curl", Version: "8.5.0-2ubuntu10", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
			},
		},
	}
	r80NonCollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: false,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "curl", Version: "8.5.0-2ubuntu10", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-R80-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8004"}}}},
			},
		},
	}
	r80NonCollRes := New(r80NonCollRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r80-noncoll-host", Distro: "ubuntu", DistroVersion: "24.04"}, r80NonCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r80NonCollCVEs []models.Finding
	for _, f := range r80NonCollRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r80NonCollCVEs = append(r80NonCollCVEs, f)
		}
	}
	if len(r80NonCollCVEs) != 1 || !slices.Contains(r80NonCollCVEs[0].CVEIDs, "CVE-2026-8004") {
		t.Fatalf("r80 non-colliding PerPackage-only findings = %+v, want 1 CVE-2026-8004", r80NonCollCVEs)
	}

	// R81 #2: Carry-forward must match canonical RPM/ecosystem incomplete keys (rhel:9 foo@1-1 protects open foo@0:1-1 Red Hat:9).
	r81CarryHost := models.Host{ID: "r81-carry-host", Distro: "rhel", DistroVersion: "9.4"}
	r81CarryFacts := models.SnapshotFacts{
		Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{
			{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
	}
	r81OpenFP := Fingerprint("r81-carry-host", RuleCVEPackage, "package", "foo", "red hat:9")
	r81Prev := map[string]models.Finding{
		r81OpenFP: {
			ID: "f-r81-open", Fingerprint: r81OpenFP, RuleID: RuleCVEPackage, Category: models.CategoryCVE,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, CVEIDs: []string{"CVE-2026-8102"},
			Evidence: map[string]any{"package": "foo", "version": "0:1-1", "ecosystem": "Red Hat:9", "osv_ecosystem": "Red Hat:9", "manager": "rpm"},
		},
	}
	r81CarryRes := AnalysisResult{
		OSVFailed:             true,
		OSVEvaluated:          true,
		IncompleteOSVPackages: map[string]struct{}{"rhel:9\x00foo\x001-1": {}},
	}
	CarryForwardUnverifiedFindingsWithOptions(&r81CarryRes, r81CarryFacts, r81Prev, CarryForwardOptions{
		Host: r81CarryHost, OSVFailed: true, OSVEvaluated: true, ReferenceNow: nowHyb,
	})
	if len(r81CarryRes.Findings) != 1 || r81CarryRes.Findings[0].Fingerprint != r81OpenFP {
		t.Fatalf("R81 #2 carry-forward dropped open foo@0:1-1 on rhel:9/1-1 incomplete key: %+v", r81CarryRes.Findings)
	}

	// R81 #3: Canonical RHEL PerPackage outcome for foo@1-1 matching RPM foo@0:1-1 must not suppress Debian foo@1-1 coarse fallback.
	r81FallbackSnap := models.Snapshot{
		ID: "snap-r81-fb", HostID: "r81-fb-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
		},
	}
	r81FallbackRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"foo@1-1": {{ID: "DSA-R81-DEB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8103"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: false,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9"},
			},
		},
	}
	r81FallbackRes := New(r81FallbackRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r81-fb-host", Distro: "rhel", DistroVersion: "9.4"}, r81FallbackSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r81DebFound bool
	for _, f := range r81FallbackRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["ecosystem"] == "Debian:12" && slices.Contains(f.CVEIDs, "CVE-2026-8103") {
			r81DebFound = true
		}
	}
	if !r81DebFound {
		t.Fatalf("R81 #3 RHEL canonical outcome suppressed Debian foo@1-1 coarse finding: %+v", r81FallbackRes.Findings)
	}

	// R81 #4: Explicit affected RPM version 5.14.0-525.el9 must match installed 0:5.14.0-525.el9 and block sudo reboot while preserving case and non-RPM semantics.
	if explicitVersionMatchesForEcosystem("Red Hat:9", "5.14.0-525.EL9", "0:5.14.0-525.el9") {
		t.Fatal("explicitVersionMatchesForEcosystem folded case on RPM version")
	}
	if explicitVersionMatchesForEcosystem("Debian:12", "1.0-1", "0:1.0-1") {
		t.Fatal("explicitVersionMatchesForEcosystem normalized 0: epoch on Debian")
	}
	r81Obs := &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &nowHyb}
	r81KernSnap := models.Snapshot{
		ID: "snap-r81-kern", HostID: "r81-kern-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			AgentCapabilities:     []string{models.CapabilityEvidenceCoverageV1, models.CapabilityKernelPosture},
			Host: models.HostMetadata{
				OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64",
				Kernel: "5.14.0-503.el9.x86_64", KernelVersion: "5.14.0-503.el9.x86_64",
				KernelObservation: r81Obs,
				KernelLivepatch:   &models.KernelLivepatchInfo{Active: false, State: models.ObservationStateAbsent},
			},
			CollectorReports: map[string]models.CollectorReport{
				"host":     lane4aKernelTestReport(nowHyb),
				"packages": lane4aKernelTestReport(nowHyb),
			},
			Packages: []models.PackageInfo{
				{Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
				{Name: "kernel-core", Version: "0:5.14.0-525.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
			},
		},
	}
	r81KernSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "kernel-core" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "RHSA-R81-EXP", "summary": "reintroduced explicit rpm version", "aliases": []string{"CVE-2026-8104"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package":  map[string]any{"name": "kernel-core", "ecosystem": "Red Hat:9"},
						"ranges":   []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "5.14.0-510.el9"}}}},
						"versions": []string{"5.14.0-525.el9"},
					}},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r81KernSrv.Close()
	r81KernRes := New(NewOSVClient(r81KernSrv.URL, r81KernSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r81-kern-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r81KernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r81KernFinding *models.Finding
	for i := range r81KernRes.Findings {
		if r81KernRes.Findings[i].RuleID == RuleCVEPackage && r81KernRes.Findings[i].Evidence["package"] == "kernel-core" {
			r81KernFinding = &r81KernRes.Findings[i]
			break
		}
	}
	if r81KernFinding == nil {
		t.Fatalf("R81 #4 expected kernel-core CVE finding, got %+v", r81KernRes.Findings)
	}
	if r81KernFinding.RemediationCmd == "sudo reboot" {
		t.Fatalf("R81 #4 falsely recommended sudo reboot when installed 0:5.14.0-525.el9 is explicitly affected: %+v", r81KernFinding)
	}
	if nonMono, _ := r81KernFinding.Evidence["fix_non_monotonic"].(bool); !nonMono {
		t.Fatalf("R81 #4 missing fix_non_monotonic=true: %+v", r81KernFinding.Evidence)
	}
	// Verify explicit RPM version matching in offline bundle evaluation too.
	r81ExpStatus, _, _ := evaluateVersionRangesForEcosystem("Red Hat:9", []versionRange{{versions: []string{"5.14.0-525.el9"}, ecosystem: "Red Hat:9"}}, "0:5.14.0-525.el9")
	if r81ExpStatus != versionAffected {
		t.Fatalf("evaluateVersionRangesForEcosystem explicit RPM 0: epoch = %v, want versionAffected", r81ExpStatus)
	}
	// R82 #4: Separate kernel-reboot-required finding must preserve posture observation with neutral wording and no sudo reboot when installed kernel is affected.
	var r82RebootFinding *models.Finding
	for i := range r81KernRes.Findings {
		if r81KernRes.Findings[i].RuleID == RuleKernelRebootRequired {
			r82RebootFinding = &r81KernRes.Findings[i]
			break
		}
	}
	if r82RebootFinding == nil {
		t.Fatalf("R82 #4 missing RuleKernelRebootRequired posture observation: %+v", r81KernRes.Findings)
	}
	if r82RebootFinding.RemediationCmd != "" || strings.Contains(strings.ToLower(r82RebootFinding.Title), "patched") {
		t.Fatalf("R82 #4 kernel-reboot-required claimed patched or emitted sudo reboot: %+v", r82RebootFinding)
	}

	// R82 #1: Replacing an unscoped bundle covering PPA widget@1.0 with a Debian-only bundle must preserve existing finding in carry-forward for both direct and airgapped clients.
	r82PPAPkg := models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"}
	r82PPASnap := models.Snapshot{
		ID: "snap-r82-ppa", HostID: "r82-ppa-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
			Packages: []models.PackageInfo{r82PPAPkg},
		},
	}
	r82PPAHost := models.Host{ID: "r82-ppa-host", Distro: "ubuntu", DistroVersion: "24.04"}
	r82UnscopedBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"ADV-R82-PPA","severity":"HIGH","aliases":["CVE-2026-8201"],"affected_packages":[{"name":"widget","introduced":"0","fixed":"2.0"}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r82 unscoped: %v", err)
	}
	r82DebOnlyBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R82-DEB","severity":"HIGH","aliases":["CVE-2026-8202"],"affected_packages":[{"name":"widget","ecosystem":"Debian:12","introduced":"0","fixed":"2.0"}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r82 deb-only: %v", err)
	}
	r82InitRes := New(r82UnscopedBundle).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r82PrevPPA map[string]models.Finding
	for _, f := range r82InitRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if r82PrevPPA == nil {
				r82PrevPPA = map[string]models.Finding{}
			}
			r82PrevPPA[f.Fingerprint] = f
		}
	}
	if len(r82PrevPPA) != 1 {
		t.Fatalf("R82 #1 expected 1 initial PPA finding, got %+v", r82InitRes.Findings)
	}
	r82AirgapClient := NewOSVClient("http://127.0.0.1:1", nil)
	r82AirgapClient.SetOfflineBundle(r82DebOnlyBundle, true)
	for _, tc := range []struct {
		name string
		osv  OSVQuerier
	}{
		{name: "direct-bundle", osv: r82DebOnlyBundle},
		{name: "airgap-client", osv: r82AirgapClient},
	} {
		res2 := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		CarryForwardUnverifiedFindingsWithOptions(&res2, r82PPASnap.Facts, r82PrevPPA, CarryForwardOptions{
			Host: r82PPAHost, OSVFailed: res2.OSVFailed, OSVEvaluated: res2.OSVEvaluated, OSVUnavailable: res2.OSVUnavailable, ReferenceNow: nowHyb,
		})
		found := false
		for _, f := range res2.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
				found = true
			}
		}
		if !found {
			t.Fatalf("R82 #1 %s dropped PPA finding after switching to Debian-only bundle (uneval=%+v findings=%+v)", tc.name, res2.UnevaluatedOSVPackages, res2.Findings)
		}
	}

	// R82 #2: Empty RHEL x86_64 outcome matching RPM foo@0:1-1 must not suppress PPA or RHEL aarch64 foo@1-1 coarse fallback.
	for _, tc := range []struct {
		name    string
		sibling models.PackageInfo
		wantCVE string
	}{
		{
			name:    "ppa-sibling",
			sibling: models.PackageInfo{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
			wantCVE: "CVE-2026-8211",
		},
		{
			name:    "rhel-aarch64-sibling",
			sibling: models.PackageInfo{Name: "foo", Version: "1-1", Arch: "aarch64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			wantCVE: "CVE-2026-8212",
		},
	} {
		snap := models.Snapshot{
			ID: "snap-r82-" + tc.name, HostID: "r82-fb-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
				Packages: []models.PackageInfo{
					{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
					tc.sibling,
				},
			},
		}
		rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{
				"foo@1-1": {{ID: "ADV-R82-" + tc.name, Severity: models.SeverityHigh, Aliases: []string{tc.wantCVE}}},
			},
			report: OSVBatchReport{
				OSVEvaluated: true, PackageKeyCollision: false,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9"},
				},
			},
		}
		res := New(rep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r82-fb-host", Distro: "rhel", DistroVersion: "9.4"}, snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		found := false
		for _, f := range res.Findings {
			if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, tc.wantCVE) {
				found = true
			}
		}
		if !found {
			t.Fatalf("R82 #2 %s coarse fallback was suppressed: %+v", tc.name, res.Findings)
		}
	}

	// R82 #5: Shared ResolveKernelSourceAlias must match archless ecosystem-empty kernel@0:5.14.0-503.el9 to epochless RHEL alias, never strip 0: on Debian, and fail closed on ambiguity.
	r82AliasMap := map[string]models.PackageInfo{
		"kernel@5.14.0-503.el9": {Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
		"linux@6.1.119-1":       {Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	if sk, ap, ok := ResolveKernelSourceAlias(r82AliasMap, "kernel", "0:5.14.0-503.el9", ""); !ok || sk != "kernel@5.14.0-503.el9" || ap.Name != "kernel-core" {
		t.Fatalf("R82 #5 ResolveKernelSourceAlias RPM empty-eco = (%q, %+v, %v), want kernel@5.14.0-503.el9", sk, ap, ok)
	}
	if _, _, ok := ResolveKernelSourceAlias(r82AliasMap, "linux", "0:6.1.119-1", ""); ok {
		t.Fatal("R82 #5 ResolveKernelSourceAlias stripped 0: epoch from Debian source outcome")
	}
	r82AmbigMap := map[string]models.PackageInfo{
		"kernel@5.14.0-503.el9":   {Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		"kernel@0:5.14.0-503.el9": {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Rocky:9", Manager: "rpm"},
	}
	if sk, ap, ok := ResolveKernelSourceAlias(r82AmbigMap, "kernel", "0:5.14.0-503.el9", ""); !ok || sk != "kernel@0:5.14.0-503.el9" || ap.Ecosystem != "Rocky:9" {
		t.Fatalf("R83 #10 ResolveKernelSourceAlias exact match = (%q, %+v, %v), want kernel@0:5.14.0-503.el9 Rocky:9", sk, ap, ok)
	}
	r82AmbigMap2 := map[string]models.PackageInfo{
		"kernel@0:5.14.0-503.el9":  {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		"kernel@0:5.14.0-503.el9 ": {Name: "kernel-core", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Rocky:9", Manager: "rpm"},
	}
	if _, _, ok := ResolveKernelSourceAlias(r82AmbigMap2, "kernel", "5.14.0-503.el9", ""); ok {
		t.Fatal("R82 #5 ResolveKernelSourceAlias did not fail closed on ambiguous empty-eco match")
	}

	// R82 #6: Unsupported offline bundle range types (GIT, other) must fail closed for parsed and directly constructed bundles without fabricating fixes.
	for _, badRT := range []string{"GIT", "other"} {
		rawBad, err := json.Marshal(OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R82-BAD-" + badRT, Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "widget", Ecosystem: "Debian:12", RangeType: badRT, Introduced: "0", Fixed: "deadbeef",
				}},
			}},
		})
		if err != nil {
			t.Fatalf("marshal bad bundle %s: %v", badRT, err)
		}
		if _, err := ParseOfflineBundle(rawBad); err == nil {
			t.Fatalf("R82 #6 ParseOfflineBundle accepted unsupported RangeType=%q", badRT)
		}
		directBad := &OfflineBundle{
			GeneratedAt: nowHyb,
			Advisories: []models.TriageAdvisory{{
				ID: "ADV-R82-BAD-" + badRT, Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "widget", Ecosystem: "Debian:12", RangeType: badRT, Introduced: "0", Fixed: "deadbeef",
				}},
			}},
		}
		badOut, badRep, badErr := directBad.QueryBatchOSVReport(context.Background(), []models.PackageInfo{
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		})
		if badErr == nil || !badRep.Incomplete() || len(badOut) != 0 {
			t.Fatalf("R82 #6 direct bundle RangeType=%q = (out=%+v, incomplete=%v, err=%v), want error + incomplete + empty out", badRT, badOut, badRep.Incomplete(), badErr)
		}
		if _, fixed, _ := evaluateVersionRangesForEcosystem("Debian:12", []versionRange{{introduced: "0", fixed: "deadbeef", ecosystem: "Debian:12", rangeType: badRT}}, "1.0"); fixed != "" {
			t.Fatalf("R82 #6 evaluateVersionRangesForEcosystem fabricated fixed=%q for RangeType=%q", fixed, badRT)
		}
		// R83 #9: Directly constructed unsupported-range bundle must also fail GetAdvisory and offline TriageEngine.Evaluate.
		if _, err := directBad.GetAdvisory(context.Background(), "ADV-R82-BAD-"+badRT); err == nil {
			t.Fatalf("R83 #9 GetAdvisory accepted directly constructed RangeType=%q", badRT)
		}
		badTriage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: directBad})
		badTriageHosts := []TriageHostInput{{
			Host: models.Host{ID: "h-triage", Hostname: "triage-host", Distro: "debian", DistroVersion: "12"},
			Snapshot: &models.Snapshot{ID: "s-triage", CreatedAt: nowHyb, Facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Distro: "debian", DistroVersion: "12", Arch: "amd64"},
				Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			}},
		}}
		if trResp, trErr := badTriage.Evaluate(context.Background(), models.TriageRequest{CVEID: "ADV-R82-BAD-" + badRT}, badTriageHosts); trErr == nil {
			t.Fatalf("R83 #9 offline triage accepted RangeType=%q without error: %+v", badRT, trResp)
		}
	}

	// R83 #1: Same advisory fixing running Debian -27 at 6.1.120-1 while explicitly affecting installed -28 at 6.1.120-1 must block sudo reboot and advisory_fixes.
	r83DebPkgs := []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	}
	r83DebFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", r83DebPkgs)
	r83DebSnap := models.Snapshot{ID: "snap-r83-1", HostID: "host_1", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r83DebFacts}
	r83DebHost := models.Host{ID: "host_1", Hostname: "deb-kern", OS: "linux", Distro: "debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64"}
	r83BinSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if q.Package.Name == "linux-image-6.1.0-27-amd64" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R83-BIN28", "summary": "affects installed -28 too", "aliases": []string{"CVE-2026-8301"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{
						{
							"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"},
							"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.120-1"}}}},
						},
						{
							"package":  map[string]any{"name": "linux-image-6.1.0-28-amd64", "ecosystem": "Debian:12"},
							"versions": []string{"6.1.120-1"},
						},
					},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r83BinSrv.Close()
	r83BinBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R83-BIN28","severity":"HIGH","aliases":["CVE-2026-8301"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"},{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r83 #1: %v", err)
	}
	for _, tc := range []struct {
		name string
		osv  OSVQuerier
	}{
		{name: "live-osv", osv: NewOSVClient(r83BinSrv.URL, r83BinSrv.Client())},
		{name: "offline-bundle", osv: r83BinBundle},
	} {
		res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var cveF, rebF *models.Finding
		for i := range res.Findings {
			switch res.Findings[i].RuleID {
			case RuleCVEPackage:
				if res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
					cveF = &res.Findings[i]
				}
			case RuleKernelRebootRequired:
				rebF = &res.Findings[i]
			}
		}
		if cveF == nil || rebF == nil {
			t.Fatalf("R83 #1 %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
		}
		if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
			t.Fatalf("R83 #1 %s falsely recommended sudo reboot: cve=%+v reboot=%+v", tc.name, cveF, rebF)
		}
		if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("R83 #1 %s emitted monotonic advisory_fixes despite installed -28 affected: %+v", tc.name, cveF.Evidence)
		}
		if fixAvail, _ := cveF.Evidence["fix_available"].(bool); fixAvail {
			if nonMono, _ := cveF.Evidence["fix_non_monotonic"].(bool); !nonMono {
				t.Fatalf("R83 #1 %s left fix_available=true without fix_non_monotonic=true: %+v", tc.name, cveF.Evidence)
			}
		}
	}

	// R83 #2: Offline advisory affecting ONLY installed linux@6.1.120-1 with zero running CVEs must emit neutral kernel-reboot-required without sudo reboot.
	r83InstOnlyBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R83-INST","severity":"HIGH","aliases":["CVE-2026-8302"],"affected_packages":[{"name":"linux","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r83 #2: %v", err)
	}
	r83InstRes := New(r83InstOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r83InstReboot *models.Finding
	for i := range r83InstRes.Findings {
		if r83InstRes.Findings[i].RuleID == RuleKernelRebootRequired {
			r83InstReboot = &r83InstRes.Findings[i]
		}
	}
	if r83InstReboot == nil || r83InstReboot.RemediationCmd != "" || strings.Contains(strings.ToLower(r83InstReboot.Title), "patched") {
		t.Fatalf("R83 #2 installed-only advisory produced patched/sudo reboot: %+v", r83InstReboot)
	}

	// R83 #5: Hybrid client with directly constructed invalid GIT bundle + empty live OSV must preserve prior PPA finding.
	r83EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []map[string]any `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			results[i] = map[string]any{"vulns": []any{}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r83EmptySrv.Close()
	r83HybClient := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
	r83HybClient.SetOfflineBundle(&OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ADV-R83-GIT", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "GIT", Introduced: "0", Fixed: "deadbeef"}},
		}},
	}, false)
	r83HybPPASnap := r82PPASnap
	r83HybPPASnap.Facts.Packages = []models.PackageInfo{
		r82PPAPkg,
		{Name: "curl", Version: "2.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	r83HybRes := New(r83HybClient).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r83HybPPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r83HybRes, r83HybPPASnap.Facts, r82PrevPPA, CarryForwardOptions{
		Host: r82PPAHost, OSVFailed: r83HybRes.OSVFailed, OSVEvaluated: r83HybRes.OSVEvaluated, OSVUnavailable: r83HybRes.OSVUnavailable, ReferenceNow: nowHyb,
	})
	r83PPAKept := false
	for _, f := range r83HybRes.Findings {
		if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
			r83PPAKept = true
		}
	}
	if !r83PPAKept {
		t.Fatalf("R83 #5 failed hybrid GIT bundle lost PPA finding (uneval=%+v findings=%+v)", r83HybRes.UnevaluatedOSVPackages, r83HybRes.Findings)
	}

	// R83 #6: Positive RHEL canonical outcome foo@1-1 must not leak its same advisory ID into PPA foo@1-1 coarse fallback, while keeping distinct PPA advisories.
	r83LeakSnap := models.Snapshot{
		ID: "snap-r83-6", HostID: "r83-6-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{
				{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "foo", Version: "1-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
			},
		},
	}
	r83LeakRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"foo@1-1": {{ID: "RHSA-R83-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8306"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: false,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "RHEL:9", Vulns: []Vulnerability{{ID: "RHSA-R83-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8306"}}}},
			},
		},
	}
	r83LeakRes := New(r83LeakRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-6-host", Distro: "rhel", DistroVersion: "9.4"}, r83LeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r83LeakCVEs []models.Finding
	for _, f := range r83LeakRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r83LeakCVEs = append(r83LeakCVEs, f)
		}
	}
	if len(r83LeakCVEs) != 1 || r83LeakCVEs[0].Evidence["version"] != "0:1-1" {
		t.Fatalf("R83 #6 positive canonical outcome leaked into PPA sibling: %+v", r83LeakCVEs)
	}

	// R83 #7: Sole RHEL x86_64 foo@0:1-1 with blank-ecosystem positive PerPackage foo@1-1 and empty coarse map must emit finding.
	r83BlankSnap := models.Snapshot{
		ID: "snap-r83-7", HostID: "r83-7-host", CreatedAt: nowHyb, CollectedAt: nowHyb,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: "foo", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		},
	}
	r83BlankRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R83-7", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8307"}}}},
			},
		},
	}
	r83BlankRes := New(r83BlankRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-7-host", Distro: "rhel", DistroVersion: "9.4"}, r83BlankSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r83BlankCVEs []models.Finding
	for _, f := range r83BlankRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r83BlankCVEs = append(r83BlankCVEs, f)
		}
	}
	if len(r83BlankCVEs) != 1 || !slices.Contains(r83BlankCVEs[0].CVEIDs, "CVE-2026-8307") {
		t.Fatalf("R83 #7 blank-ecosystem RPM binary outcome dropped: %+v", r83BlankCVEs)
	}

	// R83 #8: Rejected Debian source linux@0:6.1.119-1 must not invent phantom package or report successful kernel coverage.
	r83PhantRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"linux@0:6.1.119-1": {{ID: "DSA-R83-PHANT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8308"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux", Version: "0:6.1.119-1", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "DSA-R83-PHANT", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8308"}}}},
			},
		},
	}
	r83PhantRes := New(r83PhantRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r83PhantRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux" {
			t.Fatalf("R83 #8 invented phantom uninstalled linux package: %+v", f)
		}
	}
	if !r83PhantRes.OSVFailed || r83PhantRes.KernelQuerySucceeded {
		t.Fatalf("R83 #8 rejected positive outcome reported complete coverage: osvFailed=%v kernelSucceeded=%v", r83PhantRes.OSVFailed, r83PhantRes.KernelQuerySucceeded)
	}
	// R84 #1a: Running Debian -27 fixed at 6.1.120-1 with PPA-origin -28 affected by unscoped row of same advisory (bundle & live OSV).
	r84PPASnap := r83DebSnap
	r84PPASnap.Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux", Origin: "LP-PPA-kernel"},
	}
	r84PPABundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R84-1A","severity":"HIGH","aliases":["CVE-2026-8401"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"},{"name":"linux-image-6.1.0-28-amd64","ecosystem":"","versions":["6.1.120-1"]}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r84 #1a: %v", err)
	}
	r84PPASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "linux-image-6.1.0-27-amd64" {
				results[i] = map[string]any{"vulns": []map[string]any{{
					"id": "DSA-R84-1A", "summary": "kernel", "aliases": []string{"CVE-2026-8401"},
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{
						{"package": map[string]any{"name": "linux-image-6.1.0-27-amd64", "ecosystem": "Debian:12"}, "ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "6.1.120-1"}}}}},
						{"package": map[string]any{"name": "linux-image-6.1.0-28-amd64", "ecosystem": ""}, "versions": []string{"6.1.120-1"}},
					},
				}}}
			} else {
				results[i] = map[string]any{"vulns": []any{}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer r84PPASrv.Close()
	for _, tc := range []struct {
		name string
		osv  OSVQuerier
	}{
		{name: "bundle", osv: r84PPABundle},
		{name: "live", osv: NewOSVClient(r84PPASrv.URL, r84PPASrv.Client())},
	} {
		res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r84PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var cveF, rebF *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				cveF = &res.Findings[i]
			}
			if res.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &res.Findings[i]
			}
		}
		if cveF == nil || rebF == nil {
			t.Fatalf("R84 #1a %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
		}
		if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
			t.Fatalf("R84 #1a %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
		}
		if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("R84 #1a %s emitted advisory_fixes despite PPA -28 affected: %+v", tc.name, cveF.Evidence)
		}
	}

	// R84 #1b: Official -27 and -28 affected by distinct advisory IDs sharing CVE-2026-8402 (bundle & PerPackage).
	r84AliasBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"DSA-R84-1B1","severity":"HIGH","aliases":["CVE-2026-8402"],"affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"}]},{"id":"OSV-R84-1B2","severity":"HIGH","aliases":["CVE-2026-8402"],"affected_packages":[{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r84 #1b: %v", err)
	}
	r84AliasRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-1B1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8402"}, Fixed: "6.1.120-1"}}},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "OSV-R84-1B2", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8402"}}}},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	for _, tc := range []struct {
		name string
		osv  OSVQuerier
	}{
		{name: "bundle", osv: r84AliasBundle},
		{name: "perpkg", osv: r84AliasRep},
	} {
		res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var cveF, rebF *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				cveF = &res.Findings[i]
			}
			if res.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &res.Findings[i]
			}
		}
		if cveF == nil || rebF == nil {
			t.Fatalf("R84 #1b %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
		}
		if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
			t.Fatalf("R84 #1b %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
		}
		if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("R84 #1b %s emitted advisory_fixes despite shared-CVE peer affected: %+v", tc.name, cveF.Evidence)
		}
	}

	// R84 #2: Empty, Ubuntu-only, or unscoped non-kernel offline bundles must not mark Debian -28 verified patched.
	for _, tc := range []struct {
		name   string
		bundle *OfflineBundle
	}{
		{name: "empty", bundle: &OfflineBundle{GeneratedAt: nowHyb}},
		{name: "ubuntu-only", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "USN-R84-2", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}}}}},
		{name: "unscoped-curl", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "ADV-R84-2", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "", Introduced: "0", Fixed: "2.0"}}}}}},
	} {
		res := New(tc.bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var rebF *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &res.Findings[i]
			}
		}
		if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
			t.Fatalf("R84 #2 %s bundle claimed verified patched reboot: %+v", tc.name, rebF)
		}
	}

	// R84 #3: Removing patched -28 while retaining -27 and failing refresh must strip stale sudo reboot and installed_kernel_version from carried CVE.
	r84InitRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-3", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8403"}, Fixed: "6.1.120-1"}}},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r84InitRes := New(r84InitRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r84Prev := make(map[string]models.Finding, 1)
	for _, f := range r84InitRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.RemediationCmd != "sudo reboot" {
				t.Fatalf("R84 #3 setup expected initial sudo reboot, got %+v", f)
			}
			r84Prev[f.Fingerprint] = f
		}
	}
	r84RemovedSnap := r83DebSnap
	r84RemovedSnap.Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"},
	}
	r84FailRep := &r73StubBatchReporter{err: errors.New("osv 500"), report: OSVBatchReport{OSVErr: errors.New("osv 500")}}
	r84AfterRes := New(r84FailRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r84RemovedSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r84AfterRes, r84RemovedSnap.Facts, r84Prev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r84AfterRes.OSVFailed, OSVEvaluated: r84AfterRes.OSVEvaluated, OSVUnavailable: r84AfterRes.OSVUnavailable,
		KernelQuerySucceeded: r84AfterRes.KernelQuerySucceeded, ReferenceNow: nowHyb,
	})
	var r84CarriedCVE *models.Finding
	for i := range r84AfterRes.Findings {
		if r84AfterRes.Findings[i].RuleID == RuleCVEPackage {
			r84CarriedCVE = &r84AfterRes.Findings[i]
		}
	}
	if r84CarriedCVE == nil {
		t.Fatalf("R84 #3 failed refresh dropped carried kernel CVE: %+v", r84AfterRes.Findings)
	}
	if r84CarriedCVE.RemediationCmd == "sudo reboot" || strings.Contains(strings.ToLower(r84CarriedCVE.Remediation), "already installed") {
		t.Fatalf("R84 #3 carried CVE retained stale reboot guidance: %+v", r84CarriedCVE)
	}
	if _, hasInst := r84CarriedCVE.Evidence["installed_kernel_version"]; hasInst {
		t.Fatalf("R84 #3 carried CVE retained stale installed_kernel_version: %+v", r84CarriedCVE.Evidence)
	}

	// R84 #6: Moving wildcard PPA advisory A to Debian while adding unrelated wildcard B introduced at 2.0 must carry forward A despite OSVEvaluated=false.
	r84NarrowBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ADV-R82-PPA", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8201"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
			{ID: "ADV-R84-B", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "2.0"}}},
		},
	}
	r84NarrowRes := New(r84NarrowBundle).AnalyzeWithOptions(context.Background(), "ws", r82PPAHost, r82PPASnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r84NarrowRes, r82PPASnap.Facts, r82PrevPPA, CarryForwardOptions{
		Host: r82PPAHost, OSVFailed: r84NarrowRes.OSVFailed, OSVEvaluated: r84NarrowRes.OSVEvaluated, OSVUnavailable: r84NarrowRes.OSVUnavailable, ReferenceNow: nowHyb,
	})
	r84PPAKept := false
	for _, f := range r84NarrowRes.Findings {
		if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8201") {
			r84PPAKept = true
		}
	}
	if !r84PPAKept {
		t.Fatalf("R84 #6 narrowed wildcard bundle dropped prior PPA advisory despite OSVEvaluated=%v: %+v", r84NarrowRes.OSVEvaluated, r84NarrowRes.Findings)
	}

	// R84 #8: Coarse-only Debian linux@0:6.1.119-1 and whitespace-only positive PerPackage must fail closed without inventing phantom findings.
	r84CoarseOnly := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux@0:6.1.119-1": {{ID: "DSA-R84-8C", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8408"}}},
	}}
	r84CoarseRes := New(r84CoarseOnly).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r84CoarseRes.OSVFailed || r84CoarseRes.KernelQuerySucceeded {
		t.Fatalf("R84 #8 coarse-only Debian linux@0:6.1.119-1 did not fail closed: osvFailed=%v kernelOK=%v", r84CoarseRes.OSVFailed, r84CoarseRes.KernelQuerySucceeded)
	}
	for _, f := range r84CoarseRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R84 #8 coarse-only Debian linux@0:6.1.119-1 invented phantom finding: %+v", f)
		}
	}
	r84BlankNameRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "   ", Version: "1.0", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-8W", Severity: models.SeverityHigh}}},
			},
		},
	}
	r84BlankNameRes := New(r84BlankNameRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r84BlankNameRes.OSVFailed || r84BlankNameRes.KernelQuerySucceeded {
		t.Fatalf("R84 #8 whitespace-only positive PerPackage did not fail closed: osvFailed=%v kernelOK=%v", r84BlankNameRes.OSVFailed, r84BlankNameRes.KernelQuerySucceeded)
	}

	// R84 #9: Clean archless -28 outcome followed by positive amd64 -28 outcome must keep kernel-reboot-required neutral.
	r84OrderRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "", Ecosystem: "Debian:12"},
				{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R84-9", Severity: models.SeverityHigh}}},
				{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r84OrderRes := New(r84OrderRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r84OrderReb *models.Finding
	for i := range r84OrderRes.Findings {
		if r84OrderRes.Findings[i].RuleID == RuleKernelRebootRequired {
			r84OrderReb = &r84OrderRes.Findings[i]
		}
	}
	if r84OrderReb == nil || r84OrderReb.RemediationCmd != "" || strings.Contains(strings.ToLower(r84OrderReb.Title), "patched") {
		t.Fatalf("R84 #9 clean archless before positive amd64 produced patched reboot guidance: %+v", r84OrderReb)
	}

	// R84 #10: Canonical RHEL source outcome kernel@0:5.14.0-503.el9 must not leak RHSA into PPA kernel@0:5.14.0-503.el9 coarse fallback.
	r84SrcFacts := lane4aKernelTestFacts(nowHyb, "5.14.0-503.el9.x86_64", "", []models.PackageInfo{
		{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
		{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
	})
	r84SrcFacts.Host.Distro = "rhel"
	r84SrcFacts.Host.DistroVersion = "9.4"
	r84SrcFacts.Host.Arch = "x86_64"
	r84SrcFacts.Host.KernelVersion = "5.14.0-503.el9.x86_64"
	r84SrcLeakSnap := models.Snapshot{ID: "snap-r84-10", HostID: "r84-10-host", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r84SrcFacts}
	r84SrcLeakRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"kernel@0:5.14.0-503.el9": {{ID: "RHSA-R84-10", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8410"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
				{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R84-10", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8410"}}}},
			},
		},
	}
	r84SrcLeakRes := New(r84SrcLeakRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r84-10-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r84SrcLeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r84SrcCVEs []models.Finding
	for _, f := range r84SrcLeakRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r84SrcCVEs = append(r84SrcCVEs, f)
		}
	}
	if len(r84SrcCVEs) != 1 || r84SrcCVEs[0].Evidence["package"] != "kernel-core" {
		t.Fatalf("R84 #10 canonical source alias leaked into PPA kernel sibling: %+v", r84SrcCVEs)
	}

	// R84 #11: Sole RPM foo@0:1-1 with canonical PerPackage foo@1-1 [A] and coarse [A, B] must not silently drop B.
	r84DropRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"foo@1-1": {
				{ID: "RHSA-R84-11A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8411"}},
				{ID: "RHSA-R84-11B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8412"}},
			},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R84-11A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8411"}}}},
			},
		},
	}
	r84DropRes := New(r84DropRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-7-host", Distro: "rhel", DistroVersion: "9.4"}, r83BlankSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r84DropRes.OSVFailed {
		t.Fatalf("R84 #11 distinct coarse advisory B silently dropped with OSVFailed=false: %+v", r84DropRes.Findings)
	}

	// R84 #12: RHEL foo@0:1-1 x86_64 + PPA foo@1-1 amd64 with blank eco/arch positive must fail closed.
	r84AmbRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "foo", Version: "1-1", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "ADV-R84-12", Severity: models.SeverityHigh}}},
			},
		},
	}
	r84AmbRes := New(r84AmbRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r83-6-host", Distro: "rhel", DistroVersion: "9.4"}, r83LeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r84AmbRes.OSVFailed {
		t.Fatalf("R84 #12 ambiguous blank-eco RHEL+PPA outcome did not fail closed: findings=%+v", r84AmbRes.Findings)
	}

	// R84 #13: Direct invalid GIT bundle in offline triage with custom Package/VersionLT must return ErrUnsupportedBundleRangeType instead of synthetic fallback.
	r84BadBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "CVE-2026-8413", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", RangeType: "GIT", Introduced: "0", Fixed: "deadbeef"}},
		}},
	}
	r84Triage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r84BadBundle})
	_, r84TriageErr := r84Triage.Evaluate(context.Background(), models.TriageRequest{
		CVEID:     "CVE-2026-8413",
		Package:   "widget",
		VersionLT: "1.0",
	}, []TriageHostInput{{
		Host:     models.Host{ID: "h-r84-13", Distro: "ubuntu", DistroVersion: "24.04"},
		Snapshot: &models.Snapshot{ID: "s-r84-13", Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}}},
	}})
	if !errors.Is(r84TriageErr, ErrUnsupportedBundleRangeType) {
		t.Fatalf("R84 #13 invalid GIT bundle triage err = %v, want ErrUnsupportedBundleRangeType", r84TriageErr)
	}

	// R85 #1 & #2: Bundle-only evaluation must require prior-ID coverage for official Debian packages and merge new critical advisories when preserving withdrawn ones.
	r85DebHost := models.Host{ID: "h-r85-deb", Hostname: "r85-deb", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	r85DebFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": lane4aKernelTestReport(nowHyb),
		},
	}
	r85DebSnap := models.Snapshot{ID: "s-r85-deb", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r85DebFacts}
	r85BundleA := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
		}},
	}
	r85InitRes := New(r85BundleA).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r85Prev := make(map[string]models.Finding, 1)
	for _, f := range r85InitRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r85Prev[f.Fingerprint] = f
		}
	}
	r85BundleWildB := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ADV-R85-B", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "2.0"}},
		}},
	}
	r85Res1 := New(r85BundleWildB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r85Res1, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r85Res1.OSVFailed, OSVEvaluated: r85Res1.OSVEvaluated, OSVUnavailable: r85Res1.OSVUnavailable, ReferenceNow: nowHyb,
	})
	r85KeptA := false
	for _, f := range r85Res1.Findings {
		if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
			r85KeptA = true
		}
	}
	if !r85KeptA {
		t.Fatalf("R85 #1 replacing Debian A with unrelated wildcard B dropped A: %+v", r85Res1.Findings)
	}
	r85BundleMoveAddCrit := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
			{ID: "DSA-R85-CRIT", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-8502"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	r85Res2 := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r85Res2, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r85Res2.OSVFailed, OSVEvaluated: r85Res2.OSVEvaluated, OSVUnavailable: r85Res2.OSVUnavailable, ReferenceNow: nowHyb,
	})
	var r85Merged *models.Finding
	for i := range r85Res2.Findings {
		if r85Res2.Findings[i].RuleID == RuleCVEPackage {
			r85Merged = &r85Res2.Findings[i]
		}
	}
	if r85Merged == nil || r85Merged.Severity != models.SeverityCritical ||
		!slices.Contains(r85Merged.CVEIDs, "CVE-2026-8501") || !slices.Contains(r85Merged.CVEIDs, "CVE-2026-8502") ||
		r85Res2.FindingCounts.Critical != 1 {
		t.Fatalf("R85 #2 merged protected finding = %+v (counts=%+v), want critical with both CVEs", r85Merged, r85Res2.FindingCounts)
	}

	// R85 #3: Switching to empty or Ubuntu-only bundle must clear sudo reboot on carried Debian kernel CVE.
	for _, tc := range []struct {
		name   string
		bundle *OfflineBundle
	}{
		{name: "empty", bundle: &OfflineBundle{GeneratedAt: nowHyb}},
		{name: "ubuntu-only", bundle: &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "USN-R85-3", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "curl", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}}}}},
	} {
		r85Res3 := New(tc.bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		if r85Res3.KernelQuerySucceeded {
			t.Fatalf("R85 #3 %s bundle reported KernelQuerySucceeded=true for Debian kernel", tc.name)
		}
		CarryForwardUnverifiedFindingsWithOptions(&r85Res3, r83DebSnap.Facts, r84Prev, CarryForwardOptions{
			Host: r83DebHost, OSVFailed: r85Res3.OSVFailed, OSVEvaluated: r85Res3.OSVEvaluated, OSVUnavailable: r85Res3.OSVUnavailable,
			KernelQuerySucceeded: r85Res3.KernelQuerySucceeded, ReferenceNow: nowHyb,
		})
		var cveF, rebF *models.Finding
		for i := range r85Res3.Findings {
			if r85Res3.Findings[i].RuleID == RuleCVEPackage {
				cveF = &r85Res3.Findings[i]
			}
			if r85Res3.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &r85Res3.Findings[i]
			}
		}
		if cveF == nil || cveF.RemediationCmd == "sudo reboot" || strings.Contains(strings.ToLower(cveF.Remediation), "already installed") {
			t.Fatalf("R85 #3 %s bundle retained stale sudo reboot on carried kernel CVE: %+v", tc.name, cveF)
		}
		if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
			t.Fatalf("R85 #3 %s bundle left patched reboot finding: %+v", tc.name, rebF)
		}
	}

	// R85 #4: Detailed running -27 + coarse installed -28 sharing a CVE, AND coarse-only unqualified Debian must block sudo reboot and advisory_fixes.
	r85MixedRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"linux-image-6.1.0-28-amd64@6.1.120-1": {{ID: "OSV-R85-4B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R85-4A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}, Fixed: "6.1.120-1"}}},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r85UnqualSnap := r83DebSnap
	r85UnqualSnap.Facts.Packages = []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian", Manager: "dpkg", Source: "linux"},
	}
	r85CoarseUnqual := &recordingOSV{vulns: map[string][]Vulnerability{
		"linux-image-6.1.0-27-amd64@6.1.119-1": {{ID: "DSA-R85-4A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}, Fixed: "6.1.120-1"}},
		"linux-image-6.1.0-28-amd64@6.1.120-1": {{ID: "OSV-R85-4B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8504"}}},
	}}
	for _, tc := range []struct {
		name string
		osv  OSVQuerier
		snap models.Snapshot
	}{
		{name: "mixed-perpkg-and-coarse", osv: r85MixedRep, snap: r83DebSnap},
		{name: "coarse-unqualified-debian", osv: r85CoarseUnqual, snap: r85UnqualSnap},
	} {
		res := New(tc.osv).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, tc.snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var cveF, rebF *models.Finding
		for i := range res.Findings {
			if res.Findings[i].RuleID == RuleCVEPackage && res.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
				cveF = &res.Findings[i]
			}
			if res.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &res.Findings[i]
			}
		}
		if cveF == nil || rebF == nil {
			t.Fatalf("R85 #4 %s missing CVE or reboot finding: %+v", tc.name, res.Findings)
		}
		if cveF.RemediationCmd == "sudo reboot" || rebF.RemediationCmd == "sudo reboot" {
			t.Fatalf("R85 #4 %s falsely recommended sudo reboot: cve=%+v reb=%+v", tc.name, cveF, rebF)
		}
		if _, hasFixes := cveF.Evidence["advisory_fixes"]; hasFixes {
			t.Fatalf("R85 #4 %s emitted advisory_fixes despite peer affected: %+v", tc.name, cveF.Evidence)
		}
	}

	// R85 #6: Exact-key detailed [A] plus coarse [A, B] must fail closed instead of silently dropping B.
	r85ExactDropRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"widget@1.0": {
				{ID: "DSA-R85-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8561"}},
				{ID: "DSA-R85-6B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8562"}},
			},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R85-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8561"}}}},
			},
		},
	}
	r85ExactDropRes := New(r85ExactDropRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r85ExactDropRes.OSVFailed {
		t.Fatalf("R85 #6 exact-key coarse residual B silently dropped with OSVFailed=false: %+v", r85ExactDropRes.Findings)
	}

	// R85 #7: Blank-ecosystem RHEL source outcome kernel@0:5.14.0-503.el9 with PPA kernel@0:5.14.0-503.el9 installed must fail closed instead of assigning to PPA.
	r85BlankSrcRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
				{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R85-7", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8507"}}}},
			},
		},
	}
	r85BlankSrcRes := New(r85BlankSrcRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r84-10-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r84SrcLeakSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r85BlankSrcRes.OSVFailed {
		t.Fatalf("R85 #7 ambiguous blank-eco source outcome did not fail closed: findings=%+v", r85BlankSrcRes.Findings)
	}
	for _, f := range r85BlankSrcRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R85 #7 ambiguous blank-eco source outcome attributed to package: %+v", f)
		}
	}

	// R85 #9: Invalid GIT bundle passed through TriageOptions.OSV must return ErrUnsupportedBundleRangeType instead of synthetic fallback.
	for _, tc := range []struct {
		name        string
		airgap      bool
		offlineOnly bool
	}{
		{name: "airgap-via-osv", airgap: true, offlineOnly: false},
		{name: "airgap-via-osv-offline-only", airgap: true, offlineOnly: true},
		{name: "hybrid-via-osv", airgap: false, offlineOnly: false},
	} {
		osvC := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
		osvC.SetOfflineBundle(r84BadBundle, tc.airgap)
		tr := NewTriageEngine(TriageOptions{OSV: osvC, OfflineOnly: tc.offlineOnly})
		_, trErr := tr.Evaluate(context.Background(), models.TriageRequest{
			CVEID: "CVE-2026-8413", Package: "widget", VersionLT: "1.0",
		}, []TriageHostInput{{
			Host:     models.Host{ID: "h-r85-9", Distro: "ubuntu", DistroVersion: "24.04"},
			Snapshot: &models.Snapshot{ID: "s-r85-9", Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}}},
		}})
		if !errors.Is(trErr, ErrUnsupportedBundleRangeType) {
			t.Fatalf("R85 #9 %s err = %v, want ErrUnsupportedBundleRangeType", tc.name, trErr)
		}
	}
	// R86 #1: Upgrading widget 1.0 -> 1.1 while withdrawing high A and introducing critical B must preserve both historical 1.0 A and current 1.1 critical B.
	r86UpFacts := r85DebFacts
	r86UpFacts.Packages = []models.PackageInfo{{Name: "widget", Version: "1.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	r86UpSnap := models.Snapshot{ID: "s-r86-up", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r86UpFacts}
	r86UpRes := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86UpSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r86UpRes, r86UpFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r86UpRes.OSVFailed, OSVEvaluated: r86UpRes.OSVEvaluated, OSVUnavailable: r86UpRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r86FoundV10High, r86FoundV11Crit bool
	for _, f := range r86UpRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if f.Evidence["version"] == "1.0" && f.Severity == models.SeverityHigh && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
			r86FoundV10High = true
		}
		if f.Evidence["version"] == "1.1" && f.Severity == models.SeverityCritical && slices.Contains(f.CVEIDs, "CVE-2026-8502") {
			r86FoundV11Crit = true
		}
	}
	if !r86FoundV10High || !r86FoundV11Crit || r86UpRes.FindingCounts.Critical != 1 {
		t.Fatalf("R86 #1 upgrade 1.0->1.1 v10=%v v11=%v counts=%+v findings=%+v", r86FoundV10High, r86FoundV11Crit, r86UpRes.FindingCounts, r86UpRes.Findings)
	}

	// R86 #2 (unfixable command clear): Withdrawing A while adding unfixable B clears obsolete upgrade command.
	r86UnfixBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R85-A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8501"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0", Fixed: "2.0"}}},
			{ID: "DSA-R86-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8602"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}}},
		},
	}
	r86UnfixRes := New(r86UnfixBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r86UnfixRes, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r86UnfixRes.OSVFailed, OSVEvaluated: r86UnfixRes.OSVEvaluated, OSVUnavailable: r86UnfixRes.OSVUnavailable, ReferenceNow: nowHyb,
	})
	var r86UnfixF *models.Finding
	for i := range r86UnfixRes.Findings {
		if r86UnfixRes.Findings[i].RuleID == RuleCVEPackage {
			r86UnfixF = &r86UnfixRes.Findings[i]
		}
	}
	if r86UnfixF == nil || r86UnfixF.Evidence["fix_available"] != false || r86UnfixF.Evidence["fixed_version"] != nil || r86UnfixF.RemediationCmd == "sudo reboot" {
		t.Fatalf("R86 #2 unfixable merged finding kept stale aggregate fix proof: %+v", r86UnfixF)
	}
	if fixes, _, valid := extractPackageFixRequirements(r86UnfixF.Evidence); !valid || len(fixes) == 0 {
		t.Fatalf("R86 #2 mixed fixed+unfixed merge should preserve per-advisory fix for fixed A: %+v", r86UnfixF.Evidence)
	} else {
		for _, fx := range fixes {
			if strings.EqualFold(fx.AdvisoryID, "DSA-R86-UNFIX") || strings.EqualFold(fx.AdvisoryID, "CVE-2026-8602") {
				t.Fatalf("R86 #2 mixed merge invented fix requirement for unfixable B: %+v", fixes)
			}
		}
	}

	// R86 #3: Parsed bundle must preserve reverse aliases even when alias is another advisory's primary ID.
	r86RevBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"CVE-2026-8603","severity":"HIGH","affected_packages":[{"name":"linux-image-6.1.0-27-amd64","ecosystem":"Debian:12","introduced":"0","fixed":"6.1.120-1"}]},{"id":"DSA-R86-3B","severity":"HIGH","aliases":["CVE-2026-8603"],"affected_packages":[{"name":"linux-image-6.1.0-28-amd64","ecosystem":"Debian:12","versions":["6.1.120-1"]}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r86 #3: %v", err)
	}
	r86RevRes := New(r86RevBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r86RevCVE, r86RevReb *models.Finding
	for i := range r86RevRes.Findings {
		if r86RevRes.Findings[i].RuleID == RuleCVEPackage && r86RevRes.Findings[i].Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r86RevCVE = &r86RevRes.Findings[i]
		}
		if r86RevRes.Findings[i].RuleID == RuleKernelRebootRequired {
			r86RevReb = &r86RevRes.Findings[i]
		}
	}
	if r86RevCVE == nil || r86RevReb == nil || r86RevCVE.RemediationCmd == "sudo reboot" || r86RevReb.RemediationCmd == "sudo reboot" {
		t.Fatalf("R86 #3 reverse alias primary-ID collision allowed sudo reboot: cve=%+v reb=%+v", r86RevCVE, r86RevReb)
	}
	if _, hasFixes := r86RevCVE.Evidence["advisory_fixes"]; hasFixes {
		t.Fatalf("R86 #3 reverse alias primary-ID collision emitted advisory_fixes: %+v", r86RevCVE.Evidence)
	}
	r86RevPatchBundle, err := ParseOfflineBundle([]byte(`{"advisories":[{"id":"CVE-2026-8501","severity":"HIGH","affected_packages":[{"name":"otherpkg","ecosystem":"Ubuntu:24.04","introduced":"0","fixed":"2.0"}]},{"id":"DSA-R85-A","severity":"HIGH","aliases":["CVE-2026-8501"],"affected_packages":[{"name":"widget","ecosystem":"Debian:12","introduced":"0","fixed":"1.0"}]}]}`))
	if err != nil {
		t.Fatalf("ParseOfflineBundle r86 #3 patch: %v", err)
	}
	r86RevPatchRes := New(r86RevPatchBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r86RevPatchRes, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r86RevPatchRes.OSVFailed, OSVEvaluated: r86RevPatchRes.OSVEvaluated, OSVUnavailable: r86RevPatchRes.OSVUnavailable, ReferenceNow: nowHyb,
	})
	for _, f := range r86RevPatchRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R86 #3 patched package stayed carried due to dropped reverse alias: %+v", f)
		}
	}

	// R86 #4: Blank and unqualified Debian running outcomes must stay running=true and block patched reboot when fix 6.1.130-1 > installed 6.1.120-1.
	for _, outEco := range []string{"", "Debian"} {
		r86EcoRep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated: true,
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: outEco, Vulns: []Vulnerability{{ID: "DSA-R86-4", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8604"}, Fixed: "6.1.130-1"}}},
					{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
					{Name: "linux", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"},
				},
			},
		}
		r86EcoRes := New(r86EcoRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r85UnqualSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		var cveF, rebF *models.Finding
		for i := range r86EcoRes.Findings {
			if r86EcoRes.Findings[i].RuleID == RuleCVEPackage {
				cveF = &r86EcoRes.Findings[i]
			}
			if r86EcoRes.Findings[i].RuleID == RuleKernelRebootRequired {
				rebF = &r86EcoRes.Findings[i]
			}
		}
		if cveF == nil || cveF.Evidence["running"] != true {
			t.Fatalf("R86 #4 eco=%q marked running kernel CVE running=%v, want true", outEco, cveF)
		}
		if rebF == nil || rebF.RemediationCmd != "" || strings.Contains(strings.ToLower(rebF.Title), "patched") {
			t.Fatalf("R86 #4 eco=%q emitted patched reboot despite 6.1.130-1 fix required: %+v", outEco, rebF)
		}
	}

	// R86 #5: Unscoped bundle covering only running -27 must not emit sudo reboot on raw AnalysisResult despite uncovered -28.
	r86Only27Bundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ADV-R86-ONLY27", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8605"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}},
		}},
	}
	r86Only27Res := New(r86Only27Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r86Only27Res.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R86 #5 unscoped -27-only bundle emitted sudo reboot despite uncovered -28: %+v", f)
		}
	}

	// R86 #6: Direct invalid GIT bundle + empty successful live OSV in hybrid mode must return Incomplete=true, OSVFailed=true, and preserve prior Debian finding.
	r86HybBadClient := NewOSVClient(r83EmptySrv.URL, r83EmptySrv.Client())
	r86HybBadClient.SetOfflineBundle(r84BadBundle, false)
	_, r86HybRep, r86HybErr := r86HybBadClient.QueryBatchReport(context.Background(), r85DebFacts.Packages)
	if !errors.Is(r86HybErr, ErrUnsupportedBundleRangeType) || !r86HybRep.Incomplete() {
		t.Fatalf("R86 #6 hybrid invalid GIT bundle = (err=%v incomplete=%v), want ErrUnsupportedBundleRangeType + incomplete", r86HybErr, r86HybRep.Incomplete())
	}
	r86HybRes := New(r86HybBadClient).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r86HybRes.OSVFailed {
		t.Fatalf("R86 #6 hybrid invalid GIT bundle OSVFailed=false, want true")
	}
	CarryForwardUnverifiedFindingsWithOptions(&r86HybRes, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r86HybRes.OSVFailed, OSVEvaluated: r86HybRes.OSVEvaluated, OSVUnavailable: r86HybRes.OSVUnavailable, ReferenceNow: nowHyb,
	})
	r86HybKept := false
	for _, f := range r86HybRes.Findings {
		if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-8501") {
			r86HybKept = true
		}
	}
	if !r86HybKept {
		t.Fatalf("R86 #6 hybrid invalid GIT bundle dropped prior Debian finding: %+v", r86HybRes.Findings)
	}

	// R86 #7: Colliding Debian/Ubuntu widget@1.0 with clean detailed outcomes + critical coarse-only advisory must fail closed.
	r86CollSnap := r85DebSnap
	r86CollSnap.Facts.Packages = []models.PackageInfo{
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
	}
	r86CollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"widget@1.0": {{ID: "CVE-2026-8607", Severity: models.SeverityCritical}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	r86CollRes := New(r86CollRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r86CollRes.OSVFailed {
		t.Fatalf("R86 #7 colliding clean PerPackage + critical coarse advisory did not fail closed")
	}

	// R86 #8: Matching x86_64 architectures on RHEL source + PPA sibling with blank-eco outcome and duplicate coarse positive must fail closed without attributing to PPA.
	r86SameArchFacts := lane4aKernelTestFacts(nowHyb, "5.14.0-503.el9.x86_64", "", []models.PackageInfo{
		{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
		{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg", Origin: "LP-PPA-acme"},
	})
	r86SameArchFacts.Host.Distro = "rhel"
	r86SameArchFacts.Host.DistroVersion = "9.4"
	r86SameArchFacts.Host.Arch = "x86_64"
	r86SameArchFacts.Host.KernelVersion = "5.14.0-503.el9.x86_64"
	r86SameArchSnap := models.Snapshot{ID: "snap-r86-8", HostID: "r86-8-host", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r86SameArchFacts}
	r86SameArchRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"kernel@0:5.14.0-503.el9": {{ID: "RHSA-R86-8", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8608"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"},
				{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "", Vulns: []Vulnerability{{ID: "RHSA-R86-8", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8608"}}}},
			},
		},
	}
	r86SameArchRes := New(r86SameArchRep).AnalyzeWithOptions(context.Background(), "ws", models.Host{ID: "r86-8-host", Distro: "rhel", DistroVersion: "9.4", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}, r86SameArchSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r86SameArchRes.OSVFailed {
		t.Fatalf("R86 #8 matching-arch blank-eco RHEL source + PPA did not fail closed")
	}
	for _, f := range r86SameArchRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R86 #8 matching-arch ambiguous/duplicate coarse outcome attributed finding: %+v", f)
		}
	}

	// R86 #9: CarriedCollectors["packages"]=true must preserve prior high A verbatim without merging untrusted critical B.
	r86CarriedColRes := New(r85BundleMoveAddCrit).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r86CarriedColRes, r85DebFacts, r85Prev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r86CarriedColRes.OSVFailed, OSVEvaluated: r86CarriedColRes.OSVEvaluated, OSVUnavailable: r86CarriedColRes.OSVUnavailable,
		CarriedCollectors: map[string]bool{"packages": true}, ReferenceNow: nowHyb,
	})
	var r86CarriedColF *models.Finding
	for i := range r86CarriedColRes.Findings {
		if r86CarriedColRes.Findings[i].RuleID == RuleCVEPackage {
			r86CarriedColF = &r86CarriedColRes.Findings[i]
		}
	}
	if r86CarriedColF == nil || r86CarriedColF.Severity != models.SeverityHigh || slices.Contains(r86CarriedColF.CVEIDs, "CVE-2026-8502") {
		t.Fatalf("R86 #9 CarriedCollectors[packages]=true merged untrusted critical B into prior high A: %+v", r86CarriedColF)
	}

	// R87 #2: Colliding Debian/Ubuntu linux@6.1.119-1 clean outcomes + residual coarse positive + unrelated incomplete package must set KernelQuerySucceeded=false and keep prior running kernel CVE.
	r87SrcCollFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
	})
	r87SrcCollSnap := models.Snapshot{ID: "snap-r87-2", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r87SrcCollFacts}
	r87SrcCollRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"linux@6.1.119-1": {{ID: "CVE-2026-8702", Severity: models.SeverityCritical}},
		},
		report: OSVBatchReport{
			OSVEvaluated:        true,
			PackageKeyCollision: true,
			IncompleteKeys:      map[string]bool{"debian:12\x00zlib\x001.2": true},
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
			},
		},
	}
	r87SrcCollRes := New(r87SrcCollRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r87SrcCollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r87SrcCollRes.KernelQuerySucceeded {
		t.Fatalf("R87 #2 colliding source residual coarse positive left KernelQuerySucceeded=true")
	}
	CarryForwardUnverifiedFindingsWithOptions(&r87SrcCollRes, r87SrcCollFacts, r84Prev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r87SrcCollRes.OSVFailed, OSVEvaluated: r87SrcCollRes.OSVEvaluated, OSVUnavailable: r87SrcCollRes.OSVUnavailable,
		KernelQuerySucceeded: r87SrcCollRes.KernelQuerySucceeded, ReferenceNow: nowHyb,
	})
	r87KeptRun := false
	for _, f := range r87SrcCollRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r87KeptRun = true
		}
	}
	if !r87KeptRun {
		t.Fatalf("R87 #2 dropped prior running kernel CVE: %+v", r87SrcCollRes.Findings)
	}

	// R87 #3: Running -27 fixed by 6.1.120-1 with independent installed -28 advisory introduced at 6.1.120-1 fixed at 6.1.121-1 must not emit sudo reboot.
	r87IndepBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R87-3A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8731"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
			{ID: "DSA-R87-3B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8732"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", Introduced: "6.1.120-1", Fixed: "6.1.121-1"}}},
		},
	}
	r87IndepRes := New(r87IndepBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r87IndepRes.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R87 #3 emitted sudo reboot despite independent advisory on installed -28: %+v", f)
		}
	}

	// R87 #4: Unscoped clean bundle covering only installed -28 must keep KernelQuerySucceeded=false and neutral kernel-reboot-required.
	r87Only28Bundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "ADV-R87-ONLY28", Severity: models.SeverityLow,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}},
		}},
	}
	r87Only28Res := New(r87Only28Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r87Only28Res.KernelQuerySucceeded {
		t.Fatalf("R87 #4 unscoped -28-only bundle reported KernelQuerySucceeded=true")
	}
	var r87Only28Reb *models.Finding
	for i := range r87Only28Res.Findings {
		if r87Only28Res.Findings[i].RuleID == RuleKernelRebootRequired {
			r87Only28Reb = &r87Only28Res.Findings[i]
		}
	}
	if r87Only28Reb == nil || r87Only28Reb.RemediationCmd != "" || strings.Contains(strings.ToLower(r87Only28Reb.Title), "patched") {
		t.Fatalf("R87 #4 unscoped -28-only bundle produced patched reboot guidance: %+v", r87Only28Reb)
	}

	// R87 #5: Qualified Debian:12 inventory must match unqualified "Debian" binary and source outcomes.
	r87UnqualBinRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Vulns: []Vulnerability{{ID: "DSA-R87-5BIN", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8751"}}}},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian", Vulns: []Vulnerability{{ID: "DSA-R87-5SRC", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8752"}}}},
			},
		},
	}
	r87UnqualRes := New(r87UnqualBinRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r87UnqualCVE *models.Finding
	for i := range r87UnqualRes.Findings {
		if r87UnqualRes.Findings[i].RuleID == RuleCVEPackage {
			r87UnqualCVE = &r87UnqualRes.Findings[i]
		}
	}
	if r87UnqualCVE == nil || !slices.Contains(r87UnqualCVE.CVEIDs, "CVE-2026-8751") || !slices.Contains(r87UnqualCVE.CVEIDs, "CVE-2026-8752") {
		t.Fatalf("R87 #5 qualified Debian:12 missed unqualified Debian binary/source outcomes: %+v", r87UnqualRes.Findings)
	}

	// R87 #6: Rejected Ubuntu-only detailed source positive must not reappear on Debian via duplicate coarse entry.
	r87RejSrcRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"linux@6.1.119-1": {{ID: "USN-R87-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8761"}}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-R87-6", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8761"}}}},
			},
		},
	}
	r87RejSrcRes := New(r87RejSrcRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r87RejSrcRes.OSVFailed {
		t.Fatalf("R87 #6 rejected Ubuntu source positive did not fail closed")
	}
	for _, f := range r87RejSrcRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R87 #6 rejected Ubuntu source positive leaked onto Debian via coarse fallback: %+v", f)
		}
	}

	// R87 #7: Coarse-only OSVBatchReporter omitting PackageKeyCollision on colliding Debian/Ubuntu widget@1.0 must fail closed without guessing.
	r87CoarseNoFlagRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"widget@1.0": {{ID: "CVE-2026-8771", Severity: models.SeverityHigh}},
		},
		report: OSVBatchReport{OSVEvaluated: true, PackageKeyCollision: false},
	}
	r87CoarseNoFlagRes := New(r87CoarseNoFlagRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r86CollSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r87CoarseNoFlagRes.OSVFailed {
		t.Fatalf("R87 #7 coarse-only reporter omitting PackageKeyCollision did not fail closed")
	}
	for _, f := range r87CoarseNoFlagRes.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R87 #7 coarse-only colliding key guessed an ecosystem: %+v", f)
		}
	}

	// R87 #8: QueryBatch and RefreshBatch with invalid direct GIT bundle + empty live OSV must return ErrUnsupportedBundleRangeType.
	if _, err := r86HybBadClient.QueryBatch(context.Background(), r85DebFacts.Packages); !errors.Is(err, ErrUnsupportedBundleRangeType) {
		t.Fatalf("R87 #8 QueryBatch err = %v, want ErrUnsupportedBundleRangeType", err)
	}
	if _, err := r86HybBadClient.RefreshBatch(context.Background(), r85DebFacts.Packages); !errors.Is(err, ErrUnsupportedBundleRangeType) {
		t.Fatalf("R87 #8 RefreshBatch err = %v, want ErrUnsupportedBundleRangeType", err)
	}

	// R87 #10: Retained unfixable A merged with fixable B must update remediation consistently with fix_available=true/fixed_version=2.0.
	r87UnfixInitBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{{
			ID: "DSA-R87-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8710"},
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}},
		}},
	}
	r87UnfixRes1 := New(r87UnfixInitBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r87UnfixPrev := make(map[string]models.Finding, 1)
	for _, f := range r87UnfixRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r87UnfixPrev[f.Fingerprint] = f
		}
	}
	r87FixBundle2 := &OfflineBundle{
		GeneratedAt: nowHyb.Add(time.Minute),
		Advisories: []models.TriageAdvisory{
			{ID: "DSA-R87-UNFIX", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8710"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0"}}},
			{ID: "DSA-R87-FIXB", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8711"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
		},
	}
	r87FixRes2 := New(r87FixBundle2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r87FixRes2, r85DebFacts, r87UnfixPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r87FixRes2.OSVFailed, OSVEvaluated: r87FixRes2.OSVEvaluated, OSVUnavailable: r87FixRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r87MergedFix *models.Finding
	for i := range r87FixRes2.Findings {
		if r87FixRes2.Findings[i].RuleID == RuleCVEPackage {
			r87MergedFix = &r87FixRes2.Findings[i]
		}
	}
	if r87MergedFix == nil || r87MergedFix.Evidence["fix_available"] != false || r87MergedFix.Evidence["fixed_version"] != nil ||
		!strings.Contains(strings.ToLower(r87MergedFix.Remediation), "available fixes") || r87MergedFix.RemediationCmd == "" {
		t.Fatalf("R87 #10 / R94 #6 retained unfixable A + fixable B remediation/proof = %+v", r87MergedFix)
	}
	// R88 #1: Historical suppression on RHEL Widget@1-1 must not transfer to lowercase widget@2-1 across bundle replacement upgrade.
	r88RhelHost := models.Host{ID: "h-r88-1", OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"}
	makeR88RhelFacts := func(ts time.Time, name, ver string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
			Packages: []models.PackageInfo{{Name: name, Version: ver, Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
	}
	r88B1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R88-1A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8801"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
			{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
		},
	}}}
	r88B2 := &OfflineBundle{GeneratedAt: nowHyb.Add(2 * time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R88-1B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"},
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3-1"},
		},
	}}}
	r88F1 := makeR88RhelFacts(nowHyb, "Widget", "1-1")
	r88Res1 := New(r88B1).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-1", HostID: r88RhelHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var r88Upper models.Finding
	for _, f := range r88Res1.Findings {
		if f.RuleID == RuleCVEPackage {
			r88Upper = f
		}
	}
	r88Upper.Status = models.FindingStatusSuppressed
	r88Upper.Suppression = &models.Suppression{Fingerprint: r88Upper.Fingerprint}
	r88SupHist := map[string]models.Finding{r88Upper.Fingerprint: r88Upper}
	r88F2 := makeR88RhelFacts(nowHyb.Add(time.Minute), "widget", "1-1")
	r88Res2 := New(r88B1).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-2", HostID: r88RhelHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88F2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88Res2, r88F2, nil, CarryForwardOptions{
		Host: r88RhelHost, OSVFailed: r88Res2.OSVFailed, OSVEvaluated: r88Res2.OSVEvaluated, OSVUnavailable: r88Res2.OSVUnavailable,
		SuppressedHistory: r88SupHist, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r88Prev2 := make(map[string]models.Finding, 1)
	for _, f := range r88Res2.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Fingerprint == r88Upper.Fingerprint {
				t.Fatalf("R88 #1 step2 lowercase inherited uppercase fingerprint: %+v", f)
			}
			r88Prev2[f.Fingerprint] = f
		}
	}
	r88F3 := makeR88RhelFacts(nowHyb.Add(2*time.Minute), "widget", "2-1")
	r88Res3 := New(r88B2).AnalyzeWithOptions(context.Background(), "ws", r88RhelHost, models.Snapshot{ID: "s-r88-3", HostID: r88RhelHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r88F3}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88Res3, r88F3, r88Prev2, CarryForwardOptions{
		Host: r88RhelHost, OSVFailed: r88Res3.OSVFailed, OSVEvaluated: r88Res3.OSVEvaluated, OSVUnavailable: r88Res3.OSVUnavailable,
		SuppressedHistory: r88SupHist, PreviousPackages: r88F2.Packages, ReferenceNow: nowHyb.Add(2 * time.Minute),
	})
	foundR88V2 := false
	for _, f := range r88Res3.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Fingerprint == r88Upper.Fingerprint {
				t.Fatalf("R88 #1 step3 lowercase widget@2-1 inherited suppressed Widget@1-1 fingerprint: %+v", f)
			}
			if f.Evidence["version"] == "2-1" {
				foundR88V2 = true
			}
		}
	}
	if !foundR88V2 {
		t.Fatalf("R88 #1 step3 missing widget@2-1 finding: %+v", r88Res3.Findings)
	}

	// R88 #2: Rebooting Debian -27 -> -28 below required fix 6.1.130-1, removing -27, and replacing bundle with unrelated widget advisory must preserve prior kernel CVE.
	r88KernFacts1 := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	})
	r88KernBundle1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R88-KERN", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8802"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
	}}}
	r88KernRes1 := New(r88KernBundle1).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k1", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88KernFacts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r88KernPrev := make(map[string]models.Finding, 1)
	for _, f := range r88KernRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r88KernPrev[f.Fingerprint] = f
		}
	}
	if len(r88KernPrev) != 1 {
		t.Fatalf("R88 #2 scan1 expected 1 kernel CVE, got %d", len(r88KernPrev))
	}
	r88KernFacts2 := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	})
	r88WidgetOnlyBundle := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "DSA-R88-WID", Severity: models.SeverityLow,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r88KernRes2 := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k2", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88KernFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88KernRes2, r88KernFacts2, r88KernPrev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r88KernRes2.OSVFailed, OSVEvaluated: r88KernRes2.OSVEvaluated, OSVUnavailable: r88KernRes2.OSVUnavailable,
		KernelQuerySucceeded: r88KernRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r88Preserved := false
	for _, f := range r88KernRes2.Findings {
		if f.RuleID == RuleCVEPackage {
			r88Preserved = true
		}
	}
	if !r88Preserved {
		t.Fatalf("R88 #2 prior kernel CVE falsely resolved after reboot below fix with unrelated bundle")
	}
	// Control: keeping original bundle and booting patched 6.1.130-1 cleanly resolves.
	r88KernFactsPatched := lane4aKernelTestFacts(nowHyb.Add(2*time.Minute), "6.1.0-29-amd64", "6.1.130-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-29-amd64", "6.1.130-1"),
	})
	r88KernResPatched := New(r88KernBundle1).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-k3", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r88KernFactsPatched}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88KernResPatched, r88KernFactsPatched, r88KernPrev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r88KernResPatched.OSVFailed, OSVEvaluated: r88KernResPatched.OSVEvaluated, OSVUnavailable: r88KernResPatched.OSVUnavailable,
		KernelQuerySucceeded: r88KernResPatched.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(2 * time.Minute),
	})
	for _, f := range r88KernResPatched.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R88 #2 control: patched 6.1.130-1 with original bundle should resolve, got %+v", f)
		}
	}

	// R88 #3: Omitted PackageKeyCollision + unrelated incomplete key must not let colliding coarse kernel source resolve prior CVE.
	r88CollKernFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
	})
	r88CollKernSnap := models.Snapshot{ID: "s-r88-3", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88CollKernFacts}
	r88R3Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"linux@6.1.119-1": {{ID: "CVE-2026-8803", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: false,
			IncompleteKeys: map[string]bool{"debian:12\x00zlib\x001.2": true},
		},
	}
	r88R3Res := New(r88R3Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88R3Res.OSVFailed || r88R3Res.KernelQuerySucceeded {
		t.Fatalf("R88 #3 colliding coarse kernel with unrelated incomplete key = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R3Res.OSVFailed, r88R3Res.KernelQuerySucceeded)
	}

	// R88 #4: Missing PackageKeyCollision flag with PerPackage omitting Debian linux source outcome must fail closed.
	r88R4Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: false,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r88R4Res := New(r88R4Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88R4Res.OSVFailed || r88R4Res.KernelQuerySucceeded {
		t.Fatalf("R88 #4 missing collision flag omitted Debian source = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R4Res.OSVFailed, r88R4Res.KernelQuerySucceeded)
	}

	// R88 #5: Unqualified "debian\x00linux\x006.1.119-1" incomplete key must mark KernelQuerySucceeded=false; complete collision report with unqualified "Debian" must succeed.
	r88R5IncRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated:   true,
			IncompleteKeys: map[string]bool{"debian\x00linux\x006.1.119-1": true},
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r88R5IncRes := New(r88R5IncRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r83DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88R5IncRes.OSVFailed || r88R5IncRes.KernelQuerySucceeded {
		t.Fatalf("R88 #5 unqualified incomplete key = (OSVFailed=%v KernelQuerySucceeded=%v), want (true, false)", r88R5IncRes.OSVFailed, r88R5IncRes.KernelQuerySucceeded)
	}
	r88R5CompRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{},
		report: OSVBatchReport{
			OSVEvaluated: true, PackageKeyCollision: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian"},
				{Name: "linux", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Ubuntu:24.04"},
				{Name: "zlib", Version: "1.2", Arch: "amd64", Ecosystem: "Debian:12"},
			},
		},
	}
	r88R5CompRes := New(r88R5CompRep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88CollKernSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r88R5CompRes.OSVFailed || !r88R5CompRes.KernelQuerySucceeded {
		t.Fatalf("R88 #5 complete unqualified Debian collision report = (OSVFailed=%v KernelQuerySucceeded=%v), want (false, true)", r88R5CompRes.OSVFailed, r88R5CompRes.KernelQuerySucceeded)
	}

	// R88 #6: Rejected Fedora 0:-prefixed RPM positive must not reappear on Red Hat 9 via epochless coarse fallback (package or kernel source alias).
	r88RpmKernHost := models.Host{ID: "h-r88-6", OS: "linux", Distro: "rhel", DistroVersion: "9", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}
	r88RpmFacts := models.SnapshotFacts{
		Host: models.HostMetadata{
			OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64",
			Kernel: "5.14.0-503.el9.x86_64", KernelBuild: "5.14.0-503.el9",
			KernelObservation: &models.Observation{State: models.ObservationStatePresent, ObservedAt: &nowHyb},
		},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "kernel-core", Version: "5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm", Source: "kernel"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, Capabilities: []string{models.CapabilityKernelPosture}},
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb},
		},
	}
	r88R6Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"widget@1-1":            {{ID: "FEDORA-R88-6W", Severity: models.SeverityHigh}},
			"kernel@5.14.0-503.el9": {{ID: "FEDORA-R88-6K", Severity: models.SeverityHigh}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R88-6W", Severity: models.SeverityHigh}}},
				{Name: "kernel", Version: "0:5.14.0-503.el9", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R88-6K", Severity: models.SeverityHigh}}},
			},
		},
	}
	r88R6Res := New(r88R6Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r88-6", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88RpmFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88R6Res.OSVFailed {
		t.Fatalf("R88 #6 rejected Fedora RPM outcomes did not fail closed")
	}
	for _, f := range r88R6Res.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R88 #6 rejected Fedora 0:-epoch advisory leaked onto Red Hat 9 via coarse fallback: %+v", f)
		}
	}

	// R88 #7: Rejected Ubuntu advisory USN-8897 (alias CVE-2026-8897) must block coarse duplicate keyed by CVE-2026-8897 (alias USN-8897).
	r88R7Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{
			"widget@1.0": {{ID: "CVE-2026-8897", Aliases: []string{"USN-8897"}, Severity: models.SeverityHigh}},
		},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Vulns: []Vulnerability{{ID: "USN-8897", Aliases: []string{"CVE-2026-8897"}, Severity: models.SeverityHigh}}},
			},
		},
	}
	r88R7Res := New(r88R7Rep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88R7Res.OSVFailed {
		t.Fatalf("R88 #7 rejected Ubuntu alias outcome did not fail closed")
	}
	for _, f := range r88R7Res.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R88 #7 rejected alias advisory leaked onto Debian via coarse fallback: %+v", f)
		}
	}

	// R88 #8: Raw kernel CVE must not emit sudo reboot when installed latest binary/source is incomplete or running source is uncovered by unscoped bundle.
	r88R8Facts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		lane4aDebianKernelPackage("linux-image-6.1.0-27-amd64", "6.1.119-1"),
		lane4aDebianKernelPackage("linux-image-6.1.0-28-amd64", "6.1.120-1"),
	})
	r88R8Snap := models.Snapshot{ID: "s-r88-8", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88R8Facts}
	for _, incKey := range []string{"debian:12\x00linux-image-6.1.0-28-amd64\x006.1.120-1", "debian:12\x00linux\x006.1.120-1"} {
		r88R8Rep := &r73StubBatchReporter{
			out: map[string][]Vulnerability{},
			report: OSVBatchReport{
				OSVEvaluated:   true,
				IncompleteKeys: map[string]bool{incKey: true},
				PerPackage: []OSVPackageAdvisoryOutcome{
					{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Vulns: []Vulnerability{{ID: "DSA-R88-8", Severity: models.SeverityHigh, Fixed: "6.1.120-1"}}},
				},
			},
		}
		r88R8Res := New(r88R8Rep).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, r88R8Snap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		for _, f := range r88R8Res.Findings {
			if f.RuleID == RuleCVEPackage && f.RemediationCmd == "sudo reboot" {
				t.Fatalf("R88 #8 incomplete latest key %q still emitted sudo reboot: %+v", incKey, f)
			}
		}
	}
	r88SignedFacts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{
		{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"},
		{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"},
	})
	r88UnscopedSrcBundle := &OfflineBundle{
		GeneratedAt: nowHyb,
		Advisories: []models.TriageAdvisory{
			{ID: "ADV-R88-8A", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.120-1"}}},
			{ID: "ADV-R88-8B", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "", Introduced: "0", Fixed: "6.1.119-1"}}},
		},
	}
	r88R8SignedRes := New(r88UnscopedSrcBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r88-8s", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88SignedFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r88R8SignedRes.KernelQuerySucceeded {
		t.Fatalf("R88 #8 unscoped bundle omitting linux-signed-amd64 set KernelQuerySucceeded=true")
	}
	for _, f := range r88R8SignedRes.Findings {
		if f.RuleID == RuleCVEPackage && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R88 #8 unscoped bundle omitting linux-signed-amd64 still emitted sudo reboot: %+v", f)
		}
	}

	// R88 #9: Protected toxic-service carry-forward must keep CVEIDs, evidence cve_ids, description, version, and PID consistent (both upgrade and same-version).
	r88CompleteTrue := true
	makeR88ToxicFacts := func(ts time.Time, ver string, pid int) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:      models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:  []models.PackageInfo{{Name: "nginx", Version: ver, Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: pid, Public: true}},
			Processes: []models.ProcessInfo{{PID: pid, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			Firewall:  models.FirewallPosture{Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &r88CompleteTrue},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
	}
	r88ToxB1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R88-9A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8891"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r88ToxB2 := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "DSA-R88-9B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8892"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r88ToxF1 := makeR88ToxicFacts(nowHyb, "1.0", 100)
	r88ToxRes1 := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88ToxF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r88ToxPrev := make(map[string]models.Finding)
	for _, f := range r88ToxRes1.Findings {
		if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
			r88ToxPrev[f.Fingerprint] = f
		}
	}
	// 9a: Same-version merge updates evidence cve_ids, description, and authoritative PID 200.
	r88ToxSameF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
	r88ToxSameRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9s", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88ToxSameF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88ToxSameRes, r88ToxSameF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r88ToxSameRes.OSVFailed, OSVEvaluated: r88ToxSameRes.OSVEvaluated, OSVUnavailable: r88ToxSameRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r88SameTox *models.Finding
	for i := range r88ToxSameRes.Findings {
		if r88ToxSameRes.Findings[i].RuleID == RuleToxicPublicService {
			r88SameTox = &r88ToxSameRes.Findings[i]
		}
	}
	if r88SameTox == nil || len(r88SameTox.CVEIDs) != 2 || r88SameTox.Evidence["pid"] != 200 ||
		!strings.Contains(r88SameTox.Description, "CVE-2026-8891") || !strings.Contains(r88SameTox.Description, "CVE-2026-8892") {
		t.Fatalf("R88 #9a same-version toxic merge inconsistent: %+v", r88SameTox)
	}
	if evCVEs, ok := r88SameTox.Evidence["cve_ids"].([]string); !ok || len(evCVEs) != 2 {
		t.Fatalf("R88 #9a evidence cve_ids = %#v, want 2 merged CVEs", r88SameTox.Evidence["cve_ids"])
	}
	// 9b: Upgraded 1.0 -> 1.1 with PID 200 preserves distinct version provenance without contradictory evidence.
	r88ToxUpgF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.1", 200)
	r88ToxUpgRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-9u", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r88ToxUpgF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r88ToxUpgRes, r88ToxUpgF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r88ToxUpgRes.OSVFailed, OSVEvaluated: r88ToxUpgRes.OSVEvaluated, OSVUnavailable: r88ToxUpgRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var sawTox10, sawTox11 bool
	for _, f := range r88ToxUpgRes.Findings {
		if f.RuleID != RuleToxicPublicService {
			continue
		}
		switch f.Evidence["version"] {
		case "1.0":
			sawTox10 = true
			if len(f.CVEIDs) != 1 || f.CVEIDs[0] != "CVE-2026-8891" {
				t.Fatalf("R88 #9b carried 1.0 toxic finding mixed CVEs: %+v", f)
			}
		case "1.1":
			sawTox11 = true
			if len(f.CVEIDs) != 1 || f.CVEIDs[0] != "CVE-2026-8892" || f.Evidence["pid"] != 200 {
				t.Fatalf("R88 #9b upgraded 1.1 toxic finding = %+v, want CVE-2026-8892 + pid 200", f)
			}
		}
	}
	if !sawTox10 || !sawTox11 {
		t.Fatalf("R88 #9b expected distinct 1.0 and 1.1 toxic findings, saw10=%v saw11=%v findings=%+v", sawTox10, sawTox11, r88ToxUpgRes.Findings)
	}

	// R88 #10: Scoped npm package @scope/widget@1.2.3 coarse positive must be accepted, while blank-name @1.2.3 stays rejected.
	r88NpmFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "@scope/widget", Version: "1.2.3", Ecosystem: "npm", Manager: "npm"}},
	}
	r88NpmRep := &r73StubBatchReporter{
		out:    map[string][]Vulnerability{"@scope/widget@1.2.3": {{ID: "GHSA-R88-10", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{OSVEvaluated: true},
	}
	r88NpmRes := New(r88NpmRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r88-10", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r88NpmFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r88NpmFound := false
	for _, f := range r88NpmRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "@scope/widget" {
			r88NpmFound = true
		}
	}
	if r88NpmRes.OSVFailed || !r88NpmFound {
		t.Fatalf("R88 #10 scoped npm coarse positive failed: OSVFailed=%v found=%v findings=%+v", r88NpmRes.OSVFailed, r88NpmFound, r88NpmRes.Findings)
	}

	// R88 #11: Typed-nil *OfflineBundle passed to New() or QueryBatchOSVReport must not panic and must report OSVUnavailable=true.
	var r88TypedNilBundle *OfflineBundle
	if r88TypedNilBundle.CanEvaluateQueries() {
		t.Fatalf("R88 #11 typed-nil OfflineBundle CanEvaluateQueries=true, want false")
	}
	if _, rep, err := r88TypedNilBundle.QueryBatchOSVReport(context.Background(), r85DebFacts.Packages); err != nil || rep.BundleEvaluated {
		t.Fatalf("R88 #11 nil QueryBatchOSVReport = (rep=%+v, err=%v), want empty/nil", rep, err)
	}
	r88NilBundleRes := New(r88TypedNilBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r85DebSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if !r88NilBundleRes.OSVUnavailable || r88NilBundleRes.OSVEvaluated || r88NilBundleRes.OSVFailed {
		t.Fatalf("R88 #11 typed-nil OfflineBundle analysis = (unavail=%v eval=%v fail=%v), want (true, false, false)", r88NilBundleRes.OSVUnavailable, r88NilBundleRes.OSVEvaluated, r88NilBundleRes.OSVFailed)
	}
}
