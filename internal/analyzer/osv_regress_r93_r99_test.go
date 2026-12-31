package analyzer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVRegressR93ToR99(t *testing.T) {
	t.Parallel()
	nowHyb := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)

	r85DebHost := models.Host{ID: "h-r85-deb", Hostname: "r85-deb", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	completeFam := true
	r91SSLB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R91-11", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9111"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "openssl", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3.0.14"}},
	}}}
	makeR91SSLCols := func(ts time.Time) map[string]models.CollectorReport {
		return map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeFam},
			"processes":        {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
		}
	}
	r92Rhel9Host := models.Host{ID: "h-r92-rhel9", Hostname: "rhel9", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"}
	r92BareRhelFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	freshTriageNow := time.Now().UTC()
	r92TriageReports := map[string]models.CollectorReport{
		"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	r92Rhel9B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R92-9", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}

	// R93 #4 & #21: Empty paginated responses invalidate unmatched carried fix proof; fresh/merged paginated positives clear definitive fix claims.
	r93PagEmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"next_page_token":"page-2","vulns":[]}]}`))
	}))
	defer r93PagEmptySrv.Close()
	r93W1Pkg := models.PackageInfo{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
	r93RhelFacts := models.SnapshotFacts{
		Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r93W1Pkg},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r93Prev4 := map[string]models.Finding{
		Fingerprint(r92Rhel9Host.ID, RuleCVEPackage, "package", "widget", "red hat:9"): {
			Fingerprint: Fingerprint(r92Rhel9Host.ID, RuleCVEPackage, "package", "widget", "red hat:9"),
			RuleID:      RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			CVEIDs: []string{"CVE-2026-98761"}, RemediationCmd: "sudo dnf upgrade -y Widget",
			Evidence: map[string]any{"package": "Widget", "version": "1.0-1", "ecosystem": "Red Hat:9", "arch": "x86_64", "fixed_version": "2.0-1", "fix_available": true},
		},
	}
	r93Res4 := New(NewOSVClient(r93PagEmptySrv.URL, r93PagEmptySrv.Client())).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-4", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	CarryForwardUnverifiedFindingsWithOptions(&r93Res4, r93RhelFacts, r93Prev4, CarryForwardOptions{
		Host: r92Rhel9Host, OSVFailed: r93Res4.OSVFailed, OSVEvaluated: r93Res4.OSVEvaluated, ReferenceNow: nowHyb,
	})
	for _, f := range r93Res4.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
				t.Fatalf("R93 #4 unmatched empty paginated carry retained stale fix proof: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
			}
		}
	}

	// R93 #5 & #21: Fresh paginated positive clears definitive patch claims; reconciliation merges lower-severity unseen advisory IDs on same package.
	r93PagPosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"next_page_token":"page-2","vulns":[{"id":"RHSA-R93-5","aliases":["CVE-2026-98762"],"summary":"paginated high","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"Widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0-1"}]}]}]}]}]}`))
	}))
	defer r93PagPosSrv.Close()
	r93Res5 := New(NewOSVClient(r93PagPosSrv.URL, r93PagPosSrv.Client())).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-5", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r93Res5.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
				t.Fatalf("R93 #21 fresh paginated positive retained definitive fix claim: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
			}
		}
	}
	CarryForwardUnverifiedFindingsWithOptions(&r93Res5, r93RhelFacts, r93Prev4, CarryForwardOptions{
		Host: r92Rhel9Host, OSVFailed: r93Res5.OSVFailed, OSVEvaluated: r93Res5.OSVEvaluated, ReferenceNow: nowHyb,
	})
	r93Merged5 := false
	for _, f := range r93Res5.Findings {
		if f.RuleID == RuleCVEPackage {
			r93Merged5 = true
			joined := strings.Join(f.CVEIDs, ",")
			if f.Severity != models.SeverityCritical || !strings.Contains(joined, "CVE-2026-98761") || !strings.Contains(joined, "CVE-2026-98762") || f.Evidence["fix_status"] != "unknown" || f.Evidence["fix_available"] != nil {
				t.Fatalf("R93 #5/#21 merged finding = sev=%s cves=%v ev=%+v", f.Severity, f.CVEIDs, f.Evidence)
			}
		}
	}
	if !r93Merged5 {
		t.Fatal("R93 #5 expected merged package finding")
	}

	// R93 #7 & #29: Manager-alias ecosystems (rpm/dnf/yum) on RHEL 9.4, collector-produced Red Hat on Rocky/CentOS/AlmaLinux 9.4, and Rocky/Amazon Linux normalization.
	for _, tc := range []struct {
		name, distro, dver, eco, mgr, wantEco string
	}{
		{"rhel_rpm_alias", "rhel", "9.4", "rpm", "rpm", "Red Hat:9"},
		{"rhel_dnf_alias", "rhel", "9.4", "dnf", "dnf", "Red Hat:9"},
		{"rhel_yum_alias", "rhel", "9.4", "yum", "yum", "Red Hat:9"},
		{"rocky_collector_rh", "rocky", "9.4", "Red Hat", "rpm", "Red Hat:9"},
		{"centos_collector_rh", "centos", "9.4", "Red Hat", "rpm", "Red Hat:9"},
		{"alma_collector_rh", "almalinux", "9.4", "Red Hat", "rpm", "Red Hat:9"},
		{"rocky_mgr_only", "rocky", "9.4", "", "rpm", "Rocky Linux:9"},
		{"amazon_mgr_only", "amzn", "2023", "", "rpm", "Amazon Linux:2023"},
	} {
		gotEco := NormalizeHostPackageEcosystem(models.PackageInfo{Name: "Widget", Version: "1.0-1", Ecosystem: tc.eco, Manager: tc.mgr}, models.HostMetadata{Distro: tc.distro, DistroVersion: tc.dver})
		if gotEco != tc.wantEco {
			t.Fatalf("R93 #7/#29 %s NormalizeHostPackageEcosystem = %q, want %q", tc.name, gotEco, tc.wantEco)
		}
		if _, ok := comparePackageVersionStrict(gotEco, "1.0-1", "2.0-1"); !ok {
			t.Fatalf("R93 #29 %s comparator unsupported for %q", tc.name, gotEco)
		}
	}

	// R93 #8: Debian 12 manager-only dpkg inventory must query Debian:12, not Ubuntu:12.
	r93DebHost := models.Host{ID: "h-r93-deb", Hostname: "deb12", OS: "linux", Distro: "debian", DistroVersion: "12"}
	r93DebBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R93-8", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r93DebFacts := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0-1", Manager: "dpkg"}},
		CollectorReports: r92TriageReports,
	}
	r93DebRes := New(r93DebBundle).AnalyzeWithOptions(context.Background(), "ws", r93DebHost, models.Snapshot{ID: "s-r93-8", HostID: r93DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r93DebFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r93DebFound := false
	for _, f := range r93DebRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r93DebFound = true
		}
	}
	if !r93DebFound {
		t.Fatalf("R93 #8 Debian 12 manager-only dpkg missed Debian:12 advisory: %+v", r93DebRes.Findings)
	}

	// R93 #9, #10, #11, #12: Live GetAdvisory RPM exact-case dedup, case-distinct selector override, invalid sentinels, and inverted/empty OSV ranges.
	r93AdvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/vulns/RHSA-R93-9":
			_, _ = w.Write([]byte(`{"id":"RHSA-R93-9","summary":"case dedup","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"Widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}]},{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}]}]}`))
		case "/v1/vulns/RHSA-R93-11":
			_, _ = w.Write([]byte(`{"id":"RHSA-R93-11","summary":"bad sentinel","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0-1"},{"fixed":"0"}]}]}]}`))
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"RHSA-R93-12","summary":"inverted","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"widget","ecosystem":"Red Hat:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.0-1"},{"fixed":"2.0-1"}]}]}]}]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer r93AdvSrv.Close()
	r93OSVCl := NewOSVClient(r93AdvSrv.URL, r93AdvSrv.Client())
	r93TrEng := NewTriageEngine(TriageOptions{OSV: r93OSVCl})
	r93LowerFacts := models.SnapshotFacts{
		Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
		},
	}
	if resp9, err := r93TrEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-9"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: r93LowerFacts}}}); err != nil || len(resp9.Hosts) != 1 || resp9.Hosts[0].Verdict != models.VerdictPresentMitigated {
		t.Fatalf("R93 #9 live RPM case dedup dropped lowercase widget: resp=%+v err=%v", resp9, err)
	}
	if resp11, err := r93TrEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-11"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: r93LowerFacts}}}); err != nil || len(resp11.Hosts) != 1 || resp11.Hosts[0].Verdict != models.VerdictUnknown || len(resp11.Warnings) == 0 {
		t.Fatalf("R93 #11 invalid fixed:0 sentinel returned non-unknown: resp=%+v err=%v", resp11, err)
	}
	r93BatchOut12, r93Rep12, err := r93OSVCl.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0-1", Ecosystem: "Red Hat:9", Manager: "rpm"}})
	if err != nil || !r93Rep12.Incomplete() || len(r93BatchOut12) != 0 {
		t.Fatalf("R93 #12 inverted range returned complete result: out=%+v rep=%+v err=%v", r93BatchOut12, r93Rep12, err)
	}
	r93UpperB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R93-10", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	if resp10, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93UpperB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R93-10", Package: "widget", VersionLT: "1.0-1"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
		Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r93W1Pkg}, CollectorReports: r93LowerFacts.CollectorReports,
	}}}}); err != nil || len(resp10.Hosts) != 1 || resp10.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R93 #10 lowercase selector rewrote uppercase Widget RPM bounds: resp=%+v err=%v", resp10, err)
	}

	// R93 #13, #14, #15, #26, #27, #28: Triage authority, zero-selector unknown, per-asset exposure isolation, version list order, container inconclusive remediation, and partial runtime claims.
	r93WidB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R93-13", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r93Triage13 := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93WidB})
	for _, tc := range []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{"partial_patched", models.SnapshotFacts{
			Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusPartial, Authoritative: false}},
		}},
		{"stale_30d", models.SnapshotFacts{
			Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow.Add(-30 * 24 * time.Hour)}},
		}},
		{"legacy_other", models.SnapshotFacts{
			Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		}},
		{"partial_container_pkgs", models.SnapshotFacts{
			Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "other", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "app:1", State: "running"}}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
				"container_packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: freshTriageNow},
			},
		}},
	} {
		resp, err := r93Triage13.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-13"}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: tc.facts}}})
		if err != nil || len(resp.Hosts) != 1 || resp.Hosts[0].Verdict != models.VerdictUnknown || len(resp.Warnings) == 0 {
			t.Fatalf("R93 #13 %s returned non-unknown: resp=%+v err=%v", tc.name, resp, err)
		}
	}
	if resp14p, err := NewTriageEngine(TriageOptions{OfflineOnly: true}).Evaluate(context.Background(), models.TriageRequest{Port: 42}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
		CollectorReports: map[string]models.CollectorReport{"ports": {Status: models.CollectorStatusPartial, Authoritative: false}},
	}}}}); err != nil || len(resp14p.Hosts) != 1 || resp14p.Hosts[0].Verdict != models.VerdictUnknown || len(resp14p.Warnings) == 0 {
		t.Fatalf("R93 #14 partial port selector returned non-unknown: resp=%+v err=%v", resp14p, err)
	}
	r93EmptyAdvB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{ID: "CVE-2026-9314", Severity: models.SeverityHigh, Summary: "empty"}}}
	if resp14e, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93EmptyAdvB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9314"}, []TriageHostInput{{Host: r93DebHost, Snapshot: &models.Snapshot{Facts: r93DebFacts}}}); err != nil || len(resp14e.Hosts) != 1 || resp14e.Hosts[0].Verdict != models.VerdictUnknown || len(resp14e.Warnings) == 0 {
		t.Fatalf("R93 #14 empty advisory returned non-unknown: resp=%+v err=%v", resp14e, err)
	}
	r93SplitB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R93-15", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"},
			{Name: "second", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"},
		},
	}}}
	r93SplitResp, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93SplitB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-15"}, []TriageHostInput{{
		Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Host: r93DebFacts.Host,
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "second", Version: "1.0.0", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 4444, BindAddress: "0.0.0.0", Process: "second", Public: true}},
			Firewall:         models.FirewallPosture{Active: false},
			CollectorReports: r93LowerFacts.CollectorReports,
		}},
	}})
	if err != nil || len(r93SplitResp.Hosts) != 1 || r93SplitResp.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(r93SplitResp.Hosts[0].Amplifiers, "public_unblocked") {
		t.Fatalf("R93 #15 inconclusive asset leaked exposure to confirmed inactive widget: resp=%+v err=%v", r93SplitResp, err)
	}
	r93VerOrderB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R93-26", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Versions: []string{"2.0", ""}}},
	}}}
	if resp26, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93VerOrderB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-26"}, []TriageHostInput{{
		Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Host: r93DebFacts.Host, Packages: []models.PackageInfo{{Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: r93LowerFacts.CollectorReports,
		}},
	}}); err != nil || len(resp26.Hosts) != 1 || resp26.Hosts[0].Verdict != models.VerdictUnknown || len(resp26.Warnings) == 0 {
		t.Fatalf("R93 #26 versions:[2.0,\"\"] bypassed inconclusive check: resp=%+v err=%v", resp26, err)
	}
	r93ContIncB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R93-27", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
	}}}
	if resp27, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r93ContIncB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-27"}, []TriageHostInput{{
		Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Host:   r93DebFacts.Host,
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "web", Image: "deb:12", State: "running"}}},
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "c1", ContainerName: "web", Image: "deb:12", Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12", Manager: "dpkg",
			}},
		}},
	}}); err != nil || len(resp27.Hosts) != 1 || resp27.Hosts[0].Verdict != models.VerdictUnknown || strings.Contains(resp27.Hosts[0].Remediation, "No distribution patch is available yet") {
		t.Fatalf("R93 #27 inconclusive container triage claimed no patch: resp=%+v err=%v", resp27, err)
	}
	if resp28, err := r93Triage13.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R93-13"}, []TriageHostInput{{
		Host: r93DebHost, Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
			Host:     r93DebFacts.Host,
			Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow},
				"processes": {Status: models.CollectorStatusPartial, Authoritative: false},
				"services":  {Status: models.CollectorStatusPartial, Authoritative: false},
				"ports":     {Status: models.CollectorStatusPartial, Authoritative: false},
			},
		}},
	}}); err != nil || len(resp28.Hosts) != 1 || strings.Contains(strings.Join(resp28.Hosts[0].Reasons, " "), "is running but is not reachable") {
		t.Fatalf("R93 #28 partial runtime claimed running/unreachable: resp=%+v err=%v", resp28, err)
	}

	// R93 #18: kernelReplacementSatisfiesPriorFix rejects malformed comparators and incompatible requirement identities.
	r93KRep := []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux"}}
	for _, tc := range []struct {
		name string
		ev   map[string]any
	}{
		{"malformed_comp", map[string]any{"fixed_version": "6.1.120", "fix_comparator": []any{"semver"}}},
		{"wrong_pkg", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "second", Ecosystem: "Debian:12", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}},
		{"wrong_arch", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Arch: "arm64", RequiredFixedVersion: "6.1.120-1"}}}},
		{"wrong_release", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "DSA-1", PackageName: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:11", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}},
	} {
		if kernelReplacementSatisfiesPriorFix(models.Finding{Evidence: tc.ev}, "DSA-1", r93KRep, "Debian:12") {
			t.Fatalf("R93 #18 %s returned true for invalid kernel replacement proof", tc.name)
		}
	}

	// R93 #19: Adding unrelated package on RHEL 9.4 must not change blank-ecosystem manager-only RPM Widget fingerprint.
	r93Fp1Facts := models.SnapshotFacts{
		Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"}},
	}
	r93Fp2Facts := models.SnapshotFacts{
		Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{
			{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"},
			{Name: "other", Version: "2.0-1", Arch: "x86_64", Manager: "rpm"},
		},
	}
	r93FpRes1 := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-19-1", HostID: r92Rhel9Host.ID, Facts: r93Fp1Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r93FpRes2 := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-19-2", HostID: r92Rhel9Host.ID, Facts: r93Fp2Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	var fp19a, fp19b string
	for _, f := range r93FpRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			fp19a = f.Fingerprint
		}
	}
	for _, f := range r93FpRes2.Findings {
		if f.RuleID == RuleCVEPackage {
			fp19b = f.Fingerprint
		}
	}
	if fp19a == "" || fp19a != fp19b {
		t.Fatalf("R93 #19 unrelated package changed legacy RPM fingerprint: %q vs %q", fp19a, fp19b)
	}

	// R93 #22: Aggregate package evidence must set fix_available=false when any advisory is open-ended and publish strictest scalar when all fixed.
	r93MixFixB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "RHSA-R93-22A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98761"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		{ID: "RHSA-R93-22B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98762"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0"}}},
	}}
	r93MixRes := New(r93MixFixB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-22m", HostID: r92Rhel9Host.ID, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r93MixRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["fix_available"] != false || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] == nil {
				t.Fatalf("R93 #22 mixed fixable/open-ended evidence = %+v, want fix_available=false, no fixed_version, retained advisory_fixes", f.Evidence)
			}
		}
	}
	r93DualFixB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "RHSA-R93-22C", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98763"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		{ID: "RHSA-R93-22D", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-98764"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "3.0-1"}}},
	}}
	r93DualRes := New(r93DualFixB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r93-22d", HostID: r92Rhel9Host.ID, Facts: r93RhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r93DualRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["fix_available"] != true || f.Evidence["fixed_version"] != "3.0-1" {
				t.Fatalf("R93 #22 dual-fix scalar evidence = %+v, want fix_available=true fixed_version=3.0-1", f.Evidence)
			}
		}
	}

	// R94 #1: Incomplete or omitted PortsCompleteFamilies preserves loaded-library toxic findings during carry-forward.
	for _, tc := range []struct {
		name string
		pcf  *bool
	}{
		{"false_families", func() *bool { b := false; return &b }()},
		{"omitted_families", nil},
	} {
		r94LibCols := makeR91SSLCols(nowHyb)
		r94LibFacts := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
			Processes:             []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
			Firewall:              models.FirewallPosture{Active: false},
			CollectorReports:      r94LibCols,
		}
		initRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-1a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94LibFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		prevMap := make(map[string]models.Finding)
		initHasLibTox := false
		for _, f := range initRes.Findings {
			if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
				prevMap[f.Fingerprint] = f
			}
			if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
				initHasLibTox = true
			}
		}
		if !initHasLibTox {
			t.Fatalf("R94 #1 (%s) initial fixture did not emit loaded-library toxic finding: %+v", tc.name, initRes.Findings)
		}
		nextCols := makeR91SSLCols(nowHyb.Add(time.Minute))
		portsRep := nextCols["ports"]
		portsRep.PortsCompleteFamilies = tc.pcf
		nextCols["ports"] = portsRep
		nextFacts := r94LibFacts
		nextFacts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Process: "other", PID: 999, Public: true}}
		nextFacts.LoadedLibraries = nil
		nextFacts.CollectorReports = nextCols
		nextRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-1b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: nextFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&nextRes, nextFacts, prevMap, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: nextRes.OSVFailed, OSVEvaluated: nextRes.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute),
		})
		keptTox := false
		for _, f := range nextRes.Findings {
			if f.RuleID == RuleToxicPublicService {
				keptTox = true
			}
		}
		if !keptTox {
			t.Fatalf("R94 #1 (%s) resolved loaded-library toxic finding despite incomplete port families", tc.name)
		}
	}

	// R94 #3: Switching loaded library arch between amd64 and i386 with identical multiarch inventory preserves suppression identity.
	r94MultiCols := makeR91SSLCols(nowHyb)
	r94MultiFactsA := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "openssl", Version: "3.0.13", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
		Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
		Processes:        []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
		LoadedLibraries:  []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
		Firewall:         models.FirewallPosture{Active: false},
		CollectorReports: r94MultiCols,
	}
	r94MultiResA := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-3a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94MultiFactsA}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r94MultiPrev := make(map[string]models.Finding)
	var r94Sup []models.Suppression
	r94MultiInitTox := false
	for _, f := range r94MultiResA.Findings {
		if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &models.Suppression{HostID: r85DebHost.ID, Fingerprint: f.Fingerprint}
			r94MultiPrev[f.Fingerprint] = f
			r94Sup = append(r94Sup, models.Suppression{HostID: r85DebHost.ID, Fingerprint: f.Fingerprint})
		}
		if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
			r94MultiInitTox = true
		}
	}
	if !r94MultiInitTox {
		t.Fatalf("R94 #3 initial multiarch fixture did not emit loaded-library toxic finding: %+v", r94MultiResA.Findings)
	}
	r94MultiFactsB := r94MultiFactsA
	r94MultiFactsB.LoadedLibraries = []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "i386", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}}
	r94MultiFactsB.CollectorReports = makeR91SSLCols(nowHyb.Add(time.Minute))
	r94MultiResB := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-3b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r94MultiFactsB}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r94MultiResB, r94MultiFactsB, r94MultiPrev, CarryForwardOptions{
		Host: r85DebHost, OSVEvaluated: r94MultiResB.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute),
		Suppressions: r94Sup, ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r94MultiResB.Findings {
		if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
			if _, existed := r94MultiPrev[f.Fingerprint]; !existed || f.Status != models.FindingStatusSuppressed {
				t.Fatalf("R94 #3 loaded-arch switch rekeyed or broke suppression: %+v", f)
			}
		}
	}

	// R94 #4 (kernel proof): Reject conflicting aliases, null metadata, sentinel "0", unsupported fix_comparator, and missing replacement manager.
	r94RepPkg := []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	for _, tc := range []struct {
		name string
		ev   map[string]any
		reps []models.PackageInfo
	}{
		{"conflicting_fix_aliases", map[string]any{"advisory_fixes": []any{map[string]any{"advisory_id": "CVE-2026-9404", "ecosystem": "Debian:12", "package_name": "linux-image-6.1.0-27-amd64", "arch": "amd64", "required_fixed_version": "6.1.120-1", "fixed_version": "6.1.130-1"}}}, r94RepPkg},
		{"null_fix_comparator", map[string]any{"fixed_version": "6.1.120-1", "fix_comparator": nil}, r94RepPkg},
		{"null_fix_available", map[string]any{"fixed_version": "6.1.120-1", "fix_available": nil}, r94RepPkg},
		{"sentinel_zero_scalar", map[string]any{"fixed_version": "0"}, r94RepPkg},
		{"sentinel_zero_req", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9404", Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Arch: "amd64", RequiredFixedVersion: "0"}}}, r94RepPkg},
		{"unsupported_top_comparator", map[string]any{"fixed_version": "6.1.120-1", "fix_comparator": "bogus"}, r94RepPkg},
		{"missing_replacement_manager_req", map[string]any{"advisory_fixes": []models.PackageFixRequirement{{AdvisoryID: "CVE-2026-9404", Ecosystem: "Debian:12", PackageName: "linux-image-6.1.0-27-amd64", Manager: "dpkg", Arch: "amd64", RequiredFixedVersion: "6.1.120-1"}}}, []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"}}},
		{"missing_replacement_manager_scalar", map[string]any{"manager": "dpkg", "fixed_version": "6.1.120-1"}, []models.PackageInfo{{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12"}}},
	} {
		if kernelReplacementSatisfiesPriorFix(models.Finding{RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9404"}, Evidence: tc.ev}, "CVE-2026-9404", tc.reps, "Debian:12") {
			t.Fatalf("R94 #4 kernel proof accepted invalid case %s", tc.name)
		}
	}

	// R94 #5: Incomplete matched positives must invalidate stale fix proof with partial inventory OR unscoped DetailFetchFailed.
	r94Fix5B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r94Facts5 := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion}},
	}
	r94Init5 := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5a", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r94Prev5 := map[string]models.Finding{}
	for _, f := range r94Init5.Findings {
		if f.RuleID == RuleCVEPackage {
			r94Prev5[f.Fingerprint] = f
		}
	}
	r94Part5 := r94Facts5
	r94Part5.CollectorReports = map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}}
	r94ScopedRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"}, Fixed: "2.0"}}},
		report: OSVBatchReport{
			OSVEvaluated:         true,
			UnconsumedPagination: true,
			IncompleteKeys:       map[string]bool{OSVPackageCacheKey(models.PackageInfo{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}): true},
		},
	}
	r94Res5a := New(r94ScopedRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5b", HostID: r85DebHost.ID, Facts: r94Part5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r94Res5a, r94Part5, r94Prev5, CarryForwardOptions{Host: r85DebHost, OSVFailed: r94Res5a.OSVFailed, OSVEvaluated: r94Res5a.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
	for _, f := range r94Res5a.Findings {
		if f.RuleID == RuleCVEPackage && (f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "") {
			t.Fatalf("R94 #5 partial-inv scoped incomplete kept stale fix proof: %+v", f)
		}
	}
	r94UnscopedRep := &r73StubBatchReporter{
		out:    map[string][]Vulnerability{"widget@1.0": {{ID: "DSA-R94-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9405"}, Fixed: "2.0"}}},
		report: OSVBatchReport{OSVEvaluated: true, DetailFetchFailed: true},
	}
	r94Res5b := New(r94UnscopedRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-5c", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r94Res5b, r94Facts5, r94Prev5, CarryForwardOptions{Host: r85DebHost, OSVFailed: r94Res5b.OSVFailed, OSVEvaluated: r94Res5b.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
	for _, f := range r94Res5b.Findings {
		if f.RuleID == RuleCVEPackage && (f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "") {
			t.Fatalf("R94 #5 unscoped DetailFetchFailed kept stale fix proof: %+v", f)
		}
	}

	// R94 #6: Carrying unfixed A and merging fixed B at the same version must keep fix_available=false and per-advisory fix only for B.
	r94UnfixAB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R94-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9406"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0"}},
	}}}
	r94FixBB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "DSA-R94-6A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9406"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Ubuntu:24.04", Introduced: "0"}}},
		{ID: "DSA-R94-6B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9407"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}},
	}}
	r94Init6 := New(r94UnfixAB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-6a", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r94Prev6 := map[string]models.Finding{}
	for _, f := range r94Init6.Findings {
		if f.RuleID == RuleCVEPackage {
			r94Prev6[f.Fingerprint] = f
		}
	}
	r94Res6 := New(r94FixBB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r94-6b", HostID: r85DebHost.ID, Facts: r94Facts5}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r94Res6, r94Facts5, r94Prev6, CarryForwardOptions{Host: r85DebHost, OSVEvaluated: r94Res6.OSVEvaluated, ReferenceNow: nowHyb.Add(time.Minute)})
	for _, f := range r94Res6.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		if f.Evidence["fix_available"] != false || f.Evidence["fixed_version"] != nil {
			t.Fatalf("R94 #6 merged unfixed A + fixed B invented aggregate fix: %+v", f.Evidence)
		}
		fixes, _, valid := extractPackageFixRequirements(f.Evidence)
		if !valid || len(fixes) == 0 {
			t.Fatalf("R94 #6 missing per-advisory fix for B: %+v", f.Evidence)
		}
		hasB := false
		for _, fx := range fixes {
			if fx.AdvisoryID == "CVE-2026-9406" || fx.AdvisoryID == "DSA-R94-6A" {
				t.Fatalf("R94 #6 invented fix for unfixed A: %+v", fixes)
			}
			if fx.AdvisoryID == "CVE-2026-9407" {
				hasB = true
			}
		}
		if !hasB {
			t.Fatalf("R94 #6 lost per-advisory fix for B: %+v", fixes)
		}
	}

	// R94 #7, #8, #16, #17: Triage current-schema authority, partial Docker, stale runtime, empty Docker + skipped container_packages, and confirmed-asset remediation.
	r94TriageNow := time.Now().UTC()
	r94AdvPkg := models.TriageAdvisory{ID: "CVE-2026-9408", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}}}
	r94Eng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9408": r94AdvPkg}})
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"bad_coverage_ver", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: 99}},
		{"missing_collected_at", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion}},
	} {
		f := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			CollectorReports:      map[string]models.CollectorReport{"packages": tc.rep},
		}
		resp, err := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f}}})
		if err != nil || len(resp.Hosts) != 1 || resp.Hosts[0].Verdict != models.VerdictUnknown {
			t.Fatalf("R94 #7 triage %s verdict=%+v err=%v, want unknown", tc.name, resp.Hosts, err)
		}
	}
	// Partial Docker must return unknown for package and service selectors; authoritative empty Docker + skipped container_packages returns not_affected.
	completeTrue := true
	r94PartDockerF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
			"docker":   {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	respR94Pkg, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8p", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94PartDockerF}}})
	if respR94Pkg.Hosts[0].Verdict != models.VerdictUnknown {
		t.Fatalf("R94 #8 partial docker package verdict = %s, want unknown", respR94Pkg.Hosts[0].Verdict)
	}
	respR94Svc, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "nginx"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8s", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94PartDockerF}}})
	if respR94Svc.Hosts[0].Verdict != models.VerdictUnknown {
		t.Fatalf("R94 #8 partial docker service verdict = %s, want unknown", respR94Svc.Hosts[0].Verdict)
	}
	r94EmptyDockerF := r94PartDockerF
	r94EmptyDockerF.CollectorReports = map[string]models.CollectorReport{
		"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"container_packages": {Status: models.CollectorStatusSkipped, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	respR94EmptyD, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-16", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94EmptyDockerF}}})
	if respR94EmptyD.Hosts[0].Verdict != models.VerdictNotAffected {
		t.Fatalf("R94 #16 authoritative empty docker + skipped container_packages verdict = %s, want not_affected", respR94EmptyD.Hosts[0].Verdict)
	}
	// 24h-stale process/service reports must NOT produce present_mitigated.
	r94StaleRuntime := r94TriageNow.Add(-24 * time.Hour)
	r94StaleF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	respR94Stale, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-8r", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94StaleF}}})
	if respR94Stale.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R94 #8 stale 24h process/service report produced present_mitigated: %+v", respR94Stale.Hosts[0])
	}
	// R94 #17: Inconclusive widget + confirmed unfixed other must cite other; inconclusive zero-day container must not recommend redeploy.
	r94MixTriageAdv := models.TriageAdvisory{
		ID: "CVE-2026-9417", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"},
			{Name: "other", Ecosystem: "Debian:12", Introduced: "0"},
		},
	}
	r94MixEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9417": r94MixTriageAdv}})
	r94MixFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "1.0~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	}
	respR94Mix, _ := r94MixEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9417"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-17a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94MixFacts}}})
	if !strings.Contains(respR94Mix.Hosts[0].Remediation, "other") || strings.Contains(respR94Mix.Hosts[0].Remediation, "widget") {
		t.Fatalf("R94 #17 remediation cited inconclusive widget instead of confirmed other: %q", respR94Mix.Hosts[0].Remediation)
	}
	r94ZDAdv := models.TriageAdvisory{
		ID: "CVE-2026-9418", Source: "zero_day", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "2.0.0"}},
	}
	r94ZDEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9418": r94ZDAdv}})
	r94ZDFacts := models.SnapshotFacts{
		Host:              models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "running"}}},
		ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c1", ContainerName: "app", Image: "app:1", Name: "widget", Version: "1.0~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
	}
	respR94ZD, _ := r94ZDEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9418"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r94-17b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94ZDFacts}}})
	if strings.Contains(strings.ToLower(respR94ZD.Hosts[0].Remediation), "rebuild and redeploy") {
		t.Fatalf("R94 #17 inconclusive zero-day container recommended redeploy: %q", respR94ZD.Hosts[0].Remediation)
	}

	// R94 #9: RPM loaded-library attribution, blank-ecosystem osvAffectedPackages dedup, and triage selector override preserve exact case.
	r94RPMFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{
			{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		},
		Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 310, Public: true}},
		Processes:        []models.ProcessInfo{{PID: 310, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
		LoadedLibraries:  []models.LoadedLibrary{{PID: 310, ProcessStart: 54321, PackageName: "widget", Version: "1.0-1", Architecture: "x86_64", SONAME: "libwidget.so.1", Provenance: "verified_package_owner"}},
		Firewall:         models.FirewallPosture{Active: false},
		CollectorReports: makeR91SSLCols(nowHyb),
	}
	r94RPMExp := resolveHostPackageExposure(&models.Snapshot{ID: "s-r94-9", CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r94RPMFacts}, r94RPMFacts, newFirewallIndex(r94RPMFacts.Firewall), nil, nowHyb, "Widget", []models.PackageInfo{r94RPMFacts.Packages[0]})
	if r94RPMExp.loaded || r94RPMExp.exposed {
		t.Fatalf("R94 #9 loaded lowercase widget was attributed to uppercase RPM Widget: %+v", r94RPMExp)
	}
	r94Aff := osvAffectedPackages([]osvAffected{
		{Package: osvAffectedPackage{Name: "Widget", Ecosystem: ""}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}},
		{Package: osvAffectedPackage{Name: "widget", Ecosystem: ""}, Ranges: []osvRange{{Type: "ECOSYSTEM", Events: []osvEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}},
	})
	if len(r94Aff) != 2 {
		t.Fatalf("R94 #9 blank-ecosystem osvAffectedPackages collapsed case-distinct entries: %+v", r94Aff)
	}
	r94BlankAdv := &models.TriageAdvisory{
		ID: "CVE-2026-9409", AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "", Introduced: "0", Fixed: "9.0"}},
	}
	r94Q := newTriageQuery(models.TriageRequest{CVEID: "CVE-2026-9409", Package: "widget", VersionLT: "2.0"}, r94BlankAdv)
	for _, tgt := range r94Q.targets {
		if tgt.name == "Widget" {
			for _, r := range tgt.ranges {
				if r.fixed == "2.0" {
					t.Fatalf("R94 #9 lowercase selector overrode uppercase blank-ecosystem target: %+v", r94Q.targets)
				}
			}
		}
	}

	// R94 #10: Manager-only packages without host DistroVersion map to host distro (Debian dpkg / Rocky rpm) in both analyzer and triage.
	r94NoVerDebHost := models.Host{ID: "h-r94-10d", Hostname: "r94-10d", OS: "linux", Distro: "debian", Arch: "amd64"}
	r94NoVerDebFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Manager: "dpkg"}},
	}
	r94NoVerDebB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R94-10D", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9410"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian", Introduced: "0", Fixed: "2.0"}},
	}}}
	r94NoVerDebRes := New(r94NoVerDebB).AnalyzeWithOptions(context.Background(), "ws", r94NoVerDebHost, models.Snapshot{ID: "s-r94-10d", HostID: r94NoVerDebHost.ID, Facts: r94NoVerDebFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r94NoVerDebRes.FindingCounts.High == 0 {
		t.Fatalf("R94 #10 Debian dpkg without DistroVersion produced zero findings: %+v", r94NoVerDebRes.Findings)
	}
	r94NoVerRockyHost := models.Host{ID: "h-r94-10r", Hostname: "r94-10r", OS: "linux", Distro: "rocky", Arch: "x86_64"}
	r94NoVerRockyFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rocky", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Manager: "rpm"}},
	}
	r94NoVerRockyB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RLSA-R94-10R", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9411"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Rocky Linux", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r94NoVerRockyRes := New(r94NoVerRockyB).AnalyzeWithOptions(context.Background(), "ws", r94NoVerRockyHost, models.Snapshot{ID: "s-r94-10r", HostID: r94NoVerRockyHost.ID, Facts: r94NoVerRockyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r94NoVerRockyRes.FindingCounts.High == 0 {
		t.Fatalf("R94 #10 Rocky rpm without DistroVersion produced zero findings: %+v", r94NoVerRockyRes.Findings)
	}
	r94Triage10 := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{
		"CVE-2026-9410": r94NoVerDebB.Advisories[0],
		"CVE-2026-9411": r94NoVerRockyB.Advisories[0],
	}})
	respR94D10, _ := r94Triage10.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9410"}, []TriageHostInput{{Host: r94NoVerDebHost, Snapshot: &models.Snapshot{ID: "s-r94-10td", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94NoVerDebFacts}}})
	if respR94D10.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R94 #10 triage Debian dpkg without DistroVersion returned not_affected")
	}
	respR94R10, _ := r94Triage10.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9411"}, []TriageHostInput{{Host: r94NoVerRockyHost, Snapshot: &models.Snapshot{ID: "s-r94-10tr", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r94NoVerRockyFacts}}})
	if respR94R10.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R94 #10 triage Rocky rpm without DistroVersion returned not_affected")
	}

	// R94 #14: Equivalent distro alias Rocky:9 detailed outcome must match Rocky Linux:9 inventory.
	r94Rocky9Host := models.Host{ID: "h-r94-14", Hostname: "r94-14", OS: "linux", Distro: "rocky", DistroVersion: "9.4", Arch: "x86_64"}
	r94Rocky9Facts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rocky", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Rocky Linux:9", Manager: "rpm"}},
	}
	r94Rocky9Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@1.0-1": {{ID: "RLSA-R94-14", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9414"}, Fixed: "2.0-1"}}},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{{
				Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Rocky:9",
				Vulns: []Vulnerability{{ID: "RLSA-R94-14", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9414"}, Fixed: "2.0-1"}},
			}},
		},
	}
	r94Rocky9Res := New(r94Rocky9Rep).AnalyzeWithOptions(context.Background(), "ws", r94Rocky9Host, models.Snapshot{ID: "s-r94-14", HostID: r94Rocky9Host.ID, Facts: r94Rocky9Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r94Rocky9Res.FindingCounts.High == 0 {
		t.Fatalf("R94 #14 Rocky:9 detailed outcome disappeared against Rocky Linux:9 inventory: %+v", r94Rocky9Res.Findings)
	}
	// R95 #2: Carry-forward must reject legacy CoverageVersion=99 and schema-2 observations missing ObservedAt.
	r95BaseF := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion}},
	}
	r95PrevRes := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r95-2a", HostID: r85DebHost.ID, Facts: r95BaseF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r95Prev := map[string]models.Finding{}
	for _, f := range r95PrevRes.Findings {
		if f.RuleID == RuleCVEPackage {
			r95Prev[f.Fingerprint] = f
		}
	}
	for _, tc := range []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{"legacy_bad_coverage_ver", models.SnapshotFacts{
			Host:             r95BaseF.Host,
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: 99}},
		}},
		{"schema2_missing_observed_at", models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  r95BaseF.Host,
			CollectorReports: map[string]models.CollectorReport{"packages": {
				Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion,
				Observation: &models.Observation{State: models.ObservationStatePresent},
			}},
		}},
	} {
		emptyRes := New(r94Fix5B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r95-2b-" + tc.name, HostID: r85DebHost.ID, Facts: tc.facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&emptyRes, tc.facts, r95Prev, CarryForwardOptions{Host: r85DebHost, OSVEvaluated: true, ReferenceNow: nowHyb.Add(time.Minute)})
		if emptyRes.FindingCounts.High == 0 {
			t.Fatalf("R95 #2 %s dropped prior CVE finding during carry-forward: %+v", tc.name, emptyRes.Findings)
		}
	}

	// R95 #3, #4, #6, #7: Triage partial Docker with running container, stale exited container, 24h-stale listener, and RPM Widget reachability with lowercase widget loaded.
	r95RunPartDockerF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "running"}}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	respR95PartD, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-3", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95RunPartDockerF}}})
	if respR95PartD.Hosts[0].Verdict != models.VerdictUnknown {
		t.Fatalf("R95 #3 running container + partial docker yielded %s, want unknown", respR95PartD.Hosts[0].Verdict)
	}
	r95StaleExitedF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Docker:                models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c1", Name: "app", Image: "app:1", State: "exited"}}},
		ContainerPackages:     []models.ContainerPackageInfo{{ContainerID: "c1", ContainerName: "app", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	respR95Exited, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-4", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StaleExitedF}}})
	if respR95Exited.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R95 #4 stale docker exited container produced present_mitigated: %+v", respR95Exited.Hosts[0])
	}
	r95StalePortF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "widget", PID: 400, Public: true}},
		Processes:             []models.ProcessInfo{{PID: 400, Comm: "widget", Exe: "/usr/bin/widget"}},
		Firewall:              models.FirewallPosture{Active: false},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94StaleRuntime, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeTrue},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	respR95Port, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-6", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
	if respR95Port.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(respR95Port.Hosts[0].Amplifiers, "public_unblocked") {
		t.Fatalf("R95 #6 24h-stale listener yielded exploitable_now/public_unblocked: %+v", respR95Port.Hosts[0])
	}
	respR95PortQ, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Port: 443}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r95-6b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
	if respR95PortQ.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(respR95PortQ.Hosts[0].Amplifiers, "public_unblocked") {
		t.Fatalf("R95 #6 port-selector 24h-stale listener yielded exploitable_now/public_unblocked: %+v", respR95PortQ.Hosts[0])
	}
	// R95 #7: Querying RPM Widget when only lowercase widget is installed and loaded must NOT return Reachable.
	r95LowerOnlyRPM := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages:              []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		Ports:                 []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 310, Public: true}},
		Processes:             []models.ProcessInfo{{PID: 310, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
		LoadedLibraries:       []models.LoadedLibrary{{PID: 310, ProcessStart: 54321, PackageName: "widget", Version: "1.0-1", Architecture: "x86_64", SONAME: "libwidget.so.1", Provenance: "verified_package_owner"}},
		Firewall:              models.FirewallPosture{Active: false},
		CollectorReports:      makeR91SSLCols(r94TriageNow),
	}
	r95RPMWidgetAdv := models.TriageAdvisory{ID: "RHSA-R95-7", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}}
	r95RPMEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"RHSA-R95-7": r95RPMWidgetAdv}})
	respR95Reach, _ := r95RPMEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R95-7"}, []TriageHostInput{{Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r95-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95LowerOnlyRPM}}})
	if respR95Reach.Hosts[0].Verdict != models.VerdictNotAffected || (respR95Reach.Hosts[0].Reachability != nil && respR95Reach.Hosts[0].Reachability.State == models.Reachable) {
		t.Fatalf("R95 #7 RPM Widget with only lowercase widget loaded returned verdict=%s reach=%+v", respR95Reach.Hosts[0].Verdict, respR95Reach.Hosts[0].Reachability)
	}

	// R95 #5: Wildcard lowercase widget advisory must NOT report coverage for uppercase RPM Widget in indexed or unindexed bundles.
	r95WildLowerB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "ADV-R95-5", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r95UpperRPMPkg := models.PackageInfo{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
	if r95WildLowerB.CoversPackageEcosystem(r95UpperRPMPkg) || r95WildLowerB.Indexed().CoversPackageEcosystem(r95UpperRPMPkg) {
		t.Fatalf("R95 #5 wildcard lowercase widget falsely covered uppercase RPM Widget")
	}

	// R96 #5: Rejected container identity, duplicate container names, or empty container state must NOT produce present_mitigated.
	for _, tc := range []struct {
		name       string
		containers []models.DockerContainer
		contPkgs   []models.ContainerPackageInfo
	}{
		{"rejected_prefix", []models.DockerContainer{{ID: "abcdef111111", Name: "one", Image: "app:1", State: "running"}, {ID: "abcdef222222", Name: "two", Image: "app:1", State: "running"}}, []models.ContainerPackageInfo{{ContainerID: "abcdef", ContainerName: "one", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
		{"duplicate_names", []models.DockerContainer{{ID: "c11111111111", Name: "dup", Image: "app:1", State: "exited"}, {ID: "c22222222222", Name: "dup", Image: "app:1", State: "running"}}, []models.ContainerPackageInfo{{ContainerID: "c11111111111", ContainerName: "dup", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
		{"empty_state", []models.DockerContainer{{ID: "c33333333333", Name: "empty", Image: "app:1", State: ""}}, []models.ContainerPackageInfo{{ContainerID: "c33333333333", ContainerName: "empty", Image: "app:1", Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}},
	} {
		f96 := models.SnapshotFacts{
			EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
			Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Docker:                models.DockerPosture{Available: true, Containers: tc.containers},
			ContainerPackages:     tc.contPkgs,
			CollectorReports: map[string]models.CollectorReport{
				"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		resp96, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-5-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f96}}})
		if resp96.Hosts[0].Verdict == models.VerdictPresentMitigated {
			t.Fatalf("R96 #5 %s produced present_mitigated: %+v", tc.name, resp96.Hosts[0])
		}
	}

	// R96 #6: Unavailable/errored ports reports must not yield exploitable_now, and 24h-stale sockets must not confirm running services.
	for _, tc := range []struct {
		name string
		rep  models.CollectorReport
	}{
		{"unavailable_ports", models.CollectorReport{Status: models.CollectorStatusUnavailable, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
		{"errored_ports", models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: false, Error: "netlink failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
	} {
		f96p := r95StalePortF
		f96p.CollectorReports = map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     tc.rep,
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		}
		resp96p, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-6-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f96p}}})
		if resp96p.Hosts[0].Verdict == models.VerdictExploitableNow {
			t.Fatalf("R96 #6 %s yielded exploitable_now: %+v", tc.name, resp96p.Hosts[0])
		}
	}
	resp96StaleSvc, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r96-6s", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r95StalePortF}}})
	if resp96StaleSvc.Hosts[0].Verdict == models.VerdictExploitableNow || slices.Contains(resp96StaleSvc.Hosts[0].Amplifiers, "public_unblocked") {
		t.Fatalf("R96 #6 24h-stale service socket yielded exploitable_now/public_unblocked: %+v", resp96StaleSvc.Hosts[0])
	}
	for _, reason := range resp96StaleSvc.Hosts[0].Reasons {
		if strings.Contains(reason, "asset is running") {
			t.Fatalf("R96 #6 24h-stale service socket confirmed running service: %v", resp96StaleSvc.Hosts[0].Reasons)
		}
	}

	// R96 #7: Schema-2 loaded_libraries observation missing ObservedAt must not yield Reachable or complete coverage.
	r96ReachF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {
				Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
				Observation: &models.Observation{State: models.ObservationStatePresent},
			},
		},
	}
	r96Dec := EvaluateReachability(ReachabilityRequest{
		Snapshot:    &models.Snapshot{ID: "s-r96-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r96ReachF},
		PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow,
	})
	if r96Dec.State == models.Reachable || r96Dec.Coverage == models.ReachabilityCoverageComplete {
		t.Fatalf("R96 #7 missing schema-2 library observation timestamp returned reachable/complete: %+v", r96Dec)
	}
	// R97 #1: Facts schema 0 + ports report schema 2 with omitted family coverage must preserve existing sensitive-port finding.
	r97PortFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: 0,
		Host:                  models.HostMetadata{Hostname: "r97-port-host", OS: "linux", IPs: []string{"203.0.113.10"}},
		Firewall:              models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r97PrevPort := models.Finding{
		ID: "f-r97-port", HostID: r85DebHost.ID, RuleID: RuleExposureSensitive, Category: models.CategoryExposure,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Port: 3306,
		Fingerprint: Fingerprint(r85DebHost.ID, RuleExposureSensitive, "port", "3306", "tcp"),
		Evidence:    map[string]any{"port": 3306, "protocol": "tcp"},
	}
	r97PortRes := AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(&r97PortRes, r97PortFacts, map[string]models.Finding{r97PrevPort.Fingerprint: r97PrevPort}, CarryForwardOptions{
		Host: r85DebHost, ReferenceNow: r94TriageNow, CheckFreshness: true,
	})
	if len(r97PortRes.Findings) != 1 || r97PortRes.Findings[0].Fingerprint != r97PrevPort.Fingerprint {
		t.Fatalf("R97 #1 facts schema 0 + ports schema 2 omitted families dropped sensitive-port finding: %+v", r97PortRes.Findings)
	}

	// R97 #5: Facts schema 0 + packages report schema 2 with present observation missing ObservedAt must yield unknown (not not_affected).
	r97TriageObsF := models.SnapshotFacts{
		EvidenceSchemaVersion: 0,
		Host:                  models.HostMetadata{Hostname: "r97-5", OS: "linux", Distro: "debian", DistroVersion: "12"},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {
				Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow,
				CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion,
				Observation: &models.Observation{State: models.ObservationStatePresent},
			},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-5", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97TriageObsF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown {
		t.Fatalf("R97 #5 report schema-2 missing ObservedAt returned %q, want unknown", resp.Hosts[0].Verdict)
	}

	// R97 #7: Fresh Docker with container state "unknown", unavailable container_packages, no host pkg -> unknown (not not_affected).
	r97UnkCtrF := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "r97-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Docker: models.DockerPosture{
			Available:  true,
			Containers: []models.DockerContainer{{ID: "c-unk", Name: "app", State: "unknown", Image: "app:1"}},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnkCtrF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown {
		t.Fatalf("R97 #7 unknown-state container with unavailable container_packages returned %q, want unknown", resp.Hosts[0].Verdict)
	}

	// R97 #8: Unattributed container package (blank ID/name) must never yield present_mitigated or assert host runtime.
	r97UnattrRunF := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "r97-8a", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Docker: models.DockerPosture{
			Available:  true,
			Containers: []models.DockerContainer{{ID: "c-app", Name: "app", State: "running", Image: "app:1"}},
		},
		ContainerPackages: []models.ContainerPackageInfo{{Image: "app:1", Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-8a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnattrRunF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R97 #8 unattributed container pkg with running container yielded present_mitigated: %+v", resp.Hosts[0])
	}
	r97UnattrEmptyF := r97UnattrRunF
	r97UnattrEmptyF.Docker = models.DockerPosture{Available: true}
	resp97UnattrEmpty, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-8b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97UnattrEmptyF}}})
	if resp97UnattrEmpty.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(resp97UnattrEmpty.Hosts[0].Reasons, "\n"), "actively running on the host") {
		t.Fatalf("R97 #8 unattributed container pkg with empty docker asserted host runtime or mitigated: %+v", resp97UnattrEmpty.Hosts[0])
	}

	// R97 #9: Stale/errored socket, carried process, or patched container sibling must NOT confirm host runtime.
	stale25h := r94TriageNow.Add(-25 * time.Hour)
	for _, tc := range []struct {
		name  string
		facts models.SnapshotFacts
	}{
		{
			name: "stale_socket",
			facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "r97-9a", OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8080, Process: "widget"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
				},
			},
		},
		{
			name: "errored_socket",
			facts: models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "r97-9b", OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8080, Process: "widget"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"ports":     {Status: models.CollectorStatusPartial, Error: "ss failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				},
			},
		},
		{
			name: "carried_process",
			facts: models.SnapshotFacts{
				Host:      models.HostMetadata{Hostname: "r97-9c", OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages:  []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Processes: []models.ProcessInfo{{PID: 50, Comm: "widget", Args: "/usr/bin/widget"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"processes": {
						Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
						Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow},
					},
					"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				},
			},
		},
		{
			name: "patched_container_sibling",
			facts: models.SnapshotFacts{
				Host:              models.HostMetadata{Hostname: "r97-9d", OS: "linux", Distro: "debian", DistroVersion: "12"},
				Packages:          []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-patch", Name: "app", State: "running", Image: "app:2"}}},
				ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c-patch", ContainerName: "app", Name: "widget", Version: "2.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
				CollectorReports: map[string]models.CollectorReport{
					"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
					"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
				},
			},
		},
	} {
		resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-9-" + tc.name, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: tc.facts}}})
		if strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "actively running on the host") {
			t.Fatalf("R97 #9 %s falsely confirmed host runtime: %v", tc.name, resp.Hosts[0].Reasons)
		}
	}

	// R97 #10: Missing legacy runtime reports or empty service ActiveState must not yield present_mitigated; stale service/docker must not confirm running.
	r97MissLegacyF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-10a", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97MissLegacyF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R97 #10 missing legacy runtime reports yielded present_mitigated: %+v", resp.Hosts[0])
	}
	r97BlankSvcF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-10b", OS: "linux"},
		Services: []models.ServiceInfo{{Unit: "widget.service", ActiveState: ""}},
		CollectorReports: map[string]models.CollectorReport{
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97BlankSvcF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R97 #10 blank service ActiveState yielded present_mitigated: %+v", resp.Hosts[0])
	}
	r97StaleSvcF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-10c", OS: "linux"},
		Services: []models.ServiceInfo{{Unit: "widget.service", ActiveState: "active"}},
		CollectorReports: map[string]models.CollectorReport{
			"services": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Service: "widget"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleSvcF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "asset is running") {
		t.Fatalf("R97 #10 stale service confirmed running: %v", resp.Hosts[0].Reasons)
	}
	r97StaleDockerF := models.SnapshotFacts{
		Host:   models.HostMetadata{Hostname: "r97-10d", OS: "linux"},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-stale", Name: "web", Image: "nginx:1.0", State: "running"}}},
		CollectorReports: map[string]models.CollectorReport{
			"docker": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{Image: "nginx:1.0"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-10d", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleDockerF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "asset is running") {
		t.Fatalf("R97 #10 stale docker confirmed running: %v", resp.Hosts[0].Reasons)
	}

	// R97 #11: Schema-2 ports/firewall missing ObservedAt must block listening/exposed promotion; errored complete reports must block not_observed+complete while partial positive stays reachable.
	r97ReachPromoF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:              []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		LoadedLibraries:       []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
		Ports:                 []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 220, Process: "nginx", Public: true}},
		Firewall:              models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
			"ports":            {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent}},
			"firewall":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStatePresent}},
		},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r97-11a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97ReachPromoF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.HighestStage == models.ReachabilityStageListening || dec.HighestStage == models.ReachabilityStageExposed {
		t.Fatalf("R97 #11 schema-2 ports/firewall missing ObservedAt promoted reachability stage: %+v", dec)
	}
	r97ReachErrF := r97ReachPromoF
	r97ReachErrF.LoadedLibraries = nil
	r97ReachErrF.CollectorReports = map[string]models.CollectorReport{
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, Error: "dpkg warn", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "proc read failed", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r97-11b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97ReachErrF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.NotObserved || dec.Coverage == models.ReachabilityCoverageComplete {
		t.Fatalf("R97 #11 errored complete reports yielded not_observed/complete: %+v", dec)
	}

	// R97 #12: 24h-stale firewall observation or stale host IP report must qualify exposure scope; stale deny evidence must not assert blocking.
	r97ScopeSock := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}
	r97StaleFWObsF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-12a", IPs: []string{"203.0.113.10"}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}}},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {
				Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
				Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &stale25h},
			},
		},
	}
	if sc := classifyExposureScope(r97ScopeSock, models.Host{}, r97StaleFWObsF, newFirewallIndex(r97StaleFWObsF.Firewall), r94TriageNow, true); sc != ExposureScopeUnverifiedFirewall {
		t.Fatalf("R97 #12 24h-stale firewall observation scope = %q, want unverified_firewall", sc)
	}
	r97StaleHostF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-12b", IPs: []string{"203.0.113.10"}},
		Firewall: r97StaleFWObsF.Firewall,
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if sc := classifyExposureScope(r97ScopeSock, models.Host{}, r97StaleHostF, newFirewallIndex(r97StaleHostF.Firewall), r94TriageNow, true); sc != ExposureScopeMissingIPInventory {
		t.Fatalf("R97 #12 stale host IP inventory scope = %q, want missing_ip_inventory", sc)
	}
	r97StaleDenyF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r97-12c", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"203.0.113.10"}},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Process: "widget", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: stale25h, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r94Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9408"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r97-12c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r97StaleDenyF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "host firewall blocks or restricts inbound access") {
		t.Fatalf("R97 #12 stale deny firewall evidence asserted firewall blocking: %v", resp.Hosts[0].Reasons)
	}

	// R97 #14 (Gate 3 fingerprint stability): Unambiguous single-package Fedora 40, CentOS, Rocky, and Debian PPA preserve legacy fingerprints.
	r97WildB := &OfflineBundle{
		GeneratedAt: r94TriageNow,
		Advisories: []models.TriageAdvisory{{
			ID: "ADV-R97-14", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "", Introduced: "0", Fixed: "2.0"}},
		}},
	}
	r97WildClient := NewOSVClient("http://127.0.0.1:1", nil)
	r97WildClient.SetOfflineBundle(r97WildB, true)
	for _, tc := range []struct {
		name      string
		host      models.Host
		pkg       models.PackageInfo
		wantFPEco string
	}{
		{"fedora40_rpm_empty_eco", models.Host{ID: "h-fed40", Distro: "fedora", DistroVersion: "40"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
		{"centos9_rpm_empty_eco", models.Host{ID: "h-cen9", Distro: "centos", DistroVersion: "9"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
		{"rocky9_rpm_empty_eco", models.Host{ID: "h-rock9", Distro: "rocky", DistroVersion: "9"}, models.PackageInfo{Name: "widget", Version: "1.0", Manager: "rpm"}, ""},
		{"debian_ppa_raw_eco", models.Host{ID: "h-ppa12", Distro: "debian", DistroVersion: "12"}, models.PackageInfo{Name: "widget", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg", Origin: "lp-ppa-test"}, "debian:12"},
	} {
		f14 := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: tc.host.ID, OS: "linux", Distro: tc.host.Distro, DistroVersion: tc.host.DistroVersion},
			Packages: []models.PackageInfo{tc.pkg},
		}
		res14 := New(r97WildClient).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, tc.host, models.Snapshot{ID: "s-r97-14-" + tc.name, HostID: tc.host.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: f14}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
		cves14 := ruleFindings(res14.Findings, RuleCVEPackage)
		wantFP := Fingerprint(tc.host.ID, RuleCVEPackage, "package", "widget", tc.wantFPEco)
		if len(cves14) != 1 || cves14[0].Fingerprint != wantFP {
			t.Fatalf("R97 #14 %s fingerprint = %+v, want legacy %s", tc.name, cves14, wantFP)
		}
	}

	// R98 #2: Facts schema 0 + FIM report schema 2 + resource obs schema 1 absent missing ObservedAt must NOT resolve preload finding.
	r98PreloadPrev := models.Finding{
		ID: "f-r98-fim", HostID: r85DebHost.ID, RuleID: RuleFIMLdSoPreloadPresent, Category: models.CategoryFIM,
		Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
		Fingerprint: Fingerprint(r85DebHost.ID, RuleFIMLdSoPreloadPresent, ldSoPreloadPath),
		Evidence:    map[string]any{"path": ldSoPreloadPath},
	}
	r98FIMFacts := models.SnapshotFacts{
		EvidenceSchemaVersion: 0,
		FIM: []models.FIMEntry{{
			Path: ldSoPreloadPath, Exists: false, MissingReason: "not_found",
			Observation: &models.Observation{State: models.ObservationStateAbsent, SchemaVersion: models.CurrentObservationSchemaVersion},
		}},
		CollectorReports: map[string]models.CollectorReport{
			"fim": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, SchemaVersion: models.CurrentEvidenceSchemaVersion},
		},
	}
	r98FIMRes := AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(&r98FIMRes, r98FIMFacts, map[string]models.Finding{r98PreloadPrev.Fingerprint: r98PreloadPrev}, CarryForwardOptions{
		Host: r85DebHost, ReferenceNow: r94TriageNow, CheckFreshness: true,
	})
	if len(r98FIMRes.Findings) != 1 || r98FIMRes.Findings[0].Fingerprint != r98PreloadPrev.Fingerprint {
		t.Fatalf("R98 #2 missing FIM resource ObservedAt resolved preload finding: %+v", r98FIMRes.Findings)
	}

	// R98 #5 & #13 & #14: Fresh package with copied port/process must not claim verified running/exposed; carried web port & stale firewall denial must qualify titles.
	r98NginxB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R98-5", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9805"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r98NginxCli := NewOSVClient("http://127.0.0.1:1", nil)
	r98NginxCli.SetOfflineBundle(r98NginxB, true)
	r98CarriedDetail := models.FormatCarriedInventoryDetail("s-prev-98", r94TriageNow.Add(-time.Minute))
	r98FreshPkgStalePortF := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "r98-5", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"203.0.113.10"}},
		Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:     []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
		Processes: []models.ProcessInfo{{PID: 77, Comm: "nginx", Args: "nginx: master"}},
		Firewall:  models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "anywhere"}}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow, Detail: r98CarriedDetail}},
			"processes": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow, Detail: r98CarriedDetail}},
		},
	}
	r98Res5 := New(r98NginxCli).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, r85DebHost, models.Snapshot{ID: "s-r98-5", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98FreshPkgStalePortF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	for _, f := range r98Res5.Findings {
		if f.RuleID == RuleCVEPackage && (f.Evidence["running"] == true || f.Evidence["exposed"] == true) {
			t.Fatalf("R98 #5 fresh cve-pkg inherited stale port/process as verified running/exposed: %+v", f.Evidence)
		}
		if f.RuleID == RuleExposurePublicPort && strings.Contains(strings.ToLower(f.Title), "exposed to the internet") {
			t.Fatalf("R98 #13 carried web port 443 claimed confirmed internet exposure: %q", f.Title)
		}
	}
	r98StaleDenyF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r98-14", OS: "linux", IPs: []string{"203.0.113.10"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 3306, Process: "mysqld", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		CollectorReports: map[string]models.CollectorReport{
			"ports": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall": {
				Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion,
				Observation: &models.Observation{State: models.ObservationStatePresent, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &stale25h},
			},
		},
	}
	r98Res14 := New(nil).AnalyzeWithOptions(context.Background(), models.DefaultWorkspaceID, r85DebHost, models.Snapshot{ID: "s-r98-14", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleDenyF}, nil, models.Policy{}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	if fwF := ruleFindings(r98Res14.Findings, RuleExposureFirewalled); len(fwF) != 1 || strings.Contains(fwF[0].Title, "is blocked by the host firewall") {
		t.Fatalf("R98 #14 stale firewall denial claimed confirmed protection: %+v", fwF)
	}

	// R98 #6: Carried unknown/stale package inventory must NOT confirm exploitable_now or public_unblocked (host or running container).
	r98Eng := NewTriageEngine(TriageOptions{
		OfflineOnly: true,
		StaticAdvisories: map[string]models.TriageAdvisory{
			"CVE-2026-9806": {
				ID: "CVE-2026-9806", Severity: models.SeverityCritical,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
			},
		},
	})
	r98StaleHostPkgF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r98-6h", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
			"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-6h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleHostPkgF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown || slices.Contains(resp.Hosts[0].Amplifiers, "public_unblocked") || len(resp.Hosts[0].MatchedAssets) == 0 {
		t.Fatalf("R98 #6 stale host package inventory yielded wrong verdict/amplifiers: %+v", resp.Hosts[0])
	}
	r98StaleContPkgF := models.SnapshotFacts{
		Host:              models.HostMetadata{Hostname: "r98-6c", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "ctr-98", Name: "web", Image: "nginx:1", State: "running"}}},
		ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "ctr-98", ContainerName: "web", Image: "nginx:1", Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:             []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, ContainerID: "ctr-98", ContainerName: "web", Public: true}},
		Firewall:          models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
			"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-6c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98StaleContPkgF}}}); resp.Hosts[0].Verdict != models.VerdictUnknown || slices.Contains(resp.Hosts[0].Amplifiers, "public_unblocked") || len(resp.Hosts[0].MatchedAssets) == 0 {
		t.Fatalf("R98 #6 stale container package inventory yielded wrong verdict/amplifiers: %+v", resp.Hosts[0])
	}

	// R98 #7: Unattributed Ubuntu container package must NOT contaminate unattributed Debian container package distro identity.
	r98UnattrMixF := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "r98-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
		ContainerPackages: []models.ContainerPackageInfo{
			{Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
			{Image: "ubuntu:24.04", Name: "zlib", Version: "1.0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98UnattrMixF}}}); resp.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R98 #7 unattributed Ubuntu sibling contaminated Debian nginx into not_affected: %+v", resp.Hosts[0])
	}

	// R98 #10: Unknown service state must prevent present_mitigated for package queries too; R98 #11: container-NS process must not confirm host runtime; R98 #13: carried listener must not contradict triage reasons.
	r98UnkSvcPkgF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r98-10", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Services: []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "unknown"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-10", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98UnkSvcPkgF}}}); resp.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R98 #10 unknown nginx.service yielded present_mitigated for package query: %+v", resp.Hosts[0])
	}
	r98CtrNSProcF := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "r98-11", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:  []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Processes: []models.ProcessInfo{{PID: 88, Comm: "nginx", Args: "nginx -g daemon off;", NamespaceObserved: true, InContainerNS: true}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if resp, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-11", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98CtrNSProcF}}}); strings.Contains(strings.Join(resp.Hosts[0].Reasons, "\n"), "actively running on the host") {
		t.Fatalf("R98 #11 container-NS process confirmed host runtime: %v", resp.Hosts[0].Reasons)
	}
	r98CarriedSockTriageF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r98-13", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":     {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion, Observation: &models.Observation{State: models.ObservationStateUnknown, Reason: models.ObservationReasonStale, SchemaVersion: models.CurrentObservationSchemaVersion, ObservedAt: &r94TriageNow}},
		},
	}
	resp98T13, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r98-13", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98CarriedSockTriageF}}})
	if resp98T13.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(resp98T13.Hosts[0].Reasons, "\n"), "is listening on a host port") {
		t.Fatalf("R98 #13 carried listener produced definitive/contradictory triage output: %+v", resp98T13.Hosts[0])
	}

	// R98 #12: Inverted timestamps on packages/loaded_libraries must not yield not_observed/complete; errored complete loaded_libraries must not promote to reachable.
	r98InvReachF := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r98-12a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98InvReachF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.NotObserved || dec.Coverage == models.ReachabilityCoverageComplete {
		t.Fatalf("R98 #12 inverted timestamps yielded not_observed/complete: %+v", dec)
	}
	r98ErrLibReachF := models.SnapshotFacts{
		Host:            models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:        []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		LoadedLibraries: []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, Error: "maps error", CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r98-12b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r98ErrLibReachF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State == models.Reachable {
		t.Fatalf("R98 #12 errored complete loaded_libraries yielded reachable: %+v", dec)
	}

	// R99 #1: Gate 3 standalone legacy fingerprints must remain identical to HEAD with coinstalled clean siblings and untrimmed raw ecosystem.
	r99FPB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R99-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9901"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r99FPHost := models.Host{ID: "h", Hostname: "h", OS: "linux", Distro: "debian", DistroVersion: "12"}
	r99FPRes1 := New(r99FPB).AnalyzeWithOptions(context.Background(), "ws", r99FPHost, models.Snapshot{
		ID: "s-r99-1a", HostID: "h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages: []models.PackageInfo{
				{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
				{Name: "widget", Version: "2.0", Arch: "i386", Ecosystem: "Debian:12", Manager: "dpkg"},
			},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
		},
	}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	wantLegFP := Fingerprint("h", RuleCVEPackage, "package", "widget", "debian:12")
	cve991 := mustRule(t, r99FPRes1.Findings, RuleCVEPackage)
	if cve991.Fingerprint != wantLegFP || cve991.Evidence["version_disambiguated"] != true {
		t.Fatalf("R99 #1 sole vulnerable + clean sibling FP=%q (want %q), evidence=%+v", cve991.Fingerprint, wantLegFP, cve991.Evidence)
	}
	r99FPRes2 := New(r99FPB).AnalyzeWithOptions(context.Background(), "ws", r99FPHost, models.Snapshot{
		ID: "s-r99-1b", HostID: "h", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
		Facts: models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12"},
			Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: " Debian:12 ", Manager: "dpkg"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
		},
	}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	wantSpaceFP := Fingerprint("h", RuleCVEPackage, "package", "widget", " debian:12 ")
	if got := mustRule(t, r99FPRes2.Findings, RuleCVEPackage); got.Fingerprint != wantSpaceFP {
		t.Fatalf("R99 #1 untrimmed raw ecosystem FP=%q, want %q", got.Fingerprint, wantSpaceFP)
	}

	// R99 #5: Collector-shaped Red Hat/rpm packages on Oracle Linux 9 must match Oracle Linux:9 advisories in Analyzer and Triage.
	r99OLB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
		ID: "ELSA-2026-9905", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9905"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Oracle Linux:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r99OLHost := models.Host{ID: "h-r99-ol", Hostname: "ol9", OS: "linux", Distro: "ol", DistroVersion: "9"}
	r99OLSnap := models.Snapshot{
		ID: "s-r99-ol", HostID: r99OLHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow,
		Facts: models.SnapshotFacts{
			Host:             models.HostMetadata{OS: "linux", Distro: "ol", DistroVersion: "9"},
			Packages:         []models.PackageInfo{{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
			CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}},
		},
	}
	r99OLRes := New(r99OLB).AnalyzeWithOptions(context.Background(), "ws", r99OLHost, r99OLSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	if got := mustRule(t, r99OLRes.Findings, RuleCVEPackage); !slices.Contains(got.CVEIDs, "CVE-2026-9905") {
		t.Fatalf("R99 #5 collector-shaped Oracle Linux missed ELSA advisory: %+v", got)
	}
	r99OLEng := NewTriageEngine(TriageOptions{OfflineOnly: true, StaticAdvisories: map[string]models.TriageAdvisory{"CVE-2026-9905": r99OLB.Advisories[0]}})
	if tr, _ := r99OLEng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9905"}, []TriageHostInput{{Host: r99OLHost, Snapshot: &r99OLSnap}}); tr.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R99 #5 triage returned not_affected for collector-shaped Oracle Linux: %+v", tr.Hosts[0])
	}

	// R99 #7: Empty Docker inventory + duplicate container name "web" with conflicting Debian/Ubuntu images must NOT contaminate Debian nginx.
	r99DupNameF := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "r99-7", OS: "linux", Distro: "debian", DistroVersion: "12"},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerName: "web", Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian", Manager: "dpkg"},
			{ContainerName: "web", Image: "ubuntu:24.04", Name: "libc6", Version: "2.39-0ubuntu8", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-7", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99DupNameF}}}); tr.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R99 #7 unresolved duplicate container name contaminated Debian nginx: %+v", tr.Hosts[0])
	}

	// R99 #8: Stale host nginx + fresh 443 listener + fresh exited container nginx must NOT yield present_mitigated.
	r99MixEvF := models.SnapshotFacts{
		Host:              models.HostMetadata{Hostname: "r99-8", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.8"}},
		Packages:          []models.PackageInfo{{Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:             []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 77, Public: true}},
		Processes:         []models.ProcessInfo{{PID: 77, Comm: "nginx", Args: "nginx"}},
		Firewall:          models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
		Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-exit", Name: "web-exited", Image: "debian:12", State: "exited"}}},
		ContainerPackages: []models.ContainerPackageInfo{{ContainerID: "c-exit", ContainerName: "web-exited", Image: "debian:12", Name: "nginx", Version: "1.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
			"ports":              {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"processes":          {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"services":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall":           {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":             {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"container_packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	tr998, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-8", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99MixEvF}}})
	if tr998.Hosts[0].Verdict == models.VerdictPresentMitigated || strings.Contains(strings.Join(tr998.Hosts[0].Reasons, "\n"), "actively running on the host") {
		t.Fatalf("R99 #8 mixed stale host + fresh exited container falsely claimed present_mitigated/running: %+v", tr998.Hosts[0])
	}

	// R99 #9: Fresh socket owned by container-NS PID 88 must NOT attribute running/exposed/exploitable_now to host package.
	r99CtrSockF := r98CtrNSProcF
	r99CtrSockF.Host.IPs = []string{"198.51.100.9"}
	r99CtrSockF.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 88, Public: true}}
	r99CtrSockF.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
	r99CtrSockF.CollectorReports = map[string]models.CollectorReport{
		"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"services":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	r99CtrSockB := &OfflineBundle{GeneratedAt: r94TriageNow, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R99-9", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9806"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r99CtrSockRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-9", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CtrSockF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	if cve := mustRule(t, r99CtrSockRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true {
		t.Fatalf("R99 #9 container-NS PID socket leaked into host CVE attribution: %+v", cve.Evidence)
	}
	if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-9", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CtrSockF}}}); tr.Hosts[0].Verdict == models.VerdictExploitableNow {
		t.Fatalf("R99 #9 container-NS PID socket yielded exploitable_now in triage: %+v", tr.Hosts[0])
	}

	// R99 #10: Fresh socket with only ContainerID + stale Docker inventory must NOT yield exploitable_now for Service:"web".
	r99StaleDockF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r99-10", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.10"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, ContainerID: "ctr10", Public: true}},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
		Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "ctr10", Name: "web", Image: "nginx:1", State: "running"}}},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{Service: "web"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-10", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleDockF}}}); tr.Hosts[0].Verdict == models.VerdictExploitableNow {
		t.Fatalf("R99 #10 stale Docker identity yielded exploitable_now for service query: %+v", tr.Hosts[0])
	}

	// R99 #13: Graph must NOT reconstruct confirmed internet-exposed path from carried/stale port inventory.
	r99GraphF := r98CarriedSockTriageF
	r99GraphF.Host.IPs = []string{"198.51.100.13"}
	r99GraphF.Firewall = models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"}
	r99GraphF.CollectorReports["host"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}
	r99GraphF.CollectorReports["firewall"] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion}
	r99GraphSnap := models.Snapshot{ID: "s-r99-13", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99GraphF}
	r99GraphRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, r99GraphSnap, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	r99Graph := BuildHostRiskExplanation(GraphHostInput{Host: r85DebHost, Snapshot: &r99GraphSnap, Findings: r99GraphRes.Findings}, GraphOptions{Now: r94TriageNow})
	for _, p := range r99Graph.AttackPaths {
		if strings.Contains(p.Title, "Internet-exposed nginx") {
			t.Fatalf("R99 #13 graph reconstructed confirmed Internet-exposed path from carried listener: %+v", p)
		}
	}

	// R99 #14: Carried exposure findings must set evidence_unverified=true and qualify definitive historical claims.
	r99CarryPrev := map[string]models.Finding{
		"fp-pub": {
			Fingerprint: "fp-pub", RuleID: RuleExposurePublicPort, Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen,
			Title: "Web port 443 exposed to the internet", Description: "Port 443 is reachable from the internet.",
			Evidence: map[string]any{"port": 443},
		},
		"fp-blk": {
			Fingerprint: "fp-blk", RuleID: RuleExposureFirewalled, Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen,
			Title: "Sensitive service port 3306 is blocked by the host firewall", Description: "mysqld listens on port 3306, but the host firewall blocks or restricts inbound access.",
			Evidence: map[string]any{"port": 3306},
		},
	}
	r99CarryOut := AnalysisResult{}
	CarryForwardUnverifiedFindingsWithOptions(&r99CarryOut, models.SnapshotFacts{
		CollectorReports: map[string]models.CollectorReport{
			"ports":    {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow},
			"firewall": {Status: models.CollectorStatusUnavailable, Authoritative: false, CollectedAt: r94TriageNow},
		},
	}, r99CarryPrev, CarryForwardOptions{Host: r85DebHost, ReferenceNow: r94TriageNow})
	for _, f := range r99CarryOut.Findings {
		if f.Evidence["evidence_unverified"] != true || strings.Contains(f.Title, "exposed to the internet") || strings.Contains(f.Title, "is blocked by the host firewall") {
			t.Fatalf("R99 #14 carried finding retained definitive claim or lacked evidence_unverified: %+v", f)
		}
	}

	// R99 #15: Two schema-0 FIM snapshots without collector reports must NOT emit removal findings, drift, or logs.
	r99FIMPrev := models.Snapshot{ID: "s-fim1", HostID: r85DebHost.ID, CreatedAt: r94TriageNow.Add(-time.Minute), Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: true, SHA256: "aaa"}}}}
	r99FIMCurr := models.Snapshot{ID: "s-fim2", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, Facts: models.SnapshotFacts{FIM: []models.FIMEntry{{Path: "/etc/passwd", Exists: false, MissingReason: "not_found"}}}}
	f99FIM, d99FIM, l99FIM := EvaluateFIMWithOptions("ws", r85DebHost, r99FIMCurr, &r99FIMPrev, nil, r94TriageNow, nil)
	if len(f99FIM) != 0 || len(d99FIM) != 0 || len(l99FIM) != 0 {
		t.Fatalf("R99 #15 legacy FIM without collector reports emitted findings/drift/logs: f=%d d=%d l=%d", len(f99FIM), len(d99FIM), len(l99FIM))
	}

	// R99 #16 & #18 & #21: Directly stale packages/ports, explicit CarriedCollectors runtime mask, stale patched/blocked/loopback triage wording, and R99 #22 modern empty IPs.
	r99StalePkgF := r99CtrSockF
	r99StalePkgF.Processes = []models.ProcessInfo{{PID: 55, Comm: "nginx", Args: "nginx"}}
	r99StalePkgF.Ports = []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", PID: 55, Public: true}}
	r99StalePkgF.CollectorReports = map[string]models.CollectorReport{
		"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-25 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
		"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	r99StalePkgRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-16", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StalePkgF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	if cve := mustRule(t, r99StalePkgRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true || cve.Evidence["evidence_unverified"] != true || !strings.Contains(strings.ToLower(cve.Title), "unverified") {
		t.Fatalf("R99 #16 25h-stale package report produced verified/unqualified CVE: %+v", cve)
	}
	r99CarryMaskF := r99StalePkgF
	r99CarryMaskF.CollectorReports = map[string]models.CollectorReport{
		"host":      {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	r99CarryMaskRes := New(r99CtrSockB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-18", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99CarryMaskF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: r94TriageNow, CarriedCollectors: map[string]bool{"ports": true, "processes": true}})
	if cve := mustRule(t, r99CarryMaskRes.Findings, RuleCVEPackage); cve.Evidence["running"] == true || cve.Evidence["exposed"] == true {
		t.Fatalf("R99 #18 explicit CarriedCollectors did not suppress running/exposed: %+v", cve.Evidence)
	}

	// R99 #19: deactivating service state must NOT establish present_mitigated.
	r99DeactF := r98UnkSvcPkgF
	r99DeactF.Services = []models.ServiceInfo{{Unit: "nginx.service", ActiveState: "deactivating"}}
	if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-19", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99DeactF}}}); tr.Hosts[0].Verdict == models.VerdictPresentMitigated {
		t.Fatalf("R99 #19 deactivating service yielded present_mitigated: %+v", tr.Hosts[0])
	}

	// R99 #20: Inverted package timestamps, stale loaded_libraries, and non-authoritative complete loaded_libraries must align coverage and verdict.
	r99InvPkgOnlyF := r98InvReachF
	r99InvPkgOnlyF.CollectorReports = map[string]models.CollectorReport{
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, StartedAt: r94TriageNow, CollectedAt: r94TriageNow.Add(-time.Minute), CoverageVersion: models.CurrentCoverageVersion},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20a", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99InvPkgOnlyF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
		t.Fatalf("R99 #20 inverted packages yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
	}
	r99StaleLibF := r98ErrLibReachF
	r99StaleLibF.CollectorReports = map[string]models.CollectorReport{
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20b", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleLibF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
		t.Fatalf("R99 #20 stale loaded_libraries yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
	}
	r99NonAuthLibF := r98ErrLibReachF
	r99NonAuthLibF.CollectorReports = map[string]models.CollectorReport{
		"packages":         {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"loaded_libraries": {Status: models.CollectorStatusComplete, Authoritative: false, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	if dec := EvaluateReachability(ReachabilityRequest{Snapshot: &models.Snapshot{ID: "s-r99-20c", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99NonAuthLibF}, PackageName: "openssl", PackageVersion: "3.0.13", Architecture: "amd64", Now: r94TriageNow}); dec.State != models.Unknown || dec.Coverage != models.ReachabilityCoverageUnavailable {
		t.Fatalf("R99 #20 non-authoritative complete loaded_libraries yielded %s/%s, want unknown/unavailable", dec.State, dec.Coverage)
	}

	// R99 #21: Directly stale web port, copied privileged container, stale patched nginx 3.0, and stale loopback listener must all be qualified.
	r99StaleWebF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r99-21", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"198.51.100.21"}},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", ContainerID: "c-priv", Public: true}},
		Firewall: models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
		Docker:   models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "c-priv", Name: "privweb", Image: "nginx:1", State: "running", Privileged: true}}},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"docker":   {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"ports":    {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r99StaleWebRes := New(nil).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r99-21", HostID: r85DebHost.ID, CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StaleWebF}, nil, models.DefaultPolicy("ws"), nil, AnalyzeOptions{ReferenceNow: r94TriageNow})
	if wp := mustRule(t, r99StaleWebRes.Findings, RuleExposurePublicPort); strings.Contains(wp.Title, "exposed to the internet") {
		t.Fatalf("R99 #21 directly stale web port claimed internet exposure: %+v", wp)
	}
	if td := mustRule(t, r99StaleWebRes.Findings, RuleToxicPublicDocker); strings.Contains(td.Title, "Internet-exposed") {
		t.Fatalf("R99 #21 stale-port privileged container claimed Internet-exposed: %+v", td)
	}
	r99StalePatchedF := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "r99-21p", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []models.PackageInfo{{Name: "nginx", Version: "3.0", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: r94TriageNow.Add(-30 * time.Hour), CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if tr, _ := r98Eng.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-9806"}, []TriageHostInput{{Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r99-21p", CreatedAt: r94TriageNow, CollectedAt: r94TriageNow, Facts: r99StalePatchedF}}}); strings.Contains(strings.Join(tr.Hosts[0].Reasons, "\n"), "is already patched") {
		t.Fatalf("R99 #21 stale patched nginx 3.0 claimed already patched: %v", tr.Hosts[0].Reasons)
	}

	// R99 #22: Complete modern host report with empty current IPs must NOT promote historical host.IPs to public_host_ip.
	r99HistIPHost := models.Host{ID: "h-r99-22", Hostname: "h-r99-22", OS: "linux", Distro: "debian", DistroVersion: "12", IPs: []string{"8.8.8.8"}}
	r99ModernEmptyIPF := models.SnapshotFacts{
		EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion,
		Host:                  models.HostMetadata{Hostname: "h-r99-22", OS: "linux", Distro: "debian", DistroVersion: "12"},
		Firewall:              models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "allow"},
		CollectorReports: map[string]models.CollectorReport{
			"host":     {Status: models.CollectorStatusComplete, Authoritative: true, SchemaVersion: models.CurrentEvidenceSchemaVersion, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true, SchemaVersion: models.CurrentEvidenceSchemaVersion, CollectedAt: r94TriageNow, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	if scope := classifyExposureScope(models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}, r99HistIPHost, r99ModernEmptyIPF, newFirewallIndex(r99ModernEmptyIPF.Firewall), r94TriageNow, true); scope != ExposureScopeMissingIPInventory {
		t.Fatalf("R99 #22 complete modern host with empty IPs promoted historical host.IPs to %q, want %q", scope, ExposureScopeMissingIPInventory)
	}
}
