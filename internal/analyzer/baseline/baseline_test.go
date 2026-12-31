package baseline

import (
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestHostOnlyConvertIndexLazyMaps(t *testing.T) {
	empty := newBaselineConvertIndex(models.SnapshotFacts{}, nil)
	if empty.hostEcoExactByNV != nil || empty.hostExactRawTuple != nil || empty.hostToxicPkgByNV != nil {
		t.Fatal("empty host index allocated host maps")
	}
	if empty.dockerContainerByService != nil || empty.contArchByKey != nil || empty.contToxicPkgByScopeNV != nil ||
		empty.sshTCPPorts != nil || empty.dockerProtoByKey != nil {
		t.Fatal("host-only index allocated container or port maps")
	}
	facts := models.SnapshotFacts{
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
	}
	hostOnly := newBaselineConvertIndex(facts, nil)
	if hostOnly.hostExactRawTuple == nil || hostOnly.hostArchByNVE == nil {
		t.Fatal("host package index did not allocate populated maps")
	}
	if hostOnly.contArchByKey != nil || hostOnly.contArchExactByKey != nil || hostOnly.contToxicPkgExactByScopeNV != nil ||
		hostOnly.contToxicPkgByScopeNV != nil || hostOnly.dockerContainerByService != nil ||
		hostOnly.sshTCPPorts != nil || hostOnly.dockerProtoByKey != nil {
		t.Fatal("host-only index allocated container or port maps")
	}
}

func TestPackageIdentityUsesPkgIdentity(t *testing.T) {
	if got := canonicalBaselineRPMVersion("0:1.2-3", "Red Hat:9"); got != "1.2-3" {
		t.Fatalf("RPM epoch version = %q, want 1.2-3", got)
	}
	if got := canonicalBaselineRPMVersion("0:1.2-3", "Ubuntu:24.04"); got != "0:1.2-3" {
		t.Fatalf("Debian epoch version = %q, want 0:1.2-3", got)
	}
	if got := canonicalBaselineRPMVersion("0:1.2-3", "zypper"); got != "1.2-3" {
		t.Fatalf("zypper epoch version = %q, want 1.2-3", got)
	}
	if !baselinePackageIdentityEqual("LibX11", "0:1.2-3", "x86_64", "Red Hat:9", "LibX11", "1.2-3", "amd64", "rhel:9") {
		t.Fatal("RPM epoch and arch alias identity did not match")
	}
	if !baselinePackageIdentityEqual("LibX11", "0:1.2-3", "x86_64", "zypper", "LibX11", "1.2-3", "amd64", "zypper") {
		t.Fatal("zypper epoch and arch alias identity did not match")
	}
	if baselinePackageIdentityEqual("LibX11", "1.2-3", "x86_64", "zypper", "libx11", "1.2-3", "amd64", "zypper") {
		t.Fatal("zypper package name case was folded")
	}
	if baselinePackageIdentityEqual("LibX11", "1.2-3", "x86_64", "Red Hat:9", "libx11", "1.2-3", "x86_64", "Red Hat:9") {
		t.Fatal("RPM package name case was folded")
	}
	if !baselinePackageIdentityEqual("libx11", "1.2-3", "amd64", "Debian:12", "libx11", "1.2-3", "x86_64", "debian:12") {
		t.Fatal("same package identity did not match across arch aliases")
	}
	if baselinePackageIdentityEqual("LibX11", "1.2-3", "amd64", "Debian:12", "libx11", "1.2-3", "x86_64", "debian:12") {
		t.Fatal("case-distinct package names were folded")
	}
	if baselinePackageIdentityEqual("github.com/Org/Repo", "v1.0.0", "", "Go", "github.com/org/repo", "v1.0.0", "", "go") {
		t.Fatal("case-distinct Go package identities matched")
	}
	if !baselinePackageIdentityEqual("github.com/Org/Repo", "v1.0.0", "", "Go", "github.com/Org/Repo", "v1.0.0", "", "go") {
		t.Fatal("identical Go package identity did not match")
	}
	if !baselineArchSetsOverlap(map[string]struct{}{"x86_64": {}}, map[string]struct{}{"amd64": {}}) {
		t.Fatal("arch alias sets did not overlap")
	}
	if baselineArchSetsOverlap(map[string]struct{}{"x86_64": {}}, map[string]struct{}{"arm64": {}}) {
		t.Fatal("distinct arch sets overlapped")
	}
	for _, wildcard := range []string{"noarch", "all", ""} {
		for _, concrete := range []string{"x86_64", "amd64"} {
			if baselineArchSetsOverlap(map[string]struct{}{wildcard: {}}, map[string]struct{}{concrete: {}}) {
				t.Errorf("arch %q overlapped %q", wildcard, concrete)
			}
		}
	}
}

func testManualBaseline(t *testing.T, now time.Time, facts models.SnapshotFacts, findings []models.ScanBaselineFinding, records []models.ScanBaselineAdvisoryRecord) models.ScanBaseline {
	t.Helper()
	ev := AdvisoryEvaluation{Called: true, Out: map[string][]analyzer.Vulnerability{}, Report: analyzer.OSVBatchReport{OSVEvaluated: true}}
	res := BuildScanBaseline(BuildInput{
		Now: now, Mode: "local", HostID: "host-1", ObservedHostname: facts.Host.Hostname,
		Facts: facts, Policy: models.Policy{EnableOSV: true, ComplianceBaseline: models.BaselineStandard},
		Advisory: ev, SourceNames: []string{"osv"}, LiveOSV: true,
	})
	if res.IssueReason != "" {
		t.Fatalf("baseline build issue = %q", res.IssueReason)
	}
	b := res.Baseline
	if findings != nil {
		b.Findings = append([]models.ScanBaselineFinding(nil), findings...)
	}
	if records != nil {
		b.AdvisoryHistory.KnownAdvisories = append([]models.ScanBaselineAdvisoryRecord(nil), records...)
	}
	if err := ValidateScanBaselineStructure(b); err != nil {
		t.Fatalf("baseline structure invalid: %v", err)
	}
	return b
}

func testBaselineCVEFinding(pkg, version, arch, eco, fp string, cves ...string) models.ScanBaselineFinding {
	f := models.ScanBaselineFinding{
		Fingerprint: fp, RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Title: "cve finding", Package: pkg, Version: version,
		Arch: arch, Ecosystem: eco, CVEIDs: append([]string(nil), cves...),
	}
	f.RequiredCollectors = baselineFindingRequiredCollectors(f)
	return f
}

func testBaselineAdvisoryRecord(id, pkg, version, arch, eco string) models.ScanBaselineAdvisoryRecord {
	return models.ScanBaselineAdvisoryRecord{
		ID: id, Aliases: []string{id}, Package: pkg, Version: version, Arch: arch,
		Ecosystem: eco, Severity: string(models.SeverityHigh),
	}
}

func TestBaselineArchWildcardsDoNotOverlap(t *testing.T) {
	for _, variant := range []string{"noarch", "all", ""} {
		t.Run("variant="+variant, func(t *testing.T) {
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			baseFacts := testBaselineFacts(now)
			baseFacts.Packages = []models.PackageInfo{{Name: "p", Version: "1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
			baseFinding := testBaselineCVEFinding("p", "1", "x86_64", "Red Hat:9", "fp-cve", "CVE-1", "CVE-2")
			base := testManualBaseline(t, now, baseFacts, []models.ScanBaselineFinding{baseFinding}, []models.ScanBaselineAdvisoryRecord{
				testBaselineAdvisoryRecord("CVE-1", "p", "1", "x86_64", "Red Hat:9"),
				testBaselineAdvisoryRecord("CVE-2", "p", "1", "x86_64", "Red Hat:9"),
			})
			currFacts := testBaselineFacts(now.Add(time.Minute))
			currFacts.Packages = []models.PackageInfo{
				{Name: "p", Version: "0:1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
				{Name: "p", Version: "1", Arch: variant, Ecosystem: "Red Hat:9", Manager: "rpm"},
			}
			currFinding := testBaselineCVEFinding("p", "0:1", "x86_64", "Red Hat:9", "fp-cve", "CVE-1", "CVE-2")
			curr := testManualBaseline(t, now.Add(time.Minute), currFacts, []models.ScanBaselineFinding{currFinding}, []models.ScanBaselineAdvisoryRecord{
				testBaselineAdvisoryRecord("CVE-1", "p", "1", variant, "Red Hat:9"),
				testBaselineAdvisoryRecord("CVE-2", "p", "0:1", "x86_64", "Red Hat:9"),
			})
			cmp := CompareScanBaseline(base, curr, nil)
			if cmp.History != models.BaselineHistoryKnown || cmp.Counts.NewlyObservedInventory != 1 || cmp.Counts.Unchanged != 0 {
				t.Fatalf("arch wildcard compare = history %q reason %q counts %+v, want known NewlyObservedInventory=1 Unchanged=0", cmp.History, cmp.HistoryReason, cmp.Counts)
			}
		})
	}
}

func TestBaselineArchAliasesMatchInventoryAndFindings(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	facts := testBaselineFacts(now)
	facts.Packages = []models.PackageInfo{{Name: "p", Version: "1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
	base := testManualBaseline(t, now, facts,
		[]models.ScanBaselineFinding{testBaselineCVEFinding("p", "1", "x86_64", "Red Hat:9", "fp-cve", "CVE-1")},
		[]models.ScanBaselineAdvisoryRecord{testBaselineAdvisoryRecord("CVE-1", "p", "1", "x86_64", "Red Hat:9")},
	)
	currSame := testManualBaseline(t, now.Add(time.Minute), facts,
		[]models.ScanBaselineFinding{testBaselineCVEFinding("p", "1", "amd64", "Red Hat:9", "fp-cve", "CVE-1")},
		[]models.ScanBaselineAdvisoryRecord{testBaselineAdvisoryRecord("CVE-1", "p", "1", "amd64", "Red Hat:9")},
	)
	cmpSame := CompareScanBaseline(base, currSame, nil)
	if cmpSame.History != models.BaselineHistoryKnown || cmpSame.Counts.Unchanged != 1 || cmpSame.Counts.NewlyObservedInventory != 0 || cmpSame.Counts.Resolved != 0 {
		t.Fatalf("alias same compare = history %q counts %+v, want Unchanged=1 NewlyObservedInventory=0 Resolved=0", cmpSame.History, cmpSame.Counts)
	}
	currNew := testManualBaseline(t, now.Add(2*time.Minute), facts,
		[]models.ScanBaselineFinding{testBaselineCVEFinding("p", "1", "amd64", "Red Hat:9", "fp-cve", "CVE-1", "CVE-2")},
		[]models.ScanBaselineAdvisoryRecord{
			testBaselineAdvisoryRecord("CVE-1", "p", "1", "amd64", "Red Hat:9"),
			testBaselineAdvisoryRecord("CVE-2", "p", "1", "amd64", "Red Hat:9"),
		},
	)
	cmpNew := CompareScanBaseline(base, currNew, nil)
	if cmpNew.History != models.BaselineHistoryKnown || cmpNew.Counts.NewlyPublishedAdvisories != 1 || cmpNew.Counts.NewlyObservedInventory != 0 || cmpNew.Counts.Resolved != 0 {
		t.Fatalf("alias new advisory compare = history %q counts %+v, want NewlyPublishedAdvisories=1 NewlyObservedInventory=0 Resolved=0", cmpNew.History, cmpNew.Counts)
	}
}

func testBaselineFacts(now time.Time) models.SnapshotFacts {
	reports := make(map[string]models.CollectorReport, 4)
	collected := now.Add(-time.Minute)
	for _, name := range []string{"packages", "ports", "firewall", "ssh"} {
		rep := models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			CoverageVersion: models.CurrentCoverageVersion,
			StartedAt:       collected.Add(-time.Second),
			CollectedAt:     collected,
		}
		if name == "ports" {
			complete := true
			rep.PortsCompleteFamilies = &complete
		}
		reports[name] = rep
	}
	return models.SnapshotFacts{
		Host:             models.HostMetadata{Hostname: "baseline-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.0.0-1ubuntu1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		Ports:            []models.ListeningSocket{},
		Firewall:         models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		SSH:              models.SSHConfig{Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
		Docker:           models.DockerPosture{Available: true},
		CollectorReports: reports,
	}
}

func testBuildBaseline(t *testing.T, now time.Time, facts models.SnapshotFacts) models.ScanBaseline {
	t.Helper()
	ev := AdvisoryEvaluation{Called: true, Out: map[string][]analyzer.Vulnerability{}, Report: analyzer.OSVBatchReport{OSVEvaluated: true}}
	res := BuildScanBaseline(BuildInput{
		Now: now, Mode: "local", HostID: "host-1", ObservedHostname: facts.Host.Hostname,
		Facts: facts, Policy: models.Policy{EnableOSV: true, ComplianceBaseline: models.BaselineStandard},
		Advisory: ev, SourceNames: []string{"osv"}, LiveOSV: true,
	})
	if res.IssueReason != "" {
		t.Fatalf("baseline build issue = %q", res.IssueReason)
	}
	if err := ValidateScanBaselineStructure(res.Baseline); err != nil {
		t.Fatalf("baseline structure invalid: %v", err)
	}
	return res.Baseline
}

func TestBaselineEvaluationAndDiff(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	facts := testBaselineFacts(now)
	base := testBuildBaseline(t, now, facts)
	if base.AdvisoryHistory.Status != models.BaselineAdvisoryComplete {
		t.Fatalf("advisory status = %q, want complete", base.AdvisoryHistory.Status)
	}
	if len(base.Inventory.Packages) != 1 || base.Inventory.Packages[0].Name != "openssl" {
		t.Fatalf("inventory packages = %+v", base.Inventory.Packages)
	}
	curr := testBuildBaseline(t, now.Add(time.Minute), facts)
	cmp := CompareScanBaseline(base, curr, nil)
	if cmp.History != models.BaselineHistoryKnown || cmp.HistoryReason != "" {
		t.Fatalf("self comparison = %+v, want known history", cmp)
	}
	other := curr
	other.Host.HostID = "host-2"
	other.Host.HostFingerprint = ComputeHostFingerprint(other.Host)
	mismatch := CompareScanBaseline(base, other, nil)
	if mismatch.History != models.BaselineHistoryUnknown || mismatch.HistoryReason != "host_mismatch" {
		t.Fatalf("host mismatch comparison = %+v, want host_mismatch", mismatch)
	}
}
