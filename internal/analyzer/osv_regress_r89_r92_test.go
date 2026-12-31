package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestOSVRegressR89ToR92(t *testing.T) {
	t.Parallel()
	nowHyb := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)

	r83DebHost := models.Host{ID: "host_1", Hostname: "deb-kern", OS: "linux", Distro: "debian", DistroVersion: "12", Kernel: "6.1.0-27-amd64", Arch: "amd64"}
	r85DebHost := models.Host{ID: "h-r85-deb", Hostname: "r85-deb", OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"}
	r85DebFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": lane4aKernelTestReport(nowHyb),
		},
	}

	r88WidgetOnlyBundle := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "DSA-R88-WID", Severity: models.SeverityLow,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r88RpmKernHost := models.Host{ID: "h-r88-6", OS: "linux", Distro: "rhel", DistroVersion: "9", Kernel: "5.14.0-503.el9.x86_64", Arch: "x86_64"}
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

	// R89 #1, #2, #3, #5: Running kernel ABI change preserves prior finding even when old ABI stays installed, refuses cross-advisory scalar fix proof, keeps reboot neutral below retained fix, and clears uninstalled binary remediation.
	r89Signed27 := models.PackageInfo{Name: "linux-image-6.1.0-27-amd64", Version: "6.1.119-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r89Signed28 := models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r89Signed29 := models.PackageInfo{Name: "linux-image-6.1.0-29-amd64", Version: "6.1.121-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r89Facts1 := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{r89Signed27, r89Signed28})
	r89ABIBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R89-1", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8901"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}},
	}}}
	r89Res1 := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-1a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r89Prev1 := make(map[string]models.Finding, 1)
	for _, f := range r89Res1.Findings {
		if f.RuleID == RuleCVEPackage {
			r89Prev1[f.Fingerprint] = f
		}
	}
	// #1: Old ABI -27 still installed after reboot to -28 (below 6.1.130-1) must preserve prior finding.
	r89Facts2Keep := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed27, r89Signed28})
	r89Res2Keep := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-1b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Keep}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89Res2Keep, r89Facts2Keep, r89Prev1, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r89Res2Keep.OSVFailed, OSVEvaluated: r89Res2Keep.OSVEvaluated, OSVUnavailable: r89Res2Keep.OSVUnavailable,
		KernelQuerySucceeded: r89Res2Keep.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r89KeepFound := false
	for _, f := range r89Res2Keep.Findings {
		if f.RuleID == RuleCVEPackage {
			r89KeepFound = true
		}
	}
	if !r89KeepFound {
		t.Fatalf("R89 #1 prior kernel CVE resolved while -27 remained installed and -28 was below fix")
	}
	// #5: Removing -27 must preserve prior finding AND clear obsolete package-specific RemediationCmd targeting -27.
	r89Facts2Rem := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed28})
	r89Res2Rem := New(r89ABIBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-5", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Rem}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89Res2Rem, r89Facts2Rem, r89Prev1, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r89Res2Rem.OSVFailed, OSVEvaluated: r89Res2Rem.OSVEvaluated, OSVUnavailable: r89Res2Rem.OSVUnavailable,
		KernelQuerySucceeded: r89Res2Rem.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r89RemFound := false
	for _, f := range r89Res2Rem.Findings {
		if f.RuleID == RuleCVEPackage {
			r89RemFound = true
			if f.RemediationCmd != "" || strings.Contains(f.Remediation, "linux-image-6.1.0-27-amd64") {
				t.Fatalf("R89 #5 carried kernel remediation still targets uninstalled -27: cmd=%q rem=%q", f.RemediationCmd, f.Remediation)
			}
		}
	}
	if !r89RemFound {
		t.Fatalf("R89 #5 prior kernel CVE lost when -27 removed")
	}
	// #2: Partial fix (A fixed at 6.1.120-1, B unfixable) must NOT use A's scalar fix as proof for B when rebooted to -28 at 6.1.120-1.
	r89PartBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "DSA-R89-2A", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}}},
		{ID: "DSA-R89-2B", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0"}}},
	}}
	r89PartRes1 := New(r89PartBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-2a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r89PartPrev := make(map[string]models.Finding, 1)
	for _, f := range r89PartRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r89PartPrev[f.Fingerprint] = f
		}
	}
	r89PartRes2 := New(r89PartBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-2b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89Facts2Rem}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89PartRes2, r89Facts2Rem, r89PartPrev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r89PartRes2.OSVFailed, OSVEvaluated: r89PartRes2.OSVEvaluated, OSVUnavailable: r89PartRes2.OSVUnavailable,
		KernelQuerySucceeded: r89PartRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r89PartFound := false
	for _, f := range r89PartRes2.Findings {
		if f.RuleID == RuleCVEPackage {
			r89PartFound = true
		}
	}
	if !r89PartFound {
		t.Fatalf("R89 #2 scalar fixed_version from A falsely resolved unfixable advisory B")
	}
	// #3: Rebooting to -28 with -29 (6.1.121-1 < 6.1.130-1) installed and unrelated widget bundle must keep kernel-reboot-required neutral (no sudo reboot).
	r89FactsNext := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed28, r89Signed29})
	r89ResNext := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r89-3", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89FactsNext}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89ResNext, r89FactsNext, r89Prev1, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r89ResNext.OSVFailed, OSVEvaluated: r89ResNext.OSVEvaluated, OSVUnavailable: r89ResNext.OSVUnavailable,
		KernelQuerySucceeded: r89ResNext.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r89ResNext.Findings {
		if f.RuleID == RuleKernelRebootRequired && (f.RemediationCmd == "sudo reboot" || f.Evidence["installed_kernel_verified_patched"] == true) {
			t.Fatalf("R89 #3 reboot finding claimed 6.1.121-1 is patched below retained 6.1.130-1 fix: %+v", f)
		}
	}

	// R89 #4: Explicit SEMVER comparator rejection on Debian 1:0.9.0-1 must stay inconclusive (preserve prior finding, never return patched in triage).
	r89SemBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-8904", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"}},
	}}}
	r89SemF1 := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "0.9.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r89SemRes1 := New(r89SemBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-4a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89SemF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r89SemPrev := make(map[string]models.Finding, 1)
	for _, f := range r89SemRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r89SemPrev[f.Fingerprint] = f
		}
	}
	r89SemF2 := r89SemF1
	r89SemF2.Packages = []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	r89SemRes2 := New(r89SemBundle).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-4b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89SemF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	if !r89SemRes2.OSVFailed {
		t.Fatalf("R89 #4 invalid SemVer comparison on 1:0.9.0-1 reported OSVFailed=false")
	}
	CarryForwardUnverifiedFindingsWithOptions(&r89SemRes2, r89SemF2, r89SemPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r89SemRes2.OSVFailed, OSVEvaluated: r89SemRes2.OSVEvaluated, OSVUnavailable: r89SemRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r89SemKept := false
	for _, f := range r89SemRes2.Findings {
		if f.RuleID == RuleCVEPackage {
			r89SemKept = true
		}
	}
	if !r89SemKept {
		t.Fatalf("R89 #4 prior finding resolved despite explicit SemVer comparator error")
	}
	r89Triage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r89SemBundle})
	r89TriageResp, err := r89Triage.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, []TriageHostInput{{
		Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r89-4t", HostID: r85DebHost.ID, Facts: r89SemF2},
	}})
	if err != nil || len(r89TriageResp.Hosts) != 1 || r89TriageResp.Hosts[0].Verdict == models.VerdictNotAffected {
		t.Fatalf("R89 #4 triage on 1:0.9.0-1 = (resp=%+v err=%v), want non-not_affected verdict", r89TriageResp, err)
	}

	// R89 #6 & #7: Mixed rejected Fedora 0:1-1 + coarse [A,B] keeps only B; Red Hat 1-1 detailed + 0:1-1 coarse succeeds cleanly.
	r89R6Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@1-1": {{ID: "FEDORA-R89-A", Severity: models.SeverityHigh}, {ID: "RHSA-R89-B", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Fedora:40", Vulns: []Vulnerability{{ID: "FEDORA-R89-A", Severity: models.SeverityHigh}}},
			},
		},
	}
	r89RpmOnlyFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
	}
	r89R6Res := New(r89R6Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r89-6", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89RpmOnlyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r89R6Res.Findings {
		if f.RuleID == RuleCVEPackage {
			if vulns, _ := f.Evidence["vulnerabilities"].([]string); !slices.Equal(vulns, []string{"RHSA-R89-B"}) {
				t.Fatalf("R89 #6 mixed coarse leaked rejected A: %+v", vulns)
			}
		}
	}
	r89R7Rep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@0:1-1": {{ID: "RHSA-R89-7", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R89-7", Severity: models.SeverityHigh}}},
			},
		},
	}
	r89R7Res := New(r89R7Rep).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r89-7", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89RpmOnlyFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	if r89R7Res.OSVFailed {
		t.Fatalf("R89 #7 equivalent RPM 0:1-1 coarse duplicate falsely set OSVFailed=true")
	}

	// R89 #11, #12, #13: Protected package merge updates PID/snapshot/stopped state, clears stale public-IP note on private IP, and splits distinct toxic ecosystems.
	r89StoppedF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
	r89StoppedF2.Ports = nil
	r89StoppedF2.Processes = nil
	r89StoppedRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-11", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89StoppedF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89StoppedRes, r89StoppedF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r89StoppedRes.OSVFailed, OSVEvaluated: r89StoppedRes.OSVEvaluated, OSVUnavailable: r89StoppedRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r89StoppedRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["running"] != false || f.Evidence["exposed"] != false || f.Evidence["evidence_snapshot_id"] != "s-r89-11" {
				t.Fatalf("R89 #11 stopped-service package merge kept stale runtime evidence: %+v", f.Evidence)
			}
			if _, hasPID := f.Evidence["pid"]; hasPID {
				t.Fatalf("R89 #11 stopped-service package merge retained stale pid: %+v", f.Evidence)
			}
		}
	}
	r89PubHost := r85DebHost
	r89PubHost.IPs = []string{"203.0.113.10"}
	r89PubF1 := makeR88ToxicFacts(nowHyb, "1.0", 100)
	r89PubF1.Host.IPs = []string{"203.0.113.10"}
	r89PubF1.Firewall = models.FirewallPosture{Active: true, Backend: "ufw", DefaultInbound: "allow"}
	r89PubRes1 := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r89PubHost, models.Snapshot{ID: "s-r89-13a", HostID: r89PubHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89PubF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r89PubPrev := make(map[string]models.Finding)
	for _, f := range r89PubRes1.Findings {
		if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
			r89PubPrev[f.Fingerprint] = f
		}
	}
	r89PrivHost := r85DebHost
	r89PrivHost.IPs = []string{"10.0.0.1"}
	r89PrivF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 100)
	r89PrivF2.Host.IPs = []string{"10.0.0.1"}
	r89PrivF2.Firewall = models.FirewallPosture{Active: true, Backend: "ufw", DefaultInbound: "allow"}
	r89PrivRes2 := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r89PrivHost, models.Snapshot{ID: "s-r89-13b", HostID: r89PrivHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89PrivF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89PrivRes2, r89PrivF2, r89PubPrev, CarryForwardOptions{
		Host: r89PrivHost, OSVFailed: r89PrivRes2.OSVFailed, OSVEvaluated: r89PrivRes2.OSVEvaluated, OSVUnavailable: r89PrivRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r89PrivRes2.Findings {
		if f.RuleID == RuleToxicPublicService || f.RuleID == RuleCVEPackage {
			if _, hasNote := f.Evidence["exposure_note"]; hasNote {
				t.Fatalf("R89 #13 private IP retained stale public-IP exposure_note: %+v", f.Evidence)
			}
			if _, hasUp := f.Evidence["upstream_firewall_unverified"]; hasUp {
				t.Fatalf("R89 #13 private IP retained upstream_firewall_unverified: %+v", f.Evidence)
			}
		}
	}
	r89DualEcoF := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
	r89DualEcoF.Packages = append(r89DualEcoF.Packages, models.PackageInfo{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"})
	r89UbuB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "USN-R89-12", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-8912"},
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Ubuntu:22.04", Introduced: "0", Fixed: "2.0"}},
	}}}
	r89DualRes := New(r89UbuB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r89-12", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r89DualEcoF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r89DualRes, r89DualEcoF, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r89DualRes.OSVFailed, OSVEvaluated: r89DualRes.OSVEvaluated, OSVUnavailable: r89DualRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r89ToxCount := 0
	for _, f := range r89DualRes.Findings {
		if f.RuleID == RuleToxicPublicService {
			r89ToxCount++
			if len(f.CVEIDs) != 1 {
				t.Fatalf("R89 #12 cross-ecosystem toxic findings merged into one: %+v", f)
			}
		}
	}
	if r89ToxCount != 2 {
		t.Fatalf("R89 #12 expected 2 separate ecosystem toxic findings, got %d", r89ToxCount)
	}

	// R89 #14, #16, #17: Rejected offline bundle validator blocks OSV fallback; typed-nil *OSVClient does not panic; MergePackageVulnerabilities does not alias equal-sized distinct bundles.
	r89RejEngine := NewTriageEngine(TriageOptions{OSV: r89SemBundle, OfflineOnly: true, OfflineBundle: r89SemBundle})
	r89RejEngine.SetOfflineBundleValidator(func() bool { return false })
	if _, err := r89RejEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
		t.Fatalf("R89 #14 validator-rejected offline bundle still served advisory via OSV fallback")
	}
	var r89NilClient *OSVClient
	r89NilEngine := NewTriageEngine(TriageOptions{OSV: r89NilClient, OfflineOnly: true})
	if _, err := r89NilEngine.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
		t.Fatalf("R89 #16 typed-nil OSVClient offline triage unexpectedly succeeded")
	}
	r89BOneA := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R89-17", Aliases: []string{"ALIAS-A"}, Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2"}},
	}}}
	r89BOneB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R89-17", Aliases: []string{"ALIAS-B"}, Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3"}},
	}}}
	r89Pkg17 := models.PackageInfo{Name: "widget", Version: "1", Ecosystem: "Debian:12"}
	_, r89RepB, _ := r89BOneB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{r89Pkg17})
	r89Merged17 := MergePackageVulnerabilities("Debian:12", r89Pkg17, r89BOneA, &r89RepB, nil, []Vulnerability{{ID: "DSA-R89-17", Fixed: "2", matchedVersion: "1", affectedRanges: []versionRange{{introduced: "0", fixed: "2", ecosystem: "Debian:12"}}}})
	if len(r89Merged17) != 1 || r89Merged17[0].Fixed != "2" || !slices.Equal(r89Merged17[0].Aliases, []string{"ALIAS-A"}) {
		t.Fatalf("R89 #17 equal-sized distinct bundle aliased into MergePackageVulnerabilities: %+v", r89Merged17)
	}

	// R90 #1: Incomplete evaluation must merge newly confirmed critical positives and invalidate stale fix proof.
	r90F1 := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r90B1A := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityLow,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}},
	}}}
	r90B1B := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{
		{ID: "CVE-2026-9100", Severity: models.SeverityLow, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"}}},
		{ID: "CVE-2026-9101", Severity: models.SeverityCritical, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "3:1.0.0-1"}}},
		{ID: "CVE-2026-9102", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"}}},
	}}
	r90Res1A := New(r90B1A).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-1a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r90Prev1 := make(map[string]models.Finding, 1)
	for _, f := range r90Res1A.Findings {
		if f.RuleID == RuleCVEPackage {
			r90Prev1[f.Fingerprint] = f
		}
	}
	r90Res1B := New(r90B1B).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-1b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90F1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90Res1B, r90F1, r90Prev1, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r90Res1B.OSVFailed, OSVEvaluated: r90Res1B.OSVEvaluated, OSVUnavailable: r90Res1B.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r90Got1 *models.Finding
	for i := range r90Res1B.Findings {
		if r90Res1B.Findings[i].RuleID == RuleCVEPackage {
			r90Got1 = &r90Res1B.Findings[i]
		}
	}
	if r90Got1 == nil || r90Got1.Severity != models.SeverityCritical || !slices.Contains(r90Got1.CVEIDs, "CVE-2026-9100") || !slices.Contains(r90Got1.CVEIDs, "CVE-2026-9101") {
		t.Fatalf("R90 #1 incomplete merge lost confirmed critical CVE: %+v", r90Got1)
	}
	if r90Got1.Evidence["fix_status"] != "unknown" || r90Got1.Evidence["fixed_version"] != nil || r90Got1.Evidence["advisory_fixes"] != nil {
		t.Fatalf("R90 #1 incomplete merge kept stale fix proof: %+v", r90Got1.Evidence)
	}

	// R90 #2: Inconclusive SEMVER advisory on installed -28 must block sudo reboot on both CVE and reboot finding.
	r90Signed28Tilde := models.PackageInfo{Name: "linux-image-6.1.0-28-amd64", Version: "6.1.120-1~deb12u1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg", Source: "linux-signed-amd64"}
	r90K2Facts := lane4aKernelTestFacts(nowHyb, "6.1.0-27-amd64", "6.1.119-1", []models.PackageInfo{r89Signed27, r90Signed28Tilde})
	r90K2Bundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "DSA-R90-2A", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9201"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1~deb12u1"}}},
		{ID: "DSA-R90-2B", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9202"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "6.1.130"}}},
	}}
	r90K2Res := New(r90K2Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-2", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90K2Facts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r90K2Res.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R90 #2 inconclusive installed-kernel lookup authorized sudo reboot: %+v", f)
		}
	}

	// R90 #3, #12, #13: Revised fix 6.1.120-1 -> 6.1.130-1 retains -27 CVE, clears -27 ABI remediation, and strips sudo reboot from current -28 CVE and reboot finding.
	r90Rev1Bundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.120-1"}},
	}}}
	r90Rev2Bundle := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{
		{ID: "CVE-2026-9100", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-27-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.130-1"}}},
		{ID: "CVE-2026-9133", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "linux-image-6.1.0-28-amd64", Ecosystem: "Debian:12", Introduced: "0", Fixed: "6.1.121-1"}}},
	}}
	r90RevRes1 := New(r90Rev1Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-3a", HostID: r83DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r89Facts1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r90RevPrev := make(map[string]models.Finding, 1)
	for _, f := range r90RevRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r90RevPrev[f.Fingerprint] = f
		}
	}
	r90RevFacts2 := lane4aKernelTestFacts(nowHyb.Add(time.Minute), "6.1.0-28-amd64", "6.1.120-1", []models.PackageInfo{r89Signed27, r89Signed28, r89Signed29})
	r90RevRes2 := New(r90Rev2Bundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r90-3b", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90RevRes2, r90RevFacts2, r90RevPrev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r90RevRes2.OSVFailed, OSVEvaluated: r90RevRes2.OSVEvaluated, OSVUnavailable: r90RevRes2.OSVUnavailable,
		KernelQuerySucceeded: r90RevRes2.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r90Saw27 := false
	for _, f := range r90RevRes2.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			r90Saw27 = true
			if strings.Contains(f.RemediationCmd, "linux-image-6.1.0-27-amd64") {
				t.Fatalf("R90 #12 carried -27 finding retained inactive ABI remediation cmd: %+v", f)
			}
		}
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R90 #3/#13 blocker left sudo reboot on %s: %+v", f.RuleID, f)
		}
	}
	if !r90Saw27 {
		t.Fatalf("R90 #3 revised kernel advisory closed against obsolete 6.1.120-1 fix")
	}

	// R90 #4: Invalid SEMVER boundary during OSV event normalization must fail closed and skip caching.
	var r90ReqCount atomic.Int32
	r90SemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r90ReqCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "OSV-R90-4", "summary": "bad semver boundary",
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges": []map[string]any{{
							"type": "SEMVER",
							"events": []map[string]any{
								{"introduced": "0"},
								{"fixed": "1.0.0"},
								{"introduced": "0.9.0~rc1"},
								{"fixed": "3.0.0"},
							},
						}},
					}},
				}},
			}},
		})
	}))
	defer r90SemSrv.Close()
	r90SemClient := NewOSVClient(r90SemSrv.URL, r90SemSrv.Client())
	r90SemPkgs := []models.PackageInfo{{Name: "widget", Version: "2.0.0", Ecosystem: "Debian:12"}}
	_, r90Rep4a, err := r90SemClient.QueryBatchReport(context.Background(), r90SemPkgs)
	if err != nil || !r90Rep4a.Incomplete() || len(r90Rep4a.IncompleteKeys) == 0 {
		t.Fatalf("R90 #4 first call = (rep=%+v err=%v), want Incomplete=true", r90Rep4a, err)
	}
	_, r90Rep4b, err := r90SemClient.QueryBatchReport(context.Background(), r90SemPkgs)
	if err != nil || !r90Rep4b.Incomplete() || r90ReqCount.Load() != 2 {
		t.Fatalf("R90 #4 second call cached false negative: reqs=%d rep=%+v err=%v", r90ReqCount.Load(), r90Rep4b, err)
	}
	if _, ok := osvRangeEffectiveLimitForEcosystemChecked("semver", []osvEvent{{Limit: "1.0.0"}, {Limit: "0.9.0~rc1"}}); ok {
		t.Fatalf("R90 #4 invalid SEMVER limit was accepted")
	}

	// R90 #6: Replacing Debian:12 suppressed toxic service with Ubuntu:22.04 must rekey instead of inheriting suppression.
	r90SupToxPrev := make(map[string]models.Finding, 1)
	var r90DebToxFP string
	for fp, f := range r88ToxPrev {
		if f.RuleID == RuleToxicPublicService {
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &models.Suppression{ID: "sup-r90-6", Fingerprint: fp, HostID: r85DebHost.ID}
			r90SupToxPrev[fp] = f
			r90DebToxFP = fp
		}
	}
	r90UbuOnlyF := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
	r90UbuOnlyF.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:22.04", Manager: "dpkg"}}
	r90UbuRes := New(r89UbuB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-6", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90UbuOnlyF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90UbuRes, r90UbuOnlyF, r90SupToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r90UbuRes.OSVFailed, OSVEvaluated: r90UbuRes.OSVEvaluated, OSVUnavailable: r90UbuRes.OSVUnavailable,
		ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
		Suppressions: []models.Suppression{{ID: "sup-r90-6", Fingerprint: r90DebToxFP, HostID: r85DebHost.ID}},
		ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r90GotTox *models.Finding
	for i := range r90UbuRes.Findings {
		if r90UbuRes.Findings[i].RuleID == RuleToxicPublicService {
			r90GotTox = &r90UbuRes.Findings[i]
		}
	}
	if r90GotTox == nil || r90GotTox.Fingerprint == r90DebToxFP || r90GotTox.Status == models.FindingStatusSuppressed {
		t.Fatalf("R90 #6 Ubuntu toxic service inherited Debian suppression: fp=%q debFP=%q status=%q", r90GotTox.Fingerprint, r90DebToxFP, r90GotTox.Status)
	}

	// R90 #9: Concurrent bundle reload must not validate an expired bundle against replacement metadata.
	r90OldBundle := &OfflineBundle{GeneratedAt: nowHyb.Add(-2 * time.Hour), Advisories: []models.TriageAdvisory{{
		ID: "DSA-OLD", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r90NewBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-NEW", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	entered := make(chan struct{})
	release := make(chan struct{})
	var swapped atomic.Bool
	var onceEnter sync.Once
	r90Validator := func() bool {
		onceEnter.Do(func() { close(entered); <-release })
		return swapped.Load()
	}
	r90ConcClient := NewOSVClient("http://127.0.0.1:1", nil)
	r90ConcClient.SetOfflineBundle(r90OldBundle, true)
	r90ConcClient.SetOfflineBundleValidator(r90Validator)
	doneAdv := make(chan error, 1)
	go func() {
		_, err := r90ConcClient.GetAdvisory(context.Background(), "DSA-OLD")
		doneAdv <- err
	}()
	<-entered
	swapped.Store(true)
	r90ConcClient.SetOfflineBundle(r90NewBundle, true)
	close(release)
	if err := <-doneAdv; err == nil {
		t.Fatalf("R90 #9 OSVClient served DSA-OLD validated against replacement metadata")
	}
	entered2 := make(chan struct{})
	release2 := make(chan struct{})
	var swapped2 atomic.Bool
	var onceEnter2 sync.Once
	r90ConcTriage := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r90OldBundle})
	r90ConcTriage.SetOfflineBundleValidator(func() bool {
		onceEnter2.Do(func() { close(entered2); <-release2 })
		return swapped2.Load()
	})
	doneTriage := make(chan error, 1)
	go func() {
		_, err := r90ConcTriage.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-OLD"}, nil)
		doneTriage <- err
	}()
	<-entered2
	swapped2.Store(true)
	r90ConcTriage.SetOfflineBundle(r90NewBundle)
	close(release2)
	if err := <-doneTriage; err == nil {
		t.Fatalf("R90 #9 TriageEngine served DSA-OLD validated against replacement metadata")
	}

	// R90 #10 & #11: Malformed advisory_fixes reject scalar fallback; multiple requirements and inherited fix_comparator are enforced.
	for _, bad := range []any{[]any{}, []any{"corrupt"}, "bad"} {
		fBad := models.Finding{
			RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
			Evidence: map[string]any{"fixed_version": "6.1.120-1", "advisory_fixes": bad},
		}
		if kernelReplacementSatisfiesPriorFix(fBad, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
			t.Fatalf("R90 #10 malformed advisory_fixes=%#v fell back to scalar fixed_version", bad)
		}
	}
	fMultiReq := models.Finding{
		RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
		Evidence: map[string]any{
			"advisory_fixes": []models.PackageFixRequirement{
				{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.120-1"},
				{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.130-1"},
			},
		},
	}
	if kernelReplacementSatisfiesPriorFix(fMultiReq, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
		t.Fatalf("R90 #11 kernelReplacementSatisfiesPriorFix ignored second requirement")
	}
	fInheritSem := models.Finding{
		RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9100"},
		Evidence: map[string]any{
			"fix_comparator": "semver",
			"advisory_fixes": []models.PackageFixRequirement{
				{AdvisoryID: "CVE-2026-9100", Ecosystem: "Debian:12", RequiredFixedVersion: "6.1.120"},
			},
		},
	}
	if kernelReplacementSatisfiesPriorFix(fInheritSem, "CVE-2026-9100", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
		t.Fatalf("R90 #11 kernelReplacementSatisfiesPriorFix ignored inherited semver fix_comparator")
	}

	// R90 #14: Matching ECOSYSTEM range alongside inconclusive SEMVER range must preserve positive with FixUnknown=true, Incomplete=true, and skip cache.
	r90B14 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R90-14", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "1.0.0"},
			{Name: "widget", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2:1.0.0-1"},
		},
	}}}
	r90Cache14 := NewOfflineBundleMatchCache()
	r90Ctx14 := WithOfflineBundleMatchCache(context.Background(), r90Cache14)
	r90Out14, r90Rep14, err := r90B14.QueryBatchOSVReport(r90Ctx14, []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Ecosystem: "Debian:12"}})
	if err != nil || !r90Rep14.Incomplete() || len(r90Out14["widget@1:0.9.0-1"]) != 1 {
		t.Fatalf("R90 #14 mixed range result = (out=%+v rep=%+v err=%v), want 1 positive + Incomplete=true", r90Out14, r90Rep14, err)
	}
	if v := r90Out14["widget@1:0.9.0-1"][0]; !v.FixUnknown || v.Fixed != "" {
		t.Fatalf("R90 #14 mixed range positive = %+v, want FixUnknown=true and Fixed=\"\"", v)
	}
	if _, r90Rep14Warm, _ := r90B14.QueryBatchOSVReport(r90Ctx14, []models.PackageInfo{{Name: "widget", Version: "1:0.9.0-1", Ecosystem: "Debian:12"}}); !r90Rep14Warm.Incomplete() {
		t.Fatalf("R90 #14 inconclusive match entered bundle cache")
	}

	// R90 #15: TriageEngine with rejected bundle validator must not recover rejected advisory through OSVClient's embedded bundle.
	r90Cl15 := NewOSVClient("http://127.0.0.1:1", nil)
	r90Cl15.SetOfflineBundle(r89SemBundle, true)
	r90Eng15 := NewTriageEngine(TriageOptions{OSV: r90Cl15, OfflineBundle: r89SemBundle})
	r90Eng15.SetOfflineBundleValidator(func() bool { return false })
	if _, err := r90Eng15.Evaluate(context.Background(), models.TriageRequest{CVEID: "CVE-2026-8904"}, nil); err == nil {
		t.Fatalf("R90 #15 TriageEngine recovered validator-rejected bundle through OSVClient")
	}

	// R90 #16: Detailed RPM RHSA-R90 for widget@0:1-1 must not leak onto Debian widget@1-1 via coarse fallback while preserving independent Debian DSA.
	r90MixFacts := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
			{Name: "widget", Version: "1-1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
	}
	r90MixRep := &r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@1-1": {{ID: "RHSA-R90", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []OSVPackageAdvisoryOutcome{
				{Name: "widget", Version: "0:1-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Vulns: []Vulnerability{{ID: "RHSA-R90", Severity: models.SeverityHigh}}},
			},
		},
	}
	r90MixRes := New(r90MixRep).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-16", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r90MixFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r90MixRes.Findings {
		if f.RuleID == RuleCVEPackage && strings.EqualFold(graphEvidenceString(f.Evidence, "ecosystem"), "Debian:12") {
			t.Fatalf("R90 #16 consumed RPM advisory leaked onto Debian:12: %+v", f)
		}
	}

	// R90 #17: Protected merges must not overwrite runtime/exposure/provenance when ports or processes are partial/carried.
	r90PartF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 300)
	r90PartF2.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 9090, BindAddress: "0.0.0.0", Process: "other", PID: 300, Public: true}}
	r90PartF2.Processes = []models.ProcessInfo{{PID: 300, Comm: "other", Exe: "/usr/bin/other"}}
	r90PartF2.CollectorReports["ports"] = models.CollectorReport{Status: models.CollectorStatusPartial, Truncated: true, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}
	r90PartF2.CollectorReports["processes"] = models.CollectorReport{Status: models.CollectorStatusPartial, Truncated: true, Authoritative: false, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion}
	r90PartRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-17p", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90PartF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90PartRes, r90PartF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r90PartRes.OSVFailed, OSVEvaluated: r90PartRes.OSVEvaluated, OSVUnavailable: r90PartRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r90PartRes.Findings {
		if f.RuleID == RuleCVEPackage {
			if f.Evidence["running"] != true || f.Evidence["exposed"] != true || f.Evidence["evidence_snapshot_id"] != "s-r88-9a" {
				t.Fatalf("R90 #17 partial runtime collectors overwrote protected package evidence: %+v", f.Evidence)
			}
		}
	}
	r90CarrF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 100)
	r90CarrRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-17c", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90CarrF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90CarrRes, r90CarrF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r90CarrRes.OSVFailed, OSVEvaluated: r90CarrRes.OSVEvaluated, OSVUnavailable: r90CarrRes.OSVUnavailable,
		CarriedCollectors: map[string]bool{"ports": true, "processes": true}, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r90CarrRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["evidence_snapshot_id"] == "s-r90-17c" {
			t.Fatalf("R90 #17 carried ports/processes stamped stale PID with current snapshot provenance: %+v", f.Evidence)
		}
	}

	// R90 #18: Protected merge must split incompatible architectures (amd64/PID 100 -> arm64/PID 200) instead of combining evidence.
	r90ArmF2 := makeR88ToxicFacts(nowHyb.Add(time.Minute), "1.0", 200)
	r90ArmF2.Packages = []models.PackageInfo{{Name: "nginx", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"}}
	r90ArmRes := New(r88ToxB2).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r90-18", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90ArmF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r90ArmRes, r90ArmF2, r88ToxPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r90ArmRes.OSVFailed, OSVEvaluated: r90ArmRes.OSVEvaluated, OSVUnavailable: r90ArmRes.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r90SawAMD64, r90SawARM64 bool
	for _, f := range r90ArmRes.Findings {
		if f.RuleID != RuleCVEPackage {
			continue
		}
		switch f.Evidence["arch"] {
		case "amd64":
			r90SawAMD64 = true
			if f.Evidence["pid"] != 100 || f.Evidence["evidence_snapshot_id"] != "s-r88-9a" {
				t.Fatalf("R90 #18 amd64 finding corrupted by arm64 evidence: %+v", f.Evidence)
			}
		case "arm64":
			r90SawARM64 = true
			if f.Evidence["pid"] != 200 || f.Evidence["evidence_snapshot_id"] != "s-r90-18" {
				t.Fatalf("R90 #18 arm64 finding missing fresh provenance: %+v", f.Evidence)
			}
		}
	}
	if !r90SawAMD64 || !r90SawARM64 {
		t.Fatalf("R90 #18 expected split amd64 and arm64 findings: sawAMD64=%v sawARM64=%v", r90SawAMD64, r90SawARM64)
	}

	// R90 #19: Authoritatively stopped service resolves toxic exposure while preserving package CVE.
	for _, f := range r89StoppedRes.Findings {
		if f.RuleID == RuleToxicPublicService {
			t.Fatalf("R90 #19 authoritatively stopped service retained open toxic finding: %+v", f)
		}
	}

	// R90 #22: BlankEcosystemMatcher indexes by (name, version) in O(1) across many same-name versions.
	r90Many := make([]models.PackageInfo, 2000)
	for i := range r90Many {
		r90Many[i] = models.PackageInfo{Name: "widget", Version: fmt.Sprintf("1.0.%d", i), Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}
	}
	r90Matcher := NewBlankEcosystemMatcher(r90Many, nil, r85DebHost, r90F1)
	for i := range r90Many {
		got := r90Matcher.Match("widget", fmt.Sprintf("1.0.%d", i), "amd64")
		if len(got) != 1 || got[0].Version != r90Many[i].Version {
			t.Fatalf("R90 #22 matcher lookup %d = %+v, want exact version", i, got)
		}
	}
	// R91 #1: Revised kernel fix must invalidate obsolete carried proof so Scan 3 without revised advisory still blocks sudo reboot.
	r91KernPrev2 := make(map[string]models.Finding)
	for _, f := range r90RevRes2.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == "linux-image-6.1.0-27-amd64" {
			if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] != nil {
				t.Fatalf("R91 #1 carried -27 finding retained obsolete 6.1.120-1 proof: %+v", f.Evidence)
			}
			r91KernPrev2[f.Fingerprint] = f
		}
	}
	r91KernRes3 := New(r88WidgetOnlyBundle).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r91-1c", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91KernRes3, r90RevFacts2, r91KernPrev2, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r91KernRes3.OSVFailed, OSVEvaluated: r91KernRes3.OSVEvaluated, OSVUnavailable: r91KernRes3.OSVUnavailable,
		KernelQuerySucceeded: r91KernRes3.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(2 * time.Minute),
	})
	for _, f := range r91KernRes3.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleKernelRebootRequired) && f.RemediationCmd == "sudo reboot" {
			t.Fatalf("R91 #1 Scan 3 restored sudo reboot after revised advisory removal: %+v", f)
		}
	}

	// R91 #3: Comparator-incomplete unmatched carry must invalidate stale fixed_version and advisory_fixes.
	r91CompF := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r91CompB1 := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R91-3", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r91CompB2 := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R91-3", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
	}}}
	r91CompRes1 := New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-3a", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91CompF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r91CompPrev := make(map[string]models.Finding, 1)
	for _, f := range r91CompRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r91CompPrev[f.Fingerprint] = f
		}
	}
	r91CompRes2 := New(r91CompB2).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-3b", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91CompF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91CompRes2, r91CompF, r91CompPrev, CarryForwardOptions{
		Host: r88RpmKernHost, OSVFailed: r91CompRes2.OSVFailed, OSVEvaluated: r91CompRes2.OSVEvaluated, OSVUnavailable: r91CompRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r91CompCarried *models.Finding
	for i := range r91CompRes2.Findings {
		if r91CompRes2.Findings[i].RuleID == RuleCVEPackage {
			r91CompCarried = &r91CompRes2.Findings[i]
		}
	}
	if r91CompCarried == nil || r91CompCarried.Evidence["fix_status"] != "unknown" || r91CompCarried.Evidence["fixed_version"] != nil || r91CompCarried.Evidence["advisory_fixes"] != nil {
		t.Fatalf("R91 #3 comparator-incomplete unmatched carry kept stale fix proof: %+v", r91CompCarried)
	}

	// R91 #4: Paginated critical positive must split and survive across version (1.0->1.1) and architecture (arm64->amd64) changes.
	for _, tc := range []struct {
		name     string
		prevPkg  models.PackageInfo
		currPkg  models.PackageInfo
		prevSnap string
		currSnap string
	}{
		{
			name:     "version_change",
			prevPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			currPkg:  models.PackageInfo{Name: "widget", Version: "1.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			prevSnap: "s-r91-4va", currSnap: "s-r91-4vb",
		},
		{
			name:     "arch_change",
			prevPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"},
			currPkg:  models.PackageInfo{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			prevSnap: "s-r91-4aa", currSnap: "s-r91-4ab",
		},
	} {
		fPrev := models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: tc.prevPkg.Arch},
			Packages: []models.PackageInfo{tc.prevPkg},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
		resPrev := New(&r73StubBatchReporter{
			out:    map[string][]Vulnerability{tc.prevPkg.Name + "@" + tc.prevPkg.Version: {{ID: "CVE-2026-9104A", Severity: models.SeverityLow}}},
			report: OSVBatchReport{OSVEvaluated: true},
		}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: tc.prevSnap, HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: fPrev}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
		prevMap := make(map[string]models.Finding, 1)
		for _, f := range resPrev.Findings {
			if f.RuleID == RuleCVEPackage {
				prevMap[f.Fingerprint] = f
			}
		}
		fCurr := fPrev
		fCurr.Host.Arch = tc.currPkg.Arch
		fCurr.Packages = []models.PackageInfo{tc.currPkg}
		fCurr.CollectorReports = map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb.Add(time.Minute), CoverageVersion: models.CurrentCoverageVersion},
		}
		incKey := OSVPackageCacheKey(tc.currPkg)
		resCurr := New(&r73StubBatchReporter{
			out: map[string][]Vulnerability{tc.currPkg.Name + "@" + tc.currPkg.Version: {{ID: "CVE-2026-9104B", Severity: models.SeverityCritical}}},
			report: OSVBatchReport{
				OSVEvaluated: true, UnconsumedPagination: true,
				IncompleteKeys: map[string]bool{incKey: true},
			},
		}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: tc.currSnap, HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fCurr}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&resCurr, fCurr, prevMap, CarryForwardOptions{
			Host: r85DebHost, OSVFailed: resCurr.OSVFailed, OSVEvaluated: resCurr.OSVEvaluated, OSVUnavailable: resCurr.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var sawA, sawB bool
		for _, f := range resCurr.Findings {
			if f.RuleID != RuleCVEPackage {
				continue
			}
			if slices.Contains(f.CVEIDs, "CVE-2026-9104A") {
				sawA = true
			}
			if slices.Contains(f.CVEIDs, "CVE-2026-9104B") && f.Severity == models.SeverityCritical {
				sawB = true
			}
		}
		if !sawA || !sawB {
			t.Fatalf("R91 #4 %s dropped paginated critical split: sawA=%v sawB=%v findings=%+v", tc.name, sawA, sawB, resCurr.Findings)
		}
	}

	// R91 #6: Empty installed version against version-dependent OSV range must be incomplete and preserve prior finding.
	r91EmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{
				"vulns": []map[string]any{{
					"id": "DSA-R91-6", "summary": "version-dependent",
					"aliases": []string{"CVE-2026-9106"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
					}},
				}},
			}},
		})
	}))
	defer r91EmptySrv.Close()
	r91EmptyClient := NewOSVClient(r91EmptySrv.URL, r91EmptySrv.Client())
	_, r91EmptyRep, err := r91EmptyClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "", Ecosystem: "Debian:12", Manager: "dpkg"}})
	if err != nil || !r91EmptyRep.Incomplete() || len(r91EmptyRep.IncompleteKeys) == 0 {
		t.Fatalf("R91 #6 empty-version OSV query = (rep=%+v err=%v), want Incomplete=true", r91EmptyRep, err)
	}

	// R91 #7: Adding lowercase sibling widget@2.0-1 must keep case_disambiguated=true on restored Widget@1.0-1.
	r91CaseF2 := r91CompF
	r91CaseF2.Packages = []models.PackageInfo{
		{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
		{Name: "widget", Version: "2.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"},
	}
	r91CaseRes2 := New(r91CompB1).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-7", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91CaseF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91CaseRes2, r91CaseF2, r91CompPrev, CarryForwardOptions{
		Host: r88RpmKernHost, OSVFailed: r91CaseRes2.OSVFailed, OSVEvaluated: r91CaseRes2.OSVEvaluated, OSVUnavailable: r91CaseRes2.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	var r91CaseFound *models.Finding
	for i := range r91CaseRes2.Findings {
		if r91CaseRes2.Findings[i].RuleID == RuleCVEPackage && r91CaseRes2.Findings[i].Evidence["package"] == "Widget" {
			r91CaseFound = &r91CaseRes2.Findings[i]
		}
	}
	if r91CaseFound == nil || !evidenceBool(r91CaseFound.Evidence, "case_disambiguated") {
		t.Fatalf("R91 #7 reconciliation stripped case_disambiguated from Widget: %+v", r91CaseFound)
	}

	// R91 #9: Replacing active suppressed Nginx@1.0-1 toxic service with nginx@1.0-1 must rekey and stay open.
	r91ToxB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{
		{ID: "RHSA-R91-9U", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
		{ID: "RHSA-R91-9L", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9109"}, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}}},
	}}
	completeFam := true
	makeR91CaseToxFacts := func(ts time.Time, pkgName string) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:      models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9", Arch: "x86_64"},
			Packages:  []models.PackageInfo{{Name: pkgName, Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}},
			Ports:     []models.ListeningSocket{{Protocol: "tcp", Port: 80, BindAddress: "0.0.0.0", Process: "nginx", PID: 100, Public: true}},
			Processes: []models.ProcessInfo{{PID: 100, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
			Firewall:  models.FirewallPosture{Active: false},
			CollectorReports: map[string]models.CollectorReport{
				"packages":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"ports":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion, PortsCompleteFamilies: &completeFam},
				"processes": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
				"firewall":  {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: ts, CoverageVersion: models.CurrentCoverageVersion},
			},
		}
	}
	r91ToxF1 := makeR91CaseToxFacts(nowHyb, "Nginx")
	r91ToxRes1 := New(r91ToxB).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-9a", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91ToxF1}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r91ToxPrev := make(map[string]models.Finding)
	var r91ToxUpperFP string
	for _, f := range r91ToxRes1.Findings {
		if f.RuleID == RuleToxicPublicService {
			f.Status = models.FindingStatusSuppressed
			f.Suppression = &models.Suppression{ID: "sup-r91-9", Fingerprint: f.Fingerprint, HostID: r88RpmKernHost.ID}
			r91ToxPrev[f.Fingerprint] = f
			r91ToxUpperFP = f.Fingerprint
		}
	}
	r91ToxF2 := makeR91CaseToxFacts(nowHyb.Add(time.Minute), "nginx")
	r91ToxRes2 := New(r91ToxB).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r91-9b", HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91ToxF2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91ToxRes2, r91ToxF2, r91ToxPrev, CarryForwardOptions{
		Host: r88RpmKernHost, OSVFailed: r91ToxRes2.OSVFailed, OSVEvaluated: r91ToxRes2.OSVEvaluated, OSVUnavailable: r91ToxRes2.OSVUnavailable,
		ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute),
		Suppressions: []models.Suppression{{ID: "sup-r91-9", Fingerprint: r91ToxUpperFP, HostID: r88RpmKernHost.ID}},
		ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r91ToxRes2.Findings {
		if f.RuleID == RuleToxicPublicService && (f.Fingerprint == r91ToxUpperFP || f.Status == models.FindingStatusSuppressed) {
			t.Fatalf("R91 #9 lowercase nginx toxic finding inherited active Nginx suppression: %+v", f)
		}
	}

	// R91 #10: Resolved arm64 package and toxic suppressions must not transfer to restored amd64 findings.
	r91ArchSupHist := make(map[string]models.Finding)
	var r91ArchSups []models.Suppression
	for _, f := range r90ArmRes.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService) && f.Evidence["arch"] == "arm64" {
			r91ArchSupHist[f.Fingerprint] = f
			r91ArchSups = append(r91ArchSups, models.Suppression{ID: "sup-r91-10-" + f.RuleID, Fingerprint: f.Fingerprint, HostID: r85DebHost.ID})
		}
	}
	r91AMD64F := makeR88ToxicFacts(nowHyb.Add(2*time.Minute), "1.0", 300)
	r91AMD64Res := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-10", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r91AMD64F}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91AMD64Res, r91AMD64F, nil, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r91AMD64Res.OSVFailed, OSVEvaluated: r91AMD64Res.OSVEvaluated, OSVUnavailable: r91AMD64Res.OSVUnavailable,
		ApplySuppressions: true, SuppressionNow: nowHyb.Add(2 * time.Minute),
		Suppressions: r91ArchSups, SuppressedHistory: r91ArchSupHist, ReferenceNow: nowHyb.Add(2 * time.Minute),
	})
	for _, f := range r91AMD64Res.Findings {
		if (f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService) && f.Status == models.FindingStatusSuppressed {
			t.Fatalf("R91 #10 amd64 %s inherited resolved arm64 suppression: %+v", f.RuleID, f)
		}
	}

	// R91 #11 & #12: Direct-to-library exposure transition retains toxic finding during OSV outage; stopped library-linked service resolves it.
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
	r91DirectF := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "openssl", PID: 110, Public: true}},
		Processes:        []models.ProcessInfo{{PID: 110, Comm: "openssl", Exe: "/usr/bin/openssl"}},
		Firewall:         models.FirewallPosture{Active: false},
		CollectorReports: makeR91SSLCols(nowHyb),
	}
	r91DirectRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-11a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91DirectF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r91DirectPrev := make(map[string]models.Finding)
	for _, f := range r91DirectRes.Findings {
		if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
			r91DirectPrev[f.Fingerprint] = f
		}
	}
	r91LibF := models.SnapshotFacts{
		Host:             models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		Ports:            []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", PID: 220, Public: true}},
		Processes:        []models.ProcessInfo{{PID: 220, Comm: "nginx", Exe: "/usr/sbin/nginx"}},
		LoadedLibraries:  []models.LoadedLibrary{{PID: 220, ProcessStart: 12345, PackageName: "openssl", Version: "3.0.13", Architecture: "amd64", SONAME: "libssl.so.3", Provenance: "dpkg_owner"}},
		Firewall:         models.FirewallPosture{Active: false},
		CollectorReports: makeR91SSLCols(nowHyb.Add(time.Minute)),
	}
	r91FailOSV := &r73StubBatchReporter{err: errors.New("osv outage")}
	r91LibFailRes := New(r91FailOSV).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-11b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91LibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91LibFailRes, r91LibF, r91DirectPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: true, OSVEvaluated: false, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r91SawDirectToLibTox := false
	for _, f := range r91LibFailRes.Findings {
		if f.RuleID == RuleToxicPublicService {
			r91SawDirectToLibTox = true
		}
	}
	if !r91SawDirectToLibTox {
		t.Fatalf("R91 #11 direct-to-library exposure transition falsely closed toxic finding during OSV outage")
	}
	r91LibInitRes := New(r91SSLB).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-12a", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91LibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	r91LibPrev := make(map[string]models.Finding)
	r91InitHasLibTox := false
	for _, f := range r91LibInitRes.Findings {
		if f.RuleID == RuleCVEPackage || f.RuleID == RuleToxicPublicService {
			r91LibPrev[f.Fingerprint] = f
		}
		if f.RuleID == RuleToxicPublicService && f.Evidence["exposure_linkage"] == ExposureLinkageLoadedLibrary {
			r91InitHasLibTox = true
		}
	}
	if !r91InitHasLibTox {
		t.Fatalf("R91 #12 initial fixture did not emit a loaded-library toxic finding: %+v", r91LibInitRes.Findings)
	}
	r91StopLibF := r91LibF
	r91StopLibF.Ports = nil
	r91StopLibF.Processes = nil
	r91StopLibF.LoadedLibraries = nil
	r91StopLibF.CollectorReports = makeR91SSLCols(nowHyb.Add(2 * time.Minute))
	r91StopLibRes := New(r91FailOSV).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-12b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(2 * time.Minute), CollectedAt: nowHyb.Add(2 * time.Minute), Facts: r91StopLibF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(2 * time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91StopLibRes, r91StopLibF, r91LibPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: true, OSVEvaluated: false, ReferenceNow: nowHyb.Add(2 * time.Minute),
	})
	for _, f := range r91StopLibRes.Findings {
		if f.RuleID == RuleToxicPublicService {
			t.Fatalf("R91 #12 stopped library-linked service kept open toxic finding during OSV outage: %+v", f)
		}
	}

	// R91 #13: Carried packages collector with unrelated package pagination must not merge untrusted critical B into prior A.
	r91UnrelF := models.SnapshotFacts{
		Host: models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
		Packages: []models.PackageInfo{
			{Name: "widget", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
			{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"},
		},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r91UnrelRes1 := New(&r73StubBatchReporter{
		out:    map[string][]Vulnerability{"widget@1.0": {{ID: "CVE-2026-9113A", Severity: models.SeverityHigh}}},
		report: OSVBatchReport{OSVEvaluated: true},
	}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-13a", HostID: r85DebHost.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r91UnrelF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r91UnrelPrev := make(map[string]models.Finding, 1)
	for _, f := range r91UnrelRes1.Findings {
		if f.RuleID == RuleCVEPackage {
			r91UnrelPrev[f.Fingerprint] = f
		}
	}
	r91OtherKey := OSVPackageCacheKey(models.PackageInfo{Name: "other", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"})
	r91UnrelRes2 := New(&r73StubBatchReporter{
		out: map[string][]Vulnerability{"widget@1.0": {{ID: "CVE-2026-9113B", Severity: models.SeverityCritical}}},
		report: OSVBatchReport{
			OSVEvaluated: true, UnconsumedPagination: true,
			IncompleteKeys: map[string]bool{r91OtherKey: true},
		},
	}).AnalyzeWithOptions(context.Background(), "ws", r85DebHost, models.Snapshot{ID: "s-r91-13b", HostID: r85DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r91UnrelF}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r91UnrelRes2, r91UnrelF, r91UnrelPrev, CarryForwardOptions{
		Host: r85DebHost, OSVFailed: r91UnrelRes2.OSVFailed, OSVEvaluated: r91UnrelRes2.OSVEvaluated, OSVUnavailable: r91UnrelRes2.OSVUnavailable,
		CarriedCollectors: map[string]bool{"packages": true}, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r91UnrelRes2.Findings {
		if f.RuleID == RuleCVEPackage && slices.Contains(f.CVEIDs, "CVE-2026-9113B") {
			t.Fatalf("R91 #13 carried packages with unrelated pagination merged untrusted B: %+v", f)
		}
	}

	// R91 #14: Explicit nil advisory_fixes must reject scalar fixed_version fallback.
	fNilFixes := models.Finding{
		RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9114"},
		Evidence: map[string]any{"fixed_version": "6.1.120-1", "advisory_fixes": nil},
	}
	if kernelReplacementSatisfiesPriorFix(fNilFixes, "CVE-2026-9114", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
		t.Fatalf("R91 #14 explicit advisory_fixes:nil fell back to scalar fixed_version")
	}

	// R91 #15: Protected merge must retain stronger duplicate requirement (6.1.130-1 over 6.1.120-1).
	r91DupPrev := models.Finding{
		ID: "f-r91-15-prev", RuleID: RuleCVEPackage, Severity: models.SeverityHigh, CVEIDs: []string{"CVE-2026-9115A"},
		Evidence: map[string]any{
			"package": "widget", "version": "6.1.119-1", "ecosystem": "Debian:12", "fixed_version": "6.1.130-1",
			"advisory_fixes": []models.PackageFixRequirement{
				{AdvisoryID: "CVE-2026-9115A", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.130-1"},
				{AdvisoryID: "CVE-2026-9115A", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.120-1"},
			},
		},
	}
	r91DupFresh := models.Finding{
		ID: "f-r91-15-fresh", RuleID: RuleCVEPackage, Severity: models.SeverityHigh, CVEIDs: []string{"CVE-2026-9115B"},
		Evidence: map[string]any{
			"package": "widget", "version": "6.1.119-1", "ecosystem": "Debian:12", "fixed_version": "6.1.125-1",
			"advisory_fixes": []models.PackageFixRequirement{
				{AdvisoryID: "CVE-2026-9115B", Ecosystem: "Debian:12", PackageName: "widget", RequiredFixedVersion: "6.1.125-1"},
			},
		},
	}
	r91DupMerged := mergeProtectedCVEFinding(r91DupPrev, r91DupFresh, protectedMergeAuthority{packagesAuth: true})
	if kernelReplacementSatisfiesPriorFix(r91DupMerged, "CVE-2026-9115A", []models.PackageInfo{{Version: "6.1.120-1"}}, "Debian:12") {
		t.Fatalf("R91 #15 protected merge discarded stronger duplicate requirement 6.1.130-1: %+v", r91DupMerged.Evidence["advisory_fixes"])
	}

	// R91 #17 & #18: Malformed fetched detail must not be cached; triage must emit warning and avoid asserting confirmed vulnerability.
	var r91DetailGets atomic.Int32
	var r91FixDetail atomic.Bool
	r91DetailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{{"vulns": []map[string]any{{"id": "OSV-R91-17"}}}},
			})
			return
		}
		r91DetailGets.Add(1)
		fixed := "3.0.0~rc1"
		if r91FixDetail.Load() {
			fixed = "3.0.0"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "OSV-R91-17", "summary": "semver boundary test",
			"affected": []map[string]any{{
				"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
				"ranges":  []map[string]any{{"type": "SEMVER", "events": []map[string]any{{"introduced": "0"}, {"fixed": fixed}}}},
			}},
		})
	}))
	defer r91DetailSrv.Close()
	r91DetailClient := NewOSVClient(r91DetailSrv.URL, r91DetailSrv.Client())
	r91DetailPkgs := []models.PackageInfo{{Name: "widget", Version: "4.0.0", Ecosystem: "Debian:12"}}
	_, r91Rep17a, err := r91DetailClient.QueryBatchReport(context.Background(), r91DetailPkgs)
	if err != nil || !r91Rep17a.Incomplete() {
		t.Fatalf("R91 #17 first detail query = (rep=%+v err=%v), want Incomplete=true", r91Rep17a, err)
	}
	// R91 #18 triage on the malformed detail must emit warning and avoid asserting confirmed vulnerability.
	r91Triage18 := NewTriageEngine(TriageOptions{OSV: r91DetailClient})
	r91Resp18, err := r91Triage18.Evaluate(context.Background(), models.TriageRequest{CVEID: "OSV-R91-17"}, []TriageHostInput{{
		Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r91-18", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{OS: "linux", Distro: "debian", DistroVersion: "12", Arch: "amd64"},
			Packages: []models.PackageInfo{{Name: "widget", Version: "4.0.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
		}},
	}})
	if err != nil || len(r91Resp18.Warnings) == 0 || len(r91Resp18.Hosts) != 1 || r91Resp18.Hosts[0].Verdict == models.VerdictNotAffected || strings.Contains(strings.ToLower(strings.Join(r91Resp18.Hosts[0].Reasons, " ")), "vulnerable package") {
		t.Fatalf("R91 #18 malformed OSV triage = (resp=%+v err=%v), want warning + inconclusive non-not_affected reason", r91Resp18, err)
	}
	r91FixDetail.Store(true)
	beforeGets := r91DetailGets.Load()
	_, r91Rep17b, err := r91DetailClient.QueryBatchReport(context.Background(), r91DetailPkgs)
	if err != nil || r91Rep17b.Incomplete() || r91DetailGets.Load() <= beforeGets {
		t.Fatalf("R91 #17 malformed detail stayed cached after server fix: rep=%+v err=%v gets=%d->%d", r91Rep17b, err, beforeGets, r91DetailGets.Load())
	}

	// R91 #19: Offline SEMVER range with introduced=2.0.0 and fixed=* against 1.0.0 must be incomplete.
	r91StarBundle := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "OSV-R91-19", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "2.0.0", Fixed: "*"}},
	}}}
	_, r91Rep19, err := r91StarBundle.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
	if err != nil || !r91Rep19.Incomplete() || len(r91Rep19.IncompleteKeys) == 0 {
		t.Fatalf("R91 #19 wildcard fixed boundary = (rep=%+v err=%v), want Incomplete=true", r91Rep19, err)
	}
	// R92 #3: Active amd64 suppressions must not transfer across architectures to arm64 package or toxic findings (1.0 and 1.1).
	r92SupPrev := make(map[string]models.Finding, len(r88ToxPrev))
	var r92Sups []models.Suppression
	r92SupFPs := make(map[string]struct{}, len(r88ToxPrev))
	for fp, f := range r88ToxPrev {
		f.Status = models.FindingStatusSuppressed
		f.Suppression = &models.Suppression{ID: "sup-r92-3-" + f.RuleID, Fingerprint: fp, HostID: r85DebHost.ID}
		r92SupPrev[fp] = f
		r92SupFPs[fp] = struct{}{}
		r92Sups = append(r92Sups, *f.Suppression)
	}
	for _, ver := range []string{"1.0", "1.1"} {
		fArm := makeR88ToxicFacts(nowHyb.Add(time.Minute), ver, 200)
		fArm.Host.Arch = "arm64"
		fArm.Packages = []models.PackageInfo{{Name: "nginx", Version: ver, Arch: "arm64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		hArm := r85DebHost
		hArm.Arch = "arm64"
		resArm := New(r88ToxB1).AnalyzeWithOptions(context.Background(), "ws", hArm, models.Snapshot{ID: "s-r92-3-" + ver, HostID: hArm.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fArm}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&resArm, fArm, r92SupPrev, CarryForwardOptions{
			Host: hArm, OSVFailed: resArm.OSVFailed, OSVEvaluated: resArm.OSVEvaluated, OSVUnavailable: resArm.OSVUnavailable,
			ApplySuppressions: true, SuppressionNow: nowHyb.Add(time.Minute), Suppressions: r92Sups, ReferenceNow: nowHyb.Add(time.Minute),
		})
		var openPkg, openTox int
		for _, f := range resArm.Findings {
			if f.RuleID != RuleCVEPackage && f.RuleID != RuleToxicPublicService {
				continue
			}
			if _, reused := r92SupFPs[f.Fingerprint]; reused || f.Status == models.FindingStatusSuppressed {
				t.Fatalf("R92 #3 ver=%s arm64 %s inherited active amd64 suppression: %+v", ver, f.RuleID, f)
			}
			if f.RuleID == RuleCVEPackage {
				openPkg++
			} else {
				openTox++
			}
		}
		if openPkg != 1 || openTox != 1 {
			t.Fatalf("R92 #3 ver=%s expected 1 open pkg and 1 open toxic finding, got pkg=%d tox=%d", ver, openPkg, openTox)
		}
	}

	// R92 #5: Paginated ECOSYSTEM fix revision (2.0-1 -> 3.0-1) must invalidate carried fix proof on unchanged 1.0-1 and upgraded 1.1-1.
	r92PagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{
				"next_page_token": "page-2",
				"vulns": []map[string]any{{
					"id": "RHSA-R91-3", "summary": "revised fix 3.0-1",
					"database_specific": map[string]any{"severity": "HIGH"},
					"affected": []map[string]any{{
						"package": map[string]any{"name": "Widget", "ecosystem": "Red Hat:9"},
						"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "3.0-1"}}}},
					}},
				}},
			}},
		})
	}))
	defer r92PagSrv.Close()
	r92PagClient := NewOSVClient(r92PagSrv.URL, r92PagSrv.Client())
	for _, ver := range []string{"1.0-1", "1.1-1"} {
		fPag := r91CompF
		fPag.Packages = []models.PackageInfo{{Name: "Widget", Version: ver, Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}}
		resPag := New(r92PagClient).AnalyzeWithOptions(context.Background(), "ws", r88RpmKernHost, models.Snapshot{ID: "s-r92-5-" + ver, HostID: r88RpmKernHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: fPag}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
		CarryForwardUnverifiedFindingsWithOptions(&resPag, fPag, r91CompPrev, CarryForwardOptions{
			Host: r88RpmKernHost, OSVFailed: resPag.OSVFailed, OSVEvaluated: resPag.OSVEvaluated, OSVUnavailable: resPag.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
		})
		for _, f := range resPag.Findings {
			if f.RuleID == RuleCVEPackage {
				if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["advisory_fixes"] != nil || f.Evidence["fix_available"] != nil {
					t.Fatalf("R92 #5 ver=%s paginated revision retained stale fix proof: %+v", ver, f.Evidence)
				}
			}
		}
	}

	// R92 #7: ECOSYSTEM invalid sentinels (fixed="*" and fixed="0") must report incomplete on both Red Hat:9 and Debian:12 and skip caching.
	for _, eco := range []string{"Red Hat:9", "Debian:12"} {
		for _, badFix := range []string{"*", "0"} {
			bBad := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
				ID: "OSV-R92-7", Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "widget", Ecosystem: eco, RangeType: "ECOSYSTEM", Introduced: "0", Fixed: badFix}},
			}}}
			_, repBad, err := bBad.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: eco}})
			if err != nil || !repBad.Incomplete() {
				t.Fatalf("R92 #7 offline %s fixed=%q = (rep=%+v err=%v), want Incomplete=true", eco, badFix, repBad, err)
			}
		}
	}
	var r92SentGets atomic.Int32
	var r92SentFixed atomic.Bool
	r92SentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/querybatch") {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{"vulns": []map[string]any{{"id": "OSV-R92-7D"}}}}})
			return
		}
		r92SentGets.Add(1)
		fx := "*"
		if r92SentFixed.Load() {
			fx = "2.0.0"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "OSV-R92-7D", "summary": "sentinel test",
			"affected": []map[string]any{{
				"package": map[string]any{"name": "widget", "ecosystem": "Debian:12"},
				"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": fx}}}},
			}},
		})
	}))
	defer r92SentSrv.Close()
	r92SentClient := NewOSVClient(r92SentSrv.URL, r92SentSrv.Client())
	_, r92SRep1, err := r92SentClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
	if err != nil || !r92SRep1.Incomplete() {
		t.Fatalf("R92 #7 detail fixed=* = (rep=%+v err=%v), want Incomplete=true", r92SRep1, err)
	}
	r92SentFixed.Store(true)
	_, r92SRep2, err := r92SentClient.QueryBatchReport(context.Background(), []models.PackageInfo{{Name: "widget", Version: "1.0.0", Ecosystem: "Debian:12"}})
	if err != nil || r92SRep2.Incomplete() || r92SentGets.Load() < 2 {
		t.Fatalf("R92 #7 malformed sentinel stayed cached: rep=%+v err=%v gets=%d", r92SRep2, err, r92SentGets.Load())
	}

	// R92 #8: Bare Red Hat ecosystem on RHEL 9.4 must qualify to Red Hat:9 and ignore Red Hat:8 advisories in analysis, carry-forward, and triage.
	r92Rhel9Host := models.Host{ID: "h-r92-rhel9", Hostname: "rhel9", OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"}
	r92BareRhelFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{OS: "linux", Distro: "rhel", DistroVersion: "9.4", Arch: "x86_64"},
		Packages: []models.PackageInfo{{Name: "Widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat", Manager: "rpm"}},
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: nowHyb, CoverageVersion: models.CurrentCoverageVersion},
		},
	}
	r92Rhel8B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R92-8", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:8", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r92Res8 := New(r92Rhel8B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	for _, f := range r92Res8.Findings {
		if f.RuleID == RuleCVEPackage {
			t.Fatalf("R92 #8 Red Hat:8 advisory matched bare Red Hat on RHEL 9.4: %+v", f)
		}
	}
	freshTriageNow := time.Now().UTC()
	r92TriageReports := map[string]models.CollectorReport{
		"host":     {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
		"packages": {Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: freshTriageNow, CoverageVersion: models.CurrentCoverageVersion},
	}
	r92Tr8, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92Rhel8B}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R92-8"}, []TriageHostInput{{
		Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r92-8t", HostID: r92Rhel9Host.ID, Facts: models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: r92BareRhelFacts.Packages, CollectorReports: r92TriageReports,
		}},
	}})
	if err != nil || len(r92Tr8.Hosts) != 1 || r92Tr8.Hosts[0].Verdict != models.VerdictNotAffected {
		t.Fatalf("R92 #8 triage matched Red Hat:8 advisory on RHEL 9.4: resp=%+v err=%v", r92Tr8, err)
	}
	r92Rhel9B := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R92-9", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"}},
	}}}
	r92Rhel8NarrowB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R92-9", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Widget", Ecosystem: "Red Hat:8", Introduced: "0", Fixed: "1.0-1"}},
	}}}
	r92Res9a := New(r92Rhel9B).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8a", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb, CollectedAt: nowHyb, Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb})
	r92Prev9 := make(map[string]models.Finding, 1)
	for _, f := range r92Res9a.Findings {
		if f.RuleID == RuleCVEPackage {
			r92Prev9[f.Fingerprint] = f
		}
	}
	r92Res9b := New(r92Rhel8NarrowB).AnalyzeWithOptions(context.Background(), "ws", r92Rhel9Host, models.Snapshot{ID: "s-r92-8b", HostID: r92Rhel9Host.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r92BareRhelFacts}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r92Res9b, r92BareRhelFacts, r92Prev9, CarryForwardOptions{
		Host: r92Rhel9Host, OSVFailed: r92Res9b.OSVFailed, OSVEvaluated: r92Res9b.OSVEvaluated, OSVUnavailable: r92Res9b.OSVUnavailable, ReferenceNow: nowHyb.Add(time.Minute),
	})
	r92Kept9 := false
	for _, f := range r92Res9b.Findings {
		if f.RuleID == RuleCVEPackage {
			r92Kept9 = true
		}
	}
	if !r92Kept9 {
		t.Fatalf("R92 #8 revising Red Hat:9 advisory to Red Hat:8 dropped unchanged RHEL 9.4 finding")
	}

	// R92 #9: RPM bundle/triage/OSV matching must preserve exact case (Widget vs widget).
	r92CaseB := (&OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "RHSA-R92-CASE", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{
			{Name: "Widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "2.0-1"},
			{Name: "widget", Ecosystem: "Red Hat:9", Introduced: "0", Fixed: "1.0-1"},
		},
	}}}).Indexed()
	r92LowerRpmPkg := models.PackageInfo{Name: "widget", Version: "1.0-1", Arch: "x86_64", Ecosystem: "Red Hat:9", Manager: "rpm"}
	r92CaseOut, _, err := r92CaseB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{r92LowerRpmPkg})
	if err != nil || len(r92CaseOut["widget@1.0-1"]) != 0 {
		t.Fatalf("R92 #9 lowercase widget@1.0-1 matched uppercase Widget bounds: out=%+v err=%v", r92CaseOut, err)
	}
	r92TrCase, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92CaseB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "RHSA-R92-CASE"}, []TriageHostInput{{
		Host: r92Rhel9Host, Snapshot: &models.Snapshot{ID: "s-r92-9t", HostID: r92Rhel9Host.ID, Facts: models.SnapshotFacts{
			Host: r92BareRhelFacts.Host, Packages: []models.PackageInfo{r92LowerRpmPkg}, CollectorReports: r92TriageReports,
		}},
	}})
	if err != nil || len(r92TrCase.Hosts) != 1 || r92TrCase.Hosts[0].Verdict != models.VerdictNotAffected {
		t.Fatalf("R92 #9 triage conflated Widget and widget on Red Hat:9: resp=%+v err=%v", r92TrCase, err)
	}

	// R92 #12: Missing snapshot and partial packages collector must yield VerdictUnknown, Summary.NotAffected=0, and warnings.
	r92NginxB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R92-12", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0"}},
	}}}
	r92Tr12 := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92NginxB})
	r92Resp12a, err := r92Tr12.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-12"}, []TriageHostInput{{Host: r85DebHost}})
	if err != nil || r92Resp12a.Hosts[0].Verdict != models.VerdictUnknown || r92Resp12a.Summary.NotAffected != 0 || r92Resp12a.Summary.Unknown != 1 || len(r92Resp12a.Warnings) == 0 {
		t.Fatalf("R92 #12 nil snapshot triage = (resp=%+v err=%v), want unknown/summary.Unknown=1/warning", r92Resp12a, err)
	}
	r92PartialSnap := &models.Snapshot{ID: "s-r92-12p", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
		Host: r85DebFacts.Host,
		CollectorReports: map[string]models.CollectorReport{
			"packages": {Status: models.CollectorStatusPartial, Authoritative: false, CollectedAt: nowHyb},
		},
	}}
	r92Resp12b, err := r92Tr12.Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-12"}, []TriageHostInput{{Host: r85DebHost, Snapshot: r92PartialSnap}})
	if err != nil || r92Resp12b.Hosts[0].Verdict != models.VerdictUnknown || r92Resp12b.Summary.NotAffected != 0 || r92Resp12b.Summary.Unknown != 1 || len(r92Resp12b.Warnings) == 0 {
		t.Fatalf("R92 #12 partial packages triage = (resp=%+v err=%v), want unknown/summary.Unknown=1/warning", r92Resp12b, err)
	}

	// R92 #13: Inconclusive-only triage on exposed nginx@4.0.0 must yield VerdictUnknown with no public_unblocked amplifier and no "no patch available" remediation.
	r92BadSemB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R92-13", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", RangeType: "SEMVER", Introduced: "0", Fixed: "3.0.0~rc1"}},
	}}}
	r92ExpF13 := makeR88ToxicFacts(nowHyb, "4.0.0", 120)
	r92Resp13, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92BadSemB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-13"}, []TriageHostInput{{
		Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-13", HostID: r85DebHost.ID, Facts: r92ExpF13},
	}})
	if err != nil || len(r92Resp13.Warnings) == 0 || r92Resp13.Hosts[0].Verdict != models.VerdictUnknown ||
		len(r92Resp13.Hosts[0].Amplifiers) != 0 || strings.Contains(strings.ToLower(r92Resp13.Hosts[0].Remediation), "no distribution patch") {
		t.Fatalf("R92 #13 inconclusive exposed triage = (resp=%+v err=%v), want unknown/no amplifiers/no false patch claim", r92Resp13, err)
	}

	// R92 #14: Unsupported named ecosystem (NuGet) must be inconclusive in bundle and triage (never silent patched).
	r92NugetB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "GHSA-R92-14", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "Newtonsoft.Json", Ecosystem: "NuGet", RangeType: "ECOSYSTEM", Introduced: "0", Fixed: "1.0.0"}},
	}}}
	_, r92NuRep, err := r92NugetB.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "Newtonsoft.Json", Version: "1.0.0-1", Ecosystem: "NuGet"}})
	if err != nil || !r92NuRep.Incomplete() {
		t.Fatalf("R92 #14 NuGet bundle evaluation = (rep=%+v err=%v), want Incomplete=true", r92NuRep, err)
	}
	r92NuResp, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92NugetB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "GHSA-R92-14"}, []TriageHostInput{{
		Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-14", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
			Host: r85DebFacts.Host, Packages: []models.PackageInfo{{Name: "Newtonsoft.Json", Version: "1.0.0-1", Ecosystem: "NuGet"}},
			CollectorReports: r90F1.CollectorReports,
		}},
	}})
	if err != nil || r92NuResp.Hosts[0].Verdict != models.VerdictUnknown || len(r92NuResp.Warnings) == 0 {
		t.Fatalf("R92 #14 NuGet triage = (resp=%+v err=%v), want VerdictUnknown + warning", r92NuResp, err)
	}

	// R92 #15: Malformed offline intervals (empty explicit version, introduced>fixed, fixed+last_affected) must report Incomplete=true.
	for _, tc := range []struct {
		name string
		aff  models.AdvisoryAffectedPackage
	}{
		{"empty_explicit_version", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Versions: []string{""}}},
		{"inverted_introduced_fixed", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Introduced: "3.0.0", Fixed: "2.0.0"}},
		{"both_fixed_and_last_affected", models.AdvisoryAffectedPackage{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", Fixed: "2.0.0", LastAffected: "1.0.0"}},
	} {
		bMalf := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
			ID: "DSA-R92-15-" + tc.name, Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{tc.aff},
		}}}
		_, repMalf, err := bMalf.QueryBatchOSVReport(context.Background(), []models.PackageInfo{{Name: "nginx", Version: "1.0.1", Ecosystem: "Debian:12"}})
		if err != nil || !repMalf.Incomplete() {
			t.Fatalf("R92 #15 %s = (rep=%+v err=%v), want Incomplete=true", tc.name, repMalf, err)
		}
	}

	// R92 #16: Non-string comparator fields in JSON-shaped advisory_fixes must be rejected by kernelReplacementSatisfiesPriorFix.
	for _, badComp := range []any{[]any{"semver"}, true} {
		fBadComp := models.Finding{
			RuleID: RuleCVEPackage, CVEIDs: []string{"CVE-2026-9216"},
			Evidence: map[string]any{
				"advisory_fixes": []any{map[string]any{
					"advisory_id": "CVE-2026-9216", "ecosystem": "Red Hat:9", "package_name": "widget",
					"required_fixed_version": "2.0.0", "comparator": badComp,
				}},
			},
		}
		if kernelReplacementSatisfiesPriorFix(fBadComp, "CVE-2026-9216", []models.PackageInfo{{Version: "2.0.0-1"}}, "Red Hat:9") {
			t.Fatalf("R92 #16 non-string comparator %#v downgraded to native comparison", badComp)
		}
	}

	// R92 #18: Invalidating fix proof must also clear stale fix_available and definitive remediation.
	r92NoFixB := &OfflineBundle{GeneratedAt: nowHyb.Add(time.Minute), Advisories: []models.TriageAdvisory{{
		ID: "CVE-2026-9100", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: r89Signed27.Name, Ecosystem: "Debian:12", Introduced: "0"}},
	}}}
	r92NoFixRes := New(r92NoFixB).AnalyzeWithOptions(context.Background(), "ws", r83DebHost, models.Snapshot{ID: "s-r92-18", HostID: r83DebHost.ID, CreatedAt: nowHyb.Add(time.Minute), CollectedAt: nowHyb.Add(time.Minute), Facts: r90RevFacts2}, nil, models.Policy{EnableOSV: true}, nil, AnalyzeOptions{ReferenceNow: nowHyb.Add(time.Minute)})
	CarryForwardUnverifiedFindingsWithOptions(&r92NoFixRes, r90RevFacts2, r90RevPrev, CarryForwardOptions{
		Host: r83DebHost, OSVFailed: r92NoFixRes.OSVFailed, OSVEvaluated: r92NoFixRes.OSVEvaluated, OSVUnavailable: r92NoFixRes.OSVUnavailable,
		KernelQuerySucceeded: r92NoFixRes.KernelQuerySucceeded, ReferenceNow: nowHyb.Add(time.Minute),
	})
	for _, f := range r92NoFixRes.Findings {
		if f.RuleID == RuleCVEPackage && f.Evidence["package"] == r89Signed27.Name {
			if f.Evidence["fix_status"] != "unknown" || f.Evidence["fixed_version"] != nil || f.Evidence["fix_available"] != nil || f.RemediationCmd != "" {
				t.Fatalf("R92 #18 invalidated fix proof retained stale fix_available/remediation: ev=%+v cmd=%q", f.Evidence, f.RemediationCmd)
			}
		}
	}

	// R92 #19: Inclusive last_affected must not be exposed as FixedVersion or "already patched (>= 1.0.0)".
	r92LastAffB := &OfflineBundle{GeneratedAt: nowHyb, Advisories: []models.TriageAdvisory{{
		ID: "DSA-R92-19", Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "nginx", Ecosystem: "Debian:12", Introduced: "0", LastAffected: "1.0.0"}},
	}}}
	r92Resp19, err := NewTriageEngine(TriageOptions{OfflineOnly: true, OfflineBundle: r92LastAffB}).Evaluate(context.Background(), models.TriageRequest{CVEID: "DSA-R92-19"}, []TriageHostInput{{
		Host: r85DebHost, Snapshot: &models.Snapshot{ID: "s-r92-19", HostID: r85DebHost.ID, Facts: models.SnapshotFacts{
			Host: r85DebFacts.Host, Packages: []models.PackageInfo{{Name: "nginx", Version: "1.0.1", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}},
			CollectorReports: r92TriageReports,
		}},
	}})
	if err != nil || len(r92Resp19.Hosts) != 1 || r92Resp19.Hosts[0].Verdict != models.VerdictNotAffected ||
		len(r92Resp19.Hosts[0].MatchedAssets) != 1 || r92Resp19.Hosts[0].MatchedAssets[0].FixedVersion != "" ||
		!strings.Contains(strings.Join(r92Resp19.Hosts[0].Reasons, " "), "newer than the last affected version") {
		t.Fatalf("R92 #19 last_affected triage = (resp=%+v err=%v), want empty FixedVersion + newer than last affected", r92Resp19, err)
	}
}
