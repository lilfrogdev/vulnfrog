package compliance

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func testInt(value int) *int { return &value }

func testFindings() []models.Finding {
	suppression := &models.Suppression{ID: "sup-1", Reason: "Compensating firewall at edge"}
	findings := []models.Finding{
		{
			ID: "f-kev-overdue", HostID: "h-db", Fingerprint: "AAAA0001BBBB",
			RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Known exploited package vulnerability",
			Description: "A KEV package is installed.", Remediation: "Upgrade the package.",
			Controls: []string{"RA-5", "SI-2"}, CVEIDs: []string{"CVE-2026-0001"},
			FirstSeenAt: testNow.Add(-20 * 24 * time.Hour),
		},
		{
			ID: "f-overdue", HostID: "h-db", Fingerprint: "AAAA0002BBBB",
			RuleID: analyzer.RuleComplianceEmptyPassword, Category: models.CategoryCompliance, Severity: models.SeverityCritical,
			Status: models.FindingStatusOpen, Title: "Accounts with empty passwords are present",
			Description: "Empty password hashes exist.", Remediation: "Lock or set passwords.",
			Controls: []string{"IA-5"}, FirstSeenAt: testNow.Add(-40 * 24 * time.Hour),
		},
		{
			ID: "f-due-soon", HostID: "h-db", Fingerprint: "AAAA0003BBBB",
			RuleID: analyzer.RuleComplianceAuditdInactive, Category: models.CategoryCompliance, Severity: models.SeverityMedium,
			Status: models.FindingStatusOpen, Title: "Audit \"rules\", missing\nincomplete",
			Description: "auditd is inactive.", Remediation: "Install auditd, load rules\nand reload.",
			Controls: []string{"AU-2", "AU-12"}, FirstSeenAt: testNow.Add(-85 * 24 * time.Hour),
		},
		{
			ID: "f-on-track", HostID: "h-db", Fingerprint: "AAAA0004BBBB",
			RuleID: analyzer.RuleComplianceTimeSyncMissing, Category: models.CategoryCompliance, Severity: models.SeverityLow,
			Status: models.FindingStatusOpen, Title: "Time synchronization inactive",
			Description: "Clock is not synchronized.", Remediation: "Enable chrony.",
			Controls: []string{"AU-8"}, FirstSeenAt: testNow.Add(-10 * 24 * time.Hour),
		},
		{
			ID: "f-kev-urgent", HostID: "h-db", Fingerprint: "AAAA0005BBBB",
			RuleID: analyzer.RuleTLSExpired, Category: models.CategoryTLS, Severity: models.SeverityHigh,
			Status: models.FindingStatusOpen, Title: "Expired TLS certificate",
			Description: "A certificate expired.", Remediation: "Renew the certificate.",
			Controls: []string{"SC-8", "SC-12"}, KEV: true,
			FirstSeenAt: testNow.Add(-2 * 24 * time.Hour),
		},
		{
			ID: "f-info", HostID: "h-legacy", Fingerprint: "AAAA0006BBBB",
			RuleID: analyzer.RuleComplianceMACDisabled, Category: models.CategoryCompliance, Severity: models.SeverityInfo,
			Status: models.FindingStatusOpen, Title: "Mandatory access control not enforcing",
			Description: "No MAC framework.", Remediation: "Enable SELinux.",
			Controls: []string{"AC-3", "CM-6"}, FirstSeenAt: testNow,
		},
		{
			ID: "f-suppressed", HostID: "h-db", Fingerprint: "AAAA0007BBBB",
			RuleID: analyzer.RuleFirewallInactive, Category: models.CategoryFirewall, Severity: models.SeverityHigh,
			Status: models.FindingStatusSuppressed, Title: "Firewall inactive",
			Description: "Firewall is inactive.", Remediation: "Enable the firewall.",
			Controls: []string{"SC-7", "CM-7"}, Suppression: suppression,
			FirstSeenAt: testNow.Add(-5 * 24 * time.Hour),
		},
		{
			ID: "f-resolved", HostID: "h-db", Fingerprint: "AAAA0008BBBB",
			RuleID: analyzer.RuleComplianceFIPSDisabled, Category: models.CategoryCompliance, Severity: models.SeverityMedium,
			Status: models.FindingStatusResolved, Title: "FIPS disabled",
			Description: "FIPS was disabled.", Remediation: "Enable FIPS mode.",
			Controls: []string{"SC-13"}, FirstSeenAt: testNow.Add(-100 * 24 * time.Hour),
		},
	}
	return findings
}

func testHosts() []models.Host {
	return []models.Host{
		{ID: "h-web", Hostname: "web-01", Status: models.HostStatusOnline, Distro: "ubuntu"},
		{ID: "h-db", Hostname: "db-01", Status: models.HostStatusDegraded, Distro: "rhel"},
		{ID: "h-legacy", Hostname: "Legacy-01", Status: models.HostStatusOffline},
	}
}

func testSnapshots() map[string]*models.Snapshot {
	return map[string]*models.Snapshot{
		"h-web": {
			ID: "s-web", HostID: "h-web",
			Facts: models.SnapshotFacts{Compliance: &models.CompliancePosture{
				FIPSEnabled: true, CryptoPolicy: "FIPS", AuditdActive: true, AuditRuleCount: 42,
				MACFramework: "selinux", MACMode: "enforcing",
				Sysctls:        models.SysctlHardening{ASLR: testInt(2)},
				TimeSyncActive: true, TimeSyncService: "chronyd", AutoUpdatesEnabled: true,
			}},
		},
		"h-db": {
			ID: "s-db", HostID: "h-db",
			Facts: models.SnapshotFacts{Compliance: &models.CompliancePosture{
				FIPSEnabled: false, AuditdActive: false,
				MACFramework: "apparmor", MACMode: "complain",
				Sysctls:        models.SysctlHardening{ASLR: testInt(1)},
				TimeSyncActive: false, AutoUpdatesEnabled: false,
			}},
		},
	}
}

func testPolicy() models.Policy {
	return models.Policy{ComplianceBaseline: models.BaselineFedRAMPModerate, FedRAMPMode: true}
}

func isKEV(cve string) bool { return cve == "CVE-2026-0001" }

func TestCanonicalCatalog(t *testing.T) {
	if len(CanonicalFamilies) != 7 {
		t.Fatalf("families = %d, want 7", len(CanonicalFamilies))
	}
	wantFamilies := []string{"AC", "AU", "CM", "IA", "RA", "SC", "SI"}
	count := 0
	for i, family := range CanonicalFamilies {
		if family.ID != wantFamilies[i] {
			t.Errorf("family %d = %q, want %q", i, family.ID, wantFamilies[i])
		}
		if family.Name == "" || len(family.Controls) == 0 {
			t.Errorf("family %s incomplete: %+v", family.ID, family)
		}
		count += len(family.Controls)
	}
	if count != 19 {
		t.Fatalf("tracked controls = %d, want 19", count)
	}
	if len(TrackedControls) != 19 {
		t.Fatalf("TrackedControls = %d, want 19", len(TrackedControls))
	}
}

func TestBuildSummaryMixedFleet(t *testing.T) {
	summary := BuildSummary(testHosts(), testSnapshots(), testFindings(), testPolicy(), testNow, isKEV)

	if summary.Baseline != models.BaselineFedRAMPModerate {
		t.Errorf("baseline = %q", summary.Baseline)
	}
	if !summary.FedRAMPMode {
		t.Error("fedramp mode not propagated")
	}
	if summary.TotalHosts != 3 {
		t.Errorf("total hosts = %d, want 3", summary.TotalHosts)
	}
	if !summary.GeneratedAt.Equal(testNow) {
		t.Errorf("generated at = %v, want %v", summary.GeneratedAt, testNow)
	}
	if len(summary.ControlFamilies) != 7 {
		t.Fatalf("families = %d, want 7", len(summary.ControlFamilies))
	}

	families := make(map[string]models.ComplianceControlFamilySummary, len(summary.ControlFamilies))
	for i, family := range summary.ControlFamilies {
		if family.Family != []string{"AC", "AU", "CM", "IA", "RA", "SC", "SI"}[i] {
			t.Errorf("family %d = %q out of canonical order", i, family.Family)
		}
		if family.Controls == nil {
			t.Errorf("family %s has nil controls", family.Family)
		}
		families[family.Family] = family
	}

	want := map[string]struct {
		open         int
		critical     int
		high         int
		medium       int
		low          int
		info         int
		status       string
		totalControl int
	}{
		"AC": {1, 0, 0, 0, 0, 1, "pass", 3},
		"AU": {2, 0, 0, 1, 1, 0, "warn", 3},
		"CM": {1, 0, 0, 0, 0, 1, "pass", 2},
		"IA": {1, 1, 0, 0, 0, 0, "fail", 3},
		"RA": {1, 0, 1, 0, 0, 0, "fail", 1},
		"SC": {1, 0, 1, 0, 0, 0, "fail", 5},
		"SI": {1, 0, 1, 0, 0, 0, "fail", 2},
	}
	for id, expected := range want {
		got := families[id]
		if got.OpenFindings != expected.open || got.Critical != expected.critical || got.High != expected.high ||
			got.Medium != expected.medium || got.Low != expected.low || got.Info != expected.info {
			t.Errorf("%s counts = open:%d crit:%d high:%d med:%d low:%d info:%d, want %+v",
				id, got.OpenFindings, got.Critical, got.High, got.Medium, got.Low, got.Info, expected)
		}
		if got.Status != expected.status {
			t.Errorf("%s status = %q, want %q", id, got.Status, expected.status)
		}
		if len(got.Controls) != expected.totalControl {
			t.Errorf("%s controls = %v, want %d entries", id, got.Controls, expected.totalControl)
		}
	}

	if summary.ControlPassRate != 58 {
		t.Errorf("control pass rate = %d, want 58", summary.ControlPassRate)
	}
	if summary.FleetFIPSReady != 1 {
		t.Errorf("fleet FIPS ready = %d, want 1", summary.FleetFIPSReady)
	}
	if summary.FleetAuditdReady != 1 {
		t.Errorf("fleet auditd ready = %d, want 1", summary.FleetAuditdReady)
	}

	sla := summary.SLA
	if sla.TotalOpen != 5 || sla.Overdue != 2 || sla.DueSoon != 1 || sla.OnTrack != 2 {
		t.Errorf("SLA = %+v, want total 5 overdue 2 due-soon 1 on-track 2", sla)
	}
	if sla.Overdue+sla.DueSoon+sla.OnTrack != sla.TotalOpen {
		t.Errorf("SLA partitions do not sum to total: %+v", sla)
	}
	if sla.KEVOpen != 2 {
		t.Errorf("KEV open = %d, want 2", sla.KEVOpen)
	}

	if summary.SLAItems == nil {
		t.Fatal("SLA items is nil")
	}
	wantOrder := []string{"f-kev-overdue", "f-overdue", "f-kev-urgent", "f-due-soon", "f-on-track"}
	if len(summary.SLAItems) != len(wantOrder) {
		t.Fatalf("SLA items = %d, want %d", len(summary.SLAItems), len(wantOrder))
	}
	for i, id := range wantOrder {
		if summary.SLAItems[i].FindingID != id {
			t.Errorf("SLA item %d = %q, want %q", i, summary.SLAItems[i].FindingID, id)
		}
		if summary.SLAItems[i].Controls == nil {
			t.Errorf("SLA item %d has nil controls", i)
		}
	}
	if summary.SLAItems[0].DaysRemaining != -5 {
		t.Errorf("first days remaining = %d, want -5", summary.SLAItems[0].DaysRemaining)
	}
	if summary.SLAItems[2].SLAStatus != models.SLAStatusKEVUrgent || summary.SLAItems[2].DaysRemaining != 13 {
		t.Errorf("KEV urgent item = %+v", summary.SLAItems[2])
	}
	if summary.SLAItems[0].POAMID != "POAM-AAAA0001" {
		t.Errorf("POAM id = %q", summary.SLAItems[0].POAMID)
	}

	if summary.HostMatrix == nil {
		t.Fatal("host matrix is nil")
	}
	if len(summary.HostMatrix) != 3 {
		t.Fatalf("host matrix rows = %d, want 3", len(summary.HostMatrix))
	}
	if summary.HostMatrix[0].Hostname != "db-01" || summary.HostMatrix[1].Hostname != "Legacy-01" || summary.HostMatrix[2].Hostname != "web-01" {
		t.Errorf("host matrix order = %q, %q, %q", summary.HostMatrix[0].Hostname, summary.HostMatrix[1].Hostname, summary.HostMatrix[2].Hostname)
	}
	db, legacy, web := summary.HostMatrix[0], summary.HostMatrix[1], summary.HostMatrix[2]
	if !web.Collected || web.PassCount != 6 || web.TotalChecks != 6 {
		t.Errorf("web row = %+v, want collected 6/6", web)
	}
	if !web.FIPSEnabled || web.MACMode != "enforcing" || web.ASLR == nil || *web.ASLR != 2 {
		t.Errorf("web posture not copied: %+v", web)
	}
	if !db.Collected || db.PassCount != 0 || db.TotalChecks != 6 || db.OpenFindings != 5 || db.OverdueFindings != 2 {
		t.Errorf("db row = %+v, want collected 0/6 open 5 overdue 2", db)
	}
	if legacy.Collected || legacy.TotalChecks != 6 || legacy.PassCount != 0 {
		t.Errorf("legacy row = %+v, want uncollected 0/6", legacy)
	}
	if legacy.MACFramework != "none" || legacy.MACMode != "disabled" {
		t.Errorf("legacy MAC defaults = %q/%q", legacy.MACFramework, legacy.MACMode)
	}
	if legacy.OpenFindings != 1 || legacy.OverdueFindings != 0 {
		t.Errorf("legacy findings = open:%d overdue:%d", legacy.OpenFindings, legacy.OverdueFindings)
	}

	if summary.ReadinessScore != 48 {
		t.Errorf("readiness = %d, want 48", summary.ReadinessScore)
	}
}

func TestBuildSummaryEmpty(t *testing.T) {
	summary := BuildSummary(nil, nil, nil, models.Policy{}, time.Time{}, nil)
	if summary.Baseline != models.BaselineStandard {
		t.Errorf("baseline = %q, want %q", summary.Baseline, models.BaselineStandard)
	}
	if summary.ControlFamilies == nil || summary.SLAItems == nil || summary.HostMatrix == nil {
		t.Fatal("empty summary contains nil slices")
	}
	if len(summary.ControlFamilies) != 7 {
		t.Errorf("families = %d, want 7", len(summary.ControlFamilies))
	}
	if summary.ReadinessScore != 0 || summary.ControlPassRate != 0 {
		t.Errorf("empty readiness/pass = %d/%d, want 0/0", summary.ReadinessScore, summary.ControlPassRate)
	}
	if summary.ObservedHosts != 0 || summary.TotalHosts != 0 || summary.CoveragePercent != 0 {
		t.Errorf("observed/total/coverage = %d/%d/%v, want 0/0/0", summary.ObservedHosts, summary.TotalHosts, summary.CoveragePercent)
	}
	if summary.UnknownControls != 19 || summary.NotApplicableControls != 0 {
		t.Errorf("unknown/na controls = %d/%d, want 19/0", summary.UnknownControls, summary.NotApplicableControls)
	}
	if summary.AssessmentStatus != models.AssessmentStatusInsufficientEvidence {
		t.Errorf("assessment status = %q, want %q", summary.AssessmentStatus, models.AssessmentStatusInsufficientEvidence)
	}
	for _, family := range summary.ControlFamilies {
		if family.Status != models.ControlOutcomeUnknown {
			t.Errorf("%s status = %q, want unknown", family.Family, family.Status)
		}
	}
	if summary.GeneratedAt.IsZero() {
		t.Error("generated at was not defaulted")
	}
}

func TestBuildSummaryUnscannedFleet(t *testing.T) {
	hosts := []models.Host{
		{ID: "h-a", Hostname: "a-01", Status: models.HostStatusAwaitingFirstSnapshot},
		{ID: "h-b", Hostname: "b-01", Status: models.HostStatusAwaitingFirstSnapshot},
	}
	summary := BuildSummary(hosts, nil, nil, testPolicy(), testNow, nil)

	if summary.ObservedHosts != 0 || summary.TotalHosts != 2 {
		t.Errorf("observed/total = %d/%d, want 0/2", summary.ObservedHosts, summary.TotalHosts)
	}
	if summary.ReadinessScore != 0 || summary.ControlPassRate != 0 {
		t.Errorf("readiness/pass = %d/%d, want 0/0", summary.ReadinessScore, summary.ControlPassRate)
	}
	if summary.AssessmentStatus != models.AssessmentStatusInsufficientEvidence {
		t.Errorf("assessment status = %q", summary.AssessmentStatus)
	}
	if summary.UnknownControls != len(TrackedControls) {
		t.Errorf("unknown controls = %d, want %d", summary.UnknownControls, len(TrackedControls))
	}
	for _, assessment := range summary.ControlAssessments {
		if assessment.Status != models.ControlOutcomeUnknown {
			t.Errorf("%s status = %q, want unknown", assessment.ControlID, assessment.Status)
		}
	}
}

func cleanCompliancePosture() *models.CompliancePosture {
	return &models.CompliancePosture{
		FIPSEnabled: true, CryptoPolicy: "FIPS", AuditdActive: true, AuditRuleCount: 42,
		MACFramework: "selinux", MACMode: "enforcing",
		Sysctls:        models.SysctlHardening{ASLR: testInt(2)},
		TimeSyncActive: true, TimeSyncService: "chronyd", AutoUpdatesEnabled: true,
	}
}

func completeCollectorReports() map[string]models.CollectorReport {
	reports := make(map[string]models.CollectorReport)
	for _, name := range []string{"compliance", "ssh", "firewall", "ports", "packages", "tls", "docker"} {
		reports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true}
	}
	return reports
}

func TestBuildSummaryCleanObservedFleet(t *testing.T) {
	hosts := []models.Host{{ID: "h-clean", Hostname: "db-01", Status: models.HostStatusOnline, Distro: "rhel"}}
	snapshots := map[string]*models.Snapshot{
		"h-clean": {
			ID: "s-clean", HostID: "h-clean",
			Facts: models.SnapshotFacts{
				Compliance:       cleanCompliancePosture(),
				CollectorReports: completeCollectorReports(),
			},
		},
	}
	summary := BuildSummary(hosts, snapshots, nil, testPolicy(), testNow, nil)

	if summary.ObservedHosts != 1 || summary.TotalHosts != 1 {
		t.Errorf("observed/total = %d/%d, want 1/1", summary.ObservedHosts, summary.TotalHosts)
	}
	if summary.CoveragePercent != 100 {
		t.Errorf("coverage = %v, want 100", summary.CoveragePercent)
	}
	if summary.ReadinessScore != 100 || summary.ControlPassRate != 100 {
		t.Errorf("readiness/pass = %d/%d, want 100/100", summary.ReadinessScore, summary.ControlPassRate)
	}
	if summary.AssessmentStatus != models.AssessmentStatusAssessed {
		t.Errorf("assessment status = %q, want assessed", summary.AssessmentStatus)
	}
	if summary.UnknownControls != 0 || summary.PassedControls != len(TrackedControls) || summary.FailedControls != 0 || summary.NotApplicableControls != 0 {
		t.Errorf("controls pass/fail/unknown/na = %d/%d/%d/%d, want %d/0/0/0",
			summary.PassedControls, summary.FailedControls, summary.UnknownControls, summary.NotApplicableControls, len(TrackedControls))
	}
}

func TestBuildSummaryPartialCollectorCoverage(t *testing.T) {
	hosts := []models.Host{{ID: "h-partial", Hostname: "db-01", Status: models.HostStatusOnline, Distro: "rhel"}}
	reports := completeCollectorReports()
	reports["packages"] = models.CollectorReport{Status: models.CollectorStatusUnavailable}
	reports["docker"] = models.CollectorReport{Status: models.CollectorStatusUnsupported}
	snapshots := map[string]*models.Snapshot{
		"h-partial": {
			ID: "s-partial", HostID: "h-partial",
			Facts: models.SnapshotFacts{
				Compliance:       cleanCompliancePosture(),
				CollectorReports: reports,
			},
		},
	}
	summary := BuildSummary(hosts, snapshots, nil, testPolicy(), testNow, nil)

	if summary.AssessmentStatus != models.AssessmentStatusPartialEvidence {
		t.Errorf("assessment status = %q, want partial_evidence", summary.AssessmentStatus)
	}
	if summary.UnknownControls != 2 {
		t.Errorf("unknown controls = %d, want 2", summary.UnknownControls)
	}
	if summary.NotApplicableControls != 1 {
		t.Errorf("not applicable controls = %d, want 1", summary.NotApplicableControls)
	}
	statuses := make(map[string]string, len(summary.ControlAssessments))
	for _, assessment := range summary.ControlAssessments {
		statuses[assessment.ControlID] = assessment.Status
	}
	for _, control := range []string{"RA-5", "SI-2"} {
		if statuses[control] != models.ControlOutcomeUnknown {
			t.Errorf("%s status = %q, want unknown", control, statuses[control])
		}
	}
	if statuses["SC-39"] != models.ControlOutcomeNotApplicable {
		t.Errorf("SC-39 status = %q, want not_applicable", statuses["SC-39"])
	}
}

func TestBuildSummaryRequiresFleetWideEvidence(t *testing.T) {
	hosts := []models.Host{
		{ID: "h-1", Hostname: "web-01", Status: models.HostStatusOnline, Distro: "ubuntu"},
		{ID: "h-2", Hostname: "db-01", Status: models.HostStatusOnline, Distro: "rhel"},
	}
	r1 := completeCollectorReports()
	r2 := completeCollectorReports()
	r2["packages"] = models.CollectorReport{Status: models.CollectorStatusUnavailable}
	r2["docker"] = models.CollectorReport{Status: models.CollectorStatusUnsupported}

	snapshots := map[string]*models.Snapshot{
		"h-1": {ID: "s-1", HostID: "h-1", Facts: models.SnapshotFacts{Compliance: cleanCompliancePosture(), CollectorReports: r1}},
		"h-2": {ID: "s-2", HostID: "h-2", Facts: models.SnapshotFacts{Compliance: cleanCompliancePosture(), CollectorReports: r2}},
	}

	summary := BuildSummary(hosts, snapshots, nil, testPolicy(), testNow, nil)
	if summary.AssessmentStatus != models.AssessmentStatusPartialEvidence {
		t.Fatalf("assessment status = %q, want partial_evidence", summary.AssessmentStatus)
	}
	statuses := make(map[string]string, len(summary.ControlAssessments))
	for _, a := range summary.ControlAssessments {
		statuses[a.ControlID] = a.Status
	}
	for _, control := range []string{"RA-5", "SI-2"} {
		if statuses[control] != models.ControlOutcomeUnknown {
			t.Errorf("%s status = %q, want unknown when one host lacks package evidence", control, statuses[control])
		}
	}
	if statuses["SC-39"] != models.ControlOutcomePass {
		t.Errorf("SC-39 status = %q, want pass when applicable hosts are complete and others unsupported", statuses["SC-39"])
	}

	findings := []models.Finding{{
		ID: "f-cve", HostID: "h-1", Fingerprint: "CVE0001",
		RuleID: analyzer.RuleCVEPackage, Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
		Controls: []string{"RA-5", "SI-2"}, FirstSeenAt: testNow,
	}}
	withViolation := BuildSummary(hosts, snapshots, findings, testPolicy(), testNow, nil)
	for _, a := range withViolation.ControlAssessments {
		if (a.ControlID == "RA-5" || a.ControlID == "SI-2") && a.Status != models.ControlOutcomeFail {
			t.Errorf("%s status = %q, want fail when known violation exists", a.ControlID, a.Status)
		}
	}
}

func TestFapolicydFindingPropagation(t *testing.T) {
	hosts := []models.Host{{
		ID: "h-rhel", Hostname: "rhel-01", Status: models.HostStatusOnline, OS: "linux", Distro: "rhel",
	}}
	snapshots := map[string]*models.Snapshot{
		"h-rhel": {
			ID: "s-rhel", HostID: "h-rhel",
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{OS: "linux", Distro: "rhel"},
				Compliance: &models.CompliancePosture{
					FIPSEnabled: true, AuditdActive: true,
					MACFramework: "selinux", MACMode: "enforcing",
					Sysctls:        models.SysctlHardening{ASLR: testInt(2)},
					TimeSyncActive: true, AutoUpdatesEnabled: true,
					FapolicydMode: "disabled", FapolicydIntegrity: "none",
				},
			},
		},
	}
	findings := []models.Finding{{
		ID: "f-fapolicyd", HostID: "h-rhel", Fingerprint: "FAPO0001BBBB",
		RuleID: analyzer.RuleComplianceFapolicydInactive, Category: models.CategoryCompliance,
		Severity: models.SeverityMedium, Status: models.FindingStatusOpen,
		Title:       "fapolicyd file access policy is inactive",
		Description: "fapolicyd is disabled.",
		Remediation: "Enable fapolicyd.",
		Controls:    []string{"CM-7(5)", "CM-7"},
		FirstSeenAt: testNow.Add(-24 * time.Hour),
	}}

	summary := BuildSummary(hosts, snapshots, findings, testPolicy(), testNow, nil)

	var cm *models.ComplianceControlFamilySummary
	for i := range summary.ControlFamilies {
		if summary.ControlFamilies[i].Family == "CM" {
			cm = &summary.ControlFamilies[i]
		}
	}
	if cm == nil {
		t.Fatal("CM family missing")
	}
	if cm.OpenFindings != 1 || cm.Medium != 1 || cm.Status != "warn" {
		t.Errorf("CM family = %+v, want 1 open medium warn", *cm)
	}
	hasEnhancement := false
	for _, control := range cm.Controls {
		if control == "CM-7(5)" {
			hasEnhancement = true
		}
	}
	if !hasEnhancement {
		t.Errorf("CM controls = %v, want CM-7(5)", cm.Controls)
	}

	if summary.ControlPassRate != 95 {
		t.Errorf("control pass rate = %d, want 95 (CM-7 failed)", summary.ControlPassRate)
	}

	rows := BuildPOAMRows(hosts, findings, testNow, nil)
	if len(rows) != 1 {
		t.Fatalf("POA&M rows = %d, want 1", len(rows))
	}
	var buf bytes.Buffer
	if err := RenderPOAMCSV(&buf, rows); err != nil {
		t.Fatalf("render csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("parse csv: err=%v rows=%d", err, len(records))
	}
	if records[1][1] != "CM-7(5); CM-7" {
		t.Errorf("POA&M controls = %q, want CM-7(5); CM-7", records[1][1])
	}

	data, err := RenderOSCALAssessmentResults(summary, hosts, findings, testNow)
	if err != nil {
		t.Fatalf("render oscal: %v", err)
	}
	if !strings.Contains(string(data), `"target-id": "cm-7.5_smt"`) {
		t.Errorf("OSCAL missing normalized enhancement target-id cm-7.5_smt")
	}

	row := summary.HostMatrix[0]
	if row.FapolicydMode != "disabled" || row.FapolicydIntegrity != "none" {
		t.Errorf("host matrix fapolicyd = %q/%q, want disabled/none", row.FapolicydMode, row.FapolicydIntegrity)
	}
}

func TestBuildPOAMRows(t *testing.T) {
	rows := BuildPOAMRows(testHosts(), testFindings(), testNow, isKEV)
	if len(rows) != 6 {
		t.Fatalf("rows = %d, want 6", len(rows))
	}

	var suppressed *models.ComplianceSLAItem
	for i := range rows {
		row := &rows[i]
		if row.FindingID == "f-info" || row.FindingID == "f-resolved" {
			t.Errorf("unexpected row %q", row.FindingID)
		}
		if row.Hostname == "" {
			t.Errorf("row %q has empty hostname", row.FindingID)
		}
		if row.Status == models.FindingStatusSuppressed {
			suppressed = row
		}
	}
	if suppressed == nil {
		t.Fatal("suppressed row missing")
	}
	if suppressed.DeviationNote != "Compensating firewall at edge" {
		t.Errorf("deviation note = %q", suppressed.DeviationNote)
	}
	if suppressed.KEV {
		t.Error("suppressed finding unexpectedly marked KEV")
	}

	wantOrder := []string{"f-kev-overdue", "f-overdue", "f-kev-urgent", "f-due-soon", "f-suppressed", "f-on-track"}
	for i, id := range wantOrder {
		if rows[i].FindingID != id {
			t.Errorf("row %d = %q, want %q", i, rows[i].FindingID, id)
		}
	}
}

func TestRenderPOAMCSV(t *testing.T) {
	rows := BuildPOAMRows(testHosts(), testFindings(), testNow, isKEV)
	var buf bytes.Buffer
	if err := RenderPOAMCSV(&buf, rows); err != nil {
		t.Fatalf("render: %v", err)
	}

	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	wantHeader := []string{
		"POA&M ID", "Controls", "Weakness Name", "Asset Identifier", "Severity",
		"KEV", "Original Detection Date", "Scheduled Completion Date", "SLA Status",
		"Status", "Remediation Plan", "Deviation Rationale",
	}
	if len(records) != len(rows)+1 {
		t.Fatalf("records = %d, want %d", len(records), len(rows)+1)
	}
	for i, column := range wantHeader {
		if records[0][i] != column {
			t.Errorf("header %d = %q, want %q", i, records[0][i], column)
		}
	}

	byPOAM := make(map[string][]string, len(records)-1)
	for _, record := range records[1:] {
		if len(record) != 12 {
			t.Fatalf("record has %d columns, want 12: %v", len(record), record)
		}
		byPOAM[record[0]] = record
		if !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(record[6]) ||
			!regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(record[7]) {
			t.Errorf("dates not formatted: %q %q", record[6], record[7])
		}
	}

	kev := byPOAM["POAM-AAAA0001"]
	if kev[5] != "Yes" {
		t.Errorf("KEV column = %q, want Yes", kev[5])
	}
	if kev[6] != "2026-11-17" || kev[7] != "2026-12-02" {
		t.Errorf("KEV dates = %q/%q", kev[6], kev[7])
	}

	escaped := byPOAM["POAM-AAAA0003"]
	if escaped[2] != "Audit \"rules\", missing\nincomplete" {
		t.Errorf("title did not round-trip: %q", escaped[2])
	}
	if escaped[10] != "Install auditd, load rules\nand reload." {
		t.Errorf("remediation did not round-trip: %q", escaped[10])
	}
	if !strings.Contains(buf.String(), `"Audit ""rules"", missing`) {
		t.Error("title was not quoted/escaped in raw CSV")
	}

	suppressed := byPOAM["POAM-AAAA0007"]
	if suppressed[11] != "Compensating firewall at edge" {
		t.Errorf("deviation rationale = %q", suppressed[11])
	}
	if suppressed[9] != string(models.FindingStatusSuppressed) {
		t.Errorf("status = %q", suppressed[9])
	}
	if suppressed[1] != "SC-7; CM-7" {
		t.Errorf("controls = %q", suppressed[1])
	}
}

func TestRenderOSCALAssessmentResults(t *testing.T) {
	summary := BuildSummary(testHosts(), testSnapshots(), testFindings(), testPolicy(), testNow, isKEV)
	data, err := RenderOSCALAssessmentResults(summary, testHosts(), testFindings(), testNow)
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	var doc struct {
		AssessmentResults struct {
			UUID     string `json:"uuid"`
			Metadata struct {
				Title        string `json:"title"`
				LastModified string `json:"last-modified"`
				Version      string `json:"version"`
				OSCALVersion string `json:"oscal-version"`
				Props        []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"props"`
			} `json:"metadata"`
			ImportAP struct {
				Href string `json:"href"`
			} `json:"import-ap"`
			Results []struct {
				UUID             string `json:"uuid"`
				Title            string `json:"title"`
				Start            string `json:"start"`
				End              string `json:"end"`
				ReviewedControls struct {
					ControlSelections []struct {
						IncludeControls []struct {
							ControlID string `json:"control-id"`
						} `json:"include-controls"`
					} `json:"control-selections"`
				} `json:"reviewed-controls"`
				Observations []struct {
					UUID      string   `json:"uuid"`
					Methods   []string `json:"methods"`
					Collected string   `json:"collected"`
					Props     []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"props"`
				} `json:"observations"`
				Findings []struct {
					UUID   string `json:"uuid"`
					Target struct {
						Type     string `json:"type"`
						TargetID string `json:"target-id"`
						Status   struct {
							State string `json:"state"`
						} `json:"status"`
					} `json:"target"`
					RelatedObservations []struct {
						ObservationUUID string `json:"observation-uuid"`
					} `json:"related-observations"`
					Props []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"props"`
				} `json:"findings"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	uuidPattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	ar := doc.AssessmentResults
	if ar.Metadata.OSCALVersion != "1.1.2" {
		t.Errorf("oscal-version = %q", ar.Metadata.OSCALVersion)
	}
	if ar.Metadata.Version != version.Version {
		t.Errorf("version = %q, want %q", ar.Metadata.Version, version.Version)
	}
	if ar.Metadata.LastModified != testNow.Format(time.RFC3339) {
		t.Errorf("last-modified = %q", ar.Metadata.LastModified)
	}
	if !uuidPattern.MatchString(ar.UUID) {
		t.Errorf("assessment uuid invalid: %q", ar.UUID)
	}
	if ar.ImportAP.Href != "#vulnfrog-conmon-plan" {
		t.Errorf("import-ap href = %q", ar.ImportAP.Href)
	}

	metaProps := make(map[string]string)
	for _, prop := range ar.Metadata.Props {
		metaProps[prop.Name] = prop.Value
	}
	if metaProps["baseline"] != models.BaselineFedRAMPModerate ||
		metaProps["fedramp-mode"] != "true" ||
		metaProps["readiness-score"] != "48" ||
		metaProps["control-pass-rate"] != "58" {
		t.Errorf("metadata props = %v", metaProps)
	}
	if metaProps["assessment-status"] != models.AssessmentStatusPartialEvidence ||
		metaProps["observed-hosts"] != "2" ||
		metaProps["total-hosts"] != "3" ||
		metaProps["coverage-percent"] != "66.7" ||
		metaProps["unknown-controls"] != "0" ||
		metaProps["not-applicable-controls"] != "0" {
		t.Errorf("assessment metadata props = %v", metaProps)
	}

	if len(ar.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(ar.Results))
	}
	result := ar.Results[0]
	if !uuidPattern.MatchString(result.UUID) {
		t.Errorf("result uuid invalid: %q", result.UUID)
	}
	if result.Start == "" || result.End == "" || result.Title == "" {
		t.Errorf("result missing required fields: %+v", result)
	}

	if len(result.ReviewedControls.ControlSelections) != 1 {
		t.Fatalf("control selections = %d", len(result.ReviewedControls.ControlSelections))
	}
	include := result.ReviewedControls.ControlSelections[0].IncludeControls
	if len(include) != 19 {
		t.Fatalf("included controls = %d, want 19", len(include))
	}
	reviewed := make(map[string]struct{}, len(include))
	for _, control := range include {
		if control.ControlID != strings.ToLower(control.ControlID) {
			t.Errorf("control id not lowercase: %q", control.ControlID)
		}
		reviewed[control.ControlID] = struct{}{}
	}
	for _, control := range TrackedControls {
		if _, ok := reviewed[strings.ToLower(control)]; !ok {
			t.Errorf("tracked control %q missing from reviewed-controls", control)
		}
	}

	if len(result.Observations) != 7 || len(result.Findings) != 7 {
		t.Fatalf("observations/findings = %d/%d, want 7/7", len(result.Observations), len(result.Findings))
	}

	observationIDs := make(map[string]struct{}, len(result.Observations))
	for _, observation := range result.Observations {
		if !uuidPattern.MatchString(observation.UUID) {
			t.Errorf("observation uuid invalid: %q", observation.UUID)
		}
		if len(observation.Methods) != 1 || observation.Methods[0] != "AUTOMATED" {
			t.Errorf("observation methods = %v", observation.Methods)
		}
		if observation.Collected != testNow.Format(time.RFC3339) {
			t.Errorf("collected = %q", observation.Collected)
		}
		observationIDs[observation.UUID] = struct{}{}
	}

	foundKEV := false
	for _, finding := range result.Findings {
		if !uuidPattern.MatchString(finding.UUID) {
			t.Errorf("finding uuid invalid: %q", finding.UUID)
		}
		if finding.Target.Type != "statement-id" || finding.Target.Status.State != "not-satisfied" {
			t.Errorf("finding target = %+v", finding.Target)
		}
		if !strings.HasSuffix(finding.Target.TargetID, "_smt") {
			t.Errorf("target id = %q", finding.Target.TargetID)
		}
		if len(finding.RelatedObservations) != 1 {
			t.Fatalf("related observations = %d", len(finding.RelatedObservations))
		}
		if _, ok := observationIDs[finding.RelatedObservations[0].ObservationUUID]; !ok {
			t.Errorf("related observation %q not in observations", finding.RelatedObservations[0].ObservationUUID)
		}
		props := make(map[string]string)
		for _, prop := range finding.Props {
			props[prop.Name] = prop.Value
		}
		if props["poam-id"] == "" || props["rule-id"] == "" || props["host"] == "" {
			t.Errorf("finding props incomplete: %v", props)
		}
		if props["poam-id"] == "POAM-AAAA0005" {
			foundKEV = props["kev"] == "true"
		}
	}
	if !foundKEV {
		t.Error("KEV finding prop not set")
	}
}

func TestRenderOSCALEmptyOmitsEmptyArrays(t *testing.T) {
	summary := BuildSummary(nil, nil, nil, models.DefaultPolicy(models.DefaultWorkspaceID), testNow, nil)
	data, err := RenderOSCALAssessmentResults(summary, nil, nil, testNow)
	if err != nil {
		t.Fatalf("render empty OSCAL: %v", err)
	}
	if strings.Contains(string(data), `"observations"`) || strings.Contains(string(data), `"findings"`) {
		t.Fatalf("empty OSCAL should omit empty observations/findings arrays:\n%s", string(data))
	}
}

func TestRenderPOAMCSVNeutralizesFormulas(t *testing.T) {
	var buf bytes.Buffer
	rows := []models.ComplianceSLAItem{{
		POAMID:        "POAM-12345678",
		Controls:      []string{"SC-7"},
		Title:         "=HYPERLINK(\"http://evil\")",
		Hostname:      "+prod-host",
		Severity:      models.SeverityHigh,
		FirstSeenAt:   testNow,
		SLADueAt:      testNow.Add(30 * 24 * time.Hour),
		SLAStatus:     models.SLAStatusOnTrack,
		Status:        models.FindingStatusSuppressed,
		Remediation:   "-disable formula",
		DeviationNote: "@accepted",
	}}
	if err := RenderPOAMCSV(&buf, rows); err != nil {
		t.Fatalf("render csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("parse csv: err=%v rows=%d", err, len(records))
	}
	for _, idx := range []int{2, 3, 10, 11} {
		if !strings.HasPrefix(records[1][idx], "'") {
			t.Errorf("column %d = %q, want formula prefix", idx, records[1][idx])
		}
	}
}

func TestSanitizeCSVCellInvisibleFormulaPrefixes(t *testing.T) {
	attacks := []string{
		`=HYPERLINK("http://evil","x")`,
		` =HYPERLINK("http://evil","x")`,
		"\u00a0=cmd|' /C calc'!A0",
		"\u200b+1+1",
		"\n=SUM(A1:A2)",
		"\ufeff=cmd",
		"=cmd",
		"+1+1",
		"-2+3",
		"@SUM(A1:A2)",
		"\t=cmd",
		"\r=cmd",
		"\v=cmd",
		"\f=cmd",
	}
	for _, attack := range attacks {
		got := sanitizeCSVCell(attack)
		if !strings.HasPrefix(got, "'") {
			t.Errorf("sanitizeCSVCell(%q) = %q, want formula prefix", attack, got)
			continue
		}
		if strings.TrimPrefix(got, "'") != attack {
			t.Errorf("sanitizeCSVCell(%q) mangled payload: %q", attack, got)
		}
	}

	for _, benign := range []string{"", "prod-host", "Audit rules", "CVE-2024-1234", "a=b"} {
		if got := sanitizeCSVCell(benign); got != benign {
			t.Errorf("sanitizeCSVCell(%q) = %q, want unchanged", benign, got)
		}
	}
}

func testVerifiedClosure() VerifiedClosure {
	return VerifiedClosure{
		CaseID:              "case-0001",
		HostID:              "h-db",
		Hostname:            "db-01",
		FindingID:           "f-resolved",
		Fingerprint:         "AAAA0008BBBB",
		RuleID:              analyzer.RuleComplianceFIPSDisabled,
		Title:               "FIPS disabled",
		Description:         "FIPS was re-enabled and verified.",
		Severity:            models.SeverityMedium,
		Controls:            []string{"SC-13"},
		FirstSeenAt:         testNow.Add(-100 * 24 * time.Hour),
		Remediation:         "Enable FIPS mode.",
		ChangeID:            "chg-0001",
		RepositoryRef:       "repo/main",
		ChangeRef:           "PR-42",
		CommitDigest:        "sha256:abc123",
		ArtifactDigest:      "sha256:def456",
		VerifiedAt:          testNow.Add(-2 * time.Hour),
		ProofID:             "proof-0001",
		ProofPayloadHash:    "sha256:" + strings.Repeat("a", 64),
		SigningKeyID:        strings.Repeat("b", 64),
		GovernanceEventID:   "gov-0001",
		GovernanceSeq:       7,
		GovernanceEntryHash: strings.Repeat("c", 64),
	}
}

func TestVerifiedClosureValidation(t *testing.T) {
	for name, mutate := range map[string]func(*VerifiedClosure){
		"case":      func(c *VerifiedClosure) { c.CaseID = " " },
		"proof":     func(c *VerifiedClosure) { c.ProofID = "" },
		"event":     func(c *VerifiedClosure) { c.GovernanceEventID = "" },
		"sequence":  func(c *VerifiedClosure) { c.GovernanceSeq = -1 },
		"time":      func(c *VerifiedClosure) { c.VerifiedAt = time.Time{} },
		"key":       func(c *VerifiedClosure) { c.SigningKeyID = strings.Repeat("g", 64) },
		"entry":     func(c *VerifiedClosure) { c.GovernanceEntryHash = strings.Repeat("a", 63) },
		"payload":   func(c *VerifiedClosure) { c.ProofPayloadHash = "sha256:" + strings.Repeat("z", 64) },
		"algorithm": func(c *VerifiedClosure) { c.ProofPayloadHash = "sha512:" + strings.Repeat("a", 64) },
	} {
		c := testVerifiedClosure()
		mutate(&c)
		if validVerifiedClosure(c) {
			t.Errorf("accepted invalid %s", name)
		}
	}
}

func TestVerifiedPackageClosure(t *testing.T) {
	c := testVerifiedClosure()
	c.ProofPayloadHash = strings.TrimPrefix(c.ProofPayloadHash, "sha256:")
	c.RuleID, c.Category = analyzer.RuleCVEPackage, models.CategoryCVE
	c.Controls, c.CVEIDs = nil, []string{"CVE-2026-0001"}
	rows := BuildPOAMRowsWithClosures(nil, nil, []VerifiedClosure{c}, testNow, isKEV)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	item := rows[0].Item
	if strings.Join(item.Controls, ",") != "RA-5,SI-2" || !item.KEV || !item.SLADueAt.Equal(c.FirstSeenAt.AddDate(0, 0, 15)) {
		t.Fatalf("unexpected package enrichment: %+v", item)
	}
}

func TestVerifiedClosureMissingDates(t *testing.T) {
	c := testVerifiedClosure()
	c.FirstSeenAt = time.Time{}
	rows := BuildPOAMRowsWithClosures(nil, nil, []VerifiedClosure{c}, testNow, nil)
	var buf bytes.Buffer
	if err := RenderPOAMCSVWithClosures(&buf, rows); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(records) != 2 || records[1][6] != "" || records[1][7] != "" {
		t.Fatalf("expected blank detection and SLA dates: %v, %v", records, err)
	}
}

func TestVerifiedClosureOSCALUniqueUUIDs(t *testing.T) {
	a := testVerifiedClosure()
	b, c := a, a
	b.FindingID = "another-finding"
	c.Fingerprint = "BBBB0009AAAA"
	data, err := BuildOSCALAssessmentResultsWithClosures(nil, nil, nil, []VerifiedClosure{a, b, c}, testPolicy(), testNow, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc oscalDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	result := doc.AssessmentResults.Results[0]
	if len(result.Observations) != 3 || len(result.Findings) != 3 {
		t.Fatal("expected three observations and findings")
	}
	seen := make(map[string]bool)
	for i, f := range result.Findings {
		obs := result.Observations[i].UUID
		if len(f.RelatedObservations) != 1 || f.RelatedObservations[0].ObservationUUID != obs {
			t.Errorf("incorrect observation reference for %s", f.UUID)
		}
		for _, id := range []string{obs, f.UUID} {
			if id == "" || seen[id] {
				t.Errorf("empty or repeated UUID %q", id)
			}
			seen[id] = true
		}
	}
}

func TestDefaultExportsExcludeResolved(t *testing.T) {
	rows := BuildPOAMRows(testHosts(), testFindings(), testNow, isKEV)
	for _, row := range rows {
		if row.FindingID == "f-resolved" || row.FindingID == "f-info" {
			t.Errorf("default POA&M unexpectedly includes %q", row.FindingID)
		}
	}
	var buf bytes.Buffer
	if err := RenderPOAMCSV(&buf, rows); err != nil {
		t.Fatalf("render csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records[0]) != 12 {
		t.Fatalf("default header columns = %d, want 12", len(records[0]))
	}

	data, err := BuildOSCALAssessmentResults(testHosts(), testSnapshots(), testFindings(), testPolicy(), testNow, isKEV)
	if err != nil {
		t.Fatalf("build oscal: %v", err)
	}
	output := string(data)
	if strings.Contains(output, OSCALVulnfrogNamespace) || strings.Contains(output, `"links"`) || strings.Contains(output, `"satisfied"`) {
		t.Errorf("default OSCAL unexpectedly contains closure extensions")
	}
	if strings.Contains(output, "AAAA0008") {
		t.Errorf("default OSCAL unexpectedly includes resolved finding")
	}
}

func TestBuildPOAMRowsWithClosures(t *testing.T) {
	closures := []VerifiedClosure{
		testVerifiedClosure(),
		func() VerifiedClosure {
			c := testVerifiedClosure()
			c.CaseID = "case-incomplete"
			c.ProofPayloadHash = ""
			return c
		}(),
		func() VerifiedClosure {
			c := testVerifiedClosure()
			c.CaseID = "case-no-seq"
			c.GovernanceSeq = 0
			return c
		}(),
	}

	rows := BuildPOAMRowsWithClosures(testHosts(), testFindings(), closures, testNow, isKEV)
	if len(rows) != 7 {
		t.Fatalf("rows = %d, want 7 (6 open + 1 verified)", len(rows))
	}
	openCount := 0
	for _, row := range rows {
		if row.CaseID == "" {
			openCount++
		}
	}
	if openCount != 6 {
		t.Errorf("open rows = %d, want 6", openCount)
	}

	verified := rows[6]
	if verified.CaseID != "case-0001" || verified.ChangeRef != "PR-42" ||
		verified.ProofPayloadHash != closures[0].ProofPayloadHash || verified.SigningKeyID != closures[0].SigningKeyID ||
		verified.GovernanceSeq != 7 || verified.GovernanceEntryHash != closures[0].GovernanceEntryHash {
		t.Errorf("closure metadata = %+v", verified)
	}
	if verified.VerifiedAt == nil || !verified.VerifiedAt.Equal(testVerifiedClosure().VerifiedAt) {
		t.Errorf("verified at = %v", verified.VerifiedAt)
	}
	item := verified.Item
	if item.Status != models.FindingStatus("verified") || item.SLAStatus != "verified" {
		t.Errorf("verified status = %q/%q", item.Status, item.SLAStatus)
	}
	if item.POAMID != "POAM-AAAA0008" {
		t.Errorf("verified POAM id = %q", item.POAMID)
	}
	if len(item.Controls) != 1 || item.Controls[0] != "SC-13" {
		t.Errorf("verified controls = %v", item.Controls)
	}
	for _, row := range rows[:6] {
		if row.VerifiedAt != nil || row.GovernanceSeq != 0 || row.ProofPayloadHash != "" {
			t.Errorf("open row unexpectedly has closure metadata: %+v", row)
		}
	}
}

func TestRenderPOAMCSVWithClosures(t *testing.T) {
	closure := testVerifiedClosure()
	closure.CaseID = "=cmd|' /C calc'!A0"
	closure.ChangeRef = "+PR-99"
	rows := BuildPOAMRowsWithClosures(testHosts(), testFindings(), []VerifiedClosure{closure}, testNow, isKEV)

	var buf bytes.Buffer
	if err := RenderPOAMCSVWithClosures(&buf, rows); err != nil {
		t.Fatalf("render csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	wantHeader := []string{
		"POA&M ID", "Controls", "Weakness Name", "Asset Identifier", "Severity",
		"KEV", "Original Detection Date", "Scheduled Completion Date", "SLA Status",
		"Status", "Remediation Plan", "Deviation Rationale",
		"Case ID", "Change Reference", "Verification Timestamp",
		"Proof Payload Hash", "Signing Key ID", "Governance Sequence",
		"Governance Entry Hash",
	}
	if len(records) != len(rows)+1 {
		t.Fatalf("records = %d, want %d", len(records), len(rows)+1)
	}
	for i, column := range wantHeader {
		if records[0][i] != column {
			t.Errorf("header %d = %q, want %q", i, records[0][i], column)
		}
	}

	openRecord := records[1]
	if len(openRecord) != 19 {
		t.Fatalf("record columns = %d, want 19", len(openRecord))
	}
	if openRecord[12] != "" || openRecord[14] != "" || openRecord[17] != "" {
		t.Errorf("open row closure columns not empty: %v", openRecord[12:])
	}

	verifiedRecord := records[len(records)-1]
	if !strings.HasPrefix(verifiedRecord[12], "'") {
		t.Errorf("case id not formula-escaped: %q", verifiedRecord[12])
	}
	if !strings.HasPrefix(verifiedRecord[13], "'") {
		t.Errorf("change ref not formula-escaped: %q", verifiedRecord[13])
	}
	if verifiedRecord[14] != "2026-12-07T10:00:00Z" {
		t.Errorf("verification timestamp = %q", verifiedRecord[14])
	}
	if verifiedRecord[15] != closure.ProofPayloadHash || verifiedRecord[16] != closure.SigningKeyID {
		t.Errorf("proof columns = %q/%q", verifiedRecord[15], verifiedRecord[16])
	}
	if verifiedRecord[17] != "7" || verifiedRecord[18] != closure.GovernanceEntryHash {
		t.Errorf("governance columns = %q/%q", verifiedRecord[17], verifiedRecord[18])
	}
	if verifiedRecord[9] != "verified" || verifiedRecord[8] != "verified" {
		t.Errorf("verified status columns = %q/%q", verifiedRecord[8], verifiedRecord[9])
	}
}

func TestBuildOSCALAssessmentResultsWithClosures(t *testing.T) {
	closure := testVerifiedClosure()
	closure.ChangeRef = "PR-42"
	incomplete := testVerifiedClosure()
	incomplete.CaseID = "case-incomplete"
	incomplete.SigningKeyID = ""

	data, err := BuildOSCALAssessmentResultsWithClosures(
		testHosts(), testSnapshots(), testFindings(), []VerifiedClosure{closure, incomplete}, testPolicy(), testNow, isKEV,
	)
	if err != nil {
		t.Fatalf("build oscal: %v", err)
	}

	var doc struct {
		AssessmentResults struct {
			Metadata struct {
				OSCALVersion string `json:"oscal-version"`
			} `json:"metadata"`
			Results []struct {
				Observations []struct {
					UUID      string   `json:"uuid"`
					Methods   []string `json:"methods"`
					Collected string   `json:"collected"`
					Props     []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
						NS    string `json:"ns"`
					} `json:"props"`
					Links []struct {
						Href string `json:"href"`
						Rel  string `json:"rel"`
						Text string `json:"text"`
					} `json:"links"`
				} `json:"observations"`
				Findings []struct {
					UUID   string `json:"uuid"`
					Target struct {
						TargetID string `json:"target-id"`
						Status   struct {
							State string `json:"state"`
						} `json:"status"`
					} `json:"target"`
					RelatedObservations []struct {
						ObservationUUID string `json:"observation-uuid"`
					} `json:"related-observations"`
					Props []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
						NS    string `json:"ns"`
					} `json:"props"`
				} `json:"findings"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.AssessmentResults.Metadata.OSCALVersion != "1.1.2" {
		t.Errorf("oscal-version = %q", doc.AssessmentResults.Metadata.OSCALVersion)
	}
	result := doc.AssessmentResults.Results[0]
	if len(result.Observations) != 8 || len(result.Findings) != 8 {
		t.Fatalf("observations/findings = %d/%d, want 8/8", len(result.Observations), len(result.Findings))
	}

	closureObs := result.Observations[len(result.Observations)-1]
	if len(closureObs.Methods) != 2 || closureObs.Methods[0] != "EXAMINE" || closureObs.Methods[1] != "TEST" {
		t.Errorf("closure observation methods = %v", closureObs.Methods)
	}
	if closureObs.Collected != "2026-12-07T10:00:00Z" {
		t.Errorf("closure collected = %q", closureObs.Collected)
	}
	obsProps := make(map[string]string)
	for _, prop := range closureObs.Props {
		if prop.NS != OSCALVulnfrogNamespace {
			t.Errorf("prop %q ns = %q", prop.Name, prop.NS)
		}
		obsProps[prop.Name] = prop.Value
	}
	for _, name := range []string{
		"case-id", "change-id", "change-ref", "commit-digest", "artifact-digest",
		"verified-at", "proof-id", "proof-payload-hash", "signing-key-id",
		"governance-event-id", "governance-seq", "governance-entry-hash",
	} {
		if obsProps[name] == "" {
			t.Errorf("observation missing prop %q", name)
		}
	}
	if len(closureObs.Links) != 1 || closureObs.Links[0].Href != "vulnfrog://cases/case-0001/proofs" || closureObs.Links[0].Rel != "evidence" {
		t.Errorf("closure observation links = %+v", closureObs.Links)
	}

	closureFinding := result.Findings[len(result.Findings)-1]
	if closureFinding.Target.Status.State != "satisfied" {
		t.Errorf("closure finding state = %q, want satisfied", closureFinding.Target.Status.State)
	}
	if closureFinding.Target.TargetID != "sc-13_smt" {
		t.Errorf("closure finding target = %q", closureFinding.Target.TargetID)
	}
	if len(closureFinding.RelatedObservations) != 1 || closureFinding.RelatedObservations[0].ObservationUUID != closureObs.UUID {
		t.Errorf("closure finding related observations = %+v", closureFinding.RelatedObservations)
	}
	findingProps := make(map[string]string)
	for _, prop := range closureFinding.Props {
		if prop.NS != OSCALVulnfrogNamespace {
			t.Errorf("finding prop %q ns = %q", prop.Name, prop.NS)
		}
		findingProps[prop.Name] = prop.Value
	}
	for _, name := range []string{
		"case-id", "change-ref", "verified-at", "proof-payload-hash",
		"signing-key-id", "governance-seq", "governance-entry-hash",
	} {
		if findingProps[name] == "" {
			t.Errorf("finding missing prop %q", name)
		}
	}
	if strings.Contains(string(data), "case-incomplete") {
		t.Error("incomplete closure was emitted")
	}
}

func TestRenderPOAMCSVInvisibleFormulaPrefixesRoundTrip(t *testing.T) {
	hostname := "\u00a0=cmd|' /C calc'!A0"
	rows := []models.ComplianceSLAItem{{
		POAMID:        "=POAM-1",
		Controls:      []string{"+SC-7"},
		Title:         " =HYPERLINK(\"http://evil\",\"x\")",
		Hostname:      hostname,
		Severity:      models.SeverityHigh,
		FirstSeenAt:   testNow,
		SLADueAt:      testNow.Add(30 * 24 * time.Hour),
		SLAStatus:     models.SLAStatusOnTrack,
		Status:        models.FindingStatusOpen,
		Remediation:   "\u200b+1+1",
		DeviationNote: "\n=SUM(A1:A2)",
	}}
	var buf bytes.Buffer
	if err := RenderPOAMCSV(&buf, rows); err != nil {
		t.Fatalf("render csv: %v", err)
	}
	records, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil || len(records) != 2 {
		t.Fatalf("parse csv: err=%v rows=%d", err, len(records))
	}
	for _, idx := range []int{0, 1, 2, 3, 10, 11} {
		if !strings.HasPrefix(records[1][idx], "'") {
			t.Errorf("column %d = %q, want formula prefix", idx, records[1][idx])
		}
	}
	if strings.TrimPrefix(records[1][3], "'") != hostname {
		t.Errorf("hostname payload mangled: %q", records[1][3])
	}
}
