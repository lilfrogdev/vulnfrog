package compliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

// ControlFamily is a canonical NIST SP 800-53 Rev 5 control family.
type ControlFamily struct {
	ID       string
	Name     string
	Controls []string
}

// CanonicalFamilies lists the tracked control families in canonical order.
var CanonicalFamilies = []ControlFamily{
	{ID: "AC", Name: "Access Control", Controls: []string{"AC-2", "AC-3", "AC-6"}},
	{ID: "AU", Name: "Audit and Accountability", Controls: []string{"AU-2", "AU-8", "AU-12"}},
	{ID: "CM", Name: "Configuration Management", Controls: []string{"CM-6", "CM-7"}},
	{ID: "IA", Name: "Identification and Authentication", Controls: []string{"IA-2", "IA-3", "IA-5"}},
	{ID: "RA", Name: "Risk Assessment", Controls: []string{"RA-5"}},
	{ID: "SC", Name: "System and Communications Protection", Controls: []string{"SC-7", "SC-8", "SC-12", "SC-13", "SC-39"}},
	{ID: "SI", Name: "System and Information Integrity", Controls: []string{"SI-2", "SI-16"}},
}

// TrackedControls is the flat catalog of the 19 tracked controls.
var TrackedControls = flattenControls(CanonicalFamilies)

// ControlCrosswalk maps a tracked NIST control to external framework tags.
type ControlCrosswalk struct {
	ControlID     string   `json:"control_id"`
	Family        string   `json:"family"`
	CrosswalkTags []string `json:"crosswalk_tags,omitempty"`
}

var controlCrosswalkTags = map[string][]string{
	"AC-2":  {"SOC2-CC6.1", "ISO27001-A.5.15", "PCI-DSS-7.2", "HIPAA-164.312(a)(1)"},
	"AC-3":  {"SOC2-CC6.1", "ISO27001-A.8.3", "PCI-DSS-7.1", "HIPAA-164.312(a)(1)"},
	"AC-6":  {"SOC2-CC6.3", "ISO27001-A.8.2", "PCI-DSS-7.2", "HIPAA-164.312(a)(1)"},
	"AU-2":  {"SOC2-CC7.2", "ISO27001-A.8.15", "PCI-DSS-10.2", "HIPAA-164.312(b)"},
	"AU-8":  {"SOC2-CC7.2", "ISO27001-A.8.17", "PCI-DSS-10.4", "HIPAA-164.312(b)"},
	"AU-12": {"SOC2-CC7.2", "ISO27001-A.8.15", "PCI-DSS-10.2", "HIPAA-164.312(b)"},
	"CM-6":  {"SOC2-CC6.1", "ISO27001-A.8.9", "PCI-DSS-2.2", "HIPAA-164.312(a)(1)"},
	"CM-7":  {"SOC2-CC6.8", "ISO27001-A.8.19", "PCI-DSS-2.2", "HIPAA-164.312(a)(1)"},
	"IA-2":  {"SOC2-CC6.1", "ISO27001-A.8.5", "PCI-DSS-8.3", "HIPAA-164.312(d)"},
	"IA-3":  {"SOC2-CC6.6", "ISO27001-A.8.20", "PCI-DSS-8.3", "HIPAA-164.312(d)"},
	"IA-5":  {"SOC2-CC6.1", "ISO27001-A.8.5", "PCI-DSS-8.3", "HIPAA-164.312(d)"},
	"RA-5":  {"SOC2-CC7.1", "ISO27001-A.8.8", "PCI-DSS-11.3", "HIPAA-164.312(c)(1)"},
	"SC-7":  {"SOC2-CC6.6", "ISO27001-A.8.20", "PCI-DSS-1.2", "HIPAA-164.312(e)(1)"},
	"SC-8":  {"SOC2-CC6.7", "ISO27001-A.8.24", "PCI-DSS-4.2", "HIPAA-164.312(e)(1)"},
	"SC-12": {"SOC2-CC6.7", "ISO27001-A.8.24", "PCI-DSS-4.2", "HIPAA-164.312(e)(1)"},
	"SC-13": {"SOC2-CC6.7", "ISO27001-A.8.24", "PCI-DSS-4.2", "HIPAA-164.312(e)(1)"},
	"SC-39": {"SOC2-CC6.8", "ISO27001-A.8.9", "PCI-DSS-2.2", "HIPAA-164.312(a)(1)"},
	"SI-2":  {"SOC2-CC7.1", "ISO27001-A.8.8", "PCI-DSS-6.3", "HIPAA-164.312(c)(1)"},
	"SI-16": {"SOC2-CC6.8", "ISO27001-A.8.9", "PCI-DSS-2.2", "HIPAA-164.312(c)(1)"},
}

// ControlCrosswalks returns the tracked controls with their crosswalk tags.
func ControlCrosswalks() []ControlCrosswalk {
	out := make([]ControlCrosswalk, 0, len(TrackedControls))
	for _, control := range TrackedControls {
		tags := append([]string(nil), controlCrosswalkTags[control]...)
		out = append(out, ControlCrosswalk{
			ControlID:     control,
			Family:        strings.SplitN(control, "-", 2)[0],
			CrosswalkTags: tags,
		})
	}
	return out
}

func flattenControls(families []ControlFamily) []string {
	controls := make([]string, 0, 19)
	for _, family := range families {
		controls = append(controls, family.Controls...)
	}
	return controls
}

// BuildSummary assembles fleet compliance posture, SLA breakdown, and host matrix.
func BuildSummary(hosts []models.Host, latestSnapshots map[string]*models.Snapshot, findings []models.Finding, policy models.Policy, now time.Time, isKEV func(string) bool) models.ComplianceSummary {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsComplianceWithPolicy(enriched, &policy, now, isKEV)
	return buildSummary(hosts, latestSnapshots, enriched, policy, now)
}
func buildSummary(hosts []models.Host, latestSnapshots map[string]*models.Snapshot, enriched []models.Finding, policy models.Policy, now time.Time) models.ComplianceSummary {

	baseline := policy.ComplianceBaseline
	if baseline == "" {
		baseline = models.BaselineStandard
	}

	hostNames := make(map[string]string, len(hosts))
	for _, host := range hosts {
		hostNames[host.ID] = host.Hostname
	}

	observed := make(map[string]map[string]struct{}, len(CanonicalFamilies))
	familyIndex := make(map[string]int, len(CanonicalFamilies))
	controlFamilies := make([]models.ComplianceControlFamilySummary, 0, len(CanonicalFamilies))
	for _, family := range CanonicalFamilies {
		observed[family.ID] = make(map[string]struct{}, len(family.Controls))
		familyIndex[family.ID] = len(controlFamilies)
		controlFamilies = append(controlFamilies, models.ComplianceControlFamilySummary{
			Family:   family.ID,
			Name:     family.Name,
			Controls: nil,
		})
	}

	for _, finding := range enriched {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		seenFamilies := make(map[string]struct{}, len(finding.Controls))
		for _, control := range finding.Controls {
			familyID := strings.SplitN(control, "-", 2)[0]
			index, ok := familyIndex[familyID]
			if !ok {
				continue
			}
			family := &controlFamilies[index]
			observed[familyID][control] = struct{}{}
			if _, done := seenFamilies[familyID]; done {
				continue
			}
			seenFamilies[familyID] = struct{}{}
			family.OpenFindings++
			switch finding.Severity {
			case models.SeverityCritical:
				family.Critical++
			case models.SeverityHigh:
				family.High++
			case models.SeverityMedium:
				family.Medium++
			case models.SeverityLow:
				family.Low++
			case models.SeverityInfo:
				family.Info++
			}
		}
	}

	trackedSet := make(map[string]struct{}, len(TrackedControls))
	for _, control := range TrackedControls {
		trackedSet[control] = struct{}{}
	}
	controlOpenFindings := make(map[string]int, len(TrackedControls))
	failedControls := make(map[string]struct{}, len(TrackedControls))
	for _, finding := range enriched {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		for _, control := range finding.Controls {
			if _, tracked := trackedSet[control]; !tracked {
				continue
			}
			controlOpenFindings[control]++
			if finding.Severity != models.SeverityInfo {
				failedControls[control] = struct{}{}
			}
		}
	}

	observedSnapshots := make([]*models.Snapshot, 0, len(hosts))
	for _, host := range hosts {
		if snapshot := latestSnapshots[host.ID]; snapshot != nil {
			observedSnapshots = append(observedSnapshots, snapshot)
		}
	}
	observedHosts := len(observedSnapshots)
	coveragePercent := 0.0
	if len(hosts) > 0 {
		coveragePercent = math.Round(float64(observedHosts)*1000.0/float64(len(hosts))) / 10.0
	}

	controlAssessments := make([]models.ComplianceControlAssessment, 0, len(TrackedControls))
	passedControls, failedControlCount, unknownControls, notApplicableControls := 0, 0, 0, 0
	for _, control := range TrackedControls {
		familyID := strings.SplitN(control, "-", 2)[0]
		assessment := models.ComplianceControlAssessment{
			ControlID:    control,
			Family:       familyID,
			OpenFindings: controlOpenFindings[control],
		}
		switch {
		case observedHosts == 0:
			assessment.Status = models.ControlOutcomeUnknown
		case controlFailed(failedControls, control):
			assessment.Status = models.ControlOutcomeFail
		case control == "SC-39" && sc39NotApplicable(observedSnapshots) && assessment.OpenFindings == 0:
			assessment.Status = models.ControlOutcomeNotApplicable
		case controlEvidenceObserved(control, observedSnapshots):
			assessment.Status = models.ControlOutcomePass
		default:
			assessment.Status = models.ControlOutcomeUnknown
		}
		switch assessment.Status {
		case models.ControlOutcomePass:
			passedControls++
		case models.ControlOutcomeFail:
			failedControlCount++
		case models.ControlOutcomeNotApplicable:
			notApplicableControls++
		default:
			unknownControls++
		}
		if index, ok := familyIndex[familyID]; ok {
			family := &controlFamilies[index]
			switch assessment.Status {
			case models.ControlOutcomePass:
				family.PassedControls++
			case models.ControlOutcomeFail:
				family.FailedControls++
			case models.ControlOutcomeNotApplicable:
				family.NotApplicableControls++
			default:
				family.UnknownControls++
			}
		}
		controlAssessments = append(controlAssessments, assessment)
	}

	controlPassRate := 0
	if observedHosts > 0 {
		applicable := passedControls + failedControlCount + unknownControls
		if applicable > 0 {
			controlPassRate = clamp(int(math.Round(float64(passedControls)*100.0/float64(applicable))), 0, 100)
		}
	}

	for i := range controlFamilies {
		family := &controlFamilies[i]
		merged := make(map[string]struct{}, len(family.Controls))
		for _, control := range CanonicalFamilies[i].Controls {
			merged[control] = struct{}{}
		}
		for control := range observed[family.Family] {
			merged[control] = struct{}{}
		}
		controls := make([]string, 0, len(merged))
		for control := range merged {
			controls = append(controls, control)
		}
		sort.Strings(controls)
		family.Controls = controls
		switch {
		case family.Critical > 0 || family.High > 0:
			family.Status = models.ControlOutcomeFail
		case family.Medium > 0 || family.Low > 0:
			family.Status = "warn"
		case family.FailedControls > 0:
			family.Status = models.ControlOutcomeFail
		case family.UnknownControls > 0:
			family.Status = models.ControlOutcomeUnknown
		case family.PassedControls == 0 && family.NotApplicableControls > 0:
			family.Status = models.ControlOutcomeNotApplicable
		default:
			family.Status = models.ControlOutcomePass
		}
	}

	slaItems := make([]models.ComplianceSLAItem, 0)
	sla := models.ComplianceSLABreakdown{}
	dueSoonWindow := analyzer.SLADueSoonWindow(&policy)
	for _, finding := range enriched {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		if finding.SLADays <= 0 || finding.SLADueAt == nil {
			continue
		}
		item := slaItem(finding, hostName(finding, hostNames), now)
		slaItems = append(slaItems, item)
		sla.TotalOpen++
		if finding.KEV {
			sla.KEVOpen++
		}
		remaining := item.SLADueAt.Sub(now)
		switch {
		case remaining < 0:
			sla.Overdue++
		case remaining <= dueSoonWindow:
			sla.DueSoon++
		default:
			sla.OnTrack++
		}
	}
	sortSLAItems(slaItems)

	openByHost := make(map[string]int, len(hosts))
	overdueByHost := make(map[string]int, len(hosts))
	for _, finding := range enriched {
		if finding.Status != models.FindingStatusOpen {
			continue
		}
		openByHost[finding.HostID]++
		if finding.SLAStatus == models.SLAStatusOverdue {
			overdueByHost[finding.HostID]++
		}
	}

	hostMatrix := make([]models.ComplianceHostMatrixRow, 0, len(hosts))
	fleetFIPSReady := 0
	fleetAuditdReady := 0
	totalPass := 0
	totalChecks := 0
	collected := false
	for _, host := range hosts {
		row := models.ComplianceHostMatrixRow{
			HostID:          host.ID,
			Hostname:        host.Hostname,
			HostStatus:      host.Status,
			Distro:          host.Distro,
			TotalChecks:     6,
			MACFramework:    "none",
			MACMode:         "disabled",
			OpenFindings:    openByHost[host.ID],
			OverdueFindings: overdueByHost[host.ID],
		}
		if snapshot := latestSnapshots[host.ID]; snapshot != nil && snapshot.Facts.Compliance != nil {
			c := snapshot.Facts.Compliance
			row.Collected = true
			row.FIPSEnabled = c.FIPSEnabled
			row.CryptoPolicy = c.CryptoPolicy
			row.AuditdActive = c.AuditdActive
			row.AuditRuleCount = c.AuditRuleCount
			row.MACFramework = c.MACFramework
			row.MACMode = c.MACMode
			if c.Sysctls.ASLR != nil {
				aslr := *c.Sysctls.ASLR
				row.ASLR = &aslr
			}
			row.TimeSyncActive = c.TimeSyncActive
			row.TimeSyncService = c.TimeSyncService
			row.AutoUpdatesEnabled = c.AutoUpdatesEnabled
			row.FapolicydMode = c.FapolicydMode
			row.FapolicydIntegrity = c.FapolicydIntegrity
			if c.FIPSEnabled {
				row.PassCount++
				fleetFIPSReady++
			}
			if c.AuditdActive {
				row.PassCount++
				fleetAuditdReady++
			}
			if c.MACMode == "enforcing" {
				row.PassCount++
			}
			if c.Sysctls.ASLR != nil && *c.Sysctls.ASLR >= 2 {
				row.PassCount++
			}
			if c.TimeSyncActive {
				row.PassCount++
			}
			if c.AutoUpdatesEnabled {
				row.PassCount++
			}
			collected = true
		}
		totalPass += row.PassCount
		totalChecks += row.TotalChecks
		hostMatrix = append(hostMatrix, row)
	}
	sort.SliceStable(hostMatrix, func(i, j int) bool {
		left := strings.ToLower(hostMatrix[i].Hostname)
		right := strings.ToLower(hostMatrix[j].Hostname)
		if left != right {
			return left < right
		}
		return hostMatrix[i].HostID < hostMatrix[j].HostID
	})

	readiness := controlPassRate
	if observedHosts > 0 && collected && totalChecks > 0 {
		hostPassPct := totalPass * 100 / totalChecks
		readiness = clamp(int(math.Round(0.6*float64(controlPassRate)+0.4*float64(hostPassPct))), 0, 100)
	}

	assessmentStatus := models.AssessmentStatusAssessed
	switch {
	case observedHosts == 0:
		assessmentStatus = models.AssessmentStatusInsufficientEvidence
	case observedHosts < len(hosts) || unknownControls > 0:
		assessmentStatus = models.AssessmentStatusPartialEvidence
	}

	return models.ComplianceSummary{
		Baseline:              baseline,
		FedRAMPMode:           policy.FedRAMPMode,
		AssessmentStatus:      assessmentStatus,
		ReadinessScore:        readiness,
		ControlPassRate:       controlPassRate,
		ObservedHosts:         observedHosts,
		TotalHosts:            len(hosts),
		CoveragePercent:       coveragePercent,
		PassedControls:        passedControls,
		FailedControls:        failedControlCount,
		UnknownControls:       unknownControls,
		NotApplicableControls: notApplicableControls,
		FleetFIPSReady:        fleetFIPSReady,
		FleetAuditdReady:      fleetAuditdReady,
		ControlFamilies:       controlFamilies,
		ControlAssessments:    controlAssessments,
		SLA:                   sla,
		SLAItems:              slaItems,
		HostMatrix:            hostMatrix,
		GeneratedAt:           now,
	}
}
func controlFailed(failed map[string]struct{}, control string) bool {
	_, ok := failed[control]
	return ok
}
func complianceObserved(snapshots []*models.Snapshot) bool {
	if len(snapshots) == 0 {
		return false
	}
	for _, snapshot := range snapshots {
		if snapshot.Facts.Compliance == nil || !snapshot.Facts.CollectorAuthoritative("compliance") {
			return false
		}
	}
	return true
}
func collectorObserved(snapshots []*models.Snapshot, name string) bool {
	if len(snapshots) == 0 {
		return false
	}
	for _, snapshot := range snapshots {
		if !snapshot.Facts.CollectorAuthoritative(name) {
			return false
		}
	}
	return true
}
func sc39EvidenceObserved(snapshots []*models.Snapshot) bool {
	if len(snapshots) == 0 {
		return false
	}
	applicable := 0
	for _, snapshot := range snapshots {
		if snapshot.Facts.CollectorReportFor("docker").Status == models.CollectorStatusUnsupported {
			continue
		}
		applicable++
		if !snapshot.Facts.CollectorAuthoritative("docker") {
			return false
		}
	}
	return applicable > 0
}
func controlEvidenceObserved(control string, snapshots []*models.Snapshot) bool {
	if len(snapshots) == 0 {
		return false
	}
	switch control {
	case "AC-2", "AC-3", "AC-6", "AU-2", "AU-8", "AU-12", "IA-5", "SC-13", "SI-16":
		return complianceObserved(snapshots)
	case "CM-6":
		for _, snapshot := range snapshots {
			if snapshot.Facts.CollectorAuthoritative("ssh") || snapshot.Facts.CollectorAuthoritative("firewall") {
				continue
			}
			if snapshot.Facts.Compliance != nil && snapshot.Facts.CollectorAuthoritative("compliance") {
				continue
			}
			return false
		}
		return true
	case "CM-7":
		for _, snapshot := range snapshots {
			if !snapshot.Facts.CollectorAuthoritative("ports") && !snapshot.Facts.CollectorAuthoritative("firewall") {
				return false
			}
		}
		return true
	case "IA-2", "IA-3":
		return collectorObserved(snapshots, "ssh")
	case "RA-5", "SI-2":
		return collectorObserved(snapshots, "packages")
	case "SC-7":
		return collectorObserved(snapshots, "firewall")
	case "SC-8", "SC-12":
		return collectorObserved(snapshots, "tls")
	case "SC-39":
		return sc39EvidenceObserved(snapshots)
	default:
		return false
	}
}
func sc39NotApplicable(snapshots []*models.Snapshot) bool {
	if len(snapshots) == 0 {
		return false
	}
	for _, snapshot := range snapshots {
		if snapshot.Facts.CollectorReportFor("docker").Status != models.CollectorStatusUnsupported {
			return false
		}
	}
	return true
}

// OSCALVulnfrogNamespace is the XML namespace for Vulnfrog OSCAL extensions.
const OSCALVulnfrogNamespace = "https://vulnfrog.dev/ns/oscal"

type VerifiedClosure struct {
	CaseID              string
	HostID              string
	Hostname            string
	FindingID           string
	Fingerprint         string
	RuleID              string
	Category            models.FindingCategory
	Title               string
	Description         string
	Severity            models.Severity
	CVEIDs              []string
	Controls            []string
	KEV                 bool
	FirstSeenAt         time.Time
	SLADueAt            *time.Time
	Remediation         string
	ChangeID            string
	RepositoryRef       string
	ChangeRef           string
	CommitDigest        string
	ArtifactDigest      string
	VerifiedAt          time.Time
	ProofID             string
	ProofPayloadHash    string
	SigningKeyID        string
	GovernanceEventID   string
	GovernanceSeq       int64
	GovernanceEntryHash string
}
type POAMClosureRow struct {
	Item                models.ComplianceSLAItem
	CaseID              string
	ChangeRef           string
	VerifiedAt          *time.Time
	ProofPayloadHash    string
	SigningKeyID        string
	GovernanceSeq       int64
	GovernanceEntryHash string
}

// BuildPOAMRowsWithClosures returns open/suppressed rows plus verified closure rows.
func BuildPOAMRowsWithClosures(hosts []models.Host, findings []models.Finding, closures []VerifiedClosure, now time.Time, isKEV func(string) bool) []POAMClosureRow {
	return BuildPOAMRowsWithClosuresAndPolicy(hosts, findings, closures, nil, now, isKEV)
}
func BuildPOAMRowsWithClosuresAndPolicy(hosts []models.Host, findings []models.Finding, closures []VerifiedClosure, policy *models.Policy, now time.Time, isKEV func(string) bool) []POAMClosureRow {
	openRows := BuildPOAMRowsWithPolicy(hosts, findings, policy, now, isKEV)
	rows := make([]POAMClosureRow, 0, len(openRows)+len(closures))
	for _, item := range openRows {
		rows = append(rows, POAMClosureRow{Item: item})
	}

	hostNames := make(map[string]string, len(hosts))
	for _, host := range hosts {
		hostNames[host.ID] = host.Hostname
	}

	valid := make([]VerifiedClosure, 0, len(closures))
	for _, closure := range closures {
		if validVerifiedClosure(closure) {
			valid = append(valid, enrichVerifiedClosureWithPolicy(closure, policy, now, isKEV))
		}
	}
	sort.SliceStable(valid, func(i, j int) bool {
		if !valid[i].VerifiedAt.Equal(valid[j].VerifiedAt) {
			return valid[i].VerifiedAt.After(valid[j].VerifiedAt)
		}
		if valid[i].CaseID != valid[j].CaseID {
			return valid[i].CaseID < valid[j].CaseID
		}
		return valid[i].FindingID < valid[j].FindingID
	})

	for _, closure := range valid {
		hostname := closure.Hostname
		if hostname == "" {
			hostname = hostNames[closure.HostID]
		}
		controls := make([]string, 0, len(closure.Controls))
		controls = append(controls, closure.Controls...)
		verifiedAt := closure.VerifiedAt.UTC()
		item := models.ComplianceSLAItem{
			POAMID:      closurePOAMID(closure),
			FindingID:   closure.FindingID,
			HostID:      closure.HostID,
			Hostname:    hostname,
			RuleID:      closure.RuleID,
			Category:    closure.Category,
			Severity:    closure.Severity,
			Status:      models.FindingStatus("verified"),
			Title:       closure.Title,
			Controls:    controls,
			KEV:         closure.KEV,
			FirstSeenAt: closure.FirstSeenAt.UTC(),
			SLAStatus:   "verified",
			Remediation: closure.Remediation,
		}
		if closure.SLADueAt != nil {
			item.SLADueAt = closure.SLADueAt.UTC()
		}
		rows = append(rows, POAMClosureRow{
			Item: item, CaseID: closure.CaseID, ChangeRef: closure.ChangeRef,
			VerifiedAt: &verifiedAt, ProofPayloadHash: closure.ProofPayloadHash, SigningKeyID: closure.SigningKeyID,
			GovernanceSeq: closure.GovernanceSeq, GovernanceEntryHash: closure.GovernanceEntryHash,
		})
	}
	return rows
}
func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
func isValidProofPayloadHash(s string) bool {
	if rest, ok := strings.CutPrefix(s, "sha256:"); ok {
		return isLowerHex64(rest)
	}
	return isLowerHex64(s)
}
func validVerifiedClosure(closure VerifiedClosure) bool {
	return strings.TrimSpace(closure.CaseID) != "" &&
		strings.TrimSpace(closure.ProofID) != "" &&
		strings.TrimSpace(closure.GovernanceEventID) != "" &&
		closure.GovernanceSeq > 0 &&
		!closure.VerifiedAt.IsZero() &&
		isLowerHex64(closure.SigningKeyID) &&
		isLowerHex64(closure.GovernanceEntryHash) &&
		isValidProofPayloadHash(closure.ProofPayloadHash)
}
func enrichVerifiedClosure(closure VerifiedClosure, now time.Time, isKEV func(string) bool) VerifiedClosure {
	return enrichVerifiedClosureWithPolicy(closure, nil, now, isKEV)
}
func enrichVerifiedClosureWithPolicy(closure VerifiedClosure, policy *models.Policy, now time.Time, isKEV func(string) bool) VerifiedClosure {
	synthetic := models.Finding{
		ID: closure.FindingID, HostID: closure.HostID, Hostname: closure.Hostname,
		Fingerprint: closure.Fingerprint, RuleID: closure.RuleID, Category: closure.Category,
		Severity: closure.Severity, Title: closure.Title, Description: closure.Description,
		Remediation: closure.Remediation, CVEIDs: append([]string(nil), closure.CVEIDs...),
		Controls: append([]string(nil), closure.Controls...), KEV: closure.KEV,
		FirstSeenAt: closure.FirstSeenAt, LastSeenAt: closure.FirstSeenAt,
	}
	findings := []models.Finding{synthetic}
	analyzer.EnrichFindingsComplianceWithPolicy(findings, policy, now, isKEV)
	enriched := findings[0]
	if len(closure.Controls) == 0 && len(enriched.Controls) > 0 {
		closure.Controls = enriched.Controls
	}
	if !closure.KEV && enriched.KEV {
		closure.KEV = true
	}
	if closure.SLADueAt == nil && enriched.SLADueAt != nil {
		due := enriched.SLADueAt.UTC()
		closure.SLADueAt = &due
	}
	return closure
}
func closurePOAMID(closure VerifiedClosure) string {
	base := closure.Fingerprint
	if len(base) < 8 {
		base = closure.FindingID
	}
	if len(base) < 8 {
		base = closure.CaseID
	}
	if len(base) > 8 {
		base = base[:8]
	}
	return "POAM-" + strings.ToUpper(base)
}

// RenderPOAMCSVWithClosures writes POA&M rows with closure-proof columns.
func RenderPOAMCSVWithClosures(w io.Writer, rows []POAMClosureRow) error {
	cw := csv.NewWriter(w)
	header := []string{"POA&M ID", "Controls", "Weakness Name", "Asset Identifier", "Severity", "KEV", "Original Detection Date", "Scheduled Completion Date", "SLA Status", "Status", "Remediation Plan", "Deviation Rationale", "Case ID", "Change Reference", "Verification Timestamp", "Proof Payload Hash", "Signing Key ID", "Governance Sequence", "Governance Entry Hash"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, row := range rows {
		item := row.Item
		kev := "No"
		if item.KEV {
			kev = "Yes"
		}
		verifiedAt := ""
		if row.VerifiedAt != nil {
			verifiedAt = row.VerifiedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		governanceSeq := ""
		if row.GovernanceSeq > 0 {
			governanceSeq = strconv.FormatInt(row.GovernanceSeq, 10)
		}
		record := []string{
			sanitizeCSVCell(item.POAMID),
			sanitizeCSVCell(strings.Join(item.Controls, "; ")),
			sanitizeCSVCell(item.Title),
			sanitizeCSVCell(item.Hostname),
			string(item.Severity),
			kev,
			formatCSVDate(item.FirstSeenAt),
			formatCSVDate(item.SLADueAt),
			item.SLAStatus,
			string(item.Status),
			sanitizeCSVCell(item.Remediation),
			sanitizeCSVCell(item.DeviationNote),
			sanitizeCSVCell(row.CaseID),
			sanitizeCSVCell(row.ChangeRef),
			verifiedAt,
			sanitizeCSVCell(row.ProofPayloadHash),
			sanitizeCSVCell(row.SigningKeyID),
			governanceSeq,
			sanitizeCSVCell(row.GovernanceEntryHash),
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// BuildPOAMRows returns actionable POA&M rows for open and suppressed findings.
func BuildPOAMRows(hosts []models.Host, findings []models.Finding, now time.Time, isKEV func(string) bool) []models.ComplianceSLAItem {
	return BuildPOAMRowsWithPolicy(hosts, findings, nil, now, isKEV)
}
func BuildPOAMRowsWithPolicy(hosts []models.Host, findings []models.Finding, policy *models.Policy, now time.Time, isKEV func(string) bool) []models.ComplianceSLAItem {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsComplianceWithPolicy(enriched, policy, now, isKEV)

	hostNames := make(map[string]string, len(hosts))
	for _, host := range hosts {
		hostNames[host.ID] = host.Hostname
	}

	rows := make([]models.ComplianceSLAItem, 0)
	for _, finding := range enriched {
		if finding.Status == models.FindingStatusResolved {
			continue
		}
		if finding.SLADays <= 0 || finding.SLADueAt == nil {
			continue
		}
		item := slaItem(finding, hostName(finding, hostNames), now)
		if finding.Status == models.FindingStatusSuppressed && finding.Suppression != nil {
			item.DeviationNote = finding.Suppression.Reason
		}
		rows = append(rows, item)
	}
	sortSLAItems(rows)
	return rows
}

type poamCol struct {
	id, h string
	c     func(models.ComplianceSLAItem) string
	j     func(models.ComplianceSLAItem) any
}

func poamTextCol(id, header string, value func(models.ComplianceSLAItem) string) poamCol {
	return poamCol{id: id, h: header, c: func(r models.ComplianceSLAItem) string { return sanitizeCSVCell(value(r)) }, j: func(r models.ComplianceSLAItem) any { return sanitizeCSVCell(value(r)) }}
}

var poamColumns = []poamCol{
	poamTextCol("poam_id", "POA&M ID", func(r models.ComplianceSLAItem) string { return r.POAMID }),
	{id: "controls", h: "Controls", c: func(r models.ComplianceSLAItem) string { return sanitizeCSVCell(strings.Join(r.Controls, "; ")) }, j: func(r models.ComplianceSLAItem) any { return append([]string(nil), r.Controls...) }},
	poamTextCol("weakness_name", "Weakness Name", func(r models.ComplianceSLAItem) string { return r.Title }),
	poamTextCol("asset_identifier", "Asset Identifier", func(r models.ComplianceSLAItem) string { return r.Hostname }),
	poamTextCol("severity", "Severity", func(r models.ComplianceSLAItem) string { return string(r.Severity) }),
	{id: "kev", h: "KEV", c: func(r models.ComplianceSLAItem) string { return poamYesNo[r.KEV] }, j: func(r models.ComplianceSLAItem) any { return r.KEV }},
	poamTextCol("original_detection_date", "Original Detection Date", func(r models.ComplianceSLAItem) string { return formatCSVDate(r.FirstSeenAt) }),
	poamTextCol("scheduled_completion_date", "Scheduled Completion Date", func(r models.ComplianceSLAItem) string { return formatCSVDate(r.SLADueAt) }),
	poamTextCol("sla_status", "SLA Status", func(r models.ComplianceSLAItem) string { return r.SLAStatus }),
	poamTextCol("status", "Status", func(r models.ComplianceSLAItem) string { return string(r.Status) }),
	poamTextCol("remediation_plan", "Remediation Plan", func(r models.ComplianceSLAItem) string { return r.Remediation }),
	poamTextCol("deviation_rationale", "Deviation Rationale", func(r models.ComplianceSLAItem) string { return r.DeviationNote }),
}

var poamYesNo = map[bool]string{true: "Yes", false: "No"}

var defaultPOAMColumnIDs = []string{"poam_id", "controls", "weakness_name", "asset_identifier", "severity", "kev", "original_detection_date", "scheduled_completion_date", "sla_status", "status", "remediation_plan", "deviation_rationale"}

var poamColumnByID = func() map[string]*poamCol {
	index := make(map[string]*poamCol, len(poamColumns))
	for i := range poamColumns {
		index[poamColumns[i].id] = &poamColumns[i]
	}
	return index
}()

func DefaultPOAMColumns() []string { return append([]string(nil), defaultPOAMColumnIDs...) }

func ValidatePOAMColumns(columns []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, raw := range columns {
		c := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case c == "":
			return nil, fmt.Errorf("compliance: poam column must not be empty")
		case poamColumnByID[c] == nil:
			return nil, fmt.Errorf("compliance: unknown poam column %q", c)
		case seen[c]:
			return nil, fmt.Errorf("compliance: duplicate poam column %q", c)
		}
		seen[c], out = true, append(out, c)
	}
	return out, nil
}

func compilePOAMColumns(columns []string) ([]*poamCol, error) {
	ids, err := ValidatePOAMColumns(columns)
	if err != nil {
		return nil, err
	}
	cols := make([]*poamCol, len(ids))
	for i, id := range ids {
		cols[i] = poamColumnByID[id]
	}
	return cols, nil
}

func renderPOAMColumns[T any](w io.Writer, rows []T, columns []string, item func(T) models.ComplianceSLAItem, def func(io.Writer, []T) error) error {
	if len(columns) == 0 {
		return def(w, rows)
	}
	cols, err := compilePOAMColumns(columns)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := make([]string, len(cols))
	for i, col := range cols {
		header[i] = col.h
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	record := make([]string, len(cols))
	for _, raw := range rows {
		row := item(raw)
		for i, col := range cols {
			record[i] = col.c(row)
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func RenderPOAMCSVWithColumns(w io.Writer, rows []models.ComplianceSLAItem, columns []string) error {
	return renderPOAMColumns(w, rows, columns, func(r models.ComplianceSLAItem) models.ComplianceSLAItem { return r }, RenderPOAMCSV)
}
func RenderPOAMCSVWithClosuresAndColumns(w io.Writer, rows []POAMClosureRow, columns []string) error {
	return renderPOAMColumns(w, rows, columns, func(r POAMClosureRow) models.ComplianceSLAItem { return r.Item }, RenderPOAMCSVWithClosures)
}
func ProjectPOAMRow(row models.ComplianceSLAItem, columns []string) (map[string]any, error) {
	cols, err := compilePOAMColumns(columns)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(cols))
	for _, col := range cols {
		out[col.id] = col.j(row)
	}
	return out, nil
}

// RenderPOAMCSV writes POA&M rows as CSV with the FedRAMP-aligned header.
func RenderPOAMCSV(w io.Writer, rows []models.ComplianceSLAItem) error {
	cw := csv.NewWriter(w)
	header := []string{"POA&M ID", "Controls", "Weakness Name", "Asset Identifier", "Severity", "KEV", "Original Detection Date", "Scheduled Completion Date", "SLA Status", "Status", "Remediation Plan", "Deviation Rationale"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, row := range rows {
		kev := "No"
		if row.KEV {
			kev = "Yes"
		}
		record := []string{
			sanitizeCSVCell(row.POAMID),
			sanitizeCSVCell(strings.Join(row.Controls, "; ")),
			sanitizeCSVCell(row.Title),
			sanitizeCSVCell(row.Hostname),
			string(row.Severity),
			kev,
			formatCSVDate(row.FirstSeenAt),
			formatCSVDate(row.SLADueAt),
			row.SLAStatus,
			string(row.Status),
			sanitizeCSVCell(row.Remediation),
			sanitizeCSVCell(row.DeviationNote),
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// RenderOSCALAssessmentResults renders a NIST OSCAL 1.1.2 assessment-results document.
func RenderOSCALAssessmentResults(summary models.ComplianceSummary, hosts []models.Host, findings []models.Finding, now time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsComplianceWithPolicy(enriched, nil, now, nil)
	var buf bytes.Buffer
	if err := renderOSCALTo(&buf, summary, hosts, enriched, nil, nil, now); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func BuildOSCALAssessmentResults(hosts []models.Host, latest map[string]*models.Snapshot, findings []models.Finding, policy models.Policy, now time.Time, isKEV func(string) bool) ([]byte, error) {
	var buf bytes.Buffer
	if err := buildOSCALAssessmentResultsTo(&buf, hosts, latest, findings, policy, now, isKEV); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func buildOSCALAssessmentResultsTo(w io.Writer, hosts []models.Host, latest map[string]*models.Snapshot, findings []models.Finding, policy models.Policy, now time.Time, isKEV func(string) bool) error {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsComplianceWithPolicy(enriched, &policy, now, isKEV)
	summary := buildSummary(hosts, latest, enriched, policy, now)
	return renderOSCALTo(w, summary, hosts, enriched, nil, &policy, now)
}

// BuildOSCALAssessmentResultsWithClosures renders OSCAL including verified closures.
func BuildOSCALAssessmentResultsWithClosures(hosts []models.Host, latest map[string]*models.Snapshot, findings []models.Finding, closures []VerifiedClosure, policy models.Policy, now time.Time, isKEV func(string) bool) ([]byte, error) {
	var buf bytes.Buffer
	if err := buildOSCALAssessmentResultsWithClosuresTo(&buf, hosts, latest, findings, closures, policy, now, isKEV); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
func buildOSCALAssessmentResultsWithClosuresTo(w io.Writer, hosts []models.Host, latest map[string]*models.Snapshot, findings []models.Finding, closures []VerifiedClosure, policy models.Policy, now time.Time, isKEV func(string) bool) error {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsComplianceWithPolicy(enriched, &policy, now, isKEV)
	summary := buildSummary(hosts, latest, enriched, policy, now)
	enrichedClosures := make([]VerifiedClosure, 0, len(closures))
	for _, closure := range closures {
		if validVerifiedClosure(closure) {
			enrichedClosures = append(enrichedClosures, enrichVerifiedClosureWithPolicy(closure, &policy, now, isKEV))
		}
	}
	return renderOSCALTo(w, summary, hosts, enriched, enrichedClosures, &policy, now)
}
func renderOSCALTo(w io.Writer, summary models.ComplianceSummary, hosts []models.Host, enriched []models.Finding, closures []VerifiedClosure, policy *models.Policy, now time.Time) error {

	hostNames := make(map[string]string, len(hosts))
	for _, host := range hosts {
		hostNames[host.ID] = host.Hostname
	}

	timestamp := now.Format(time.RFC3339)
	includeControls := make([]oscalIncludeControl, 0, len(TrackedControls))
	for _, control := range TrackedControls {
		includeControls = append(includeControls, oscalIncludeControl{ControlID: strings.ToLower(control)})
	}

	observations := make([]oscalObservation, 0)
	findingResults := make([]oscalFinding, 0)
	for _, finding := range enriched {
		if finding.Status != models.FindingStatusOpen && finding.Status != models.FindingStatusSuppressed {
			continue
		}
		identity := finding.Fingerprint
		if identity == "" {
			identity = finding.ID
		}
		observationUUID := deterministicUUID("observation:" + identity)
		hostname := hostName(finding, hostNames)
		controls := make([]string, 0, len(finding.Controls))
		controls = append(controls, finding.Controls...)
		obsProps := appendNonEmptyProps(
			oscalProp{Name: "poam-id", Value: poamID(finding)},
			oscalProp{Name: "rule-id", Value: finding.RuleID},
			oscalProp{Name: "severity", Value: string(finding.Severity)},
			oscalProp{Name: "host", Value: hostname},
			oscalProp{Name: "status", Value: string(finding.Status)},
			oscalProp{Name: "kev", Value: strconv.FormatBool(finding.KEV)},
		)
		observations = append(observations, oscalObservation{
			UUID:        observationUUID,
			Title:       finding.Title,
			Description: finding.Description,
			Methods:     []string{"AUTOMATED"},
			Collected:   timestamp,
			Props:       obsProps,
		})

		primary := "cm-6"
		if len(finding.Controls) > 0 {
			primary = oscalControlID(finding.Controls[0])
		}
		findingProps := appendNonEmptyProps(
			oscalProp{Name: "poam-id", Value: poamID(finding)},
			oscalProp{Name: "rule-id", Value: finding.RuleID},
			oscalProp{Name: "severity", Value: string(finding.Severity)},
			oscalProp{Name: "host", Value: hostname},
			oscalProp{Name: "sla-status", Value: finding.SLAStatus},
			oscalProp{Name: "kev", Value: strconv.FormatBool(finding.KEV)},
			oscalProp{Name: "controls", Value: strings.Join(controls, ", ")},
		)
		findingResults = append(findingResults, oscalFinding{
			UUID:        deterministicUUID("finding:" + identity),
			Title:       finding.Title,
			Description: finding.Description,
			Target: oscalFindingTarget{
				Type:     "statement-id",
				TargetID: primary + "_smt",
				Status:   oscalFindingStatus{State: "not-satisfied"},
			},
			RelatedObservations: []oscalRelatedObservation{{ObservationUUID: observationUUID}},
			Props:               findingProps,
		})
	}

	validClosures := make([]VerifiedClosure, 0, len(closures))
	for _, closure := range closures {
		if validVerifiedClosure(closure) {
			validClosures = append(validClosures, closure)
		}
	}
	sort.SliceStable(validClosures, func(i, j int) bool {
		if !validClosures[i].VerifiedAt.Equal(validClosures[j].VerifiedAt) {
			return validClosures[i].VerifiedAt.After(validClosures[j].VerifiedAt)
		}
		if validClosures[i].CaseID != validClosures[j].CaseID {
			return validClosures[i].CaseID < validClosures[j].CaseID
		}
		return validClosures[i].FindingID < validClosures[j].FindingID
	})
	for _, closure := range validClosures {
		findingKey := fmt.Sprintf("%q:%q:%q:%q", closure.ProofID, closure.CaseID, closure.FindingID, closure.Fingerprint)
		observationUUID := deterministicUUID("verified-observation:" + findingKey)
		verifiedAt := closure.VerifiedAt.UTC().Format(time.RFC3339)
		governanceSeq := strconv.FormatInt(closure.GovernanceSeq, 10)
		ns := OSCALVulnfrogNamespace
		obsProps := appendNonEmptyProps(
			oscalProp{Name: "case-id", Value: closure.CaseID, NS: ns},
			oscalProp{Name: "change-id", Value: closure.ChangeID, NS: ns},
			oscalProp{Name: "change-ref", Value: closure.ChangeRef, NS: ns},
			oscalProp{Name: "commit-digest", Value: closure.CommitDigest, NS: ns},
			oscalProp{Name: "artifact-digest", Value: closure.ArtifactDigest, NS: ns},
			oscalProp{Name: "verified-at", Value: verifiedAt, NS: ns},
			oscalProp{Name: "proof-id", Value: closure.ProofID, NS: ns},
			oscalProp{Name: "proof-payload-hash", Value: closure.ProofPayloadHash, NS: ns},
			oscalProp{Name: "signing-key-id", Value: closure.SigningKeyID, NS: ns},
			oscalProp{Name: "governance-event-id", Value: closure.GovernanceEventID, NS: ns},
			oscalProp{Name: "governance-seq", Value: governanceSeq, NS: ns},
			oscalProp{Name: "governance-entry-hash", Value: closure.GovernanceEntryHash, NS: ns},
		)
		observations = append(observations, oscalObservation{
			UUID:        observationUUID,
			Title:       closure.Title,
			Description: closure.Description,
			Methods:     []string{"EXAMINE", "TEST"},
			Collected:   verifiedAt,
			Props:       obsProps,
			Links: []oscalLink{{
				Href: "vulnfrog://cases/" + closure.CaseID + "/proofs",
				Rel:  "evidence",
				Text: "Signed remediation verification proof",
			}},
		})

		primary := "cm-6"
		if len(closure.Controls) > 0 {
			primary = oscalControlID(closure.Controls[0])
		}
		findingProps := appendNonEmptyProps(
			oscalProp{Name: "case-id", Value: closure.CaseID, NS: ns},
			oscalProp{Name: "change-ref", Value: closure.ChangeRef, NS: ns},
			oscalProp{Name: "verified-at", Value: verifiedAt, NS: ns},
			oscalProp{Name: "proof-payload-hash", Value: closure.ProofPayloadHash, NS: ns},
			oscalProp{Name: "signing-key-id", Value: closure.SigningKeyID, NS: ns},
			oscalProp{Name: "governance-seq", Value: governanceSeq, NS: ns},
			oscalProp{Name: "governance-entry-hash", Value: closure.GovernanceEntryHash, NS: ns},
		)
		findingResults = append(findingResults, oscalFinding{
			UUID:        deterministicUUID("verified-finding:" + findingKey),
			Title:       closure.Title,
			Description: closure.Description,
			Target: oscalFindingTarget{
				Type:     "statement-id",
				TargetID: primary + "_smt",
				Status:   oscalFindingStatus{State: "satisfied"},
			},
			RelatedObservations: []oscalRelatedObservation{{ObservationUUID: observationUUID}},
			Props:               findingProps,
		})
	}

	sla := notification.EffectiveSLAPolicy(policy)
	baseDoc := oscalDocument{
		AssessmentResults: oscalAssessmentResults{
			UUID: deterministicUUID(fmt.Sprintf("assessment-results:%s:%s", summary.Baseline, timestamp)),
			Metadata: oscalMetadata{
				Title:        "Vulnfrog Compliance Assessment Results",
				LastModified: timestamp,
				Version:      version.Version,
				OSCALVersion: "1.1.2",
				Props: []oscalProp{
					{Name: "baseline", Value: summary.Baseline},
					{Name: "fedramp-mode", Value: strconv.FormatBool(summary.FedRAMPMode)},
					{Name: "readiness-score", Value: strconv.Itoa(summary.ReadinessScore)},
					{Name: "control-pass-rate", Value: strconv.Itoa(summary.ControlPassRate)},
					{Name: "assessment-status", Value: summary.AssessmentStatus},
					{Name: "observed-hosts", Value: strconv.Itoa(summary.ObservedHosts)},
					{Name: "total-hosts", Value: strconv.Itoa(summary.TotalHosts)},
					{Name: "coverage-percent", Value: fmt.Sprintf("%.1f", summary.CoveragePercent)},
					{Name: "unknown-controls", Value: strconv.Itoa(summary.UnknownControls)},
					{Name: "not-applicable-controls", Value: strconv.Itoa(summary.NotApplicableControls)},
					{Name: "sla-custom", Value: strconv.FormatBool(notification.HasCustomSLAPolicy(policy))}, {Name: "sla-kev-days", Value: strconv.Itoa(sla.KEV)}, {Name: "sla-critical-days", Value: strconv.Itoa(sla.Critical)},
					{Name: "sla-high-days", Value: strconv.Itoa(sla.High)}, {Name: "sla-medium-days", Value: strconv.Itoa(sla.Medium)}, {Name: "sla-low-days", Value: strconv.Itoa(sla.Low)}, {Name: "sla-due-soon-days", Value: strconv.Itoa(sla.DueSoon)},
				},
			},
			ImportAP: oscalHref{Href: "#vulnfrog-conmon-plan"},
			Results: []oscalResult{{
				UUID:        deterministicUUID(fmt.Sprintf("result:%s:%s", summary.Baseline, timestamp)),
				Title:       "Automated compliance assessment",
				Description: fmt.Sprintf("Automated assessment against the %s baseline for %d hosts.", summary.Baseline, len(hosts)),
				Start:       timestamp,
				End:         timestamp,
				ReviewedControls: oscalReviewedControls{
					ControlSelections: []oscalControlSelection{{IncludeControls: includeControls}},
				},
			}},
		},
	}

	prefix, err := json.MarshalIndent(baseDoc, "", "  ")
	if err != nil {
		return err
	}
	const resultCloseSuffix = "\n      }\n    ]\n  }\n}"
	if !bytes.HasSuffix(prefix, []byte(resultCloseSuffix)) {
		return fmt.Errorf("unexpected oscal prefix layout")
	}
	if _, err := w.Write(prefix[:len(prefix)-len(resultCloseSuffix)]); err != nil {
		return err
	}
	if err := writeOSCALIndentedArray(w, "observations", observations); err != nil {
		return err
	}
	if err := writeOSCALIndentedArray(w, "findings", findingResults); err != nil {
		return err
	}
	_, err = w.Write([]byte(resultCloseSuffix + "\n"))
	return err
}

func writeOSCALIndentedArray[T any](w io.Writer, field string, items []T) error {
	if len(items) == 0 {
		return nil
	}
	if _, err := w.Write([]byte(",\n        \"" + field + "\": [\n")); err != nil {
		return err
	}
	for i := range items {
		if i > 0 {
			if _, err := w.Write([]byte(",\n")); err != nil {
				return err
			}
		}
		if _, err := w.Write([]byte("          ")); err != nil {
			return err
		}
		raw, err := json.MarshalIndent(items[i], "          ", "  ")
		if err != nil {
			return err
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte("\n        ]"))
	return err
}
func cloneFindings(findings []models.Finding) []models.Finding {
	return append([]models.Finding(nil), findings...)
}
func hostName(finding models.Finding, hostNames map[string]string) string {
	if finding.Hostname != "" {
		return finding.Hostname
	}
	return hostNames[finding.HostID]
}
func slaItem(finding models.Finding, hostname string, now time.Time) models.ComplianceSLAItem {
	due := *finding.SLADueAt
	controls := make([]string, 0, len(finding.Controls))
	controls = append(controls, finding.Controls...)
	return models.ComplianceSLAItem{
		POAMID: poamID(finding), FindingID: finding.ID, HostID: finding.HostID,
		Hostname: hostname, RuleID: finding.RuleID, Category: finding.Category,
		Severity: finding.Severity, Status: finding.Status, Title: finding.Title,
		Controls: controls, KEV: finding.KEV, FirstSeenAt: finding.FirstSeenAt.UTC(),
		SLADays: finding.SLADays, SLADueAt: due.UTC(),
		DaysRemaining: int(math.Floor(due.Sub(now).Hours() / 24.0)),
		SLAStatus:     finding.SLAStatus, Remediation: finding.Remediation,
	}
}
func poamID(finding models.Finding) string {
	base := finding.Fingerprint
	if len(base) < 8 {
		base = finding.ID
	}
	if len(base) > 8 {
		base = base[:8]
	}
	return "POAM-" + strings.ToUpper(base)
}
func sortSLAItems(items []models.ComplianceSLAItem) {
	sort.SliceStable(items, func(i, j int) bool {
		left, right := items[i], items[j]
		leftRank, rightRank := slaRank(left), slaRank(right)
		if leftRank != rightRank {
			return leftRank < rightRank
		}
		if left.DaysRemaining != right.DaysRemaining {
			return left.DaysRemaining < right.DaysRemaining
		}
		leftSeverity := models.SeverityRank(left.Severity)
		rightSeverity := models.SeverityRank(right.Severity)
		if leftSeverity != rightSeverity {
			return leftSeverity > rightSeverity
		}
		return left.POAMID < right.POAMID
	})
}

func slaRank(item models.ComplianceSLAItem) int {
	switch {
	case item.SLAStatus == models.SLAStatusOverdue && item.KEV:
		return 0
	case item.SLAStatus == models.SLAStatusOverdue:
		return 1
	case item.SLAStatus == models.SLAStatusKEVUrgent:
		return 2
	case item.SLAStatus == models.SLAStatusDueSoon:
		return 3
	default:
		return 4
	}
}

func formatCSVDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return deterministicUUIDFromDigest(sum[:])
}

func deterministicUUIDFromDigest(digest []byte) string {
	var b [16]byte
	copy(b[:], digest[:16])
	// OSCAL 1.1.2 restricts UUID version nibble to [45].
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sanitizeCSVCell(value string) string {
	if value == "" {
		return value
	}
	// Invisible prefixes (spaces, NBSP, ZWSP, BOM, controls) can smuggle a formula past byte-0 checks.
	trimmed := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || r == '\u200b' || r == '\ufeff' || r < 0x20
	})
	if csvFormulaPrefix(value) || csvFormulaPrefix(trimmed) {
		return "'" + value
	}
	return value
}

func csvFormulaPrefix(value string) bool {
	if value == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(value)
	switch r {
	case '=', '+', '-', '@', '\t', '\r', '\n', '\v', '\f':
		return true
	}
	return false
}

// oscalControlID converts NIST control enhancement notation (e.g. CM-7(5)) to OSCAL 1.1.2 dot syntax (cm-7.5).
func oscalControlID(control string) string {
	id := strings.ToLower(strings.TrimSpace(control))
	id = strings.ReplaceAll(id, " ", "")
	id = strings.ReplaceAll(id, "(", ".")
	return strings.ReplaceAll(id, ")", "")
}

func appendNonEmptyProps(props ...oscalProp) []oscalProp {
	out := make([]oscalProp, 0, len(props))
	for _, prop := range props {
		if v := strings.TrimSpace(prop.Value); v != "" {
			prop.Value = v
			out = append(out, prop)
		}
	}
	return out
}

func clamp(value, min, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

type oscalDocument struct {
	AssessmentResults oscalAssessmentResults `json:"assessment-results"`
}

type oscalAssessmentResults struct {
	UUID     string        `json:"uuid"`
	Metadata oscalMetadata `json:"metadata"`
	ImportAP oscalHref     `json:"import-ap"`
	Results  []oscalResult `json:"results"`
}

type oscalMetadata struct {
	Title        string      `json:"title"`
	LastModified string      `json:"last-modified"`
	Version      string      `json:"version"`
	OSCALVersion string      `json:"oscal-version"`
	Props        []oscalProp `json:"props"`
}

type oscalHref struct {
	Href string `json:"href"`
}

type oscalResult struct {
	UUID             string                `json:"uuid"`
	Title            string                `json:"title"`
	Description      string                `json:"description"`
	Start            string                `json:"start"`
	End              string                `json:"end"`
	ReviewedControls oscalReviewedControls `json:"reviewed-controls"`
	Observations     []oscalObservation    `json:"observations,omitempty"`
	Findings         []oscalFinding        `json:"findings,omitempty"`
}

type oscalReviewedControls struct {
	ControlSelections []oscalControlSelection `json:"control-selections"`
}

type oscalControlSelection struct {
	IncludeControls []oscalIncludeControl `json:"include-controls"`
}

type oscalIncludeControl struct {
	ControlID string `json:"control-id"`
}

type oscalObservation struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Methods     []string    `json:"methods"`
	Collected   string      `json:"collected"`
	Props       []oscalProp `json:"props"`
	Links       []oscalLink `json:"links,omitempty"`
}

type oscalFinding struct {
	UUID                string                    `json:"uuid"`
	Title               string                    `json:"title"`
	Description         string                    `json:"description"`
	Target              oscalFindingTarget        `json:"target"`
	RelatedObservations []oscalRelatedObservation `json:"related-observations"`
	Props               []oscalProp               `json:"props"`
	Links               []oscalLink               `json:"links,omitempty"`
}

type oscalLink struct {
	Href string `json:"href"`
	Rel  string `json:"rel,omitempty"`
	Text string `json:"text,omitempty"`
}

type oscalFindingTarget struct {
	Type     string             `json:"type"`
	TargetID string             `json:"target-id"`
	Status   oscalFindingStatus `json:"status"`
}

type oscalFindingStatus struct {
	State string `json:"state"`
}

type oscalRelatedObservation struct {
	ObservationUUID string `json:"observation-uuid"`
}

type oscalProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	NS    string `json:"ns,omitempty"`
}
