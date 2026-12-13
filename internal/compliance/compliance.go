package compliance

import (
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
	analyzer.EnrichFindingsCompliance(enriched, now, isKEV)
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
		case remaining <= 7*24*time.Hour:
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

// BuildPOAMRows returns actionable POA&M rows for open and suppressed findings.
func BuildPOAMRows(hosts []models.Host, findings []models.Finding, now time.Time, isKEV func(string) bool) []models.ComplianceSLAItem {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsCompliance(enriched, now, isKEV)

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

// RenderPOAMCSV writes POA&M rows as CSV with the FedRAMP-aligned header.
func RenderPOAMCSV(w io.Writer, rows []models.ComplianceSLAItem) error {
	cw := csv.NewWriter(w)
	header := []string{
		"POA&M ID", "Controls", "Weakness Name", "Asset Identifier", "Severity",
		"KEV", "Original Detection Date", "Scheduled Completion Date", "SLA Status",
		"Status", "Remediation Plan", "Deviation Rationale",
	}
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
			row.FirstSeenAt.UTC().Format("2006-01-02"),
			row.SLADueAt.UTC().Format("2006-01-02"),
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
	analyzer.EnrichFindingsCompliance(enriched, now, nil)
	return renderOSCAL(summary, hosts, enriched, now)
}

func BuildOSCALAssessmentResults(hosts []models.Host, latest map[string]*models.Snapshot, findings []models.Finding, policy models.Policy, now time.Time, isKEV func(string) bool) ([]byte, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	enriched := cloneFindings(findings)
	analyzer.EnrichFindingsCompliance(enriched, now, isKEV)
	summary := buildSummary(hosts, latest, enriched, policy, now)
	return renderOSCAL(summary, hosts, enriched, now)
}

func renderOSCAL(summary models.ComplianceSummary, hosts []models.Host, enriched []models.Finding, now time.Time) ([]byte, error) {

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

	doc := oscalDocument{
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
				Observations: observations,
				Findings:     findingResults,
			}},
		},
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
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
		POAMID:        poamID(finding),
		FindingID:     finding.ID,
		HostID:        finding.HostID,
		Hostname:      hostname,
		RuleID:        finding.RuleID,
		Category:      finding.Category,
		Severity:      finding.Severity,
		Status:        finding.Status,
		Title:         finding.Title,
		Controls:      controls,
		KEV:           finding.KEV,
		FirstSeenAt:   finding.FirstSeenAt.UTC(),
		SLADays:       finding.SLADays,
		SLADueAt:      due.UTC(),
		DaysRemaining: int(math.Floor(due.Sub(now).Hours() / 24.0)),
		SLAStatus:     finding.SLAStatus,
		Remediation:   finding.Remediation,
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

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	b := sum[:16]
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
}

type oscalFinding struct {
	UUID                string                    `json:"uuid"`
	Title               string                    `json:"title"`
	Description         string                    `json:"description"`
	Target              oscalFindingTarget        `json:"target"`
	RelatedObservations []oscalRelatedObservation `json:"related-observations"`
	Props               []oscalProp               `json:"props"`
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
}
