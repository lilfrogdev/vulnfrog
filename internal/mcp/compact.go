package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func resolveDetailMode(detail string, compact *bool, defaultSummary bool) (bool, error) {
	detail = strings.ToLower(strings.TrimSpace(detail))
	if detail != "" && detail != "summary" && detail != "full" {
		return false, errors.New("invalid detail: must be 'summary' or 'full'")
	}
	if compact != nil && detail != "" {
		if *compact && detail == "full" {
			return false, errors.New("conflicting parameters: compact=true cannot be combined with detail=full")
		}
		if !*compact && detail == "summary" {
			return false, errors.New("conflicting parameters: compact=false cannot be combined with detail=summary")
		}
	}
	if detail == "summary" {
		return true, nil
	}
	if detail == "full" {
		return false, nil
	}
	if compact != nil {
		return *compact, nil
	}
	return defaultSummary, nil
}

const (
	compactFleetFindingCap       = 5
	compactHostFindingCap        = 25
	compactHostFindingFetchLimit = 500
	compactHostDriftCap          = 10
	compactComplianceSLACap      = 10
	compactDriftDetailRunes      = 160
)

type compactHost struct {
	ID              string                `json:"id"`
	Hostname        string                `json:"hostname"`
	OS              string                `json:"os"`
	Distro          string                `json:"distro"`
	Tags            map[string]string     `json:"tags,omitempty"`
	Status          models.HostStatus     `json:"status"`
	PostureScore    int                   `json:"posture_score"`
	FindingCounts   models.SeverityCounts `json:"finding_counts"`
	LastHeartbeatAt time.Time             `json:"last_heartbeat_at"`
	LastSnapshotAt  *time.Time            `json:"last_snapshot_at,omitempty"`
}

type compactFinding struct {
	ID                string                 `json:"id"`
	HostID            string                 `json:"host_id"`
	Hostname          string                 `json:"hostname,omitempty"`
	Fingerprint       string                 `json:"fingerprint"`
	RuleID            string                 `json:"rule_id"`
	Category          models.FindingCategory `json:"category"`
	Severity          models.Severity        `json:"severity"`
	Status            models.FindingStatus   `json:"status"`
	Title             string                 `json:"title"`
	Port              int                    `json:"port,omitempty"`
	Service           string                 `json:"service,omitempty"`
	CVEIDs            []string               `json:"cve_ids,omitempty"`
	ToxicFactors      []string               `json:"toxic_factors,omitempty"`
	KEV               bool                   `json:"kev,omitempty"`
	SLAStatus         string                 `json:"sla_status,omitempty"`
	LastSeenAt        time.Time              `json:"last_seen_at"`
	SuppressionReason string                 `json:"suppression_reason,omitempty"`
}

type compactDrift struct {
	ID        string          `json:"id"`
	HostID    string          `json:"host_id"`
	Hostname  string          `json:"hostname,omitempty"`
	Kind      string          `json:"kind"`
	Severity  models.Severity `json:"severity"`
	Title     string          `json:"title"`
	Detail    string          `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

type compactFleetOverview struct {
	PostureScore              int                        `json:"posture_score"`
	HostCount                 int                        `json:"host_count"`
	OnlineHosts               int                        `json:"online_hosts"`
	OfflineHosts              int                        `json:"offline_hosts"`
	AwaitingFirstSnapshot     int                        `json:"awaiting_first_snapshot"`
	AnalysisPending           int                        `json:"analysis_pending"`
	FindingCounts             models.SeverityCounts      `json:"finding_counts"`
	ExposedPortCount          int                        `json:"exposed_port_count"`
	ToxicComboCount           int                        `json:"toxic_combo_count"`
	DemoMode                  bool                       `json:"demo_mode"`
	EvidenceConfidence        *models.EvidenceConfidence `json:"evidence_confidence,omitempty"`
	OtherWorkspaces           []models.WorkspaceHint     `json:"other_workspaces,omitempty"`
	Compact                   bool                       `json:"compact"`
	Hosts                     []compactHost              `json:"hosts"`
	TopToxicFindings          []compactFinding           `json:"top_toxic_findings"`
	TopToxicFindingsTruncated bool                       `json:"top_toxic_findings_truncated,omitempty"`
	RecentDrift               []compactDrift             `json:"recent_drift"`
}

type snapshotSummary struct {
	ID                         string    `json:"id"`
	CollectedAt                time.Time `json:"collected_at"`
	SnapshotMode               string    `json:"snapshot_mode,omitempty"`
	InventoryHash              string    `json:"inventory_hash,omitempty"`
	PackageCount               int       `json:"package_count"`
	ContainerPackageCount      int       `json:"container_package_count"`
	ProcessCount               int       `json:"process_count"`
	ServiceCount               int       `json:"service_count"`
	PortCount                  int       `json:"port_count"`
	PublicPortCount            int       `json:"public_port_count"`
	ContainerCount             int       `json:"container_count"`
	TLSCertCount               int       `json:"tls_cert_count"`
	StaleLibraryCount          int       `json:"stale_library_count"`
	FirewallActive             bool      `json:"firewall_active"`
	SSHPresent                 bool      `json:"ssh_present"`
	ComplianceCollected        *bool     `json:"compliance_collected,omitempty"`
	FIMCount                   *int      `json:"fim_count,omitempty"`
	RuntimeSensorActive        *bool     `json:"runtime_sensor_active,omitempty"`
	NonAuthoritativeCollectors []string  `json:"non_authoritative_collectors,omitempty"`
}

func toCompactFinding(f models.Finding) compactFinding {
	out := compactFinding{
		ID:           f.ID,
		HostID:       f.HostID,
		Hostname:     f.Hostname,
		Fingerprint:  f.Fingerprint,
		RuleID:       f.RuleID,
		Category:     f.Category,
		Severity:     f.Severity,
		Status:       f.Status,
		Title:        f.Title,
		Port:         f.Port,
		Service:      f.Service,
		KEV:          f.KEV,
		SLAStatus:    f.SLAStatus,
		LastSeenAt:   f.LastSeenAt,
		CVEIDs:       capStrings(f.CVEIDs, 5),
		ToxicFactors: capStrings(f.ToxicFactors, 5),
	}
	if f.Status == models.FindingStatusSuppressed && f.Suppression != nil {
		out.SuppressionReason = f.Suppression.Reason
	}
	return out
}

func toCompactDrift(d models.DriftEvent) compactDrift {
	return compactDrift{
		ID:        d.ID,
		HostID:    d.HostID,
		Hostname:  d.Hostname,
		Kind:      d.Kind,
		Severity:  d.Severity,
		Title:     d.Title,
		Detail:    truncateRunes(d.Detail, compactDriftDetailRunes),
		CreatedAt: d.CreatedAt,
	}
}

func capStrings(in []string, limit int) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > limit {
		in = in[:limit]
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func compactFleetOverviewView(o models.FleetOverview) compactFleetOverview {
	hosts := make([]compactHost, 0, len(o.Hosts))
	for _, h := range o.Hosts {
		hosts = append(hosts, compactHost{
			ID:              h.ID,
			Hostname:        h.Hostname,
			OS:              h.OS,
			Distro:          h.Distro,
			Tags:            h.Tags,
			Status:          h.Status,
			PostureScore:    h.PostureScore,
			FindingCounts:   h.FindingCounts,
			LastHeartbeatAt: h.LastHeartbeatAt,
			LastSnapshotAt:  h.LastSnapshotAt,
		})
	}
	top := o.TopToxicFindings
	out := compactFleetOverview{
		PostureScore:          o.PostureScore,
		HostCount:             o.HostCount,
		OnlineHosts:           o.OnlineHosts,
		OfflineHosts:          o.OfflineHosts,
		AwaitingFirstSnapshot: o.AwaitingFirstSnapshot,
		AnalysisPending:       o.AnalysisPending,
		FindingCounts:         o.FindingCounts,
		ExposedPortCount:      o.ExposedPortCount,
		ToxicComboCount:       o.ToxicComboCount,
		DemoMode:              o.DemoMode,
		EvidenceConfidence:    o.EvidenceConfidence,
		OtherWorkspaces:       o.OtherWorkspaces,
		Compact:               true,
		Hosts:                 hosts,
		TopToxicFindings:      make([]compactFinding, 0, min(len(top), compactFleetFindingCap)),
		RecentDrift:           make([]compactDrift, 0, len(o.RecentDrift)),
	}
	if len(top) > compactFleetFindingCap {
		top = top[:compactFleetFindingCap]
		out.TopToxicFindingsTruncated = true
	}
	for _, f := range top {
		out.TopToxicFindings = append(out.TopToxicFindings, toCompactFinding(f))
	}
	for _, d := range o.RecentDrift {
		out.RecentDrift = append(out.RecentDrift, toCompactDrift(d))
	}
	return out
}

func summarizeSnapshot(snap *models.Snapshot, proj auth.HostDetailProjection) *snapshotSummary {
	if snap == nil {
		return nil
	}
	facts := snap.Facts
	publicPorts := 0
	for _, port := range facts.Ports {
		if port.Public {
			publicPorts++
		}
	}
	summary := &snapshotSummary{
		ID:                    snap.ID,
		CollectedAt:           snap.CollectedAt,
		SnapshotMode:          facts.SnapshotMode,
		InventoryHash:         facts.InventoryHash,
		PackageCount:          len(facts.Packages),
		ContainerPackageCount: len(facts.ContainerPackages),
		ProcessCount:          len(facts.Processes),
		ServiceCount:          len(facts.Services),
		PortCount:             len(facts.Ports),
		PublicPortCount:       publicPorts,
		ContainerCount:        len(facts.Docker.Containers),
		TLSCertCount:          len(facts.TLSCerts),
		StaleLibraryCount:     len(facts.StaleLibraries),
		FirewallActive:        facts.Firewall.Active,
		SSHPresent:            facts.SSH.Present,
	}
	if proj.CanReadCompliance {
		v := facts.Compliance != nil && facts.CollectorAuthoritative("compliance")
		summary.ComplianceCollected = &v
	}
	if proj.CanReadFIM {
		v := len(facts.FIM)
		summary.FIMCount = &v
	}
	if proj.CanReadRuntime {
		v := facts.RuntimeSensor != nil && facts.RuntimeSensor.Active
		summary.RuntimeSensorActive = &v
	}
	nonAuth := map[string]struct{}{}
	for _, name := range []string{
		"host", "ports", "firewall", "ssh", "docker", "packages", "tls",
		"processes", "services", "container_packages", "stale_libraries",
		"compliance", "fim", "runtime",
	} {
		if !facts.CollectorAuthoritative(name) {
			nonAuth[name] = struct{}{}
		}
	}
	for name := range facts.CollectorReports {
		if name != "" && !facts.CollectorAuthoritative(name) {
			nonAuth[name] = struct{}{}
		}
	}
	for _, st := range facts.Collectors {
		if st.Name != "" && !facts.CollectorAuthoritative(st.Name) {
			nonAuth[st.Name] = struct{}{}
		}
	}
	names := make([]string, 0, len(nonAuth))
	for name := range nonAuth {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if (name == "compliance" && !proj.CanReadCompliance) ||
			(name == "fim" && !proj.CanReadFIM) ||
			(name == "runtime" && !proj.CanReadRuntime) ||
			(name == "logs" && !proj.CanReadLogs) {
			continue
		}
		summary.NonAuthoritativeCollectors = append(summary.NonAuthoritativeCollectors, name)
	}
	return summary
}

const compactAttackPathRemediationCap = 3

type compactAttackPath struct {
	ID          string            `json:"id"`
	HostID      string            `json:"host_id"`
	Hostname    string            `json:"hostname"`
	HostTags    map[string]string `json:"host_tags,omitempty"`
	Severity    models.Severity   `json:"severity"`
	Score       int               `json:"score"`
	Kind        string            `json:"kind"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary"`
	BlastRadius string            `json:"blast_radius"`
	FindingIDs  []string          `json:"finding_ids"`
	Remediation []string          `json:"remediation"`
}

type compactAttackPathsResponse struct {
	WorkspaceID   string              `json:"workspace_id"`
	GeneratedAt   time.Time           `json:"generated_at"`
	GraphEpoch    string              `json:"graph_epoch"`
	Detail        string              `json:"detail"`
	TotalHosts    int                 `json:"total_hosts"`
	AffectedHosts int                 `json:"affected_hosts"`
	TotalPaths    int                 `json:"total_paths"`
	CriticalPaths int                 `json:"critical_paths"`
	HighPaths     int                 `json:"high_paths"`
	Paths         []compactAttackPath `json:"paths"`
}

func attackPathsGraphEpoch(workspaceID string, paths []models.AttackPath) string {
	h := sha256.New()
	writeLenPrefixed(h, workspaceID)
	for _, path := range paths {
		writeLenPrefixed(h, path.ID)
		writeLenPrefixed(h, string(path.Severity))
		writeLenPrefixed(h, path.HostID)
		writeLenPrefixed(h, path.Kind)
		writeLenPrefixed(h, path.Title)
		for _, id := range path.FindingIDs {
			writeLenPrefixed(h, id)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func summarizeAttackPaths(resp models.AttackPathsResponse) compactAttackPathsResponse {
	paths := make([]compactAttackPath, 0, len(resp.Paths))
	for _, path := range resp.Paths {
		remediation := path.Remediation
		if len(remediation) > compactAttackPathRemediationCap {
			remediation = remediation[:compactAttackPathRemediationCap]
		}
		paths = append(paths, compactAttackPath{
			ID:          path.ID,
			HostID:      path.HostID,
			Hostname:    path.Hostname,
			HostTags:    path.HostTags,
			Severity:    path.Severity,
			Score:       path.Score,
			Kind:        path.Kind,
			Title:       path.Title,
			Summary:     path.Summary,
			BlastRadius: path.BlastRadius,
			FindingIDs:  append([]string(nil), path.FindingIDs...),
			Remediation: append([]string(nil), remediation...),
		})
	}
	return compactAttackPathsResponse{
		WorkspaceID:   resp.WorkspaceID,
		GeneratedAt:   resp.GeneratedAt,
		GraphEpoch:    attackPathsGraphEpoch(resp.WorkspaceID, resp.Paths),
		Detail:        "summary",
		TotalHosts:    resp.TotalHosts,
		AffectedHosts: resp.AffectedHosts,
		TotalPaths:    resp.TotalPaths,
		CriticalPaths: resp.CriticalPaths,
		HighPaths:     resp.HighPaths,
		Paths:         paths,
	}
}

type compactControlFamily struct {
	Family                string   `json:"family"`
	Name                  string   `json:"name"`
	OpenFindings          int      `json:"open_findings"`
	Critical              int      `json:"critical"`
	High                  int      `json:"high"`
	Medium                int      `json:"medium"`
	Low                   int      `json:"low"`
	Info                  int      `json:"info"`
	Status                string   `json:"status"`
	PassedControls        int      `json:"passed_controls"`
	FailedControls        int      `json:"failed_controls"`
	UnknownControls       int      `json:"unknown_controls"`
	NotApplicableControls int      `json:"not_applicable_controls"`
	Controls              []string `json:"controls,omitempty"`
}

type compactSLAItem struct {
	POAMID        string               `json:"poam_id"`
	FindingID     string               `json:"finding_id"`
	HostID        string               `json:"host_id"`
	Hostname      string               `json:"hostname"`
	RuleID        string               `json:"rule_id"`
	Severity      models.Severity      `json:"severity"`
	Status        models.FindingStatus `json:"status"`
	Title         string               `json:"title"`
	Controls      []string             `json:"controls"`
	KEV           bool                 `json:"kev"`
	SLAStatus     string               `json:"sla_status"`
	DaysRemaining int                  `json:"days_remaining"`
}

type compactHostMatrixRow struct {
	HostID          string            `json:"host_id"`
	Hostname        string            `json:"hostname"`
	HostStatus      models.HostStatus `json:"host_status"`
	Collected       bool              `json:"collected"`
	FIPSEnabled     bool              `json:"fips_enabled"`
	AuditdActive    bool              `json:"auditd_active"`
	MACMode         string            `json:"mac_mode"`
	OpenFindings    int               `json:"open_findings"`
	OverdueFindings int               `json:"overdue_findings"`
	PassCount       int               `json:"pass_count"`
	TotalChecks     int               `json:"total_checks"`
}

type compactComplianceSummary struct {
	Baseline              string                               `json:"baseline"`
	FedRAMPMode           bool                                 `json:"fedramp_mode"`
	AssessmentStatus      string                               `json:"assessment_status"`
	ReadinessScore        int                                  `json:"readiness_score"`
	ControlPassRate       int                                  `json:"control_pass_rate"`
	ObservedHosts         int                                  `json:"observed_hosts"`
	TotalHosts            int                                  `json:"total_hosts"`
	CoveragePercent       float64                              `json:"coverage_percent"`
	PassedControls        int                                  `json:"passed_controls"`
	FailedControls        int                                  `json:"failed_controls"`
	UnknownControls       int                                  `json:"unknown_controls"`
	NotApplicableControls int                                  `json:"not_applicable_controls"`
	FleetFIPSReady        int                                  `json:"fleet_fips_ready"`
	FleetAuditdReady      int                                  `json:"fleet_auditd_ready"`
	SLA                   models.ComplianceSLABreakdown        `json:"sla"`
	GeneratedAt           time.Time                            `json:"generated_at"`
	Compact               bool                                 `json:"compact"`
	ControlFamilies       []compactControlFamily               `json:"control_families"`
	ControlAssessments    []models.ComplianceControlAssessment `json:"control_assessments"`
	SLAItems              []compactSLAItem                     `json:"sla_items"`
	SLAItemsTotal         int                                  `json:"sla_items_total,omitempty"`
	SLAItemsTruncated     bool                                 `json:"sla_items_truncated,omitempty"`
	HostMatrix            []compactHostMatrixRow               `json:"host_matrix"`
}

func compactComplianceSummaryView(summary models.ComplianceSummary) compactComplianceSummary {
	assessments := make([]models.ComplianceControlAssessment, 0)
	nonPassingByFamily := make(map[string][]string)
	excludedControls := make(map[string]bool)
	for _, a := range summary.ControlAssessments {
		if a.Status == models.ControlOutcomePass || a.Status == models.ControlOutcomeNotApplicable {
			excludedControls[a.ControlID] = true
			continue
		}
		assessments = append(assessments, a)
		nonPassingByFamily[a.Family] = append(nonPassingByFamily[a.Family], a.ControlID)
	}
	families := make([]compactControlFamily, 0, len(summary.ControlFamilies))
	for _, f := range summary.ControlFamilies {
		cf := compactControlFamily{
			Family:                f.Family,
			Name:                  f.Name,
			OpenFindings:          f.OpenFindings,
			Critical:              f.Critical,
			High:                  f.High,
			Medium:                f.Medium,
			Low:                   f.Low,
			Info:                  f.Info,
			Status:                f.Status,
			PassedControls:        f.PassedControls,
			FailedControls:        f.FailedControls,
			UnknownControls:       f.UnknownControls,
			NotApplicableControls: f.NotApplicableControls,
			Controls:              nonPassingByFamily[f.Family],
		}
		families = append(families, cf)
	}
	out := compactComplianceSummary{
		Baseline:              summary.Baseline,
		FedRAMPMode:           summary.FedRAMPMode,
		AssessmentStatus:      summary.AssessmentStatus,
		ReadinessScore:        summary.ReadinessScore,
		ControlPassRate:       summary.ControlPassRate,
		ObservedHosts:         summary.ObservedHosts,
		TotalHosts:            summary.TotalHosts,
		CoveragePercent:       summary.CoveragePercent,
		PassedControls:        summary.PassedControls,
		FailedControls:        summary.FailedControls,
		UnknownControls:       summary.UnknownControls,
		NotApplicableControls: summary.NotApplicableControls,
		FleetFIPSReady:        summary.FleetFIPSReady,
		FleetAuditdReady:      summary.FleetAuditdReady,
		SLA:                   summary.SLA,
		GeneratedAt:           summary.GeneratedAt,
		Compact:               true,
		ControlFamilies:       families,
		ControlAssessments:    assessments,
		SLAItems:              make([]compactSLAItem, 0, min(len(summary.SLAItems), compactComplianceSLACap)),
		HostMatrix:            make([]compactHostMatrixRow, 0, len(summary.HostMatrix)),
	}
	items := summary.SLAItems
	if len(items) > compactComplianceSLACap {
		items = items[:compactComplianceSLACap]
		out.SLAItemsTotal = len(summary.SLAItems)
		out.SLAItemsTruncated = true
	}
	for _, item := range items {
		controls := make([]string, 0, len(item.Controls))
		for _, control := range item.Controls {
			if excludedControls[control] {
				continue
			}
			controls = append(controls, control)
		}
		out.SLAItems = append(out.SLAItems, compactSLAItem{
			POAMID:        item.POAMID,
			FindingID:     item.FindingID,
			HostID:        item.HostID,
			Hostname:      item.Hostname,
			RuleID:        item.RuleID,
			Severity:      item.Severity,
			Status:        item.Status,
			Title:         item.Title,
			Controls:      controls,
			KEV:           item.KEV,
			SLAStatus:     item.SLAStatus,
			DaysRemaining: item.DaysRemaining,
		})
	}
	for _, row := range summary.HostMatrix {
		out.HostMatrix = append(out.HostMatrix, compactHostMatrixRow{
			HostID:          row.HostID,
			Hostname:        row.Hostname,
			HostStatus:      row.HostStatus,
			Collected:       row.Collected,
			FIPSEnabled:     row.FIPSEnabled,
			AuditdActive:    row.AuditdActive,
			MACMode:         row.MACMode,
			OpenFindings:    row.OpenFindings,
			OverdueFindings: row.OverdueFindings,
			PassCount:       row.PassCount,
			TotalChecks:     row.TotalChecks,
		})
	}
	return out
}
