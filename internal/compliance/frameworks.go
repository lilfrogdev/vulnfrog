package compliance

import (
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	FrameworkCISKubernetes = "cis_kubernetes"

	EvidenceModeAutomated = "automated"
	EvidenceModePartial   = "partial"
	EvidenceModeManual    = "manual"

	FrameworkStatusPass         = "pass"
	FrameworkStatusFail         = "fail"
	FrameworkStatusUnknown      = "unknown"
	FrameworkStatusManualReview = "manual_review"

	DefaultFrameworkMaxFreshnessAge = 24 * time.Hour
)

type FrameworkInfo struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Description    string   `json:"description,omitempty"`
	TargetDistros  []string `json:"target_distros,omitempty"`
	ControlCount   int      `json:"control_count"`
	AutomatedCount int      `json:"automated_count"`
	PartialCount   int      `json:"partial_count"`
	ManualCount    int      `json:"manual_count"`
}

type HostAnalysisEvidence struct {
	SnapshotID         string
	AnalysisCompleted  bool
	OSVOutcomeRecorded bool
	OSVFailed          bool
}

type FrameworkEvalOptions struct {
	Now                   time.Time
	FindingsVisible       bool
	AnalysisByHost        map[string]HostAnalysisEvidence
	MaxFreshnessAge       time.Duration
	MaxClockSkew          time.Duration
	K8sSnapshots          []store.K8sPostureSnapshot
	K8sSnapshotsTruncated bool
}

type HostControlEvidence struct {
	HostID         string            `json:"host_id"`
	Hostname       string            `json:"hostname"`
	Distro         string            `json:"distro,omitempty"`
	Status         string            `json:"status"`
	Summary        string            `json:"summary"`
	ObservedFields map[string]string `json:"observed_fields,omitempty"`
}

type FrameworkControlResult struct {
	ControlID          string                `json:"control_id"`
	Section            string                `json:"section,omitempty"`
	Title              string                `json:"title"`
	Description        string                `json:"description"`
	EvidenceMode       string                `json:"evidence_mode"`
	Status             string                `json:"status"`
	AutomatedSubstatus string                `json:"automated_substatus,omitempty"`
	EvidenceFields     []string              `json:"evidence_fields,omitempty"`
	ManualGuidance     string                `json:"manual_guidance,omitempty"`
	Remediation        string                `json:"remediation,omitempty"`
	PassedHosts        int                   `json:"passed_hosts"`
	FailedHosts        int                   `json:"failed_hosts"`
	UnknownHosts       int                   `json:"unknown_hosts"`
	ManualHosts        int                   `json:"manual_hosts"`
	HostEvidence       []HostControlEvidence `json:"host_evidence,omitempty"`
}

type FrameworkEvaluation struct {
	Framework            FrameworkInfo            `json:"framework"`
	EvaluatedAt          time.Time                `json:"evaluated_at"`
	TotalHosts           int                      `json:"total_hosts"`
	EligibleHosts        int                      `json:"eligible_hosts"`
	ExcludedHosts        int                      `json:"excluded_hosts"`
	ObservedHosts        int                      `json:"observed_hosts"`
	PassedControls       int                      `json:"passed_controls"`
	FailedControls       int                      `json:"failed_controls"`
	UnknownControls      int                      `json:"unknown_controls"`
	ManualReviewControls int                      `json:"manual_review_controls"`
	AutomatedPassRate    *float64                 `json:"automated_pass_rate"`
	Controls             []FrameworkControlResult `json:"controls"`
}

func ListFrameworks() []FrameworkInfo {
	defs := fwFrameworkDefinitions()
	out := make([]FrameworkInfo, 0, len(defs))
	for _, def := range defs {
		info := def.Info
		info.TargetDistros = append([]string(nil), def.Info.TargetDistros...)
		out = append(out, info)
	}
	return out
}

func ListKubernetesFrameworks() []FrameworkInfo {
	defs := fwKubernetesFrameworkDefinitions()
	out := make([]FrameworkInfo, 0, len(defs))
	for _, def := range defs {
		info := def.Info
		info.TargetDistros = append([]string(nil), def.Info.TargetDistros...)
		out = append(out, info)
	}
	return out
}

func ListAllFrameworks() []FrameworkInfo {
	out := ListFrameworks()
	out = append(out, ListKubernetesFrameworks()...)
	return out
}

func ValidFrameworkID(id string) bool {
	if _, ok := fwFrameworkByID(id); ok {
		return true
	}
	_, ok := fwKubernetesFrameworkByID(id)
	return ok
}

func EvaluateFramework(frameworkID string, hosts []models.Host, snapshots map[string]*models.Snapshot, findings []models.Finding, opts FrameworkEvalOptions) (FrameworkEvaluation, error) {
	if _, ok := fwKubernetesFrameworkByID(frameworkID); ok {
		return fwEvaluateKubernetesFramework(opts.K8sSnapshots, opts)
	}
	return fwEvaluateFramework(frameworkID, hosts, snapshots, findings, opts)
}

func EvaluateKubernetesFramework(snapshots []store.K8sPostureSnapshot, opts FrameworkEvalOptions) (FrameworkEvaluation, error) {
	return fwEvaluateKubernetesFramework(snapshots, opts)
}
