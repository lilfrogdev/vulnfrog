package externalscan

import (
	"encoding/json"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	FormatTrivySARIF    = "trivy-sarif"
	FormatCycloneDXJSON = "cyclonedx-json"

	DecisionPass    = "pass"
	DecisionFail    = "fail"
	DecisionUnknown = "unknown"

	ConfidenceExactDigest  = "exact_digest"
	ConfidenceExactPackage = "exact_package"
	ConfidenceContextual   = "contextual"
)

type Subject struct {
	Kind   string `json:"kind,omitempty"`
	Digest string `json:"digest,omitempty"`
	Ref    string `json:"ref,omitempty"`
}
type Policy struct {
	FailOn        models.Severity `json:"fail_on,omitempty"`
	FailOnKEV     bool            `json:"fail_on_kev"`
	FailOnUnknown *bool           `json:"fail_on_unknown,omitempty"`
}
type EvaluateRequest struct {
	Format        string          `json:"format"`
	Subject       *Subject        `json:"subject,omitempty"`
	Policy        Policy          `json:"policy"`
	CorrelateLive bool            `json:"correlate_live,omitempty"`
	Report        json.RawMessage `json:"report"`
}
type PolicyInput struct {
	FailOn        *models.Severity `json:"fail_on,omitempty"`
	FailOnKEV     *bool            `json:"fail_on_kev,omitempty"`
	FailOnUnknown *bool            `json:"fail_on_unknown,omitempty"`
}
type EvaluateRequestInput struct {
	Format        string          `json:"format"`
	Subject       *Subject        `json:"subject,omitempty"`
	Policy        *PolicyInput    `json:"policy,omitempty"`
	CorrelateLive bool            `json:"correlate_live,omitempty"`
	Report        json.RawMessage `json:"report"`
}
type EffectivePolicy struct {
	FailOn        models.Severity `json:"fail_on"`
	FailOnKEV     bool            `json:"fail_on_kev"`
	FailOnUnknown bool            `json:"fail_on_unknown"`
}
type AppliedException struct {
	ExceptionID string    `json:"exception_id"`
	FindingID   string    `json:"finding_id"`
	RuleID      string    `json:"rule_id"`
	PackageName string    `json:"package_name"`
	Ecosystem   string    `json:"ecosystem"`
	Reason      string    `json:"reason"`
	ExpiresAt   time.Time `json:"expires_at"`
}
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low,omitempty"`
	Unknown  int `json:"unknown"`
}
type AdvisorySourceInfo struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest,omitempty"`
}
type LiveMatch struct {
	HostID        string `json:"host_id"`
	Hostname      string `json:"hostname"`
	Confidence    string `json:"confidence"`
	MatchBasis    string `json:"match_basis"`
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	ImageDigest   string `json:"image_digest,omitempty"`
	PackageName   string `json:"package_name,omitempty"`
	Version       string `json:"version,omitempty"`
	Architecture  string `json:"architecture,omitempty"`
}
type Violation struct {
	ID           string          `json:"id"`
	RuleID       string          `json:"rule_id"`
	Severity     models.Severity `json:"severity"`
	KEV          bool            `json:"kev,omitempty"`
	PackageName  string          `json:"package_name,omitempty"`
	Version      string          `json:"version,omitempty"`
	FixedVersion string          `json:"fixed_version,omitempty"`
	Ecosystem    string          `json:"ecosystem,omitempty"`
	Reason       string          `json:"reason"`
	LiveMatched  bool            `json:"live_matched,omitempty"`
}
type GraphOverlay struct {
	Source string             `json:"source"`
	Nodes  []models.GraphNode `json:"nodes,omitempty"`
	Edges  []models.GraphEdge `json:"edges,omitempty"`
}
type EvaluateResponse struct {
	SchemaVersion      int                 `json:"schema_version"`
	Decision           string              `json:"decision"`
	Complete           bool                `json:"complete"`
	Summary            Summary             `json:"summary"`
	ComponentsAssessed int                 `json:"components_assessed"`
	Matches            []LiveMatch         `json:"matches"`
	Violations         []Violation         `json:"violations"`
	AdvisorySource     *AdvisorySourceInfo `json:"advisory_source,omitempty"`
	Overlay            *GraphOverlay       `json:"overlay,omitempty"`
	EffectivePolicy    *EffectivePolicy    `json:"effective_policy,omitempty"`
	ExceptionsApplied  []AppliedException  `json:"exceptions_applied,omitempty"`
	Warnings           []string            `json:"warnings,omitempty"`
	ReportDigest       string              `json:"report_digest,omitempty"`
}
type LiveHostInput struct {
	Host     models.Host
	Snapshot *models.Snapshot
}
type EvaluateOptions struct {
	Live                 []LiveHostInput
	OfflineBundle        *analyzer.OfflineBundle
	BundleVerified       bool
	AdvisorySource       *AdvisorySourceInfo
	BundleDigest         string
	IsKEV                func(cveID string) bool
	KEVUnavailableReason string
	Timeout              time.Duration
	WorkspaceScanGate    *models.ScanGatePolicy
	PolicyInput          *PolicyInput
	Now                  func() time.Time
}
type finding struct {
	ID             string
	RuleID         string
	Severity       models.Severity
	KEV            bool
	PackageName    string
	Version        string
	FixedVersion   string
	Ecosystem      string
	CorrelationEco string
	Arch           string
	ReliablePkg    bool
	Reason         string
}
