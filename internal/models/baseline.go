package models

import "time"

const (
	ScanBaselineSchemaVersion = 1

	BaselineHistoryKnown   = "known"
	BaselineHistoryUnknown = "unknown"

	BaselineAdvisoryComplete   = "complete"
	BaselineAdvisoryIncomplete = "incomplete"
	BaselineAdvisorySkipped    = "skipped"
	BaselineAdvisoryFailed     = "failed"

	BaselineCategoryNewInventory        = "newly_observed_inventory"
	BaselineCategoryNewAdvisory         = "newly_published_advisories"
	BaselineCategoryCoverageImprovement = "collector_coverage_improvements"
	BaselineCategoryGenuineRegression   = "genuine_regressions"
	BaselineCategoryUnchanged           = "unchanged"

	MaxBaselineBundleSupersetIDs = 4096
)

type ScanBaseline struct {
	SchemaVersion     int                              `json:"schema_version"`
	CreatedAt         time.Time                        `json:"created_at"`
	Host              ScanBaselineHostBinding          `json:"host"`
	Inventory         ScanBaselineInventory            `json:"inventory"`
	CollectorCoverage map[string]ScanBaselineCollector `json:"collector_coverage"`
	AdvisoryHistory   ScanBaselineAdvisoryHistory      `json:"advisory_history"`
	Findings          []ScanBaselineFinding            `json:"findings"`
}

type ScanBaselineHostBinding struct {
	Mode            string `json:"mode"`
	HostID          string `json:"host_id,omitempty"`
	MachineIDHash   string `json:"machine_id_hash,omitempty"`
	Endpoint        string `json:"endpoint,omitempty"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os,omitempty"`
	Arch            string `json:"arch,omitempty"`
	IdentitySource  string `json:"identity_source"`
	HostFingerprint string `json:"host_fingerprint"`
}

type ScanBaselineFirewallState struct {
	Backend        string `json:"backend"`
	Active         bool   `json:"active"`
	DefaultInbound string `json:"default_inbound,omitempty"`
}

type ScanBaselineInventory struct {
	Packages          []ScanBaselinePackage          `json:"packages"`
	ContainerPackages []ScanBaselineContainerPackage `json:"container_packages"`
	Ports             []ScanBaselinePort             `json:"ports"`
	Containers        []ScanBaselineContainer        `json:"containers"`
	Services          []ScanBaselineService          `json:"services"`
	TLSTargets        []string                       `json:"tls_targets"`
	Firewall          *ScanBaselineFirewallState     `json:"firewall,omitempty"`
}

type ScanBaselinePackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Arch      string `json:"arch,omitempty"`
	Ecosystem string `json:"ecosystem"`
	Manager   string `json:"manager"`
}

type ScanBaselineContainerPackage struct {
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name"`
	Image         string `json:"image"`
	ImageDigest   string `json:"image_digest,omitempty"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	Ecosystem     string `json:"ecosystem"`
	Manager       string `json:"manager"`
}

type ScanBaselinePort struct {
	Protocol      string `json:"protocol"`
	BindAddress   string `json:"bind_address"`
	Port          int    `json:"port"`
	Process       string `json:"process,omitempty"`
	ContainerID   string `json:"container_id,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
}

type ScanBaselineContainer struct {
	ID             string `json:"id,omitempty"`
	Name           string `json:"name"`
	Image          string `json:"image"`
	ImageDigest    string `json:"image_digest,omitempty"`
	State          string `json:"state"`
	RunningAsRoot  bool   `json:"running_as_root"`
	Privileged     bool   `json:"privileged"`
	DockerSock     bool   `json:"docker_sock"`
	HostNetwork    bool   `json:"host_network"`
	HostPID        bool   `json:"host_pid"`
	HostIPC        bool   `json:"host_ipc"`
	ReadOnlyRootfs bool   `json:"read_only_rootfs"`
}

type ScanBaselineService struct {
	Unit        string `json:"unit"`
	ActiveState string `json:"active_state"`
	Process     string `json:"process,omitempty"`
}

type ScanBaselineCollector struct {
	Status                string     `json:"status"`
	Authoritative         bool       `json:"authoritative"`
	Truncated             bool       `json:"truncated,omitempty"`
	CoverageVersion       int        `json:"coverage_version,omitempty"`
	StartedAt             *time.Time `json:"started_at,omitempty"`
	CollectedAt           *time.Time `json:"collected_at,omitempty"`
	PortsCompleteFamilies *bool      `json:"ports_complete_families,omitempty"`
}

type ScanBaselineAdvisoryHistory struct {
	Status                     string                       `json:"status"`
	Reason                     string                       `json:"reason,omitempty"`
	HostPackagesEvaluated      bool                         `json:"host_packages_evaluated"`
	ContainerPackagesEvaluated bool                         `json:"container_packages_evaluated"`
	Sources                    []ScanBaselineAdvisorySource `json:"sources"`
	KnownAdvisories            []ScanBaselineAdvisoryRecord `json:"known_advisories"`
	PolicyFingerprint          string                       `json:"policy_fingerprint"`
}

type ScanBaselineAdvisorySource struct {
	Source               string     `json:"source"`
	Status               string     `json:"status"`
	Reason               string     `json:"reason,omitempty"`
	BundleGeneratedAt    *time.Time `json:"bundle_generated_at,omitempty"`
	BundleAdvisories     int        `json:"bundle_advisories,omitempty"`
	BundleUsable         int        `json:"bundle_usable_advisories,omitempty"`
	BundleEcosystems     []string   `json:"bundle_ecosystems,omitempty"`
	BundleCoverageDigest string     `json:"bundle_coverage_digest,omitempty"`
	BundleAdvisoryIDs    []string   `json:"bundle_advisory_ids,omitempty"`
}

type ScanBaselineAdvisoryRecord struct {
	ID            string   `json:"id"`
	Aliases       []string `json:"aliases,omitempty"`
	Package       string   `json:"package"`
	Version       string   `json:"version,omitempty"`
	Arch          string   `json:"arch,omitempty"`
	Ecosystem     string   `json:"ecosystem,omitempty"`
	ContainerID   string   `json:"container_id,omitempty"`
	ContainerName string   `json:"container_name,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	KEV           bool     `json:"kev,omitempty"`
}

type ScanBaselineFinding struct {
	Fingerprint        string          `json:"fingerprint"`
	RuleID             string          `json:"rule_id"`
	Category           FindingCategory `json:"category"`
	Severity           Severity        `json:"severity"`
	Title              string          `json:"title"`
	Package            string          `json:"package,omitempty"`
	Version            string          `json:"version,omitempty"`
	Arch               string          `json:"arch,omitempty"`
	Ecosystem          string          `json:"ecosystem,omitempty"`
	ContainerID        string          `json:"container_id,omitempty"`
	ContainerName      string          `json:"container_name,omitempty"`
	ContainerImage     string          `json:"container_image,omitempty"`
	Target             string          `json:"target,omitempty"`
	Port               int             `json:"port,omitempty"`
	Protocol           string          `json:"protocol,omitempty"`
	Service            string          `json:"service,omitempty"`
	ExposureLinkage    string          `json:"exposure_linkage,omitempty"`
	Exposed            *bool           `json:"exposed,omitempty"`
	CVEIDs             []string        `json:"cve_ids,omitempty"`
	RequiredCollectors []string        `json:"required_collectors"`
}

type ScanBaselineFindingDelta struct {
	Category    string   `json:"category"`
	Fingerprint string   `json:"fingerprint"`
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	CVEIDs      []string `json:"cve_ids,omitempty"`
}

type ScanBaselineCategoryCounts struct {
	NewlyObservedInventory        int `json:"newly_observed_inventory"`
	NewlyPublishedAdvisories      int `json:"newly_published_advisories"`
	CollectorCoverageImprovements int `json:"collector_coverage_improvements"`
	GenuineRegressions            int `json:"genuine_regressions"`
	Unchanged                     int `json:"unchanged"`
	Resolved                      int `json:"resolved"`
}

type ScanBaselineComparison struct {
	History            string                     `json:"history"`
	HistoryReason      string                     `json:"history_reason,omitempty"`
	HistoryDetail      string                     `json:"history_detail,omitempty"`
	BaselinePath       string                     `json:"baseline_path,omitempty"`
	BaselineCreatedAt  *time.Time                 `json:"baseline_created_at,omitempty"`
	Counts             ScanBaselineCategoryCounts `json:"counts"`
	NewFindings        []ScanBaselineFindingDelta `json:"new_findings,omitempty"`
	ImprovedCollectors []string                   `json:"improved_collectors,omitempty"`
}

type TopImpactAction struct {
	Remediation     string   `json:"remediation"`
	PathsCovered    int      `json:"paths_covered"`
	FindingsCovered int      `json:"findings_covered"`
	MaxPriority     int      `json:"max_priority"`
	MaxSeverity     Severity `json:"max_severity"`
	PathIDs         []string `json:"path_ids"`
}

type TopImpactPlan struct {
	TotalAttackPaths    int               `json:"total_attack_paths"`
	SelectedActionCount int               `json:"selected_action_count"`
	CoveredAttackPaths  int               `json:"covered_attack_paths"`
	CoveredFindings     int               `json:"covered_findings"`
	CoveragePercent     int               `json:"coverage_percent"`
	Actions             []TopImpactAction `json:"actions"`
}
