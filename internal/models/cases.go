package models

import (
	"strings"
	"time"
)

type AnalysisOrigin string

const (
	OriginSnapshot AnalysisOrigin = "snapshot"
	OriginAdvisory AnalysisOrigin = "advisory"
	OriginPolicy   AnalysisOrigin = "policy"
	OriginRuntime  AnalysisOrigin = "runtime"
)

type CaseState string

const (
	CaseStateOpen                CaseState = "open"
	CaseStateInvestigating       CaseState = "investigating"
	CaseStateChangeProposed      CaseState = "change_proposed"
	CaseStateDeployed            CaseState = "deployed"
	CaseStateVerificationBlocked CaseState = "verification_blocked"
	CaseStateVerified            CaseState = "verified"
	CaseStateClosed              CaseState = "closed"
	CaseStateAcceptedRisk        CaseState = "accepted_risk"
)

func ValidCaseState(s CaseState) bool {
	switch s {
	case CaseStateOpen, CaseStateInvestigating, CaseStateChangeProposed,
		CaseStateDeployed, CaseStateVerificationBlocked, CaseStateVerified,
		CaseStateClosed, CaseStateAcceptedRisk:
		return true
	}
	return false
}

func IsActiveCaseState(s CaseState) bool {
	return ValidCaseState(s) && s != CaseStateClosed
}

type CaseKind string

const (
	CaseKindPackage          CaseKind = "package"
	CaseKindContainerPackage CaseKind = "container_package"
	CaseKindPort             CaseKind = "port"
	CaseKindSSH              CaseKind = "ssh"
	CaseKindTLS              CaseKind = "tls"
	CaseKindFallback         CaseKind = "fallback"
)

func ValidCaseKind(k CaseKind) bool {
	switch k {
	case CaseKindPackage, CaseKindContainerPackage, CaseKindPort,
		CaseKindSSH, CaseKindTLS, CaseKindFallback:
		return true
	}
	return false
}

type CaseChangeKind string

const (
	CaseChangeKindCommit      CaseChangeKind = "commit"
	CaseChangeKindPullRequest CaseChangeKind = "pull_request"
	CaseChangeKindDeployment  CaseChangeKind = "deployment"
)

func ValidCaseChangeKind(k CaseChangeKind) bool {
	switch k {
	case CaseChangeKindCommit, CaseChangeKindPullRequest, CaseChangeKindDeployment:
		return true
	}
	return false
}

type CaseChangePhase string

const (
	CaseChangePhaseProposed   CaseChangePhase = "proposed"
	CaseChangePhaseDeployed   CaseChangePhase = "deployed"
	CaseChangePhaseSuperseded CaseChangePhase = "superseded"
)

func ValidCaseChangePhase(p CaseChangePhase) bool {
	switch p {
	case CaseChangePhaseProposed, CaseChangePhaseDeployed, CaseChangePhaseSuperseded:
		return true
	}
	return false
}

const (
	CaseResolutionVerified      = "verified"
	CaseResolutionManual        = "manual"
	CaseResolutionFalsePositive = "false_positive"
	CaseResolutionMitigated     = "mitigated"
	CaseResolutionWontFix       = "wont_fix"
)

func ValidManualResolutionKind(kind string) bool {
	switch kind {
	case CaseResolutionManual, CaseResolutionFalsePositive, CaseResolutionMitigated, CaseResolutionWontFix:
		return true
	}
	return false
}

func ValidCommitDigest(s string) bool {
	switch {
	case strings.HasPrefix(s, "sha1:"):
		return len(s) == len("sha1:")+40 && isLowerHex(s[len("sha1:"):])
	case strings.HasPrefix(s, "sha256:"):
		return len(s) == len("sha256:")+64 && isLowerHex(s[len("sha256:"):])
	default:
		return false
	}
}

func ValidArtifactDigest(s string) bool {
	if s == "" {
		return true
	}
	switch {
	case strings.HasPrefix(s, "sha256:"):
		return len(s) == len("sha256:")+64 && isLowerHex(s[len("sha256:"):])
	case strings.HasPrefix(s, "sha384:"):
		return len(s) == len("sha384:")+96 && isLowerHex(s[len("sha384:"):])
	case strings.HasPrefix(s, "sha512:"):
		return len(s) == len("sha512:")+128 && isLowerHex(s[len("sha512:"):])
	default:
		return false
	}
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

const (
	DeliveryKindCaseAlert  = "case_alert"
	DeliveryKindCaseWakeup = "case_wakeup"
	DeliveryKindCaseOpened = "case_opened"
)

const (
	MaxCaseTargetJSONBytes        = 2 << 10
	MaxCaseDeliveryStateJSONBytes = 16 << 10
	MaxCasePredicatesJSONBytes    = 32 << 10
	MaxProofPayloadJSONBytes      = 32 << 10
	MaxMaintenanceWindowDuration  = 30 * 24 * time.Hour
)

type CaseTarget struct {
	Kind          CaseKind `json:"kind"`
	Ecosystem     string   `json:"ecosystem,omitempty"`
	Manager       string   `json:"manager,omitempty"`
	PackageName   string   `json:"package_name,omitempty"`
	CaseSensitive bool     `json:"case_sensitive,omitempty"`
	Arch          string   `json:"arch,omitempty"`
	ImageID       string   `json:"image_id,omitempty"`
	Protocol      string   `json:"protocol,omitempty"`
	Port          int      `json:"port,omitempty"`
	NetNamespace  string   `json:"net_namespace,omitempty"`
	BindScope     string   `json:"bind_scope,omitempty"`
	SSHFamily     string   `json:"ssh_family,omitempty"`
	ConfigID      string   `json:"config_id,omitempty"`
	TLSSource     string   `json:"tls_source,omitempty"`
	TLSEndpoint   string   `json:"tls_endpoint,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
}

type CaseChannelDeliveryState struct {
	DedupKey         string `json:"dedup_key,omitempty"`
	TriggerAttempted bool   `json:"trigger_attempted,omitempty"`
	Triggered        bool   `json:"triggered,omitempty"`
	Acknowledged     bool   `json:"acknowledged,omitempty"`
	Resolved         bool   `json:"resolved,omitempty"`
	DesiredAction    string `json:"desired_action,omitempty"`
	LastAction       string `json:"last_action,omitempty"`
	LastActionAtMs   int64  `json:"last_action_at_ms,omitempty"`
}

type Case struct {
	WorkspaceID          string                              `json:"workspace_id"`
	ID                   string                              `json:"id"`
	HostID               string                              `json:"host_id"`
	Hostname             string                              `json:"hostname,omitempty"`
	CaseKey              []byte                              `json:"-"`
	CaseKeyHex           string                              `json:"case_key,omitempty"`
	Episode              int                                 `json:"episode"`
	Kind                 CaseKind                            `json:"kind"`
	Target               CaseTarget                          `json:"target"`
	TargetJSON           string                              `json:"-"`
	State                CaseState                           `json:"state"`
	Severity             Severity                            `json:"severity"`
	Version              int64                               `json:"version"`
	MemberHash           []byte                              `json:"-"`
	MemberHashHex        string                              `json:"member_hash,omitempty"`
	CreatedMs            int64                               `json:"created_ms"`
	UpdatedMs            int64                               `json:"updated_ms"`
	LastSeenMs           int64                               `json:"last_seen_ms"`
	AcknowledgedBy       string                              `json:"acknowledged_by,omitempty"`
	AcknowledgedMs       *int64                              `json:"acknowledged_ms,omitempty"`
	ActiveChangeID       string                              `json:"active_change_id,omitempty"`
	BlockedReason        string                              `json:"blocked_reason,omitempty"`
	AcceptedUntilMs      *int64                              `json:"accepted_until_ms,omitempty"`
	ResolutionKind       string                              `json:"resolution_kind,omitempty"`
	ResolutionReason     string                              `json:"resolution_reason,omitempty"`
	ClosedMs             *int64                              `json:"closed_ms,omitempty"`
	DetachedMs           *int64                              `json:"detached_ms,omitempty"`
	DeliveryState        map[string]CaseChannelDeliveryState `json:"delivery_state,omitempty"`
	DeliveryStateJSON    string                              `json:"-"`
	OpenNotified         bool                                `json:"-"`
	OpenNotifiedSeverity Severity                            `json:"-"`
	ActiveFindingCount   int                                 `json:"active_finding_count,omitempty"`
	RouteInputsHash      string                              `json:"route_inputs_hash,omitempty"`
}

type CaseFinding struct {
	WorkspaceID  string          `json:"workspace_id"`
	CaseID       string          `json:"case_id"`
	FindingID    string          `json:"finding_id"`
	Fingerprint  string          `json:"fingerprint"`
	RuleID       string          `json:"rule_id"`
	Category     FindingCategory `json:"category"`
	TargetHash   []byte          `json:"-"`
	FirstSeenMs  int64           `json:"first_seen_ms"`
	LastSeenMs   int64           `json:"last_seen_ms"`
	Active       bool            `json:"active"`
	EvidenceHash []byte          `json:"-"`
}

type CaseChange struct {
	WorkspaceID        string          `json:"workspace_id"`
	ID                 string          `json:"id"`
	CaseID             string          `json:"case_id"`
	IdempotencyKey     string          `json:"idempotency_key"`
	RequestHash        []byte          `json:"-"`
	Kind               CaseChangeKind  `json:"kind"`
	RepositoryRef      string          `json:"repository_ref"`
	ChangeRef          string          `json:"change_ref"`
	CommitDigest       string          `json:"commit_digest"`
	ArtifactDigest     string          `json:"artifact_digest,omitempty"`
	Phase              CaseChangePhase `json:"phase"`
	ActorKind          string          `json:"actor_kind"`
	ActorID            string          `json:"actor_id"`
	CreatedMs          int64           `json:"created_ms"`
	DeployedMs         *int64          `json:"deployed_ms,omitempty"`
	DeploymentRevision *int64          `json:"deployment_revision,omitempty"`
	BaselineSnapshotID string          `json:"baseline_snapshot_id,omitempty"`
	BaselineMemberHash []byte          `json:"-"`
	PredicateVersion   *int            `json:"predicate_version,omitempty"`
	PredicatesJSON     string          `json:"predicates_json,omitempty"`
}

type MaintenanceWindowScope string

const (
	MaintenanceScopeWorkspace MaintenanceWindowScope = "workspace"
	MaintenanceScopeHost      MaintenanceWindowScope = "host"
	MaintenanceScopeTags      MaintenanceWindowScope = "tags"
)

func ValidMaintenanceWindowScope(s MaintenanceWindowScope) bool {
	switch s {
	case MaintenanceScopeWorkspace, MaintenanceScopeHost, MaintenanceScopeTags:
		return true
	}
	return false
}

type MaintenanceWindow struct {
	WorkspaceID  string                 `json:"workspace_id"`
	ID           string                 `json:"id"`
	Scope        MaintenanceWindowScope `json:"scope"`
	HostID       string                 `json:"host_id,omitempty"`
	Selector     map[string]string      `json:"selector,omitempty"`
	SelectorJSON string                 `json:"-"`
	StartsMs     int64                  `json:"starts_ms"`
	EndsMs       int64                  `json:"ends_ms"`
	Reason       string                 `json:"reason"`
	CreatedBy    string                 `json:"created_by"`
	CreatedMs    int64                  `json:"created_ms"`
	CancelledMs  *int64                 `json:"cancelled_ms,omitempty"`
	Version      int64                  `json:"version"`
}

type HostCaseState struct {
	WorkspaceID            string `json:"workspace_id"`
	HostID                 string `json:"host_id"`
	Revision               int64  `json:"revision"`
	LatestSnapshotID       string `json:"latest_snapshot_id,omitempty"`
	CaseGeneration         int64  `json:"case_generation"`
	CasePending            bool   `json:"case_pending"`
	VerificationSnapshotID string `json:"verification_snapshot_id,omitempty"`
	VerificationCaseGen    int64  `json:"verification_case_gen,omitempty"`
	EvidenceEpoch          string `json:"evidence_epoch,omitempty"`
}

type SnapshotEvidenceMeta struct {
	WorkspaceID        string `json:"workspace_id"`
	SnapshotID         string `json:"snapshot_id"`
	HostID             string `json:"host_id"`
	EvidenceEpoch      string `json:"evidence_epoch,omitempty"`
	CollectorsJSON     string `json:"collectors_json"`
	OSVFailed          bool   `json:"osv_failed,omitempty"`
	OSVOutcomeRecorded bool   `json:"osv_outcome_recorded,omitempty"`
	CollectedAtPresent bool   `json:"collected_at_present,omitempty"`
	CreatedMs          int64  `json:"created_ms"`
}

type StormState struct {
	StormBucketMs      int64 `json:"storm_bucket_ms"`
	StormCount         int   `json:"storm_count"`
	StormPausedUntilMs int64 `json:"storm_paused_until_ms"`
}

type CaseBinding struct {
	WorkspaceID     string `json:"workspace_id"`
	CaseID          string `json:"case_id"`
	WakeupID        string `json:"wakeup_id"`
	WakeupUpdatedAt string `json:"wakeup_updated_at,omitempty"`
	BindingHash     []byte `json:"-"`
	Resource        string `json:"resource"`
}
