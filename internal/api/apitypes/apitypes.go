package apitypes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

type TestResultResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type HealthResponse struct {
	Ready                *bool    `json:"ready,omitempty"`
	ReadinessReasons     []string `json:"readiness_reasons,omitempty"`
	EvidenceLevel        string   `json:"evidence_level,omitempty"`
	AnalysisPending      int      `json:"analysis_pending,omitempty"`
	AnalysisFailed       int      `json:"analysis_failed,omitempty"`
	AdvisoryStatus       string   `json:"advisory_status,omitempty"`
	OldestPendingSeconds int64    `json:"oldest_pending_seconds,omitempty"`
	Status               string   `json:"status"`
	Version              string   `json:"version"`
	Mode                 string   `json:"mode"`
	FIPSBuild            bool     `json:"fips_build"`
	FIPSEnabled          *bool    `json:"fips_enabled,omitempty"`
	FIPSEnforced         *bool    `json:"fips_enforced,omitempty"`
	FIPSModuleVersion    string   `json:"fips_module_version,omitempty"`
	AirgapMode           bool     `json:"airgap_mode"`
	LogDriver            string   `json:"log_driver"`
	LogRetentionDays     *int     `json:"log_retention_days,omitempty"`
	OIDCEnabled          bool     `json:"oidc_enabled,omitempty"`
	OIDCDisplayName      string   `json:"oidc_display_name,omitempty"`
	TLSMode              string   `json:"tls_mode,omitempty"`
	OutboxPending        int      `json:"outbox_pending,omitempty"`
	OutboxDeadLetter     int      `json:"outbox_dead_letter,omitempty"`
	LogUploadPending     int      `json:"log_upload_pending,omitempty"`
	LogUploadFailed      int      `json:"log_upload_failed,omitempty"`
}

func (h HealthResponse) FIPSEffectiveEnabled() bool {
	if h.FIPSEnabled != nil {
		return *h.FIPSEnabled
	}
	return h.FIPSBuild
}

func (h HealthResponse) IsFIPSEnforced() bool {
	return h.FIPSEnforced != nil && *h.FIPSEnforced
}

func (h HealthResponse) FIPSStatusLabel() string {
	if !h.FIPSEffectiveEnabled() {
		if h.FIPSModuleVersion != "" {
			return fmt.Sprintf("disabled (module %s)", h.FIPSModuleVersion)
		}
		return "disabled"
	}
	if h.IsFIPSEnforced() {
		if h.FIPSModuleVersion != "" {
			return fmt.Sprintf("enabled (enforced, module %s)", h.FIPSModuleVersion)
		}
		return "enabled (enforced)"
	}
	if h.FIPSModuleVersion != "" {
		return fmt.Sprintf("enabled (module %s)", h.FIPSModuleVersion)
	}
	return "enabled"
}

type AuthPrincipal struct {
	Kind          string   `json:"kind"`
	ID            string   `json:"id"`
	UserID        string   `json:"user_id"`
	Email         string   `json:"email"`
	Name          string   `json:"name"`
	WorkspaceID   string   `json:"workspace_id"`
	Role          string   `json:"role"`
	Permissions   []string `json:"permissions"`
	AllWorkspaces bool     `json:"all_workspaces"`
}

type AuthMeResponse struct {
	Principal AuthPrincipal `json:"principal"`
}

type HostDetailResponse struct {
	Host             models.Host                 `json:"host"`
	LatestSnapshot   *models.Snapshot            `json:"latest_snapshot,omitempty"`
	PreviousSnapshot *models.Snapshot            `json:"previous_snapshot,omitempty"`
	Findings         []models.Finding            `json:"findings"`
	AttackSurface    []models.AttackSurfaceEntry `json:"attack_surface"`
	Drift            []models.DriftEvent         `json:"drift"`
}

type ListHostsResponse struct {
	Hosts []models.Host `json:"hosts"`
}

func (r *ListHostsResponse) UnmarshalJSON(data []byte) error {
	return decodeEnvelopeList(data, "hosts", &r.Hosts)
}

type HostTagsUpdateRequest struct {
	Set   map[string]string `json:"set"`
	Unset []string          `json:"unset"`
}

type HostTagsReplaceRequest struct {
	Tags map[string]string `json:"tags"`
}

type HostTagsResponse struct {
	HostID string            `json:"host_id,omitempty"`
	Tags   map[string]string `json:"tags"`
}

type ListFindingsResponse struct {
	Findings []models.Finding `json:"findings"`
}

func (r *ListFindingsResponse) UnmarshalJSON(data []byte) error {
	return decodeEnvelopeList(data, "findings", &r.Findings)
}

func decodeEnvelopeList[T any](data []byte, key string, dst *[]T) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("missing %q field", key)
	}
	if trimmed[0] == '[' {
		var out []T
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return err
		}
		*dst = out
		return nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return err
	}
	raw, ok := env[key]
	if !ok {
		return fmt.Errorf("missing %q field", key)
	}
	var out []T
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	*dst = out
	return nil
}

type FindingSuppressRequest struct {
	Fingerprint  string `json:"fingerprint"`
	Reason       string `json:"reason"`
	HostID       string `json:"host_id"`
	ExpiresHours int    `json:"expires_hours"`
}

type FindingSuppressResponse struct {
	OK bool `json:"ok"`
}

type FindingUnsuppressRequest struct {
	Fingerprint string `json:"fingerprint"`
}

type InventoryPackagesResponse struct {
	Type  string                    `json:"type"`
	Items []models.InventoryPackage `json:"items"`
	Total int                       `json:"total"`
}

type InventoryContainersResponse struct {
	Type  string                      `json:"type"`
	Items []models.InventoryContainer `json:"items"`
	Total int                         `json:"total"`
}

type InventoryServicesResponse struct {
	Type  string                    `json:"type"`
	Items []models.InventoryService `json:"items"`
	Total int                       `json:"total"`
}

type CreateEnrollmentTokenRequest struct {
	Label      string `json:"label"`
	TTLMinutes int    `json:"ttl_minutes,omitempty"`
}

type CreateEnrollmentTokenResponse struct {
	Token          models.EnrollmentToken `json:"token"`
	RawToken       string                 `json:"raw_token"`
	InstallCommand string                 `json:"install_command"`
	PairCommand    string                 `json:"pair_command,omitempty"`
	ServerURL      string                 `json:"server_url"`
}

type ListEnrollmentTokensResponse struct {
	Tokens []models.EnrollmentToken `json:"tokens"`
}

type HostTokenStatusResponse struct {
	HostID             string `json:"host_id"`
	WorkspaceID        string `json:"workspace_id"`
	Generation         int64  `json:"generation"`
	Active             bool   `json:"active"`
	OverlapActive      bool   `json:"overlap_active"`
	PreviousValidUntil string `json:"previous_valid_until,omitempty"`
}

type RotateHostTokenRequest struct {
	ExpectedGeneration int64  `json:"expected_generation"`
	GraceSeconds       *int64 `json:"grace_seconds,omitempty"`
	Mode               string `json:"mode,omitempty"`
}

type RotateHostTokenResponse struct {
	HostID             string `json:"host_id"`
	WorkspaceID        string `json:"workspace_id"`
	Generation         int64  `json:"generation"`
	AgentToken         string `json:"agent_token"`
	PreviousValidUntil string `json:"previous_valid_until,omitempty"`
}

type RevokeHostTokenRequest struct {
	ExpectedGeneration int64  `json:"expected_generation"`
	Target             string `json:"target"`
}

type RevokeHostTokenResponse struct {
	OK         bool  `json:"ok"`
	Generation int64 `json:"generation"`
}

type CaseListResponse struct {
	Cases      []models.Case `json:"cases"`
	NextCursor string        `json:"next_cursor"`
}

type CaseDetailResponse struct {
	Case        models.Case         `json:"case"`
	Findings    []models.Finding    `json:"findings"`
	Changes     []models.CaseChange `json:"changes"`
	Proofs      []models.CaseProof  `json:"proofs,omitempty"`
	ProofIDs    []string            `json:"proof_ids,omitempty"`
	AttackPaths []models.AttackPath `json:"attack_paths"`
}

type CaseMutationResponse struct {
	Case models.Case `json:"case"`
}

type LinkCaseChangeRequest struct {
	Phase               string `json:"phase"`
	Kind                string `json:"kind"`
	RepositoryRef       string `json:"repository_ref"`
	ChangeRef           string `json:"change_ref"`
	CommitDigest        string `json:"commit_digest"`
	ArtifactDigest      string `json:"artifact_digest,omitempty"`
	ExpectedCaseVersion int64  `json:"expected_case_version"`
	IdempotencyKey      string `json:"idempotency_key,omitempty"`
}

type LinkCaseChangeResponse struct {
	ChangeID    string                 `json:"change_id"`
	CaseID      string                 `json:"case_id"`
	CaseVersion int64                  `json:"case_version"`
	Phase       models.CaseChangePhase `json:"phase"`
	Idempotent  bool                   `json:"idempotent"`
}

type CreateMaintenanceWindowRequest struct {
	Scope    string            `json:"scope"`
	HostID   string            `json:"host_id,omitempty"`
	Selector map[string]string `json:"selector,omitempty"`
	StartsAt *time.Time        `json:"starts_at,omitempty"`
	EndsAt   *time.Time        `json:"ends_at,omitempty"`
	Reason   string            `json:"reason"`
}

type ListMaintenanceWindowsResponse struct {
	MaintenanceWindows []models.MaintenanceWindow `json:"maintenance_windows"`
}

type CreateMaintenanceWindowResponse struct {
	MaintenanceWindow models.MaintenanceWindow `json:"maintenance_window"`
}
