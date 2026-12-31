package store

import (
	"context"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrSCIMUserDisabled = errors.New("scim user disabled")
	ErrSCIMNotFound     = errors.New("scim resource not found")
)

type SCIMUserFilter struct {
	UserName   string
	ExternalID string
	Email      string
	Active     *bool
	Offset     int
	Limit      int
	HasLimit   bool
}

type SCIMGroupFilter struct {
	DisplayName string
	ExternalID  string
	Offset      int
	Limit       int
	HasLimit    bool
}

type SCIMUserUpsertParams struct {
	WorkspaceID       string
	SCIMUserID        string
	UserID            string
	ExternalID        string
	UserName          string
	Email             string
	DisplayName       string
	Active            bool
	RoleName          string
	IsCreate          bool
	IsPatch           bool
	ActiveSet         *bool
	UserNameSet       *string
	ExternalIDSet     *string
	EmailSet          *string
	DisplayNameSet    *string
	ExpectedUpdatedAt *time.Time
	Now               time.Time
	Audit             *GovernanceAuditAppendParams
	BuildAudit        func(user models.SCIMUser, revocation models.CredentialRevocationSummary, now time.Time) (GovernanceAuditAppendParams, error)
}

type SCIMUserDeleteParams struct {
	WorkspaceID string
	SCIMUserID  string
	Now         time.Time
	Audit       *GovernanceAuditAppendParams
	BuildAudit  func(user models.SCIMUser, revocation models.CredentialRevocationSummary, now time.Time) (GovernanceAuditAppendParams, error)
}

type SCIMUserMutationResult struct {
	User        models.SCIMUser
	Revocation  models.CredentialRevocationSummary
	Deleted     bool
	AuditResult *GovernanceAuditAppendResult
}

type SCIMGroupUpsertParams struct {
	WorkspaceID       string
	SCIMGroupID       string
	ExternalID        string
	DisplayName       string
	IsCreate          bool
	IsPatch           bool
	ExternalIDSet     *string
	DisplayNameSet    *string
	ExpectedUpdatedAt *time.Time
	ReplaceMembers    bool
	MemberIDs         []string
	AddMemberIDs      []string
	RemoveMemberIDs   []string
	Now               time.Time
	Audit             *GovernanceAuditAppendParams
	BuildAudit        func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, now time.Time) (GovernanceAuditAppendParams, error)
}

type SCIMGroupDeleteParams struct {
	WorkspaceID string
	SCIMGroupID string
	Now         time.Time
	Audit       *GovernanceAuditAppendParams
	BuildAudit  func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, now time.Time) (GovernanceAuditAppendParams, error)
}

type SCIMGroupMutationResult struct {
	Group       models.SCIMGroup
	Revocations map[string]models.CredentialRevocationSummary
	AuditResult *GovernanceAuditAppendResult
}

type SCIMGroupRoleParams struct {
	WorkspaceID string
	SCIMGroupID string
	MappedRole  string
	Now         time.Time
	Audit       *GovernanceAuditAppendParams
	BuildAudit  func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, now time.Time) (GovernanceAuditAppendParams, error)
}

type SCIMGroupRoleResult = SCIMGroupMutationResult

type RiskAcceptanceCreateParams struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
	Now        time.Time
	Audit      *GovernanceAuditAppendParams
	BuildAudit func(acceptance models.RiskAcceptance, affectedHosts []string, now time.Time) (GovernanceAuditAppendParams, error)
}

type RiskAcceptanceMutationResult struct {
	Acceptance    models.RiskAcceptance
	AffectedHosts []string
	AuditResult   *GovernanceAuditAppendResult
}

type RiskAcceptanceBatchItem struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
}

type ActiveRiskAcceptanceFingerprint struct {
	AcceptanceID string
	TargetType   models.RiskAcceptanceTargetType
	TargetValue  string
	AccHostID    string
	CovHostID    string
	Fingerprint  string
	ExpiresAt    time.Time
}

type RiskAcceptanceBatchCreateParams struct {
	Items      []RiskAcceptanceBatchItem
	Now        time.Time
	Audit      *GovernanceAuditAppendParams
	BuildAudit func(acceptances []models.RiskAcceptance, affectedHosts []string, now time.Time) (GovernanceAuditAppendParams, error)
}

type RiskAcceptanceBatchResult struct {
	Acceptances   []models.RiskAcceptance
	AffectedHosts []string
	AuditResult   *GovernanceAuditAppendResult
}

type RiskAcceptanceRevokeParams struct {
	WorkspaceID  string
	AcceptanceID string
	RevokedBy    string
	RevokeReason string
	Now          time.Time
	Audit        *GovernanceAuditAppendParams
	BuildAudit   func(acceptance models.RiskAcceptance, affectedHosts []string, now time.Time) (GovernanceAuditAppendParams, error)
}

type SuppressionWithAuditParams struct {
	Suppression models.Suppression
	Audit       GovernanceAuditAppendParams
}

type DeleteSuppressionWithAuditParams struct {
	WorkspaceID string
	Fingerprint string
	Audit       GovernanceAuditAppendParams
}

type EnterpriseWorkflowStore interface {
	UpsertSuppressionWithAuditAtomic(ctx context.Context, params SuppressionWithAuditParams) (*GovernanceAuditAppendResult, error)
	DeleteSuppressionWithAuditAtomic(ctx context.Context, params DeleteSuppressionWithAuditParams) (*GovernanceAuditAppendResult, error)

	CreateSCIMToken(ctx context.Context, token models.SCIMToken) error
	GetSCIMTokenByHash(ctx context.Context, tokenHash string) (*models.SCIMToken, error)
	ListSCIMTokens(ctx context.Context, workspaceID string) ([]models.SCIMToken, error)
	TouchSCIMToken(ctx context.Context, workspaceID, tokenID string, usedAt time.Time) error
	RevokeSCIMToken(ctx context.Context, workspaceID, tokenID string, revokedAt time.Time) error
	IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error)
	ProvisionOrUpdateSCIMUserAtomic(ctx context.Context, params SCIMUserUpsertParams) (*SCIMUserMutationResult, error)
	DeleteSCIMUserAtomic(ctx context.Context, params SCIMUserDeleteParams) (*SCIMUserMutationResult, error)
	GetSCIMUser(ctx context.Context, workspaceID, scimUserID string) (*models.SCIMUser, error)
	ListSCIMUsers(ctx context.Context, workspaceID string, filter SCIMUserFilter) ([]models.SCIMUser, int, error)
	UpsertSCIMGroupAtomic(ctx context.Context, params SCIMGroupUpsertParams) (*SCIMGroupMutationResult, error)
	DeleteSCIMGroupAtomic(ctx context.Context, params SCIMGroupDeleteParams) (*SCIMGroupMutationResult, error)
	SetSCIMGroupMappedRoleAuthorized(ctx context.Context, actor MutationActor, params SCIMGroupRoleParams) (*SCIMGroupRoleResult, error)
	GetSCIMGroup(ctx context.Context, workspaceID, scimGroupID string) (*models.SCIMGroup, error)
	ListSCIMGroups(ctx context.Context, workspaceID string, filter SCIMGroupFilter) ([]models.SCIMGroup, int, error)

	CreateRiskAcceptanceAtomic(ctx context.Context, params RiskAcceptanceCreateParams) (*RiskAcceptanceMutationResult, error)
	CreateRiskAcceptancesBatchAtomic(ctx context.Context, params RiskAcceptanceBatchCreateParams) (*RiskAcceptanceBatchResult, error)
	GetRiskAcceptance(ctx context.Context, workspaceID, acceptanceID string) (*models.RiskAcceptance, error)
	ListRiskAcceptances(ctx context.Context, workspaceID string) ([]models.RiskAcceptance, error)
	ListRiskAcceptanceCoverages(ctx context.Context, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error)
	ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error)
	ListActiveRiskAcceptanceFingerprints(ctx context.Context, workspaceID, hostID string, now time.Time) ([]ActiveRiskAcceptanceFingerprint, error)
	RevokeRiskAcceptanceAtomic(ctx context.Context, params RiskAcceptanceRevokeParams) (*RiskAcceptanceMutationResult, error)
	ExpireStaleRiskAcceptances(ctx context.Context, now time.Time) (int64, error)
}
