package store

import (
	"context"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrSAMLUserNotProvisioned = errors.New("saml user not provisioned")
	ErrSAMLIdentityConflict   = errors.New("saml identity conflict")
	ErrSAMLAssertionReplay    = errors.New("saml assertion replay")
	ErrSAMLUserDisabled       = errors.New("saml user disabled")

	ErrSCIMUserDisabled = errors.New("scim user disabled")
	ErrSCIMNotFound     = errors.New("scim resource not found")

	ErrTicketReservationPending = errors.New("ticket reservation pending")
	ErrTicketStaleAttempt       = errors.New("ticket stale attempt")
)

const TicketLinkReservationStaleAfter = 10 * time.Minute

type TicketLinkReservationParams struct {
	Link                         models.TicketLink
	ExpectedIntegrationUpdatedAt *time.Time
	Now                          time.Time
	StaleAfter                   time.Duration
}

type TicketLinkFinalizeParams struct {
	WorkspaceID            string
	LinkID                 string
	ExpectedAttemptVersion int64
	ExternalID             string
	ExternalURL            string
	Status                 string
	SyncState              string
	LastError              string
	LastSyncedAt           *time.Time
	UpdatedAt              time.Time
}

type TicketLinkSyncStateParams struct {
	WorkspaceID             string
	LinkID                  string
	Status                  string
	SyncState               string
	CommentPosted           bool
	RemoteClosed            bool
	VerifiedProofID         string
	OwnerTag                string
	SLADueAt                *time.Time
	LastError               string
	LastSyncedAt            *time.Time
	UpdatedAt               time.Time
	RequireNotClosed        bool
	AllowedStates           []string
	StaleClosingBefore      *time.Time
	ExpectedAttemptVersion  int64
	IncrementAttemptVersion bool
}

type ChatOpsReplayClaimParams struct {
	WorkspaceID   string
	IntegrationID string
	Provider      models.ChatOpsProvider
	ReplayKey     string
	ExpiresAt     time.Time
	Now           time.Time
}

type SAMLAuthnConsumeParams struct {
	RequestID      string
	WorkspaceID    string
	ProviderID     string
	RelayStateHash string
	CSRFNonceHash  string
	Now            time.Time
}

type SAMLAssertionReplayParams struct {
	WorkspaceID string
	ProviderID  string
	AssertionID string
	ExpiresAt   time.Time
	RecordedAt  time.Time
}

type SAMLReconcileParams struct {
	WorkspaceID   string
	ProviderID    string
	IDPEntityID   string
	Subject       string
	Email         string
	RoleName      string
	AutoProvision bool
	NewUserID     string
	Now           time.Time
}

type SAMLReconcileResult struct {
	User        models.User
	Provisioned bool
}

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

type ChatOpsIntegrationUpdateParams struct {
	Integration       models.ChatOpsIntegration
	ExpectedUpdatedAt *time.Time
	ClearLinks        bool
}

type ChatOpsAuthCheck struct {
	IntegrationID    string
	Provider         models.ChatOpsProvider
	ExternalTenantID string
	ExternalUserID   string
	UserID           string
	RequiredPerm     string
}

type ChatOpsAcknowledgeParams struct {
	WorkspaceID            string
	CaseID                 string
	Actor                  string
	Reason                 string
	Now                    time.Time
	AuthCheck              *ChatOpsAuthCheck
	OutboxItems            []models.DeliveryOutboxItem
	BuildChannelOutboxItem func(c models.Case, channelID string) *models.DeliveryOutboxItem
	Audit                  GovernanceAuditAppendParams
}

type SuppressionWithAuditParams struct {
	Suppression models.Suppression
	AuthCheck   *ChatOpsAuthCheck
	Audit       GovernanceAuditAppendParams
}

type DeleteSuppressionWithAuditParams struct {
	WorkspaceID string
	Fingerprint string
	Audit       GovernanceAuditAppendParams
}

type EnterpriseWorkflowStore interface {
	UpsertSIEMSink(ctx context.Context, sink models.SIEMExportSink) error
	GetSIEMSink(ctx context.Context, workspaceID, sinkID string) (*models.SIEMExportSink, error)
	ListSIEMSinks(ctx context.Context, workspaceID string) ([]models.SIEMExportSink, error)
	DeleteSIEMSink(ctx context.Context, workspaceID, sinkID string) error
	RecordSIEMSinkDelivery(ctx context.Context, workspaceID, sinkID string, deliveredAt *time.Time, lastError string) error

	UpsertTicketIntegration(ctx context.Context, integ models.TicketIntegration) error
	UpdateTicketIntegrationAtomic(ctx context.Context, integ models.TicketIntegration, expectedUpdatedAt *time.Time, rejectIfActiveLinks bool) error
	GetTicketIntegration(ctx context.Context, workspaceID, integrationID string) (*models.TicketIntegration, error)
	ListTicketIntegrations(ctx context.Context, workspaceID string) ([]models.TicketIntegration, error)
	DeleteTicketIntegration(ctx context.Context, workspaceID, integrationID string) error
	ReserveTicketLink(ctx context.Context, params TicketLinkReservationParams) (existing *models.TicketLink, reserved bool, attemptVersion int64, err error)
	FinalizeTicketLink(ctx context.Context, params TicketLinkFinalizeParams) error
	GetTicketLink(ctx context.Context, workspaceID, linkID string) (*models.TicketLink, error)
	GetTicketLinkByDedupeKey(ctx context.Context, workspaceID, integrationID, dedupeKey string) (*models.TicketLink, error)
	ListTicketLinks(ctx context.Context, workspaceID, integrationID string) ([]models.TicketLink, error)
	ListTicketLinksByEntity(ctx context.Context, workspaceID, entityType, entityID string) ([]models.TicketLink, error)
	UpdateTicketLinkSyncState(ctx context.Context, params TicketLinkSyncStateParams) error

	UpsertChatOpsIntegration(ctx context.Context, integ models.ChatOpsIntegration) error
	UpdateChatOpsIntegrationClearingLinksAtomic(ctx context.Context, integ models.ChatOpsIntegration) error
	UpdateChatOpsIntegrationAtomic(ctx context.Context, params ChatOpsIntegrationUpdateParams) error
	GetChatOpsIntegration(ctx context.Context, workspaceID, integrationID string) (*models.ChatOpsIntegration, error)
	GetChatOpsIntegrationByIDGlobal(ctx context.Context, integrationID string) (*models.ChatOpsIntegration, error)
	ListChatOpsIntegrations(ctx context.Context, workspaceID string) ([]models.ChatOpsIntegration, error)
	DeleteChatOpsIntegration(ctx context.Context, workspaceID, integrationID string) error
	UpsertChatOpsUserLink(ctx context.Context, link models.ChatOpsUserLink) error
	GetChatOpsUserLink(ctx context.Context, workspaceID, integrationID, externalUserID string) (*models.ChatOpsUserLink, error)
	ListChatOpsUserLinks(ctx context.Context, workspaceID, integrationID string) ([]models.ChatOpsUserLink, error)
	DeleteChatOpsUserLink(ctx context.Context, workspaceID, integrationID, externalUserID string) error
	ClaimChatOpsReplayKey(ctx context.Context, params ChatOpsReplayClaimParams) (bool, error)
	AcknowledgeCaseWithAuditAtomic(ctx context.Context, params ChatOpsAcknowledgeParams) (*models.Case, *GovernanceAuditAppendResult, error)
	UpsertSuppressionWithAuditAtomic(ctx context.Context, params SuppressionWithAuditParams) (*GovernanceAuditAppendResult, error)
	DeleteSuppressionWithAuditAtomic(ctx context.Context, params DeleteSuppressionWithAuditParams) (*GovernanceAuditAppendResult, error)

	UpsertSAMLProvider(ctx context.Context, provider models.SAMLProvider) error
	GetSAMLProvider(ctx context.Context, workspaceID, providerID string) (*models.SAMLProvider, error)
	GetSAMLProviderByIDGlobal(ctx context.Context, providerID string) (*models.SAMLProvider, error)
	ListSAMLProviders(ctx context.Context, workspaceID string) ([]models.SAMLProvider, error)
	DeleteSAMLProvider(ctx context.Context, workspaceID, providerID string) error
	CreateSAMLAuthnRequest(ctx context.Context, req models.SAMLAuthnRequest) error
	ConsumeSAMLAuthnRequest(ctx context.Context, params SAMLAuthnConsumeParams) (*models.SAMLAuthnRequest, error)
	RecordSAMLAssertionReplay(ctx context.Context, params SAMLAssertionReplayParams) error
	ReconcileSAMLUser(ctx context.Context, params SAMLReconcileParams) (*SAMLReconcileResult, error)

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
