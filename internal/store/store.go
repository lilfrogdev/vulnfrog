package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/govhash"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrNotFound      = models.ErrNotFound
	ErrConflict      = errors.New("record already exists")
	ErrInUse         = errors.New("record is in use")
	ErrSystemRole    = errors.New("system role cannot be modified or deleted")
	ErrLastOwner     = errors.New("cannot remove or demote the last workspace owner")
	ErrLastWorkspace = errors.New("cannot delete the last remaining workspace")

	ErrAuditWorkspaceNotFound = errors.New("audit workspace not found")

	ErrForbidden              = errors.New("forbidden")
	ErrWakeupDelegationDenied = errors.New("wakeup token delegation denied")

	ErrAlreadyInitialized        = errors.New("already initialized")
	ErrOIDCUserNotProvisioned    = errors.New("oidc user not provisioned")
	ErrOIDCIdentityConflict      = errors.New("oidc identity conflict")
	ErrStaleRevision             = errors.New("stale host revision")
	ErrAnalysisGenerationChanged = errors.New("host analysis generation changed")
	ErrSuppressionStateChanged   = errors.New("suppression state changed")
	ErrEvidenceExpired           = errors.New("snapshot evidence expired")
	ErrQueueFull                 = errors.New("analysis queue full")
	ErrTokenExpired              = errors.New("token expired")
	ErrTokenAlreadyRevoked       = errors.New("token already revoked")
	ErrOAuthClientLimitReached   = errors.New("dynamic oauth client limit reached")

	ErrPairingCapacity       = errors.New("pending pairing capacity reached")
	ErrRoleHasPendingInvites = errors.New("cannot expand role permissions while pending invitations exist")

	ErrStaleCaseVersion    = errors.New("stale case version")
	ErrIdempotencyConflict = errors.New("idempotency key conflict")
	ErrInvalidTransition   = errors.New("invalid case state transition")
	ErrCaseDetached        = errors.New("case is detached or closed")
	ErrProofImmutable      = errors.New("case proof is immutable")

	ErrHostTokenStaleGeneration = errors.New("stale host token generation")
	ErrHostTokenOverlapActive   = errors.New("host token overlap is active")
	ErrHostTokenNoOverlap       = errors.New("host token overlap is not active")
	ErrHostTokenInactive        = errors.New("host agent token is inactive")
	ErrHostTokenUnauthorized    = errors.New("host agent token is unauthorized")
	ErrBusy                     = errors.New("database is busy")
	ErrInventoryBlockCorrupt    = errors.New("snapshot inventory block corrupt")
)

const (
	HostTokenRotateModeOverlap        = "overlap"
	HostTokenRotateModeImmediate      = "immediate"
	HostTokenRotateModeReplacePending = "replace_pending"

	HostTokenRevokeTargetPrevious = "previous"
	HostTokenRevokeTargetAll      = "all"

	DefaultHostTokenGrace = 15 * time.Minute
	MinHostTokenGrace     = 60 * time.Second
	MaxHostTokenGrace     = 3600 * time.Second
)

type AgentCredentialMatch struct {
	HostID            string
	WorkspaceID       string
	Hostname          string
	Generation        int64
	Previous          bool
	PreviousExpiresAt *time.Time
}

type HostTokenStatus struct {
	HostID             string
	WorkspaceID        string
	Generation         int64
	Active             bool
	OverlapActive      bool
	PreviousValidUntil *time.Time
}

type RotateHostTokenParams struct {
	WorkspaceID        string
	HostID             string
	ExpectedGeneration int64
	NewHash            string
	Grace              time.Duration
	Mode               string
	Audit              GovernanceAuditAppendParams
	BuildAudit         func(newGeneration int64, previousValidUntil *time.Time, now time.Time) (GovernanceAuditAppendParams, error)
	NowFunc            func() time.Time
}

type RotateHostTokenResult struct {
	HostID             string
	WorkspaceID        string
	Generation         int64
	PreviousValidUntil *time.Time
	AuditResult        *GovernanceAuditAppendResult
}

type RevokeHostTokenParams struct {
	WorkspaceID        string
	HostID             string
	ExpectedGeneration int64
	Target             string
	Audit              GovernanceAuditAppendParams
	BuildAudit         func(newGeneration int64, changed bool, now time.Time) (GovernanceAuditAppendParams, error)
	NowFunc            func() time.Time
}

type RevokeHostTokenResult struct {
	HostID      string
	WorkspaceID string
	Generation  int64
	Changed     bool
	AuditResult *GovernanceAuditAppendResult
}

type AgentTokenConfirmation struct {
	PresentedHash string
	NowFunc       func() time.Time
	BuildAudit    func(workspaceID, hostID string, generation int64, now time.Time) (GovernanceAuditAppendParams, error)
}

type AgentTokenConfirmResult struct {
	Confirmed   bool
	Generation  int64
	AuditResult *GovernanceAuditAppendResult
}

const (
	MaxPendingPairingsPerWorkspace       = 256
	MaxPendingPairingsGlobal             = 4096
	MaxUnauthPendingPairingsPerWorkspace = 192
	MaxUnauthPendingPairingsGlobal       = 3072
	ExpiredPairingRetention              = 15 * time.Minute
)

type MutationActorKind string

const (
	MutationActorUser   MutationActorKind = "user"
	MutationActorOAuth  MutationActorKind = "oauth"
	MutationActorAPIKey MutationActorKind = "api_key"
)

type MutationActor struct {
	Kind          MutationActorKind
	ID            string
	SessionID     string
	UserID        string
	WorkspaceID   string
	AllWorkspaces bool
	PermCeiling   []string
}

type RolePatch struct {
	Name        *string
	Description *string
	Permissions *[]string
}

type WakeupTokenMintParams struct {
	WorkspaceID         string
	WakeupID            string
	ExpectedUpdatedAt   time.Time
	ExpectedURL         string
	CaseID              string
	ExpectedCaseVersion int64
	TriggerFindingID    string
	TriggerEvent        string
	Resource            string
	Token               models.OAuthToken
	Now                 time.Time
	NowFunc             func() time.Time
}

func ComputeWakeupBindingHash(workspaceID, wakeupID, wakeupUpdatedAt, destinationURL, delegatorType, delegatorUserID, delegatorKeyID, caseID, resource string) []byte {
	parts := []string{workspaceID, wakeupID, wakeupUpdatedAt, destinationURL, delegatorType, delegatorUserID, delegatorKeyID, caseID, resource}
	total := len("vulnfrog.wakeup-binding.v1\x00")
	for _, p := range parts {
		total += 4 + len(p)
	}
	buf := make([]byte, 0, total)
	buf = append(buf, "vulnfrog.wakeup-binding.v1\x00"...)
	for _, p := range parts {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(p)))
		buf = append(buf, p...)
	}
	sum := sha256.Sum256(buf)
	out := make([]byte, 32)
	copy(out, sum[:])
	return out
}

type PendingCaseHost = models.HostCaseState

type HistoryRetentionOptions struct {
	HistoryDays  int
	SnapshotDays int
}

type CaseFindingCategory struct {
	CaseID          string
	FindingID       string
	Active          bool
	LinkCategory    models.FindingCategory
	FindingExists   bool
	FindingCategory models.FindingCategory
}

type OpenCaseFindings struct {
	ActiveLinkCount int
	Findings        []models.Finding
	MaxSeverity     models.Severity
}

type CaseFilter struct {
	HostID    string
	State     models.CaseState
	States    []models.CaseState
	Kind      models.CaseKind
	Severity  models.Severity
	Cursor    string
	Limit     int
	OrderByID bool
}

type CaseBlockedUpdate struct {
	CaseID          string
	ExpectedVersion int64
	ActiveChangeID  string
	Reason          string
	UpdatedMs       int64
}

type CaseReconcileHostUpdate struct {
	WorkspaceID                string
	HostID                     string
	ExpectedCaseGeneration     int64
	ExpectedHostRevision       int64
	ExpectedSnapshotID         string
	NowMs                      int64
	UpsertCases                []models.Case
	CaseFindings               map[string][]models.CaseFinding
	DeactivateCaseIDs          []string
	RetireVerifiedCaseIDs      []string
	BlockedUpdates             []CaseBlockedUpdate
	ExpectedActiveCaseVersions map[string]int64
	OutboxItems                []models.DeliveryOutboxItem
	ClearCasePending           bool
}

type CommitCaseVerificationParams struct {
	WorkspaceID            string
	SigningPublicKey       *ecdsa.PublicKey
	CaseID                 string
	ExpectedCaseVersion    int64
	ExpectedHostRev        int64
	ExpectedSnapshotID     string
	ExpectedChangeID       string
	ExpectedCaseGeneration int64
	ExpectedEvidenceEpoch  string
	ExpectedMemberHash     []byte
	Proof                  models.CaseProof
	GovernanceAudit        GovernanceAuditAppendParams
	OutboxItems            []models.DeliveryOutboxItem
	AutoClose              bool
	NowMs                  int64
	BuildChannelOutboxItem func(c models.Case, channelID string) *models.DeliveryOutboxItem
}

type CommitCaseVerificationResult struct {
	Case            models.Case
	Proof           models.CaseProof
	GovernanceEntry models.GovernanceChainEntry
	AuditResult     *GovernanceAuditAppendResult
}

type RecordCaseChangeParams struct {
	WorkspaceID            string
	CaseID                 string
	ExpectedCaseVersion    int64
	ExpectedCaseGeneration int64
	Change                 models.CaseChange
	NewEvidenceEpoch       string
	NowMs                  int64
}

type RecordCaseChangeResult struct {
	Case          models.Case
	Change        models.CaseChange
	IdempotentHit bool
	EvidenceEpoch string
}

type CaseLifecycleTransitionParams struct {
	WorkspaceID            string
	CaseID                 string
	ExpectedCaseVersion    int64
	Actor                  string
	Reason                 string
	ResolutionKind         string
	AcceptedUntilMs        *int64
	NowMs                  int64
	OutboxItems            []models.DeliveryOutboxItem
	BuildChannelOutboxItem func(c models.Case, channelID string) *models.DeliveryOutboxItem
}

type CompleteCaseAlertDeliveryParams struct {
	WorkspaceID             string
	CaseID                  string
	ChannelID               string
	Action                  string
	DedupKey                string
	NowMs                   int64
	ReconciledAckOutbox     *models.DeliveryOutboxItem
	ReconciledResolveOutbox *models.DeliveryOutboxItem
}

// OIDCReconcileParams describes one atomic OIDC identity and membership reconciliation.
type OIDCReconcileParams struct {
	WorkspaceID   string
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	RoleName      string
	AutoProvision bool
	NewUserID     string
	Now           time.Time
}

// OIDCReconcileResult reports the reconciled user and whether it was newly provisioned.
type OIDCReconcileResult struct {
	User        models.User
	Provisioned bool
}

type FindingFilter struct {
	HostID        string
	HostIDs       []string
	RuleID        string
	Fingerprints  []string
	Severity      models.Severity
	Status        models.FindingStatus
	ExcludeStatus models.FindingStatus
	Category      models.FindingCategory
	Categories    []models.FindingCategory
	Query         string
	Tags          map[string]string
	Limit         int
}

type InventoryFilter struct {
	HostID     string
	Query      string
	PublicOnly bool
	Limit      int
}

func HasCollectorGap(facts models.SnapshotFacts) bool {
	for name := range facts.CollectorReports {
		switch facts.CollectorReportFor(name).Status {
		case models.CollectorStatusUnavailable, models.CollectorStatusPartial:
			return true
		}
	}
	for _, st := range facts.Collectors {
		if _, ok := facts.CollectorReports[st.Name]; !ok && !st.OK {
			return true
		}
	}
	return false
}

const CurrentSnapshotProjectionVersion = 1

type SnapshotProjectionKind string

const (
	SnapshotProjectionRuntime    SnapshotProjectionKind = "runtime"
	SnapshotProjectionFIM        SnapshotProjectionKind = "fim"
	SnapshotProjectionCompliance SnapshotProjectionKind = "compliance"
	SnapshotProjectionCrypto     SnapshotProjectionKind = "crypto"
	SnapshotProjectionProcesses  SnapshotProjectionKind = "processes"
)

type DBStats struct {
	PageCount     int64 `json:"page_count"`
	FreelistCount int64 `json:"freelist_count"`
	PageSize      int64 `json:"page_size"`
	WALBytes      int64 `json:"wal_bytes"`
}

type HostSnapshotSummary struct {
	HostID                 string
	HasCollectorGap        bool
	RuntimeEventsDropped   int64
	RuntimeDeliveryDropped int64
	ExposedPortCount       int
	LatestCollectedAt      time.Time
	SurfaceJSON            string
}

type FleetFindingOverview struct {
	Counts           models.SeverityCounts
	ToxicComboCount  int
	TopToxicFindings []models.Finding
}

const GovernanceAuditDomainSeparator = govhash.DomainSeparator

var GovernanceGenesisPrevHash = govhash.GenesisPrevHash

// ComputeGovernanceEntryHash computes the canonical SHA-256 chain link digest.
func ComputeGovernanceEntryHash(workspaceID string, seq int64, prevHash [32]byte, eventID string, eventTimeMs int64, payloadHash [32]byte) [32]byte {
	return govhash.EntryHash(workspaceID, seq, prevHash, eventID, eventTimeMs, payloadHash)
}

// GovernancePruneLeaseTTL bounds an abandoned prune_active marker across crashes.
const GovernancePruneLeaseTTL = 30 * time.Minute

type GovernanceAuditAppendParams struct {
	WorkspaceID   string
	EventID       string
	EventTimeMs   int64
	PayloadHash   [32]byte
	OutboxID      string
	PayloadJSON   string
	LeaseDuration time.Duration
	Now           time.Time
}

type GovernanceAuditAppendResult struct {
	Entry            models.GovernanceChainEntry
	OutboxID         string
	Attempts         int
	LeaseAcquired    bool
	AlreadyDelivered bool
}

type GovernanceAuditSnapshot struct {
	Meta         models.GovernanceChainMeta
	HeadSeq      int64
	ActiveOutbox map[string]string
}

type InlineSnapshotRecovery struct {
	Packages                      []models.PackageInfo
	ContainerPackages             []models.ContainerPackageInfo
	AllowMissingPackages          bool
	AllowMissingContainerPackages bool
}

type CommitAnalysisOptions struct {
	ResolvedEvidencePatches      map[string]map[string]any
	KnownActiveSuppressionFPs    map[string]struct{}
	KnownActiveRiskAcceptanceIDs map[string]struct{}
	EnforceSuppressionParity     bool
	ExpectedCaseGeneration       *int64
	EvidenceExpiry               time.Time
	Now                          func() time.Time
}

type Store interface {
	FleetStore
	FindingsStore
	CaseStore
	AuthRBACStore
	OutboxStore
	GovernanceStore
	EnterpriseStore

	GetDBStats(ctx context.Context) (DBStats, error)
	Close() error
	Ping(ctx context.Context) error
}

type FleetStore interface {
	// Workspaces & Policies
	EnsureWorkspace(ctx context.Context, ws models.Workspace) error
	GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error)
	GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error)
	UpsertPolicy(ctx context.Context, policy models.Policy) error

	// Workspaces (extended)
	ListWorkspaces(ctx context.Context) ([]models.Workspace, error)
	GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error)
	DeleteWorkspace(ctx context.Context, workspaceID string) error
	DeleteWorkspaceWithAudit(ctx context.Context, workspaceID string, auditParams GovernanceAuditAppendParams) (*GovernanceAuditAppendResult, error)
	CountWorkspaces(ctx context.Context) (int, error)

	// Hosts
	UpsertHost(ctx context.Context, host models.Host) error
	GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error)
	GetHostByAgentTokenHash(ctx context.Context, tokenHash string) (*models.Host, error)
	MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*AgentCredentialMatch, error)
	ValidateHostAgentToken(ctx context.Context, workspaceID, hostID, tokenHash string, now time.Time) (*AgentCredentialMatch, error)
	GetHostTokenStatus(ctx context.Context, workspaceID, hostID string, now time.Time) (*HostTokenStatus, error)
	RotateHostToken(ctx context.Context, params RotateHostTokenParams) (*RotateHostTokenResult, error)
	RevokeHostToken(ctx context.Context, params RevokeHostTokenParams) (*RevokeHostTokenResult, error)
	PruneExpiredHostPreviousTokens(ctx context.Context, now time.Time) (int64, error)
	CountHosts(ctx context.Context, workspaceID string) (int, error)
	GetWorkspacePostureSummary(ctx context.Context, workspaceID string) (models.PosturePoint, error)
	ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error)
	ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error)
	UpdateHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, status models.HostStatus) error
	RecordHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds ...*int64) (*models.Host, error)
	RecordHostHeartbeatWithTokenConfirm(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds *int64, confirm AgentTokenConfirmation) (*models.Host, *AgentTokenConfirmResult, error)
	AcceptSnapshotAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error)
	AcceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error)
	AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm AgentTokenConfirmation, opts ...CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *AgentTokenConfirmResult, error)
	CommitHostAnalysisIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, drift []models.DriftEvent, now time.Time) ([]models.Finding, *models.Host, error)
	CommitHostComplianceIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, now time.Time) ([]models.Finding, *models.Host, error)
	CommitHostAnalysisWithOrigin(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...CommitAnalysisOptions) ([]models.Finding, *models.Host, error)
	CommitHostAnalysisWithEvidence(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, osvFailed bool, osvRecorded bool, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...CommitAnalysisOptions) ([]models.Finding, *models.Host, error)
	RecalculateHostPosture(ctx context.Context, workspaceID, hostID string, score int, counts models.SeverityCounts) error
	RefreshHostPosture(ctx context.Context, workspaceID, hostID string) error
	DeleteHost(ctx context.Context, workspaceID, hostID string) error

	// Hosts (extended)
	MoveHost(ctx context.Context, fromWorkspaceID, toWorkspaceID, hostID string) error

	// Durable Analysis Jobs
	LeaseAnalysisJob(ctx context.Context, now time.Time, leaseDuration time.Duration) (*models.AnalysisJob, error)
	CompleteAnalysisJob(ctx context.Context, jobID, expectedSnapshotID string, now time.Time) error
	FailAnalysisJob(ctx context.Context, jobID, expectedSnapshotID, errMsg string, retryAfter time.Duration, now time.Time) error
	ReleaseAnalysisJob(ctx context.Context, jobID, expectedSnapshotID string, now time.Time) error
	RecoverRunningAnalysisJobs(ctx context.Context, now time.Time) (int64, error)
	CountPendingAnalysisJobs(ctx context.Context, workspaceID string, hostIDs []string) (int, error)
	AnalysisJobStats(ctx context.Context, workspaceID string, hostIDs []string, now time.Time) (models.AnalysisJobStats, error)
	GetHostAnalysisJob(ctx context.Context, workspaceID, hostID string) (*models.AnalysisJob, error)

	// Host Tags
	GetHostTags(ctx context.Context, workspaceID, hostID string) (map[string]string, error)
	SyncAgentHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error)
	SetHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error)
	UpdateHostTags(ctx context.Context, workspaceID, hostID string, set map[string]string, unset []string, now time.Time) (map[string]string, error)
	DeleteHostTag(ctx context.Context, workspaceID, hostID, key string) (map[string]string, error)

	// Snapshots
	CreateSnapshot(ctx context.Context, snap models.Snapshot) error
	GetSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.Snapshot, error)
	GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error)
	GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error)
	ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error)
	GetSnapshotInventoryPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.PackageInfo, error)
	GetSnapshotInventoryContainerPackages(ctx context.Context, workspaceID, hostID, digest string) ([]models.ContainerPackageInfo, error)
	GetLatestSnapshotWithInlineRecovery(ctx context.Context, workspaceID, hostID string, recovery InlineSnapshotRecovery) (*models.Snapshot, error)

	GetHostSnapshotSummaries(ctx context.Context, workspaceID string, hostIDs []string, includeSurface bool) (map[string]HostSnapshotSummary, error)
	GetLatestSnapshotProjections(ctx context.Context, workspaceID string, hostIDs []string, kind SnapshotProjectionKind) (map[string]*models.Snapshot, error)

	// Fleet Inventory & Posture History
	ReplaceHostInventory(ctx context.Context, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error
	SearchInventoryPackages(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryPackage, error)
	SearchInventoryContainers(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryContainer, error)
	SearchInventoryServices(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryService, error)
	RecordPostureHistory(ctx context.Context, point models.PosturePoint) error
	ListPostureHistory(ctx context.Context, workspaceID string, since time.Time, limit int) ([]models.PosturePoint, error)

	// Retention
	PruneExpiredHistory(ctx context.Context, retentionDays int, now time.Time) (int64, error)
	PruneExpiredHistoryWithOptions(ctx context.Context, opts HistoryRetentionOptions, now time.Time) (int64, error)
}

type FindingsStore interface {
	// Findings
	ReplaceHostFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error)
	UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error)
	ListFindings(ctx context.Context, workspaceID string, filter FindingFilter) ([]models.Finding, error)
	GetFindingsByIDs(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Finding, error)
	GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error)
	GetFindingByFingerprint(ctx context.Context, workspaceID, fingerprint string) (*models.Finding, error)
	ResolveFinding(ctx context.Context, workspaceID, findingID string, now time.Time) (*models.Finding, *models.Host, error)
	ResolveStaleHostFindings(ctx context.Context, workspaceID, hostID string, expectedRevision int64, snapCollectedAt time.Time, findingIDs []string, maxLastSeen time.Time, now time.Time, opts ...CommitAnalysisOptions) (int64, *models.Host, error)

	GetFleetFindingOverview(ctx context.Context, workspaceID string, filter FindingFilter, topLimit int) (FleetFindingOverview, error)

	// Suppressions
	UpsertSuppression(ctx context.Context, sup models.Suppression) error
	ListSuppressions(ctx context.Context, workspaceID string) ([]models.Suppression, error)
	DeleteSuppressionByFingerprint(ctx context.Context, workspaceID, fingerprint string) error

	// Drift Events
	CreateDriftEvents(ctx context.Context, events []models.DriftEvent) error
	ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error)
	ListDriftEventsByHosts(ctx context.Context, workspaceID string, hostIDs []string, limit int) ([]models.DriftEvent, error)

	// Durable Finding Signals
	SignalReader
}

type CaseStore interface {
	// Cases & Verification
	GetHostCaseState(ctx context.Context, workspaceID, hostID string) (*models.HostCaseState, error)
	ListPendingCaseHosts(ctx context.Context, limit int) ([]models.HostCaseState, error)
	ListHostsWithPendingCasesAfter(ctx context.Context, afterWorkspaceID, afterHostID string, limit int) ([]PendingCaseHost, error)
	ListHostsWithPendingCasesAtAfter(ctx context.Context, afterWorkspaceID, afterHostID string, nowMs int64, limit int) ([]PendingCaseHost, error)
	SetHostEvidenceEpoch(ctx context.Context, workspaceID, hostID, epoch string) error
	ListCases(ctx context.Context, workspaceID string, filter CaseFilter) ([]models.Case, error)
	GetCase(ctx context.Context, workspaceID, caseID string) (*models.Case, error)
	ListHostCases(ctx context.Context, workspaceID, hostID string, includeClosed bool) ([]models.Case, error)
	ListCaseFindings(ctx context.Context, workspaceID, caseID string, activeOnly bool) ([]models.CaseFinding, error)
	ListCaseFindingsByCaseIDs(ctx context.Context, workspaceID string, caseIDs []string, activeOnly bool) (map[string][]models.CaseFinding, error)
	ListCaseFindingCategories(ctx context.Context, workspaceID string, caseIDs []string) (map[string][]CaseFindingCategory, error)
	LoadOpenCaseFindings(ctx context.Context, workspaceID, caseID string) (OpenCaseFindings, error)
	GetActiveCaseForFinding(ctx context.Context, workspaceID, findingID string) (*models.Case, error)
	GetActiveCasesForFindings(ctx context.Context, workspaceID string, findingIDs []string) (map[string]models.Case, error)
	ListHostCaseMaxEpisodes(ctx context.Context, workspaceID, hostID string) (map[string]int, error)
	ApplyHostCaseReconciliation(ctx context.Context, update CaseReconcileHostUpdate) error
	AcknowledgeCase(ctx context.Context, params CaseLifecycleTransitionParams) (*models.Case, error)
	ResolveCaseManual(ctx context.Context, params CaseLifecycleTransitionParams) (*models.Case, error)
	AcceptCaseRisk(ctx context.Context, params CaseLifecycleTransitionParams) (*models.Case, error)
	RecordCaseChange(ctx context.Context, params RecordCaseChangeParams) (*RecordCaseChangeResult, error)
	ListCaseChanges(ctx context.Context, workspaceID, caseID string) ([]models.CaseChange, error)
	GetCaseChangesByIDs(ctx context.Context, workspaceID string, changeIDs []string) (map[string]models.CaseChange, error)
	GetCaseChange(ctx context.Context, workspaceID, changeID string) (*models.CaseChange, error)
	GetCaseChangeByIdempotencyKey(ctx context.Context, workspaceID, caseID, idempotencyKey string) (*models.CaseChange, error)
	UpdateCaseDeliveryState(ctx context.Context, workspaceID, caseID, channelID string, state models.CaseChannelDeliveryState) error
	SetCaseChannelDesiredAction(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64) (models.CaseChannelDeliveryState, error)
	SetCaseChannelDesiredActionWithOutbox(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64, item *models.DeliveryOutboxItem) (models.CaseChannelDeliveryState, error)
	CompleteCaseAlertDelivery(ctx context.Context, params CompleteCaseAlertDeliveryParams) (models.CaseChannelDeliveryState, error)
	CancelPendingCaseAlertTriggerFenced(ctx context.Context, workspaceID, caseID, channelID, expectedDedupKey, itemID string, expectedAttempts int, now time.Time) (bool, error)
	CommitCaseVerification(ctx context.Context, params CommitCaseVerificationParams) (*CommitCaseVerificationResult, error)
	ListCaseProofs(ctx context.Context, workspaceID, caseID string) ([]models.CaseProof, error)
	ListWorkspaceVerifiedProofs(ctx context.Context, workspaceID string, limit int) ([]models.CaseProof, error)
	ListWorkspaceVerifiedProofsPage(ctx context.Context, workspaceID string, afterVerifiedMs int64, afterID string, limit int) ([]models.CaseProof, error)
	SaveSnapshotEvidenceMeta(ctx context.Context, meta models.SnapshotEvidenceMeta) error
	UpdateSnapshotEvidenceOSVFailed(ctx context.Context, workspaceID, snapshotID string, osvFailed bool) error
	GetSnapshotEvidenceMeta(ctx context.Context, workspaceID, snapshotID string) (*models.SnapshotEvidenceMeta, error)
	CreateMaintenanceWindow(ctx context.Context, win models.MaintenanceWindow) error
	ListMaintenanceWindows(ctx context.Context, workspaceID string, includeCancelled bool) ([]models.MaintenanceWindow, error)
	GetMaintenanceWindow(ctx context.Context, workspaceID, windowID string) (*models.MaintenanceWindow, error)
	CancelMaintenanceWindow(ctx context.Context, workspaceID, windowID string, cancelledAt time.Time) error
	ListActiveMaintenanceWindows(ctx context.Context, workspaceID string, at time.Time) ([]models.MaintenanceWindow, error)
	RecordAlertChannelStorm(ctx context.Context, workspaceID, channelID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (paused bool, justPaused bool, state models.StormState, err error)
	RecordWakeupStorm(ctx context.Context, workspaceID, wakeupID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (paused bool, justPaused bool, state models.StormState, err error)
	RevokeCaseOAuthTokens(ctx context.Context, workspaceID, caseID string, revokedAt time.Time) error
	RevalidateCaseWakeupToken(ctx context.Context, tok models.OAuthToken, now time.Time) error
}

type AuthRBACStore interface {
	// Users
	CountUsers(ctx context.Context, workspaceID string) (int, error)
	CreateUser(ctx context.Context, user models.User) error
	GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error)
	GetUserByID(ctx context.Context, workspaceID, userID string) (*models.User, error)
	UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string, now time.Time) error

	// Users (extended)
	GetUserByEmailGlobal(ctx context.Context, email string) (*models.User, error)
	GetUserByIDGlobal(ctx context.Context, userID string) (*models.User, error)
	GetUserByOIDCIdentity(ctx context.Context, issuer, subject string) (*models.User, error)
	LinkUserOIDCIdentity(ctx context.Context, userID, issuer, subject string) error

	// Initial admin bootstrap & OIDC reconciliation
	BootstrapInitialAdmin(ctx context.Context, workspaceID string, user models.User) error
	ReconcileOIDCUser(ctx context.Context, params OIDCReconcileParams) (*OIDCReconcileResult, error)

	// API Keys
	CreateAPIKey(ctx context.Context, key models.APIKey) error
	ListAPIKeys(ctx context.Context, workspaceID string) ([]models.APIKey, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*models.APIKey, error)
	TouchAPIKey(ctx context.Context, workspaceID, keyID string, usedAt time.Time) error
	DeleteAPIKey(ctx context.Context, workspaceID, keyID string) error

	// Auth Sessions
	CreateAuthSession(ctx context.Context, session models.AuthSession) error
	CreateAuthSessionIfPasswordHash(ctx context.Context, session models.AuthSession, expectedPasswordHash string) error
	GetAuthSession(ctx context.Context, sessionID string) (*models.AuthSession, error)
	RevokeAuthSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	RevokeUserAuthSessions(ctx context.Context, userID string, revokedAt time.Time) error
	PruneAuthSessions(ctx context.Context, now time.Time) error

	// Enrollment Tokens
	CreateEnrollmentToken(ctx context.Context, token models.EnrollmentToken) error
	ListEnrollmentTokens(ctx context.Context, workspaceID string) ([]models.EnrollmentToken, error)
	GetEnrollmentTokenByHash(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error)
	MarkEnrollmentTokenUsed(ctx context.Context, workspaceID, tokenID, hostID string, usedAt time.Time) error

	// RBAC Roles
	EnsureSystemRoles(ctx context.Context, workspaceID string) error
	CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error
	UpdateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error
	DeleteWorkspaceRole(ctx context.Context, workspaceID, roleID string) error
	GetWorkspaceRole(ctx context.Context, workspaceID, roleID string) (*models.WorkspaceRole, error)
	GetWorkspaceRoleByName(ctx context.Context, workspaceID, name string) (*models.WorkspaceRole, error)
	ListWorkspaceRoles(ctx context.Context, workspaceID string) ([]models.WorkspaceRole, error)

	// RBAC Members
	UpsertWorkspaceMember(ctx context.Context, workspaceID, userID, roleID string) error
	GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error)
	ListWorkspaceMembers(ctx context.Context, workspaceID string) ([]models.WorkspaceMember, error)
	ListUserWorkspaces(ctx context.Context, userID string) ([]models.WorkspaceSummary, error)
	DeleteWorkspaceMember(ctx context.Context, workspaceID, userID string) error

	CreateWorkspaceRoleAuthorized(ctx context.Context, actor MutationActor, role models.WorkspaceRole) (*models.WorkspaceRole, error)
	UpdateWorkspaceRoleAuthorized(ctx context.Context, actor MutationActor, workspaceID, roleID string, patch RolePatch) (*models.WorkspaceRole, error)
	DeleteWorkspaceRoleAuthorized(ctx context.Context, actor MutationActor, workspaceID, roleID string) error
	UpdateWorkspaceMemberAuthorized(ctx context.Context, actor MutationActor, workspaceID, userID, roleID string) (*models.WorkspaceMember, error)
	DeleteWorkspaceMemberAuthorized(ctx context.Context, actor MutationActor, workspaceID, userID string) error
	CreateWorkspaceInviteAuthorized(ctx context.Context, actor MutationActor, invite models.WorkspaceInvite) (*models.WorkspaceInvite, error)
	DeleteWorkspaceInviteAuthorized(ctx context.Context, actor MutationActor, workspaceID, inviteID string) error

	// Workspace Invites
	CreateWorkspaceInvite(ctx context.Context, invite models.WorkspaceInvite) error
	ListWorkspaceInvites(ctx context.Context, workspaceID string) ([]models.WorkspaceInvite, error)
	GetWorkspaceInviteByHash(ctx context.Context, tokenHash string) (*models.WorkspaceInvite, error)
	DeleteWorkspaceInvite(ctx context.Context, workspaceID, inviteID string) error
	MarkWorkspaceInviteAccepted(ctx context.Context, inviteID, userID string, acceptedAt time.Time) error
	AcceptWorkspaceInvite(ctx context.Context, inviteID, workspaceID, userID, roleID string, acceptedAt time.Time) error
	AcceptWorkspaceInviteWithNewUser(ctx context.Context, inviteID, workspaceID, roleID string, user models.User, acceptedAt time.Time) error

	// OAuth 2.1 & Device Flow
	CreateOAuthClient(ctx context.Context, client models.OAuthClient) error
	GetOAuthClient(ctx context.Context, clientID string) (*models.OAuthClient, error)
	RegisterDynamicOAuthClient(ctx context.Context, client models.OAuthClient, maxClients int, staleCutoff time.Time, now time.Time) error
	PruneStaleDynamicOAuthClients(ctx context.Context, staleCutoff time.Time, now time.Time) (int64, error)

	CreateOAuthAuthCode(ctx context.Context, code models.OAuthAuthCode) error
	CreateOAuthAuthCodeIfPasswordHash(ctx context.Context, code models.OAuthAuthCode, expectedPasswordHash string) error
	GetOAuthAuthCode(ctx context.Context, codeHash string) (*models.OAuthAuthCode, error)
	ConsumeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time) (*models.OAuthAuthCode, error)
	ExchangeOAuthAuthCode(ctx context.Context, codeHash string, usedAt time.Time, tok models.OAuthToken) error

	CreateOAuthDeviceCode(ctx context.Context, dc models.OAuthDeviceCode) error
	GetOAuthDeviceCodeByHash(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error)
	GetOAuthDeviceCodeByUserCode(ctx context.Context, userCode string) (*models.OAuthDeviceCode, error)
	ApproveOAuthDeviceCode(ctx context.Context, userCode, userID, workspaceID string, perms []string) error
	DenyOAuthDeviceCode(ctx context.Context, userCode string) error
	ConsumeOAuthDeviceCode(ctx context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error)
	ExchangeOAuthDeviceCode(ctx context.Context, deviceCodeHash string, now time.Time, tok models.OAuthToken) (*models.OAuthDeviceCode, error)

	CreateOAuthToken(ctx context.Context, tok models.OAuthToken) error
	RotateOAuthRefreshToken(ctx context.Context, oldTokenID string, newTok models.OAuthToken, now time.Time) error
	GetOAuthTokenByAccessHash(ctx context.Context, tokenHash string) (*models.OAuthToken, error)
	GetOAuthTokenByRefreshHash(ctx context.Context, refreshHash string) (*models.OAuthToken, error)
	TouchOAuthToken(ctx context.Context, tokenID string, usedAt time.Time) error
	RevokeOAuthToken(ctx context.Context, tokenID string, revokedAt time.Time) error
	RevokeOAuthTokenByHash(ctx context.Context, hash string, revokedAt time.Time) error
	RevokeOAuthTokenFamily(ctx context.Context, familyID string, revokedAt time.Time) error
	RevokeOAuthTokensByAuthCodeHash(ctx context.Context, authCodeHash string, revokedAt time.Time) error
	PruneExpiredOAuthArtifacts(ctx context.Context, now time.Time) error

	// Host Pairings
	CreateHostPairing(ctx context.Context, pairing models.HostPairing) error
	CreateHostPairingForCaller(ctx context.Context, pairing models.HostPairing, authorized bool) error
	GetHostPairing(ctx context.Context, idOrCode string) (*models.HostPairing, error)
	ListHostPairings(ctx context.Context, workspaceID string, status models.PairingStatus, now time.Time, limit int) ([]models.HostPairing, error)
	ApproveHostPairing(ctx context.Context, idOrCode, workspaceID, approvedBy string, now time.Time) (*models.HostPairing, error)
	RejectHostPairing(ctx context.Context, idOrCode, workspaceID, rejectedBy string, now time.Time) (*models.HostPairing, error)
	ConsumeHostPairing(ctx context.Context, pairingID, secretHash, hostID string, now time.Time) (*models.HostPairing, error)
	PruneExpiredHostPairings(ctx context.Context, now time.Time) error
}

type OutboxStore interface {
	// Alert Channels & Events
	UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error
	GetAlertChannel(ctx context.Context, workspaceID, channelID string) (*models.AlertChannel, error)
	ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error)
	DeleteAlertChannel(ctx context.Context, workspaceID, channelID string) error
	CreateAlertEvent(ctx context.Context, ev models.AlertEvent) error
	ListAlertEvents(ctx context.Context, workspaceID string, limit int) ([]models.AlertEvent, error)
	GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error)

	// External Agent Wakeups
	UpsertAgentWakeup(ctx context.Context, wakeup models.AgentWakeup) error
	UpsertAgentWakeupIfAuthorized(ctx context.Context, wakeup models.AgentWakeup, allowTokenWakeup bool) error
	MintWakeupOAuthTokenAtomic(ctx context.Context, params WakeupTokenMintParams) error
	GetAgentWakeup(ctx context.Context, workspaceID, wakeupID string) (*models.AgentWakeup, error)
	ListAgentWakeups(ctx context.Context, workspaceID string) ([]models.AgentWakeup, error)
	DeleteAgentWakeup(ctx context.Context, workspaceID, wakeupID string) error
	CreateWakeupEvent(ctx context.Context, ev models.WakeupEvent) error
	ListWakeupEvents(ctx context.Context, workspaceID string, limit int) ([]models.WakeupEvent, error)
	GetLastWakeupSentAt(ctx context.Context, workspaceID, wakeupID, fingerprint string) (*time.Time, error)
	CountWakeupEventsSince(ctx context.Context, workspaceID, wakeupID string, since time.Time) (int, error)

	// Delivery Outbox
	EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error)
	ClaimPendingDeliveries(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error)
	ClaimPendingDeliveriesByKinds(ctx context.Context, kinds []string, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error)
	MarkDeliverySucceeded(ctx context.Context, itemID string, deliveredAt time.Time) error
	MarkDeliverySucceededFenced(ctx context.Context, itemID string, expectedAttempts int, deliveredAt time.Time) error
	MarkDeliveryRetryOrDeadLetter(ctx context.Context, itemID string, errMsg string, nextAttemptAt time.Time, now time.Time) (bool, error)
	MarkDeliveryRetryOrDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, nextAttemptAt time.Time, now time.Time) (bool, error)
	MarkDeliveryDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, now time.Time) error
	DeferDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt time.Time, now time.Time) error
	RequeueDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt, now time.Time) error
	CancelDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int) error
	HasDeliveryDedupeKey(ctx context.Context, workspaceID, dedupeKey string) (bool, error)
	WakeDeferredDeliveriesByKind(ctx context.Context, workspaceID, kind string, now time.Time) error
	ListDeadLetterDeliveries(ctx context.Context, workspaceID string, limit int) ([]models.DeliveryOutboxItem, error)
	DeliveryOutboxStats(ctx context.Context, workspaceID string) (models.DeliveryOutboxStats, error)
	PruneDeliveryOutbox(ctx context.Context, cutoff time.Time) (int64, error)
}

type GovernanceStore interface {
	// Governance Audit Chain
	AppendGovernanceAudit(ctx context.Context, params GovernanceAuditAppendParams) (*GovernanceAuditAppendResult, error)
	GetGovernanceChainEntryByEventID(ctx context.Context, workspaceID, eventID string) (*models.GovernanceChainEntry, error)
	GetGovernanceChainSnapshot(ctx context.Context, workspaceID string) (GovernanceAuditSnapshot, error)
	ListGovernanceChainPage(ctx context.Context, workspaceID string, afterSeq, maxSeq int64, limit int) ([]models.GovernanceChainEntry, error)
	LookupGovernanceChainSeqsByEventIDs(ctx context.Context, workspaceID string, eventIDs []string) (map[string]int64, error)
	ListGovernanceChainWorkspaceIDs(ctx context.Context) ([]string, error)
	BeginGovernancePrune(ctx context.Context, workspaceID string, now time.Time) (int64, error)
	FinishGovernancePrune(ctx context.Context, workspaceID string, prunedBeforeMs int64, maxThroughSeq int64, commitBoundary bool, now time.Time) error
	RecoverAbandonedGovernancePrunes(ctx context.Context, now time.Time) (int64, error)
	RecordGovernancePruneBoundary(ctx context.Context, workspaceID string, prunedBeforeMs int64, maxThroughSeq int64, now time.Time) error
}

type EnterpriseStore interface {
	EnterpriseWorkflowStore
}
