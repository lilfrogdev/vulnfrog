package store

import (
	"context"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record already exists")
)

type FindingFilter struct {
	HostID   string
	Severity models.Severity
	Status   models.FindingStatus
	Category models.FindingCategory
	Query    string
	Limit    int
}

type InventoryFilter struct {
	HostID     string
	Query      string
	PublicOnly bool
	Limit      int
}

type Store interface {
	Close() error

	// Workspaces & Policies
	EnsureWorkspace(ctx context.Context, ws models.Workspace) error
	GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error)
	GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error)
	UpsertPolicy(ctx context.Context, policy models.Policy) error

	// Users
	CountUsers(ctx context.Context, workspaceID string) (int, error)
	CreateUser(ctx context.Context, user models.User) error
	GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error)
	GetUserByID(ctx context.Context, workspaceID, userID string) (*models.User, error)

	// API Keys
	CreateAPIKey(ctx context.Context, key models.APIKey) error
	ListAPIKeys(ctx context.Context, workspaceID string) ([]models.APIKey, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*models.APIKey, error)
	TouchAPIKey(ctx context.Context, workspaceID, keyID string, usedAt time.Time) error
	DeleteAPIKey(ctx context.Context, workspaceID, keyID string) error

	// Enrollment Tokens
	CreateEnrollmentToken(ctx context.Context, token models.EnrollmentToken) error
	ListEnrollmentTokens(ctx context.Context, workspaceID string) ([]models.EnrollmentToken, error)
	GetEnrollmentTokenByHash(ctx context.Context, tokenHash string) (*models.EnrollmentToken, error)
	MarkEnrollmentTokenUsed(ctx context.Context, workspaceID, tokenID, hostID string, usedAt time.Time) error

	// Hosts
	UpsertHost(ctx context.Context, host models.Host) error
	GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error)
	GetHostByAgentTokenHash(ctx context.Context, tokenHash string) (*models.Host, error)
	ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error)
	UpdateHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, status models.HostStatus) error
	DeleteHost(ctx context.Context, workspaceID, hostID string) error

	// Snapshots
	CreateSnapshot(ctx context.Context, snap models.Snapshot) error
	GetSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.Snapshot, error)
	GetLatestSnapshot(ctx context.Context, workspaceID, hostID string) (*models.Snapshot, error)
	ListHostSnapshots(ctx context.Context, workspaceID, hostID string, limit int) ([]models.Snapshot, error)

	// Findings
	ReplaceHostFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error)
	UpsertFindings(ctx context.Context, workspaceID, hostID string, findings []models.Finding, now time.Time) ([]models.Finding, error)
	ListFindings(ctx context.Context, workspaceID string, filter FindingFilter) ([]models.Finding, error)
	GetFinding(ctx context.Context, workspaceID, findingID string) (*models.Finding, error)
	GetFindingByFingerprint(ctx context.Context, workspaceID, fingerprint string) (*models.Finding, error)

	// Suppressions
	UpsertSuppression(ctx context.Context, sup models.Suppression) error
	ListSuppressions(ctx context.Context, workspaceID string) ([]models.Suppression, error)
	DeleteSuppressionByFingerprint(ctx context.Context, workspaceID, fingerprint string) error

	// Drift Events
	CreateDriftEvents(ctx context.Context, events []models.DriftEvent) error
	ListDriftEvents(ctx context.Context, workspaceID, hostID string, limit int) ([]models.DriftEvent, error)

	// Alert Channels & Events
	UpsertAlertChannel(ctx context.Context, ch models.AlertChannel) error
	GetAlertChannel(ctx context.Context, workspaceID, channelID string) (*models.AlertChannel, error)
	ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error)
	DeleteAlertChannel(ctx context.Context, workspaceID, channelID string) error
	CreateAlertEvent(ctx context.Context, ev models.AlertEvent) error
	ListAlertEvents(ctx context.Context, workspaceID string, limit int) ([]models.AlertEvent, error)
	GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error)

	// Fleet Inventory & Posture History
	ReplaceHostInventory(ctx context.Context, workspaceID, hostID, hostname string, facts models.SnapshotFacts, updatedAt time.Time) error
	SearchInventoryPackages(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryPackage, error)
	SearchInventoryContainers(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryContainer, error)
	SearchInventoryServices(ctx context.Context, workspaceID string, filter InventoryFilter) ([]models.InventoryService, error)
	RecordPostureHistory(ctx context.Context, point models.PosturePoint) error
	ListPostureHistory(ctx context.Context, workspaceID string, since time.Time, limit int) ([]models.PosturePoint, error)
}
