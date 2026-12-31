package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const MaxK8sOCIJSONBytes = 4 << 20

var ErrK8sOCITooLarge = errors.New("scan report exceeds persistence size limit")

type K8sOCIStore interface {
	SaveK8sPostureSnapshot(context.Context, K8sPostureSnapshot) error
	ListK8sClusters(ctx context.Context, workspaceID string, limit int) ([]K8sPostureSnapshot, error)
	GetLatestK8sPostureSnapshot(ctx context.Context, workspaceID, clusterName string) (*K8sPostureSnapshot, error)
	ListK8sPostureSnapshots(ctx context.Context, workspaceID, clusterName string, limit int) ([]K8sPostureSnapshot, error)
	VisitLatestK8sAttackPaths(ctx context.Context, workspaceID string, visit func(json.RawMessage) (bool, error)) error
	UpsertOCIScanMetadata(context.Context, OCIScanMetadata) error
	ListOCIScanMetadata(ctx context.Context, workspaceID string, filter OCIScanFilter) ([]OCIScanMetadata, error)
	GetOCIScanMetadata(ctx context.Context, workspaceID, digest, platform string) (*OCIScanMetadata, error)
	GetOCIScanMetadataByRef(ctx context.Context, workspaceID, imageRef, digest, platform string) (*OCIScanMetadata, error)
}

type K8sPostureSnapshot struct {
	ID                   int64           `json:"id"`
	WorkspaceID          string          `json:"workspace_id"`
	ClusterName          string          `json:"cluster_name"`
	CloudProvider        string          `json:"cloud_provider,omitempty"`
	Complete             bool            `json:"complete"`
	PostureScore         int             `json:"posture_score"`
	PostureFindingsCount int             `json:"posture_findings_count"`
	AuditFindingsCount   int             `json:"audit_findings_count"`
	AttackPathsCount     int             `json:"attack_paths_count"`
	PostureJSON          json.RawMessage `json:"-"`
	AuditJSON            json.RawMessage `json:"-"`
	AttackPathsJSON      json.RawMessage `json:"-"`
	WarningsJSON         json.RawMessage `json:"-"`
	EvaluatedAt          time.Time       `json:"evaluated_at"`
	CreatedAt            time.Time       `json:"created_at"`
}

type OCIScanMetadata struct {
	WorkspaceID   string          `json:"workspace_id"`
	ImageDigest   string          `json:"image_digest"`
	Platform      string          `json:"platform"`
	Registry      string          `json:"registry"`
	Repository    string          `json:"repository"`
	ImageRef      string          `json:"image_ref"`
	Complete      bool            `json:"complete"`
	TotalPackages int             `json:"total_packages"`
	TotalVulns    int             `json:"total_vulns"`
	CriticalVulns int             `json:"critical_vulns"`
	HighVulns     int             `json:"high_vulns"`
	MediumVulns   int             `json:"medium_vulns"`
	LowVulns      int             `json:"low_vulns"`
	VEXSuppressed int             `json:"vex_suppressed"`
	ReportJSON    json.RawMessage `json:"-"`
	ScannedAt     time.Time       `json:"scanned_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type OCIScanFilter struct {
	Registry   string
	Repository string
	Digest     string
	Platform   string
	ImageRef   string
	Query      string
	Limit      int
}
