package store

import (
	"context"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type DecoyStore interface {
	CreateDecoyIntegration(ctx context.Context, integration models.DecoyIntegration) error
	ListDecoyIntegrations(ctx context.Context, workspaceID string) ([]models.DecoyIntegration, error)
	GetDecoyIntegration(ctx context.Context, workspaceID, id string) (*models.DecoyIntegration, error)
	GetDecoyIntegrationByTokenHash(ctx context.Context, hash string) (*models.DecoyIntegration, error)
	UpdateDecoyIntegration(ctx context.Context, integration models.DecoyIntegration) error
	DeleteDecoyIntegration(ctx context.Context, workspaceID, id string) error
	TouchDecoyIntegrationLastEvent(ctx context.Context, workspaceID, id string, now time.Time) error
	ClaimDecoyReplayNonce(ctx context.Context, workspaceID, integrationID, nonceHash string, expiresAt, now time.Time) (bool, error)
	PruneExpiredDecoyReplayNonces(ctx context.Context, now time.Time) (int64, error)
	ListDecoyCorroboratingFindingIDs(ctx context.Context, workspaceID, hostID string, since, now time.Time) ([]string, error)
}
