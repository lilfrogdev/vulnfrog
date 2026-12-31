package store

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type CaseLinkStore interface {
	CreateCaseExternalLink(ctx context.Context, link models.CaseExternalLink) error
	GetCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) (*models.CaseExternalLink, error)
	ListCaseExternalLinks(ctx context.Context, workspaceID, caseID string) ([]models.CaseExternalLink, error)
	DeleteCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) error
}
