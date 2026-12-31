package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.CaseLinkStore = (*SQLiteStore)(nil)

const caseExternalLinkColumns = `id, workspace_id, case_id, provider, external_id, external_url, title, status, metadata_json, created_by, created_at, updated_at`

func scanCaseExternalLink(row rowScanner) (models.CaseExternalLink, error) {
	var link models.CaseExternalLink
	var metadataJSON, createdAt, updatedAt string
	err := row.Scan(
		&link.ID, &link.WorkspaceID, &link.CaseID, &link.Provider, &link.ExternalID,
		&link.ExternalURL, &link.Title, &link.Status, &metadataJSON, &link.CreatedBy,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return link, err
	}
	link.Metadata = decodeStringMap(metadataJSON)
	if len(link.Metadata) == 0 {
		link.Metadata = nil
	}
	link.CreatedAt = parseTime(createdAt)
	link.UpdatedAt = parseTime(updatedAt)
	return link, nil
}

func (s *SQLiteStore) CreateCaseExternalLink(ctx context.Context, link models.CaseExternalLink) error {
	if strings.TrimSpace(link.WorkspaceID) == "" || strings.TrimSpace(link.CaseID) == "" {
		return fmt.Errorf("case external link: workspace_id and case_id are required")
	}
	if link.ID == "" {
		link.ID = id.New("clk")
	}
	now := time.Now().UTC()
	if link.CreatedAt.IsZero() {
		link.CreatedAt = now
	}
	if link.UpdatedAt.IsZero() {
		link.UpdatedAt = link.CreatedAt
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var exists int
		err := conn.QueryRowContext(ctx,
			`SELECT 1 FROM cases WHERE workspace_id = ? AND id = ?`,
			link.WorkspaceID, link.CaseID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO case_external_links(`+caseExternalLinkColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			link.ID, link.WorkspaceID, link.CaseID, link.Provider, link.ExternalID, link.ExternalURL,
			link.Title, link.Status, encodeStringMap(link.Metadata), link.CreatedBy,
			formatTime(link.CreatedAt.UTC()), formatTime(link.UpdatedAt.UTC()))
		return mapConflict(err)
	})
}

func (s *SQLiteStore) GetCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) (*models.CaseExternalLink, error) {
	link, err := scanCaseExternalLink(s.reader().QueryRowContext(ctx,
		`SELECT `+caseExternalLinkColumns+` FROM case_external_links WHERE workspace_id = ? AND case_id = ? AND id = ?`,
		workspaceID, caseID, linkID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (s *SQLiteStore) ListCaseExternalLinks(ctx context.Context, workspaceID, caseID string) ([]models.CaseExternalLink, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+caseExternalLinkColumns+` FROM case_external_links WHERE workspace_id = ? AND case_id = ? ORDER BY created_at ASC, id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.CaseExternalLink{}
	for rows.Next() {
		link, err := scanCaseExternalLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM case_external_links WHERE workspace_id = ? AND case_id = ? AND id = ?`,
		workspaceID, caseID, linkID)
	return notFoundIfEmpty(res, err)
}
