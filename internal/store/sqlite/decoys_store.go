package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const decoyColumns = `id, workspace_id, name, host_id, enabled, token_hash, token_prefix,
	max_events_per_minute, last_event_at, created_by, created_at, updated_at`

func scanDecoyIntegration(row rowScanner) (*models.DecoyIntegration, error) {
	var d models.DecoyIntegration
	var last sql.NullString
	var created, updated string
	err := row.Scan(&d.ID, &d.WorkspaceID, &d.Name, &d.HostID, &d.Enabled, &d.TokenHash, &d.TokenPrefix,
		&d.MaxEventsPerMinute, &last, &d.CreatedBy, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.LastEventAt, d.CreatedAt, d.UpdatedAt = parseNullTime(last), parseTime(created), parseTime(updated)
	return &d, nil
}

func (s *SQLiteStore) CreateDecoyIntegration(ctx context.Context, d models.DecoyIntegration) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO decoy_integrations (`+decoyColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			d.ID, d.WorkspaceID, d.Name, d.HostID, boolInt(d.Enabled), d.TokenHash, d.TokenPrefix,
			d.MaxEventsPerMinute, timePtrParam(d.LastEventAt), d.CreatedBy, formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
		return mapConflict(err)
	})
}

func (s *SQLiteStore) ListDecoyIntegrations(ctx context.Context, workspaceID string) ([]models.DecoyIntegration, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations WHERE workspace_id = ? ORDER BY name, id`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.DecoyIntegration{}
	for rows.Next() {
		d, err := scanDecoyIntegration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetDecoyIntegration(ctx context.Context, workspaceID, id string) (*models.DecoyIntegration, error) {
	return scanDecoyIntegration(s.reader().QueryRowContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations WHERE workspace_id = ? AND id = ?`, workspaceID, id))
}

func (s *SQLiteStore) GetDecoyIntegrationByTokenHash(ctx context.Context, hash string) (*models.DecoyIntegration, error) {
	return scanDecoyIntegration(s.reader().QueryRowContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations WHERE token_hash = ?`, hash))
}

func (s *SQLiteStore) UpdateDecoyIntegration(ctx context.Context, d models.DecoyIntegration) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		res, err := tx.ExecContext(ctx, `UPDATE decoy_integrations SET name=?, host_id=?, enabled=?, max_events_per_minute=?, updated_at=?
			WHERE workspace_id=? AND id=?`, d.Name, d.HostID, boolInt(d.Enabled), d.MaxEventsPerMinute, formatTime(d.UpdatedAt), d.WorkspaceID, d.ID)
		return notFoundIfEmpty(res, mapConflict(err))
	})
}

func (s *SQLiteStore) DeleteDecoyIntegration(ctx context.Context, workspaceID, id string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		return notFoundIfEmpty(tx.ExecContext(ctx, `DELETE FROM decoy_integrations WHERE workspace_id=? AND id=?`, workspaceID, id))
	})
}

func (s *SQLiteStore) TouchDecoyIntegrationLastEvent(ctx context.Context, workspaceID, id string, now time.Time) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		return notFoundIfEmpty(tx.ExecContext(ctx, `UPDATE decoy_integrations SET last_event_at=MAX(COALESCE(last_event_at,''),?)
			WHERE workspace_id=? AND id=?`, formatTime(now), workspaceID, id))
	})
}

func (s *SQLiteStore) ClaimDecoyReplayNonce(ctx context.Context, workspaceID, integrationID, nonceHash string, expiresAt, now time.Time) (bool, error) {
	var n int64
	err := s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM decoy_replay_nonces WHERE workspace_id=? AND integration_id=? AND expires_at<=?`,
			workspaceID, integrationID, formatTime(now)); err != nil {
			return err
		}
		// The two foreign keys alone do not enforce the workspace and integration pair.
		var enabled bool
		err := tx.QueryRowContext(ctx, `SELECT enabled FROM decoy_integrations WHERE workspace_id=? AND id=?`, workspaceID, integrationID).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO decoy_replay_nonces(workspace_id, integration_id, nonce_hash, expires_at) VALUES (?, ?, ?, ?)`,
			workspaceID, integrationID, nonceHash, formatTime(expiresAt))
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return err == nil && n == 1, err
}

func (s *SQLiteStore) PruneExpiredDecoyReplayNonces(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM decoy_replay_nonces WHERE expires_at<=?`, formatTime(now))
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

func (s *SQLiteStore) ListDecoyCorroboratingFindingIDs(ctx context.Context, workspaceID, hostID string, since, now time.Time) ([]string, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT id, COALESCE(json_extract(evidence_json,'$.evidence_observed_at'),'') FROM findings
		WHERE workspace_id=? AND host_id=? AND status='open' AND last_seen_at BETWEEN ? AND ?
		AND category IN (?,?,?) AND rule_id<>?
		AND LOWER(TRIM(COALESCE(json_extract(evidence_json,'$.source'),'')))<>?
		AND COALESCE(json_extract(evidence_json,'$.evidence_unverified'), 0) != 1
		AND COALESCE(json_extract(evidence_json,'$.evidence_carried_forward'), 0) != 1
		ORDER BY last_seen_at DESC, id LIMIT 64`, workspaceID, hostID, formatTime(since), formatTime(now),
		models.CategoryRuntime, models.CategoryFIM, models.CategoryLogs, models.RuleExternalDecoyAlert, models.LogSourceExternalDecoy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id, observedRaw string
		if err := rows.Scan(&id, &observedRaw); err != nil {
			return nil, err
		}
		if observedRaw != "" {
			obsAt, perr := time.Parse(time.RFC3339Nano, observedRaw)
			if perr != nil || obsAt.Before(since) || obsAt.After(now) {
				continue
			}
		}
		ids = append(ids, id)
		if len(ids) >= 16 {
			break
		}
	}
	return ids, rows.Err()
}
