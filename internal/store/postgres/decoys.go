package postgres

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
		return nil, SanitizeError(err)
	}
	d.LastEventAt, d.CreatedAt, d.UpdatedAt = parseNullTime(last), parseTime(created), parseTime(updated)
	return &d, nil
}

func (s *PostgresStore) CreateDecoyIntegration(ctx context.Context, d models.DecoyIntegration) error {
	var last any
	if d.LastEventAt != nil && !d.LastEventAt.IsZero() {
		last = formatTime(*d.LastEventAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO decoy_integrations (`+decoyColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		d.ID, d.WorkspaceID, d.Name, d.HostID, d.Enabled, d.TokenHash, d.TokenPrefix,
		d.MaxEventsPerMinute, last, d.CreatedBy, formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
	return mapConflict(err)
}

func (s *PostgresStore) ListDecoyIntegrations(ctx context.Context, workspaceID string) ([]models.DecoyIntegration, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations
		WHERE workspace_id = $1 ORDER BY name, id`, workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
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
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetDecoyIntegration(ctx context.Context, workspaceID, id string) (*models.DecoyIntegration, error) {
	return scanDecoyIntegration(s.db.QueryRowContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations
		WHERE workspace_id = $1 AND id = $2`, workspaceID, id))
}

func (s *PostgresStore) GetDecoyIntegrationByTokenHash(ctx context.Context, hash string) (*models.DecoyIntegration, error) {
	return scanDecoyIntegration(s.db.QueryRowContext(ctx, `SELECT `+decoyColumns+` FROM decoy_integrations WHERE token_hash = $1`, hash))
}

func (s *PostgresStore) UpdateDecoyIntegration(ctx context.Context, d models.DecoyIntegration) error {
	res, err := s.db.ExecContext(ctx, `UPDATE decoy_integrations SET name=$1, host_id=$2, enabled=$3,
		max_events_per_minute=$4, updated_at=$5 WHERE workspace_id=$6 AND id=$7`,
		d.Name, d.HostID, d.Enabled, d.MaxEventsPerMinute, formatTime(d.UpdatedAt), d.WorkspaceID, d.ID)
	return notFoundIfEmpty(res, mapConflict(err))
}

func (s *PostgresStore) DeleteDecoyIntegration(ctx context.Context, workspaceID, id string) error {
	return notFoundIfEmpty(s.db.ExecContext(ctx, `DELETE FROM decoy_integrations WHERE workspace_id=$1 AND id=$2`, workspaceID, id))
}

func (s *PostgresStore) TouchDecoyIntegrationLastEvent(ctx context.Context, workspaceID, id string, now time.Time) error {
	return notFoundIfEmpty(s.db.ExecContext(ctx, `UPDATE decoy_integrations SET last_event_at=GREATEST(last_event_at,$3)
		WHERE workspace_id=$1 AND id=$2`, workspaceID, id, formatTime(now)))
}

func (s *PostgresStore) ClaimDecoyReplayNonce(ctx context.Context, workspaceID, integrationID, nonceHash string, expiresAt, now time.Time) (bool, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (bool, error) {
		var id string
		err := tx.QueryRowContext(ctx, `SELECT id FROM decoy_integrations
			WHERE workspace_id=$1 AND id=$2 AND enabled FOR UPDATE`, workspaceID, integrationID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return false, store.ErrNotFound
		}
		if err != nil {
			return false, SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM decoy_replay_nonces
			WHERE workspace_id=$1 AND integration_id=$2 AND expires_at<=$3`, workspaceID, id, formatTime(now)); err != nil {
			return false, SanitizeError(err)
		}
		n, err := rowsAffected(tx.ExecContext(ctx, `INSERT INTO decoy_replay_nonces(workspace_id, integration_id, nonce_hash, expires_at)
			VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, workspaceID, id, nonceHash, formatTime(expiresAt)))
		return n == 1, err
	})
}

func (s *PostgresStore) PruneExpiredDecoyReplayNonces(ctx context.Context, now time.Time) (int64, error) {
	return rowsAffected(s.db.ExecContext(ctx, `DELETE FROM decoy_replay_nonces WHERE expires_at <= $1`, formatTime(now)))
}

func (s *PostgresStore) ListDecoyCorroboratingFindingIDs(ctx context.Context, workspaceID, hostID string, since, now time.Time) ([]string, error) {
	// Round the inclusive last_seen_at bound up, keeping nanoseconds for evidence_observed_at.
	lower := pgTime(since.Add(time.Microsecond - time.Nanosecond))
	// PostgreSQL rejects escaped NUL even when extracting an unrelated JSON field.
	// U+0001 works across database encodings and cannot match a source, flag or timestamp.
	rows, err := s.db.QueryContext(ctx, `WITH candidates AS (
			SELECT id, last_seen_at, replace(evidence_json, E'\\u0000', E'\\u0001')::jsonb AS evidence
			FROM findings
			WHERE workspace_id=$1 AND host_id=$2 AND status='open' AND last_seen_at BETWEEN $3 AND $4
			AND category IN ($5,$6,$7) AND rule_id<>$8
		)
		SELECT id, COALESCE(evidence->>'evidence_observed_at','') FROM candidates
		WHERE LOWER(TRIM(COALESCE(evidence->>'source','')))<>$9
		AND COALESCE(evidence->'evidence_unverified','false') NOT IN ('true','1')
		AND COALESCE(evidence->'evidence_carried_forward','false') NOT IN ('true','1')
		ORDER BY last_seen_at DESC, id LIMIT 64`, workspaceID, hostID, lower, pgTime(now),
		models.CategoryRuntime, models.CategoryFIM, models.CategoryLogs, models.RuleExternalDecoyAlert, models.LogSourceExternalDecoy)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id, observed string
		if err := rows.Scan(&id, &observed); err != nil {
			return nil, SanitizeError(err)
		}
		if observed != "" {
			at, err := time.Parse(time.RFC3339Nano, observed)
			if err != nil || at.Before(since) || at.After(now) {
				continue
			}
		}
		ids = append(ids, id)
		if len(ids) == 16 {
			break
		}
	}
	return ids, SanitizeError(rows.Err())
}
