package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.Store = (*PostgresStore)(nil)
var _ store.CloudPostureStore = (*PostgresStore)(nil)

const cloudSummaryColumns = `id, workspace_id, provider, account_id, region, collected_at, received_at,
	asset_count, finding_count, content_hash, coverage_json`
const cloudFullColumns = cloudSummaryColumns + `, assets_json, findings_json`
const cloudOrder = ` ORDER BY collected_at DESC, received_at DESC, id DESC`

func (s *PostgresStore) SaveCloudPostureSnapshot(ctx context.Context, snap models.CloudPostureSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := store.PrepareCloudPosture(&snap)
	if err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		key := snap.WorkspaceID + "\x00" + snap.Provider + "\x00" + snap.AccountID
		if err := advisoryLockTx(ctx, tx, "cloud_posture_snapshots", key); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO cloud_posture_snapshots (`+cloudFullColumns+`, coverage_status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			snap.ID, snap.WorkspaceID, snap.Provider, snap.AccountID, snap.Region, pgTime(snap.CollectedAt), pgTime(snap.ReceivedAt),
			snap.AssetCount, snap.FindingCount, snap.ContentHash, data.Coverage, data.Assets, data.Findings, snap.Coverage.Status)
		if err != nil {
			return mapConflict(err)
		}
		if snap.AssetCount > 0 {
			_, err = tx.ExecContext(ctx, `INSERT INTO cloud_assets (workspace_id, snapshot_id, ordinal, asset_id, kind, region, public_exposed)
				SELECT $1, $2, pos - 1, asset->>'id', asset->>'kind', COALESCE(asset->>'region', ''), (asset->>'public_exposed')::boolean
				FROM json_array_elements($3::json) WITH ORDINALITY AS a(asset, pos)`, snap.WorkspaceID, snap.ID, string(data.Assets))
			if err != nil {
				return SanitizeError(err)
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM cloud_posture_snapshots WHERE workspace_id=$1 AND id IN (
			SELECT id FROM cloud_posture_snapshots WHERE workspace_id=$1 AND provider=$2 AND account_id=$3`+cloudOrder+` OFFSET $4)`,
			snap.WorkspaceID, snap.Provider, snap.AccountID, store.MaxCloudPostureHistory)
		return SanitizeError(err)
	})
}

func scanCloudSnapshot(row rowScanner) (*models.CloudPostureSnapshot, error) {
	var snap models.CloudPostureSnapshot
	var data store.CloudPostureJSON
	err := row.Scan(&snap.ID, &snap.WorkspaceID, &snap.Provider, &snap.AccountID, &snap.Region, &snap.CollectedAt, &snap.ReceivedAt,
		&snap.AssetCount, &snap.FindingCount, &snap.ContentHash, &data.Coverage, &data.Assets, &data.Findings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	snap.CollectedAt, snap.ReceivedAt = pgTime(snap.CollectedAt), pgTime(snap.ReceivedAt)
	if err := data.Decode(&snap); err != nil {
		return nil, SanitizeError(err)
	}
	return &snap, nil
}

func (s *PostgresStore) GetCloudPostureSnapshot(ctx context.Context, workspaceID, snapshotID string) (*models.CloudPostureSnapshot, error) {
	if err := store.CheckCloudScope(workspaceID); err != nil {
		return nil, err
	}
	if err := store.CheckCloudSnapshotID(snapshotID); err != nil {
		return nil, err
	}
	return scanCloudSnapshot(s.db.QueryRowContext(ctx, `SELECT `+cloudFullColumns+` FROM cloud_posture_snapshots
		WHERE workspace_id=$1 AND id=$2`, workspaceID, snapshotID))
}

func (s *PostgresStore) ListCloudPostureSnapshots(ctx context.Context, workspaceID string, filter store.CloudPostureFilter) ([]models.CloudPostureSnapshot, error) {
	return s.listCloudPosture(ctx, workspaceID, filter, false)
}

func (s *PostgresStore) LatestCloudPostureByAccount(ctx context.Context, workspaceID, provider string) ([]models.CloudPostureSnapshot, error) {
	return s.listCloudPosture(ctx, workspaceID, store.CloudPostureFilter{Provider: provider, Limit: store.MaxCloudPostureHistory}, true)
}

func (s *PostgresStore) LatestCloudPosturePairsByAccount(ctx context.Context, workspaceID, provider string) ([]store.CloudPostureAccountPair, error) {
	f, err := (store.CloudPostureFilter{Provider: provider, Limit: store.MaxCloudPostureHistory}).Normalize(workspaceID)
	if err != nil {
		return nil, err
	}
	where := `WHERE workspace_id=?`
	args := []any{workspaceID}
	if f.Provider != "" {
		where += ` AND provider=?`
		args = append(args, f.Provider)
	}
	query := `WITH ranked AS (
		SELECT ` + cloudFullColumns + `,
			ROW_NUMBER() OVER (PARTITION BY provider, account_id` + cloudOrder + `) AS rn
		FROM cloud_posture_snapshots ` + where + `
	), top_accounts AS (
		SELECT provider, account_id FROM ranked WHERE rn = 1` + cloudOrder + ` LIMIT ?
	)
	SELECT r.id, r.workspace_id, r.provider, r.account_id, r.region, r.collected_at, r.received_at,
		r.asset_count, r.finding_count, r.content_hash, r.coverage_json, r.assets_json, r.findings_json
	FROM ranked r
	JOIN top_accounts t ON t.provider = r.provider AND t.account_id = r.account_id
	WHERE r.rn <= 2
	ORDER BY r.collected_at DESC, r.received_at DESC, r.id DESC`
	rows, err := s.db.QueryContext(ctx, rebind(query), append(args, f.Limit)...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	snaps := make([]models.CloudPostureSnapshot, 0)
	for rows.Next() {
		snap, err := scanCloudSnapshot(rows)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, *snap)
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	return store.GroupCloudPosturePairs(snaps), nil
}

func (s *PostgresStore) listCloudPosture(ctx context.Context, workspaceID string, filter store.CloudPostureFilter, latest bool) ([]models.CloudPostureSnapshot, error) {
	f, err := filter.Normalize(workspaceID)
	if err != nil {
		return nil, err
	}
	cols := cloudSummaryColumns + ", NULL::bytea, NULL::bytea"
	if latest {
		cols = cloudFullColumns
	}
	query := `SELECT ` + cols + ` FROM cloud_posture_snapshots AS snap WHERE workspace_id=?`
	args := []any{workspaceID}
	if f.Provider != "" {
		query += ` AND provider=?`
		args = append(args, f.Provider)
	}
	if f.AccountID != "" {
		query += ` AND account_id=?`
		args = append(args, f.AccountID)
	}
	if latest {
		query += ` AND id=(SELECT id FROM cloud_posture_snapshots
			WHERE workspace_id=snap.workspace_id AND provider=snap.provider AND account_id=snap.account_id` + cloudOrder + ` LIMIT 1)`
	}
	query += cloudOrder + ` LIMIT ? OFFSET ?`
	rows, err := s.db.QueryContext(ctx, rebind(query), append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := make([]models.CloudPostureSnapshot, 0)
	for rows.Next() {
		snap, err := scanCloudSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *snap)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) DeleteCloudPostureSnapshot(ctx context.Context, workspaceID, snapshotID string) error {
	if err := store.CheckCloudScope(workspaceID); err != nil {
		return err
	}
	if err := store.CheckCloudSnapshotID(snapshotID); err != nil {
		return err
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return notFoundIfEmpty(tx.ExecContext(ctx, `DELETE FROM cloud_posture_snapshots WHERE workspace_id=$1 AND id=$2`, workspaceID, snapshotID))
	})
}
