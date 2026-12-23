package sqlite

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const hostPairingColumns = `id, pairing_code, secret_hash, hostname, os, distro, distro_version, kernel, arch, ips_json, agent_version, tags_json, status, workspace_id, approved_by, host_id, expires_at, created_at, updated_at`

func (s *SQLiteStore) CreateHostPairing(ctx context.Context, p models.HostPairing) error {
	return s.CreateHostPairingForCaller(ctx, p, true)
}

func (s *SQLiteStore) CreateHostPairingForCaller(ctx context.Context, p models.HostPairing, authorized bool) error {
	if p.ID == "" {
		p.ID = id.New("pair")
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	if p.Status == "" {
		p.Status = models.PairingStatusPending
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		txNow := time.Now().UTC()
		if p.Status == models.PairingStatusPending {
			nowStr := formatTime(txNow)
			pruneBeforeStr := formatTime(txNow.Add(-store.ExpiredPairingRetention))
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM host_pairings WHERE status IN (?, ?) AND expires_at <= ?`,
				string(models.PairingStatusPending), string(models.PairingStatusApproved), pruneBeforeStr); err != nil {
				return err
			}
			wsCap := store.MaxPendingPairingsPerWorkspace
			globalCap := store.MaxPendingPairingsGlobal
			if !authorized {
				wsCap = store.MaxUnauthPendingPairingsPerWorkspace
				globalCap = store.MaxUnauthPendingPairingsGlobal
			}
			var wsCount int
			if err := conn.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM host_pairings WHERE status = ? AND expires_at > ? AND workspace_id = ?`,
				string(models.PairingStatusPending), nowStr, p.WorkspaceID).Scan(&wsCount); err != nil {
				return err
			}
			if wsCount >= wsCap {
				return store.ErrPairingCapacity
			}
			var globalCount int
			if err := conn.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM host_pairings WHERE status = ? AND expires_at > ?`,
				string(models.PairingStatusPending), nowStr).Scan(&globalCount); err != nil {
				return err
			}
			if globalCount >= globalCap {
				return store.ErrPairingCapacity
			}
		}
		_, err := conn.ExecContext(ctx,
			`INSERT INTO host_pairings(id, pairing_code, secret_hash, hostname, os, distro, distro_version, kernel, arch, ips_json, agent_version, tags_json, status, workspace_id, approved_by, host_id, expires_at, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.PairingCode, p.SecretHash, p.Hostname, p.OS, p.Distro, p.DistroVersion, p.Kernel, p.Arch,
			encodeStrings(p.IPs), p.AgentVersion, encodeStringMap(p.Tags), string(p.Status), p.WorkspaceID, p.ApprovedBy, p.HostID,
			formatTime(p.ExpiresAt), formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
		return mapConflict(err)
	})
}

func (s *SQLiteStore) GetHostPairing(ctx context.Context, idOrCode string) (*models.HostPairing, error) {
	p, err := scanHostPairing(s.reader().QueryRowContext(ctx,
		`SELECT `+hostPairingColumns+` FROM host_pairings WHERE id = ? OR pairing_code = ?`, idOrCode, idOrCode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *SQLiteStore) ListHostPairings(ctx context.Context, workspaceID string, status models.PairingStatus, now time.Time, limit int) ([]models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	if limit <= 0 {
		limit = 100
	}
	nowStr := formatTime(now.UTC())
	var query string
	var args []any
	switch status {
	case "":
		query = `SELECT ` + hostPairingColumns + ` FROM host_pairings
			WHERE (
				status = 'pending' AND expires_at > ? AND (
					workspace_id = ? OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = ?))
				)
			) OR (
				status != 'pending' AND workspace_id = ?
			)
			ORDER BY created_at DESC LIMIT ?`
		args = []any{nowStr, workspaceID, workspaceID, workspaceID, limit}
	case models.PairingStatusPending:
		query = `SELECT ` + hostPairingColumns + ` FROM host_pairings
			WHERE status = ? AND expires_at > ? AND (
				workspace_id = ? OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = ?))
			)
			ORDER BY created_at DESC LIMIT ?`
		args = []any{string(status), nowStr, workspaceID, workspaceID, limit}
	default:
		query = `SELECT ` + hostPairingColumns + ` FROM host_pairings
			WHERE status = ? AND workspace_id = ?
			ORDER BY created_at DESC LIMIT ?`
		args = []any{string(status), workspaceID, limit}
	}

	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pairings := []models.HostPairing{}
	for rows.Next() {
		p, err := scanHostPairing(rows)
		if err != nil {
			return nil, err
		}
		pairings = append(pairings, p)
	}
	return pairings, rows.Err()
}

func (s *SQLiteStore) ApproveHostPairing(ctx context.Context, idOrCode, workspaceID, approvedBy string, now time.Time) (*models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	return s.transitionHostPairing(ctx, idOrCode, workspaceID, now, func(ctx context.Context, tx *sql.Tx, p models.HostPairing, at string) error {
		var res sql.Result
		var err error
		if p.WorkspaceID != "" {
			res, err = tx.ExecContext(ctx,
				`UPDATE host_pairings SET status = ?, approved_by = ?, updated_at = ? WHERE id = ? AND status = ? AND workspace_id = ? AND expires_at > ?`,
				string(models.PairingStatusApproved), approvedBy, at, p.ID, string(models.PairingStatusPending), workspaceID, at)
		} else {
			res, err = tx.ExecContext(ctx,
				`UPDATE host_pairings SET status = ?, workspace_id = ?, approved_by = ?, updated_at = ? WHERE id = ? AND status = ? AND workspace_id = '' AND expires_at > ? AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = ?)`,
				string(models.PairingStatusApproved), workspaceID, approvedBy, at, p.ID, string(models.PairingStatusPending), at, workspaceID)
		}
		if err != nil {
			return err
		}
		return conflictIfUnchanged(res)
	})
}

func (s *SQLiteStore) RejectHostPairing(ctx context.Context, idOrCode, workspaceID, rejectedBy string, now time.Time) (*models.HostPairing, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("pairing: workspace is required")
	}
	return s.transitionHostPairing(ctx, idOrCode, workspaceID, now, func(ctx context.Context, tx *sql.Tx, p models.HostPairing, at string) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE host_pairings SET status = ?, approved_by = ?, updated_at = ? WHERE id = ? AND status = ? AND expires_at > ? AND (workspace_id = ? OR (workspace_id = '' AND (SELECT COUNT(*) FROM workspaces) = 1 AND EXISTS (SELECT 1 FROM workspaces WHERE id = ?)))`,
			string(models.PairingStatusRejected), rejectedBy, at, p.ID, string(models.PairingStatusPending), at, workspaceID, workspaceID)
		if err != nil {
			return err
		}
		return conflictIfUnchanged(res)
	})
}

func (s *SQLiteStore) transitionHostPairing(ctx context.Context, idOrCode, workspaceID string, now time.Time, apply func(context.Context, *sql.Tx, models.HostPairing, string) error) (*models.HostPairing, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	p, err := scanHostPairing(tx.QueryRowContext(ctx,
		`SELECT `+hostPairingColumns+` FROM host_pairings WHERE id = ? OR pairing_code = ?`, idOrCode, idOrCode))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var wsCount int
	var onlyWSID string
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(id), '') FROM workspaces`).Scan(&wsCount, &onlyWSID); err != nil {
		return nil, err
	}
	if !(p.WorkspaceID == workspaceID || (p.WorkspaceID == "" && wsCount == 1 && onlyWSID == workspaceID)) {
		return nil, store.ErrNotFound
	}
	if p.Status != models.PairingStatusPending || !p.ExpiresAt.After(now) {
		return nil, store.ErrConflict
	}
	if err := apply(ctx, tx, p, formatTime(now)); err != nil {
		return nil, err
	}

	updated, err := scanHostPairing(tx.QueryRowContext(ctx,
		`SELECT `+hostPairingColumns+` FROM host_pairings WHERE id = ?`, p.ID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &updated, nil
}

func (s *SQLiteStore) ConsumeHostPairing(ctx context.Context, pairingID, secretHash, hostID string, now time.Time) (*models.HostPairing, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	p, err := scanHostPairing(tx.QueryRowContext(ctx,
		`SELECT `+hostPairingColumns+` FROM host_pairings WHERE id = ?`, pairingID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(p.SecretHash), []byte(secretHash)) != 1 || p.Status != models.PairingStatusApproved || !p.ExpiresAt.After(now) {
		return nil, store.ErrConflict
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE host_pairings SET status = ?, host_id = ?, updated_at = ? WHERE id = ? AND secret_hash = ? AND status = ?`,
		string(models.PairingStatusConsumed), hostID, formatTime(now), p.ID, secretHash, string(models.PairingStatusApproved))
	if err != nil {
		return nil, err
	}
	if err := conflictIfUnchanged(res); err != nil {
		return nil, err
	}

	updated, err := scanHostPairing(tx.QueryRowContext(ctx,
		`SELECT `+hostPairingColumns+` FROM host_pairings WHERE id = ?`, p.ID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &updated, nil
}

func (s *SQLiteStore) PruneExpiredHostPairings(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM host_pairings WHERE status IN (?, ?) AND expires_at < ?`,
		string(models.PairingStatusPending), string(models.PairingStatusApproved), formatTime(now.UTC()))
	return err
}

func scanHostPairing(row rowScanner) (models.HostPairing, error) {
	var p models.HostPairing
	var ips, tags, status, expiresAt, createdAt, updatedAt string
	err := row.Scan(&p.ID, &p.PairingCode, &p.SecretHash, &p.Hostname, &p.OS, &p.Distro, &p.DistroVersion, &p.Kernel, &p.Arch,
		&ips, &p.AgentVersion, &tags, &status, &p.WorkspaceID, &p.ApprovedBy, &p.HostID, &expiresAt, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.IPs = decodeStrings(ips)
	p.Tags = decodeStringMap(tags)
	p.Status = models.PairingStatus(status)
	p.ExpiresAt = parseTime(expiresAt)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}
