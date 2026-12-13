package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const deliveryColumns = `id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts, next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at`
const pruneOutboxSQL = `DELETE FROM delivery_outbox WHERE rowid IN (SELECT rowid FROM delivery_outbox WHERE status IN ('delivered','dead_letter') AND updated_at < ? LIMIT 500)`

func (s *SQLiteStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	now := time.Now().UTC()
	if item.ID == "" {
		item.ID = id.New("dlv")
	}
	if item.Status == "" {
		item.Status = models.DeliveryStatusPending
	}
	if item.MaxAttempts <= 0 {
		item.MaxAttempts = 5
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = now
	}
	if item.NextAttemptAt.IsZero() {
		item.NextAttemptAt = item.CreatedAt
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO delivery_outbox (`+deliveryColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, item.ID, item.WorkspaceID, item.Kind, item.DedupeKey, item.PayloadJSON, item.Status, item.Attempts, item.MaxAttempts, formatTime(item.NextAttemptAt), timePtrParam(item.LeaseUntil), item.LastError, formatTime(item.CreatedAt), formatTime(item.UpdatedAt), timePtrParam(item.DeliveredAt))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func readDeliveries(rows *sql.Rows) ([]models.DeliveryOutboxItem, error) {
	defer rows.Close()
	var items []models.DeliveryOutboxItem
	for rows.Next() {
		var i models.DeliveryOutboxItem
		var next, created, updated string
		var lease, delivered sql.NullString
		if err := rows.Scan(&i.ID, &i.WorkspaceID, &i.Kind, &i.DedupeKey, &i.PayloadJSON, &i.Status, &i.Attempts, &i.MaxAttempts, &next, &lease, &i.LastError, &created, &updated, &delivered); err != nil {
			return nil, err
		}
		i.NextAttemptAt, i.CreatedAt, i.UpdatedAt = parseTime(next), parseTime(created), parseTime(updated)
		i.LeaseUntil, i.DeliveredAt = parseNullTime(lease), parseNullTime(delivered)
		items = append(items, i)
	}
	return items, rows.Err()
}

func (s *SQLiteStore) ClaimPendingDeliveries(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	if limit <= 0 {
		limit = 16
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stamp := formatTime(now)
	rows, err := tx.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM delivery_outbox
 WHERE (status='pending' AND next_attempt_at<=?) OR (status='leased' AND (lease_until IS NULL OR lease_until<=?))
 ORDER BY next_attempt_at,created_at,id LIMIT ?`, stamp, stamp, min(limit, 100))
	if err != nil {
		return nil, err
	}
	items, err := readDeliveries(rows)
	if err != nil {
		return nil, err
	}
	until := now.Add(leaseDuration)
	claimed := items[:0]
	for _, item := range items {
		if item.Attempts >= item.MaxAttempts {
			_, err = tx.ExecContext(ctx, `UPDATE delivery_outbox SET status='dead_letter', lease_until=NULL, last_error=CASE WHEN last_error='' THEN 'retry budget exhausted' ELSE last_error END, updated_at=? WHERE id=?`, stamp, item.ID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE delivery_outbox SET status='leased', attempts=attempts+1, lease_until=?, updated_at=? WHERE id=?`, formatTime(until), stamp, item.ID)
			item.Status, item.LeaseUntil, item.UpdatedAt = models.DeliveryStatusLeased, &until, now
			item.Attempts++
			claimed = append(claimed, item)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *SQLiteStore) MarkDeliverySucceeded(ctx context.Context, itemID string, deliveredAt time.Time) error {
	stamp := formatTime(deliveredAt)
	res, err := s.db.ExecContext(ctx, `UPDATE delivery_outbox SET status='delivered', lease_until=NULL, last_error='', delivered_at=?, updated_at=? WHERE id=? AND status='leased'`, stamp, stamp, itemID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return store.ErrNotFound
	}
	return err
}

func (s *SQLiteStore) MarkDeliveryRetryOrDeadLetter(ctx context.Context, itemID, errMsg string, nextAttemptAt, now time.Time) (bool, error) {
	if len(errMsg) > 1024 {
		errMsg = errMsg[:1024]
	}
	var status string
	err := s.db.QueryRowContext(ctx, `UPDATE delivery_outbox SET
 status=CASE WHEN attempts>=max_attempts THEN 'dead_letter' ELSE 'pending' END,
 next_attempt_at=CASE WHEN attempts>=max_attempts THEN next_attempt_at ELSE ? END,
 lease_until=NULL,last_error=?,updated_at=? WHERE id=? AND status='leased' RETURNING status`, formatTime(nextAttemptAt), errMsg, formatTime(now), itemID).Scan(&status)
	if err == sql.ErrNoRows {
		return false, store.ErrNotFound
	}
	return status == models.DeliveryStatusDeadLetter, err
}

func (s *SQLiteStore) ListDeadLetterDeliveries(ctx context.Context, workspaceID string, limit int) ([]models.DeliveryOutboxItem, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT ` + deliveryColumns + ` FROM delivery_outbox WHERE status='dead_letter'`
	var args []any
	if workspaceID != "" {
		query += ` AND workspace_id=?`
		args = append(args, workspaceID)
	}
	rows, err := s.reader().QueryContext(ctx, query+` ORDER BY updated_at DESC,id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	return readDeliveries(rows)
}

func (s *SQLiteStore) DeliveryOutboxStats(ctx context.Context, workspaceID string) (models.DeliveryOutboxStats, error) {
	var stats models.DeliveryOutboxStats
	scope := ""
	var args []any
	if workspaceID != "" {
		scope = " AND workspace_id=?"
		args = []any{workspaceID, workspaceID}
	}
	query := `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='leased'), count(*) FILTER (WHERE status='dead_letter'),
(SELECT count(*) FROM delivery_outbox WHERE status='delivered'` + scope + `) FROM delivery_outbox WHERE status IN ('pending','leased','dead_letter')` + scope
	err := s.reader().QueryRowContext(ctx, query, args...).Scan(&stats.Pending, &stats.Leased, &stats.DeadLetter, &stats.Delivered)
	return stats, err
}

func (s *SQLiteStore) PruneDeliveryOutbox(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.pruneChunks(ctx, cutoff, pruneOutboxSQL)
}
