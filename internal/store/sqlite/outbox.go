package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const deliveryColumns = `id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts, next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at`
const pruneOutboxSQL = `DELETE FROM delivery_outbox WHERE rowid IN (SELECT rowid FROM delivery_outbox WHERE status IN ('delivered','dead_letter') AND updated_at < ? LIMIT 500)`
const pruneAuditDeadLettersSQL = `DELETE FROM governance_chain_dead_letters
WHERE EXISTS (
	SELECT 1 FROM governance_chain_meta m
	WHERE m.workspace_id = governance_chain_dead_letters.workspace_id
	  AND m.pruned_before_ms > 0
	  AND governance_chain_dead_letters.event_time_ms < m.pruned_before_ms
	  AND governance_chain_dead_letters.seq <= m.pruned_through_seq
)`

func insertGovernanceAuditDeadLetterTx(ctx context.Context, tx *sql.Tx, workspaceID, eventID, reason string, recordedAt time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO governance_chain_dead_letters(workspace_id, event_id, seq, event_time_ms, reason, recorded_at)
	SELECT workspace_id, event_id, seq, event_time_ms, ?, ?
	FROM governance_chain WHERE workspace_id = ? AND event_id = ?`,
		reason, formatTime(recordedAt), workspaceID, eventID)
	return err
}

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
	return s.ClaimPendingDeliveriesByKinds(ctx, nil, now, leaseDuration, limit)
}

func claimPendingDeliveriesQuery(kinds []string, now time.Time, limit int) (string, []any) {
	capLimit := min(limit, 100)
	stamp := formatTime(now)
	scope := ""
	var kindArgs []any
	if len(kinds) > 0 {
		placeholders := make([]string, len(kinds))
		for i, kind := range kinds {
			placeholders[i] = "?"
			kindArgs = append(kindArgs, kind)
		}
		scope = ` AND kind IN (` + strings.Join(placeholders, ",") + `)`
	}
	query := `WITH all_rows AS MATERIALIZED (
SELECT ` + deliveryColumns + ` FROM (
 SELECT ` + deliveryColumns + ` FROM delivery_outbox
 WHERE status='pending' AND next_attempt_at<=?` + scope + `
 ORDER BY next_attempt_at, created_at, id
 LIMIT ?
)
UNION ALL
SELECT ` + deliveryColumns + ` FROM (
 SELECT ` + deliveryColumns + ` FROM delivery_outbox
 WHERE status='leased' AND lease_until IS NULL` + scope + `
 ORDER BY next_attempt_at, created_at, id
 LIMIT ?
)
UNION ALL
SELECT ` + deliveryColumns + ` FROM (
 SELECT ` + deliveryColumns + ` FROM delivery_outbox
 WHERE status='leased' AND lease_until IS NOT NULL AND lease_until<=?` + scope + `
 ORDER BY next_attempt_at, created_at, id
 LIMIT ?
)
)
SELECT ` + deliveryColumns + ` FROM all_rows
ORDER BY next_attempt_at, created_at, id
LIMIT ?`
	args := make([]any, 0, 6+3*len(kindArgs))
	args = append(args, stamp)
	args = append(args, kindArgs...)
	args = append(args, capLimit)
	args = append(args, kindArgs...)
	args = append(args, capLimit)
	args = append(args, stamp)
	args = append(args, kindArgs...)
	args = append(args, capLimit)
	args = append(args, capLimit)
	return query, args
}

func (s *SQLiteStore) ClaimPendingDeliveriesByKinds(ctx context.Context, kinds []string, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	if limit <= 0 {
		limit = 16
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stamp := formatTime(now)
	query, args := claimPendingDeliveriesQuery(kinds, now, limit)
	rows, err := tx.QueryContext(ctx, query, args...)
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
			if err != nil {
				return nil, err
			}
			if item.Kind == models.DeliveryKindAudit {
				reason := item.LastError
				if reason == "" {
					reason = "retry budget exhausted"
				}
				if err := insertGovernanceAuditDeadLetterTx(ctx, tx, item.WorkspaceID, strings.TrimPrefix(item.DedupeKey, "audit:"), reason, now); err != nil {
					return nil, err
				}
			}
			continue
		}
		_, err = tx.ExecContext(ctx, `UPDATE delivery_outbox SET status='leased', attempts=attempts+1, lease_until=?, updated_at=? WHERE id=?`, formatTime(until), stamp, item.ID)
		if err != nil {
			return nil, err
		}
		item.Status, item.LeaseUntil, item.UpdatedAt = models.DeliveryStatusLeased, &until, now
		item.Attempts++
		claimed = append(claimed, item)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

func (s *SQLiteStore) MarkDeliverySucceeded(ctx context.Context, itemID string, deliveredAt time.Time) error {
	return s.MarkDeliverySucceededFenced(ctx, itemID, 0, deliveredAt)
}

func (s *SQLiteStore) MarkDeliverySucceededFenced(ctx context.Context, itemID string, expectedAttempts int, deliveredAt time.Time) error {
	stamp := formatTime(deliveredAt)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var workspaceID, kind, dedupeKey string
	err = tx.QueryRowContext(ctx, `UPDATE delivery_outbox SET status='delivered', lease_until=NULL, last_error='',
 payload_json=CASE WHEN kind IN ('audit','alert','wakeup','case_alert','case_wakeup','case_opened') THEN '' ELSE payload_json END, delivered_at=?, updated_at=?
 WHERE id=? AND status='leased' AND (? <= 0 OR attempts=?)
 RETURNING workspace_id, kind, dedupe_key`, stamp, stamp, itemID, expectedAttempts, expectedAttempts).
		Scan(&workspaceID, &kind, &dedupeKey)
	if errors.Is(err, sql.ErrNoRows) && expectedAttempts > 0 {
		err = tx.QueryRowContext(ctx, `UPDATE delivery_outbox SET status='delivered', lease_until=NULL, last_error='', payload_json='', delivered_at=?, updated_at=?
 WHERE id=? AND kind='audit' AND status IN ('pending','leased','dead_letter')
 RETURNING workspace_id, kind, dedupe_key`, stamp, stamp, itemID).
			Scan(&workspaceID, &kind, &dedupeKey)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if kind == models.DeliveryKindAudit {
		if _, err := tx.ExecContext(ctx, `DELETE FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`,
			workspaceID, strings.TrimPrefix(dedupeKey, "audit:")); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) MarkDeliveryRetryOrDeadLetter(ctx context.Context, itemID, errMsg string, nextAttemptAt, now time.Time) (bool, error) {
	return s.MarkDeliveryRetryOrDeadLetterFenced(ctx, itemID, 0, errMsg, nextAttemptAt, now)
}

func (s *SQLiteStore) MarkDeliveryRetryOrDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, nextAttemptAt, now time.Time) (bool, error) {
	if len(errMsg) > 1024 {
		errMsg = errMsg[:1024]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var status, workspaceID, kind, dedupeKey string
	err = tx.QueryRowContext(ctx, `UPDATE delivery_outbox SET
 status=CASE WHEN attempts>=max_attempts THEN 'dead_letter' ELSE 'pending' END,
 next_attempt_at=CASE WHEN attempts>=max_attempts THEN next_attempt_at ELSE ? END,
 lease_until=NULL,last_error=?,updated_at=?
 WHERE id=? AND status='leased' AND (? <= 0 OR attempts=?)
 RETURNING status, workspace_id, kind, dedupe_key`, formatTime(nextAttemptAt), errMsg, formatTime(now), itemID, expectedAttempts, expectedAttempts).
		Scan(&status, &workspaceID, &kind, &dedupeKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, store.ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if status == models.DeliveryStatusDeadLetter && kind == models.DeliveryKindAudit {
		if err := insertGovernanceAuditDeadLetterTx(ctx, tx, workspaceID, strings.TrimPrefix(dedupeKey, "audit:"), errMsg, now); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return status == models.DeliveryStatusDeadLetter, nil
}

func (s *SQLiteStore) MarkDeliveryDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, now time.Time) error {
	if len(errMsg) > 1024 {
		errMsg = errMsg[:1024]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE delivery_outbox
		 SET status='dead_letter', lease_until=NULL, last_error=?, updated_at=?
		 WHERE id=? AND status='leased' AND (? <= 0 OR attempts=?)`,
		errMsg, formatTime(now), itemID, expectedAttempts, expectedAttempts)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return tx.Commit()
}

func (s *SQLiteStore) RequeueDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt, now time.Time) error {
	if itemID == "" || expectedAttempts <= 0 {
		return store.ErrNotFound
	}
	return notFoundIfEmpty(s.db.ExecContext(ctx, `UPDATE delivery_outbox SET status = 'pending', lease_until = NULL, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, next_attempt_at = ?, updated_at = ? WHERE id = ? AND status = 'leased' AND attempts = ?`, formatTime(nextAttemptAt), formatTime(now), itemID, expectedAttempts))
}

func (s *SQLiteStore) CancelDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int) error {
	if itemID == "" || expectedAttempts <= 0 {
		return store.ErrNotFound
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM delivery_outbox WHERE id = ? AND status = 'leased' AND attempts = ?`, itemID, expectedAttempts)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CountPendingDeliveriesByKind(ctx context.Context) (map[string]int, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT kind, COUNT(*) FROM delivery_outbox WHERE status IN ('pending','leased') GROUP BY kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return nil, err
		}
		out[kind] = count
	}
	return out, rows.Err()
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
	n, err := s.pruneChunks(ctx, cutoff, pruneOutboxSQL)
	if err != nil {
		return n, err
	}
	m, err := s.pruneAuditDeadLetters(ctx)
	return n + m, err
}

func (s *SQLiteStore) pruneAuditDeadLetters(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, pruneAuditDeadLettersSQL)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
