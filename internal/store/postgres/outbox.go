package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.OutboxStore = (*PostgresStore)(nil)

const deliveryColumns = `id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts,
	next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at`

func (s *PostgresStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	return enqueueDeliveryTx(ctx, s.db, item)
}

func enqueueDeliveryTx(ctx context.Context, tx sqlExecutor, item models.DeliveryOutboxItem) (bool, error) {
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
	n, err := rowsAffected(tx.ExecContext(ctx, `INSERT INTO delivery_outbox (`+deliveryColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`,
		item.ID, item.WorkspaceID, item.Kind, item.DedupeKey, item.PayloadJSON, item.Status, item.Attempts, item.MaxAttempts,
		item.NextAttemptAt, nullableTimeValue(item.LeaseUntil), safeDiagnostic(item.LastError), item.CreatedAt, item.UpdatedAt, nullableTimeValue(item.DeliveredAt)))
	return n == 1 && err == nil, err
}

func readDeliveries(rows *sql.Rows, err error) ([]models.DeliveryOutboxItem, error) {
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	var items []models.DeliveryOutboxItem
	for rows.Next() {
		var i models.DeliveryOutboxItem
		if err := rows.Scan(&i.ID, &i.WorkspaceID, &i.Kind, &i.DedupeKey, &i.PayloadJSON, &i.Status, &i.Attempts, &i.MaxAttempts,
			&i.NextAttemptAt, &i.LeaseUntil, &i.LastError, &i.CreatedAt, &i.UpdatedAt, &i.DeliveredAt); err != nil {
			return nil, SanitizeError(err)
		}
		i.NextAttemptAt, i.CreatedAt, i.UpdatedAt = i.NextAttemptAt.UTC(), i.CreatedAt.UTC(), i.UpdatedAt.UTC()
		if i.LeaseUntil != nil {
			*i.LeaseUntil = i.LeaseUntil.UTC()
		}
		if i.DeliveredAt != nil {
			*i.DeliveredAt = i.DeliveredAt.UTC()
		}
		items = append(items, i)
	}
	return items, SanitizeError(rows.Err())
}

func (s *PostgresStore) ClaimPendingDeliveries(ctx context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	return s.ClaimPendingDeliveriesByKinds(ctx, nil, now, leaseDuration, limit)
}

const claimDeliveriesSQL = `WITH ready AS (
	SELECT id FROM delivery_outbox
	WHERE ($1::text[] IS NULL OR kind = ANY($1))
		AND ((status = 'pending' AND next_attempt_at <= $2)
			OR (status = 'leased' AND (lease_until IS NULL OR lease_until <= $2)))
	ORDER BY next_attempt_at, created_at, id LIMIT $3 FOR UPDATE SKIP LOCKED
), claimed AS (
	UPDATE delivery_outbox SET
		status = CASE WHEN attempts >= max_attempts THEN 'dead_letter' ELSE 'leased' END,
		attempts = CASE WHEN attempts >= max_attempts THEN attempts ELSE attempts + 1 END,
		lease_until = CASE WHEN attempts >= max_attempts THEN NULL ELSE $4::timestamptz END,
		last_error = CASE WHEN attempts >= max_attempts AND last_error = '' THEN 'retry budget exhausted' ELSE last_error END,
		updated_at = $2
	WHERE id IN (SELECT id FROM ready) RETURNING ` + deliveryColumns + `
), dead_letters AS (
	INSERT INTO governance_chain_dead_letters(workspace_id, event_id, seq, event_time_ms, reason, recorded_at)
	SELECT g.workspace_id, g.event_id, g.seq, g.event_time_ms, c.last_error, $2 FROM claimed c
	JOIN governance_chain g ON g.workspace_id = c.workspace_id AND g.event_id = regexp_replace(c.dedupe_key, '^audit:', '')
	WHERE c.kind = 'audit' AND c.status = 'dead_letter' ON CONFLICT DO NOTHING
)
SELECT ` + deliveryColumns + ` FROM claimed WHERE status = 'leased' ORDER BY next_attempt_at, created_at, id`

func (s *PostgresStore) ClaimPendingDeliveriesByKinds(ctx context.Context, kinds []string, now time.Time, leaseDuration time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	if leaseDuration <= 0 {
		return nil, errors.New("delivery lease must be positive")
	}
	if limit <= 0 {
		limit = 16
	}
	if len(kinds) == 0 {
		kinds = nil
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) ([]models.DeliveryOutboxItem, error) {
		return readDeliveries(tx.QueryContext(ctx, claimDeliveriesSQL, kinds, now, min(limit, 100), haExpiry(now.Add(leaseDuration))))
	})
}

func (s *PostgresStore) MarkDeliverySucceeded(ctx context.Context, itemID string, deliveredAt time.Time) error {
	return s.MarkDeliverySucceededFenced(ctx, itemID, 0, deliveredAt)
}

func (s *PostgresStore) MarkDeliverySucceededFenced(ctx context.Context, itemID string, expectedAttempts int, deliveredAt time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var ws, kind, key string
		err := tx.QueryRowContext(ctx, `UPDATE delivery_outbox SET status = 'delivered', lease_until = NULL, last_error = '',
			payload_json = CASE WHEN kind IN ('audit','webhook','case_webhook','case_opened') THEN '' ELSE payload_json END,
			delivered_at = $3, updated_at = $3
			WHERE id = $1 AND ((status = 'leased' AND ($2 <= 0 OR attempts = $2))
				OR ($2 > 0 AND kind = 'audit' AND status IN ('pending','leased','dead_letter')))
			RETURNING workspace_id, kind, dedupe_key`, itemID, expectedAttempts, deliveredAt).Scan(&ws, &kind, &key)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err == nil && kind == models.DeliveryKindAudit {
			_, err = tx.ExecContext(ctx, `DELETE FROM governance_chain_dead_letters WHERE workspace_id = $1 AND event_id = $2`,
				ws, strings.TrimPrefix(key, "audit:"))
		}
		return SanitizeError(err)
	})
}

func (s *PostgresStore) MarkDeliveryRetryOrDeadLetter(ctx context.Context, itemID, errMsg string, nextAttemptAt, now time.Time) (bool, error) {
	return s.MarkDeliveryRetryOrDeadLetterFenced(ctx, itemID, 0, errMsg, nextAttemptAt, now)
}

func (s *PostgresStore) MarkDeliveryRetryOrDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, nextAttemptAt, now time.Time) (bool, error) {
	return s.failDelivery(ctx, itemID, expectedAttempts, errMsg, nextAttemptAt, now, false)
}

func (s *PostgresStore) MarkDeliveryDeadLetterFenced(ctx context.Context, itemID string, expectedAttempts int, errMsg string, now time.Time) error {
	_, err := s.failDelivery(ctx, itemID, expectedAttempts, errMsg, now, now, true)
	return err
}

func (s *PostgresStore) failDelivery(ctx context.Context, itemID string, expectedAttempts int, errMsg string, nextAttemptAt, now time.Time, forceDead bool) (bool, error) {
	errMsg = safeDiagnostic(errMsg)
	if len(errMsg) > 1024 {
		errMsg = strings.ToValidUTF8(errMsg[:1024], "")
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (bool, error) {
		var status, ws, kind, key string
		err := tx.QueryRowContext(ctx, `UPDATE delivery_outbox SET
			status = CASE WHEN $6 OR attempts >= max_attempts THEN 'dead_letter' ELSE 'pending' END,
			next_attempt_at = CASE WHEN $6 OR attempts >= max_attempts THEN next_attempt_at ELSE $4 END,
			lease_until = NULL, last_error = $3, updated_at = $5
			WHERE id = $1 AND status = 'leased' AND ($2 <= 0 OR attempts = $2)
			RETURNING status, workspace_id, kind, dedupe_key`, itemID, expectedAttempts, errMsg, nextAttemptAt, now, forceDead).
			Scan(&status, &ws, &kind, &key)
		if errors.Is(err, sql.ErrNoRows) {
			return false, store.ErrNotFound
		}
		if err != nil {
			return false, SanitizeError(err)
		}
		dead := status == models.DeliveryStatusDeadLetter
		if dead && kind == models.DeliveryKindAudit {
			_, err = tx.ExecContext(ctx, `INSERT INTO governance_chain_dead_letters(workspace_id, event_id, seq, event_time_ms, reason, recorded_at)
				SELECT workspace_id, event_id, seq, event_time_ms, $3, $4 FROM governance_chain
				WHERE workspace_id = $1 AND event_id = $2 ON CONFLICT DO NOTHING`, ws, strings.TrimPrefix(key, "audit:"), errMsg, now)
		}
		return dead, SanitizeError(err)
	})
}

func requeueDelivery(ctx context.Context, tx sqlExecutor, itemID string, expectedAttempts int, nextAttemptAt, now time.Time) error {
	if itemID == "" || expectedAttempts <= 0 {
		return store.ErrNotFound
	}
	return notFoundIfEmpty(tx.ExecContext(ctx, `UPDATE delivery_outbox SET status = 'pending', lease_until = NULL,
		attempts = attempts - 1, next_attempt_at = $3, updated_at = $4 WHERE id = $1 AND status = 'leased' AND attempts = $2`,
		itemID, expectedAttempts, nextAttemptAt, now))
}

func (s *PostgresStore) RequeueDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt, now time.Time) error {
	return requeueDelivery(ctx, s.db, itemID, expectedAttempts, nextAttemptAt, now)
}

func (s *PostgresStore) CancelDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int) error {
	if itemID == "" || expectedAttempts <= 0 {
		return store.ErrNotFound
	}
	return notFoundIfEmpty(s.db.ExecContext(ctx, `DELETE FROM delivery_outbox
		WHERE id = $1 AND status = 'leased' AND attempts = $2`, itemID, expectedAttempts))
}

func (s *PostgresStore) HasDeliveryDedupeKey(ctx context.Context, workspaceID, dedupeKey string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_outbox WHERE workspace_id = $1 AND dedupe_key = $2)`,
		workspaceID, dedupeKey).Scan(&found)
	return found, SanitizeError(err)
}

func (s *PostgresStore) DeferDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt, now time.Time) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var ws, raw string
		err := tx.QueryRowContext(ctx, `SELECT workspace_id, payload_json FROM delivery_outbox
			WHERE id = $1 AND status = 'leased' AND attempts = $2 FOR UPDATE`, itemID, expectedAttempts).Scan(&ws, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var payload struct {
			HostID string `json:"host_id"`
		}
		_ = json.Unmarshal([]byte(raw), &payload)
		end, err := maintenanceEnd(ctx, tx, ws, payload.HostID, now)
		if err != nil {
			return err
		}
		effective := nextAttemptAt
		if end.IsZero() {
			effective = now
		} else if end.Before(effective) {
			effective = end
		}
		return requeueDelivery(ctx, tx, itemID, expectedAttempts, effective, now)
	})
}

func maintenanceEnd(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, now time.Time) (time.Time, error) {
	rows, err := tx.QueryContext(ctx, `SELECT scope, ends_ms, COALESCE(selector_json, ''),
		CASE WHEN scope = 'tags' THEN (SELECT json_object_agg(key, value)::text FROM host_tags WHERE workspace_id = $1 AND host_id = $2) END
		FROM maintenance_windows WHERE workspace_id = $1 AND cancelled_ms IS NULL AND starts_ms <= $3 AND ends_ms > $3
			AND (scope = 'workspace' OR ($2 <> '' AND ((scope = 'host' AND host_id = $2) OR scope = 'tags')))
		ORDER BY ends_ms DESC`, workspaceID, hostID, now.UnixMilli())
	if err != nil {
		return time.Time{}, SanitizeError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var scope, selector string
		var tags sql.NullString
		var end int64
		if err := rows.Scan(&scope, &end, &selector, &tags); err != nil {
			return time.Time{}, SanitizeError(err)
		}
		if scope == string(models.MaintenanceScopeTags) {
			var filter, hostTags map[string]string
			if json.Unmarshal([]byte(selector), &filter) != nil || len(filter) == 0 ||
				json.Unmarshal([]byte(tags.String), &hostTags) != nil || !models.MatchHostTags(hostTags, filter) {
				continue
			}
		}
		return time.UnixMilli(end).UTC(), nil
	}
	return time.Time{}, SanitizeError(rows.Err())
}

func (s *PostgresStore) WakeDeferredDeliveriesByKind(ctx context.Context, workspaceID, kind string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE delivery_outbox SET next_attempt_at = $3, updated_at = $3
		WHERE workspace_id = $1 AND kind = $2 AND status IN ('pending','retry') AND next_attempt_at > $3`, workspaceID, kind, now)
	return SanitizeError(err)
}

func (s *PostgresStore) CountPendingDeliveriesByKind(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, count(*) FROM delivery_outbox WHERE status IN ('pending','leased') GROUP BY kind`)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var kind string
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return nil, SanitizeError(err)
		}
		counts[kind] = count
	}
	return counts, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListDeadLetterDeliveries(ctx context.Context, workspaceID string, limit int) ([]models.DeliveryOutboxItem, error) {
	if limit <= 0 {
		limit = 100
	}
	return readDeliveries(s.db.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM delivery_outbox
		WHERE status = 'dead_letter' AND ($1 = '' OR workspace_id = $1) ORDER BY updated_at DESC, id DESC LIMIT $2`, workspaceID, limit))
}

func (s *PostgresStore) DeliveryOutboxStats(ctx context.Context, workspaceID string) (models.DeliveryOutboxStats, error) {
	var stats models.DeliveryOutboxStats
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status = 'pending'), count(*) FILTER (WHERE status = 'leased'),
		count(*) FILTER (WHERE status = 'dead_letter'), count(*) FILTER (WHERE status = 'delivered')
		FROM delivery_outbox WHERE ($1 = '' OR workspace_id = $1)`, workspaceID).
		Scan(&stats.Pending, &stats.Leased, &stats.DeadLetter, &stats.Delivered)
	return stats, SanitizeError(err)
}

func (s *PostgresStore) PruneDeliveryOutbox(ctx context.Context, cutoff time.Time) (int64, error) {
	var total int64
	for {
		n, err := rowsAffected(s.db.ExecContext(ctx, `DELETE FROM delivery_outbox WHERE id IN (
			SELECT id FROM delivery_outbox WHERE status IN ('delivered','dead_letter') AND updated_at < $1
			ORDER BY updated_at, id LIMIT 500 FOR UPDATE SKIP LOCKED)`, cutoff))
		if err != nil {
			return total, err
		}
		total += n
		if n < 500 {
			break
		}
	}
	n, err := rowsAffected(s.db.ExecContext(ctx, `DELETE FROM governance_chain_dead_letters d USING governance_chain_meta m
		WHERE d.workspace_id = m.workspace_id AND m.pruned_before_ms > 0
		AND d.event_time_ms < m.pruned_before_ms AND d.seq <= m.pruned_through_seq`))
	return total + n, err
}
