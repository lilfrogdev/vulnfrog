package postgres

import (
	"bytes"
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

var _ store.GovernanceStore = (*PostgresStore)(nil)

const governanceChainColumns = `workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash`

func scanGovernanceChainEntry(row rowScanner) (models.GovernanceChainEntry, error) {
	var e models.GovernanceChainEntry
	err := row.Scan(&e.WorkspaceID, &e.Seq, &e.EventID, &e.EventTimeMs, &e.PayloadHash, &e.PrevHash, &e.EntryHash)
	return e, SanitizeError(err)
}

func appendGovernanceAuditTx(ctx context.Context, tx *sql.Tx, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	return appendGovernanceAuditTxWithMode(ctx, tx, params, false)
}

func appendGovernanceAuditTxWithMode(ctx context.Context, tx *sql.Tx, params store.GovernanceAuditAppendParams, fresh bool) (*store.GovernanceAuditAppendResult, error) {
	if params.WorkspaceID == "" {
		return nil, fmt.Errorf("governance audit: workspace_id is required")
	}
	if params.EventID == "" {
		return nil, fmt.Errorf("governance audit: event_id is required")
	}
	if err := advisoryLockTx(ctx, tx, "governance_chain", params.WorkspaceID); err != nil {
		return nil, err
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = pgTime(now.UTC())
	leaseDuration := params.LeaseDuration
	if leaseDuration <= 0 {
		leaseDuration = time.Minute
	}
	outboxID := params.OutboxID
	if outboxID == "" {
		outboxID = id.New("dlv")
	}

	existing, err := scanGovernanceChainEntry(tx.QueryRowContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = $1 AND event_id = $2`,
		params.WorkspaceID, params.EventID))
	switch {
	case err == nil:
		if fresh {
			return nil, store.ErrConflict
		}
		if existing.EventTimeMs != params.EventTimeMs || !bytes.Equal(existing.PayloadHash, params.PayloadHash[:]) {
			return nil, store.ErrConflict
		}
		var (
			existingOutboxID string
			status           string
			attempts         int
			maxAttempts      int
			leaseUntil       sql.NullTime
		)
		err = tx.QueryRowContext(ctx,
			`SELECT id, status, attempts, max_attempts, lease_until FROM delivery_outbox WHERE workspace_id = $1 AND kind = $2 AND dedupe_key = $3 FOR UPDATE`,
			params.WorkspaceID, models.DeliveryKindAudit, "audit:"+params.EventID).
			Scan(&existingOutboxID, &status, &attempts, &maxAttempts, &leaseUntil)
		if errors.Is(err, sql.ErrNoRows) {
			var deadMarker int
			if markerErr := tx.QueryRowContext(ctx,
				`SELECT 1 FROM governance_chain_dead_letters WHERE workspace_id = $1 AND event_id = $2`,
				params.WorkspaceID, params.EventID).Scan(&deadMarker); markerErr == nil {
				return &store.GovernanceAuditAppendResult{Entry: existing}, nil
			} else if !errors.Is(markerErr, sql.ErrNoRows) {
				return nil, SanitizeError(markerErr)
			}
			return &store.GovernanceAuditAppendResult{Entry: existing, AlreadyDelivered: true}, nil
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if status == models.DeliveryStatusDelivered {
			return &store.GovernanceAuditAppendResult{Entry: existing, OutboxID: existingOutboxID, Attempts: attempts, AlreadyDelivered: true}, nil
		}
		reclaimable := status == models.DeliveryStatusPending ||
			(status == models.DeliveryStatusLeased && (!leaseUntil.Valid || !leaseUntil.Time.After(now)))
		if reclaimable && attempts < maxAttempts {
			res, err := tx.ExecContext(ctx,
				`UPDATE delivery_outbox SET status = 'leased', attempts = attempts + 1, lease_until = $2, updated_at = $3
				 WHERE id = $1 AND status = $4 AND attempts = $5`,
				existingOutboxID, haExpiry(now.Add(leaseDuration)), now, status, attempts)
			n, err := rowsAffected(res, err)
			if err != nil {
				return nil, err
			}
			if n == 1 {
				return &store.GovernanceAuditAppendResult{Entry: existing, OutboxID: existingOutboxID, Attempts: attempts + 1, LeaseAcquired: true}, nil
			}
		}
		return &store.GovernanceAuditAppendResult{Entry: existing, OutboxID: existingOutboxID, Attempts: attempts}, nil
	case errors.Is(err, sql.ErrNoRows):
	default:
		return nil, err
	}

	nextSeq := int64(1)
	prevHash := store.GovernanceGenesisPrevHash
	var tailSeq int64
	var tailHash []byte
	err = tx.QueryRowContext(ctx,
		`SELECT seq, entry_hash FROM governance_chain WHERE workspace_id = $1 ORDER BY seq DESC LIMIT 1`,
		params.WorkspaceID).Scan(&tailSeq, &tailHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, SanitizeError(err)
	default:
		if len(tailHash) != 32 {
			return nil, fmt.Errorf("governance audit: corrupt tail hash length %d", len(tailHash))
		}
		nextSeq = tailSeq + 1
		copy(prevHash[:], tailHash)
	}

	entryHash := store.ComputeGovernanceEntryHash(params.WorkspaceID, nextSeq, prevHash, params.EventID, params.EventTimeMs, params.PayloadHash)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO governance_chain (workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		params.WorkspaceID, nextSeq, params.EventID, params.EventTimeMs, params.PayloadHash[:], prevHash[:], entryHash[:]); err != nil {
		return nil, mapConflict(err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO delivery_outbox (id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts, next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at)
		 VALUES ($1, $2, $3, $4, $5, $6, 1, 5, $7, $8, '', $9, $10, NULL)`,
		outboxID, params.WorkspaceID, models.DeliveryKindAudit, "audit:"+params.EventID, params.PayloadJSON, models.DeliveryStatusLeased,
		now, haExpiry(now.Add(leaseDuration)), now, now); err != nil {
		return nil, mapConflict(err)
	}
	entry := models.GovernanceChainEntry{
		WorkspaceID: params.WorkspaceID,
		Seq:         nextSeq,
		EventID:     params.EventID,
		EventTimeMs: params.EventTimeMs,
		PayloadHash: append([]byte(nil), params.PayloadHash[:]...),
		PrevHash:    append([]byte(nil), prevHash[:]...),
		EntryHash:   append([]byte(nil), entryHash[:]...),
	}
	return &store.GovernanceAuditAppendResult{Entry: entry, OutboxID: outboxID, Attempts: 1, LeaseAcquired: true}, nil
}

func (s *PostgresStore) AppendGovernanceAudit(ctx context.Context, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.GovernanceAuditAppendResult, error) {
		return appendGovernanceAuditTx(ctx, tx, params)
	})
}

func (s *PostgresStore) GetGovernanceChainEntryByEventID(ctx context.Context, workspaceID, eventID string) (*models.GovernanceChainEntry, error) {
	entry, err := scanGovernanceChainEntry(s.db.QueryRowContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = $1 AND event_id = $2`, workspaceID, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

func (s *PostgresStore) GetGovernanceChainSnapshot(ctx context.Context, workspaceID string) (store.GovernanceAuditSnapshot, error) {
	var snap store.GovernanceAuditSnapshot
	err := s.withReadTx(ctx, func(tx *sql.Tx) error {
		snap = store.GovernanceAuditSnapshot{
			Meta:         models.GovernanceChainMeta{WorkspaceID: workspaceID},
			ActiveOutbox: map[string]string{},
		}

		var updatedAt time.Time
		var pruneActive int
		err := tx.QueryRowContext(ctx,
			`SELECT workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, prune_active, prune_started_at_ms, updated_at FROM governance_chain_meta WHERE workspace_id = $1`,
			workspaceID).
			Scan(&snap.Meta.WorkspaceID, &snap.Meta.ChainEnabledAtMs, &snap.Meta.PrunedBeforeMs, &snap.Meta.PrunedThroughSeq, &snap.Meta.PrunedAtMs, &pruneActive, &snap.Meta.PruneStartedAtMs, &updatedAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return SanitizeError(err)
		}
		if err == nil {
			snap.Meta.PruneActive = pruneActive != 0
			snap.Meta.UpdatedAt = updatedAt.UTC()
		}

		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = $1`, workspaceID).
			Scan(&snap.HeadSeq); err != nil {
			return SanitizeError(err)
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT dedupe_key, status FROM delivery_outbox WHERE workspace_id = $1 AND kind = $2 AND status IN ('pending','leased','dead_letter')`,
			workspaceID, models.DeliveryKindAudit)
		if err != nil {
			return SanitizeError(err)
		}
		for rows.Next() {
			var dedupeKey, status string
			if err := rows.Scan(&dedupeKey, &status); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			snap.ActiveOutbox[strings.TrimPrefix(dedupeKey, "audit:")] = status
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		rows.Close()

		deadRows, err := tx.QueryContext(ctx,
			`SELECT event_id FROM governance_chain_dead_letters WHERE workspace_id = $1`, workspaceID)
		if err != nil {
			return SanitizeError(err)
		}
		for deadRows.Next() {
			var eventID string
			if err := deadRows.Scan(&eventID); err != nil {
				deadRows.Close()
				return SanitizeError(err)
			}
			if _, exists := snap.ActiveOutbox[eventID]; !exists {
				snap.ActiveOutbox[eventID] = models.DeliveryStatusDeadLetter
			}
		}
		if err := deadRows.Err(); err != nil {
			deadRows.Close()
			return SanitizeError(err)
		}
		deadRows.Close()
		return nil
	})
	if err != nil {
		return store.GovernanceAuditSnapshot{}, err
	}
	return snap, nil
}

func (s *PostgresStore) ListGovernanceChainPage(ctx context.Context, workspaceID string, afterSeq, maxSeq int64, limit int) ([]models.GovernanceChainEntry, error) {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 5000 {
		limit = 5000
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq ASC LIMIT $4`,
		workspaceID, afterSeq, maxSeq, limit)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.GovernanceChainEntry{}
	for rows.Next() {
		entry, err := scanGovernanceChainEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) LookupGovernanceChainSeqsByEventIDs(ctx context.Context, workspaceID string, eventIDs []string) (map[string]int64, error) {
	out := map[string]int64{}
	for start := 0; start < len(eventIDs); start += 500 {
		end := min(start+500, len(eventIDs))
		chunk := eventIDs[start:end]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, workspaceID)
		for _, eventID := range chunk {
			args = append(args, eventID)
		}
		rows, err := s.db.QueryContext(ctx,
			`SELECT event_id, seq FROM governance_chain WHERE workspace_id = $1 AND event_id IN (`+inPlaceholders(2, len(chunk))+`)`, args...)
		if err != nil {
			return nil, SanitizeError(err)
		}
		for rows.Next() {
			var eventID string
			var seq int64
			if err := rows.Scan(&eventID, &seq); err != nil {
				rows.Close()
				return nil, SanitizeError(err)
			}
			out[eventID] = seq
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, SanitizeError(err)
		}
		rows.Close()
	}
	return out, nil
}

func (s *PostgresStore) ListGovernanceChainWorkspaceIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id FROM workspaces
		 UNION
		 SELECT DISTINCT workspace_id FROM governance_chain
		 UNION
		 SELECT workspace_id FROM governance_chain_meta
		 UNION
		 SELECT DISTINCT workspace_id FROM governance_chain_dead_letters
		 ORDER BY 1 ASC`)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, SanitizeError(err)
		}
		ids = append(ids, id)
	}
	return ids, SanitizeError(rows.Err())
}

func normalizeGovernancePruneTime(now time.Time) time.Time {
	if now.IsZero() {
		return pgTime(time.Now().UTC())
	}
	return pgTime(now.UTC())
}

func syncPruneLeasesTx(ctx context.Context, tx *sql.Tx, workspaceID, newToken string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO governance_chain_meta
		(workspace_id, prune_active, prune_started_at_ms, prune_token, updated_at)
		SELECT $1, COUNT(*), COALESCE(MAX(started_at_ms), 0), COALESCE(NULLIF($2, ''),
			(SELECT prune_token FROM governance_prune_leases WHERE workspace_id = $1
			 ORDER BY started_at_ms DESC, prune_token DESC LIMIT 1), ''), $3
		FROM governance_prune_leases WHERE workspace_id = $1
		ON CONFLICT (workspace_id) DO UPDATE SET prune_active = excluded.prune_active,
			prune_started_at_ms = excluded.prune_started_at_ms, prune_token = excluded.prune_token,
			updated_at = excluded.updated_at`, workspaceID, newToken, now)
	return SanitizeError(err)
}

func (s *PostgresStore) BeginGovernancePrune(ctx context.Context, workspaceID string, now time.Time) (int64, string, error) {
	now = normalizeGovernancePruneTime(now)
	nowMs := now.UnixMilli()
	var headSeq int64
	var pruneToken string
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "governance_chain", workspaceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM governance_chain_meta WHERE workspace_id = $1 FOR UPDATE`, workspaceID); err != nil {
			return SanitizeError(err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = $1`, workspaceID).
			Scan(&headSeq); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM governance_prune_leases WHERE workspace_id = $1 AND (started_at_ms <= 0 OR started_at_ms <= $2)`,
			workspaceID, nowMs-store.GovernancePruneLeaseTTL.Milliseconds()); err != nil {
			return SanitizeError(err)
		}
		var err error
		pruneToken, err = newFencingToken()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO governance_prune_leases(workspace_id, prune_token, started_at_ms) VALUES ($1, $2, $3)`,
			workspaceID, pruneToken, nowMs); err != nil {
			return SanitizeError(err)
		}
		return syncPruneLeasesTx(ctx, tx, workspaceID, pruneToken, now)
	})
	if err != nil {
		return 0, "", err
	}
	return headSeq, pruneToken, nil
}

const abandonedPruneMeta = `(prune_active <> 0 OR prune_started_at_ms <> 0 OR prune_token <> '')
	AND (prune_started_at_ms <= 0 OR prune_started_at_ms <= $1)`

func (s *PostgresStore) RecoverAbandonedGovernancePrunes(ctx context.Context, now time.Time) (int64, error) {
	now = normalizeGovernancePruneTime(now)
	cutoffMs := now.UnixMilli() - store.GovernancePruneLeaseTTL.Milliseconds()
	return withTxResult(ctx, s, func(tx *sql.Tx) (int64, error) {
		rows, err := tx.QueryContext(ctx, `
			SELECT workspace_id FROM governance_prune_leases WHERE started_at_ms <= 0 OR started_at_ms <= $1
			UNION SELECT workspace_id FROM governance_chain_meta WHERE `+abandonedPruneMeta+`
			ORDER BY workspace_id`, cutoffMs)
		if err != nil {
			return 0, SanitizeError(err)
		}
		var candidates []string
		for rows.Next() {
			var workspaceID string
			if err := rows.Scan(&workspaceID); err != nil {
				rows.Close()
				return 0, SanitizeError(err)
			}
			candidates = append(candidates, workspaceID)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, SanitizeError(err)
		}
		var recovered int64
		for _, workspaceID := range candidates {
			if err := advisoryLockTx(ctx, tx, "governance_chain", workspaceID); err != nil {
				return 0, err
			}
			// A peer may have finished or reclaimed the lease since candidate selection.
			var abandoned bool
			err := tx.QueryRowContext(ctx, `SELECT `+abandonedPruneMeta+`
				FROM governance_chain_meta WHERE workspace_id = $2 FOR UPDATE`, cutoffMs, workspaceID).Scan(&abandoned)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, SanitizeError(err)
			}
			n, err := rowsAffected(tx.ExecContext(ctx, `DELETE FROM governance_prune_leases
				WHERE workspace_id = $1 AND (started_at_ms <= 0 OR started_at_ms <= $2)`, workspaceID, cutoffMs))
			if err != nil {
				return 0, err
			}
			if n == 0 && !abandoned {
				continue
			}
			if err := syncPruneLeasesTx(ctx, tx, workspaceID, "", now); err != nil {
				return 0, err
			}
			recovered++
		}
		return recovered, nil
	})
}

func (s *PostgresStore) FinishGovernancePrune(ctx context.Context, workspaceID, pruneToken string, prunedBeforeMs int64, maxThroughSeq int64, commitBoundary bool, now time.Time) error {
	if pruneToken == "" {
		return nil
	}
	now = normalizeGovernancePruneTime(now)
	cutoffMs := now.UnixMilli() - store.GovernancePruneLeaseTTL.Milliseconds()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "governance_chain", workspaceID); err != nil {
			return err
		}
		n, err := rowsAffected(tx.ExecContext(ctx,
			`DELETE FROM governance_prune_leases WHERE workspace_id = $1 AND prune_token = $2 AND started_at_ms > 0 AND started_at_ms > $3`,
			workspaceID, pruneToken, cutoffMs))
		if err != nil || n == 0 {
			return err
		}
		if err := syncPruneLeasesTx(ctx, tx, workspaceID, "", now); err != nil {
			return err
		}
		if commitBoundary && prunedBeforeMs > 0 {
			return recordGovernancePruneBoundaryTx(ctx, tx, workspaceID, prunedBeforeMs, maxThroughSeq, now)
		}
		return nil
	})
}

func (s *PostgresStore) RecordGovernancePruneBoundary(ctx context.Context, workspaceID string, prunedBeforeMs int64, maxThroughSeq int64, now time.Time) error {
	if prunedBeforeMs <= 0 {
		return nil
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "governance_chain", workspaceID); err != nil {
			return err
		}
		return recordGovernancePruneBoundaryTx(ctx, tx, workspaceID, prunedBeforeMs, maxThroughSeq, normalizeGovernancePruneTime(now))
	})
}

func recordGovernancePruneBoundaryTx(ctx context.Context, tx *sql.Tx, workspaceID string, prunedBeforeMs, maxThroughSeq int64, now time.Time) error {
	var throughSeq int64
	if maxThroughSeq != 0 {
		query := `SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = $1 AND event_time_ms < $2`
		args := []any{workspaceID, prunedBeforeMs}
		if maxThroughSeq > 0 {
			query += ` AND seq <= $3`
			args = append(args, maxThroughSeq)
		}
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&throughSeq); err != nil {
			return SanitizeError(err)
		}
	}
	var existingBefore, existingThrough int64
	err := tx.QueryRowContext(ctx, `SELECT pruned_before_ms, pruned_through_seq FROM governance_chain_meta WHERE workspace_id = $1 FOR UPDATE`,
		workspaceID).Scan(&existingBefore, &existingThrough)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `INSERT INTO governance_chain_meta
			(workspace_id, pruned_before_ms, pruned_through_seq, pruned_at_ms, updated_at) VALUES ($1, $2, $3, $4, $5)`,
			workspaceID, prunedBeforeMs, throughSeq, now.UnixMilli(), now)
		return SanitizeError(err)
	}
	if err != nil {
		return SanitizeError(err)
	}
	if prunedBeforeMs < existingBefore {
		if throughSeq > existingThrough {
			var minBlocking int64
			if err := tx.QueryRowContext(ctx,
				`SELECT COALESCE(MIN(seq), 0) FROM governance_chain WHERE workspace_id = $1 AND seq > $2 AND seq <= $3 AND event_time_ms >= $4 AND event_time_ms < $5`,
				workspaceID, existingThrough, throughSeq, prunedBeforeMs, existingBefore).Scan(&minBlocking); err != nil {
				return SanitizeError(err)
			}
			if minBlocking > 0 {
				throughSeq = minBlocking - 1
			}
		}
		if throughSeq <= existingThrough {
			return nil
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE governance_chain_meta SET
		pruned_before_ms = $2, pruned_through_seq = $3, pruned_at_ms = $4, updated_at = $5 WHERE workspace_id = $1`,
		workspaceID, max(existingBefore, prunedBeforeMs), max(existingThrough, throughSeq), now.UnixMilli(), now)
	return SanitizeError(err)
}
