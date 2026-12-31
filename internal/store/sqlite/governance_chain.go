package sqlite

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
	sqlite3 "modernc.org/sqlite"
)

const governanceChainColumns = `workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash`

func isBusyError(err error) bool {
	if err == nil {
		return false
	}
	var se *sqlite3.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case 5, 6:
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") || strings.Contains(msg, "database is locked")
}

func beginImmediate(ctx context.Context, conn *sql.Conn) error {
	var err error
	backoff := 2 * time.Millisecond
	for attempt := 0; attempt < 60; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err == nil {
			return nil
		}
		if !isBusyError(err) {
			return err
		}
		if attempt == 59 {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 25*time.Millisecond {
			backoff = 25 * time.Millisecond
		}
	}
	return err
}

func withImmediateResult[T any](ctx context.Context, s *SQLiteStore, fn func(*sql.Conn) (T, error)) (T, error) {
	var result T
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var err error
		result, err = fn(conn)
		return err
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return result, nil
}

func (s *SQLiteStore) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return wrapBusyError(err)
	}
	defer conn.Close()
	if err := beginImmediate(ctx, conn); err != nil {
		return wrapBusyError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()
	if err := fn(conn); err != nil {
		return wrapBusyError(err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return wrapBusyError(err)
	}
	committed = true
	return nil
}

func scanGovernanceChainEntry(row rowScanner) (models.GovernanceChainEntry, error) {
	var e models.GovernanceChainEntry
	err := row.Scan(&e.WorkspaceID, &e.Seq, &e.EventID, &e.EventTimeMs, &e.PayloadHash, &e.PrevHash, &e.EntryHash)
	return e, err
}

type governanceAuditAppendMode uint8

const (
	governanceAuditAppendIdempotent governanceAuditAppendMode = iota
	governanceAuditAppendFresh
)

func appendGovernanceAuditConn(ctx context.Context, conn *sql.Conn, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	return appendGovernanceAuditConnWithMode(ctx, conn, params, governanceAuditAppendIdempotent)
}

func appendGovernanceAuditConnWithMode(ctx context.Context, conn *sql.Conn, params store.GovernanceAuditAppendParams, mode governanceAuditAppendMode) (*store.GovernanceAuditAppendResult, error) {
	if params.WorkspaceID == "" {
		return nil, fmt.Errorf("governance audit: workspace_id is required")
	}
	if params.EventID == "" {
		return nil, fmt.Errorf("governance audit: event_id is required")
	}
	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	leaseDuration := params.LeaseDuration
	if leaseDuration <= 0 {
		leaseDuration = time.Minute
	}
	outboxID := params.OutboxID
	if outboxID == "" {
		outboxID = id.New("dlv")
	}

	existing, err := scanGovernanceChainEntry(conn.QueryRowContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = ? AND event_id = ?`,
		params.WorkspaceID, params.EventID))
	switch {
	case err == nil:
		if mode == governanceAuditAppendFresh {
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
			leaseUntil       sql.NullString
		)
		err = conn.QueryRowContext(ctx,
			`SELECT id, status, attempts, max_attempts, lease_until FROM delivery_outbox WHERE workspace_id = ? AND kind = ? AND dedupe_key = ?`,
			params.WorkspaceID, models.DeliveryKindAudit, "audit:"+params.EventID).
			Scan(&existingOutboxID, &status, &attempts, &maxAttempts, &leaseUntil)
		if errors.Is(err, sql.ErrNoRows) {
			var deadMarker int
			if markerErr := conn.QueryRowContext(ctx,
				`SELECT 1 FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`,
				params.WorkspaceID, params.EventID).Scan(&deadMarker); markerErr == nil {
				return &store.GovernanceAuditAppendResult{Entry: existing}, nil
			} else if !errors.Is(markerErr, sql.ErrNoRows) {
				return nil, markerErr
			}
			return &store.GovernanceAuditAppendResult{Entry: existing, AlreadyDelivered: true}, nil
		}
		if err != nil {
			return nil, err
		}
		if status == models.DeliveryStatusDelivered {
			return &store.GovernanceAuditAppendResult{Entry: existing, OutboxID: existingOutboxID, Attempts: attempts, AlreadyDelivered: true}, nil
		}
		reclaimable := status == models.DeliveryStatusPending ||
			(status == models.DeliveryStatusLeased && (!leaseUntil.Valid || leaseUntil.String == "" || leaseUntil.String <= formatTime(now)))
		if reclaimable && attempts < maxAttempts {
			if _, err := conn.ExecContext(ctx,
				`UPDATE delivery_outbox SET status='leased', attempts=attempts+1, lease_until=?, updated_at=? WHERE id=?`,
				formatTime(now.Add(leaseDuration)), formatTime(now), existingOutboxID); err != nil {
				return nil, err
			}
			return &store.GovernanceAuditAppendResult{Entry: existing, OutboxID: existingOutboxID, Attempts: attempts + 1, LeaseAcquired: true}, nil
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
	err = conn.QueryRowContext(ctx,
		`SELECT seq, entry_hash FROM governance_chain WHERE workspace_id = ? ORDER BY seq DESC LIMIT 1`,
		params.WorkspaceID).Scan(&tailSeq, &tailHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		if len(tailHash) != 32 {
			return nil, fmt.Errorf("governance audit: corrupt tail hash length %d", len(tailHash))
		}
		nextSeq = tailSeq + 1
		copy(prevHash[:], tailHash)
	}

	entryHash := store.ComputeGovernanceEntryHash(params.WorkspaceID, nextSeq, prevHash, params.EventID, params.EventTimeMs, params.PayloadHash)
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO governance_chain (workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		params.WorkspaceID, nextSeq, params.EventID, params.EventTimeMs, params.PayloadHash[:], prevHash[:], entryHash[:]); err != nil {
		return nil, mapConflict(err)
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO delivery_outbox (id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts, next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at) VALUES (?, ?, ?, ?, ?, ?, 1, 5, ?, ?, '', ?, ?, NULL)`,
		outboxID, params.WorkspaceID, models.DeliveryKindAudit, "audit:"+params.EventID, params.PayloadJSON, models.DeliveryStatusLeased,
		formatTime(now), formatTime(now.Add(leaseDuration)), formatTime(now), formatTime(now)); err != nil {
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

func (s *SQLiteStore) AppendGovernanceAudit(ctx context.Context, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	var result *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := appendGovernanceAuditConn(ctx, conn, params)
		if err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetGovernanceChainEntryByEventID(ctx context.Context, workspaceID, eventID string) (*models.GovernanceChainEntry, error) {
	entry, err := scanGovernanceChainEntry(s.reader().QueryRowContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = ? AND event_id = ?`, workspaceID, eventID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &entry, nil
}

func (s *SQLiteStore) GetGovernanceChainSnapshot(ctx context.Context, workspaceID string) (store.GovernanceAuditSnapshot, error) {
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return store.GovernanceAuditSnapshot{}, err
	}
	defer tx.Rollback()

	snap := store.GovernanceAuditSnapshot{
		Meta:         models.GovernanceChainMeta{WorkspaceID: workspaceID},
		ActiveOutbox: map[string]string{},
	}

	var updatedAt string
	var pruneActive int
	err = tx.QueryRowContext(ctx,
		`SELECT workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, prune_active, prune_started_at_ms, updated_at FROM governance_chain_meta WHERE workspace_id = ?`,
		workspaceID).
		Scan(&snap.Meta.WorkspaceID, &snap.Meta.ChainEnabledAtMs, &snap.Meta.PrunedBeforeMs, &snap.Meta.PrunedThroughSeq, &snap.Meta.PrunedAtMs, &pruneActive, &snap.Meta.PruneStartedAtMs, &updatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return store.GovernanceAuditSnapshot{}, err
	}
	if err == nil {
		snap.Meta.PruneActive = pruneActive != 0
		snap.Meta.UpdatedAt = parseTime(updatedAt)
	}

	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = ?`, workspaceID).
		Scan(&snap.HeadSeq); err != nil {
		return store.GovernanceAuditSnapshot{}, err
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT dedupe_key, status FROM delivery_outbox WHERE workspace_id = ? AND kind = ? AND status IN ('pending','leased','dead_letter')`,
		workspaceID, models.DeliveryKindAudit)
	if err != nil {
		return store.GovernanceAuditSnapshot{}, err
	}
	for rows.Next() {
		var dedupeKey, status string
		if err := rows.Scan(&dedupeKey, &status); err != nil {
			rows.Close()
			return store.GovernanceAuditSnapshot{}, err
		}
		snap.ActiveOutbox[strings.TrimPrefix(dedupeKey, "audit:")] = status
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return store.GovernanceAuditSnapshot{}, err
	}
	rows.Close()

	deadRows, err := tx.QueryContext(ctx,
		`SELECT event_id FROM governance_chain_dead_letters WHERE workspace_id = ?`, workspaceID)
	if err != nil {
		return store.GovernanceAuditSnapshot{}, err
	}
	for deadRows.Next() {
		var eventID string
		if err := deadRows.Scan(&eventID); err != nil {
			deadRows.Close()
			return store.GovernanceAuditSnapshot{}, err
		}
		if _, exists := snap.ActiveOutbox[eventID]; !exists {
			snap.ActiveOutbox[eventID] = models.DeliveryStatusDeadLetter
		}
	}
	if err := deadRows.Err(); err != nil {
		deadRows.Close()
		return store.GovernanceAuditSnapshot{}, err
	}
	deadRows.Close()
	return snap, nil
}

func (s *SQLiteStore) ListGovernanceChainPage(ctx context.Context, workspaceID string, afterSeq, maxSeq int64, limit int) ([]models.GovernanceChainEntry, error) {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 5000 {
		limit = 5000
	}
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+governanceChainColumns+` FROM governance_chain WHERE workspace_id = ? AND seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?`,
		workspaceID, afterSeq, maxSeq, limit)
	if err != nil {
		return nil, err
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
	return out, rows.Err()
}

func (s *SQLiteStore) LookupGovernanceChainSeqsByEventIDs(ctx context.Context, workspaceID string, eventIDs []string) (map[string]int64, error) {
	out := map[string]int64{}
	for start := 0; start < len(eventIDs); start += 500 {
		end := min(start+500, len(eventIDs))
		chunk := eventIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, workspaceID)
		for i, eventID := range chunk {
			placeholders[i] = "?"
			args = append(args, eventID)
		}
		rows, err := s.reader().QueryContext(ctx,
			`SELECT event_id, seq FROM governance_chain WHERE workspace_id = ? AND event_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var eventID string
			var seq int64
			if err := rows.Scan(&eventID, &seq); err != nil {
				rows.Close()
				return nil, err
			}
			out[eventID] = seq
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

func (s *SQLiteStore) ListGovernanceChainWorkspaceIDs(ctx context.Context) ([]string, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT id FROM workspaces
		 UNION
		 SELECT DISTINCT workspace_id FROM governance_chain
		 UNION
		 SELECT workspace_id FROM governance_chain_meta
		 UNION
		 SELECT DISTINCT workspace_id FROM governance_chain_dead_letters
		 ORDER BY 1 ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func normalizePruneTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func syncPruneLeasesTx(ctx context.Context, conn *sql.Conn, workspaceID, newToken string, now time.Time) error {
	_, err := conn.ExecContext(ctx, `UPDATE governance_chain_meta SET
		(prune_active, prune_started_at_ms, prune_token) = (
			SELECT COUNT(*), COALESCE(MAX(started_at_ms), 0), COALESCE(NULLIF(?2, ''),
				(SELECT prune_token FROM governance_prune_leases WHERE workspace_id = ?1
				 ORDER BY started_at_ms DESC, prune_token DESC LIMIT 1), '')
			FROM governance_prune_leases WHERE workspace_id = ?1
		), updated_at = ?3 WHERE workspace_id = ?1`, workspaceID, newToken, formatTime(now))
	return err
}

func (s *SQLiteStore) BeginGovernancePrune(ctx context.Context, workspaceID string, now time.Time) (int64, string, error) {
	now = normalizePruneTime(now)
	nowMs := now.UnixMilli()
	var headSeq int64
	var pruneToken string
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := conn.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = ?`, workspaceID).
			Scan(&headSeq); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM governance_prune_leases WHERE workspace_id = ? AND (started_at_ms <= 0 OR started_at_ms <= ?)`,
			workspaceID, nowMs-store.GovernancePruneLeaseTTL.Milliseconds()); err != nil {
			return err
		}
		var err error
		pruneToken, err = newFencingToken()
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO governance_prune_leases(workspace_id, prune_token, started_at_ms) VALUES (?, ?, ?)`,
			workspaceID, pruneToken, nowMs); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO governance_chain_meta(workspace_id, updated_at)
			SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM governance_chain_meta WHERE workspace_id = ?)`,
			workspaceID, formatTime(now), workspaceID); err != nil {
			return err
		}
		return syncPruneLeasesTx(ctx, conn, workspaceID, pruneToken, now)
	})
	if err != nil {
		return 0, "", err
	}
	return headSeq, pruneToken, nil
}

func (s *SQLiteStore) RecoverAbandonedGovernancePrunes(ctx context.Context, now time.Time) (int64, error) {
	now = normalizePruneTime(now)
	return withImmediateResult(ctx, s, func(conn *sql.Conn) (int64, error) {
		if _, err := conn.ExecContext(ctx, `DELETE FROM governance_prune_leases`); err != nil {
			return 0, err
		}
		res, err := conn.ExecContext(ctx, `UPDATE governance_chain_meta
			SET prune_active = 0, prune_started_at_ms = 0, prune_token = '', updated_at = ?
			WHERE prune_active != 0 OR prune_started_at_ms != 0 OR prune_token != ''`, formatTime(now))
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	})
}

func (s *SQLiteStore) FinishGovernancePrune(ctx context.Context, workspaceID, pruneToken string, prunedBeforeMs int64, maxThroughSeq int64, commitBoundary bool, now time.Time) error {
	if pruneToken == "" {
		return nil
	}
	now = normalizePruneTime(now)
	cutoffMs := now.UnixMilli() - store.GovernancePruneLeaseTTL.Milliseconds()
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`DELETE FROM governance_prune_leases WHERE workspace_id = ? AND prune_token = ? AND started_at_ms > 0 AND started_at_ms > ?`,
			workspaceID, pruneToken, cutoffMs)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if err := syncPruneLeasesTx(ctx, conn, workspaceID, "", now); err != nil {
			return err
		}
		if commitBoundary && prunedBeforeMs > 0 {
			return recordGovernancePruneBoundaryTx(ctx, conn, workspaceID, prunedBeforeMs, maxThroughSeq, now)
		}
		return nil
	})
}

func (s *SQLiteStore) RecordGovernancePruneBoundary(ctx context.Context, workspaceID string, prunedBeforeMs int64, maxThroughSeq int64, now time.Time) error {
	if prunedBeforeMs <= 0 {
		return nil
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		return recordGovernancePruneBoundaryTx(ctx, conn, workspaceID, prunedBeforeMs, maxThroughSeq, normalizePruneTime(now))
	})
}

func recordGovernancePruneBoundaryTx(ctx context.Context, conn *sql.Conn, workspaceID string, prunedBeforeMs, maxThroughSeq int64, now time.Time) error {
	var throughSeq int64
	if maxThroughSeq != 0 {
		query := `SELECT COALESCE(MAX(seq), 0) FROM governance_chain WHERE workspace_id = ? AND event_time_ms < ?`
		args := []any{workspaceID, prunedBeforeMs}
		if maxThroughSeq > 0 {
			query += ` AND seq <= ?`
			args = append(args, maxThroughSeq)
		}
		if err := conn.QueryRowContext(ctx, query, args...).Scan(&throughSeq); err != nil {
			return err
		}
	}
	var existingBefore, existingThrough int64
	err := conn.QueryRowContext(ctx, `SELECT pruned_before_ms, pruned_through_seq FROM governance_chain_meta WHERE workspace_id = ?`,
		workspaceID).Scan(&existingBefore, &existingThrough)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = conn.ExecContext(ctx, `INSERT INTO governance_chain_meta
			(workspace_id, pruned_before_ms, pruned_through_seq, pruned_at_ms, updated_at) VALUES (?, ?, ?, ?, ?)`,
			workspaceID, prunedBeforeMs, throughSeq, now.UnixMilli(), formatTime(now))
		return err
	}
	if err != nil {
		return err
	}
	if prunedBeforeMs < existingBefore {
		if throughSeq > existingThrough {
			var minBlocking int64
			if err := conn.QueryRowContext(ctx,
				`SELECT COALESCE(MIN(seq), 0) FROM governance_chain WHERE workspace_id = ? AND seq > ? AND seq <= ? AND event_time_ms >= ? AND event_time_ms < ?`,
				workspaceID, existingThrough, throughSeq, prunedBeforeMs, existingBefore).Scan(&minBlocking); err != nil {
				return err
			}
			if minBlocking > 0 {
				throughSeq = minBlocking - 1
			}
		}
		if throughSeq <= existingThrough {
			return nil
		}
	}
	_, err = conn.ExecContext(ctx, `UPDATE governance_chain_meta SET
		pruned_before_ms = ?, pruned_through_seq = ?, pruned_at_ms = ?, updated_at = ? WHERE workspace_id = ?`,
		max(existingBefore, prunedBeforeMs), max(existingThrough, throughSeq), now.UnixMilli(), formatTime(now), workspaceID)
	return err
}
