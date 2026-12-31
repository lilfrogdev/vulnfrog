package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func testHash(s string) [32]byte {
	return sha256.Sum256([]byte(s))
}

func appendTestAudit(t *testing.T, s *SQLiteStore, ws, eventID string, eventTimeMs int64, now time.Time) *store.GovernanceAuditAppendResult {
	t.Helper()
	res, err := s.AppendGovernanceAudit(context.Background(), store.GovernanceAuditAppendParams{
		WorkspaceID: ws,
		EventID:     eventID,
		EventTimeMs: eventTimeMs,
		PayloadHash: testHash("payload:" + eventID),
		PayloadJSON: fmt.Sprintf(`{"event_id":%q}`, eventID),
		Now:         now,
	})
	if err != nil {
		t.Fatalf("AppendGovernanceAudit(%s): %v", eventID, err)
	}
	return res
}

func TestGovernanceChainAppendOnlyTriggersAndWorkspaceDeletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 9, 1, 12, 0, 0)

	res := appendTestAudit(t, s, ws, "aud_1", 1000, now)
	if res.Entry.Seq != 1 || !res.LeaseAcquired {
		t.Fatalf("first append = %+v", res)
	}

	if _, err := s.db.ExecContext(ctx, `UPDATE governance_chain SET event_time_ms = 2000 WHERE workspace_id = ? AND event_id = ?`, ws, "aud_1"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("UPDATE governance_chain error = %v, want append-only abort", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM governance_chain WHERE workspace_id = ? AND event_id = ?`, ws, "aud_1"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("DELETE governance_chain error = %v, want append-only abort", err)
	}
	zero := make([]byte, 32)
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO governance_chain (workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ws, 1, "aud_1", 9999, zero, zero, zero); err == nil {
		t.Fatalf("INSERT OR REPLACE governance_chain unexpectedly succeeded")
	}
	unchanged, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "aud_1")
	if err != nil || unchanged.EventTimeMs != 1000 {
		t.Fatalf("row changed after blocked mutations: %+v err=%v", unchanged, err)
	}

	const wsDel = "ws_governance_delete"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsDel, Name: "Delete Me", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	appendTestAudit(t, s, wsDel, "aud_del", 5000, now)
	if err := s.RecordGovernancePruneBoundary(ctx, wsDel, 6000, 1, now); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, wsDel); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	preserved, err := s.GetGovernanceChainEntryByEventID(ctx, wsDel, "aud_del")
	if err != nil {
		t.Fatalf("governance chain row was not preserved: %v", err)
	}
	if preserved.WorkspaceID != wsDel || preserved.Seq != 1 {
		t.Fatalf("preserved entry = %+v", preserved)
	}
	var metaCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = ?`, wsDel).Scan(&metaCount); err != nil || metaCount != 1 {
		t.Fatalf("governance_chain_meta count after DeleteWorkspace = %d (err=%v), want 1", metaCount, err)
	}
}

func TestGovernanceChainMetaTriggersAndPruneBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t0 := ts(2026, 9, 2, 10, 0, 0)
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)

	for i, eventTime := range []int64{1000, 2000, 3000} {
		appendTestAudit(t, s, ws, fmt.Sprintf("aud_%d", i+1), eventTime, t0)
	}

	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("GetGovernanceChainSnapshot initial: %v", err)
	}
	if snap.HeadSeq != 3 || snap.Meta.WorkspaceID != ws || snap.Meta.ChainEnabledAtMs != 0 || snap.Meta.PrunedBeforeMs != 0 || snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("initial snapshot = %+v", snap)
	}
	for _, eventID := range []string{"aud_1", "aud_2", "aud_3"} {
		if snap.ActiveOutbox[eventID] != models.DeliveryStatusLeased {
			t.Fatalf("active outbox[%s] = %q, want leased (all=%+v)", eventID, snap.ActiveOutbox[eventID], snap.ActiveOutbox)
		}
	}
	seqs, err := s.LookupGovernanceChainSeqsByEventIDs(ctx, ws, []string{"aud_1", "aud_3", "missing"})
	if err != nil || len(seqs) != 2 || seqs["aud_1"] != 1 || seqs["aud_3"] != 3 {
		t.Fatalf("LookupGovernanceChainSeqsByEventIDs = %+v, %v", seqs, err)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 0, 0, t0); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary(0): %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || snap.Meta.PrunedBeforeMs != 0 || snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("zero prune boundary mutated meta: %+v err=%v", snap.Meta, err)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 2500, 3, t1); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary first: %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after first prune: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 2500 || snap.Meta.PrunedThroughSeq != 2 || snap.Meta.PrunedAtMs != t1.UnixMilli() || !snap.Meta.UpdatedAt.Equal(t1) || snap.Meta.ChainEnabledAtMs != 0 {
		t.Fatalf("meta after first prune = %+v", snap.Meta)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 1500, 0, t0); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary stale: %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after stale prune: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 2500 || snap.Meta.PrunedThroughSeq != 2 || snap.Meta.PrunedAtMs != t1.UnixMilli() {
		t.Fatalf("stale prune boundary moved meta backwards: %+v", snap.Meta)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 3500, -1, t2); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary second: %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after second prune: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 3500 || snap.Meta.PrunedThroughSeq != 3 || snap.Meta.PrunedAtMs != t2.UnixMilli() || !snap.Meta.UpdatedAt.Equal(t2) {
		t.Fatalf("meta after second prune = %+v", snap.Meta)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM governance_chain_meta WHERE workspace_id = ?`, ws); err == nil || !strings.Contains(err.Error(), "cannot be deleted") {
		t.Fatalf("DELETE governance_chain_meta error = %v, want cannot be deleted abort", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE governance_chain_meta SET chain_enabled_at_ms = 123 WHERE workspace_id = ?`, ws); err == nil || !strings.Contains(err.Error(), "monotonic") {
		t.Fatalf("chain_enabled_at_ms update error = %v, want monotonic abort", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE governance_chain_meta SET pruned_before_ms = 3000 WHERE workspace_id = ?`, ws); err == nil || !strings.Contains(err.Error(), "monotonic") {
		t.Fatalf("decreasing pruned_before_ms error = %v, want monotonic abort", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE governance_chain_meta SET pruned_through_seq = 2 WHERE workspace_id = ?`, ws); err == nil || !strings.Contains(err.Error(), "monotonic") {
		t.Fatalf("decreasing pruned_through_seq error = %v, want monotonic abort", err)
	}
}

func TestGovernanceChainConcurrentWritersAcrossHandles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := sqliteTestTemplate.CloneFile(t, "gov-concurrent.db")
	const handleCount = 4
	const perHandle = 15
	stores := make([]*SQLiteStore, handleCount)
	for i := range stores {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open handle %d: %v", i, err)
		}
		t.Cleanup(func() { _ = s.Close() })
		stores[i] = s
	}
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Millisecond)

	errs := make(chan error, handleCount*perHandle)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for h := 0; h < handleCount; h++ {
		wg.Add(1)
		go func(handle int) {
			defer wg.Done()
			s := stores[handle]
			<-start
			for i := 0; i < perHandle; i++ {
				eventID := fmt.Sprintf("aud_%d_%d", handle, i)
				_, err := s.AppendGovernanceAudit(ctx, store.GovernanceAuditAppendParams{
					WorkspaceID: ws,
					EventID:     eventID,
					EventTimeMs: int64(1700000000000 + handle*1000 + i),
					PayloadHash: testHash("concurrent:" + eventID),
					PayloadJSON: fmt.Sprintf(`{"event_id":%q}`, eventID),
					Now:         now,
				})
				if err != nil {
					errs <- fmt.Errorf("handle %d event %s: %w", handle, eventID, err)
				}
			}
		}(h)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent append: %v", err)
	}

	total := handleCount * perHandle
	entries, err := stores[0].ListGovernanceChainPage(ctx, ws, 0, math.MaxInt64, 5000)
	if err != nil {
		t.Fatalf("ListGovernanceChainPage: %v", err)
	}
	if len(entries) != total {
		t.Fatalf("chain entries = %d, want %d", len(entries), total)
	}
	seenEvents := map[string]bool{}
	for i, entry := range entries {
		if entry.Seq != int64(i+1) {
			t.Fatalf("entry[%d].Seq = %d, want %d", i, entry.Seq, i+1)
		}
		if seenEvents[entry.EventID] {
			t.Fatalf("duplicate event id %q", entry.EventID)
		}
		seenEvents[entry.EventID] = true
		if len(entry.PayloadHash) != 32 || len(entry.PrevHash) != 32 || len(entry.EntryHash) != 32 {
			t.Fatalf("entry[%d] hash lengths = %d/%d/%d", i, len(entry.PayloadHash), len(entry.PrevHash), len(entry.EntryHash))
		}
		var prevHash [32]byte
		if i == 0 {
			prevHash = store.GovernanceGenesisPrevHash
		} else {
			copy(prevHash[:], entries[i-1].EntryHash)
		}
		var payloadHash [32]byte
		copy(payloadHash[:], entry.PayloadHash)
		if !bytes.Equal(entry.PrevHash, prevHash[:]) {
			t.Fatalf("entry seq %d prev_hash does not link to previous entry", entry.Seq)
		}
		wantEntryHash := store.ComputeGovernanceEntryHash(ws, entry.Seq, prevHash, entry.EventID, entry.EventTimeMs, payloadHash)
		if !bytes.Equal(entry.EntryHash, wantEntryHash[:]) {
			t.Fatalf("entry seq %d entry_hash invalid", entry.Seq)
		}
	}
}

func TestGovernanceChainDuplicateConflictIdempotentAndDelivered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 9, 3, 8, 0, 0)
	payloadHash := testHash("audit-body")

	params := store.GovernanceAuditAppendParams{
		WorkspaceID:   ws,
		EventID:       "aud_same",
		EventTimeMs:   1234,
		PayloadHash:   payloadHash,
		OutboxID:      "dlv_first",
		PayloadJSON:   `{"id":"aud_same"}`,
		LeaseDuration: time.Minute,
		Now:           now,
	}
	first, err := s.AppendGovernanceAudit(ctx, params)
	if err != nil {
		t.Fatalf("first AppendGovernanceAudit: %v", err)
	}
	if first.Entry.Seq != 1 || !first.LeaseAcquired || first.AlreadyDelivered || first.OutboxID != "dlv_first" {
		t.Fatalf("first append result = %+v", first)
	}
	if !bytes.Equal(first.Entry.PayloadHash, payloadHash[:]) || !bytes.Equal(first.Entry.PrevHash, store.GovernanceGenesisPrevHash[:]) {
		t.Fatalf("first entry hashes wrong: %+v", first.Entry)
	}
	wantEntryHash := store.ComputeGovernanceEntryHash(ws, 1, store.GovernanceGenesisPrevHash, "aud_same", 1234, payloadHash)
	if !bytes.Equal(first.Entry.EntryHash, wantEntryHash[:]) {
		t.Fatalf("first entry hash mismatch")
	}

	dupParams := params
	dupParams.OutboxID = "dlv_second"
	dup, err := s.AppendGovernanceAudit(ctx, dupParams)
	if err != nil {
		t.Fatalf("identical duplicate AppendGovernanceAudit: %v", err)
	}
	if dup.Entry.Seq != 1 || dup.Entry.EventID != first.Entry.EventID || !bytes.Equal(dup.Entry.EntryHash, first.Entry.EntryHash) || dup.LeaseAcquired || dup.AlreadyDelivered || dup.OutboxID != "dlv_first" {
		t.Fatalf("identical duplicate result = %+v", dup)
	}

	expiredParams := params
	expiredParams.Now = now.Add(2 * time.Minute)
	reclaimed, err := s.AppendGovernanceAudit(ctx, expiredParams)
	if err != nil {
		t.Fatalf("expired lease duplicate AppendGovernanceAudit: %v", err)
	}
	if reclaimed.Entry.Seq != 1 || !reclaimed.LeaseAcquired || reclaimed.AlreadyDelivered || reclaimed.OutboxID != "dlv_first" {
		t.Fatalf("expired lease duplicate result = %+v", reclaimed)
	}
	var attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT attempts FROM delivery_outbox WHERE id = ?`, "dlv_first").Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("outbox attempts = %d (err=%v), want 2", attempts, err)
	}

	conflictPayload := params
	conflictPayload.EventID = "aud_same"
	conflictPayload.PayloadHash = testHash("different-body")
	if _, err := s.AppendGovernanceAudit(ctx, conflictPayload); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("conflicting payload hash error = %v, want ErrConflict", err)
	}
	conflictTime := params
	conflictTime.EventTimeMs = 5678
	if _, err := s.AppendGovernanceAudit(ctx, conflictTime); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("conflicting event time error = %v, want ErrConflict", err)
	}
	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || snap.HeadSeq != 1 {
		t.Fatalf("head after conflicts = %d (err=%v), want 1", snap.HeadSeq, err)
	}

	if err := s.MarkDeliverySucceeded(ctx, "dlv_first", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("MarkDeliverySucceeded: %v", err)
	}
	deliveredParams := params
	deliveredParams.Now = now.Add(4 * time.Minute)
	delivered, err := s.AppendGovernanceAudit(ctx, deliveredParams)
	if err != nil {
		t.Fatalf("duplicate after delivery: %v", err)
	}
	if delivered.Entry.Seq != 1 || !delivered.AlreadyDelivered || delivered.LeaseAcquired || delivered.OutboxID != "dlv_first" {
		t.Fatalf("duplicate after delivery result = %+v", delivered)
	}

	if _, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "aud_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing event lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, "ws_other", "aud_same"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace event lookup error = %v, want ErrNotFound", err)
	}
}

func TestMarkDeliverySucceededClearsPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 9, 4, 9, 0, 0)
	deliveredAt := now.Add(time.Minute)
	stamp := formatTime(deliveredAt)

	auditPayload := `{"secret":"audit-detail"}`
	res, err := s.AppendGovernanceAudit(ctx, store.GovernanceAuditAppendParams{
		WorkspaceID: ws,
		EventID:     "aud_payload",
		EventTimeMs: 4242,
		PayloadHash: testHash("audit-payload"),
		PayloadJSON: auditPayload,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("AppendGovernanceAudit: %v", err)
	}
	if err := s.MarkDeliverySucceededFenced(ctx, res.OutboxID, 1, deliveredAt); err != nil {
		t.Fatalf("MarkDeliverySucceededFenced audit: %v", err)
	}

	kinds := []string{
		models.DeliveryKindCaseWebhook,
		models.DeliveryKindWebhook,
		models.DeliveryKindCaseOpened,
	}
	for _, kind := range kinds {
		payload := fmt.Sprintf(`{"kind":%q,"secret":"payload-detail"}`, kind)
		if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
			ID:            "dlv_" + kind,
			WorkspaceID:   ws,
			Kind:          kind,
			DedupeKey:     kind + ":dedupe",
			PayloadJSON:   payload,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("EnqueueDelivery %s: %v", kind, err)
		}
	}
	claimed, err := s.ClaimPendingDeliveries(ctx, now, time.Minute, 10)
	if err != nil || len(claimed) != len(kinds) {
		t.Fatalf("ClaimPendingDeliveries = %+v, err=%v, want %d", claimed, err, len(kinds))
	}
	for _, item := range claimed {
		if err := s.MarkDeliverySucceeded(ctx, item.ID, deliveredAt); err != nil {
			t.Fatalf("MarkDeliverySucceeded %s: %v", item.Kind, err)
		}
	}

	checkDelivered := func(id, wantKind, wantDedupe string) {
		t.Helper()
		var payload, dedupe, status, delivered, updated, kind string
		var attempts int
		if err := s.db.QueryRowContext(ctx,
			`SELECT kind, payload_json, dedupe_key, status, attempts, delivered_at, updated_at FROM delivery_outbox WHERE id = ?`, id).
			Scan(&kind, &payload, &dedupe, &status, &attempts, &delivered, &updated); err != nil {
			t.Fatalf("query delivered %s: %v", id, err)
		}
		if kind != wantKind || payload != "" || dedupe != wantDedupe || status != models.DeliveryStatusDelivered ||
			attempts != 1 || delivered != stamp || updated != stamp {
			t.Fatalf("delivered row %s = kind=%q payload=%q dedupe=%q status=%q attempts=%d delivered=%q updated=%q",
				id, kind, payload, dedupe, status, attempts, delivered, updated)
		}
	}
	checkDelivered(res.OutboxID, models.DeliveryKindAudit, "audit:aud_payload")
	for _, kind := range kinds {
		checkDelivered("dlv_"+kind, kind, kind+":dedupe")
	}

	pendingPayload := `{"pending":true}`
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID:            "dlv_pending_untouched",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindAudit,
		DedupeKey:     "audit:pending",
		PayloadJSON:   pendingPayload,
		NextAttemptAt: now.Add(time.Hour),
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("EnqueueDelivery pending: %v", err)
	}
	if err := s.MarkDeliverySucceeded(ctx, "dlv_pending_untouched", deliveredAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MarkDeliverySucceeded pending error = %v, want ErrNotFound", err)
	}

	leasedPayload := `{"leased":true}`
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID:            "dlv_leased_untouched",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindWebhook,
		DedupeKey:     "webhook:leased",
		PayloadJSON:   leasedPayload,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("EnqueueDelivery leased: %v", err)
	}
	leased, err := s.ClaimPendingDeliveries(ctx, now, time.Hour, 10)
	if err != nil || len(leased) != 1 || leased[0].ID != "dlv_leased_untouched" {
		t.Fatalf("ClaimPendingDeliveries leased = %+v, err=%v", leased, err)
	}
	if err := s.MarkDeliverySucceededFenced(ctx, "dlv_leased_untouched", 99, deliveredAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale MarkDeliverySucceededFenced error = %v, want ErrNotFound", err)
	}

	deadPayload := `{"dead_letter":true}`
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO delivery_outbox(id, workspace_id, kind, dedupe_key, payload_json, status, attempts, max_attempts, next_attempt_at, lease_until, last_error, created_at, updated_at, delivered_at)
		 VALUES('dlv_dead_untouched', ?, ?, 'case_webhook:dead', ?, 'dead_letter', 2, 2, ?, NULL, 'exhausted', ?, ?, NULL)`,
		ws, models.DeliveryKindCaseWebhook, deadPayload, formatTime(now), formatTime(now), formatTime(now)); err != nil {
		t.Fatalf("insert dead letter row: %v", err)
	}

	checkUntouched := func(id, wantStatus, wantKind, wantDedupe, wantPayload string) {
		t.Helper()
		var payload, dedupe, status, kind string
		if err := s.db.QueryRowContext(ctx,
			`SELECT kind, payload_json, dedupe_key, status FROM delivery_outbox WHERE id = ?`, id).
			Scan(&kind, &payload, &dedupe, &status); err != nil {
			t.Fatalf("query %s: %v", id, err)
		}
		if kind != wantKind || payload != wantPayload || dedupe != wantDedupe || status != wantStatus {
			t.Fatalf("non-delivered row %s changed: kind=%q payload=%q dedupe=%q status=%q", id, kind, payload, dedupe, status)
		}
	}
	checkUntouched("dlv_pending_untouched", models.DeliveryStatusPending, models.DeliveryKindAudit, "audit:pending", pendingPayload)
	checkUntouched("dlv_leased_untouched", models.DeliveryStatusLeased, models.DeliveryKindWebhook, "webhook:leased", leasedPayload)
	checkUntouched("dlv_dead_untouched", models.DeliveryStatusDeadLetter, models.DeliveryKindCaseWebhook, "case_webhook:dead", deadPayload)
}

func TestGovernanceChainMigrationUpgradeAndFreshDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	freshStore, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	defer freshStore.Close()
	var freshMetaCount int
	if err := freshStore.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_meta`).Scan(&freshMetaCount); err != nil || freshMetaCount != 0 {
		t.Fatalf("fresh governance_chain_meta rows = %d (err=%v), want 0", freshMetaCount, err)
	}
	freshSnap, err := freshStore.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("fresh snapshot: %v", err)
	}
	if freshSnap.Meta.ChainEnabledAtMs != 0 {
		t.Fatalf("fresh chain_enabled_at_ms = %d, want 0", freshSnap.Meta.ChainEnabledAtMs)
	}

	path := filepath.Join(t.TempDir(), "upgrade-v15.db")
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 16 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	legacyNow := formatTime(time.Now().UTC())
	for _, wsID := range []string{"ws_legacy_a", "ws_legacy_b"} {
		if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, wsID, wsID, legacyNow); err != nil {
			raw.Close()
			t.Fatalf("insert legacy workspace %s: %v", wsID, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	upgraded, err := Open(path)
	if err != nil {
		t.Fatalf("Open upgraded: %v", err)
	}
	defer upgraded.Close()
	var version int
	if err := upgraded.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	for _, wsID := range []string{"ws_legacy_a", "ws_legacy_b"} {
		var enabledAt int64
		var updatedAt string
		err := upgraded.db.QueryRowContext(ctx, `SELECT chain_enabled_at_ms, updated_at FROM governance_chain_meta WHERE workspace_id = ?`, wsID).Scan(&enabledAt, &updatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("legacy workspace %s has no governance_chain_meta row", wsID)
		}
		if err != nil {
			t.Fatalf("query legacy meta %s: %v", wsID, err)
		}
		if enabledAt <= 0 || updatedAt == "" {
			t.Fatalf("legacy meta %s = (enabled_at=%d, updated_at=%q), want enabled_at > 0", wsID, enabledAt, updatedAt)
		}
	}
	defaultSnap, err := upgraded.GetGovernanceChainSnapshot(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("upgraded default snapshot: %v", err)
	}
	if defaultSnap.Meta.ChainEnabledAtMs != 0 {
		t.Fatalf("default workspace created after upgrade has chain_enabled_at_ms = %d, want 0", defaultSnap.Meta.ChainEnabledAtMs)
	}
}

func TestGovernanceChainStrictBlobChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 9, 5, 10, 0, 0)
	appendTestAudit(t, s, ws, "aud_strict_base", 1000, now)

	zero := make([]byte, 32)
	text := strings.Repeat("a", 32)
	for i := range 3 {
		vals := []any{zero, zero, zero}
		vals[i] = text
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO governance_chain (workspace_id, seq, event_id, event_time_ms, payload_hash, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			ws, int64(i+2), fmt.Sprintf("aud_strict_text_%d", i), int64(2000+i), vals[0], vals[1], vals[2])
		if err == nil {
			t.Fatalf("STRICT governance_chain accepted 32-char TEXT in hash column %d", i)
		}
	}
}

func TestGovernanceChainMetaReplaceAndWorkspaceMutationBlocked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := formatTime(ts(2026, 9, 5, 11, 0, 0))
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO governance_chain_meta(workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, updated_at) VALUES (?, 0, 0, 0, 0, ?)`,
		ws, now); err != nil {
		t.Fatalf("seed governance_chain_meta: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO governance_chain_meta(workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, updated_at) VALUES (?, 0, 0, 0, 0, ?)`,
		ws, now); err == nil || !strings.Contains(err.Error(), "cannot be replaced") {
		t.Fatalf("INSERT OR REPLACE governance_chain_meta error = %v, want cannot be replaced abort", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE governance_chain_meta SET workspace_id = ? WHERE workspace_id = ?`, "ws_other", ws); err == nil || !strings.Contains(err.Error(), "monotonic") {
		t.Fatalf("UPDATE governance_chain_meta workspace_id error = %v, want monotonic abort", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = ?`, ws).Scan(&count); err != nil || count != 1 {
		t.Fatalf("governance_chain_meta rows after blocked mutations = %d (err=%v), want 1", count, err)
	}
}

func TestFencedDeliveryTransitionsAndLeaseGenerations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t0 := ts(2026, 9, 5, 12, 0, 0)

	res := appendTestAudit(t, s, ws, "aud_fenced_retry", 5000, t0)
	if res.Attempts != 1 {
		t.Fatalf("new append Attempts = %d, want 1", res.Attempts)
	}
	claimed, err := s.ClaimPendingDeliveries(ctx, t0.Add(2*time.Minute), time.Minute, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != res.OutboxID || claimed[0].Attempts != 2 {
		t.Fatalf("reclaimed lease = %+v err=%v, want id=%s attempts=2", claimed, err, res.OutboxID)
	}
	staleDead, err := s.MarkDeliveryRetryOrDeadLetterFenced(ctx, res.OutboxID, 1, "stale", t0.Add(3*time.Minute), t0.Add(2*time.Minute))
	if !errors.Is(err, store.ErrNotFound) || staleDead {
		t.Fatalf("stale fenced retry = (%v,%v), want (false, ErrNotFound)", staleDead, err)
	}
	var status, lastErr string
	var attempts int
	var lease sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT status, attempts, lease_until, last_error FROM delivery_outbox WHERE id = ?`, res.OutboxID).
		Scan(&status, &attempts, &lease, &lastErr); err != nil {
		t.Fatalf("query outbox after stale retry: %v", err)
	}
	if status != models.DeliveryStatusLeased || attempts != 2 || !lease.Valid || lastErr != "" {
		t.Fatalf("stale retry changed newer lease: status=%q attempts=%d lease=%q last_error=%q", status, attempts, lease.String, lastErr)
	}
	dead, err := s.MarkDeliveryRetryOrDeadLetterFenced(ctx, res.OutboxID, 2, "retry later", t0.Add(3*time.Minute), t0.Add(2*time.Minute))
	if err != nil || dead {
		t.Fatalf("current fenced retry = (%v,%v), want (false,nil)", dead, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT status, lease_until, last_error FROM delivery_outbox WHERE id = ?`, res.OutboxID).
		Scan(&status, &lease, &lastErr); err != nil {
		t.Fatalf("query outbox after current retry: %v", err)
	}
	if status != models.DeliveryStatusPending || lease.Valid || lastErr != "retry later" {
		t.Fatalf("current retry outcome = status=%q lease=%q last_error=%q", status, lease.String, lastErr)
	}

	payloadCancel := appendTestAudit(t, s, ws, "aud_fenced_success", 6000, t0)
	var payload string
	if err := s.db.QueryRowContext(ctx, `SELECT payload_json, status FROM delivery_outbox WHERE id = ?`, payloadCancel.OutboxID).
		Scan(&payload, &status); err != nil {
		t.Fatalf("query audit payload before fenced success: %v", err)
	}
	if payload == "" || status != models.DeliveryStatusLeased {
		t.Fatalf("audit outbox before fenced success = (%q,%q)", payload, status)
	}
	if err := s.MarkDeliverySucceededFenced(ctx, payloadCancel.OutboxID, 1, t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("MarkDeliverySucceededFenced after lease expiry: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT payload_json, status FROM delivery_outbox WHERE id = ?`, payloadCancel.OutboxID).
		Scan(&payload, &status); err != nil {
		t.Fatalf("query audit payload after fenced success: %v", err)
	}
	if payload != "" || status != models.DeliveryStatusDelivered {
		t.Fatalf("audit outbox after fenced success = (%q,%q), want ('',delivered)", payload, status)
	}
}

func TestGovernanceDeadLettersWorkspaceDeletionAndIDReservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := "ws_deleted_chain_guard"
	now := ts(2026, 9, 5, 13, 0, 0)
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Deletable", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	params := store.GovernanceAuditAppendParams{
		WorkspaceID: ws,
		EventID:     "aud_unresolved",
		EventTimeMs: 5000,
		PayloadHash: testHash("payload:aud_unresolved"),
		PayloadJSON: `{"event_id":"aud_unresolved"}`,
		Now:         now,
	}
	res, err := s.AppendGovernanceAudit(ctx, params)
	if err != nil {
		t.Fatalf("AppendGovernanceAudit: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, ws); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	var seq, eventTime int64
	var reason string
	if err := s.db.QueryRowContext(ctx,
		`SELECT seq, event_time_ms, reason FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`, ws, "aud_unresolved").
		Scan(&seq, &eventTime, &reason); err != nil {
		t.Fatalf("query dead-letter marker after DeleteWorkspace: %v", err)
	}
	if seq != res.Entry.Seq || eventTime != 5000 || reason == "" {
		t.Fatalf("dead-letter marker = (seq=%d, event_time_ms=%d, reason=%q)", seq, eventTime, reason)
	}
	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("GetGovernanceChainSnapshot after DeleteWorkspace: %v", err)
	}
	if snap.ActiveOutbox["aud_unresolved"] != models.DeliveryStatusDeadLetter {
		t.Fatalf("ActiveOutbox after DeleteWorkspace = %+v, want dead_letter", snap.ActiveOutbox)
	}
	dup, err := s.AppendGovernanceAudit(ctx, params)
	if err != nil {
		t.Fatalf("duplicate AppendGovernanceAudit after DeleteWorkspace: %v", err)
	}
	if dup.AlreadyDelivered || dup.LeaseAcquired || dup.OutboxID != "" {
		t.Fatalf("duplicate append with dead-letter marker = %+v, want AlreadyDelivered=false LeaseAcquired=false", dup)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, ws, "aud_unresolved"); err != nil {
		t.Fatalf("chain row after DeleteWorkspace: %v", err)
	}
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Recreated", CreatedAt: now}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("EnsureWorkspace recreating deleted workspace with chain history = %v, want ErrConflict", err)
	}
}

func TestGovernancePruneBoundariesStrictSeqAndRetentionIncrease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	t0 := ts(2026, 9, 6, 10, 0, 0)
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	t3 := t0.Add(3 * time.Minute)

	for i, eventTime := range []int64{1000, 2000, 3000} {
		appendTestAudit(t, s, ws, fmt.Sprintf("aud_strict_%d", i+1), eventTime, t0)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 5000, 0, t1); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary(maxThroughSeq=0): %v", err)
	}
	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after zero maxThroughSeq: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 5000 || snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("meta after zero maxThroughSeq = %+v, want pruned_before_ms=5000 pruned_through_seq=0", snap.Meta)
	}

	backdated := appendTestAudit(t, s, ws, "aud_strict_backdated", 500, t0)
	if backdated.Entry.Seq != 4 {
		t.Fatalf("backdated seq = %d, want 4", backdated.Entry.Seq)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after backdated append: %v", err)
	}
	if snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("zero maxThroughSeq exempted backdated row: %+v", snap.Meta)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 5500, 1, t2); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary bounded: %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after bounded prune: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 5500 || snap.Meta.PrunedThroughSeq != 1 || snap.Meta.PrunedAtMs != t2.UnixMilli() {
		t.Fatalf("meta after bounded prune = %+v", snap.Meta)
	}

	if err := s.RecordGovernancePruneBoundary(ctx, ws, 1000, -1, t3); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary increased retention: %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after increased retention: %v", err)
	}
	if snap.Meta.PrunedBeforeMs != 5500 || snap.Meta.PrunedThroughSeq != 1 || snap.Meta.PrunedAtMs != t2.UnixMilli() {
		t.Fatalf("increased retention combined unrelated boundaries: %+v", snap.Meta)
	}
}

func TestGovernancePruneActiveToggleAndWorkspaceIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := "ws_prune_toggle"
	now := ts(2026, 9, 6, 11, 0, 0)
	t1 := now.Add(time.Minute)
	t2 := now.Add(2 * time.Minute)
	t3 := now.Add(3 * time.Minute)
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Prune Toggle", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	appendTestAudit(t, s, ws, "aud_toggle", 1500, now)

	head, token, err := s.BeginGovernancePrune(ctx, ws, t1)
	if err != nil || head != 1 {
		t.Fatalf("BeginGovernancePrune = (%d,%v), want (1,nil)", head, err)
	}
	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot while prune active: %v", err)
	}
	if !snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != t1.UnixMilli() || snap.Meta.PrunedBeforeMs != 0 || snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("meta while prune active = %+v", snap.Meta)
	}

	if err := s.FinishGovernancePrune(ctx, ws, token, 2000, -1, false, t2); err != nil {
		t.Fatalf("FinishGovernancePrune(uncommitted): %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after uncommitted finish: %v", err)
	}
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 || snap.Meta.PrunedBeforeMs != 0 || snap.Meta.PrunedThroughSeq != 0 {
		t.Fatalf("meta after uncommitted finish = %+v", snap.Meta)
	}

	_, token, err = s.BeginGovernancePrune(ctx, ws, t2)
	if err != nil {
		t.Fatalf("BeginGovernancePrune second: %v", err)
	}
	if err := s.FinishGovernancePrune(ctx, ws, token, 2000, -1, true, t3); err != nil {
		t.Fatalf("FinishGovernancePrune(committed): %v", err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after committed finish: %v", err)
	}
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 || snap.Meta.PrunedBeforeMs != 2000 || snap.Meta.PrunedThroughSeq != 1 || snap.Meta.PrunedAtMs != t3.UnixMilli() {
		t.Fatalf("meta after committed finish = %+v", snap.Meta)
	}

	if err := s.DeleteWorkspace(ctx, ws); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	ids, err := s.ListGovernanceChainWorkspaceIDs(ctx)
	if err != nil {
		t.Fatalf("ListGovernanceChainWorkspaceIDs: %v", err)
	}
	found := false
	for _, id := range ids {
		if id == ws {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ListGovernanceChainWorkspaceIDs = %v, want deleted workspace %q", ids, ws)
	}
}

func TestGovernancePruneFencingAtEmptyHead(t *testing.T) {
	t.Parallel()
	ctx, s := t.Context(), newTestStore(t)
	const ws = "empty-head"
	now := ts(2026, 9, 6, 11, 0, 0)
	begin := func(at time.Time) string {
		t.Helper()
		head, token, err := s.BeginGovernancePrune(ctx, ws, at)
		if err != nil || head != 0 {
			t.Fatalf("begin at empty head: %d, %v", head, err)
		}
		b, err := hex.DecodeString(token)
		if err != nil || len(b) != 16 || token != hex.EncodeToString(b) {
			t.Fatalf("invalid prune token: %v", err)
		}
		return token
	}
	finish := func(token string, cutoff int64, at time.Time) {
		t.Helper()
		if err := s.FinishGovernancePrune(ctx, ws, token, cutoff, 0, true, at); err != nil {
			t.Fatal(err)
		}
	}
	check := func(count int, started int64, token string, cutoff int64, updated time.Time) {
		t.Helper()
		var active, leases int
		var start, before, through int64
		var current, stamp string
		err := s.db.QueryRowContext(ctx, `SELECT prune_active, prune_started_at_ms, prune_token,
			pruned_before_ms, pruned_through_seq, updated_at,
			(SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id = ?)
			FROM governance_chain_meta WHERE workspace_id = ?`, ws, ws).
			Scan(&active, &start, &current, &before, &through, &stamp, &leases)
		if err != nil || active != count || leases != count || start != started || current != token ||
			before != cutoff || through != 0 || stamp != formatTime(updated) {
			t.Fatalf("active=%d leases=%d start=%d token match=%t boundary=%d/%d updated=%s err=%v",
				active, leases, start, current == token, before, through, stamp, err)
		}
	}
	expired := begin(now)
	// Expired finish without intervening reclamation or recovery must reject boundary advance.
	finish(expired, 1000, now.Add(store.GovernancePruneLeaseTTL+time.Second))
	check(1, now.UnixMilli(), expired, 0, now)
	reclaimAt := now.Add(store.GovernancePruneLeaseTTL)
	crashed := begin(reclaimAt)
	for _, token := range []string{expired, "", "unknown"} {
		finish(token, 9000, reclaimAt.Add(time.Second))
		check(1, reclaimAt.UnixMilli(), crashed, 0, reclaimAt)
	}
	restart := reclaimAt.Add(time.Minute)
	if n, err := s.RecoverAbandonedGovernancePrunes(ctx, restart); err != nil || n != 1 {
		t.Fatalf("recover: %d, %v", n, err)
	}
	check(0, 0, "", 0, restart)
	first := begin(restart)
	finish(crashed, 9000, restart.Add(time.Second))
	check(1, restart.UnixMilli(), first, 0, restart)
	later := restart.Add(time.Minute)
	second := begin(later)
	check(2, later.UnixMilli(), second, 0, later)
	if err := s.RecordGovernancePruneBoundary(ctx, ws, 1000, -1, later.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	check(2, later.UnixMilli(), second, 1000, later.Add(time.Second))
	finish(second, 2000, later.Add(2*time.Second))
	finish(second, 9000, later.Add(3*time.Second))
	check(1, restart.UnixMilli(), first, 2000, later.Add(2*time.Second))
	finish(first, 1500, later.Add(4*time.Second))
	finish(first, 9000, later.Add(5*time.Second))
	check(0, 0, "", 2000, later.Add(4*time.Second))
}

func TestGovernancePruneAbandonedRecoveryAndLeaseExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := "ws_prune_recover"
	now := ts(2026, 9, 6, 11, 0, 0)
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Prune Recover", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	appendTestAudit(t, s, ws, "aud_rec_1", 1500, now)
	if err := s.RecordGovernancePruneBoundary(ctx, ws, 2000, -1, now.Add(time.Minute)); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary: %v", err)
	}

	// Simulate an abandoned prune marker left behind by a crashed process.
	crashedAt := now.Add(2 * time.Minute)
	if _, _, err := s.BeginGovernancePrune(ctx, ws, crashedAt); err != nil {
		t.Fatalf("BeginGovernancePrune(crashed): %v", err)
	}
	// A subsequent prune after lease expiry resets prune_active to 1 so Finish clears it completely.
	afterExpiry := crashedAt.Add(store.GovernancePruneLeaseTTL)
	_, token, err := s.BeginGovernancePrune(ctx, ws, afterExpiry)
	if err != nil {
		t.Fatalf("BeginGovernancePrune(after expiry): %v", err)
	}
	if err := s.FinishGovernancePrune(ctx, ws, token, 0, 0, false, afterExpiry.Add(time.Second)); err != nil {
		t.Fatalf("FinishGovernancePrune: %v", err)
	}
	snap, err := s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after expired reset: %v", err)
	}
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 {
		t.Fatalf("expired prune marker was not cleared: %+v", snap.Meta)
	}
	if snap.Meta.PrunedBeforeMs != 2000 || snap.Meta.PrunedThroughSeq != 1 {
		t.Fatalf("existing prune boundary altered: %+v", snap.Meta)
	}

	// Restart recovery clears active markers immediately while preserving recorded boundaries.
	if _, _, err := s.BeginGovernancePrune(ctx, ws, afterExpiry.Add(time.Minute)); err != nil {
		t.Fatalf("BeginGovernancePrune(before restart): %v", err)
	}
	recovered, err := s.RecoverAbandonedGovernancePrunes(ctx, afterExpiry.Add(2*time.Minute))
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverAbandonedGovernancePrunes = (%d, %v), want (1, nil)", recovered, err)
	}
	snap, err = s.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil {
		t.Fatalf("snapshot after restart recovery: %v", err)
	}
	if snap.Meta.PruneActive || snap.Meta.PruneStartedAtMs != 0 || snap.Meta.PrunedBeforeMs != 2000 || snap.Meta.PrunedThroughSeq != 1 {
		t.Fatalf("meta after restart recovery = %+v", snap.Meta)
	}
}

func TestBootstrapDoesNotResurrectDeletedDefaultWorkspace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "bootstrap-deleted-default.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := ts(2026, 9, 6, 12, 0, 0)
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: "ws_survivor", Name: "Survivor", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, models.DefaultWorkspaceID); err != nil {
		t.Fatalf("DeleteWorkspace(default): %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if _, err := reopened.GetWorkspace(ctx, models.DefaultWorkspaceID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(default) after reopen err = %v, want ErrNotFound", err)
	}
	if _, err := reopened.GetWorkspace(ctx, "ws_survivor"); err != nil {
		t.Fatalf("GetWorkspace(ws_survivor) after reopen: %v", err)
	}
	count, err := reopened.CountWorkspaces(ctx)
	if err != nil || count != 1 {
		t.Fatalf("CountWorkspaces after reopen = (%d,%v), want (1,nil)", count, err)
	}
}

func TestDeleteWorkspaceWithAuditAtomicity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := ts(2026, 9, 7, 10, 0, 0)
	for _, ws := range []struct{ id, name string }{
		{"ws_del_ok", "Delete Ok"},
		{"ws_audit", "Audit Target"},
		{"ws_del_missing", "Delete Missing"},
		{"ws_del_conflict", "Delete Conflict"},
	} {
		if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws.id, Name: ws.name, CreatedAt: now}); err != nil {
			t.Fatalf("EnsureWorkspace(%s): %v", ws.id, err)
		}
	}
	makeParams := func(wsID, eventID, payloadSeed string) store.GovernanceAuditAppendParams {
		return store.GovernanceAuditAppendParams{
			WorkspaceID: wsID,
			EventID:     eventID,
			EventTimeMs: 7000,
			PayloadHash: testHash(payloadSeed),
			PayloadJSON: fmt.Sprintf(`{"event_id":%q}`, eventID),
			Now:         now,
		}
	}

	res, err := s.DeleteWorkspaceWithAudit(ctx, "ws_del_ok", makeParams("ws_audit", "aud_ws_delete", "payload:ws_delete"))
	if err != nil {
		t.Fatalf("DeleteWorkspaceWithAudit normal: %v", err)
	}
	if res.Entry.WorkspaceID != "ws_audit" || res.Entry.Seq != 1 || !res.LeaseAcquired {
		t.Fatalf("DeleteWorkspaceWithAudit result = %+v", res)
	}
	if _, err := s.GetWorkspace(ctx, "ws_del_ok"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWorkspace(ws_del_ok) err = %v, want ErrNotFound", err)
	}
	entry, err := s.GetGovernanceChainEntryByEventID(ctx, "ws_audit", "aud_ws_delete")
	if err != nil || entry.Seq != 1 || entry.WorkspaceID != "ws_audit" {
		t.Fatalf("GetGovernanceChainEntryByEventID = %+v, err=%v", entry, err)
	}

	if _, err := s.DeleteWorkspaceWithAudit(ctx, "ws_del_missing", makeParams("ws_missing", "aud_ws_missing", "payload:missing")); !errors.Is(err, store.ErrAuditWorkspaceNotFound) {
		t.Fatalf("DeleteWorkspaceWithAudit missing audit workspace err = %v, want ErrAuditWorkspaceNotFound", err)
	}
	if _, err := s.GetWorkspace(ctx, "ws_del_missing"); err != nil {
		t.Fatalf("ws_del_missing was deleted despite ErrAuditWorkspaceNotFound: %v", err)
	}
	if _, err := s.GetGovernanceChainEntryByEventID(ctx, "ws_missing", "aud_ws_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("aud_ws_missing chain entry in ws_missing err = %v, want ErrNotFound", err)
	}

	if _, err := s.AppendGovernanceAudit(ctx, makeParams("ws_audit", "aud_ws_conflict", "payload:original")); err != nil {
		t.Fatalf("seed conflicting governance entry: %v", err)
	}
	if _, err := s.DeleteWorkspaceWithAudit(ctx, "ws_del_conflict", makeParams("ws_audit", "aud_ws_conflict", "payload:different")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("DeleteWorkspaceWithAudit conflict err = %v, want ErrConflict", err)
	}
	if _, err := s.GetWorkspace(ctx, "ws_del_conflict"); err != nil {
		t.Fatalf("ws_del_conflict was deleted despite governance conflict: %v", err)
	}
}

func TestPruneDeliveryOutboxPreservesDeadLetterMarkersUntilPruneBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := ts(2026, 9, 5, 14, 0, 0)

	res := appendTestAudit(t, s, ws, "aud_dead_prune", 1000, now)
	if _, err := s.db.ExecContext(ctx, `UPDATE delivery_outbox SET max_attempts = 1 WHERE id = ?`, res.OutboxID); err != nil {
		t.Fatalf("set max_attempts: %v", err)
	}
	dead, err := s.MarkDeliveryRetryOrDeadLetterFenced(ctx, res.OutboxID, 1, "permanent failure", now.Add(time.Second), now.Add(time.Second))
	if err != nil || !dead {
		t.Fatalf("MarkDeliveryRetryOrDeadLetterFenced = (%v,%v), want (true,nil)", dead, err)
	}
	var markerCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`, ws, "aud_dead_prune").Scan(&markerCount); err != nil || markerCount != 1 {
		t.Fatalf("dead-letter marker count after dead_letter = %d (err=%v), want 1", markerCount, err)
	}
	pruned, err := s.PruneDeliveryOutbox(ctx, now.Add(time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("PruneDeliveryOutbox (uncovered) = (%d,%v), want (1,nil)", pruned, err)
	}
	var outboxCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE id = ?`, res.OutboxID).Scan(&outboxCount); err != nil || outboxCount != 0 {
		t.Fatalf("dead-letter outbox row after prune = %d (err=%v), want 0", outboxCount, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`, ws, "aud_dead_prune").Scan(&markerCount); err != nil || markerCount != 1 {
		t.Fatalf("dead-letter marker count after uncovered prune = %d (err=%v), want 1", markerCount, err)
	}
	if err := s.RecordGovernancePruneBoundary(ctx, ws, 2000, 1, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("RecordGovernancePruneBoundary: %v", err)
	}
	pruned, err = s.PruneDeliveryOutbox(ctx, now.Add(2*time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("PruneDeliveryOutbox (covered) = (%d,%v), want (1,nil)", pruned, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM governance_chain_dead_letters WHERE workspace_id = ? AND event_id = ?`, ws, "aud_dead_prune").Scan(&markerCount); err != nil || markerCount != 0 {
		t.Fatalf("dead-letter marker count after covered prune = %d (err=%v), want 0", markerCount, err)
	}
}
