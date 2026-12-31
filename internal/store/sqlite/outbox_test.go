package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestDeliveryOutboxLifecycleDedupeLeaseCASAndPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	now := time.Now().UTC().Truncate(time.Second)

	// RecordHostHeartbeat separates host OS uptime from agent process uptime.
	mustHost(t, s, ws, "hst_up", "up-01")
	hostUptime := int64(86400)
	agentUptime := int64(42)
	if _, err := s.RecordHostHeartbeat(ctx, ws, "hst_up", now, "0.14.0", &hostUptime, &agentUptime); err != nil {
		t.Fatalf("RecordHostHeartbeat: %v", err)
	}
	h, err := s.GetHost(ctx, ws, "hst_up")
	if err != nil {
		t.Fatalf("GetHost: %v", err)
	}
	if h.UptimeSeconds != 86400 || h.AgentUptimeSeconds != 42 {
		t.Fatalf("uptime=(%d,%d), want (86400,42)", h.UptimeSeconds, h.AgentUptimeSeconds)
	}
	nextAgentUptime := int64(90)
	if _, err := s.RecordHostHeartbeat(ctx, ws, "hst_up", now.Add(time.Minute), "0.14.0", nil, &nextAgentUptime); err != nil {
		t.Fatalf("RecordHostHeartbeat nil host uptime: %v", err)
	}
	h, err = s.GetHost(ctx, ws, "hst_up")
	if err != nil {
		t.Fatalf("GetHost after nil host uptime: %v", err)
	}
	if h.UptimeSeconds != 86400 || h.AgentUptimeSeconds != 90 {
		t.Fatalf("nil host uptime must preserve prior host uptime: got (%d,%d)", h.UptimeSeconds, h.AgentUptimeSeconds)
	}

	// Deduplication on (workspace_id, kind, dedupe_key).
	item := models.DeliveryOutboxItem{
		ID:            "dlv_1",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindWebhook,
		DedupeKey:     "webhook:whk1:fp1",
		PayloadJSON:   `{"channel_id":"ch1"}`,
		MaxAttempts:   2,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	inserted, err := s.EnqueueDelivery(ctx, item)
	if err != nil || !inserted {
		t.Fatalf("first EnqueueDelivery = (%v,%v), want (true,nil)", inserted, err)
	}
	dup, err := s.EnqueueDelivery(ctx, item)
	if err != nil || dup {
		t.Fatalf("duplicate EnqueueDelivery = (%v,%v), want (false,nil)", dup, err)
	}

	// CAS guard rejects marking a non-leased item.
	if err := s.MarkDeliverySucceeded(ctx, item.ID, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MarkDeliverySucceeded on pending item = %v, want ErrNotFound", err)
	}
	if _, err := s.MarkDeliveryRetryOrDeadLetter(ctx, item.ID, "err", now, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("MarkDeliveryRetryOrDeadLetter on pending item = %v, want ErrNotFound", err)
	}

	// Lease claim, retry transition, expired-lease reclaim, and dead-letter transition.
	claimed, err := s.ClaimPendingDeliveries(ctx, now, 30*time.Second, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 || claimed[0].Status != models.DeliveryStatusLeased {
		t.Fatalf("ClaimPendingDeliveries = %+v err=%v", claimed, err)
	}
	if none, err := s.ClaimPendingDeliveries(ctx, now.Add(5*time.Second), 30*time.Second, 10); err != nil || len(none) != 0 {
		t.Fatalf("active lease must not be reclaimed early: %+v err=%v", none, err)
	}
	// Reclaim after lease expiry consumes attempt 2 of 2.
	reclaimed, err := s.ClaimPendingDeliveries(ctx, now.Add(31*time.Second), 30*time.Second, 10)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].Attempts != 2 {
		t.Fatalf("expired lease reclaim = %+v err=%v", reclaimed, err)
	}
	dead, err := s.MarkDeliveryRetryOrDeadLetter(ctx, item.ID, "upstream 503", now.Add(40*time.Second), now.Add(32*time.Second))
	if err != nil || !dead {
		t.Fatalf("MarkDeliveryRetryOrDeadLetter final attempt = (%v,%v), want (true,nil)", dead, err)
	}
	dls, err := s.ListDeadLetterDeliveries(ctx, ws, 10)
	if err != nil || len(dls) != 1 || dls[0].ID != item.ID || dls[0].LastError != "upstream 503" {
		t.Fatalf("ListDeadLetterDeliveries = %+v err=%v", dls, err)
	}

	// Delivered item + old pending item to verify prune safety.
	oldTime := now.Add(-10 * 24 * time.Hour)
	pendingOld := models.DeliveryOutboxItem{
		ID:            "dlv_pending_old",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindAudit,
		DedupeKey:     "audit:old",
		PayloadJSON:   `{"id":"aud_1"}`,
		MaxAttempts:   3,
		NextAttemptAt: now.Add(time.Hour),
		CreatedAt:     oldTime,
		UpdatedAt:     oldTime,
	}
	if _, err := s.EnqueueDelivery(ctx, pendingOld); err != nil {
		t.Fatalf("enqueue pendingOld: %v", err)
	}
	deliveredOld := models.DeliveryOutboxItem{
		ID:            "dlv_done_old",
		WorkspaceID:   ws,
		Kind:          models.DeliveryKindCaseWebhook,
		DedupeKey:     "case_webhook:old",
		PayloadJSON:   `{"webhook_id":"w1"}`,
		MaxAttempts:   3,
		NextAttemptAt: oldTime,
		CreatedAt:     oldTime,
		UpdatedAt:     oldTime,
	}
	if _, err := s.EnqueueDelivery(ctx, deliveredOld); err != nil {
		t.Fatalf("enqueue deliveredOld: %v", err)
	}
	if claimed2, err := s.ClaimPendingDeliveries(ctx, oldTime, time.Minute, 10); err != nil || len(claimed2) != 1 {
		t.Fatalf("claim deliveredOld = %+v err=%v", claimed2, err)
	}
	if err := s.MarkDeliverySucceeded(ctx, deliveredOld.ID, oldTime); err != nil {
		t.Fatalf("MarkDeliverySucceeded: %v", err)
	}

	stats, err := s.DeliveryOutboxStats(ctx, ws)
	if err != nil {
		t.Fatalf("DeliveryOutboxStats: %v", err)
	}
	if stats.Pending != 1 || stats.Delivered != 1 || stats.DeadLetter != 1 || stats.Leased != 0 {
		t.Fatalf("stats = %+v, want pending=1 delivered=1 dead_letter=1", stats)
	}

	// PruneDeliveryOutbox deletes old delivered row but preserves old pending row and recent dead-letter row.
	pruned, err := s.PruneDeliveryOutbox(ctx, now.Add(-24*time.Hour))
	if err != nil || pruned != 1 {
		t.Fatalf("PruneDeliveryOutbox = (%d,%v), want (1,nil)", pruned, err)
	}
	statsAfter, err := s.DeliveryOutboxStats(ctx, ws)
	if err != nil {
		t.Fatalf("DeliveryOutboxStats after prune: %v", err)
	}
	if statsAfter.Pending != 1 || statsAfter.Delivered != 0 || statsAfter.DeadLetter != 1 {
		t.Fatalf("statsAfter = %+v, want pending=1 delivered=0 dead_letter=1", statsAfter)
	}

	// Workspace deletion cascades to delivery_outbox rows.
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: "ws_del", Name: "DeleteMe", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if _, err := s.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		ID:          "dlv_ws_del",
		WorkspaceID: "ws_del",
		Kind:        models.DeliveryKindAudit,
		DedupeKey:   "audit:del",
		PayloadJSON: `{}`,
	}); err != nil {
		t.Fatalf("enqueue ws_del item: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, "ws_del"); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	delStats, err := s.DeliveryOutboxStats(ctx, "ws_del")
	if err != nil || delStats.Pending != 0 || delStats.Leased != 0 || delStats.DeadLetter != 0 || delStats.Delivered != 0 {
		t.Fatalf("workspace cascade failed, stats = %+v err=%v", delStats, err)
	}
}
