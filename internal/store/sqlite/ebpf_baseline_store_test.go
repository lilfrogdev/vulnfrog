package sqlite

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestEBPFBaselineAuditAndStatus(t *testing.T) {
	s, ctx := newTestStore(t), t.Context()
	ws := models.DefaultWorkspaceID
	mustHost(t, s, ws, "host", "host")
	now := time.Unix(1770000000, 123456789).UTC()
	b := models.EBPFBaseline{
		ID: "baseline", WorkspaceID: ws, HostID: "host", WorkloadKey: "host:web:/bin/web", Status: models.EBPFBaselineStatusCandidate,
		ObservationCount: 50, FirstObservedAt: now.Add(-24 * time.Hour), LastObservedAt: now, CreatedAt: now.Add(-24 * time.Hour), UpdatedAt: now,
		Processes: []models.EBPFBaselineProcessEntry{{Comm: "web", ExePath: "/bin/web", UID: 15, ContainerScope: "host", FirstSeenAt: now, LastSeenAt: now, Count: 49}},
		Egress:    []models.EBPFBaselineEgressEntry{{Comm: "web", DstPort: 443, Proto: "tcp", DstScope: "public", FirstSeenAt: now, LastSeenAt: now, Count: 1}},
	}
	inserted, err := s.UpsertEBPFBaseline(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetEBPFBaseline(ctx, ws, b.ID)
	if err != nil || !reflect.DeepEqual(got, inserted) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	p := store.UpdateEBPFBaselineStatusParams{
		WorkspaceID: ws, BaselineID: b.ID, ExpectedStatuses: []models.EBPFBaselineStatus{models.EBPFBaselineStatusCandidate},
		NewStatus: models.EBPFBaselineStatusActive, Actor: "owner", Now: now.Add(time.Hour), RequireClean: true,
		MinObservations: 51, MinLearningWindow: 24 * time.Hour,
	}
	for _, check := range []struct {
		n      int64
		window time.Duration
	}{{51, 24 * time.Hour}, {50, 24*time.Hour + time.Nanosecond}} {
		p.MinObservations, p.MinLearningWindow = check.n, check.window
		if _, err := s.UpdateEBPFBaselineStatus(ctx, p); !errors.Is(err, store.ErrInvalidTransition) {
			t.Fatalf("threshold precondition: %v", err)
		}
	}
	p.MinLearningWindow = 24 * time.Hour
	if _, err := s.UpdateEBPFBaselineStatus(ctx, p); !errors.Is(err, store.ErrEBPFBaselineAuditRequired) {
		t.Fatalf("promote without audit: %v", err)
	}
	p.BuildAudit = func(row models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
		if row.Status != models.EBPFBaselineStatusActive || row.PromotedBy != "owner" || row.PromotedAt == nil || !row.PromotedAt.Equal(at) || !at.Equal(p.Now) {
			t.Fatalf("builder snapshot: %+v at %v", row, at)
		}
		return enterpriseAuditParams(ws, "promote", at), nil
	}
	promoted, err := s.UpdateEBPFBaselineStatus(ctx, p)
	if err != nil || promoted.AuditResult == nil || promoted.AuditResult.Entry.Seq != 1 {
		t.Fatalf("promote: %+v %v", promoted, err)
	}
	if _, err := s.UpdateEBPFBaselineStatus(ctx, p); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("repeat promote: %v", err)
	}
	b.ID, b.CreatedAt = "stale", p.Now
	b.Processes[0].Comm = "unapproved"
	stale, err := s.UpsertEBPFBaseline(ctx, b)
	if err != nil || !reflect.DeepEqual(*stale, promoted.Baseline) {
		t.Fatalf("stale snapshot overwrote approval: %+v %v", stale, err)
	}
	next := *stale
	next.Processes[0].Count++
	next.Processes = append(next.Processes, models.EBPFBaselineProcessEntry{Comm: "unapproved"})
	active, err := s.UpsertEBPFBaseline(ctx, next)
	if err != nil || len(active.Processes) != 1 || active.Processes[0].Count != 50 || active.PromotedBy != "owner" {
		t.Fatalf("active update: %+v %v", active, err)
	}
	p.ExpectedStatuses = []models.EBPFBaselineStatus{models.EBPFBaselineStatusActive}
	p.NewStatus, p.Now, p.RequireClean, p.BuildAudit = models.EBPFBaselineStatusFrozen, now.Add(2*time.Hour), false, nil
	// Reusing identical promote audit params must be rejected (fresh audit required).
	reusedPromote := enterpriseAuditParams(ws, "promote", now.Add(time.Hour))
	p.Audit = &reusedPromote
	if _, err := s.UpdateEBPFBaselineStatus(ctx, p); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reused identical governance audit on freeze: %v", err)
	}
	audit := enterpriseAuditParams(ws, "promote", p.Now)
	p.Audit = &audit
	if _, err := s.UpdateEBPFBaselineStatus(ctx, p); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("governance conflict: %v", err)
	}
	got, err = s.GetEBPFBaseline(ctx, ws, p.BaselineID)
	if err != nil || !reflect.DeepEqual(got, active) {
		t.Fatalf("freeze rollback: %+v %v", got, err)
	}
	audit = enterpriseAuditParams(ws, "freeze", p.Now)
	frozen, err := s.UpdateEBPFBaselineStatus(ctx, p)
	if err != nil || frozen.AuditResult == nil || frozen.AuditResult.Entry.Seq != 2 || !bytes.Equal(frozen.AuditResult.Entry.PrevHash, promoted.AuditResult.Entry.EntryHash) {
		t.Fatalf("freeze chain: %+v %v", frozen, err)
	}
	got, err = s.UpsertEBPFBaseline(ctx, b)
	if err != nil || !reflect.DeepEqual(*got, frozen.Baseline) || got.FrozenAt == nil || !got.FrozenAt.Equal(p.Now) || got.FrozenBy != p.Actor {
		t.Fatalf("frozen overwrite: %+v %v", got, err)
	}
	fail := errors.New("builder failed")
	delAt := p.Now.Add(time.Hour)
	del := store.DeleteEBPFBaselineParams{WorkspaceID: ws, BaselineID: got.ID, Now: delAt}
	if _, err := s.DeleteEBPFBaseline(ctx, del); !errors.Is(err, store.ErrEBPFBaselineAuditRequired) {
		t.Fatalf("delete without audit: %v", err)
	}
	del.BuildAudit = func(models.EBPFBaseline, time.Time) (store.GovernanceAuditAppendParams, error) {
		return store.GovernanceAuditAppendParams{}, fail
	}
	if _, err := s.DeleteEBPFBaseline(ctx, del); !errors.Is(err, fail) {
		t.Fatalf("delete builder failure: %v", err)
	}
	var seenDeleteAt time.Time
	del.BuildAudit = func(row models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
		seenDeleteAt = at
		return enterpriseAuditParams(ws, "delete", at), nil
	}
	deleted, err := s.DeleteEBPFBaseline(ctx, del)
	if err != nil || deleted.AuditResult == nil || deleted.AuditResult.Entry.Seq != 3 || !reflect.DeepEqual(deleted.Baseline, frozen.Baseline) {
		t.Fatalf("delete: %+v %v", deleted, err)
	}
	if !seenDeleteAt.Equal(delAt) || deleted.AuditResult.Entry.EventTimeMs != delAt.UnixMilli() {
		t.Fatalf("delete audit timestamp = %v (event_time_ms=%d), want %v (%d)", seenDeleteAt, deleted.AuditResult.Entry.EventTimeMs, delAt, delAt.UnixMilli())
	}
	if _, err := s.GetEBPFBaseline(ctx, ws, got.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted baseline: %v", err)
	}
	resurrect := frozen.Baseline
	resurrect.RequireExisting = true
	if _, err := s.UpsertEBPFBaseline(ctx, resurrect); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RequireExisting resurrected deleted baseline: %v", err)
	}
	// RequireExisting with empty ID must fail closed even when the row exists.
	liveRow := b
	liveRow.ID, liveRow.WorkloadKey, liveRow.Status = "ebl_live", "host:live:/bin/live", models.EBPFBaselineStatusLearning
	if _, err := s.UpsertEBPFBaseline(ctx, liveRow); err != nil {
		t.Fatal(err)
	}
	emptyIDUpdate := liveRow
	emptyIDUpdate.ID = ""
	emptyIDUpdate.RequireExisting = true
	emptyIDUpdate.ObservationCount = 99
	if _, err := s.UpsertEBPFBaseline(ctx, emptyIDUpdate); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RequireExisting with empty ID succeeded: %v", err)
	}
	if checkLive, err := s.GetEBPFBaseline(ctx, ws, "ebl_live"); err != nil || checkLive.ObservationCount != liveRow.ObservationCount {
		t.Fatalf("empty ID update mutated row: %+v err=%v", checkLive, err)
	}
	directActive := b
	directActive.ID, directActive.WorkloadKey, directActive.Status = "direct-active", "host:direct:/bin/d", models.EBPFBaselineStatusActive
	if _, err := s.UpsertEBPFBaseline(ctx, directActive); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("direct active insert allowed: %v", err)
	}
	oversized := store.PrepareEBPFBaseline(models.EBPFBaseline{
		Processes: make([]models.EBPFBaselineProcessEntry, models.MaxEBPFBaselineProcessEntries+16),
		Egress:    make([]models.EBPFBaselineEgressEntry, models.MaxEBPFBaselineEgressEntries+16),
	})
	if cap(oversized.Processes) > models.MaxEBPFBaselineProcessEntries || cap(oversized.Egress) > models.MaxEBPFBaselineEgressEntries {
		t.Fatalf("oversized backing array retained: proc cap=%d egress cap=%d", cap(oversized.Processes), cap(oversized.Egress))
	}
}

func TestEBPFBaselineIsolationPoisonCapacity(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	ws, other := models.DefaultWorkspaceID, "other"
	now := time.Unix(1770000000, 101).UTC()
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: other, Name: "Other", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	mustHost(t, s, ws, "host", "host")
	b := models.EBPFBaseline{ID: "id", WorkspaceID: other, HostID: "host", WorkloadKey: "key", CreatedAt: now, UpdatedAt: now}
	if _, err := s.UpsertEBPFBaseline(ctx, b); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign host: %v", err)
	}
	b.WorkspaceID = ws
	b.Poisoned, b.CriticalAlertCount, b.PoisonedReason, b.LastCriticalAlertAt = true, 3, "TOKEN=private", &now
	if _, err := s.UpsertEBPFBaseline(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEBPFBaseline(ctx, other, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign lookup: %v", err)
	}
	if _, err := s.DeleteEBPFBaseline(ctx, store.DeleteEBPFBaselineParams{WorkspaceID: other, BaselineID: b.ID}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign delete: %v", err)
	}
	b.Poisoned, b.CriticalAlertCount, b.PoisonedReason, b.LastCriticalAlertAt = false, 0, "", nil
	b.ID, b.CreatedAt = "replacement", now.Add(time.Hour)
	for _, status := range []models.EBPFBaselineStatus{models.EBPFBaselineStatusCandidate, models.EBPFBaselineStatusActive} {
		b.Status = status
		got, err := s.UpsertEBPFBaseline(ctx, b)
		if err != nil || !got.Poisoned || got.Status != models.EBPFBaselineStatusLearning || got.CriticalAlertCount != 3 || got.ID != "id" ||
			!got.CreatedAt.Equal(now) || got.LastCriticalAlertAt == nil || !got.LastCriticalAlertAt.Equal(now) || got.PoisonedReason == "" || strings.Contains(got.PoisonedReason, "private") {
			t.Fatalf("stale upsert: %+v %v", got, err)
		}
	}
	b.Status = models.EBPFBaselineStatusLearning
	for i := 1; i < models.MaxEBPFBaselinesPerHost; i++ {
		b.WorkloadKey = fmt.Sprint(i)
		b.ID = "id" + b.WorkloadKey
		if _, err := s.UpsertEBPFBaseline(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	b.ObservationCount++
	if _, err := s.UpsertEBPFBaseline(ctx, b); err != nil {
		t.Fatalf("existing at cap: %v", err)
	}
	b.WorkloadKey, b.ID = "overflow", "overflow"
	if _, err := s.UpsertEBPFBaseline(ctx, b); !errors.Is(err, store.ErrEBPFBaselineCapacity) {
		t.Fatalf("capacity: %v", err)
	}
	if err := s.MoveHost(ctx, ws, other, b.HostID); err != nil {
		t.Fatal(err)
	}
	for _, workspace := range []string{ws, other} {
		rows, err := s.ListEBPFBaselines(ctx, workspace, store.EBPFBaselineFilter{})
		if err != nil || len(rows) != 0 {
			t.Fatalf("move retained %d profiles for %s: %v", len(rows), workspace, err)
		}
	}
	if _, err := s.UpsertEBPFBaseline(ctx, b); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale host batch: %v", err)
	}
}

func TestEBPFBaselineMigrationV33Fresh(t *testing.T) {
	t.Parallel()
	s := newFreshTestStore(t)
	var version, profiles int
	err := s.db.QueryRowContext(t.Context(), `SELECT (SELECT MAX(version) FROM schema_migrations),
		COUNT(*) FROM ebpf_workload_baselines`).Scan(&version, &profiles)
	if err != nil || version != expectedSchemaVersion || profiles != 0 {
		t.Fatalf("fresh version=%d profiles=%d err=%v", version, profiles, err)
	}
}

func TestEBPFBaselineMigrationV33UpgradeAndCascades(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v32-upgrade.db")
	raw := openLegacyEnterpriseDB(t, path, 32)
	_, err := raw.ExecContext(ctx, `INSERT INTO governance_prune_leases(workspace_id, prune_token, started_at_ms)
		VALUES (?, 'lease-v32', ?)`, models.DefaultWorkspaceID, time.Now().UnixMilli())
	if closeErr := raw.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed v32: %v, close: %v", err, closeErr)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade v32->v33: %v", err)
	}
	defer s.Close()

	ws := models.DefaultWorkspaceID
	var version, leases int
	err = s.reader().QueryRowContext(ctx, `SELECT (SELECT MAX(version) FROM schema_migrations),
		COUNT(*) FROM governance_prune_leases WHERE workspace_id = ? AND prune_token = 'lease-v32'`, ws).Scan(&version, &leases)
	if err != nil || version != expectedSchemaVersion || leases != 1 {
		t.Fatalf("upgraded version=%d leases=%d err=%v", version, leases, err)
	}
	now := time.Unix(1770000000, 0).UTC()
	mustHost(t, s, ws, "host-del", "host-del")
	if _, err := s.UpsertEBPFBaseline(ctx, models.EBPFBaseline{ID: "ebl_host", WorkspaceID: ws, HostID: "host-del", WorkloadKey: "host:a:/bin/a", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHost(ctx, ws, "host-del"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEBPFBaseline(ctx, ws, "ebl_host"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("host delete cascade failed: %v", err)
	}

	ws2 := "ws_cascade"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Cascade", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	mustHost(t, s, ws2, "host-ws", "host-ws")
	if _, err := s.UpsertEBPFBaseline(ctx, models.EBPFBaseline{ID: "ebl_ws", WorkspaceID: ws2, HostID: "host-ws", WorkloadKey: "host:b:/bin/b", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteWorkspace(ctx, ws2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEBPFBaseline(ctx, ws2, "ebl_ws"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("workspace delete cascade failed: %v", err)
	}
}
