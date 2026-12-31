package postgres

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func TestPostgresEBPFBaselineDDLParity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema.db")
	lite, err := sqlite.Open(path)
	mustNoErr(t, err)
	mustNoErr(t, lite.Close())
	db, err := sql.Open("sqlite", path)
	mustNoErr(t, err)
	defer db.Close()
	var version int
	mustNoErr(t, db.QueryRowContext(t.Context(), `SELECT MAX(version) FROM schema_migrations`).Scan(&version))
	if schemaVersion != 34 || version != schemaVersion {
		t.Fatalf("schema versions: SQLite=%d PostgreSQL=%d, want 34", version, schemaVersion)
	}
	rows, err := db.QueryContext(t.Context(), `SELECT name,type FROM pragma_table_info('ebpf_workload_baselines') ORDER BY cid`)
	mustNoErr(t, err)
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name, kind string
		mustNoErr(t, rows.Scan(&name, &kind))
		columns = append(columns, name)
		switch name {
		case "poisoned", "processes_truncated", "egress_truncated":
			kind = "BOOLEAN"
		case "observation_count", "critical_alert_count":
			kind = "BIGINT"
		case "workload_key", "first_observed_at", "last_observed_at", "updated_at":
			kind = `TEXT COLLATE "C"`
		}
		if !strings.Contains(ebpfBaselineDDL, "\n\t"+name+" "+kind) {
			t.Errorf("missing Postgres column %s %s", name, kind)
		}
	}
	mustNoErr(t, rows.Err())
	if strings.Join(columns, ",") != strings.Join(strings.Fields(store.EBPFBaselineColumns), "") || strings.Count(upsertEBPFBaselineSQL, "$") != len(columns) {
		t.Fatalf("baseline columns and parameters differ: %v", columns)
	}
	for _, fragment := range []string{"UNIQUE(workspace_id, host_id, workload_key)", "idx_ebpf_workload_baselines_ws_host", "idx_ebpf_workload_baselines_ws_status",
		"AFTER UPDATE OF workspace_id ON hosts", "OLD.workspace_id <> NEW.workspace_id", "host_id = OLD.id AND workspace_id = OLD.workspace_id"} {
		if !strings.Contains(ebpfBaselineDDL, fragment) {
			t.Errorf("missing baseline constraint %q", fragment)
		}
	}
}

func TestPostgresEBPFBaselineParity(t *testing.T) {
	lite, err := sqlite.Open(":memory:")
	mustNoErr(t, err)
	t.Cleanup(func() { mustNoErr(t, lite.Close()) })
	run := func(t *testing.T, s store.Store) {
		ctx, ws, now := t.Context(), models.DefaultWorkspaceID, time.Unix(1770000000, 123456789).UTC()
		mustNoErr(t, s.UpsertHost(ctx, models.Host{WorkspaceID: ws, ID: "host", Hostname: "host", CreatedAt: now}))
		mustNoErr(t, s.EnsureWorkspace(ctx, models.Workspace{ID: "other", Name: "Other", CreatedAt: now}))
		b := models.EBPFBaseline{ID: "baseline", WorkspaceID: ws, HostID: "host", WorkloadKey: "host:web", ContainerScope: "host", Status: models.EBPFBaselineStatusCandidate,
			FirstObservedAt: now.Add(-24 * time.Hour), LastObservedAt: now, ObservationCount: 50, CreatedAt: now.Add(-24 * time.Hour), UpdatedAt: now,
			Processes: []models.EBPFBaselineProcessEntry{{Comm: "web", ContainerScope: "host", ParentComm: "init", UID: 1024, Count: 49, FirstSeenAt: now, LastSeenAt: now}},
			Egress:    []models.EBPFBaselineEgressEntry{{Comm: "web", DstPort: 443, Proto: "tcp", DstScope: "public", Count: 1, FirstSeenAt: now, LastSeenAt: now}}}
		_, err := s.UpsertEBPFBaseline(ctx, b)
		mustNoErr(t, err)
		rows, err := s.ListEBPFBaselines(ctx, ws, store.EBPFBaselineFilter{HostID: "host", WorkloadKey: b.WorkloadKey, Status: b.Status, Limit: 1})
		mustNoErr(t, err)
		if len(rows) != 1 || !reflect.DeepEqual(b, rows[0]) {
			t.Fatalf("round trip: %+v", rows)
		}
		_, err = s.GetEBPFBaseline(ctx, "other", b.ID)
		mustErrIs(t, err, store.ErrNotFound)
		p := store.UpdateEBPFBaselineStatusParams{WorkspaceID: "other", BaselineID: b.ID, Actor: "owner", Now: now.Add(time.Hour), ExpectedStatuses: []models.EBPFBaselineStatus{b.Status},
			NewStatus: models.EBPFBaselineStatusActive, RequireClean: true, MinObservations: 50, MinLearningWindow: 24*time.Hour + time.Nanosecond}
		_, err = s.UpdateEBPFBaselineStatus(ctx, p)
		mustErrIs(t, err, store.ErrNotFound)
		p.WorkspaceID = ws
		_, err = s.UpdateEBPFBaselineStatus(ctx, p)
		mustErrIs(t, err, store.ErrInvalidTransition)
		p.MinLearningWindow = 24 * time.Hour
		_, err = s.UpdateEBPFBaselineStatus(ctx, p)
		mustErrIs(t, err, store.ErrEBPFBaselineAuditRequired)
		p.BuildAudit = func(row models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
			return governanceAuditParams(row.WorkspaceID, string(row.Status), at), nil
		}
		active, err := s.UpdateEBPFBaselineStatus(ctx, p)
		mustNoErr(t, err)
		if active.AuditResult == nil || active.AuditResult.Entry.EventID != "active" || active.Baseline.PromotedAt == nil || !active.Baseline.PromotedAt.Equal(p.Now) {
			t.Fatalf("promotion: %+v", active)
		}
		stale, err := s.UpsertEBPFBaseline(ctx, b)
		mustNoErr(t, err)
		if !reflect.DeepEqual(*stale, active.Baseline) {
			t.Fatal("stale candidate downgraded approval")
		}
		p.ExpectedStatuses = []models.EBPFBaselineStatus{models.EBPFBaselineStatusActive}
		p.NewStatus, p.Now, p.RequireClean = models.EBPFBaselineStatusFrozen, now.Add(2*time.Hour), false
		frozen, err := s.UpdateEBPFBaselineStatus(ctx, p)
		mustNoErr(t, err)
		b.Processes = nil
		stale, err = s.UpsertEBPFBaseline(ctx, b)
		mustNoErr(t, err)
		if !reflect.DeepEqual(*stale, frozen.Baseline) || frozen.AuditResult.Entry.Seq != 2 {
			t.Fatal("frozen profile changed")
		}
		delAt := p.Now.Add(time.Hour)
		_, err = s.DeleteEBPFBaseline(ctx, store.DeleteEBPFBaselineParams{WorkspaceID: ws, BaselineID: b.ID, Now: delAt})
		mustErrIs(t, err, store.ErrEBPFBaselineAuditRequired)
		reusedAudit := governanceAuditParams(ws, string(models.EBPFBaselineStatusFrozen), p.Now)
		delReused := store.DeleteEBPFBaselineParams{WorkspaceID: ws, BaselineID: b.ID, Audit: &reusedAudit, Now: p.Now}
		_, err = s.DeleteEBPFBaseline(ctx, delReused)
		mustErrIs(t, err, store.ErrConflict)
		audit := governanceAuditParams(ws, "active", delAt)
		del := store.DeleteEBPFBaselineParams{WorkspaceID: ws, BaselineID: b.ID, Audit: &audit, Now: delAt}
		_, err = s.DeleteEBPFBaseline(ctx, del)
		mustErrIs(t, err, store.ErrConflict)
		var seenDeleteAt time.Time
		del.Audit = nil
		del.BuildAudit = func(row models.EBPFBaseline, at time.Time) (store.GovernanceAuditAppendParams, error) {
			seenDeleteAt = at
			return governanceAuditParams(row.WorkspaceID, "delete", at), nil
		}
		deleted, err := s.DeleteEBPFBaseline(ctx, del)
		mustNoErr(t, err)
		if deleted.AuditResult.Entry.Seq != 3 || !reflect.DeepEqual(deleted.Baseline, *stale) || !seenDeleteAt.Equal(delAt) || deleted.AuditResult.Entry.EventTimeMs != delAt.UnixMilli() {
			t.Fatalf("audit rollback, timestamp, or delete snapshot mismatch: seen=%v want=%v res=%+v", seenDeleteAt, delAt, deleted)
		}
		resurrect := frozen.Baseline
		resurrect.RequireExisting = true
		_, err = s.UpsertEBPFBaseline(ctx, resurrect)
		mustErrIs(t, err, store.ErrNotFound)
		b.Poisoned, b.CriticalAlertCount, b.LastCriticalAlertAt = true, 2, &now
		_, err = s.UpsertEBPFBaseline(ctx, b)
		mustNoErr(t, err)
		emptyReq := b
		emptyReq.ID, emptyReq.RequireExisting = "", true
		_, err = s.UpsertEBPFBaseline(ctx, emptyReq)
		mustErrIs(t, err, store.ErrNotFound)
		b.ID, b.Poisoned, b.CriticalAlertCount, b.LastCriticalAlertAt = "replaced", false, 0, nil
		got, err := s.UpsertEBPFBaseline(ctx, b)
		mustNoErr(t, err)
		if got.ID != "baseline" || !got.Poisoned || got.CriticalAlertCount != 2 || got.Status != models.EBPFBaselineStatusLearning || !got.LastCriticalAlertAt.Equal(now) {
			t.Fatalf("poison cleared: %+v", got)
		}
		mustNoErr(t, s.MoveHost(ctx, ws, "other", b.HostID))
		_, err = s.GetEBPFBaseline(ctx, ws, got.ID)
		mustErrIs(t, err, store.ErrNotFound)
		_, err = s.UpsertEBPFBaseline(ctx, b)
		mustErrIs(t, err, store.ErrNotFound)
	}
	t.Run("sqlite", func(t *testing.T) { run(t, lite) })
	t.Run("postgres", func(t *testing.T) { run(t, testPostgres(t)) })
}

func TestPostgresEBPFBaselineReplicaCapacity(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws, now := models.DefaultWorkspaceID, time.Unix(1770000000, 0).UTC()
	mustNoErr(t, s.UpsertHost(ctx, models.Host{WorkspaceID: ws, ID: "host", Hostname: "host", CreatedAt: now}))
	var seq atomic.Int32
	n := raceReplicas(t, s, models.MaxEBPFBaselinesPerHost+4, func(replica *PostgresStore) (bool, error) {
		key := fmt.Sprint(seq.Add(1))
		_, err := replica.UpsertEBPFBaseline(ctx, models.EBPFBaseline{WorkspaceID: ws, HostID: "host", ID: key, WorkloadKey: key, UpdatedAt: now})
		if errors.Is(err, store.ErrEBPFBaselineCapacity) {
			return false, nil
		}
		return err == nil, err
	})
	if n != models.MaxEBPFBaselinesPerHost {
		t.Fatalf("concurrent insertions=%d", n)
	}
}
