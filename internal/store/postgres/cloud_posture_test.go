package postgres

import (
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func TestCloudPostureDDL(t *testing.T) {
	if schemaVersion != 35 {
		t.Fatalf("unexpected schema version %d", schemaVersion)
	}
	for _, clause := range []string{
		"CREATE TABLE IF NOT EXISTS cloud_posture_snapshots", "REFERENCES workspaces(id) ON DELETE CASCADE",
		"CHECK (provider IN ('aws','gcp','azure'))", "CHECK (coverage_status IN ('complete','partial','skipped','truncated'))",
		"CHECK (asset_count >= 0)", "CHECK (finding_count >= 0)", "PRIMARY KEY (workspace_id, id)",
		"coverage_json BYTEA NOT NULL", "assets_json BYTEA NOT NULL", "findings_json BYTEA NOT NULL",
		"collected_at TIMESTAMPTZ NOT NULL", "received_at TIMESTAMPTZ NOT NULL",
		"CREATE TABLE IF NOT EXISTS cloud_assets", "PRIMARY KEY (workspace_id, snapshot_id, ordinal)",
		"FOREIGN KEY (workspace_id, snapshot_id) REFERENCES cloud_posture_snapshots(workspace_id, id) ON DELETE CASCADE",
		"idx_cloud_assets_kind ON cloud_assets(workspace_id, kind, public_exposed)",
		"idx_cloud_posture_account ON cloud_posture_snapshots(workspace_id, provider, account_id, collected_at DESC, received_at DESC, id DESC)",
		"idx_cloud_posture_workspace ON cloud_posture_snapshots(workspace_id, collected_at DESC, received_at DESC, id DESC)",
	} {
		if !strings.Contains(cloudPostureDDL, clause) {
			t.Errorf("cloud migration missing %q", clause)
		}
	}
}

func TestCloudPostureBoundsBeforeSQL(t *testing.T) {
	ctx, s := t.Context(), &PostgresStore{}
	snap := models.CloudPostureSnapshot{WorkspaceID: models.DefaultWorkspaceID, ID: "one", Provider: "aws", AccountID: "one"}
	for _, invalid := range []func(*models.CloudPostureSnapshot){
		func(s *models.CloudPostureSnapshot) { s.ID = "" },
		func(s *models.CloudPostureSnapshot) { s.ID = "report.1" },
		func(s *models.CloudPostureSnapshot) { s.ID = "snap/1" },
		func(s *models.CloudPostureSnapshot) { s.WorkspaceID = " " },
		func(s *models.CloudPostureSnapshot) { s.Provider = "none" },
		func(s *models.CloudPostureSnapshot) { s.AccountID = "" },
		func(s *models.CloudPostureSnapshot) { s.Assets = []models.CloudAsset{{Kind: "invalid", ID: "test"}} },
	} {
		rec := snap
		invalid(&rec)
		if err := s.SaveCloudPostureSnapshot(ctx, rec); err == nil {
			t.Fatal("accepted invalid snapshot")
		}
	}
	snap.Coverage.Error = strings.Repeat("x", store.MaxCloudPostureJSONBytes)
	mustErrIs(t, s.SaveCloudPostureSnapshot(ctx, snap), store.ErrCloudPostureTooLarge)
	if _, err := s.ListCloudPostureSnapshots(ctx, "", store.CloudPostureFilter{}); err == nil {
		t.Fatal("accepted empty workspace")
	}
	if _, err := s.LatestCloudPostureByAccount(ctx, "w", "unknown"); err == nil {
		t.Fatal("accepted unknown provider")
	}
}

func TestCloudPosturePostgresUpgradeAndConcurrentRetention(t *testing.T) {
	ctx, pg := t.Context(), testPostgres(t)
	_, err := pg.db.ExecContext(ctx, `DROP TABLE cloud_assets, cloud_posture_snapshots;
		ALTER TABLE findings DROP COLUMN IF EXISTS reachability_json;
		DELETE FROM schema_migrations WHERE version>=34`)
	mustNoErr(t, err)
	ws, at := models.DefaultWorkspaceID, time.Unix(1700000000, 0).UTC()
	mustNoErr(t, pg.UpsertHost(ctx, models.Host{ID: "host", WorkspaceID: ws, Hostname: "host", CreatedAt: at}))
	_, err = pg.UpsertEBPFBaseline(ctx, models.EBPFBaseline{ID: "baseline", WorkspaceID: ws, HostID: "host", WorkloadKey: "host:web",
		ObservationCount: 42, CreatedAt: at, UpdatedAt: at})
	mustNoErr(t, err)
	_, token, err := pg.BeginGovernancePrune(ctx, ws, at)
	mustNoErr(t, err)
	mustNoErr(t, pg.migrate(ctx))
	var version, leases, baselines int
	mustNoErr(t, pg.db.QueryRowContext(ctx, `SELECT (SELECT MAX(version) FROM schema_migrations),
		(SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id=$1 AND prune_token=$2),
		(SELECT COUNT(*) FROM ebpf_workload_baselines WHERE workspace_id=$1 AND id='baseline' AND observation_count=42)`, ws, token).
		Scan(&version, &leases, &baselines))
	if version != schemaVersion || leases != 1 || baselines != 1 {
		t.Fatalf("upgrade version=%d leases=%d baselines=%d", version, leases, baselines)
	}
	snap := models.CloudPostureSnapshot{
		WorkspaceID: ws, Provider: "azure", AccountID: "one", CollectedAt: at, ReceivedAt: at,
		Assets: []models.CloudAsset{{ID: "bucket", Kind: models.CloudAssetKindStorageBucket},
			{ID: "bucket", Kind: models.CloudAssetKindStorageBucket, Region: "west", PublicExposed: true}},
	}
	for i := range 200 {
		snap.ID = fmt.Sprintf("%03d", i)
		mustNoErr(t, pg.SaveCloudPostureSnapshot(ctx, snap))
	}
	var n atomic.Int32
	saved := raceReplicas(t, pg, 12, func(replica *PostgresStore) (bool, error) {
		row := snap
		row.ID = fmt.Sprintf("%03d", 199+n.Add(1))
		return true, replica.SaveCloudPostureSnapshot(ctx, row)
	})
	rows, err := pg.ListCloudPostureSnapshots(ctx, snap.WorkspaceID, store.CloudPostureFilter{Limit: 1000})
	mustNoErr(t, err)
	if saved != 12 || len(rows) != 200 || rows[0].ID != "211" || rows[199].ID != "012" {
		t.Fatalf("retention after %d concurrent saves: %d rows", saved, len(rows))
	}
	var assets, exposed int
	mustNoErr(t, pg.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE ordinal=1 AND region='west' AND public_exposed)
		FROM cloud_assets WHERE workspace_id=$1 AND asset_id='bucket' AND kind='storage_bucket'`, ws).Scan(&assets, &exposed))
	if assets != 2*len(rows) || exposed != len(rows) {
		t.Fatalf("retained assets=%d exposed=%d", assets, exposed)
	}
	_, err = pg.GetCloudPostureSnapshot(ctx, snap.WorkspaceID, "011")
	mustErrIs(t, err, store.ErrNotFound)
}

func TestCloudPostureSQLitePostgresParity(t *testing.T) {
	ctx, pg := t.Context(), testPostgres(t)
	lite, err := sqlite.Open(":memory:")
	mustNoErr(t, err)
	t.Cleanup(func() { mustNoErr(t, lite.Close()) })
	at := time.Unix(1700000000, 123456789).UTC()
	ws := "other"
	run := func(s store.Store) []models.CloudPostureSnapshot {
		t.Helper()
		mustNoErr(t, s.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Other", CreatedAt: at}))
		snap := models.CloudPostureSnapshot{
			WorkspaceID: ws, Provider: "gcp", AccountID: "one", CollectedAt: at, ReceivedAt: at,
			Coverage: models.CloudCollectorCoverage{Status: "partial", Domains: map[string]string{"storage": "unknown"}},
			Assets:   []models.CloudAsset{{ID: "asset", Kind: "storage_bucket"}},
			Findings: []models.CloudFinding{{RuleID: "test", ResourceID: "asset", Evidence: map[string]any{"cookie": "sensitive"}}},
		}
		for _, id := range []string{"a", "b", "Z"} {
			snap.ID = id
			mustNoErr(t, s.SaveCloudPostureSnapshot(ctx, snap))
		}
		mustErrIs(t, s.SaveCloudPostureSnapshot(ctx, snap), store.ErrConflict)
		snap.ID, snap.Provider, snap.ReceivedAt = "c", "aws", at.Add(time.Second)
		mustNoErr(t, s.SaveCloudPostureSnapshot(ctx, snap))
		_, err := s.GetCloudPostureSnapshot(ctx, models.DefaultWorkspaceID, "a")
		mustErrIs(t, err, store.ErrNotFound)
		mustErrIs(t, s.DeleteCloudPostureSnapshot(ctx, models.DefaultWorkspaceID, "a"), store.ErrNotFound)
		summary, err := s.ListCloudPostureSnapshots(ctx, ws, store.CloudPostureFilter{AccountID: "one", Provider: "gcp", Limit: 1, Offset: 1})
		mustNoErr(t, err)
		if len(summary) != 1 || summary[0].ID != "a" || summary[0].Assets != nil || summary[0].Findings != nil || summary[0].FindingCount != 1 {
			t.Fatalf("summary: %+v", summary)
		}
		row, err := s.GetCloudPostureSnapshot(ctx, ws, "a")
		mustNoErr(t, err)
		if row.Findings[0].Evidence["cookie"] != "[REDACTED]" || row.ContentHash != models.ComputeCloudPostureContentHash(*row) {
			t.Fatalf("full row: %+v", row)
		}
		latest, err := s.LatestCloudPostureByAccount(ctx, ws, "")
		mustNoErr(t, err)
		if len(latest) != 2 || latest[0].ID != "c" || latest[1].ID != "b" || len(latest[0].Assets) != 1 || len(latest[1].Findings) != 1 {
			t.Fatalf("latest: %+v", latest)
		}
		pairs, err := s.LatestCloudPosturePairsByAccount(ctx, ws, "")
		mustNoErr(t, err)
		if len(pairs) != 2 || pairs[0].Latest.ID != "c" || pairs[0].Previous != nil ||
			pairs[1].Latest.ID != "b" || pairs[1].Previous == nil || pairs[1].Previous.ID != "a" {
			t.Fatalf("pairs: %+v", pairs)
		}
		mustNoErr(t, s.DeleteCloudPostureSnapshot(ctx, ws, "c"))
		mustErrIs(t, s.DeleteCloudPostureSnapshot(ctx, ws, "c"), store.ErrNotFound)
		mustNoErr(t, s.DeleteWorkspace(ctx, ws))
		_, err = s.GetCloudPostureSnapshot(ctx, ws, "a")
		mustErrIs(t, err, store.ErrNotFound)
		return append(latest, summary[0], *row)
	}
	want, got := run(lite), run(pg)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("cloud posture parity mismatch: SQLite %+v, PostgreSQL %+v", want, got)
	}
}
