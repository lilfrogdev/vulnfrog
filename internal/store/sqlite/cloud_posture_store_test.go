package sqlite

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func cloudSnapshot(id string) models.CloudPostureSnapshot {
	at := time.Unix(1700000000, 123456000).UTC()
	return models.CloudPostureSnapshot{
		ID: id, WorkspaceID: models.DefaultWorkspaceID, Provider: "aws", AccountID: "acct", Region: "region",
		CollectedAt: at, ReceivedAt: at, Coverage: models.CloudCollectorCoverage{Status: "complete", Authoritative: true},
		Assets:   []models.CloudAsset{{ID: "bucket", Kind: models.CloudAssetKindStorageBucket}},
		Findings: []models.CloudFinding{{RuleID: "rule", ResourceID: "bucket", Evidence: map[string]any{"password": "sensitive", "retain": "yes"}}},
	}
}

func saveCloud(t *testing.T, s *SQLiteStore, snap models.CloudPostureSnapshot) {
	t.Helper()
	if err := s.SaveCloudPostureSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
}

func TestCloudMigrationV34(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("from33=%t", legacy), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cloud.db")
			snap := cloudSnapshot("upgrade")
			if legacy {
				raw := openLegacyEnterpriseDB(t, path, 33)
				_, err := raw.Exec(`
					INSERT INTO workspaces(id, name, created_at) VALUES ('existing', 'Existing', CURRENT_TIMESTAMP);
					INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES ('host', 'existing', 'host', CURRENT_TIMESTAMP);
					INSERT INTO governance_prune_leases(workspace_id, prune_token, started_at_ms) VALUES ('existing', 'lease', 123);
					INSERT INTO ebpf_workload_baselines(id, workspace_id, host_id, workload_key, observation_count,
						first_observed_at, last_observed_at, created_at, updated_at)
					VALUES ('baseline', 'existing', 'host', 'host:web', 42, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
				if closeErr := raw.Close(); err != nil || closeErr != nil {
					t.Fatalf("seed v33: %v, close: %v", err, closeErr)
				}
				snap.WorkspaceID = "existing"
			}
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var version, indexes int
			err = s.db.QueryRow(`SELECT (SELECT MAX(version) FROM schema_migrations), count(*) FROM sqlite_schema
				WHERE type='index' AND tbl_name='cloud_posture_snapshots' AND name LIKE 'idx_cloud_posture_%'`).Scan(&version, &indexes)
			if err != nil || version != expectedSchemaVersion || indexes != 2 {
				t.Fatalf("version=%d indexes=%d err=%v", version, indexes, err)
			}
			if legacy {
				var leases, baselines int
				err = s.db.QueryRow(`SELECT
					(SELECT COUNT(*) FROM governance_prune_leases WHERE workspace_id='existing' AND prune_token='lease' AND started_at_ms=123),
					(SELECT COUNT(*) FROM ebpf_workload_baselines WHERE workspace_id='existing' AND id='baseline' AND observation_count=42)`).
					Scan(&leases, &baselines)
				if err != nil || leases != 1 || baselines != 1 {
					t.Fatalf("upgrade leases=%d baselines=%d err=%v", leases, baselines, err)
				}
			}
			snap.Assets = append(snap.Assets, models.CloudAsset{ID: "bucket", Kind: models.CloudAssetKindStorageBucket, Region: "west", PublicExposed: true})
			saveCloud(t, s, snap)
			var assets int
			err = s.db.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE workspace_id=? AND snapshot_id=?
				AND asset_id='bucket' AND kind='storage_bucket' AND ((ordinal=0 AND region='region' AND public_exposed=0)
				OR (ordinal=1 AND region='west' AND public_exposed=1))`, snap.WorkspaceID, snap.ID).Scan(&assets)
			if err != nil || assets != 2 {
				t.Fatalf("indexed assets=%d err=%v", assets, err)
			}
			for _, assignment := range []string{"provider='unknown'", "coverage_status='unknown'", "asset_count=-1", "finding_count=-1"} {
				if _, err := s.db.Exec(`UPDATE cloud_posture_snapshots SET ` + assignment); err == nil {
					t.Fatalf("constraint accepted %s", assignment)
				}
			}
		})
	}
}

func TestCloudCRUDAndWorkspaceIsolation(t *testing.T) {
	s, ctx := newTestStore(t), t.Context()
	seedEnterpriseWorkspace(t, s, "other")
	snap := cloudSnapshot("snapshot")
	saveCloud(t, s, snap)
	if err := s.SaveCloudPostureSnapshot(ctx, snap); !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	got, err := s.GetCloudPostureSnapshot(ctx, snap.WorkspaceID, snap.ID)
	if err != nil || !got.Coverage.IsComplete() || got.ContentHash != models.ComputeCloudPostureContentHash(snap) ||
		len(got.Assets) != 1 || len(got.Findings) != 1 || got.Findings[0].Evidence["password"] != "[REDACTED]" ||
		got.Findings[0].Evidence["retain"] != "yes" || snap.Findings[0].Evidence["password"] != "sensitive" {
		t.Fatalf("roundtrip: %+v, %v", got, err)
	}
	checkMissing := func(ws string) {
		t.Helper()
		var assets int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM cloud_assets WHERE workspace_id=? AND snapshot_id=?`, ws, snap.ID).Scan(&assets); err != nil || assets != 0 {
			t.Fatalf("unexpected assets=%d err=%v", assets, err)
		}
		if _, err := s.GetCloudPostureSnapshot(ctx, ws, snap.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("get: %v", err)
		}
		if err := s.DeleteCloudPostureSnapshot(ctx, ws, snap.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("delete: %v", err)
		}
		rows, err := s.ListCloudPostureSnapshots(ctx, ws, store.CloudPostureFilter{})
		if err != nil || len(rows) != 0 {
			t.Fatalf("list: %v, %v", rows, err)
		}
		latest, err := s.LatestCloudPostureByAccount(ctx, ws, "")
		if err != nil || len(latest) != 0 {
			t.Fatalf("latest: %v, %v", latest, err)
		}
	}
	checkMissing("other")
	other := snap
	other.WorkspaceID = "other"
	saveCloud(t, s, other)
	if err := s.DeleteWorkspace(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	checkMissing("other")
	if err := s.DeleteCloudPostureSnapshot(ctx, snap.WorkspaceID, snap.ID); err != nil {
		t.Fatal(err)
	}
	checkMissing(snap.WorkspaceID)
}

func TestCloudLatestAndPagination(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	for _, tc := range []struct {
		id, provider, account string
		collected, received   time.Duration
	}{
		{"earlier", "aws", "one", -time.Second, time.Hour},
		{"later", "aws", "one", 0, 0},
		{"b", "aws", "one", 0, time.Second},
		{"a", "aws", "one", 0, time.Second},
		{"two", "aws", "two", -time.Hour, 0},
		{"same", "gcp", "one", 0, time.Hour},
	} {
		snap := cloudSnapshot(tc.id)
		snap.Provider, snap.AccountID = tc.provider, tc.account
		snap.CollectedAt, snap.ReceivedAt = snap.CollectedAt.Add(tc.collected), snap.ReceivedAt.Add(tc.received)
		saveCloud(t, s, snap)
	}
	for provider, want := range map[string][]string{"": {"same", "b", "two"}, "aws": {"b", "two"}, "azure": {}} {
		rows, err := s.LatestCloudPostureByAccount(ctx, models.DefaultWorkspaceID, provider)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range rows {
			if len(r.Assets) != 1 || len(r.Findings) != 1 || r.ContentHash == "" {
				t.Fatalf("incomplete latest snapshot %+v", r)
			}
			ids = append(ids, r.ID)
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("latest %s: %v, want %v", provider, ids, want)
		}
	}
	rows, err := s.ListCloudPostureSnapshots(ctx, models.DefaultWorkspaceID, store.CloudPostureFilter{Provider: "aws", AccountID: "one", Limit: 2, Offset: 1})
	if err != nil || len(rows) != 2 || rows[0].ID != "a" || rows[1].ID != "later" {
		t.Fatalf("page: %+v, %v", rows, err)
	}
	for _, row := range rows {
		if row.Assets != nil || row.Findings != nil || row.AssetCount != 1 || row.FindingCount != 1 || row.ContentHash == "" || !row.Coverage.IsComplete() {
			t.Fatalf("invalid summary: %+v", row)
		}
	}
	pairs, err := s.LatestCloudPosturePairsByAccount(ctx, models.DefaultWorkspaceID, "")
	if err != nil || len(pairs) != 3 {
		t.Fatalf("pairs: %+v, %v", pairs, err)
	}
	if pairs[0].Latest.ID != "same" || pairs[0].Previous != nil ||
		pairs[1].Latest.ID != "b" || pairs[1].Previous == nil || pairs[1].Previous.ID != "a" ||
		pairs[2].Latest.ID != "two" || pairs[2].Previous != nil {
		t.Fatalf("unexpected pairs: %+v", pairs)
	}
	if err := s.SaveCloudPostureSnapshot(ctx, cloudSnapshot("bad.id")); !errors.Is(err, store.ErrInvalidCloudPosture) {
		t.Fatalf("invalid snapshot id error = %v, want ErrInvalidCloudPosture", err)
	}
}

func TestCloudRetentionAndSizeLimit(t *testing.T) {
	ctx, s := t.Context(), newTestStore(t)
	oversized := cloudSnapshot("large")
	oversized.Assets[0].Name = strings.Repeat("x", store.MaxCloudPostureJSONBytes/2)
	oversized.Findings[0].Description = oversized.Assets[0].Name
	if err := s.SaveCloudPostureSnapshot(ctx, oversized); !errors.Is(err, store.ErrCloudPostureTooLarge) {
		t.Fatalf("size cap: %v", err)
	}
	other := cloudSnapshot("other")
	other.AccountID = "other"
	saveCloud(t, s, other)
	for i := 202; i >= 0; i-- {
		saveCloud(t, s, cloudSnapshot(fmt.Sprintf("%03d", i)))
	}
	for _, tc := range []struct{ limit, offset, n int }{{0, -1, 50}, {999, 0, 200}, {5, 199, 1}} {
		rows, err := s.ListCloudPostureSnapshots(ctx, models.DefaultWorkspaceID, store.CloudPostureFilter{AccountID: "acct", Limit: tc.limit, Offset: tc.offset})
		if err != nil || len(rows) != tc.n || rows[0].ID != fmt.Sprintf("%03d", 202-max(tc.offset, 0)) {
			t.Fatalf("page %+v: %d snapshots, %v", tc, len(rows), err)
		}
	}
	var assets int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM cloud_assets`).Scan(&assets); err != nil || assets != store.MaxCloudPostureHistory+1 {
		t.Fatalf("retained assets=%d err=%v", assets, err)
	}
	if _, err := s.GetCloudPostureSnapshot(ctx, other.WorkspaceID, "002"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old row still present: %v", err)
	}
	if _, err := s.GetCloudPostureSnapshot(ctx, other.WorkspaceID, "other"); err != nil {
		t.Fatal(err)
	}
}
