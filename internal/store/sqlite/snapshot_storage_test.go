package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func openLegacyV22Database(t *testing.T, path string) *sql.DB {
	t.Helper()
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open legacy v22 db: %v", err)
	}
	raw.SetMaxOpenConns(1)
	raw.SetMaxIdleConns(1)
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	ctx := context.Background()
	for _, m := range migrations {
		if m.version >= 23 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if m.postMigrate != nil {
			tx, err := raw.BeginTx(ctx, nil)
			if err != nil {
				raw.Close()
				t.Fatalf("begin post-migrate v%d: %v", m.version, err)
			}
			if err := m.postMigrate(ctx, tx); err != nil {
				tx.Rollback()
				raw.Close()
				t.Fatalf("post-migrate v%d: %v", m.version, err)
			}
			if err := tx.Commit(); err != nil {
				raw.Close()
				t.Fatalf("commit post-migrate v%d: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	return raw
}

func measureSQLiteAllocatedBytes(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("wal checkpoint: %v", err)
	}
	var pages, freePages, pageSize int64
	if err := db.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatalf("page_count: %v", err)
	}
	if err := db.QueryRow(`PRAGMA freelist_count`).Scan(&freePages); err != nil {
		t.Fatalf("freelist_count: %v", err)
	}
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		t.Fatalf("page_size: %v", err)
	}
	if pages <= 0 || pageSize <= 0 {
		t.Fatalf("invalid sqlite page stats pages=%d page_size=%d", pages, pageSize)
	}
	return (pages - freePages) * pageSize
}

func storageTestPackages() []models.PackageInfo {
	packages := make([]models.PackageInfo, 800)
	for i := range packages {
		packages[i] = models.PackageInfo{
			Name:      fmt.Sprintf("libpackage-%04d", i),
			Version:   fmt.Sprintf("1.%d.%d-0ubuntu1", i%17, i%29),
			Arch:      []string{"amd64", "arm64"}[i%2],
			Ecosystem: "Ubuntu 24.04",
			Manager:   "dpkg",
			Source:    fmt.Sprintf("suite-%d", i%5),
		}
	}
	return packages
}

func storageTestContainerPackages() []models.ContainerPackageInfo {
	packages := make([]models.ContainerPackageInfo, 0, 4*250)
	for c := 0; c < 4; c++ {
		for j := 0; j < 250; j++ {
			packages = append(packages, models.ContainerPackageInfo{
				ContainerID:   fmt.Sprintf("container-%02d", c),
				ContainerName: fmt.Sprintf("svc-%02d", c),
				Image:         "registry.internal.example/app:1.2.3",
				ImageDigest:   fmt.Sprintf("sha256:%064x", c*1000+j),
				Name:          fmt.Sprintf("nodedep-%04d", j),
				Version:       fmt.Sprintf("2.%d.%d-r%d", j%11, j%7, j%3),
				Arch:          "amd64",
				Ecosystem:     "Alpine 3.20",
				Manager:       "apk",
				Origin:        fmt.Sprintf("origin-%d", j%13),
			})
		}
	}
	return packages
}

func storageTestFacts(packages []models.PackageInfo, containerPackages []models.ContainerPackageInfo, uptime int64) models.SnapshotFacts {
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:      "storage-host-01",
			OS:            "linux",
			Distro:        "ubuntu",
			DistroVersion: "24.04",
			Kernel:        "6.8.0-45-generic",
			Arch:          "amd64",
			IPs:           []string{"10.10.0.5"},
			UptimeSeconds: uptime,
		},
		SnapshotMode:      models.SnapshotModeFull,
		CollectionMode:    models.CollectionModeStandard,
		Packages:          packages,
		ContainerPackages: containerPackages,
		Collectors: []models.CollectorStatus{
			{Name: "packages", OK: true, DurationMs: 42},
			{Name: "container_packages", OK: true, DurationMs: 17},
		},
	}
}

func TestSnapshotStorageSizeReduction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const snapshotCount = 30
	packages := storageTestPackages()
	containerPackages := storageTestContainerPackages()
	base := ts(2026, 6, 1, 12, 0, 0)

	legacyPath := filepath.Join(t.TempDir(), "legacy-v22.db")
	legacy := openLegacyV22Database(t, legacyPath)
	defer legacy.Close()
	baseStamp := formatTime(base)
	if _, err := legacy.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_storage_legacy', 'Storage Legacy', ?)`, baseStamp); err != nil {
		t.Fatalf("insert legacy workspace: %v", err)
	}
	if _, err := legacy.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES('h_storage_legacy', 'ws_storage_legacy', 'storage-host-01', ?)`, baseStamp); err != nil {
		t.Fatalf("insert legacy host: %v", err)
	}
	legacyBefore := measureSQLiteAllocatedBytes(t, legacy)
	for i := 0; i < snapshotCount; i++ {
		facts := storageTestFacts(packages, containerPackages, int64(i*60))
		raw, err := json.Marshal(facts)
		if err != nil {
			t.Fatalf("marshal legacy facts %d: %v", i, err)
		}
		stamp := formatTime(base.Add(time.Duration(i) * time.Minute))
		if _, err := legacy.Exec(
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, 'ws_storage_legacy', 'h_storage_legacy', ?, ?, ?)`,
			fmt.Sprintf("snap_legacy_%02d", i), stamp, stamp, string(raw)); err != nil {
			t.Fatalf("insert legacy snapshot %d: %v", i, err)
		}
	}
	legacyAfter := measureSQLiteAllocatedBytes(t, legacy)
	legacyBytes := legacyAfter - legacyBefore

	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "v23.db", Open)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_storage_v23"
	mustHost(t, s, ws, hostID, "storage-host-01")
	v23Before := measureSQLiteAllocatedBytes(t, s.db)
	for i := 0; i < snapshotCount; i++ {
		stamp := base.Add(time.Duration(i) * time.Minute)
		snap := models.Snapshot{
			ID:          fmt.Sprintf("snap_v23_%02d", i),
			WorkspaceID: ws,
			HostID:      hostID,
			CollectedAt: stamp,
			CreatedAt:   stamp,
			Facts:       storageTestFacts(packages, containerPackages, int64(i*60)),
		}
		if err := s.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("CreateSnapshot v23 %d: %v", i, err)
		}
	}
	v23After := measureSQLiteAllocatedBytes(t, s.db)
	v23Bytes := v23After - v23Before

	var blockCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, ws, hostID).Scan(&blockCount); err != nil {
		t.Fatalf("count v23 inventory blocks: %v", err)
	}
	if blockCount != 2 {
		t.Fatalf("v23 shared inventory blocks = %d, want 2", blockCount)
	}
	if legacyBytes <= 0 || v23Bytes <= 0 {
		t.Fatalf("invalid measured growth legacy=%d v23=%d", legacyBytes, v23Bytes)
	}
	ratio := float64(legacyBytes) / float64(v23Bytes)
	t.Logf("snapshot storage allocated bytes: legacy_v22=%d v23=%d reduction=%.2fx for %d snapshots", legacyBytes, v23Bytes, ratio, snapshotCount)
	if ratio < 10 {
		t.Fatalf("snapshot storage reduction = %.2fx, want >= 10x (legacy=%d v23=%d)", ratio, legacyBytes, v23Bytes)
	}
}

func realisticCollectorObservations(seed int) map[string]cases.CollectorObservation {
	names := []string{
		"packages", "ports", "ssh", "tls", "compliance", "services", "processes",
		"fim", "runtime", "containers", "container_packages", "stale_libraries",
		"loaded_libraries", "osv",
	}
	base := ts(2026, 9, 1, 10, 0, 0).Add(time.Duration(seed) * time.Minute)
	trueVal := true
	falseVal := false
	out := make(map[string]cases.CollectorObservation, len(names))
	for i, name := range names {
		obs := cases.CollectorObservation{
			Present:         true,
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			StartedAt:       base.Add(time.Duration(i) * 20 * time.Millisecond),
			CollectedAt:     base.Add(time.Duration(i) * time.Second),
			CoverageVersion: 3,
		}
		switch name {
		case "ssh":
			obs.SSHIncludesReadable = &trueVal
			obs.SSHEffectiveObserved = true
		case "ports":
			obs.PortsCompleteFamilies = &trueVal
			obs.PortNamespaceCoverage = &trueVal
		case "tls":
			obs.TLSTrustComplete = &trueVal
			trust := make(map[string]bool, 48)
			for j := 0; j < 48; j++ {
				trust[fmt.Sprintf("service-%02d.internal.example:443", j)] = j%3 != 0
			}
			obs.TLSTrustValidated = trust
		case "compliance":
			obs.Status = models.CollectorStatusPartial
			obs.Authoritative = false
			obs.Error = "fapolicyd collector unavailable"
		case "runtime":
			obs.Truncated = true
			obs.CarriedForward = true
		case "osv":
			obs.Status = models.CollectorStatusUnavailable
			obs.Authoritative = false
			obs.Error = "upstream timeout"
		}
		if name == "loaded_libraries" {
			obs.SSHIncludesReadable = &falseVal
		}
		out[name] = obs
	}
	return out
}

func TestEvidenceMetaStorageSizeReduction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const metaCount = 50
	collectorsJSON := make([]string, metaCount)
	for i := range collectorsJSON {
		obs := realisticCollectorObservations(i)
		raw, err := json.Marshal(obs)
		if err != nil {
			t.Fatalf("marshal collectors %d: %v", i, err)
		}
		if len(raw) < 4096 || len(raw) > maxDecodedEvidenceMetaBytes {
			t.Fatalf("collectors json %d length = %d, want within [4096, %d]", i, len(raw), maxDecodedEvidenceMetaBytes)
		}
		collectorsJSON[i] = string(raw)
	}

	base := ts(2026, 9, 2, 8, 0, 0)
	legacyPath := filepath.Join(t.TempDir(), "legacy-evidence-v22.db")
	legacy := openLegacyV22Database(t, legacyPath)
	defer legacy.Close()
	baseStamp := formatTime(base)
	if _, err := legacy.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_evidence_legacy', 'Evidence Legacy', ?)`, baseStamp); err != nil {
		t.Fatalf("insert legacy workspace: %v", err)
	}
	if _, err := legacy.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES('ws_evidence_v23', 'Evidence V23', ?)`, baseStamp); err != nil {
		t.Fatalf("insert v23 workspace: %v", err)
	}
	if _, err := legacy.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES('h_evidence_legacy', 'ws_evidence_legacy', 'evidence-host', ?)`, baseStamp); err != nil {
		t.Fatalf("insert legacy host: %v", err)
	}
	if _, err := legacy.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES('h_evidence_v23', 'ws_evidence_v23', 'evidence-host', ?)`, baseStamp); err != nil {
		t.Fatalf("insert v23 host: %v", err)
	}
	for i := 0; i < metaCount; i++ {
		stamp := formatTime(base.Add(time.Duration(i) * time.Minute))
		if _, err := legacy.Exec(
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, 'ws_evidence_legacy', 'h_evidence_legacy', ?, ?, '{}')`,
			fmt.Sprintf("snap_ev_legacy_%02d", i), stamp, stamp); err != nil {
			t.Fatalf("insert legacy snapshot %d: %v", i, err)
		}
		if _, err := legacy.Exec(
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, 'ws_evidence_v23', 'h_evidence_v23', ?, ?, '{}')`,
			fmt.Sprintf("snap_ev_v23_%02d", i), stamp, stamp); err != nil {
			t.Fatalf("insert v23 snapshot %d: %v", i, err)
		}
	}
	legacyBefore := measureSQLiteAllocatedBytes(t, legacy)
	for i := 0; i < metaCount; i++ {
		if _, err := legacy.Exec(
			`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, created_ms) VALUES('ws_evidence_legacy', ?, 'h_evidence_legacy', 'epoch', ?, ?)`,
			fmt.Sprintf("snap_ev_legacy_%02d", i), collectorsJSON[i], base.UnixMilli()+int64(i)); err != nil {
			t.Fatalf("insert legacy evidence meta %d: %v", i, err)
		}
	}
	legacyAfter := measureSQLiteAllocatedBytes(t, legacy)
	legacyBytes := legacyAfter - legacyBefore

	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "v23-evidence.db", Open)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_evidence_v23_store"
	mustHost(t, s, ws, hostID, "evidence-host")
	for i := 0; i < metaCount; i++ {
		stamp := formatTime(base.Add(time.Duration(i) * time.Minute))
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES(?, ?, ?, ?, ?, '{}')`,
			fmt.Sprintf("snap_ev_v23_store_%02d", i), ws, hostID, stamp, stamp); err != nil {
			t.Fatalf("insert v23 store snapshot %d: %v", i, err)
		}
	}
	v23Before := measureSQLiteAllocatedBytes(t, s.db)
	for i := 0; i < metaCount; i++ {
		if err := s.SaveSnapshotEvidenceMeta(ctx, models.SnapshotEvidenceMeta{
			WorkspaceID:        ws,
			SnapshotID:         fmt.Sprintf("snap_ev_v23_store_%02d", i),
			HostID:             hostID,
			EvidenceEpoch:      "epoch",
			CollectorsJSON:     collectorsJSON[i],
			CollectedAtPresent: true,
			CreatedMs:          base.UnixMilli() + int64(i),
		}); err != nil {
			t.Fatalf("save v23 evidence meta %d: %v", i, err)
		}
	}
	v23After := measureSQLiteAllocatedBytes(t, s.db)
	v23Bytes := v23After - v23Before

	var storedJSONMax, storedBlobSum, rawLenSum int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(octet_length(collectors_json)), 0), COALESCE(SUM(octet_length(collectors_blob)), 0), COALESCE(SUM(collectors_raw_len), 0)
		 FROM snapshot_evidence_meta WHERE workspace_id = ? AND host_id = ?`, ws, hostID).Scan(&storedJSONMax, &storedBlobSum, &rawLenSum); err != nil {
		t.Fatalf("query stored evidence sizes: %v", err)
	}
	if storedJSONMax > 2 || storedBlobSum <= 0 || rawLenSum == 0 {
		t.Fatalf("v23 evidence storage not encoded: json_max=%d blob_sum=%d raw_sum=%d", storedJSONMax, storedBlobSum, rawLenSum)
	}
	if legacyBytes <= 0 || v23Bytes <= 0 {
		t.Fatalf("invalid measured evidence growth legacy=%d v23=%d", legacyBytes, v23Bytes)
	}
	ratio := float64(legacyBytes) / float64(v23Bytes)
	t.Logf("evidence meta storage allocated bytes: legacy_v22=%d v23=%d reduction=%.2fx for %d rows (raw_json=%d blob=%d)",
		legacyBytes, v23Bytes, ratio, metaCount, rawLenSum, storedBlobSum)
	if ratio < 4 {
		t.Fatalf("evidence meta storage reduction = %.2fx, want >= 4x (legacy=%d v23=%d)", ratio, legacyBytes, v23Bytes)
	}
}

func compareFactsJSONRoundTrip(t *testing.T, want, got models.SnapshotFacts) {
	t.Helper()
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal expected facts: %v", err)
	}
	var expected models.SnapshotFacts
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatalf("unmarshal expected facts: %v", err)
	}
	normalizeFacts(&expected)
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("facts mismatch\n got=%+v\nwant=%+v", got, expected)
	}
}

func TestMigration23UpgradeAndDualFormatCoexistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "upgrade-v22.db")
	raw := openLegacyV22Database(t, path)
	t0 := ts(2026, 5, 1, 10, 0, 0)
	stamp := formatTime(t0)
	for _, wsID := range []string{"ws_legacy", "ws_dest"} {
		if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, wsID, wsID, stamp); err != nil {
			raw.Close()
			t.Fatalf("insert workspace %s: %v", wsID, err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO hosts(id, workspace_id, hostname, created_at) VALUES('h_legacy', 'ws_legacy', 'legacy-host', ?)`, stamp); err != nil {
		raw.Close()
		t.Fatalf("insert legacy host: %v", err)
	}
	legacyFacts := models.SnapshotFacts{
		Host:           models.HostMetadata{Hostname: "legacy-host", OS: "linux", IPs: []string{"10.0.0.10"}},
		SnapshotMode:   models.SnapshotModeFull,
		CollectionMode: models.CollectionModeNodePosture,
		CollectorReports: map[string]models.CollectorReport{
			"ssh": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
		Packages: []models.PackageInfo{
			{Name: "legacy-pkg", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "legacy-c1", ContainerName: "legacy-container", Image: "legacy:1", Name: "legacy-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
		},
	}
	legacyFactsRaw, err := json.Marshal(legacyFacts)
	if err != nil {
		raw.Close()
		t.Fatalf("marshal legacy facts: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES('snap_legacy', 'ws_legacy', 'h_legacy', ?, ?, ?)`,
		stamp, stamp, string(legacyFactsRaw)); err != nil {
		raw.Close()
		t.Fatalf("insert legacy snapshot: %v", err)
	}
	legacyCollectors := `{"ssh":{"Present":true,"Status":"complete","Authoritative":true}}`
	if _, err := raw.Exec(
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, osv_failed, osv_recorded, collected_at_present, created_ms)
		 VALUES('ws_legacy', 'snap_legacy', 'h_legacy', 'legacy-epoch', ?, 0, 0, 1, ?)`,
		legacyCollectors, t0.UnixMilli()); err != nil {
		raw.Close()
		t.Fatalf("insert legacy evidence meta: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close legacy raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open upgraded store: %v", err)
	}
	defer s.Close()

	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	var tableSQL string
	if err := s.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='snapshot_inventory_blocks'`).Scan(&tableSQL); err != nil {
		t.Fatalf("snapshot_inventory_blocks table missing: %v", err)
	}
	if !strings.Contains(tableSQL, "STRICT") {
		t.Fatalf("snapshot_inventory_blocks is not STRICT: %s", tableSQL)
	}
	for _, name := range []string{"idx_snapshot_inventory_blocks_host", "idx_snapshots_pkg_block", "idx_snapshots_container_pkg_block"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&count); err != nil || count != 1 {
			t.Fatalf("index %s count = %d (err=%v), want 1", name, count, err)
		}
	}
	var triggerCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_hosts_sync_inv_blocks_ws'`).Scan(&triggerCount); err != nil || triggerCount != 1 {
		t.Fatalf("trigger count = %d (err=%v), want 1", triggerCount, err)
	}
	for table, wantCols := range map[string][]string{
		"snapshots":              {"facts_encoding", "facts_blob", "facts_raw_len", "facts_sha256", "pkg_block_digest", "container_pkg_block_digest"},
		"snapshot_evidence_meta": {"collectors_encoding", "collectors_blob", "collectors_raw_len", "collectors_sha256"},
	} {
		cols := map[string]bool{}
		rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			t.Fatalf("table_info %s: %v", table, err)
		}
		for rows.Next() {
			var cid, notNull, pk int
			var name, colType string
			var dflt sql.NullString
			if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
				rows.Close()
				t.Fatalf("scan table_info %s: %v", table, err)
			}
			cols[name] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("table_info rows %s: %v", table, err)
		}
		for _, col := range wantCols {
			if !cols[col] {
				t.Fatalf("table %s missing column %s", table, col)
			}
		}
	}
	var forbiddenNames int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','index','trigger') AND (lower(name) LIKE '%log%' OR lower(name) LIKE '%audit%')`).Scan(&forbiddenNames); err != nil {
		t.Fatalf("forbidden schema name check: %v", err)
	}
	if forbiddenNames != 0 {
		t.Fatalf("schema contains %d table/index/trigger names with log/audit", forbiddenNames)
	}

	legacySnap, err := s.GetSnapshot(ctx, "ws_legacy", "snap_legacy")
	if err != nil {
		t.Fatalf("GetSnapshot legacy: %v", err)
	}
	if legacySnap.ID != "snap_legacy" || !legacySnap.CollectedAt.Equal(t0) {
		t.Fatalf("legacy snapshot header = %+v", legacySnap)
	}
	compareFactsJSONRoundTrip(t, legacyFacts, legacySnap.Facts)
	latestLegacy, err := s.GetLatestSnapshot(ctx, "ws_legacy", "h_legacy")
	if err != nil {
		t.Fatalf("GetLatestSnapshot legacy: %v", err)
	}
	compareFactsJSONRoundTrip(t, legacyFacts, latestLegacy.Facts)
	latestMap, err := s.GetLatestSnapshots(ctx, "ws_legacy", []string{"h_legacy"})
	if err != nil || latestMap["h_legacy"] == nil {
		t.Fatalf("GetLatestSnapshots legacy = %+v, err=%v", latestMap, err)
	}
	compareFactsJSONRoundTrip(t, legacyFacts, latestMap["h_legacy"].Facts)
	listed, err := s.ListHostSnapshots(ctx, "ws_legacy", "h_legacy", 10)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListHostSnapshots legacy = %+v, err=%v", listed, err)
	}
	compareFactsJSONRoundTrip(t, legacyFacts, listed[0].Facts)
	legacyMeta, err := s.GetSnapshotEvidenceMeta(ctx, "ws_legacy", "snap_legacy")
	if err != nil {
		t.Fatalf("GetSnapshotEvidenceMeta legacy: %v", err)
	}
	if legacyMeta.CollectorsJSON != legacyCollectors || legacyMeta.EvidenceEpoch != "legacy-epoch" || !legacyMeta.CollectedAtPresent {
		t.Fatalf("legacy evidence meta = %+v", legacyMeta)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin legacy posture tx: %v", err)
	}
	legacyPosture, err := loadSnapshotForPostureTx(ctx, tx, "ws_legacy", "snap_legacy")
	tx.Rollback()
	if err != nil || legacyPosture == nil || legacyPosture.Facts.CollectionMode != models.CollectionModeNodePosture ||
		legacyPosture.Facts.CollectorReports["ssh"].Status != models.CollectorStatusComplete {
		t.Fatalf("legacy posture fallback = %+v, err=%v", legacyPosture, err)
	}
	legacyProj, err := s.GetLatestSnapshotProjections(ctx, "ws_legacy", []string{"h_legacy"}, store.SnapshotProjectionRuntime)
	if err != nil || legacyProj["h_legacy"] == nil || legacyProj["h_legacy"].ID != "snap_legacy" {
		t.Fatalf("legacy projection fallback = %+v, err=%v", legacyProj, err)
	}
	compareFactsJSONRoundTrip(t, legacyFacts, legacyProj["h_legacy"].Facts)

	t1 := ts(2026, 6, 1, 10, 0, 0)
	v23Packages := []models.PackageInfo{
		{Name: "v23-pkg-a", Version: "2.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "v23-pkg-b", Version: "2.1.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	v23ContainerPackages := []models.ContainerPackageInfo{
		{ContainerID: "v23-c1", ContainerName: "v23-container", Image: "v23:1", Name: "v23-np", Version: "3.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	v23Facts := models.SnapshotFacts{
		Host:           models.HostMetadata{Hostname: "legacy-host", OS: "linux", IPs: []string{"10.0.0.10"}},
		SnapshotMode:   models.SnapshotModeFull,
		CollectionMode: models.CollectionModeNodePosture,
		CollectorReports: map[string]models.CollectorReport{
			"tls": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
		Packages:          v23Packages,
		ContainerPackages: v23ContainerPackages,
	}
	v23Collectors := `{"tls":{"Present":true,"Status":"complete","Authoritative":true}}`
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, "ws_legacy",
		models.Host{ID: "h_legacy", Hostname: "legacy-host"},
		models.Snapshot{ID: "snap_v23", CollectedAt: t1, CreatedAt: t1, Facts: v23Facts},
		nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: "ws_legacy", SnapshotID: "snap_v23", HostID: "h_legacy",
			EvidenceEpoch: "epoch-v23", CollectorsJSON: v23Collectors, CollectedAtPresent: true, CreatedMs: t1.UnixMilli(),
		}, false, "", 0); err != nil {
		t.Fatalf("accept v23 snapshot with evidence: %v", err)
	}

	var legacyEncoding, legacyFactsBlobNull int
	if err := s.db.QueryRowContext(ctx,
		`SELECT facts_encoding, facts_blob IS NULL FROM snapshots WHERE workspace_id = 'ws_legacy' AND id = 'snap_legacy'`).
		Scan(&legacyEncoding, &legacyFactsBlobNull); err != nil || legacyEncoding != 0 || legacyFactsBlobNull != 1 {
		t.Fatalf("legacy snapshot encoding = (%d,%d, err=%v), want (0,1)", legacyEncoding, legacyFactsBlobNull, err)
	}
	var v23Encoding int
	var v23FactsJSON string
	var v23RawLen, v23SHALen int
	var v23PkgDigest, v23CPkgDigest string
	if err := s.db.QueryRowContext(ctx,
		`SELECT facts_encoding, facts_json, facts_raw_len, length(facts_sha256), pkg_block_digest, container_pkg_block_digest
		 FROM snapshots WHERE workspace_id = 'ws_legacy' AND id = 'snap_v23'`).
		Scan(&v23Encoding, &v23FactsJSON, &v23RawLen, &v23SHALen, &v23PkgDigest, &v23CPkgDigest); err != nil {
		t.Fatalf("query v23 snapshot row: %v", err)
	}
	if v23Encoding != 1 || v23FactsJSON != "{}" || v23RawLen <= 0 || v23SHALen != 32 || !models.IsValidInventoryDigest(v23PkgDigest) || !models.IsValidInventoryDigest(v23CPkgDigest) {
		t.Fatalf("v23 snapshot row = encoding=%d facts_json=%q raw_len=%d sha_len=%d pkg=%q cpkg=%q",
			v23Encoding, v23FactsJSON, v23RawLen, v23SHALen, v23PkgDigest, v23CPkgDigest)
	}
	if _, err := s.GetSnapshot(ctx, "ws_legacy", "snap_v23"); err != nil {
		t.Fatalf("GetSnapshot v23: %v", err)
	}
	latestV23, err := s.GetLatestSnapshot(ctx, "ws_legacy", "h_legacy")
	if err != nil || latestV23.ID != "snap_v23" {
		t.Fatalf("GetLatestSnapshot v23 = %+v, err=%v", latestV23, err)
	}
	compareFactsJSONRoundTrip(t, v23Facts, latestV23.Facts)
	if !reflect.DeepEqual(latestV23.Facts.Packages, v23Packages) || !reflect.DeepEqual(latestV23.Facts.ContainerPackages, v23ContainerPackages) {
		t.Fatalf("v23 decoded inventory mismatch: packages=%+v container=%+v", latestV23.Facts.Packages, latestV23.Facts.ContainerPackages)
	}
	latestMap, err = s.GetLatestSnapshots(ctx, "ws_legacy", []string{"h_legacy"})
	if err != nil || latestMap["h_legacy"] == nil || latestMap["h_legacy"].ID != "snap_v23" {
		t.Fatalf("GetLatestSnapshots v23 = %+v, err=%v", latestMap, err)
	}
	compareFactsJSONRoundTrip(t, v23Facts, latestMap["h_legacy"].Facts)
	listed, err = s.ListHostSnapshots(ctx, "ws_legacy", "h_legacy", 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListHostSnapshots dual = %+v, err=%v", listed, err)
	}
	if listed[0].ID != "snap_v23" || listed[1].ID != "snap_legacy" {
		t.Fatalf("ListHostSnapshots order = [%s, %s]", listed[0].ID, listed[1].ID)
	}
	compareFactsJSONRoundTrip(t, v23Facts, listed[0].Facts)
	compareFactsJSONRoundTrip(t, legacyFacts, listed[1].Facts)

	v23Meta, err := s.GetSnapshotEvidenceMeta(ctx, "ws_legacy", "snap_v23")
	if err != nil || v23Meta.CollectorsJSON != v23Collectors || v23Meta.EvidenceEpoch != "epoch-v23" || !v23Meta.CollectedAtPresent || v23Meta.CreatedMs != t1.UnixMilli() {
		t.Fatalf("v23 evidence meta = %+v, err=%v", v23Meta, err)
	}
	var legacyEnc, newEnc int
	var newEvidenceJSONLen int
	if err := s.db.QueryRowContext(ctx, `SELECT collectors_encoding FROM snapshot_evidence_meta WHERE workspace_id = 'ws_legacy' AND snapshot_id = 'snap_legacy'`).Scan(&legacyEnc); err != nil || legacyEnc != 0 {
		t.Fatalf("legacy evidence encoding = %d, err=%v, want 0", legacyEnc, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT collectors_encoding, length(collectors_json) FROM snapshot_evidence_meta WHERE workspace_id = 'ws_legacy' AND snapshot_id = 'snap_v23'`).Scan(&newEnc, &newEvidenceJSONLen); err != nil || newEnc != 1 || newEvidenceJSONLen != 2 {
		t.Fatalf("v23 evidence encodings = (%d,%d, err=%v), want (1,2)", newEnc, newEvidenceJSONLen, err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE workspace_id = 'ws_legacy' AND host_id = 'h_legacy'`); err != nil {
		t.Fatalf("delete projection to force fallback: %v", err)
	}
	tx, err = s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin v23 posture tx: %v", err)
	}
	v23Posture, err := loadSnapshotForPostureTx(ctx, tx, "ws_legacy", "snap_v23")
	tx.Rollback()
	if err != nil || v23Posture == nil || v23Posture.Facts.CollectionMode != models.CollectionModeNodePosture ||
		v23Posture.Facts.CollectorReports["tls"].Status != models.CollectorStatusComplete {
		t.Fatalf("v23 posture fallback = %+v, err=%v", v23Posture, err)
	}
	tx, err = s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin legacy posture tx after fallback: %v", err)
	}
	legacyPosture, err = loadSnapshotForPostureTx(ctx, tx, "ws_legacy", "snap_legacy")
	tx.Rollback()
	if err != nil || legacyPosture == nil || legacyPosture.Facts.CollectorReports["ssh"].Status != models.CollectorStatusComplete {
		t.Fatalf("legacy posture after v23 rows = %+v, err=%v", legacyPosture, err)
	}
	v23Proj, err := s.GetLatestSnapshotProjections(ctx, "ws_legacy", []string{"h_legacy"}, store.SnapshotProjectionRuntime)
	if err != nil || v23Proj["h_legacy"] == nil || v23Proj["h_legacy"].ID != "snap_v23" {
		t.Fatalf("v23 projection fallback = %+v, err=%v", v23Proj, err)
	}
	compareFactsJSONRoundTrip(t, v23Facts, v23Proj["h_legacy"].Facts)

	mustHost(t, s, "ws_dest", "h_create", "create-host")
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_create_v23", WorkspaceID: "ws_dest", HostID: "h_create", CollectedAt: t1, CreatedAt: t1,
		Facts: models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "create-host", IPs: []string{"10.0.0.20"}},
			Packages: []models.PackageInfo{{Name: "create-pkg", Version: "9.9.9", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		},
	}); err != nil {
		t.Fatalf("CreateSnapshot v23 after upgrade: %v", err)
	}
	created, err := s.GetSnapshot(ctx, "ws_dest", "snap_create_v23")
	if err != nil || len(created.Facts.Packages) != 1 || created.Facts.Packages[0].Name != "create-pkg" {
		t.Fatalf("created v23 snapshot = %+v, err=%v", created, err)
	}
}

func TestSnapshotStorageFailClosedCodecSecurity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	raw := []byte(`{"host":{"hostname":"codec-host"},"packages":null}`)
	blob, rawLen, sum, err := compressZlibV1(raw)
	if err != nil {
		t.Fatalf("compressZlibV1: %v", err)
	}
	if rawLen != len(raw) || len(sum) != sha256.Size || len(blob) == 0 {
		t.Fatalf("compressZlibV1 result rawLen=%d sumLen=%d blobLen=%d", rawLen, len(sum), len(blob))
	}
	decoded, err := decompressZlibV1(snapshotEncodingZlibV1, blob, rawLen, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("decompressZlibV1 roundtrip = %q, err=%v", decoded, err)
	}

	t.Run("decompression bomb", func(t *testing.T) {
		bombRaw := bytes.Repeat([]byte("a"), maxDecodedDynamicFactsBytes+1)
		bombBlob, _, _, err := compressZlibV1(bombRaw)
		if err != nil {
			t.Fatalf("compress bomb: %v", err)
		}
		if len(bombBlob) > maxEncodedDynamicFactsBytes {
			t.Fatalf("bomb compressed size %d unexpectedly large", len(bombBlob))
		}
		bombSum := sha256.Sum256(bombRaw)
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, bombBlob, maxDecodedDynamicFactsBytes, bombSum[:], maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("bomb decompress error = %v, want declared length rejection", err)
		}
	})

	t.Run("raw length mismatch", func(t *testing.T) {
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, rawLen-1, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil {
			t.Fatal("raw_len too small unexpectedly accepted")
		}
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, rawLen+1, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil {
			t.Fatal("raw_len too large unexpectedly accepted")
		}
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, 0, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil {
			t.Fatal("raw_len zero unexpectedly accepted")
		}
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, maxDecodedDynamicFactsBytes+1, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil {
			t.Fatal("raw_len over cap unexpectedly accepted")
		}
	})

	t.Run("sha mismatch", func(t *testing.T) {
		wrong := make([]byte, sha256.Size)
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, rawLen, wrong, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil || !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("sha mismatch error = %v", err)
		}
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, blob, rawLen, sum[:len(sum)-1], maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil {
			t.Fatal("short sha unexpectedly accepted")
		}
	})

	t.Run("unknown codec and encoding", func(t *testing.T) {
		if _, err := decompressZlibV1(2, blob, rawLen, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil || !strings.Contains(err.Error(), "codec") {
			t.Fatalf("unknown codec error = %v", err)
		}
		if _, err := decodeDynamicFactsV1(2, blob, int64(rawLen), sum, "", ""); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("unknown facts encoding error = %v", err)
		}
		if _, err := decodeSnapshotFactsFromBlocks(storedSnapshotFields{factsEncoding: 2}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("unknown snapshot encoding error = %v", err)
		}
		if _, err := decodeEvidenceCollectors(2, "{}", blob, rawLen, sum); err == nil || !strings.Contains(err.Error(), "collectors_encoding") {
			t.Fatalf("unknown collectors encoding error = %v", err)
		}
		if _, err := decodeInventoryBlockRaw(strings.Repeat("0", 64), storedInventoryBlock{codec: 2, rawLen: int64(rawLen), blob: blob}); err == nil || !strings.Contains(err.Error(), "codec") {
			t.Fatalf("inventory block unknown codec error = %v", err)
		}
	})

	t.Run("trailing bytes and concatenated stream", func(t *testing.T) {
		trailing := append(append([]byte(nil), blob...), 0x00)
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, trailing, rawLen, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("trailing bytes error = %v", err)
		}
		other := []byte(`{"host":{"hostname":"other"}}`)
		otherBlob, otherRawLen, otherSum, err := compressZlibV1(other)
		if err != nil {
			t.Fatalf("compress second stream: %v", err)
		}
		_ = otherRawLen
		_ = otherSum
		concatenated := append(append([]byte(nil), blob...), otherBlob...)
		if _, err := decompressZlibV1(snapshotEncodingZlibV1, concatenated, rawLen, sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("concatenated stream error = %v", err)
		}
	})

	t.Run("aggregate size overflow guard", func(t *testing.T) {
		if err := validateAggregateDecodedSize(1024, 2048); err != nil {
			t.Fatalf("valid aggregate rejected: %v", err)
		}
		if err := validateAggregateDecodedSize(maxReconstructedSnapshotBytes, 1); err == nil {
			t.Fatal("aggregate over cap unexpectedly accepted")
		}
		if err := validateAggregateDecodedSize(int(^uint(0) >> 1)); err == nil {
			t.Fatal("max int aggregate unexpectedly accepted")
		}
		if err := validateAggregateDecodedSize(-1); err == nil {
			t.Fatal("negative aggregate unexpectedly accepted")
		}
	})

	t.Run("database fail closed", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		mustHost(t, s, ws, "h_failclosed", "failclosed-host")
		pkgs := []models.PackageInfo{{Name: "failclosed-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
		meta := &models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_failclosed", HostID: "h_failclosed",
			EvidenceEpoch: "epoch", CollectorsJSON: `{"ssh":{"Present":true}}`, CollectedAtPresent: true,
		}
		if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: "h_failclosed", Hostname: "failclosed-host"},
			models.Snapshot{ID: "snap_failclosed", Facts: models.SnapshotFacts{Packages: pkgs}}, nil, nil, meta, false, "", 0); err != nil {
			t.Fatalf("accept snapshot: %v", err)
		}
		_, digest, err := models.CanonicalPackagesJSON(pkgs)
		if err != nil {
			t.Fatalf("digest packages: %v", err)
		}
		if got, err := s.GetSnapshotInventoryPackages(ctx, ws, "h_failclosed", digest); err != nil || len(got) != 1 || got[0].Name != "failclosed-pkg" {
			t.Fatalf("GetSnapshotInventoryPackages initial = %+v, err=%v", got, err)
		}

		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 9 WHERE workspace_id = ? AND id = 'snap_failclosed'`, ws); err != nil {
			t.Fatalf("set unknown encoding: %v", err)
		}
		if _, err := s.GetSnapshot(ctx, ws, "snap_failclosed"); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("GetSnapshot unknown encoding error = %v", err)
		}
		if _, err := s.GetLatestSnapshot(ctx, ws, "h_failclosed"); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("GetLatestSnapshot unknown encoding error = %v", err)
		}
		if _, err := s.GetLatestSnapshots(ctx, ws, []string{"h_failclosed"}); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("GetLatestSnapshots unknown encoding error = %v", err)
		}
		if _, err := s.ListHostSnapshots(ctx, ws, "h_failclosed", 10); err == nil || !strings.Contains(err.Error(), "encoding") {
			t.Fatalf("ListHostSnapshots unknown encoding error = %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 1 WHERE workspace_id = ? AND id = 'snap_failclosed'`, ws); err != nil {
			t.Fatalf("restore encoding: %v", err)
		}

		if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_inventory_blocks SET codec = 7 WHERE workspace_id = ? AND host_id = 'h_failclosed' AND digest = ?`, ws, digest); err == nil || !strings.Contains(strings.ToLower(err.Error()), "check constraint") {
			t.Fatalf("unknown codec write error = %v, want CHECK constraint failure", err)
		}

		if _, err := s.db.ExecContext(ctx, `DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = 'h_failclosed' AND digest = ?`, ws, digest); err != nil {
			t.Fatalf("delete block: %v", err)
		}
		if snap, err := s.GetSnapshot(ctx, ws, "snap_failclosed"); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("GetSnapshot missing block = %+v, err=%v, want missing error", snap, err)
		}
		if _, err := s.GetLatestSnapshot(ctx, ws, "h_failclosed"); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("GetLatestSnapshot missing block error = %v", err)
		}
		if _, err := s.GetLatestSnapshots(ctx, ws, []string{"h_failclosed"}); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("GetLatestSnapshots missing block error = %v", err)
		}
		if _, err := s.ListHostSnapshots(ctx, ws, "h_failclosed", 10); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("ListHostSnapshots missing block error = %v", err)
		}
		if _, err := s.GetSnapshotInventoryPackages(ctx, ws, "h_failclosed", digest); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetSnapshotInventoryPackages missing block error = %v, want ErrNotFound", err)
		}
	})

	t.Run("corrupt dynamic facts blob", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		mustHost(t, s, ws, "h_corrupt_facts", "corrupt-facts")
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: "snap_corrupt_facts", WorkspaceID: ws, HostID: "h_corrupt_facts",
			Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: "corrupt-facts"}},
		}); err != nil {
			t.Fatalf("CreateSnapshot: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_blob = X'00' WHERE workspace_id = ? AND id = 'snap_corrupt_facts'`, ws); err != nil {
			t.Fatalf("corrupt facts blob: %v", err)
		}
		if _, err := s.GetSnapshot(ctx, ws, "snap_corrupt_facts"); err == nil {
			t.Fatal("corrupt facts_blob unexpectedly decoded")
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE workspace_id = ? AND host_id = 'h_corrupt_facts'`, ws); err != nil {
			t.Fatalf("delete projection: %v", err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin posture tx: %v", err)
		}
		defer tx.Rollback()
		if _, err := loadSnapshotForPostureTx(ctx, tx, ws, "snap_corrupt_facts"); err == nil {
			t.Fatal("loadSnapshotForPostureTx corrupt facts_blob unexpectedly succeeded")
		}
	})
}

func TestEvidenceMetaPreservesCollectorObservationFields(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_meta_fields"
	mustHost(t, s, ws, hostID, "meta-fields-host")
	t0 := ts(2026, 9, 3, 10, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{ID: "snap_meta_fields", WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0}); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	trueVal := true
	falseVal := false
	wantCollectors := map[string]cases.CollectorObservation{
		"ssh": {
			Present:              true,
			Status:               models.CollectorStatusComplete,
			Authoritative:        true,
			StartedAt:            t0.Add(time.Second),
			CollectedAt:          t0.Add(2 * time.Second),
			CoverageVersion:      4,
			CarriedForward:       true,
			Error:                "partial include readability",
			SSHIncludesReadable:  &falseVal,
			SSHUnresolvedMatch:   true,
			SSHEffectiveObserved: true,
		},
		"ports": {
			Present:               true,
			Status:                models.CollectorStatusPartial,
			Authoritative:         false,
			StartedAt:             t0.Add(3 * time.Second),
			CollectedAt:           t0.Add(4 * time.Second),
			CoverageVersion:       1,
			Truncated:             true,
			PortsCompleteFamilies: &falseVal,
			PortNamespaceCoverage: &trueVal,
		},
		"tls": {
			Present:          true,
			Status:           models.CollectorStatusUnavailable,
			Authoritative:    false,
			StartedAt:        t0.Add(5 * time.Second),
			CollectedAt:      t0.Add(6 * time.Second),
			CoverageVersion:  2,
			Error:            "timeout",
			TLSTrustComplete: nil,
			TLSTrustValidated: map[string]bool{
				"api.example.com:443":   true,
				"admin.example.com:443": false,
			},
		},
		"packages": {
			Present:               true,
			Status:                models.CollectorStatusComplete,
			Authoritative:         true,
			StartedAt:             t0.Add(7 * time.Second),
			CollectedAt:           t0.Add(8 * time.Second),
			CoverageVersion:       5,
			SSHIncludesReadable:   nil,
			PortsCompleteFamilies: nil,
			TLSTrustComplete:      nil,
		},
	}
	rawCollectors, err := json.Marshal(wantCollectors)
	if err != nil {
		t.Fatalf("marshal collectors: %v", err)
	}
	collectorsJSON := string(rawCollectors)
	if err := s.SaveSnapshotEvidenceMeta(ctx, models.SnapshotEvidenceMeta{
		WorkspaceID:        ws,
		SnapshotID:         "snap_meta_fields",
		HostID:             hostID,
		EvidenceEpoch:      "epoch-meta-fields",
		CollectorsJSON:     collectorsJSON,
		OSVFailed:          true,
		OSVOutcomeRecorded: true,
		CollectedAtPresent: true,
		CreatedMs:          t0.UnixMilli(),
	}); err != nil {
		t.Fatalf("SaveSnapshotEvidenceMeta: %v", err)
	}
	meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_fields")
	if err != nil {
		t.Fatalf("GetSnapshotEvidenceMeta: %v", err)
	}
	if meta.WorkspaceID != ws || meta.SnapshotID != "snap_meta_fields" || meta.HostID != hostID ||
		meta.EvidenceEpoch != "epoch-meta-fields" || !meta.OSVFailed || !meta.OSVOutcomeRecorded ||
		!meta.CollectedAtPresent || meta.CreatedMs != t0.UnixMilli() {
		t.Fatalf("meta scalar fields mismatch: %+v", meta)
	}
	if meta.CollectorsJSON != collectorsJSON {
		t.Fatalf("collectors json changed:\n got=%s\nwant=%s", meta.CollectorsJSON, collectorsJSON)
	}
	var gotCollectors map[string]cases.CollectorObservation
	if err := json.Unmarshal([]byte(meta.CollectorsJSON), &gotCollectors); err != nil {
		t.Fatalf("unmarshal decoded collectors: %v", err)
	}
	if !reflect.DeepEqual(gotCollectors, wantCollectors) {
		t.Fatalf("collector observations mismatch:\n got=%+v\nwant=%+v", gotCollectors, wantCollectors)
	}
	ssh := gotCollectors["ssh"]
	if ssh.SSHIncludesReadable == nil || *ssh.SSHIncludesReadable || !ssh.SSHEffectiveObserved || !ssh.SSHUnresolvedMatch || !ssh.CarriedForward || !ssh.Authoritative {
		t.Fatalf("ssh observation fields mismatch: %+v", ssh)
	}
	ports := gotCollectors["ports"]
	if ports.PortsCompleteFamilies == nil || *ports.PortsCompleteFamilies || ports.PortNamespaceCoverage == nil || !*ports.PortNamespaceCoverage || !ports.Truncated || ports.Authoritative {
		t.Fatalf("ports observation fields mismatch: %+v", ports)
	}
	tls := gotCollectors["tls"]
	if tls.TLSTrustComplete != nil || !reflect.DeepEqual(tls.TLSTrustValidated, map[string]bool{"api.example.com:443": true, "admin.example.com:443": false}) || tls.Error != "timeout" {
		t.Fatalf("tls observation fields mismatch: %+v", tls)
	}
	packages := gotCollectors["packages"]
	if packages.SSHIncludesReadable != nil || packages.PortsCompleteFamilies != nil || packages.PortNamespaceCoverage != nil || packages.TLSTrustComplete != nil {
		t.Fatalf("packages nil pointer fields did not round-trip as nil: %+v", packages)
	}
	for name, want := range wantCollectors {
		got := gotCollectors[name]
		if !got.StartedAt.Equal(want.StartedAt) || !got.CollectedAt.Equal(want.CollectedAt) {
			t.Fatalf("%s timestamps mismatch: got (%s,%s) want (%s,%s)", name, got.StartedAt, got.CollectedAt, want.StartedAt, want.CollectedAt)
		}
	}

	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "meta-fields-host"},
		models.Snapshot{ID: "snap_meta_fields_accept", CollectedAt: t0, CreatedAt: t0},
		nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_meta_fields_accept", HostID: hostID,
			EvidenceEpoch: "epoch-accept", CollectorsJSON: collectorsJSON, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("AcceptSnapshotWithEvidenceAtomic: %v", err)
	}
	acceptedMeta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_fields_accept")
	if err != nil || acceptedMeta.CollectorsJSON != collectorsJSON || acceptedMeta.EvidenceEpoch != "epoch-accept" {
		t.Fatalf("accepted evidence meta = %+v, err=%v", acceptedMeta, err)
	}
}

func TestEvidenceMetaCorruptBlobFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_meta_corrupt"
	mustHost(t, s, ws, hostID, "meta-corrupt-host")
	t0 := ts(2026, 9, 4, 10, 0, 0)
	validCollectors := `{"ssh":{"Present":true,"Status":"complete"}}`

	makeRow := func(id string) {
		t.Helper()
		if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "meta-corrupt-host"},
			models.Snapshot{ID: id, CollectedAt: t0, CreatedAt: t0}, nil, nil,
			&models.SnapshotEvidenceMeta{
				WorkspaceID: ws, SnapshotID: id, HostID: hostID,
				EvidenceEpoch: "epoch", CollectorsJSON: validCollectors, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
			}, false, "", 0); err != nil {
			t.Fatalf("seed evidence row %s: %v", id, err)
		}
	}
	makeRow("snap_meta_corrupt_blob")
	makeRow("snap_meta_corrupt_sha")
	makeRow("snap_meta_trailing")
	makeRow("snap_meta_bad_encoding")

	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_blob = X'000102' WHERE workspace_id = ? AND snapshot_id = 'snap_meta_corrupt_blob'`, ws); err != nil {
		t.Fatalf("corrupt collectors_blob: %v", err)
	}
	if meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_corrupt_blob"); err == nil {
		t.Fatalf("corrupt collectors_blob unexpectedly returned %+v", meta)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_sha256 = zeroblob(32) WHERE workspace_id = ? AND snapshot_id = 'snap_meta_corrupt_sha'`, ws); err != nil {
		t.Fatalf("corrupt collectors_sha256: %v", err)
	}
	if meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_corrupt_sha"); err == nil {
		t.Fatalf("collectors_sha256 mismatch unexpectedly returned %+v", meta)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_blob = CAST(collectors_blob || X'00' AS BLOB) WHERE workspace_id = ? AND snapshot_id = 'snap_meta_trailing'`, ws); err != nil {
		t.Fatalf("append trailing byte to collectors_blob: %v", err)
	}
	if meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_trailing"); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing collectors_blob = %+v, err=%v, want trailing bytes error", meta, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_encoding = 6 WHERE workspace_id = ? AND snapshot_id = 'snap_meta_bad_encoding'`, ws); err != nil {
		t.Fatalf("set unknown collectors encoding: %v", err)
	}
	if meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, "snap_meta_bad_encoding"); err == nil || !strings.Contains(err.Error(), "collectors_encoding") {
		t.Fatalf("unknown collectors encoding = %+v, err=%v", meta, err)
	}
}

func TestInventoryBlockTenantAndHostIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const wsA = models.DefaultWorkspaceID
	const wsB = "ws_inventory_iso_b"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsB, Name: "Isolation B"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	mustHost(t, s, wsA, "h_iso_a1", "iso-a1")
	mustHost(t, s, wsA, "h_iso_a2", "iso-a2")
	mustHost(t, s, wsB, "h_iso_b1", "iso-b1")

	pkgsA1 := []models.PackageInfo{
		{Name: "iso-a1-pkg1", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "iso-a1-pkg2", Version: "1.1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	cpkgsA1 := []models.ContainerPackageInfo{
		{ContainerID: "iso-c1", ContainerName: "iso-container", Image: "iso:1", Name: "iso-cpkg", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	pkgsA2 := []models.PackageInfo{
		{Name: "iso-a2-pkg", Version: "2.0.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	cpkgsA2 := []models.ContainerPackageInfo{
		{ContainerID: "iso-c2", ContainerName: "iso-container-2", Image: "iso:2", Name: "iso-cpkg2", Version: "2.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	_, digestA1, err := models.CanonicalPackagesJSON(pkgsA1)
	if err != nil {
		t.Fatalf("digest A1: %v", err)
	}
	_, cdigestA1, err := models.CanonicalContainerPackagesJSON(cpkgsA1)
	if err != nil {
		t.Fatalf("digest cA1: %v", err)
	}
	_, digestA2, err := models.CanonicalPackagesJSON(pkgsA2)
	if err != nil {
		t.Fatalf("digest A2: %v", err)
	}
	_, cdigestA2, err := models.CanonicalContainerPackagesJSON(cpkgsA2)
	if err != nil {
		t.Fatalf("digest cA2: %v", err)
	}

	t0 := ts(2026, 9, 5, 10, 0, 0)
	accept := func(ws, hostID string, pkg []models.PackageInfo, cpkg []models.ContainerPackageInfo) {
		t.Helper()
		if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostID},
			models.Snapshot{ID: "snap_" + hostID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
				Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}, Packages: pkg, ContainerPackages: cpkg}},
			nil, nil, false, "", 0); err != nil {
			t.Fatalf("accept snapshot %s: %v", hostID, err)
		}
	}
	accept(wsA, "h_iso_a1", pkgsA1, cpkgsA1)
	accept(wsA, "h_iso_a2", pkgsA2, cpkgsA2)
	accept(wsB, "h_iso_b1", pkgsA1, cpkgsA1)

	if got, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a1", digestA1); err != nil || !reflect.DeepEqual(got, pkgsA1) {
		t.Fatalf("GetSnapshotInventoryPackages wsA/hA1 = %+v, err=%v", got, err)
	}
	if got, err := s.GetSnapshotInventoryContainerPackages(ctx, wsA, "h_iso_a1", cdigestA1); err != nil || !reflect.DeepEqual(got, cpkgsA1) {
		t.Fatalf("GetSnapshotInventoryContainerPackages wsA/hA1 = %+v, err=%v", got, err)
	}
	if got, err := s.GetSnapshotInventoryPackages(ctx, wsB, "h_iso_b1", digestA1); err != nil || !reflect.DeepEqual(got, pkgsA1) {
		t.Fatalf("same digest in wsB/hB1 = %+v, err=%v", got, err)
	}
	for _, tc := range []struct {
		name, ws, host, digest string
	}{
		{"cross workspace host lookup", wsB, "h_iso_a1", digestA1},
		{"cross workspace host lookup container", wsB, "h_iso_a1", cdigestA1},
		{"other workspace host", wsA, "h_iso_b1", digestA1},
		{"other host same workspace", wsA, "h_iso_a2", digestA1},
		{"missing workspace", "ws_missing", "h_iso_a1", digestA1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if strings.Contains(tc.name, "container") {
				_, err = s.GetSnapshotInventoryContainerPackages(ctx, tc.ws, tc.host, tc.digest)
			} else {
				_, err = s.GetSnapshotInventoryPackages(ctx, tc.ws, tc.host, tc.digest)
			}
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("lookup error = %v, want ErrNotFound", err)
			}
		})
	}
	for _, badDigest := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("g", 64), strings.Repeat("f", 64)} {
		if _, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a1", badDigest); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("bad packages digest %q error = %v, want ErrNotFound", badDigest, err)
		}
		if _, err := s.GetSnapshotInventoryContainerPackages(ctx, wsA, "h_iso_a1", badDigest); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("bad container digest %q error = %v, want ErrNotFound", badDigest, err)
		}
	}
	if _, err := s.GetSnapshotInventoryContainerPackages(ctx, wsA, "h_iso_a1", digestA1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("packages digest as container lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a1", cdigestA1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("container digest as packages lookup error = %v, want ErrNotFound", err)
	}
	if got, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a2", digestA2); err != nil || !reflect.DeepEqual(got, pkgsA2) {
		t.Fatalf("GetSnapshotInventoryPackages wsA/hA2 = %+v, err=%v", got, err)
	}
	if got, err := s.GetSnapshotInventoryContainerPackages(ctx, wsA, "h_iso_a2", cdigestA2); err != nil || !reflect.DeepEqual(got, cpkgsA2) {
		t.Fatalf("GetSnapshotInventoryContainerPackages wsA/hA2 = %+v, err=%v", got, err)
	}
	mutated, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a1", digestA1)
	if err != nil {
		t.Fatalf("reload isolated packages: %v", err)
	}
	mutated[0].Name = "mutated-by-caller"
	again, err := s.GetSnapshotInventoryPackages(ctx, wsA, "h_iso_a1", digestA1)
	if err != nil || again[0].Name != "iso-a1-pkg1" {
		t.Fatalf("caller mutation aliased stored block: %+v, err=%v", again, err)
	}
}

func TestInventoryBlockMoveHostLifecycleAndEvidenceInvalidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const wsSrc = models.DefaultWorkspaceID
	const wsDst = "ws_inventory_move_dst"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsDst, Name: "Move Dest"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	const hostID = "h_inventory_move"
	mustHost(t, s, wsSrc, hostID, "inventory-move-host")
	pkgs := []models.PackageInfo{
		{Name: "move-pkg-a", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "move-pkg-b", Version: "1.2.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	cpkgs := []models.ContainerPackageInfo{
		{ContainerID: "move-c1", ContainerName: "move-container", Image: "move:1", Name: "move-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	_, digest, err := models.CanonicalPackagesJSON(pkgs)
	if err != nil {
		t.Fatalf("digest packages: %v", err)
	}
	_, cdigest, err := models.CanonicalContainerPackagesJSON(cpkgs)
	if err != nil {
		t.Fatalf("digest container packages: %v", err)
	}
	t0 := ts(2026, 9, 6, 10, 0, 0)
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, wsSrc, models.Host{ID: hostID, Hostname: "inventory-move-host"},
		models.Snapshot{ID: "snap_move", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "inventory-move-host"}, Packages: pkgs, ContainerPackages: cpkgs,
		}}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: wsSrc, SnapshotID: "snap_move", HostID: hostID,
			EvidenceEpoch: "epoch-before", CollectorsJSON: `{"ssh":{"Present":true}}`, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot: %v", err)
	}
	hostBefore, err := s.GetHost(ctx, wsSrc, hostID)
	if err != nil {
		t.Fatalf("GetHost before move: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET evidence_epoch = 'epoch-before', verification_snapshot_id = 'snap_move', verification_case_gen = 9, case_generation = 4, case_pending = 0
		 WHERE workspace_id = ? AND id = ?`, wsSrc, hostID); err != nil {
		t.Fatalf("set host evidence state: %v", err)
	}
	var blockCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, wsSrc, hostID).Scan(&blockCount); err != nil || blockCount != 2 {
		t.Fatalf("source blocks before move = %d, err=%v, want 2", blockCount, err)
	}
	if _, err := s.GetSnapshotInventoryPackages(ctx, wsSrc, hostID, digest); err != nil {
		t.Fatalf("source inventory before move: %v", err)
	}

	if err := s.MoveHost(ctx, wsSrc, wsDst, hostID); err != nil {
		t.Fatalf("MoveHost: %v", err)
	}
	var movedWS, evidenceEpoch, verificationSnapshotID string
	var movedRev, caseGeneration, verificationCaseGen, casePending int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT workspace_id, revision, case_generation, case_pending, verification_snapshot_id, verification_case_gen, evidence_epoch
		 FROM hosts WHERE id = ?`, hostID).Scan(&movedWS, &movedRev, &caseGeneration, &casePending, &verificationSnapshotID, &verificationCaseGen, &evidenceEpoch); err != nil {
		t.Fatalf("query moved host: %v", err)
	}
	if movedWS != wsDst || movedRev != hostBefore.Revision+1 || caseGeneration != 5 || casePending != 1 ||
		verificationSnapshotID != "" || verificationCaseGen != 0 || evidenceEpoch != "" {
		t.Fatalf("moved host state = ws=%q rev=%d case_gen=%d pending=%d ver_snap=%q ver_gen=%d epoch=%q",
			movedWS, movedRev, caseGeneration, casePending, verificationSnapshotID, verificationCaseGen, evidenceEpoch)
	}
	var srcBlocks, dstBlocks int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, wsSrc, hostID).Scan(&srcBlocks); err != nil {
		t.Fatalf("count source blocks: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, wsDst, hostID).Scan(&dstBlocks); err != nil {
		t.Fatalf("count dest blocks: %v", err)
	}
	if srcBlocks != 0 || dstBlocks != 2 {
		t.Fatalf("blocks after move src=%d dst=%d, want 0 and 2", srcBlocks, dstBlocks)
	}
	if _, err := s.GetSnapshot(ctx, wsSrc, "snap_move"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source GetSnapshot after move = %v, want ErrNotFound", err)
	}
	if _, err := s.GetLatestSnapshot(ctx, wsSrc, hostID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source GetLatestSnapshot after move = %v, want ErrNotFound", err)
	}
	if snaps, err := s.ListHostSnapshots(ctx, wsSrc, hostID, 10); err != nil || len(snaps) != 0 {
		t.Fatalf("source ListHostSnapshots after move = %+v, err=%v", snaps, err)
	}
	if _, err := s.GetSnapshotInventoryPackages(ctx, wsSrc, hostID, digest); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source inventory lookup after move = %v, want ErrNotFound", err)
	}
	movedSnap, err := s.GetSnapshot(ctx, wsDst, "snap_move")
	if err != nil {
		t.Fatalf("destination GetSnapshot: %v", err)
	}
	if !reflect.DeepEqual(movedSnap.Facts.Packages, pkgs) || !reflect.DeepEqual(movedSnap.Facts.ContainerPackages, cpkgs) {
		t.Fatalf("destination snapshot inventory mismatch: packages=%+v container=%+v", movedSnap.Facts.Packages, movedSnap.Facts.ContainerPackages)
	}
	latestMoved, err := s.GetLatestSnapshot(ctx, wsDst, hostID)
	if err != nil || latestMoved.ID != "snap_move" || !reflect.DeepEqual(latestMoved.Facts.Packages, pkgs) {
		t.Fatalf("destination GetLatestSnapshot = %+v, err=%v", latestMoved, err)
	}
	listedMoved, err := s.ListHostSnapshots(ctx, wsDst, hostID, 10)
	if err != nil || len(listedMoved) != 1 || !reflect.DeepEqual(listedMoved[0].Facts.ContainerPackages, cpkgs) {
		t.Fatalf("destination ListHostSnapshots = %+v, err=%v", listedMoved, err)
	}
	if got, err := s.GetSnapshotInventoryPackages(ctx, wsDst, hostID, digest); err != nil || !reflect.DeepEqual(got, pkgs) {
		t.Fatalf("destination inventory packages = %+v, err=%v", got, err)
	}
	if got, err := s.GetSnapshotInventoryContainerPackages(ctx, wsDst, hostID, cdigest); err != nil || !reflect.DeepEqual(got, cpkgs) {
		t.Fatalf("destination inventory container packages = %+v, err=%v", got, err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, wsSrc, "snap_move"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("source evidence meta after move = %v, want ErrNotFound", err)
	}
	movedMeta, err := s.GetSnapshotEvidenceMeta(ctx, wsDst, "snap_move")
	if err != nil || movedMeta.EvidenceEpoch != "epoch-before" || movedMeta.CollectorsJSON != `{"ssh":{"Present":true}}` {
		t.Fatalf("destination evidence meta = %+v, err=%v", movedMeta, err)
	}
}

func TestInventoryBlockPruneGC(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := ts(2026, 12, 1, 12, 0, 0)
	oldA := now.AddDate(0, 0, -30)
	oldB := now.AddDate(0, 0, -20)
	oldC := now.AddDate(0, 0, -15)
	recent := now.Add(-time.Hour)

	pUnique := []models.PackageInfo{{Name: "unique-old-pkg", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	pShared := []models.PackageInfo{{Name: "shared-latest-pkg", Version: "2.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	pJob := []models.PackageInfo{{Name: "job-pinned-pkg", Version: "3.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	pRunning := []models.PackageInfo{{Name: "running-pinned-pkg", Version: "6.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	pOldLatest := []models.PackageInfo{{Name: "old-latest-pkg", Version: "4.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	pRecent := []models.PackageInfo{{Name: "recent-pkg", Version: "5.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpUnique := []models.ContainerPackageInfo{{ContainerID: "prune-c1", ContainerName: "prune-container", Image: "prune:1", Name: "prune-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	cpLatest := []models.ContainerPackageInfo{{ContainerID: "prune-c2", ContainerName: "prune-container-2", Image: "prune:2", Name: "prune-np-latest", Version: "2.0", Ecosystem: "Alpine", Manager: "apk"}}

	digestOf := func(p []models.PackageInfo) string {
		t.Helper()
		_, digest, err := models.CanonicalPackagesJSON(p)
		if err != nil {
			t.Fatalf("digest packages: %v", err)
		}
		return digest
	}
	containerDigestOf := func(p []models.ContainerPackageInfo) string {
		t.Helper()
		_, digest, err := models.CanonicalContainerPackagesJSON(p)
		if err != nil {
			t.Fatalf("digest container packages: %v", err)
		}
		return digest
	}
	uniqueDigest := digestOf(pUnique)
	sharedDigest := digestOf(pShared)
	jobDigest := digestOf(pJob)
	runningDigest := digestOf(pRunning)
	oldLatestDigest := digestOf(pOldLatest)
	cpUniqueDigest := containerDigestOf(cpUnique)

	accept := func(hostID, snapID string, at time.Time, pkgs []models.PackageInfo, cpkgs []models.ContainerPackageInfo) {
		t.Helper()
		if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: hostID},
			models.Snapshot{ID: snapID, CollectedAt: at, CreatedAt: at, Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: hostID}, Packages: pkgs, ContainerPackages: cpkgs,
			}}, nil, nil, false, "", 0); err != nil {
			t.Fatalf("accept snapshot %s/%s: %v", hostID, snapID, err)
		}
	}

	const mainHost = "h_prune_main"
	mustHost(t, s, ws, mainHost, mainHost)
	accept(mainHost, "snap_old_a", oldA, pUnique, cpUnique)
	accept(mainHost, "snap_old_b", oldB, pUnique, nil)
	accept(mainHost, "snap_old_c", oldC, pShared, nil)
	accept(mainHost, "snap_latest", recent, pShared, cpLatest)

	const jobHost = "h_prune_job"
	mustHost(t, s, ws, jobHost, jobHost)
	accept(jobHost, "snap_job_old", now.AddDate(0, 0, -25), pJob, nil)
	accept(jobHost, "snap_job_recent", recent, pRecent, nil)
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at)
		 VALUES('job_prune_pin', ?, ?, 'snap_job_old', 1, 'pending', 0, 3, NULL, '', '', ?, ?)`,
		ws, jobHost, formatTime(recent), formatTime(recent)); err != nil {
		t.Fatalf("insert pending analysis job: %v", err)
	}

	const runningHost = "h_prune_running"
	mustHost(t, s, ws, runningHost, runningHost)
	accept(runningHost, "snap_running_old", now.AddDate(0, 0, -22), pRunning, nil)
	accept(runningHost, "snap_running_recent", recent, pRecent, nil)
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at)
		 VALUES('job_prune_running', ?, ?, 'snap_running_old', 1, 'running', 1, 3, ?, '', '', ?, ?)`,
		ws, runningHost, formatTime(now.Add(time.Hour)), formatTime(recent), formatTime(recent)); err != nil {
		t.Fatalf("insert running analysis job: %v", err)
	}

	const oldLatestHost = "h_prune_oldlatest"
	mustHost(t, s, ws, oldLatestHost, oldLatestHost)
	accept(oldLatestHost, "snap_protected_latest", oldA, pOldLatest, nil)
	accept(oldLatestHost, "snap_newer_not_latest", recent, pRecent, nil)
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET latest_snapshot_id = 'snap_protected_latest' WHERE workspace_id = ? AND id = ?`, ws, oldLatestHost); err != nil {
		t.Fatalf("pin old latest snapshot: %v", err)
	}

	var factsJSONLen, factsBlobLen, estimatedLen int
	if err := s.db.QueryRowContext(ctx,
		`SELECT octet_length(facts_json), COALESCE(octet_length(facts_blob), 0), octet_length(facts_json) + COALESCE(octet_length(facts_blob), 0)
		 FROM snapshots WHERE workspace_id = ? AND id = 'snap_old_b'`, ws).Scan(&factsJSONLen, &factsBlobLen, &estimatedLen); err != nil {
		t.Fatalf("query v23 prune size inputs: %v", err)
	}
	if factsBlobLen <= 0 || estimatedLen != factsJSONLen+factsBlobLen || estimatedLen <= factsJSONLen {
		t.Fatalf("v23 prune estimate = %d (json=%d blob=%d), want sum including facts_blob", estimatedLen, factsJSONLen, factsBlobLen)
	}

	s.snapshotPruneByteBudget.Store(1)
	pruned, err := s.PruneExpiredHistory(ctx, 7, now)
	if err != nil {
		t.Fatalf("PruneExpiredHistory: %v", err)
	}
	if pruned != 3 {
		t.Fatalf("pruned = %d, want 3", pruned)
	}
	for _, id := range []string{"snap_old_a", "snap_old_b", "snap_old_c"} {
		if _, err := s.GetSnapshot(ctx, ws, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("pruned snapshot %s error = %v, want ErrNotFound", id, err)
		}
	}
	latestSnap, err := s.GetSnapshot(ctx, ws, "snap_latest")
	if err != nil || !reflect.DeepEqual(latestSnap.Facts.Packages, pShared) || !reflect.DeepEqual(latestSnap.Facts.ContainerPackages, cpLatest) {
		t.Fatalf("latest snapshot after prune = %+v, err=%v", latestSnap, err)
	}
	jobSnap, err := s.GetSnapshot(ctx, ws, "snap_job_old")
	if err != nil || !reflect.DeepEqual(jobSnap.Facts.Packages, pJob) {
		t.Fatalf("job-pinned snapshot after prune = %+v, err=%v", jobSnap, err)
	}
	protectedSnap, err := s.GetSnapshot(ctx, ws, "snap_protected_latest")
	if err != nil || !reflect.DeepEqual(protectedSnap.Facts.Packages, pOldLatest) {
		t.Fatalf("latest-pinned old snapshot after prune = %+v, err=%v", protectedSnap, err)
	}

	blockExists := func(hostID, kind, digest string) bool {
		t.Helper()
		var count int
		if err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
			ws, hostID, kind, digest).Scan(&count); err != nil {
			t.Fatalf("count block: %v", err)
		}
		return count > 0
	}
	if blockExists(mainHost, models.InventoryBlockKindPackages, uniqueDigest) {
		t.Fatal("unreferenced unique packages block was not deleted")
	}
	if blockExists(mainHost, models.InventoryBlockKindContainerPackage, cpUniqueDigest) {
		t.Fatal("unreferenced unique container packages block was not deleted")
	}
	if !blockExists(mainHost, models.InventoryBlockKindPackages, sharedDigest) {
		t.Fatal("packages block still referenced by latest snapshot was deleted")
	}
	if !blockExists(mainHost, models.InventoryBlockKindContainerPackage, containerDigestOf(cpLatest)) {
		t.Fatal("latest container packages block was deleted")
	}
	if !blockExists(jobHost, models.InventoryBlockKindPackages, jobDigest) {
		t.Fatal("packages block referenced by pending analysis job snapshot was deleted")
	}
	if !blockExists(runningHost, models.InventoryBlockKindPackages, runningDigest) {
		t.Fatal("packages block referenced by running analysis job snapshot was deleted")
	}
	runningSnap, err := s.GetSnapshot(ctx, ws, "snap_running_old")
	if err != nil || !reflect.DeepEqual(runningSnap.Facts.Packages, pRunning) {
		t.Fatalf("running-job-pinned snapshot after prune = %+v, err=%v", runningSnap, err)
	}
	if !blockExists(oldLatestHost, models.InventoryBlockKindPackages, oldLatestDigest) {
		t.Fatal("packages block referenced by latest_snapshot_id was deleted")
	}
	pruned, err = s.PruneExpiredHistory(ctx, 7, now)
	if err != nil || pruned != 0 {
		t.Fatalf("second PruneExpiredHistory = (%d,%v), want (0,nil)", pruned, err)
	}
}

func TestInventoryBlockDeleteHostAndWorkspaceCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "vulnfrog.db", Open)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_delete_cleanup"
	mustHost(t, s, ws, hostID, "delete-host")
	pkgs := []models.PackageInfo{{Name: "delete-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgs := []models.ContainerPackageInfo{{ContainerID: "del-c1", ContainerName: "del-container", Image: "del:1", Name: "del-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	_, digest, err := models.CanonicalPackagesJSON(pkgs)
	if err != nil {
		t.Fatalf("digest packages: %v", err)
	}
	_, cdigest, err := models.CanonicalContainerPackagesJSON(cpkgs)
	if err != nil {
		t.Fatalf("digest container packages: %v", err)
	}
	t0 := ts(2026, 9, 7, 10, 0, 0)
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "delete-host"},
		models.Snapshot{ID: "snap_delete_host", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "delete-host"}, Packages: pkgs, ContainerPackages: cpkgs,
		}}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_delete_host", HostID: hostID,
			EvidenceEpoch: "epoch", CollectorsJSON: `{}`, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot for DeleteHost: %v", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, ws, hostID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("blocks before DeleteHost = %d, err=%v, want 2", count, err)
	}
	if err := s.DeleteHost(ctx, ws, hostID); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`,
		`SELECT COUNT(*) FROM snapshots WHERE workspace_id = ? AND host_id = ?`,
		`SELECT COUNT(*) FROM snapshot_evidence_meta WHERE workspace_id = ? AND host_id = ?`,
	} {
		if err := s.db.QueryRowContext(ctx, query, ws, hostID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("post-DeleteHost count query %q = %d, err=%v, want 0", query, count, err)
		}
	}
	if _, err := s.GetSnapshotInventoryPackages(ctx, ws, hostID, digest); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted host packages lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSnapshotInventoryContainerPackages(ctx, ws, hostID, cdigest); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted host container packages lookup error = %v, want ErrNotFound", err)
	}

	const wsDel = "ws_inventory_delete"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: wsDel, Name: "Delete Inventory Workspace"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	const hostWsDel = "h_ws_delete_cleanup"
	mustHost(t, s, wsDel, hostWsDel, "ws-delete-host")
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, wsDel, models.Host{ID: hostWsDel, Hostname: "ws-delete-host"},
		models.Snapshot{ID: "snap_delete_ws", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "ws-delete-host"}, Packages: pkgs, ContainerPackages: cpkgs,
		}}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: wsDel, SnapshotID: "snap_delete_ws", HostID: hostWsDel,
			EvidenceEpoch: "epoch", CollectorsJSON: `{}`, CollectedAtPresent: true,
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot for DeleteWorkspace: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`, wsDel, hostWsDel).Scan(&count); err != nil || count != 2 {
		t.Fatalf("blocks before DeleteWorkspace = %d, err=%v, want 2", count, err)
	}
	if err := s.DeleteWorkspace(ctx, wsDel); err != nil {
		t.Fatalf("DeleteWorkspace: %v", err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ?`,
		`SELECT COUNT(*) FROM snapshots WHERE workspace_id = ?`,
		`SELECT COUNT(*) FROM hosts WHERE workspace_id = ?`,
	} {
		if err := s.db.QueryRowContext(ctx, query, wsDel).Scan(&count); err != nil || count != 0 {
			t.Fatalf("post-DeleteWorkspace count query %q = %d, err=%v, want 0", query, count, err)
		}
	}
}

func insertRawInventoryBlockForTest(t *testing.T, s *SQLiteStore, ws, hostID, kind string, raw []byte) string {
	t.Helper()
	digest := models.InventoryBlockDigest(raw)
	blob, rawLen, _, err := compressZlibV1(raw)
	if err != nil {
		t.Fatalf("compress inventory block: %v", err)
	}
	if _, err := s.db.ExecContext(context.Background(),
		`INSERT INTO snapshot_inventory_blocks(workspace_id, host_id, kind, digest, codec, raw_len, payload_blob, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, host_id, kind, digest) DO UPDATE SET
			codec = excluded.codec, raw_len = excluded.raw_len, payload_blob = excluded.payload_blob`,
		ws, hostID, kind, digest, inventoryBlockCodecZlibV1, rawLen, blob, formatTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert inventory block %s: %v", kind, err)
	}
	return digest
}

func loadDynamicFactsEnvForTest(t *testing.T, s *SQLiteStore, ws, snapshotID string) encodedDynamicFactsV1 {
	t.Helper()
	var blob, sum []byte
	var rawLen int64
	if err := s.db.QueryRowContext(context.Background(),
		`SELECT facts_blob, facts_raw_len, facts_sha256 FROM snapshots WHERE workspace_id = ? AND id = ?`,
		ws, snapshotID).Scan(&blob, &rawLen, &sum); err != nil {
		t.Fatalf("load facts payload %s: %v", snapshotID, err)
	}
	raw, err := decompressZlibV1(snapshotEncodingZlibV1, blob, int(rawLen), sum, maxEncodedDynamicFactsBytes, maxDecodedDynamicFactsBytes)
	if err != nil {
		t.Fatalf("decompress facts payload %s: %v", snapshotID, err)
	}
	var env encodedDynamicFactsV1
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal facts env %s: %v", snapshotID, err)
	}
	return env
}

func storeDynamicFactsRawForTest(t *testing.T, s *SQLiteStore, ws, snapshotID string, raw []byte, pkgDigest, cpkgDigest string) {
	t.Helper()
	blob, rawLen, sum, err := compressZlibV1(raw)
	if err != nil {
		t.Fatalf("compress facts raw %s: %v", snapshotID, err)
	}
	if _, err := s.db.ExecContext(context.Background(),
		`UPDATE snapshots SET facts_blob = ?, facts_raw_len = ?, facts_sha256 = ?, pkg_block_digest = ?, container_pkg_block_digest = ? WHERE workspace_id = ? AND id = ?`,
		blob, rawLen, sum, pkgDigest, cpkgDigest, ws, snapshotID); err != nil {
		t.Fatalf("store facts raw %s: %v", snapshotID, err)
	}
}

func TestSnapshotInventoryDigestBindingFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_digest_binding"
	const snapshotID = "snap_digest_binding"
	mustHost(t, s, ws, hostID, "digest-binding-host")
	pkgsA := []models.PackageInfo{{Name: "bind-pkg-a", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgsA := []models.ContainerPackageInfo{{ContainerID: "bind-c1", ContainerName: "bind-container", Image: "bind:1", Name: "bind-np-a", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	pkgsB := []models.PackageInfo{{Name: "bind-pkg-b", Version: "2.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgsB := []models.ContainerPackageInfo{{ContainerID: "bind-c2", ContainerName: "bind-container-2", Image: "bind:2", Name: "bind-np-b", Version: "2.0", Ecosystem: "Alpine", Manager: "apk"}}
	_, pkgDigestA, err := models.CanonicalPackagesJSON(pkgsA)
	if err != nil {
		t.Fatalf("digest packages A: %v", err)
	}
	_, cpkgDigestA, err := models.CanonicalContainerPackagesJSON(cpkgsA)
	if err != nil {
		t.Fatalf("digest container packages A: %v", err)
	}
	rawPkgsB, pkgDigestB, err := models.CanonicalPackagesJSON(pkgsB)
	if err != nil {
		t.Fatalf("digest packages B: %v", err)
	}
	rawCPkgsB, cpkgDigestB, err := models.CanonicalContainerPackagesJSON(cpkgsB)
	if err != nil {
		t.Fatalf("digest container packages B: %v", err)
	}
	t0 := ts(2026, 10, 1, 10, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
		Facts: models.SnapshotFacts{
			Host:           models.HostMetadata{Hostname: "digest-binding-host"},
			SnapshotMode:   models.SnapshotModeFull,
			CollectionMode: models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
			Packages:          pkgsA,
			ContainerPackages: cpkgsA,
		},
	}); err != nil {
		t.Fatalf("create binding snapshot: %v", err)
	}
	if got := insertRawInventoryBlockForTest(t, s, ws, hostID, models.InventoryBlockKindPackages, rawPkgsB); got != pkgDigestB {
		t.Fatalf("packages B digest = %s, want %s", got, pkgDigestB)
	}
	if got := insertRawInventoryBlockForTest(t, s, ws, hostID, models.InventoryBlockKindContainerPackage, rawCPkgsB); got != cpkgDigestB {
		t.Fatalf("container packages B digest = %s, want %s", got, cpkgDigestB)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE workspace_id = ? AND host_id = ?`, ws, hostID); err != nil {
		t.Fatalf("delete projection: %v", err)
	}
	postureErr := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		_, err = loadSnapshotForPostureTx(ctx, tx, ws, snapshotID)
		return err
	}
	if _, err := s.GetSnapshot(ctx, ws, snapshotID); err != nil {
		t.Fatalf("baseline GetSnapshot: %v", err)
	}
	for _, tc := range []struct {
		name       string
		pkgDigest  string
		cpkgDigest string
	}{
		{"cleared packages digest", "", cpkgDigestA},
		{"cleared container packages digest", pkgDigestA, ""},
		{"substituted packages digest", pkgDigestB, cpkgDigestA},
		{"substituted container packages digest", pkgDigestA, cpkgDigestB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.db.ExecContext(ctx,
				`UPDATE snapshots SET pkg_block_digest = ?, container_pkg_block_digest = ? WHERE workspace_id = ? AND id = ?`,
				tc.pkgDigest, tc.cpkgDigest, ws, snapshotID); err != nil {
				t.Fatalf("set digests: %v", err)
			}
			if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("GetSnapshot error = %v, want digest mismatch", err)
			}
			if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("GetLatestSnapshot error = %v, want digest mismatch", err)
			}
			if _, err := s.GetLatestSnapshots(ctx, ws, []string{hostID}); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("GetLatestSnapshots error = %v, want digest mismatch", err)
			}
			if _, err := s.ListHostSnapshots(ctx, ws, hostID, 10); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("ListHostSnapshots error = %v, want digest mismatch", err)
			}
			if err := postureErr(); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("loadSnapshotForPostureTx error = %v, want digest mismatch", err)
			}
		})
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE snapshots SET pkg_block_digest = ?, container_pkg_block_digest = ? WHERE workspace_id = ? AND id = ?`,
		pkgDigestA, cpkgDigestA, ws, snapshotID); err != nil {
		t.Fatalf("restore digests: %v", err)
	}
}

func TestSnapshotDynamicFactsAndBlockValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("writer rejects over-cardinality inventory", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		mustHost(t, s, ws, "h_over_card", "over-card-host")
		packages := make([]models.PackageInfo, maxSnapshotPackages+1)
		for i := range packages {
			packages[i] = models.PackageInfo{Name: fmt.Sprintf("over-pkg-%05d", i), Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}
		}
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: "snap_over_packages", WorkspaceID: ws, HostID: "h_over_card",
			Facts: models.SnapshotFacts{Packages: packages},
		}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("CreateSnapshot over 10k packages error = %v, want rejection", err)
		}
		containerPackages := make([]models.ContainerPackageInfo, maxSnapshotPackages+1)
		for i := range containerPackages {
			containerPackages[i] = models.ContainerPackageInfo{
				ContainerID: "over-c1", ContainerName: "over-container", Image: "over:1",
				Name: fmt.Sprintf("over-np-%05d", i), Version: "1.0", Ecosystem: "Alpine", Manager: "apk",
			}
		}
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: "snap_over_container", WorkspaceID: ws, HostID: "h_over_card",
			Facts: models.SnapshotFacts{ContainerPackages: containerPackages},
		}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("CreateSnapshot over 10k container packages error = %v, want rejection", err)
		}
	})

	t.Run("reader rejects empty inventory blocks", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{models.InventoryBlockKindPackages, models.InventoryBlockKindContainerPackage} {
			for _, rawBlock := range []struct {
				name string
				raw  []byte
			}{
				{"empty array", []byte("[]")},
				{"null", []byte("null")},
			} {
				t.Run(kind+"/"+rawBlock.name, func(t *testing.T) {
					t.Parallel()
					s := newTestStore(t)
					const ws = models.DefaultWorkspaceID
					const hostID = "h_empty_block"
					const snapshotID = "snap_empty_block"
					mustHost(t, s, ws, hostID, "empty-block-host")
					t0 := ts(2026, 10, 2, 10, 0, 0)
					if err := s.CreateSnapshot(ctx, models.Snapshot{
						ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
						Facts: models.SnapshotFacts{
							Host:         models.HostMetadata{Hostname: "empty-block-host"},
							SnapshotMode: models.SnapshotModeFull,
							Packages: []models.PackageInfo{
								{Name: "present-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
							},
							ContainerPackages: []models.ContainerPackageInfo{
								{ContainerID: "present-c1", ContainerName: "present-container", Image: "present:1", Name: "present-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
							},
						},
					}); err != nil {
						t.Fatalf("create snapshot: %v", err)
					}
					blockDigest := insertRawInventoryBlockForTest(t, s, ws, hostID, kind, rawBlock.raw)
					env := loadDynamicFactsEnvForTest(t, s, ws, snapshotID)
					if kind == models.InventoryBlockKindPackages {
						env.PkgBlockDigest = blockDigest
					} else {
						env.ContainerPkgBlockDigest = blockDigest
					}
					rawEnv, err := json.Marshal(env)
					if err != nil {
						t.Fatalf("marshal env: %v", err)
					}
					storeDynamicFactsRawForTest(t, s, ws, snapshotID, rawEnv, env.PkgBlockDigest, env.ContainerPkgBlockDigest)
					if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "empty") {
						t.Fatalf("GetSnapshot empty %s block error = %v, want empty block rejection", kind, err)
					}
				})
			}
		}
	})

	t.Run("null dynamic facts rejected", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_null_facts"
		const snapshotID = "snap_null_facts"
		mustHost(t, s, ws, hostID, "null-facts-host")
		t0 := ts(2026, 10, 3, 10, 0, 0)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
			Facts: models.SnapshotFacts{
				Host:           models.HostMetadata{Hostname: "null-facts-host"},
				SnapshotMode:   models.SnapshotModeFull,
				CollectionMode: models.CollectionModeNodePosture,
				CollectorReports: map[string]models.CollectorReport{
					"ssh": {Status: models.CollectorStatusComplete},
				},
			},
		}); err != nil {
			t.Fatalf("create snapshot: %v", err)
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE workspace_id = ? AND host_id = ?`, ws, hostID); err != nil {
			t.Fatalf("delete projection: %v", err)
		}
		storeDynamicFactsRawForTest(t, s, ws, snapshotID, []byte(`{"facts":null}`), "", "")
		if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("GetSnapshot null facts error = %v, want null rejection", err)
		}
		if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("GetLatestSnapshot null facts error = %v, want null rejection", err)
		}
		if _, err := s.GetLatestSnapshots(ctx, ws, []string{hostID}); err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("GetLatestSnapshots null facts error = %v, want null rejection", err)
		}
		if _, err := s.ListHostSnapshots(ctx, ws, hostID, 10); err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("ListHostSnapshots null facts error = %v, want null rejection", err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		_, err = loadSnapshotForPostureTx(ctx, tx, ws, snapshotID)
		tx.Rollback()
		if err == nil || !strings.Contains(err.Error(), "null") {
			t.Fatalf("loadSnapshotForPostureTx null facts error = %v, want null rejection", err)
		}
	})

	for _, tc := range []struct {
		name string
		set  func(env *encodedDynamicFactsV1)
	}{
		{"inline packages rejected", func(env *encodedDynamicFactsV1) {
			env.Facts.Packages = []models.PackageInfo{{Name: "inline-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
		}},
		{"inline container packages rejected", func(env *encodedDynamicFactsV1) {
			env.Facts.ContainerPackages = []models.ContainerPackageInfo{
				{ContainerID: "inline-c1", ContainerName: "inline-container", Image: "inline:1", Name: "inline-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newTestStore(t)
			const ws = models.DefaultWorkspaceID
			const hostID = "h_inline_inventory"
			const snapshotID = "snap_inline_inventory"
			mustHost(t, s, ws, hostID, "inline-inventory-host")
			t0 := ts(2026, 10, 3, 11, 0, 0)
			if err := s.CreateSnapshot(ctx, models.Snapshot{
				ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
				Facts: models.SnapshotFacts{
					Host:         models.HostMetadata{Hostname: "inline-inventory-host"},
					SnapshotMode: models.SnapshotModeFull,
					Packages: []models.PackageInfo{
						{Name: "real-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
					},
					ContainerPackages: []models.ContainerPackageInfo{
						{ContainerID: "real-c1", ContainerName: "real-container", Image: "real:1", Name: "real-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
					},
				},
			}); err != nil {
				t.Fatalf("create snapshot: %v", err)
			}
			env := loadDynamicFactsEnvForTest(t, s, ws, snapshotID)
			tc.set(&env)
			rawEnv, err := json.Marshal(env)
			if err != nil {
				t.Fatalf("marshal env: %v", err)
			}
			storeDynamicFactsRawForTest(t, s, ws, snapshotID, rawEnv, env.PkgBlockDigest, env.ContainerPkgBlockDigest)
			if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "inline") {
				t.Fatalf("GetSnapshot inline inventory error = %v, want inline rejection", err)
			}
		})
	}

	t.Run("strict dynamic facts json", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_strict_facts"
		const snapshotID = "snap_strict_facts"
		mustHost(t, s, ws, hostID, "strict-facts-host")
		t0 := ts(2026, 10, 3, 12, 0, 0)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
			Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: "strict-facts-host"}},
		}); err != nil {
			t.Fatalf("create snapshot: %v", err)
		}
		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"unknown field", `{"facts":{"host":{"hostname":"strict-facts-host"}},"extra":true}`},
			{"trailing token", `{"facts":{"host":{"hostname":"strict-facts-host"}}} {"extra":true}`},
		} {
			storeDynamicFactsRawForTest(t, s, ws, snapshotID, []byte(tc.raw), "", "")
			if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil {
				t.Fatalf("%s dynamic facts unexpectedly accepted", tc.name)
			}
		}
	})
}

func TestInventoryBlockSelfRepairOnReingest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_block_repair"
	mustHost(t, s, ws, hostID, "repair-host")
	pkgs := []models.PackageInfo{{Name: "repair-pkg", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgs := []models.ContainerPackageInfo{{ContainerID: "repair-c1", ContainerName: "repair-container", Image: "repair:1", Name: "repair-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	_, pkgDigest, err := models.CanonicalPackagesJSON(pkgs)
	if err != nil {
		t.Fatalf("digest packages: %v", err)
	}
	_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(cpkgs)
	if err != nil {
		t.Fatalf("digest container packages: %v", err)
	}
	t0 := ts(2026, 10, 4, 10, 0, 0)
	accept := func(id string, at time.Time) {
		t.Helper()
		if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "repair-host"},
			models.Snapshot{ID: id, CollectedAt: at, CreatedAt: at, Facts: models.SnapshotFacts{
				Host:              models.HostMetadata{Hostname: "repair-host"},
				Packages:          pkgs,
				ContainerPackages: cpkgs,
			}}, nil, nil, false, "", 0); err != nil {
			t.Fatalf("accept snapshot %s: %v", id, err)
		}
	}
	accept("snap_repair_old", t0)
	if _, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		ws, hostID, models.InventoryBlockKindPackages, pkgDigest); err != nil {
		t.Fatalf("corrupt packages block payload: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_inventory_blocks SET raw_len = raw_len + 1 WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		ws, hostID, models.InventoryBlockKindContainerPackage, cpkgDigest); err != nil {
		t.Fatalf("corrupt container packages block raw_len: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_repair_old"); err == nil {
		t.Fatal("corrupted historical blocks unexpectedly decoded")
	}
	if _, err := s.ListHostSnapshots(ctx, ws, hostID, 10); err == nil {
		t.Fatal("ListHostSnapshots corrupted historical blocks unexpectedly decoded")
	}
	accept("snap_repair_new", t0.Add(time.Minute))
	repaired, err := s.GetSnapshot(ctx, ws, "snap_repair_old")
	if err != nil {
		t.Fatalf("historical snapshot after reingest: %v", err)
	}
	if !reflect.DeepEqual(repaired.Facts.Packages, pkgs) || !reflect.DeepEqual(repaired.Facts.ContainerPackages, cpkgs) {
		t.Fatalf("repaired inventory mismatch: packages=%+v container=%+v", repaired.Facts.Packages, repaired.Facts.ContainerPackages)
	}
	var repairedRawLen int64
	var repairedBlob []byte
	if err := s.db.QueryRowContext(ctx,
		`SELECT raw_len, payload_blob FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		ws, hostID, models.InventoryBlockKindPackages, pkgDigest).Scan(&repairedRawLen, &repairedBlob); err != nil {
		t.Fatalf("query repaired block: %v", err)
	}
	if repairedRawLen <= 0 || len(repairedBlob) <= 1 {
		t.Fatalf("packages block not repaired: raw_len=%d blob_len=%d", repairedRawLen, len(repairedBlob))
	}
	listed, err := s.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListHostSnapshots after repair = %d rows, err=%v", len(listed), err)
	}
}

func TestLegacyEvidenceCollectorsByteLengthFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_legacy_evidence_bytes"
	const snapshotID = "snap_legacy_evidence_bytes"
	mustHost(t, s, ws, hostID, "legacy-evidence-bytes-host")
	t0 := ts(2026, 10, 5, 10, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	prefix := `{"k":"`
	suffix := `"}`
	padding := strings.Repeat("é", (maxDecodedEvidenceMetaBytes+2-len(prefix)-len(suffix))/2)
	legacyJSON := prefix + padding + suffix
	if len(legacyJSON) <= maxDecodedEvidenceMetaBytes {
		t.Fatalf("legacy payload bytes = %d, want > %d", len(legacyJSON), maxDecodedEvidenceMetaBytes)
	}
	if len([]rune(legacyJSON)) > maxDecodedEvidenceMetaBytes {
		t.Fatalf("legacy payload chars = %d, want <= %d", len([]rune(legacyJSON)), maxDecodedEvidenceMetaBytes)
	}
	if !json.Valid([]byte(legacyJSON)) {
		t.Fatal("legacy payload is not valid json")
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, created_ms) VALUES(?, ?, ?, 'epoch', ?, ?)`,
		ws, snapshotID, hostID, legacyJSON, t0.UnixMilli()); err != nil {
		t.Fatalf("insert legacy evidence meta: %v", err)
	}
	meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, snapshotID)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("GetSnapshotEvidenceMeta legacy overbyte payload = %+v, err=%v, want byte length rejection", meta, err)
	}
	if _, err := decodeEvidenceCollectors(evidenceEncodingLegacy, "{invalid", nil, 0, nil); err == nil || !strings.Contains(err.Error(), "valid json") {
		t.Fatalf("decodeEvidenceCollectors invalid legacy json error = %v, want json validity rejection", err)
	}
}

func TestInventoryBlockGCQueryPlanUsesPartialIndexes(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	for _, tc := range []struct {
		kind  string
		index string
	}{
		{models.InventoryBlockKindPackages, "idx_snapshots_pkg_block"},
		{models.InventoryBlockKindContainerPackage, "idx_snapshots_container_pkg_block"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			plan := explainPlanDetails(t, s, inventoryBlockGCDeleteQuery(tc.kind),
				models.DefaultWorkspaceID, "h_plan_gc", tc.kind, strings.Repeat("a", 64))
			if !strings.Contains(plan, tc.index) {
				t.Fatalf("GC delete plan for %s = %s, want %s", tc.kind, plan, tc.index)
			}
		})
	}
}

func TestSnapshotInventoryBlockDigestCheckRejectsEmbeddedNUL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_digest_nul"
	mustHost(t, s, ws, hostID, "digest-nul-host")
	valid := strings.Repeat("a", 64)
	createdAt := formatTime(ts(2026, 10, 6, 9, 0, 0))
	for _, digest := range []string{valid + "\x00", valid + "\x00suffix"} {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO snapshot_inventory_blocks(workspace_id, host_id, kind, digest, codec, raw_len, payload_blob, created_at) VALUES(?, ?, 'packages', ?, 1, 1, X'00', ?)`,
			ws, hostID, digest, createdAt)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "check constraint") {
			t.Fatalf("embedded NUL digest %q insert error = %v, want CHECK constraint failure", digest, err)
		}
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshot_inventory_blocks(workspace_id, host_id, kind, digest, codec, raw_len, payload_blob, created_at) VALUES(?, ?, 'packages', ?, 1, 1, X'00', ?)`,
		ws, hostID, valid, createdAt); err != nil {
		t.Fatalf("valid digest insert: %v", err)
	}
}

func TestListHostSnapshotsSliceIndependence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_slice_independence"
	mustHost(t, s, ws, hostID, "slice-independence-host")
	pkgs := []models.PackageInfo{{Name: "slice-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgs := []models.ContainerPackageInfo{{ContainerID: "slice-c1", ContainerName: "slice-container", Image: "slice:1", Name: "slice-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	t0 := ts(2026, 10, 6, 10, 0, 0)
	for i := 0; i < 2; i++ {
		at := t0.Add(time.Duration(i) * time.Minute)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: fmt.Sprintf("snap_slice_%d", i), WorkspaceID: ws, HostID: hostID, CollectedAt: at, CreatedAt: at,
			Facts: models.SnapshotFacts{
				Host:              models.HostMetadata{Hostname: "slice-independence-host"},
				SnapshotMode:      models.SnapshotModeFull,
				Packages:          pkgs,
				ContainerPackages: cpkgs,
			},
		}); err != nil {
			t.Fatalf("create snapshot %d: %v", i, err)
		}
	}
	snaps, err := s.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("ListHostSnapshots = %d rows, err=%v", len(snaps), err)
	}
	if len(snaps[0].Facts.Packages) == 0 || len(snaps[1].Facts.Packages) == 0 ||
		len(snaps[0].Facts.ContainerPackages) == 0 || len(snaps[1].Facts.ContainerPackages) == 0 {
		t.Fatalf("ListHostSnapshots missing inventory: %+v", snaps)
	}
	snaps[0].Facts.Packages[0].Name = "mutated-pkg"
	snaps[0].Facts.ContainerPackages[0].Name = "mutated-container-pkg"
	if snaps[1].Facts.Packages[0].Name != "slice-pkg" || snaps[1].Facts.ContainerPackages[0].Name != "slice-np" {
		t.Fatalf("ListHostSnapshots rows share inventory slices: pkg=%q container=%q", snaps[1].Facts.Packages[0].Name, snaps[1].Facts.ContainerPackages[0].Name)
	}
}

func TestConcurrentWALPruningAndSnapshotReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newFreshTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_concurrent_wal"
	mustHost(t, s, ws, hostID, "concurrent-wal-host")
	now := ts(2026, 12, 2, 12, 0, 0)
	create := func(id string, at time.Time, pkgName string) error {
		return s.CreateSnapshot(ctx, models.Snapshot{
			ID: id, WorkspaceID: ws, HostID: hostID, CollectedAt: at, CreatedAt: at,
			Facts: models.SnapshotFacts{
				Host:         models.HostMetadata{Hostname: "concurrent-wal-host"},
				SnapshotMode: models.SnapshotModeFull,
				Packages: []models.PackageInfo{
					{Name: pkgName, Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
				},
				ContainerPackages: []models.ContainerPackageInfo{
					{ContainerID: pkgName + "-c", ContainerName: pkgName + "-container", Image: "concurrent:1", Name: pkgName + "-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
				},
			},
		})
	}
	for i := 0; i < 40; i++ {
		at := now.AddDate(0, 0, -30).Add(time.Duration(i) * time.Second)
		if err := create(fmt.Sprintf("snap_wal_old_%03d", i), at, fmt.Sprintf("old-pkg-%03d", i)); err != nil {
			t.Fatalf("seed old snapshot %d: %v", i, err)
		}
	}
	if err := create("snap_wal_recent", now.Add(-time.Minute), "recent-pkg"); err != nil {
		t.Fatalf("seed recent snapshot: %v", err)
	}
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil {
				errCh <- err
			}
		}()
	}
	run(func() error {
		for i := 0; i < 30; i++ {
			if _, err := s.PruneExpiredHistory(ctx, 7, now); err != nil {
				return fmt.Errorf("prune iteration %d: %w", i, err)
			}
		}
		return nil
	})
	run(func() error {
		for i := 0; i < 30; i++ {
			at := now.AddDate(0, 0, -25).Add(time.Duration(i) * time.Second)
			if err := create(fmt.Sprintf("snap_wal_write_%03d", i), at, fmt.Sprintf("write-pkg-%03d", i)); err != nil {
				return fmt.Errorf("write iteration %d: %w", i, err)
			}
		}
		return nil
	})
	for r := 0; r < 4; r++ {
		run(func() error {
			for i := 0; i < 60; i++ {
				if _, err := s.ListHostSnapshots(ctx, ws, hostID, 100); err != nil {
					return fmt.Errorf("ListHostSnapshots: %w", err)
				}
				latest, err := s.GetLatestSnapshots(ctx, ws, []string{hostID})
				if err != nil {
					return fmt.Errorf("GetLatestSnapshots: %w", err)
				}
				snap := latest[hostID]
				if snap == nil || snap.ID == "" {
					return fmt.Errorf("GetLatestSnapshots missing host %s", hostID)
				}
			}
			return nil
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err != nil {
		t.Fatalf("final GetLatestSnapshot: %v", err)
	}
}

func TestSnapshotInventoryCardinalityBoundaryRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_boundary_10k"
	mustHost(t, s, ws, hostID, "boundary-10k-host")
	packages := make([]models.PackageInfo, maxSnapshotPackages)
	for i := range packages {
		packages[i] = models.PackageInfo{
			Name: fmt.Sprintf("boundary-pkg-%05d", i), Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu 24.04", Manager: "dpkg",
		}
	}
	containerPackages := make([]models.ContainerPackageInfo, maxSnapshotPackages)
	for i := range containerPackages {
		containerPackages[i] = models.ContainerPackageInfo{
			ContainerID: fmt.Sprintf("boundary-c-%03d", i%100), ContainerName: fmt.Sprintf("boundary-name-%03d", i%100),
			Image: "registry.example/boundary:1", Name: fmt.Sprintf("boundary-np-%05d", i), Version: "2.0.0",
			Arch: "amd64", Ecosystem: "Alpine 3.20", Manager: "apk",
		}
	}
	t0 := ts(2026, 10, 7, 10, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_boundary_10k", WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
		Facts: storageTestFacts(packages, containerPackages, 3600),
	}); err != nil {
		t.Fatalf("CreateSnapshot 10k boundary: %v", err)
	}
	got, err := s.GetSnapshot(ctx, ws, "snap_boundary_10k")
	if err != nil {
		t.Fatalf("GetSnapshot 10k boundary: %v", err)
	}
	if len(got.Facts.Packages) != maxSnapshotPackages || len(got.Facts.ContainerPackages) != maxSnapshotPackages {
		t.Fatalf("boundary inventory count = (%d, %d), want (%d, %d)", len(got.Facts.Packages), len(got.Facts.ContainerPackages), maxSnapshotPackages, maxSnapshotPackages)
	}
	if got.Facts.Packages[0].Name != "boundary-pkg-00000" || got.Facts.Packages[maxSnapshotPackages-1].Name != "boundary-pkg-09999" {
		t.Fatalf("boundary packages endpoints = (%q, %q)", got.Facts.Packages[0].Name, got.Facts.Packages[maxSnapshotPackages-1].Name)
	}
	if got.Facts.ContainerPackages[0].Name != "boundary-np-00000" || got.Facts.ContainerPackages[maxSnapshotPackages-1].Name != "boundary-np-09999" {
		t.Fatalf("boundary container packages endpoints = (%q, %q)", got.Facts.ContainerPackages[0].Name, got.Facts.ContainerPackages[maxSnapshotPackages-1].Name)
	}
	listed, err := s.ListHostSnapshots(ctx, ws, hostID, 10)
	if err != nil || len(listed) != 1 || len(listed[0].Facts.Packages) != maxSnapshotPackages || len(listed[0].Facts.ContainerPackages) != maxSnapshotPackages {
		t.Fatalf("ListHostSnapshots boundary = %d rows, err=%v", len(listed), err)
	}
}

func TestSnapshotDowngradeGuardAndLegacyRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("guard blocks legacy insert and downgrade restores legacy format", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_downgrade_guard"
		const snapshotID = "snap_downgrade_v23"
		mustHost(t, s, ws, hostID, "downgrade-host")
		var triggerCount int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_snapshots_guard_v23_downgrade'`).Scan(&triggerCount); err != nil || triggerCount != 1 {
			t.Fatalf("v23 downgrade guard trigger count = %d, err=%v", triggerCount, err)
		}
		pkgs := []models.PackageInfo{
			{Name: "downgrade-pkg-a", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "downgrade-pkg-b", Version: "2.1.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		}
		cpkgs := []models.ContainerPackageInfo{
			{ContainerID: "dg-c1", ContainerName: "dg-container", Image: "dg:1", Name: "dg-np", Version: "3.0", Ecosystem: "Alpine", Manager: "apk"},
		}
		collectors := `{"ssh":{"Present":true,"Status":"complete","Authoritative":true}}`
		wantFacts := models.SnapshotFacts{
			Host:           models.HostMetadata{Hostname: "downgrade-host", OS: "linux", IPs: []string{"10.0.0.44"}},
			SnapshotMode:   models.SnapshotModeFull,
			CollectionMode: models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
			Packages:          pkgs,
			ContainerPackages: cpkgs,
		}
		t0 := ts(2026, 10, 8, 10, 0, 0)
		if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "downgrade-host"},
			models.Snapshot{ID: snapshotID, CollectedAt: t0, CreatedAt: t0, Facts: wantFacts}, nil, nil,
			&models.SnapshotEvidenceMeta{
				WorkspaceID: ws, SnapshotID: snapshotID, HostID: hostID,
				EvidenceEpoch: "epoch-downgrade", CollectorsJSON: collectors, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
			}, false, "", 0); err != nil {
			t.Fatalf("accept v23 snapshot with evidence: %v", err)
		}
		stamp := formatTime(t0)
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES('snap_downgrade_blocked', ?, ?, ?, ?, '{}')`,
			ws, hostID, stamp, stamp); err == nil || !strings.Contains(err.Error(), "cannot insert legacy snapshot") {
			t.Fatalf("legacy insert while v23 snapshot exists error = %v, want downgrade guard abort", err)
		}

		converted, err := s.DowngradeSnapshotsToLegacyJSON(ctx)
		if err != nil || converted != 1 {
			t.Fatalf("DowngradeSnapshotsToLegacyJSON = (%d, %v), want (1, nil)", converted, err)
		}
		var encoding int
		var factsJSON string
		var factsBlobNull, factsSHANull int
		var factsRawLen int64
		var pkgDigest, cpkgDigest string
		if err := s.db.QueryRowContext(ctx,
			`SELECT facts_encoding, facts_json, facts_blob IS NULL, facts_raw_len, facts_sha256 IS NULL, pkg_block_digest, container_pkg_block_digest
			 FROM snapshots WHERE workspace_id = ? AND id = ?`, ws, snapshotID).
			Scan(&encoding, &factsJSON, &factsBlobNull, &factsRawLen, &factsSHANull, &pkgDigest, &cpkgDigest); err != nil {
			t.Fatalf("query downgraded snapshot row: %v", err)
		}
		if encoding != snapshotEncodingLegacy || factsBlobNull != 1 || factsRawLen != 0 || factsSHANull != 1 || pkgDigest != "" || cpkgDigest != "" {
			t.Fatalf("downgraded snapshot row = encoding=%d blob_null=%d raw_len=%d sha_null=%d pkg=%q cpkg=%q",
				encoding, factsBlobNull, factsRawLen, factsSHANull, pkgDigest, cpkgDigest)
		}
		compareFactsJSONRoundTrip(t, wantFacts, decodeFacts(factsJSON))

		var evidenceEncoding int
		var evidenceJSON string
		var evidenceBlobNull, evidenceSHANull int
		var evidenceRawLen int64
		if err := s.db.QueryRowContext(ctx,
			`SELECT collectors_encoding, collectors_json, collectors_blob IS NULL, collectors_raw_len, collectors_sha256 IS NULL
			 FROM snapshot_evidence_meta WHERE workspace_id = ? AND snapshot_id = ?`, ws, snapshotID).
			Scan(&evidenceEncoding, &evidenceJSON, &evidenceBlobNull, &evidenceRawLen, &evidenceSHANull); err != nil {
			t.Fatalf("query downgraded evidence row: %v", err)
		}
		if evidenceEncoding != evidenceEncodingLegacy || evidenceBlobNull != 1 || evidenceRawLen != 0 || evidenceSHANull != 1 || evidenceJSON != collectors {
			t.Fatalf("downgraded evidence row = encoding=%d blob_null=%d raw_len=%d sha_null=%d json=%q",
				evidenceEncoding, evidenceBlobNull, evidenceRawLen, evidenceSHANull, evidenceJSON)
		}
		var blockCount int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks`).Scan(&blockCount); err != nil || blockCount != 0 {
			t.Fatalf("inventory blocks after downgrade = %d, err=%v, want 0", blockCount, err)
		}

		got, err := s.GetSnapshot(ctx, ws, snapshotID)
		if err != nil {
			t.Fatalf("GetSnapshot after downgrade: %v", err)
		}
		compareFactsJSONRoundTrip(t, wantFacts, got.Facts)
		if !reflect.DeepEqual(got.Facts.Packages, pkgs) || !reflect.DeepEqual(got.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("downgraded inventory mismatch: packages=%+v container=%+v", got.Facts.Packages, got.Facts.ContainerPackages)
		}
		meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, snapshotID)
		if err != nil || meta.CollectorsJSON != collectors || meta.EvidenceEpoch != "epoch-downgrade" {
			t.Fatalf("GetSnapshotEvidenceMeta after downgrade = %+v, err=%v", meta, err)
		}

		legacyRaw, err := json.Marshal(models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "downgrade-host"},
			Packages: []models.PackageInfo{
				{Name: "legacy-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
			},
		})
		if err != nil {
			t.Fatalf("marshal legacy facts: %v", err)
		}
		t1 := formatTime(t0.Add(time.Minute))
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json) VALUES('snap_downgrade_legacy_ok', ?, ?, ?, ?, ?)`,
			ws, hostID, t1, t1, string(legacyRaw)); err != nil {
			t.Fatalf("legacy insert after downgrade: %v", err)
		}
		legacySnap, err := s.GetSnapshot(ctx, ws, "snap_downgrade_legacy_ok")
		if err != nil || len(legacySnap.Facts.Packages) != 1 || legacySnap.Facts.Packages[0].Name != "legacy-pkg" {
			t.Fatalf("legacy snapshot after downgrade = %+v, err=%v", legacySnap, err)
		}
	})

	t.Run("corrupt v23 row fails closed without partial downgrade", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_downgrade_corrupt"
		const snapshotID = "snap_downgrade_corrupt"
		mustHost(t, s, ws, hostID, "downgrade-corrupt-host")
		t0 := ts(2026, 10, 8, 11, 0, 0)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "downgrade-corrupt-host"},
				Packages: []models.PackageInfo{
					{Name: "corrupt-dg-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				},
			},
		}); err != nil {
			t.Fatalf("create corrupt-downgrade snapshot: %v", err)
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); err != nil {
			t.Fatalf("corrupt packages block: %v", err)
		}
		converted, err := s.DowngradeSnapshotsToLegacyJSON(ctx)
		if err == nil || converted != 0 {
			t.Fatalf("corrupt downgrade = (%d, %v), want fail closed", converted, err)
		}
		var encoding int
		if err := s.db.QueryRowContext(ctx, `SELECT facts_encoding FROM snapshots WHERE workspace_id = ? AND id = ?`, ws, snapshotID).Scan(&encoding); err != nil || encoding != snapshotEncodingZlibV1 {
			t.Fatalf("snapshot encoding after failed downgrade = %d, err=%v, want %d", encoding, err, snapshotEncodingZlibV1)
		}
	})
}

func TestZeroedEncodingDiscriminatorFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_zeroed_encoding"
	const snapshotID = "snap_zeroed_encoding"
	mustHost(t, s, ws, hostID, "zeroed-encoding-host")
	t0 := ts(2026, 10, 9, 10, 0, 0)
	pkgs := []models.PackageInfo{{Name: "zero-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgs := []models.ContainerPackageInfo{{ContainerID: "zero-c1", ContainerName: "zero-container", Image: "zero:1", Name: "zero-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"}}
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "zeroed-encoding-host"},
		models.Snapshot{ID: snapshotID, CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
			Host:           models.HostMetadata{Hostname: "zeroed-encoding-host"},
			SnapshotMode:   models.SnapshotModeFull,
			CollectionMode: models.CollectionModeNodePosture,
			CollectorReports: map[string]models.CollectorReport{
				"ssh": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
			Packages:          pkgs,
			ContainerPackages: cpkgs,
		}}, nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: snapshotID, HostID: hostID,
			EvidenceEpoch: "epoch-zero", CollectorsJSON: `{"ssh":{"Present":true}}`, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
		}, false, "", 0); err != nil {
		t.Fatalf("accept snapshot with evidence: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM host_snapshot_projections WHERE workspace_id = ? AND host_id = ?`, ws, hostID); err != nil {
		t.Fatalf("delete projection: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, snapshotID); err != nil {
		t.Fatalf("baseline GetSnapshot: %v", err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, ws, snapshotID); err != nil {
		t.Fatalf("baseline evidence meta: %v", err)
	}
	postureErr := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("begin posture tx: %v", err)
		}
		defer tx.Rollback()
		_, err = loadSnapshotForPostureTx(ctx, tx, ws, snapshotID)
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 0 WHERE workspace_id = ? AND id = ?`, ws, snapshotID); err != nil {
		t.Fatalf("zero facts_encoding: %v", err)
	}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"GetSnapshot", func() error {
			_, err := s.GetSnapshot(ctx, ws, snapshotID)
			return err
		}},
		{"GetLatestSnapshot", func() error {
			_, err := s.GetLatestSnapshot(ctx, ws, hostID)
			return err
		}},
		{"GetLatestSnapshots", func() error {
			_, err := s.GetLatestSnapshots(ctx, ws, []string{hostID})
			return err
		}},
		{"ListHostSnapshots", func() error {
			_, err := s.ListHostSnapshots(ctx, ws, hostID, 10)
			return err
		}},
		{"loadSnapshotForPostureTx", postureErr},
		{"GetLatestSnapshotWithInlineRecovery", func() error {
			_, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{Packages: pkgs, ContainerPackages: cpkgs})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil || !strings.Contains(err.Error(), "unexpected v23 metadata") {
				t.Fatalf("%s zeroed facts_encoding error = %v, want v23 metadata rejection", tc.name, err)
			}
		})
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 1 WHERE workspace_id = ? AND id = ?`, ws, snapshotID); err != nil {
		t.Fatalf("restore facts_encoding: %v", err)
	}
	if _, err := s.GetSnapshot(ctx, ws, snapshotID); err != nil {
		t.Fatalf("GetSnapshot after restore: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_encoding = 0 WHERE workspace_id = ? AND snapshot_id = ?`, ws, snapshotID); err != nil {
		t.Fatalf("zero collectors_encoding: %v", err)
	}
	if meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "unexpected v23 metadata") {
		t.Fatalf("zeroed collectors_encoding meta = %+v, err=%v, want v23 metadata rejection", meta, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_encoding = 1 WHERE workspace_id = ? AND snapshot_id = ?`, ws, snapshotID); err != nil {
		t.Fatalf("restore collectors_encoding: %v", err)
	}
	if _, err := s.GetSnapshotEvidenceMeta(ctx, ws, snapshotID); err != nil {
		t.Fatalf("GetSnapshotEvidenceMeta after restore: %v", err)
	}
}

func TestGetLatestSnapshotWithInlineRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pkgs := []models.PackageInfo{
		{Name: "recover-pkg", Version: "1.0.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "recover-pkg-2", Version: "1.2.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	cpkgs := []models.ContainerPackageInfo{
		{ContainerID: "recover-c1", ContainerName: "recover-container", Image: "recover:1", Name: "recover-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	seed := func(t *testing.T, s *SQLiteStore, ws, hostID, snapshotID string) {
		t.Helper()
		mustHost(t, s, ws, hostID, hostID)
		t0 := ts(2026, 10, 11, 10, 0, 0)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
			Facts: models.SnapshotFacts{
				Host:              models.HostMetadata{Hostname: hostID},
				SnapshotMode:      models.SnapshotModeFull,
				Packages:          pkgs,
				ContainerPackages: cpkgs,
			},
		}); err != nil {
			t.Fatalf("CreateSnapshot %s: %v", hostID, err)
		}
	}

	t.Run("normal decode and not found", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_normal"
		seed(t, s, ws, hostID, "snap_recover_normal")
		got, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{})
		if err != nil || !reflect.DeepEqual(got.Facts.Packages, pkgs) || !reflect.DeepEqual(got.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("normal recovery path = %+v, err=%v", got, err)
		}
		if _, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, "h_recover_missing", store.InlineSnapshotRecovery{}); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("missing host error = %v, want ErrNotFound", err)
		}
	})

	t.Run("missing packages block recovers from matching inline", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_missing_pkg_block"
		seed(t, s, ws, hostID, "snap_recover_missing_pkg_block")
		if _, err := s.db.ExecContext(ctx,
			`DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); err != nil {
			t.Fatalf("delete packages block: %v", err)
		}
		if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("GetLatestSnapshot missing block error = %v, want missing rejection", err)
		}
		inlinePkgs := append([]models.PackageInfo(nil), pkgs...)
		got, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{Packages: inlinePkgs})
		if err != nil {
			t.Fatalf("GetLatestSnapshotWithInlineRecovery missing packages block: %v", err)
		}
		if !reflect.DeepEqual(got.Facts.Packages, pkgs) || !reflect.DeepEqual(got.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("recovered facts mismatch: packages=%+v container=%+v", got.Facts.Packages, got.Facts.ContainerPackages)
		}
		inlinePkgs[0].Name = "mutated-inline-pkg"
		if got.Facts.Packages[0].Name != pkgs[0].Name {
			t.Fatalf("recovered packages alias inline input: %q", got.Facts.Packages[0].Name)
		}
	})

	t.Run("corrupt container block recovers from matching inline", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_corrupt_cpkg_block"
		seed(t, s, ws, hostID, "snap_recover_corrupt_cpkg_block")
		if _, err := s.db.ExecContext(ctx,
			`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindContainerPackage); err != nil {
			t.Fatalf("corrupt container packages block: %v", err)
		}
		if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err == nil {
			t.Fatal("GetLatestSnapshot corrupt container block unexpectedly decoded")
		}
		inlineCPkgs := append([]models.ContainerPackageInfo(nil), cpkgs...)
		got, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{ContainerPackages: inlineCPkgs})
		if err != nil {
			t.Fatalf("GetLatestSnapshotWithInlineRecovery corrupt container block: %v", err)
		}
		if !reflect.DeepEqual(got.Facts.Packages, pkgs) || !reflect.DeepEqual(got.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("recovered facts mismatch: packages=%+v container=%+v", got.Facts.Packages, got.Facts.ContainerPackages)
		}
		inlineCPkgs[0].Name = "mutated-inline-np"
		if got.Facts.ContainerPackages[0].Name != cpkgs[0].Name {
			t.Fatalf("recovered container packages alias inline input: %q", got.Facts.ContainerPackages[0].Name)
		}
	})

	t.Run("mismatched inline inventory fails closed without allow missing", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_mismatch_pkg"
		seed(t, s, ws, hostID, "snap_recover_mismatch_pkg")
		if _, err := s.db.ExecContext(ctx,
			`DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); err != nil {
			t.Fatalf("delete packages block: %v", err)
		}
		wrongPkgs := []models.PackageInfo{{Name: "wrong-pkg", Version: "9.9.9", Ecosystem: "Ubuntu", Manager: "dpkg"}}
		if snap, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{Packages: wrongPkgs}); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("mismatched inline packages snapshot = %+v, err=%v, want missing block error", snap, err)
		}
	})

	t.Run("mismatched inline container inventory fails closed without allow missing", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_mismatch_cpkg"
		seed(t, s, ws, hostID, "snap_recover_mismatch_cpkg")
		if _, err := s.db.ExecContext(ctx,
			`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindContainerPackage); err != nil {
			t.Fatalf("corrupt container packages block: %v", err)
		}
		wrongCPkgs := []models.ContainerPackageInfo{
			{ContainerID: "wrong-c1", ContainerName: "wrong-container", Image: "wrong:1", Name: "wrong-np", Version: "9.9", Ecosystem: "Alpine", Manager: "apk"},
		}
		if snap, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{ContainerPackages: wrongCPkgs}); err == nil {
			t.Fatalf("mismatched inline container packages snapshot = %+v, want error", snap)
		}
	})

	t.Run("allow missing marks previous collector partial while preserving intact data", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_allow_missing"
		seed(t, s, ws, hostID, "snap_recover_allow_missing")
		if _, err := s.db.ExecContext(ctx,
			`DELETE FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ? AND kind = ?`,
			ws, hostID, models.InventoryBlockKindPackages); err != nil {
			t.Fatalf("delete packages block: %v", err)
		}
		wrongPkgs := []models.PackageInfo{{Name: "changed-pkg", Version: "2.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
		got, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{
			Packages:             wrongPkgs,
			AllowMissingPackages: true,
		})
		if err != nil {
			t.Fatalf("GetLatestSnapshotWithInlineRecovery allow missing packages: %v", err)
		}
		if len(got.Facts.Packages) != 0 {
			t.Fatalf("recovered missing packages = %+v, want empty", got.Facts.Packages)
		}
		if !reflect.DeepEqual(got.Facts.ContainerPackages, cpkgs) {
			t.Fatalf("intact container packages = %+v, want %+v", got.Facts.ContainerPackages, cpkgs)
		}
		rep := got.Facts.CollectorReportFor("packages")
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative {
			t.Fatalf("packages collector report = %+v, want partial non-authoritative", rep)
		}
	})

	t.Run("corrupt dynamic facts blob fails closed", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_corrupt_facts"
		seed(t, s, ws, hostID, "snap_recover_corrupt_facts")
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_blob = X'00' WHERE workspace_id = ? AND id = 'snap_recover_corrupt_facts'`, ws); err != nil {
			t.Fatalf("corrupt facts_blob: %v", err)
		}
		if snap, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{
			Packages:                      pkgs,
			ContainerPackages:             cpkgs,
			AllowMissingPackages:          true,
			AllowMissingContainerPackages: true,
		}); err == nil || !strings.Contains(err.Error(), "decode snapshot facts") {
			t.Fatalf("corrupt facts_blob recovery = %+v, err=%v, want decode failure", snap, err)
		}
	})

	t.Run("legacy encoding corruption is not recovered", func(t *testing.T) {
		t.Parallel()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_recover_legacy"
		seed(t, s, ws, hostID, "snap_recover_legacy")
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 0 WHERE workspace_id = ? AND id = 'snap_recover_legacy'`, ws); err != nil {
			t.Fatalf("zero facts_encoding: %v", err)
		}
		if snap, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{
			Packages:                      pkgs,
			ContainerPackages:             cpkgs,
			AllowMissingPackages:          true,
			AllowMissingContainerPackages: true,
		}); err == nil || !strings.Contains(err.Error(), "unexpected v23 metadata") {
			t.Fatalf("legacy encoding recovery = %+v, err=%v, want rejection", snap, err)
		}
	})
}

func TestSnapshotPruneByteBudgetIncludesInventoryBlocks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testdb.OpenFile(t, sqliteTestTemplate, "vulnfrog.db", Open)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_prune_block_budget"
	mustHost(t, s, ws, hostID, hostID)
	now := ts(2026, 12, 3, 12, 0, 0)
	oldBase := now.AddDate(0, 0, -30)
	makePkgs := func(prefix string) []models.PackageInfo {
		pkgs := make([]models.PackageInfo, 0, 120)
		for i := 0; i < 120; i++ {
			pkgs = append(pkgs, models.PackageInfo{
				Name:      fmt.Sprintf("%s-pkg-%03d", prefix, i),
				Version:   fmt.Sprintf("%d.%d.%d", i%7, i%11, i%13),
				Arch:      "amd64",
				Ecosystem: "Ubuntu 24.04",
				Manager:   "dpkg",
			})
		}
		return pkgs
	}
	makeCPkgs := func(prefix string) []models.ContainerPackageInfo {
		pkgs := make([]models.ContainerPackageInfo, 0, 60)
		for i := 0; i < 60; i++ {
			pkgs = append(pkgs, models.ContainerPackageInfo{
				ContainerID:   fmt.Sprintf("%s-c-%02d", prefix, i%5),
				ContainerName: fmt.Sprintf("%s-container-%02d", prefix, i%5),
				Image:         "registry.example/prune:1",
				Name:          fmt.Sprintf("%s-np-%03d", prefix, i),
				Version:       fmt.Sprintf("%d.%d", i%9, i%17),
				Arch:          "amd64",
				Ecosystem:     "Alpine 3.20",
				Manager:       "apk",
			})
		}
		return pkgs
	}
	const oldCount = 4
	oldIDs := make([]string, 0, oldCount)
	for i := 0; i < oldCount; i++ {
		at := oldBase.Add(time.Duration(i) * time.Minute)
		id := fmt.Sprintf("snap_block_budget_%d", i)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: id, WorkspaceID: ws, HostID: hostID, CollectedAt: at, CreatedAt: at,
			Facts: models.SnapshotFacts{
				Host:              models.HostMetadata{Hostname: hostID},
				SnapshotMode:      models.SnapshotModeFull,
				Packages:          makePkgs(fmt.Sprintf("snap%d", i)),
				ContainerPackages: makeCPkgs(fmt.Sprintf("snap%d", i)),
			},
		}); err != nil {
			t.Fatalf("create old v23 snapshot %d: %v", i, err)
		}
		oldIDs = append(oldIDs, id)
	}
	recent := now.Add(-time.Hour)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_block_budget_recent", WorkspaceID: ws, HostID: hostID, CollectedAt: recent, CreatedAt: recent,
		Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}},
	}); err != nil {
		t.Fatalf("create recent snapshot: %v", err)
	}
	var blockCount int
	var minPayload int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(MIN(octet_length(payload_blob)), 0) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`,
		ws, hostID).Scan(&blockCount, &minPayload); err != nil {
		t.Fatalf("query inventory block payload sizes: %v", err)
	}
	if blockCount != oldCount*2 || minPayload <= 2 {
		t.Fatalf("inventory blocks = %d, min payload = %d, want %d blocks with payload > 2", blockCount, minPayload, oldCount*2)
	}
	budget := minPayload / 2
	s.snapshotPruneByteBudget.Store(budget)

	payloadSizes := map[string]int64{}
	blockRows, err := s.db.QueryContext(ctx,
		`SELECT kind, digest, octet_length(payload_blob) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`,
		ws, hostID)
	if err != nil {
		t.Fatalf("query block payload sizes: %v", err)
	}
	for blockRows.Next() {
		var kind, digest string
		var payloadBytes int64
		if err := blockRows.Scan(&kind, &digest, &payloadBytes); err != nil {
			blockRows.Close()
			t.Fatalf("scan block payload size: %v", err)
		}
		payloadSizes[kind+":"+digest] = payloadBytes
	}
	if err := blockRows.Err(); err != nil {
		blockRows.Close()
		t.Fatalf("block payload rows: %v", err)
	}
	blockRows.Close()

	rows, err := s.db.QueryContext(ctx, snapshotPruneCandidateQuery, formatTime(now.AddDate(0, 0, -7)), 500)
	if err != nil {
		t.Fatalf("query prune candidates: %v", err)
	}
	seen := 0
	for rows.Next() {
		var rowid, size, pkgBytes, cpkgBytes int64
		var createdAt, wsID, candidateHost, pkgDigest, cpkgDigest string
		if err := rows.Scan(&rowid, &createdAt, &size, &wsID, &candidateHost, &pkgDigest, &cpkgDigest, &pkgBytes, &cpkgBytes); err != nil {
			rows.Close()
			t.Fatalf("scan prune candidate: %v", err)
		}
		if pkgDigest == "" || cpkgDigest == "" || pkgBytes <= budget || cpkgBytes <= budget {
			rows.Close()
			t.Fatalf("candidate block sizes = pkg=%d cpkg=%d budget=%d digests=(%q,%q)", pkgBytes, cpkgBytes, budget, pkgDigest, cpkgDigest)
		}
		wantPkgBytes := payloadSizes[models.InventoryBlockKindPackages+":"+pkgDigest]
		wantCPkgBytes := payloadSizes[models.InventoryBlockKindContainerPackage+":"+cpkgDigest]
		if pkgBytes != wantPkgBytes || cpkgBytes != wantCPkgBytes {
			rows.Close()
			t.Fatalf("candidate block bytes = (%d,%d), want (%d,%d)", pkgBytes, cpkgBytes, wantPkgBytes, wantCPkgBytes)
		}
		seen++
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("prune candidate rows: %v", err)
	}
	rows.Close()
	if seen != oldCount {
		t.Fatalf("prune candidates = %d, want %d", seen, oldCount)
	}

	// Each candidate exceeds the budget through its inventory blocks, forcing one snapshot per batch.
	pruned, err := s.PruneExpiredHistory(ctx, 7, now)
	if err != nil || pruned != oldCount {
		t.Fatalf("PruneExpiredHistory = (%d, %v), want (%d, nil)", pruned, err, oldCount)
	}
	for _, id := range oldIDs {
		if _, err := s.GetSnapshot(ctx, ws, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("pruned snapshot %s error = %v, want ErrNotFound", id, err)
		}
	}
	if _, err := s.GetSnapshot(ctx, ws, "snap_block_budget_recent"); err != nil {
		t.Fatalf("recent snapshot after prune: %v", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM snapshot_inventory_blocks WHERE workspace_id = ? AND host_id = ?`,
		ws, hostID).Scan(&blockCount); err != nil || blockCount != 0 {
		t.Fatalf("inventory blocks after prune = %d, err=%v, want 0", blockCount, err)
	}
}

func TestSnapshotBoundedInventoryBlockDecode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("helper rejects malformed arrays", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  []byte
			want string
		}{
			{"null", []byte("null"), "empty"},
			{"empty", []byte("[]"), "empty"},
			{"object", []byte(`{"packages":[]}`), "array"},
			{"primitive", []byte(`123`), "array"},
			{"trailing", []byte(`[{"name":"ok"}] true`), "trailing"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := decodeBoundedJSONArray[models.PackageInfo](tc.raw, maxSnapshotPackages); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("decodeBoundedJSONArray(%q) error = %v, want %q", tc.raw, err, tc.want)
				}
			})
		}
	})

	overCardinality, err := json.Marshal(make([]models.PackageInfo, maxSnapshotPackages+1))
	if err != nil {
		t.Fatalf("marshal over-cardinality array: %v", err)
	}
	validArray, err := json.Marshal([]models.PackageInfo{
		{Name: "ok-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
	})
	if err != nil {
		t.Fatalf("marshal valid array: %v", err)
	}
	trailingArray := append(append([]byte(nil), validArray...), []byte(` {"trailing":true}`)...)
	for _, tc := range []struct {
		name string
		raw  []byte
		want string
	}{
		{"over 10000 entries", overCardinality, "exceeds"},
		{"null", []byte("null"), "empty"},
		{"empty array", []byte("[]"), "empty"},
		{"trailing json", trailingArray, "trailing"},
	} {
		t.Run("crafted zlib block "+tc.name, func(t *testing.T) {
			t.Parallel()
			s := newTestStore(t)
			const ws = models.DefaultWorkspaceID
			hostID := "h_bounded_" + strings.ReplaceAll(tc.name, " ", "_")
			snapshotID := "snap_bounded_" + strings.ReplaceAll(tc.name, " ", "_")
			mustHost(t, s, ws, hostID, hostID)
			t0 := ts(2026, 10, 10, 10, 0, 0)
			if err := s.CreateSnapshot(ctx, models.Snapshot{
				ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
				Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}},
			}); err != nil {
				t.Fatalf("create snapshot: %v", err)
			}
			digest := insertRawInventoryBlockForTest(t, s, ws, hostID, models.InventoryBlockKindPackages, tc.raw)
			env := loadDynamicFactsEnvForTest(t, s, ws, snapshotID)
			env.PkgBlockDigest = digest
			rawEnv, err := json.Marshal(env)
			if err != nil {
				t.Fatalf("marshal env: %v", err)
			}
			storeDynamicFactsRawForTest(t, s, ws, snapshotID, rawEnv, env.PkgBlockDigest, env.ContainerPkgBlockDigest)
			if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("GetSnapshot crafted %s block error = %v, want %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestSnapshotDynamicFactsRejectExplicitEmptyInlineArrays(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_empty_inline_arrays"
	const snapshotID = "snap_empty_inline_arrays"
	mustHost(t, s, ws, hostID, "empty-inline-arrays-host")
	t0 := ts(2026, 10, 12, 10, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: snapshotID, WorkspaceID: ws, HostID: hostID, CollectedAt: t0, CreatedAt: t0,
		Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: "empty-inline-arrays-host"}},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty packages", `{"facts":{"packages":[]}}`},
		{"empty container packages", `{"facts":{"container_packages":[]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storeDynamicFactsRawForTest(t, s, ws, snapshotID, []byte(tc.raw), "", "")
			if _, err := s.GetSnapshot(ctx, ws, snapshotID); err == nil || !strings.Contains(err.Error(), "inline") {
				t.Fatalf("GetSnapshot %s error = %v, want inline inventory rejection", tc.name, err)
			}
			if _, err := s.GetLatestSnapshot(ctx, ws, hostID); err == nil || !strings.Contains(err.Error(), "inline") {
				t.Fatalf("GetLatestSnapshot %s error = %v, want inline inventory rejection", tc.name, err)
			}
			if _, err := s.GetLatestSnapshotWithInlineRecovery(ctx, ws, hostID, store.InlineSnapshotRecovery{}); err == nil || !strings.Contains(err.Error(), "inline") {
				t.Fatalf("GetLatestSnapshotWithInlineRecovery %s error = %v, want inline inventory rejection", tc.name, err)
			}
		})
	}
}

func TestDowngradePreflightRejectsInconsistentLegacyRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	seed := func(t *testing.T) (*SQLiteStore, string, string) {
		t.Helper()
		s := newTestStore(t)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_downgrade_preflight"
		const snapshotID = "snap_downgrade_preflight"
		mustHost(t, s, ws, hostID, "downgrade-preflight-host")
		t0 := ts(2026, 10, 13, 10, 0, 0)
		if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "downgrade-preflight-host"},
			models.Snapshot{ID: snapshotID, CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
				Host:           models.HostMetadata{Hostname: "downgrade-preflight-host"},
				SnapshotMode:   models.SnapshotModeFull,
				CollectionMode: models.CollectionModeNodePosture,
				Packages: []models.PackageInfo{
					{Name: "preflight-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"},
				},
				ContainerPackages: []models.ContainerPackageInfo{
					{ContainerID: "pf-c1", ContainerName: "pf-container", Image: "pf:1", Name: "pf-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
				},
			}}, nil, nil,
			&models.SnapshotEvidenceMeta{
				WorkspaceID: ws, SnapshotID: snapshotID, HostID: hostID,
				EvidenceEpoch: "epoch", CollectorsJSON: `{"ssh":{"Present":true}}`, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
			}, false, "", 0); err != nil {
			t.Fatalf("accept snapshot with evidence: %v", err)
		}
		return s, ws, snapshotID
	}
	blockCount := func(t *testing.T, s *SQLiteStore) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks`).Scan(&n); err != nil {
			t.Fatalf("count inventory blocks: %v", err)
		}
		return n
	}

	t.Run("zeroed snapshot facts_encoding", func(t *testing.T) {
		s, ws, snapshotID := seed(t)
		before := blockCount(t, s)
		if before == 0 {
			t.Fatal("expected inventory blocks before downgrade")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshots SET facts_encoding = 0 WHERE workspace_id = ? AND id = ?`, ws, snapshotID); err != nil {
			t.Fatalf("zero facts_encoding: %v", err)
		}
		converted, err := s.DowngradeSnapshotsToLegacyJSON(ctx)
		if err == nil || converted != 0 {
			t.Fatalf("downgrade with zeroed snapshot encoding = (%d, %v), want error", converted, err)
		}
		if after := blockCount(t, s); after != before {
			t.Fatalf("inventory blocks after failed downgrade = %d, want %d", after, before)
		}
	})

	t.Run("zeroed evidence collectors_encoding", func(t *testing.T) {
		s, ws, snapshotID := seed(t)
		before := blockCount(t, s)
		if before == 0 {
			t.Fatal("expected inventory blocks before downgrade")
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE snapshot_evidence_meta SET collectors_encoding = 0 WHERE workspace_id = ? AND snapshot_id = ?`, ws, snapshotID); err != nil {
			t.Fatalf("zero collectors_encoding: %v", err)
		}
		converted, err := s.DowngradeSnapshotsToLegacyJSON(ctx)
		if err == nil || converted != 0 {
			t.Fatalf("downgrade with zeroed evidence encoding = (%d, %v), want error", converted, err)
		}
		if after := blockCount(t, s); after != before {
			t.Fatalf("inventory blocks after failed downgrade = %d, want %d", after, before)
		}
	})
}

func TestForwardSchemaVersionGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := sqliteTestTemplate.CloneFile(t, "forward-schema.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(999, ?)`, formatTime(time.Now().UTC())); err != nil {
		raw.Close()
		t.Fatalf("insert future migration: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "999") || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Open with future schema version error = %v, want version rejection", err)
	}
}

func TestEvidenceMetaDowngradeInsertGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_evidence_insert_guard"
	mustHost(t, s, ws, hostID, "evidence-guard-host")
	t0 := ts(2026, 10, 13, 12, 0, 0)
	if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "evidence-guard-host"},
		models.Snapshot{ID: "snap_evidence_guard_v23", CollectedAt: t0, CreatedAt: t0},
		nil, nil,
		&models.SnapshotEvidenceMeta{
			WorkspaceID: ws, SnapshotID: "snap_evidence_guard_v23", HostID: hostID,
			EvidenceEpoch: "epoch", CollectorsJSON: `{"ssh":{"Present":true}}`, CollectedAtPresent: true, CreatedMs: t0.UnixMilli(),
		}, false, "", 0); err != nil {
		t.Fatalf("accept v23 evidence: %v", err)
	}
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_evidence_guard_legacy_insert", WorkspaceID: ws, HostID: hostID,
		CollectedAt: t0.Add(time.Minute), CreatedAt: t0.Add(time.Minute),
		Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: "evidence-guard-host"}},
	}); err != nil {
		t.Fatalf("create target snapshot: %v", err)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, created_ms) VALUES(?, ?, ?, 'epoch-legacy', '{}', ?)`,
		ws, "snap_evidence_guard_legacy_insert", hostID, t0.Add(time.Minute).UnixMilli())
	if err == nil || !strings.Contains(err.Error(), "cannot insert legacy snapshot evidence") {
		t.Fatalf("legacy evidence insert error = %v, want downgrade guard abort", err)
	}
}

func TestDowngradeSnapshotsToLegacyJSONBatched(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_batched_downgrade"
	mustHost(t, s, ws, hostID, "batched-downgrade-host")
	const snapshotCount = 140
	base := ts(2026, 10, 14, 10, 0, 0)
	wantNames := make(map[string]string, snapshotCount)
	for i := 0; i < snapshotCount; i++ {
		stamp := base.Add(time.Duration(i) * time.Minute)
		id := fmt.Sprintf("snap_batch_dg_%03d", i)
		pkgName := fmt.Sprintf("batch-dg-pkg-%03d", i)
		collectors := fmt.Sprintf(`{"ssh":{"Present":true,"Status":"complete","Idx":%d}}`, i)
		wantNames[id] = pkgName
		if _, _, err := s.AcceptSnapshotWithEvidenceAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "batched-downgrade-host"},
			models.Snapshot{ID: id, CollectedAt: stamp, CreatedAt: stamp, Facts: models.SnapshotFacts{
				Host:         models.HostMetadata{Hostname: "batched-downgrade-host"},
				SnapshotMode: models.SnapshotModeFull,
				Packages:     []models.PackageInfo{{Name: pkgName, Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}},
			}}, nil, nil,
			&models.SnapshotEvidenceMeta{
				WorkspaceID: ws, SnapshotID: id, HostID: hostID,
				EvidenceEpoch: "epoch-batch", CollectorsJSON: collectors, CollectedAtPresent: true, CreatedMs: stamp.UnixMilli(),
			}, false, "", 0); err != nil {
			t.Fatalf("accept snapshot %d: %v", i, err)
		}
	}
	var planDetail string
	if err := s.db.QueryRowContext(ctx,
		`EXPLAIN QUERY PLAN SELECT workspace_id, snapshot_id, collectors_encoding, collectors_json, collectors_blob, collectors_raw_len, collectors_sha256
		 FROM snapshot_evidence_meta
		 WHERE collectors_encoding != 0 AND (workspace_id, snapshot_id) > (?, ?)
		 ORDER BY workspace_id ASC, snapshot_id ASC LIMIT 128`, "", "").Scan(new(int), new(int), new(int), &planDetail); err != nil {
		t.Fatalf("explain evidence downgrade query: %v", err)
	}
	if !strings.Contains(planDetail, "SEARCH snapshot_evidence_meta USING PRIMARY KEY") {
		t.Fatalf("evidence downgrade plan = %q, want PRIMARY KEY range SEARCH", planDetail)
	}
	converted, err := s.DowngradeSnapshotsToLegacyJSON(ctx)
	if err != nil || converted != snapshotCount {
		t.Fatalf("DowngradeSnapshotsToLegacyJSON = (%d, %v), want (%d, nil)", converted, err, snapshotCount)
	}
	var nonLegacySnapshots, nonLegacyEvidence, blocks int
	if err := s.db.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM snapshots WHERE facts_encoding != 0 OR facts_blob IS NOT NULL OR facts_raw_len != 0 OR facts_sha256 IS NOT NULL OR pkg_block_digest != '' OR container_pkg_block_digest != ''),
		        (SELECT COUNT(*) FROM snapshot_evidence_meta WHERE collectors_encoding != 0 OR collectors_blob IS NOT NULL OR collectors_raw_len != 0 OR collectors_sha256 IS NOT NULL),
		        (SELECT COUNT(*) FROM snapshot_inventory_blocks)`).Scan(&nonLegacySnapshots, &nonLegacyEvidence, &blocks); err != nil {
		t.Fatalf("query downgraded state: %v", err)
	}
	if nonLegacySnapshots != 0 || nonLegacyEvidence != 0 || blocks != 0 {
		t.Fatalf("downgraded state non_legacy_snapshots=%d non_legacy_evidence=%d blocks=%d, want all 0", nonLegacySnapshots, nonLegacyEvidence, blocks)
	}
	listed, err := s.ListHostSnapshots(ctx, ws, hostID, snapshotCount)
	if err != nil || len(listed) != snapshotCount {
		t.Fatalf("ListHostSnapshots after downgrade = %d rows, err=%v, want %d", len(listed), err, snapshotCount)
	}
	for _, snap := range listed {
		wantName, ok := wantNames[snap.ID]
		if !ok {
			t.Fatalf("unexpected downgraded snapshot %s", snap.ID)
		}
		if len(snap.Facts.Packages) != 1 || snap.Facts.Packages[0].Name != wantName {
			t.Fatalf("downgraded snapshot %s packages = %+v, want %s", snap.ID, snap.Facts.Packages, wantName)
		}
	}
	for i := 0; i < snapshotCount; i++ {
		id := fmt.Sprintf("snap_batch_dg_%03d", i)
		meta, err := s.GetSnapshotEvidenceMeta(ctx, ws, id)
		want := fmt.Sprintf(`{"ssh":{"Present":true,"Status":"complete","Idx":%d}}`, i)
		if err != nil || meta.CollectorsJSON != want {
			t.Fatalf("GetSnapshotEvidenceMeta %s = %+v, err=%v", id, meta, err)
		}
	}
}

func TestDowngradePreflightRejectsEmptyAndNullSnapshotIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		id   any
	}{
		{name: "empty_id", id: ""},
		{name: "null_id", id: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newTestStore(t)
			const ws = models.DefaultWorkspaceID
			const hostID = "h_invalid_dg_id"
			mustHost(t, s, ws, hostID, "invalid-dg-host")
			t0 := ts(2026, 10, 14, 12, 0, 0)
			if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "invalid-dg-host"},
				models.Snapshot{ID: "snap_valid_dg", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "invalid-dg-host"},
					Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}},
				}}, nil, nil, false, "", 0); err != nil {
				t.Fatalf("accept valid snapshot: %v", err)
			}
			var encBlob, encSHA []byte
			var rawLen int
			var pkgDigest string
			if err := s.db.QueryRowContext(ctx,
				`SELECT facts_blob, facts_raw_len, facts_sha256, pkg_block_digest FROM snapshots WHERE id = 'snap_valid_dg'`).Scan(&encBlob, &rawLen, &encSHA, &pkgDigest); err != nil {
				t.Fatalf("load valid snapshot columns: %v", err)
			}
			if _, err := s.db.ExecContext(ctx,
				`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json, facts_encoding, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest)
				 VALUES(?, ?, ?, ?, ?, '{}', 1, ?, ?, ?, ?)`,
				tc.id, ws, hostID, formatTime(t0), formatTime(t0), encBlob, rawLen, encSHA, pkgDigest); err != nil {
				t.Fatalf("insert invalid id snapshot: %v", err)
			}
			if _, err := s.DowngradeSnapshotsToLegacyJSON(ctx); err == nil {
				t.Fatalf("expected downgrade to reject %s snapshot", tc.name)
			}
			var blocks int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks`).Scan(&blocks); err != nil || blocks != 1 {
				t.Fatalf("blocks after aborted downgrade = %d (err=%v), want 1 intact", blocks, err)
			}
		})
	}
}

func TestInventoryBlockCorruptError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const hostID = "h_inventory_corrupt_err"
	mustHost(t, s, ws, hostID, "inventory-corrupt-host")
	pkgs := []models.PackageInfo{{Name: "corrupt-pkg", Version: "1.0.0", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	cpkgs := []models.ContainerPackageInfo{
		{ContainerID: "corrupt-c1", ContainerName: "corrupt-container", Image: "corrupt:1", Name: "corrupt-np", Version: "1.0", Ecosystem: "Alpine", Manager: "apk"},
	}
	_, pkgDigest, err := models.CanonicalPackagesJSON(pkgs)
	if err != nil {
		t.Fatalf("digest packages: %v", err)
	}
	_, cpkgDigest, err := models.CanonicalContainerPackagesJSON(cpkgs)
	if err != nil {
		t.Fatalf("digest container packages: %v", err)
	}
	t0 := ts(2026, 10, 15, 10, 0, 0)
	if _, _, err := s.AcceptSnapshotAtomic(ctx, ws, models.Host{ID: hostID, Hostname: "inventory-corrupt-host"},
		models.Snapshot{ID: "snap_inventory_corrupt", CollectedAt: t0, CreatedAt: t0, Facts: models.SnapshotFacts{
			Host:              models.HostMetadata{Hostname: "inventory-corrupt-host"},
			Packages:          pkgs,
			ContainerPackages: cpkgs,
		}}, nil, nil, false, "", 0); err != nil {
		t.Fatalf("accept snapshot: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		ws, hostID, models.InventoryBlockKindPackages, pkgDigest); err != nil {
		t.Fatalf("corrupt packages block: %v", err)
	}
	if _, err := s.GetSnapshotInventoryPackages(ctx, ws, hostID, pkgDigest); !errors.Is(err, store.ErrInventoryBlockCorrupt) {
		t.Fatalf("GetSnapshotInventoryPackages corrupt block error = %v, want ErrInventoryBlockCorrupt", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE snapshot_inventory_blocks SET payload_blob = X'00' WHERE workspace_id = ? AND host_id = ? AND kind = ? AND digest = ?`,
		ws, hostID, models.InventoryBlockKindContainerPackage, cpkgDigest); err != nil {
		t.Fatalf("corrupt container packages block: %v", err)
	}
	if _, err := s.GetSnapshotInventoryContainerPackages(ctx, ws, hostID, cpkgDigest); !errors.Is(err, store.ErrInventoryBlockCorrupt) {
		t.Fatalf("GetSnapshotInventoryContainerPackages corrupt block error = %v, want ErrInventoryBlockCorrupt", err)
	}
}

type pruneBatchRecord struct {
	deleted    int64
	batchBytes int64
}

type pruneCandidateRecord struct {
	createdAt      string
	size           int64
	pkgDigest      string
	cpkgDigest     string
	pkgBlockBytes  int64
	cpkgBlockBytes int64
}

func TestPruneBatchBoundariesAndSharedBlockCharge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	makePkgs := func(prefix string, count int) []models.PackageInfo {
		pkgs := make([]models.PackageInfo, 0, count)
		for i := 0; i < count; i++ {
			pkgs = append(pkgs, models.PackageInfo{
				Name:      fmt.Sprintf("%s-pkg-%04d", prefix, i),
				Version:   fmt.Sprintf("%d.%d.%d", i%7, i%11, i%13),
				Arch:      "amd64",
				Ecosystem: "Ubuntu 24.04",
				Manager:   "dpkg",
			})
		}
		return pkgs
	}
	seedOld := func(t *testing.T, prefix string, shared bool) (*SQLiteStore, []string, time.Time) {
		t.Helper()
		s, _ := testdb.OpenFile(t, sqliteTestTemplate, "vulnfrog.db", Open)
		const ws = models.DefaultWorkspaceID
		const hostID = "h_prune_batch"
		mustHost(t, s, ws, hostID, hostID)
		now := ts(2026, 12, 4, 12, 0, 0)
		oldBase := now.AddDate(0, 0, -30)
		oldIDs := make([]string, 0, 4)
		sharedPkgs := makePkgs(prefix, 400)
		for i := 0; i < 4; i++ {
			at := oldBase.Add(time.Duration(i) * time.Minute)
			id := fmt.Sprintf("%s_old_%d", prefix, i)
			pkgs := sharedPkgs
			if !shared {
				pkgs = makePkgs(fmt.Sprintf("%s%d", prefix, i), 160)
			}
			if err := s.CreateSnapshot(ctx, models.Snapshot{
				ID: id, WorkspaceID: ws, HostID: hostID, CollectedAt: at, CreatedAt: at,
				Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}, Packages: pkgs},
			}); err != nil {
				t.Fatalf("create old snapshot %d: %v", i, err)
			}
			oldIDs = append(oldIDs, id)
		}
		recent := now.Add(-time.Hour)
		if err := s.CreateSnapshot(ctx, models.Snapshot{
			ID: prefix + "_recent", WorkspaceID: ws, HostID: hostID, CollectedAt: recent, CreatedAt: recent,
			Facts: models.SnapshotFacts{Host: models.HostMetadata{Hostname: hostID}},
		}); err != nil {
			t.Fatalf("create recent snapshot: %v", err)
		}
		return s, oldIDs, now
	}
	getCandidates := func(t *testing.T, s *SQLiteStore, now time.Time) []pruneCandidateRecord {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, snapshotPruneCandidateQuery, formatTime(now.AddDate(0, 0, -7)), 500)
		if err != nil {
			t.Fatalf("query prune candidates: %v", err)
		}
		defer rows.Close()
		out := []pruneCandidateRecord{}
		for rows.Next() {
			var rec pruneCandidateRecord
			var rowid, size, pkgBytes, cpkgBytes int64
			var wsID, hostID string
			if err := rows.Scan(&rowid, &rec.createdAt, &size, &wsID, &hostID, &rec.pkgDigest, &rec.cpkgDigest, &pkgBytes, &cpkgBytes); err != nil {
				t.Fatalf("scan prune candidate: %v", err)
			}
			rec.size = size
			rec.pkgBlockBytes = pkgBytes
			rec.cpkgBlockBytes = cpkgBytes
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("prune candidate rows: %v", err)
		}
		return out
	}

	t.Run("distinct blocks split into multiple batches within budget", func(t *testing.T) {
		s, oldIDs, now := seedOld(t, "distinct", false)
		candidates := getCandidates(t, s, now)
		if len(candidates) != 4 {
			t.Fatalf("prune candidates = %d, want 4", len(candidates))
		}
		rowBytes := make([]int64, len(candidates))
		var combinedBlockBytes int64
		for i, c := range candidates {
			rowBytes[i] = c.size + c.pkgBlockBytes + c.cpkgBlockBytes
			combinedBlockBytes += c.pkgBlockBytes + c.cpkgBlockBytes
		}
		budget := rowBytes[0] + rowBytes[1]
		if budget <= 0 || combinedBlockBytes <= budget {
			t.Fatalf("invalid budget=%d combined_blocks=%d row_bytes=%v", budget, combinedBlockBytes, rowBytes)
		}
		batches := []pruneBatchRecord{}
		s.onPruneBatch = func(deleted, batchBytes int64) {
			batches = append(batches, pruneBatchRecord{deleted: deleted, batchBytes: batchBytes})
		}
		s.snapshotPruneByteBudget.Store(budget)
		pruned, err := s.PruneExpiredHistory(ctx, 7, now)
		if err != nil || pruned != 4 {
			t.Fatalf("PruneExpiredHistory = (%d, %v), want (4, nil)", pruned, err)
		}
		if len(batches) < 2 {
			t.Fatalf("prune batches = %+v, want at least 2", batches)
		}
		var totalDeleted int64
		for _, b := range batches {
			if b.batchBytes > budget {
				t.Fatalf("prune batch bytes = %d exceeds budget %d (batches=%+v)", b.batchBytes, budget, batches)
			}
			totalDeleted += b.deleted
		}
		if totalDeleted != 4 {
			t.Fatalf("total deleted across batches = %d, want 4", totalDeleted)
		}
		for _, id := range oldIDs {
			if _, err := s.GetSnapshot(ctx, models.DefaultWorkspaceID, id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("pruned snapshot %s error = %v, want ErrNotFound", id, err)
			}
		}
	})

	t.Run("shared block charged once per batch deletes all in one batch", func(t *testing.T) {
		s, oldIDs, now := seedOld(t, "shared", true)
		candidates := getCandidates(t, s, now)
		if len(candidates) != 4 {
			t.Fatalf("prune candidates = %d, want 4", len(candidates))
		}
		blockBytes := candidates[0].pkgBlockBytes + candidates[0].cpkgBlockBytes
		var sumRow int64
		for _, c := range candidates {
			if c.pkgDigest != candidates[0].pkgDigest {
				t.Fatalf("expected shared packages digest, got %q and %q", c.pkgDigest, candidates[0].pkgDigest)
			}
			if c.pkgBlockBytes+c.cpkgBlockBytes != blockBytes {
				t.Fatalf("candidate block bytes = %d, want %d", c.pkgBlockBytes+c.cpkgBlockBytes, blockBytes)
			}
			sumRow += c.size
		}
		budget := blockBytes + sumRow
		if !(blockBytes < budget && budget < 2*blockBytes) {
			t.Fatalf("budget %d does not satisfy blockSize=%d < budget < 2*blockSize=%d (row total %d)", budget, blockBytes, 2*blockBytes, sumRow)
		}
		batches := []pruneBatchRecord{}
		s.onPruneBatch = func(deleted, batchBytes int64) {
			batches = append(batches, pruneBatchRecord{deleted: deleted, batchBytes: batchBytes})
		}
		s.snapshotPruneByteBudget.Store(budget)
		pruned, err := s.PruneExpiredHistory(ctx, 7, now)
		if err != nil || pruned != 4 {
			t.Fatalf("PruneExpiredHistory = (%d, %v), want (4, nil)", pruned, err)
		}
		if len(batches) != 1 {
			t.Fatalf("prune batches = %+v, want 1 batch for shared block", batches)
		}
		if batches[0].deleted != 4 || batches[0].batchBytes > budget {
			t.Fatalf("shared prune batch = %+v, want deleted=4 batchBytes<=%d", batches[0], budget)
		}
		for _, id := range oldIDs {
			if _, err := s.GetSnapshot(ctx, models.DefaultWorkspaceID, id); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("pruned snapshot %s error = %v, want ErrNotFound", id, err)
			}
		}
		var blocks int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshot_inventory_blocks`).Scan(&blocks); err != nil || blocks != 0 {
			t.Fatalf("inventory blocks after shared prune = %d, err=%v, want 0", blocks, err)
		}
	})
}
