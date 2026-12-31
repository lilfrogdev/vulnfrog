package sqlite

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestK8sOCIMigrationFromV27(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "v27.db")
	if err := openLegacyEnterpriseDB(t, path, 27).Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version int
	if err := db.reader().QueryRowContext(t.Context(), `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != expectedSchemaVersion {
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", version, err, expectedSchemaVersion)
	}
	if _, err := db.ListK8sClusters(t.Context(), models.DefaultWorkspaceID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ListOCIScanMetadata(t.Context(), models.DefaultWorkspaceID, store.OCIScanFilter{}); err != nil {
		t.Fatal(err)
	}
}

func TestK8sOCIReopenAndIsolation(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "scans.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ws := models.DefaultWorkspaceID
	const other = "other"
	if err := db.EnsureWorkspace(ctx, models.Workspace{ID: other, Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := store.K8sPostureSnapshot{WorkspaceID: ws, ClusterName: "shared", EvaluatedAt: now, Complete: true, PostureJSON: []byte(`{"findings":[]}`)}
	for _, score := range []int{90, 80, 70} {
		rec.PostureScore = score
		if err := db.SaveK8sPostureSnapshot(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	rec.ClusterName = "older"
	rec.EvaluatedAt = now.Add(-time.Hour)
	if err := db.SaveK8sPostureSnapshot(ctx, rec); err != nil {
		t.Fatal(err)
	}
	rec.WorkspaceID, rec.ClusterName, rec.PostureScore = other, "shared", 1
	if err := db.SaveK8sPostureSnapshot(ctx, rec); err != nil {
		t.Fatal(err)
	}
	image := store.OCIScanMetadata{
		WorkspaceID: ws, ImageDigest: "sha256:" + strings.Repeat("b", 64), Platform: "linux/amd64", Registry: "ghcr.io",
		Repository: "team/web", ImageRef: "ghcr.io/team/web:latest", ScannedAt: now, ReportJSON: []byte(`{"summary":{}}`),
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64", "linux/arm64"} {
		image.Platform = platform
		image.ScannedAt = image.ScannedAt.Add(time.Minute)
		image.TotalVulns++
		if err := db.UpsertOCIScanMetadata(ctx, image); err != nil {
			t.Fatal(err)
		}
	}
	image.WorkspaceID, image.TotalVulns = other, 99
	if err := db.UpsertOCIScanMetadata(ctx, image); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	history, err := db.ListK8sPostureSnapshots(ctx, ws, "shared", 2)
	if err != nil || len(history) != 2 || history[0].PostureScore != 70 || history[1].PostureScore != 80 || history[0].ID <= history[1].ID ||
		!history[0].EvaluatedAt.Equal(now) || string(history[0].AttackPathsJSON) != "[]" || string(history[0].WarningsJSON) != "[]" {
		t.Fatalf("history=%+v err=%v", history, err)
	}
	clusters, err := db.ListK8sClusters(ctx, ws, 0)
	if err != nil || len(clusters) != 2 || clusters[0].ID != history[0].ID || clusters[1].ClusterName != "older" || clusters[0].PostureJSON != nil {
		t.Fatalf("clusters=%+v err=%v", clusters, err)
	}
	foreign, err := db.GetLatestK8sPostureSnapshot(ctx, other, "shared")
	if err != nil || foreign.PostureScore != 1 {
		t.Fatalf("foreign=%+v err=%v", foreign, err)
	}
	if _, err := db.GetLatestK8sPostureSnapshot(ctx, other, "older"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign lookup: %v", err)
	}
	latest, err := db.GetOCIScanMetadata(ctx, ws, image.ImageDigest, "")
	if err != nil || latest.Platform != "linux/arm64" || latest.TotalVulns != 3 || !latest.ScannedAt.Equal(image.ScannedAt) || string(latest.ReportJSON) != string(image.ReportJSON) {
		t.Fatalf("latest=%+v err=%v", latest, err)
	}
	amd, err := db.GetOCIScanMetadata(ctx, ws, image.ImageDigest, "linux/amd64")
	if err != nil || amd.TotalVulns != 1 {
		t.Fatalf("amd=%+v err=%v", amd, err)
	}
	if _, err := db.GetOCIScanMetadata(ctx, other, image.ImageDigest, "linux/amd64"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign image: %v", err)
	}
	filter := store.OCIScanFilter{Registry: image.Registry, Repository: image.Repository, Digest: image.ImageDigest, Query: "TEAM/WEB", Platform: "linux/arm64"}
	images, err := db.ListOCIScanMetadata(ctx, ws, filter)
	if err != nil || len(images) != 1 || images[0].TotalVulns != 3 || images[0].ReportJSON != nil {
		t.Fatalf("images=%+v err=%v", images, err)
	}
	for _, f := range []store.OCIScanFilter{{Registry: "other"}, {Repository: "other"}, {Digest: "other"}, {Platform: "other"}, {Query: "%"}, {ImageRef: "team/web"}} {
		if got, err := db.ListOCIScanMetadata(ctx, ws, f); err != nil || len(got) != 0 {
			t.Fatalf("filter %+v: %+v err=%v", f, got, err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM workspaces WHERE id=?`, other); err != nil {
		t.Fatal(err)
	}
	if got, err := db.ListK8sClusters(ctx, other, 10); err != nil || len(got) != 0 {
		t.Fatalf("orphaned clusters: %+v err=%v", got, err)
	}
	if got, err := db.ListOCIScanMetadata(ctx, other, store.OCIScanFilter{}); err != nil || len(got) != 0 {
		t.Fatalf("orphaned scans: %+v err=%v", got, err)
	}
}

func TestK8sOCIBounds(t *testing.T) {
	ctx := t.Context()
	db := newTestStore(t)
	ws := models.DefaultWorkspaceID
	snap := store.K8sPostureSnapshot{WorkspaceID: ws, ClusterName: "large"}
	scan := store.OCIScanMetadata{WorkspaceID: ws, ImageDigest: "digest", ReportJSON: []byte("{}")}
	const series = `WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<205) `
	stamp := formatTime(time.Now().Add(-time.Hour))
	if _, err := db.db.ExecContext(ctx, series+`INSERT INTO k8s_posture_snapshots
		SELECT NULL, ?, 'large', '', 1, 90, 0, 0, 0, '{}', 'null', '[]', '[]', ?, ? FROM n`, ws, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, series+`INSERT INTO oci_digest_scans
		SELECT ?, 'digest-'||i, '', '', '', '', 1, 0, 0, 0, 0, 0, 0, 0, '{}', ?, ? FROM n`, ws, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveK8sPostureSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ limit, want int }{{0, 50}, {3, 3}, {1000, 200}} {
		rows, err := db.ListK8sPostureSnapshots(ctx, ws, "large", tc.limit)
		if err != nil || len(rows) != tc.want {
			t.Fatalf("history length=%d, err=%v", len(rows), err)
		}
		images, err := db.ListOCIScanMetadata(ctx, ws, store.OCIScanFilter{Limit: tc.limit})
		if err != nil || len(images) != tc.want {
			t.Fatalf("image count=%d, err=%v", len(images), err)
		}
	}
	var retained int
	if err := db.db.QueryRowContext(ctx, `SELECT count(*) FROM k8s_posture_snapshots WHERE workspace_id=? AND cluster_name=?`, ws, "large").Scan(&retained); err != nil || retained != 200 {
		t.Fatalf("retained %d rows: %v", retained, err)
	}
	if _, err := db.db.ExecContext(ctx, series+`INSERT INTO k8s_posture_snapshots
		SELECT NULL, ?, 'cluster-'||i, '', 1, 90, 0, 0, 0, '{}', 'null', '[]', '[]', ?, ? FROM n`, ws, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if clusters, err := db.ListK8sClusters(ctx, ws, 1000); err != nil || len(clusters) != 200 {
		t.Fatalf("clusters=%d, err=%v", len(clusters), err)
	}
	seen := 0
	err := db.VisitLatestK8sAttackPaths(ctx, ws, func(raw json.RawMessage) (bool, error) {
		seen++
		return true, nil
	})
	if err != nil || seen != 206 {
		t.Fatalf("visited %d clusters: %v", seen, err)
	}
	snap.PostureJSON = json.RawMessage(`"` + strings.Repeat("a", store.MaxK8sOCIJSONBytes-2) + `"`)
	if err := db.SaveK8sPostureSnapshot(ctx, snap); !errors.Is(err, store.ErrK8sOCITooLarge) {
		t.Fatalf("combined size: %v", err)
	}
	scan.ReportJSON = append(snap.PostureJSON, ' ')
	if err := db.UpsertOCIScanMetadata(ctx, scan); !errors.Is(err, store.ErrK8sOCITooLarge) {
		t.Fatalf("report size: %v", err)
	}
	for _, rec := range []store.K8sPostureSnapshot{{WorkspaceID: ws}, {ClusterName: "missing"}, {WorkspaceID: ws, ClusterName: "bad", PostureJSON: []byte("{")}} {
		if err := db.SaveK8sPostureSnapshot(ctx, rec); err == nil {
			t.Fatalf("accepted %+v", rec)
		}
	}
	for _, rec := range []store.OCIScanMetadata{{WorkspaceID: ws, ReportJSON: []byte("{}")}, {ImageDigest: "x", ReportJSON: []byte("{}")}, {WorkspaceID: ws, ImageDigest: "x", ReportJSON: []byte("{")}} {
		if err := db.UpsertOCIScanMetadata(ctx, rec); err == nil {
			t.Fatalf("accepted %+v", rec)
		}
	}
	if _, err := db.ListK8sClusters(ctx, " ", 1); err == nil {
		t.Fatal("blank workspace")
	}
	if _, err := db.ListK8sPostureSnapshots(ctx, ws, "", 1); err == nil {
		t.Fatal("blank cluster")
	}
	if _, err := db.GetOCIScanMetadata(ctx, ws, "", ""); err == nil {
		t.Fatal("blank digest")
	}
	if _, err := db.ListOCIScanMetadata(ctx, "", store.OCIScanFilter{}); err == nil {
		t.Fatal("blank workspace")
	}
}
