package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.K8sOCIStore = (*SQLiteStore)(nil)

const maxScanHistory = 200

func scanListLimit(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, maxScanHistory)
}

func checkScanJSON(parts ...json.RawMessage) error {
	remaining := store.MaxK8sOCIJSONBytes
	for _, part := range parts {
		remaining -= len(part)
		if remaining < 0 {
			return store.ErrK8sOCITooLarge
		}
		if !json.Valid(part) {
			return errors.New("invalid scan JSON")
		}
	}
	return nil
}

func checkScanScope(workspaceID string, fields ...string) error {
	if strings.TrimSpace(workspaceID) == "" {
		return errors.New("workspace_id is required")
	}
	for _, field := range fields {
		if strings.TrimSpace(field) == "" || len(field) > 4096 {
			return errors.New("invalid cluster name or image digest")
		}
	}
	return nil
}

func (s *SQLiteStore) SaveK8sPostureSnapshot(ctx context.Context, rec store.K8sPostureSnapshot) error {
	rec.ClusterName = strings.TrimSpace(rec.ClusterName)
	if err := checkScanScope(rec.WorkspaceID, rec.ClusterName); err != nil {
		return err
	}
	if len(rec.CloudProvider) > 4096 {
		return store.ErrK8sOCITooLarge
	}
	if len(rec.PostureJSON) == 0 {
		rec.PostureJSON = []byte("null")
	}
	if len(rec.AuditJSON) == 0 {
		rec.AuditJSON = []byte("null")
	}
	if len(rec.AttackPathsJSON) == 0 {
		rec.AttackPathsJSON = []byte("[]")
	}
	if len(rec.WarningsJSON) == 0 {
		rec.WarningsJSON = []byte("[]")
	}
	if err := checkScanJSON(rec.PostureJSON, rec.AuditJSON, rec.AttackPathsJSON, rec.WarningsJSON); err != nil {
		return err
	}
	rec.CreatedAt = time.Now().UTC()
	if rec.EvaluatedAt.IsZero() {
		rec.EvaluatedAt = rec.CreatedAt
	}
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO k8s_posture_snapshots (
		workspace_id, cluster_name, cloud_provider, complete, posture_score, posture_findings_count,
		audit_findings_count, attack_paths_count, posture_json, audit_json, attack_paths_json,
		warnings_json, evaluated_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.WorkspaceID, rec.ClusterName, rec.CloudProvider, rec.Complete, rec.PostureScore, rec.PostureFindingsCount,
			rec.AuditFindingsCount, rec.AttackPathsCount, []byte(rec.PostureJSON), []byte(rec.AuditJSON), []byte(rec.AttackPathsJSON),
			[]byte(rec.WarningsJSON), formatTime(rec.EvaluatedAt), formatTime(rec.CreatedAt))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM k8s_posture_snapshots WHERE workspace_id=? AND cluster_name=?
		AND id IN (SELECT id FROM k8s_posture_snapshots WHERE workspace_id=? AND cluster_name=?
			ORDER BY evaluated_at DESC, id DESC LIMIT -1 OFFSET ?)`,
			rec.WorkspaceID, rec.ClusterName, rec.WorkspaceID, rec.ClusterName, maxScanHistory)
		return err
	})
}

const k8sSummaryColumns = `id, workspace_id, cluster_name, cloud_provider, complete, posture_score,
	posture_findings_count, audit_findings_count, attack_paths_count, evaluated_at, created_at`

func readK8sRows(rows *sql.Rows) ([]store.K8sPostureSnapshot, error) {
	defer rows.Close()
	out := make([]store.K8sPostureSnapshot, 0)
	for rows.Next() {
		var rec store.K8sPostureSnapshot
		var evaluated, created string
		if err := rows.Scan(&rec.ID, &rec.WorkspaceID, &rec.ClusterName, &rec.CloudProvider, &rec.Complete, &rec.PostureScore,
			&rec.PostureFindingsCount, &rec.AuditFindingsCount, &rec.AttackPathsCount, &evaluated, &created,
			(*[]byte)(&rec.PostureJSON), (*[]byte)(&rec.AuditJSON), (*[]byte)(&rec.AttackPathsJSON), (*[]byte)(&rec.WarningsJSON)); err != nil {
			return nil, err
		}
		rec.EvaluatedAt, rec.CreatedAt = parseTime(evaluated), parseTime(created)
		out = append(out, rec)
	}
	return out, rows.Err()
}

const latestClusterRows = ` FROM k8s_posture_snapshots AS snap
	WHERE workspace_id=? AND id=(SELECT id FROM k8s_posture_snapshots
		WHERE workspace_id=? AND cluster_name=snap.cluster_name ORDER BY evaluated_at DESC, id DESC LIMIT 1)
	ORDER BY evaluated_at DESC, id DESC`

func (s *SQLiteStore) ListK8sClusters(ctx context.Context, workspaceID string, limit int) ([]store.K8sPostureSnapshot, error) {
	if err := checkScanScope(workspaceID); err != nil {
		return nil, err
	}
	rows, err := s.reader().QueryContext(ctx, `SELECT `+k8sSummaryColumns+`, NULL, NULL, NULL, NULL`+latestClusterRows+` LIMIT ?`,
		workspaceID, workspaceID, scanListLimit(limit))
	if err != nil {
		return nil, err
	}
	return readK8sRows(rows)
}

// Stream one cluster at a time so projection and severity filtering precede the result limit.
func (s *SQLiteStore) VisitLatestK8sAttackPaths(ctx context.Context, workspaceID string, visit func(json.RawMessage) (bool, error)) error {
	if err := checkScanScope(workspaceID); err != nil {
		return err
	}
	rows, err := s.reader().QueryContext(ctx, `SELECT attack_paths_json`+latestClusterRows, workspaceID, workspaceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var paths []byte
		if err := rows.Scan(&paths); err != nil {
			return err
		}
		more, err := visit(paths)
		if err != nil || !more {
			return err
		}
	}
	return rows.Err()
}

func (s *SQLiteStore) ListK8sPostureSnapshots(ctx context.Context, workspaceID, clusterName string, limit int) ([]store.K8sPostureSnapshot, error) {
	if err := checkScanScope(workspaceID, clusterName); err != nil {
		return nil, err
	}
	rows, err := s.reader().QueryContext(ctx, `SELECT `+k8sSummaryColumns+`, posture_json, audit_json, attack_paths_json, warnings_json
		FROM k8s_posture_snapshots WHERE workspace_id=? AND cluster_name=?
		ORDER BY evaluated_at DESC, id DESC LIMIT ?`, workspaceID, strings.TrimSpace(clusterName), scanListLimit(limit))
	if err != nil {
		return nil, err
	}
	return readK8sRows(rows)
}

func (s *SQLiteStore) GetLatestK8sPostureSnapshot(ctx context.Context, workspaceID, clusterName string) (*store.K8sPostureSnapshot, error) {
	records, err := s.ListK8sPostureSnapshots(ctx, workspaceID, clusterName, 1)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, store.ErrNotFound
	}
	return &records[0], nil
}

const ociColumns = `workspace_id, image_digest, platform, registry, repository, image_ref, complete, total_packages,
	total_vulns, critical_vulns, high_vulns, medium_vulns, low_vulns, vex_suppressed, scanned_at, updated_at`

func (s *SQLiteStore) UpsertOCIScanMetadata(ctx context.Context, rec store.OCIScanMetadata) error {
	rec.ImageDigest = strings.ToLower(strings.TrimSpace(rec.ImageDigest))
	rec.Platform = strings.ToLower(strings.TrimSpace(rec.Platform))
	if err := checkScanScope(rec.WorkspaceID, rec.ImageDigest); err != nil {
		return err
	}
	if len(rec.Platform) > 256 || len(rec.Registry) > 4096 || len(rec.Repository) > 4096 || len(rec.ImageRef) > 8192 {
		return store.ErrK8sOCITooLarge
	}
	if err := checkScanJSON(rec.ReportJSON); err != nil {
		return err
	}
	rec.UpdatedAt = time.Now().UTC()
	if rec.ScannedAt.IsZero() {
		rec.ScannedAt = rec.UpdatedAt
	}
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO oci_digest_scans (`+ociColumns+`, report_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(workspace_id, image_digest, platform) DO UPDATE SET
			registry=excluded.registry, repository=excluded.repository, image_ref=excluded.image_ref,
			complete=excluded.complete, total_packages=excluded.total_packages, total_vulns=excluded.total_vulns,
			critical_vulns=excluded.critical_vulns, high_vulns=excluded.high_vulns, medium_vulns=excluded.medium_vulns,
			low_vulns=excluded.low_vulns, vex_suppressed=excluded.vex_suppressed, report_json=excluded.report_json,
			scanned_at=excluded.scanned_at, updated_at=excluded.updated_at
		WHERE excluded.scanned_at >= oci_digest_scans.scanned_at`,
			rec.WorkspaceID, rec.ImageDigest, rec.Platform, rec.Registry, rec.Repository, rec.ImageRef, rec.Complete, rec.TotalPackages,
			rec.TotalVulns, rec.CriticalVulns, rec.HighVulns, rec.MediumVulns, rec.LowVulns, rec.VEXSuppressed,
			formatTime(rec.ScannedAt), formatTime(rec.UpdatedAt), []byte(rec.ReportJSON))
		return err
	})
}

func scanOCIRecord(row rowScanner) (store.OCIScanMetadata, error) {
	var rec store.OCIScanMetadata
	var scanned, updated string
	err := row.Scan(&rec.WorkspaceID, &rec.ImageDigest, &rec.Platform, &rec.Registry, &rec.Repository, &rec.ImageRef,
		&rec.Complete, &rec.TotalPackages, &rec.TotalVulns, &rec.CriticalVulns, &rec.HighVulns, &rec.MediumVulns,
		&rec.LowVulns, &rec.VEXSuppressed, &scanned, &updated, (*[]byte)(&rec.ReportJSON))
	rec.ScannedAt, rec.UpdatedAt = parseTime(scanned), parseTime(updated)
	return rec, err
}

func (s *SQLiteStore) ListOCIScanMetadata(ctx context.Context, workspaceID string, f store.OCIScanFilter) ([]store.OCIScanMetadata, error) {
	if err := checkScanScope(workspaceID); err != nil {
		return nil, err
	}
	query := `SELECT ` + ociColumns + `, NULL FROM oci_digest_scans WHERE workspace_id=?`
	args := []any{workspaceID}
	for _, filter := range []struct{ column, value string }{
		{"registry", f.Registry}, {"repository", f.Repository}, {"image_digest", strings.ToLower(f.Digest)},
		{"platform", strings.ToLower(f.Platform)}, {"image_ref", f.ImageRef},
	} {
		if v := strings.TrimSpace(filter.value); v != "" {
			query += " AND " + filter.column + "=?"
			args = append(args, v)
		}
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		query += ` AND (instr(lower(image_ref), ?) OR instr(lower(repository), ?) OR instr(lower(registry), ?) OR instr(image_digest, ?) OR instr(platform, ?))`
		args = append(args, q, q, q, q, q)
	}
	query += ` ORDER BY scanned_at DESC, updated_at DESC, image_digest, platform LIMIT ?`
	rows, err := s.reader().QueryContext(ctx, query, append(args, scanListLimit(f.Limit))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]store.OCIScanMetadata, 0)
	for rows.Next() {
		rec, err := scanOCIRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetOCIScanMetadata(ctx context.Context, workspaceID, digest, platform string) (*store.OCIScanMetadata, error) {
	if err := checkScanScope(workspaceID, digest); err != nil {
		return nil, err
	}
	platform = strings.ToLower(strings.TrimSpace(platform))
	rec, err := scanOCIRecord(s.reader().QueryRowContext(ctx, `SELECT `+ociColumns+`, report_json FROM oci_digest_scans
		WHERE workspace_id=? AND image_digest=? AND (?='' OR platform=?)
		ORDER BY scanned_at DESC, updated_at DESC, platform LIMIT 1`, workspaceID, strings.ToLower(strings.TrimSpace(digest)), platform, platform))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *SQLiteStore) GetOCIScanMetadataByRef(ctx context.Context, workspaceID, imageRef, digest, platform string) (*store.OCIScanMetadata, error) {
	if err := checkScanScope(workspaceID, imageRef); err != nil {
		return nil, err
	}
	digest = strings.ToLower(strings.TrimSpace(digest))
	platform = strings.ToLower(strings.TrimSpace(platform))
	rec, err := scanOCIRecord(s.reader().QueryRowContext(ctx, `SELECT `+ociColumns+`, report_json FROM oci_digest_scans
		WHERE workspace_id=? AND image_ref=? AND (?='' OR image_digest=?) AND (?='' OR platform=?)
		ORDER BY scanned_at DESC, updated_at DESC, image_digest, platform LIMIT 1`,
		workspaceID, strings.TrimSpace(imageRef), digest, digest, platform, platform))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}
