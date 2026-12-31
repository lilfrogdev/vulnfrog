package sqlite

var migrationK8sOCIPersistence = migration{
	version: 28,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS k8s_posture_snapshots (
			id INTEGER PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			cluster_name TEXT NOT NULL,
			cloud_provider TEXT NOT NULL,
			complete INTEGER NOT NULL,
			posture_score INTEGER NOT NULL,
			posture_findings_count INTEGER NOT NULL,
			audit_findings_count INTEGER NOT NULL,
			attack_paths_count INTEGER NOT NULL,
			posture_json BLOB NOT NULL,
			audit_json BLOB NOT NULL,
			attack_paths_json BLOB NOT NULL,
			warnings_json BLOB NOT NULL,
			evaluated_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_k8s_posture_cluster ON k8s_posture_snapshots(workspace_id, cluster_name, evaluated_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_k8s_posture_workspace ON k8s_posture_snapshots(workspace_id, evaluated_at DESC, id DESC, cluster_name)`,
		`CREATE TABLE IF NOT EXISTS oci_digest_scans (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			image_digest TEXT NOT NULL,
			platform TEXT NOT NULL,
			registry TEXT NOT NULL,
			repository TEXT NOT NULL,
			image_ref TEXT NOT NULL,
			complete INTEGER NOT NULL,
			total_packages INTEGER NOT NULL,
			total_vulns INTEGER NOT NULL,
			critical_vulns INTEGER NOT NULL,
			high_vulns INTEGER NOT NULL,
			medium_vulns INTEGER NOT NULL,
			low_vulns INTEGER NOT NULL,
			vex_suppressed INTEGER NOT NULL,
			report_json BLOB NOT NULL,
			scanned_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY(workspace_id, image_digest, platform)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oci_scans_workspace ON oci_digest_scans(workspace_id, scanned_at DESC)`,
	},
}
