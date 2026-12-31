package sqlite

var migrationCloudPosture = migration{
	version: 34,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS cloud_posture_snapshots (
			id TEXT NOT NULL,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			provider TEXT NOT NULL CHECK (provider IN ('aws','gcp','azure')),
			account_id TEXT NOT NULL,
			region TEXT NOT NULL,
			collected_at TEXT NOT NULL,
			received_at TEXT NOT NULL,
			coverage_status TEXT NOT NULL CHECK (coverage_status IN ('complete','partial','skipped','truncated')),
			asset_count INTEGER NOT NULL CHECK (asset_count >= 0),
			finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
			content_hash TEXT NOT NULL,
			coverage_json BLOB NOT NULL,
			assets_json BLOB NOT NULL,
			findings_json BLOB NOT NULL,
			PRIMARY KEY (workspace_id, id)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_cloud_posture_account ON cloud_posture_snapshots(workspace_id, provider, account_id, collected_at DESC, received_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cloud_posture_workspace ON cloud_posture_snapshots(workspace_id, collected_at DESC, received_at DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS cloud_assets (
			workspace_id TEXT NOT NULL,
			snapshot_id TEXT NOT NULL,
			ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
			asset_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			region TEXT NOT NULL,
			public_exposed INTEGER NOT NULL CHECK (public_exposed IN (0,1)),
			PRIMARY KEY (workspace_id, snapshot_id, ordinal),
			FOREIGN KEY (workspace_id, snapshot_id) REFERENCES cloud_posture_snapshots(workspace_id, id) ON DELETE CASCADE
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_cloud_assets_kind ON cloud_assets(workspace_id, kind, public_exposed)`,
	},
}
