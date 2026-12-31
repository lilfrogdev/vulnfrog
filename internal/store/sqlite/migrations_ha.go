package sqlite

var migrationHACoordination = migration{
	version: 31,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS ha_rate_limits (
			bucket_key TEXT PRIMARY KEY,
			count INTEGER NOT NULL CHECK(count > 0),
			reset_at TEXT NOT NULL,
			allowed INTEGER NOT NULL DEFAULT 1 CHECK(allowed IN (0,1))
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_ha_rate_limits_reset ON ha_rate_limits(reset_at)`,
		`CREATE TABLE IF NOT EXISTS ha_stream_leases (
			workspace_id TEXT NOT NULL,
			principal_id TEXT NOT NULL,
			stream_id TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, principal_id, stream_id)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_ha_stream_leases_principal ON ha_stream_leases(workspace_id, principal_id, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_ha_stream_leases_expiry ON ha_stream_leases(expires_at)`,
		`CREATE TABLE IF NOT EXISTS ha_replay_nonces (
			scope TEXT NOT NULL,
			nonce_hash TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			PRIMARY KEY (scope, nonce_hash)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_ha_replay_nonces_expiry ON ha_replay_nonces(expires_at)`,
	},
}
