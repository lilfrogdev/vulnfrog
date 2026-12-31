package sqlite

var migrationDecoys = migration{
	version: 30,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS decoy_integrations (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			host_id TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			token_hash TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL,
			max_events_per_minute INTEGER NOT NULL DEFAULT 60,
			last_event_at TEXT,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_decoy_integrations_workspace ON decoy_integrations(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS decoy_replay_nonces (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			integration_id TEXT NOT NULL REFERENCES decoy_integrations(id) ON DELETE CASCADE,
			nonce_hash TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, integration_id, nonce_hash)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_decoy_replay_nonces_expires ON decoy_replay_nonces(expires_at)`,
	},
}
