package sqlite

var migrationDelegation = migration{
	version: 29,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS delegated_grants (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			root_grant_id TEXT NOT NULL,
			parent_grant_id TEXT,
			parent_principal_id TEXT NOT NULL,
			parent_principal_type TEXT NOT NULL,
			child_subject TEXT NOT NULL,
			depth INTEGER NOT NULL CHECK(depth >= 1 AND depth <= 4),
			token_hash TEXT NOT NULL UNIQUE,
			allowed_tools_json TEXT NOT NULL DEFAULT '[]',
			allowed_perms_json TEXT NOT NULL DEFAULT '[]',
			resource_scope_json TEXT NOT NULL DEFAULT '{}',
			single_use INTEGER NOT NULL DEFAULT 1,
			max_uses INTEGER NOT NULL DEFAULT 1 CHECK(max_uses >= 1),
			use_count INTEGER NOT NULL DEFAULT 0 CHECK(use_count >= 0 AND use_count <= max_uses),
			consumed_at TEXT,
			revoked_at TEXT,
			revoked_reason TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_delegated_grants_created ON delegated_grants(workspace_id, created_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_delegated_grants_parent ON delegated_grants(workspace_id, parent_grant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_delegated_grants_root ON delegated_grants(workspace_id, root_grant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_delegated_grants_principal ON delegated_grants(workspace_id, parent_principal_type, parent_principal_id)`,
		`CREATE TABLE IF NOT EXISTS delegation_receipts (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL,
			grant_id TEXT NOT NULL,
			root_grant_id TEXT NOT NULL,
			parent_grant_id TEXT,
			parent_identity TEXT NOT NULL,
			child_identity TEXT NOT NULL,
			event_type TEXT NOT NULL CHECK(event_type IN ('minted','consumed','denied','revoked','cascade_revoked')),
			tool_name TEXT NOT NULL DEFAULT '',
			attenuated_scope_json TEXT NOT NULL DEFAULT '{}',
			outcome TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			governance_seq INTEGER NOT NULL DEFAULT 0,
			receipt_hash TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_delegation_receipts_created ON delegation_receipts(workspace_id, created_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_delegation_receipts_grant ON delegation_receipts(workspace_id, grant_id, created_at ASC, id ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_delegation_receipts_root ON delegation_receipts(workspace_id, root_grant_id, created_at ASC, id ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_delegation_receipts_child ON delegation_receipts(workspace_id, child_identity, created_at DESC, id DESC)`,
		`CREATE TRIGGER IF NOT EXISTS trg_delegation_receipts_no_update BEFORE UPDATE ON delegation_receipts
		 BEGIN SELECT RAISE(ABORT, 'delegation_receipts is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_delegation_receipts_no_delete BEFORE DELETE ON delegation_receipts
		 BEGIN SELECT RAISE(ABORT, 'delegation_receipts is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_delegation_receipts_no_replace BEFORE INSERT ON delegation_receipts
		 WHEN EXISTS (SELECT 1 FROM delegation_receipts WHERE id = NEW.id)
		 BEGIN SELECT RAISE(ABORT, 'delegation_receipts is immutable'); END`,
	},
}
