package sqlite

var migrationEBPFBaseline = migration{
	version: 33,
	statements: []string{
		`CREATE TABLE IF NOT EXISTS ebpf_workload_baselines (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
			workload_key TEXT NOT NULL,
			container_scope TEXT NOT NULL DEFAULT 'host',
			status TEXT NOT NULL DEFAULT 'learning' CHECK (status IN ('learning','candidate','active','frozen')),
			observation_count INTEGER NOT NULL DEFAULT 0,
			critical_alert_count INTEGER NOT NULL DEFAULT 0,
			poisoned INTEGER NOT NULL DEFAULT 0 CHECK (poisoned IN (0,1)),
			poisoned_reason TEXT NOT NULL DEFAULT '',
			processes_json TEXT NOT NULL DEFAULT '[]',
			egress_json TEXT NOT NULL DEFAULT '[]',
			processes_truncated INTEGER NOT NULL DEFAULT 0 CHECK (processes_truncated IN (0,1)),
			egress_truncated INTEGER NOT NULL DEFAULT 0 CHECK (egress_truncated IN (0,1)),
			first_observed_at TEXT NOT NULL,
			last_observed_at TEXT NOT NULL,
			last_critical_alert_at TEXT,
			promoted_at TEXT,
			promoted_by TEXT NOT NULL DEFAULT '',
			frozen_at TEXT,
			frozen_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, host_id, workload_key)
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_ebpf_workload_baselines_ws_host ON ebpf_workload_baselines(workspace_id, host_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_ebpf_workload_baselines_ws_status ON ebpf_workload_baselines(workspace_id, status, updated_at DESC)`,
		`CREATE TRIGGER IF NOT EXISTS trg_hosts_clear_ebpf_workload_baselines AFTER UPDATE OF workspace_id ON hosts
			WHEN OLD.workspace_id <> NEW.workspace_id
			BEGIN
				DELETE FROM ebpf_workload_baselines WHERE host_id = OLD.id AND workspace_id = OLD.workspace_id;
			END`,
	},
}
