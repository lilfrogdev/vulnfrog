package sqlite

import (
	"context"
	"time"
)

type migration struct {
	version    int
	statements []string
}

var migrations = []migration{
	{
		version: 1,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS workspaces (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS policies (
				workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
				min_alert_severity TEXT NOT NULL,
				alert_cooldown_minutes INTEGER NOT NULL,
				cert_warn_days INTEGER NOT NULL,
				cert_high_days INTEGER NOT NULL,
				heartbeat_offline_mins INTEGER NOT NULL,
				enable_osv INTEGER NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS users (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				email TEXT NOT NULL,
				password_hash TEXT NOT NULL,
				role TEXT NOT NULL,
				created_at TEXT NOT NULL,
				UNIQUE(workspace_id, email)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_users_workspace ON users(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS api_keys (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				key_hash TEXT NOT NULL UNIQUE,
				key_prefix TEXT NOT NULL,
				scopes_json TEXT NOT NULL DEFAULT '[]',
				last_used_at TEXT,
				expires_at TEXT,
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_api_keys_workspace ON api_keys(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS enrollment_tokens (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				label TEXT NOT NULL,
				token_hash TEXT NOT NULL UNIQUE,
				token_prefix TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				used_at TEXT,
				used_by_host TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_enrollment_tokens_workspace ON enrollment_tokens(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS hosts (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				hostname TEXT NOT NULL,
				os TEXT NOT NULL DEFAULT '',
				distro TEXT NOT NULL DEFAULT '',
				distro_version TEXT NOT NULL DEFAULT '',
				kernel TEXT NOT NULL DEFAULT '',
				arch TEXT NOT NULL DEFAULT '',
				uptime_seconds INTEGER NOT NULL DEFAULT 0,
				ips_json TEXT NOT NULL DEFAULT '[]',
				agent_version TEXT NOT NULL DEFAULT '',
				agent_token_hash TEXT NOT NULL DEFAULT '',
				tags_json TEXT NOT NULL DEFAULT '{}',
				status TEXT NOT NULL DEFAULT '',
				posture_score INTEGER NOT NULL DEFAULT 0,
				finding_counts_json TEXT NOT NULL DEFAULT '{}',
				latest_snapshot_id TEXT NOT NULL DEFAULT '',
				last_heartbeat_at TEXT,
				last_snapshot_at TEXT,
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_hosts_workspace ON hosts(workspace_id)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS ux_hosts_agent_token ON hosts(agent_token_hash) WHERE agent_token_hash <> ''`,
			`CREATE TABLE IF NOT EXISTS snapshots (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				collected_at TEXT NOT NULL,
				created_at TEXT NOT NULL,
				facts_json TEXT NOT NULL DEFAULT '{}'
			)`,
			`CREATE INDEX IF NOT EXISTS idx_snapshots_host ON snapshots(workspace_id, host_id, collected_at DESC)`,
			`CREATE TABLE IF NOT EXISTS findings (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				snapshot_id TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL,
				rule_id TEXT NOT NULL DEFAULT '',
				category TEXT NOT NULL DEFAULT '',
				severity TEXT NOT NULL DEFAULT '',
				status TEXT NOT NULL DEFAULT '',
				title TEXT NOT NULL DEFAULT '',
				description TEXT NOT NULL DEFAULT '',
				evidence_json TEXT NOT NULL DEFAULT '{}',
				remediation TEXT NOT NULL DEFAULT '',
				remediation_cmd TEXT NOT NULL DEFAULT '',
				toxic_factors_json TEXT NOT NULL DEFAULT '[]',
				cve_ids_json TEXT NOT NULL DEFAULT '[]',
				port INTEGER NOT NULL DEFAULT 0,
				service TEXT NOT NULL DEFAULT '',
				first_seen_at TEXT NOT NULL,
				last_seen_at TEXT NOT NULL,
				resolved_at TEXT,
				UNIQUE(workspace_id, host_id, fingerprint)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(workspace_id, host_id)`,
			`CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(workspace_id, fingerprint)`,
			`CREATE TABLE IF NOT EXISTS suppressions (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL,
				reason TEXT NOT NULL DEFAULT '',
				created_by TEXT NOT NULL DEFAULT '',
				expires_at TEXT,
				created_at TEXT NOT NULL,
				UNIQUE(workspace_id, fingerprint)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_suppressions_workspace ON suppressions(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS drift_events (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				prev_snapshot_id TEXT NOT NULL DEFAULT '',
				curr_snapshot_id TEXT NOT NULL DEFAULT '',
				kind TEXT NOT NULL,
				severity TEXT NOT NULL,
				title TEXT NOT NULL,
				detail TEXT NOT NULL DEFAULT '',
				metadata_json TEXT NOT NULL DEFAULT '{}',
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_drift_events_workspace ON drift_events(workspace_id, created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_drift_events_host ON drift_events(workspace_id, host_id, created_at DESC)`,
			`CREATE TABLE IF NOT EXISTS alert_channels (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				channel_type TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				min_severity TEXT NOT NULL,
				config_json TEXT NOT NULL DEFAULT '{}',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_alert_channels_workspace ON alert_channels(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS alert_events (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				channel_id TEXT NOT NULL,
				host_id TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL,
				severity TEXT NOT NULL,
				title TEXT NOT NULL,
				status TEXT NOT NULL,
				error TEXT NOT NULL DEFAULT '',
				sent_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_alert_events_workspace ON alert_events(workspace_id, sent_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_alert_events_cooldown ON alert_events(workspace_id, channel_id, fingerprint, status, sent_at DESC)`,
		},
	},
	{
		version: 2,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS inventory_packages (
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				hostname TEXT NOT NULL DEFAULT '',
				source TEXT NOT NULL DEFAULT 'host',
				container_name TEXT NOT NULL DEFAULT '',
				name TEXT NOT NULL,
				version TEXT NOT NULL DEFAULT '',
				arch TEXT NOT NULL DEFAULT '',
				ecosystem TEXT NOT NULL DEFAULT '',
				manager TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_name ON inventory_packages(workspace_id, name)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_host ON inventory_packages(workspace_id, host_id)`,
			`CREATE TABLE IF NOT EXISTS inventory_containers (
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				hostname TEXT NOT NULL DEFAULT '',
				container_id TEXT NOT NULL,
				name TEXT NOT NULL DEFAULT '',
				image TEXT NOT NULL DEFAULT '',
				state TEXT NOT NULL DEFAULT '',
				running_as_root INTEGER NOT NULL DEFAULT 0,
				privileged INTEGER NOT NULL DEFAULT 0,
				docker_sock INTEGER NOT NULL DEFAULT 0,
				host_network INTEGER NOT NULL DEFAULT 0,
				ports_json TEXT NOT NULL DEFAULT '[]',
				public INTEGER NOT NULL DEFAULT 0,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_image ON inventory_containers(workspace_id, image)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_host ON inventory_containers(workspace_id, host_id)`,
			`CREATE TABLE IF NOT EXISTS inventory_services (
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				hostname TEXT NOT NULL DEFAULT '',
				unit_name TEXT NOT NULL DEFAULT '',
				process_name TEXT NOT NULL DEFAULT '',
				user_name TEXT NOT NULL DEFAULT '',
				active INTEGER NOT NULL DEFAULT 0,
				public INTEGER NOT NULL DEFAULT 0,
				ports_json TEXT NOT NULL DEFAULT '[]',
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_services_ws_unit ON inventory_services(workspace_id, unit_name)`,
			`CREATE INDEX IF NOT EXISTS idx_inv_services_ws_host ON inventory_services(workspace_id, host_id)`,
			`CREATE TABLE IF NOT EXISTS posture_history (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				bucket_at TEXT NOT NULL,
				recorded_at TEXT NOT NULL,
				posture_score INTEGER NOT NULL DEFAULT 100,
				critical_count INTEGER NOT NULL DEFAULT 0,
				high_count INTEGER NOT NULL DEFAULT 0,
				medium_count INTEGER NOT NULL DEFAULT 0,
				low_count INTEGER NOT NULL DEFAULT 0,
				hosts_online INTEGER NOT NULL DEFAULT 0,
				hosts_total INTEGER NOT NULL DEFAULT 0,
				toxic_count INTEGER NOT NULL DEFAULT 0,
				UNIQUE(workspace_id, bucket_at)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_posture_history_ws_recorded ON posture_history(workspace_id, recorded_at ASC)`,
		},
	},
	{
		version: 3,
		statements: []string{
			`ALTER TABLE policies ADD COLUMN fedramp_mode INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE policies ADD COLUMN compliance_baseline TEXT NOT NULL DEFAULT 'standard'`,
		},
	},
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return err
	}

	for _, m := range migrations {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		for _, stmt := range m.statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			return err
		}
	}

	return tx.Commit()
}
