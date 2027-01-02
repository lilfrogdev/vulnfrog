package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type migration struct {
	version            int
	statements         []string
	postMigrate        func(context.Context, sqlTxConn) error
	upgradePostMigrate func(context.Context, sqlTxConn) error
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
	{
		version: 4,
		statements: []string{
			`ALTER TABLE policies ADD COLUMN runtime_allowlist_json TEXT NOT NULL DEFAULT '[]'`,
			`CREATE TABLE IF NOT EXISTS workspace_roles (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				description TEXT NOT NULL DEFAULT '',
				permissions_json TEXT NOT NULL DEFAULT '[]',
				is_system INTEGER NOT NULL DEFAULT 0,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE(workspace_id, name)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_workspace_roles_ws ON workspace_roles(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS workspace_members (
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				role_id TEXT NOT NULL REFERENCES workspace_roles(id),
				created_at TEXT NOT NULL,
				PRIMARY KEY (workspace_id, user_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_workspace_members_user ON workspace_members(user_id)`,
			`CREATE INDEX IF NOT EXISTS idx_workspace_members_role ON workspace_members(workspace_id, role_id)`,
			`CREATE TABLE IF NOT EXISTS workspace_invites (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				email TEXT NOT NULL,
				role_id TEXT NOT NULL REFERENCES workspace_roles(id),
				token_hash TEXT NOT NULL UNIQUE,
				token_prefix TEXT NOT NULL,
				invited_by TEXT NOT NULL DEFAULT '',
				expires_at TEXT NOT NULL,
				accepted_at TEXT,
				accepted_by TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_workspace_invites_ws ON workspace_invites(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS oauth_clients (
				client_id TEXT PRIMARY KEY,
				client_name TEXT NOT NULL DEFAULT '',
				redirect_uris_json TEXT NOT NULL DEFAULT '[]',
				grant_types_json TEXT NOT NULL DEFAULT '[]',
				token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS oauth_auth_codes (
				code_hash TEXT PRIMARY KEY,
				client_id TEXT NOT NULL,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				workspace_id TEXT NOT NULL DEFAULT '',
				redirect_uri TEXT NOT NULL,
				scope TEXT NOT NULL DEFAULT '',
				permissions_json TEXT NOT NULL DEFAULT '[]',
				code_challenge TEXT NOT NULL,
				code_challenge_method TEXT NOT NULL DEFAULT 'S256',
				expires_at TEXT NOT NULL,
				used_at TEXT,
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS oauth_device_codes (
				device_code_hash TEXT PRIMARY KEY,
				user_code TEXT NOT NULL UNIQUE,
				client_id TEXT NOT NULL DEFAULT '',
				scope TEXT NOT NULL DEFAULT '',
				workspace_id TEXT NOT NULL DEFAULT '',
				user_id TEXT NOT NULL DEFAULT '',
				permissions_json TEXT NOT NULL DEFAULT '[]',
				status TEXT NOT NULL DEFAULT 'pending',
				interval_seconds INTEGER NOT NULL DEFAULT 5,
				expires_at TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS oauth_tokens (
				id TEXT PRIMARY KEY,
				token_hash TEXT NOT NULL UNIQUE,
				refresh_token_hash TEXT UNIQUE,
				client_id TEXT NOT NULL DEFAULT '',
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				workspace_id TEXT NOT NULL DEFAULT '',
				scope TEXT NOT NULL DEFAULT '',
				permissions_json TEXT NOT NULL DEFAULT '[]',
				expires_at TEXT NOT NULL,
				refresh_expires_at TEXT,
				revoked_at TEXT,
				created_at TEXT NOT NULL,
				last_used_at TEXT
			)`,
			`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id)`,
		},
		postMigrate: backfillRBACTx,
	},
	{
		version: 5,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS host_pairings (
				id TEXT PRIMARY KEY,
				pairing_code TEXT NOT NULL UNIQUE COLLATE NOCASE,
				secret_hash TEXT NOT NULL UNIQUE,
				hostname TEXT NOT NULL DEFAULT '',
				os TEXT NOT NULL DEFAULT '',
				distro TEXT NOT NULL DEFAULT '',
				distro_version TEXT NOT NULL DEFAULT '',
				kernel TEXT NOT NULL DEFAULT '',
				arch TEXT NOT NULL DEFAULT '',
				ips_json TEXT NOT NULL DEFAULT '[]',
				agent_version TEXT NOT NULL DEFAULT '',
				tags_json TEXT NOT NULL DEFAULT '{}',
				status TEXT NOT NULL DEFAULT 'pending',
				workspace_id TEXT NOT NULL DEFAULT '',
				approved_by TEXT NOT NULL DEFAULT '',
				host_id TEXT NOT NULL DEFAULT '',
				expires_at TEXT NOT NULL,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_host_pairings_status ON host_pairings(status, created_at DESC)`,
			`CREATE TABLE IF NOT EXISTS agent_wakeups (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				name TEXT NOT NULL,
				target_type TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				min_severity TEXT NOT NULL DEFAULT 'high',
				events_json TEXT NOT NULL DEFAULT '[]',
				cooldown_minutes INTEGER NOT NULL DEFAULT 30,
				max_per_hour INTEGER NOT NULL DEFAULT 10,
				include_mcp_token INTEGER NOT NULL DEFAULT 0,
				config_json TEXT NOT NULL DEFAULT '{}',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_agent_wakeups_ws ON agent_wakeups(workspace_id)`,
			`CREATE TABLE IF NOT EXISTS wakeup_events (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				wakeup_id TEXT NOT NULL,
				host_id TEXT NOT NULL DEFAULT '',
				hostname TEXT NOT NULL DEFAULT '',
				trigger_event TEXT NOT NULL DEFAULT '',
				fingerprint TEXT NOT NULL DEFAULT '',
				severity TEXT NOT NULL DEFAULT '',
				title TEXT NOT NULL DEFAULT '',
				status TEXT NOT NULL,
				http_status INTEGER NOT NULL DEFAULT 0,
				response_id TEXT NOT NULL DEFAULT '',
				error TEXT NOT NULL DEFAULT '',
				sent_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_wakeup_events_ws ON wakeup_events(workspace_id, sent_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_wakeup_events_cooldown ON wakeup_events(workspace_id, wakeup_id, fingerprint, status, sent_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_wakeup_events_rate ON wakeup_events(workspace_id, wakeup_id, status, sent_at DESC)`,
			`CREATE TABLE IF NOT EXISTS oauth_tokens_v5 (
				id TEXT PRIMARY KEY,
				token_hash TEXT NOT NULL UNIQUE,
				refresh_token_hash TEXT UNIQUE,
				client_id TEXT NOT NULL DEFAULT '',
				user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
				workspace_id TEXT NOT NULL DEFAULT '',
				scope TEXT NOT NULL DEFAULT '',
				permissions_json TEXT NOT NULL DEFAULT '[]',
				expires_at TEXT NOT NULL,
				refresh_expires_at TEXT,
				revoked_at TEXT,
				created_at TEXT NOT NULL,
				last_used_at TEXT
			)`,
			`INSERT INTO oauth_tokens_v5 SELECT id, token_hash, refresh_token_hash, client_id, NULLIF(user_id, ''), workspace_id, scope, permissions_json, expires_at, refresh_expires_at, revoked_at, created_at, last_used_at FROM oauth_tokens`,
			`DROP TABLE oauth_tokens`,
			`ALTER TABLE oauth_tokens_v5 RENAME TO oauth_tokens`,
			`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id)`,
		},
	},
	{
		version: 6,
		statements: []string{
			`ALTER TABLE policies ADD COLUMN default_triage_prompt TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE policies ADD COLUMN canary_paths_json TEXT NOT NULL DEFAULT '[]'`,
			`ALTER TABLE agent_wakeups ADD COLUMN repeat_mode TEXT NOT NULL DEFAULT 'cooldown'`,
		},
	},
	{
		version: 7,
		statements: []string{
			`ALTER TABLE oauth_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE oauth_tokens ADD COLUMN auth_code_hash TEXT NOT NULL DEFAULT ''`,
			`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id)`,
			`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_auth_code ON oauth_tokens(auth_code_hash)`,
			`UPDATE oauth_tokens SET family_id = id WHERE family_id = '' AND refresh_token_hash IS NOT NULL AND refresh_token_hash != ''`,
		},
	},
	{
		version: 8,
		statements: []string{
			`ALTER TABLE policies ADD COLUMN fapolicyd_policy TEXT NOT NULL DEFAULT 'auto'`,
		},
	},
	{
		version: 9,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS host_tags (
				host_id TEXT NOT NULL,
				workspace_id TEXT NOT NULL,
				key TEXT NOT NULL,
				value TEXT NOT NULL,
				source TEXT NOT NULL DEFAULT 'server',
				updated_at TEXT NOT NULL,
				PRIMARY KEY (host_id, key),
				FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
			)`,
			`CREATE INDEX IF NOT EXISTS idx_host_tags_ws_kv ON host_tags(workspace_id, key, value)`,
		},
		postMigrate: backfillHostTagsTx,
	},
	{
		version: 10,
		statements: []string{
			`ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local'`,
			`ALTER TABLE users ADD COLUMN oidc_issuer TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE users ADD COLUMN oidc_subject TEXT NOT NULL DEFAULT ''`,
			`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_oidc_identity ON users(oidc_issuer, oidc_subject) WHERE oidc_subject != ''`,
		},
	},
	{
		version: 11,
		statements: []string{
			`ALTER TABLE policies ADD COLUMN default_alert_severity TEXT NOT NULL DEFAULT 'high'`,
		},
	},
	{
		version: 12,
		statements: []string{
			`ALTER TABLE hosts ADD COLUMN revision INTEGER NOT NULL DEFAULT 0`,
			`CREATE TABLE IF NOT EXISTS analysis_jobs (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
				snapshot_id TEXT NOT NULL,
				host_revision INTEGER NOT NULL,
				status TEXT NOT NULL,
				attempts INTEGER NOT NULL DEFAULT 0,
				max_attempts INTEGER NOT NULL DEFAULT 3,
				lease_until TEXT,
				last_error TEXT NOT NULL DEFAULT '',
				base_url TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_analysis_jobs_queue ON analysis_jobs(status, lease_until, created_at)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS ux_analysis_jobs_ws_host ON analysis_jobs(workspace_id, host_id)`,
		},
	},
	{
		version: 13,
		statements: []string{
			`ALTER TABLE hosts ADD COLUMN agent_uptime_seconds INTEGER NOT NULL DEFAULT 0`,
			`CREATE TABLE IF NOT EXISTS delivery_outbox (
				id TEXT PRIMARY KEY,
				workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
				kind TEXT NOT NULL,
				dedupe_key TEXT NOT NULL DEFAULT '',
				payload_json TEXT NOT NULL,
				status TEXT NOT NULL DEFAULT 'pending',
				attempts INTEGER NOT NULL DEFAULT 0,
				max_attempts INTEGER NOT NULL DEFAULT 5,
				next_attempt_at TEXT NOT NULL,
				lease_until TEXT,
				last_error TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				delivered_at TEXT
			)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS ux_delivery_outbox_dedupe ON delivery_outbox(workspace_id, kind, dedupe_key) WHERE dedupe_key <> ''`,
			`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ready ON delivery_outbox(status, next_attempt_at, lease_until, created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_status ON delivery_outbox(workspace_id, status, updated_at DESC)`,
		},
	},
	{version: 14, statements: []string{
		`ALTER TABLE hosts ADD COLUMN inventory_hash TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_host_latest ON snapshots(workspace_id, host_id, collected_at DESC, created_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_ws_status ON findings(workspace_id, status, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_analysis_jobs_ws_status ON analysis_jobs(workspace_id, status, created_at)`,
	}},
	{version: 15, statements: []string{
		`ALTER TABLE hosts ADD COLUMN has_collector_gap INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN runtime_events_dropped INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN runtime_delivery_dropped INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN exposed_port_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN latest_collected_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE hosts ADD COLUMN surface_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN severity_rank INTEGER NOT NULL DEFAULT 0`,
		`UPDATE findings SET severity_rank = CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END`,
		`CREATE INDEX IF NOT EXISTS idx_host_tags_ws_host ON host_tags(workspace_id, host_id, key, value)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_ws_id ON hosts(workspace_id, id)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_ws_hostname ON hosts(workspace_id, hostname COLLATE NOCASE, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_created_at ON snapshots(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_drift_events_created_at ON drift_events(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_posture_history_recorded_at ON posture_history(recorded_at)`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_status_updated ON delivery_outbox(status, updated_at)`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_active ON delivery_outbox(workspace_id, status) WHERE status IN ('pending','leased','dead_letter')`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expires ON oauth_tokens(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh_expires ON oauth_tokens(refresh_expires_at) WHERE refresh_expires_at IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_revoked ON oauth_tokens(revoked_at) WHERE revoked_at IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users(lower(email))`,
		`CREATE INDEX IF NOT EXISTS idx_findings_ws_status_rank ON findings(workspace_id, status, severity_rank DESC, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_sort ON inventory_packages(workspace_id, name COLLATE NOCASE, hostname, source)`,
		`CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_sort ON inventory_containers(workspace_id, hostname, name COLLATE NOCASE)`,
		`CREATE INDEX IF NOT EXISTS idx_inv_services_ws_sort ON inventory_services(workspace_id, public DESC, unit_name COLLATE NOCASE, hostname)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_latest_snapshot ON hosts(latest_snapshot_id)`,
		`CREATE INDEX IF NOT EXISTS idx_analysis_jobs_snapshot_status ON analysis_jobs(snapshot_id, status)`,
		`DROP INDEX IF EXISTS idx_snapshots_host`,
	}},
	{version: 16, statements: []string{
		`CREATE TABLE IF NOT EXISTS governance_chain (
			workspace_id TEXT NOT NULL,
			seq INTEGER NOT NULL CHECK(seq >= 1),
			event_id TEXT NOT NULL,
			event_time_ms INTEGER NOT NULL,
			payload_hash BLOB NOT NULL CHECK(typeof(payload_hash) = 'blob' AND length(payload_hash) = 32),
			prev_hash BLOB NOT NULL CHECK(typeof(prev_hash) = 'blob' AND length(prev_hash) = 32),
			entry_hash BLOB NOT NULL CHECK(typeof(entry_hash) = 'blob' AND length(entry_hash) = 32),
			PRIMARY KEY (workspace_id, seq),
			UNIQUE (workspace_id, event_id)
		) STRICT, WITHOUT ROWID`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_no_update
		 BEFORE UPDATE ON governance_chain
		 BEGIN SELECT RAISE(ABORT, 'governance_chain is append-only'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_no_delete
		 BEFORE DELETE ON governance_chain
		 BEGIN SELECT RAISE(ABORT, 'governance_chain is append-only'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_no_replace
		 BEFORE INSERT ON governance_chain
		 WHEN EXISTS (SELECT 1 FROM governance_chain WHERE workspace_id = NEW.workspace_id AND seq = NEW.seq)
		   OR EXISTS (SELECT 1 FROM governance_chain WHERE workspace_id = NEW.workspace_id AND event_id = NEW.event_id)
		 BEGIN SELECT RAISE(ABORT, 'governance_chain is append-only'); END`,
		`CREATE TABLE IF NOT EXISTS governance_chain_meta (
			workspace_id TEXT PRIMARY KEY,
			chain_enabled_at_ms INTEGER NOT NULL DEFAULT 0,
			pruned_before_ms INTEGER NOT NULL DEFAULT 0,
			pruned_through_seq INTEGER NOT NULL DEFAULT 0,
			pruned_at_ms INTEGER NOT NULL DEFAULT 0,
			prune_active INTEGER NOT NULL DEFAULT 0,
			prune_started_at_ms INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		) STRICT, WITHOUT ROWID`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_meta_no_replace
		 BEFORE INSERT ON governance_chain_meta
		 WHEN EXISTS (SELECT 1 FROM governance_chain_meta WHERE workspace_id = NEW.workspace_id)
		 BEGIN SELECT RAISE(ABORT, 'governance_chain_meta cannot be replaced'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_meta_no_delete
		 BEFORE DELETE ON governance_chain_meta
		 BEGIN SELECT RAISE(ABORT, 'governance_chain_meta cannot be deleted'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_governance_chain_meta_monotonic
		 BEFORE UPDATE ON governance_chain_meta
		 WHEN NEW.workspace_id != OLD.workspace_id
		   OR NEW.chain_enabled_at_ms != OLD.chain_enabled_at_ms
		   OR NEW.pruned_before_ms < OLD.pruned_before_ms
		   OR NEW.pruned_through_seq < OLD.pruned_through_seq
		 BEGIN SELECT RAISE(ABORT, 'governance_chain_meta is monotonic'); END`,
		`CREATE TABLE IF NOT EXISTS governance_chain_dead_letters (
			workspace_id TEXT NOT NULL,
			event_id TEXT NOT NULL,
			seq INTEGER NOT NULL CHECK(seq >= 1),
			event_time_ms INTEGER NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			recorded_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, event_id)
		) STRICT, WITHOUT ROWID`,
		`UPDATE delivery_outbox SET payload_json = '' WHERE kind = 'audit' AND status = 'delivered' AND payload_json <> ''`,
	}, upgradePostMigrate: backfillGovernanceChainMetaTx},
	{version: 17, statements: []string{
		`CREATE TABLE IF NOT EXISTS mcp_signal_heads (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			head_seq INTEGER NOT NULL DEFAULT 0 CHECK(head_seq >= 0),
			floor_seq INTEGER NOT NULL DEFAULT 0 CHECK(floor_seq >= 0),
			PRIMARY KEY (workspace_id, kind)
		) STRICT, WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS mcp_signals (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			seq INTEGER NOT NULL CHECK(seq >= 1),
			event_id TEXT NOT NULL UNIQUE,
			occurred_at TEXT NOT NULL,
			host_id TEXT NOT NULL DEFAULT '',
			finding_id TEXT NOT NULL DEFAULT '',
			category TEXT NOT NULL DEFAULT '',
			severity_rank INTEGER NOT NULL DEFAULT 0,
			rule_id TEXT NOT NULL DEFAULT '',
			change_kind TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (workspace_id, kind, seq)
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_mcp_signals_ws_kind_host_seq ON mcp_signals(workspace_id, kind, host_id, seq)`,
		`CREATE INDEX IF NOT EXISTS idx_mcp_signals_ws_host ON mcp_signals(workspace_id, host_id)`,
		`CREATE INDEX IF NOT EXISTS idx_mcp_signals_occurred_at ON mcp_signals(occurred_at)`,
	}},
	{version: 18, statements: []string{
		`ALTER TABLE agent_wakeups ADD COLUMN delegated_by_user_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_wakeups ADD COLUMN delegated_by_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_wakeups ADD COLUMN delegated_by_key_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_wakeups ADD COLUMN delegated_perms_json TEXT NOT NULL DEFAULT '[]'`,
		`CREATE TABLE IF NOT EXISTS auth_sessions (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			workspace_id TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			revoked_at TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_auth_sessions_revoked ON auth_sessions(revoked_at) WHERE revoked_at IS NOT NULL`,
		`ALTER TABLE oauth_clients ADD COLUMN is_dynamic INTEGER NOT NULL DEFAULT 0`,
		`UPDATE oauth_clients SET is_dynamic = 1 WHERE client_id GLOB 'cli_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_clients_dynamic_created ON oauth_clients(is_dynamic, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_client ON oauth_auth_codes(client_id, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_device_codes_client ON oauth_device_codes(client_id, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id)`,
	}},
	{version: 19, statements: []string{
		`CREATE TABLE IF NOT EXISTS cases (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			case_key BLOB NOT NULL CHECK(typeof(case_key) = 'blob' AND length(case_key) = 32),
			episode INTEGER NOT NULL CHECK(episode >= 1),
			kind TEXT NOT NULL,
			target_json TEXT NOT NULL CHECK(json_valid(target_json) AND length(target_json) <= 2048),
			state TEXT NOT NULL CHECK(state IN ('open','investigating','change_proposed','deployed','verification_blocked','verified','closed','accepted_risk')),
			severity TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1),
			member_hash BLOB NOT NULL CHECK(typeof(member_hash) = 'blob' AND length(member_hash) = 32),
			created_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL,
			last_seen_ms INTEGER NOT NULL,
			acknowledged_by TEXT,
			acknowledged_ms INTEGER,
			active_change_id TEXT,
			blocked_reason TEXT,
			accepted_until_ms INTEGER,
			resolution_kind TEXT,
			resolution_reason TEXT,
			closed_ms INTEGER,
			detached_ms INTEGER,
			delivery_state_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(delivery_state_json) AND length(delivery_state_json) <= 16384),
			open_notified INTEGER NOT NULL DEFAULT 0 CHECK(open_notified IN (0,1)),
			open_notified_severity TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (workspace_id, id),
			UNIQUE (workspace_id, case_key, episode)
		) STRICT`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_cases_active ON cases(workspace_id, case_key) WHERE closed_ms IS NULL AND detached_ms IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_cases_queue ON cases(workspace_id, state, updated_ms DESC, id)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_host ON cases(workspace_id, host_id, state)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_accepted_risk_expiry ON cases(state, accepted_until_ms, workspace_id, host_id) WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL`,
		`CREATE TABLE IF NOT EXISTS case_findings (
			workspace_id TEXT NOT NULL,
			case_id TEXT NOT NULL,
			finding_id TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			category TEXT NOT NULL,
			target_hash BLOB NOT NULL CHECK(typeof(target_hash) = 'blob' AND length(target_hash) = 32),
			first_seen_ms INTEGER NOT NULL,
			last_seen_ms INTEGER NOT NULL,
			active INTEGER NOT NULL CHECK(active IN (0,1)),
			evidence_hash BLOB CHECK(evidence_hash IS NULL OR (typeof(evidence_hash) = 'blob' AND length(evidence_hash) = 32)),
			PRIMARY KEY (workspace_id, case_id, finding_id),
			FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_case_findings_lookup ON case_findings(workspace_id, finding_id, active)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_case_findings_active ON case_findings(workspace_id, finding_id) WHERE active = 1`,
		`CREATE TABLE IF NOT EXISTS case_changes (
			workspace_id TEXT NOT NULL,
			id TEXT NOT NULL,
			case_id TEXT NOT NULL,
			idempotency_key TEXT NOT NULL,
			request_hash BLOB NOT NULL CHECK(typeof(request_hash) = 'blob' AND length(request_hash) = 32),
			kind TEXT NOT NULL CHECK(kind IN ('commit','pull_request','deployment')),
			repository_ref TEXT NOT NULL,
			change_ref TEXT NOT NULL,
			commit_digest TEXT NOT NULL,
			artifact_digest TEXT,
			phase TEXT NOT NULL CHECK(phase IN ('proposed','deployed','superseded')),
			actor_kind TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			created_ms INTEGER NOT NULL,
			deployed_ms INTEGER,
			deployment_revision INTEGER,
			baseline_snapshot_id TEXT,
			baseline_member_hash BLOB CHECK(baseline_member_hash IS NULL OR (typeof(baseline_member_hash) = 'blob' AND length(baseline_member_hash) = 32)),
			predicate_version INTEGER,
			predicates_json TEXT CHECK(predicates_json IS NULL OR (json_valid(predicates_json) AND length(predicates_json) <= 32768)),
			deployment_epoch TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (workspace_id, id),
			UNIQUE (workspace_id, case_id, idempotency_key),
			FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_case_changes_case ON case_changes(workspace_id, case_id, created_ms DESC)`,
		`CREATE TABLE IF NOT EXISTS case_proofs (
			workspace_id TEXT NOT NULL,
			id TEXT NOT NULL,
			case_id TEXT NOT NULL,
			change_id TEXT NOT NULL,
			snapshot_id TEXT NOT NULL,
			host_revision INTEGER NOT NULL,
			predicate_version INTEGER NOT NULL,
			verifier_version TEXT NOT NULL,
			observed_ms INTEGER NOT NULL,
			verified_ms INTEGER NOT NULL,
			member_hash BLOB NOT NULL CHECK(typeof(member_hash) = 'blob' AND length(member_hash) = 32),
			evidence_hash BLOB NOT NULL CHECK(typeof(evidence_hash) = 'blob' AND length(evidence_hash) = 32),
			payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(payload_json) <= 32768),
			payload_hash BLOB NOT NULL CHECK(typeof(payload_hash) = 'blob' AND length(payload_hash) = 32),
			signature_der BLOB NOT NULL,
			signing_key_id TEXT NOT NULL,
			governance_event_id TEXT NOT NULL,
			governance_seq INTEGER NOT NULL,
			governance_entry_hash BLOB NOT NULL CHECK(typeof(governance_entry_hash) = 'blob' AND length(governance_entry_hash) = 32),
			closure_findings_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(closure_findings_json) AND length(closure_findings_json) <= 65536),
			PRIMARY KEY (workspace_id, id),
			UNIQUE (workspace_id, case_id, change_id, snapshot_id),
			UNIQUE (workspace_id, governance_event_id),
			FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_case_proofs_case ON case_proofs(workspace_id, case_id, verified_ms DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_case_proofs_ws_verified ON case_proofs(workspace_id, verified_ms DESC, id DESC)`,
		`CREATE TRIGGER IF NOT EXISTS trg_case_proofs_no_update
		 BEFORE UPDATE ON case_proofs
		 BEGIN SELECT RAISE(ABORT, 'case_proofs is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_case_proofs_no_replace
		 BEFORE INSERT ON case_proofs
		 WHEN EXISTS (SELECT 1 FROM case_proofs WHERE workspace_id = NEW.workspace_id AND id = NEW.id)
		   OR EXISTS (SELECT 1 FROM case_proofs WHERE workspace_id = NEW.workspace_id AND case_id = NEW.case_id AND change_id = NEW.change_id AND snapshot_id = NEW.snapshot_id)
		   OR EXISTS (SELECT 1 FROM case_proofs WHERE workspace_id = NEW.workspace_id AND governance_event_id = NEW.governance_event_id)
		 BEGIN SELECT RAISE(ABORT, 'case_proofs is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_case_proofs_no_delete_active_ws
		 BEFORE DELETE ON case_proofs
		 WHEN EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id)
		 BEGIN SELECT RAISE(ABORT, 'case_proofs cannot be deleted while workspace exists'); END`,
		`CREATE TABLE IF NOT EXISTS maintenance_windows (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			id TEXT NOT NULL,
			scope TEXT NOT NULL CHECK(scope IN ('workspace','host','tags')),
			host_id TEXT,
			selector_json TEXT CHECK(selector_json IS NULL OR (json_valid(selector_json) AND length(selector_json) <= 4096)),
			starts_ms INTEGER NOT NULL,
			ends_ms INTEGER NOT NULL,
			reason TEXT NOT NULL,
			created_by TEXT NOT NULL,
			created_ms INTEGER NOT NULL,
			cancelled_ms INTEGER,
			version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1),
			PRIMARY KEY (workspace_id, id),
			CHECK (ends_ms > starts_ms)
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_maintenance_windows_ws_time ON maintenance_windows(workspace_id, starts_ms, ends_ms)`,
		`CREATE TABLE IF NOT EXISTS snapshot_evidence_meta (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			snapshot_id TEXT NOT NULL,
			host_id TEXT NOT NULL,
			evidence_epoch TEXT NOT NULL DEFAULT '',
			collectors_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(collectors_json) AND length(collectors_json) <= 16384),
			osv_failed INTEGER NOT NULL DEFAULT 0 CHECK(osv_failed IN (0,1)),
			osv_recorded INTEGER NOT NULL DEFAULT 0 CHECK(osv_recorded IN (0,1)),
			collected_at_present INTEGER NOT NULL DEFAULT 1 CHECK(collected_at_present IN (0,1)),
			created_ms INTEGER NOT NULL,
			PRIMARY KEY (workspace_id, snapshot_id),
			FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_host ON snapshot_evidence_meta(workspace_id, host_id, created_ms DESC)`,
		`ALTER TABLE oauth_tokens ADD COLUMN case_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_tokens ADD COLUMN wakeup_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_tokens ADD COLUMN wakeup_updated_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE oauth_tokens ADD COLUMN wakeup_binding_hash BLOB`,
		`ALTER TABLE oauth_tokens ADD COLUMN resource TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE hosts ADD COLUMN case_generation INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN case_pending INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN verification_snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE hosts ADD COLUMN verification_case_gen INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE hosts ADD COLUMN evidence_epoch TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE alert_channels ADD COLUMN storm_bucket_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE alert_channels ADD COLUMN storm_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE alert_channels ADD COLUMN storm_paused_until_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_wakeups ADD COLUMN storm_bucket_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_wakeups ADD COLUMN storm_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_wakeups ADD COLUMN storm_paused_until_ms INTEGER NOT NULL DEFAULT 0`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_case_pending ON hosts(workspace_id, id) WHERE case_pending = 1`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_kind_dedupe ON delivery_outbox(workspace_id, kind, dedupe_key)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth_tokens_case_active ON oauth_tokens(workspace_id, case_id) WHERE case_id != '' AND revoked_at IS NULL`,
	}, postMigrate: backfillMigration19Tx},
	{version: 20, statements: []string{
		`ALTER TABLE hosts ADD COLUMN previous_agent_token_hash TEXT`,
		`ALTER TABLE hosts ADD COLUMN previous_agent_token_expires_at TEXT CHECK ((previous_agent_token_hash IS NULL AND previous_agent_token_expires_at IS NULL) OR (previous_agent_token_hash IS NOT NULL AND previous_agent_token_expires_at IS NOT NULL AND typeof(previous_agent_token_hash) = 'text' AND typeof(previous_agent_token_expires_at) = 'text' AND length(CAST(previous_agent_token_expires_at AS BLOB)) = length(previous_agent_token_expires_at) AND length(previous_agent_token_expires_at) BETWEEN 20 AND 30 AND substr(previous_agent_token_expires_at, 1, 19) GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]' AND substr(previous_agent_token_expires_at, 12, 2) <= '23' AND strftime('%Y-%m-%dT%H:%M:%S', substr(previous_agent_token_expires_at, 1, 19)) IS NOT NULL AND strftime('%Y-%m-%dT%H:%M:%S', substr(previous_agent_token_expires_at, 1, 19)) = substr(previous_agent_token_expires_at, 1, 19) AND ((length(previous_agent_token_expires_at) = 20 AND substr(previous_agent_token_expires_at, 20, 1) = 'Z') OR (length(previous_agent_token_expires_at) BETWEEN 22 AND 30 AND substr(previous_agent_token_expires_at, 20, 1) = '.' AND substr(previous_agent_token_expires_at, length(previous_agent_token_expires_at), 1) = 'Z' AND substr(previous_agent_token_expires_at, 21, length(previous_agent_token_expires_at) - 21) NOT GLOB '*[^0-9]*')) AND length(previous_agent_token_hash) = 64 AND length(CAST(previous_agent_token_hash AS BLOB)) = 64 AND previous_agent_token_hash NOT GLOB '*[^0-9a-f]*' AND agent_token_hash <> '' AND previous_agent_token_hash <> agent_token_hash))`,
		`ALTER TABLE hosts ADD COLUMN agent_token_generation INTEGER NOT NULL DEFAULT 0 CHECK (typeof(agent_token_generation) = 'integer' AND agent_token_generation >= 0)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_hosts_previous_agent_token ON hosts(previous_agent_token_hash) WHERE previous_agent_token_hash IS NOT NULL`,
		`CREATE TRIGGER IF NOT EXISTS trg_hosts_agent_token_cross_slot_insert
		 BEFORE INSERT ON hosts
		 WHEN (NEW.agent_token_hash <> '' AND EXISTS (SELECT 1 FROM hosts WHERE (NEW.id IS NULL OR id IS NOT NEW.id) AND previous_agent_token_hash IS NOT NULL AND previous_agent_token_hash = NEW.agent_token_hash))
		   OR (NEW.previous_agent_token_hash IS NOT NULL AND EXISTS (SELECT 1 FROM hosts WHERE (NEW.id IS NULL OR id IS NOT NEW.id) AND agent_token_hash <> '' AND agent_token_hash = NEW.previous_agent_token_hash))
		 BEGIN SELECT RAISE(ABORT, 'agent token hash conflict across slots'); END`,
		`CREATE TRIGGER IF NOT EXISTS trg_hosts_agent_token_cross_slot_update
		 BEFORE UPDATE OF agent_token_hash, previous_agent_token_hash ON hosts
		 WHEN (NEW.agent_token_hash <> '' AND EXISTS (SELECT 1 FROM hosts WHERE rowid <> OLD.rowid AND previous_agent_token_hash IS NOT NULL AND previous_agent_token_hash = NEW.agent_token_hash))
		   OR (NEW.previous_agent_token_hash IS NOT NULL AND EXISTS (SELECT 1 FROM hosts WHERE rowid <> OLD.rowid AND agent_token_hash <> '' AND agent_token_hash = NEW.previous_agent_token_hash))
		 BEGIN SELECT RAISE(ABORT, 'agent token hash conflict across slots'); END`,
	}, postMigrate: backfillMigration20Tx},
	{version: 21, statements: []string{
		`CREATE INDEX IF NOT EXISTS idx_cases_ws_updated_id ON cases(workspace_id, updated_ms DESC, id ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_ws_host_updated_id ON cases(workspace_id, host_id, updated_ms DESC, id ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_ws_host_key_episode ON cases(workspace_id, host_id, case_key, episode)`,
		`CREATE INDEX IF NOT EXISTS idx_cases_accepted_risk_ws_host_expiry ON cases(workspace_id, host_id, accepted_until_ms) WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_case_changes_ws_epoch_case ON case_changes(workspace_id, deployment_epoch, case_id)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_ws_host_epoch ON snapshot_evidence_meta(workspace_id, host_id, evidence_epoch)`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_dedupe ON delivery_outbox(workspace_id, dedupe_key)`,
	}},
	{version: 22, statements: []string{
		`CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_snapshot ON snapshot_evidence_meta(snapshot_id)`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_pending_ready ON delivery_outbox(status, next_attempt_at, created_at, id, kind) WHERE status = 'pending'`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_leased_null ON delivery_outbox(status, next_attempt_at, created_at, id, kind) WHERE status = 'leased' AND lease_until IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_leased_expired ON delivery_outbox(status, lease_until, next_attempt_at, created_at, id, kind) WHERE status = 'leased' AND lease_until IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_findings_overview_top ON findings(workspace_id, status, (category = 'toxic_combo') DESC, severity_rank DESC, last_seen_at DESC, category, id) WHERE category = 'toxic_combo' OR severity_rank >= 4`,
		`DROP INDEX IF EXISTS idx_inv_packages_ws_sort`,
		`CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_sort ON inventory_packages(workspace_id, name COLLATE NOCASE, hostname, source, container_name, version, host_id, name COLLATE BINARY)`,
		`CREATE TABLE IF NOT EXISTS host_snapshot_projections (
			host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
			collected_at TEXT NOT NULL DEFAULT '',
			projection_version INTEGER NOT NULL DEFAULT 0,
			collection_mode TEXT NOT NULL DEFAULT '',
			node_reports_json TEXT NOT NULL DEFAULT '',
			runtime_json TEXT NOT NULL DEFAULT '',
			fim_json TEXT NOT NULL DEFAULT '',
			compliance_json TEXT NOT NULL DEFAULT '',
			crypto_json TEXT NOT NULL DEFAULT '',
			processes_json TEXT NOT NULL DEFAULT ''
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_host_snapshot_projections_snapshot ON host_snapshot_projections(snapshot_id)`,
		`CREATE INDEX IF NOT EXISTS idx_host_snapshot_projections_ws_snap ON host_snapshot_projections(workspace_id, snapshot_id)`,
		`CREATE TRIGGER IF NOT EXISTS trg_hosts_sync_projection_ws
		 AFTER UPDATE OF workspace_id ON hosts
		 WHEN OLD.workspace_id <> NEW.workspace_id
		 BEGIN
			UPDATE host_snapshot_projections SET workspace_id = NEW.workspace_id WHERE host_id = NEW.id;
		 END`,
	}, postMigrate: backfillMigration22Tx},
	{version: 23, statements: []string{
		`CREATE TABLE IF NOT EXISTS snapshot_inventory_blocks (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
			kind TEXT NOT NULL CHECK(kind IN ('packages', 'container_packages')),
			digest TEXT NOT NULL CHECK(length(digest) = 64 AND octet_length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
			codec INTEGER NOT NULL CHECK(codec = 1),
			raw_len INTEGER NOT NULL CHECK(raw_len > 0),
			payload_blob BLOB NOT NULL CHECK(typeof(payload_blob) = 'blob' AND length(payload_blob) > 0),
			created_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, host_id, kind, digest)
		) STRICT`,
		`CREATE INDEX IF NOT EXISTS idx_snapshot_inventory_blocks_host ON snapshot_inventory_blocks(host_id)`,
		`CREATE TRIGGER IF NOT EXISTS trg_hosts_sync_inv_blocks_ws
		 AFTER UPDATE OF workspace_id ON hosts
		 WHEN OLD.workspace_id <> NEW.workspace_id
		 BEGIN
			UPDATE snapshot_inventory_blocks SET workspace_id = NEW.workspace_id WHERE workspace_id = OLD.workspace_id AND host_id = NEW.id;
		 END`,
	}, postMigrate: backfillMigration23Tx},
	{version: 24, postMigrate: backfillMigration24Tx},
	{version: 25, statements: []string{
		`CREATE TABLE IF NOT EXISTS siem_export_sinks (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			kind TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			min_severity TEXT NOT NULL DEFAULT 'low',
			event_types_json TEXT NOT NULL DEFAULT '[]',
			config_json TEXT NOT NULL DEFAULT '{}',
			last_delivered_at TEXT,
			last_error TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, name),
			UNIQUE(workspace_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_siem_export_sinks_workspace ON siem_export_sinks(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS ticket_integrations (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			config_json TEXT NOT NULL DEFAULT '{}',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, name),
			UNIQUE(workspace_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ticket_integrations_workspace ON ticket_integrations(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS ticket_links (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			integration_id TEXT NOT NULL,
			dedupe_key TEXT NOT NULL,
			entity_type TEXT NOT NULL,
			entity_id TEXT NOT NULL,
			fingerprint TEXT NOT NULL DEFAULT '',
			finding_first_seen_ms INTEGER NOT NULL DEFAULT 0,
			external_id TEXT NOT NULL DEFAULT '',
			external_url TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			sync_state TEXT NOT NULL DEFAULT 'synced',
			attempt_version INTEGER NOT NULL DEFAULT 1,
			comment_posted INTEGER NOT NULL DEFAULT 0,
			remote_closed INTEGER NOT NULL DEFAULT 0,
			owner_tag TEXT NOT NULL DEFAULT '',
			sla_due_at TEXT,
			verified_proof_id TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			last_synced_at TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, integration_id, dedupe_key),
			FOREIGN KEY (workspace_id, integration_id) REFERENCES ticket_integrations(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ticket_links_workspace_entity ON ticket_links(workspace_id, entity_type, entity_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ticket_links_workspace_external ON ticket_links(workspace_id, integration_id, external_id) WHERE external_id != ''`,
		`CREATE TABLE IF NOT EXISTS chatops_integrations (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			external_tenant_id TEXT NOT NULL,
			signing_secret TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, name),
			UNIQUE(workspace_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_chatops_integrations_workspace ON chatops_integrations(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS chatops_user_links (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			integration_id TEXT NOT NULL,
			provider TEXT NOT NULL,
			external_tenant_id TEXT NOT NULL,
			external_user_id TEXT NOT NULL,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, integration_id, external_user_id),
			FOREIGN KEY (workspace_id, integration_id) REFERENCES chatops_integrations(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_chatops_user_links_user ON chatops_user_links(workspace_id, user_id)`,
		`CREATE TABLE IF NOT EXISTS chatops_replay_cache (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			integration_id TEXT NOT NULL,
			provider TEXT NOT NULL,
			replay_key TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, integration_id, provider, replay_key),
			FOREIGN KEY (workspace_id, integration_id) REFERENCES chatops_integrations(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_chatops_replay_expires ON chatops_replay_cache(expires_at)`,
		`CREATE TABLE IF NOT EXISTS saml_providers (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			sp_entity_id TEXT NOT NULL,
			idp_entity_id TEXT NOT NULL,
			idp_sso_url TEXT NOT NULL,
			idp_sso_binding TEXT NOT NULL DEFAULT 'redirect',
			idp_certs_pem TEXT NOT NULL,
			nameid_format TEXT NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
			group_attribute TEXT NOT NULL DEFAULT 'groups',
			email_attribute TEXT NOT NULL DEFAULT 'email',
			role_mappings_json TEXT NOT NULL DEFAULT '{}',
			default_role TEXT NOT NULL DEFAULT '',
			auto_provision INTEGER NOT NULL DEFAULT 0,
			allowed_domains_json TEXT NOT NULL DEFAULT '[]',
			clock_skew_seconds INTEGER NOT NULL DEFAULT 120,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, name),
			UNIQUE(workspace_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_saml_providers_workspace ON saml_providers(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS saml_authn_requests (
			request_id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			provider_id TEXT NOT NULL,
			relay_state_hash TEXT NOT NULL,
			csrf_nonce_hash TEXT NOT NULL,
			return_to TEXT NOT NULL DEFAULT '/',
			acs_url TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			consumed_at TEXT,
			created_at TEXT NOT NULL,
			FOREIGN KEY (workspace_id, provider_id) REFERENCES saml_providers(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_saml_authn_requests_expires ON saml_authn_requests(expires_at)`,
		`CREATE TABLE IF NOT EXISTS saml_identities (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			provider_id TEXT NOT NULL,
			idp_entity_id TEXT NOT NULL,
			subject TEXT NOT NULL,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			email TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, provider_id, idp_entity_id, subject),
			UNIQUE(workspace_id, provider_id, user_id),
			FOREIGN KEY (workspace_id, provider_id) REFERENCES saml_providers(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS saml_assertion_replays (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			provider_id TEXT NOT NULL,
			assertion_id TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			recorded_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, provider_id, assertion_id),
			FOREIGN KEY (workspace_id, provider_id) REFERENCES saml_providers(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_saml_assertion_replays_expires ON saml_assertion_replays(expires_at)`,
		`CREATE TABLE IF NOT EXISTS scim_tokens (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			last_used_at TEXT,
			expires_at TEXT,
			revoked_at TEXT,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_scim_tokens_workspace ON scim_tokens(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS scim_users (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			external_id TEXT NOT NULL DEFAULT '',
			user_name TEXT NOT NULL,
			email TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '',
			active INTEGER NOT NULL DEFAULT 1,
			deleted_at TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, id)
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_active_user ON scim_users(workspace_id, user_id) WHERE deleted_at IS NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_active_username ON scim_users(workspace_id, lower(user_name)) WHERE deleted_at IS NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_external ON scim_users(workspace_id, external_id) WHERE external_id != '' AND deleted_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_scim_users_email ON scim_users(workspace_id, lower(email)) WHERE deleted_at IS NULL`,
		`CREATE TABLE IF NOT EXISTS scim_workspace_denials (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			user_id TEXT NOT NULL DEFAULT '',
			email_lower TEXT NOT NULL DEFAULT '',
			external_id TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT 'deprovisioned',
			denied_at TEXT NOT NULL,
			cleared_at TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_scim_denials_user ON scim_workspace_denials(workspace_id, user_id) WHERE cleared_at IS NULL AND user_id != ''`,
		`CREATE INDEX IF NOT EXISTS idx_scim_denials_email ON scim_workspace_denials(workspace_id, email_lower) WHERE cleared_at IS NULL AND email_lower != ''`,
		`CREATE INDEX IF NOT EXISTS idx_scim_denials_ext ON scim_workspace_denials(workspace_id, external_id) WHERE cleared_at IS NULL AND external_id != ''`,
		`CREATE TABLE IF NOT EXISTS scim_groups (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			external_id TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL,
			mapped_role TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, id)
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_groups_workspace_name ON scim_groups(workspace_id, lower(display_name))`,
		`CREATE INDEX IF NOT EXISTS idx_scim_groups_workspace ON scim_groups(workspace_id)`,
		`CREATE TABLE IF NOT EXISTS scim_group_members (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			group_id TEXT NOT NULL,
			scim_user_id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			PRIMARY KEY (workspace_id, group_id, scim_user_id),
			FOREIGN KEY (workspace_id, group_id) REFERENCES scim_groups(workspace_id, id) ON DELETE CASCADE,
			FOREIGN KEY (workspace_id, scim_user_id) REFERENCES scim_users(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_scim_group_members_user ON scim_group_members(workspace_id, scim_user_id)`,
		`CREATE TABLE IF NOT EXISTS risk_acceptances (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			target_type TEXT NOT NULL,
			target_value TEXT NOT NULL,
			host_id TEXT NOT NULL DEFAULT '',
			owner TEXT NOT NULL,
			approver_id TEXT NOT NULL,
			approver_email TEXT NOT NULL DEFAULT '',
			justification_code TEXT NOT NULL DEFAULT '',
			justification TEXT NOT NULL,
			vex_status TEXT NOT NULL DEFAULT 'not_affected',
			impact_statement TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active',
			expires_at TEXT NOT NULL,
			revoked_at TEXT,
			revoked_by TEXT NOT NULL DEFAULT '',
			revoke_reason TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(workspace_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_risk_acceptances_workspace_status ON risk_acceptances(workspace_id, status, expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_risk_acceptances_target ON risk_acceptances(workspace_id, target_type, target_value)`,
		`CREATE TABLE IF NOT EXISTS risk_acceptance_coverages (
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			acceptance_id TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			host_id TEXT NOT NULL DEFAULT '',
			cve_id TEXT NOT NULL DEFAULT '',
			package_name TEXT NOT NULL DEFAULT '',
			package_version TEXT NOT NULL DEFAULT '',
			ecosystem TEXT NOT NULL DEFAULT '',
			product_id TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id),
			FOREIGN KEY (workspace_id, acceptance_id) REFERENCES risk_acceptances(workspace_id, id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_risk_acceptance_cov_fp ON risk_acceptance_coverages(workspace_id, fingerprint, host_id)`,
	}, postMigrate: backfillMigration25Tx},
	{version: 26, statements: []string{
		`CREATE INDEX IF NOT EXISTS idx_findings_ws_status_rank_cat ON findings(workspace_id, status, severity_rank, category)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_ws_host_status_rank_last ON findings(workspace_id, host_id, status, severity_rank DESC, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_ws_host_rank_last ON findings(workspace_id, host_id, severity_rank DESC, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_kind_active ON delivery_outbox(workspace_id, kind, status) WHERE status IN ('pending','leased')`,
		`CREATE INDEX IF NOT EXISTS idx_delivery_outbox_kind_active ON delivery_outbox(kind, status) WHERE status IN ('pending','leased')`,
		`CREATE INDEX IF NOT EXISTS idx_case_findings_ws_case_active ON case_findings(workspace_id, case_id) WHERE active = 1`,
		`CREATE INDEX IF NOT EXISTS idx_suppressions_ws_expires ON suppressions(workspace_id, expires_at) WHERE expires_at IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_analysis_jobs_active_created ON analysis_jobs(status, created_at, id, lease_until) WHERE status = 'pending' OR status = 'running'`,
	}, postMigrate: backfillMigration26Tx},
	apiFirstMigration,
	migrationK8sOCIPersistence,
	migrationDelegation,
	migrationDecoys,
	migrationHACoordination,
	migrationHAFencing,
	migrationEBPFBaseline,
	migrationCloudPosture,
	migrationFindingReachability,
}

func backfillHostTagsTx(ctx context.Context, tx sqlTxConn) error {
	now := formatTime(time.Now().UTC())
	rows, err := tx.QueryContext(ctx, `SELECT id, workspace_id, tags_json FROM hosts`)
	if err != nil {
		return err
	}
	type legacyHostTags struct {
		id          string
		workspaceID string
		tags        map[string]string
	}
	hosts := []legacyHostTags{}
	for rows.Next() {
		var id, workspaceID, tagsJSON string
		if err := rows.Scan(&id, &workspaceID, &tagsJSON); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, legacyHostTags{id: id, workspaceID: workspaceID, tags: decodeStringMap(tagsJSON)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, h := range hosts {
		inserted := 0
		for _, key := range sortedTagKeys(h.tags) {
			if inserted >= models.MaxHostTags {
				break
			}
			value := h.tags[key]
			if models.ValidateHostTagKey(key) != nil || models.ValidateHostTagValue(value) != nil {
				continue
			}
			res, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES(?, ?, ?, ?, ?, ?)`,
				h.id, h.workspaceID, key, value, models.TagSourceAgent, now)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err == nil && n > 0 {
				inserted++
			}
		}
	}
	return nil
}

func backfillRBACTx(ctx context.Context, tx sqlTxConn) error {
	now := time.Now().UTC()

	rows, err := tx.QueryContext(ctx, `SELECT id FROM workspaces`)
	if err != nil {
		return err
	}
	workspaceIDs := []string{}
	for rows.Next() {
		var wsID string
		if err := rows.Scan(&wsID); err != nil {
			rows.Close()
			return err
		}
		workspaceIDs = append(workspaceIDs, wsID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, wsID := range workspaceIDs {
		if err := seedSystemRolesTx(ctx, tx, wsID, now); err != nil {
			return err
		}
	}

	type legacyUser struct {
		id          string
		workspaceID string
		role        string
		createdAt   string
	}
	rows, err = tx.QueryContext(ctx, `SELECT id, workspace_id, role, created_at FROM users ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return err
	}
	users := []legacyUser{}
	for rows.Next() {
		var u legacyUser
		if err := rows.Scan(&u.id, &u.workspaceID, &u.role, &u.createdAt); err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	owners := map[string]bool{}
	for _, u := range users {
		roleName := legacyRoleName(strings.ToLower(strings.TrimSpace(u.role)), owners[u.workspaceID])
		if roleName == models.SystemRoleOwner {
			owners[u.workspaceID] = true
		}
		var roleID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM workspace_roles WHERE workspace_id = ? AND name = ?`, u.workspaceID, roleName).Scan(&roleID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)`,
			u.workspaceID, u.id, roleID, u.createdAt); err != nil {
			return err
		}
	}
	return nil
}

func legacyRoleName(role string, hasOwner bool) string {
	switch {
	case (role == "admin" || role == "owner") && !hasOwner:
		return models.SystemRoleOwner
	case role == "owner":
		return models.SystemRoleOwner
	case role == "admin":
		return models.SystemRoleAdmin
	case role == "editor", role == "write", role == "member":
		return models.SystemRoleMember
	default:
		return models.SystemRoleViewer
	}
}

func backfillGovernanceChainMetaTx(ctx context.Context, tx sqlTxConn) error {
	now := time.Now().UTC().Truncate(time.Millisecond)
	rows, err := tx.QueryContext(ctx, `SELECT id FROM workspaces`)
	if err != nil {
		return err
	}
	workspaceIDs := []string{}
	for rows.Next() {
		var wsID string
		if err := rows.Scan(&wsID); err != nil {
			rows.Close()
			return err
		}
		workspaceIDs = append(workspaceIDs, wsID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, wsID := range workspaceIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO governance_chain_meta(workspace_id, chain_enabled_at_ms, pruned_before_ms, pruned_through_seq, pruned_at_ms, prune_active, prune_started_at_ms, updated_at) VALUES(?, ?, 0, 0, 0, 0, 0, ?)`,
			wsID, now.UnixMilli(), formatTime(now)); err != nil {
			return err
		}
	}
	return nil
}

func backfillMigration19Tx(ctx context.Context, tx sqlTxConn) error {
	nowStr := formatTime(time.Now().UTC())
	if _, err := tx.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = 'vulnfrog-wakeup' AND (case_id = '' OR wakeup_binding_hash IS NULL) AND revoked_at IS NULL`,
		nowStr); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, permissions_json FROM workspace_roles WHERE is_system = 1 AND lower(name) IN ('owner', 'admin')`)
	if err != nil {
		return err
	}
	type rolePerms struct {
		id    string
		perms []string
	}
	var roles []rolePerms
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		roles = append(roles, rolePerms{id: id, perms: decodeStrings(raw)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, role := range roles {
		seen := map[string]bool{}
		perms := []string{}
		for _, p := range append(role.perms, models.PermCasesLinkChange, models.PermScansEvaluate) {
			p = strings.ToLower(strings.TrimSpace(p))
			if !models.ValidPermission(p) || seen[p] {
				continue
			}
			seen[p] = true
			perms = append(perms, p)
		}
		sort.Strings(perms)
		if _, err := tx.ExecContext(ctx,
			`UPDATE workspace_roles SET permissions_json = ?, updated_at = ? WHERE id = ?`,
			encodeStrings(perms), nowStr, role.id); err != nil {
			return err
		}
	}
	return nil
}

func backfillMigration20Tx(ctx context.Context, tx sqlTxConn) error {
	nowStr := formatTime(time.Now().UTC())
	rows, err := tx.QueryContext(ctx,
		`SELECT id, permissions_json FROM workspace_roles WHERE is_system = 1 AND lower(name) IN ('owner', 'admin')`)
	if err != nil {
		return err
	}
	type rolePerms struct {
		id    string
		perms []string
	}
	var roles []rolePerms
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		roles = append(roles, rolePerms{id: id, perms: decodeStrings(raw)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, role := range roles {
		seen := map[string]bool{}
		perms := []string{}
		for _, p := range append(role.perms, models.PermHostsRotateToken) {
			p = strings.ToLower(strings.TrimSpace(p))
			if !models.ValidPermission(p) || seen[p] {
				continue
			}
			seen[p] = true
			perms = append(perms, p)
		}
		sort.Strings(perms)
		if _, err := tx.ExecContext(ctx,
			`UPDATE workspace_roles SET permissions_json = ?, updated_at = ? WHERE id = ?`,
			encodeStrings(perms), nowStr, role.id); err != nil {
			return err
		}
	}
	return nil
}

func backfillMigration22Tx(ctx context.Context, tx sqlTxConn) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(hosts)`)
	if err != nil {
		return err
	}
	hasCol := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "inventory_packages_updated_at" {
			hasCol = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if hasCol {
		return nil
	}
	_, err = tx.ExecContext(ctx, `ALTER TABLE hosts ADD COLUMN inventory_packages_updated_at TEXT NOT NULL DEFAULT ''`)
	return err
}

type columnDDL struct {
	name string
	ddl  string
}

func ensureColumnsTx(ctx context.Context, tx sqlTxConn, table string, cols []columnDDL) error {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return err
	}
	existing := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		existing[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, col := range cols {
		if existing[col.name] {
			continue
		}
		if _, err := tx.ExecContext(ctx, col.ddl); err != nil {
			return err
		}
	}
	return nil
}

func backfillMigration24Tx(ctx context.Context, tx sqlTxConn) error {
	if err := ensureColumnsTx(ctx, tx, "policies", []columnDDL{
		{"options_json", `ALTER TABLE policies ADD COLUMN options_json TEXT NOT NULL DEFAULT '{}'`},
	}); err != nil {
		return err
	}
	if err := ensureColumnsTx(ctx, tx, "alert_channels", []columnDDL{
		{"route_json", `ALTER TABLE alert_channels ADD COLUMN route_json TEXT NOT NULL DEFAULT '{}'`},
	}); err != nil {
		return err
	}
	if err := ensureColumnsTx(ctx, tx, "agent_wakeups", []columnDDL{
		{"route_json", `ALTER TABLE agent_wakeups ADD COLUMN route_json TEXT NOT NULL DEFAULT '{}'`},
	}); err != nil {
		return err
	}
	return ensureColumnsTx(ctx, tx, "cases", []columnDDL{
		{"route_inputs_hash", `ALTER TABLE cases ADD COLUMN route_inputs_hash TEXT NOT NULL DEFAULT ''`},
	})
}

func backfillMigration25Tx(ctx context.Context, tx sqlTxConn) error {
	if err := ensureColumnsTx(ctx, tx, "api_keys", []columnDDL{
		{"user_id", `ALTER TABLE api_keys ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE CASCADE`},
	}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_api_keys_workspace_user ON api_keys(workspace_id, user_id) WHERE user_id IS NOT NULL`); err != nil {
		return err
	}
	return ensureColumnsTx(ctx, tx, "auth_sessions", []columnDDL{
		{"workspace_bound", `ALTER TABLE auth_sessions ADD COLUMN workspace_bound INTEGER NOT NULL DEFAULT 0`},
	})
}

// Match strings.TrimSpace for evidence values, including non-ASCII whitespace.
const evidenceSpaceSQL = "'\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'"

func backfillMigration26Tx(ctx context.Context, tx sqlTxConn) error {
	if err := ensureColumnsTx(ctx, tx, "findings", []columnDDL{
		{"kev", `ALTER TABLE findings ADD COLUMN kev INTEGER NOT NULL DEFAULT 0`},
	}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET kev = 1 WHERE category = 'cve' AND json_valid(evidence_json) AND
		(json_extract(evidence_json, '$.kev') = 1 OR lower(trim(json_extract(evidence_json, '$.kev'), `+evidenceSpaceSQL+`)) IN ('1','true','yes','on'))`); err != nil {
		return err
	}
	if err := createTrigramIndex(ctx, tx, "findings", []string{"id", "title", "description", "rule_id", "service", "fingerprint", "cve_ids_json"}); err != nil {
		return err
	}
	return createTrigramIndex(ctx, tx, "inventory_packages", []string{"name", "version", "ecosystem", "container_name", "hostname"})
}

func createTrigramIndex(ctx context.Context, tx sqlTxConn, table string, columns []string) error {
	fts := table + "_fts"
	fields := strings.Join(columns, ", ")
	oldFields := "old." + strings.Join(columns, ", old.")
	newFields := "new." + strings.Join(columns, ", new.")
	insert := `INSERT INTO ` + fts + `(rowid, ` + fields + `) VALUES(new.rowid, ` + newFields + `);`
	remove := `INSERT INTO ` + fts + `(` + fts + `, rowid, ` + fields + `) VALUES('delete', old.rowid, ` + oldFields + `);`
	for _, stmt := range []string{
		`CREATE VIRTUAL TABLE IF NOT EXISTS ` + fts + ` USING fts5(` + fields + `, content='` + table + `', content_rowid='rowid', tokenize='trigram')`,
		`CREATE TRIGGER IF NOT EXISTS ` + fts + `_insert AFTER INSERT ON ` + table + ` BEGIN ` + insert + ` END`,
		`CREATE TRIGGER IF NOT EXISTS ` + fts + `_delete AFTER DELETE ON ` + table + ` BEGIN ` + remove + ` END`,
		`CREATE TRIGGER IF NOT EXISTS ` + fts + `_update AFTER UPDATE ON ` + table + `
		 WHEN (old.rowid, ` + oldFields + `) IS NOT (new.rowid, ` + newFields + `) BEGIN ` + remove + insert + ` END`,
		`INSERT INTO ` + fts + `(` + fts + `) VALUES('rebuild')`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func backfillMigration23Tx(ctx context.Context, tx sqlTxConn) error {
	if err := ensureColumnsTx(ctx, tx, "snapshots", []columnDDL{
		{"facts_encoding", `ALTER TABLE snapshots ADD COLUMN facts_encoding INTEGER NOT NULL DEFAULT 0`},
		{"facts_blob", `ALTER TABLE snapshots ADD COLUMN facts_blob BLOB`},
		{"facts_raw_len", `ALTER TABLE snapshots ADD COLUMN facts_raw_len INTEGER NOT NULL DEFAULT 0`},
		{"facts_sha256", `ALTER TABLE snapshots ADD COLUMN facts_sha256 BLOB`},
		{"pkg_block_digest", `ALTER TABLE snapshots ADD COLUMN pkg_block_digest TEXT NOT NULL DEFAULT ''`},
		{"container_pkg_block_digest", `ALTER TABLE snapshots ADD COLUMN container_pkg_block_digest TEXT NOT NULL DEFAULT ''`},
	}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS trg_snapshots_guard_v23_downgrade
		BEFORE INSERT ON snapshots
		WHEN NEW.facts_encoding = 0
		  AND EXISTS (
			SELECT 1 FROM snapshots s
			WHERE s.workspace_id = NEW.workspace_id
			  AND s.host_id = NEW.host_id
			  AND s.facts_encoding != 0
		  )
		BEGIN
			SELECT RAISE(ABORT, 'cannot insert legacy snapshot while v23 compressed snapshots exist for host');
		END`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_snapshots_pkg_block ON snapshots(workspace_id, host_id, pkg_block_digest) WHERE pkg_block_digest != ''`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_snapshots_container_pkg_block ON snapshots(workspace_id, host_id, container_pkg_block_digest) WHERE container_pkg_block_digest != ''`); err != nil {
		return err
	}
	if err := ensureColumnsTx(ctx, tx, "snapshot_evidence_meta", []columnDDL{
		{"collectors_encoding", `ALTER TABLE snapshot_evidence_meta ADD COLUMN collectors_encoding INTEGER NOT NULL DEFAULT 0`},
		{"collectors_blob", `ALTER TABLE snapshot_evidence_meta ADD COLUMN collectors_blob BLOB`},
		{"collectors_raw_len", `ALTER TABLE snapshot_evidence_meta ADD COLUMN collectors_raw_len INTEGER NOT NULL DEFAULT 0`},
		{"collectors_sha256", `ALTER TABLE snapshot_evidence_meta ADD COLUMN collectors_sha256 BLOB`},
	}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS trg_snapshot_evidence_meta_guard_v23_downgrade
		BEFORE INSERT ON snapshot_evidence_meta
		WHEN NEW.collectors_encoding = 0
		  AND EXISTS (
			SELECT 1 FROM snapshot_evidence_meta m
			WHERE m.workspace_id = NEW.workspace_id
			  AND m.host_id = NEW.host_id
			  AND m.collectors_encoding != 0
		  )
		BEGIN
			SELECT RAISE(ABORT, 'cannot insert legacy snapshot evidence while v23 compressed evidence exists for host');
		END`); err != nil {
		return err
	}
	return nil
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
			return err
		}

		var prevMaxVersion int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&prevMaxVersion); err != nil {
			return err
		}
		maxVersion := migrations[len(migrations)-1].version
		if prevMaxVersion > maxVersion {
			return fmt.Errorf("database schema version %d is newer than supported version %d", prevMaxVersion, maxVersion)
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
			if m.postMigrate != nil {
				if err := m.postMigrate(ctx, tx); err != nil {
					return err
				}
			}
			if m.upgradePostMigrate != nil && prevMaxVersion > 0 && prevMaxVersion < m.version {
				if err := m.upgradePostMigrate(ctx, tx); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
				return err
			}
		}

		return nil
	})
}
