package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const schemaVersion = 35

const schemaDDL = `
CREATE TABLE IF NOT EXISTS workspaces (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
	workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
	min_alert_severity TEXT NOT NULL,
	default_alert_severity TEXT NOT NULL DEFAULT 'high',
	alert_cooldown_minutes INTEGER NOT NULL,
	cert_warn_days INTEGER NOT NULL,
	cert_high_days INTEGER NOT NULL,
	heartbeat_offline_mins INTEGER NOT NULL,
	enable_osv BOOLEAN NOT NULL,
	fedramp_mode BOOLEAN NOT NULL DEFAULT FALSE,
	compliance_baseline TEXT NOT NULL DEFAULT 'standard',
	runtime_allowlist_json TEXT NOT NULL DEFAULT '[]',
	default_triage_prompt TEXT NOT NULL DEFAULT '',
	canary_paths_json TEXT NOT NULL DEFAULT '[]',
	fapolicyd_policy TEXT NOT NULL DEFAULT 'auto',
	options_json TEXT NOT NULL DEFAULT '{}',
	updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	email TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	auth_provider TEXT NOT NULL DEFAULT 'local',
	oidc_issuer TEXT NOT NULL DEFAULT '',
	oidc_subject TEXT NOT NULL DEFAULT '',
	UNIQUE(workspace_id, email)
);
CREATE INDEX IF NOT EXISTS idx_users_workspace ON users(workspace_id);
CREATE INDEX IF NOT EXISTS idx_users_lower_email ON users(lower(email));
CREATE UNIQUE INDEX IF NOT EXISTS ux_users_oidc_identity ON users(oidc_issuer, oidc_subject) WHERE oidc_subject <> '';

CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	key_prefix TEXT NOT NULL,
	scopes_json TEXT NOT NULL DEFAULT '[]',
	last_used_at TIMESTAMPTZ,
	expires_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	user_id TEXT REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_api_keys_workspace ON api_keys(workspace_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_workspace_user ON api_keys(workspace_id, user_id) WHERE user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	label TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	used_at TIMESTAMPTZ,
	used_by_host TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enrollment_tokens_workspace ON enrollment_tokens(workspace_id);

CREATE TABLE IF NOT EXISTS hosts (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	hostname TEXT NOT NULL,
	os TEXT NOT NULL DEFAULT '',
	distro TEXT NOT NULL DEFAULT '',
	distro_version TEXT NOT NULL DEFAULT '',
	kernel TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	uptime_seconds BIGINT NOT NULL DEFAULT 0,
	ips_json TEXT NOT NULL DEFAULT '[]',
	agent_version TEXT NOT NULL DEFAULT '',
	agent_token_hash TEXT NOT NULL DEFAULT '',
	tags_json TEXT NOT NULL DEFAULT '{}',
	status TEXT NOT NULL DEFAULT '',
	posture_score INTEGER NOT NULL DEFAULT 0,
	finding_counts_json TEXT NOT NULL DEFAULT '{}',
	latest_snapshot_id TEXT NOT NULL DEFAULT '',
	last_heartbeat_at TIMESTAMPTZ,
	last_snapshot_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	revision BIGINT NOT NULL DEFAULT 0,
	agent_uptime_seconds BIGINT NOT NULL DEFAULT 0,
	inventory_hash TEXT NOT NULL DEFAULT '',
	inventory_packages_updated_at TIMESTAMPTZ,
	has_collector_gap BOOLEAN NOT NULL DEFAULT FALSE,
	runtime_events_dropped BIGINT NOT NULL DEFAULT 0,
	runtime_delivery_dropped BIGINT NOT NULL DEFAULT 0,
	exposed_port_count INTEGER NOT NULL DEFAULT 0,
	latest_collected_at TIMESTAMPTZ,
	surface_json TEXT NOT NULL DEFAULT '',
	case_generation BIGINT NOT NULL DEFAULT 0,
	case_pending BOOLEAN NOT NULL DEFAULT FALSE,
	verification_snapshot_id TEXT NOT NULL DEFAULT '',
	verification_case_gen BIGINT NOT NULL DEFAULT 0,
	evidence_epoch TEXT NOT NULL DEFAULT '',
	previous_agent_token_hash TEXT,
	previous_agent_token_expires_at TIMESTAMPTZ,
	agent_token_generation BIGINT NOT NULL DEFAULT 0 CHECK (agent_token_generation >= 0),
	CHECK ((previous_agent_token_hash IS NULL AND previous_agent_token_expires_at IS NULL)
		OR (previous_agent_token_hash IS NOT NULL AND previous_agent_token_expires_at IS NOT NULL
			AND isfinite(previous_agent_token_expires_at) AND previous_agent_token_hash ~ '^[0-9a-f]{64}$'
			AND agent_token_hash <> '' AND previous_agent_token_hash <> agent_token_hash))
);
CREATE INDEX IF NOT EXISTS idx_hosts_workspace ON hosts(workspace_id);
CREATE INDEX IF NOT EXISTS idx_hosts_ws_id ON hosts(workspace_id, id);
CREATE INDEX IF NOT EXISTS idx_hosts_ws_hostname ON hosts(workspace_id, lower(hostname), created_at);
CREATE INDEX IF NOT EXISTS idx_hosts_latest_snapshot ON hosts(latest_snapshot_id);
CREATE INDEX IF NOT EXISTS idx_hosts_case_pending ON hosts(workspace_id, id) WHERE case_pending;
CREATE UNIQUE INDEX IF NOT EXISTS ux_hosts_agent_token ON hosts(agent_token_hash) WHERE agent_token_hash <> '';
CREATE UNIQUE INDEX IF NOT EXISTS ux_hosts_previous_agent_token ON hosts(previous_agent_token_hash) WHERE previous_agent_token_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS host_tags (
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL,
	key TEXT NOT NULL,
	value TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT 'server',
	updated_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (host_id, key)
);
CREATE INDEX IF NOT EXISTS idx_host_tags_ws_kv ON host_tags(workspace_id, key, value);
CREATE INDEX IF NOT EXISTS idx_host_tags_ws_host ON host_tags(workspace_id, host_id, key, value);

CREATE TABLE IF NOT EXISTS host_pairings (
	id TEXT PRIMARY KEY,
	pairing_code TEXT NOT NULL,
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
	expires_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_host_pairings_code ON host_pairings(lower(pairing_code));
CREATE INDEX IF NOT EXISTS idx_host_pairings_status ON host_pairings(status, created_at DESC);

CREATE TABLE IF NOT EXISTS snapshots (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	collected_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	facts_json TEXT NOT NULL DEFAULT '{}',
	facts_encoding INTEGER NOT NULL DEFAULT 0,
	facts_blob BYTEA,
	facts_raw_len BIGINT NOT NULL DEFAULT 0,
	facts_sha256 BYTEA,
	pkg_block_digest TEXT NOT NULL DEFAULT '',
	container_pkg_block_digest TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_snapshots_host_latest ON snapshots(workspace_id, host_id, collected_at DESC, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_created_at ON snapshots(created_at);
CREATE INDEX IF NOT EXISTS idx_snapshots_pkg_block ON snapshots(workspace_id, host_id, pkg_block_digest) WHERE pkg_block_digest <> '';
CREATE INDEX IF NOT EXISTS idx_snapshots_container_pkg_block ON snapshots(workspace_id, host_id, container_pkg_block_digest) WHERE container_pkg_block_digest <> '';

CREATE TABLE IF NOT EXISTS snapshot_evidence_meta (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL,
	evidence_epoch TEXT NOT NULL DEFAULT '',
	collectors_json TEXT NOT NULL DEFAULT '{}' CHECK (collectors_json::json IS NOT NULL AND octet_length(collectors_json) <= 16384),
	osv_failed BOOLEAN NOT NULL DEFAULT FALSE,
	osv_recorded BOOLEAN NOT NULL DEFAULT FALSE,
	collected_at_present BOOLEAN NOT NULL DEFAULT TRUE,
	created_ms BIGINT NOT NULL,
	collectors_encoding INTEGER NOT NULL DEFAULT 0,
	collectors_blob BYTEA,
	collectors_raw_len BIGINT NOT NULL DEFAULT 0,
	collectors_sha256 BYTEA,
	PRIMARY KEY (workspace_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_host ON snapshot_evidence_meta(workspace_id, host_id, created_ms DESC);
CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_ws_host_epoch ON snapshot_evidence_meta(workspace_id, host_id, evidence_epoch);
CREATE INDEX IF NOT EXISTS idx_snapshot_evidence_meta_snapshot ON snapshot_evidence_meta(snapshot_id);

CREATE TABLE IF NOT EXISTS host_snapshot_projections (
	host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
	collected_at TIMESTAMPTZ,
	projection_version INTEGER NOT NULL DEFAULT 0,
	collection_mode TEXT NOT NULL DEFAULT '',
	node_reports_json TEXT NOT NULL DEFAULT '',
	runtime_json TEXT NOT NULL DEFAULT '',
	fim_json TEXT NOT NULL DEFAULT '',
	compliance_json TEXT NOT NULL DEFAULT '',
	crypto_json TEXT NOT NULL DEFAULT '',
	processes_json TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_host_snapshot_projections_snapshot ON host_snapshot_projections(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_host_snapshot_projections_ws_snap ON host_snapshot_projections(workspace_id, snapshot_id);

CREATE TABLE IF NOT EXISTS snapshot_inventory_blocks (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	kind TEXT NOT NULL CHECK (kind IN ('packages', 'container_packages')),
	digest TEXT NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
	codec INTEGER NOT NULL CHECK (codec = 1),
	raw_len BIGINT NOT NULL CHECK (raw_len > 0),
	payload_blob BYTEA NOT NULL CHECK (octet_length(payload_blob) > 0),
	created_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, host_id, kind, digest)
);
CREATE INDEX IF NOT EXISTS idx_snapshot_inventory_blocks_host ON snapshot_inventory_blocks(host_id);

CREATE TABLE IF NOT EXISTS findings (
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
	first_seen_at TIMESTAMPTZ NOT NULL,
	last_seen_at TIMESTAMPTZ NOT NULL,
	resolved_at TIMESTAMPTZ,
	severity_rank INTEGER NOT NULL DEFAULT 0,
	kev BOOLEAN NOT NULL DEFAULT FALSE,
	reachability_json TEXT NOT NULL DEFAULT '',
	UNIQUE(workspace_id, host_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(workspace_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_ws_status ON findings(workspace_id, status, host_id);
CREATE INDEX IF NOT EXISTS idx_findings_ws_status_rank ON findings(workspace_id, status, severity_rank DESC, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_ws_status_rank_cat ON findings(workspace_id, status, severity_rank, category);
CREATE INDEX IF NOT EXISTS idx_findings_ws_host_status_rank_last ON findings(workspace_id, host_id, status, severity_rank DESC, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_ws_host_rank_last ON findings(workspace_id, host_id, severity_rank DESC, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_overview_top ON findings(workspace_id, status, (category = 'toxic_combo') DESC, severity_rank DESC, last_seen_at DESC, category, id) WHERE category = 'toxic_combo' OR severity_rank >= 4;

CREATE TABLE IF NOT EXISTS suppressions (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	expires_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_suppressions_workspace ON suppressions(workspace_id);
CREATE INDEX IF NOT EXISTS idx_suppressions_ws_expires ON suppressions(workspace_id, expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS drift_events (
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
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drift_events_workspace ON drift_events(workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_drift_events_host ON drift_events(workspace_id, host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_drift_events_created_at ON drift_events(created_at);

CREATE TABLE IF NOT EXISTS inventory_packages (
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
	updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_name ON inventory_packages(workspace_id, name);
CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_host ON inventory_packages(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_inv_packages_ws_sort ON inventory_packages(workspace_id, lower(name), hostname, source, container_name, version, host_id, name);

CREATE TABLE IF NOT EXISTS inventory_containers (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	hostname TEXT NOT NULL DEFAULT '',
	container_id TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	image TEXT NOT NULL DEFAULT '',
	state TEXT NOT NULL DEFAULT '',
	running_as_root BOOLEAN NOT NULL DEFAULT FALSE,
	privileged BOOLEAN NOT NULL DEFAULT FALSE,
	docker_sock BOOLEAN NOT NULL DEFAULT FALSE,
	host_network BOOLEAN NOT NULL DEFAULT FALSE,
	ports_json TEXT NOT NULL DEFAULT '[]',
	public BOOLEAN NOT NULL DEFAULT FALSE,
	updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_image ON inventory_containers(workspace_id, image);
CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_host ON inventory_containers(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_inv_containers_ws_sort ON inventory_containers(workspace_id, hostname, lower(name));

CREATE TABLE IF NOT EXISTS inventory_services (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	hostname TEXT NOT NULL DEFAULT '',
	unit_name TEXT NOT NULL DEFAULT '',
	process_name TEXT NOT NULL DEFAULT '',
	user_name TEXT NOT NULL DEFAULT '',
	active BOOLEAN NOT NULL DEFAULT FALSE,
	public BOOLEAN NOT NULL DEFAULT FALSE,
	ports_json TEXT NOT NULL DEFAULT '[]',
	updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_services_ws_unit ON inventory_services(workspace_id, unit_name);
CREATE INDEX IF NOT EXISTS idx_inv_services_ws_host ON inventory_services(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_inv_services_ws_sort ON inventory_services(workspace_id, public DESC, lower(unit_name), hostname);

CREATE TABLE IF NOT EXISTS posture_history (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	bucket_at TIMESTAMPTZ NOT NULL,
	recorded_at TIMESTAMPTZ NOT NULL,
	posture_score INTEGER NOT NULL DEFAULT 100,
	critical_count INTEGER NOT NULL DEFAULT 0,
	high_count INTEGER NOT NULL DEFAULT 0,
	medium_count INTEGER NOT NULL DEFAULT 0,
	low_count INTEGER NOT NULL DEFAULT 0,
	hosts_online INTEGER NOT NULL DEFAULT 0,
	hosts_total INTEGER NOT NULL DEFAULT 0,
	toxic_count INTEGER NOT NULL DEFAULT 0,
	UNIQUE(workspace_id, bucket_at)
);
CREATE INDEX IF NOT EXISTS idx_posture_history_ws_recorded ON posture_history(workspace_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_posture_history_recorded_at ON posture_history(recorded_at);

CREATE TABLE IF NOT EXISTS workspace_roles (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	is_system BOOLEAN NOT NULL DEFAULT FALSE,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, name)
);
CREATE INDEX IF NOT EXISTS idx_workspace_roles_ws ON workspace_roles(workspace_id);

CREATE TABLE IF NOT EXISTS workspace_members (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role_id TEXT NOT NULL REFERENCES workspace_roles(id),
	created_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_workspace_members_user ON workspace_members(user_id);
CREATE INDEX IF NOT EXISTS idx_workspace_members_role ON workspace_members(workspace_id, role_id);

CREATE TABLE IF NOT EXISTS workspace_invites (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	email TEXT NOT NULL,
	role_id TEXT NOT NULL REFERENCES workspace_roles(id),
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	invited_by TEXT NOT NULL DEFAULT '',
	expires_at TIMESTAMPTZ NOT NULL,
	accepted_at TIMESTAMPTZ,
	accepted_by TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workspace_invites_ws ON workspace_invites(workspace_id);

CREATE TABLE IF NOT EXISTS oauth_clients (
	client_id TEXT PRIMARY KEY,
	client_name TEXT NOT NULL DEFAULT '',
	redirect_uris_json TEXT NOT NULL DEFAULT '[]',
	grant_types_json TEXT NOT NULL DEFAULT '[]',
	token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
	created_at TIMESTAMPTZ NOT NULL,
	is_dynamic BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_dynamic_created ON oauth_clients(is_dynamic, created_at);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
	code_hash TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL DEFAULT '',
	redirect_uri TEXT NOT NULL,
	scope TEXT NOT NULL DEFAULT '',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	code_challenge TEXT NOT NULL,
	code_challenge_method TEXT NOT NULL DEFAULT 'S256',
	expires_at TIMESTAMPTZ NOT NULL,
	used_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_client ON oauth_auth_codes(client_id, expires_at);

CREATE TABLE IF NOT EXISTS oauth_device_codes (
	device_code_hash TEXT PRIMARY KEY,
	user_code TEXT NOT NULL UNIQUE,
	client_id TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT '',
	workspace_id TEXT NOT NULL DEFAULT '',
	user_id TEXT NOT NULL DEFAULT '',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL DEFAULT 'pending',
	interval_seconds INTEGER NOT NULL DEFAULT 5,
	expires_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_device_codes_client ON oauth_device_codes(client_id, expires_at);

CREATE TABLE IF NOT EXISTS oauth_tokens (
	id TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	refresh_token_hash TEXT UNIQUE,
	client_id TEXT NOT NULL DEFAULT '',
	user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT '',
	permissions_json TEXT NOT NULL DEFAULT '[]',
	expires_at TIMESTAMPTZ NOT NULL,
	refresh_expires_at TIMESTAMPTZ,
	revoked_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	last_used_at TIMESTAMPTZ,
	family_id TEXT NOT NULL DEFAULT '',
	auth_code_hash TEXT NOT NULL DEFAULT '',
	case_id TEXT NOT NULL DEFAULT '',
	wakeup_id TEXT NOT NULL DEFAULT '',
	wakeup_updated_at TIMESTAMPTZ,
	wakeup_binding_hash BYTEA,
	resource TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_client ON oauth_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_auth_code ON oauth_tokens(auth_code_hash);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expires ON oauth_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh_expires ON oauth_tokens(refresh_expires_at) WHERE refresh_expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_revoked ON oauth_tokens(revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_case_active ON oauth_tokens(workspace_id, case_id) WHERE case_id <> '' AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS auth_sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	workspace_id TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	revoked_at TIMESTAMPTZ,
	workspace_bound BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_revoked ON auth_sessions(revoked_at) WHERE revoked_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS analysis_jobs (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	snapshot_id TEXT NOT NULL,
	host_revision BIGINT NOT NULL,
	status TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL DEFAULT 3,
	lease_until TIMESTAMPTZ,
	lease_token TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	base_url TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_analysis_jobs_ws_host ON analysis_jobs(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_analysis_jobs_queue ON analysis_jobs(status, lease_until, created_at);
CREATE INDEX IF NOT EXISTS idx_analysis_jobs_ws_status ON analysis_jobs(workspace_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_analysis_jobs_snapshot_status ON analysis_jobs(snapshot_id, status);
CREATE INDEX IF NOT EXISTS idx_analysis_jobs_active_created ON analysis_jobs(created_at, id, lease_until) WHERE status IN ('pending','running');

CREATE TABLE IF NOT EXISTS delivery_outbox (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	kind TEXT NOT NULL,
	dedupe_key TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	max_attempts INTEGER NOT NULL DEFAULT 5,
	next_attempt_at TIMESTAMPTZ NOT NULL,
	lease_until TIMESTAMPTZ,
	last_error TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	delivered_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_delivery_outbox_dedupe ON delivery_outbox(workspace_id, kind, dedupe_key) WHERE dedupe_key <> '';
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ready ON delivery_outbox(next_attempt_at, created_at, id) WHERE status IN ('pending','leased');
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_status ON delivery_outbox(workspace_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_status_updated ON delivery_outbox(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_active ON delivery_outbox(workspace_id, status) WHERE status IN ('pending','leased','dead_letter');
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_dedupe ON delivery_outbox(workspace_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_kind_dedupe ON delivery_outbox(workspace_id, kind, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_pending_ready ON delivery_outbox(next_attempt_at, created_at, id, kind) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_leased_null ON delivery_outbox(next_attempt_at, created_at, id, kind) WHERE status = 'leased' AND lease_until IS NULL;
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_leased_expired ON delivery_outbox(lease_until, next_attempt_at, created_at, id, kind) WHERE status = 'leased' AND lease_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_ws_kind_active ON delivery_outbox(workspace_id, kind, status) WHERE status IN ('pending','leased');
CREATE INDEX IF NOT EXISTS idx_delivery_outbox_kind_active ON delivery_outbox(kind, status) WHERE status IN ('pending','leased');

CREATE TABLE IF NOT EXISTS governance_chain (
	workspace_id TEXT NOT NULL,
	seq BIGINT NOT NULL CHECK (seq >= 1),
	event_id TEXT NOT NULL,
	event_time_ms BIGINT NOT NULL,
	payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
	prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
	entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32),
	PRIMARY KEY (workspace_id, seq),
	UNIQUE (workspace_id, event_id)
);

CREATE TABLE IF NOT EXISTS governance_chain_meta (
	workspace_id TEXT PRIMARY KEY,
	chain_enabled_at_ms BIGINT NOT NULL DEFAULT 0,
	pruned_before_ms BIGINT NOT NULL DEFAULT 0,
	pruned_through_seq BIGINT NOT NULL DEFAULT 0,
	pruned_at_ms BIGINT NOT NULL DEFAULT 0,
	prune_active INTEGER NOT NULL DEFAULT 0,
	prune_started_at_ms BIGINT NOT NULL DEFAULT 0,
	prune_token TEXT NOT NULL DEFAULT '',
	prune_epoch BIGINT NOT NULL DEFAULT 0,
	updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS governance_chain_dead_letters (
	workspace_id TEXT NOT NULL,
	event_id TEXT NOT NULL,
	seq BIGINT NOT NULL CHECK (seq >= 1),
	event_time_ms BIGINT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	recorded_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, event_id)
);

CREATE TABLE IF NOT EXISTS mcp_signal_heads (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	kind TEXT NOT NULL,
	head_seq BIGINT NOT NULL DEFAULT 0 CHECK (head_seq >= 0),
	floor_seq BIGINT NOT NULL DEFAULT 0 CHECK (floor_seq >= 0),
	PRIMARY KEY (workspace_id, kind)
);
CREATE TABLE IF NOT EXISTS mcp_signals (
	row_id BIGSERIAL UNIQUE,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	kind TEXT NOT NULL,
	seq BIGINT NOT NULL CHECK (seq >= 1),
	event_id TEXT NOT NULL UNIQUE,
	occurred_at TIMESTAMPTZ NOT NULL,
	host_id TEXT NOT NULL DEFAULT '',
	finding_id TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	severity_rank INTEGER NOT NULL DEFAULT 0,
	rule_id TEXT NOT NULL DEFAULT '',
	change_kind TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (workspace_id, kind, seq)
);
CREATE INDEX IF NOT EXISTS idx_mcp_signals_ws_kind_host_seq ON mcp_signals(workspace_id, kind, host_id, seq);
CREATE INDEX IF NOT EXISTS idx_mcp_signals_ws_host ON mcp_signals(workspace_id, host_id);
CREATE INDEX IF NOT EXISTS idx_mcp_signals_occurred_at ON mcp_signals(occurred_at);

CREATE TABLE IF NOT EXISTS cases (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	id TEXT NOT NULL,
	host_id TEXT NOT NULL,
	case_key BYTEA NOT NULL CHECK (octet_length(case_key) = 32),
	episode BIGINT NOT NULL CHECK (episode >= 1),
	kind TEXT NOT NULL,
	target_json TEXT NOT NULL CHECK (target_json::json IS NOT NULL AND octet_length(target_json) <= 2048),
	state TEXT NOT NULL CHECK (state IN ('open','investigating','change_proposed','deployed','verification_blocked','verified','closed','accepted_risk')),
	severity TEXT NOT NULL,
	version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
	member_hash BYTEA NOT NULL CHECK (octet_length(member_hash) = 32),
	created_ms BIGINT NOT NULL,
	updated_ms BIGINT NOT NULL,
	last_seen_ms BIGINT NOT NULL,
	acknowledged_by TEXT,
	acknowledged_ms BIGINT,
	active_change_id TEXT,
	blocked_reason TEXT,
	accepted_until_ms BIGINT,
	resolution_kind TEXT,
	resolution_reason TEXT,
	closed_ms BIGINT,
	detached_ms BIGINT,
	delivery_state_json TEXT NOT NULL DEFAULT '{}' CHECK (delivery_state_json::json IS NOT NULL AND octet_length(delivery_state_json) <= 16384),
	open_notified BOOLEAN NOT NULL DEFAULT FALSE,
	open_notified_severity TEXT NOT NULL DEFAULT '',
	route_inputs_hash TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (workspace_id, id),
	UNIQUE (workspace_id, case_key, episode)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_cases_active ON cases(workspace_id, case_key) WHERE closed_ms IS NULL AND detached_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_cases_queue ON cases(workspace_id, state, updated_ms DESC, id);
CREATE INDEX IF NOT EXISTS idx_cases_host ON cases(workspace_id, host_id, state);
CREATE INDEX IF NOT EXISTS idx_cases_accepted_risk_expiry ON cases(state, accepted_until_ms, workspace_id, host_id) WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_cases_ws_updated_id ON cases(workspace_id, updated_ms DESC, id);
CREATE INDEX IF NOT EXISTS idx_cases_ws_host_updated_id ON cases(workspace_id, host_id, updated_ms DESC, id);
CREATE INDEX IF NOT EXISTS idx_cases_ws_host_key_episode ON cases(workspace_id, host_id, case_key, episode);
CREATE INDEX IF NOT EXISTS idx_cases_accepted_risk_ws_host_expiry ON cases(workspace_id, host_id, accepted_until_ms) WHERE state = 'accepted_risk' AND closed_ms IS NULL AND detached_ms IS NULL;

CREATE TABLE IF NOT EXISTS case_findings (
	workspace_id TEXT NOT NULL,
	case_id TEXT NOT NULL,
	finding_id TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	category TEXT NOT NULL,
	target_hash BYTEA NOT NULL CHECK (octet_length(target_hash) = 32),
	first_seen_ms BIGINT NOT NULL,
	last_seen_ms BIGINT NOT NULL,
	active BOOLEAN NOT NULL,
	evidence_hash BYTEA CHECK (octet_length(evidence_hash) = 32),
	PRIMARY KEY (workspace_id, case_id, finding_id),
	FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_case_findings_lookup ON case_findings(workspace_id, finding_id, active);
CREATE UNIQUE INDEX IF NOT EXISTS ux_case_findings_active ON case_findings(workspace_id, finding_id) WHERE active;
CREATE INDEX IF NOT EXISTS idx_case_findings_ws_case_active ON case_findings(workspace_id, case_id) WHERE active;

CREATE TABLE IF NOT EXISTS case_changes (
	workspace_id TEXT NOT NULL,
	id TEXT NOT NULL,
	case_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
	kind TEXT NOT NULL CHECK (kind IN ('commit','pull_request','deployment')),
	repository_ref TEXT NOT NULL,
	change_ref TEXT NOT NULL,
	commit_digest TEXT NOT NULL,
	artifact_digest TEXT,
	phase TEXT NOT NULL CHECK (phase IN ('proposed','deployed','superseded')),
	actor_kind TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	created_ms BIGINT NOT NULL,
	deployed_ms BIGINT,
	deployment_revision BIGINT,
	baseline_snapshot_id TEXT,
	baseline_member_hash BYTEA CHECK (octet_length(baseline_member_hash) = 32),
	predicate_version INTEGER,
	predicates_json TEXT CHECK (predicates_json IS NULL OR (predicates_json::json IS NOT NULL AND octet_length(predicates_json) <= 32768)),
	deployment_epoch TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (workspace_id, id),
	UNIQUE (workspace_id, case_id, idempotency_key),
	FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_case_changes_case ON case_changes(workspace_id, case_id, created_ms DESC);
CREATE INDEX IF NOT EXISTS idx_case_changes_ws_epoch_case ON case_changes(workspace_id, deployment_epoch, case_id);

CREATE TABLE IF NOT EXISTS case_proofs (
	workspace_id TEXT NOT NULL,
	id TEXT NOT NULL,
	case_id TEXT NOT NULL,
	change_id TEXT NOT NULL,
	snapshot_id TEXT NOT NULL,
	host_revision BIGINT NOT NULL,
	predicate_version INTEGER NOT NULL,
	verifier_version TEXT NOT NULL,
	observed_ms BIGINT NOT NULL,
	verified_ms BIGINT NOT NULL,
	member_hash BYTEA NOT NULL CHECK (octet_length(member_hash) = 32),
	evidence_hash BYTEA NOT NULL CHECK (octet_length(evidence_hash) = 32),
	payload_json TEXT NOT NULL CHECK (payload_json::json IS NOT NULL AND octet_length(payload_json) <= 32768),
	payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
	signature_der BYTEA NOT NULL,
	signing_key_id TEXT NOT NULL,
	governance_event_id TEXT NOT NULL,
	governance_seq BIGINT NOT NULL,
	governance_entry_hash BYTEA NOT NULL CHECK (octet_length(governance_entry_hash) = 32),
	closure_findings_json TEXT NOT NULL DEFAULT '[]' CHECK (closure_findings_json::json IS NOT NULL AND octet_length(closure_findings_json) <= 65536),
	PRIMARY KEY (workspace_id, id),
	UNIQUE (workspace_id, case_id, change_id, snapshot_id),
	UNIQUE (workspace_id, governance_event_id),
	FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_case_proofs_case ON case_proofs(workspace_id, case_id, verified_ms DESC);
CREATE INDEX IF NOT EXISTS idx_case_proofs_ws_verified ON case_proofs(workspace_id, verified_ms DESC, id DESC);

CREATE TABLE IF NOT EXISTS maintenance_windows (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	id TEXT NOT NULL,
	scope TEXT NOT NULL CHECK (scope IN ('workspace','host','tags')),
	host_id TEXT,
	selector_json TEXT CHECK (selector_json IS NULL OR (selector_json::json IS NOT NULL AND octet_length(selector_json) <= 4096)),
	starts_ms BIGINT NOT NULL,
	ends_ms BIGINT NOT NULL,
	reason TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_ms BIGINT NOT NULL,
	cancelled_ms BIGINT,
	version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
	PRIMARY KEY (workspace_id, id),
	CHECK (ends_ms > starts_ms)
);
CREATE INDEX IF NOT EXISTS idx_maintenance_windows_ws_time ON maintenance_windows(workspace_id, starts_ms, ends_ms);

CREATE TABLE IF NOT EXISTS scim_tokens (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	last_used_at TIMESTAMPTZ,
	expires_at TIMESTAMPTZ,
	revoked_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scim_tokens_workspace ON scim_tokens(workspace_id);

CREATE TABLE IF NOT EXISTS scim_users (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	external_id TEXT NOT NULL DEFAULT '',
	user_name TEXT NOT NULL,
	email TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL DEFAULT '',
	active BOOLEAN NOT NULL DEFAULT TRUE,
	deleted_at TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_active_user ON scim_users(workspace_id, user_id) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_active_username ON scim_users(workspace_id, lower(user_name)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_users_external ON scim_users(workspace_id, external_id) WHERE external_id <> '' AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_scim_users_email ON scim_users(workspace_id, lower(email)) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS scim_workspace_denials (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	user_id TEXT NOT NULL DEFAULT '',
	email_lower TEXT NOT NULL DEFAULT '',
	external_id TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT 'deprovisioned',
	denied_at TIMESTAMPTZ NOT NULL,
	cleared_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_scim_denials_user ON scim_workspace_denials(workspace_id, user_id) WHERE cleared_at IS NULL AND user_id <> '';
CREATE INDEX IF NOT EXISTS idx_scim_denials_email ON scim_workspace_denials(workspace_id, email_lower) WHERE cleared_at IS NULL AND email_lower <> '';
CREATE INDEX IF NOT EXISTS idx_scim_denials_ext ON scim_workspace_denials(workspace_id, external_id) WHERE cleared_at IS NULL AND external_id <> '';

CREATE TABLE IF NOT EXISTS scim_groups (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	external_id TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL,
	mapped_role TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scim_groups_workspace_name ON scim_groups(workspace_id, lower(display_name));
CREATE INDEX IF NOT EXISTS idx_scim_groups_workspace ON scim_groups(workspace_id);

CREATE TABLE IF NOT EXISTS scim_group_members (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	group_id TEXT NOT NULL,
	scim_user_id TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, group_id, scim_user_id),
	FOREIGN KEY (workspace_id, group_id) REFERENCES scim_groups(workspace_id, id) ON DELETE CASCADE,
	FOREIGN KEY (workspace_id, scim_user_id) REFERENCES scim_users(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scim_group_members_user ON scim_group_members(workspace_id, scim_user_id);

CREATE TABLE IF NOT EXISTS risk_acceptances (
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
	expires_at TIMESTAMPTZ NOT NULL,
	revoked_at TIMESTAMPTZ,
	revoked_by TEXT NOT NULL DEFAULT '',
	revoke_reason TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_risk_acceptances_workspace_status ON risk_acceptances(workspace_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_risk_acceptances_target ON risk_acceptances(workspace_id, target_type, target_value);

CREATE TABLE IF NOT EXISTS risk_acceptance_coverages (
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
);
CREATE INDEX IF NOT EXISTS idx_risk_acceptance_cov_fp ON risk_acceptance_coverages(workspace_id, fingerprint, host_id);

CREATE TABLE IF NOT EXISTS webhooks (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	url TEXT NOT NULL,
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	payload_format TEXT NOT NULL DEFAULT 'native',
	signing_secret TEXT NOT NULL DEFAULT '',
	headers_json TEXT NOT NULL DEFAULT '{}',
	min_severity TEXT NOT NULL DEFAULT 'high',
	events_json TEXT NOT NULL DEFAULT '[]',
	cooldown_minutes INTEGER NOT NULL DEFAULT 30,
	max_per_hour INTEGER NOT NULL DEFAULT 10,
	repeat_mode TEXT NOT NULL DEFAULT 'cooldown',
	include_mcp_token BOOLEAN NOT NULL DEFAULT FALSE,
	prompt_template TEXT NOT NULL DEFAULT '',
	route_json TEXT NOT NULL DEFAULT '{}',
	delegated_by_user_id TEXT NOT NULL DEFAULT '',
	delegated_by_type TEXT NOT NULL DEFAULT '',
	delegated_by_key_id TEXT NOT NULL DEFAULT '',
	delegated_perms_json TEXT NOT NULL DEFAULT '[]',
	storm_bucket_ms BIGINT NOT NULL DEFAULT 0,
	storm_count INTEGER NOT NULL DEFAULT 0,
	storm_paused_until_ms BIGINT NOT NULL DEFAULT 0,
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, name),
	UNIQUE(workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_webhooks_workspace ON webhooks(workspace_id);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	webhook_id TEXT NOT NULL,
	webhook_name TEXT NOT NULL DEFAULT '',
	event_type TEXT NOT NULL,
	payload_format TEXT NOT NULL DEFAULT 'native',
	case_id TEXT NOT NULL DEFAULT '',
	host_id TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	http_status INTEGER NOT NULL DEFAULT 0,
	error TEXT NOT NULL DEFAULT '',
	sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_ws_sent ON webhook_deliveries(workspace_id, sent_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_ws_whk_sent ON webhook_deliveries(workspace_id, webhook_id, sent_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_dedupe ON webhook_deliveries(workspace_id, webhook_id, fingerprint, status, sent_at DESC);

CREATE TABLE IF NOT EXISTS case_external_links (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	case_id TEXT NOT NULL,
	provider TEXT NOT NULL,
	external_id TEXT NOT NULL,
	external_url TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	metadata_json TEXT NOT NULL DEFAULT '{}',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE(workspace_id, case_id, provider, external_id),
	FOREIGN KEY (workspace_id, case_id) REFERENCES cases(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_case_external_links_case ON case_external_links(workspace_id, case_id, created_at DESC);

CREATE TABLE IF NOT EXISTS k8s_posture_snapshots (
	id BIGSERIAL PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	cluster_name TEXT NOT NULL,
	cloud_provider TEXT NOT NULL,
	complete BOOLEAN NOT NULL,
	posture_score INTEGER NOT NULL,
	posture_findings_count INTEGER NOT NULL,
	audit_findings_count INTEGER NOT NULL,
	attack_paths_count INTEGER NOT NULL,
	posture_json BYTEA NOT NULL,
	audit_json BYTEA NOT NULL,
	attack_paths_json BYTEA NOT NULL,
	warnings_json BYTEA NOT NULL,
	evaluated_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_k8s_posture_cluster ON k8s_posture_snapshots(workspace_id, cluster_name, evaluated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_k8s_posture_workspace ON k8s_posture_snapshots(workspace_id, evaluated_at DESC, id DESC, cluster_name);

CREATE TABLE IF NOT EXISTS oci_digest_scans (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	image_digest TEXT NOT NULL,
	platform TEXT NOT NULL,
	registry TEXT NOT NULL,
	repository TEXT NOT NULL,
	image_ref TEXT NOT NULL,
	complete BOOLEAN NOT NULL,
	total_packages INTEGER NOT NULL,
	total_vulns INTEGER NOT NULL,
	critical_vulns INTEGER NOT NULL,
	high_vulns INTEGER NOT NULL,
	medium_vulns INTEGER NOT NULL,
	low_vulns INTEGER NOT NULL,
	vex_suppressed INTEGER NOT NULL,
	report_json BYTEA NOT NULL,
	scanned_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, image_digest, platform)
);
CREATE INDEX IF NOT EXISTS idx_oci_scans_workspace ON oci_digest_scans(workspace_id, scanned_at DESC);

DO $$ BEGIN
	CREATE EXTENSION IF NOT EXISTS pg_trgm;
	CREATE INDEX IF NOT EXISTS idx_findings_trgm ON findings USING GIN (
		id gin_trgm_ops, title gin_trgm_ops, description gin_trgm_ops, rule_id gin_trgm_ops,
		service gin_trgm_ops, fingerprint gin_trgm_ops, cve_ids_json gin_trgm_ops);
	CREATE INDEX IF NOT EXISTS idx_inventory_packages_trgm ON inventory_packages USING GIN (
		name gin_trgm_ops, version gin_trgm_ops, ecosystem gin_trgm_ops, container_name gin_trgm_ops, hostname gin_trgm_ops);
EXCEPTION WHEN insufficient_privilege OR undefined_file OR feature_not_supported THEN NULL;
	WHEN undefined_object THEN NULL;
END $$;
`

const haDDL = `
CREATE TABLE IF NOT EXISTS ha_rate_limits (
	bucket_key TEXT PRIMARY KEY,
	count BIGINT NOT NULL CHECK (count > 0),
	reset_at TIMESTAMPTZ NOT NULL,
	allowed BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE INDEX IF NOT EXISTS idx_ha_rate_limits_reset ON ha_rate_limits(reset_at);

CREATE TABLE IF NOT EXISTS ha_stream_leases (
	workspace_id TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	stream_id TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (workspace_id, principal_id, stream_id)
);
CREATE INDEX IF NOT EXISTS idx_ha_stream_leases_principal ON ha_stream_leases(workspace_id, principal_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_ha_stream_leases_expiry ON ha_stream_leases(expires_at);

CREATE TABLE IF NOT EXISTS ha_replay_nonces (
	scope TEXT NOT NULL,
	nonce_hash TEXT NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	PRIMARY KEY (scope, nonce_hash)
);
CREATE INDEX IF NOT EXISTS idx_ha_replay_nonces_expiry ON ha_replay_nonces(expires_at);
`

// Fixed-width UTC text preserves nanoseconds in validity checks and receipt hashes.
const delegationDDL = `
CREATE TABLE IF NOT EXISTS delegated_grants (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	root_grant_id TEXT NOT NULL,
	parent_grant_id TEXT,
	parent_principal_id TEXT NOT NULL,
	parent_principal_type TEXT NOT NULL,
	child_subject TEXT NOT NULL,
	depth INTEGER NOT NULL CHECK (depth BETWEEN 1 AND 4),
	token_hash TEXT NOT NULL UNIQUE,
	allowed_tools_json TEXT NOT NULL DEFAULT '[]',
	allowed_perms_json TEXT NOT NULL DEFAULT '[]',
	resource_scope_json TEXT NOT NULL DEFAULT '{}',
	single_use BOOLEAN NOT NULL DEFAULT TRUE,
	max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1 AND (NOT single_use OR max_uses = 1)),
	use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count BETWEEN 0 AND max_uses),
	consumed_at TEXT COLLATE "C",
	revoked_at TEXT COLLATE "C",
	revoked_reason TEXT NOT NULL DEFAULT '',
	expires_at TEXT COLLATE "C" NOT NULL,
	created_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_delegated_grants_created ON delegated_grants(workspace_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_delegated_grants_parent ON delegated_grants(workspace_id, parent_grant_id);
CREATE INDEX IF NOT EXISTS idx_delegated_grants_root ON delegated_grants(workspace_id, root_grant_id);
CREATE INDEX IF NOT EXISTS idx_delegated_grants_principal ON delegated_grants(workspace_id, parent_principal_type, parent_principal_id);

CREATE TABLE IF NOT EXISTS delegation_receipts (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL,
	grant_id TEXT NOT NULL,
	root_grant_id TEXT NOT NULL,
	parent_grant_id TEXT,
	parent_identity TEXT NOT NULL,
	child_identity TEXT NOT NULL,
	event_type TEXT NOT NULL CHECK (event_type IN ('minted','consumed','denied','revoked','cascade_revoked')),
	tool_name TEXT NOT NULL DEFAULT '',
	attenuated_scope_json TEXT NOT NULL DEFAULT '{}',
	outcome TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	governance_seq BIGINT NOT NULL DEFAULT 0,
	receipt_hash TEXT NOT NULL,
	created_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_delegation_receipts_created ON delegation_receipts(workspace_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_delegation_receipts_grant ON delegation_receipts(workspace_id, grant_id, created_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_delegation_receipts_root ON delegation_receipts(workspace_id, root_grant_id, created_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_delegation_receipts_child ON delegation_receipts(workspace_id, child_identity, created_at DESC, id DESC);
DROP TRIGGER IF EXISTS trg_delegation_receipts_append_only ON delegation_receipts;
CREATE TRIGGER trg_delegation_receipts_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON delegation_receipts
	FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();
`

const decoyDDL = `
CREATE TABLE IF NOT EXISTS decoy_integrations (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name TEXT COLLATE "C" NOT NULL,
	host_id TEXT NOT NULL DEFAULT '',
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	token_hash TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	max_events_per_minute INTEGER NOT NULL DEFAULT 60,
	last_event_at TEXT COLLATE "C",
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT COLLATE "C" NOT NULL,
	updated_at TEXT COLLATE "C" NOT NULL,
	UNIQUE(workspace_id, name)
);
CREATE INDEX IF NOT EXISTS idx_decoy_integrations_workspace ON decoy_integrations(workspace_id);

CREATE TABLE IF NOT EXISTS decoy_replay_nonces (
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	integration_id TEXT NOT NULL REFERENCES decoy_integrations(id) ON DELETE CASCADE,
	nonce_hash TEXT NOT NULL,
	expires_at TEXT COLLATE "C" NOT NULL,
	PRIMARY KEY (workspace_id, integration_id, nonce_hash)
);
CREATE INDEX IF NOT EXISTS idx_decoy_replay_nonces_expires ON decoy_replay_nonces(expires_at);
`

const analysisLeaseTriggerDDL = `
CREATE OR REPLACE FUNCTION clear_analysis_lease_token() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF NEW.status <> 'running' THEN
		NEW.lease_token := '';
	END IF;
	RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_analysis_jobs_clear_lease_token ON analysis_jobs;
CREATE TRIGGER trg_analysis_jobs_clear_lease_token BEFORE INSERT OR UPDATE ON analysis_jobs
	FOR EACH ROW EXECUTE FUNCTION clear_analysis_lease_token();
`

const haFencingDDL = `
ALTER TABLE analysis_jobs ADD COLUMN IF NOT EXISTS lease_token TEXT NOT NULL DEFAULT '';
ALTER TABLE governance_chain_meta ADD COLUMN IF NOT EXISTS prune_token TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS governance_prune_leases (
	workspace_id TEXT NOT NULL,
	prune_token TEXT NOT NULL,
	started_at_ms BIGINT NOT NULL,
	PRIMARY KEY (workspace_id, prune_token)
);
CREATE INDEX IF NOT EXISTS idx_governance_prune_leases_started ON governance_prune_leases(started_at_ms);
` + analysisLeaseTriggerDDL

const ebpfBaselineDDL = `
CREATE TABLE IF NOT EXISTS ebpf_workload_baselines (
	id TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
	workload_key TEXT COLLATE "C" NOT NULL,
	container_scope TEXT NOT NULL DEFAULT 'host',
	status TEXT NOT NULL DEFAULT 'learning' CHECK (status IN ('learning','candidate','active','frozen')),
	observation_count BIGINT NOT NULL DEFAULT 0,
	critical_alert_count BIGINT NOT NULL DEFAULT 0,
	poisoned BOOLEAN NOT NULL DEFAULT FALSE,
	poisoned_reason TEXT NOT NULL DEFAULT '',
	processes_json TEXT NOT NULL DEFAULT '[]',
	egress_json TEXT NOT NULL DEFAULT '[]',
	processes_truncated BOOLEAN NOT NULL DEFAULT FALSE,
	egress_truncated BOOLEAN NOT NULL DEFAULT FALSE,
	first_observed_at TEXT COLLATE "C" NOT NULL,
	last_observed_at TEXT COLLATE "C" NOT NULL,
	last_critical_alert_at TEXT COLLATE "C",
	promoted_at TEXT COLLATE "C",
	promoted_by TEXT NOT NULL DEFAULT '',
	frozen_at TEXT COLLATE "C",
	frozen_by TEXT NOT NULL DEFAULT '',
	created_at TEXT COLLATE "C" NOT NULL,
	updated_at TEXT COLLATE "C" NOT NULL,
	UNIQUE(workspace_id, host_id, workload_key)
);
CREATE INDEX IF NOT EXISTS idx_ebpf_workload_baselines_ws_host ON ebpf_workload_baselines(workspace_id, host_id, status);
CREATE INDEX IF NOT EXISTS idx_ebpf_workload_baselines_ws_status ON ebpf_workload_baselines(workspace_id, status, updated_at DESC);

CREATE OR REPLACE FUNCTION clear_host_ebpf_workload_baselines() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	DELETE FROM ebpf_workload_baselines WHERE host_id = OLD.id AND workspace_id = OLD.workspace_id;
	RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_hosts_clear_ebpf_workload_baselines ON hosts;
CREATE TRIGGER trg_hosts_clear_ebpf_workload_baselines AFTER UPDATE OF workspace_id ON hosts
	FOR EACH ROW WHEN (OLD.workspace_id <> NEW.workspace_id) EXECUTE FUNCTION clear_host_ebpf_workload_baselines();
`

const triggerDDL = analysisLeaseTriggerDDL + `
CREATE OR REPLACE FUNCTION reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;

DROP TRIGGER IF EXISTS trg_governance_chain_append_only ON governance_chain;
CREATE TRIGGER trg_governance_chain_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON governance_chain
	FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();
DROP TRIGGER IF EXISTS trg_governance_chain_meta_no_delete ON governance_chain_meta;
CREATE TRIGGER trg_governance_chain_meta_no_delete BEFORE DELETE OR TRUNCATE ON governance_chain_meta
	FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();
DROP TRIGGER IF EXISTS trg_governance_chain_meta_monotonic ON governance_chain_meta;
CREATE TRIGGER trg_governance_chain_meta_monotonic BEFORE UPDATE ON governance_chain_meta
	FOR EACH ROW WHEN (NEW.workspace_id <> OLD.workspace_id OR NEW.chain_enabled_at_ms <> OLD.chain_enabled_at_ms
		OR NEW.pruned_before_ms < OLD.pruned_before_ms OR NEW.pruned_through_seq < OLD.pruned_through_seq)
	EXECUTE FUNCTION reject_mutation();

DROP TRIGGER IF EXISTS trg_case_proofs_no_update ON case_proofs;
CREATE TRIGGER trg_case_proofs_no_update BEFORE UPDATE OR TRUNCATE ON case_proofs
	FOR EACH STATEMENT EXECUTE FUNCTION reject_mutation();
CREATE OR REPLACE FUNCTION guard_case_proof_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id) THEN
		RAISE EXCEPTION 'case_proofs cannot be deleted while workspace exists';
	END IF;
	RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS trg_case_proofs_no_delete_active_ws ON case_proofs;
CREATE TRIGGER trg_case_proofs_no_delete_active_ws BEFORE DELETE ON case_proofs
	FOR EACH ROW EXECUTE FUNCTION guard_case_proof_delete();

-- One unique index arbitrates both slots even across concurrent transactions.
CREATE TABLE IF NOT EXISTS host_agent_token_slots (
	token_hash TEXT PRIMARY KEY,
	host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_host_agent_token_slots_host ON host_agent_token_slots(host_id);
INSERT INTO host_agent_token_slots(token_hash, host_id)
	SELECT token_hash, id FROM hosts CROSS JOIN LATERAL
		(VALUES (agent_token_hash), (previous_agent_token_hash)) AS tokens(token_hash)
	WHERE token_hash <> ''
	EXCEPT SELECT token_hash, host_id FROM host_agent_token_slots;

CREATE OR REPLACE FUNCTION enforce_host_agent_token_slots() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF TG_OP = 'UPDATE' THEN
		IF OLD.agent_token_hash = NEW.agent_token_hash AND OLD.previous_agent_token_hash IS NOT DISTINCT FROM NEW.previous_agent_token_hash THEN
			RETURN NEW;
		END IF;
		DELETE FROM host_agent_token_slots WHERE host_id = OLD.id;
	END IF;
	INSERT INTO host_agent_token_slots(token_hash, host_id)
		SELECT token_hash, NEW.id FROM (VALUES (NEW.agent_token_hash), (NEW.previous_agent_token_hash)) AS tokens(token_hash)
		WHERE token_hash <> '' ORDER BY token_hash;
	RETURN NEW;
EXCEPTION WHEN unique_violation THEN
	RAISE EXCEPTION 'agent token hash conflict across slots' USING ERRCODE = '23505';
END $$;
DROP TRIGGER IF EXISTS trg_hosts_agent_token_cross_slot ON hosts;
CREATE TRIGGER trg_hosts_agent_token_cross_slot AFTER INSERT OR UPDATE OF agent_token_hash, previous_agent_token_hash ON hosts
	FOR EACH ROW EXECUTE FUNCTION enforce_host_agent_token_slots();

CREATE OR REPLACE FUNCTION sync_host_workspace() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	UPDATE host_snapshot_projections SET workspace_id = NEW.workspace_id WHERE host_id = NEW.id;
	UPDATE snapshot_inventory_blocks SET workspace_id = NEW.workspace_id WHERE workspace_id = OLD.workspace_id AND host_id = NEW.id;
	RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_hosts_sync_projection_ws ON hosts;
CREATE TRIGGER trg_hosts_sync_projection_ws AFTER UPDATE OF workspace_id ON hosts
	FOR EACH ROW WHEN (OLD.workspace_id <> NEW.workspace_id) EXECUTE FUNCTION sync_host_workspace();

CREATE OR REPLACE FUNCTION guard_snapshot_encoding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF TG_TABLE_NAME = 'snapshots' THEN
		IF EXISTS (SELECT 1 FROM snapshots WHERE workspace_id = NEW.workspace_id AND host_id = NEW.host_id AND facts_encoding <> 0) THEN
			RAISE EXCEPTION 'cannot insert legacy snapshot';
		END IF;
	ELSIF EXISTS (SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = NEW.workspace_id AND host_id = NEW.host_id AND collectors_encoding <> 0) THEN
		RAISE EXCEPTION 'cannot insert legacy snapshot evidence';
	END IF;
	RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_snapshots_guard_v23_downgrade ON snapshots;
CREATE TRIGGER trg_snapshots_guard_v23_downgrade BEFORE INSERT ON snapshots
	FOR EACH ROW WHEN (NEW.facts_encoding = 0) EXECUTE FUNCTION guard_snapshot_encoding();
DROP TRIGGER IF EXISTS trg_snapshot_evidence_meta_guard_v23_downgrade ON snapshot_evidence_meta;
CREATE TRIGGER trg_snapshot_evidence_meta_guard_v23_downgrade BEFORE INSERT ON snapshot_evidence_meta
	FOR EACH ROW WHEN (NEW.collectors_encoding = 0) EXECUTE FUNCTION guard_snapshot_encoding();
`

const cloudPostureDDL = `
CREATE TABLE IF NOT EXISTS cloud_posture_snapshots (
	id TEXT COLLATE "C" NOT NULL,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	provider TEXT NOT NULL CHECK (provider IN ('aws','gcp','azure')),
	account_id TEXT NOT NULL,
	region TEXT NOT NULL,
	collected_at TIMESTAMPTZ NOT NULL,
	received_at TIMESTAMPTZ NOT NULL,
	coverage_status TEXT NOT NULL CHECK (coverage_status IN ('complete','partial','skipped','truncated')),
	asset_count INTEGER NOT NULL CHECK (asset_count >= 0),
	finding_count INTEGER NOT NULL CHECK (finding_count >= 0),
	content_hash TEXT NOT NULL,
	coverage_json BYTEA NOT NULL,
	assets_json BYTEA NOT NULL,
	findings_json BYTEA NOT NULL,
	PRIMARY KEY (workspace_id, id)
);
CREATE INDEX IF NOT EXISTS idx_cloud_posture_account ON cloud_posture_snapshots(workspace_id, provider, account_id, collected_at DESC, received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_cloud_posture_workspace ON cloud_posture_snapshots(workspace_id, collected_at DESC, received_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS cloud_assets (
	workspace_id TEXT NOT NULL,
	snapshot_id TEXT COLLATE "C" NOT NULL,
	ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
	asset_id TEXT NOT NULL,
	kind TEXT NOT NULL,
	region TEXT NOT NULL,
	public_exposed BOOLEAN NOT NULL,
	PRIMARY KEY (workspace_id, snapshot_id, ordinal),
	FOREIGN KEY (workspace_id, snapshot_id) REFERENCES cloud_posture_snapshots(workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_cloud_assets_kind ON cloud_assets(workspace_id, kind, public_exposed);
`

const findingReachabilityDDL = `ALTER TABLE findings ADD COLUMN IF NOT EXISTS reachability_json TEXT NOT NULL DEFAULT '';`

const migrationDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
)`

func (s *PostgresStore) migrate(ctx context.Context) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "schema_migrations", "global"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrationDDL); err != nil {
			return SanitizeError(err)
		}
		var version int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
			return SanitizeError(err)
		}
		if version > schemaVersion {
			return fmt.Errorf("database schema version %d is newer than supported version %d", version, schemaVersion)
		}
		for _, m := range []struct {
			version int
			ddl     string
		}{
			{28, schemaDDL + triggerDDL},
			{29, haDDL},
			{30, delegationDDL},
			{31, decoyDDL},
			{32, haFencingDDL},
			{33, ebpfBaselineDDL},
			{34, cloudPostureDDL},
			{35, findingReachabilityDDL},
		} {
			if version >= m.version {
				continue
			}
			if _, err := tx.ExecContext(ctx, m.ddl); err != nil {
				return fmt.Errorf("apply migration %d: %w", m.version, SanitizeError(err))
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES ($1, CURRENT_TIMESTAMP)`, m.version); err != nil {
				return SanitizeError(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE governance_chain_meta ADD COLUMN IF NOT EXISTS prune_epoch BIGINT NOT NULL DEFAULT 0`); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func (s *PostgresStore) bootstrap(ctx context.Context) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "schema_migrations", "global"); err != nil {
			return err
		}
		now := time.Now().UTC()
		ws := models.DefaultWorkspaceID
		n, err := rowsAffected(tx.ExecContext(ctx, `INSERT INTO workspaces(id, name, created_at)
			SELECT $1, 'Default', $2 WHERE NOT EXISTS (SELECT 1 FROM workspaces)
				AND NOT EXISTS (SELECT 1 FROM governance_chain WHERE workspace_id = $1)
				AND NOT EXISTS (SELECT 1 FROM governance_chain_meta WHERE workspace_id = $1)
			ON CONFLICT (id) DO NOTHING`, ws, now))
		if err != nil || n == 0 {
			return err
		}
		p := models.DefaultPolicy(ws)
		options, err := json.Marshal(p.PolicyOptions)
		if err != nil {
			return SanitizeError(err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO policies(workspace_id, min_alert_severity, default_alert_severity,
			alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode,
			compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT (workspace_id) DO NOTHING`,
			ws, string(p.MinAlertSeverity), string(p.EffectiveDefaultAlertSeverity()), p.AlertCooldownMinutes, p.CertWarnDays,
			p.CertHighDays, p.HeartbeatOfflineMins, p.EnableOSV, p.FedRAMPMode, p.ComplianceBaseline, p.FapolicydPolicy,
			encodeStrings(p.RuntimeAllowlist), p.DefaultTriagePrompt, encodeStrings(p.CanaryPaths), string(options), p.UpdatedAt)
		if err != nil {
			return SanitizeError(err)
		}
		return seedSystemRolesTx(ctx, tx, ws, now)
	})
}

func seedSystemRolesTx(ctx context.Context, tx sqlExecutor, workspaceID string, now time.Time) error {
	for _, spec := range models.SystemRoleSpecs() {
		if _, err := tx.ExecContext(ctx, `INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,TRUE,$6,$6) ON CONFLICT (workspace_id, name) DO NOTHING`,
			id.New("rol"), workspaceID, spec.Name, spec.Description, encodeStrings(spec.Permissions), now); err != nil {
			return SanitizeError(err)
		}
	}
	return nil
}
