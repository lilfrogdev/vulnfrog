package postgres

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const hostColumns = `id, workspace_id, hostname, os, distro, distro_version, kernel, arch, uptime_seconds, agent_uptime_seconds, ips_json, agent_version, agent_token_hash, tags_json, status, posture_score, finding_counts_json, latest_snapshot_id, revision, last_heartbeat_at, last_snapshot_at, created_at`

func scanHost(row rowScanner) (models.Host, error) {
	var h models.Host
	var ips, tags, counts, status string
	var heartbeat, lastSnapshot sql.NullTime
	var createdAt time.Time
	err := row.Scan(&h.ID, &h.WorkspaceID, &h.Hostname, &h.OS, &h.Distro, &h.DistroVersion, &h.Kernel, &h.Arch,
		&h.UptimeSeconds, &h.AgentUptimeSeconds, &ips, &h.AgentVersion, &h.AgentTokenHash, &tags, &status, &h.PostureScore, &counts,
		&h.LatestSnapshotID, &h.Revision, &heartbeat, &lastSnapshot, &createdAt)
	if err != nil {
		return h, err
	}
	h.IPs = decodeStrings(ips)
	h.Tags = decodeStringMap(tags)
	for key, value := range h.Tags {
		if models.ValidateHostTagKey(key) != nil || models.ValidateHostTagValue(value) != nil {
			delete(h.Tags, key)
		}
	}
	if len(h.Tags) > models.MaxHostTags {
		for _, key := range sortedTagKeys(h.Tags)[models.MaxHostTags:] {
			delete(h.Tags, key)
		}
	}
	h.Status = models.HostStatus(status)
	h.FindingCounts = decodeSeverityCounts(counts)
	if heartbeat.Valid {
		h.LastHeartbeatAt = heartbeat.Time.UTC()
	}
	h.LastSnapshotAt = nullTimePtr(lastSnapshot)
	h.CreatedAt = createdAt.UTC()
	return h, nil
}

func (s *PostgresStore) EnsureWorkspace(ctx context.Context, ws models.Workspace) error {
	if ws.ID == "" {
		ws.ID = id.New("ws")
	}
	if ws.CreatedAt.IsZero() {
		ws.CreatedAt = time.Now().UTC()
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "workspaces", "global"); err != nil {
			return err
		}
		var existingWorkspace int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, ws.ID).Scan(&existingWorkspace); err != nil {
			return SanitizeError(err)
		}
		if existingWorkspace == 0 {
			var historicalRows int
			if err := tx.QueryRowContext(ctx,
				`SELECT (SELECT COUNT(*) FROM governance_chain WHERE workspace_id = $1) + (SELECT COUNT(*) FROM governance_chain_meta WHERE workspace_id = $1)`,
				ws.ID).Scan(&historicalRows); err != nil {
				return SanitizeError(err)
			}
			if historicalRows > 0 {
				return store.ErrConflict
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO workspaces(id, name, created_at) VALUES ($1, $2, $3)
			 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name`,
			ws.ID, ws.Name, pgTime(ws.CreatedAt)); err != nil {
			return mapConflict(err)
		}
		p := models.DefaultPolicy(ws.ID)
		options, err := json.Marshal(p.PolicyOptions)
		if err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
			 ON CONFLICT (workspace_id) DO NOTHING`,
			p.WorkspaceID, string(p.MinAlertSeverity), string(p.EffectiveDefaultAlertSeverity()), p.AlertCooldownMinutes, p.CertWarnDays, p.CertHighDays,
			p.HeartbeatOfflineMins, p.EnableOSV, p.FedRAMPMode, p.ComplianceBaseline, p.FapolicydPolicy,
			encodeStrings(p.RuntimeAllowlist), p.DefaultTriagePrompt, encodeStrings(p.CanaryPaths), string(options), pgTime(p.UpdatedAt)); err != nil {
			return SanitizeError(err)
		}
		return seedSystemRolesTx(ctx, tx, ws.ID, time.Now().UTC())
	})
}

func (s *PostgresStore) GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error) {
	var ws models.Workspace
	var createdAt time.Time
	err := s.db.QueryRowContext(ctx, `SELECT id, name, created_at FROM workspaces WHERE id = $1`, workspaceID).
		Scan(&ws.ID, &ws.Name, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	ws.CreatedAt = createdAt.UTC()
	return &ws, nil
}

func (s *PostgresStore) GetPolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	var p models.Policy
	var severity, defaultSeverity, baseline, fapolicyd, allowlist, canaryPaths, optionsJSON string
	var updatedAt time.Time
	err := s.db.QueryRowContext(ctx,
		`SELECT workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at FROM policies WHERE workspace_id = $1`,
		workspaceID).
		Scan(&p.WorkspaceID, &severity, &defaultSeverity, &p.AlertCooldownMinutes, &p.CertWarnDays, &p.CertHighDays, &p.HeartbeatOfflineMins, &p.EnableOSV, &p.FedRAMPMode, &baseline, &fapolicyd, &allowlist, &p.DefaultTriagePrompt, &canaryPaths, &optionsJSON, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if err := decodeStrictOptions(optionsJSON, &p.PolicyOptions); err != nil {
		return nil, fmt.Errorf("decode policy options: %w", err)
	}
	p.MinAlertSeverity = models.Severity(severity)
	if defaultSeverity == "" {
		defaultSeverity = string(models.SeverityHigh)
	}
	p.DefaultAlertSeverity = models.Severity(defaultSeverity)
	if baseline == "" {
		baseline = models.BaselineStandard
	}
	p.ComplianceBaseline = baseline
	if fapolicyd == "" {
		fapolicyd = models.FapolicydPolicyAuto
	}
	p.FapolicydPolicy = fapolicyd
	p.RuntimeAllowlist = decodeStrings(allowlist)
	p.CanaryPaths = decodeStrings(canaryPaths)
	p.UpdatedAt = updatedAt.UTC()
	return &p, nil
}

func (s *PostgresStore) UpsertPolicy(ctx context.Context, policy models.Policy) error {
	if policy.UpdatedAt.IsZero() {
		policy.UpdatedAt = time.Now().UTC()
	}
	if policy.ComplianceBaseline == "" {
		policy.ComplianceBaseline = models.BaselineStandard
	}
	if policy.FapolicydPolicy == "" {
		policy.FapolicydPolicy = models.FapolicydPolicyAuto
	}
	if policy.DefaultAlertSeverity == "" {
		policy.DefaultAlertSeverity = models.SeverityHigh
	}
	raw, err := json.Marshal(policy.PolicyOptions)
	if err != nil {
		return fmt.Errorf("encode policy options: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO policies(workspace_id, min_alert_severity, default_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, fapolicyd_policy, runtime_allowlist_json, default_triage_prompt, canary_paths_json, options_json, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		 ON CONFLICT (workspace_id) DO UPDATE SET
			min_alert_severity = EXCLUDED.min_alert_severity,
			default_alert_severity = EXCLUDED.default_alert_severity,
			alert_cooldown_minutes = EXCLUDED.alert_cooldown_minutes,
			cert_warn_days = EXCLUDED.cert_warn_days,
			cert_high_days = EXCLUDED.cert_high_days,
			heartbeat_offline_mins = EXCLUDED.heartbeat_offline_mins,
			enable_osv = EXCLUDED.enable_osv,
			fedramp_mode = EXCLUDED.fedramp_mode,
			compliance_baseline = EXCLUDED.compliance_baseline,
			fapolicyd_policy = EXCLUDED.fapolicyd_policy,
			runtime_allowlist_json = EXCLUDED.runtime_allowlist_json,
			default_triage_prompt = EXCLUDED.default_triage_prompt,
			canary_paths_json = EXCLUDED.canary_paths_json,
			options_json = EXCLUDED.options_json,
			updated_at = EXCLUDED.updated_at`,
		policy.WorkspaceID, string(policy.MinAlertSeverity), string(policy.DefaultAlertSeverity), policy.AlertCooldownMinutes, policy.CertWarnDays, policy.CertHighDays,
		policy.HeartbeatOfflineMins, policy.EnableOSV, policy.FedRAMPMode, policy.ComplianceBaseline, policy.FapolicydPolicy,
		encodeStrings(policy.RuntimeAllowlist), policy.DefaultTriagePrompt, encodeStrings(policy.CanaryPaths), string(raw), pgTime(policy.UpdatedAt))
	return SanitizeError(err)
}

func (s *PostgresStore) ListWorkspaces(ctx context.Context) ([]models.Workspace, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at FROM workspaces ORDER BY created_at ASC, name ASC`)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.Workspace{}
	for rows.Next() {
		var ws models.Workspace
		var createdAt time.Time
		if err := rows.Scan(&ws.ID, &ws.Name, &createdAt); err != nil {
			return nil, SanitizeError(err)
		}
		ws.CreatedAt = createdAt.UTC()
		out = append(out, ws)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error) {
	var ws models.Workspace
	var createdAt time.Time
	err := s.db.QueryRowContext(ctx, `SELECT id, name, created_at FROM workspaces WHERE lower(name) = lower($1) LIMIT 1`, name).
		Scan(&ws.ID, &ws.Name, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	ws.CreatedAt = createdAt.UTC()
	return &ws, nil
}

func (s *PostgresStore) CountWorkspaces(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&n)
	return n, SanitizeError(err)
}

func deleteWorkspaceMutationsTx(ctx context.Context, tx *sql.Tx, workspaceID string) error {
	if err := advisoryLockTx(ctx, tx, "rbac", workspaceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users
		 SET workspace_id = (
			SELECT wm.workspace_id FROM workspace_members wm
			WHERE wm.user_id = users.id AND wm.workspace_id <> $1
			ORDER BY wm.created_at ASC LIMIT 1
		 )
		 WHERE workspace_id = $1
		   AND EXISTS (
			SELECT 1 FROM workspace_members wm
			WHERE wm.user_id = users.id AND wm.workspace_id <> $1
		 )`, workspaceID); err != nil {
		return SanitizeError(err)
	}
	for _, table := range []string{"workspace_invites", "workspace_members", "oauth_auth_codes", "oauth_device_codes", "oauth_tokens"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE workspace_id = $1`, workspaceID); err != nil {
			return SanitizeError(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_roles WHERE workspace_id = $1`, workspaceID); err != nil {
		return SanitizeError(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO governance_chain_dead_letters(workspace_id, event_id, seq, event_time_ms, reason, recorded_at)
		SELECT gc.workspace_id, gc.event_id, gc.seq, gc.event_time_ms, 'workspace deleted before delivery', $2
		FROM governance_chain gc
		JOIN delivery_outbox o ON o.workspace_id = gc.workspace_id AND o.kind = 'audit' AND o.dedupe_key = ('audit:' || gc.event_id)
		WHERE gc.workspace_id = $1 AND o.status IN ('pending', 'leased', 'dead_letter')
		ON CONFLICT DO NOTHING`, workspaceID, pgTime(time.Now().UTC())); err != nil {
		return SanitizeError(err)
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM workspaces WHERE id = $1`, workspaceID)
	return SanitizeError(err)
}

func (s *PostgresStore) DeleteWorkspace(ctx context.Context, workspaceID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "workspaces", "global"); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, workspaceID).Scan(&exists); err != nil {
			return SanitizeError(err)
		}
		if exists == 0 {
			return store.ErrNotFound
		}
		var total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&total); err != nil {
			return SanitizeError(err)
		}
		if total <= 1 {
			return store.ErrLastWorkspace
		}
		return deleteWorkspaceMutationsTx(ctx, tx, workspaceID)
	})
}

func (s *PostgresStore) DeleteWorkspaceWithAudit(ctx context.Context, workspaceID string, auditParams store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	var result *store.GovernanceAuditAppendResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "workspaces", "global"); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, workspaceID).Scan(&exists); err != nil {
			return SanitizeError(err)
		}
		if exists == 0 {
			return store.ErrNotFound
		}
		var total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&total); err != nil {
			return SanitizeError(err)
		}
		if total <= 1 {
			return store.ErrLastWorkspace
		}
		if auditParams.WorkspaceID == "" || auditParams.WorkspaceID == workspaceID {
			return store.ErrAuditWorkspaceNotFound
		}
		var auditExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, auditParams.WorkspaceID).Scan(&auditExists); err != nil {
			return SanitizeError(err)
		}
		if auditExists == 0 {
			return store.ErrAuditWorkspaceNotFound
		}
		if err := deleteWorkspaceMutationsTx(ctx, tx, workspaceID); err != nil {
			return err
		}
		res, err := appendGovernanceAuditTx(ctx, tx, auditParams)
		if err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *PostgresStore) UpsertHost(ctx context.Context, host models.Host) error {
	if host.ID == "" {
		host.ID = id.New("hst")
	}
	if host.CreatedAt.IsZero() {
		host.CreatedAt = time.Now().UTC()
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE id = $1`, host.ID).Scan(&exists); err != nil {
			return SanitizeError(err)
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO hosts(id, workspace_id, hostname, os, distro, distro_version, kernel, arch, uptime_seconds, agent_uptime_seconds, ips_json, agent_version, agent_token_hash, tags_json, status, posture_score, finding_counts_json, latest_snapshot_id, revision, last_heartbeat_at, last_snapshot_at, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
			 ON CONFLICT (id) DO UPDATE SET
				hostname = EXCLUDED.hostname,
				os = EXCLUDED.os,
				distro = EXCLUDED.distro,
				distro_version = EXCLUDED.distro_version,
				kernel = EXCLUDED.kernel,
				arch = EXCLUDED.arch,
				uptime_seconds = EXCLUDED.uptime_seconds,
				agent_uptime_seconds = EXCLUDED.agent_uptime_seconds,
				ips_json = EXCLUDED.ips_json,
				agent_version = EXCLUDED.agent_version,
				tags_json = EXCLUDED.tags_json,
				status = EXCLUDED.status,
				posture_score = EXCLUDED.posture_score,
				finding_counts_json = EXCLUDED.finding_counts_json,
				latest_snapshot_id = EXCLUDED.latest_snapshot_id,
				revision = CASE WHEN EXCLUDED.revision > hosts.revision THEN EXCLUDED.revision ELSE hosts.revision END,
				last_heartbeat_at = EXCLUDED.last_heartbeat_at,
				last_snapshot_at = EXCLUDED.last_snapshot_at
			 WHERE hosts.workspace_id = EXCLUDED.workspace_id`,
			host.ID, host.WorkspaceID, host.Hostname, host.OS, host.Distro, host.DistroVersion, host.Kernel, host.Arch, host.UptimeSeconds, host.AgentUptimeSeconds,
			encodeStrings(host.IPs), host.AgentVersion, host.AgentTokenHash, encodeStringMap(host.Tags), string(host.Status), host.PostureScore,
			encodeJSON(host.FindingCounts), host.LatestSnapshotID, host.Revision, nullableTimeValue(&host.LastHeartbeatAt), nullableTimeValue(host.LastSnapshotAt), pgTime(host.CreatedAt))
		if err != nil {
			return mapConflict(err)
		}
		if err := conflictIfUnchanged(res); err != nil {
			return err
		}
		if len(host.Tags) > 0 {
			if err := upsertAgentHostTagsTx(ctx, tx, host.WorkspaceID, host.ID, host.Tags); err != nil {
				return err
			}
		}
		merged, err := loadHostTags(ctx, tx, host.WorkspaceID, host.ID)
		if err != nil {
			return err
		}
		if exists == 0 || len(host.Tags) > 0 || len(merged) > 0 {
			if err := updateHostTagsJSONTx(ctx, tx, host.WorkspaceID, host.ID, merged); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *PostgresStore) GetHost(ctx context.Context, workspaceID, hostID string) (*models.Host, error) {
	h, err := loadHostByIDTx(ctx, s.db, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	return h, nil
}

func (s *PostgresStore) GetHostByAgentTokenHash(ctx context.Context, tokenHash string) (*models.Host, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+hostColumns+` FROM hosts WHERE agent_token_hash = $1 AND agent_token_hash <> ''`, tokenHash)
	h, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if err := attachSingleHostTagSources(ctx, s.db, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func loadHostByIDTx(ctx context.Context, q querier, workspaceID, hostID string) (*models.Host, error) {
	row := q.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID)
	h, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if err := attachSingleHostTagSources(ctx, q, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *PostgresStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	if limit <= 0 {
		limit = 50
	}
	if afterHostID != "" {
		return s.listHosts(ctx, workspaceID, ` AND id > $2 ORDER BY id ASC LIMIT $3`, afterHostID, limit)
	}
	return s.listHosts(ctx, workspaceID, ` ORDER BY id ASC LIMIT $2`, limit)
}

func (s *PostgresStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	return s.listHosts(ctx, workspaceID, ` ORDER BY lower(hostname) ASC, created_at ASC`)
}

func (s *PostgresStore) listHosts(ctx context.Context, workspaceID string, suffix string, args ...any) ([]models.Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = $1`+suffix, append([]any{workspaceID}, args...)...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	hosts := []models.Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		hosts = append(hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	rows.Close()
	if err := attachHostTagSources(ctx, s.db, workspaceID, hosts); err != nil {
		return nil, err
	}
	return hosts, nil
}

func (s *PostgresStore) GetHostTags(ctx context.Context, workspaceID, hostID string) (map[string]string, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID).Scan(&exists); err != nil {
		return nil, SanitizeError(err)
	}
	if exists == 0 {
		return nil, store.ErrNotFound
	}
	return loadHostTags(ctx, s.db, workspaceID, hostID)
}

func (s *PostgresStore) unchangedAgentTags(ctx context.Context, workspaceID, hostID string, tags map[string]string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.tags_json, t.key, t.value, t.source FROM hosts h LEFT JOIN host_tags t ON t.workspace_id = h.workspace_id AND t.host_id = h.id WHERE h.workspace_id = $1 AND h.id = $2`, workspaceID, hostID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	current := map[string]string{}
	var raw string
	for rows.Next() {
		var key, value, source sql.NullString
		if err := rows.Scan(&raw, &key, &value, &source); err != nil {
			return nil, SanitizeError(err)
		}
		if !key.Valid {
			continue
		}
		if source.String == models.TagSourceAgent {
			if v, ok := tags[key.String]; !ok || v != value.String {
				return nil, nil
			}
		}
		current[key.String] = value.String
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	if len(current) < models.MaxHostTags {
		for k := range tags {
			if _, ok := current[k]; !ok {
				return nil, nil
			}
		}
	}
	if raw != encodeStringMap(current) {
		return nil, nil
	}
	return current, nil
}

func syncAgentHostTagsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
		return nil, err
	}
	deleteSQL := `DELETE FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND source = $3`
	deleteArgs := []any{workspaceID, hostID, models.TagSourceAgent}
	keys := sortedTagKeys(tags)
	if len(keys) > 0 {
		for _, key := range keys {
			deleteArgs = append(deleteArgs, key)
		}
		deleteSQL += ` AND key NOT IN (` + inPlaceholders(4, len(keys)) + `)`
	}
	if _, err := tx.ExecContext(ctx, deleteSQL, deleteArgs...); err != nil {
		return nil, SanitizeError(err)
	}
	var total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID).Scan(&total); err != nil {
		return nil, SanitizeError(err)
	}
	updatedAt := pgTime(now.UTC())
	for _, key := range keys {
		var source string
		err := tx.QueryRowContext(ctx,
			`SELECT source FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND key = $3`, workspaceID, hostID, key).Scan(&source)
		isNew := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if total >= models.MaxHostTags {
				continue
			}
			isNew = true
		case err != nil:
			return nil, SanitizeError(err)
		case source != models.TagSourceAgent:
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (host_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at WHERE host_tags.source = $7`,
			hostID, workspaceID, key, tags[key], models.TagSourceAgent, updatedAt, models.TagSourceAgent); err != nil {
			return nil, SanitizeError(err)
		}
		if isNew {
			total++
		}
	}
	merged, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if len(merged) > models.MaxHostTags {
		return nil, fmt.Errorf("host has %d tags, maximum is %d", len(merged), models.MaxHostTags)
	}
	if err := updateHostTagsJSONTx(ctx, tx, workspaceID, hostID, merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func (s *PostgresStore) SyncAgentHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	if current, err := s.unchangedAgentTags(ctx, workspaceID, hostID, tags); err != nil || current != nil {
		return current, err
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (map[string]string, error) {
		if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
			return nil, err
		}
		return syncAgentHostTagsTx(ctx, tx, workspaceID, hostID, tags, now)
	})
}

func (s *PostgresStore) SetHostTags(ctx context.Context, workspaceID, hostID string, tags map[string]string, now time.Time) (map[string]string, error) {
	if err := models.ValidateHostTags(tags); err != nil {
		return nil, err
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (map[string]string, error) {
		if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND source = $3`,
			workspaceID, hostID, models.TagSourceServer); err != nil {
			return nil, SanitizeError(err)
		}
		updatedAt := pgTime(now.UTC())
		for _, key := range sortedTagKeys(tags) {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
				 ON CONFLICT (host_id, key) DO UPDATE SET value = EXCLUDED.value, source = EXCLUDED.source, updated_at = EXCLUDED.updated_at`,
				hostID, workspaceID, key, tags[key], models.TagSourceServer, updatedAt); err != nil {
				return nil, SanitizeError(err)
			}
		}
		return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
	})
}

func (s *PostgresStore) UpdateHostTags(ctx context.Context, workspaceID, hostID string, set map[string]string, unset []string, now time.Time) (map[string]string, error) {
	for key, value := range set {
		if err := models.ValidateHostTagKey(key); err != nil {
			return nil, err
		}
		if err := models.ValidateHostTagValue(value); err != nil {
			return nil, fmt.Errorf("host tag %q: %w", key, err)
		}
	}
	for _, key := range unset {
		if err := models.ValidateHostTagKey(key); err != nil {
			return nil, err
		}
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (map[string]string, error) {
		if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
			return nil, err
		}
		for _, key := range unset {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND key = $3`,
				workspaceID, hostID, key); err != nil {
				return nil, SanitizeError(err)
			}
		}
		updatedAt := pgTime(now.UTC())
		for _, key := range sortedTagKeys(set) {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
				 ON CONFLICT (host_id, key) DO UPDATE SET value = EXCLUDED.value, source = EXCLUDED.source, updated_at = EXCLUDED.updated_at`,
				hostID, workspaceID, key, set[key], models.TagSourceServer, updatedAt); err != nil {
				return nil, SanitizeError(err)
			}
		}
		return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
	})
}

func (s *PostgresStore) DeleteHostTag(ctx context.Context, workspaceID, hostID, key string) (map[string]string, error) {
	if err := models.ValidateHostTagKey(key); err != nil {
		return nil, err
	}
	return withTxResult(ctx, s, func(tx *sql.Tx) (map[string]string, error) {
		if err := ensureHostExistsTx(ctx, tx, workspaceID, hostID); err != nil {
			return nil, err
		}
		n, err := rowsAffected(tx.ExecContext(ctx,
			`DELETE FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND key = $3`,
			workspaceID, hostID, key))
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, store.ErrNotFound
		}
		return finalizeHostTagsTx(ctx, tx, workspaceID, hostID)
	})
}

func ensureHostExistsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) error {
	var locked int
	err := tx.QueryRowContext(ctx,
		`SELECT 1 FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return SanitizeError(err)
}

func upsertAgentHostTagsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, tags map[string]string) error {
	updatedAt := pgTime(time.Now().UTC())
	var total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM host_tags WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID).Scan(&total); err != nil {
		return SanitizeError(err)
	}
	for _, key := range sortedTagKeys(tags) {
		value := tags[key]
		if models.ValidateHostTagKey(key) != nil || models.ValidateHostTagValue(value) != nil {
			continue
		}
		var source string
		err := tx.QueryRowContext(ctx,
			`SELECT source FROM host_tags WHERE workspace_id = $1 AND host_id = $2 AND key = $3`, workspaceID, hostID, key).Scan(&source)
		isNew := false
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if total >= models.MaxHostTags {
				continue
			}
			isNew = true
		case err != nil:
			return SanitizeError(err)
		case source != models.TagSourceAgent:
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags(host_id, workspace_id, key, value, source, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (host_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at WHERE host_tags.source = $7`,
			hostID, workspaceID, key, value, models.TagSourceAgent, updatedAt, models.TagSourceAgent); err != nil {
			return SanitizeError(err)
		}
		if isNew {
			total++
		}
	}
	return nil
}

func finalizeHostTagsTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) (map[string]string, error) {
	merged, err := loadHostTags(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if len(merged) > models.MaxHostTags {
		return nil, fmt.Errorf("host has %d tags, maximum is %d", len(merged), models.MaxHostTags)
	}
	if err := updateHostTagsJSONTx(ctx, tx, workspaceID, hostID, merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func updateHostTagsJSONTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, tags map[string]string) error {
	encoded := encodeStringMap(tags)
	_, err := tx.ExecContext(ctx,
		`UPDATE hosts SET tags_json = $1,
			case_pending = CASE WHEN tags_json <> $1 THEN TRUE ELSE case_pending END,
			verification_case_gen = CASE WHEN tags_json <> $1 AND verification_case_gen = case_generation AND verification_case_gen > 0 THEN case_generation + 1 ELSE verification_case_gen END,
			case_generation = CASE WHEN tags_json <> $1 THEN case_generation + 1 ELSE case_generation END
		 WHERE workspace_id = $2 AND id = $3`,
		encoded, workspaceID, hostID)
	return SanitizeError(err)
}

func sortedTagKeys(tags map[string]string) []string {
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func loadHostTags(ctx context.Context, q querier, workspaceID, hostID string) (map[string]string, error) {
	tags, _, err := loadHostTagsWithSources(ctx, q, workspaceID, hostID)
	return tags, err
}

func loadHostTagsWithSources(ctx context.Context, q querier, workspaceID, hostID string) (map[string]string, map[string]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT key, value, source FROM host_tags WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID)
	if err != nil {
		return nil, nil, SanitizeError(err)
	}
	defer rows.Close()
	tags := map[string]string{}
	var sources map[string]string
	for rows.Next() {
		var key, value, source string
		if err := rows.Scan(&key, &value, &source); err != nil {
			return nil, nil, SanitizeError(err)
		}
		tags[key] = value
		if source == models.TagSourceServer || source == models.TagSourceAgent {
			if sources == nil {
				sources = map[string]string{}
			}
			sources[key] = source
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, SanitizeError(err)
	}
	return tags, sources, nil
}

func attachHostTagSources(ctx context.Context, q querier, workspaceID string, hosts []models.Host) error {
	taggedIDs := make([]string, 0)
	seen := make(map[string]struct{})
	for i := range hosts {
		if len(hosts[i].Tags) == 0 {
			continue
		}
		if _, ok := seen[hosts[i].ID]; ok {
			continue
		}
		seen[hosts[i].ID] = struct{}{}
		taggedIDs = append(taggedIDs, hosts[i].ID)
	}
	if len(taggedIDs) == 0 {
		return nil
	}
	byID := make(map[string][]int, len(taggedIDs))
	for i := range hosts {
		if len(hosts[i].Tags) == 0 {
			continue
		}
		byID[hosts[i].ID] = append(byID[hosts[i].ID], i)
	}
	return forHostBatches(taggedIDs, "host_id", 1, func(filter string, args []any) error {
		queryArgs := make([]any, 0, len(args)+1)
		queryArgs = append(queryArgs, workspaceID)
		queryArgs = append(queryArgs, args...)
		rows, err := q.QueryContext(ctx,
			`SELECT host_id, key, value, source FROM host_tags WHERE workspace_id = $1`+filter, queryArgs...)
		if err != nil {
			return SanitizeError(err)
		}
		for rows.Next() {
			var hostID, key, value, source string
			if err := rows.Scan(&hostID, &key, &value, &source); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			if source != models.TagSourceServer && source != models.TagSourceAgent {
				continue
			}
			for _, idx := range byID[hostID] {
				tagVal, ok := hosts[idx].Tags[key]
				if !ok || tagVal != value {
					continue
				}
				if hosts[idx].TagSources == nil {
					hosts[idx].TagSources = make(map[string]string)
				}
				hosts[idx].TagSources[key] = source
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		return SanitizeError(rows.Close())
	})
}

func attachSingleHostTagSources(ctx context.Context, q querier, h *models.Host) error {
	if h == nil || len(h.Tags) == 0 {
		return nil
	}
	batch := []models.Host{*h}
	if err := attachHostTagSources(ctx, q, h.WorkspaceID, batch); err != nil {
		return err
	}
	h.TagSources = batch[0].TagSources
	return nil
}

var dummyCredentialDigest = func() []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = 'x'
	}
	return b
}()

func isValidSHA256Hex(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

const hostCredentialColumns = `agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, agent_token_generation`

type hostCredentialState struct {
	primaryHash string
	prevHash    sql.NullString
	prevExp     sql.NullTime
	generation  int64
}

func (c *hostCredentialState) scanDest() []any {
	return []any{&c.primaryHash, &c.prevHash, &c.prevExp, &c.generation}
}

func loadHostCredentialStateTx(ctx context.Context, q querier, workspaceID, hostID string) (hostCredentialState, error) {
	var cred hostCredentialState
	err := q.QueryRowContext(ctx,
		`SELECT `+hostCredentialColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
		workspaceID, hostID).Scan(cred.scanDest()...)
	if errors.Is(err, sql.ErrNoRows) {
		return hostCredentialState{}, store.ErrNotFound
	}
	if err != nil {
		return hostCredentialState{}, SanitizeError(err)
	}
	return cred, nil
}

func (c hostCredentialState) previousExpiry() *time.Time {
	if !c.prevExp.Valid {
		return nil
	}
	t := c.prevExp.Time.UTC()
	return &t
}

func (c hostCredentialState) previousActive(now time.Time) (*time.Time, bool) {
	prevExp := c.previousExpiry()
	return prevExp, c.prevHash.Valid && prevExp != nil && now.Before(*prevExp)
}

func resolveCredentialNow(nowFn func() time.Time, fallback time.Time) time.Time {
	var now time.Time
	if nowFn != nil {
		now = nowFn()
	}
	if now.IsZero() {
		now = fallback
	}
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC()
}

type hostCredentialConfirmPlan struct {
	matchedPrimary bool
	fenceHash      string
	generation     int64
	clearPrevious  bool
	confirmNow     time.Time
}

func prepareCredentialConfirmation(cred hostCredentialState, confirm store.AgentTokenConfirmation, fallbackNow time.Time) (hostCredentialConfirmPlan, error) {
	confirmNow := resolveCredentialNow(confirm.NowFunc, fallbackNow)
	matchedPrimary, matchedPrev, _, ambiguous := matchCredentialSlots(confirm.PresentedHash, cred.primaryHash, cred.prevHash, cred.prevExp, confirmNow)
	if ambiguous || (!matchedPrimary && !matchedPrev) {
		return hostCredentialConfirmPlan{}, store.ErrHostTokenUnauthorized
	}
	plan := hostCredentialConfirmPlan{
		matchedPrimary: matchedPrimary,
		generation:     cred.generation,
		clearPrevious:  matchedPrimary && cred.prevHash.Valid,
		confirmNow:     confirmNow,
	}
	if matchedPrimary {
		plan.fenceHash = cred.primaryHash
	} else {
		plan.fenceHash = cred.prevHash.String
	}
	return plan, nil
}

func (p hostCredentialConfirmPlan) fenceClause(start int) string {
	if p.matchedPrimary {
		return fmt.Sprintf(" AND agent_token_hash = $%d AND agent_token_generation = $%d", start, start+1)
	}
	return fmt.Sprintf(" AND previous_agent_token_hash = $%d AND agent_token_generation = $%d", start, start+1)
}

func validateFleetCredentialAuditParams(params store.GovernanceAuditAppendParams, workspaceID string) error {
	if strings.TrimSpace(params.EventID) == "" {
		return fmt.Errorf("credential governance audit: event_id is required")
	}
	if params.WorkspaceID != workspaceID {
		return fmt.Errorf("credential governance audit: workspace_id %q does not match %q", params.WorkspaceID, workspaceID)
	}
	if params.EventTimeMs <= 0 {
		return fmt.Errorf("credential governance audit: event_time_ms must be positive")
	}
	if params.PayloadHash == ([32]byte{}) {
		return fmt.Errorf("credential governance audit: payload_hash is required")
	}
	if strings.TrimSpace(params.PayloadJSON) == "" {
		return fmt.Errorf("credential governance audit: payload_json is required")
	}
	var payload struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(params.PayloadJSON), &payload); err != nil {
		return fmt.Errorf("credential governance audit: payload_json is invalid: %w", err)
	}
	if payload.ID != params.EventID {
		return fmt.Errorf("credential governance audit: payload_json id %q does not match event_id %q", payload.ID, params.EventID)
	}
	return nil
}

func appendFreshCredentialAuditTx(ctx context.Context, tx *sql.Tx, workspaceID string, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	if err := validateFleetCredentialAuditParams(params, workspaceID); err != nil {
		return nil, err
	}
	return appendGovernanceAuditTxWithMode(ctx, tx, params, true)
}

func persistCredentialConfirmationAuditTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, plan hostCredentialConfirmPlan, confirm store.AgentTokenConfirmation) (*store.AgentTokenConfirmResult, error) {
	res := &store.AgentTokenConfirmResult{Confirmed: plan.clearPrevious, Generation: plan.generation}
	if !plan.clearPrevious {
		return res, nil
	}
	if confirm.BuildAudit == nil {
		return nil, fmt.Errorf("host token confirmation: governance audit builder is required")
	}
	auditParams, err := confirm.BuildAudit(workspaceID, hostID, plan.generation, plan.confirmNow)
	if err != nil {
		return nil, err
	}
	auditRes, err := appendFreshCredentialAuditTx(ctx, tx, workspaceID, auditParams)
	if err != nil {
		return nil, err
	}
	res.AuditResult = auditRes
	return res, nil
}

func matchCredentialSlots(presentedHash, primaryHash string, prevHash sql.NullString, prevExpiresAt sql.NullTime, now time.Time) (matchedPrimary bool, matchedPrev bool, prevExp *time.Time, ambiguous bool) {
	if !isValidSHA256Hex(presentedHash) {
		return false, false, nil, false
	}
	primarySlot := dummyCredentialDigest
	if len(primaryHash) == 64 {
		primarySlot = []byte(primaryHash)
	}
	prevSlot := dummyCredentialDigest
	if prevHash.Valid && len(prevHash.String) == 64 {
		prevSlot = []byte(prevHash.String)
	}
	if prevExpiresAt.Valid {
		t := prevExpiresAt.Time.UTC()
		prevExp = &t
	}
	presented := []byte(presentedHash)
	primaryEq := subtle.ConstantTimeCompare(presented, primarySlot) == 1
	prevEq := subtle.ConstantTimeCompare(presented, prevSlot) == 1
	ambiguous = primaryEq && prevEq
	matchedPrimary = primaryEq
	matchedPrev = prevEq && prevExp != nil && now.Before(*prevExp)
	return matchedPrimary, matchedPrev, prevExp, ambiguous
}

func normalizeTokenTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func (s *PostgresStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	if !isValidSHA256Hex(tokenHash) {
		return nil, store.ErrNotFound
	}
	now = normalizeTokenTime(now)
	rows, err := s.db.QueryContext(ctx, `SELECT id, workspace_id, hostname, `+hostCredentialColumns+`
		FROM hosts WHERE agent_token_hash = $1 AND agent_token_hash <> ''
		UNION ALL
		SELECT id, workspace_id, hostname, `+hostCredentialColumns+`
		FROM hosts WHERE previous_agent_token_hash = $2`, tokenHash, tokenHash)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	type candidate struct {
		hostID      string
		workspaceID string
		hostname    string
		cred        hostCredentialState
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		dest := append([]any{&c.hostID, &c.workspaceID, &c.hostname}, c.cred.scanDest()...)
		if err := rows.Scan(dest...); err != nil {
			return nil, SanitizeError(err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, SanitizeError(err)
	}
	if len(candidates) != 1 {
		return nil, store.ErrNotFound
	}
	c := candidates[0]
	matchedPrimary, matchedPrev, prevExp, ambiguous := matchCredentialSlots(tokenHash, c.cred.primaryHash, c.cred.prevHash, c.cred.prevExp, now)
	if ambiguous || (!matchedPrimary && !matchedPrev) {
		return nil, store.ErrNotFound
	}
	return &store.AgentCredentialMatch{
		HostID:            c.hostID,
		WorkspaceID:       c.workspaceID,
		Hostname:          c.hostname,
		Generation:        c.cred.generation,
		Previous:          matchedPrev,
		PreviousExpiresAt: prevExp,
	}, nil
}

func (s *PostgresStore) ValidateHostAgentToken(ctx context.Context, workspaceID, hostID, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	now = normalizeTokenTime(now)
	var hostIDVal, workspaceIDVal, hostname string
	var cred hostCredentialState
	dest := append([]any{&hostIDVal, &workspaceIDVal, &hostname}, cred.scanDest()...)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, workspace_id, hostname, `+hostCredentialColumns+`
		 FROM hosts WHERE workspace_id = $1 AND id = $2`,
		workspaceID, hostID).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	matchedPrimary, matchedPrev, prevExp, ambiguous := matchCredentialSlots(tokenHash, cred.primaryHash, cred.prevHash, cred.prevExp, now)
	if ambiguous || (!matchedPrimary && !matchedPrev) {
		return nil, store.ErrHostTokenUnauthorized
	}
	return &store.AgentCredentialMatch{
		HostID:            hostIDVal,
		WorkspaceID:       workspaceIDVal,
		Hostname:          hostname,
		Generation:        cred.generation,
		Previous:          matchedPrev,
		PreviousExpiresAt: prevExp,
	}, nil
}

func (s *PostgresStore) GetHostTokenStatus(ctx context.Context, workspaceID, hostID string, now time.Time) (*store.HostTokenStatus, error) {
	now = normalizeTokenTime(now)
	var hostIDVal, workspaceIDVal string
	var cred hostCredentialState
	dest := append([]any{&hostIDVal, &workspaceIDVal}, cred.scanDest()...)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, workspace_id, `+hostCredentialColumns+`
		 FROM hosts WHERE workspace_id = $1 AND id = $2`,
		workspaceID, hostID).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	prevExp, overlapActive := cred.previousActive(now)
	status := &store.HostTokenStatus{
		HostID:        hostIDVal,
		WorkspaceID:   workspaceIDVal,
		Generation:    cred.generation,
		Active:        cred.primaryHash != "",
		OverlapActive: overlapActive,
	}
	if overlapActive {
		status.PreviousValidUntil = prevExp
	}
	return status, nil
}

func (s *PostgresStore) RotateHostToken(ctx context.Context, params store.RotateHostTokenParams) (*store.RotateHostTokenResult, error) {
	if !isValidSHA256Hex(params.NewHash) {
		return nil, fmt.Errorf("rotate host token: new hash must be 64 lowercase hex characters")
	}
	if params.ExpectedGeneration < 0 {
		return nil, fmt.Errorf("rotate host token: expected generation must be non-negative")
	}
	switch params.Mode {
	case store.HostTokenRotateModeOverlap:
		if params.Grace < store.MinHostTokenGrace || params.Grace > store.MaxHostTokenGrace {
			return nil, fmt.Errorf("rotate host token: grace out of range")
		}
	case store.HostTokenRotateModeImmediate, store.HostTokenRotateModeReplacePending:
		if params.Grace != 0 {
			return nil, fmt.Errorf("rotate host token: grace must be zero for mode %s", params.Mode)
		}
	default:
		return nil, fmt.Errorf("rotate host token: invalid mode %q", params.Mode)
	}
	if params.BuildAudit == nil && params.Audit.EventID == "" {
		return nil, fmt.Errorf("rotate host token: governance audit is required")
	}
	if params.BuildAudit == nil {
		if err := validateFleetCredentialAuditParams(params.Audit, params.WorkspaceID); err != nil {
			return nil, err
		}
	}
	var result store.RotateHostTokenResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now := resolveCredentialNow(params.NowFunc, time.Time{})
		cred, err := loadHostCredentialStateTx(ctx, tx, params.WorkspaceID, params.HostID)
		if err != nil {
			return err
		}
		if cred.generation != params.ExpectedGeneration {
			return store.ErrHostTokenStaleGeneration
		}
		if cred.primaryHash == "" {
			return store.ErrHostTokenInactive
		}
		prevExp, prevActive := cred.previousActive(now)
		newPrimary := params.NewHash
		var newPrev sql.NullString
		var newPrevExp sql.NullTime
		var prevValidUntil *time.Time
		newGen := cred.generation + 1
		switch params.Mode {
		case store.HostTokenRotateModeOverlap:
			if prevActive {
				return store.ErrHostTokenOverlapActive
			}
			newPrev = sql.NullString{String: cred.primaryHash, Valid: true}
			exp := now.Add(params.Grace)
			newPrevExp = sql.NullTime{Time: exp, Valid: true}
			prevValidUntil = &exp
		case store.HostTokenRotateModeImmediate:
		case store.HostTokenRotateModeReplacePending:
			if !prevActive {
				return store.ErrHostTokenNoOverlap
			}
			newPrev = cred.prevHash
			newPrevExp = cred.prevExp
			prevValidUntil = prevExp
		}
		if newPrimary == cred.primaryHash || (newPrev.Valid && newPrimary == newPrev.String) {
			return store.ErrConflict
		}
		var prevHashVal any
		if newPrev.Valid {
			prevHashVal = newPrev.String
		}
		var prevExpVal any
		if newPrevExp.Valid {
			prevExpVal = pgTime(newPrevExp.Time)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE hosts SET agent_token_hash = $1, previous_agent_token_hash = $2, previous_agent_token_expires_at = $3, agent_token_generation = $4
			 WHERE workspace_id = $5 AND id = $6 AND agent_token_generation = $7`,
			newPrimary, prevHashVal, prevExpVal, newGen, params.WorkspaceID, params.HostID, cred.generation)
		if err != nil {
			return mapConflict(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SanitizeError(err)
		}
		if n != 1 {
			return store.ErrHostTokenStaleGeneration
		}
		auditParams := params.Audit
		if params.BuildAudit != nil {
			built, err := params.BuildAudit(newGen, prevValidUntil, now)
			if err != nil {
				return err
			}
			auditParams = built
		}
		auditRes, err := appendFreshCredentialAuditTx(ctx, tx, params.WorkspaceID, auditParams)
		if err != nil {
			return err
		}
		result = store.RotateHostTokenResult{
			HostID:             params.HostID,
			WorkspaceID:        params.WorkspaceID,
			Generation:         newGen,
			PreviousValidUntil: prevValidUntil,
			AuditResult:        auditRes,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) RevokeHostToken(ctx context.Context, params store.RevokeHostTokenParams) (*store.RevokeHostTokenResult, error) {
	if params.Target != store.HostTokenRevokeTargetPrevious && params.Target != store.HostTokenRevokeTargetAll {
		return nil, fmt.Errorf("revoke host token: invalid target %q", params.Target)
	}
	if params.ExpectedGeneration < 0 {
		return nil, fmt.Errorf("revoke host token: expected generation must be non-negative")
	}
	if params.BuildAudit == nil && params.Audit.EventID == "" {
		return nil, fmt.Errorf("revoke host token: governance audit is required")
	}
	if params.BuildAudit == nil {
		if err := validateFleetCredentialAuditParams(params.Audit, params.WorkspaceID); err != nil {
			return nil, err
		}
	}
	var result store.RevokeHostTokenResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now := resolveCredentialNow(params.NowFunc, time.Time{})
		cred, err := loadHostCredentialStateTx(ctx, tx, params.WorkspaceID, params.HostID)
		if err != nil {
			return err
		}
		if cred.generation != params.ExpectedGeneration {
			return store.ErrHostTokenStaleGeneration
		}
		newGen := cred.generation
		changed := false
		switch params.Target {
		case store.HostTokenRevokeTargetPrevious:
			_, prevActive := cred.previousActive(now)
			changed = prevActive
			if cred.prevHash.Valid {
				n, err := rowsAffected(tx.ExecContext(ctx,
					`UPDATE hosts SET previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL
					 WHERE workspace_id = $1 AND id = $2 AND agent_token_generation = $3`,
					params.WorkspaceID, params.HostID, cred.generation))
				if err != nil {
					return err
				}
				if n != 1 {
					return store.ErrHostTokenStaleGeneration
				}
			}
		case store.HostTokenRevokeTargetAll:
			newGen = cred.generation + 1
			changed = true
			n, err := rowsAffected(tx.ExecContext(ctx,
				`UPDATE hosts SET agent_token_hash = '', previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL, agent_token_generation = $1
				 WHERE workspace_id = $2 AND id = $3 AND agent_token_generation = $4`,
				newGen, params.WorkspaceID, params.HostID, cred.generation))
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrHostTokenStaleGeneration
			}
		}
		auditParams := params.Audit
		if params.BuildAudit != nil {
			built, err := params.BuildAudit(newGen, changed, now)
			if err != nil {
				return err
			}
			auditParams = built
		}
		auditRes, err := appendFreshCredentialAuditTx(ctx, tx, params.WorkspaceID, auditParams)
		if err != nil {
			return err
		}
		result = store.RevokeHostTokenResult{
			HostID:      params.HostID,
			WorkspaceID: params.WorkspaceID,
			Generation:  newGen,
			Changed:     changed,
			AuditResult: auditRes,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *PostgresStore) PruneExpiredHostPreviousTokens(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	n, err := rowsAffected(s.db.ExecContext(ctx,
		`UPDATE hosts SET previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL
		 WHERE previous_agent_token_expires_at IS NOT NULL AND previous_agent_token_expires_at <= $1`, pgTime(now.UTC())))
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PostgresStore) CountHosts(ctx context.Context, workspaceID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE workspace_id = $1`, workspaceID).Scan(&n)
	return n, SanitizeError(err)
}

func (s *PostgresStore) GetWorkspacePostureSummary(ctx context.Context, workspaceID string) (models.PosturePoint, error) {
	p := models.PosturePoint{WorkspaceID: workspaceID}
	var scored, total int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COUNT(*) FILTER (WHERE trim(latest_snapshot_id) <> ''),
		COUNT(*) FILTER (WHERE trim(latest_snapshot_id) <> '' AND status = 'online'),
		COALESCE(SUM(CASE WHEN trim(latest_snapshot_id) <> '' THEN posture_score ELSE 0 END), 0)
		FROM hosts WHERE workspace_id = $1`, workspaceID).Scan(&p.HostsTotal, &scored, &p.HostsOnline, &total)
	if err != nil {
		return p, SanitizeError(err)
	}
	if p.HostsTotal == 0 {
		p.PostureScore = 100
	} else if scored > 0 {
		p.PostureScore = total / scored
	}
	err = s.db.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE severity_rank = 5), COUNT(*) FILTER (WHERE severity_rank = 4),
		COUNT(*) FILTER (WHERE severity_rank = 3), COUNT(*) FILTER (WHERE severity_rank = 2),
		COUNT(*) FILTER (WHERE category = 'toxic_combo')
		FROM findings WHERE workspace_id = $1 AND status = 'open'`, workspaceID).
		Scan(&p.CriticalCount, &p.HighCount, &p.MediumCount, &p.LowCount, &p.ToxicCount)
	return p, SanitizeError(err)
}

func (s *PostgresStore) UpdateHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, status models.HostStatus) error {
	return notFoundIfEmpty(s.db.ExecContext(ctx,
		`UPDATE hosts SET last_heartbeat_at = $1, status = $2 WHERE workspace_id = $3 AND id = $4`,
		pgTime(at), string(status), workspaceID, hostID))
}

func (s *PostgresStore) RecordHostHeartbeat(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds ...*int64) (*models.Host, error) {
	args := []any{pgTime(at), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
	set := []string{"last_heartbeat_at = $1", "status = CASE WHEN latest_snapshot_id = '' THEN $2 ELSE $3 END"}
	if agentVersion != "" {
		args = append(args, agentVersion)
		set = append(set, fmt.Sprintf("agent_version = $%d", len(args)))
	}
	if len(agentUptimeSeconds) > 0 && agentUptimeSeconds[0] != nil {
		args = append(args, *agentUptimeSeconds[0])
		set = append(set, fmt.Sprintf("agent_uptime_seconds = $%d", len(args)))
	}
	if uptimeSeconds != nil {
		args = append(args, *uptimeSeconds)
		set = append(set, fmt.Sprintf("uptime_seconds = $%d", len(args)))
	}
	args = append(args, workspaceID, hostID)
	row := s.db.QueryRowContext(ctx,
		`UPDATE hosts SET `+strings.Join(set, ", ")+` WHERE workspace_id = $`+itoa(len(args)-1)+` AND id = $`+itoa(len(args))+` RETURNING `+hostColumns, args...)
	host, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	if err := attachSingleHostTagSources(ctx, s.db, &host); err != nil {
		return nil, err
	}
	return &host, nil
}

func (s *PostgresStore) RecordHostHeartbeatWithTokenConfirm(ctx context.Context, workspaceID, hostID string, at time.Time, agentVersion string, uptimeSeconds *int64, agentUptimeSeconds *int64, confirm store.AgentTokenConfirmation) (*models.Host, *store.AgentTokenConfirmResult, error) {
	var updated *models.Host
	var confirmRes *store.AgentTokenConfirmResult
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		cred, err := loadHostCredentialStateTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		plan, err := prepareCredentialConfirmation(cred, confirm, at)
		if err != nil {
			return err
		}
		args := []any{pgTime(at), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
		set := []string{"last_heartbeat_at = $1", "status = CASE WHEN latest_snapshot_id = '' THEN $2 ELSE $3 END"}
		if agentVersion != "" {
			args = append(args, agentVersion)
			set = append(set, fmt.Sprintf("agent_version = $%d", len(args)))
		}
		if agentUptimeSeconds != nil {
			args = append(args, *agentUptimeSeconds)
			set = append(set, fmt.Sprintf("agent_uptime_seconds = $%d", len(args)))
		}
		if uptimeSeconds != nil {
			args = append(args, *uptimeSeconds)
			set = append(set, fmt.Sprintf("uptime_seconds = $%d", len(args)))
		}
		if plan.clearPrevious {
			set = append(set, "previous_agent_token_hash = NULL", "previous_agent_token_expires_at = NULL")
		}
		args = append(args, workspaceID, hostID)
		whereN := len(args)
		where := fmt.Sprintf("WHERE workspace_id = $%d AND id = $%d", whereN-1, whereN)
		args = append(args, plan.fenceHash, plan.generation)
		where += plan.fenceClause(whereN + 1)
		row := tx.QueryRowContext(ctx, `UPDATE hosts SET `+strings.Join(set, ", ")+` `+where+` RETURNING `+hostColumns, args...)
		host, err := scanHost(row)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrHostTokenUnauthorized
		}
		if err != nil {
			return mapConflict(err)
		}
		if err := attachSingleHostTagSources(ctx, tx, &host); err != nil {
			return err
		}
		confirmRes, err = persistCredentialConfirmationAuditTx(ctx, tx, workspaceID, hostID, plan, confirm)
		if err != nil {
			return err
		}
		updated = &host
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return updated, confirmRes, nil
}

func (s *PostgresStore) RecalculateHostPosture(ctx context.Context, workspaceID, hostID string, score int, counts models.SeverityCounts) error {
	return notFoundIfEmpty(s.db.ExecContext(ctx,
		`UPDATE hosts SET posture_score = $1, finding_counts_json = $2 WHERE workspace_id = $3 AND id = $4`,
		score, encodeJSON(counts), workspaceID, hostID))
}

func refreshHostPostureTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string) error {
	all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
	if err != nil {
		return err
	}
	counts := analyzer.CountOpenFindings(all)
	var latestSnapshotID string
	if err := tx.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID).Scan(&latestSnapshotID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return SanitizeError(err)
	}
	postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, latestSnapshotID)
	if err != nil {
		return err
	}
	score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
	return notFoundIfEmpty(tx.ExecContext(ctx,
		`UPDATE hosts SET posture_score = $1, finding_counts_json = $2 WHERE workspace_id = $3 AND id = $4`,
		score, encodeJSON(counts), workspaceID, hostID))
}

func (s *PostgresStore) RefreshHostPosture(ctx context.Context, workspaceID, hostID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		return refreshHostPostureTx(ctx, tx, workspaceID, hostID)
	})
}

func invalidateHostCaseVerificationTx(ctx context.Context, tx sqlExecutor, workspaceID string, hostIDs map[string]struct{}) error {
	sorted := make([]string, 0, len(hostIDs))
	for hostID := range hostIDs {
		sorted = append(sorted, hostID)
	}
	sort.Strings(sorted)
	for _, hostID := range sorted {
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET case_generation = case_generation + 1, case_pending = TRUE, verification_snapshot_id = '', verification_case_gen = 0
			 WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
	}
	return nil
}

type fleetAnalysisClock struct {
	base, start, expiry time.Time
	now                 func() time.Time
}

func newFleetAnalysisClock(base time.Time, opts ...store.CommitAnalysisOptions) fleetAnalysisClock {
	c := fleetAnalysisClock{base: base}
	if len(opts) > 0 {
		opt := opts[0]
		c.expiry, c.now = opt.EvidenceExpiry, opt.Now
		if opt.EnforceSuppressionParity || !c.expiry.IsZero() {
			c.start = time.Now()
		}
	}
	return c
}

func (c fleetAnalysisClock) current() time.Time {
	if c.now != nil {
		if t := c.now(); !t.IsZero() {
			if t.After(c.base) {
				return t
			}
			return c.base
		}
	}
	if !c.start.IsZero() {
		return c.base.Add(time.Since(c.start))
	}
	return c.base
}

func (c fleetAnalysisClock) checkExpiry() error {
	if !c.expiry.IsZero() && c.current().After(c.expiry) {
		return store.ErrEvidenceExpired
	}
	return nil
}

func (s *PostgresStore) AcceptSnapshotAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	return s.AcceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, nil, enqueueJob, baseURL, maxPending)
}

func (s *PostgresStore) AcceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int) (*models.Host, *models.AnalysisJob, error) {
	updated, job, _, err := s.acceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, nil)
	return updated, job, err
}

func (s *PostgresStore) AcceptSnapshotWithEvidenceAndTokenConfirmAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	return s.acceptSnapshotWithEvidenceAtomic(ctx, workspaceID, host, snap, drift, fimFindings, evidenceMeta, enqueueJob, baseURL, maxPending, &confirm, opts...)
}

func (s *PostgresStore) acceptSnapshotWithEvidenceAtomic(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, drift []models.DriftEvent, fimFindings []models.Finding, evidenceMeta *models.SnapshotEvidenceMeta, enqueueJob bool, baseURL string, maxPending int, confirm *store.AgentTokenConfirmation, opts ...store.CommitAnalysisOptions) (*models.Host, *models.AnalysisJob, *store.AgentTokenConfirmResult, error) {
	if snap.ID == "" {
		snap.ID = id.New("snp")
	}
	now := snap.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap.CreatedAt = now
	clock := newFleetAnalysisClock(now, opts...)
	origCollectedAtPresent := !snap.CollectedAt.IsZero()
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}
	snap.WorkspaceID = workspaceID
	snap.HostID = host.ID
	normalizeFacts(&snap.Facts)
	var collectorsBlob []byte
	var collectorsRawLen int
	var collectorsSum []byte
	if evidenceMeta != nil {
		var err error
		collectorsBlob, collectorsRawLen, collectorsSum, err = encodeEvidenceCollectors(evidenceMeta.CollectorsJSON)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	encoded, err := encodeSnapshotForStorage(snap.Facts)
	if err != nil {
		return nil, nil, nil, err
	}
	summary := snapshotSummary(snap)
	projection := buildSnapshotProjection(snap)
	inv := prepareHostInventory(firstNonEmpty(host.Hostname, snap.Facts.Host.Hostname), snap.Facts)
	var updatedHost *models.Host
	var createdJob *models.AnalysisJob
	var confirmResult *store.AgentTokenConfirmResult
	var signalNotifications []store.SignalNotification

	err = s.withTx(ctx, func(tx *sql.Tx) error {
		if err := clock.checkExpiry(); err != nil {
			return err
		}
		if enqueueJob && maxPending > 0 {
			if err := advisoryLockTx(ctx, tx, "analysis_jobs", "queue_cap"); err != nil {
				return err
			}
		}
		var currentRev int64
		var currentHostname string
		var cred hostCredentialState
		dest := append([]any{&currentRev, &currentHostname}, cred.scanDest()...)
		err := tx.QueryRowContext(ctx,
			`SELECT revision, hostname, `+hostCredentialColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			workspaceID, host.ID).Scan(dest...)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var plan hostCredentialConfirmPlan
		if confirm != nil {
			plan, err = prepareCredentialConfirmation(cred, *confirm, now)
			if err != nil {
				return err
			}
		}
		if enqueueJob && maxPending > 0 {
			var existingStatus string
			err := tx.QueryRowContext(ctx,
				`SELECT status FROM analysis_jobs WHERE workspace_id = $1 AND host_id = $2`, workspaceID, host.ID).
				Scan(&existingStatus)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return SanitizeError(err)
			}
			if existingStatus != models.AnalysisJobStatusPending {
				var pending int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM analysis_jobs WHERE status = 'pending'`).Scan(&pending); err != nil {
					return SanitizeError(err)
				}
				if pending >= maxPending {
					return store.ErrQueueFull
				}
			}
		}
		if snap.Tags != nil {
			if _, err := syncAgentHostTagsTx(ctx, tx, workspaceID, host.ID, snap.Tags, now); err != nil {
				return err
			}
		}
		hostname := firstNonEmpty(host.Hostname, snap.Facts.Host.Hostname, currentHostname)
		agentVersion := firstNonEmpty(host.AgentVersion, snap.Facts.Host.AgentVersion)
		uptime := host.UptimeSeconds
		if uptime == 0 {
			uptime = snap.Facts.Host.UptimeSeconds
		}
		ips := host.IPs
		if len(ips) == 0 {
			ips = snap.Facts.Host.IPs
		}
		if err := upsertSnapshotInventoryBlocks(ctx, tx, workspaceID, host.ID, encoded); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO snapshots(id, workspace_id, host_id, collected_at, created_at, facts_json, facts_encoding, facts_blob, facts_raw_len, facts_sha256, pkg_block_digest, container_pkg_block_digest)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			snap.ID, workspaceID, host.ID, pgTime(snap.CollectedAt), pgTime(snap.CreatedAt),
			encoded.factsJSON, encoded.encoding, encoded.blob, encoded.rawLen, encoded.sum, encoded.pkgBlockDigest, encoded.containerPkgBlockDigest); err != nil {
			return mapConflict(err)
		}
		if evidenceMeta != nil {
			collectedAtPresent := origCollectedAtPresent && evidenceMeta.CollectedAtPresent
			createdMs := evidenceMeta.CreatedMs
			if createdMs <= 0 {
				createdMs = now.UnixMilli()
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO snapshot_evidence_meta(workspace_id, snapshot_id, host_id, evidence_epoch, collectors_json, collectors_encoding, collectors_blob, collectors_raw_len, collectors_sha256, osv_failed, osv_recorded, collected_at_present, created_ms)
				 VALUES ($1, $2, $3, $4, '{}', $5, $6, $7, $8, FALSE, FALSE, $9, $10)`,
				workspaceID, snap.ID, host.ID, evidenceMeta.EvidenceEpoch, evidenceEncodingZlibV1, collectorsBlob, collectorsRawLen, collectorsSum, collectedAtPresent, createdMs); err != nil {
				return mapConflict(err)
			}
		}
		if err := replaceHostInventoryTx(ctx, tx, workspaceID, host.ID, hostname, inv, snap.CollectedAt); err != nil {
			return err
		}
		newRev := currentRev + 1
		args := []any{
			hostname, firstNonEmpty(host.OS, snap.Facts.Host.OS), firstNonEmpty(host.Distro, snap.Facts.Host.Distro),
			firstNonEmpty(host.DistroVersion, snap.Facts.Host.DistroVersion), firstNonEmpty(host.Kernel, snap.Facts.Host.Kernel),
			firstNonEmpty(host.Arch, snap.Facts.Host.Arch), uptime, encodeStrings(ips), agentVersion,
			string(models.HostStatusOnline), snap.ID, pgTime(now), pgTime(now), newRev,
			summary.HasCollectorGap, summary.RuntimeEventsDropped, summary.RuntimeDeliveryDropped, summary.ExposedPortCount,
			pgTime(summary.LatestCollectedAt), summary.SurfaceJSON,
		}
		set := make([]string, 0, 25)
		set = append(set, "hostname = $1", "os = $2", "distro = $3", "distro_version = $4", "kernel = $5", "arch = $6",
			"uptime_seconds = $7", "ips_json = $8", "agent_version = $9", "status = $10", "latest_snapshot_id = $11",
			"last_snapshot_at = $12", "last_heartbeat_at = $13", "revision = $14",
			"has_collector_gap = $15", "runtime_events_dropped = $16", "runtime_delivery_dropped = $17",
			"exposed_port_count = $18", "latest_collected_at = $19", "surface_json = $20")
		if confirm != nil && plan.clearPrevious {
			set = append(set, "previous_agent_token_hash = NULL", "previous_agent_token_expires_at = NULL")
		}
		args = append(args, workspaceID, host.ID)
		whereN := len(args)
		updateSQL := `UPDATE hosts SET ` + strings.Join(set, ", ") + fmt.Sprintf(" WHERE workspace_id = $%d AND id = $%d", whereN-1, whereN)
		if confirm != nil {
			args = append(args, plan.fenceHash, plan.generation)
			updateSQL += plan.fenceClause(whereN + 1)
		}
		n, err := rowsAffected(tx.ExecContext(ctx, updateSQL, args...))
		if err != nil {
			return err
		}
		if confirm != nil {
			if n != 1 {
				return store.ErrHostTokenUnauthorized
			}
		} else if n == 0 {
			return store.ErrNotFound
		}
		if err := upsertSnapshotProjection(ctx, tx, workspaceID, host.ID, snap.ID, snap.CollectedAt, projection); err != nil {
			return err
		}
		if confirm != nil {
			confirmResult, err = persistCredentialConfirmationAuditTx(ctx, tx, workspaceID, host.ID, plan, *confirm)
			if err != nil {
				return err
			}
		}
		if len(drift) > 0 {
			if err := createDriftEventsTx(ctx, tx, drift); err != nil {
				return err
			}
		}
		if len(fimFindings) > 0 {
			_, emitted, err := upsertFindingsTx(ctx, tx, workspaceID, host.ID, fimFindings, now)
			if err != nil {
				return err
			}
			signalNotifications = emitted
		}
		if enqueueJob {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO analysis_jobs(id, workspace_id, host_id, snapshot_id, host_revision, status, attempts, max_attempts, lease_until, last_error, base_url, created_at, updated_at)
				 VALUES ($1, $2, $3, $4, $5, $6, 0, $7, NULL, '', $8, $9, $10)
				 ON CONFLICT (workspace_id, host_id) DO UPDATE SET
					snapshot_id = EXCLUDED.snapshot_id,
					host_revision = EXCLUDED.host_revision,
					status = EXCLUDED.status,
					attempts = EXCLUDED.attempts,
					max_attempts = EXCLUDED.max_attempts,
					lease_until = NULL,
					last_error = '',
					base_url = EXCLUDED.base_url,
					updated_at = EXCLUDED.updated_at`,
				id.New("job"), workspaceID, host.ID, snap.ID, newRev, models.AnalysisJobStatusPending, 3, baseURL,
				pgTime(now), pgTime(now)); err != nil {
				return SanitizeError(err)
			}
			row := tx.QueryRowContext(ctx,
				`SELECT `+analysisJobColumns+` FROM analysis_jobs WHERE workspace_id = $1 AND host_id = $2`, workspaceID, host.ID)
			created, err := scanAnalysisJob(row)
			if err != nil {
				return err
			}
			createdJob = created
		}
		row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, host.ID)
		updated, err := scanHost(row)
		if err != nil {
			return SanitizeError(err)
		}
		if err := attachSingleHostTagSources(ctx, tx, &updated); err != nil {
			return err
		}
		updatedHost = &updated
		return clock.checkExpiry()
	})
	if err != nil {
		return nil, nil, nil, err
	}
	s.notifySignals(signalNotifications)
	return updatedHost, createdJob, confirmResult, nil
}

func (s *PostgresStore) CommitHostAnalysisIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, drift []models.DriftEvent, now time.Time) ([]models.Finding, *models.Host, error) {
	return s.CommitHostAnalysisWithOrigin(ctx, workspaceID, hostID, expectedRevision, models.OriginPolicy, "", findings, drift, now)
}

func (s *PostgresStore) CommitHostAnalysisWithOrigin(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	var opt store.CommitAnalysisOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return s.commitHostAnalysisWithEvidence(ctx, workspaceID, hostID, expectedRevision, origin, snapshotID, false, false, findings, drift, now, true, opt)
}

func (s *PostgresStore) CommitHostAnalysisWithEvidence(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, osvFailed bool, osvRecorded bool, findings []models.Finding, drift []models.DriftEvent, now time.Time, opts ...store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	var opt store.CommitAnalysisOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return s.commitHostAnalysisWithEvidence(ctx, workspaceID, hostID, expectedRevision, origin, snapshotID, osvFailed, osvRecorded, findings, drift, now, false, opt)
}

func verifyHostSuppressionParityTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, findings []models.Finding, now time.Time, knownActiveFPs, knownActiveRA map[string]struct{}) error {
	seenFPs := make(map[string]struct{}, len(knownActiveFPs))
	seenRA := make(map[string]struct{}, len(knownActiveRA))
	rows, err := tx.QueryContext(ctx,
		`SELECT fingerprint FROM suppressions
		 WHERE workspace_id = $1 AND (host_id = '' OR host_id = $2)
		   AND (expires_at IS NULL OR expires_at > $3)`,
		workspaceID, hostID, pgTime(now))
	if err != nil {
		return SanitizeError(err)
	}
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			rows.Close()
			return SanitizeError(err)
		}
		if fp = strings.TrimSpace(fp); fp != "" {
			if _, ok := knownActiveFPs[fp]; !ok {
				rows.Close()
				return store.ErrSuppressionStateChanged
			}
			seenFPs[fp] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return SanitizeError(err)
	}
	rows.Close()

	active, err := listActiveRiskAcceptanceFingerprintsTx(ctx, tx, workspaceID, hostID, now)
	if err != nil {
		return err
	}
	for _, row := range active {
		accHost, covHost := strings.TrimSpace(row.AccHostID), strings.TrimSpace(row.CovHostID)
		if accHost != "" && covHost != "" && accHost != covHost {
			continue
		}
		if accID := strings.TrimSpace(row.AcceptanceID); accID != "" {
			if _, ok := knownActiveRA[accID]; !ok {
				return store.ErrSuppressionStateChanged
			}
			seenRA[accID] = struct{}{}
		}
		fp := strings.TrimSpace(row.Fingerprint)
		if fp == "" {
			tv := strings.TrimSpace(row.TargetValue)
			if strings.EqualFold(strings.TrimSpace(string(row.TargetType)), string(models.RiskAcceptanceTargetFingerprint)) {
				fp = tv
			} else if strings.EqualFold(strings.TrimSpace(string(row.TargetType)), string(models.RiskAcceptanceTargetFinding)) && tv != "" {
				if _, ok := knownActiveFPs[tv]; !ok {
					return store.ErrSuppressionStateChanged
				}
				seenFPs[tv] = struct{}{}
			}
		}
		if fp != "" {
			if _, ok := knownActiveFPs[fp]; !ok {
				return store.ErrSuppressionStateChanged
			}
			seenFPs[fp] = struct{}{}
		}
	}
	if len(seenFPs) != len(knownActiveFPs) || len(seenRA) != len(knownActiveRA) {
		return store.ErrSuppressionStateChanged
	}
	if len(findings) > 0 && len(knownActiveRA) > 0 {
		raByFP := map[string]string{}
		for _, row := range active {
			if fp := strings.TrimSpace(row.Fingerprint); fp != "" {
				raByFP[fp] = strings.TrimSpace(row.AcceptanceID)
			}
		}
		for _, f := range findings {
			if f.RuleID != analyzer.RuleCVEPackage {
				continue
			}
			fp := strings.TrimSpace(f.Fingerprint)
			if fp == "" {
				continue
			}
			if accID, ok := raByFP[fp]; ok {
				_, okFP := knownActiveFPs[fp]
				_, okRA := knownActiveRA[accID]
				if !okFP && !okRA {
					return store.ErrSuppressionStateChanged
				}
			}
		}
	}
	return nil
}

func fleetPatchResolvedFindingsEvidenceTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, patches map[string]map[string]any) error {
	if len(patches) == 0 {
		return nil
	}
	for fp, patch := range patches {
		if fp == "" || len(patch) == 0 {
			continue
		}
		var raw string
		var category models.FindingCategory
		err := tx.QueryRowContext(ctx,
			`SELECT category, evidence_json FROM findings WHERE workspace_id = $1 AND host_id = $2 AND fingerprint = $3 AND status = $4`,
			workspaceID, hostID, fp, string(models.FindingStatusResolved),
		).Scan(&category, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return SanitizeError(err)
		}
		ev := map[string]any{}
		if strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &ev)
		}
		updated := false
		for k, v := range patch {
			if existing, exists := ev[k]; !exists || existing == nil || existing == "" {
				ev[k] = v
				updated = true
			}
		}
		if !updated {
			continue
		}
		encoded, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE findings SET evidence_json = $1, kev = $2 WHERE workspace_id = $3 AND host_id = $4 AND fingerprint = $5 AND status = $6`,
			string(encoded), fleetMaterializedKEV(category, false, ev), workspaceID, hostID, fp, string(models.FindingStatusResolved),
		); err != nil {
			return SanitizeError(err)
		}
	}
	return nil
}

func (s *PostgresStore) commitHostAnalysisWithEvidence(ctx context.Context, workspaceID, hostID string, expectedRevision int64, origin models.AnalysisOrigin, snapshotID string, osvFailed bool, osvRecorded bool, findings []models.Finding, drift []models.DriftEvent, now time.Time, preserveExistingOSV bool, opt store.CommitAnalysisOptions) ([]models.Finding, *models.Host, error) {
	clock := newFleetAnalysisClock(now, opt)
	var current models.Host
	var persisted []models.Finding
	var signalNotifications []store.SignalNotification
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		now = clock.current()
		if !opt.EvidenceExpiry.IsZero() && now.After(opt.EvidenceExpiry) {
			return store.ErrEvidenceExpired
		}
		row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID)
		var err error
		current, err = scanHost(row)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if current.Revision != expectedRevision {
			return store.ErrStaleRevision
		}
		if err := attachSingleHostTagSources(ctx, tx, &current); err != nil {
			return err
		}
		if origin == models.OriginSnapshot {
			if snapshotID == "" || current.LatestSnapshotID != snapshotID {
				return store.ErrStaleRevision
			}
		}
		if opt.ExpectedCaseGeneration != nil {
			var currentCaseGen int64
			if err := tx.QueryRowContext(ctx, `SELECT case_generation FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID).Scan(&currentCaseGen); err != nil {
				return SanitizeError(err)
			}
			if currentCaseGen != *opt.ExpectedCaseGeneration {
				return store.ErrAnalysisGenerationChanged
			}
		}
		if opt.EnforceSuppressionParity {
			if err := verifyHostSuppressionParityTx(ctx, tx, workspaceID, hostID, findings, now, opt.KnownActiveSuppressionFPs, opt.KnownActiveRiskAcceptanceIDs); err != nil {
				return err
			}
		}
		persisted, signalNotifications, err = replaceHostFindingsTx(ctx, tx, workspaceID, hostID, findings, now)
		if err != nil {
			return err
		}
		if len(opt.ResolvedEvidencePatches) > 0 {
			if err := fleetPatchResolvedFindingsEvidenceTx(ctx, tx, workspaceID, hostID, opt.ResolvedEvidencePatches); err != nil {
				return err
			}
		}
		if len(drift) > 0 {
			if err := createDriftEventsTx(ctx, tx, drift); err != nil {
				return err
			}
		}
		all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		counts := analyzer.CountOpenFindings(all)
		postureSnapshotID := current.LatestSnapshotID
		if origin == models.OriginSnapshot && snapshotID != "" {
			postureSnapshotID = snapshotID
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, postureSnapshotID)
		if err != nil {
			return err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		grantVerification := false
		if origin == models.OriginSnapshot {
			switch {
			case osvRecorded:
				res, err := tx.ExecContext(ctx,
					`UPDATE snapshot_evidence_meta SET osv_failed = $1, osv_recorded = TRUE
					 WHERE workspace_id = $2 AND snapshot_id = $3 AND host_id = $4`,
					osvFailed, workspaceID, snapshotID, hostID)
				if err != nil {
					return SanitizeError(err)
				}
				n, err := res.RowsAffected()
				if err != nil {
					return SanitizeError(err)
				}
				grantVerification = n == 1
			case preserveExistingOSV:
				var exists bool
				if err := tx.QueryRowContext(ctx,
					`SELECT EXISTS(SELECT 1 FROM snapshot_evidence_meta WHERE workspace_id = $1 AND snapshot_id = $2 AND host_id = $3 AND osv_recorded = TRUE)`,
					workspaceID, snapshotID, hostID).Scan(&exists); err != nil {
					return SanitizeError(err)
				}
				grantVerification = exists
			default:
				res, err := tx.ExecContext(ctx,
					`UPDATE snapshot_evidence_meta SET osv_failed = FALSE, osv_recorded = FALSE
					 WHERE workspace_id = $1 AND snapshot_id = $2 AND host_id = $3`,
					workspaceID, snapshotID, hostID)
				if err != nil {
					return SanitizeError(err)
				}
				n, err := res.RowsAffected()
				if err != nil {
					return SanitizeError(err)
				}
				grantVerification = n == 1
			}
		}
		update := `UPDATE hosts SET posture_score = $1, finding_counts_json = $2, status = CASE WHEN status = $3 AND latest_snapshot_id <> '' THEN $4 ELSE status END`
		args := []any{score, encodeJSON(counts), string(models.HostStatusAwaitingFirstSnapshot), string(models.HostStatusOnline)}
		if grantVerification {
			args = append(args, snapshotID)
			update += fmt.Sprintf(", verification_snapshot_id = $%d, verification_case_gen = case_generation", len(args))
		} else {
			update += `, verification_snapshot_id = '', verification_case_gen = 0`
		}
		args = append(args, workspaceID, hostID, expectedRevision)
		update += fmt.Sprintf(" WHERE workspace_id = $%d AND id = $%d AND revision = $%d", len(args)-2, len(args)-1, len(args))
		if _, err := tx.ExecContext(ctx, update, args...); err != nil {
			return SanitizeError(err)
		}
		current.PostureScore = score
		current.FindingCounts = counts
		if current.Status == models.HostStatusAwaitingFirstSnapshot && current.LatestSnapshotID != "" {
			current.Status = models.HostStatusOnline
		}
		return clock.checkExpiry()
	})
	if err != nil {
		return nil, nil, err
	}
	s.notifySignals(signalNotifications)
	return persisted, &current, nil
}

func (s *PostgresStore) CommitHostComplianceIfRevision(ctx context.Context, workspaceID, hostID string, expectedRevision int64, findings []models.Finding, now time.Time) ([]models.Finding, *models.Host, error) {
	for _, f := range findings {
		if f.Category != models.CategoryCompliance {
			return nil, nil, fmt.Errorf("compliance commit rejects category %q", f.Category)
		}
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var current models.Host
	var persisted []models.Finding
	var notifications []store.SignalNotification
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `SELECT `+hostColumns+` FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID)
		var err error
		current, err = scanHost(row)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if current.Revision != expectedRevision {
			return store.ErrStaleRevision
		}
		if err := attachSingleHostTagSources(ctx, tx, &current); err != nil {
			return err
		}
		persisted, notifications, err = upsertFindingsTx(ctx, tx, workspaceID, hostID, findings, now)
		if err != nil {
			return err
		}
		kept := make([]string, 0, len(findings))
		for _, f := range findings {
			kept = append(kept, f.Fingerprint)
		}
		query := `UPDATE findings SET status = $1, resolved_at = $2 WHERE workspace_id = $3 AND host_id = $4
			AND status IN ('open','suppressed') AND category = $5`
		args := []any{string(models.FindingStatusResolved), pgTime(now), workspaceID, hostID, string(models.CategoryCompliance)}
		if len(kept) > 0 {
			for _, fp := range kept {
				args = append(args, fp)
			}
			query += ` AND fingerprint NOT IN (` + inPlaceholders(6, len(kept)) + `)`
		}
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return SanitizeError(err)
		}
		all, err := loadHostFindingsTx(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		counts := analyzer.CountOpenFindings(all)
		postureSnap, err := loadSnapshotForPostureTx(ctx, tx, workspaceID, current.LatestSnapshotID)
		if err != nil {
			return err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if err := notFoundIfEmpty(tx.ExecContext(ctx,
			`UPDATE hosts SET posture_score = $1, finding_counts_json = $2 WHERE workspace_id = $3 AND id = $4`,
			score, encodeJSON(counts), workspaceID, hostID)); err != nil {
			return err
		}
		current.PostureScore = score
		current.FindingCounts = counts
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	s.notifySignals(notifications)
	return persisted, &current, nil
}

func fleetDetachHostCasesTx(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, now time.Time) error {
	now = now.UTC()
	nowMs := now.UnixMilli()
	caseRows, err := tx.QueryContext(ctx,
		`SELECT id FROM cases WHERE workspace_id = $1 AND host_id = $2 ORDER BY id ASC`, workspaceID, hostID)
	if err != nil {
		return SanitizeError(err)
	}
	var openedExactKeys []string
	for caseRows.Next() {
		var caseID string
		if err := caseRows.Scan(&caseID); err != nil {
			caseRows.Close()
			return SanitizeError(err)
		}
		openedExactKeys = append(openedExactKeys, "case_opened:"+caseID)
	}
	caseRows.Close()
	if err := caseRows.Err(); err != nil {
		return SanitizeError(err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE cases SET detached_ms = $1, updated_ms = $1, version = version + 1
		 WHERE workspace_id = $2 AND host_id = $3 AND detached_ms IS NULL`,
		nowMs, workspaceID, hostID); err != nil {
		return SanitizeError(err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE case_findings SET active = FALSE
		 WHERE workspace_id = $1 AND case_id IN (SELECT id FROM cases WHERE workspace_id = $1 AND host_id = $2)`,
		workspaceID, hostID); err != nil {
		return SanitizeError(err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = $1
		 WHERE workspace_id = $2 AND revoked_at IS NULL
		   AND case_id IN (SELECT id FROM cases WHERE workspace_id = $2 AND host_id = $3)`,
		pgTime(now), workspaceID, hostID); err != nil {
		return SanitizeError(err)
	}
	if len(openedExactKeys) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM delivery_outbox
		 WHERE workspace_id = $1 AND kind = $2 AND status IN ('pending','retry','leased')
		   AND CASE WHEN payload_json ~ '^[[:space:]]*[{]' THEN payload_json::jsonb ->> 'case_id' END
		       IN (SELECT id FROM cases WHERE workspace_id = $1 AND host_id = $3)`,
		workspaceID, models.DeliveryKindCaseWebhook, hostID); err != nil {
		return SanitizeError(err)
	}
	const chunkSize = 500
	for start := 0; start < len(openedExactKeys); start += chunkSize {
		chunk := openedExactKeys[start:min(start+chunkSize, len(openedExactKeys))]
		args := make([]any, 0, len(chunk)+2)
		args = append(args, workspaceID, models.DeliveryKindCaseOpened)
		for _, key := range chunk {
			args = append(args, key)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM delivery_outbox
			 WHERE workspace_id = $1 AND kind = $2 AND status IN ('pending','retry','leased') AND dedupe_key IN (`+inPlaceholders(3, len(chunk))+`)`,
			args...); err != nil {
			return SanitizeError(err)
		}
	}
	for _, key := range openedExactKeys {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM delivery_outbox
			 WHERE workspace_id = $1 AND kind = $2 AND dedupe_key >= $3 AND dedupe_key < $4 AND status IN ('pending','retry','leased')`,
			workspaceID, models.DeliveryKindCaseOpened, key+":", key+";"); err != nil {
			return SanitizeError(err)
		}
	}
	return nil
}

func (s *PostgresStore) DeleteHost(ctx context.Context, workspaceID, hostID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		var locked string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`, workspaceID, hostID).Scan(&locked); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return SanitizeError(err)
		}
		if err := fleetDetachHostCasesTx(ctx, tx, workspaceID, hostID, now); err != nil {
			return err
		}
		if err := notFoundIfEmpty(tx.ExecContext(ctx, `DELETE FROM hosts WHERE workspace_id = $1 AND id = $2`, workspaceID, hostID)); err != nil {
			return err
		}
		for _, table := range []string{"snapshot_inventory_blocks", "snapshot_evidence_meta", "mcp_signals"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE workspace_id = $1 AND host_id = $2`, workspaceID, hostID); err != nil {
				return SanitizeError(err)
			}
		}
		return nil
	})
}

func fleetRiskAcceptanceRetireAuditParams(workspaceID, eventID, action, message string, a models.RiskAcceptance, extra map[string]string, now time.Time) (store.GovernanceAuditAppendParams, error) {
	fields := map[string]string{
		"action":        action,
		"resource_type": "risk_acceptance",
		"resource_id":   a.ID,
		"workspace_id":  workspaceID,
		"status":        string(a.Status),
		"target_type":   string(a.TargetType),
		"target_value":  a.TargetValue,
		"host_id":       a.HostID,
	}
	for k, v := range extra {
		fields[k] = v
	}
	event := models.SecurityLogEvent{
		ID:          eventID,
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   now.UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       "system",
		Process:     "risk_acceptance",
		Message:     message,
		Fields:      fields,
	}
	_, params, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	if err != nil {
		return store.GovernanceAuditAppendParams{}, err
	}
	params.Now = now
	return params, nil
}

func (s *PostgresStore) MoveHost(ctx context.Context, fromWorkspaceID, toWorkspaceID, hostID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		lockWS := []string{fromWorkspaceID}
		if toWorkspaceID != fromWorkspaceID {
			lockWS = append(lockWS, toWorkspaceID)
			sort.Strings(lockWS)
		}
		for _, ws := range lockWS {
			if err := advisoryLockTx(ctx, tx, "risk_acceptance", ws); err != nil {
				return err
			}
		}
		var oldRev int64
		var prevHash sql.NullString
		var prevExp sql.NullTime
		err := tx.QueryRowContext(ctx,
			`SELECT revision, previous_agent_token_hash, previous_agent_token_expires_at FROM hosts WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			fromWorkspaceID, hostID).Scan(&oldRev, &prevHash, &prevExp)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		var targetExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = $1`, toWorkspaceID).Scan(&targetExists); err != nil {
			return SanitizeError(err)
		}
		if targetExists == 0 {
			return store.ErrNotFound
		}
		if fromWorkspaceID == toWorkspaceID {
			return nil
		}
		now := time.Now().UTC()
		movedAt := pgTime(now)
		if prevHash.Valid && prevExp.Valid && now.Before(prevExp.Time.UTC()) {
			return store.ErrHostTokenOverlapActive
		}
		if err := fleetDetachHostCasesTx(ctx, tx, fromWorkspaceID, hostID, now); err != nil {
			return err
		}
		newRev := oldRev + 1
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET workspace_id = $1, revision = $2, previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL WHERE workspace_id = $3 AND id = $4`,
			toWorkspaceID, newRev, fromWorkspaceID, hostID); err != nil {
			return mapConflict(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE hosts SET case_generation = case_generation + 1, case_pending = TRUE, verification_snapshot_id = '', verification_case_gen = 0, evidence_epoch = '' WHERE workspace_id = $1 AND id = $2`,
			toWorkspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		for _, table := range []string{"snapshots", "snapshot_evidence_meta", "findings", "drift_events", "inventory_packages", "inventory_containers", "inventory_services", "host_tags", "analysis_jobs"} {
			if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET workspace_id = $1 WHERE workspace_id = $2 AND host_id = $3`, toWorkspaceID, fromWorkspaceID, hostID); err != nil {
				return SanitizeError(err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET host_revision = $1, updated_at = $2 WHERE workspace_id = $3 AND host_id = $4 AND status = $5 AND host_revision = $6`,
			newRev, movedAt, toWorkspaceID, hostID, models.AnalysisJobStatusPending, oldRev); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE analysis_jobs SET id = $1, host_revision = $2, status = $3, attempts = 0, lease_until = NULL, last_error = '', updated_at = $4 WHERE workspace_id = $5 AND host_id = $6 AND status = $7 AND host_revision = $8`,
			id.New("job"), newRev, string(models.AnalysisJobStatusPending), movedAt, toWorkspaceID, hostID, string(models.AnalysisJobStatusRunning), oldRev); err != nil {
			return mapConflict(err)
		}
		frows, err := tx.QueryContext(ctx,
			`SELECT id, evidence_json FROM findings WHERE workspace_id = $1 AND host_id = $2 AND rule_id = $3 AND category = $4 AND status IN ($5, $6)`,
			toWorkspaceID, hostID, analyzer.RuleLogsSSHBruteforce, string(models.CategoryLogs), string(models.FindingStatusOpen), string(models.FindingStatusSuppressed))
		if err != nil {
			return SanitizeError(err)
		}
		type evidenceUpdate struct {
			id  string
			raw string
		}
		var updates []evidenceUpdate
		movedAtText := formatTime(now)
		for frows.Next() {
			var fid, evJSON string
			if err := frows.Scan(&fid, &evJSON); err != nil {
				frows.Close()
				return SanitizeError(err)
			}
			ev := fleetDecodeMap(evJSON)
			ev["workspace_moved_at"] = movedAtText
			updates = append(updates, evidenceUpdate{id: fid, raw: encodeJSON(ev)})
		}
		frows.Close()
		if err := frows.Err(); err != nil {
			return SanitizeError(err)
		}
		for _, upd := range updates {
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET evidence_json = $1, kev = FALSE WHERE workspace_id = $2 AND id = $3`, upd.raw, toWorkspaceID, upd.id); err != nil {
				return SanitizeError(err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM suppressions s WHERE s.workspace_id = $1 AND s.host_id = $2 AND EXISTS (SELECT 1 FROM suppressions dst WHERE dst.workspace_id = $3 AND dst.fingerprint = s.fingerprint)`,
			fromWorkspaceID, hostID, toWorkspaceID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE suppressions SET workspace_id = $1 WHERE workspace_id = $2 AND host_id = $3`,
			toWorkspaceID, fromWorkspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_signals WHERE workspace_id = $1 AND host_id = $2`, fromWorkspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM risk_acceptance_coverages WHERE workspace_id = $1 AND host_id = $2`, fromWorkspaceID, hostID); err != nil {
			return SanitizeError(err)
		}
		retireRows, err := tx.QueryContext(ctx,
			`SELECT id, workspace_id, target_type, target_value, host_id, owner, approver_id, approver_email, justification_code, justification, vex_status, impact_statement, status, expires_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at
			 FROM risk_acceptances
			 WHERE workspace_id = $1 AND status = $2
			   AND (host_id = $3 OR NOT EXISTS (
			        SELECT 1 FROM risk_acceptance_coverages c
			        WHERE c.workspace_id = risk_acceptances.workspace_id AND c.acceptance_id = risk_acceptances.id))
			 ORDER BY created_at ASC, id ASC`,
			fromWorkspaceID, string(models.RiskAcceptanceStatusActive), hostID)
		if err != nil {
			return SanitizeError(err)
		}
		var retireList []models.RiskAcceptance
		for retireRows.Next() {
			var a models.RiskAcceptance
			var targetType, status string
			var expiresAt, createdAt, updatedAt time.Time
			var revokedAt sql.NullTime
			if err := retireRows.Scan(&a.ID, &a.WorkspaceID, &targetType, &a.TargetValue, &a.HostID, &a.Owner, &a.ApproverID, &a.ApproverEmail,
				&a.JustificationCode, &a.Justification, &a.VEXStatus, &a.ImpactStatement, &status, &expiresAt, &revokedAt,
				&a.RevokedBy, &a.RevokeReason, &createdAt, &updatedAt); err != nil {
				retireRows.Close()
				return SanitizeError(err)
			}
			a.TargetType = models.RiskAcceptanceTargetType(targetType)
			a.Status = models.RiskAcceptanceStatus(status)
			a.ExpiresAt = expiresAt.UTC()
			a.RevokedAt = nullTimePtr(revokedAt)
			a.CreatedAt = createdAt.UTC()
			a.UpdatedAt = updatedAt.UTC()
			retireList = append(retireList, a)
		}
		if err := retireRows.Err(); err != nil {
			retireRows.Close()
			return SanitizeError(err)
		}
		retireRows.Close()
		for _, retired := range retireList {
			n, err := rowsAffected(tx.ExecContext(ctx,
				`UPDATE risk_acceptances
				 SET status = $1, revoked_at = $2, revoked_by = CASE WHEN revoked_by = '' THEN 'system' ELSE revoked_by END,
				     revoke_reason = CASE WHEN revoke_reason = '' THEN 'host moved' ELSE revoke_reason END, updated_at = $2
				 WHERE workspace_id = $3 AND id = $4 AND status = $5`,
				string(models.RiskAcceptanceStatusRevoked), movedAt, fromWorkspaceID, retired.ID, string(models.RiskAcceptanceStatusActive)))
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			retired.Status = models.RiskAcceptanceStatusRevoked
			retired.RevokedAt = &now
			retired.UpdatedAt = now
			if retired.RevokedBy == "" {
				retired.RevokedBy = "system"
			}
			if retired.RevokeReason == "" {
				retired.RevokeReason = "host moved"
			}
			eventID := "aud_ra_ret_" + retired.ID + "_" + hostID
			auditParams, err := fleetRiskAcceptanceRetireAuditParams(fromWorkspaceID, eventID, "risk_acceptance.retired",
				"risk acceptance retired on host move", retired,
				map[string]string{"moved_to_workspace_id": toWorkspaceID, "retired_host_id": hostID}, now)
			if err != nil {
				return err
			}
			if _, err := appendGovernanceAuditTx(ctx, tx, auditParams); err != nil {
				return err
			}
		}
		changedHosts, err := entReconcileSuppressionStatusQ(ctx, tx, toWorkspaceID, now, hostID, "", true)
		if err != nil {
			return err
		}
		if len(changedHosts) == 0 {
			return refreshHostPostureTx(ctx, tx, toWorkspaceID, hostID)
		}
		return entApplyHostSuppressionEffects(ctx, tx, toWorkspaceID, changedHosts, now)
	})
}

func decodeFacts(raw string) models.SnapshotFacts {
	var facts models.SnapshotFacts
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &facts)
	}
	normalizeFacts(&facts)
	return facts
}

func normalizeFacts(facts *models.SnapshotFacts) {
	if facts.Host.IPs == nil {
		facts.Host.IPs = []string{}
	}
	if facts.Ports == nil {
		facts.Ports = []models.ListeningSocket{}
	}
	if facts.Firewall.Rules == nil {
		facts.Firewall.Rules = []models.FirewallRule{}
	}
	if facts.SSH.AllowUsers == nil {
		facts.SSH.AllowUsers = []string{}
	}
	if facts.SSH.ConfigFiles == nil {
		facts.SSH.ConfigFiles = []string{}
	}
	if facts.Docker.Containers == nil {
		facts.Docker.Containers = []models.DockerContainer{}
	}
	for i := range facts.Docker.Containers {
		if facts.Docker.Containers[i].Mounts == nil {
			facts.Docker.Containers[i].Mounts = []string{}
		}
		if facts.Docker.Containers[i].Ports == nil {
			facts.Docker.Containers[i].Ports = []models.DockerPortBinding{}
		}
	}
	if facts.Packages == nil {
		facts.Packages = []models.PackageInfo{}
	}
	if facts.Processes == nil {
		facts.Processes = []models.ProcessInfo{}
	}
	if facts.Services == nil {
		facts.Services = []models.ServiceInfo{}
	}
	if facts.ContainerPackages == nil {
		facts.ContainerPackages = []models.ContainerPackageInfo{}
	}
	if facts.TLSCerts == nil {
		facts.TLSCerts = []models.TLSCertInfo{}
	}
	for i := range facts.TLSCerts {
		if facts.TLSCerts[i].SANs == nil {
			facts.TLSCerts[i].SANs = []string{}
		}
	}
	if facts.Collectors == nil {
		facts.Collectors = []models.CollectorStatus{}
	}
	if facts.RuntimeSensor != nil && facts.RuntimeSensor.ProbesAttached == nil {
		facts.RuntimeSensor.ProbesAttached = []string{}
	}
}

func fleetDecodeMap(raw string) map[string]any {
	out := map[string]any{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func fleetMaterializedKEV(category models.FindingCategory, kev bool, evidence map[string]any) bool {
	if category != models.CategoryCVE {
		return false
	}
	if kev {
		return true
	}
	switch v := evidence["kev"].(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return fleetIsKEVText(v)
	default:
		return encodeJSON(v) == "1"
	}
}

func fleetIsKEVText(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "true" || s == "1" || s == "yes" || s == "on"
}

var _ = slices.Contains[[]string]
