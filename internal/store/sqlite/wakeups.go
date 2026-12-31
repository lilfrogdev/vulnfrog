package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const agentWakeupColumns = `id, workspace_id, name, target_type, enabled, min_severity, events_json, cooldown_minutes, max_per_hour, include_mcp_token, repeat_mode, config_json, route_json, delegated_by_user_id, delegated_by_type, delegated_by_key_id, delegated_perms_json, created_at, updated_at`

const wakeupEventColumns = `e.id, e.workspace_id, e.wakeup_id, COALESCE(w.name, ''), e.host_id, e.hostname, COALESCE(h.hostname, ''), e.trigger_event, e.fingerprint, e.severity, e.title, e.status, e.http_status, e.response_id, e.error, e.sent_at`

func normalizeAgentWakeup(w models.AgentWakeup) models.AgentWakeup {
	if w.ID == "" {
		w.ID = id.New("wkp")
	}
	now := time.Now().UTC()
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	if w.UpdatedAt.IsZero() {
		w.UpdatedAt = now
	}
	if w.CooldownMinutes < 0 {
		w.CooldownMinutes = 0
	}
	if w.MaxPerHour < 0 {
		w.MaxPerHour = 0
	}
	if w.Events == nil {
		w.Events = []string{}
	}
	if w.Config == nil {
		w.Config = map[string]string{}
	}
	if w.MinSeverity == "" {
		w.MinSeverity = models.SeverityHigh
	}
	if w.RepeatMode == "" {
		w.RepeatMode = models.WakeupRepeatCooldown
	}
	return w
}

func (s *SQLiteStore) UpsertAgentWakeup(ctx context.Context, w models.AgentWakeup) error {
	return s.UpsertAgentWakeupIfAuthorized(ctx, w, true)
}

func (s *SQLiteStore) UpsertAgentWakeupIfAuthorized(ctx context.Context, w models.AgentWakeup, allowTokenWakeup bool) error {
	if w.IncludeMCPToken && !allowTokenWakeup {
		return store.ErrForbidden
	}
	w = normalizeAgentWakeup(w)
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		routeJSON, err := encodeWakeupRoute(w)
		if err != nil {
			return err
		}
		hasRouteUpdate := w.RouteOptions.HasUpdate()
		res, err := tx.ExecContext(ctx,
			`INSERT INTO agent_wakeups(id, workspace_id, name, target_type, enabled, min_severity, events_json, cooldown_minutes, max_per_hour, include_mcp_token, repeat_mode, config_json, route_json, delegated_by_user_id, delegated_by_type, delegated_by_key_id, delegated_perms_json, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			target_type = excluded.target_type,
			enabled = excluded.enabled,
			min_severity = excluded.min_severity,
			events_json = excluded.events_json,
			cooldown_minutes = excluded.cooldown_minutes,
			max_per_hour = excluded.max_per_hour,
			include_mcp_token = excluded.include_mcp_token,
			repeat_mode = excluded.repeat_mode,
			config_json = excluded.config_json,
			route_json = CASE WHEN ? = 1 THEN excluded.route_json ELSE agent_wakeups.route_json END,
			delegated_by_user_id = excluded.delegated_by_user_id,
			delegated_by_type = excluded.delegated_by_type,
			delegated_by_key_id = excluded.delegated_by_key_id,
			delegated_perms_json = excluded.delegated_perms_json,
			updated_at = excluded.updated_at
		 WHERE agent_wakeups.workspace_id = excluded.workspace_id
		   AND (? = 1 OR agent_wakeups.include_mcp_token = 0)`,
			w.ID, w.WorkspaceID, w.Name, string(w.TargetType), boolInt(w.Enabled), string(w.MinSeverity), encodeStrings(w.Events),
			w.CooldownMinutes, w.MaxPerHour, boolInt(w.IncludeMCPToken), w.RepeatMode, encodeStringMap(w.Config), routeJSON,
			w.DelegatedByUserID, w.DelegatedByType, w.DelegatedByKeyID, encodeStrings(w.DelegatedPerms),
			formatTime(w.CreatedAt), formatTime(w.UpdatedAt), boolInt(hasRouteUpdate), boolInt(allowTokenWakeup))
		if err != nil {
			return mapConflict(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			var existingWorkspace string
			var includeToken int
			err := tx.QueryRowContext(ctx, `SELECT workspace_id, include_mcp_token FROM agent_wakeups WHERE id = ?`, w.ID).Scan(&existingWorkspace, &includeToken)
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrConflict
			}
			if err != nil {
				return err
			}
			if existingWorkspace != w.WorkspaceID {
				return store.ErrConflict
			}
			if includeToken != 0 && !allowTokenWakeup {
				return store.ErrForbidden
			}
			return store.ErrConflict
		}
		return nil
	})
}

func (s *SQLiteStore) GetAgentWakeup(ctx context.Context, workspaceID, wakeupID string) (*models.AgentWakeup, error) {
	w, err := scanAgentWakeup(s.reader().QueryRowContext(ctx,
		`SELECT `+agentWakeupColumns+` FROM agent_wakeups WHERE workspace_id = ? AND id = ?`, workspaceID, wakeupID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func (s *SQLiteStore) ListAgentWakeups(ctx context.Context, workspaceID string) ([]models.AgentWakeup, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+agentWakeupColumns+` FROM agent_wakeups WHERE workspace_id = ? ORDER BY name COLLATE NOCASE ASC, created_at ASC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	wakeups := []models.AgentWakeup{}
	for rows.Next() {
		w, err := scanAgentWakeup(rows)
		if err != nil {
			return nil, err
		}
		wakeups = append(wakeups, w)
	}
	return wakeups, rows.Err()
}

func (s *SQLiteStore) DeleteAgentWakeup(ctx context.Context, workspaceID, wakeupID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM agent_wakeups WHERE workspace_id = ? AND id = ?`, workspaceID, wakeupID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) CreateWakeupEvent(ctx context.Context, ev models.WakeupEvent) error {
	if ev.ID == "" {
		ev.ID = id.New("wev")
	}
	if ev.SentAt.IsZero() {
		ev.SentAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO wakeup_events(id, workspace_id, wakeup_id, host_id, hostname, trigger_event, fingerprint, severity, title, status, http_status, response_id, error, sent_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.WorkspaceID, ev.WakeupID, ev.HostID, ev.Hostname, ev.TriggerEvent, ev.Fingerprint, string(ev.Severity),
		ev.Title, ev.Status, ev.HTTPStatus, ev.ResponseID, ev.Error, formatTime(ev.SentAt.UTC()))
	return mapConflict(err)
}

func (s *SQLiteStore) ListWakeupEvents(ctx context.Context, workspaceID string, limit int) ([]models.WakeupEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+wakeupEventColumns+` FROM wakeup_events e
		 LEFT JOIN agent_wakeups w ON w.workspace_id = e.workspace_id AND w.id = e.wakeup_id
		 LEFT JOIN hosts h ON h.workspace_id = e.workspace_id AND h.id = e.host_id
		 WHERE e.workspace_id = ? ORDER BY e.sent_at DESC LIMIT ?`,
		workspaceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := []models.WakeupEvent{}
	for rows.Next() {
		ev, err := scanWakeupEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (s *SQLiteStore) GetLastWakeupSentAt(ctx context.Context, workspaceID, wakeupID, fingerprint string) (*time.Time, error) {
	var sentAt string
	err := s.reader().QueryRowContext(ctx,
		`SELECT sent_at FROM wakeup_events WHERE workspace_id = ? AND wakeup_id = ? AND fingerprint = ? AND status = 'sent' ORDER BY sent_at DESC LIMIT 1`,
		workspaceID, wakeupID, fingerprint).Scan(&sentAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := parseTime(sentAt)
	return &t, nil
}

func (s *SQLiteStore) CountWakeupEventsSince(ctx context.Context, workspaceID, wakeupID string, since time.Time) (int, error) {
	var n int
	err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM wakeup_events WHERE workspace_id = ? AND wakeup_id = ? AND status = 'sent' AND sent_at >= ?`,
		workspaceID, wakeupID, formatTime(since)).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func scanAgentWakeup(row rowScanner) (models.AgentWakeup, error) {
	var w models.AgentWakeup
	var targetType, severity, events, repeatMode, config, route, delegatedPerms, createdAt, updatedAt string
	var enabled, includeMCPToken int
	err := row.Scan(&w.ID, &w.WorkspaceID, &w.Name, &targetType, &enabled, &severity, &events, &w.CooldownMinutes,
		&w.MaxPerHour, &includeMCPToken, &repeatMode, &config, &route,
		&w.DelegatedByUserID, &w.DelegatedByType, &w.DelegatedByKeyID, &delegatedPerms,
		&createdAt, &updatedAt)
	if err != nil {
		return w, err
	}
	w.TargetType = models.WakeupTargetType(targetType)
	w.Enabled = enabled != 0
	w.MinSeverity = models.Severity(severity)
	w.Events = decodeStrings(events)
	w.IncludeMCPToken = includeMCPToken != 0
	w.RepeatMode = repeatMode
	if w.RepeatMode == "" {
		w.RepeatMode = models.WakeupRepeatCooldown
	}
	w.Config = decodeStringMap(config)
	if err := decodeWakeupRoute(route, &w); err != nil {
		return w, err
	}
	w.DelegatedPerms = decodeStrings(delegatedPerms)
	w.CreatedAt = parseTime(createdAt)
	w.UpdatedAt = parseTime(updatedAt)
	return w, nil
}

func scanWakeupEvent(row rowScanner) (models.WakeupEvent, error) {
	var ev models.WakeupEvent
	var severity, sentAt, hostnameFallback string
	err := row.Scan(&ev.ID, &ev.WorkspaceID, &ev.WakeupID, &ev.WakeupName, &ev.HostID, &ev.Hostname, &hostnameFallback,
		&ev.TriggerEvent, &ev.Fingerprint, &severity, &ev.Title, &ev.Status, &ev.HTTPStatus, &ev.ResponseID, &ev.Error, &sentAt)
	if err != nil {
		return ev, err
	}
	if ev.Hostname == "" {
		ev.Hostname = hostnameFallback
	}
	ev.Severity = models.Severity(severity)
	ev.SentAt = parseTime(sentAt)
	return ev, nil
}
