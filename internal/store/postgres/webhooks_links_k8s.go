package postgres

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.WebhookStore = (*PostgresStore)(nil)
var _ store.CaseLinkStore = (*PostgresStore)(nil)
var _ store.K8sOCIStore = (*PostgresStore)(nil)

const webhookColumns = `id, workspace_id, name, url, enabled, payload_format, signing_secret, headers_json, min_severity, events_json, cooldown_minutes, max_per_hour, repeat_mode, include_mcp_token, prompt_template, route_json, delegated_by_user_id, delegated_by_type, delegated_by_key_id, delegated_perms_json, created_at, updated_at`

const webhookDeliveryColumns = `d.id, d.workspace_id, d.webhook_id, d.webhook_name, COALESCE(w.name, ''), d.event_type, d.payload_format, d.case_id, d.host_id, d.hostname, COALESCE(h.hostname, ''), d.fingerprint, d.severity, d.title, d.status, d.http_status, d.error, d.sent_at`

func normalizeWebhook(w models.Webhook) models.Webhook {
	if w.ID == "" {
		w.ID = id.New("whk")
	}
	now := time.Now().UTC()
	if w.CreatedAt.IsZero() {
		w.CreatedAt = now
	}
	if w.UpdatedAt.IsZero() {
		w.UpdatedAt = now
	}
	w.CreatedAt = pgTime(w.CreatedAt)
	w.UpdatedAt = pgTime(w.UpdatedAt)
	if w.PayloadFormat == "" {
		w.PayloadFormat = models.WebhookFormatNative
	}
	if w.MinSeverity == "" {
		w.MinSeverity = models.SeverityHigh
	}
	if w.RepeatMode == "" {
		w.RepeatMode = models.WebhookRepeatCooldown
	}
	if w.Events == nil {
		w.Events = []string{}
	}
	if w.Headers == nil {
		w.Headers = map[string]string{}
	}
	if w.CooldownMinutes < 0 {
		w.CooldownMinutes = 0
	}
	if w.MaxPerHour < 0 {
		w.MaxPerHour = 0
	}
	w.SigningSecretConfigured = strings.TrimSpace(w.SigningSecret) != ""
	return w
}

func encodeWebhookRoute(w models.Webhook) (string, error) {
	if w.ClearRouteOptions || w.RouteOptions.ClearRouteOptions {
		return "{}", nil
	}
	raw, err := json.Marshal(w.RouteOptions)
	return string(raw), err
}

func decodeWebhookRoute(raw string, w *models.Webhook) error {
	if err := decodeStrictOptions(raw, &w.RouteOptions); err != nil {
		return fmt.Errorf("decode webhook route: %w", err)
	}
	return nil
}

func scanWebhook(row rowScanner) (models.Webhook, error) {
	var w models.Webhook
	var format, headersJSON, severity, eventsJSON, repeatMode, routeJSON, delegatedPerms string
	err := row.Scan(
		&w.ID, &w.WorkspaceID, &w.Name, &w.URL, &w.Enabled, &format,
		&w.SigningSecret, &headersJSON, &severity, &eventsJSON,
		&w.CooldownMinutes, &w.MaxPerHour, &repeatMode, &w.IncludeMCPToken, &w.PromptTemplate,
		&routeJSON, &w.DelegatedByUserID, &w.DelegatedByType, &w.DelegatedByKeyID, &delegatedPerms,
		&w.CreatedAt, &w.UpdatedAt,
	)
	if err != nil {
		return w, err
	}
	w.PayloadFormat = models.WebhookPayloadFormat(format)
	if w.PayloadFormat == "" {
		w.PayloadFormat = models.WebhookFormatNative
	}
	w.SigningSecretConfigured = strings.TrimSpace(w.SigningSecret) != ""
	w.Headers = decodeStringMap(headersJSON)
	w.MinSeverity = models.Severity(severity)
	w.Events = decodeStrings(eventsJSON)
	w.RepeatMode = repeatMode
	if w.RepeatMode == "" {
		w.RepeatMode = models.WebhookRepeatCooldown
	}
	if err := decodeWebhookRoute(routeJSON, &w); err != nil {
		return w, err
	}
	w.DelegatedPerms = decodeStrings(delegatedPerms)
	w.CreatedAt = pgTime(w.CreatedAt)
	w.UpdatedAt = pgTime(w.UpdatedAt)
	return w, nil
}

func scanWebhookDelivery(row rowScanner) (models.WebhookDelivery, error) {
	var d models.WebhookDelivery
	var webhookNameFallback, format, hostnameFallback, severity string
	err := row.Scan(
		&d.ID, &d.WorkspaceID, &d.WebhookID, &d.WebhookName, &webhookNameFallback,
		&d.EventType, &format, &d.CaseID, &d.HostID, &d.Hostname, &hostnameFallback,
		&d.Fingerprint, &severity, &d.Title, &d.Status, &d.HTTPStatus, &d.Error, &d.SentAt,
	)
	if err != nil {
		return d, err
	}
	if d.WebhookName == "" {
		d.WebhookName = webhookNameFallback
	}
	if d.Hostname == "" {
		d.Hostname = hostnameFallback
	}
	d.PayloadFormat = models.WebhookPayloadFormat(format)
	d.Severity = models.Severity(severity)
	d.SentAt = pgTime(d.SentAt)
	return d, nil
}

func (s *PostgresStore) UpsertWebhook(ctx context.Context, w models.Webhook) error {
	return s.UpsertWebhookIfAuthorized(ctx, w, true)
}

func (s *PostgresStore) UpsertWebhookIfAuthorized(ctx context.Context, w models.Webhook, allowTokenWebhook bool) error {
	if w.IncludeMCPToken && !allowTokenWebhook {
		return store.ErrForbidden
	}
	w = normalizeWebhook(w)
	routeJSON, err := encodeWebhookRoute(w)
	if err != nil {
		return err
	}
	hasRouteUpdate := w.RouteOptions.HasUpdate() || w.ClearRouteOptions
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO webhooks(`+webhookColumns+`)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
			 ON CONFLICT (id) DO UPDATE SET
			 name = excluded.name,
			 url = excluded.url,
			 enabled = excluded.enabled,
			 payload_format = excluded.payload_format,
			 signing_secret = excluded.signing_secret,
			 headers_json = excluded.headers_json,
			 min_severity = excluded.min_severity,
			 events_json = excluded.events_json,
			 cooldown_minutes = excluded.cooldown_minutes,
			 max_per_hour = excluded.max_per_hour,
			 repeat_mode = excluded.repeat_mode,
			 include_mcp_token = excluded.include_mcp_token,
			 prompt_template = excluded.prompt_template,
			 route_json = CASE WHEN $23 THEN excluded.route_json ELSE webhooks.route_json END,
			 delegated_by_user_id = excluded.delegated_by_user_id,
			 delegated_by_type = excluded.delegated_by_type,
			 delegated_by_key_id = excluded.delegated_by_key_id,
			 delegated_perms_json = excluded.delegated_perms_json,
			 updated_at = excluded.updated_at
			 WHERE webhooks.workspace_id = excluded.workspace_id
			   AND ($24 OR webhooks.include_mcp_token = FALSE)`,
			w.ID, w.WorkspaceID, w.Name, w.URL, w.Enabled, string(w.PayloadFormat),
			w.SigningSecret, encodeStringMap(w.Headers), string(w.MinSeverity), encodeStrings(w.Events),
			w.CooldownMinutes, w.MaxPerHour, w.RepeatMode, w.IncludeMCPToken, w.PromptTemplate,
			routeJSON, w.DelegatedByUserID, w.DelegatedByType, w.DelegatedByKeyID, encodeStrings(w.DelegatedPerms),
			w.CreatedAt, w.UpdatedAt, hasRouteUpdate, allowTokenWebhook)
		if err != nil {
			return mapConflict(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return SanitizeError(err)
		}
		if n == 0 {
			var existingWorkspace string
			var includeToken bool
			err := tx.QueryRowContext(ctx, `SELECT workspace_id, include_mcp_token FROM webhooks WHERE id = $1`, w.ID).Scan(&existingWorkspace, &includeToken)
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrConflict
			}
			if err != nil {
				return SanitizeError(err)
			}
			if existingWorkspace != w.WorkspaceID {
				return store.ErrConflict
			}
			if includeToken && !allowTokenWebhook {
				return store.ErrForbidden
			}
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = $1 WHERE workspace_id = $2 AND wakeup_id = $3 AND revoked_at IS NULL`,
			w.UpdatedAt, w.WorkspaceID, w.ID); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func (s *PostgresStore) GetWebhook(ctx context.Context, workspaceID, webhookID string) (*models.Webhook, error) {
	w, err := scanWebhook(s.db.QueryRowContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = $1 AND id = $2`, workspaceID, webhookID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &w, nil
}

func (s *PostgresStore) ListWebhooks(ctx context.Context, workspaceID string) ([]models.Webhook, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = $1 ORDER BY lower(name) ASC, created_at ASC`,
		workspaceID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()

	out := []models.Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, w)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) DeleteWebhook(ctx context.Context, workspaceID, webhookID string) error {
	return s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM webhooks WHERE workspace_id = $1 AND id = $2`, workspaceID, webhookID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = $1 WHERE workspace_id = $2 AND wakeup_id = $3 AND revoked_at IS NULL`,
			pgTime(time.Now().UTC()), workspaceID, webhookID); err != nil {
			return SanitizeError(err)
		}
		return nil
	})
}

func (s *PostgresStore) CreateWebhookDelivery(ctx context.Context, d models.WebhookDelivery) error {
	if d.ID == "" {
		d.ID = id.New("wdl")
	}
	if d.PayloadFormat == "" {
		d.PayloadFormat = models.WebhookFormatNative
	}
	if d.SentAt.IsZero() {
		d.SentAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO webhook_deliveries(id, workspace_id, webhook_id, webhook_name, event_type, payload_format, case_id, host_id, hostname, fingerprint, severity, title, status, http_status, error, sent_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		d.ID, d.WorkspaceID, d.WebhookID, d.WebhookName, d.EventType, string(d.PayloadFormat),
		d.CaseID, d.HostID, d.Hostname, d.Fingerprint, string(d.Severity), d.Title,
		d.Status, d.HTTPStatus, d.Error, pgTime(d.SentAt))
	return mapConflict(err)
}

func (s *PostgresStore) ListWebhookDeliveries(ctx context.Context, workspaceID, webhookID string, limit int) ([]models.WebhookDelivery, error) {
	if limit <= 0 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(webhookID) != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+webhookDeliveryColumns+` FROM webhook_deliveries d
			 LEFT JOIN webhooks w ON w.workspace_id = d.workspace_id AND w.id = d.webhook_id
			 LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id
			 WHERE d.workspace_id = $1 AND d.webhook_id = $2 ORDER BY d.sent_at DESC, d.id DESC LIMIT $3`,
			workspaceID, webhookID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+webhookDeliveryColumns+` FROM webhook_deliveries d
			 LEFT JOIN webhooks w ON w.workspace_id = d.workspace_id AND w.id = d.webhook_id
			 LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id
			 WHERE d.workspace_id = $1 ORDER BY d.sent_at DESC, d.id DESC LIMIT $2`,
			workspaceID, limit)
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()

	out := []models.WebhookDelivery{}
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, d)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetLastWebhookSentAt(ctx context.Context, workspaceID, webhookID, fingerprint string) (*time.Time, error) {
	var sentAt time.Time
	err := s.db.QueryRowContext(ctx,
		`SELECT sent_at FROM webhook_deliveries WHERE workspace_id = $1 AND webhook_id = $2 AND fingerprint = $3 AND status = 'sent' ORDER BY sent_at DESC LIMIT 1`,
		workspaceID, webhookID, fingerprint).Scan(&sentAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	t := pgTime(sentAt)
	return &t, nil
}

func (s *PostgresStore) CountWebhookDeliveriesSince(ctx context.Context, workspaceID, webhookID string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webhook_deliveries WHERE workspace_id = $1 AND webhook_id = $2 AND status = 'sent' AND sent_at >= $3`,
		workspaceID, webhookID, pgTime(since)).Scan(&n)
	if err != nil {
		return 0, SanitizeError(err)
	}
	return n, nil
}

func queryWebhookStorm(ctx context.Context, q querier, workspaceID, webhookID string) (models.StormState, error) {
	var state models.StormState
	err := q.QueryRowContext(ctx,
		`SELECT storm_bucket_ms, storm_count, storm_paused_until_ms FROM webhooks WHERE workspace_id = $1 AND id = $2`,
		workspaceID, webhookID).Scan(&state.StormBucketMs, &state.StormCount, &state.StormPausedUntilMs)
	if errors.Is(err, sql.ErrNoRows) {
		return models.StormState{}, store.ErrNotFound
	}
	return state, SanitizeError(err)
}

func (s *PostgresStore) GetWebhookStorm(ctx context.Context, workspaceID, webhookID string) (models.StormState, error) {
	return queryWebhookStorm(ctx, s.db, workspaceID, webhookID)
}

func (s *PostgresStore) RecordWebhookStorm(ctx context.Context, workspaceID, webhookID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if window <= 0 {
		window = time.Minute
	}
	if threshold <= 0 {
		threshold = 1
	}
	if pauseDuration <= 0 {
		pauseDuration = time.Minute
	}
	nowMs := now.UTC().UnixMilli()
	windowMs := window.Milliseconds()
	pauseMs := pauseDuration.Milliseconds()
	var state models.StormState
	var paused, justPaused bool
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		paused, justPaused = false, false
		state = models.StormState{}
		err := tx.QueryRowContext(ctx,
			`SELECT storm_bucket_ms, storm_count, storm_paused_until_ms FROM webhooks WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			workspaceID, webhookID).Scan(&state.StormBucketMs, &state.StormCount, &state.StormPausedUntilMs)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		if state.StormPausedUntilMs > nowMs {
			paused = true
			return nil
		}
		if state.StormPausedUntilMs > 0 || state.StormBucketMs == 0 || nowMs-state.StormBucketMs >= windowMs {
			state.StormBucketMs = nowMs
			state.StormCount = 0
		}
		state.StormCount++
		if state.StormCount >= threshold {
			state.StormPausedUntilMs = nowMs + pauseMs
			paused = true
			justPaused = true
		} else {
			state.StormPausedUntilMs = 0
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE webhooks SET storm_bucket_ms = $1, storm_count = $2, storm_paused_until_ms = $3 WHERE workspace_id = $4 AND id = $5`,
			state.StormBucketMs, state.StormCount, state.StormPausedUntilMs, workspaceID, webhookID)
		return SanitizeError(err)
	})
	if err != nil {
		return false, false, models.StormState{}, err
	}
	return paused, justPaused, state, nil
}

func requireWebhookUserQ(ctx context.Context, q querier, userID string) error {
	var exists int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = $1`, userID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: delegator user not found", store.ErrWebhookDelegationDenied)
	}
	return SanitizeError(err)
}

func webhookMemberPermissionsQ(ctx context.Context, q querier, workspaceID, userID string) ([]string, error) {
	var permsJSON string
	err := q.QueryRowContext(ctx,
		`SELECT wr.permissions_json FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id WHERE wm.workspace_id = $1 AND wm.user_id = $2`,
		workspaceID, userID).Scan(&permsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: delegator is not a workspace member", store.ErrWebhookDelegationDenied)
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return decodeStrings(permsJSON), nil
}

func evaluateWebhookDelegatorTx(ctx context.Context, q querier, w models.Webhook, now time.Time) ([]string, error) {
	required := models.ReadOnlyPermissions()
	if len(w.DelegatedPerms) == 0 {
		return nil, fmt.Errorf("%w: missing delegated permissions", store.ErrWebhookDelegationDenied)
	}
	var eff []string
	switch w.DelegatedByType {
	case models.WebhookDelegatorSession, models.WebhookDelegatorOAuth:
		uid := strings.TrimSpace(w.DelegatedByUserID)
		if uid == "" {
			return nil, fmt.Errorf("%w: missing delegator user", store.ErrWebhookDelegationDenied)
		}
		if err := requireWebhookUserQ(ctx, q, uid); err != nil {
			return nil, err
		}
		if denied, err := isSCIMDeniedQ(ctx, q, w.WorkspaceID, uid, ""); err != nil || denied {
			return nil, fmt.Errorf("%w: delegator user is disabled", store.ErrWebhookDelegationDenied)
		}
		live, err := webhookMemberPermissionsQ(ctx, q, w.WorkspaceID, uid)
		if err != nil {
			return nil, err
		}
		if !permContains(live, models.PermAlertsWrite) || !permCovers(live, required) {
			return nil, fmt.Errorf("%w: delegator permissions no longer cover required read permissions", store.ErrWebhookDelegationDenied)
		}
		eff = strictIntersect(strictIntersect(live, w.DelegatedPerms), required)
	case models.WebhookDelegatorAPIKey:
		kid := strings.TrimSpace(w.DelegatedByKeyID)
		if kid == "" {
			return nil, fmt.Errorf("%w: missing delegator api key", store.ErrWebhookDelegationDenied)
		}
		var scopesJSON string
		var expiresAt sql.NullTime
		err := q.QueryRowContext(ctx,
			`SELECT scopes_json, expires_at FROM api_keys WHERE workspace_id = $1 AND id = $2`,
			w.WorkspaceID, kid).Scan(&scopesJSON, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: delegator api key not found", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		if expiresAt.Valid && !now.Before(expiresAt.Time) {
			return nil, fmt.Errorf("%w: delegator api key expired", store.ErrWebhookDelegationDenied)
		}
		live := models.PermissionsForScopes(decodeStrings(scopesJSON))
		if uid := strings.TrimSpace(w.DelegatedByUserID); uid != "" {
			if err := requireWebhookUserQ(ctx, q, uid); err != nil {
				return nil, err
			}
			if denied, err := isSCIMDeniedQ(ctx, q, w.WorkspaceID, uid, ""); err != nil || denied {
				return nil, fmt.Errorf("%w: delegator user is disabled", store.ErrWebhookDelegationDenied)
			}
			memberPerms, err := webhookMemberPermissionsQ(ctx, q, w.WorkspaceID, uid)
			if err != nil {
				return nil, err
			}
			live = strictIntersect(live, memberPerms)
		}
		if !permContains(live, models.PermAlertsWrite) || !permCovers(live, required) {
			return nil, fmt.Errorf("%w: delegator permissions no longer cover required read permissions", store.ErrWebhookDelegationDenied)
		}
		eff = strictIntersect(strictIntersect(live, w.DelegatedPerms), required)
	case models.WebhookDelegatorDeclarative:
		if strings.TrimSpace(w.DelegatedByUserID) != "" || strings.TrimSpace(w.DelegatedByKeyID) != "" {
			return nil, fmt.Errorf("%w: invalid declarative delegator provenance", store.ErrWebhookDelegationDenied)
		}
		var exists int
		err := q.QueryRowContext(ctx, `SELECT 1 FROM workspaces WHERE id = $1`, w.WorkspaceID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: workspace not found", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return nil, SanitizeError(err)
		}
		eff = strictIntersect(w.DelegatedPerms, required)
	default:
		return nil, fmt.Errorf("%w: missing or unsupported delegator provenance", store.ErrWebhookDelegationDenied)
	}
	if !permCovers(eff, required) {
		return nil, fmt.Errorf("%w: delegator permissions no longer cover required read permissions", store.ErrWebhookDelegationDenied)
	}
	return eff, nil
}

func requireActiveCaseForWebhookTx(ctx context.Context, q querier, workspaceID, caseID string, expectedVersion int64) error {
	var version int64
	var closedMs, detachedMs sql.NullInt64
	err := q.QueryRowContext(ctx,
		`SELECT version, closed_ms, detached_ms FROM cases WHERE workspace_id = $1 AND id = $2`,
		workspaceID, caseID).Scan(&version, &closedMs, &detachedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
	}
	if err != nil {
		return SanitizeError(err)
	}
	if closedMs.Valid || detachedMs.Valid {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrCaseDetached)
	}
	if expectedVersion > 0 && version != expectedVersion {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrStaleCaseVersion)
	}
	return nil
}

// MintWebhookOAuthTokenAtomic re-verifies webhook delegation and inserts the case token in one transaction.
func (s *PostgresStore) MintWebhookOAuthTokenAtomic(ctx context.Context, params store.WebhookTokenMintParams) error {
	if params.WorkspaceID == "" || params.WebhookID == "" {
		return fmt.Errorf("%w: missing workspace or webhook id", store.ErrWebhookDelegationDenied)
	}
	if strings.TrimSpace(params.CaseID) == "" || strings.TrimSpace(params.Resource) == "" {
		return fmt.Errorf("%w: case id and resource are required", store.ErrWebhookDelegationDenied)
	}
	if params.ExpectedCaseVersion < 1 || params.ExpectedUpdatedAt.IsZero() ||
		strings.TrimSpace(params.ExpectedURL) == "" || strings.TrimSpace(params.TriggerEvent) == "" {
		return fmt.Errorf("%w: case version, webhook revision, destination, and trigger event are required", store.ErrWebhookDelegationDenied)
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if err := advisoryLockTx(ctx, tx, "rbac", params.WorkspaceID); err != nil {
			return err
		}
		w, err := scanWebhook(tx.QueryRowContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			params.WorkspaceID, params.WebhookID))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: webhook no longer exists", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return SanitizeError(err)
		}
		if !w.Enabled || !w.IncludeMCPToken {
			return fmt.Errorf("%w: webhook token delegation disabled", store.ErrWebhookDelegationDenied)
		}
		if !pgTime(w.UpdatedAt).Equal(pgTime(params.ExpectedUpdatedAt)) {
			return fmt.Errorf("%w: webhook was modified before token mint", store.ErrWebhookDelegationDenied)
		}
		if strings.TrimSpace(w.URL) != strings.TrimSpace(params.ExpectedURL) {
			return fmt.Errorf("%w: webhook destination changed", store.ErrWebhookDelegationDenied)
		}
		if len(w.Events) > 0 {
			subscribed := false
			for _, ev := range w.Events {
				if strings.EqualFold(strings.TrimSpace(ev), strings.TrimSpace(params.TriggerEvent)) {
					subscribed = true
					break
				}
			}
			if !subscribed {
				return fmt.Errorf("%w: trigger event is not subscribed by webhook", store.ErrWebhookDelegationDenied)
			}
		}

		var now time.Time
		switch {
		case params.NowFunc != nil:
			now = params.NowFunc().UTC()
		case !params.Now.IsZero():
			now = params.Now.UTC()
		default:
			now = time.Now().UTC()
		}
		eff, err := evaluateWebhookDelegatorTx(ctx, tx, w, now)
		if err != nil {
			return err
		}
		if !permCovers(eff, models.ReadOnlyPermissions()) {
			return fmt.Errorf("%w: delegator permissions no longer cover required read permissions", store.ErrWebhookDelegationDenied)
		}

		tok := params.Token
		if strings.TrimSpace(tok.RefreshTokenHash) != "" || tok.RefreshExpiresAt != nil {
			return fmt.Errorf("%w: case webhook token must not carry refresh credentials", store.ErrWebhookDelegationDenied)
		}
		if !now.Before(tok.ExpiresAt) || tok.ExpiresAt.Sub(now) > 15*time.Minute {
			return fmt.Errorf("%w: case webhook token ttl exceeds 15m", store.ErrWebhookDelegationDenied)
		}
		var hostLock int
		hostMissing := false
		if err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM hosts WHERE workspace_id = $1 AND id = (SELECT host_id FROM cases WHERE workspace_id = $1 AND id = $2) FOR SHARE`,
			params.WorkspaceID, params.CaseID).Scan(&hostLock); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				hostMissing = true
			} else {
				return SanitizeError(err)
			}
		}
		var hostID, caseSeverity string
		var caseVersion int64
		var closedMs, detachedMs sql.NullInt64
		if err := tx.QueryRowContext(ctx,
			`SELECT host_id, severity, version, closed_ms, detached_ms FROM cases WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
			params.WorkspaceID, params.CaseID).Scan(&hostID, &caseSeverity, &caseVersion, &closedMs, &detachedMs); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
			}
			return SanitizeError(err)
		}
		if closedMs.Valid || detachedMs.Valid {
			return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrCaseDetached)
		}
		if params.ExpectedCaseVersion > 0 && caseVersion != params.ExpectedCaseVersion {
			return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrStaleCaseVersion)
		}
		if hostMissing {
			return fmt.Errorf("%w: case host no longer exists", store.ErrWebhookDelegationDenied)
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT f.id, f.severity FROM case_findings cf
			 JOIN findings f ON f.workspace_id = cf.workspace_id AND f.id = cf.finding_id
			 WHERE cf.workspace_id = $1 AND cf.case_id = $2 AND cf.active = TRUE AND f.status = 'open'`,
			params.WorkspaceID, params.CaseID)
		if err != nil {
			return SanitizeError(err)
		}
		triggerOpen, maxRank := false, 0
		for rows.Next() {
			var fid, sev string
			if err := rows.Scan(&fid, &sev); err != nil {
				rows.Close()
				return SanitizeError(err)
			}
			triggerOpen = triggerOpen || (params.TriggerFindingID != "" && fid == params.TriggerFindingID)
			maxRank = max(maxRank, models.SeverityRank(models.Severity(sev)))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return SanitizeError(err)
		}
		if params.TriggerFindingID != "" && !triggerOpen {
			return fmt.Errorf("%w: trigger finding is not active and open in case", store.ErrWebhookDelegationDenied)
		}
		if params.TriggerFindingID == "" {
			maxRank = max(maxRank, models.SeverityRank(models.Severity(caseSeverity)))
		}
		minSeverity := w.MinSeverity
		if strings.TrimSpace(string(minSeverity)) == "" {
			var policySeverity string
			err := tx.QueryRowContext(ctx,
				`SELECT default_alert_severity FROM policies WHERE workspace_id = $1`, params.WorkspaceID).Scan(&policySeverity)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return SanitizeError(err)
			}
			minSeverity = models.SeverityHigh
			if models.ValidAlertSeverity(models.Severity(policySeverity)) {
				minSeverity = models.Severity(policySeverity)
			}
		}
		if maxRank < models.SeverityRank(minSeverity) {
			return fmt.Errorf("%w: open case severity is below webhook threshold", store.ErrWebhookDelegationDenied)
		}

		updatedAt := formatTime(pgTime(w.UpdatedAt))
		bindingHash := store.ComputeWebhookBindingHash(w.WorkspaceID, w.ID, updatedAt,
			strings.TrimSpace(w.URL), w.DelegatedByType, w.DelegatedByUserID, w.DelegatedByKeyID,
			params.CaseID, params.Resource)
		tok.CaseID = params.CaseID
		tok.WakeupID = w.ID
		tok.WakeupUpdatedAt = updatedAt
		tok.WakeupBindingHash = bindingHash
		tok.Resource = params.Resource
		tok.Permissions = []string{}
		return insertOAuthTokenTx(ctx, tx, tok)
	})
}

func (s *PostgresStore) RevalidateCaseWebhookToken(ctx context.Context, tok models.OAuthToken, now time.Time) error {
	if tok.WorkspaceID == "" || tok.WakeupID == "" || tok.CaseID == "" || tok.Resource == "" {
		return fmt.Errorf("%w: token is missing case binding", store.ErrWebhookDelegationDenied)
	}
	if tok.RevokedAt != nil {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrTokenAlreadyRevoked)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(tok.ExpiresAt) {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrTokenExpired)
	}
	return s.withReadTx(ctx, func(tx *sql.Tx) error {
		w, err := scanWebhook(tx.QueryRowContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = $1 AND id = $2`,
			tok.WorkspaceID, tok.WakeupID))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: webhook no longer exists", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return SanitizeError(err)
		}
		if !w.Enabled || !w.IncludeMCPToken {
			return fmt.Errorf("%w: webhook token delegation disabled", store.ErrWebhookDelegationDenied)
		}
		if tok.WakeupUpdatedAt == "" || tok.WakeupUpdatedAt != formatTime(pgTime(w.UpdatedAt)) {
			return fmt.Errorf("%w: webhook was modified after token mint", store.ErrWebhookDelegationDenied)
		}
		eff, err := evaluateWebhookDelegatorTx(ctx, tx, w, now)
		if err != nil {
			return err
		}
		if !permCovers(eff, models.ReadOnlyPermissions()) {
			return fmt.Errorf("%w: delegator permissions no longer cover required read permissions", store.ErrWebhookDelegationDenied)
		}
		expected := store.ComputeWebhookBindingHash(w.WorkspaceID, w.ID, tok.WakeupUpdatedAt,
			strings.TrimSpace(w.URL), w.DelegatedByType, w.DelegatedByUserID, w.DelegatedByKeyID,
			tok.CaseID, tok.Resource)
		if len(tok.WakeupBindingHash) != 32 || subtle.ConstantTimeCompare(tok.WakeupBindingHash, expected) != 1 {
			return fmt.Errorf("%w: webhook binding hash mismatch", store.ErrWebhookDelegationDenied)
		}
		if err := requireActiveCaseForWebhookTx(ctx, tx, tok.WorkspaceID, tok.CaseID, 0); err != nil {
			return err
		}
		var hostID string
		if err := tx.QueryRowContext(ctx,
			`SELECT host_id FROM cases WHERE workspace_id = $1 AND id = $2`,
			tok.WorkspaceID, tok.CaseID).Scan(&hostID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
			}
			return SanitizeError(err)
		}
		var hostExists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM hosts WHERE workspace_id = $1 AND id = $2)`,
			tok.WorkspaceID, hostID).Scan(&hostExists); err != nil {
			return SanitizeError(err)
		}
		if !hostExists {
			return fmt.Errorf("%w: case host no longer exists", store.ErrWebhookDelegationDenied)
		}
		return nil
	})
}

const caseExternalLinkColumns = `id, workspace_id, case_id, provider, external_id, external_url, title, status, metadata_json, created_by, created_at, updated_at`

func scanCaseExternalLink(row rowScanner) (models.CaseExternalLink, error) {
	var link models.CaseExternalLink
	var metadataJSON string
	err := row.Scan(
		&link.ID, &link.WorkspaceID, &link.CaseID, &link.Provider, &link.ExternalID,
		&link.ExternalURL, &link.Title, &link.Status, &metadataJSON, &link.CreatedBy,
		&link.CreatedAt, &link.UpdatedAt,
	)
	if err != nil {
		return link, err
	}
	link.Metadata = decodeStringMap(metadataJSON)
	if len(link.Metadata) == 0 {
		link.Metadata = nil
	}
	link.CreatedAt = pgTime(link.CreatedAt)
	link.UpdatedAt = pgTime(link.UpdatedAt)
	return link, nil
}

func (s *PostgresStore) CreateCaseExternalLink(ctx context.Context, link models.CaseExternalLink) error {
	if strings.TrimSpace(link.WorkspaceID) == "" || strings.TrimSpace(link.CaseID) == "" {
		return fmt.Errorf("case external link: workspace_id and case_id are required")
	}
	if link.ID == "" {
		link.ID = id.New("clk")
	}
	now := time.Now().UTC()
	if link.CreatedAt.IsZero() {
		link.CreatedAt = now
	}
	if link.UpdatedAt.IsZero() {
		link.UpdatedAt = link.CreatedAt
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM cases WHERE workspace_id = $1 AND id = $2`,
			link.WorkspaceID, link.CaseID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return SanitizeError(err)
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO case_external_links(`+caseExternalLinkColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			link.ID, link.WorkspaceID, link.CaseID, link.Provider, link.ExternalID, link.ExternalURL,
			link.Title, link.Status, encodeStringMap(link.Metadata), link.CreatedBy,
			pgTime(link.CreatedAt), pgTime(link.UpdatedAt))
		return mapConflict(err)
	})
}

func (s *PostgresStore) GetCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) (*models.CaseExternalLink, error) {
	link, err := scanCaseExternalLink(s.db.QueryRowContext(ctx,
		`SELECT `+caseExternalLinkColumns+` FROM case_external_links WHERE workspace_id = $1 AND case_id = $2 AND id = $3`,
		workspaceID, caseID, linkID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &link, nil
}

func (s *PostgresStore) ListCaseExternalLinks(ctx context.Context, workspaceID, caseID string) ([]models.CaseExternalLink, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+caseExternalLinkColumns+` FROM case_external_links WHERE workspace_id = $1 AND case_id = $2 ORDER BY created_at ASC, id ASC`,
		workspaceID, caseID)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()

	out := []models.CaseExternalLink{}
	for rows.Next() {
		link, err := scanCaseExternalLink(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, link)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) DeleteCaseExternalLink(ctx context.Context, workspaceID, caseID, linkID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM case_external_links WHERE workspace_id = $1 AND case_id = $2 AND id = $3`,
		workspaceID, caseID, linkID)
	return notFoundIfEmpty(res, err)
}

const maxK8sScanHistory = 200

func k8sScanListLimit(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, maxK8sScanHistory)
}

func checkK8sScanJSON(parts ...json.RawMessage) error {
	remaining := store.MaxK8sOCIJSONBytes
	for _, part := range parts {
		remaining -= len(part)
		if remaining < 0 {
			return store.ErrK8sOCITooLarge
		}
		if !json.Valid(part) {
			return errors.New("invalid scan JSON")
		}
	}
	return nil
}

func checkK8sScanScope(workspaceID string, fields ...string) error {
	if strings.TrimSpace(workspaceID) == "" {
		return errors.New("workspace_id is required")
	}
	for _, field := range fields {
		if strings.TrimSpace(field) == "" || len(field) > 4096 {
			return errors.New("invalid cluster name or image digest")
		}
	}
	return nil
}

func (s *PostgresStore) SaveK8sPostureSnapshot(ctx context.Context, rec store.K8sPostureSnapshot) error {
	rec.ClusterName = strings.TrimSpace(rec.ClusterName)
	if err := checkK8sScanScope(rec.WorkspaceID, rec.ClusterName); err != nil {
		return err
	}
	if len(rec.CloudProvider) > 4096 {
		return store.ErrK8sOCITooLarge
	}
	if len(rec.PostureJSON) == 0 {
		rec.PostureJSON = []byte("null")
	}
	if len(rec.AuditJSON) == 0 {
		rec.AuditJSON = []byte("null")
	}
	if len(rec.AttackPathsJSON) == 0 {
		rec.AttackPathsJSON = []byte("[]")
	}
	if len(rec.WarningsJSON) == 0 {
		rec.WarningsJSON = []byte("[]")
	}
	if err := checkK8sScanJSON(rec.PostureJSON, rec.AuditJSON, rec.AttackPathsJSON, rec.WarningsJSON); err != nil {
		return err
	}
	rec.CreatedAt = time.Now().UTC()
	if rec.EvaluatedAt.IsZero() {
		rec.EvaluatedAt = rec.CreatedAt
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO k8s_posture_snapshots (
			workspace_id, cluster_name, cloud_provider, complete, posture_score, posture_findings_count,
			audit_findings_count, attack_paths_count, posture_json, audit_json, attack_paths_json,
			warnings_json, evaluated_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			rec.WorkspaceID, rec.ClusterName, rec.CloudProvider, rec.Complete, rec.PostureScore, rec.PostureFindingsCount,
			rec.AuditFindingsCount, rec.AttackPathsCount, []byte(rec.PostureJSON), []byte(rec.AuditJSON), []byte(rec.AttackPathsJSON),
			[]byte(rec.WarningsJSON), pgTime(rec.EvaluatedAt), pgTime(rec.CreatedAt))
		if err != nil {
			return SanitizeError(err)
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM k8s_posture_snapshots WHERE workspace_id = $1 AND cluster_name = $2
			AND id IN (SELECT id FROM k8s_posture_snapshots WHERE workspace_id = $1 AND cluster_name = $2
				ORDER BY evaluated_at DESC, id DESC OFFSET $3)`,
			rec.WorkspaceID, rec.ClusterName, maxK8sScanHistory)
		return SanitizeError(err)
	})
}

const k8sSummaryColumns = `id, workspace_id, cluster_name, cloud_provider, complete, posture_score,
	posture_findings_count, audit_findings_count, attack_paths_count, evaluated_at, created_at`

const latestK8sClusterRows = ` FROM k8s_posture_snapshots AS snap
	WHERE snap.workspace_id = $1 AND snap.id = (SELECT id FROM k8s_posture_snapshots
		WHERE workspace_id = $2 AND cluster_name = snap.cluster_name ORDER BY evaluated_at DESC, id DESC LIMIT 1)
	ORDER BY snap.evaluated_at DESC, snap.id DESC`

func scanK8sPostureRows(rows *sql.Rows) ([]store.K8sPostureSnapshot, error) {
	defer rows.Close()
	out := make([]store.K8sPostureSnapshot, 0)
	for rows.Next() {
		var rec store.K8sPostureSnapshot
		if err := rows.Scan(&rec.ID, &rec.WorkspaceID, &rec.ClusterName, &rec.CloudProvider, &rec.Complete, &rec.PostureScore,
			&rec.PostureFindingsCount, &rec.AuditFindingsCount, &rec.AttackPathsCount, &rec.EvaluatedAt, &rec.CreatedAt,
			(*[]byte)(&rec.PostureJSON), (*[]byte)(&rec.AuditJSON), (*[]byte)(&rec.AttackPathsJSON), (*[]byte)(&rec.WarningsJSON)); err != nil {
			return nil, SanitizeError(err)
		}
		rec.EvaluatedAt = pgTime(rec.EvaluatedAt)
		rec.CreatedAt = pgTime(rec.CreatedAt)
		out = append(out, rec)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) ListK8sClusters(ctx context.Context, workspaceID string, limit int) ([]store.K8sPostureSnapshot, error) {
	if err := checkK8sScanScope(workspaceID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+k8sSummaryColumns+`, NULL::bytea, NULL::bytea, NULL::bytea, NULL::bytea`+latestK8sClusterRows+` LIMIT $3`,
		workspaceID, workspaceID, k8sScanListLimit(limit))
	if err != nil {
		return nil, SanitizeError(err)
	}
	return scanK8sPostureRows(rows)
}

// Stream one cluster at a time so projection and severity filtering precede the result limit.
func (s *PostgresStore) VisitLatestK8sAttackPaths(ctx context.Context, workspaceID string, visit func(json.RawMessage) (bool, error)) error {
	if err := checkK8sScanScope(workspaceID); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT attack_paths_json`+latestK8sClusterRows, workspaceID, workspaceID)
	if err != nil {
		return SanitizeError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var paths []byte
		if err := rows.Scan(&paths); err != nil {
			return SanitizeError(err)
		}
		more, err := visit(paths)
		if err != nil || !more {
			return err
		}
	}
	return SanitizeError(rows.Err())
}

func (s *PostgresStore) ListK8sPostureSnapshots(ctx context.Context, workspaceID, clusterName string, limit int) ([]store.K8sPostureSnapshot, error) {
	if err := checkK8sScanScope(workspaceID, clusterName); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+k8sSummaryColumns+`, posture_json, audit_json, attack_paths_json, warnings_json
		FROM k8s_posture_snapshots WHERE workspace_id = $1 AND cluster_name = $2
		ORDER BY evaluated_at DESC, id DESC LIMIT $3`, workspaceID, strings.TrimSpace(clusterName), k8sScanListLimit(limit))
	if err != nil {
		return nil, SanitizeError(err)
	}
	return scanK8sPostureRows(rows)
}

func (s *PostgresStore) GetLatestK8sPostureSnapshot(ctx context.Context, workspaceID, clusterName string) (*store.K8sPostureSnapshot, error) {
	records, err := s.ListK8sPostureSnapshots(ctx, workspaceID, clusterName, 1)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, store.ErrNotFound
	}
	return &records[0], nil
}

const ociScanColumns = `workspace_id, image_digest, platform, registry, repository, image_ref, complete, total_packages,
	total_vulns, critical_vulns, high_vulns, medium_vulns, low_vulns, vex_suppressed, scanned_at, updated_at`

func (s *PostgresStore) UpsertOCIScanMetadata(ctx context.Context, rec store.OCIScanMetadata) error {
	rec.ImageDigest = strings.ToLower(strings.TrimSpace(rec.ImageDigest))
	rec.Platform = strings.ToLower(strings.TrimSpace(rec.Platform))
	if err := checkK8sScanScope(rec.WorkspaceID, rec.ImageDigest); err != nil {
		return err
	}
	if len(rec.Platform) > 256 || len(rec.Registry) > 4096 || len(rec.Repository) > 4096 || len(rec.ImageRef) > 8192 {
		return store.ErrK8sOCITooLarge
	}
	if err := checkK8sScanJSON(rec.ReportJSON); err != nil {
		return err
	}
	rec.UpdatedAt = time.Now().UTC()
	if rec.ScannedAt.IsZero() {
		rec.ScannedAt = rec.UpdatedAt
	}
	return s.withTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO oci_digest_scans (`+ociScanColumns+`, report_json)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			ON CONFLICT (workspace_id, image_digest, platform) DO UPDATE SET
				registry = excluded.registry, repository = excluded.repository, image_ref = excluded.image_ref,
				complete = excluded.complete, total_packages = excluded.total_packages, total_vulns = excluded.total_vulns,
				critical_vulns = excluded.critical_vulns, high_vulns = excluded.high_vulns, medium_vulns = excluded.medium_vulns,
				low_vulns = excluded.low_vulns, vex_suppressed = excluded.vex_suppressed, report_json = excluded.report_json,
				scanned_at = excluded.scanned_at, updated_at = excluded.updated_at
			WHERE excluded.scanned_at >= oci_digest_scans.scanned_at`,
			rec.WorkspaceID, rec.ImageDigest, rec.Platform, rec.Registry, rec.Repository, rec.ImageRef, rec.Complete, rec.TotalPackages,
			rec.TotalVulns, rec.CriticalVulns, rec.HighVulns, rec.MediumVulns, rec.LowVulns, rec.VEXSuppressed,
			pgTime(rec.ScannedAt), pgTime(rec.UpdatedAt), []byte(rec.ReportJSON))
		return SanitizeError(err)
	})
}

func scanOCIScanRecord(row rowScanner) (store.OCIScanMetadata, error) {
	var rec store.OCIScanMetadata
	err := row.Scan(&rec.WorkspaceID, &rec.ImageDigest, &rec.Platform, &rec.Registry, &rec.Repository, &rec.ImageRef,
		&rec.Complete, &rec.TotalPackages, &rec.TotalVulns, &rec.CriticalVulns, &rec.HighVulns, &rec.MediumVulns,
		&rec.LowVulns, &rec.VEXSuppressed, &rec.ScannedAt, &rec.UpdatedAt, (*[]byte)(&rec.ReportJSON))
	rec.ScannedAt = pgTime(rec.ScannedAt)
	rec.UpdatedAt = pgTime(rec.UpdatedAt)
	return rec, err
}

func (s *PostgresStore) ListOCIScanMetadata(ctx context.Context, workspaceID string, f store.OCIScanFilter) ([]store.OCIScanMetadata, error) {
	if err := checkK8sScanScope(workspaceID); err != nil {
		return nil, err
	}
	query := `SELECT ` + ociScanColumns + `, NULL::bytea FROM oci_digest_scans WHERE workspace_id = $1`
	args := []any{workspaceID}
	for _, filter := range []struct{ column, value string }{
		{"registry", f.Registry}, {"repository", f.Repository}, {"image_digest", strings.ToLower(f.Digest)},
		{"platform", strings.ToLower(f.Platform)}, {"image_ref", f.ImageRef},
	} {
		if v := strings.TrimSpace(filter.value); v != "" {
			args = append(args, v)
			query += " AND " + filter.column + " = $" + fmt.Sprint(len(args))
		}
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		args = append(args, "%"+escaped+"%")
		p := "$" + fmt.Sprint(len(args))
		query += ` AND (image_ref ILIKE ` + p + ` ESCAPE '\' OR repository ILIKE ` + p + ` ESCAPE '\' OR registry ILIKE ` + p + ` ESCAPE '\' OR image_digest ILIKE ` + p + ` ESCAPE '\' OR platform ILIKE ` + p + ` ESCAPE '\')`
	}
	args = append(args, k8sScanListLimit(f.Limit))
	query += ` ORDER BY scanned_at DESC, updated_at DESC, image_digest, platform LIMIT $` + fmt.Sprint(len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := make([]store.OCIScanMetadata, 0)
	for rows.Next() {
		rec, err := scanOCIScanRecord(rows)
		if err != nil {
			return nil, SanitizeError(err)
		}
		out = append(out, rec)
	}
	return out, SanitizeError(rows.Err())
}

func (s *PostgresStore) GetOCIScanMetadata(ctx context.Context, workspaceID, digest, platform string) (*store.OCIScanMetadata, error) {
	if err := checkK8sScanScope(workspaceID, digest); err != nil {
		return nil, err
	}
	digest = strings.ToLower(strings.TrimSpace(digest))
	platform = strings.ToLower(strings.TrimSpace(platform))
	rec, err := scanOCIScanRecord(s.db.QueryRowContext(ctx, `SELECT `+ociScanColumns+`, report_json FROM oci_digest_scans
		WHERE workspace_id = $1 AND image_digest = $2 AND ($3 = '' OR platform = $3)
		ORDER BY scanned_at DESC, updated_at DESC, platform LIMIT 1`, workspaceID, digest, platform))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &rec, nil
}

func (s *PostgresStore) GetOCIScanMetadataByRef(ctx context.Context, workspaceID, imageRef, digest, platform string) (*store.OCIScanMetadata, error) {
	if err := checkK8sScanScope(workspaceID, imageRef); err != nil {
		return nil, err
	}
	digest = strings.ToLower(strings.TrimSpace(digest))
	platform = strings.ToLower(strings.TrimSpace(platform))
	rec, err := scanOCIScanRecord(s.db.QueryRowContext(ctx, `SELECT `+ociScanColumns+`, report_json FROM oci_digest_scans
		WHERE workspace_id = $1 AND image_ref = $2 AND ($3 = '' OR image_digest = $3) AND ($4 = '' OR platform = $4)
		ORDER BY scanned_at DESC, updated_at DESC, image_digest, platform LIMIT 1`,
		workspaceID, strings.TrimSpace(imageRef), digest, platform))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	return &rec, nil
}
