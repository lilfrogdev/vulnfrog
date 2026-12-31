package sqlite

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

var _ store.WebhookStore = (*SQLiteStore)(nil)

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

func (s *SQLiteStore) UpsertWebhook(ctx context.Context, w models.Webhook) error {
	return s.UpsertWebhookIfAuthorized(ctx, w, true)
}

func (s *SQLiteStore) UpsertWebhookIfAuthorized(ctx context.Context, w models.Webhook, allowTokenWebhook bool) error {
	if w.IncludeMCPToken && !allowTokenWebhook {
		return store.ErrForbidden
	}
	w = normalizeWebhook(w)
	routeJSON, err := encodeWebhookRoute(w)
	if err != nil {
		return err
	}
	hasRouteUpdate := w.RouteOptions.HasUpdate() || w.ClearRouteOptions
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO webhooks(`+webhookColumns+`)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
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
			route_json = CASE WHEN ? = 1 THEN excluded.route_json ELSE webhooks.route_json END,
			delegated_by_user_id = excluded.delegated_by_user_id,
			delegated_by_type = excluded.delegated_by_type,
			delegated_by_key_id = excluded.delegated_by_key_id,
			delegated_perms_json = excluded.delegated_perms_json,
			updated_at = excluded.updated_at
		 WHERE webhooks.workspace_id = excluded.workspace_id
		   AND (? = 1 OR webhooks.include_mcp_token = 0)`,
			w.ID, w.WorkspaceID, w.Name, w.URL, boolInt(w.Enabled), string(w.PayloadFormat),
			w.SigningSecret, encodeStringMap(w.Headers), string(w.MinSeverity), encodeStrings(w.Events),
			w.CooldownMinutes, w.MaxPerHour, w.RepeatMode, boolInt(w.IncludeMCPToken), w.PromptTemplate,
			routeJSON, w.DelegatedByUserID, w.DelegatedByType, w.DelegatedByKeyID, encodeStrings(w.DelegatedPerms),
			formatTime(w.CreatedAt), formatTime(w.UpdatedAt), boolInt(hasRouteUpdate), boolInt(allowTokenWebhook))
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
			err := tx.QueryRowContext(ctx, `SELECT workspace_id, include_mcp_token FROM webhooks WHERE id = ?`, w.ID).Scan(&existingWorkspace, &includeToken)
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrConflict
			}
			if err != nil {
				return err
			}
			if existingWorkspace != w.WorkspaceID {
				return store.ErrConflict
			}
			if includeToken != 0 && !allowTokenWebhook {
				return store.ErrForbidden
			}
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = ? WHERE workspace_id = ? AND wakeup_id = ? AND revoked_at IS NULL`,
			formatTime(w.UpdatedAt), w.WorkspaceID, w.ID); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) GetWebhook(ctx context.Context, workspaceID, webhookID string) (*models.Webhook, error) {
	w, err := scanWebhook(s.reader().QueryRowContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = ? AND id = ?`, workspaceID, webhookID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func (s *SQLiteStore) ListWebhooks(ctx context.Context, workspaceID string) ([]models.Webhook, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = ? ORDER BY name COLLATE NOCASE ASC, created_at ASC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteWebhook(ctx context.Context, workspaceID, webhookID string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM webhooks WHERE workspace_id = ? AND id = ?`, workspaceID, webhookID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = ? WHERE workspace_id = ? AND wakeup_id = ? AND revoked_at IS NULL`,
			formatTime(time.Now().UTC()), workspaceID, webhookID); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) CreateWebhookDelivery(ctx context.Context, d models.WebhookDelivery) error {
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
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.WorkspaceID, d.WebhookID, d.WebhookName, d.EventType, string(d.PayloadFormat),
		d.CaseID, d.HostID, d.Hostname, d.Fingerprint, string(d.Severity), d.Title,
		d.Status, d.HTTPStatus, d.Error, formatTime(d.SentAt.UTC()))
	return mapConflict(err)
}

func (s *SQLiteStore) ListWebhookDeliveries(ctx context.Context, workspaceID, webhookID string, limit int) ([]models.WebhookDelivery, error) {
	if limit <= 0 {
		limit = 100
	}
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(webhookID) != "" {
		rows, err = s.reader().QueryContext(ctx,
			`SELECT `+webhookDeliveryColumns+` FROM webhook_deliveries d
			 LEFT JOIN webhooks w ON w.workspace_id = d.workspace_id AND w.id = d.webhook_id
			 LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id
			 WHERE d.workspace_id = ? AND d.webhook_id = ? ORDER BY d.sent_at DESC, d.id DESC LIMIT ?`,
			workspaceID, webhookID, limit)
	} else {
		rows, err = s.reader().QueryContext(ctx,
			`SELECT `+webhookDeliveryColumns+` FROM webhook_deliveries d
			 LEFT JOIN webhooks w ON w.workspace_id = d.workspace_id AND w.id = d.webhook_id
			 LEFT JOIN hosts h ON h.workspace_id = d.workspace_id AND h.id = d.host_id
			 WHERE d.workspace_id = ? ORDER BY d.sent_at DESC, d.id DESC LIMIT ?`,
			workspaceID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.WebhookDelivery{}
	for rows.Next() {
		d, err := scanWebhookDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetLastWebhookSentAt(ctx context.Context, workspaceID, webhookID, fingerprint string) (*time.Time, error) {
	var sentAt string
	err := s.reader().QueryRowContext(ctx,
		`SELECT sent_at FROM webhook_deliveries WHERE workspace_id = ? AND webhook_id = ? AND fingerprint = ? AND status = 'sent' ORDER BY sent_at DESC LIMIT 1`,
		workspaceID, webhookID, fingerprint).Scan(&sentAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := parseTime(sentAt)
	return &t, nil
}

func (s *SQLiteStore) CountWebhookDeliveriesSince(ctx context.Context, workspaceID, webhookID string, since time.Time) (int, error) {
	var n int
	err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webhook_deliveries WHERE workspace_id = ? AND webhook_id = ? AND status = 'sent' AND sent_at >= ?`,
		workspaceID, webhookID, formatTime(since.UTC())).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// MintWebhookOAuthTokenAtomic re-verifies webhook delegation and inserts the case token in one transaction.
func (s *SQLiteStore) MintWebhookOAuthTokenAtomic(ctx context.Context, params store.WebhookTokenMintParams) error {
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
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		w, err := scanWebhook(tx.QueryRowContext(ctx,
			`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = ? AND id = ?`,
			params.WorkspaceID, params.WebhookID))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: webhook no longer exists", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return err
		}
		if !w.Enabled || !w.IncludeMCPToken {
			return fmt.Errorf("%w: webhook token delegation disabled", store.ErrWebhookDelegationDenied)
		}
		if !w.UpdatedAt.Equal(params.ExpectedUpdatedAt) {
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
		if err := requireActiveCaseForWebhookTx(ctx, tx, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
			return err
		}
		var hostID, caseSeverity string
		if err := tx.QueryRowContext(ctx,
			`SELECT host_id, severity FROM cases WHERE workspace_id = ? AND id = ?`,
			params.WorkspaceID, params.CaseID).Scan(&hostID, &caseSeverity); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
			}
			return err
		}
		var hostExists int
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM hosts WHERE workspace_id = ? AND id = ?)`,
			params.WorkspaceID, hostID).Scan(&hostExists); err != nil {
			return err
		}
		if hostExists == 0 {
			return fmt.Errorf("%w: case host no longer exists", store.ErrWebhookDelegationDenied)
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT f.id, f.severity FROM case_findings cf
		 JOIN findings f ON f.workspace_id = cf.workspace_id AND f.id = cf.finding_id
		 WHERE cf.workspace_id = ? AND cf.case_id = ? AND cf.active = 1 AND f.status = 'open'`,
			params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		triggerOpen, maxRank := false, 0
		for rows.Next() {
			var fid string
			var severity models.Severity
			if err := rows.Scan(&fid, &severity); err != nil {
				rows.Close()
				return err
			}
			triggerOpen = triggerOpen || (params.TriggerFindingID != "" && fid == params.TriggerFindingID)
			maxRank = max(maxRank, models.SeverityRank(severity))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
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
				`SELECT default_alert_severity FROM policies WHERE workspace_id = ?`, params.WorkspaceID).Scan(&policySeverity)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			minSeverity = models.SeverityHigh
			if models.ValidAlertSeverity(models.Severity(policySeverity)) {
				minSeverity = models.Severity(policySeverity)
			}
		}
		if maxRank < models.SeverityRank(minSeverity) {
			return fmt.Errorf("%w: open case severity is below webhook threshold", store.ErrWebhookDelegationDenied)
		}

		bindingHash := store.ComputeWebhookBindingHash(w.WorkspaceID, w.ID, formatTime(w.UpdatedAt),
			strings.TrimSpace(w.URL), w.DelegatedByType, w.DelegatedByUserID, w.DelegatedByKeyID,
			params.CaseID, params.Resource)
		tok.CaseID = params.CaseID
		tok.WakeupID = w.ID
		tok.WakeupUpdatedAt = formatTime(w.UpdatedAt)
		tok.WakeupBindingHash = bindingHash
		tok.Resource = params.Resource
		tok.Permissions = []string{}
		return insertOAuthToken(ctx, tx, tok)
	})
}

func (s *SQLiteStore) RevalidateCaseWebhookToken(ctx context.Context, tok models.OAuthToken, now time.Time) error {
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
	tx, err := s.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	w, err := scanWebhook(tx.QueryRowContext(ctx,
		`SELECT `+webhookColumns+` FROM webhooks WHERE workspace_id = ? AND id = ?`,
		tok.WorkspaceID, tok.WakeupID))
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: webhook no longer exists", store.ErrWebhookDelegationDenied)
	}
	if err != nil {
		return err
	}
	if !w.Enabled || !w.IncludeMCPToken {
		return fmt.Errorf("%w: webhook token delegation disabled", store.ErrWebhookDelegationDenied)
	}
	if tok.WakeupUpdatedAt == "" || tok.WakeupUpdatedAt != formatTime(w.UpdatedAt) {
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
		`SELECT host_id FROM cases WHERE workspace_id = ? AND id = ?`,
		tok.WorkspaceID, tok.CaseID).Scan(&hostID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
		}
		return err
	}
	var hostExists int
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM hosts WHERE workspace_id = ? AND id = ?)`,
		tok.WorkspaceID, hostID).Scan(&hostExists); err != nil {
		return err
	}
	if hostExists == 0 {
		return fmt.Errorf("%w: case host no longer exists", store.ErrWebhookDelegationDenied)
	}
	return nil
}

func requireActiveCaseForWebhookTx(ctx context.Context, q rowQuerier, workspaceID, caseID string, expectedVersion int64) error {
	var version int64
	var closedMs, detachedMs sql.NullInt64
	err := q.QueryRowContext(ctx,
		`SELECT version, closed_ms, detached_ms FROM cases WHERE workspace_id = ? AND id = ?`,
		workspaceID, caseID).Scan(&version, &closedMs, &detachedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrNotFound)
	}
	if err != nil {
		return err
	}
	if closedMs.Valid || detachedMs.Valid {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrCaseDetached)
	}
	if expectedVersion > 0 && version != expectedVersion {
		return fmt.Errorf("%w: %w", store.ErrWebhookDelegationDenied, store.ErrStaleCaseVersion)
	}
	return nil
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
		var expiresAt sql.NullString
		err := q.QueryRowContext(ctx,
			`SELECT scopes_json, expires_at FROM api_keys WHERE workspace_id = ? AND id = ?`,
			w.WorkspaceID, kid).Scan(&scopesJSON, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: delegator api key not found", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return nil, err
		}
		if exp := parseNullTime(expiresAt); exp != nil && !now.Before(*exp) {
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
		err := q.QueryRowContext(ctx, `SELECT 1 FROM workspaces WHERE id = ?`, w.WorkspaceID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: workspace not found", store.ErrWebhookDelegationDenied)
		}
		if err != nil {
			return nil, err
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

func requireWebhookUserQ(ctx context.Context, q rowQuerier, userID string) error {
	var exists int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, userID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: delegator user not found", store.ErrWebhookDelegationDenied)
	}
	return err
}

func webhookMemberPermissionsQ(ctx context.Context, q rowQuerier, workspaceID, userID string) ([]string, error) {
	var permsJSON string
	err := q.QueryRowContext(ctx,
		`SELECT wr.permissions_json FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id WHERE wm.workspace_id = ? AND wm.user_id = ?`,
		workspaceID, userID).Scan(&permsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: delegator is not a workspace member", store.ErrWebhookDelegationDenied)
	}
	if err != nil {
		return nil, err
	}
	return decodeStrings(permsJSON), nil
}

func scanWebhook(row rowScanner) (models.Webhook, error) {
	var w models.Webhook
	var format, headersJSON, severity, eventsJSON, repeatMode, routeJSON, delegatedPerms, createdAt, updatedAt string
	var enabled, includeMCPToken int
	err := row.Scan(
		&w.ID, &w.WorkspaceID, &w.Name, &w.URL, &enabled, &format,
		&w.SigningSecret, &headersJSON, &severity, &eventsJSON,
		&w.CooldownMinutes, &w.MaxPerHour, &repeatMode, &includeMCPToken, &w.PromptTemplate,
		&routeJSON, &w.DelegatedByUserID, &w.DelegatedByType, &w.DelegatedByKeyID, &delegatedPerms,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return w, err
	}
	w.Enabled = enabled != 0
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
	w.IncludeMCPToken = includeMCPToken != 0
	if err := decodeWebhookRoute(routeJSON, &w); err != nil {
		return w, err
	}
	w.DelegatedPerms = decodeStrings(delegatedPerms)
	w.CreatedAt = parseTime(createdAt)
	w.UpdatedAt = parseTime(updatedAt)
	return w, nil
}

func scanWebhookDelivery(row rowScanner) (models.WebhookDelivery, error) {
	var d models.WebhookDelivery
	var webhookNameFallback, format, hostnameFallback, severity, sentAt string
	err := row.Scan(
		&d.ID, &d.WorkspaceID, &d.WebhookID, &d.WebhookName, &webhookNameFallback,
		&d.EventType, &format, &d.CaseID, &d.HostID, &d.Hostname, &hostnameFallback,
		&d.Fingerprint, &severity, &d.Title, &d.Status, &d.HTTPStatus, &d.Error, &sentAt,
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
	d.SentAt = parseTime(sentAt)
	return d, nil
}
