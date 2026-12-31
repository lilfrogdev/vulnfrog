package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

const workspaceRoleColumns = `id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at`

const workspaceMemberColumns = `wm.workspace_id, wm.user_id, u.email, wm.role_id, wr.name, wr.permissions_json, wm.created_at`

const workspaceInviteColumns = `i.id, i.workspace_id, i.email, i.role_id, wr.name, i.token_hash, i.token_prefix, i.invited_by, i.expires_at, i.accepted_at, i.accepted_by, i.created_at`

func seedSystemRolesTx(ctx context.Context, tx sqlExecutor, workspaceID string, now time.Time) error {
	for _, spec := range models.SystemRoleSpecs() {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			id.New("rol"), workspaceID, spec.Name, spec.Description, encodeStrings(spec.Permissions), 1, formatTime(now), formatTime(now)); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) EnsureSystemRoles(ctx context.Context, workspaceID string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		if err := seedSystemRolesTx(ctx, tx, workspaceID, time.Now().UTC()); err != nil {
			return err
		}
		return nil
	})
}

// BootstrapInitialAdmin creates the first workspace admin, roles, and owner membership atomically.
func (s *SQLiteStore) BootstrapInitialAdmin(ctx context.Context, workspaceID string, user models.User) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		var workspaceExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&workspaceExists); err != nil {
			return err
		}
		if workspaceExists == 0 {
			return store.ErrNotFound
		}

		var existingUsers int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE workspace_id = ?`, workspaceID).Scan(&existingUsers); err != nil {
			return err
		}
		if existingUsers > 0 {
			return store.ErrAlreadyInitialized
		}

		now := time.Now().UTC()
		if user.ID == "" {
			user.ID = id.New("usr")
		}
		user.WorkspaceID = workspaceID
		if user.AuthProvider == "" {
			user.AuthProvider = "local"
		}
		if user.CreatedAt.IsZero() {
			user.CreatedAt = now
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, formatTime(user.CreatedAt)); err != nil {
			return mapConflict(err)
		}

		if err := seedSystemRolesTx(ctx, tx, workspaceID, now); err != nil {
			return err
		}

		var ownerRoleID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM workspace_roles WHERE workspace_id = ? AND lower(name) = lower(?) AND is_system = 1 LIMIT 1`,
			workspaceID, models.SystemRoleOwner).Scan(&ownerRoleID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("bootstrap: built-in owner role missing")
		}
		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
			workspaceID, user.ID, ownerRoleID, formatTime(now)); err != nil {
			return mapConflict(err)
		}
		return nil
	})
}

// ReconcileOIDCUser links or provisions an OIDC identity and reconciles its membership atomically.
func (s *SQLiteStore) ReconcileOIDCUser(ctx context.Context, params store.OIDCReconcileParams) (*store.OIDCReconcileResult, error) {
	params.Issuer = strings.TrimRight(strings.TrimSpace(params.Issuer), "/")
	params.Subject = strings.TrimSpace(params.Subject)
	params.Email = strings.ToLower(strings.TrimSpace(params.Email))
	if params.Issuer == "" || params.Subject == "" || params.Email == "" {
		return nil, fmt.Errorf("oidc reconcile: issuer, subject, and email are required")
	}
	roleName := strings.ToLower(strings.TrimSpace(params.RoleName))
	switch roleName {
	case models.SystemRoleAdmin, models.SystemRoleMember, models.SystemRoleViewer:
	default:
		return nil, fmt.Errorf("oidc reconcile: role %q is not assignable", params.RoleName)
	}

	now := params.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return withImmediateResult(ctx, s, func(tx *sql.Conn) (*store.OIDCReconcileResult, error) {
		var workspaceExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, params.WorkspaceID).Scan(&workspaceExists); err != nil {
			return nil, err
		}
		if workspaceExists == 0 {
			return nil, store.ErrNotFound
		}

		if err := seedSystemRolesTx(ctx, tx, params.WorkspaceID, now); err != nil {
			return nil, err
		}
		if denied, err := isSCIMDeniedQ(ctx, tx, params.WorkspaceID, "", params.Email); err != nil {
			return nil, err
		} else if denied {
			return nil, scimAccessDeniedError()
		}

		var systemRoleID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM workspace_roles WHERE workspace_id = ? AND lower(name) = lower(?) AND is_system = 1 LIMIT 1`,
			params.WorkspaceID, roleName).Scan(&systemRoleID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("oidc reconcile: built-in role %q is missing", roleName)
		}
		if err != nil {
			return nil, err
		}

		user, err := scanUserRow(tx.QueryRowContext(ctx,
			`SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at
		 FROM users WHERE oidc_issuer = ? AND oidc_subject = ?`, params.Issuer, params.Subject))
		if errors.Is(err, sql.ErrNoRows) {
			user, err = nil, nil
		}
		if err != nil {
			return nil, err
		}

		if user == nil && params.EmailVerified {
			existing, lookupErr := scanUserRow(tx.QueryRowContext(ctx,
				`SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at
			 FROM users WHERE lower(email) = lower(?) ORDER BY created_at ASC LIMIT 1`, params.Email))
			if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
				return nil, lookupErr
			}
			if lookupErr == nil {
				if existing.OIDCSubject != "" && (existing.OIDCIssuer != params.Issuer || existing.OIDCSubject != params.Subject) {
					return nil, store.ErrOIDCIdentityConflict
				}
				res, linkErr := tx.ExecContext(ctx,
					`UPDATE users SET oidc_issuer = ?, oidc_subject = ? WHERE id = ? AND (oidc_subject = '' OR (oidc_issuer = ? AND oidc_subject = ?))`,
					params.Issuer, params.Subject, existing.ID, params.Issuer, params.Subject)
				if linkErr != nil {
					return nil, linkErr
				}
				linked, linkErr := res.RowsAffected()
				if linkErr != nil {
					return nil, linkErr
				}
				if linked == 0 {
					return nil, store.ErrOIDCIdentityConflict
				}
				existing.OIDCIssuer = params.Issuer
				existing.OIDCSubject = params.Subject
				user = existing
			}
		}
		if user != nil {
			if denied, err := isSCIMDeniedQ(ctx, tx, params.WorkspaceID, user.ID, user.Email); err != nil {
				return nil, err
			} else if denied {
				return nil, scimAccessDeniedError()
			}
		}

		provisioned := false
		if user == nil {
			if !params.AutoProvision {
				return nil, store.ErrOIDCUserNotProvisioned
			}
			newUserID := params.NewUserID
			if newUserID == "" {
				newUserID = id.New("usr")
			}
			newUser := models.User{
				ID:           newUserID,
				WorkspaceID:  params.WorkspaceID,
				Email:        params.Email,
				Role:         roleName,
				AuthProvider: "oidc",
				OIDCIssuer:   params.Issuer,
				OIDCSubject:  params.Subject,
				CreatedAt:    now,
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				newUser.ID, newUser.WorkspaceID, newUser.Email, "", newUser.Role, newUser.AuthProvider, newUser.OIDCIssuer, newUser.OIDCSubject, formatTime(newUser.CreatedAt)); err != nil {
				return nil, mapConflict(err)
			}
			user = &newUser
			provisioned = true
		}

		var existingRoleName string
		var existingIsSystem int
		err = tx.QueryRowContext(ctx,
			`SELECT wr.name, wr.is_system FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, params.WorkspaceID, user.ID).Scan(&existingRoleName, &existingIsSystem)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		effectiveRoleID := systemRoleID
		mappedRole, mappedCount, err := scimMappedRoleForUserQ(ctx, tx, params.WorkspaceID, user.ID)
		if err != nil {
			return nil, err
		}
		if mappedCount > 0 && mappedRole != nil && !mappedRole.IsOwner {
			effectiveRoleID = mappedRole.ID
		}
		if !(existingIsSystem == 1 && strings.EqualFold(existingRoleName, models.SystemRoleOwner)) {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
			 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
				params.WorkspaceID, user.ID, effectiveRoleID, formatTime(now)); err != nil {
				return nil, mapConflict(err)
			}
		}

		user.WorkspaceID = params.WorkspaceID
		return &store.OIDCReconcileResult{User: *user, Provisioned: provisioned}, nil
	})
}

func scanUserRow(row rowScanner) (*models.User, error) {
	var u models.User
	var createdAt string
	if err := row.Scan(&u.ID, &u.WorkspaceID, &u.Email, &u.PasswordHash, &u.Role, &u.AuthProvider, &u.OIDCIssuer, &u.OIDCSubject, &createdAt); err != nil {
		return nil, err
	}
	u.CreatedAt = parseTime(createdAt)
	return &u, nil
}

func (s *SQLiteStore) ListWorkspaces(ctx context.Context) ([]models.Workspace, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT id, name, created_at FROM workspaces ORDER BY created_at ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.Workspace{}
	for rows.Next() {
		var ws models.Workspace
		var createdAt string
		if err := rows.Scan(&ws.ID, &ws.Name, &createdAt); err != nil {
			return nil, err
		}
		ws.CreatedAt = parseTime(createdAt)
		out = append(out, ws)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error) {
	var ws models.Workspace
	var createdAt string
	err := s.reader().QueryRowContext(ctx,
		`SELECT id, name, created_at FROM workspaces WHERE lower(name) = lower(?) LIMIT 1`, name).
		Scan(&ws.ID, &ws.Name, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ws.CreatedAt = parseTime(createdAt)
	return &ws, nil
}

func (s *SQLiteStore) CountWorkspaces(ctx context.Context) (int, error) {
	var n int
	err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&n)
	return n, err
}

func deleteWorkspaceMutationsConn(ctx context.Context, conn *sql.Conn, workspaceID string) error {
	if _, err := conn.ExecContext(ctx,
		`UPDATE users
		 SET workspace_id = (
			SELECT wm.workspace_id FROM workspace_members wm
			WHERE wm.user_id = users.id AND wm.workspace_id <> ?
			ORDER BY wm.created_at ASC LIMIT 1
		 )
		 WHERE users.workspace_id = ?
		   AND EXISTS (
			SELECT 1 FROM workspace_members wm
			WHERE wm.user_id = users.id AND wm.workspace_id <> ?
		 )`, workspaceID, workspaceID, workspaceID); err != nil {
		return err
	}

	for _, table := range []string{"workspace_invites", "workspace_members", "oauth_auth_codes", "oauth_device_codes", "oauth_tokens"} {
		if _, err := conn.ExecContext(ctx, `DELETE FROM `+table+` WHERE workspace_id = ?`, workspaceID); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_roles WHERE workspace_id = ?`, workspaceID); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `INSERT OR IGNORE INTO governance_chain_dead_letters(workspace_id, event_id, seq, event_time_ms, reason, recorded_at)
		SELECT gc.workspace_id, gc.event_id, gc.seq, gc.event_time_ms, 'workspace deleted before delivery', ?
		FROM governance_chain gc
		JOIN delivery_outbox o ON o.workspace_id = gc.workspace_id AND o.kind = 'audit' AND o.dedupe_key = ('audit:' || gc.event_id)
		WHERE gc.workspace_id = ? AND o.status IN ('pending', 'leased', 'dead_letter')`,
		formatTime(time.Now().UTC()), workspaceID); err != nil {
		return err
	}
	_, err := conn.ExecContext(ctx, `DELETE FROM workspaces WHERE id = ?`, workspaceID)
	return err
}

func (s *SQLiteStore) DeleteWorkspace(ctx context.Context, workspaceID string) error {
	defer s.invalidateSuppressionExpiry(workspaceID)
	return s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(workspaceID)
		var exists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return store.ErrNotFound
		}
		var total int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&total); err != nil {
			return err
		}
		if total <= 1 {
			return store.ErrLastWorkspace
		}
		return deleteWorkspaceMutationsConn(ctx, conn, workspaceID)
	})
}

func (s *SQLiteStore) DeleteWorkspaceWithAudit(ctx context.Context, workspaceID string, auditParams store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.GovernanceAuditAppendResult
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(workspaceID)
		var exists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return store.ErrNotFound
		}
		var total int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces`).Scan(&total); err != nil {
			return err
		}
		if total <= 1 {
			return store.ErrLastWorkspace
		}
		if auditParams.WorkspaceID == "" || auditParams.WorkspaceID == workspaceID {
			return store.ErrAuditWorkspaceNotFound
		}
		var auditExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, auditParams.WorkspaceID).Scan(&auditExists); err != nil {
			return err
		}
		if auditExists == 0 {
			return store.ErrAuditWorkspaceNotFound
		}
		if err := deleteWorkspaceMutationsConn(ctx, conn, workspaceID); err != nil {
			return err
		}
		res, err := appendGovernanceAuditConn(ctx, conn, auditParams)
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

type caseDetachConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const deleteDetachedCaseWakeupRangeSQL = `DELETE FROM delivery_outbox
 WHERE workspace_id = ? AND kind = ? AND dedupe_key >= ? AND dedupe_key < ? AND status IN ('pending','retry','leased')`

func deleteDetachedCaseOutboxExactKeys(ctx context.Context, conn caseDetachConn, workspaceID, kind string, keys []string) error {
	for _, chunk := range sqlutil.ChunkStrings(keys, batchLoadChunkSize) {
		args := make([]any, 0, len(chunk)+2)
		args = append(args, workspaceID, kind)
		for _, key := range chunk {
			args = append(args, key)
		}
		query := `DELETE FROM delivery_outbox
 WHERE workspace_id = ? AND kind = ? AND status IN ('pending','retry','leased') AND dedupe_key IN (` + sqlutil.InPlaceholders(len(chunk)) + `)`
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			return err
		}
	}
	return nil
}

func detachHostCasesConn(ctx context.Context, conn caseDetachConn, workspaceID, hostID string, now time.Time) error {
	now = now.UTC()
	nowMs := now.UnixMilli()
	detachedAt := formatTime(now)

	type sourceCase struct {
		id            string
		deliveryState string
	}
	caseRows, err := conn.QueryContext(ctx,
		`SELECT id, delivery_state_json FROM cases WHERE workspace_id = ? AND host_id = ? ORDER BY id ASC`, workspaceID, hostID)
	if err != nil {
		return err
	}
	var sourceCases []sourceCase
	for caseRows.Next() {
		var sc sourceCase
		if err := caseRows.Scan(&sc.id, &sc.deliveryState); err != nil {
			caseRows.Close()
			return err
		}
		sourceCases = append(sourceCases, sc)
	}
	caseRows.Close()
	if err := caseRows.Err(); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx,
		`UPDATE cases SET detached_ms = ?, updated_ms = ?, version = version + 1
		 WHERE workspace_id = ? AND host_id = ? AND detached_ms IS NULL`,
		nowMs, nowMs, workspaceID, hostID); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`UPDATE case_findings SET active = 0
		 WHERE workspace_id = ? AND case_id IN (SELECT id FROM cases WHERE workspace_id = ? AND host_id = ?)`,
		workspaceID, workspaceID, hostID); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx,
		`UPDATE oauth_tokens SET revoked_at = ?
		 WHERE workspace_id = ? AND revoked_at IS NULL
		   AND case_id IN (SELECT id FROM cases WHERE workspace_id = ? AND host_id = ?)`,
		detachedAt, workspaceID, workspaceID, hostID); err != nil {
		return err
	}
	wakeupExactKeys := make([]string, 0, len(sourceCases))
	openedExactKeys := make([]string, 0, len(sourceCases))
	for _, sc := range sourceCases {
		wakeupExactKeys = append(wakeupExactKeys, "case_wakeup:"+sc.id)
		openedExactKeys = append(openedExactKeys, "case_opened:"+sc.id)
	}
	if err := deleteDetachedCaseOutboxExactKeys(ctx, conn, workspaceID, models.DeliveryKindCaseWakeup, wakeupExactKeys); err != nil {
		return err
	}
	if err := deleteDetachedCaseOutboxExactKeys(ctx, conn, workspaceID, models.DeliveryKindCaseOpened, openedExactKeys); err != nil {
		return err
	}
	for _, sc := range sourceCases {
		if _, err := conn.ExecContext(ctx, deleteDetachedCaseWakeupRangeSQL,
			workspaceID, models.DeliveryKindCaseWakeup, "case_wakeup:"+sc.id+":", "case_wakeup:"+sc.id+";"); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, deleteDetachedCaseWakeupRangeSQL,
			workspaceID, models.DeliveryKindCaseOpened, "case_opened:"+sc.id+":", "case_opened:"+sc.id+";"); err != nil {
			return err
		}
	}

	type pendingAlertResolve struct {
		channel string
		state   models.CaseChannelDeliveryState
	}
	channelTypes := make(map[string]string)
	for _, sc := range sourceCases {
		var states map[string]models.CaseChannelDeliveryState
		if sc.deliveryState != "" && sc.deliveryState != "{}" {
			if err := json.Unmarshal([]byte(sc.deliveryState), &states); err != nil {
				continue
			}
		}
		if len(states) == 0 {
			continue
		}
		channels := make([]string, 0, len(states))
		for ch := range states {
			channels = append(channels, ch)
		}
		sort.Strings(channels)
		var resolves []pendingAlertResolve
		changed := false
		for _, ch := range channels {
			st := states[ch]
			if st.Resolved {
				continue
			}
			inFlight := st.DesiredAction == "trigger" || st.DesiredAction == "acknowledge" || st.DesiredAction == "resolve"
			if !st.Triggered && !st.TriggerAttempted && !inFlight {
				continue
			}
			st.DesiredAction = "resolve"
			st.LastActionAtMs = nowMs
			states[ch] = st
			changed = true
			if st.Triggered || st.TriggerAttempted {
				resolves = append(resolves, pendingAlertResolve{channel: ch, state: st})
			}
		}
		if changed {
			raw, err := json.Marshal(states)
			if err != nil {
				return err
			}
			if len(raw) > models.MaxCaseDeliveryStateJSONBytes {
				return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET delivery_state_json = ? WHERE workspace_id = ? AND id = ?`,
				string(raw), workspaceID, sc.id); err != nil {
				return err
			}
		}
		for _, resolve := range resolves {
			ch, st := resolve.channel, resolve.state
			channelType, cached := channelTypes[ch]
			if !cached {
				var lookedUp string
				if err := conn.QueryRowContext(ctx, `SELECT channel_type FROM alert_channels WHERE workspace_id = ? AND id = ?`, workspaceID, ch).Scan(&lookedUp); err == nil && lookedUp != "" {
					channelType = lookedUp
					channelTypes[ch] = channelType
				} else {
					channelType = string(models.AlertChannelPagerDuty)
				}
			}
			payload := map[string]any{
				"case_id":        sc.id,
				"workspace_id":   workspaceID,
				"host_id":        hostID,
				"channel_id":     ch,
				"channel_type":   channelType,
				"action":         "resolve",
				"desired_action": "resolve",
				"dedup_key":      st.DedupKey,
				"detached_at_ms": nowMs,
			}
			dedupe := fmt.Sprintf("case_alert:resolve:%s:%s:%d", sc.id, ch, nowMs)
			item := models.DeliveryOutboxItem{
				WorkspaceID:   workspaceID,
				Kind:          models.DeliveryKindCaseAlert,
				DedupeKey:     dedupe,
				PayloadJSON:   encodeAnyMap(payload),
				Status:        models.DeliveryStatusPending,
				MaxAttempts:   5,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if err := insertOutboxTx(ctx, conn, item, workspaceID, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *SQLiteStore) MoveHost(ctx context.Context, fromWorkspaceID, toWorkspaceID, hostID string) error {
	err := s.withRiskAcceptanceTx(ctx, func(conn *sql.Conn, invalidate func(...string)) error {
		invalidate(fromWorkspaceID, toWorkspaceID)
		var oldRev int64
		var prevHash, prevExpRaw sql.NullString
		if err := conn.QueryRowContext(ctx,
			`SELECT revision, previous_agent_token_hash, previous_agent_token_expires_at FROM hosts WHERE workspace_id = ? AND id = ?`,
			fromWorkspaceID, hostID).Scan(&oldRev, &prevHash, &prevExpRaw); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrNotFound
			}
			return err
		}

		var targetExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, toWorkspaceID).Scan(&targetExists); err != nil {
			return err
		}
		if targetExists == 0 {
			return store.ErrNotFound
		}

		if fromWorkspaceID == toWorkspaceID {
			return nil
		}

		now := time.Now().UTC()
		prevExp := parseNullTime(prevExpRaw)
		if prevHash.Valid && prevExp != nil && now.Before(*prevExp) {
			return store.ErrHostTokenOverlapActive
		}
		movedAt := formatTime(now)
		if err := detachHostCasesConn(ctx, conn, fromWorkspaceID, hostID, now); err != nil {
			return err
		}

		newRev := oldRev + 1
		if _, err := conn.ExecContext(ctx,
			`UPDATE hosts SET workspace_id = ?, revision = ?, previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL WHERE workspace_id = ? AND id = ?`,
			toWorkspaceID, newRev, fromWorkspaceID, hostID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE hosts SET case_generation = case_generation + 1, case_pending = 1, verification_snapshot_id = '', verification_case_gen = 0, evidence_epoch = '' WHERE workspace_id = ? AND id = ?`,
			toWorkspaceID, hostID); err != nil {
			return err
		}
		for _, table := range []string{"snapshots", "snapshot_evidence_meta", "findings", "drift_events", "inventory_packages", "inventory_containers", "inventory_services", "alert_events", "host_tags", "analysis_jobs"} {
			if _, err := conn.ExecContext(ctx, `UPDATE `+table+` SET workspace_id = ? WHERE workspace_id = ? AND host_id = ?`, toWorkspaceID, fromWorkspaceID, hostID); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE analysis_jobs SET host_revision = ?, updated_at = ? WHERE workspace_id = ? AND host_id = ? AND status = ? AND host_revision = ?`,
			newRev, movedAt, toWorkspaceID, hostID, models.AnalysisJobStatusPending, oldRev); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE analysis_jobs SET id = ?, host_revision = ?, status = ?, attempts = 0, lease_until = NULL, last_error = '', updated_at = ? WHERE workspace_id = ? AND host_id = ? AND status = ? AND host_revision = ?`,
			id.New("job"), newRev, string(models.AnalysisJobStatusPending), movedAt, toWorkspaceID, hostID, string(models.AnalysisJobStatusRunning), oldRev); err != nil {
			return err
		}
		frows, err := conn.QueryContext(ctx,
			`SELECT id, evidence_json FROM findings WHERE workspace_id = ? AND host_id = ? AND rule_id = ? AND category = ? AND status IN (?, ?)`,
			toWorkspaceID, hostID, analyzer.RuleLogsSSHBruteforce, string(models.CategoryLogs), string(models.FindingStatusOpen), string(models.FindingStatusSuppressed))
		if err != nil {
			return err
		}
		type evidenceUpdate struct {
			id  string
			raw string
		}
		var updates []evidenceUpdate
		for frows.Next() {
			var fid, evJSON string
			if err := frows.Scan(&fid, &evJSON); err != nil {
				frows.Close()
				return err
			}
			ev := decodeAnyMap(evJSON)
			if ev == nil {
				ev = map[string]any{}
			}
			ev["workspace_moved_at"] = movedAt
			updates = append(updates, evidenceUpdate{id: fid, raw: encodeAnyMap(ev)})
		}
		frows.Close()
		if err := frows.Err(); err != nil {
			return err
		}
		for _, upd := range updates {
			if _, err := conn.ExecContext(ctx, `UPDATE findings SET evidence_json = ?, kev = 0 WHERE workspace_id = ? AND id = ?`, upd.raw, toWorkspaceID, upd.id); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx, `UPDATE OR IGNORE suppressions SET workspace_id = ? WHERE workspace_id = ? AND host_id = ?`, toWorkspaceID, fromWorkspaceID, hostID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM suppressions WHERE workspace_id = ? AND host_id = ?`, fromWorkspaceID, hostID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM mcp_signals WHERE workspace_id = ? AND host_id = ?`, fromWorkspaceID, hostID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM risk_acceptance_coverages WHERE workspace_id = ? AND host_id = ?`, fromWorkspaceID, hostID); err != nil {
			return err
		}
		retireRows, err := conn.QueryContext(ctx,
			`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances
			 WHERE workspace_id = ? AND status = ?
			   AND (host_id = ? OR NOT EXISTS (
			        SELECT 1 FROM risk_acceptance_coverages c
			        WHERE c.workspace_id = risk_acceptances.workspace_id AND c.acceptance_id = risk_acceptances.id))
			 ORDER BY created_at ASC, id ASC`,
			fromWorkspaceID, string(models.RiskAcceptanceStatusActive), hostID)
		if err != nil {
			return err
		}
		var retireList []models.RiskAcceptance
		for retireRows.Next() {
			a, err := scanRiskAcceptance(retireRows)
			if err != nil {
				retireRows.Close()
				return err
			}
			retireList = append(retireList, a)
		}
		if err := retireRows.Err(); err != nil {
			retireRows.Close()
			return err
		}
		retireRows.Close()
		for _, retired := range retireList {
			res, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances
				 SET status = ?, revoked_at = ?, revoked_by = CASE WHEN revoked_by = '' THEN 'system' ELSE revoked_by END,
				     revoke_reason = CASE WHEN revoke_reason = '' THEN 'host moved' ELSE revoke_reason END, updated_at = ?
				 WHERE workspace_id = ? AND id = ? AND status = ?`,
				string(models.RiskAcceptanceStatusRevoked), movedAt, movedAt, fromWorkspaceID, retired.ID,
				string(models.RiskAcceptanceStatusActive))
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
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
			auditParams, err := riskAcceptanceLifecycleAuditParams(fromWorkspaceID, eventID, "risk_acceptance.retired",
				"risk acceptance retired on host move", retired,
				map[string]string{"moved_to_workspace_id": toWorkspaceID, "retired_host_id": hostID}, now)
			if err != nil {
				return err
			}
			if _, err := appendGovernanceAuditConn(ctx, conn, auditParams); err != nil {
				return err
			}
		}
		changedHosts, err := reconcileSuppressionStatusQ(ctx, conn, toWorkspaceID, now, hostID, "", true)
		if err != nil {
			return err
		}
		if len(changedHosts) > 0 {
			if err := applyHostSuppressionEffectsQ(ctx, conn, toWorkspaceID, changedHosts, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.invalidateSuppressionExpiry(fromWorkspaceID)
	s.invalidateSuppressionExpiry(toWorkspaceID)
	return nil
}

func (s *SQLiteStore) CreateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	role.Name = strings.TrimSpace(role.Name)
	if role.Name == "" {
		return fmt.Errorf("workspace role name is required")
	}
	perms, err := models.NormalizePermissions(role.Permissions)
	if err != nil {
		return err
	}
	if role.ID == "" {
		role.ID = id.New("rol")
	}
	now := time.Now().UTC()
	role.IsSystem = false
	if role.CreatedAt.IsZero() {
		role.CreatedAt = now
	}
	if role.UpdatedAt.IsZero() {
		role.UpdatedAt = now
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		role.ID, role.WorkspaceID, role.Name, role.Description, encodeStrings(perms), 0, formatTime(role.CreatedAt), formatTime(role.UpdatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) UpdateWorkspaceRole(ctx context.Context, role models.WorkspaceRole) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanWorkspaceRole(conn.QueryRowContext(ctx,
			`SELECT `+workspaceRoleColumns+` FROM workspace_roles WHERE workspace_id = ? AND id = ?`, role.WorkspaceID, role.ID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if existing.IsSystem {
			return store.ErrSystemRole
		}
		role.Name = strings.TrimSpace(role.Name)
		if role.Name == "" {
			return fmt.Errorf("workspace role name is required")
		}
		perms, err := models.NormalizePermissions(role.Permissions)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if !permCovers(existing.Permissions, perms) {
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NULL`,
				role.WorkspaceID, role.ID); err != nil {
				return err
			}
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE workspace_roles SET name = ?, description = ?, permissions_json = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
			role.Name, role.Description, encodeStrings(perms), formatTime(now), role.WorkspaceID, role.ID)
		if err != nil {
			return mapConflict(err)
		}
		if err := notFoundIfEmpty(res, nil); err != nil {
			return err
		}
		if role.Name != existing.Name {
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_groups SET mapped_role = ? WHERE workspace_id = ? AND lower(mapped_role) = lower(?)`,
				role.Name, role.WorkspaceID, existing.Name); err != nil {
				return err
			}
		}
		return nil
	})
}

func checkRoleExpansionPendingInvitesConn(ctx context.Context, conn *sql.Conn, workspaceID, roleID string, oldPerms, newPerms []string, now time.Time) error {
	if permCovers(oldPerms, newPerms) {
		return nil
	}
	var activeInvites int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NULL AND expires_at > ?`,
		workspaceID, roleID, formatTime(now)).Scan(&activeInvites); err != nil {
		return err
	}
	if activeInvites > 0 {
		return store.ErrRoleHasPendingInvites
	}
	return nil
}

func (s *SQLiteStore) DeleteWorkspaceRole(ctx context.Context, workspaceID, roleID string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		var isSystem int
		var roleName string
		err := tx.QueryRowContext(ctx, `SELECT is_system, name FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID).Scan(&isSystem, &roleName)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if isSystem != 0 {
			return store.ErrSystemRole
		}
		var groupRefs int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_groups WHERE workspace_id = ? AND (lower(mapped_role) = lower(?) OR mapped_role = ?)`,
			workspaceID, roleName, roleID).Scan(&groupRefs); err != nil {
			return err
		}
		if groupRefs > 0 {
			return store.ErrInUse
		}

		var members, pendingInvites int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ? AND role_id = ?`, workspaceID, roleID).Scan(&members); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NULL`, workspaceID, roleID).Scan(&pendingInvites); err != nil {
			return err
		}
		if members > 0 || pendingInvites > 0 {
			return store.ErrInUse
		}

		if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NOT NULL`, workspaceID, roleID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) GetWorkspaceRole(ctx context.Context, workspaceID, roleID string) (*models.WorkspaceRole, error) {
	return s.getWorkspaceRole(ctx, workspaceID, roleID)
}

func (s *SQLiteStore) getWorkspaceRole(ctx context.Context, workspaceID, roleID string) (*models.WorkspaceRole, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+workspaceRoleColumns+` FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID)
	role, err := scanWorkspaceRole(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (s *SQLiteStore) GetWorkspaceRoleByName(ctx context.Context, workspaceID, name string) (*models.WorkspaceRole, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+workspaceRoleColumns+` FROM workspace_roles WHERE workspace_id = ? AND lower(name) = lower(?) LIMIT 1`, workspaceID, name)
	role, err := scanWorkspaceRole(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &role, nil
}

func (s *SQLiteStore) ListWorkspaceRoles(ctx context.Context, workspaceID string) ([]models.WorkspaceRole, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+workspaceRoleColumns+` FROM workspace_roles WHERE workspace_id = ? ORDER BY is_system DESC, lower(name) ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.WorkspaceRole{}
	for rows.Next() {
		role, err := scanWorkspaceRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, role)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpsertWorkspaceMember(ctx context.Context, workspaceID, userID, roleID string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		var roleExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return err
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}

		var userExists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&userExists); err != nil {
			return err
		}
		if userExists == 0 {
			return store.ErrNotFound
		}

		var currentRoleID string
		err := tx.QueryRowContext(ctx, `SELECT role_id FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID).Scan(&currentRoleID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			var ownerRoleID string
			if err := tx.QueryRowContext(ctx, `SELECT id FROM workspace_roles WHERE workspace_id = ? AND name = ?`, workspaceID, models.SystemRoleOwner).Scan(&ownerRoleID); err != nil {
				return err
			}
			if currentRoleID == ownerRoleID && roleID != ownerRoleID {
				var owners int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ? AND role_id = ?`, workspaceID, ownerRoleID).Scan(&owners); err != nil {
					return err
				}
				if owners <= 1 {
					return store.ErrLastOwner
				}
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
			workspaceID, userID, roleID, formatTime(time.Now().UTC())); err != nil {
			return mapConflict(err)
		}
		return nil
	})
}

func (s *SQLiteStore) GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+workspaceMemberColumns+` FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID)
	m, err := scanWorkspaceMember(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *SQLiteStore) ListWorkspaceMembers(ctx context.Context, workspaceID string) ([]models.WorkspaceMember, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+workspaceMemberColumns+` FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ?
		 ORDER BY lower(u.email) ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.WorkspaceMember{}
	for rows.Next() {
		m, err := scanWorkspaceMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListUserWorkspaces(ctx context.Context, userID string) ([]models.WorkspaceSummary, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT w.id, w.name, wm.role_id, wr.name, wr.permissions_json,
			(SELECT COUNT(*) FROM hosts h WHERE h.workspace_id = w.id), w.created_at
		 FROM workspace_members wm
		 JOIN workspaces w ON w.id = wm.workspace_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.user_id = ?
		 ORDER BY w.created_at ASC, lower(w.name) ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.WorkspaceSummary{}
	for rows.Next() {
		var ws models.WorkspaceSummary
		var perms, createdAt string
		if err := rows.Scan(&ws.ID, &ws.Name, &ws.RoleID, &ws.RoleName, &perms, &ws.HostCount, &createdAt); err != nil {
			return nil, err
		}
		ws.Permissions = decodeStrings(perms)
		ws.CreatedAt = parseTime(createdAt)
		out = append(out, ws)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteWorkspaceMember(ctx context.Context, workspaceID, userID string) error {
	return s.withImmediateTx(ctx, func(tx *sql.Conn) error {
		var roleName string
		err := tx.QueryRowContext(ctx,
			`SELECT wr.name FROM workspace_members wm
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).Scan(&roleName)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}

		if strings.EqualFold(roleName, models.SystemRoleOwner) {
			var owners int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = ? AND wr.name = ?`, workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
				return err
			}
			if owners <= 1 {
				return store.ErrLastOwner
			}
		}

		nowStr := formatTime(time.Now().UTC())
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) CreateWorkspaceInvite(ctx context.Context, invite models.WorkspaceInvite) error {
	if invite.ID == "" {
		invite.ID = id.New("inv")
	}
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = time.Now().UTC()
	}
	var roleExists int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND id = ?`, invite.WorkspaceID, invite.RoleID).Scan(&roleExists); err != nil {
		return err
	}
	if roleExists == 0 {
		return store.ErrNotFound
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO workspace_invites(id, workspace_id, email, role_id, token_hash, token_prefix, invited_by, expires_at, accepted_at, accepted_by, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		invite.ID, invite.WorkspaceID, invite.Email, invite.RoleID, invite.TokenHash, invite.TokenPrefix, invite.InvitedBy,
		formatTime(invite.ExpiresAt), timePtrParam(invite.AcceptedAt), invite.AcceptedBy, formatTime(invite.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) ListWorkspaceInvites(ctx context.Context, workspaceID string) ([]models.WorkspaceInvite, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+workspaceInviteColumns+` FROM workspace_invites i
		 LEFT JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
		 WHERE i.workspace_id = ?
		 ORDER BY i.created_at DESC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []models.WorkspaceInvite{}
	for rows.Next() {
		inv, err := scanWorkspaceInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetWorkspaceInviteByHash(ctx context.Context, tokenHash string) (*models.WorkspaceInvite, error) {
	row := s.reader().QueryRowContext(ctx,
		`SELECT `+workspaceInviteColumns+` FROM workspace_invites i
		 LEFT JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
		 WHERE i.token_hash = ?`, tokenHash)
	inv, err := scanWorkspaceInvite(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (s *SQLiteStore) DeleteWorkspaceInvite(ctx context.Context, workspaceID, inviteID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM workspace_invites WHERE workspace_id = ? AND id = ?`, workspaceID, inviteID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) MarkWorkspaceInviteAccepted(ctx context.Context, inviteID, userID string, acceptedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE workspace_invites SET accepted_at = ?, accepted_by = ? WHERE id = ? AND accepted_at IS NULL`,
		formatTime(acceptedAt), userID, inviteID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var exists int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_invites WHERE id = ?`, inviteID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

// AcceptWorkspaceInvite claims the invite and inserts the member in one transaction.
func (s *SQLiteStore) AcceptWorkspaceInvite(ctx context.Context, inviteID, workspaceID, userID, roleID string, acceptedAt time.Time) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := time.Now().UTC()
		effectiveNow := now
		if acceptedAt.UTC().After(effectiveNow) {
			effectiveNow = acceptedAt.UTC()
		}
		var inviteWorkspace, inviteRole, inviteEmail, expiresRaw string
		var acceptedRaw sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT workspace_id, role_id, email, accepted_at, expires_at FROM workspace_invites WHERE id = ?`, inviteID).
			Scan(&inviteWorkspace, &inviteRole, &inviteEmail, &acceptedRaw, &expiresRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if acceptedRaw.Valid {
			return store.ErrConflict
		}
		if inviteWorkspace != workspaceID {
			return store.ErrNotFound
		}
		if !parseTime(expiresRaw).After(effectiveNow) {
			return store.ErrConflict
		}
		if inviteRole != roleID {
			return store.ErrConflict
		}
		var userEmail sql.NullString
		if err := conn.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, userID).Scan(&userEmail); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, userID, userEmail.String); err != nil {
			return err
		} else if denied {
			return scimAccessDeniedError()
		}
		if denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, "", inviteEmail); err != nil {
			return err
		} else if denied {
			return scimAccessDeniedError()
		}

		var currentRoleName string
		err = conn.QueryRowContext(ctx,
			`SELECT wr.name FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).Scan(&currentRoleName)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if currentRoleName == models.SystemRoleOwner {
			var newRoleName string
			if err := conn.QueryRowContext(ctx,
				`SELECT name FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID).Scan(&newRoleName); err != nil {
				return err
			}
			if newRoleName != models.SystemRoleOwner {
				var owners int
				if err := conn.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
					 WHERE wm.workspace_id = ? AND wr.name = ?`, workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
					return err
				}
				if owners <= 1 {
					return store.ErrLastOwner
				}
			}
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE workspace_invites SET accepted_at = ?, accepted_by = ? WHERE id = ? AND workspace_id = ? AND accepted_at IS NULL`,
			formatTime(effectiveNow), userID, inviteID, workspaceID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return store.ErrConflict
		}

		var roleExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return err
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}

		var userExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&userExists); err != nil {
			return err
		}
		if userExists == 0 {
			return store.ErrNotFound
		}

		_, err = conn.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
			 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
			workspaceID, userID, roleID, formatTime(effectiveNow))
		return mapConflict(err)
	})
}

func (s *SQLiteStore) AcceptWorkspaceInviteWithNewUser(ctx context.Context, inviteID, workspaceID, roleID string, user models.User, acceptedAt time.Time) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		user.Email = strings.ToLower(strings.TrimSpace(user.Email))
		if user.ID == "" {
			user.ID = id.New("usr")
		}
		if user.AuthProvider == "" {
			user.AuthProvider = "local"
		}
		effectiveNow := time.Now().UTC()
		if acceptedAt.UTC().After(effectiveNow) {
			effectiveNow = acceptedAt.UTC()
		}

		var inviteWorkspace, inviteEmail, inviteRole, expiresRaw string
		var acceptedRaw sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT workspace_id, email, role_id, accepted_at, expires_at FROM workspace_invites WHERE id = ?`, inviteID).
			Scan(&inviteWorkspace, &inviteEmail, &inviteRole, &acceptedRaw, &expiresRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if acceptedRaw.Valid {
			return store.ErrConflict
		}
		if inviteWorkspace != workspaceID {
			return store.ErrNotFound
		}
		if !strings.EqualFold(inviteEmail, user.Email) {
			return store.ErrConflict
		}
		if !parseTime(expiresRaw).After(effectiveNow) {
			return store.ErrConflict
		}
		if inviteRole != roleID {
			return store.ErrConflict
		}
		if denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, user.ID, user.Email); err != nil {
			return err
		} else if denied {
			return scimAccessDeniedError()
		}
		if denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, "", inviteEmail); err != nil {
			return err
		} else if denied {
			return scimAccessDeniedError()
		}

		var roleExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID).Scan(&roleExists); err != nil {
			return err
		}
		if roleExists == 0 {
			return store.ErrNotFound
		}

		var emailExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE lower(email) = lower(?)`, user.Email).Scan(&emailExists); err != nil {
			return err
		}
		if emailExists > 0 {
			return store.ErrConflict
		}

		user.WorkspaceID = workspaceID
		if user.CreatedAt.IsZero() {
			user.CreatedAt = effectiveNow
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			user.ID, user.WorkspaceID, user.Email, user.PasswordHash, user.Role, user.AuthProvider, user.OIDCIssuer, user.OIDCSubject, formatTime(user.CreatedAt)); err != nil {
			return mapConflict(err)
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE workspace_invites SET accepted_at = ?, accepted_by = ? WHERE id = ? AND workspace_id = ? AND accepted_at IS NULL`,
			formatTime(effectiveNow), user.ID, inviteID, workspaceID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return store.ErrConflict
		}

		_, err = conn.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
			 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
			workspaceID, user.ID, roleID, formatTime(effectiveNow))
		return mapConflict(err)
	})
}

func memberPermissionsConn(ctx context.Context, conn *sql.Conn, workspaceID, userID string) ([]string, bool, error) {
	var permsJSON string
	err := conn.QueryRowContext(ctx,
		`SELECT wr.permissions_json FROM workspace_members wm
		 JOIN users u ON u.id = wm.user_id
		 JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).Scan(&permsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return decodeStrings(permsJSON), true, nil
}

func resolveActorPermissionsConn(ctx context.Context, conn *sql.Conn, actor store.MutationActor, workspaceID string, now time.Time) ([]string, error) {
	switch actor.Kind {
	case store.MutationActorUser:
		uid := strings.TrimSpace(actor.UserID)
		sid := strings.TrimSpace(actor.SessionID)
		if uid == "" || sid == "" {
			return nil, store.ErrForbidden
		}
		if !actor.AllWorkspaces && actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var sessUserID, sessWorkspace, sessExpiresAt string
		var sessRevokedAt sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT user_id, workspace_id, expires_at, revoked_at FROM auth_sessions WHERE id = ?`,
			sid).Scan(&sessUserID, &sessWorkspace, &sessExpiresAt, &sessRevokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		if sessRevokedAt.Valid || !parseTime(sessExpiresAt).After(now) || strings.TrimSpace(sessUserID) != uid || (!actor.AllWorkspaces && sessWorkspace != workspaceID) {
			return nil, store.ErrForbidden
		}
		live, ok, err := memberPermissionsConn(ctx, conn, workspaceID, uid)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, store.ErrForbidden
		}
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
		}
		return live, nil

	case store.MutationActorOAuth:
		uid := strings.TrimSpace(actor.UserID)
		tokID := strings.TrimSpace(actor.ID)
		if uid == "" || tokID == "" {
			return nil, store.ErrForbidden
		}
		if !actor.AllWorkspaces && actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var tokUserID sql.NullString
		var tokWorkspace, permsJSON, expiresAt string
		var revokedAt sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT user_id, workspace_id, permissions_json, expires_at, revoked_at FROM oauth_tokens WHERE id = ?`,
			tokID).Scan(&tokUserID, &tokWorkspace, &permsJSON, &expiresAt, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		if revokedAt.Valid || !parseTime(expiresAt).After(now) {
			return nil, store.ErrForbidden
		}
		if !tokUserID.Valid || strings.TrimSpace(tokUserID.String) != uid {
			return nil, store.ErrForbidden
		}
		if tokWorkspace != "" && tokWorkspace != workspaceID {
			return nil, store.ErrForbidden
		}
		memberPerms, ok, err := memberPermissionsConn(ctx, conn, workspaceID, uid)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, store.ErrForbidden
		}
		live := strictIntersect(memberPerms, decodeStrings(permsJSON))
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
		}
		return live, nil

	case store.MutationActorAPIKey:
		kid := strings.TrimSpace(actor.ID)
		if kid == "" || actor.WorkspaceID != workspaceID {
			return nil, store.ErrForbidden
		}
		var scopesJSON string
		var expiresAt, keyUserID sql.NullString
		err := conn.QueryRowContext(ctx,
			`SELECT scopes_json, expires_at, user_id FROM api_keys WHERE workspace_id = ? AND id = ?`, workspaceID, kid).
			Scan(&scopesJSON, &expiresAt, &keyUserID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		if exp := parseNullTime(expiresAt); exp != nil && !exp.After(now) {
			return nil, store.ErrForbidden
		}
		scopePerms := models.PermissionsForScopes(decodeStrings(scopesJSON))
		var live []string
		if keyUserID.Valid && strings.TrimSpace(keyUserID.String) != "" {
			uid := strings.TrimSpace(keyUserID.String)
			var email sql.NullString
			err := conn.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, uid).Scan(&email)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, store.ErrForbidden
			}
			if err != nil {
				return nil, err
			}
			if denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, uid, email.String); err != nil {
				return nil, err
			} else if denied {
				return nil, store.ErrForbidden
			}
			memberPerms, ok, err := memberPermissionsConn(ctx, conn, workspaceID, uid)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, store.ErrForbidden
			}
			live = strictIntersect(scopePerms, memberPerms)
			if len(live) == 0 {
				return nil, store.ErrForbidden
			}
		} else {
			live = scopePerms
		}
		if len(actor.PermCeiling) > 0 {
			live = strictIntersect(live, actor.PermCeiling)
			if len(live) == 0 {
				return nil, store.ErrForbidden
			}
		}
		return live, nil

	default:
		return nil, store.ErrForbidden
	}
}

func (s *SQLiteStore) withAuthorizedWorkspaceTx(ctx context.Context, actor store.MutationActor, workspaceID, requiredPermission string, fn func(conn *sql.Conn, now time.Time, callerPerms []string) error) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := time.Now().UTC()
		callerPerms, err := resolveActorPermissionsConn(ctx, conn, actor, workspaceID, now)
		if err != nil {
			return err
		}
		if !permContains(callerPerms, requiredPermission) {
			return store.ErrForbidden
		}
		return fn(conn, now, callerPerms)
	})
}

func ensureNotLastSystemOwnerConn(ctx context.Context, conn *sql.Conn, workspaceID string) error {
	var owners int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wr.is_system = 1 AND lower(wr.name) = lower(?)`,
		workspaceID, models.SystemRoleOwner).Scan(&owners); err != nil {
		return err
	}
	if owners <= 1 {
		return store.ErrLastOwner
	}
	return nil
}

func (s *SQLiteStore) UpdateWorkspaceMemberAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, userID, roleID string) (*models.WorkspaceMember, error) {
	var result *models.WorkspaceMember
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(conn *sql.Conn, _ time.Time, callerPerms []string) error {
		var currentRoleID, currentRoleName, currentPermsJSON string
		var currentIsSystem int
		err := conn.QueryRowContext(ctx,
			`SELECT wm.role_id, wr.name, wr.is_system, wr.permissions_json FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).
			Scan(&currentRoleID, &currentRoleName, &currentIsSystem, &currentPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}

		var proposedPermsJSON string
		err = conn.QueryRowContext(ctx,
			`SELECT name, is_system, permissions_json FROM workspace_roles WHERE workspace_id = ? AND id = ?`,
			workspaceID, roleID).Scan(new(string), new(int), &proposedPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}

		currentPerms := decodeStrings(currentPermsJSON)
		proposedPerms := decodeStrings(proposedPermsJSON)
		if !permCovers(callerPerms, currentPerms) || !permCovers(callerPerms, proposedPerms) {
			return store.ErrForbidden
		}

		if currentIsSystem != 0 && strings.EqualFold(currentRoleName, models.SystemRoleOwner) && roleID != currentRoleID {
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return err
			}
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`,
			roleID, workspaceID, userID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return store.ErrNotFound
		}

		m, err := scanWorkspaceMember(conn.QueryRowContext(ctx,
			`SELECT `+workspaceMemberColumns+` FROM workspace_members wm
			 JOIN users u ON u.id = wm.user_id
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID))
		if err != nil {
			return err
		}
		result = &m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) DeleteWorkspaceMemberAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, userID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		var targetRoleName, targetPermsJSON string
		var targetIsSystem int
		err := conn.QueryRowContext(ctx,
			`SELECT wr.name, wr.is_system, wr.permissions_json FROM workspace_members wm
			 JOIN workspace_roles wr ON wr.id = wm.role_id
			 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).
			Scan(&targetRoleName, &targetIsSystem, &targetPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !permCovers(callerPerms, decodeStrings(targetPermsJSON)) {
			return store.ErrForbidden
		}

		if targetIsSystem != 0 && strings.EqualFold(targetRoleName, models.SystemRoleOwner) {
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return err
			}
		}

		if _, err := conn.ExecContext(ctx,
			`DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
			return err
		}
		nowStr := formatTime(now)
		if _, err := conn.ExecContext(ctx,
			`UPDATE oauth_tokens SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND workspace_id = ? AND revoked_at IS NULL`,
			nowStr, userID, workspaceID); err != nil {
			return err
		}
		return nil
	})
}

func (s *SQLiteStore) CreateWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, role models.WorkspaceRole) (*models.WorkspaceRole, error) {
	name := strings.TrimSpace(role.Name)
	if name == "" {
		return nil, fmt.Errorf("workspace role name is required")
	}
	if _, reserved := models.SystemRolePermissions(name); reserved {
		return nil, store.ErrConflict
	}
	perms, err := models.NormalizePermissions(role.Permissions)
	if err != nil {
		return nil, err
	}
	if len(perms) == 0 {
		return nil, fmt.Errorf("workspace role requires at least one permission")
	}

	var result models.WorkspaceRole
	err = s.withAuthorizedWorkspaceTx(ctx, actor, role.WorkspaceID, models.PermRolesManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		if !permCovers(callerPerms, perms) {
			return store.ErrForbidden
		}

		var dup int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND lower(name) = lower(?)`,
			role.WorkspaceID, name).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return store.ErrConflict
		}

		result = role
		result.Name = name
		result.Permissions = perms
		result.IsSystem = false
		if result.ID == "" {
			result.ID = id.New("rol")
		}
		if result.CreatedAt.IsZero() {
			result.CreatedAt = now
		}
		if result.UpdatedAt.IsZero() {
			result.UpdatedAt = now
		}
		_, execErr := conn.ExecContext(ctx,
			`INSERT INTO workspace_roles(id, workspace_id, name, description, permissions_json, is_system, created_at, updated_at) VALUES(?, ?, ?, ?, ?, 0, ?, ?)`,
			result.ID, result.WorkspaceID, result.Name, result.Description, encodeStrings(perms), formatTime(result.CreatedAt), formatTime(result.UpdatedAt))
		return mapConflict(execErr)
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) UpdateWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, roleID string, patch store.RolePatch) (*models.WorkspaceRole, error) {
	var result models.WorkspaceRole
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermRolesManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		existing, err := scanWorkspaceRole(conn.QueryRowContext(ctx,
			`SELECT `+workspaceRoleColumns+` FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if existing.IsSystem {
			return store.ErrSystemRole
		}

		name := existing.Name
		if patch.Name != nil {
			name = strings.TrimSpace(*patch.Name)
			if name == "" {
				return fmt.Errorf("workspace role name is required")
			}
			if _, reserved := models.SystemRolePermissions(name); reserved {
				return store.ErrConflict
			}
			var dup int
			if err := conn.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM workspace_roles WHERE workspace_id = ? AND id <> ? AND lower(name) = lower(?)`,
				workspaceID, roleID, name).Scan(&dup); err != nil {
				return err
			}
			if dup > 0 {
				return store.ErrConflict
			}
		}
		description := existing.Description
		if patch.Description != nil {
			description = strings.TrimSpace(*patch.Description)
		}
		proposedPerms := existing.Permissions
		if patch.Permissions != nil {
			perms, err := models.NormalizePermissions(*patch.Permissions)
			if err != nil {
				return err
			}
			if len(perms) == 0 {
				return fmt.Errorf("workspace role requires at least one permission")
			}
			proposedPerms = perms
		}

		if !permCovers(callerPerms, existing.Permissions) || !permCovers(callerPerms, proposedPerms) {
			return store.ErrForbidden
		}
		if err := checkRoleExpansionPendingInvitesConn(ctx, conn, workspaceID, roleID, existing.Permissions, proposedPerms, now); err != nil {
			return err
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE workspace_roles SET name = ?, description = ?, permissions_json = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
			name, description, encodeStrings(proposedPerms), formatTime(now), workspaceID, roleID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		if name != existing.Name {
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_groups SET mapped_role = ? WHERE workspace_id = ? AND lower(mapped_role) = lower(?)`,
				name, workspaceID, existing.Name); err != nil {
				return err
			}
		}
		existing.Name = name
		existing.Description = description
		existing.Permissions = proposedPerms
		existing.UpdatedAt = now
		result = existing
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) DeleteWorkspaceRoleAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, roleID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermRolesManage, func(conn *sql.Conn, _ time.Time, callerPerms []string) error {
		var isSystem int
		var roleName, existingPermsJSON string
		err := conn.QueryRowContext(ctx,
			`SELECT is_system, name, permissions_json FROM workspace_roles WHERE workspace_id = ? AND id = ?`,
			workspaceID, roleID).Scan(&isSystem, &roleName, &existingPermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if isSystem != 0 {
			return store.ErrSystemRole
		}
		if !permCovers(callerPerms, decodeStrings(existingPermsJSON)) {
			return store.ErrForbidden
		}
		var groupRefs int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_groups WHERE workspace_id = ? AND (lower(mapped_role) = lower(?) OR mapped_role = ?)`,
			workspaceID, roleName, roleID).Scan(&groupRefs); err != nil {
			return err
		}
		if groupRefs > 0 {
			return store.ErrInUse
		}

		var members, pendingInvites int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ? AND role_id = ?`,
			workspaceID, roleID).Scan(&members); err != nil {
			return err
		}
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NULL`,
			workspaceID, roleID).Scan(&pendingInvites); err != nil {
			return err
		}
		if members > 0 || pendingInvites > 0 {
			return store.ErrInUse
		}

		if _, err := conn.ExecContext(ctx,
			`DELETE FROM workspace_invites WHERE workspace_id = ? AND role_id = ? AND accepted_at IS NOT NULL`,
			workspaceID, roleID); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx,
			`DELETE FROM workspace_roles WHERE workspace_id = ? AND id = ?`, workspaceID, roleID)
		return notFoundIfEmpty(res, err)
	})
}

func (s *SQLiteStore) CreateWorkspaceInviteAuthorized(ctx context.Context, actor store.MutationActor, invite models.WorkspaceInvite) (*models.WorkspaceInvite, error) {
	var result models.WorkspaceInvite
	err := s.withAuthorizedWorkspaceTx(ctx, actor, invite.WorkspaceID, models.PermMembersManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		var roleName, rolePermsJSON string
		err := conn.QueryRowContext(ctx,
			`SELECT name, permissions_json FROM workspace_roles WHERE workspace_id = ? AND id = ?`,
			invite.WorkspaceID, invite.RoleID).Scan(&roleName, &rolePermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !permCovers(callerPerms, decodeStrings(rolePermsJSON)) {
			return store.ErrForbidden
		}

		result = invite
		if result.ID == "" {
			result.ID = id.New("inv")
		}
		if result.CreatedAt.IsZero() {
			result.CreatedAt = now
		}
		result.RoleName = roleName
		_, execErr := conn.ExecContext(ctx,
			`INSERT INTO workspace_invites(id, workspace_id, email, role_id, token_hash, token_prefix, invited_by, expires_at, accepted_at, accepted_by, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			result.ID, result.WorkspaceID, result.Email, result.RoleID, result.TokenHash, result.TokenPrefix, result.InvitedBy,
			formatTime(result.ExpiresAt), timePtrParam(result.AcceptedAt), result.AcceptedBy, formatTime(result.CreatedAt))
		return mapConflict(execErr)
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) DeleteWorkspaceInviteAuthorized(ctx context.Context, actor store.MutationActor, workspaceID, inviteID string) error {
	return s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(conn *sql.Conn, _ time.Time, callerPerms []string) error {
		var rolePermsJSON string
		err := conn.QueryRowContext(ctx,
			`SELECT wr.permissions_json FROM workspace_invites i
			 JOIN workspace_roles wr ON wr.id = i.role_id AND wr.workspace_id = i.workspace_id
			 WHERE i.workspace_id = ? AND i.id = ?`, workspaceID, inviteID).Scan(&rolePermsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !permCovers(callerPerms, decodeStrings(rolePermsJSON)) {
			return store.ErrForbidden
		}

		res, err := conn.ExecContext(ctx,
			`DELETE FROM workspace_invites WHERE workspace_id = ? AND id = ?`, workspaceID, inviteID)
		return notFoundIfEmpty(res, err)
	})
}

func scanWorkspaceRole(row rowScanner) (models.WorkspaceRole, error) {
	var role models.WorkspaceRole
	var perms, createdAt, updatedAt string
	var isSystem int
	if err := row.Scan(&role.ID, &role.WorkspaceID, &role.Name, &role.Description, &perms, &isSystem, &createdAt, &updatedAt); err != nil {
		return role, err
	}
	role.Permissions = decodeStrings(perms)
	role.IsSystem = isSystem != 0
	role.CreatedAt = parseTime(createdAt)
	role.UpdatedAt = parseTime(updatedAt)
	return role, nil
}

func scanWorkspaceMember(row rowScanner) (models.WorkspaceMember, error) {
	var m models.WorkspaceMember
	var perms, createdAt string
	if err := row.Scan(&m.WorkspaceID, &m.UserID, &m.Email, &m.RoleID, &m.RoleName, &perms, &createdAt); err != nil {
		return m, err
	}
	m.Permissions = decodeStrings(perms)
	m.CreatedAt = parseTime(createdAt)
	return m, nil
}

func scanWorkspaceInvite(row rowScanner) (models.WorkspaceInvite, error) {
	var inv models.WorkspaceInvite
	var roleName, expiresAt, createdAt string
	var acceptedAt sql.NullString
	if err := row.Scan(&inv.ID, &inv.WorkspaceID, &inv.Email, &inv.RoleID, &roleName, &inv.TokenHash, &inv.TokenPrefix,
		&inv.InvitedBy, &expiresAt, &acceptedAt, &inv.AcceptedBy, &createdAt); err != nil {
		return inv, err
	}
	inv.RoleName = roleName
	inv.ExpiresAt = parseTime(expiresAt)
	inv.AcceptedAt = parseNullTime(acceptedAt)
	inv.CreatedAt = parseTime(createdAt)
	return inv, nil
}
