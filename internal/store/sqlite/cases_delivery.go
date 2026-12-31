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

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func insertOutboxTx(ctx context.Context, exec execer, item models.DeliveryOutboxItem, workspaceFallback string, now time.Time) error {
	if item.WorkspaceID == "" {
		item.WorkspaceID = workspaceFallback
	}
	if item.WorkspaceID != workspaceFallback {
		return fmt.Errorf("delivery outbox item workspace %q does not match %q", item.WorkspaceID, workspaceFallback)
	}
	if item.ID == "" {
		item.ID = id.New("dlv")
	}
	if item.Status == "" {
		item.Status = models.DeliveryStatusPending
	}
	if item.MaxAttempts <= 0 {
		item.MaxAttempts = outboxMaxAttempts(ctx, exec, item.WorkspaceID, item.Kind)
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = now
	}
	if item.NextAttemptAt.IsZero() {
		item.NextAttemptAt = item.CreatedAt
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO delivery_outbox (`+deliveryColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		 ON CONFLICT(workspace_id, kind, dedupe_key) WHERE dedupe_key <> '' DO NOTHING`,
		item.ID, item.WorkspaceID, item.Kind, item.DedupeKey, item.PayloadJSON, item.Status, item.Attempts, item.MaxAttempts,
		formatTime(item.NextAttemptAt), timePtrParam(item.LeaseUntil), item.LastError, formatTime(item.CreatedAt),
		formatTime(item.UpdatedAt), timePtrParam(item.DeliveredAt))
	return err
}

func outboxMaxAttempts(ctx context.Context, exec execer, workspaceID, kind string) int {
	q, _ := exec.(querier)
	raw, opts := "", models.PolicyOptions{}
	if q == nil || (kind != models.DeliveryKindAlert && kind != models.DeliveryKindCaseAlert && kind != models.DeliveryKindWakeup && kind != models.DeliveryKindCaseWakeup) ||
		q.QueryRowContext(ctx, `SELECT options_json FROM policies WHERE workspace_id = ?`, workspaceID).Scan(&raw) != nil || decodeStrictOptions(raw, &opts) != nil || opts.NotificationMaxAttempts == nil || *opts.NotificationMaxAttempts < 1 || *opts.NotificationMaxAttempts > 10 {
		return 5
	}
	return *opts.NotificationMaxAttempts
}

func insertOutboxItemsTx(ctx context.Context, exec execer, items []models.DeliveryOutboxItem, workspaceID string, nowMs int64) error {
	if len(items) == 0 {
		return nil
	}
	now := time.UnixMilli(caseNowMs(nowMs)).UTC()
	for _, item := range items {
		if err := insertOutboxTx(ctx, exec, item, workspaceID, now); err != nil {
			return err
		}
	}
	return nil
}

func loadCaseDeliveryStatesTx(ctx context.Context, conn *sql.Conn, workspaceID, caseID string) (map[string]models.CaseChannelDeliveryState, error) {
	var raw string
	err := conn.QueryRowContext(ctx,
		`SELECT delivery_state_json FROM cases WHERE workspace_id = ? AND id = ?`, workspaceID, caseID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	states := map[string]models.CaseChannelDeliveryState{}
	_ = json.Unmarshal([]byte(raw), &states)
	if states == nil {
		states = map[string]models.CaseChannelDeliveryState{}
	}
	return states, nil
}

func saveCaseDeliveryStatesTx(ctx context.Context, conn *sql.Conn, workspaceID, caseID string, states map[string]models.CaseChannelDeliveryState, nowMs int64) error {
	b, err := json.Marshal(states)
	if err != nil {
		return err
	}
	if len(b) > models.MaxCaseDeliveryStateJSONBytes {
		return fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	_, err = conn.ExecContext(ctx,
		`UPDATE cases SET delivery_state_json = ?, updated_ms = ? WHERE workspace_id = ? AND id = ?`,
		string(b), caseNowMs(nowMs), workspaceID, caseID)
	return err
}

func (s *SQLiteStore) UpdateCaseDeliveryState(ctx context.Context, workspaceID, caseID, channelID string, state models.CaseChannelDeliveryState) error {
	if strings.TrimSpace(channelID) == "" {
		return fmt.Errorf("channel id is required")
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		states, err := loadCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID)
		if err != nil {
			return err
		}
		if existing, ok := states[channelID]; ok {
			state.TriggerAttempted = state.TriggerAttempted || existing.TriggerAttempted
			state.Triggered = state.Triggered || existing.Triggered
			state.Acknowledged = state.Acknowledged || existing.Acknowledged
			state.Resolved = state.Resolved || existing.Resolved
			if state.LastAction != existing.DesiredAction && caseAlertActionPriority(existing.DesiredAction) > caseAlertActionPriority(state.DesiredAction) {
				state.DesiredAction = existing.DesiredAction
			}
			if state.DedupKey == "" {
				state.DedupKey = existing.DedupKey
			}
		}
		states[channelID] = state
		return saveCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID, states, 0)
	})
}

func (s *SQLiteStore) SetCaseChannelDesiredAction(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64) (models.CaseChannelDeliveryState, error) {
	return s.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, caseID, channelID, desiredAction, dedupKey, nowMs, nil)
}

func (s *SQLiteStore) SetCaseChannelDesiredActionWithOutbox(ctx context.Context, workspaceID, caseID, channelID, desiredAction, dedupKey string, nowMs int64, item *models.DeliveryOutboxItem) (models.CaseChannelDeliveryState, error) {
	if strings.TrimSpace(channelID) == "" {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("channel id is required")
	}
	nowMs = caseNowMs(nowMs)
	var result models.CaseChannelDeliveryState
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		states, err := loadCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID)
		if err != nil {
			return err
		}
		cur := states[channelID]
		if desiredAction != "" && caseAlertActionPriority(desiredAction) >= caseAlertActionPriority(cur.DesiredAction) {
			cur.DesiredAction = desiredAction
		}
		if cur.DedupKey == "" && dedupKey != "" {
			cur.DedupKey = dedupKey
		}
		states[channelID] = cur
		if err := saveCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID, states, nowMs); err != nil {
			return err
		}
		result = cur
		if item != nil {
			return insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*item}, workspaceID, nowMs)
		}
		return nil
	})
	if err != nil {
		return models.CaseChannelDeliveryState{}, err
	}
	return result, nil
}

func caseAlertActionPriority(action string) int {
	switch action {
	case "trigger":
		return 1
	case "acknowledge":
		return 2
	case "resolve":
		return 3
	default:
		return 0
	}
}

func appendChannelOutboxItems(items []models.DeliveryOutboxItem, c models.Case, channelIDs []string, build func(models.Case, string) *models.DeliveryOutboxItem) []models.DeliveryOutboxItem {
	if build == nil || len(channelIDs) == 0 {
		return items
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.DedupeKey != "" {
			seen[item.DedupeKey] = struct{}{}
		}
	}
	for _, channelID := range channelIDs {
		item := build(c, channelID)
		if item == nil {
			continue
		}
		if item.DedupeKey != "" {
			if _, ok := seen[item.DedupeKey]; ok {
				continue
			}
			seen[item.DedupeKey] = struct{}{}
		}
		items = append(items, *item)
	}
	return items
}

func caseDeliveryStateWithDesiredAction(c models.Case, desired string, nowMs int64) (string, []string, error) {
	if len(c.DeliveryState) == 0 {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
		return "{}", nil, nil
	}
	changed := false
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, st := range c.DeliveryState {
		switch desired {
		case "acknowledge":
			if st.Resolved || st.Acknowledged || st.DesiredAction == "resolve" || (!st.Triggered && st.DesiredAction != "trigger") {
				continue
			}
		case "resolve":
			if st.Resolved || (!st.Triggered && !st.TriggerAttempted && st.DesiredAction != "trigger" && st.DesiredAction != "acknowledge" && st.DesiredAction != "resolve") {
				continue
			}
		default:
			return "", nil, fmt.Errorf("%w: invalid desired action %q", store.ErrInvalidTransition, desired)
		}
		st.DesiredAction = desired
		st.LastActionAtMs = nowMs
		c.DeliveryState[channelID] = st
		channelIDs = append(channelIDs, channelID)
		changed = true
	}
	sort.Strings(channelIDs)
	if !changed {
		if strings.TrimSpace(c.DeliveryStateJSON) != "" {
			return c.DeliveryStateJSON, nil, nil
		}
	} else {
		c.DeliveryStateJSON = ""
	}
	b, err := json.Marshal(c.DeliveryState)
	if err != nil {
		return "", nil, err
	}
	if len(b) > models.MaxCaseDeliveryStateJSONBytes {
		return "", nil, fmt.Errorf("delivery_state_json exceeds %d bytes", models.MaxCaseDeliveryStateJSONBytes)
	}
	return string(b), channelIDs, nil
}

func (s *SQLiteStore) CompleteCaseAlertDelivery(ctx context.Context, params store.CompleteCaseAlertDeliveryParams) (models.CaseChannelDeliveryState, error) {
	if strings.TrimSpace(params.WorkspaceID) == "" || strings.TrimSpace(params.CaseID) == "" || strings.TrimSpace(params.ChannelID) == "" {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("workspace_id, case_id, and channel_id are required")
	}
	if caseAlertActionPriority(params.Action) == 0 {
		return models.CaseChannelDeliveryState{}, fmt.Errorf("%w: invalid alert action %q", store.ErrInvalidTransition, params.Action)
	}
	nowMs := caseNowMs(params.NowMs)
	var next models.CaseChannelDeliveryState
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var acknowledgedMs, closedMs, detachedMs sql.NullInt64
		var caseState models.CaseState
		err := conn.QueryRowContext(ctx,
			`SELECT acknowledged_ms, closed_ms, detached_ms, state
			 FROM cases WHERE workspace_id = ? AND id = ?`, params.WorkspaceID, params.CaseID).
			Scan(&acknowledgedMs, &closedMs, &detachedMs, &caseState)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		} else if err != nil {
			return err
		}
		states, err := loadCaseDeliveryStatesTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		cur := states[params.ChannelID]
		next = cur
		if params.DedupKey != "" {
			next.DedupKey = params.DedupKey
		}
		next.LastAction = params.Action
		next.LastActionAtMs = nowMs
		if params.Action == "trigger" {
			next.TriggerAttempted, next.Triggered, next.Acknowledged, next.Resolved = true, true, false, false
		} else if params.Action == "acknowledge" {
			next.Acknowledged = true
		} else if params.Action == "resolve" {
			next.Resolved = true
		}
		if cur.DesiredAction != "" {
			if cur.DesiredAction == params.Action || caseAlertActionPriority(cur.DesiredAction) <= caseAlertActionPriority(params.Action) {
				next.DesiredAction = ""
			} else {
				next.DesiredAction = cur.DesiredAction
			}
		}
		if params.Action == "trigger" && next.DesiredAction != "resolve" {
			if closedMs.Valid || detachedMs.Valid || caseState == models.CaseStateVerified || caseState == models.CaseStateClosed {
				next.DesiredAction = "resolve"
			} else if acknowledgedMs.Valid && !next.Acknowledged {
				next.DesiredAction = "acknowledge"
			}
		}
		states[params.ChannelID] = next
		if err := saveCaseDeliveryStatesTx(ctx, conn, params.WorkspaceID, params.CaseID, states, nowMs); err != nil {
			return err
		}
		if (params.Action == "trigger" || params.Action == "acknowledge") && next.Triggered && !next.Resolved && next.DesiredAction == "resolve" && params.ReconciledResolveOutbox != nil {
			if err := insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*params.ReconciledResolveOutbox}, params.WorkspaceID, nowMs); err != nil {
				return err
			}
		} else if params.Action == "trigger" && next.Triggered && !next.Acknowledged && !next.Resolved && next.DesiredAction == "acknowledge" && params.ReconciledAckOutbox != nil {
			if err := insertOutboxItemsTx(ctx, conn, []models.DeliveryOutboxItem{*params.ReconciledAckOutbox}, params.WorkspaceID, nowMs); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return models.CaseChannelDeliveryState{}, err
	}
	return next, nil
}

const hasDeliveryDedupeKeyQuery = `SELECT EXISTS(SELECT 1 FROM delivery_outbox WHERE workspace_id = ? AND dedupe_key = ?)`

func (s *SQLiteStore) HasDeliveryDedupeKey(ctx context.Context, workspaceID, dedupeKey string) (bool, error) {
	var found bool
	err := s.reader().QueryRowContext(ctx, hasDeliveryDedupeKeyQuery, workspaceID, dedupeKey).Scan(&found)
	return found, err
}

func (s *SQLiteStore) DeferDeliveryFenced(ctx context.Context, itemID string, expectedAttempts int, nextAttemptAt time.Time, now time.Time) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var workspaceID, payloadJSON string
		err := conn.QueryRowContext(ctx,
			`SELECT workspace_id, payload_json FROM delivery_outbox WHERE id = ? AND status = 'leased' AND attempts = ?`,
			itemID, expectedAttempts).Scan(&workspaceID, &payloadJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		var payload struct {
			HostID string `json:"host_id"`
		}
		_ = json.Unmarshal([]byte(payloadJSON), &payload)
		nowMs := now.UTC().UnixMilli()
		rows, err := conn.QueryContext(ctx,
			`SELECT scope, host_id, selector_json, ends_ms FROM maintenance_windows
			 WHERE workspace_id = ? AND cancelled_ms IS NULL AND starts_ms <= ? AND ends_ms > ?`,
			workspaceID, nowMs, nowMs)
		if err != nil {
			return err
		}
		type maintenanceWindowMatch struct {
			scope    string
			hostID   string
			selector string
			endsMs   int64
		}
		windows := make([]maintenanceWindowMatch, 0)
		for rows.Next() {
			var w maintenanceWindowMatch
			var hostID, selector sql.NullString
			if err := rows.Scan(&w.scope, &hostID, &selector, &w.endsMs); err != nil {
				rows.Close()
				return err
			}
			w.hostID = hostID.String
			w.selector = selector.String
			windows = append(windows, w)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var hostTags map[string]string
		matched := false
		var maxEndsMs int64
		for _, w := range windows {
			active := false
			switch models.MaintenanceWindowScope(w.scope) {
			case models.MaintenanceScopeWorkspace:
				active = true
			case models.MaintenanceScopeHost:
				active = payload.HostID != "" && w.hostID == payload.HostID
			case models.MaintenanceScopeTags:
				if payload.HostID != "" && w.selector != "" {
					var selector map[string]string
					if json.Unmarshal([]byte(w.selector), &selector) == nil && len(selector) > 0 {
						if hostTags == nil {
							hostTags, err = loadHostTags(ctx, conn, workspaceID, payload.HostID)
							if err != nil {
								return err
							}
						}
						active = models.MatchHostTags(hostTags, selector)
					}
				}
			}
			if !active {
				continue
			}
			matched = true
			if w.endsMs > maxEndsMs {
				maxEndsMs = w.endsMs
			}
		}
		effectiveNext := nextAttemptAt
		if !matched {
			effectiveNext = now
		} else if maxEndsMs > 0 {
			windowEnd := time.UnixMilli(maxEndsMs).UTC()
			if windowEnd.Before(effectiveNext) {
				effectiveNext = windowEnd
			}
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE delivery_outbox SET status = 'pending', lease_until = NULL, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, next_attempt_at = ?, updated_at = ?
			 WHERE id = ? AND status = 'leased' AND attempts = ?`,
			formatTime(effectiveNext), formatTime(now), itemID, expectedAttempts)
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
		return nil
	})
}

const pendingCaseAlertSiblingSQL = `SELECT EXISTS(SELECT 1 FROM delivery_outbox WHERE workspace_id = ? AND kind = 'case_alert' AND status IN ('pending','leased') AND json_extract(payload_json, '$.case_id') = ? AND json_extract(payload_json, '$.channel_id') = ? AND json_extract(payload_json, '$.action') = 'trigger')`

func (s *SQLiteStore) CancelPendingCaseAlertTriggerFenced(ctx context.Context, workspaceID, caseID, channelID, expectedDedupKey, itemID string, expectedAttempts int, now time.Time) (bool, error) {
	if strings.TrimSpace(workspaceID) == "" || caseID == "" || channelID == "" || itemID == "" || expectedAttempts <= 0 {
		return false, store.ErrNotFound
	}
	cleared := false
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var payloadJSON string
		err := conn.QueryRowContext(ctx, `SELECT payload_json FROM delivery_outbox WHERE id = ? AND workspace_id = ? AND kind = 'case_alert' AND status = 'leased' AND attempts = ?`, itemID, workspaceID, expectedAttempts).Scan(&payloadJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		} else if err != nil {
			return err
		}
		var p struct {
			Action    string `json:"action"`
			CaseID    string `json:"case_id"`
			ChannelID string `json:"channel_id"`
			DedupKey  string `json:"dedup_key"`
		}
		_ = json.Unmarshal([]byte(payloadJSON), &p)
		if p.Action != "trigger" || p.CaseID != caseID || p.ChannelID != channelID || (expectedDedupKey != "" && p.DedupKey != "" && p.DedupKey != expectedDedupKey) {
			return store.ErrNotFound
		}
		res, err := conn.ExecContext(ctx, `DELETE FROM delivery_outbox WHERE id = ? AND workspace_id = ? AND kind = 'case_alert' AND status = 'leased' AND attempts = ?`, itemID, workspaceID, expectedAttempts)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return store.ErrNotFound
		}
		var sibling bool
		if err := conn.QueryRowContext(ctx, pendingCaseAlertSiblingSQL, workspaceID, caseID, channelID).Scan(&sibling); err != nil {
			return err
		}
		if sibling {
			return nil
		}
		states, err := loadCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		cur, ok := states[channelID]
		if !ok || cur.Triggered || cur.Acknowledged || cur.Resolved || (cur.DesiredAction != "trigger" && cur.DesiredAction != "acknowledge") || (expectedDedupKey != "" && cur.DedupKey != "" && cur.DedupKey != expectedDedupKey) {
			return nil
		}
		cur.DesiredAction = ""
		if !cur.TriggerAttempted && cur.LastAction == "" {
			delete(states, channelID)
		} else {
			states[channelID] = cur
		}
		if err := saveCaseDeliveryStatesTx(ctx, conn, workspaceID, caseID, states, now.UTC().UnixMilli()); err != nil {
			return err
		}
		cleared = true
		return nil
	})
	return cleared && err == nil, err
}

func (s *SQLiteStore) WakeDeferredDeliveriesByKind(ctx context.Context, workspaceID, kind string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE delivery_outbox SET next_attempt_at = ?, updated_at = ?
		 WHERE workspace_id = ? AND kind = ? AND status IN ('pending','retry') AND next_attempt_at > ?`,
		formatTime(now), formatTime(now), workspaceID, kind, formatTime(now))
	return err
}
