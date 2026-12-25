package sqlite

import (
	"context"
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

const maintenanceWindowColumns = `workspace_id, id, scope, host_id, selector_json, starts_ms, ends_ms, reason, created_by, created_ms, cancelled_ms, version`

func scanMaintenanceWindow(row rowScanner) (models.MaintenanceWindow, error) {
	var w models.MaintenanceWindow
	var scope string
	var hostID, selector sql.NullString
	var cancelled sql.NullInt64
	err := row.Scan(&w.WorkspaceID, &w.ID, &scope, &hostID, &selector, &w.StartsMs, &w.EndsMs,
		&w.Reason, &w.CreatedBy, &w.CreatedMs, &cancelled, &w.Version)
	if err != nil {
		return w, err
	}
	w.Scope = models.MaintenanceWindowScope(scope)
	w.HostID = hostID.String
	w.SelectorJSON = selector.String
	if w.SelectorJSON != "" {
		_ = json.Unmarshal([]byte(w.SelectorJSON), &w.Selector)
	}
	w.CancelledMs = nullInt64Ptr(cancelled)
	return w, nil
}

func (s *SQLiteStore) CreateMaintenanceWindow(ctx context.Context, win models.MaintenanceWindow) error {
	if !models.ValidMaintenanceWindowScope(win.Scope) {
		return fmt.Errorf("invalid maintenance window scope %q", win.Scope)
	}
	if win.StartsMs <= 0 || win.EndsMs <= win.StartsMs {
		return fmt.Errorf("invalid maintenance window time range")
	}
	if win.EndsMs-win.StartsMs > models.MaxMaintenanceWindowDuration.Milliseconds() {
		return fmt.Errorf("maintenance window exceeds maximum duration")
	}
	if win.Scope == models.MaintenanceScopeHost && strings.TrimSpace(win.HostID) == "" {
		return fmt.Errorf("host_id is required for host maintenance window")
	}
	if win.ID == "" {
		win.ID = id.New("mwin")
	}
	if win.CreatedMs <= 0 {
		win.CreatedMs = time.Now().UTC().UnixMilli()
	}
	if win.Version <= 0 {
		win.Version = 1
	}
	selectorJSON := win.SelectorJSON
	if selectorJSON == "" && win.Selector != nil {
		b, err := json.Marshal(win.Selector)
		if err != nil {
			return err
		}
		selectorJSON = string(b)
	}
	var selector any
	if selectorJSON != "" {
		if !json.Valid([]byte(selectorJSON)) {
			return fmt.Errorf("selector_json is not valid json")
		}
		if len(selectorJSON) > 4096 {
			return fmt.Errorf("selector_json exceeds 4096 bytes")
		}
		selector = selectorJSON
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO maintenance_windows(`+maintenanceWindowColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		win.WorkspaceID, win.ID, string(win.Scope), nullableString(win.HostID), selector, win.StartsMs, win.EndsMs,
		win.Reason, win.CreatedBy, win.CreatedMs, nullableInt64Ptr(win.CancelledMs), win.Version)
	return mapConflict(err)
}

func (s *SQLiteStore) ListMaintenanceWindows(ctx context.Context, workspaceID string, includeCancelled bool) ([]models.MaintenanceWindow, error) {
	query := `SELECT ` + maintenanceWindowColumns + ` FROM maintenance_windows WHERE workspace_id = ?`
	if !includeCancelled {
		query += ` AND cancelled_ms IS NULL`
	}
	query += ` ORDER BY starts_ms DESC, id ASC`
	rows, err := s.reader().QueryContext(ctx, query, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetMaintenanceWindow(ctx context.Context, workspaceID, windowID string) (*models.MaintenanceWindow, error) {
	w, err := scanMaintenanceWindow(s.reader().QueryRowContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows WHERE workspace_id = ? AND id = ?`, workspaceID, windowID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func (s *SQLiteStore) CancelMaintenanceWindow(ctx context.Context, workspaceID, windowID string, cancelledAt time.Time) error {
	if cancelledAt.IsZero() {
		cancelledAt = time.Now().UTC()
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`UPDATE maintenance_windows SET cancelled_ms = ?, version = version + 1
			 WHERE workspace_id = ? AND id = ? AND cancelled_ms IS NULL`,
			cancelledAt.UTC().UnixMilli(), workspaceID, windowID)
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
		err = conn.QueryRowContext(ctx,
			`SELECT 1 FROM maintenance_windows WHERE workspace_id = ? AND id = ?`, workspaceID, windowID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	})
}

func (s *SQLiteStore) ListActiveMaintenanceWindows(ctx context.Context, workspaceID string, at time.Time) ([]models.MaintenanceWindow, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atMs := at.UTC().UnixMilli()
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+maintenanceWindowColumns+` FROM maintenance_windows
		 WHERE workspace_id = ? AND cancelled_ms IS NULL AND starts_ms <= ? AND ends_ms > ?
		 ORDER BY starts_ms ASC, id ASC`,
		workspaceID, atMs, atMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.MaintenanceWindow{}
	for rows.Next() {
		w, err := scanMaintenanceWindow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func recordStorm(ctx context.Context, s *SQLiteStore, table string, workspaceID, entityID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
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
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		err := conn.QueryRowContext(ctx,
			`SELECT storm_bucket_ms, storm_count, storm_paused_until_ms FROM `+table+` WHERE workspace_id = ? AND id = ?`,
			workspaceID, entityID).Scan(&state.StormBucketMs, &state.StormCount, &state.StormPausedUntilMs)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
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
		_, err = conn.ExecContext(ctx,
			`UPDATE `+table+` SET storm_bucket_ms = ?, storm_count = ?, storm_paused_until_ms = ? WHERE workspace_id = ? AND id = ?`,
			state.StormBucketMs, state.StormCount, state.StormPausedUntilMs, workspaceID, entityID)
		return err
	})
	if err != nil {
		return false, false, models.StormState{}, err
	}
	return paused, justPaused, state, nil
}

func (s *SQLiteStore) RecordAlertChannelStorm(ctx context.Context, workspaceID, channelID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	return recordStorm(ctx, s, "alert_channels", workspaceID, channelID, now, window, threshold, pauseDuration)
}

func (s *SQLiteStore) RecordWakeupStorm(ctx context.Context, workspaceID, wakeupID string, now time.Time, window time.Duration, threshold int, pauseDuration time.Duration) (bool, bool, models.StormState, error) {
	return recordStorm(ctx, s, "agent_wakeups", workspaceID, wakeupID, now, window, threshold, pauseDuration)
}
