package sqlite

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.EnterpriseWorkflowStore = (*SQLiteStore)(nil)

func normalizeNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func appendEnterpriseAuditConn(ctx context.Context, conn *sql.Conn, workspaceID string, audit *store.GovernanceAuditAppendParams, build func() (store.GovernanceAuditAppendParams, error), now time.Time) (*store.GovernanceAuditAppendResult, error) {
	var params store.GovernanceAuditAppendParams
	switch {
	case build != nil:
		built, err := build()
		if err != nil {
			return nil, err
		}
		params = built
	case audit != nil:
		params = *audit
	default:
		return nil, nil
	}
	if params.WorkspaceID == "" {
		params.WorkspaceID = workspaceID
	}
	if params.Now.IsZero() {
		params.Now = now
	}
	return appendGovernanceAuditConn(ctx, conn, params)
}

func scimAccessDeniedError() error {
	return fmt.Errorf("%w: %w", store.ErrSCIMUserDisabled, store.ErrForbidden)
}

func samlUserDisabledError() error {
	return fmt.Errorf("%w: %w", store.ErrSAMLUserDisabled, store.ErrForbidden)
}

// SIEM export sinks

const siemSinkColumns = `id, workspace_id, name, kind, enabled, min_severity, event_types_json, config_json, last_delivered_at, last_error, created_at, updated_at`

func scanSIEMSink(row rowScanner) (models.SIEMExportSink, error) {
	var sink models.SIEMExportSink
	var kind, severity, eventTypes, config, createdAt, updatedAt string
	var enabled int
	var lastDelivered sql.NullString
	err := row.Scan(&sink.ID, &sink.WorkspaceID, &sink.Name, &kind, &enabled, &severity, &eventTypes, &config, &lastDelivered, &sink.LastError, &createdAt, &updatedAt)
	if err != nil {
		return sink, err
	}
	sink.Kind = models.SIEMSinkKind(kind)
	sink.Enabled = enabled != 0
	sink.MinSeverity = models.Severity(severity)
	sink.EventTypes = decodeStrings(eventTypes)
	sink.Config = decodeStringMap(config)
	sink.LastDeliveredAt = parseNullTime(lastDelivered)
	sink.CreatedAt = parseTime(createdAt)
	sink.UpdatedAt = parseTime(updatedAt)
	return sink, nil
}

func (s *SQLiteStore) UpsertSIEMSink(ctx context.Context, sink models.SIEMExportSink) error {
	if sink.WorkspaceID == "" {
		return fmt.Errorf("siem sink: workspace_id is required")
	}
	if sink.ID == "" {
		sink.ID = id.New("siem")
	}
	now := time.Now().UTC()
	if sink.CreatedAt.IsZero() {
		sink.CreatedAt = now
	}
	if sink.UpdatedAt.IsZero() {
		sink.UpdatedAt = now
	}
	if sink.MinSeverity == "" {
		sink.MinSeverity = models.SeverityLow
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO siem_export_sinks(`+siemSinkColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, id) DO UPDATE SET
			name = excluded.name,
			kind = excluded.kind,
			enabled = excluded.enabled,
			min_severity = excluded.min_severity,
			event_types_json = excluded.event_types_json,
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		sink.ID, sink.WorkspaceID, sink.Name, string(sink.Kind), boolInt(sink.Enabled), string(sink.MinSeverity),
		encodeStrings(sink.EventTypes), encodeStringMap(sink.Config), timePtrParam(sink.LastDeliveredAt), sink.LastError,
		formatTime(sink.CreatedAt), formatTime(sink.UpdatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetSIEMSink(ctx context.Context, workspaceID, sinkID string) (*models.SIEMExportSink, error) {
	sink, err := scanSIEMSink(s.reader().QueryRowContext(ctx,
		`SELECT `+siemSinkColumns+` FROM siem_export_sinks WHERE workspace_id = ? AND id = ?`, workspaceID, sinkID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &sink, nil
}

func (s *SQLiteStore) ListSIEMSinks(ctx context.Context, workspaceID string) ([]models.SIEMExportSink, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+siemSinkColumns+` FROM siem_export_sinks WHERE workspace_id = ? ORDER BY lower(name) ASC, created_at ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SIEMExportSink{}
	for rows.Next() {
		sink, err := scanSIEMSink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sink)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteSIEMSink(ctx context.Context, workspaceID, sinkID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM siem_export_sinks WHERE workspace_id = ? AND id = ?`, workspaceID, sinkID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RecordSIEMSinkDelivery(ctx context.Context, workspaceID, sinkID string, deliveredAt *time.Time, lastError string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE siem_export_sinks SET last_delivered_at = ?, last_error = ? WHERE workspace_id = ? AND id = ?`,
		timePtrParam(deliveredAt), lastError, workspaceID, sinkID)
	return notFoundIfEmpty(res, err)
}

// Ticketing integrations, links and reservations

const ticketIntegrationColumns = `id, workspace_id, name, provider, enabled, config_json, created_at, updated_at`

func scanTicketIntegration(row rowScanner) (models.TicketIntegration, error) {
	var integ models.TicketIntegration
	var provider, config, createdAt, updatedAt string
	var enabled int
	err := row.Scan(&integ.ID, &integ.WorkspaceID, &integ.Name, &provider, &enabled, &config, &createdAt, &updatedAt)
	if err != nil {
		return integ, err
	}
	integ.Provider = models.TicketProvider(provider)
	integ.Enabled = enabled != 0
	integ.Config = decodeStringMap(config)
	integ.CreatedAt = parseTime(createdAt)
	integ.UpdatedAt = parseTime(updatedAt)
	return integ, nil
}

func (s *SQLiteStore) UpsertTicketIntegration(ctx context.Context, integ models.TicketIntegration) error {
	if integ.WorkspaceID == "" {
		return fmt.Errorf("ticket integration: workspace_id is required")
	}
	if integ.ID == "" {
		integ.ID = id.New("tki")
	}
	now := time.Now().UTC()
	if integ.CreatedAt.IsZero() {
		integ.CreatedAt = now
	}
	if integ.UpdatedAt.IsZero() {
		integ.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ticket_integrations(`+ticketIntegrationColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, id) DO UPDATE SET
			name = excluded.name,
			provider = excluded.provider,
			enabled = excluded.enabled,
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		integ.ID, integ.WorkspaceID, integ.Name, string(integ.Provider), boolInt(integ.Enabled), encodeStringMap(integ.Config),
		formatTime(integ.CreatedAt), formatTime(integ.UpdatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) UpdateTicketIntegrationAtomic(ctx context.Context, integ models.TicketIntegration, expectedUpdatedAt *time.Time, rejectIfActiveLinks bool) error {
	if integ.WorkspaceID == "" || integ.ID == "" {
		return fmt.Errorf("ticket integration update: workspace_id and id are required")
	}
	now := time.Now().UTC()
	if integ.UpdatedAt.IsZero() {
		integ.UpdatedAt = now
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var existingProvider, existingUpdated string
		err := conn.QueryRowContext(ctx,
			`SELECT provider, updated_at FROM ticket_integrations WHERE workspace_id = ? AND id = ?`,
			integ.WorkspaceID, integ.ID).Scan(&existingProvider, &existingUpdated)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if expectedUpdatedAt != nil && !parseTime(existingUpdated).Equal(expectedUpdatedAt.UTC()) {
			return store.ErrConflict
		}
		if integ.Provider != "" && string(integ.Provider) != existingProvider {
			return store.ErrConflict
		}
		if rejectIfActiveLinks {
			var active int
			if err := conn.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM ticket_links WHERE workspace_id = ? AND integration_id = ? AND (status <> 'closed' OR sync_state <> 'closed')`,
				integ.WorkspaceID, integ.ID).Scan(&active); err != nil {
				return err
			}
			if active > 0 {
				return store.ErrInUse
			}
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE ticket_integrations SET name = ?, provider = ?, enabled = ?, config_json = ?, updated_at = ?
			 WHERE workspace_id = ? AND id = ? AND provider = ? AND updated_at = ?`,
			integ.Name, existingProvider, boolInt(integ.Enabled), encodeStringMap(integ.Config), formatTime(integ.UpdatedAt),
			integ.WorkspaceID, integ.ID, existingProvider, existingUpdated)
		if err != nil {
			return mapConflict(err)
		}
		return conflictIfUnchanged(res)
	})
}

func (s *SQLiteStore) GetTicketIntegration(ctx context.Context, workspaceID, integrationID string) (*models.TicketIntegration, error) {
	integ, err := scanTicketIntegration(s.reader().QueryRowContext(ctx,
		`SELECT `+ticketIntegrationColumns+` FROM ticket_integrations WHERE workspace_id = ? AND id = ?`, workspaceID, integrationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &integ, nil
}

func (s *SQLiteStore) ListTicketIntegrations(ctx context.Context, workspaceID string) ([]models.TicketIntegration, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+ticketIntegrationColumns+` FROM ticket_integrations WHERE workspace_id = ? ORDER BY lower(name) ASC, created_at ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.TicketIntegration{}
	for rows.Next() {
		integ, err := scanTicketIntegration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, integ)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteTicketIntegration(ctx context.Context, workspaceID, integrationID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM ticket_integrations WHERE workspace_id = ? AND id = ?`, workspaceID, integrationID)
	return notFoundIfEmpty(res, err)
}

const ticketLinkColumns = `id, workspace_id, integration_id, dedupe_key, entity_type, entity_id, fingerprint, finding_first_seen_ms, external_id, external_url, status, sync_state, attempt_version, comment_posted, remote_closed, owner_tag, sla_due_at, verified_proof_id, last_error, last_synced_at, created_at, updated_at`

func scanTicketLink(row rowScanner) (models.TicketLink, error) {
	var link models.TicketLink
	var commentPosted, remoteClosed int
	var slaDue, lastSynced sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&link.ID, &link.WorkspaceID, &link.IntegrationID, &link.DedupeKey, &link.EntityType, &link.EntityID,
		&link.Fingerprint, &link.FindingFirstSeenMs, &link.ExternalID, &link.ExternalURL, &link.Status, &link.SyncState,
		&link.AttemptVersion, &commentPosted, &remoteClosed, &link.OwnerTag, &slaDue, &link.VerifiedProofID,
		&link.LastError, &lastSynced, &createdAt, &updatedAt)
	if err != nil {
		return link, err
	}
	link.CommentPosted = commentPosted != 0
	link.RemoteClosed = remoteClosed != 0
	link.SLADueAt = parseNullTime(slaDue)
	link.LastSyncedAt = parseNullTime(lastSynced)
	link.CreatedAt = parseTime(createdAt)
	link.UpdatedAt = parseTime(updatedAt)
	return link, nil
}

func (s *SQLiteStore) ReserveTicketLink(ctx context.Context, params store.TicketLinkReservationParams) (existing *models.TicketLink, reserved bool, attemptVersion int64, err error) {
	now := normalizeNow(params.Now)
	staleAfter := params.StaleAfter
	if staleAfter <= 0 {
		staleAfter = store.TicketLinkReservationStaleAfter
	}
	link := params.Link
	if link.WorkspaceID == "" || link.IntegrationID == "" || link.DedupeKey == "" {
		return nil, false, 0, fmt.Errorf("ticket link reservation: workspace_id, integration_id, and dedupe_key are required")
	}
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if params.ExpectedIntegrationUpdatedAt != nil {
			var enabled int
			var integUpdated string
			if ierr := conn.QueryRowContext(ctx,
				`SELECT enabled, updated_at FROM ticket_integrations WHERE workspace_id = ? AND id = ?`,
				link.WorkspaceID, link.IntegrationID).Scan(&enabled, &integUpdated); errors.Is(ierr, sql.ErrNoRows) {
				return store.ErrNotFound
			} else if ierr != nil {
				return ierr
			} else if enabled == 0 || !parseTime(integUpdated).Equal(params.ExpectedIntegrationUpdatedAt.UTC()) {
				return store.ErrConflict
			}
		}
		row := conn.QueryRowContext(ctx,
			`SELECT `+ticketLinkColumns+` FROM ticket_links WHERE workspace_id = ? AND integration_id = ? AND dedupe_key = ?`,
			link.WorkspaceID, link.IntegrationID, link.DedupeKey)
		ex, scanErr := scanTicketLink(row)
		if errors.Is(scanErr, sql.ErrNoRows) {
			if link.ID == "" {
				link.ID = id.New("tkl")
			}
			if link.Status == "" {
				link.Status = "open"
			}
			link.SyncState = "creating"
			link.AttemptVersion = 1
			if link.CreatedAt.IsZero() {
				link.CreatedAt = now
			}
			link.UpdatedAt = now
			if link.EntityType == "" {
				link.EntityType = "finding"
			}
			_, insertErr := conn.ExecContext(ctx,
				`INSERT INTO ticket_links(`+ticketLinkColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				link.ID, link.WorkspaceID, link.IntegrationID, link.DedupeKey, link.EntityType, link.EntityID, link.Fingerprint,
				link.FindingFirstSeenMs, link.ExternalID, link.ExternalURL, link.Status, link.SyncState, link.AttemptVersion,
				boolInt(link.CommentPosted), boolInt(link.RemoteClosed), link.OwnerTag, timePtrParam(link.SLADueAt),
				link.VerifiedProofID, link.LastError, timePtrParam(link.LastSyncedAt), formatTime(link.CreatedAt), formatTime(link.UpdatedAt))
			if insertErr != nil {
				return mapConflict(insertErr)
			}
			reserved = true
			attemptVersion = 1
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		attemptVersion = ex.AttemptVersion
		exCopy := ex
		existing = &exCopy
		stale := ex.SyncState == "creating" && !ex.UpdatedAt.After(now.Add(-staleAfter))
		failed := ex.SyncState == "failed" || ex.SyncState == "error" || ex.SyncState == "retry"
		if ex.SyncState == "creating" {
			if !stale {
				return store.ErrTicketReservationPending
			}
		} else if !failed {
			return nil
		}
		newAttempt := ex.AttemptVersion + 1
		res, updateErr := conn.ExecContext(ctx,
			`UPDATE ticket_links
			 SET sync_state = 'creating', attempt_version = ?, status = CASE WHEN status = '' THEN 'open' ELSE status END,
			     last_error = '',
			     owner_tag = CASE WHEN ? <> '' THEN ? ELSE owner_tag END,
			     sla_due_at = COALESCE(?, sla_due_at), updated_at = ?
			 WHERE workspace_id = ? AND id = ? AND attempt_version = ? AND sync_state = ?`,
			newAttempt, link.OwnerTag, link.OwnerTag, timePtrParam(link.SLADueAt), formatTime(now),
			link.WorkspaceID, ex.ID, ex.AttemptVersion, ex.SyncState)
		if updateErr != nil {
			return updateErr
		}
		n, rowsErr := res.RowsAffected()
		if rowsErr != nil {
			return rowsErr
		}
		if n != 1 {
			return store.ErrTicketStaleAttempt
		}
		exCopy.SyncState = "creating"
		exCopy.AttemptVersion = newAttempt
		exCopy.LastError = ""
		exCopy.UpdatedAt = now
		existing = &exCopy
		reserved = true
		attemptVersion = newAttempt
		return nil
	})
	if err != nil {
		return existing, reserved, attemptVersion, err
	}
	return existing, reserved, attemptVersion, nil
}

func (s *SQLiteStore) FinalizeTicketLink(ctx context.Context, params store.TicketLinkFinalizeParams) error {
	status := params.Status
	if status == "" {
		status = "open"
	}
	syncState := params.SyncState
	if syncState == "" {
		syncState = "synced"
	}
	updatedAt := normalizeNow(params.UpdatedAt)
	res, err := s.db.ExecContext(ctx,
		`UPDATE ticket_links
		 SET external_id = ?, external_url = ?, status = ?, sync_state = ?, last_error = ?, last_synced_at = ?, updated_at = ?
		 WHERE workspace_id = ? AND id = ? AND sync_state = 'creating' AND attempt_version = ?`,
		params.ExternalID, params.ExternalURL, status, syncState, params.LastError, timePtrParam(params.LastSyncedAt), formatTime(updatedAt),
		params.WorkspaceID, params.LinkID, params.ExpectedAttemptVersion)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	var exists int
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM ticket_links WHERE workspace_id = ? AND id = ?`, params.WorkspaceID, params.LinkID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrTicketStaleAttempt
}

func (s *SQLiteStore) GetTicketLink(ctx context.Context, workspaceID, linkID string) (*models.TicketLink, error) {
	link, err := scanTicketLink(s.reader().QueryRowContext(ctx,
		`SELECT `+ticketLinkColumns+` FROM ticket_links WHERE workspace_id = ? AND id = ?`, workspaceID, linkID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (s *SQLiteStore) GetTicketLinkByDedupeKey(ctx context.Context, workspaceID, integrationID, dedupeKey string) (*models.TicketLink, error) {
	link, err := scanTicketLink(s.reader().QueryRowContext(ctx,
		`SELECT `+ticketLinkColumns+` FROM ticket_links WHERE workspace_id = ? AND integration_id = ? AND dedupe_key = ?`,
		workspaceID, integrationID, dedupeKey))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (s *SQLiteStore) ListTicketLinks(ctx context.Context, workspaceID, integrationID string) ([]models.TicketLink, error) {
	query := `SELECT ` + ticketLinkColumns + ` FROM ticket_links WHERE workspace_id = ?`
	args := []any{workspaceID}
	if integrationID != "" {
		query += ` AND integration_id = ?`
		args = append(args, integrationID)
	}
	query += ` ORDER BY created_at ASC, id ASC`
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.TicketLink{}
	for rows.Next() {
		link, err := scanTicketLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListTicketLinksByEntity(ctx context.Context, workspaceID, entityType, entityID string) ([]models.TicketLink, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+ticketLinkColumns+` FROM ticket_links WHERE workspace_id = ? AND entity_type = ? AND entity_id = ? ORDER BY created_at ASC, id ASC`,
		workspaceID, entityType, entityID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.TicketLink{}
	for rows.Next() {
		link, err := scanTicketLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateTicketLinkSyncState(ctx context.Context, params store.TicketLinkSyncStateParams) error {
	updatedAt := normalizeNow(params.UpdatedAt)
	setAttempt := ""
	if params.IncrementAttemptVersion {
		setAttempt = ", attempt_version = attempt_version + 1"
	}
	query := `UPDATE ticket_links
		 SET status = ?, sync_state = ?, comment_posted = ?, remote_closed = ?, verified_proof_id = ?,
		     owner_tag = ?, sla_due_at = ?, last_error = ?, last_synced_at = ?, updated_at = ?` + setAttempt + `
		 WHERE workspace_id = ? AND id = ?`
	args := []any{
		params.Status, params.SyncState, boolInt(params.CommentPosted), boolInt(params.RemoteClosed), params.VerifiedProofID,
		params.OwnerTag, timePtrParam(params.SLADueAt), params.LastError, timePtrParam(params.LastSyncedAt), formatTime(updatedAt),
		params.WorkspaceID, params.LinkID,
	}
	if params.RequireNotClosed {
		query += ` AND status <> 'closed' AND sync_state NOT IN ('closing', 'close_pending', 'closed')`
	}
	if params.ExpectedAttemptVersion > 0 {
		query += ` AND attempt_version = ?`
		args = append(args, params.ExpectedAttemptVersion)
	}
	if len(params.AllowedStates) > 0 {
		placeholders := make([]string, len(params.AllowedStates))
		for i, state := range params.AllowedStates {
			placeholders[i] = "?"
			args = append(args, state)
		}
		allowed := `sync_state IN (` + strings.Join(placeholders, ",") + `)`
		if params.StaleClosingBefore != nil {
			allowed = `(` + allowed + ` OR (sync_state = 'closing' AND updated_at <= ?))`
			args = append(args, formatTime(params.StaleClosingBefore.UTC()))
		}
		query += ` AND ` + allowed
	}
	res, err := s.db.ExecContext(ctx, query, args...)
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
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM ticket_links WHERE workspace_id = ? AND id = ?`, params.WorkspaceID, params.LinkID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

// ChatOps integrations and replay protection

const chatOpsIntegrationColumns = `id, workspace_id, name, provider, enabled, external_tenant_id, signing_secret, created_at, updated_at`

func scanChatOpsIntegration(row rowScanner) (models.ChatOpsIntegration, error) {
	var integ models.ChatOpsIntegration
	var provider, createdAt, updatedAt string
	var enabled int
	err := row.Scan(&integ.ID, &integ.WorkspaceID, &integ.Name, &provider, &enabled, &integ.ExternalTenantID,
		&integ.SigningSecret, &createdAt, &updatedAt)
	if err != nil {
		return integ, err
	}
	integ.Provider = models.ChatOpsProvider(provider)
	integ.Enabled = enabled != 0
	integ.SigningSecretConfigured = integ.SigningSecret != ""
	if integ.SigningSecret != "" {
		integ.SigningSecretMasked = secret.Mask(integ.SigningSecret, 8)
	}
	integ.CreatedAt = parseTime(createdAt)
	integ.UpdatedAt = parseTime(updatedAt)
	return integ, nil
}

func (s *SQLiteStore) UpsertChatOpsIntegration(ctx context.Context, integ models.ChatOpsIntegration) error {
	if integ.WorkspaceID == "" {
		return fmt.Errorf("chatops integration: workspace_id is required")
	}
	if integ.ID == "" {
		integ.ID = id.New("cho")
	}
	now := time.Now().UTC()
	if integ.CreatedAt.IsZero() {
		integ.CreatedAt = now
	}
	if integ.UpdatedAt.IsZero() {
		integ.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO chatops_integrations(`+chatOpsIntegrationColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, id) DO UPDATE SET
			name = excluded.name,
			provider = excluded.provider,
			enabled = excluded.enabled,
			external_tenant_id = excluded.external_tenant_id,
			signing_secret = excluded.signing_secret,
			updated_at = excluded.updated_at`,
		integ.ID, integ.WorkspaceID, integ.Name, string(integ.Provider), boolInt(integ.Enabled), integ.ExternalTenantID,
		integ.SigningSecret, formatTime(integ.CreatedAt), formatTime(integ.UpdatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) UpdateChatOpsIntegrationClearingLinksAtomic(ctx context.Context, integ models.ChatOpsIntegration) error {
	if integ.WorkspaceID == "" || integ.ID == "" {
		return fmt.Errorf("chatops integration update: workspace_id and id are required")
	}
	now := time.Now().UTC()
	if integ.UpdatedAt.IsZero() {
		integ.UpdatedAt = now
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var existingProvider, existingTenant, existingSecret string
		err := conn.QueryRowContext(ctx,
			`SELECT provider, external_tenant_id, signing_secret FROM chatops_integrations WHERE workspace_id = ? AND id = ?`,
			integ.WorkspaceID, integ.ID).Scan(&existingProvider, &existingTenant, &existingSecret)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if integ.Provider != "" && string(integ.Provider) != existingProvider {
			return store.ErrConflict
		}
		tenantChanged := integ.ExternalTenantID != existingTenant
		secretChanged := integ.SigningSecret != "" && integ.SigningSecret != existingSecret
		newSecret := existingSecret
		if integ.SigningSecret != "" {
			newSecret = integ.SigningSecret
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE chatops_integrations SET name = ?, enabled = ?, external_tenant_id = ?, signing_secret = ?, updated_at = ?
			 WHERE workspace_id = ? AND id = ?`,
			integ.Name, boolInt(integ.Enabled), integ.ExternalTenantID, newSecret, formatTime(integ.UpdatedAt),
			integ.WorkspaceID, integ.ID); err != nil {
			return mapConflict(err)
		}
		if tenantChanged || secretChanged {
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ?`, integ.WorkspaceID, integ.ID); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM chatops_replay_cache WHERE workspace_id = ? AND integration_id = ?`, integ.WorkspaceID, integ.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) UpdateChatOpsIntegrationAtomic(ctx context.Context, params store.ChatOpsIntegrationUpdateParams) error {
	integ := params.Integration
	if integ.WorkspaceID == "" || integ.ID == "" {
		return fmt.Errorf("chatops integration update: workspace_id and id are required")
	}
	now := time.Now().UTC()
	if integ.UpdatedAt.IsZero() {
		integ.UpdatedAt = now
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var existingProvider, existingTenant, existingSecret, existingUpdated string
		err := conn.QueryRowContext(ctx,
			`SELECT provider, external_tenant_id, signing_secret, updated_at FROM chatops_integrations WHERE workspace_id = ? AND id = ?`,
			integ.WorkspaceID, integ.ID).Scan(&existingProvider, &existingTenant, &existingSecret, &existingUpdated)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if params.ExpectedUpdatedAt != nil && !parseTime(existingUpdated).Equal(params.ExpectedUpdatedAt.UTC()) {
			return store.ErrConflict
		}
		if integ.Provider != "" && string(integ.Provider) != existingProvider {
			return store.ErrConflict
		}
		tenantChanged := integ.ExternalTenantID != existingTenant
		secretChanged := integ.SigningSecret != "" && integ.SigningSecret != existingSecret
		newSecret := existingSecret
		if integ.SigningSecret != "" {
			newSecret = integ.SigningSecret
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE chatops_integrations SET name = ?, enabled = ?, external_tenant_id = ?, signing_secret = ?, updated_at = ?
			 WHERE workspace_id = ? AND id = ?`,
			integ.Name, boolInt(integ.Enabled), integ.ExternalTenantID, newSecret, formatTime(integ.UpdatedAt),
			integ.WorkspaceID, integ.ID); err != nil {
			return mapConflict(err)
		}
		if params.ClearLinks || tenantChanged || secretChanged {
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ?`, integ.WorkspaceID, integ.ID); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx,
				`DELETE FROM chatops_replay_cache WHERE workspace_id = ? AND integration_id = ?`, integ.WorkspaceID, integ.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *SQLiteStore) GetChatOpsIntegration(ctx context.Context, workspaceID, integrationID string) (*models.ChatOpsIntegration, error) {
	integ, err := scanChatOpsIntegration(s.reader().QueryRowContext(ctx,
		`SELECT `+chatOpsIntegrationColumns+` FROM chatops_integrations WHERE workspace_id = ? AND id = ?`, workspaceID, integrationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &integ, nil
}

func (s *SQLiteStore) GetChatOpsIntegrationByIDGlobal(ctx context.Context, integrationID string) (*models.ChatOpsIntegration, error) {
	integ, err := scanChatOpsIntegration(s.reader().QueryRowContext(ctx,
		`SELECT `+chatOpsIntegrationColumns+` FROM chatops_integrations WHERE id = ?`, integrationID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &integ, nil
}

func (s *SQLiteStore) ListChatOpsIntegrations(ctx context.Context, workspaceID string) ([]models.ChatOpsIntegration, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+chatOpsIntegrationColumns+` FROM chatops_integrations WHERE workspace_id = ? ORDER BY lower(name) ASC, created_at ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ChatOpsIntegration{}
	for rows.Next() {
		integ, err := scanChatOpsIntegration(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, integ)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteChatOpsIntegration(ctx context.Context, workspaceID, integrationID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM chatops_integrations WHERE workspace_id = ? AND id = ?`, workspaceID, integrationID)
	return notFoundIfEmpty(res, err)
}

const chatOpsUserLinkColumns = `workspace_id, integration_id, provider, external_tenant_id, external_user_id, user_id, created_at`

func scanChatOpsUserLink(row rowScanner) (models.ChatOpsUserLink, error) {
	var link models.ChatOpsUserLink
	var provider, createdAt string
	err := row.Scan(&link.WorkspaceID, &link.IntegrationID, &provider, &link.ExternalTenantID, &link.ExternalUserID, &link.UserID, &createdAt)
	if err != nil {
		return link, err
	}
	link.Provider = models.ChatOpsProvider(provider)
	link.CreatedAt = parseTime(createdAt)
	return link, nil
}

func (s *SQLiteStore) UpsertChatOpsUserLink(ctx context.Context, link models.ChatOpsUserLink) error {
	if link.WorkspaceID == "" || link.IntegrationID == "" || link.ExternalUserID == "" || link.UserID == "" {
		return fmt.Errorf("chatops user link: workspace_id, integration_id, external_user_id, and user_id are required")
	}
	if link.CreatedAt.IsZero() {
		link.CreatedAt = time.Now().UTC()
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var provider, tenant string
		err := conn.QueryRowContext(ctx,
			`SELECT provider, external_tenant_id FROM chatops_integrations WHERE workspace_id = ? AND id = ?`,
			link.WorkspaceID, link.IntegrationID).Scan(&provider, &tenant)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if string(link.Provider) != provider || link.ExternalTenantID != tenant {
			return store.ErrConflict
		}
		_, err = conn.ExecContext(ctx,
			`INSERT INTO chatops_user_links(`+chatOpsUserLinkColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(workspace_id, integration_id, external_user_id) DO UPDATE SET
				provider = excluded.provider,
				external_tenant_id = excluded.external_tenant_id,
				user_id = excluded.user_id`,
			link.WorkspaceID, link.IntegrationID, string(link.Provider), link.ExternalTenantID, link.ExternalUserID, link.UserID, formatTime(link.CreatedAt))
		return mapConflict(err)
	})
}

func (s *SQLiteStore) GetChatOpsUserLink(ctx context.Context, workspaceID, integrationID, externalUserID string) (*models.ChatOpsUserLink, error) {
	link, err := scanChatOpsUserLink(s.reader().QueryRowContext(ctx,
		`SELECT `+chatOpsUserLinkColumns+` FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ? AND external_user_id = ?`,
		workspaceID, integrationID, externalUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &link, nil
}

func (s *SQLiteStore) ListChatOpsUserLinks(ctx context.Context, workspaceID, integrationID string) ([]models.ChatOpsUserLink, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+chatOpsUserLinkColumns+` FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ? ORDER BY created_at ASC, external_user_id ASC`,
		workspaceID, integrationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ChatOpsUserLink{}
	for rows.Next() {
		link, err := scanChatOpsUserLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteChatOpsUserLink(ctx context.Context, workspaceID, integrationID, externalUserID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ? AND external_user_id = ?`,
		workspaceID, integrationID, externalUserID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) ClaimChatOpsReplayKey(ctx context.Context, params store.ChatOpsReplayClaimParams) (bool, error) {
	now := normalizeNow(params.Now)
	claimed := false
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM chatops_replay_cache WHERE rowid IN (SELECT rowid FROM chatops_replay_cache WHERE expires_at <= ? LIMIT 500)`,
			formatTime(now)); err != nil {
			return err
		}
		var expiresRaw string
		err := conn.QueryRowContext(ctx,
			`SELECT expires_at FROM chatops_replay_cache WHERE workspace_id = ? AND integration_id = ? AND provider = ? AND replay_key = ?`,
			params.WorkspaceID, params.IntegrationID, string(params.Provider), params.ReplayKey).Scan(&expiresRaw)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO chatops_replay_cache(workspace_id, integration_id, provider, replay_key, expires_at) VALUES(?, ?, ?, ?, ?)`,
				params.WorkspaceID, params.IntegrationID, string(params.Provider), params.ReplayKey, formatTime(params.ExpiresAt)); err != nil {
				return mapConflict(err)
			}
			claimed = true
			return nil
		}
		if err != nil {
			return err
		}
		if parseTime(expiresRaw).After(now) {
			return nil
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE chatops_replay_cache SET expires_at = ? WHERE workspace_id = ? AND integration_id = ? AND provider = ? AND replay_key = ?`,
			formatTime(params.ExpiresAt), params.WorkspaceID, params.IntegrationID, string(params.Provider), params.ReplayKey); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return claimed, nil
}

func verifyChatOpsAuthConn(ctx context.Context, conn *sql.Conn, workspaceID string, check *store.ChatOpsAuthCheck) error {
	if check == nil {
		return nil
	}
	workspaceID = strings.TrimSpace(workspaceID)
	integrationID := strings.TrimSpace(check.IntegrationID)
	if workspaceID == "" || integrationID == "" {
		return store.ErrForbidden
	}
	var enabled int
	var provider, tenant string
	err := conn.QueryRowContext(ctx,
		`SELECT enabled, provider, external_tenant_id FROM chatops_integrations WHERE workspace_id = ? AND id = ?`,
		workspaceID, integrationID).Scan(&enabled, &provider, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	if enabled == 0 || provider != string(check.Provider) || tenant != check.ExternalTenantID {
		return store.ErrForbidden
	}
	externalUserID := strings.TrimSpace(check.ExternalUserID)
	if externalUserID == "" {
		return store.ErrForbidden
	}
	var linkUserID, linkProvider, linkTenant string
	err = conn.QueryRowContext(ctx,
		`SELECT user_id, provider, external_tenant_id FROM chatops_user_links WHERE workspace_id = ? AND integration_id = ? AND external_user_id = ?`,
		workspaceID, integrationID, externalUserID).Scan(&linkUserID, &linkProvider, &linkTenant)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	linkUserID = strings.TrimSpace(linkUserID)
	if linkUserID == "" || linkProvider != string(check.Provider) || linkTenant != check.ExternalTenantID {
		return store.ErrForbidden
	}
	if claimed := strings.TrimSpace(check.UserID); claimed != "" && claimed != linkUserID {
		return store.ErrForbidden
	}
	var email string
	err = conn.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, linkUserID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	denied, err := isSCIMDeniedQ(ctx, conn, workspaceID, linkUserID, email)
	if err != nil {
		return err
	}
	if denied {
		return store.ErrForbidden
	}
	var permsJSON string
	err = conn.QueryRowContext(ctx,
		`SELECT wr.permissions_json FROM workspace_members wm
		 JOIN workspace_roles wr ON wr.id = wm.role_id AND wr.workspace_id = wm.workspace_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, linkUserID).Scan(&permsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrForbidden
	}
	if err != nil {
		return err
	}
	if required := strings.TrimSpace(check.RequiredPerm); required != "" && !permContains(decodeStrings(permsJSON), required) {
		return store.ErrForbidden
	}
	return nil
}

func (s *SQLiteStore) AcknowledgeCaseWithAuditAtomic(ctx context.Context, params store.ChatOpsAcknowledgeParams) (*models.Case, *store.GovernanceAuditAppendResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	caseID := strings.TrimSpace(params.CaseID)
	if workspaceID == "" || caseID == "" {
		return nil, nil, fmt.Errorf("chatops acknowledge: workspace_id and case_id are required")
	}
	now := normalizeNow(params.Now)
	nowMs := now.UnixMilli()
	var result models.Case
	var auditRes *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := verifyChatOpsAuthConn(ctx, conn, workspaceID, params.AuthCheck); err != nil {
			return err
		}
		c, err := loadCaseByIDTx(ctx, conn, workspaceID, caseID)
		if err != nil {
			return err
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			return store.ErrCaseDetached
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
			return store.ErrInvalidTransition
		}
		if c.State != models.CaseStateOpen && c.State != models.CaseStateInvestigating {
			return store.ErrInvalidTransition
		}
		if !(c.AcknowledgedBy == params.Actor && c.State == models.CaseStateInvestigating) {
			txNowMs := nowMs
			if c.UpdatedMs > txNowMs {
				txNowMs = c.UpdatedMs
			}
			deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "acknowledge", txNowMs)
			if err != nil {
				return err
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, acknowledged_by = ?, acknowledged_ms = ?, updated_ms = ?, delivery_state_json = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				string(models.CaseStateInvestigating), params.Actor, txNowMs, txNowMs, deliveryJSON, workspaceID, caseID, c.Version)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrStaleCaseVersion
			}
			outboxItems := appendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem)
			if err := insertOutboxItemsTx(ctx, conn, outboxItems, workspaceID, nowMs); err != nil {
				return err
			}
		}
		if c.HostID != "" {
			if err := invalidateHostCaseVerificationTx(ctx, conn, workspaceID, map[string]struct{}{c.HostID: {}}); err != nil {
				return err
			}
		}
		loaded, err := loadCaseByIDTx(ctx, conn, workspaceID, caseID)
		if err != nil {
			return err
		}
		result = loaded
		audit := params.Audit
		if audit.WorkspaceID == "" {
			audit.WorkspaceID = workspaceID
		}
		if audit.Now.IsZero() {
			audit.Now = now
		}
		ar, err := appendGovernanceAuditConn(ctx, conn, audit)
		if err != nil {
			return err
		}
		auditRes = ar
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &result, auditRes, nil
}

func (s *SQLiteStore) UpsertSuppressionWithAuditAtomic(ctx context.Context, params store.SuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	sup := params.Suppression
	if strings.TrimSpace(sup.WorkspaceID) == "" {
		return nil, fmt.Errorf("suppression upsert: workspace_id is required")
	}
	defer s.invalidateSuppressionExpiry(sup.WorkspaceID)
	now := normalizeNow(params.Audit.Now)
	var auditRes *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := verifyChatOpsAuthConn(ctx, conn, sup.WorkspaceID, params.AuthCheck); err != nil {
			return err
		}
		if _, err := upsertSuppressionConn(ctx, conn, sup, now); err != nil {
			return err
		}
		audit := params.Audit
		if audit.WorkspaceID == "" {
			audit.WorkspaceID = sup.WorkspaceID
		}
		if audit.Now.IsZero() {
			audit.Now = now
		}
		ar, err := appendGovernanceAuditConn(ctx, conn, audit)
		if err != nil {
			return err
		}
		auditRes = ar
		return nil
	})
	if err != nil {
		return nil, err
	}
	return auditRes, nil
}

func (s *SQLiteStore) DeleteSuppressionWithAuditAtomic(ctx context.Context, params store.DeleteSuppressionWithAuditParams) (*store.GovernanceAuditAppendResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	fingerprint := strings.TrimSpace(params.Fingerprint)
	if workspaceID == "" || fingerprint == "" {
		return nil, fmt.Errorf("suppression delete: workspace_id and fingerprint are required")
	}
	defer s.invalidateSuppressionExpiry(workspaceID)
	now := normalizeNow(params.Audit.Now)
	var auditRes *store.GovernanceAuditAppendResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		hostIDs := map[string]struct{}{}
		var existingHostID string
		err := conn.QueryRowContext(ctx,
			`SELECT host_id FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, workspaceID, fingerprint).Scan(&existingHostID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if existingHostID != "" {
			hostIDs[existingHostID] = struct{}{}
		}
		if err := queryFindingHostIDsTx(ctx, conn, hostIDs,
			`SELECT DISTINCT host_id FROM findings WHERE workspace_id = ? AND fingerprint = ? AND status = 'suppressed'`,
			workspaceID, fingerprint); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM suppressions WHERE workspace_id = ? AND fingerprint = ?`, workspaceID, fingerprint); err != nil {
			return err
		}
		changedHosts, err := reconcileSuppressionStatusQ(ctx, conn, workspaceID, now, "", fingerprint, false)
		if err != nil {
			return err
		}
		for hostID := range changedHosts {
			hostIDs[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, hostIDs, now); err != nil {
			return err
		}
		audit := params.Audit
		if audit.WorkspaceID == "" {
			audit.WorkspaceID = workspaceID
		}
		if audit.Now.IsZero() {
			audit.Now = now
		}
		ar, err := appendGovernanceAuditConn(ctx, conn, audit)
		if err != nil {
			return err
		}
		auditRes = ar
		return nil
	})
	if err != nil {
		return nil, err
	}
	return auditRes, nil
}

// SAML providers and authentication transactions

const samlProviderColumns = `id, workspace_id, name, enabled, sp_entity_id, idp_entity_id, idp_sso_url, idp_sso_binding, idp_certs_pem, nameid_format, group_attribute, email_attribute, role_mappings_json, default_role, auto_provision, allowed_domains_json, clock_skew_seconds, created_at, updated_at`

const defaultSAMLNameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

func scanSAMLProvider(row rowScanner) (models.SAMLProvider, error) {
	var p models.SAMLProvider
	var roleMappings, allowedDomains, createdAt, updatedAt string
	var enabled, autoProvision int
	err := row.Scan(&p.ID, &p.WorkspaceID, &p.Name, &enabled, &p.SPEntityID, &p.IDPEntityID, &p.IDPSSOURL,
		&p.IDPSSOBinding, &p.IDPCertsPEM, &p.NameIDFormat, &p.GroupAttribute, &p.EmailAttribute,
		&roleMappings, &p.DefaultRole, &autoProvision, &allowedDomains, &p.ClockSkewSeconds, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.Enabled = enabled != 0
	p.AutoProvision = autoProvision != 0
	p.RoleMappings = decodeStringMap(roleMappings)
	p.AllowedDomains = decodeStrings(allowedDomains)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *SQLiteStore) UpsertSAMLProvider(ctx context.Context, provider models.SAMLProvider) error {
	if provider.WorkspaceID == "" {
		return fmt.Errorf("saml provider: workspace_id is required")
	}
	if provider.ID == "" {
		provider.ID = id.New("saml")
	}
	if provider.IDPSSOBinding == "" {
		provider.IDPSSOBinding = "redirect"
	}
	if provider.NameIDFormat == "" {
		provider.NameIDFormat = defaultSAMLNameIDFormat
	}
	if provider.GroupAttribute == "" {
		provider.GroupAttribute = "groups"
	}
	if provider.EmailAttribute == "" {
		provider.EmailAttribute = "email"
	}
	if provider.ClockSkewSeconds < 0 {
		provider.ClockSkewSeconds = 120
	}
	now := time.Now().UTC()
	if provider.CreatedAt.IsZero() {
		provider.CreatedAt = now
	}
	if provider.UpdatedAt.IsZero() {
		provider.UpdatedAt = now
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO saml_providers(`+samlProviderColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, id) DO UPDATE SET
			name = excluded.name,
			enabled = excluded.enabled,
			sp_entity_id = excluded.sp_entity_id,
			idp_entity_id = excluded.idp_entity_id,
			idp_sso_url = excluded.idp_sso_url,
			idp_sso_binding = excluded.idp_sso_binding,
			idp_certs_pem = excluded.idp_certs_pem,
			nameid_format = excluded.nameid_format,
			group_attribute = excluded.group_attribute,
			email_attribute = excluded.email_attribute,
			role_mappings_json = excluded.role_mappings_json,
			default_role = excluded.default_role,
			auto_provision = excluded.auto_provision,
			allowed_domains_json = excluded.allowed_domains_json,
			clock_skew_seconds = excluded.clock_skew_seconds,
			updated_at = excluded.updated_at`,
		provider.ID, provider.WorkspaceID, provider.Name, boolInt(provider.Enabled), provider.SPEntityID, provider.IDPEntityID,
		provider.IDPSSOURL, provider.IDPSSOBinding, provider.IDPCertsPEM, provider.NameIDFormat, provider.GroupAttribute,
		provider.EmailAttribute, encodeStringMap(provider.RoleMappings), provider.DefaultRole, boolInt(provider.AutoProvision),
		encodeStrings(provider.AllowedDomains), provider.ClockSkewSeconds, formatTime(provider.CreatedAt), formatTime(provider.UpdatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetSAMLProvider(ctx context.Context, workspaceID, providerID string) (*models.SAMLProvider, error) {
	p, err := scanSAMLProvider(s.reader().QueryRowContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE workspace_id = ? AND id = ?`, workspaceID, providerID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *SQLiteStore) GetSAMLProviderByIDGlobal(ctx context.Context, providerID string) (*models.SAMLProvider, error) {
	p, err := scanSAMLProvider(s.reader().QueryRowContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE id = ?`, providerID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *SQLiteStore) ListSAMLProviders(ctx context.Context, workspaceID string) ([]models.SAMLProvider, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+samlProviderColumns+` FROM saml_providers WHERE workspace_id = ? ORDER BY lower(name) ASC, created_at ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SAMLProvider{}
	for rows.Next() {
		p, err := scanSAMLProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteSAMLProvider(ctx context.Context, workspaceID, providerID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM saml_providers WHERE workspace_id = ? AND id = ?`, workspaceID, providerID)
	return notFoundIfEmpty(res, err)
}

const samlAuthnRequestColumns = `request_id, workspace_id, provider_id, relay_state_hash, csrf_nonce_hash, return_to, acs_url, expires_at, consumed_at, created_at`

func scanSAMLAuthnRequest(row rowScanner) (models.SAMLAuthnRequest, error) {
	var req models.SAMLAuthnRequest
	var consumed sql.NullString
	var expiresAt, createdAt string
	err := row.Scan(&req.RequestID, &req.WorkspaceID, &req.ProviderID, &req.RelayStateHash, &req.CSRFNonceHash,
		&req.ReturnTo, &req.ACSURL, &expiresAt, &consumed, &createdAt)
	if err != nil {
		return req, err
	}
	req.ExpiresAt = parseTime(expiresAt)
	req.ConsumedAt = parseNullTime(consumed)
	req.CreatedAt = parseTime(createdAt)
	return req, nil
}

func (s *SQLiteStore) CreateSAMLAuthnRequest(ctx context.Context, req models.SAMLAuthnRequest) error {
	if req.RequestID == "" || req.WorkspaceID == "" || req.ProviderID == "" {
		return fmt.Errorf("saml authn request: request_id, workspace_id, and provider_id are required")
	}
	if req.ReturnTo == "" {
		req.ReturnTo = "/"
	}
	if req.CreatedAt.IsZero() {
		req.CreatedAt = time.Now().UTC()
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM saml_authn_requests WHERE rowid IN (SELECT rowid FROM saml_authn_requests WHERE expires_at <= ? LIMIT 500)`,
		formatTime(req.CreatedAt)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO saml_authn_requests(`+samlAuthnRequestColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		req.RequestID, req.WorkspaceID, req.ProviderID, req.RelayStateHash, req.CSRFNonceHash, req.ReturnTo, req.ACSURL,
		formatTime(req.ExpiresAt), timePtrParam(req.ConsumedAt), formatTime(req.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) ConsumeSAMLAuthnRequest(ctx context.Context, params store.SAMLAuthnConsumeParams) (*models.SAMLAuthnRequest, error) {
	now := normalizeNow(params.Now)
	var consumed *models.SAMLAuthnRequest
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		req, err := scanSAMLAuthnRequest(conn.QueryRowContext(ctx,
			`SELECT `+samlAuthnRequestColumns+` FROM saml_authn_requests WHERE request_id = ?`, params.RequestID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if req.WorkspaceID != params.WorkspaceID || req.ProviderID != params.ProviderID {
			return store.ErrNotFound
		}
		if subtle.ConstantTimeCompare([]byte(req.RelayStateHash), []byte(params.RelayStateHash)) != 1 ||
			subtle.ConstantTimeCompare([]byte(req.CSRFNonceHash), []byte(params.CSRFNonceHash)) != 1 {
			return store.ErrNotFound
		}
		if req.ConsumedAt != nil {
			return store.ErrConflict
		}
		if !req.ExpiresAt.After(now) {
			return store.ErrTokenExpired
		}
		res, err := conn.ExecContext(ctx,
			`UPDATE saml_authn_requests SET consumed_at = ? WHERE request_id = ? AND consumed_at IS NULL`,
			formatTime(now), params.RequestID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return store.ErrConflict
		}
		at := now
		req.ConsumedAt = &at
		consumed = &req
		return nil
	})
	if err != nil {
		return nil, err
	}
	return consumed, nil
}

func (s *SQLiteStore) RecordSAMLAssertionReplay(ctx context.Context, params store.SAMLAssertionReplayParams) error {
	recordedAt := normalizeNow(params.RecordedAt)
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM saml_assertion_replays WHERE rowid IN (SELECT rowid FROM saml_assertion_replays WHERE expires_at <= ? LIMIT 500)`,
			formatTime(recordedAt)); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM saml_assertion_replays WHERE workspace_id = ? AND provider_id = ? AND assertion_id = ? AND expires_at <= ?`,
			params.WorkspaceID, params.ProviderID, params.AssertionID, formatTime(recordedAt)); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx,
			`INSERT INTO saml_assertion_replays(workspace_id, provider_id, assertion_id, expires_at, recorded_at) VALUES(?, ?, ?, ?, ?)`,
			params.WorkspaceID, params.ProviderID, params.AssertionID, formatTime(params.ExpiresAt), formatTime(recordedAt))
		if err != nil {
			if isConflict(err) {
				return store.ErrSAMLAssertionReplay
			}
			return err
		}
		return nil
	})
	return err
}

func userByIDQ(ctx context.Context, q querier, userID string) (*models.User, error) {
	u, err := scanUserRow(q.QueryRowContext(ctx,
		`SELECT id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at FROM users WHERE id = ?`, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *SQLiteStore) ReconcileSAMLUser(ctx context.Context, params store.SAMLReconcileParams) (*store.SAMLReconcileResult, error) {
	params.WorkspaceID = strings.TrimSpace(params.WorkspaceID)
	params.ProviderID = strings.TrimSpace(params.ProviderID)
	params.IDPEntityID = strings.TrimSpace(params.IDPEntityID)
	params.Subject = strings.TrimSpace(params.Subject)
	params.Email = strings.ToLower(strings.TrimSpace(params.Email))
	if params.WorkspaceID == "" || params.ProviderID == "" || params.IDPEntityID == "" || params.Subject == "" || params.Email == "" {
		return nil, fmt.Errorf("saml reconcile: workspace_id, provider_id, idp_entity_id, subject, and email are required")
	}
	now := normalizeNow(params.Now)
	var result *store.SAMLReconcileResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var providerExists int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM saml_providers WHERE workspace_id = ? AND id = ?`, params.WorkspaceID, params.ProviderID).Scan(&providerExists); err != nil {
			return err
		}
		if providerExists == 0 {
			return store.ErrNotFound
		}
		if err := seedSystemRolesTx(ctx, conn, params.WorkspaceID, now); err != nil {
			return err
		}
		if denied, err := isSCIMDeniedQ(ctx, conn, params.WorkspaceID, "", params.Email); err != nil {
			return err
		} else if denied {
			return samlUserDisabledError()
		}

		roleName := strings.ToLower(strings.TrimSpace(params.RoleName))
		requestedRole, requestedErr := resolveWorkspaceRoleQ(ctx, conn, params.WorkspaceID, roleName)
		if errors.Is(requestedErr, store.ErrNotFound) {
			requestedRole = nil
		} else if requestedErr != nil {
			return requestedErr
		}
		if requestedRole != nil && requestedRole.IsOwner {
			requestedRole = nil
		}

		var boundUserID, boundEmail string
		err := conn.QueryRowContext(ctx,
			`SELECT user_id, email FROM saml_identities WHERE workspace_id = ? AND provider_id = ? AND idp_entity_id = ? AND subject = ?`,
			params.WorkspaceID, params.ProviderID, params.IDPEntityID, params.Subject).Scan(&boundUserID, &boundEmail)
		switch {
		case err == nil:
			if !params.AutoProvision {
				_, memberExists, err := loadMembershipRoleQ(ctx, conn, params.WorkspaceID, boundUserID)
				if err != nil {
					return err
				}
				if !memberExists {
					return store.ErrSAMLUserNotProvisioned
				}
			}
			if denied, err := isSCIMDeniedQ(ctx, conn, params.WorkspaceID, boundUserID, params.Email); err != nil {
				return err
			} else if denied {
				return samlUserDisabledError()
			}
			user, err := userByIDQ(ctx, conn, boundUserID)
			if err != nil {
				return err
			}
			if denied, err := isSCIMDeniedQ(ctx, conn, params.WorkspaceID, boundUserID, user.Email); err != nil {
				return err
			} else if denied {
				return samlUserDisabledError()
			}
			if err := ensureSAMLMembershipRoleConn(ctx, conn, params.WorkspaceID, user.ID, requestedRole, now); err != nil {
				return err
			}
			if !strings.EqualFold(boundEmail, params.Email) {
				if _, err := conn.ExecContext(ctx,
					`UPDATE saml_identities SET email = ?, updated_at = ? WHERE workspace_id = ? AND provider_id = ? AND idp_entity_id = ? AND subject = ?`,
					params.Email, formatTime(now), params.WorkspaceID, params.ProviderID, params.IDPEntityID, params.Subject); err != nil {
					return err
				}
			}
			user.WorkspaceID = params.WorkspaceID
			result = &store.SAMLReconcileResult{User: *user, Provisioned: false}
			return nil
		case errors.Is(err, sql.ErrNoRows):
		default:
			return err
		}

		var existing *models.User
		existing, err = scanUserRow(conn.QueryRowContext(ctx,
			`SELECT u.id, u.workspace_id, u.email, u.password_hash, u.role, u.auth_provider, u.oidc_issuer, u.oidc_subject, u.created_at
			 FROM users u JOIN workspace_members wm ON wm.user_id = u.id AND wm.workspace_id = ?
			 WHERE lower(u.email) = lower(?) ORDER BY u.created_at ASC LIMIT 1`, params.WorkspaceID, params.Email))
		if errors.Is(err, sql.ErrNoRows) {
			existing = nil
		} else if err != nil {
			return err
		}

		if existing != nil {
			if denied, err := isSCIMDeniedQ(ctx, conn, params.WorkspaceID, existing.ID, existing.Email); err != nil {
				return err
			} else if denied {
				return samlUserDisabledError()
			}
			var conflict int
			if err := conn.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM saml_identities WHERE workspace_id = ? AND provider_id = ? AND user_id = ?`,
				params.WorkspaceID, params.ProviderID, existing.ID).Scan(&conflict); err != nil {
				return err
			}
			if conflict > 0 {
				return store.ErrSAMLIdentityConflict
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO saml_identities(workspace_id, provider_id, idp_entity_id, subject, user_id, email, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
				params.WorkspaceID, params.ProviderID, params.IDPEntityID, params.Subject, existing.ID, params.Email, formatTime(now), formatTime(now)); err != nil {
				if isConflict(err) {
					return store.ErrSAMLIdentityConflict
				}
				return err
			}
			if err := ensureSAMLMembershipRoleConn(ctx, conn, params.WorkspaceID, existing.ID, requestedRole, now); err != nil {
				return err
			}
			existing.WorkspaceID = params.WorkspaceID
			result = &store.SAMLReconcileResult{User: *existing, Provisioned: false}
			return nil
		}

		if !params.AutoProvision {
			return store.ErrSAMLUserNotProvisioned
		}
		newUserID := strings.TrimSpace(params.NewUserID)
		if newUserID == "" {
			newUserID = id.New("usr")
		}
		var duplicateEmail int
		if err := conn.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE workspace_id = ? AND lower(email) = lower(?)`, params.WorkspaceID, params.Email).Scan(&duplicateEmail); err != nil {
			return err
		}
		if duplicateEmail > 0 {
			return store.ErrSAMLIdentityConflict
		}
		role := requestedRole
		if role == nil {
			memberRole, err := resolveWorkspaceRoleQ(ctx, conn, params.WorkspaceID, models.SystemRoleMember)
			if err != nil {
				return err
			}
			role = memberRole
		}
		newUser := models.User{
			ID:           newUserID,
			WorkspaceID:  params.WorkspaceID,
			Email:        params.Email,
			Role:         role.Name,
			AuthProvider: "saml",
			CreatedAt:    now,
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, '', ?, 'saml', '', '', ?)`,
			newUser.ID, newUser.WorkspaceID, newUser.Email, newUser.Role, formatTime(now)); err != nil {
			return mapConflict(err)
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO saml_identities(workspace_id, provider_id, idp_entity_id, subject, user_id, email, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			params.WorkspaceID, params.ProviderID, params.IDPEntityID, params.Subject, newUser.ID, params.Email, formatTime(now), formatTime(now)); err != nil {
			if isConflict(err) {
				return store.ErrSAMLIdentityConflict
			}
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
			 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
			params.WorkspaceID, newUser.ID, role.ID, formatTime(now)); err != nil {
			return mapConflict(err)
		}
		result = &store.SAMLReconcileResult{User: newUser, Provisioned: true}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func ensureSAMLMembershipRoleConn(ctx context.Context, conn *sql.Conn, workspaceID, userID string, requested *wsRoleInfo, now time.Time) error {
	current, exists, err := loadMembershipRoleQ(ctx, conn, workspaceID, userID)
	if err != nil {
		return err
	}
	if exists && current.IsOwner {
		return nil
	}
	mapped, mappedCount, err := scimMappedRoleForUserQ(ctx, conn, workspaceID, userID)
	if err != nil {
		return err
	}
	desired := requested
	if mappedCount > 0 && mapped != nil && !mapped.IsOwner {
		desired = mapped
	}
	if desired == nil {
		if exists {
			return nil
		}
		memberRole, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, models.SystemRoleMember)
		if err != nil {
			return err
		}
		desired = memberRole
	}
	if desired.IsOwner {
		if exists {
			return nil
		}
		memberRole, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, models.SystemRoleMember)
		if err != nil {
			return err
		}
		desired = memberRole
	}
	if exists {
		if current.ID == desired.ID {
			_, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, userID)
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`,
			desired.ID, workspaceID, userID); err != nil {
			return err
		}
	} else {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)`,
			workspaceID, userID, desired.ID, formatTime(now)); err != nil {
			return mapConflict(err)
		}
	}
	_, err = conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, userID)
	return err
}

// SCIM tokens, denial tombstones, users and groups

const scimTokenColumns = `id, workspace_id, name, token_hash, token_prefix, created_by, last_used_at, expires_at, revoked_at, created_at`

func scanSCIMToken(row rowScanner) (models.SCIMToken, error) {
	var t models.SCIMToken
	var lastUsed, expires, revoked sql.NullString
	var createdAt string
	err := row.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.TokenHash, &t.TokenPrefix, &t.CreatedBy,
		&lastUsed, &expires, &revoked, &createdAt)
	if err != nil {
		return t, err
	}
	t.LastUsedAt = parseNullTime(lastUsed)
	t.ExpiresAt = parseNullTime(expires)
	t.RevokedAt = parseNullTime(revoked)
	t.CreatedAt = parseTime(createdAt)
	return t, nil
}

func (s *SQLiteStore) CreateSCIMToken(ctx context.Context, token models.SCIMToken) error {
	if token.WorkspaceID == "" || token.TokenHash == "" {
		return fmt.Errorf("scim token: workspace_id and token_hash are required")
	}
	if token.ID == "" {
		token.ID = id.New("sct")
	}
	if token.CreatedAt.IsZero() {
		token.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scim_tokens(`+scimTokenColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.WorkspaceID, token.Name, token.TokenHash, token.TokenPrefix, token.CreatedBy,
		timePtrParam(token.LastUsedAt), timePtrParam(token.ExpiresAt), timePtrParam(token.RevokedAt), formatTime(token.CreatedAt))
	return mapConflict(err)
}

func (s *SQLiteStore) GetSCIMTokenByHash(ctx context.Context, tokenHash string) (*models.SCIMToken, error) {
	t, err := scanSCIMToken(s.reader().QueryRowContext(ctx,
		`SELECT `+scimTokenColumns+` FROM scim_tokens WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *SQLiteStore) ListSCIMTokens(ctx context.Context, workspaceID string) ([]models.SCIMToken, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+scimTokenColumns+` FROM scim_tokens WHERE workspace_id = ? ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.SCIMToken{}
	for rows.Next() {
		t, err := scanSCIMToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) TouchSCIMToken(ctx context.Context, workspaceID, tokenID string, usedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET last_used_at = ? WHERE workspace_id = ? AND id = ?`,
		formatTime(usedAt.UTC()), workspaceID, tokenID)
	return notFoundIfEmpty(res, err)
}

func (s *SQLiteStore) RevokeSCIMToken(ctx context.Context, workspaceID, tokenID string, revokedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scim_tokens SET revoked_at = ? WHERE workspace_id = ? AND id = ? AND revoked_at IS NULL`,
		formatTime(revokedAt.UTC()), workspaceID, tokenID)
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
	if err := s.reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scim_tokens WHERE workspace_id = ? AND id = ?`, workspaceID, tokenID).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return store.ErrNotFound
	}
	return nil
}

const scimUserColumns = `id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at`

func scanSCIMUser(row rowScanner) (models.SCIMUser, error) {
	var u models.SCIMUser
	var active int
	var deleted sql.NullString
	var createdAt, updatedAt string
	err := row.Scan(&u.ID, &u.WorkspaceID, &u.UserID, &u.ExternalID, &u.UserName, &u.Email, &u.DisplayName, &active, &deleted, &createdAt, &updatedAt)
	if err != nil {
		return u, err
	}
	u.Active = active != 0
	u.DeletedAt = parseNullTime(deleted)
	u.CreatedAt = parseTime(createdAt)
	u.UpdatedAt = parseTime(updatedAt)
	return u, nil
}

func scimDenialEmail(su models.SCIMUser) string {
	email := strings.ToLower(strings.TrimSpace(su.Email))
	if email == "" {
		email = strings.ToLower(strings.TrimSpace(su.UserName))
	}
	return email
}

func isSCIMDeniedQ(ctx context.Context, q querier, workspaceID, userID, email string) (bool, error) {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	if userID == "" && emailLower == "" {
		return false, nil
	}
	var exists int
	if err := q.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM scim_workspace_denials
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id <> '' AND user_id = ?) OR (? <> '' AND email_lower <> '' AND email_lower = ?)))`,
		workspaceID, userID, userID, emailLower, emailLower).Scan(&exists); err != nil {
		return false, err
	}
	return exists != 0, nil
}

func (s *SQLiteStore) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	return isSCIMDeniedQ(ctx, s.reader(), workspaceID, userID, email)
}

func insertSCIMDenialIfAbsentConn(ctx context.Context, conn *sql.Conn, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	var existing int
	if err := conn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scim_workspace_denials
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id <> '' AND user_id = ?) OR (? <> '' AND email_lower <> '' AND email_lower = ?))`,
		workspaceID, userID, userID, emailLower, emailLower).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	_, err := conn.ExecContext(ctx,
		`INSERT INTO scim_workspace_denials(id, workspace_id, user_id, email_lower, external_id, reason, denied_at, cleared_at) VALUES(?, ?, ?, ?, ?, ?, ?, NULL)`,
		id.New("scd"), workspaceID, userID, emailLower, externalID, "deprovisioned", formatTime(now))
	return mapConflict(err)
}

func clearSCIMDenialsConn(ctx context.Context, conn *sql.Conn, workspaceID, userID, email, externalID string, now time.Time) error {
	userID = strings.TrimSpace(userID)
	emailLower := strings.ToLower(strings.TrimSpace(email))
	externalID = strings.TrimSpace(externalID)
	if userID == "" && emailLower == "" && externalID == "" {
		return nil
	}
	_, err := conn.ExecContext(ctx,
		`UPDATE scim_workspace_denials SET cleared_at = ?
		 WHERE workspace_id = ? AND cleared_at IS NULL
		   AND ((? <> '' AND user_id = ?) OR (? <> '' AND email_lower = ?) OR (? <> '' AND external_id = ?))`,
		formatTime(now), workspaceID, userID, userID, emailLower, emailLower, externalID, externalID)
	return err
}

type wsRoleInfo struct {
	ID          string
	Name        string
	Permissions []string
	IsSystem    bool
	IsOwner     bool
}

func resolveWorkspaceRoleQ(ctx context.Context, q querier, workspaceID, ref string) (*wsRoleInfo, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, store.ErrNotFound
	}
	var info wsRoleInfo
	var perms string
	var isSystem int
	err := q.QueryRowContext(ctx,
		`SELECT id, name, permissions_json, is_system FROM workspace_roles
		 WHERE workspace_id = ? AND (lower(name) = lower(?) OR id = ?)
		 ORDER BY CASE WHEN lower(name) = lower(?) THEN 0 ELSE 1 END LIMIT 1`,
		workspaceID, ref, ref, ref).Scan(&info.ID, &info.Name, &perms, &isSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	info.Permissions = decodeStrings(perms)
	info.IsSystem = isSystem != 0
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return &info, nil
}

func loadMembershipRoleQ(ctx context.Context, q querier, workspaceID, userID string) (wsRoleInfo, bool, error) {
	var info wsRoleInfo
	var perms string
	var isSystem int
	err := q.QueryRowContext(ctx,
		`SELECT wr.id, wr.name, wr.permissions_json, wr.is_system
		 FROM workspace_members wm JOIN workspace_roles wr ON wr.id = wm.role_id
		 WHERE wm.workspace_id = ? AND wm.user_id = ?`, workspaceID, userID).
		Scan(&info.ID, &info.Name, &perms, &isSystem)
	if errors.Is(err, sql.ErrNoRows) {
		return info, false, nil
	}
	if err != nil {
		return info, false, err
	}
	info.Permissions = decodeStrings(perms)
	info.IsSystem = isSystem != 0
	info.IsOwner = strings.EqualFold(info.Name, models.SystemRoleOwner)
	return info, true, nil
}

func scimMappedRolesQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]wsRoleInfo, int, error) {
	return scimMappedRolesFilteredQ(ctx, q, workspaceID, userID, excludeGroupID, true)
}

func scimMappedRolesIncludeInactiveQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string) ([]wsRoleInfo, int, error) {
	return scimMappedRolesFilteredQ(ctx, q, workspaceID, userID, excludeGroupID, false)
}

func scimMappedRolesFilteredQ(ctx context.Context, q querier, workspaceID, userID, excludeGroupID string, requireActive bool) ([]wsRoleInfo, int, error) {
	query := `SELECT g.mapped_role FROM scim_users su
		JOIN scim_group_members gm ON gm.workspace_id = su.workspace_id AND gm.scim_user_id = su.id
		JOIN scim_groups g ON g.workspace_id = gm.workspace_id AND g.id = gm.group_id
		WHERE su.workspace_id = ? AND su.user_id = ? AND su.deleted_at IS NULL AND g.mapped_role <> ''`
	if requireActive {
		query += ` AND su.active = 1`
	}
	args := []any{workspaceID, userID}
	if excludeGroupID != "" {
		query += ` AND g.id <> ?`
		args = append(args, excludeGroupID)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	var refs []string
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			rows.Close()
			return nil, 0, err
		}
		if strings.TrimSpace(ref) != "" {
			refs = append(refs, ref)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	roles := make([]wsRoleInfo, 0, len(refs))
	seen := map[string]struct{}{}
	for _, ref := range refs {
		info, err := resolveWorkspaceRoleQ(ctx, q, workspaceID, ref)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if _, ok := seen[info.ID]; ok {
			continue
		}
		seen[info.ID] = struct{}{}
		roles = append(roles, *info)
	}
	return roles, len(refs), nil
}

func chooseDominantRole(roles []wsRoleInfo) *wsRoleInfo {
	if len(roles) == 0 {
		return nil
	}
	best := roles[0]
	for _, r := range roles[1:] {
		if len(r.Permissions) > len(best.Permissions) ||
			(len(r.Permissions) == len(best.Permissions) && r.IsOwner && !best.IsOwner) ||
			(len(r.Permissions) == len(best.Permissions) && r.IsOwner == best.IsOwner && r.Name < best.Name) {
			best = r
		}
	}
	copyBest := best
	return &copyBest
}

func scimMappedRoleForUserQ(ctx context.Context, q querier, workspaceID, userID string) (*wsRoleInfo, int, error) {
	roles, count, err := scimMappedRolesQ(ctx, q, workspaceID, userID, "")
	if err != nil {
		return nil, 0, err
	}
	return chooseDominantRole(roles), count, nil
}

type scimMemberRoleState struct {
	SCIMUser        models.SCIMUser
	MemberExists    bool
	Role            wsRoleInfo
	HadMappedGroups bool
}

func captureSCIMRoleStateQ(ctx context.Context, q querier, workspaceID, scimUserID string) (scimMemberRoleState, error) {
	var st scimMemberRoleState
	su, err := scanSCIMUser(q.QueryRowContext(ctx,
		`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return st, store.ErrSCIMNotFound
	}
	if err != nil {
		return st, err
	}
	st.SCIMUser = su
	role, exists, err := loadMembershipRoleQ(ctx, q, workspaceID, su.UserID)
	if err != nil {
		return st, err
	}
	st.MemberExists = exists
	st.Role = role
	_, mappedCount, err := scimMappedRolesQ(ctx, q, workspaceID, su.UserID, "")
	if err != nil {
		return st, err
	}
	st.HadMappedGroups = mappedCount > 0
	return st, nil
}

func removeSCIMUserMembershipConn(ctx context.Context, conn *sql.Conn, workspaceID, userID string, enforceOwner bool) (bool, error) {
	if _, err := conn.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
		return false, err
	}
	role, exists, err := loadMembershipRoleQ(ctx, conn, workspaceID, userID)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if enforceOwner && role.IsOwner {
		if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
			return false, err
		}
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, userID); err != nil {
		return false, err
	}
	return true, nil
}

func applySCIMRoleRecomputeConn(ctx context.Context, conn *sql.Conn, workspaceID string, states map[string]scimMemberRoleState, now time.Time) (map[string]models.CredentialRevocationSummary, error) {
	revocations := map[string]models.CredentialRevocationSummary{}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, scimUserID := range ids {
		st := states[scimUserID]
		su, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if su.DeletedAt != nil {
			continue
		}
		roles, mappedCount, err := scimMappedRolesQ(ctx, conn, workspaceID, su.UserID, "")
		if err != nil {
			return nil, err
		}
		dominant := chooseDominantRole(roles)
		if mappedCount == 0 || dominant == nil {
			if !st.HadMappedGroups {
				continue
			}
			if st.MemberExists && st.Role.IsOwner {
				continue
			}
			if su.Active {
				if _, err := conn.ExecContext(ctx,
					`UPDATE scim_users SET active = 0, updated_at = ? WHERE workspace_id = ? AND id = ?`,
					formatTime(now), workspaceID, su.ID); err != nil {
					return nil, err
				}
			}
			if _, err := conn.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if st.MemberExists {
				if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
					return nil, err
				}
			}
			if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, su.UserID, scimDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if !su.Active {
			continue
		}
		if st.MemberExists && st.Role.ID == dominant.ID {
			continue
		}
		if st.MemberExists && st.Role.IsOwner {
			if dominant.IsOwner {
				continue
			}
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, dominant.Name, su.UserID); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists && !permCovers(dominant.Permissions, st.Role.Permissions) {
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_users SET active = 0, updated_at = ? WHERE workspace_id = ? AND id = ?`,
				formatTime(now), workspaceID, su.ID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, su.UserID); err != nil {
				return nil, err
			}
			if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, su.UserID, scimDenialEmail(su), su.ExternalID, now); err != nil {
				return nil, err
			}
			rev, err := revokeUserCredentialsConn(ctx, conn, workspaceID, su.UserID, now)
			if err != nil {
				return nil, err
			}
			revocations[su.UserID] = rev
			continue
		}
		if st.MemberExists {
			if _, err := conn.ExecContext(ctx,
				`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`, dominant.ID, workspaceID, su.UserID); err != nil {
				return nil, err
			}
		} else {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
				 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
				workspaceID, su.UserID, dominant.ID, formatTime(now)); err != nil {
				return nil, mapConflict(err)
			}
		}
		if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, dominant.Name, su.UserID); err != nil {
			return nil, err
		}
	}
	return revocations, nil
}

func (s *SQLiteStore) ProvisionOrUpdateSCIMUserAtomic(ctx context.Context, params store.SCIMUserUpsertParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim user: workspace_id is required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMUserMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		var revocation models.CredentialRevocationSummary
		var scimUserID string
		if params.IsCreate {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				scimUserID = id.New("scu")
			}
			var exists int
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_users WHERE id = ?`, scimUserID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return store.ErrConflict
			}
			userName := strings.TrimSpace(params.UserName)
			if userName == "" {
				return fmt.Errorf("scim user: user_name is required")
			}
			email := strings.TrimSpace(params.Email)
			displayName := strings.TrimSpace(params.DisplayName)
			externalID := strings.TrimSpace(params.ExternalID)
			roleRef := strings.TrimSpace(params.RoleName)
			if roleRef == "" {
				roleRef = models.SystemRoleMember
			}
			roleInfo, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, roleRef)
			if err != nil {
				return err
			}
			effectiveEmail := strings.ToLower(email)
			if effectiveEmail == "" {
				effectiveEmail = strings.ToLower(userName)
			}
			userID := strings.TrimSpace(params.UserID)
			userExists := false
			if userID != "" {
				var found int
				if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&found); err != nil {
					return err
				}
				userExists = found > 0
			} else if effectiveEmail != "" {
				err := conn.QueryRowContext(ctx, `SELECT id FROM users WHERE workspace_id = ? AND lower(email) = lower(?) LIMIT 1`, workspaceID, effectiveEmail).Scan(&userID)
				if err == nil {
					userExists = true
				} else if !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if !userExists {
					candidates := []string{}
					seenCandidate := map[string]struct{}{}
					for _, raw := range []string{userName, email, effectiveEmail} {
						candidate := strings.ToLower(strings.TrimSpace(raw))
						if candidate == "" {
							continue
						}
						if _, ok := seenCandidate[candidate]; ok {
							continue
						}
						seenCandidate[candidate] = struct{}{}
						candidates = append(candidates, candidate)
					}
					if len(candidates) > 0 {
						placeholders := make([]string, len(candidates))
						args := make([]any, 0, 1+2*len(candidates))
						args = append(args, workspaceID)
						for i, candidate := range candidates {
							placeholders[i] = "?"
							args = append(args, candidate)
						}
						for _, candidate := range candidates {
							args = append(args, candidate)
						}
						inClause := strings.Join(placeholders, ",")
						err := conn.QueryRowContext(ctx,
							`SELECT user_id FROM scim_users
							 WHERE workspace_id = ? AND (lower(user_name) IN (`+inClause+`) OR lower(email) IN (`+inClause+`))
							 ORDER BY CASE WHEN deleted_at IS NOT NULL THEN 0 ELSE 1 END, created_at DESC LIMIT 1`,
							args...).Scan(&userID)
						if err == nil {
							var found int
							if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&found); err != nil {
								return err
							}
							userExists = found > 0
							if !userExists {
								userID = ""
							}
						} else if !errors.Is(err, sql.ErrNoRows) {
							return err
						}
					}
				}
			}
			if !userExists {
				if userID == "" {
					userID = id.New("usr")
				}
				if effectiveEmail == "" {
					effectiveEmail = strings.ToLower(userID)
				}
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO users(id, workspace_id, email, password_hash, role, auth_provider, oidc_issuer, oidc_subject, created_at) VALUES(?, ?, ?, '', ?, 'scim', '', '', ?)`,
					userID, workspaceID, effectiveEmail, roleInfo.Name, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			} else if effectiveEmail != "" {
				var currentEmail string
				err := conn.QueryRowContext(ctx,
					`SELECT email FROM users WHERE id = ? AND workspace_id = ?`, userID, workspaceID).Scan(&currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err == nil && !strings.EqualFold(currentEmail, effectiveEmail) {
					var collide int
					if err := conn.QueryRowContext(ctx,
						`SELECT COUNT(*) FROM users WHERE workspace_id = ? AND id <> ? AND lower(email) = lower(?)`,
						workspaceID, userID, effectiveEmail).Scan(&collide); err != nil {
						return err
					}
					if collide == 0 {
						if _, err := conn.ExecContext(ctx,
							`UPDATE users SET email = ? WHERE id = ? AND workspace_id = ?`,
							effectiveEmail, userID, workspaceID); err != nil {
							return mapConflict(err)
						}
					}
				}
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO scim_users(id, workspace_id, user_id, external_id, user_name, email, display_name, active, deleted_at, created_at, updated_at)
				 VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
				scimUserID, workspaceID, userID, externalID, userName, email, displayName, boolInt(params.Active), formatTime(now), formatTime(now)); err != nil {
				return mapConflict(err)
			}
			if params.Active {
				if err := clearSCIMDenialsConn(ctx, conn, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				current, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, userID)
				if err != nil {
					return err
				}
				if !memberExists || !current.IsOwner {
					if _, err := conn.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
						 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
						workspaceID, userID, roleInfo.ID, formatTime(now)); err != nil {
						return mapConflict(err)
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, roleInfo.Name, userID); err != nil {
						return err
					}
				}
			} else {
				if _, err := removeSCIMUserMembershipConn(ctx, conn, workspaceID, userID, true); err != nil {
					return err
				}
				if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, userID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, userID, now)
				if err != nil {
					return err
				}
			}
		} else {
			scimUserID = strings.TrimSpace(params.SCIMUserID)
			if scimUserID == "" {
				return fmt.Errorf("scim user update: scim_user_id is required")
			}
			existing, err := scanSCIMUser(conn.QueryRowContext(ctx,
				`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrSCIMNotFound
			}
			if err != nil {
				return err
			}
			if existing.DeletedAt != nil {
				return store.ErrSCIMNotFound
			}
			if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(params.ExpectedUpdatedAt.UTC()) {
				return store.ErrConflict
			}
			userName := existing.UserName
			email := existing.Email
			displayName := existing.DisplayName
			externalID := existing.ExternalID
			if params.IsPatch {
				if params.UserNameSet != nil {
					userName = strings.TrimSpace(*params.UserNameSet)
				}
				if params.EmailSet != nil {
					email = strings.TrimSpace(*params.EmailSet)
				}
				if params.DisplayNameSet != nil {
					displayName = strings.TrimSpace(*params.DisplayNameSet)
				}
				if params.ExternalIDSet != nil {
					externalID = strings.TrimSpace(*params.ExternalIDSet)
				}
			} else {
				userName = firstNonEmpty(strings.TrimSpace(params.UserName), existing.UserName)
				email = strings.TrimSpace(params.Email)
				displayName = strings.TrimSpace(params.DisplayName)
				externalID = strings.TrimSpace(params.ExternalID)
			}
			requestedActive := existing.Active
			if params.ActiveSet != nil {
				requestedActive = *params.ActiveSet
			}
			currentRole, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, existing.UserID)
			if err != nil {
				return err
			}
			roleRef := strings.TrimSpace(params.RoleName)
			var desired wsRoleInfo
			switch {
			case roleRef != "":
				info, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, roleRef)
				if err != nil {
					return err
				}
				desired = *info
			case memberExists:
				desired = currentRole
			default:
				info, err := resolveWorkspaceRoleQ(ctx, conn, workspaceID, models.SystemRoleMember)
				if err != nil {
					return err
				}
				desired = *info
			}
			if !memberExists && requestedActive {
				roles, mappedCount, err := scimMappedRolesIncludeInactiveQ(ctx, conn, workspaceID, existing.UserID, "")
				if err != nil {
					return err
				}
				if mappedRole := chooseDominantRole(roles); mappedCount > 0 && mappedRole != nil && !mappedRole.IsOwner {
					desired = *mappedRole
				}
			}
			if memberExists && currentRole.IsOwner && (!requestedActive || desired.ID != currentRole.ID) {
				if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
					return err
				}
			}
			finalActive := requestedActive
			demoted := false
			if requestedActive && memberExists && !currentRole.IsOwner && desired.ID != currentRole.ID &&
				!permCovers(desired.Permissions, currentRole.Permissions) {
				demoted = true
				finalActive = false
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE scim_users SET external_id = ?, user_name = ?, email = ?, display_name = ?, active = ?, updated_at = ?
				 WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL AND updated_at = ?`,
				externalID, userName, email, displayName, boolInt(finalActive), formatTime(now), workspaceID, scimUserID, formatTime(existing.UpdatedAt))
			if err != nil {
				return mapConflict(err)
			}
			if err := conflictIfUnchanged(res); err != nil {
				return err
			}
			if desiredEmail := strings.ToLower(strings.TrimSpace(firstNonEmpty(email, userName))); desiredEmail != "" {
				var primaryWS, currentEmail string
				err := conn.QueryRowContext(ctx, `SELECT workspace_id, email FROM users WHERE id = ?`, existing.UserID).Scan(&primaryWS, &currentEmail)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err == nil && primaryWS == workspaceID && !strings.EqualFold(currentEmail, desiredEmail) {
					var collide int
					if err := conn.QueryRowContext(ctx,
						`SELECT COUNT(*) FROM users WHERE workspace_id = ? AND id <> ? AND lower(email) = lower(?)`,
						workspaceID, existing.UserID, desiredEmail).Scan(&collide); err != nil {
						return err
					}
					if collide == 0 {
						if _, err := conn.ExecContext(ctx, `UPDATE users SET email = ? WHERE id = ? AND workspace_id = ?`, desiredEmail, existing.UserID, workspaceID); err != nil {
							return mapConflict(err)
						}
					}
				}
			}
			if !finalActive || demoted {
				if _, err := conn.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
					return err
				}
				if memberExists {
					if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
						return err
					}
				}
				if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
				if err != nil {
					return err
				}
			} else {
				if err := clearSCIMDenialsConn(ctx, conn, workspaceID, existing.UserID, firstNonEmpty(email, userName), externalID, now); err != nil {
					return err
				}
				if !memberExists {
					if _, err := conn.ExecContext(ctx,
						`INSERT INTO workspace_members(workspace_id, user_id, role_id, created_at) VALUES(?, ?, ?, ?)
						 ON CONFLICT(workspace_id, user_id) DO UPDATE SET role_id = excluded.role_id`,
						workspaceID, existing.UserID, desired.ID, formatTime(now)); err != nil {
						return mapConflict(err)
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, existing.UserID); err != nil {
						return err
					}
				} else if desired.ID != currentRole.ID {
					if _, err := conn.ExecContext(ctx,
						`UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = ?`,
						desired.ID, workspaceID, existing.UserID); err != nil {
						return err
					}
					if _, err := conn.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, desired.Name, existing.UserID); err != nil {
						return err
					}
					if currentRole.IsOwner {
						revocation, err = revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
						if err != nil {
							return err
						}
					}
				}
			}
		}
		updated, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: false, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) DeleteSCIMUserAtomic(ctx context.Context, params store.SCIMUserDeleteParams) (*store.SCIMUserMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	scimUserID := strings.TrimSpace(params.SCIMUserID)
	if workspaceID == "" || scimUserID == "" {
		return nil, fmt.Errorf("scim user delete: workspace_id and scim_user_id are required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMUserMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrSCIMNotFound
		}
		if err != nil {
			return err
		}
		if existing.DeletedAt != nil {
			return store.ErrSCIMNotFound
		}
		role, memberExists, err := loadMembershipRoleQ(ctx, conn, workspaceID, existing.UserID)
		if err != nil {
			return err
		}
		if memberExists && role.IsOwner {
			if err := ensureNotLastSystemOwnerConn(ctx, conn, workspaceID); err != nil {
				return err
			}
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_users SET active = 0, deleted_at = ?, updated_at = ? WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`,
			formatTime(now), formatTime(now), workspaceID, scimUserID); err != nil {
			return err
		}
		groupStamp := formatTime(now)
		var maxGroupUpdated sql.NullString
		if err := conn.QueryRowContext(ctx,
			`SELECT MAX(g.updated_at) FROM scim_groups g
			 JOIN scim_group_members gm ON gm.workspace_id = g.workspace_id AND gm.group_id = g.id
			 WHERE gm.workspace_id = ? AND gm.scim_user_id = ?`, workspaceID, scimUserID).Scan(&maxGroupUpdated); err != nil {
			return err
		}
		if maxGroupUpdated.Valid && maxGroupUpdated.String != "" {
			if maxTime := parseTime(maxGroupUpdated.String); !now.After(maxTime) {
				groupStamp = formatTime(maxTime.Add(time.Nanosecond))
			}
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_groups SET updated_at = ? WHERE workspace_id = ? AND id IN (
			 SELECT group_id FROM scim_group_members WHERE workspace_id = ? AND scim_user_id = ?)`,
			groupStamp, workspaceID, workspaceID, scimUserID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = ? AND scim_user_id = ?`, workspaceID, scimUserID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM saml_identities WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
			return err
		}
		if memberExists {
			if _, err := conn.ExecContext(ctx, `DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?`, workspaceID, existing.UserID); err != nil {
				return err
			}
		}
		if err := insertSCIMDenialIfAbsentConn(ctx, conn, workspaceID, existing.UserID, scimDenialEmail(existing), existing.ExternalID, now); err != nil {
			return err
		}
		revocation, err := revokeUserCredentialsConn(ctx, conn, workspaceID, existing.UserID, now)
		if err != nil {
			return err
		}
		updated, err := scanSCIMUser(conn.QueryRowContext(ctx,
			`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ?`, workspaceID, scimUserID))
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(updated, revocation, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMUserMutationResult{User: updated, Revocation: revocation, Deleted: true, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetSCIMUser(ctx context.Context, workspaceID, scimUserID string) (*models.SCIMUser, error) {
	u, err := scanSCIMUser(s.reader().QueryRowContext(ctx,
		`SELECT `+scimUserColumns+` FROM scim_users WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`, workspaceID, scimUserID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLiteStore) ListSCIMUsers(ctx context.Context, workspaceID string, filter store.SCIMUserFilter) ([]models.SCIMUser, int, error) {
	where := ` WHERE workspace_id = ? AND deleted_at IS NULL`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.UserName) != "" {
		where += ` AND lower(user_name) = lower(?)`
		args = append(args, strings.TrimSpace(filter.UserName))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		where += ` AND external_id = ?`
		args = append(args, strings.TrimSpace(filter.ExternalID))
	}
	if strings.TrimSpace(filter.Email) != "" {
		where += ` AND lower(email) = lower(?)`
		args = append(args, strings.TrimSpace(filter.Email))
	}
	if filter.Active != nil {
		where += ` AND active = ?`
		args = append(args, boolInt(*filter.Active))
	}
	var total int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_users`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + scimUserColumns + ` FROM scim_users` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMUser{}, total, nil
		}
		query += ` LIMIT ? OFFSET ?`
		queryArgs = append(queryArgs, filter.Limit, max(0, filter.Offset))
	} else if filter.Offset > 0 {
		query += ` LIMIT -1 OFFSET ?`
		queryArgs = append(queryArgs, filter.Offset)
	}
	rows, err := s.reader().QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []models.SCIMUser{}
	for rows.Next() {
		u, err := scanSCIMUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

const scimGroupColumns = `id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at`

func scanSCIMGroup(row rowScanner) (models.SCIMGroup, error) {
	var g models.SCIMGroup
	var createdAt, updatedAt string
	err := row.Scan(&g.ID, &g.WorkspaceID, &g.ExternalID, &g.DisplayName, &g.MappedRole, &createdAt, &updatedAt)
	if err != nil {
		return g, err
	}
	g.CreatedAt = parseTime(createdAt)
	g.UpdatedAt = parseTime(updatedAt)
	g.MemberIDs = []string{}
	return g, nil
}

func scimGroupMemberIDsQ(ctx context.Context, q querier, workspaceID, groupID string) ([]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT gm.scim_user_id FROM scim_group_members gm
		 JOIN scim_users su ON su.workspace_id = gm.workspace_id AND su.id = gm.scim_user_id
		 WHERE gm.workspace_id = ? AND gm.group_id = ? AND su.deleted_at IS NULL
		 ORDER BY gm.scim_user_id ASC`, workspaceID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func loadSCIMGroupQ(ctx context.Context, q querier, workspaceID, groupID string) (*models.SCIMGroup, error) {
	g, err := scanSCIMGroup(q.QueryRowContext(ctx,
		`SELECT `+scimGroupColumns+` FROM scim_groups WHERE workspace_id = ? AND id = ?`, workspaceID, groupID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrSCIMNotFound
	}
	if err != nil {
		return nil, err
	}
	members, err := scimGroupMemberIDsQ(ctx, q, workspaceID, groupID)
	if err != nil {
		return nil, err
	}
	g.MemberIDs = members
	return &g, nil
}

func dedupeIDs(ids []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func validateSCIMGroupMemberIDsQ(ctx context.Context, q querier, workspaceID string, ids []string) error {
	for _, scimUserID := range ids {
		var exists int
		if err := q.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM scim_users WHERE workspace_id = ? AND id = ? AND deleted_at IS NULL`,
			workspaceID, scimUserID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return store.ErrSCIMNotFound
		}
	}
	return nil
}

func (s *SQLiteStore) UpsertSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupUpsertParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("scim group: workspace_id is required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMGroupMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		var groupID string
		revocations := map[string]models.CredentialRevocationSummary{}
		if params.IsCreate {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				groupID = id.New("scg")
			}
			var exists int
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups WHERE id = ?`, groupID).Scan(&exists); err != nil {
				return err
			}
			if exists > 0 {
				return store.ErrConflict
			}
			displayName := strings.TrimSpace(params.DisplayName)
			if displayName == "" {
				return fmt.Errorf("scim group: display_name is required")
			}
			members := dedupeIDs(params.MemberIDs)
			if err := validateSCIMGroupMemberIDsQ(ctx, conn, workspaceID, members); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO scim_groups(id, workspace_id, external_id, display_name, mapped_role, created_at, updated_at) VALUES(?, ?, ?, ?, '', ?, ?)`,
				groupID, workspaceID, strings.TrimSpace(params.ExternalID), displayName, formatTime(now), formatTime(now)); err != nil {
				return mapConflict(err)
			}
			for _, memberID := range members {
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES(?, ?, ?, ?)`,
					workspaceID, groupID, memberID, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			}
		} else {
			groupID = strings.TrimSpace(params.SCIMGroupID)
			if groupID == "" {
				return fmt.Errorf("scim group update: scim_group_id is required")
			}
			existing, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
			if err != nil {
				return err
			}
			if params.ExpectedUpdatedAt != nil && !existing.UpdatedAt.Equal(params.ExpectedUpdatedAt.UTC()) {
				return store.ErrConflict
			}
			oldMembers := dedupeIDs(existing.MemberIDs)
			var newMembers []string
			if params.ReplaceMembers {
				newMembers = dedupeIDs(params.MemberIDs)
			} else {
				set := map[string]struct{}{}
				for _, id := range oldMembers {
					set[id] = struct{}{}
				}
				for _, id := range params.RemoveMemberIDs {
					delete(set, strings.TrimSpace(id))
				}
				for _, id := range params.AddMemberIDs {
					if id = strings.TrimSpace(id); id != "" {
						set[id] = struct{}{}
					}
				}
				newMembers = make([]string, 0, len(set))
				for id := range set {
					newMembers = append(newMembers, id)
				}
				sort.Strings(newMembers)
			}
			oldSet := map[string]struct{}{}
			newSet := map[string]struct{}{}
			for _, id := range oldMembers {
				oldSet[id] = struct{}{}
			}
			for _, id := range newMembers {
				newSet[id] = struct{}{}
			}
			var added, removed, affected []string
			for id := range newSet {
				if _, ok := oldSet[id]; !ok {
					added = append(added, id)
					affected = append(affected, id)
				}
			}
			for id := range oldSet {
				if _, ok := newSet[id]; !ok {
					removed = append(removed, id)
					affected = append(affected, id)
				}
			}
			sort.Strings(added)
			sort.Strings(removed)
			sort.Strings(affected)
			if err := validateSCIMGroupMemberIDsQ(ctx, conn, workspaceID, added); err != nil {
				return err
			}
			states := map[string]scimMemberRoleState{}
			for _, scimUserID := range affected {
				st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
				if errors.Is(err, store.ErrSCIMNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				states[scimUserID] = st
			}
			displayName := existing.DisplayName
			externalID := existing.ExternalID
			if params.IsPatch {
				if params.DisplayNameSet != nil {
					displayName = strings.TrimSpace(*params.DisplayNameSet)
				}
				if params.ExternalIDSet != nil {
					externalID = strings.TrimSpace(*params.ExternalIDSet)
				}
			} else {
				displayName = firstNonEmpty(strings.TrimSpace(params.DisplayName), existing.DisplayName)
				externalID = strings.TrimSpace(params.ExternalID)
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE scim_groups SET external_id = ?, display_name = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
				externalID, displayName, formatTime(now), workspaceID, groupID); err != nil {
				return mapConflict(err)
			}
			for _, scimUserID := range removed {
				if _, err := conn.ExecContext(ctx,
					`DELETE FROM scim_group_members WHERE workspace_id = ? AND group_id = ? AND scim_user_id = ?`,
					workspaceID, groupID, scimUserID); err != nil {
					return err
				}
			}
			for _, scimUserID := range added {
				if _, err := conn.ExecContext(ctx,
					`INSERT INTO scim_group_members(workspace_id, group_id, scim_user_id, created_at) VALUES(?, ?, ?, ?)`,
					workspaceID, groupID, scimUserID, formatTime(now)); err != nil {
					return mapConflict(err)
				}
			}
			revocations, err = applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
			if err != nil {
				return err
			}
		}
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) DeleteSCIMGroupAtomic(ctx context.Context, params store.SCIMGroupDeleteParams) (*store.SCIMGroupMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group delete: workspace_id and scim_group_id are required")
	}
	now := normalizeNow(params.Now)
	var result *store.SCIMGroupMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		members := dedupeIDs(group.MemberIDs)
		states := map[string]scimMemberRoleState{}
		for _, scimUserID := range members {
			st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			states[scimUserID] = st
		}
		if _, err := conn.ExecContext(ctx,
			`DELETE FROM scim_group_members WHERE workspace_id = ? AND group_id = ?`, workspaceID, groupID); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `DELETE FROM scim_groups WHERE workspace_id = ? AND id = ?`, workspaceID, groupID)
		if err := notFoundIfEmpty(res, err); err != nil {
			return err
		}
		revocations, err := applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*group, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupMutationResult{Group: *group, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func resultingRolePermissionsQ(ctx context.Context, q querier, workspaceID, groupID string, proposedRole *wsRoleInfo, st scimMemberRoleState) ([]string, error) {
	roles, otherCount, err := scimMappedRolesQ(ctx, q, workspaceID, st.SCIMUser.UserID, groupID)
	if err != nil {
		return nil, err
	}
	postRoles := append([]wsRoleInfo(nil), roles...)
	postCount := otherCount
	if proposedRole != nil {
		postRoles = append(postRoles, *proposedRole)
		postCount++
	}
	dominant := chooseDominantRole(postRoles)
	var current []string
	if st.MemberExists {
		current = st.Role.Permissions
	}
	if postCount == 0 || dominant == nil {
		if st.HadMappedGroups {
			if st.MemberExists && st.Role.IsOwner {
				return current, nil
			}
			return nil, nil
		}
		return current, nil
	}
	if st.MemberExists && st.Role.IsOwner {
		return dominant.Permissions, nil
	}
	if !st.MemberExists {
		return dominant.Permissions, nil
	}
	if st.Role.ID == dominant.ID {
		return current, nil
	}
	if !permCovers(dominant.Permissions, st.Role.Permissions) {
		return nil, nil
	}
	return dominant.Permissions, nil
}

func (s *SQLiteStore) SetSCIMGroupMappedRoleAuthorized(ctx context.Context, actor store.MutationActor, params store.SCIMGroupRoleParams) (*store.SCIMGroupRoleResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	groupID := strings.TrimSpace(params.SCIMGroupID)
	if workspaceID == "" || groupID == "" {
		return nil, fmt.Errorf("scim group role: workspace_id and scim_group_id are required")
	}
	var result *store.SCIMGroupRoleResult
	err := s.withAuthorizedWorkspaceTx(ctx, actor, workspaceID, models.PermMembersManage, func(conn *sql.Conn, now time.Time, callerPerms []string) error {
		if !params.Now.IsZero() {
			now = params.Now.UTC()
		}
		group, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var previousRole *wsRoleInfo
		if strings.TrimSpace(group.MappedRole) != "" {
			previousRole, err = resolveWorkspaceRoleQ(ctx, conn, workspaceID, group.MappedRole)
			if err != nil {
				return err
			}
			if !permCovers(callerPerms, previousRole.Permissions) {
				return store.ErrForbidden
			}
		}
		proposedRef := strings.TrimSpace(params.MappedRole)
		var proposedRole *wsRoleInfo
		if proposedRef != "" {
			if strings.EqualFold(proposedRef, models.SystemRoleOwner) {
				return store.ErrForbidden
			}
			proposedRole, err = resolveWorkspaceRoleQ(ctx, conn, workspaceID, proposedRef)
			if err != nil {
				return err
			}
			if proposedRole.IsOwner {
				return store.ErrForbidden
			}
			if !permCovers(callerPerms, proposedRole.Permissions) {
				return store.ErrForbidden
			}
		}
		members := dedupeIDs(group.MemberIDs)
		states := map[string]scimMemberRoleState{}
		for _, scimUserID := range members {
			st, err := captureSCIMRoleStateQ(ctx, conn, workspaceID, scimUserID)
			if errors.Is(err, store.ErrSCIMNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			var currentPerms []string
			if st.MemberExists {
				currentPerms = st.Role.Permissions
			}
			resultingPerms, err := resultingRolePermissionsQ(ctx, conn, workspaceID, groupID, proposedRole, st)
			if err != nil {
				return err
			}
			if !permCovers(callerPerms, currentPerms) || !permCovers(callerPerms, resultingPerms) {
				return store.ErrForbidden
			}
			states[scimUserID] = st
		}
		if _, err := conn.ExecContext(ctx,
			`UPDATE scim_groups SET mapped_role = ?, updated_at = ? WHERE workspace_id = ? AND id = ?`,
			proposedRef, formatTime(now), workspaceID, groupID); err != nil {
			return err
		}
		revocations, err := applySCIMRoleRecomputeConn(ctx, conn, workspaceID, states, now)
		if err != nil {
			return err
		}
		updated, err := loadSCIMGroupQ(ctx, conn, workspaceID, groupID)
		if err != nil {
			return err
		}
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(*updated, revocations, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.SCIMGroupRoleResult{Group: *updated, Revocations: revocations, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetSCIMGroup(ctx context.Context, workspaceID, scimGroupID string) (*models.SCIMGroup, error) {
	return loadSCIMGroupQ(ctx, s.reader(), workspaceID, scimGroupID)
}

func (s *SQLiteStore) ListSCIMGroups(ctx context.Context, workspaceID string, filter store.SCIMGroupFilter) ([]models.SCIMGroup, int, error) {
	where := ` WHERE workspace_id = ?`
	args := []any{workspaceID}
	if strings.TrimSpace(filter.DisplayName) != "" {
		where += ` AND lower(display_name) = lower(?)`
		args = append(args, strings.TrimSpace(filter.DisplayName))
	}
	if strings.TrimSpace(filter.ExternalID) != "" {
		where += ` AND external_id = ?`
		args = append(args, strings.TrimSpace(filter.ExternalID))
	}
	var total int
	if err := s.reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM scim_groups`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := `SELECT ` + scimGroupColumns + ` FROM scim_groups` + where + ` ORDER BY created_at ASC, id ASC`
	queryArgs := append([]any(nil), args...)
	if filter.HasLimit {
		if filter.Limit <= 0 {
			return []models.SCIMGroup{}, total, nil
		}
		query += ` LIMIT ? OFFSET ?`
		queryArgs = append(queryArgs, filter.Limit, max(0, filter.Offset))
	} else if filter.Offset > 0 {
		query += ` LIMIT -1 OFFSET ?`
		queryArgs = append(queryArgs, filter.Offset)
	}
	rows, err := s.reader().QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	groups := []models.SCIMGroup{}
	for rows.Next() {
		g, err := scanSCIMGroup(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, 0, err
	}
	rows.Close()
	for i := range groups {
		members, err := scimGroupMemberIDsQ(ctx, s.reader(), workspaceID, groups[i].ID)
		if err != nil {
			return nil, 0, err
		}
		groups[i].MemberIDs = members
	}
	return groups, total, nil
}

// Risk acceptance, applicability and suppression union

const riskAcceptanceColumns = `id, workspace_id, target_type, target_value, host_id, owner, approver_id, approver_email, justification_code, justification, vex_status, impact_statement, status, expires_at, revoked_at, revoked_by, revoke_reason, created_at, updated_at`

func scanRiskAcceptance(row rowScanner) (models.RiskAcceptance, error) {
	var a models.RiskAcceptance
	var targetType, status, expiresAt, createdAt, updatedAt string
	var revokedAt sql.NullString
	err := row.Scan(&a.ID, &a.WorkspaceID, &targetType, &a.TargetValue, &a.HostID, &a.Owner, &a.ApproverID, &a.ApproverEmail,
		&a.JustificationCode, &a.Justification, &a.VEXStatus, &a.ImpactStatement, &status, &expiresAt, &revokedAt,
		&a.RevokedBy, &a.RevokeReason, &createdAt, &updatedAt)
	if err != nil {
		return a, err
	}
	a.TargetType = models.RiskAcceptanceTargetType(targetType)
	a.Status = models.RiskAcceptanceStatus(status)
	a.ExpiresAt = parseTime(expiresAt)
	a.RevokedAt = parseNullTime(revokedAt)
	a.CreatedAt = parseTime(createdAt)
	a.UpdatedAt = parseTime(updatedAt)
	return a, nil
}

type activeRiskAcceptance struct {
	Acceptance models.RiskAcceptance
	Coverages  []models.RiskAcceptanceCoverage
}

func loadActiveRiskAcceptances(ctx context.Context, q querier, workspaceID string, now time.Time) ([]activeRiskAcceptance, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances
		 WHERE workspace_id = ? AND status = ? AND expires_at > ?
		 ORDER BY created_at ASC, id ASC`,
		workspaceID, string(models.RiskAcceptanceStatusActive), formatTime(now))
	if err != nil {
		return nil, err
	}
	var acceptances []activeRiskAcceptance
	index := map[string]int{}
	for rows.Next() {
		a, err := scanRiskAcceptance(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		index[a.ID] = len(acceptances)
		acceptances = append(acceptances, activeRiskAcceptance{Acceptance: a})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(acceptances) == 0 {
		return nil, nil
	}
	covRows, err := q.QueryContext(ctx,
		`SELECT c.workspace_id, c.acceptance_id, c.fingerprint, c.host_id, c.cve_id, c.package_name, c.package_version, c.ecosystem, c.product_id
		 FROM risk_acceptances a
		 CROSS JOIN risk_acceptance_coverages c
		   ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = ? AND a.status = ? AND a.expires_at > ?
		 ORDER BY c.acceptance_id ASC, c.fingerprint ASC, c.host_id ASC, c.cve_id ASC`,
		workspaceID, string(models.RiskAcceptanceStatusActive), formatTime(now))
	if err != nil {
		return nil, err
	}
	defer covRows.Close()
	for covRows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := covRows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		if i, ok := index[c.AcceptanceID]; ok {
			acceptances[i].Coverages = append(acceptances[i].Coverages, c)
		}
	}
	return acceptances, covRows.Err()
}

func coverageIsZero(cov models.RiskAcceptanceCoverage) bool {
	return strings.TrimSpace(cov.Fingerprint) == "" && strings.TrimSpace(cov.CVEID) == "" && strings.TrimSpace(cov.ProductID) == ""
}

func normalizeProductIDForCompare(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= 4 && strings.EqualFold(trimmed[:4], "pkg:") {
		rest := trimmed[4:]
		end := strings.IndexAny(rest, "/?#@")
		if end < 0 {
			return "pkg:" + strings.ToLower(rest)
		}
		return "pkg:" + strings.ToLower(rest[:end]) + rest[end:]
	}
	return trimmed
}

func coveragePinsMatch(cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	pkgName, pkgVersion, ecosystem, productID := models.ExtractFindingProductIdentity(f)
	if cov.PackageName != "" && cov.PackageName != pkgName {
		return false
	}
	if cov.PackageVersion != "" && cov.PackageVersion != pkgVersion {
		return false
	}
	if cov.Ecosystem != "" && !strings.EqualFold(strings.TrimSpace(cov.Ecosystem), strings.TrimSpace(ecosystem)) {
		return false
	}
	if cov.ProductID != "" && normalizeProductIDForCompare(cov.ProductID) != normalizeProductIDForCompare(productID) {
		return false
	}
	return true
}

func riskAcceptanceActive(a activeRiskAcceptance, now time.Time) bool {
	if a.Acceptance.Status != models.RiskAcceptanceStatusActive {
		return false
	}
	if a.Acceptance.RevokedAt != nil {
		return false
	}
	return a.Acceptance.ExpiresAt.After(now)
}

func directAcceptanceMatches(a activeRiskAcceptance, f models.Finding) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(acc.TargetType)))
	targetValue := strings.TrimSpace(acc.TargetValue)
	targetOK := targetValue == ""
	if targetType == string(models.RiskAcceptanceTargetFingerprint) && targetValue == f.Fingerprint {
		targetOK = true
	}
	if targetType == string(models.RiskAcceptanceTargetFinding) && (targetValue == f.ID || targetValue == f.Fingerprint) {
		targetOK = true
	}
	if !targetOK {
		return false
	}
	if len(a.Coverages) == 0 {
		return false
	}
	for _, cov := range a.Coverages {
		if coverageIsZero(cov) {
			continue
		}
		if cov.HostID != "" && cov.HostID != f.HostID {
			continue
		}
		if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
			continue
		}
		if cov.Fingerprint == "" && !targetOK {
			continue
		}
		if !coveragePinsMatch(cov, f) {
			continue
		}
		return true
	}
	return false
}

func cveCoveredByAcceptance(a activeRiskAcceptance, f models.Finding, cve string) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	if len(a.Coverages) == 0 {
		return false
	}
	for _, cov := range a.Coverages {
		if coverageIsZero(cov) {
			continue
		}
		cveID := strings.TrimSpace(cov.CVEID)
		if cveID == "" {
			cveID = strings.TrimSpace(acc.TargetValue)
		}
		if !strings.EqualFold(cveID, cve) {
			continue
		}
		if cov.HostID != "" && cov.HostID != f.HostID {
			continue
		}
		if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
			continue
		}
		if !coveragePinsMatch(cov, f) {
			continue
		}
		return true
	}
	return false
}

func acceptanceAppliesToFinding(a activeRiskAcceptance, f models.Finding, now time.Time) bool {
	if !riskAcceptanceActive(a, now) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType))) {
	case string(models.RiskAcceptanceTargetFinding), string(models.RiskAcceptanceTargetFingerprint):
		return directAcceptanceMatches(a, f)
	case string(models.RiskAcceptanceTargetCVE):
		for _, cve := range models.ExtractFindingCVEs(f) {
			if cveCoveredByAcceptance(a, f, cve) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func syntheticRiskSuppression(a activeRiskAcceptance, f models.Finding) models.Suppression {
	expires := a.Acceptance.ExpiresAt
	reason := strings.TrimSpace(a.Acceptance.Justification)
	if reason == "" {
		reason = "risk acceptance " + a.Acceptance.ID
	}
	createdBy := strings.TrimSpace(a.Acceptance.Owner)
	if createdBy == "" {
		createdBy = a.Acceptance.ApproverID
	}
	return models.Suppression{
		ID:          a.Acceptance.ID,
		WorkspaceID: a.Acceptance.WorkspaceID,
		HostID:      a.Acceptance.HostID,
		Fingerprint: f.Fingerprint,
		Reason:      reason,
		CreatedBy:   createdBy,
		ExpiresAt:   &expires,
		CreatedAt:   a.Acceptance.CreatedAt,
	}
}

func riskAcceptanceSuppressionForFinding(acceptances []activeRiskAcceptance, f models.Finding, now time.Time) (models.Suppression, bool) {
	for _, a := range acceptances {
		if !riskAcceptanceActive(a, now) {
			continue
		}
		targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
		if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
			continue
		}
		if directAcceptanceMatches(a, f) {
			return syntheticRiskSuppression(a, f), true
		}
	}
	cves := models.ExtractFindingCVEs(f)
	if len(cves) == 0 {
		return models.Suppression{}, false
	}
	var firstMatch *activeRiskAcceptance
	for _, cve := range cves {
		matched := false
		for i := range acceptances {
			a := acceptances[i]
			if !riskAcceptanceActive(a, now) {
				continue
			}
			if strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
				continue
			}
			if cveCoveredByAcceptance(a, f, cve) {
				matched = true
				if firstMatch == nil {
					firstMatch = &acceptances[i]
				}
				break
			}
		}
		if !matched {
			return models.Suppression{}, false
		}
	}
	if firstMatch == nil {
		return models.Suppression{}, false
	}
	return syntheticRiskSuppression(*firstMatch, f), true
}

type suppressionReconcileScope struct {
	hostIDs      map[string]struct{}
	fingerprints map[string]struct{}
	all          bool
}

func newSuppressionReconcileScope() *suppressionReconcileScope {
	return &suppressionReconcileScope{
		hostIDs:      map[string]struct{}{},
		fingerprints: map[string]struct{}{},
	}
}

func (sc *suppressionReconcileScope) addHost(hostID string) {
	if hostID = strings.TrimSpace(hostID); hostID != "" {
		sc.hostIDs[hostID] = struct{}{}
	}
}

func (sc *suppressionReconcileScope) addFingerprint(fingerprint string) {
	if fingerprint = strings.TrimSpace(fingerprint); fingerprint != "" {
		sc.fingerprints[fingerprint] = struct{}{}
	}
}

func (sc *suppressionReconcileScope) addAcceptance(a activeRiskAcceptance) {
	sc.addHost(a.Acceptance.HostID)
	targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
	targetValue := strings.TrimSpace(a.Acceptance.TargetValue)
	if targetType == string(models.RiskAcceptanceTargetFinding) || targetType == string(models.RiskAcceptanceTargetFingerprint) {
		sc.addFingerprint(targetValue)
	}
	valid := 0
	for _, cov := range a.Coverages {
		if coverageIsZero(cov) {
			continue
		}
		valid++
		sc.addHost(cov.HostID)
		sc.addFingerprint(cov.Fingerprint)
		if strings.TrimSpace(cov.HostID) == "" && strings.TrimSpace(cov.Fingerprint) == "" {
			sc.all = true
		}
	}
	if valid == 0 {
		if targetType == string(models.RiskAcceptanceTargetCVE) || targetValue == "" {
			sc.all = true
		}
	}
}

func suppressionScopeForAcceptances(acceptances []activeRiskAcceptance, extra map[string]struct{}) *suppressionReconcileScope {
	sc := newSuppressionReconcileScope()
	for hostID := range extra {
		sc.addHost(hostID)
	}
	for _, a := range acceptances {
		sc.addAcceptance(a)
	}
	return sc
}

type riskAcceptanceCoverageRef struct {
	acceptanceIdx int
	coverage      models.RiskAcceptanceCoverage
}

type riskAcceptanceIndex struct {
	acceptances []activeRiskAcceptance
	coverages   []riskAcceptanceCoverageRef
	byHostFP    map[string][]int
	byHostFPCVE map[string][]int
}

func newRiskAcceptanceIndex(acceptances []activeRiskAcceptance) *riskAcceptanceIndex {
	idx := &riskAcceptanceIndex{
		acceptances: acceptances,
		byHostFP:    map[string][]int{},
		byHostFPCVE: map[string][]int{},
	}
	for i := range acceptances {
		a := acceptances[i]
		targetType := strings.ToLower(strings.TrimSpace(string(a.Acceptance.TargetType)))
		targetCVE := strings.ToUpper(strings.TrimSpace(a.Acceptance.TargetValue))
		for _, cov := range a.Coverages {
			if coverageIsZero(cov) {
				continue
			}
			entryIdx := len(idx.coverages)
			idx.coverages = append(idx.coverages, riskAcceptanceCoverageRef{acceptanceIdx: i, coverage: cov})
			baseKey := cov.HostID + "\x00" + cov.Fingerprint
			if targetType == string(models.RiskAcceptanceTargetCVE) {
				cve := strings.ToUpper(strings.TrimSpace(cov.CVEID))
				if cve == "" {
					cve = targetCVE
				}
				if cve == "" {
					continue
				}
				idx.byHostFPCVE[baseKey+"\x00"+cve] = append(idx.byHostFPCVE[baseKey+"\x00"+cve], entryIdx)
			} else {
				idx.byHostFP[baseKey] = append(idx.byHostFP[baseKey], entryIdx)
			}
		}
	}
	return idx
}

func (idx *riskAcceptanceIndex) candidateCoverageRefs(f models.Finding) []riskAcceptanceCoverageRef {
	if idx == nil || len(idx.coverages) == 0 {
		return nil
	}
	hosts := []string{""}
	if f.HostID != "" {
		hosts = append(hosts, f.HostID)
	}
	fingerprints := []string{""}
	if f.Fingerprint != "" {
		fingerprints = append(fingerprints, f.Fingerprint)
	}
	seen := map[int]struct{}{}
	var out []riskAcceptanceCoverageRef
	add := func(items []int) {
		for _, i := range items {
			if _, ok := seen[i]; ok {
				continue
			}
			seen[i] = struct{}{}
			out = append(out, idx.coverages[i])
		}
	}
	for _, hostID := range hosts {
		for _, fp := range fingerprints {
			add(idx.byHostFP[hostID+"\x00"+fp])
		}
	}
	for _, cve := range models.ExtractFindingCVEs(f) {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		if cve == "" {
			continue
		}
		for _, hostID := range hosts {
			for _, fp := range fingerprints {
				add(idx.byHostFPCVE[hostID+"\x00"+fp+"\x00"+cve])
			}
		}
	}
	return out
}

func (idx *riskAcceptanceIndex) candidateAcceptances(f models.Finding) []activeRiskAcceptance {
	refs := idx.candidateCoverageRefs(f)
	if len(refs) == 0 {
		return nil
	}
	seen := map[int]struct{}{}
	indices := make([]int, 0, len(refs))
	for _, ref := range refs {
		if _, ok := seen[ref.acceptanceIdx]; ok {
			continue
		}
		seen[ref.acceptanceIdx] = struct{}{}
		indices = append(indices, ref.acceptanceIdx)
	}
	sort.Ints(indices)
	out := make([]activeRiskAcceptance, 0, len(indices))
	for _, i := range indices {
		out = append(out, idx.acceptances[i])
	}
	return out
}

func directCoverageMatches(a activeRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	targetType := strings.ToLower(strings.TrimSpace(string(acc.TargetType)))
	if targetType != string(models.RiskAcceptanceTargetFinding) && targetType != string(models.RiskAcceptanceTargetFingerprint) {
		return false
	}
	targetValue := strings.TrimSpace(acc.TargetValue)
	targetOK := targetValue == ""
	if targetType == string(models.RiskAcceptanceTargetFingerprint) && targetValue == f.Fingerprint {
		targetOK = true
	}
	if targetType == string(models.RiskAcceptanceTargetFinding) && (targetValue == f.ID || targetValue == f.Fingerprint) {
		targetOK = true
	}
	if !targetOK {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return coveragePinsMatch(cov, f)
}

func cveCoverageMatches(a activeRiskAcceptance, cov models.RiskAcceptanceCoverage, f models.Finding, cve string) bool {
	acc := a.Acceptance
	if acc.HostID != "" && acc.HostID != f.HostID {
		return false
	}
	if strings.ToLower(strings.TrimSpace(string(acc.TargetType))) != string(models.RiskAcceptanceTargetCVE) {
		return false
	}
	cveID := strings.TrimSpace(cov.CVEID)
	if cveID == "" {
		cveID = strings.TrimSpace(acc.TargetValue)
	}
	if !strings.EqualFold(cveID, cve) {
		return false
	}
	if cov.HostID != "" && cov.HostID != f.HostID {
		return false
	}
	if cov.Fingerprint != "" && cov.Fingerprint != f.Fingerprint {
		return false
	}
	return coveragePinsMatch(cov, f)
}

func riskAcceptanceSuppressionForFindingIndexed(idx *riskAcceptanceIndex, f models.Finding, now time.Time) (models.Suppression, bool) {
	if idx == nil {
		return models.Suppression{}, false
	}
	refs := idx.candidateCoverageRefs(f)
	if len(refs) == 0 {
		return models.Suppression{}, false
	}
	directIdx := -1
	for _, ref := range refs {
		a := idx.acceptances[ref.acceptanceIdx]
		if !riskAcceptanceActive(a, now) {
			continue
		}
		if !directCoverageMatches(a, ref.coverage, f) {
			continue
		}
		if directIdx < 0 || ref.acceptanceIdx < directIdx {
			directIdx = ref.acceptanceIdx
		}
	}
	if directIdx >= 0 {
		return syntheticRiskSuppression(idx.acceptances[directIdx], f), true
	}
	cves := models.ExtractFindingCVEs(f)
	if len(cves) == 0 {
		return models.Suppression{}, false
	}
	firstMatch := -1
	for _, cve := range cves {
		matchIdx := -1
		for _, ref := range refs {
			a := idx.acceptances[ref.acceptanceIdx]
			if !riskAcceptanceActive(a, now) {
				continue
			}
			if !cveCoverageMatches(a, ref.coverage, f, cve) {
				continue
			}
			if matchIdx < 0 || ref.acceptanceIdx < matchIdx {
				matchIdx = ref.acceptanceIdx
			}
		}
		if matchIdx < 0 {
			return models.Suppression{}, false
		}
		if firstMatch < 0 {
			firstMatch = matchIdx
		}
	}
	if firstMatch < 0 {
		return models.Suppression{}, false
	}
	return syntheticRiskSuppression(idx.acceptances[firstMatch], f), true
}

func loadFindingsForSuppressionQ(ctx context.Context, q querier, workspaceID, hostFilter, fingerprintFilter string) ([]models.Finding, error) {
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = ? AND status IN ('open', 'suppressed')`
	args := []any{workspaceID}
	if hostFilter != "" {
		query += ` AND host_id = ?`
		args = append(args, hostFilter)
	}
	if fingerprintFilter != "" {
		query += ` AND fingerprint = ?`
		args = append(args, fingerprintFilter)
	}
	return scanSuppressionFindingsQ(ctx, q, query, args...)
}

func scanSuppressionFindingsQ(ctx context.Context, q querier, query string, args ...any) ([]models.Finding, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.Finding{}
	for rows.Next() {
		var f models.Finding
		var status, cves, evidence string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.HostID, &f.Fingerprint, &status, &cves, &evidence, &f.Service); err != nil {
			return nil, err
		}
		f.Status = models.FindingStatus(status)
		f.CVEIDs = decodeStrings(cves)
		f.Evidence = decodeAnyMap(evidence)
		out = append(out, f)
	}
	return out, rows.Err()
}

func loadFindingsForSuppressionScopeQ(ctx context.Context, q querier, workspaceID string, scope *suppressionReconcileScope) ([]models.Finding, error) {
	if scope == nil {
		return loadFindingsForSuppressionQ(ctx, q, workspaceID, "", "")
	}
	if scope.all {
		return loadFindingsForSuppressionQ(ctx, q, workspaceID, "", "")
	}
	hostIDs := make([]string, 0, len(scope.hostIDs))
	for hostID := range scope.hostIDs {
		hostIDs = append(hostIDs, hostID)
	}
	sort.Strings(hostIDs)
	fingerprints := make([]string, 0, len(scope.fingerprints))
	for fp := range scope.fingerprints {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)
	if len(hostIDs) == 0 && len(fingerprints) == 0 {
		return []models.Finding{}, nil
	}
	query := `SELECT id, workspace_id, host_id, fingerprint, status, cve_ids_json, evidence_json, service
		FROM findings WHERE workspace_id = ? AND status IN ('open', 'suppressed') AND (`
	args := []any{workspaceID}
	var clauses []string
	if len(hostIDs) > 0 {
		clauses = append(clauses, `host_id IN (SELECT value FROM json_each(?))`)
		args = append(args, encodeJSON(hostIDs))
	}
	if len(fingerprints) > 0 {
		clauses = append(clauses, `fingerprint IN (SELECT value FROM json_each(?))`)
		args = append(args, encodeJSON(fingerprints))
	}
	query += strings.Join(clauses, " OR ") + `)`
	return scanSuppressionFindingsQ(ctx, q, query, args...)
}

func reconcileSuppressionStatusScopedQ(ctx context.Context, q sqlExecutor, workspaceID string, now time.Time, scope *suppressionReconcileScope, promoteOpen bool) (map[string]struct{}, error) {
	findings, err := loadFindingsForSuppressionScopeQ(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	changed := map[string]struct{}{}
	if len(findings) == 0 {
		return changed, nil
	}
	sups, err := loadActiveSuppressionsAdaptive(ctx, q, workspaceID, "", findingFingerprints(findings), now)
	if err != nil {
		return nil, err
	}
	acceptances, err := loadActiveRiskAcceptances(ctx, q, workspaceID, now)
	if err != nil {
		return nil, err
	}
	idx := newRiskAcceptanceIndex(acceptances)
	matcher := suppressionMatcher(sups)
	for _, f := range findings {
		covered := false
		if _, ok := matcher(f.HostID, f.Fingerprint); ok {
			covered = true
		} else if _, ok := riskAcceptanceSuppressionForFindingIndexed(idx, f, now); ok {
			covered = true
		}
		desired := f.Status
		if f.Status == models.FindingStatusSuppressed && !covered {
			desired = models.FindingStatusOpen
		} else if f.Status == models.FindingStatusOpen && covered && promoteOpen {
			desired = models.FindingStatusSuppressed
		}
		if f.Status == desired {
			continue
		}
		if _, err := q.ExecContext(ctx,
			`UPDATE findings SET status = ?, resolved_at = CASE WHEN ? = 'open' THEN NULL ELSE resolved_at END WHERE workspace_id = ? AND id = ?`,
			string(desired), string(desired), workspaceID, f.ID); err != nil {
			return nil, err
		}
		if f.HostID != "" {
			changed[f.HostID] = struct{}{}
		}
	}
	return changed, nil
}

func reconcileSuppressionStatusQ(ctx context.Context, q sqlExecutor, workspaceID string, now time.Time, hostFilter, fingerprintFilter string, promoteOpen bool) (map[string]struct{}, error) {
	scope := newSuppressionReconcileScope()
	if hostFilter == "" && fingerprintFilter == "" {
		scope.all = true
	} else {
		scope.addHost(hostFilter)
		scope.addFingerprint(fingerprintFilter)
	}
	return reconcileSuppressionStatusScopedQ(ctx, q, workspaceID, now, scope, promoteOpen)
}

func applyHostSuppressionEffectsQ(ctx context.Context, q sqlExecutor, workspaceID string, hostIDs map[string]struct{}, now time.Time) error {
	if len(hostIDs) == 0 {
		return nil
	}
	if err := invalidateHostCaseVerificationTx(ctx, q, workspaceID, hostIDs); err != nil {
		return err
	}
	for hostID := range hostIDs {
		all, err := loadHostFindingsTx(ctx, q, workspaceID, hostID)
		if err != nil {
			return err
		}
		counts := analyzer.CountOpenFindings(all)
		var latestSnapshotID string
		err = q.QueryRowContext(ctx, `SELECT latest_snapshot_id FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).Scan(&latestSnapshotID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		postureSnap, err := loadSnapshotForPostureTx(ctx, q, workspaceID, latestSnapshotID)
		if err != nil {
			return err
		}
		score := analyzer.ComputePostureScoreForSnapshot(all, postureSnap)
		if _, err := q.ExecContext(ctx,
			`UPDATE hosts SET posture_score = ?, finding_counts_json = ? WHERE workspace_id = ? AND id = ?`,
			score, encodeJSON(counts), workspaceID, hostID); err != nil {
			return err
		}
	}
	return nil
}

func nextSuppressionExpiryQ(ctx context.Context, q querier, workspaceID string, now time.Time) (time.Time, error) {
	stamp := formatTime(now)
	var manual, risk sql.NullString
	if err := q.QueryRowContext(ctx,
		`SELECT (SELECT MIN(expires_at) FROM suppressions WHERE workspace_id = ? AND expires_at > ?),
		        (SELECT MIN(expires_at) FROM risk_acceptances WHERE workspace_id = ? AND status = ? AND expires_at > ?)`,
		workspaceID, stamp, workspaceID, string(models.RiskAcceptanceStatusActive), stamp).Scan(&manual, &risk); err != nil {
		return time.Time{}, err
	}
	var next time.Time
	for _, ns := range []sql.NullString{manual, risk} {
		if !ns.Valid || ns.String == "" {
			continue
		}
		t := parseTime(ns.String)
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	return next, nil
}

func validateRiskAcceptanceCoverages(coverages []models.RiskAcceptanceCoverage) error {
	for _, cov := range coverages {
		if coverageIsZero(cov) {
			return fmt.Errorf("risk acceptance: coverage requires fingerprint, cve_id, or product_id")
		}
	}
	return nil
}

func riskAcceptanceLifecycleAuditParams(workspaceID, eventID, action, message string, a models.RiskAcceptance, extra map[string]string, now time.Time) (store.GovernanceAuditAppendParams, error) {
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

func insertRiskAcceptanceConn(ctx context.Context, conn *sql.Conn, acceptance models.RiskAcceptance, coverages []models.RiskAcceptanceCoverage, now time.Time) (models.RiskAcceptance, error) {
	if strings.TrimSpace(acceptance.WorkspaceID) == "" {
		return acceptance, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if err := validateRiskAcceptanceCoverages(coverages); err != nil {
		return acceptance, err
	}
	if acceptance.ID == "" {
		acceptance.ID = id.New("ra")
	}
	if acceptance.Status == "" {
		acceptance.Status = models.RiskAcceptanceStatusActive
	}
	if acceptance.CreatedAt.IsZero() {
		acceptance.CreatedAt = now
	}
	if acceptance.UpdatedAt.IsZero() {
		acceptance.UpdatedAt = now
	}
	if _, err := conn.ExecContext(ctx,
		`INSERT INTO risk_acceptances(`+riskAcceptanceColumns+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		acceptance.ID, acceptance.WorkspaceID, string(acceptance.TargetType), acceptance.TargetValue, acceptance.HostID,
		acceptance.Owner, acceptance.ApproverID, acceptance.ApproverEmail, acceptance.JustificationCode, acceptance.Justification,
		acceptance.VEXStatus, acceptance.ImpactStatement, string(acceptance.Status), formatTime(acceptance.ExpiresAt),
		timePtrParam(acceptance.RevokedAt), acceptance.RevokedBy, acceptance.RevokeReason,
		formatTime(acceptance.CreatedAt), formatTime(acceptance.UpdatedAt)); err != nil {
		return acceptance, mapConflict(err)
	}
	seen := map[string]struct{}{}
	for _, cov := range coverages {
		cov.WorkspaceID = acceptance.WorkspaceID
		cov.AcceptanceID = acceptance.ID
		key := strings.Join([]string{cov.AcceptanceID, cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID}, "\x00")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO risk_acceptance_coverages(workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cov.WorkspaceID, cov.AcceptanceID, cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID); err != nil {
			return acceptance, mapConflict(err)
		}
	}
	return acceptance, nil
}

func riskAcceptanceAffectedHostsQ(ctx context.Context, q querier, workspaceID string, acceptances []activeRiskAcceptance, extra map[string]struct{}, scope *suppressionReconcileScope, now time.Time) (map[string]struct{}, error) {
	hosts := map[string]struct{}{}
	for k := range extra {
		if k != "" {
			hosts[k] = struct{}{}
		}
	}
	for _, a := range acceptances {
		if a.Acceptance.HostID != "" {
			hosts[a.Acceptance.HostID] = struct{}{}
		}
		for _, cov := range a.Coverages {
			if cov.HostID != "" {
				hosts[cov.HostID] = struct{}{}
			}
		}
	}
	if len(acceptances) == 0 {
		return hosts, nil
	}
	if scope == nil {
		scope = suppressionScopeForAcceptances(acceptances, extra)
	}
	findings, err := loadFindingsForSuppressionScopeQ(ctx, q, workspaceID, scope)
	if err != nil {
		return nil, err
	}
	idx := newRiskAcceptanceIndex(acceptances)
	for _, f := range findings {
		if _, covered := riskAcceptanceSuppressionForFindingIndexed(idx, f, now); covered {
			if f.HostID != "" {
				hosts[f.HostID] = struct{}{}
			}
		}
	}
	return hosts, nil
}

func (s *SQLiteStore) CreateRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceCreateParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.Acceptance.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("risk acceptance: workspace_id is required")
	}
	if len(params.Coverages) == 0 {
		return nil, fmt.Errorf("risk acceptance: at least one coverage is required")
	}
	if err := validateRiskAcceptanceCoverages(params.Coverages); err != nil {
		return nil, err
	}
	now := normalizeNow(params.Now)
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		persisted, err := insertRiskAcceptanceConn(ctx, conn, params.Acceptance, params.Coverages, now)
		if err != nil {
			return err
		}
		extra := map[string]struct{}{}
		for _, cov := range params.Coverages {
			if cov.HostID != "" {
				extra[cov.HostID] = struct{}{}
			}
		}
		active, err := loadActiveRiskAcceptances(ctx, conn, workspaceID, now)
		if err != nil {
			return err
		}
		var matching []activeRiskAcceptance
		for _, a := range active {
			if a.Acceptance.ID == persisted.ID {
				matching = append(matching, a)
			}
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, true)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceMutationResult{Acceptance: persisted, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func sortedHostSet(hosts map[string]struct{}) []string {
	if len(hosts) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(hosts))
	for hostID := range hosts {
		if hostID != "" {
			out = append(out, hostID)
		}
	}
	sort.Strings(out)
	return out
}

func (s *SQLiteStore) CreateRiskAcceptancesBatchAtomic(ctx context.Context, params store.RiskAcceptanceBatchCreateParams) (*store.RiskAcceptanceBatchResult, error) {
	now := normalizeNow(params.Now)
	if len(params.Items) == 0 {
		return &store.RiskAcceptanceBatchResult{Acceptances: []models.RiskAcceptance{}, AffectedHosts: []string{}}, nil
	}
	workspaceID := strings.TrimSpace(params.Items[0].Acceptance.WorkspaceID)
	if workspaceID == "" {
		return nil, fmt.Errorf("risk acceptance batch: workspace_id is required")
	}
	for _, item := range params.Items {
		if strings.TrimSpace(item.Acceptance.WorkspaceID) != workspaceID {
			return nil, fmt.Errorf("risk acceptance batch: all items must belong to the same workspace")
		}
		if len(item.Coverages) == 0 {
			return nil, fmt.Errorf("risk acceptance batch: at least one coverage is required per item")
		}
		if err := validateRiskAcceptanceCoverages(item.Coverages); err != nil {
			return nil, err
		}
	}
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceBatchResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var wsExists int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&wsExists); err != nil {
			return err
		}
		if wsExists == 0 {
			return store.ErrNotFound
		}
		persisted := make([]models.RiskAcceptance, 0, len(params.Items))
		extra := map[string]struct{}{}
		persistedIDs := map[string]struct{}{}
		for _, item := range params.Items {
			a, err := insertRiskAcceptanceConn(ctx, conn, item.Acceptance, item.Coverages, now)
			if err != nil {
				return err
			}
			persisted = append(persisted, a)
			persistedIDs[a.ID] = struct{}{}
			if a.HostID != "" {
				extra[a.HostID] = struct{}{}
			}
			for _, cov := range item.Coverages {
				if cov.HostID != "" {
					extra[cov.HostID] = struct{}{}
				}
			}
		}
		active, err := loadActiveRiskAcceptances(ctx, conn, workspaceID, now)
		if err != nil {
			return err
		}
		var matching []activeRiskAcceptance
		for _, a := range active {
			if _, ok := persistedIDs[a.Acceptance.ID]; ok {
				matching = append(matching, a)
			}
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, true)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(persisted, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceBatchResult{Acceptances: persisted, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) GetRiskAcceptance(ctx context.Context, workspaceID, acceptanceID string) (*models.RiskAcceptance, error) {
	a, err := scanRiskAcceptance(s.reader().QueryRowContext(ctx,
		`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? AND id = ?`, workspaceID, acceptanceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *SQLiteStore) ListRiskAcceptances(ctx context.Context, workspaceID string) ([]models.RiskAcceptance, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? ORDER BY created_at DESC, id ASC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptance{}
	for rows.Next() {
		a, err := scanRiskAcceptance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListWorkspaceRiskAcceptanceCoverages(ctx context.Context, workspaceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ?
		 ORDER BY acceptance_id ASC, fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListActiveRiskAcceptanceFingerprints(ctx context.Context, workspaceID, hostID string, now time.Time) ([]store.ActiveRiskAcceptanceFingerprint, error) {
	query := `SELECT a.id, a.target_type, a.target_value, a.host_id, c.host_id, c.fingerprint, a.expires_at
		 FROM risk_acceptances a
		 CROSS JOIN risk_acceptance_coverages c
		   ON c.workspace_id = a.workspace_id AND c.acceptance_id = a.id
		 WHERE a.workspace_id = ? AND a.status = ? AND a.expires_at > ?`
	args := []any{workspaceID, string(models.RiskAcceptanceStatusActive), formatTime(now)}
	if hostID != "" {
		query += ` AND (a.host_id = '' OR a.host_id = ?) AND (c.host_id = '' OR c.host_id = ?)`
		args = append(args, hostID, hostID)
	}
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.ActiveRiskAcceptanceFingerprint{}
	for rows.Next() {
		var row store.ActiveRiskAcceptanceFingerprint
		var targetType, expiresAt string
		if err := rows.Scan(&row.AcceptanceID, &targetType, &row.TargetValue, &row.AccHostID, &row.CovHostID, &row.Fingerprint, &expiresAt); err != nil {
			return nil, err
		}
		row.TargetType = models.RiskAcceptanceTargetType(targetType)
		row.ExpiresAt = parseTime(expiresAt)
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListRiskAcceptanceCoverages(ctx context.Context, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := s.reader().QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ? AND acceptance_id = ?
		 ORDER BY fingerprint ASC, host_id ASC, cve_id ASC, package_name ASC, package_version ASC, ecosystem ASC, product_id ASC`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func loadRiskAcceptanceCoveragesQ(ctx context.Context, q querier, workspaceID, acceptanceID string) ([]models.RiskAcceptanceCoverage, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT workspace_id, acceptance_id, fingerprint, host_id, cve_id, package_name, package_version, ecosystem, product_id
		 FROM risk_acceptance_coverages WHERE workspace_id = ? AND acceptance_id = ?`,
		workspaceID, acceptanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.RiskAcceptanceCoverage{}
	for rows.Next() {
		var c models.RiskAcceptanceCoverage
		if err := rows.Scan(&c.WorkspaceID, &c.AcceptanceID, &c.Fingerprint, &c.HostID, &c.CVEID,
			&c.PackageName, &c.PackageVersion, &c.Ecosystem, &c.ProductID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RevokeRiskAcceptanceAtomic(ctx context.Context, params store.RiskAcceptanceRevokeParams) (*store.RiskAcceptanceMutationResult, error) {
	workspaceID := strings.TrimSpace(params.WorkspaceID)
	acceptanceID := strings.TrimSpace(params.AcceptanceID)
	if workspaceID == "" || acceptanceID == "" {
		return nil, fmt.Errorf("risk acceptance revoke: workspace_id and acceptance_id are required")
	}
	now := normalizeNow(params.Now)
	defer s.invalidateSuppressionExpiry(workspaceID)
	var result *store.RiskAcceptanceMutationResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := scanRiskAcceptance(conn.QueryRowContext(ctx,
			`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances WHERE workspace_id = ? AND id = ?`, workspaceID, acceptanceID))
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		coverages, err := loadRiskAcceptanceCoveragesQ(ctx, conn, workspaceID, acceptanceID)
		if err != nil {
			return err
		}
		extra := map[string]struct{}{}
		if existing.HostID != "" {
			extra[existing.HostID] = struct{}{}
		}
		for _, cov := range coverages {
			if cov.HostID != "" {
				extra[cov.HostID] = struct{}{}
			}
		}
		var matching []activeRiskAcceptance
		if existing.Status == models.RiskAcceptanceStatusActive {
			matching = append(matching, activeRiskAcceptance{Acceptance: existing, Coverages: coverages})
		} else {
			matching = append(matching, activeRiskAcceptance{Acceptance: existing, Coverages: coverages})
		}
		scope := suppressionScopeForAcceptances(matching, extra)
		affected, err := riskAcceptanceAffectedHostsQ(ctx, conn, workspaceID, matching, extra, scope, now)
		if err != nil {
			return err
		}
		if existing.Status != models.RiskAcceptanceStatusRevoked {
			revokedAt := now
			if _, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = ?, revoked_at = ?, revoked_by = ?, revoke_reason = ?, updated_at = ?
				 WHERE workspace_id = ? AND id = ?`,
				string(models.RiskAcceptanceStatusRevoked), formatTime(now), params.RevokedBy, params.RevokeReason, formatTime(now),
				workspaceID, acceptanceID); err != nil {
				return err
			}
			existing.Status = models.RiskAcceptanceStatusRevoked
			existing.RevokedAt = &revokedAt
			existing.RevokedBy = params.RevokedBy
			existing.RevokeReason = params.RevokeReason
			existing.UpdatedAt = now
		}
		changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, workspaceID, now, scope, false)
		if err != nil {
			return err
		}
		for hostID := range changed {
			affected[hostID] = struct{}{}
		}
		if err := applyHostSuppressionEffectsQ(ctx, conn, workspaceID, affected, now); err != nil {
			return err
		}
		affectedList := sortedHostSet(affected)
		var build func() (store.GovernanceAuditAppendParams, error)
		if params.BuildAudit != nil {
			build = func() (store.GovernanceAuditAppendParams, error) {
				return params.BuildAudit(existing, affectedList, now)
			}
		}
		auditRes, err := appendEnterpriseAuditConn(ctx, conn, workspaceID, params.Audit, build, now)
		if err != nil {
			return err
		}
		result = &store.RiskAcceptanceMutationResult{Acceptance: existing, AffectedHosts: affectedList, AuditResult: auditRes}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *SQLiteStore) ExpireStaleRiskAcceptances(ctx context.Context, now time.Time) (int64, error) {
	now = normalizeNow(now)
	stamp := formatTime(now)
	var total int64
	var workspaces []string
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx,
			`SELECT DISTINCT workspace_id FROM risk_acceptances WHERE status = ? AND expires_at <= ? ORDER BY workspace_id ASC`,
			string(models.RiskAcceptanceStatusActive), stamp)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ws string
			if err := rows.Scan(&ws); err != nil {
				rows.Close()
				return err
			}
			workspaces = append(workspaces, ws)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, ws := range workspaces {
			expiredRows, err := conn.QueryContext(ctx,
				`SELECT `+riskAcceptanceColumns+` FROM risk_acceptances
				 WHERE workspace_id = ? AND status = ? AND expires_at <= ? ORDER BY created_at ASC, id ASC`,
				ws, string(models.RiskAcceptanceStatusActive), stamp)
			if err != nil {
				return err
			}
			var expired []activeRiskAcceptance
			for expiredRows.Next() {
				a, err := scanRiskAcceptance(expiredRows)
				if err != nil {
					expiredRows.Close()
					return err
				}
				expired = append(expired, activeRiskAcceptance{Acceptance: a})
			}
			if err := expiredRows.Err(); err != nil {
				expiredRows.Close()
				return err
			}
			expiredRows.Close()
			for i := range expired {
				coverages, err := loadRiskAcceptanceCoveragesQ(ctx, conn, ws, expired[i].Acceptance.ID)
				if err != nil {
					return err
				}
				expired[i].Coverages = coverages
			}
			res, err := conn.ExecContext(ctx,
				`UPDATE risk_acceptances SET status = ?, updated_at = ? WHERE workspace_id = ? AND status = ? AND expires_at <= ?`,
				string(models.RiskAcceptanceStatusExpired), stamp, ws, string(models.RiskAcceptanceStatusActive), stamp)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			total += n
			if len(expired) == 0 {
				continue
			}
			for i := range expired {
				expired[i].Acceptance.Status = models.RiskAcceptanceStatusExpired
				expired[i].Acceptance.UpdatedAt = now
				eventID := "aud_ra_exp_" + expired[i].Acceptance.ID
				auditParams, err := riskAcceptanceLifecycleAuditParams(ws, eventID, "risk_acceptance.expired",
					"risk acceptance expired", expired[i].Acceptance,
					map[string]string{"expires_at": formatTime(expired[i].Acceptance.ExpiresAt)}, now)
				if err != nil {
					return err
				}
				if _, err := appendGovernanceAuditConn(ctx, conn, auditParams); err != nil {
					return err
				}
			}
			scope := suppressionScopeForAcceptances(expired, nil)
			changed, err := reconcileSuppressionStatusScopedQ(ctx, conn, ws, now, scope, false)
			if err != nil {
				return err
			}
			if err := applyHostSuppressionEffectsQ(ctx, conn, ws, changed, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, ws := range workspaces {
		s.invalidateSuppressionExpiry(ws)
	}
	return total, nil
}
