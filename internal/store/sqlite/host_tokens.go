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

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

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

func wrapBusyError(err error) error {
	if !errors.Is(err, store.ErrBusy) && isBusyError(err) {
		return fmt.Errorf("%w: %v", store.ErrBusy, err)
	}
	return err
}

const matchHostByAgentTokenHashQuery = `SELECT id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, agent_token_generation
		 FROM hosts WHERE agent_token_hash = ? AND agent_token_hash <> ''
		 UNION ALL
		 SELECT id, workspace_id, hostname, agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, agent_token_generation
		 FROM hosts WHERE previous_agent_token_hash = ?`

func validateCredentialAuditParams(params store.GovernanceAuditAppendParams, workspaceID string) error {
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

const hostCredentialColumns = `agent_token_hash, previous_agent_token_hash, previous_agent_token_expires_at, agent_token_generation`

type hostCredentialState struct {
	primaryHash string
	prevHash    sql.NullString
	prevExpRaw  sql.NullString
	generation  int64
}

func (c *hostCredentialState) scanDest() []any {
	return []any{&c.primaryHash, &c.prevHash, &c.prevExpRaw, &c.generation}
}

func scanHostCredentialState(row rowScanner) (hostCredentialState, error) {
	var cred hostCredentialState
	err := row.Scan(cred.scanDest()...)
	return cred, err
}

func loadHostCredentialStateConn(ctx context.Context, q rowQuerier, workspaceID, hostID string) (hostCredentialState, error) {
	cred, err := scanHostCredentialState(q.QueryRowContext(ctx,
		`SELECT `+hostCredentialColumns+` FROM hosts WHERE workspace_id = ? AND id = ?`,
		workspaceID, hostID))
	if errors.Is(err, sql.ErrNoRows) {
		return hostCredentialState{}, store.ErrNotFound
	}
	if err != nil {
		return hostCredentialState{}, err
	}
	return cred, nil
}

func (c hostCredentialState) previousActive(now time.Time) (*time.Time, bool) {
	prevExp := parseNullTime(c.prevExpRaw)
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
	matchedPrimary, matchedPrev, _, ambiguous := matchCredentialSlots(confirm.PresentedHash, cred.primaryHash, cred.prevHash, cred.prevExpRaw, confirmNow)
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

func (p hostCredentialConfirmPlan) fenceWhereClause() string {
	if p.matchedPrimary {
		return " AND agent_token_hash = ? AND agent_token_generation = ?"
	}
	return " AND previous_agent_token_hash = ? AND agent_token_generation = ?"
}

func persistCredentialConfirmationAuditConn(ctx context.Context, conn *sql.Conn, workspaceID, hostID string, plan hostCredentialConfirmPlan, confirm store.AgentTokenConfirmation) (*store.AgentTokenConfirmResult, error) {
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
	auditRes, err := appendFreshCredentialAuditConn(ctx, conn, workspaceID, auditParams)
	if err != nil {
		return nil, err
	}
	res.AuditResult = auditRes
	return res, nil
}

func appendFreshCredentialAuditConn(ctx context.Context, conn *sql.Conn, workspaceID string, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	if err := validateCredentialAuditParams(params, workspaceID); err != nil {
		return nil, err
	}
	return appendGovernanceAuditConnWithMode(ctx, conn, params, governanceAuditAppendFresh)
}

func matchCredentialSlots(presentedHash, primaryHash string, prevHash sql.NullString, prevExpiresAt sql.NullString, now time.Time) (matchedPrimary bool, matchedPrev bool, prevExp *time.Time, ambiguous bool) {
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
		prevExp = parseNullTime(prevExpiresAt)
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

func (s *SQLiteStore) MatchHostByAgentTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	if !isValidSHA256Hex(tokenHash) {
		return nil, store.ErrNotFound
	}
	now = normalizeTokenTime(now)
	rows, err := s.reader().QueryContext(ctx, matchHostByAgentTokenHashQuery, tokenHash, tokenHash)
	if err != nil {
		return nil, wrapBusyError(err)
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
			return nil, wrapBusyError(err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, wrapBusyError(err)
	}
	if len(candidates) != 1 {
		return nil, store.ErrNotFound
	}
	c := candidates[0]
	matchedPrimary, matchedPrev, prevExp, ambiguous := matchCredentialSlots(tokenHash, c.cred.primaryHash, c.cred.prevHash, c.cred.prevExpRaw, now)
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

func (s *SQLiteStore) ValidateHostAgentToken(ctx context.Context, workspaceID, hostID, tokenHash string, now time.Time) (*store.AgentCredentialMatch, error) {
	now = normalizeTokenTime(now)
	var hostIDVal, workspaceIDVal, hostname string
	var cred hostCredentialState
	dest := append([]any{&hostIDVal, &workspaceIDVal, &hostname}, cred.scanDest()...)
	err := s.reader().QueryRowContext(ctx,
		`SELECT id, workspace_id, hostname, `+hostCredentialColumns+`
		 FROM hosts WHERE workspace_id = ? AND id = ?`,
		workspaceID, hostID).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapBusyError(err)
	}
	matchedPrimary, matchedPrev, prevExp, ambiguous := matchCredentialSlots(tokenHash, cred.primaryHash, cred.prevHash, cred.prevExpRaw, now)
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

func (s *SQLiteStore) GetHostTokenStatus(ctx context.Context, workspaceID, hostID string, now time.Time) (*store.HostTokenStatus, error) {
	now = normalizeTokenTime(now)
	var hostIDVal, workspaceIDVal string
	var cred hostCredentialState
	dest := append([]any{&hostIDVal, &workspaceIDVal}, cred.scanDest()...)
	err := s.reader().QueryRowContext(ctx,
		`SELECT id, workspace_id, `+hostCredentialColumns+`
		 FROM hosts WHERE workspace_id = ? AND id = ?`,
		workspaceID, hostID).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, wrapBusyError(err)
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

func (s *SQLiteStore) RotateHostToken(ctx context.Context, params store.RotateHostTokenParams) (*store.RotateHostTokenResult, error) {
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
		if err := validateCredentialAuditParams(params.Audit, params.WorkspaceID); err != nil {
			return nil, err
		}
	}

	var result store.RotateHostTokenResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := resolveCredentialNow(params.NowFunc, time.Time{})
		cred, err := loadHostCredentialStateConn(ctx, conn, params.WorkspaceID, params.HostID)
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
		var newPrev, newPrevExp sql.NullString
		var prevValidUntil *time.Time
		newGen := cred.generation + 1
		switch params.Mode {
		case store.HostTokenRotateModeOverlap:
			if prevActive {
				return store.ErrHostTokenOverlapActive
			}
			newPrev = sql.NullString{String: cred.primaryHash, Valid: true}
			exp := now.Add(params.Grace)
			newPrevExp = sql.NullString{String: formatTime(exp), Valid: true}
			prevValidUntil = &exp
		case store.HostTokenRotateModeImmediate:
			// leaves both previous columns NULL
		case store.HostTokenRotateModeReplacePending:
			if !prevActive {
				return store.ErrHostTokenNoOverlap
			}
			newPrev = cred.prevHash
			newPrevExp = cred.prevExpRaw
			prevValidUntil = prevExp
		}

		if newPrimary == cred.primaryHash || (newPrev.Valid && newPrimary == newPrev.String) {
			return store.ErrConflict
		}

		res, err := conn.ExecContext(ctx,
			`UPDATE hosts SET agent_token_hash = ?, previous_agent_token_hash = ?, previous_agent_token_expires_at = ?, agent_token_generation = ?
			 WHERE workspace_id = ? AND id = ? AND agent_token_generation = ?`,
			newPrimary, newPrev, newPrevExp, newGen, params.WorkspaceID, params.HostID, cred.generation)
		if err != nil {
			return mapConflict(err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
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
		if err := validateCredentialAuditParams(auditParams, params.WorkspaceID); err != nil {
			return err
		}
		auditRes, err := appendFreshCredentialAuditConn(ctx, conn, params.WorkspaceID, auditParams)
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
		return nil, wrapBusyError(err)
	}
	return &result, nil
}

func (s *SQLiteStore) RevokeHostToken(ctx context.Context, params store.RevokeHostTokenParams) (*store.RevokeHostTokenResult, error) {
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
		if err := validateCredentialAuditParams(params.Audit, params.WorkspaceID); err != nil {
			return nil, err
		}
	}
	var result store.RevokeHostTokenResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := resolveCredentialNow(params.NowFunc, time.Time{})
		cred, err := loadHostCredentialStateConn(ctx, conn, params.WorkspaceID, params.HostID)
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
				res, err := conn.ExecContext(ctx,
					`UPDATE hosts SET previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL
					 WHERE workspace_id = ? AND id = ? AND agent_token_generation = ?`,
					params.WorkspaceID, params.HostID, cred.generation)
				if err != nil {
					return err
				}
				if n, err := res.RowsAffected(); err != nil {
					return err
				} else if n != 1 {
					return store.ErrHostTokenStaleGeneration
				}
			}
		case store.HostTokenRevokeTargetAll:
			newGen = cred.generation + 1
			changed = true
			res, err := conn.ExecContext(ctx,
				`UPDATE hosts SET agent_token_hash = '', previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL, agent_token_generation = ?
				 WHERE workspace_id = ? AND id = ? AND agent_token_generation = ?`,
				newGen, params.WorkspaceID, params.HostID, cred.generation)
			if err != nil {
				return mapConflict(err)
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n != 1 {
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
		if err := validateCredentialAuditParams(auditParams, params.WorkspaceID); err != nil {
			return err
		}
		auditRes, err := appendFreshCredentialAuditConn(ctx, conn, params.WorkspaceID, auditParams)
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
		return nil, wrapBusyError(err)
	}
	return &result, nil
}

func (s *SQLiteStore) PruneExpiredHostPreviousTokens(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatTime(now.UTC())
	var pruned int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx,
			`UPDATE hosts SET previous_agent_token_hash = NULL, previous_agent_token_expires_at = NULL
			 WHERE previous_agent_token_expires_at IS NOT NULL AND previous_agent_token_expires_at <= ?`,
			nowStr)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		pruned = n
		return nil
	})
	if err != nil {
		return 0, wrapBusyError(err)
	}
	return pruned, nil
}
