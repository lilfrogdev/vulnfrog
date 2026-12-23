package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type caseLifecycleSpec struct {
	validate func(c models.Case) (bool, error)
	apply    func(ctx context.Context, conn *sql.Conn, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error)
}

func (s *SQLiteStore) runCaseLifecycleTransition(ctx context.Context, params store.CaseLifecycleTransitionParams, spec caseLifecycleSpec) (*models.Case, error) {
	nowMs := caseNowMs(params.NowMs)
	var result models.Case
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		c, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		skip, err := spec.validate(c)
		if err != nil {
			return err
		}
		if skip {
			result = c
			return nil
		}
		txNowMs := nowMs
		if c.UpdatedMs > txNowMs {
			txNowMs = c.UpdatedMs
		}
		outboxItems, err := spec.apply(ctx, conn, c, txNowMs)
		if err != nil {
			return err
		}
		if err := insertOutboxItemsTx(ctx, conn, outboxItems, params.WorkspaceID, nowMs); err != nil {
			return err
		}
		loaded, err := loadCaseByIDTx(ctx, conn, params.WorkspaceID, params.CaseID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) AcknowledgeCase(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if c.State != models.CaseStateOpen && c.State != models.CaseStateInvestigating {
				return false, store.ErrInvalidTransition
			}
			if c.AcknowledgedBy == params.Actor && c.State == models.CaseStateInvestigating {
				return true, nil
			}
			return false, nil
		},
		apply: func(ctx context.Context, conn *sql.Conn, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "acknowledge", nowMs)
			if err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, acknowledged_by = ?, acknowledged_ms = ?, updated_ms = ?, delivery_state_json = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				string(models.CaseStateInvestigating), params.Actor, nowMs, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
				return nil, err
			}
			return appendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem), nil
		},
	})
}

func (s *SQLiteStore) ResolveCaseManual(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if !models.ValidManualResolutionKind(params.ResolutionKind) {
		return nil, fmt.Errorf("%w: invalid resolution kind %q", store.ErrInvalidTransition, params.ResolutionKind)
	}
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if !models.IsActiveCaseState(c.State) {
				return false, store.ErrInvalidTransition
			}
			return false, nil
		},
		apply: func(ctx context.Context, conn *sql.Conn, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			deliveryJSON, channelIDs, err := caseDeliveryStateWithDesiredAction(c, "resolve", nowMs)
			if err != nil {
				return nil, err
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, resolution_kind = ?, resolution_reason = ?, closed_ms = ?, updated_ms = ?, delivery_state_json = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				string(models.CaseStateClosed), params.ResolutionKind, params.Reason, nowMs, nowMs, deliveryJSON, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
				return nil, err
			}
			return appendChannelOutboxItems(params.OutboxItems, c, channelIDs, params.BuildChannelOutboxItem), nil
		},
	})
}

func (s *SQLiteStore) AcceptCaseRisk(ctx context.Context, params store.CaseLifecycleTransitionParams) (*models.Case, error) {
	if params.AcceptedUntilMs == nil || *params.AcceptedUntilMs <= caseNowMs(params.NowMs) {
		return nil, fmt.Errorf("%w: accepted_until_ms must be in the future", store.ErrInvalidTransition)
	}
	return s.runCaseLifecycleTransition(ctx, params, caseLifecycleSpec{
		validate: func(c models.Case) (bool, error) {
			if c.ClosedMs != nil || c.DetachedMs != nil {
				return false, store.ErrCaseDetached
			}
			if c.Version != params.ExpectedCaseVersion {
				return false, store.ErrStaleCaseVersion
			}
			if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ResolutionKind == models.CaseResolutionVerified {
				return false, store.ErrInvalidTransition
			}
			if !models.IsActiveCaseState(c.State) {
				return false, store.ErrInvalidTransition
			}
			return false, nil
		},
		apply: func(ctx context.Context, conn *sql.Conn, c models.Case, nowMs int64) ([]models.DeliveryOutboxItem, error) {
			if *params.AcceptedUntilMs <= nowMs {
				return nil, fmt.Errorf("%w: accepted_until_ms must be in the future", store.ErrInvalidTransition)
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE cases SET state = ?, accepted_until_ms = ?, resolution_reason = ?, updated_ms = ?, version = version + 1
				 WHERE workspace_id = ? AND id = ? AND version = ?`,
				string(models.CaseStateAcceptedRisk), *params.AcceptedUntilMs, params.Reason, nowMs, params.WorkspaceID, params.CaseID, params.ExpectedCaseVersion); err != nil {
				return nil, err
			}
			return params.OutboxItems, nil
		},
	})
}
