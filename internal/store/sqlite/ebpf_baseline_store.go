package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var _ store.EBPFBaselineStore = (*SQLiteStore)(nil)

const getEBPFBaselineSQL = `SELECT ` + store.EBPFBaselineColumns + ` FROM ebpf_workload_baselines WHERE workspace_id=? AND id=?`

func (s *SQLiteStore) GetEBPFBaseline(ctx context.Context, workspaceID, baselineID string) (*models.EBPFBaseline, error) {
	b, err := store.ScanEBPFBaseline(s.reader().QueryRowContext(ctx, getEBPFBaselineSQL, workspaceID, baselineID))
	return b, wrapBusyError(err)
}

func (s *SQLiteStore) ListEBPFBaselines(ctx context.Context, workspaceID string, filter store.EBPFBaselineFilter) ([]models.EBPFBaseline, error) {
	query, args := filter.ListQuery(workspaceID)
	rows, err := s.reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrapBusyError(err)
	}
	defer rows.Close()
	out := []models.EBPFBaseline{}
	for rows.Next() {
		b, err := store.ScanEBPFBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, wrapBusyError(rows.Err())
}

func upsertEBPFBaselineConn(ctx context.Context, conn *sql.Conn, baseline models.EBPFBaseline) (*models.EBPFBaseline, error) {
	b := store.PrepareEBPFBaseline(baseline)
	var n int
	err := conn.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE workspace_id=? AND id=?`, b.WorkspaceID, b.HostID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	cur, err := store.ScanEBPFBaseline(conn.QueryRowContext(ctx, `SELECT `+store.EBPFBaselineColumns+`
		FROM ebpf_workload_baselines WHERE workspace_id=? AND host_id=? AND workload_key=?`, b.WorkspaceID, b.HostID, b.WorkloadKey))
	if errors.Is(err, store.ErrNotFound) {
		if b.RequireExisting {
			return nil, store.ErrNotFound
		}
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM ebpf_workload_baselines WHERE workspace_id=? AND host_id=?`, b.WorkspaceID, b.HostID).Scan(&n); err != nil {
			return nil, err
		}
		if n >= store.EBPFBaselineMaxProfiles(b) {
			return nil, store.ErrEBPFBaselineCapacity
		}
	} else if err != nil {
		return nil, err
	}
	var write bool
	b, write, err = store.MergeEBPFBaseline(cur, b)
	if err != nil || !write {
		return b, err
	}
	args, err := store.EBPFBaselineValues(b)
	if err != nil {
		return nil, err
	}
	_, err = conn.ExecContext(ctx, store.EBPFBaselineUpsertSQL, args...)
	if err != nil {
		return nil, mapConflict(err)
	}
	return b, nil
}

func (s *SQLiteStore) UpsertEBPFBaseline(ctx context.Context, baseline models.EBPFBaseline) (*models.EBPFBaseline, error) {
	var saved *models.EBPFBaseline
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var err error
		saved, err = upsertEBPFBaselineConn(ctx, conn, baseline)
		return err
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}

func (s *SQLiteStore) UpsertEBPFBaselinesAtomic(ctx context.Context, baselines []models.EBPFBaseline) ([]*models.EBPFBaseline, []error, error) {
	saved := make([]*models.EBPFBaseline, len(baselines))
	itemErrs := make([]error, len(baselines))
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for i, baseline := range baselines {
			res, err := upsertEBPFBaselineConn(ctx, conn, baseline)
			if errors.Is(err, store.ErrEBPFBaselineCapacity) || (errors.Is(err, store.ErrNotFound) && baseline.RequireExisting) {
				itemErrs[i] = err
				continue
			}
			if err != nil {
				return err
			}
			saved[i] = res
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return saved, itemErrs, nil
}

func (s *SQLiteStore) UpdateEBPFBaselineStatus(ctx context.Context, p store.UpdateEBPFBaselineStatusParams) (*store.UpdateEBPFBaselineStatusResult, error) {
	var result store.UpdateEBPFBaselineStatusResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		b, err := store.ScanEBPFBaseline(conn.QueryRowContext(ctx, getEBPFBaselineSQL, p.WorkspaceID, p.BaselineID))
		if err != nil {
			return err
		}
		if err := p.Apply(b); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `UPDATE ebpf_workload_baselines SET status=?, promoted_at=?, promoted_by=?, frozen_at=?, frozen_by=?, updated_at=?
			WHERE workspace_id=? AND id=?`, b.Status, timePtrParam(b.PromotedAt), b.PromotedBy, timePtrParam(b.FrozenAt), b.FrozenBy,
			formatTime(b.UpdatedAt), b.WorkspaceID, b.ID)
		if err != nil {
			return err
		}
		result.Baseline = *b
		audit, err := store.EBPFBaselineAudit(*b, b.UpdatedAt, p.Audit, p.BuildAudit)
		if err != nil || audit == nil {
			return err
		}
		result.AuditResult, err = appendGovernanceAuditConnWithMode(ctx, conn, *audit, governanceAuditAppendFresh)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func (s *SQLiteStore) DeleteEBPFBaseline(ctx context.Context, p store.DeleteEBPFBaselineParams) (*store.DeleteEBPFBaselineResult, error) {
	var result store.DeleteEBPFBaselineResult
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		b, err := store.ScanEBPFBaseline(conn.QueryRowContext(ctx, getEBPFBaselineSQL, p.WorkspaceID, p.BaselineID))
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM ebpf_workload_baselines WHERE workspace_id=? AND id=?`, p.WorkspaceID, p.BaselineID); err != nil {
			return err
		}
		result.Baseline = *b
		audit, err := store.EBPFBaselineAudit(*b, p.Now, p.Audit, p.BuildAudit)
		if err != nil || audit == nil {
			return err
		}
		result.AuditResult, err = appendGovernanceAuditConnWithMode(ctx, conn, *audit, governanceAuditAppendFresh)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}
