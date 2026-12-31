package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlutil"
)

var _ store.EBPFBaselineStore = (*PostgresStore)(nil)

const getEBPFBaselineSQL = `SELECT ` + store.EBPFBaselineColumns + ` FROM ebpf_workload_baselines WHERE workspace_id=$1 AND id=$2`

var upsertEBPFBaselineSQL = sqlutil.Rebind(sqlutil.DialectPostgres, store.EBPFBaselineUpsertSQL)

func scanEBPFBaseline(row rowScanner) (*models.EBPFBaseline, error) {
	b, err := store.ScanEBPFBaseline(row)
	return b, SanitizeError(err)
}

func (s *PostgresStore) GetEBPFBaseline(ctx context.Context, workspaceID, baselineID string) (*models.EBPFBaseline, error) {
	return scanEBPFBaseline(s.db.QueryRowContext(ctx, getEBPFBaselineSQL, workspaceID, baselineID))
}

func (s *PostgresStore) ListEBPFBaselines(ctx context.Context, workspaceID string, filter store.EBPFBaselineFilter) ([]models.EBPFBaseline, error) {
	query, args := filter.ListQuery(workspaceID)
	rows, err := s.db.QueryContext(ctx, sqlutil.Rebind(sqlutil.DialectPostgres, query), args...)
	if err != nil {
		return nil, SanitizeError(err)
	}
	defer rows.Close()
	out := []models.EBPFBaseline{}
	for rows.Next() {
		b, err := scanEBPFBaseline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *b)
	}
	return out, SanitizeError(rows.Err())
}

func upsertEBPFBaselineTx(ctx context.Context, tx *sql.Tx, baseline models.EBPFBaseline) (*models.EBPFBaseline, error) {
	b := store.PrepareEBPFBaseline(baseline)
	var n int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE workspace_id=$1 AND id=$2 FOR UPDATE`, b.WorkspaceID, b.HostID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, SanitizeError(err)
	}
	cur, err := scanEBPFBaseline(tx.QueryRowContext(ctx, `SELECT `+store.EBPFBaselineColumns+`
		FROM ebpf_workload_baselines WHERE workspace_id=$1 AND host_id=$2 AND workload_key=$3 FOR UPDATE`, b.WorkspaceID, b.HostID, b.WorkloadKey))
	if errors.Is(err, store.ErrNotFound) {
		if b.RequireExisting {
			return nil, store.ErrNotFound
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ebpf_workload_baselines WHERE workspace_id=$1 AND host_id=$2`, b.WorkspaceID, b.HostID).Scan(&n); err != nil {
			return nil, SanitizeError(err)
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
	_, err = tx.ExecContext(ctx, upsertEBPFBaselineSQL, args...)
	if err != nil {
		return nil, mapConflict(err)
	}
	return b, nil
}

func (s *PostgresStore) UpsertEBPFBaseline(ctx context.Context, baseline models.EBPFBaseline) (*models.EBPFBaseline, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*models.EBPFBaseline, error) {
		return upsertEBPFBaselineTx(ctx, tx, baseline)
	})
}

func (s *PostgresStore) UpsertEBPFBaselinesAtomic(ctx context.Context, baselines []models.EBPFBaseline) ([]*models.EBPFBaseline, []error, error) {
	var saved []*models.EBPFBaseline
	var itemErrs []error
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		saved = make([]*models.EBPFBaseline, len(baselines))
		itemErrs = make([]error, len(baselines))
		for i, baseline := range baselines {
			res, err := upsertEBPFBaselineTx(ctx, tx, baseline)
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

func baselineTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return formatTime(*t)
}

func (s *PostgresStore) UpdateEBPFBaselineStatus(ctx context.Context, p store.UpdateEBPFBaselineStatusParams) (*store.UpdateEBPFBaselineStatusResult, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.UpdateEBPFBaselineStatusResult, error) {
		b, err := scanEBPFBaseline(tx.QueryRowContext(ctx, getEBPFBaselineSQL+" FOR UPDATE", p.WorkspaceID, p.BaselineID))
		if err != nil {
			return nil, err
		}
		if err := p.Apply(b); err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE ebpf_workload_baselines SET status=$1, promoted_at=$2, promoted_by=$3, frozen_at=$4, frozen_by=$5, updated_at=$6
			WHERE workspace_id=$7 AND id=$8`, b.Status, baselineTime(b.PromotedAt), b.PromotedBy, baselineTime(b.FrozenAt), b.FrozenBy,
			formatTime(b.UpdatedAt), b.WorkspaceID, b.ID)
		if err != nil {
			return nil, SanitizeError(err)
		}
		result := &store.UpdateEBPFBaselineStatusResult{Baseline: *b}
		audit, err := store.EBPFBaselineAudit(*b, b.UpdatedAt, p.Audit, p.BuildAudit)
		if err != nil || audit == nil {
			return result, err
		}
		result.AuditResult, err = appendGovernanceAuditTxWithMode(ctx, tx, *audit, true)
		return result, err
	})
}

func (s *PostgresStore) DeleteEBPFBaseline(ctx context.Context, p store.DeleteEBPFBaselineParams) (*store.DeleteEBPFBaselineResult, error) {
	return withTxResult(ctx, s, func(tx *sql.Tx) (*store.DeleteEBPFBaselineResult, error) {
		b, err := scanEBPFBaseline(tx.QueryRowContext(ctx, getEBPFBaselineSQL+" FOR UPDATE", p.WorkspaceID, p.BaselineID))
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ebpf_workload_baselines WHERE workspace_id=$1 AND id=$2`, p.WorkspaceID, p.BaselineID); err != nil {
			return nil, SanitizeError(err)
		}
		result := &store.DeleteEBPFBaselineResult{Baseline: *b}
		audit, err := store.EBPFBaselineAudit(*b, p.Now, p.Audit, p.BuildAudit)
		if err != nil || audit == nil {
			return result, err
		}
		result.AuditResult, err = appendGovernanceAuditTxWithMode(ctx, tx, *audit, true)
		return result, err
	})
}
