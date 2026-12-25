package service

import (
	"context"
	"errors"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	DefaultPolicyReconcilePageSize = 50
	MaxPolicyReconcilePageSize     = 200
)

type ComplianceEvaluator func(workspaceID string, host models.Host, snap models.Snapshot, policy models.Policy, suppressions []models.Suppression) []models.Finding

type PolicyReconcileCommitFunc func(ctx context.Context, workspaceID string, host models.Host, snap models.Snapshot, findings []models.Finding, now time.Time) error

type PolicyReconcileHostError struct {
	HostID string
	Err    error
}

type PolicyReconcileOptions struct {
	PageSize        int
	Now             func() time.Time
	Evaluate        ComplianceEvaluator
	Commit          PolicyReconcileCommitFunc
	ContinueOnError bool
}

type PolicyReconcileResult struct {
	HostsScanned    int
	HostsReconciled int
	HostsSkipped    int
	StaleConflicts  int
	Errors          []PolicyReconcileHostError
}

func loadWorkspacePolicy(ctx context.Context, st store.Store, workspaceID string) (*models.Policy, error) {
	if st == nil || workspaceID == "" {
		return nil, nil
	}
	policy, err := st.GetPolicy(ctx, workspaceID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return policy, nil
}

type PolicyService struct {
	store store.Store
	opts  PolicyReconcileOptions
}

func NewPolicyService(st store.Store, opts PolicyReconcileOptions) *PolicyService {
	return &PolicyService{store: st, opts: opts}
}

func (s *PolicyService) ReconcileCompliancePolicy(ctx context.Context, workspaceID string, policy models.Policy) (PolicyReconcileResult, error) {
	if s == nil {
		return PolicyReconcileResult{}, errors.New("policy reconcile: nil service")
	}
	return ReconcileCompliancePolicy(ctx, s.store, workspaceID, policy, s.opts)
}

func ReconcileCompliancePolicy(ctx context.Context, st store.Store, workspaceID string, policy models.Policy, opts PolicyReconcileOptions) (PolicyReconcileResult, error) {
	var res PolicyReconcileResult
	if st == nil {
		return res, errors.New("policy reconcile: nil store")
	}
	if workspaceID == "" {
		return res, errors.New("policy reconcile: empty workspace id")
	}
	if opts.PageSize <= 0 {
		opts.PageSize = DefaultPolicyReconcilePageSize
	} else if opts.PageSize > MaxPolicyReconcilePageSize {
		opts.PageSize = MaxPolicyReconcilePageSize
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Evaluate == nil {
		opts.Evaluate = analyzer.EvaluateComplianceFindings
	}
	suppressions, err := st.ListSuppressions(ctx, workspaceID)
	if err != nil {
		return res, err
	}
	afterHostID := ""
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		hosts, err := st.ListHostsPage(ctx, workspaceID, afterHostID, opts.PageSize)
		if err != nil {
			return res, err
		}
		if len(hosts) == 0 {
			break
		}
		if hosts[len(hosts)-1].ID == afterHostID {
			return res, errors.New("policy reconcile: host pagination made no progress")
		}
		afterHostID = hosts[len(hosts)-1].ID
		ids := hostIDs(hosts)
		snapshots, err := st.GetLatestSnapshots(ctx, workspaceID, ids)
		if err != nil {
			return res, err
		}
		for _, host := range hosts {
			res.HostsScanned++
			snap := snapshots[host.ID]
			if snap == nil || snap.Facts.Compliance == nil {
				res.HostsSkipped++
				continue
			}
			complianceFindings := opts.Evaluate(workspaceID, host, *snap, policy, suppressions)
			if err := ctx.Err(); err != nil {
				return res, err
			}
			now := opts.Now()
			if opts.Commit != nil {
				err = opts.Commit(ctx, workspaceID, host, *snap, complianceFindings, now)
			} else {
				_, _, err = st.CommitHostComplianceIfRevision(ctx, workspaceID, host.ID, host.Revision, complianceFindings, now)
			}
			if err != nil {
				if errors.Is(err, store.ErrStaleRevision) {
					res.StaleConflicts++
					continue
				}
				res.Errors = append(res.Errors, PolicyReconcileHostError{HostID: host.ID, Err: err})
				if !opts.ContinueOnError {
					return res, err
				}
				continue
			}
			res.HostsReconciled++
		}
	}
	errs := make([]error, len(res.Errors))
	for i, hostErr := range res.Errors {
		errs[i] = hostErr.Err
	}
	return res, errors.Join(errs...)
}
