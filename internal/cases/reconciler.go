package cases

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/metrics"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type FreshObservationFunc func(ctx context.Context, workspaceID, hostID, snapshotID string) (collectors map[string]CollectorObservation, evidenceEpoch string, osvFailed bool)

type CaseResolveOutboxBuilder func(workspaceID string, host models.Host, c models.Case, now time.Time) []models.DeliveryOutboxItem

type CaseResolveChannelOutboxBuilder func(workspaceID string, host models.Host, c models.Case, channelID string, now time.Time) *models.DeliveryOutboxItem

type ReconcilerOptions struct {
	Store                     store.Store
	Audit                     *audit.Service
	Metrics                   *metrics.Registry
	ProofSigningKey           *ecdsa.PrivateKey
	VerifierVersion           string
	AutoCloseVerified         bool
	Now                       func() time.Time
	OnOutboxWake              func()
	FreshObservation          FreshObservationFunc
	BuildResolveOutbox        CaseResolveOutboxBuilder
	BuildResolveChannelOutbox CaseResolveChannelOutboxBuilder
	OnCaseOpened              func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding)
	OnCaseVerified            func(ctx context.Context, workspaceID string, host models.Host, c models.Case, proof models.CaseProof)
	OnCaseBlocked             func(ctx context.Context, workspaceID string, host models.Host, c models.Case, reason string)
}

type ReconcileHostResult struct {
	OpenedCases   []models.Case
	UpdatedCases  []models.Case
	VerifiedCases []models.Case
	BlockedCases  []models.Case
	Proofs        []models.CaseProof
}

type CaseOpenedOutboxPayload struct {
	CaseID           string          `json:"case_id,omitempty"`
	HostID           string          `json:"host_id,omitempty"`
	Episode          int             `json:"episode,omitempty"`
	Reopened         bool            `json:"reopened,omitempty"`
	OpenSeverity     models.Severity `json:"open_severity,omitempty"`
	RouteRecheck     bool            `json:"route_recheck,omitempty"`
	TargetKind       string          `json:"target_kind,omitempty"`
	TargetID         string          `json:"target_id,omitempty"`
	Cursor           string          `json:"cursor,omitempty"`
	ExpectedRouteSig string          `json:"expected_route_sig,omitempty"`
}

type Reconciler struct {
	store                     store.Store
	audit                     *audit.Service
	metrics                   *metrics.Registry
	signingKey                *ecdsa.PrivateKey
	signingKeyID              string
	verifierVersion           string
	autoCloseVerified         bool
	now                       func() time.Time
	onOutboxWake              func()
	freshObservation          FreshObservationFunc
	buildResolveOutbox        CaseResolveOutboxBuilder
	buildResolveChannelOutbox CaseResolveChannelOutboxBuilder
	onCaseOpened              func(ctx context.Context, workspaceID string, host models.Host, c models.Case, findings []models.Finding)
	onCaseVerified            func(ctx context.Context, workspaceID string, host models.Host, c models.Case, proof models.CaseProof)
	onCaseBlocked             func(ctx context.Context, workspaceID string, host models.Host, c models.Case, reason string)

	pendingMutex      sync.Mutex
	pendingCursorWS   string
	pendingCursorHost string
}

func NewReconciler(opts ReconcilerOptions) *Reconciler {
	r := &Reconciler{
		store:                     opts.Store,
		audit:                     opts.Audit,
		metrics:                   opts.Metrics,
		signingKey:                opts.ProofSigningKey,
		verifierVersion:           opts.VerifierVersion,
		autoCloseVerified:         opts.AutoCloseVerified,
		now:                       opts.Now,
		onOutboxWake:              opts.OnOutboxWake,
		freshObservation:          opts.FreshObservation,
		buildResolveOutbox:        opts.BuildResolveOutbox,
		buildResolveChannelOutbox: opts.BuildResolveChannelOutbox,
		onCaseOpened:              opts.OnCaseOpened,
		onCaseVerified:            opts.OnCaseVerified,
		onCaseBlocked:             opts.OnCaseBlocked,
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.verifierVersion == "" {
		r.verifierVersion = version.Version
	}
	if r.signingKey != nil {
		if keyID, err := proof.KeyID(&r.signingKey.PublicKey); err == nil {
			r.signingKeyID = keyID
		}
	}
	return r
}

func (r *Reconciler) HasSigningKey() bool {
	return r != nil && r.signingKey != nil
}

func (r *Reconciler) SigningPublicKey() *ecdsa.PublicKey {
	if r == nil || r.signingKey == nil {
		return nil
	}
	return &r.signingKey.PublicKey
}

func (r *Reconciler) SigningKeyID() string {
	if r == nil {
		return ""
	}
	return r.signingKeyID
}

func GenerateEvidenceEpoch() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate evidence epoch: %w", err)
	}
	return "ep_" + hex.EncodeToString(buf[:]), nil
}

func (r *Reconciler) prepareGovernanceAudit(event models.SecurityLogEvent, now time.Time) (models.SecurityLogEvent, store.GovernanceAuditAppendParams, error) {
	if r == nil || r.audit == nil {
		norm, params, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
		if err != nil {
			return norm, params, err
		}
		params.Now = now
		return norm, params, nil
	}
	norm, params, err := r.audit.PrepareGovernanceAudit(event)
	if err != nil {
		return norm, params, err
	}
	params.Now = now
	return norm, params, nil
}

func emptyReconcileHostResult() *ReconcileHostResult {
	return &ReconcileHostResult{
		OpenedCases:   []models.Case{},
		UpdatedCases:  []models.Case{},
		VerifiedCases: []models.Case{},
		BlockedCases:  []models.Case{},
		Proofs:        []models.CaseProof{},
	}
}

type reconcileResultAccumulator struct {
	result   *ReconcileHostResult
	opened   map[string]struct{}
	updated  map[string]int
	verified map[string]struct{}
	blocked  map[string]int
	proofs   map[string]struct{}
}

func newReconcileResultAccumulator() *reconcileResultAccumulator {
	return &reconcileResultAccumulator{
		result:   emptyReconcileHostResult(),
		opened:   make(map[string]struct{}),
		updated:  make(map[string]int),
		verified: make(map[string]struct{}),
		blocked:  make(map[string]int),
		proofs:   make(map[string]struct{}),
	}
}

func (a *reconcileResultAccumulator) add(src *ReconcileHostResult) {
	if a == nil || src == nil {
		return
	}
	for _, c := range src.OpenedCases {
		if _, ok := a.opened[c.ID]; ok {
			continue
		}
		a.opened[c.ID] = struct{}{}
		a.result.OpenedCases = append(a.result.OpenedCases, c)
	}
	for _, c := range src.VerifiedCases {
		if _, ok := a.verified[c.ID]; ok {
			continue
		}
		a.verified[c.ID] = struct{}{}
		a.result.VerifiedCases = append(a.result.VerifiedCases, c)
	}
	for _, c := range src.UpdatedCases {
		if idx, ok := a.updated[c.ID]; ok {
			a.result.UpdatedCases[idx] = c
			continue
		}
		a.updated[c.ID] = len(a.result.UpdatedCases)
		a.result.UpdatedCases = append(a.result.UpdatedCases, c)
	}
	for _, c := range src.BlockedCases {
		if idx, ok := a.blocked[c.ID]; ok {
			a.result.BlockedCases[idx] = c
			continue
		}
		a.blocked[c.ID] = len(a.result.BlockedCases)
		a.result.BlockedCases = append(a.result.BlockedCases, c)
	}
	for _, p := range src.Proofs {
		if _, ok := a.proofs[p.ID]; ok {
			continue
		}
		a.proofs[p.ID] = struct{}{}
		a.result.Proofs = append(a.result.Proofs, p)
	}
}

func (r *Reconciler) ReconcileHost(ctx context.Context, workspaceID, hostID string, explicitObs *FreshEvidenceObservation) (*ReconcileHostResult, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("reconciler store is not configured")
	}
	const maxAttempts = 3
	var (
		acc     *reconcileResultAccumulator
		lastErr error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err := r.reconcileHostAttempt(ctx, workspaceID, hostID, explicitObs)
		if err == nil {
			if acc == nil {
				return res, nil
			}
			acc.add(res)
			return acc.result, nil
		}
		if errors.Is(err, store.ErrStaleCaseVersion) {
			if res != nil {
				if acc == nil {
					acc = newReconcileResultAccumulator()
				}
				acc.add(res)
			}
			lastErr = err
			continue
		}
		return nil, err
	}
	if lastErr == nil {
		lastErr = errors.New("case reconciliation retries exhausted")
	}
	return nil, lastErr
}

func (r *Reconciler) reconcileHostAttempt(ctx context.Context, workspaceID, hostID string, explicitObs *FreshEvidenceObservation) (*ReconcileHostResult, error) {
	now := r.now().UTC()
	nowMs := now.UnixMilli()

	state, err := r.store.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	host, err := r.store.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	findings, err := r.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		return nil, err
	}
	existingActive, err := r.store.ListHostCases(ctx, workspaceID, hostID, false)
	if err != nil {
		return nil, err
	}
	maxEpisodeByKey, err := r.store.ListHostCaseMaxEpisodes(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	if maxEpisodeByKey == nil {
		maxEpisodeByKey = make(map[string]int)
	}
	for _, c := range existingActive {
		if c.Episode > maxEpisodeByKey[c.CaseKeyHex] {
			maxEpisodeByKey[c.CaseKeyHex] = c.Episode
		}
	}
	var snap *models.Snapshot
	if host.LatestSnapshotID != "" {
		loaded, snapErr := r.store.GetLatestSnapshot(ctx, workspaceID, hostID)
		if snapErr != nil {
			if !errors.Is(snapErr, store.ErrNotFound) {
				return nil, snapErr
			}
		} else {
			snap = loaded
		}
	}
	vc := newVerificationContext(host, state, snap, findings, explicitObs, r.HasSigningKey())
	grouped, err := groupHostFindingsWithIndex(workspaceID, hostID, findings, nil, vc.snapIdx)
	if err != nil {
		return nil, err
	}
	plan, err := r.planHostCaseDeltas(workspaceID, hostID, host, grouped, existingActive, maxEpisodeByKey, now, nowMs)
	if err != nil {
		return nil, err
	}
	applied, err := r.applyHostCasePlan(ctx, workspaceID, hostID, host, state, plan, now, nowMs)
	if err != nil {
		return nil, err
	}
	result := applied.result
	if err := r.reconcileDeployedCases(ctx, workspaceID, hostID, host, state, applied.activeCases, applied.expectedVersions, applied.hadDeployedOrBlocked, result, vc, now, nowMs); err != nil {
		if errors.Is(err, store.ErrStaleCaseVersion) {
			return result, err
		}
		return nil, err
	}
	return result, nil
}

func (r *Reconciler) ReconcilePendingBatch(ctx context.Context, limit int) (int, error) {
	if r == nil || r.store == nil {
		return 0, errors.New("reconciler store is not configured")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	r.pendingMutex.Lock()
	cursorWS, cursorHost := r.pendingCursorWS, r.pendingCursorHost
	r.pendingMutex.Unlock()
	nowMs := r.now().UTC().UnixMilli()

	pending, err := r.store.ListHostsWithPendingCasesAtAfter(ctx, cursorWS, cursorHost, nowMs, limit)
	if err != nil {
		return 0, err
	}
	if len(pending) < limit && (cursorWS != "" || cursorHost != "") {
		r.pendingMutex.Lock()
		r.pendingCursorWS, r.pendingCursorHost = "", ""
		r.pendingMutex.Unlock()
		if len(pending) == 0 {
			pending, err = r.store.ListHostsWithPendingCasesAtAfter(ctx, "", "", nowMs, limit)
			if err != nil {
				return 0, err
			}
		}
	}
	if len(pending) == limit {
		last := pending[len(pending)-1]
		r.pendingMutex.Lock()
		r.pendingCursorWS, r.pendingCursorHost = last.WorkspaceID, last.HostID
		r.pendingMutex.Unlock()
	} else {
		r.pendingMutex.Lock()
		r.pendingCursorWS, r.pendingCursorHost = "", ""
		r.pendingMutex.Unlock()
	}

	count := 0
	var errs []error
	for _, st := range pending {
		if _, err := r.ReconcileHost(ctx, st.WorkspaceID, st.HostID, nil); err != nil {
			errs = append(errs, fmt.Errorf("reconcile workspace %s host %s: %w", st.WorkspaceID, st.HostID, err))
			continue
		}
		count++
	}
	if len(errs) > 0 {
		return count, errors.Join(errs...)
	}
	return count, nil
}
