package cases

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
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
	CaseID       string          `json:"case_id"`
	HostID       string          `json:"host_id"`
	Episode      int             `json:"episode"`
	OpenSeverity models.Severity `json:"open_severity"`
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

func buildCaseFindings(workspaceID, caseID, targetJSON string, findings []models.Finding, nowMs int64) []models.CaseFinding {
	targetHash := ComputeFindingTargetHash(targetJSON)
	out := make([]models.CaseFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, models.CaseFinding{
			WorkspaceID:  workspaceID,
			CaseID:       caseID,
			FindingID:    f.ID,
			Fingerprint:  f.Fingerprint,
			RuleID:       f.RuleID,
			Category:     f.Category,
			TargetHash:   append([]byte(nil), targetHash...),
			FirstSeenMs:  nowMs,
			LastSeenMs:   nowMs,
			Active:       true,
			EvidenceHash: ComputeFindingEvidenceHash(f),
		})
	}
	return out
}

type governanceOutboxPayload struct {
	ID          string            `json:"id"`
	HostID      string            `json:"host_id,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	TimestampMs int64             `json:"timestamp_ms,omitempty"`
	Timestamp   time.Time         `json:"timestamp,omitempty"`
	Source      string            `json:"source,omitempty"`
	Category    string            `json:"category"`
	Severity    models.Severity   `json:"severity"`
	Actor       string            `json:"actor"`
	SrcIP       string            `json:"src_ip,omitempty"`
	Process     string            `json:"process"`
	Message     string            `json:"message"`
	Fields      map[string]string `json:"fields,omitempty"`
}

func (r *Reconciler) prepareGovernanceAudit(event models.SecurityLogEvent, now time.Time) (models.SecurityLogEvent, store.GovernanceAuditAppendParams, error) {
	if r != nil && r.audit != nil {
		norm, params, err := r.audit.PrepareGovernanceAudit(event)
		if err != nil {
			return norm, params, err
		}
		params.Now = now
		return norm, params, nil
	}
	event = audit.NormalizeAndScrubEvent(event, now)
	payloadHash, err := audit.ComputePayloadHash(event)
	if err != nil {
		return event, store.GovernanceAuditAppendParams{}, err
	}
	data, err := json.Marshal(governanceOutboxPayload{
		ID:          event.ID,
		HostID:      event.HostID,
		Hostname:    event.Hostname,
		TimestampMs: event.Timestamp.UnixMilli(),
		Timestamp:   event.Timestamp,
		Source:      event.Source,
		Category:    event.Category,
		Severity:    event.Severity,
		Actor:       event.Actor,
		SrcIP:       event.SrcIP,
		Process:     event.Process,
		Message:     event.Message,
		Fields:      event.Fields,
	})
	if err != nil {
		return event, store.GovernanceAuditAppendParams{}, err
	}
	return event, store.GovernanceAuditAppendParams{
		WorkspaceID:   event.WorkspaceID,
		EventID:       event.ID,
		EventTimeMs:   event.Timestamp.UnixMilli(),
		PayloadHash:   payloadHash,
		OutboxID:      id.New("dlv"),
		PayloadJSON:   string(data),
		LeaseDuration: audit.DefaultLeaseDuration,
		Now:           now,
	}, nil
}

func collectorObservationContradicts(fresh, durable CollectorObservation) bool {
	if fresh.Present != durable.Present || fresh.Status != durable.Status || fresh.Authoritative != durable.Authoritative ||
		fresh.CoverageVersion != durable.CoverageVersion || fresh.Truncated != durable.Truncated ||
		fresh.CarriedForward != durable.CarriedForward || fresh.Error != durable.Error ||
		fresh.SSHUnresolvedMatch != durable.SSHUnresolvedMatch || fresh.SSHEffectiveObserved != durable.SSHEffectiveObserved {
		return true
	}
	if !fresh.StartedAt.Equal(durable.StartedAt) || !fresh.CollectedAt.Equal(durable.CollectedAt) {
		return true
	}
	if !boolPtrEqual(fresh.SSHIncludesReadable, durable.SSHIncludesReadable) ||
		!boolPtrEqual(fresh.PortNamespaceCoverage, durable.PortNamespaceCoverage) ||
		!boolPtrEqual(fresh.TLSTrustComplete, durable.TLSTrustComplete) ||
		!boolPtrEqual(fresh.PortsCompleteFamilies, durable.PortsCompleteFamilies) {
		return true
	}
	return !boolMapEqual(fresh.TLSTrustValidated, durable.TLSTrustValidated)
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func boolMapEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, ok := b[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func collectorReportContradictsDurable(raw models.CollectorReport, durable CollectorObservation) bool {
	if !durable.Present {
		return true
	}
	if canonicalText(raw.Status) != canonicalText(durable.Status) {
		return true
	}
	rawAuthoritative := raw.Authoritative && canonicalText(raw.Status) == models.CollectorStatusComplete
	if rawAuthoritative != durable.Authoritative {
		return true
	}
	if raw.CoverageVersion > 0 && durable.CoverageVersion != raw.CoverageVersion {
		return true
	}
	if !raw.StartedAt.IsZero() && !durable.StartedAt.IsZero() && !raw.StartedAt.Equal(durable.StartedAt) {
		return true
	}
	if !raw.CollectedAt.IsZero() && !durable.CollectedAt.IsZero() && !raw.CollectedAt.Equal(durable.CollectedAt) {
		return true
	}
	if raw.Truncated && !durable.Truncated {
		return true
	}
	return false
}

func sshFactsContradictDurable(facts models.SSHConfig, durable CollectorObservation) bool {
	if !durable.Present {
		return true
	}
	effective := facts.Present && facts.EffectiveObserved
	unresolved := facts.Present && facts.HasMatchBlocks
	if effective != durable.SSHEffectiveObserved || unresolved != durable.SSHUnresolvedMatch {
		return true
	}
	var readable *bool
	if facts.Present {
		if len(facts.UnreadableIncludes) > 0 {
			f := false
			readable = &f
		} else if facts.EffectiveObserved {
			t := true
			readable = &t
		}
	}
	return !boolPtrEqual(readable, durable.SSHIncludesReadable)
}

func snapshotContradictsDurableEvidence(snap *models.Snapshot, meta models.SnapshotEvidenceMeta, durable map[string]CollectorObservation) bool {
	if snap == nil {
		return false
	}
	snapEpoch := strings.TrimSpace(snap.Facts.EvidenceEpoch)
	metaEpoch := strings.TrimSpace(meta.EvidenceEpoch)
	if snapEpoch != "" && metaEpoch != "" && snapEpoch != metaEpoch {
		return true
	}
	for name, raw := range snap.Facts.CollectorReports {
		if collectorReportContradictsDurable(raw, durable[name]) {
			return true
		}
	}
	if durableSSH, ok := durable["ssh"]; ok {
		if sshFactsContradictDurable(snap.Facts.SSH, durableSSH) {
			return true
		}
	}
	return false
}

func explicitEvidenceMatches(obs FreshEvidenceObservation, meta *models.SnapshotEvidenceMeta) bool {
	if obs.WorkspaceID != meta.WorkspaceID || obs.HostID != meta.HostID || obs.SnapshotID != meta.SnapshotID {
		return false
	}
	if obs.EvidenceEpoch != meta.EvidenceEpoch || obs.OSVFailed != meta.OSVFailed || obs.OSVOutcomeRecorded != meta.OSVOutcomeRecorded || obs.CollectedAtPresent != meta.CollectedAtPresent {
		return false
	}
	var durable map[string]CollectorObservation
	if json.Unmarshal([]byte(meta.CollectorsJSON), &durable) != nil || durable == nil {
		return false
	}
	for name, fresh := range obs.Collectors {
		if collectorObservationContradicts(fresh, durable[name]) {
			return false
		}
	}
	for name := range durable {
		if _, ok := obs.Collectors[name]; !ok {
			return false
		}
	}
	return true
}

func (r *Reconciler) observationForVerification(ctx context.Context, workspaceID, hostID string, host *models.Host, state *models.HostCaseState, snap *models.Snapshot, explicitObs *FreshEvidenceObservation) FreshEvidenceObservation {
	signingAvailable := r.HasSigningKey()
	generationBound := snap != nil && state != nil &&
		state.VerificationSnapshotID != "" &&
		state.VerificationSnapshotID == snap.ID &&
		state.VerificationCaseGen > 0 &&
		state.VerificationCaseGen == state.CaseGeneration
	var meta *models.SnapshotEvidenceMeta
	if generationBound && host != nil && r.store != nil && (explicitObs == nil || explicitObs.Origin == models.OriginSnapshot) {
		if loaded, err := r.store.GetSnapshotEvidenceMeta(ctx, workspaceID, snap.ID); err == nil && loaded != nil && loaded.WorkspaceID == workspaceID && loaded.HostID == host.ID && loaded.SnapshotID == snap.ID {
			meta = loaded
		}
	}
	if explicitObs != nil {
		obs := *explicitObs
		rawContradiction := false
		if meta != nil {
			var durable map[string]CollectorObservation
			if strings.TrimSpace(meta.CollectorsJSON) != "" && json.Unmarshal([]byte(meta.CollectorsJSON), &durable) != nil {
				rawContradiction = true
			} else if snapshotContradictsDurableEvidence(snap, *meta, durable) {
				rawContradiction = true
			}
		}
		if obs.Origin == models.OriginSnapshot && (meta == nil || rawContradiction || !explicitEvidenceMatches(obs, meta)) {
			obs.CollectedAtPresent = false
			obs.EvidenceEpoch = ""
			obs.Origin = models.OriginPolicy
		}
		obs.SigningAvailable = signingAvailable
		return obs
	}
	var obs FreshEvidenceObservation
	if generationBound && host != nil {
		if meta == nil {
			obs = ObservationFromSnapshotWithMeta(models.OriginPolicy, *host, *state, *snap, nil, "", nil, signingAvailable)
		} else {
			metaCopy := *meta
			var durableOverrides map[string]CollectorObservation
			decodeFailed := false
			if strings.TrimSpace(metaCopy.CollectorsJSON) != "" {
				if err := json.Unmarshal([]byte(metaCopy.CollectorsJSON), &durableOverrides); err != nil {
					decodeFailed = true
				}
			}
			contradiction := decodeFailed || snapshotContradictsDurableEvidence(snap, metaCopy, durableOverrides)
			if !contradiction && r.freshObservation != nil {
				freshOverrides, freshEpoch, freshOSVFailed := r.freshObservation(ctx, workspaceID, hostID, snap.ID)
				gotFresh := len(freshOverrides) > 0 || freshEpoch != "" || freshOSVFailed
				if gotFresh {
					contradiction = (freshEpoch != "" && metaCopy.EvidenceEpoch != "" && freshEpoch != metaCopy.EvidenceEpoch) ||
						freshOSVFailed != metaCopy.OSVFailed
					if !contradiction {
						for name, fresh := range freshOverrides {
							durable, ok := durableOverrides[name]
							if !ok || collectorObservationContradicts(fresh, durable) {
								contradiction = true
								break
							}
						}
					}
					if !contradiction {
						for name := range durableOverrides {
							if _, ok := freshOverrides[name]; !ok {
								contradiction = true
								break
							}
						}
					}
				}
			}
			if decodeFailed || contradiction {
				obs = ObservationFromSnapshotWithMeta(models.OriginPolicy, *host, *state, *snap, nil, "", nil, signingAvailable)
			} else {
				obs = ObservationFromSnapshotWithMeta(models.OriginSnapshot, *host, *state, *snap, durableOverrides, metaCopy.EvidenceEpoch, &metaCopy, signingAvailable)
			}
		}
	} else {
		var snapshot models.Snapshot
		if snap != nil {
			snapshot = *snap
		}
		var hostCopy models.Host
		if host != nil {
			hostCopy = *host
		}
		var stateCopy models.HostCaseState
		if state != nil {
			stateCopy = *state
		}
		obs = ObservationFromSnapshot(models.OriginPolicy, hostCopy, stateCopy, snapshot, nil, stateCopy.EvidenceEpoch, false, signingAvailable)
	}
	obs.SigningAvailable = signingAvailable
	if state != nil {
		obs.AnalyzedSnapshotID = state.VerificationSnapshotID
	}
	return obs
}

func proofPredicateResults(evals []PredicateEvaluation) []proof.PredicateResult {
	out := make([]proof.PredicateResult, 0, len(evals))
	for _, eval := range evals {
		refs := make([]proof.EvidenceRef, 0, len(eval.Result.EvidenceRefs))
		for _, ref := range eval.Result.EvidenceRefs {
			refs = append(refs, proof.EvidenceRef{
				Kind:      ref.Kind,
				Collector: ref.Collector,
				ID:        ref.ID,
				Hash:      ref.Hash,
			})
		}
		out = append(out, proof.PredicateResult{
			ID:           eval.PredicateID,
			Family:       eval.Family,
			Status:       eval.Result.Status,
			ReasonCode:   eval.Result.ReasonCode,
			EvidenceRefs: refs,
		})
	}
	return out
}

type blockedCasePlan struct {
	caseID         string
	activeChangeID string
	reason         string
	fallback       models.Case
}

func openFindingsOnly(findings []models.Finding) []models.Finding {
	out := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == models.FindingStatusOpen {
			out = append(out, f)
		}
	}
	return out
}

func findingsOpenSeverity(findings []models.Finding) models.Severity {
	severity := models.SeverityInfo
	maxRank := 0
	for _, f := range findings {
		if rank := models.SeverityRank(f.Severity); rank > maxRank {
			maxRank = rank
			severity = f.Severity
		}
	}
	return severity
}

func buildProofClosureFindings(change models.CaseChange, caseFindings []models.CaseFinding, hostFindings []models.Finding, host models.Host) ([]models.CaseProofClosureFinding, error) {
	predicateIDs := make(map[string]struct{})
	if change.PredicatesJSON != "" {
		var frozen models.FrozenPredicateSet
		if err := json.Unmarshal([]byte(change.PredicatesJSON), &frozen); err != nil {
			return nil, fmt.Errorf("closure findings: parse frozen predicates: %w", err)
		}
		for _, pred := range frozen.Predicates {
			if pred.FindingID != "" {
				predicateIDs[pred.FindingID] = struct{}{}
			}
		}
	}
	caseIDs := make(map[string]struct{}, len(caseFindings))
	for _, cf := range caseFindings {
		caseIDs[cf.FindingID] = struct{}{}
	}
	hostByID := make(map[string]models.Finding, len(hostFindings))
	for _, f := range hostFindings {
		hostByID[f.ID] = f
	}
	ids := make([]string, 0, len(predicateIDs))
	if len(predicateIDs) > 0 {
		for fid := range predicateIDs {
			if _, ok := caseIDs[fid]; !ok {
				return nil, fmt.Errorf("closure findings: predicate finding %q is not part of case", fid)
			}
			ids = append(ids, fid)
		}
	} else {
		for fid := range caseIDs {
			ids = append(ids, fid)
		}
	}
	sort.Strings(ids)
	out := make([]models.CaseProofClosureFinding, 0, len(ids))
	for _, fid := range ids {
		f, ok := hostByID[fid]
		if !ok {
			return nil, fmt.Errorf("closure findings: finding %q not found", fid)
		}
		rawCVEs := append([]string(nil), f.CVEIDs...)
		rawCVEs = append(rawCVEs, evidenceStrings(f.Evidence, "cve", "cve_id", "cve_ids")...)
		cleaned := make([]string, 0, len(rawCVEs))
		for _, cve := range rawCVEs {
			if trimmed := strings.TrimSpace(cve); trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}
		sort.Strings(cleaned)
		cves := cleaned[:0]
		for _, cve := range cleaned {
			if len(cves) > 0 && cves[len(cves)-1] == cve {
				continue
			}
			cves = append(cves, cve)
		}
		hostID := host.ID
		if hostID == "" {
			hostID = f.HostID
		}
		hostname := host.Hostname
		if hostname == "" {
			hostname = f.Hostname
		}
		out = append(out, models.CaseProofClosureFinding{
			FindingID:   f.ID,
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			Category:    f.Category,
			Title:       f.Title,
			Severity:    f.Severity,
			CVEs:        cves,
			FirstSeenAt: f.FirstSeenAt,
			HostID:      hostID,
			Hostname:    hostname,
		})
	}
	return out, nil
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

func appendUniqueCases(dst []models.Case, src []models.Case) []models.Case {
	for _, c := range src {
		found := false
		for _, existing := range dst {
			if existing.ID == c.ID {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, c)
		}
	}
	return dst
}

func replaceCaseByID(dst []models.Case, c models.Case) []models.Case {
	for i := range dst {
		if dst[i].ID == c.ID {
			dst[i] = c
			return dst
		}
	}
	return append(dst, c)
}

func mergeReconcileHostResults(dst, src *ReconcileHostResult) *ReconcileHostResult {
	if dst == nil {
		dst = emptyReconcileHostResult()
	}
	if src == nil {
		return dst
	}
	dst.OpenedCases = appendUniqueCases(dst.OpenedCases, src.OpenedCases)
	dst.VerifiedCases = appendUniqueCases(dst.VerifiedCases, src.VerifiedCases)
	for _, c := range src.UpdatedCases {
		dst.UpdatedCases = replaceCaseByID(dst.UpdatedCases, c)
	}
	for _, c := range src.BlockedCases {
		dst.BlockedCases = replaceCaseByID(dst.BlockedCases, c)
	}
	for _, p := range src.Proofs {
		found := false
		for _, existing := range dst.Proofs {
			if existing.ID == p.ID {
				found = true
				break
			}
		}
		if !found {
			dst.Proofs = append(dst.Proofs, p)
		}
	}
	return dst
}

type openedCasePlan struct {
	findings []models.Finding
	severity models.Severity
}

func (r *Reconciler) ReconcileHost(ctx context.Context, workspaceID, hostID string, explicitObs *FreshEvidenceObservation) (*ReconcileHostResult, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("reconciler store is not configured")
	}
	const maxAttempts = 3
	var (
		combined *ReconcileHostResult
		lastErr  error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		res, err := r.reconcileHostAttempt(ctx, workspaceID, hostID, explicitObs)
		if res != nil {
			combined = mergeReconcileHostResults(combined, res)
		}
		if err == nil {
			return combined, nil
		}
		if errors.Is(err, store.ErrStaleCaseVersion) {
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

	host, err := r.store.GetHost(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	state, err := r.store.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	findings, err := r.store.ListFindings(ctx, workspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		return nil, err
	}
	existingCases, err := r.store.ListHostCases(ctx, workspaceID, hostID, true)
	if err != nil {
		return nil, err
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
	grouped, err := GroupHostFindings(workspaceID, hostID, findings, snap, nil)
	if err != nil {
		return nil, err
	}
	groupedByKey := make(map[string]GroupedCase, len(grouped))
	for _, g := range grouped {
		groupedByKey[g.CaseKeyHex] = g
	}

	activeByKey := make(map[string]models.Case)
	maxEpisodeByKey := make(map[string]int)
	expectedVersions := make(map[string]int64, len(existingCases))
	hadDeployedOrBlocked := false
	for _, c := range existingCases {
		if c.Episode > maxEpisodeByKey[c.CaseKeyHex] {
			maxEpisodeByKey[c.CaseKeyHex] = c.Episode
		}
		if c.ClosedMs != nil || c.DetachedMs != nil {
			continue
		}
		expectedVersions[c.ID] = c.Version
		if c.State == models.CaseStateDeployed || c.State == models.CaseStateVerificationBlocked {
			hadDeployedOrBlocked = true
		}
		if current, ok := activeByKey[c.CaseKeyHex]; !ok || c.Episode > current.Episode {
			activeByKey[c.CaseKeyHex] = c
		}
	}

	upserts := make([]models.Case, 0, len(grouped))
	caseFindings := make(map[string][]models.CaseFinding, len(existingCases)+len(grouped))
	openedIDs := make([]string, 0)
	reopenedIDs := make([]string, 0)
	notifyOpenedIDs := make([]string, 0)
	updatedIDs := make(map[string]bool)
	plannedByID := make(map[string]models.Case)
	openedPlans := make(map[string]openedCasePlan, len(grouped))
	outboxItems := make([]models.DeliveryOutboxItem, 0)
	retiredIDs := make(map[string]bool)
	retiredList := make([]string, 0)
	enqueueCaseOpened := func(caseID string, episode int, severity models.Severity, dedupeKey string) error {
		payloadJSON, marshalErr := json.Marshal(CaseOpenedOutboxPayload{
			CaseID:       caseID,
			HostID:       hostID,
			Episode:      episode,
			OpenSeverity: severity,
		})
		if marshalErr != nil {
			return marshalErr
		}
		outboxItems = append(outboxItems, models.DeliveryOutboxItem{
			ID:            id.New("dlv"),
			WorkspaceID:   workspaceID,
			Kind:          models.DeliveryKindCaseOpened,
			DedupeKey:     dedupeKey,
			PayloadJSON:   string(payloadJSON),
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
		return nil
	}

	for _, g := range grouped {
		caseFindingsList := buildCaseFindings(workspaceID, "", g.TargetJSON, g.Findings, nowMs)
		if active, ok := activeByKey[g.CaseKeyHex]; ok {
			if active.State == models.CaseStateVerified {
				// Verified cases retire atomically; recurring findings open a fresh episode below.
				if !retiredIDs[active.ID] {
					retiredIDs[active.ID] = true
					retiredList = append(retiredList, active.ID)
				}
			} else {
				updated := active
				updated.WorkspaceID = workspaceID
				updated.HostID = hostID
				updated.Kind = g.Kind
				updated.Target = g.Target
				updated.TargetJSON = g.TargetJSON
				updated.Severity = g.Severity
				updated.MemberHash = append([]byte(nil), g.MemberHash...)
				updated.MemberHashHex = g.MemberHashHex
				updated.LastSeenMs = nowMs
				updated.UpdatedMs = nowMs
				updated.ActiveFindingCount = len(g.Findings)
				// Reconciliation must never propose delivery state changes for existing cases.
				updated.DeliveryState = nil
				updated.DeliveryStateJSON = ""
				if updated.State == models.CaseStateAcceptedRisk && (updated.AcceptedUntilMs == nil || nowMs >= *updated.AcceptedUntilMs) {
					updated.State = models.CaseStateOpen
					updated.AcceptedUntilMs = nil
					reopenedIDs = append(reopenedIDs, updated.ID)
				}
				openFindings := openFindingsOnly(g.Findings)
				openSeverity := findingsOpenSeverity(openFindings)
				notifiedSeverity := active.OpenNotifiedSeverity
				if active.OpenNotified && notifiedSeverity == "" {
					notifiedSeverity = active.Severity
				}
				needsInitialOpen := !active.OpenNotified && updated.State == models.CaseStateOpen && len(openFindings) > 0
				severityEscalated := active.OpenNotified &&
					updated.State != models.CaseStateAcceptedRisk &&
					updated.State != models.CaseStateVerified &&
					updated.State != models.CaseStateClosed &&
					len(openFindings) > 0 &&
					models.SeverityRank(openSeverity) > models.SeverityRank(notifiedSeverity)
				if needsInitialOpen || severityEscalated {
					dedupeKey := "case_opened:" + updated.ID
					if severityEscalated {
						dedupeKey += ":severity:" + string(openSeverity)
					}
					if err := enqueueCaseOpened(updated.ID, updated.Episode, openSeverity, dedupeKey); err != nil {
						return nil, err
					}
					if severityEscalated || active.MemberHashHex != g.MemberHashHex {
						openedPlans[updated.ID] = openedCasePlan{findings: openFindings, severity: openSeverity}
						notifyOpenedIDs = append(notifyOpenedIDs, updated.ID)
					}
				}
				for i := range caseFindingsList {
					caseFindingsList[i].CaseID = updated.ID
				}
				caseFindings[updated.ID] = caseFindingsList
				upserts = append(upserts, updated)
				updatedIDs[updated.ID] = true
				plannedByID[updated.ID] = updated
				continue
			}
		}
		episode := maxEpisodeByKey[g.CaseKeyHex] + 1
		maxEpisodeByKey[g.CaseKeyHex] = episode
		newCase := models.Case{
			WorkspaceID:        workspaceID,
			ID:                 id.New("case"),
			HostID:             hostID,
			Hostname:           host.Hostname,
			CaseKey:            append([]byte(nil), g.CaseKey...),
			CaseKeyHex:         g.CaseKeyHex,
			Episode:            episode,
			Kind:               g.Kind,
			Target:             g.Target,
			TargetJSON:         g.TargetJSON,
			State:              models.CaseStateOpen,
			Severity:           g.Severity,
			Version:            0,
			MemberHash:         append([]byte(nil), g.MemberHash...),
			MemberHashHex:      g.MemberHashHex,
			CreatedMs:          nowMs,
			UpdatedMs:          nowMs,
			LastSeenMs:         nowMs,
			ActiveFindingCount: len(g.Findings),
			DeliveryStateJSON:  "{}",
		}
		for i := range caseFindingsList {
			caseFindingsList[i].CaseID = newCase.ID
		}
		caseFindings[newCase.ID] = caseFindingsList
		upserts = append(upserts, newCase)
		openedIDs = append(openedIDs, newCase.ID)
		plannedByID[newCase.ID] = newCase

		openFindings := openFindingsOnly(g.Findings)
		openSeverity := findingsOpenSeverity(openFindings)
		openedPlans[newCase.ID] = openedCasePlan{findings: openFindings, severity: openSeverity}
		if len(openFindings) > 0 {
			if err := enqueueCaseOpened(newCase.ID, episode, openSeverity, "case_opened:"+newCase.ID); err != nil {
				return nil, err
			}
			notifyOpenedIDs = append(notifyOpenedIDs, newCase.ID)
		}
	}
	for _, c := range existingCases {
		if c.ClosedMs != nil || c.DetachedMs != nil {
			continue
		}
		if retiredIDs[c.ID] {
			continue
		}
		if chosen, ok := activeByKey[c.CaseKeyHex]; ok && chosen.ID == c.ID {
			if _, inGroup := groupedByKey[c.CaseKeyHex]; inGroup {
				continue
			}
		}
		if c.State == models.CaseStateAcceptedRisk && (c.AcceptedUntilMs == nil || nowMs >= *c.AcceptedUntilMs) {
			updated := c
			updated.State = models.CaseStateOpen
			updated.AcceptedUntilMs = nil
			updated.UpdatedMs = nowMs
			updated.ActiveFindingCount = 0
			updated.DeliveryState = nil
			updated.DeliveryStateJSON = ""
			upserts = append(upserts, updated)
			updatedIDs[c.ID] = true
			plannedByID[c.ID] = updated
			reopenedIDs = append(reopenedIDs, c.ID)
		}
		// Deactivate findings without closing the case; verification or manual resolution closes it.
		caseFindings[c.ID] = []models.CaseFinding{}
	}

	err = r.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:                workspaceID,
		HostID:                     hostID,
		ExpectedCaseGeneration:     state.CaseGeneration,
		ExpectedHostRevision:       host.Revision,
		ExpectedSnapshotID:         state.VerificationSnapshotID,
		NowMs:                      nowMs,
		UpsertCases:                upserts,
		CaseFindings:               caseFindings,
		RetireVerifiedCaseIDs:      retiredList,
		ExpectedActiveCaseVersions: expectedVersions,
		OutboxItems:                outboxItems,
		ClearCasePending:           !hadDeployedOrBlocked,
	})
	if err != nil {
		return nil, err
	}
	for caseID := range retiredIDs {
		delete(expectedVersions, caseID)
	}
	for _, c := range upserts {
		if c.Version == 0 {
			expectedVersions[c.ID] = 1
		} else {
			expectedVersions[c.ID] = c.Version + 1
		}
	}

	result := emptyReconcileHostResult()
	activeCases, err := r.store.ListHostCases(ctx, workspaceID, hostID, false)
	if err != nil {
		return nil, err
	}
	activeByID := make(map[string]models.Case, len(activeCases))
	for _, c := range activeCases {
		activeByID[c.ID] = c
	}
	for _, caseID := range openedIDs {
		if r.metrics != nil {
			r.metrics.IncCaseTransition(string(models.CaseStateOpen))
		}
		opened, ok := activeByID[caseID]
		if !ok {
			opened = plannedByID[caseID]
		}
		result.OpenedCases = append(result.OpenedCases, opened)
	}
	if r.metrics != nil {
		for range reopenedIDs {
			r.metrics.IncCaseTransition(string(models.CaseStateOpen))
		}
	}
	for _, caseID := range notifyOpenedIDs {
		plan, ok := openedPlans[caseID]
		if !ok || len(plan.findings) == 0 || r.onCaseOpened == nil {
			continue
		}
		cbCase, ok := activeByID[caseID]
		if !ok {
			cbCase = plannedByID[caseID]
		}
		cbCase.Severity = plan.severity
		r.onCaseOpened(ctx, workspaceID, *host, cbCase, plan.findings)
	}
	if len(outboxItems) > 0 && r.onOutboxWake != nil {
		r.onOutboxWake()
	}
	for _, existing := range existingCases {
		if !updatedIDs[existing.ID] {
			continue
		}
		if loaded, ok := activeByID[existing.ID]; ok {
			result.UpdatedCases = append(result.UpdatedCases, loaded)
		} else if planned, ok := plannedByID[existing.ID]; ok {
			result.UpdatedCases = append(result.UpdatedCases, planned)
		}
	}

	blockedPlans := make([]blockedCasePlan, 0)
	for _, c := range activeCases {
		if c.State != models.CaseStateDeployed && c.State != models.CaseStateVerificationBlocked {
			continue
		}
		if c.ActiveChangeID == "" {
			continue
		}
		change, changeErr := r.store.GetCaseChange(ctx, workspaceID, c.ActiveChangeID)
		if changeErr != nil {
			if errors.Is(changeErr, store.ErrNotFound) {
				continue
			}
			return nil, changeErr
		}
		if change.Phase != models.CaseChangePhaseDeployed {
			continue
		}
		obs := r.observationForVerification(ctx, workspaceID, hostID, host, state, snap, explicitObs)
		outcome := EvaluateVerification(VerificationInput{
			Case:                  c,
			Change:                *change,
			ExpectedEvidenceEpoch: state.EvidenceEpoch,
			CurrentMemberHash:     c.MemberHash,
			Observation:           obs,
			Now:                   now,
		})
		if outcome.Status == models.VerificationStatusPassed && (r.signingKey == nil || change.PredicateVersion == nil) {
			outcome.Status = models.VerificationStatusUnknown
			if r.signingKey == nil {
				outcome.ReasonCode = "signing_unavailable"
			} else {
				outcome.ReasonCode = "missing_frozen_predicates"
			}
		}
		if r.metrics != nil {
			r.metrics.IncVerification(outcome.Status)
		}
		if outcome.Status == models.VerificationStatusPassed {
			caseFindingRows, findErr := r.store.ListCaseFindings(ctx, workspaceID, c.ID, false)
			if findErr != nil {
				return result, findErr
			}
			closureFindings, closureErr := buildProofClosureFindings(*change, caseFindingRows, findings, *host)
			if closureErr != nil {
				return result, closureErr
			}
			closureJSON, marshalErr := json.Marshal(closureFindings)
			if marshalErr != nil {
				return result, marshalErr
			}
			if len(closureJSON) > models.MaxProofClosureFindingsJSONBytes {
				return result, fmt.Errorf("proof closure findings JSON exceeds %d bytes", models.MaxProofClosureFindingsJSONBytes)
			}
			govEventID := id.New("aud")
			proofID := id.New("prf")
			payload := proof.Payload{
				Schema:            proof.SchemaVersion,
				WorkspaceID:       workspaceID,
				CaseID:            c.ID,
				ChangeID:          change.ID,
				HostID:            hostID,
				SnapshotID:        obs.SnapshotID,
				HostRevision:      obs.HostRevision,
				MemberHash:        "sha256:" + hex.EncodeToString(c.MemberHash),
				EvidenceHash:      "sha256:" + outcome.EvidenceHashHex,
				PredicateVersion:  *change.PredicateVersion,
				VerifierVersion:   r.verifierVersion,
				ObservedAtMs:      outcome.ObservedAtMs,
				VerifiedAtMs:      nowMs,
				GovernanceEventID: govEventID,
				Result:            "passed",
				Predicates:        proofPredicateResults(outcome.Predicates),
			}
			signed, signErr := proof.Sign(payload, r.signingKey)
			if signErr != nil {
				outcome.Status = models.VerificationStatusUnknown
				outcome.ReasonCode = "signing_unavailable"
			} else {
				proofModel := models.CaseProof{
					WorkspaceID:         workspaceID,
					ID:                  proofID,
					CaseID:              c.ID,
					ChangeID:            change.ID,
					SnapshotID:          obs.SnapshotID,
					HostRevision:        obs.HostRevision,
					PredicateVersion:    *change.PredicateVersion,
					VerifierVersion:     r.verifierVersion,
					ObservedMs:          outcome.ObservedAtMs,
					VerifiedMs:          nowMs,
					MemberHash:          append([]byte(nil), c.MemberHash...),
					EvidenceHash:        append([]byte(nil), outcome.EvidenceHash[:]...),
					PayloadJSON:         signed.PayloadJSON,
					PayloadHash:         append([]byte(nil), signed.PayloadHash[:]...),
					SignatureDER:        append([]byte(nil), signed.SignatureDER...),
					SigningKeyID:        signed.SigningKeyID,
					GovernanceEventID:   govEventID,
					ClosureFindingsJSON: string(closureJSON),
				}
				event := models.SecurityLogEvent{
					ID:          govEventID,
					WorkspaceID: workspaceID,
					HostID:      host.ID,
					Hostname:    host.Hostname,
					Timestamp:   now,
					Source:      "audit",
					Category:    "case.verified",
					Severity:    models.SeverityInfo,
					Actor:       "verifier",
					Process:     "cases",
					Message:     "verified case remediation",
					Fields: map[string]string{
						"case_id":        c.ID,
						"change_id":      change.ID,
						"proof_id":       proofID,
						"payload_hash":   signed.PayloadHex,
						"signing_key_id": signed.SigningKeyID,
						"snapshot_id":    obs.SnapshotID,
					},
				}
				normEvent, auditParams, auditErr := r.prepareGovernanceAudit(event, now)
				if auditErr != nil {
					return nil, auditErr
				}
				auditParams.WorkspaceID = workspaceID
				auditParams.EventID = govEventID
				auditParams.Now = now
				var outbox []models.DeliveryOutboxItem
				if r.buildResolveOutbox != nil {
					outbox = r.buildResolveOutbox(workspaceID, *host, c, now)
				}
				var buildChannelOutbox func(models.Case, string) *models.DeliveryOutboxItem
				if r.buildResolveChannelOutbox != nil {
					hostCopy := *host
					buildChannelOutbox = func(liveCase models.Case, channelID string) *models.DeliveryOutboxItem {
						return r.buildResolveChannelOutbox(workspaceID, hostCopy, liveCase, channelID, now)
					}
				}
				commitRes, commitErr := r.store.CommitCaseVerification(ctx, store.CommitCaseVerificationParams{
					WorkspaceID:            workspaceID,
					SigningPublicKey:       &r.signingKey.PublicKey,
					CaseID:                 c.ID,
					ExpectedCaseVersion:    c.Version,
					ExpectedHostRev:        host.Revision,
					ExpectedSnapshotID:     obs.SnapshotID,
					ExpectedChangeID:       change.ID,
					ExpectedCaseGeneration: state.CaseGeneration,
					ExpectedEvidenceEpoch:  state.EvidenceEpoch,
					ExpectedMemberHash:     c.MemberHash,
					Proof:                  proofModel,
					GovernanceAudit:        auditParams,
					OutboxItems:            outbox,
					BuildChannelOutboxItem: buildChannelOutbox,
					AutoClose:              r.autoCloseVerified,
					NowMs:                  nowMs,
				})
				if commitErr != nil {
					if errors.Is(commitErr, store.ErrStaleCaseVersion) {
						return result, commitErr
					}
					return nil, commitErr
				}
				if r.metrics != nil {
					r.metrics.IncCaseTransition(string(commitRes.Case.State))
				}
				if commitRes.Case.ClosedMs != nil || commitRes.Case.DetachedMs != nil {
					delete(expectedVersions, c.ID)
				} else {
					expectedVersions[c.ID] = commitRes.Case.Version
				}
				if r.audit != nil && commitRes.AuditResult != nil {
					_, _ = r.audit.DeliverRecorded(ctx, normEvent, commitRes.AuditResult)
				}
				if r.onOutboxWake != nil {
					r.onOutboxWake()
				}
				if r.onCaseVerified != nil {
					r.onCaseVerified(ctx, workspaceID, *host, commitRes.Case, commitRes.Proof)
				}
				result.VerifiedCases = append(result.VerifiedCases, commitRes.Case)
				result.Proofs = append(result.Proofs, commitRes.Proof)
				continue
			}
		}
		reason := outcome.ReasonCode
		if reason == "" {
			reason = "verification_blocked"
		}
		blockedPlans = append(blockedPlans, blockedCasePlan{
			caseID:         c.ID,
			activeChangeID: change.ID,
			reason:         reason,
			fallback:       c,
		})
	}

	if hadDeployedOrBlocked {
		blockedUpdates := make([]store.CaseBlockedUpdate, 0, len(blockedPlans))
		for _, plan := range blockedPlans {
			blockedUpdates = append(blockedUpdates, store.CaseBlockedUpdate{
				CaseID:          plan.caseID,
				ExpectedVersion: plan.fallback.Version,
				ActiveChangeID:  plan.activeChangeID,
				Reason:          plan.reason,
				UpdatedMs:       nowMs,
			})
		}
		if err := r.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
			WorkspaceID:                workspaceID,
			HostID:                     hostID,
			ExpectedCaseGeneration:     state.CaseGeneration,
			ExpectedHostRevision:       host.Revision,
			ExpectedSnapshotID:         state.VerificationSnapshotID,
			NowMs:                      nowMs,
			BlockedUpdates:             blockedUpdates,
			ExpectedActiveCaseVersions: expectedVersions,
			ClearCasePending:           true,
		}); err != nil {
			return result, err
		}
		for _, plan := range blockedPlans {
			blocked, getErr := r.store.GetCase(ctx, workspaceID, plan.caseID)
			if getErr != nil {
				if errors.Is(getErr, store.ErrNotFound) {
					fallback := plan.fallback
					fallback.State = models.CaseStateVerificationBlocked
					fallback.ActiveChangeID = plan.activeChangeID
					fallback.BlockedReason = plan.reason
					fallback.UpdatedMs = nowMs
					blocked = &fallback
				} else {
					return nil, getErr
				}
			}
			result.BlockedCases = append(result.BlockedCases, *blocked)
			if r.metrics != nil && plan.fallback.State != models.CaseStateVerificationBlocked {
				r.metrics.IncCaseTransition(string(models.CaseStateVerificationBlocked))
			}
			if r.onCaseBlocked != nil {
				r.onCaseBlocked(ctx, workspaceID, *host, *blocked, plan.reason)
			}
		}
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
