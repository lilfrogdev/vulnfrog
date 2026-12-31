package cases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type verificationContext struct {
	host             *models.Host
	state            *models.HostCaseState
	snap             *models.Snapshot
	explicitObs      *FreshEvidenceObservation
	signingAvailable bool
	generationBound  bool

	snapIdx          *snapshotIndex
	explicitObsIdx   *snapshotIndex
	fallbackIdx      *snapshotIndex
	hostFindingsByID map[string]models.Finding

	policyObs  *FreshEvidenceObservation
	unboundObs *FreshEvidenceObservation

	metaCached              bool
	cachedMeta              models.SnapshotEvidenceMeta
	cachedDecoded           decodedMetaCollectors
	cachedSnapContradiction bool

	resolvedObs     *FreshEvidenceObservation
	resolvedObsMeta models.SnapshotEvidenceMeta

	portObsKey    portObservationRefKey
	portObsKeySet bool
	portObsRef    *models.EvidenceRef
}

func newVerificationContext(host *models.Host, state *models.HostCaseState, snap *models.Snapshot, findings []models.Finding, explicitObs *FreshEvidenceObservation, signingAvailable bool) *verificationContext {
	vc := &verificationContext{
		host:             host,
		state:            state,
		snap:             snap,
		explicitObs:      explicitObs,
		signingAvailable: signingAvailable,
		generationBound: snap != nil && state != nil &&
			state.VerificationSnapshotID != "" &&
			state.VerificationSnapshotID == snap.ID &&
			state.VerificationCaseGen > 0 &&
			state.VerificationCaseGen == state.CaseGeneration,
		snapIdx:          newSnapshotIndex(snap),
		hostFindingsByID: make(map[string]models.Finding, len(findings)),
	}
	for _, f := range findings {
		vc.hostFindingsByID[f.ID] = f
	}
	return vc
}

func (vc *verificationContext) observationIndex(obs FreshEvidenceObservation) *snapshotIndex {
	if vc == nil {
		return nil
	}
	if vc.explicitObs != nil {
		if vc.explicitObsIdx == nil {
			vc.explicitObsIdx = newSnapshotIndexFromFacts(vc.explicitObs.Facts)
		}
		return vc.explicitObsIdx
	}
	if vc.snapIdx != nil {
		return vc.snapIdx
	}
	if vc.fallbackIdx == nil {
		vc.fallbackIdx = newSnapshotIndexFromFacts(obs.Facts)
	}
	return vc.fallbackIdx
}

func (vc *verificationContext) cachedMetaState(meta *models.SnapshotEvidenceMeta) (decodedMetaCollectors, bool) {
	if vc.metaCached && vc.cachedMeta == *meta {
		return vc.cachedDecoded, vc.cachedSnapContradiction
	}
	decoded := decodeMetaCollectors(meta)
	contradiction := false
	if !decoded.decodeFailed {
		contradiction = snapshotContradictsDurableEvidence(vc.snap, *meta, decoded.cols)
	}
	vc.metaCached = true
	vc.cachedMeta = *meta
	vc.cachedDecoded = decoded
	vc.cachedSnapContradiction = contradiction
	vc.resolvedObs = nil
	return decoded, contradiction
}

func (vc *verificationContext) policyFallbackObservation() FreshEvidenceObservation {
	if vc.policyObs != nil {
		return *vc.policyObs
	}
	obs := ObservationFromSnapshotWithMeta(models.OriginPolicy, *vc.host, *vc.state, *vc.snap, nil, "", nil, vc.signingAvailable)
	if vc.state != nil {
		obs.AnalyzedSnapshotID = vc.state.VerificationSnapshotID
	}
	vc.policyObs = &obs
	return obs
}

func (vc *verificationContext) unboundObservation() FreshEvidenceObservation {
	if vc.unboundObs != nil {
		return *vc.unboundObs
	}
	var snapshot models.Snapshot
	if vc.snap != nil {
		snapshot = *vc.snap
	}
	var hostCopy models.Host
	if vc.host != nil {
		hostCopy = *vc.host
	}
	var stateCopy models.HostCaseState
	if vc.state != nil {
		stateCopy = *vc.state
	}
	obs := ObservationFromSnapshot(models.OriginPolicy, hostCopy, stateCopy, snapshot, nil, stateCopy.EvidenceEpoch, false, vc.signingAvailable)
	if vc.state != nil {
		obs.AnalyzedSnapshotID = vc.state.VerificationSnapshotID
	}
	vc.unboundObs = &obs
	return obs
}

func (vc *verificationContext) snapshotObservation(meta *models.SnapshotEvidenceMeta, decoded decodedMetaCollectors) FreshEvidenceObservation {
	if vc.resolvedObs != nil && vc.resolvedObsMeta == *meta {
		return *vc.resolvedObs
	}
	obs := observationFromSnapshotWithDecodedMeta(models.OriginSnapshot, *vc.host, *vc.state, *vc.snap, decoded.cols, meta.EvidenceEpoch, false, meta, decoded, vc.signingAvailable)
	if vc.state != nil {
		obs.AnalyzedSnapshotID = vc.state.VerificationSnapshotID
	}
	vc.resolvedObs = &obs
	vc.resolvedObsMeta = *meta
	return obs
}

func (vc *verificationContext) resolveObservation(ctx context.Context, r *Reconciler, workspaceID, hostID string) FreshEvidenceObservation {
	host, state, snap, explicitObs := vc.host, vc.state, vc.snap, vc.explicitObs
	signingAvailable := vc.signingAvailable
	var meta *models.SnapshotEvidenceMeta
	if vc.generationBound && host != nil && r.store != nil && (explicitObs == nil || explicitObs.Origin == models.OriginSnapshot) {
		if loaded, err := r.store.GetSnapshotEvidenceMeta(ctx, workspaceID, snap.ID); err == nil && loaded != nil && loaded.WorkspaceID == workspaceID && loaded.HostID == host.ID && loaded.SnapshotID == snap.ID {
			meta = loaded
		}
	}
	if explicitObs != nil {
		obs := *explicitObs
		rawContradiction := false
		var decoded decodedMetaCollectors
		if meta != nil {
			var snapContradiction bool
			decoded, snapContradiction = vc.cachedMetaState(meta)
			rawContradiction = decoded.decodeFailed || snapContradiction
		}
		if obs.Origin == models.OriginSnapshot && (meta == nil || rawContradiction || !explicitEvidenceMatches(obs, meta, decoded)) {
			obs.CollectedAtPresent = false
			obs.EvidenceEpoch = ""
			obs.Origin = models.OriginPolicy
		}
		obs.SigningAvailable = signingAvailable
		return obs
	}
	var obs FreshEvidenceObservation
	if vc.generationBound && host != nil {
		if meta == nil {
			obs = vc.policyFallbackObservation()
		} else {
			metaCopy := *meta
			decoded, snapContradiction := vc.cachedMetaState(meta)
			contradiction := decoded.decodeFailed || snapContradiction
			if !contradiction && r.freshObservation != nil {
				freshOverrides, freshEpoch, freshOSVFailed := r.freshObservation(ctx, workspaceID, hostID, snap.ID)
				gotFresh := len(freshOverrides) > 0 || freshEpoch != "" || freshOSVFailed
				if gotFresh {
					contradiction = (freshEpoch != "" && metaCopy.EvidenceEpoch != "" && freshEpoch != metaCopy.EvidenceEpoch) ||
						freshOSVFailed != metaCopy.OSVFailed
					if !contradiction {
						for name, fresh := range freshOverrides {
							durable, ok := decoded.cols[name]
							if !ok || collectorObservationContradicts(fresh, durable) {
								contradiction = true
								break
							}
						}
					}
					if !contradiction {
						for name := range decoded.cols {
							if _, ok := freshOverrides[name]; !ok {
								contradiction = true
								break
							}
						}
					}
				}
			}
			if contradiction {
				obs = vc.policyFallbackObservation()
			} else {
				obs = vc.snapshotObservation(meta, decoded)
			}
		}
	} else {
		obs = vc.unboundObservation()
	}
	obs.SigningAvailable = signingAvailable
	if state != nil {
		obs.AnalyzedSnapshotID = state.VerificationSnapshotID
	}
	return obs
}

func collectorObservationContradicts(fresh, durable CollectorObservation) bool {
	if fresh.Present != durable.Present || fresh.Status != durable.Status || fresh.Authoritative != durable.Authoritative ||
		fresh.CoverageVersion != durable.CoverageVersion || fresh.Truncated != durable.Truncated ||
		fresh.CarriedForward != durable.CarriedForward || fresh.Error != durable.Error ||
		fresh.SSHUnresolvedMatch != durable.SSHUnresolvedMatch || fresh.SSHEffectiveObserved != durable.SSHEffectiveObserved ||
		canonicalText(fresh.ObservationState) != canonicalText(durable.ObservationState) ||
		canonicalText(fresh.ObservationReason) != canonicalText(durable.ObservationReason) ||
		fresh.SchemaVersion != durable.SchemaVersion ||
		fresh.ObservationSchemaVersion != durable.ObservationSchemaVersion {
		return true
	}
	if !fresh.StartedAt.Equal(durable.StartedAt) || !fresh.CollectedAt.Equal(durable.CollectedAt) ||
		!timePtrEqual(fresh.ObservationObservedAt, durable.ObservationObservedAt) {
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

func timePtrEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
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
	rawAuthoritative := raw.Authoritative && canonicalText(raw.Status) == models.CollectorStatusComplete && !raw.Observation.IsCarriedInventory()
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
	var rawState, rawReason string
	var rawObservedAt *time.Time
	rawSchemaVersion := raw.SchemaVersion
	rawObservationSchemaVersion := 0
	if raw.Observation != nil {
		rawState = raw.Observation.State
		rawReason = raw.Observation.Reason
		rawObservedAt = raw.Observation.ObservedAt
		rawObservationSchemaVersion = raw.Observation.SchemaVersion
	}
	if canonicalText(rawState) != canonicalText(durable.ObservationState) ||
		canonicalText(rawReason) != canonicalText(durable.ObservationReason) ||
		!timePtrEqual(rawObservedAt, durable.ObservationObservedAt) ||
		rawSchemaVersion != durable.SchemaVersion ||
		rawObservationSchemaVersion != durable.ObservationSchemaVersion {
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

func explicitEvidenceMatches(obs FreshEvidenceObservation, meta *models.SnapshotEvidenceMeta, decoded decodedMetaCollectors) bool {
	if obs.WorkspaceID != meta.WorkspaceID || obs.HostID != meta.HostID || obs.SnapshotID != meta.SnapshotID {
		return false
	}
	if obs.EvidenceEpoch != meta.EvidenceEpoch || obs.OSVFailed != meta.OSVFailed || obs.OSVOutcomeRecorded != meta.OSVOutcomeRecorded || obs.CollectedAtPresent != meta.CollectedAtPresent {
		return false
	}
	if !decoded.base || decoded.decodeFailed || decoded.cols == nil {
		return false
	}
	for name, fresh := range obs.Collectors {
		if collectorObservationContradicts(fresh, decoded.cols[name]) {
			return false
		}
	}
	for name := range decoded.cols {
		if _, ok := obs.Collectors[name]; !ok {
			return false
		}
	}
	return true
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

func buildProofClosureFindings(change models.CaseChange, caseFindings []models.CaseFinding, hostByID map[string]models.Finding, host models.Host) ([]models.CaseProofClosureFinding, error) {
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

func (r *Reconciler) reconcileDeployedCases(ctx context.Context, workspaceID, hostID string, host *models.Host, state *models.HostCaseState, activeCases []models.Case, expectedVersions map[string]int64, hadDeployedOrBlocked bool, result *ReconcileHostResult, vc *verificationContext, now time.Time, nowMs int64) error {
	blockedPlans := make([]blockedCasePlan, 0)
	freshnessBudget := DefaultFreshnessBudget
	if hadDeployedOrBlocked {
		if policy, perr := r.store.GetPolicy(ctx, workspaceID); perr == nil && policy != nil {
			freshnessBudget = min(notification.EffectiveVerificationFreshness(policy), DefaultFreshnessBudget)
		} else if perr != nil && !errors.Is(perr, store.ErrNotFound) {
			return perr
		}
	}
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
			return changeErr
		}
		if change.Phase != models.CaseChangePhaseDeployed {
			continue
		}
		obs := vc.resolveObservation(ctx, r, workspaceID, hostID)
		outcome := evaluateVerificationWithContext(VerificationInput{
			Case:                  c,
			Change:                *change,
			ExpectedEvidenceEpoch: state.EvidenceEpoch,
			CurrentMemberHash:     c.MemberHash,
			Observation:           obs,
			Now:                   now,
			FreshnessBudget:       freshnessBudget,
		}, vc)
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
			committed, blockedReason, commitErr := r.commitVerifiedCase(ctx, workspaceID, hostID, host, state, c, change, obs, outcome, vc, expectedVersions, result, now, nowMs)
			if commitErr != nil {
				return commitErr
			}
			if committed {
				continue
			}
			reason := blockedReason
			if reason == "" {
				reason = "verification_blocked"
			}
			blockedPlans = append(blockedPlans, blockedCasePlan{
				caseID:         c.ID,
				activeChangeID: change.ID,
				reason:         reason,
				fallback:       c,
			})
			continue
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
	return r.finalizeBlockedCases(ctx, workspaceID, hostID, host, state, blockedPlans, hadDeployedOrBlocked, expectedVersions, result, nowMs)
}

func (r *Reconciler) commitVerifiedCase(ctx context.Context, workspaceID, hostID string, host *models.Host, state *models.HostCaseState, c models.Case, change *models.CaseChange, obs FreshEvidenceObservation, outcome VerificationOutcome, vc *verificationContext, expectedVersions map[string]int64, result *ReconcileHostResult, now time.Time, nowMs int64) (bool, string, error) {
	caseFindingRows, findErr := r.store.ListCaseFindings(ctx, workspaceID, c.ID, false)
	if findErr != nil {
		return false, "", findErr
	}
	closureFindings, closureErr := buildProofClosureFindings(*change, caseFindingRows, vc.hostFindingsByID, *host)
	if closureErr != nil {
		return false, "", closureErr
	}
	closureJSON, marshalErr := json.Marshal(closureFindings)
	if marshalErr != nil {
		return false, "", marshalErr
	}
	if len(closureJSON) > models.MaxProofClosureFindingsJSONBytes {
		return false, "", fmt.Errorf("proof closure findings JSON exceeds %d bytes", models.MaxProofClosureFindingsJSONBytes)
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
		return false, "signing_unavailable", nil
	}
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
		return false, "", auditErr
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
		return false, "", commitErr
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
	return true, "", nil
}

func (r *Reconciler) finalizeBlockedCases(ctx context.Context, workspaceID, hostID string, host *models.Host, state *models.HostCaseState, blockedPlans []blockedCasePlan, hadDeployedOrBlocked bool, expectedVersions map[string]int64, result *ReconcileHostResult, nowMs int64) error {
	if !hadDeployedOrBlocked {
		return nil
	}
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
		return err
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
				return getErr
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
	return nil
}
