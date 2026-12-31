package cases

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type openedCasePlan struct {
	findings []models.Finding
	severity models.Severity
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

type hostCasePlan struct {
	existingActive       []models.Case
	upserts              []models.Case
	caseFindings         map[string][]models.CaseFinding
	openedIDs            []string
	reopenedIDs          []string
	notifyOpenedIDs      []string
	updatedIDs           map[string]bool
	plannedByID          map[string]models.Case
	openedPlans          map[string]openedCasePlan
	outboxItems          []models.DeliveryOutboxItem
	retiredIDs           map[string]bool
	retiredList          []string
	expectedVersions     map[string]int64
	hadDeployedOrBlocked bool
}

type hostCaseApplyResult struct {
	result               *ReconcileHostResult
	activeCases          []models.Case
	expectedVersions     map[string]int64
	hadDeployedOrBlocked bool
}

func (r *Reconciler) planHostCaseDeltas(workspaceID, hostID string, host *models.Host, grouped []GroupedCase, existingActive []models.Case, maxEpisodeByKey map[string]int, now time.Time, nowMs int64) (*hostCasePlan, error) {
	groupedByKey := make(map[string]GroupedCase, len(grouped))
	for _, g := range grouped {
		groupedByKey[g.CaseKeyHex] = g
	}
	activeByKey := make(map[string]models.Case)
	expectedVersions := make(map[string]int64, len(existingActive))
	hadDeployedOrBlocked := false
	for _, c := range existingActive {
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
	caseFindings := make(map[string][]models.CaseFinding, len(existingActive)+len(grouped))
	openedIDs := make([]string, 0)
	reopenedIDs := make([]string, 0)
	notifyOpenedIDs := make([]string, 0)
	updatedIDs := make(map[string]bool)
	plannedByID := make(map[string]models.Case)
	openedPlans := make(map[string]openedCasePlan, len(grouped))
	outboxItems := make([]models.DeliveryOutboxItem, 0)
	retiredIDs := make(map[string]bool)
	retiredList := make([]string, 0)
	enqueueCaseOpened := func(caseID string, episode int, severity models.Severity, dedupeKey string, routeRecheck, reopenedFromAcceptedRisk bool) error {
		payloadJSON, marshalErr := json.Marshal(CaseOpenedOutboxPayload{
			CaseID:       caseID,
			HostID:       hostID,
			Episode:      episode,
			Reopened:     reopenedFromAcceptedRisk || episode > 1,
			OpenSeverity: severity,
			RouteRecheck: routeRecheck,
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
				routeInputsHash := computeRouteInputsHash(g.Findings, host.Tags)
				updated.RouteInputsHash = routeInputsHash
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
				reopenedFromAcceptedRisk := active.State == models.CaseStateAcceptedRisk && updated.State == models.CaseStateOpen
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
				routeInputsChanged := active.OpenNotified &&
					updated.State != models.CaseStateAcceptedRisk &&
					updated.State != models.CaseStateVerified &&
					updated.State != models.CaseStateClosed &&
					len(openFindings) > 0 &&
					(reopenedFromAcceptedRisk || active.RouteInputsHash != routeInputsHash)
				if needsInitialOpen || severityEscalated {
					dedupeKey := "case_opened:" + updated.ID
					if severityEscalated {
						dedupeKey += ":severity:" + string(openSeverity)
					}
					if err := enqueueCaseOpened(updated.ID, updated.Episode, openSeverity, dedupeKey, false, reopenedFromAcceptedRisk); err != nil {
						return nil, err
					}
					if severityEscalated || active.MemberHashHex != g.MemberHashHex {
						openedPlans[updated.ID] = openedCasePlan{findings: openFindings, severity: openSeverity}
						notifyOpenedIDs = append(notifyOpenedIDs, updated.ID)
					}
				} else if routeInputsChanged {
					dedupeKey := "case_opened:" + updated.ID + ":route_recheck:" + strconv.FormatInt(updated.Version+1, 10) + ":" + routeInputsHash
					if err := enqueueCaseOpened(updated.ID, updated.Episode, openSeverity, dedupeKey, true, reopenedFromAcceptedRisk); err != nil {
						return nil, err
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
			RouteInputsHash:    computeRouteInputsHash(g.Findings, host.Tags),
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
			if err := enqueueCaseOpened(newCase.ID, episode, openSeverity, "case_opened:"+newCase.ID, false, false); err != nil {
				return nil, err
			}
			notifyOpenedIDs = append(notifyOpenedIDs, newCase.ID)
		}
	}
	emptyRouteHash := computeRouteInputsHash(nil, host.Tags)
	for _, c := range existingActive {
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
		expiredRisk := c.State == models.CaseStateAcceptedRisk && (c.AcceptedUntilMs == nil || nowMs >= *c.AcceptedUntilMs)
		if c.State != models.CaseStateVerified && c.ResolutionKind != models.CaseResolutionVerified && (expiredRisk || c.RouteInputsHash != emptyRouteHash) {
			updated := c
			if expiredRisk {
				updated.State = models.CaseStateOpen
				updated.AcceptedUntilMs = nil
				reopenedIDs = append(reopenedIDs, c.ID)
				updatedIDs[c.ID] = true
			}
			updated.RouteInputsHash = emptyRouteHash
			updated.ActiveFindingCount = 0
			updated.UpdatedMs = nowMs
			updated.DeliveryState = nil
			updated.DeliveryStateJSON = ""
			upserts = append(upserts, updated)
			plannedByID[c.ID] = updated
		}
		// Deactivate findings without closing the case; verification or manual resolution closes it.
		caseFindings[c.ID] = []models.CaseFinding{}
	}
	return &hostCasePlan{
		existingActive:       existingActive,
		upserts:              upserts,
		caseFindings:         caseFindings,
		openedIDs:            openedIDs,
		reopenedIDs:          reopenedIDs,
		notifyOpenedIDs:      notifyOpenedIDs,
		updatedIDs:           updatedIDs,
		plannedByID:          plannedByID,
		openedPlans:          openedPlans,
		outboxItems:          outboxItems,
		retiredIDs:           retiredIDs,
		retiredList:          retiredList,
		expectedVersions:     expectedVersions,
		hadDeployedOrBlocked: hadDeployedOrBlocked,
	}, nil
}

func (r *Reconciler) applyHostCasePlan(ctx context.Context, workspaceID, hostID string, host *models.Host, state *models.HostCaseState, plan *hostCasePlan, now time.Time, nowMs int64) (*hostCaseApplyResult, error) {
	err := r.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:                workspaceID,
		HostID:                     hostID,
		ExpectedCaseGeneration:     state.CaseGeneration,
		ExpectedHostRevision:       host.Revision,
		ExpectedSnapshotID:         state.VerificationSnapshotID,
		NowMs:                      nowMs,
		UpsertCases:                plan.upserts,
		CaseFindings:               plan.caseFindings,
		RetireVerifiedCaseIDs:      plan.retiredList,
		ExpectedActiveCaseVersions: plan.expectedVersions,
		OutboxItems:                plan.outboxItems,
		ClearCasePending:           !plan.hadDeployedOrBlocked,
	})
	if err != nil {
		return nil, err
	}
	for caseID := range plan.retiredIDs {
		delete(plan.expectedVersions, caseID)
	}
	for _, c := range plan.upserts {
		if c.Version == 0 {
			plan.expectedVersions[c.ID] = 1
		} else {
			plan.expectedVersions[c.ID] = c.Version + 1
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
	for _, caseID := range plan.openedIDs {
		if r.metrics != nil {
			r.metrics.IncCaseTransition(string(models.CaseStateOpen))
		}
		opened, ok := activeByID[caseID]
		if !ok {
			opened = plan.plannedByID[caseID]
		}
		result.OpenedCases = append(result.OpenedCases, opened)
	}
	if r.metrics != nil {
		for range plan.reopenedIDs {
			r.metrics.IncCaseTransition(string(models.CaseStateOpen))
		}
	}
	for _, caseID := range plan.notifyOpenedIDs {
		openPlan, ok := plan.openedPlans[caseID]
		if !ok || len(openPlan.findings) == 0 || r.onCaseOpened == nil {
			continue
		}
		cbCase, ok := activeByID[caseID]
		if !ok {
			cbCase = plan.plannedByID[caseID]
		}
		cbCase.Severity = openPlan.severity
		r.onCaseOpened(ctx, workspaceID, *host, cbCase, openPlan.findings)
	}
	if len(plan.outboxItems) > 0 && r.onOutboxWake != nil {
		r.onOutboxWake()
	}
	for _, existing := range plan.existingActive {
		if !plan.updatedIDs[existing.ID] {
			continue
		}
		if loaded, ok := activeByID[existing.ID]; ok {
			result.UpdatedCases = append(result.UpdatedCases, loaded)
		} else if planned, ok := plan.plannedByID[existing.ID]; ok {
			result.UpdatedCases = append(result.UpdatedCases, planned)
		}
	}
	return &hostCaseApplyResult{
		result:               result,
		activeCases:          activeCases,
		expectedVersions:     plan.expectedVersions,
		hadDeployedOrBlocked: plan.hadDeployedOrBlocked,
	}, nil
}
