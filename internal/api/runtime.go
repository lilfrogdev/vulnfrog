package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxRuntimeBatchEvents      = 500
	maxRuntimeBodyBytes        = 1 << 20
	maxRuntimeFieldBytes       = 2048
	maxRuntimeShortBytes       = 128
	maxRuntimeRecentDetections = 25
)

func (s *Server) handleAgentRuntime(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Events []models.RuntimeEvent `json:"events"`
	}
	if err := readMaybeGzipJSON(w, r, &req, maxRuntimeBodyBytes, maxRuntimeBodyBytes); err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "runtime payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Events) > maxRuntimeBatchEvents {
		writeError(w, http.StatusBadRequest, "too many events in batch")
		return
	}

	ctx := r.Context()
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	defer func() {
		if unlockHost != nil {
			unlockHost()
		}
	}()
	now := s.currentTime()
	match, err := s.store.ValidateHostAgentToken(ctx, p.WorkspaceID, p.HostID, p.AgentTokenHash, now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrHostTokenUnauthorized), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusUnauthorized, "unauthorized")
		case errors.Is(err, store.ErrBusy):
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "database is busy")
		default:
			writeError(w, http.StatusInternalServerError, "unable to verify host token")
		}
		return
	}
	if s.hostTokenMatchExpired(match) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	host, err := s.store.GetHost(ctx, p.WorkspaceID, p.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load host")
		return
	}
	if len(req.Events) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"accepted": 0, "findings_created": 0})
		return
	}
	if s.logStore == nil {
		writeError(w, http.StatusServiceUnavailable, "log store unavailable")
		return
	}

	policy, err := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}
	if s.hostTokenMatchExpired(match) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var resumedPending *service.PendingBaselineCommit
	if s.ebpfBaselines != nil {
		resumedPending, err = s.ebpfBaselines.ResumePendingCommit(ctx, p.WorkspaceID, host.ID, now)
		if err != nil {
			if errors.Is(err, store.ErrBusy) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, "database is busy")
			} else {
				writeError(w, http.StatusInternalServerError, "unable to save runtime baselines")
			}
			return
		}
		if resumedPending != nil && s.behavioral != nil && len(resumedPending.Pending) > 0 {
			resumedTx := s.behavioral.BeginRuntimeBatch(p.WorkspaceID, host.ID, now)
			resumedTx.CommitAfterLogAppend(resumedPending.Pending)
		}
	}

	var baselineBatch *service.EBPFBaselineBatch
	if s.ebpfBaselines != nil {
		baselineBatch, err = s.ebpfBaselines.BeginHostBatch(ctx, p.WorkspaceID, host.ID)
		if err != nil {
			if errors.Is(err, store.ErrBusy) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, "database is busy")
			} else {
				writeError(w, http.StatusInternalServerError, "unable to load runtime baselines")
			}
			return
		}
	}

	// In-memory dedup/retry state does not survive Hub restarts; Parquet appends may partially commit on error.
	var tx *ebpf.BehavioralBatchTx
	if s.behavioral != nil {
		tx = s.behavioral.BeginRuntimeBatch(p.WorkspaceID, host.ID, now)
		defer tx.Rollback()
	}

	resumedIDs := map[string][]models.Finding{}
	if resumedPending != nil {
		for evtID, list := range resumedPending.Pending {
			cloned := make([]models.Finding, len(list))
			copy(cloned, list)
			resumedIDs[evtID] = cloned
		}
	}

	type preparedRuntimeEvent struct {
		evt  *models.RuntimeEvent
		meta runtimeEventMeta
	}
	prepared := make([]preparedRuntimeEvent, 0, len(req.Events))
	logEvents := make([]models.SecurityLogEvent, 0, len(req.Events))
	liveEvents := make([]models.RuntimeEvent, 0, len(req.Events))
	findingsToUpsert := make([]models.Finding, 0)
	replayedCustomFindings := make([]models.Finding, 0)
	replayedCustomEvents := 0
	freshPending := make(map[string][]models.Finding)
	allFindingEventIDs := make([]string, 0)
	acceptedCount := 0
	duplicateCount := 0
	for i := range req.Events {
		evt := &req.Events[i]
		evt.ID = ebpf.SanitizeRuntimeEventID(evt.ID)
		if evt.ID == "" {
			evt.ID = id.New("rte")
		}
		origTS := evt.Timestamp
		if evt.Timestamp.IsZero() {
			evt.Timestamp = now
		} else if evt.Timestamp.Before(now.Add(-7 * 24 * time.Hour)) {
			evt.Timestamp = now.Add(-7 * 24 * time.Hour)
		} else if evt.Timestamp.After(now.Add(5 * time.Minute)) {
			evt.Timestamp = now.Add(5 * time.Minute)
		}
		clamped := !origTS.IsZero() && !origTS.Equal(evt.Timestamp)
		historical := !origTS.IsZero() && origTS.Before(now.Add(-5*time.Minute))
		if resumedFindings, ok := resumedIDs[evt.ID]; ok {
			delete(resumedIDs, evt.ID)
			if tx != nil {
				tx.MarkBatchSeen(evt.ID)
			}
			acceptedCount++
			hadCustom := false
			for j := range resumedFindings {
				resumedFindings[j].LastSeenAt = now
				if strings.HasPrefix(resumedFindings[j].RuleID, "custom:") {
					replayedCustomFindings = append(replayedCustomFindings, resumedFindings[j])
					hadCustom = true
				}
			}
			if hadCustom {
				replayedCustomEvents++
			}
			findingsToUpsert = append(findingsToUpsert, resumedFindings...)
			freshPending[evt.ID] = resumedFindings
			if len(resumedFindings) > 0 {
				allFindingEventIDs = append(allFindingEventIDs, evt.ID)
			}
			continue
		}
		if tx != nil && tx.IsCommittedDuplicate(evt.ID) {
			duplicateCount++
			continue
		}
		if tx != nil {
			if pending, ok := tx.GetPendingFindings(evt.ID); ok {
				tx.MarkBatchSeen(evt.ID)
				acceptedCount++
				refreshed := make([]models.Finding, len(pending.Findings))
				copy(refreshed, pending.Findings)
				hadCustom := false
				for j := range refreshed {
					refreshed[j].LastSeenAt = now
					if strings.HasPrefix(refreshed[j].RuleID, "custom:") {
						replayedCustomFindings = append(replayedCustomFindings, refreshed[j])
						hadCustom = true
					}
				}
				if hadCustom {
					replayedCustomEvents++
				}
				findingsToUpsert = append(findingsToUpsert, refreshed...)
				allFindingEventIDs = append(allFindingEventIDs, evt.ID)
				continue
			}
			tx.MarkBatchSeen(evt.ID)
		}
		acceptedCount++

		evt.WorkspaceID = p.WorkspaceID
		evt.HostID = host.ID
		evt.Hostname = host.Hostname
		if evt.Kind == "" {
			evt.Kind = models.RuntimeKindExec
		}
		switch evt.Kind {
		case models.RuntimeKindExec, models.RuntimeKindNetConnect, models.RuntimeKindFileOpen, models.RuntimeKindPrivEsc, models.RuntimeKindNetBind:
		default:
			evt.Kind = models.RuntimeKindExec
		}
		if evt.SensorMode == "" {
			evt.SensorMode = models.RuntimeModeCoreEBPF
		}
		sanitizeRuntimePodEvent(evt)
		sanitizeRuntimeProvenance(evt)
		liveEvents = append(liveEvents, *evt)
		prepared = append(prepared, preparedRuntimeEvent{
			evt:  evt,
			meta: runtimeEventMeta{origTS: origTS, clamped: clamped, historical: historical},
		})
	}
	for leftoverID, leftoverFindings := range resumedIDs {
		freshPending[leftoverID] = leftoverFindings
	}

	var hostDNSResolvers []string
	for _, item := range prepared {
		if item.evt.Kind == models.RuntimeKindNetConnect && item.evt.DestPort == 53 && ebpf.IsPublicIP(item.evt.DestIP) {
			snap, snapErr := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID)
			if snapErr == nil && snap != nil {
				hostDNSResolvers = snap.Facts.Host.DNSResolvers
			}
			break
		}
	}
	evalCtx := ebpf.EvalContext{
		HostDNSResolvers:  hostDNSResolvers,
		RuntimeExceptions: policy.RuntimeExceptions,
		HostID:            host.ID,
		HostTags:          host.Tags,
		Now:               now,
	}
	if policy.AllowKnownProviderAgentsEnabled() {
		filtered := make([]models.RuntimeEvent, 0, len(liveEvents))
		for i := range liveEvents {
			evt := liveEvents[i]
			if _, _, isCanary := ebpf.EvaluateCanaryAccess(&evt, policy.CanaryPaths); !isCanary {
				if _, ok := ebpf.MatchKnownProviderAgent(&evt); ok {
					continue
				}
			}
			filtered = append(filtered, evt)
		}
		liveEvents = filtered
	}

	// Evaluate live custom rules before baseline learning so critical custom matches poison profiles.
	liveFindings, liveByEvent, liveBatchRes := s.evaluateLiveRuntimeEvents(ctx, p.WorkspaceID, *host, liveEvents, policy, now)
	liveCriticalByEvent := map[string][]ebpf.DetectionMatch{}
	for _, m := range liveBatchRes.Matches {
		evtID := ebpf.SanitizeRuntimeEventID(m.EventID)
		if evtID == "" {
			continue
		}
		ruleID := canonicalCustomRuleID(m.RuleID)
		if !ebpf.IsNonSuppressibleRule(ruleID, m.Severity) {
			continue
		}
		liveCriticalByEvent[evtID] = append(liveCriticalByEvent[evtID], ebpf.DetectionMatch{
			RuleID:   ruleID,
			Title:    m.Title,
			Severity: m.Severity,
		})
	}

	for _, item := range prepared {
		evt := item.evt
		meta := item.meta
		canaryMatch, matchedCanary, isCanary := ebpf.EvaluateCanaryAccess(evt, policy.CanaryPaths)
		if !isCanary && policy.AllowKnownProviderAgentsEnabled() {
			if providerAgent, ok := ebpf.MatchKnownProviderAgent(evt); ok {
				evt.RuleID = ""
				evt.RuleTitle = ""
				evt.MITRETechnique = ""
				evt.Severity = models.SeverityInfo
				ebpf.RedactRuntimeEvent(evt)
				truncateRuntimeEventFields(evt)
				logEvt := ebpf.EventToLogEvent(*evt)
				if logEvt.Fields == nil {
					logEvt.Fields = map[string]string{}
				}
				logEvt.Fields["provider_agent"] = providerAgent
				logEvents = append(logEvents, logEvt)
				freshPending[evt.ID] = nil
				continue
			}
		}
		var match ebpf.DetectionMatch
		var matchedEx *models.RuntimeException
		var matched bool
		if isCanary {
			match, matched = canaryMatch, true
		} else {
			match, matchedEx, matched = ebpf.EvaluateEventWithContextDetailed(evt, policy.RuntimeAllowlist, evalCtx)
		}
		if !matched {
			evt.RuleID = ""
			evt.RuleTitle = ""
			evt.MITRETechnique = ""
			evt.Severity = models.SeverityInfo
		}
		var behavioralAlerts []ebpf.BehavioralAlert
		if tx != nil {
			behavioralEvt := *evt
			if !meta.origTS.IsZero() {
				behavioralEvt.Timestamp = meta.origTS
			}
			behavioralAlerts = tx.ObserveRuntimeWithContext(behavioralEvt, policy.RuntimeAllowlist, policy.CanaryPaths, now, evalCtx)
			if len(behavioralAlerts) > 0 {
				kept := behavioralAlerts[:0]
				for j := range behavioralAlerts {
					if ex, ok := ebpf.MatchRuntimeException(&behavioralAlerts[j].Event, behavioralAlerts[j].Match.RuleID, host.ID, host.Tags, policy.RuntimeExceptions, now); ok && ex != nil {
						continue
					}
					kept = append(kept, behavioralAlerts[j])
				}
				behavioralAlerts = kept
			}
		}
		var baselineRes ebpf.BaselineEvalResult
		if baselineBatch != nil && !meta.historical {
			customCritical := liveCriticalByEvent[evt.ID]
			allMatches := make([]ebpf.DetectionMatch, 0, len(behavioralAlerts)+len(customCritical)+1)
			if matched {
				allMatches = append(allMatches, match)
			}
			for j := range behavioralAlerts {
				allMatches = append(allMatches, behavioralAlerts[j].Match)
			}
			allMatches = append(allMatches, customCritical...)
			baselineRes = baselineBatch.EvaluateEvent(evt, allMatches, now)
			if baselineRes.SuppressedPrimary {
				matched = false
				match = ebpf.DetectionMatch{}
				evt.RuleID = ""
				evt.RuleTitle = ""
				evt.MITRETechnique = ""
				evt.Severity = models.SeverityInfo
			}
			if len(baselineRes.SuppressedRuleIDs) > 0 {
				behavioralAlerts = filterSuppressedBehavioralAlerts(behavioralAlerts, baselineRes.SuppressedRuleIDs)
			}
		}
		// Evaluate on the raw event, then scrub and bound everything before persistence or alerting.
		ebpf.RedactRuntimeEvent(evt)
		for j := range behavioralAlerts {
			sanitizeRuntimePodEvent(&behavioralAlerts[j].Event)
			ebpf.RedactRuntimeEvent(&behavioralAlerts[j].Event)
			scrubEvidenceSecrets(behavioralAlerts[j].Evidence)
			boundRuntimeEvidence(behavioralAlerts[j].Evidence)
			truncateRuntimeEventFields(&behavioralAlerts[j].Event)
		}
		truncateRuntimeEventFields(evt)

		logEvt := ebpf.EventToLogEvent(*evt)
		if !matched && matchedEx != nil {
			if logEvt.Fields == nil {
				logEvt.Fields = map[string]string{}
			}
			logEvt.Fields["runtime_exception_id"] = matchedEx.ID
		}
		logEvents = append(logEvents, logEvt)
		evtFindings := make([]models.Finding, 0)
		if matched && models.SeverityRank(match.Severity) >= models.SeverityRank(models.SeverityHigh) {
			finding := runtimeFindingWithMeta(p.WorkspaceID, *host, *evt, match, now, meta)
			if isCanary && matchedCanary != "" {
				finding.Evidence["canary_path"] = truncateRuntimeField(matchedCanary)
			}
			evtFindings = append(evtFindings, finding)
		}

		for _, alert := range behavioralAlerts {
			alert.Event = behavioralAlertEvent(alert.Event, p.WorkspaceID, *host, now)
			logEvents = append(logEvents, ebpf.EventToLogEvent(alert.Event))
			evtFindings = append(evtFindings, runtimeBehavioralFindingWithMeta(p.WorkspaceID, *host, alert, now, meta))
		}
		if baselineRes.Deviation != nil {
			evtFindings = append(evtFindings, runtimeBaselineDeviationFinding(p.WorkspaceID, *host, *evt, baselineRes, now, meta))
			deviationEvent := runtimeBaselineDeviationEvent(p.WorkspaceID, *host, evt.ID, *evt, baselineRes)
			logEvents = append(logEvents, ebpf.EventToLogEvent(deviationEvent))
		}
		findingsToUpsert = append(findingsToUpsert, evtFindings...)
		freshPending[evt.ID] = evtFindings
		if len(evtFindings) > 0 {
			allFindingEventIDs = append(allFindingEventIDs, evt.ID)
		}
	}

	if len(liveFindings) > 0 {
		findingsToUpsert = append(findingsToUpsert, liveFindings...)
		for evtID, extra := range liveByEvent {
			hadPrior := len(freshPending[evtID]) > 0
			freshPending[evtID] = append(freshPending[evtID], extra...)
			if !hadPrior {
				allFindingEventIDs = append(allFindingEventIDs, evtID)
			}
		}
	}
	findingsToUpsert = mergeCustomLiveFindings(findingsToUpsert)
	liveAudit := buildMergedLiveRuntimeAuditSummary(liveBatchRes, replayedCustomFindings, replayedCustomEvents)

	if len(logEvents) > 0 {
		if err := s.logStore.Append(ctx, p.WorkspaceID, logEvents); err != nil {
			if tx != nil {
				tx.Rollback()
			}
			writeError(w, http.StatusInternalServerError, "unable to store runtime events")
			return
		}
	}
	if baselineBatch != nil {
		if err := baselineBatch.Commit(ctx); err != nil && !errors.Is(err, store.ErrEBPFBaselineCapacity) {
			s.ebpfBaselines.SavePendingCommit(p.WorkspaceID, host.ID, baselineBatch, freshPending, now)
			if tx != nil {
				tx.Rollback()
			}
			if errors.Is(err, store.ErrBusy) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, "database is busy")
			} else {
				writeError(w, http.StatusInternalServerError, "unable to save runtime baselines")
			}
			return
		}
	}
	if tx != nil && len(freshPending) > 0 {
		tx.CommitAfterLogAppend(freshPending)
	}

	var persisted []models.Finding
	if len(findingsToUpsert) > 0 {
		persisted, err = s.store.UpsertFindings(ctx, p.WorkspaceID, host.ID, findingsToUpsert, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to save findings")
			return
		}
	}
	if tx != nil && len(allFindingEventIDs) > 0 {
		tx.CommitFindingsPersisted(allFindingEventIDs)
	}
	unlockHost()
	unlockHost = nil
	if len(findingsToUpsert) > 0 {
		s.afterFindingsPersisted(ctx, p.WorkspaceID, host, persisted, true)
	}
	if liveAudit != nil {
		s.recordLiveDetectionAudit(ctx, p.WorkspaceID, p, host.ID, liveAudit)
	}

	resp := map[string]any{
		"accepted":         acceptedCount,
		"findings_created": len(findingsToUpsert),
	}
	if duplicateCount > 0 {
		resp["duplicates"] = duplicateCount
	}
	writeJSON(w, http.StatusOK, resp)
}

type runtimeEventMeta struct {
	origTS     time.Time
	clamped    bool
	historical bool
}

func runtimeFinding(workspaceID string, host models.Host, evt models.RuntimeEvent, match ebpf.DetectionMatch, now time.Time) models.Finding {
	return runtimeFindingWithMeta(workspaceID, host, evt, match, now, runtimeEventMeta{
		origTS:     evt.Timestamp,
		historical: !evt.Timestamp.IsZero() && evt.Timestamp.Before(now.Add(-5*time.Minute)),
	})
}

func runtimeFindingWithMeta(workspaceID string, host models.Host, evt models.RuntimeEvent, match ebpf.DetectionMatch, now time.Time, meta runtimeEventMeta) models.Finding {
	comm := evt.Comm
	if comm == "" {
		comm = evt.Exe
	}
	if comm == "" {
		comm = "unknown process"
	}
	description := fmt.Sprintf("%s The process %s (pid=%d, uid=%d)", match.Description, comm, evt.PID, evt.UID)
	if evt.Args != "" {
		description += fmt.Sprintf(" ran with arguments %q", evt.Args)
	}
	if evt.FilePath != "" {
		if match.RuleID == ebpf.RulePreloadPersistence {
			description += fmt.Sprintf(" and attempted to open %s for writing", evt.FilePath)
		} else {
			description += fmt.Sprintf(" and accessed %s", evt.FilePath)
		}
	}
	if evt.DestIP != "" {
		if evt.Kind == models.RuntimeKindNetBind {
			description += fmt.Sprintf(" and attempted to bind %s:%d", evt.DestIP, evt.DestPort)
		} else {
			description += fmt.Sprintf(" and connected to %s:%d", evt.DestIP, evt.DestPort)
		}
	}
	description += "."

	finding := models.Finding{
		ID:          id.New("fnd"),
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		SnapshotID:  host.LatestSnapshotID,
		Fingerprint: analyzer.Fingerprint(host.ID, match.RuleID, runtimeFingerprintTargetForRule(match.RuleID, evt)),
		RuleID:      match.RuleID,
		Category:    models.CategoryRuntime,
		Severity:    match.Severity,
		Status:      models.FindingStatusOpen,
		Title:       match.Title,
		Description: description,
		Evidence:    runtimeEvidenceWithMeta(evt, match, meta),
		Remediation: match.Remediation,
		Controls:    analyzer.ControlsForRule(match.RuleID, string(models.CategoryRuntime)),
		Service:     evt.Comm,
		Port:        int(evt.DestPort),
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	boundRuntimeEvidence(finding.Evidence)
	return finding
}

func deterministicSyntheticID(workspaceID, hostID, sourceEventID, ruleID string) string {
	sum := sha256.Sum256([]byte(workspaceID + "\x00" + hostID + "\x00" + sourceEventID + "\x00" + ruleID))
	return "rte_" + hex.EncodeToString(sum[:12])
}

func behavioralAlertEvent(evt models.RuntimeEvent, workspaceID string, host models.Host, now time.Time) models.RuntimeEvent {
	if evt.ID != "" {
		evt.ID = deterministicSyntheticID(workspaceID, host.ID, evt.ID, evt.RuleID)
	} else {
		evt.ID = id.New("rte")
	}
	evt.WorkspaceID = workspaceID
	evt.HostID = host.ID
	evt.Hostname = host.Hostname
	if evt.Timestamp.IsZero() {
		evt.Timestamp = now
	}
	return evt
}

// scrubEvidenceSecrets recursively scrubs secret-like strings from behavioral evidence.
func scrubEvidenceSecrets(evidence map[string]any) {
	for key, value := range evidence {
		evidence[key] = scrubEvidenceValue(value)
	}
}

func boundRuntimeEvidence(evidence map[string]any) {
	for key, value := range evidence {
		evidence[key] = boundRuntimeEvidenceValue(value)
	}
}

func boundRuntimeEvidenceValue(value any) any {
	switch typed := value.(type) {
	case string:
		return truncateRuntimeField(typed)
	case []string:
		out := make([]string, len(typed))
		for i, item := range typed {
			out[i] = truncateRuntimeField(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = boundRuntimeEvidenceValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for k, v := range typed {
			out[k] = truncateRuntimeField(v)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			out[k] = boundRuntimeEvidenceValue(v)
		}
		return out
	default:
		return value
	}
}

func scrubEvidenceValue(value any) any {
	switch typed := value.(type) {
	case string:
		return secret.ScrubSecrets(typed)
	case []string:
		out := make([]string, len(typed))
		for i, item := range typed {
			out[i] = secret.ScrubSecrets(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = scrubEvidenceValue(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for k, v := range typed {
			out[k] = secret.ScrubSecrets(v)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			out[k] = scrubEvidenceValue(v)
		}
		return out
	default:
		return value
	}
}

// runtimeBehavioralFinding keeps one stable fingerprint per host, rule, and target.
func runtimeBehavioralFinding(workspaceID string, host models.Host, alert ebpf.BehavioralAlert, now time.Time) models.Finding {
	return runtimeBehavioralFindingWithMeta(workspaceID, host, alert, now, runtimeEventMeta{
		origTS:     alert.Event.Timestamp,
		historical: !alert.Event.Timestamp.IsZero() && alert.Event.Timestamp.Before(now.Add(-5*time.Minute)),
	})
}

func runtimeBehavioralFindingWithMeta(workspaceID string, host models.Host, alert ebpf.BehavioralAlert, now time.Time, meta runtimeEventMeta) models.Finding {
	evt := alert.Event
	finding := runtimeFindingWithMeta(workspaceID, host, evt, alert.Match, now, meta)
	target := runtimeFingerprintTarget(evt)
	switch alert.Match.RuleID {
	case ebpf.RuleAgenticReconBurst, ebpf.RuleAgenticExploitLoop:
		target = fmt.Sprintf("uid:%d", evt.UID)
	case ebpf.RuleAgenticAttackChain:
		target = "chain"
	case ebpf.RuleCanaryAccess:
		if evt.FilePath != "" {
			target = evt.FilePath
		}
	}
	finding.Fingerprint = analyzer.Fingerprint(host.ID, alert.Match.RuleID, target)
	if finding.Evidence == nil {
		finding.Evidence = map[string]any{}
	}
	for key, value := range alert.Evidence {
		finding.Evidence[key] = value
	}
	boundRuntimeEvidence(finding.Evidence)
	return finding
}

func runtimeEvidence(evt models.RuntimeEvent, match ebpf.DetectionMatch) map[string]any {
	return runtimeEvidenceWithMeta(evt, match, runtimeEventMeta{origTS: evt.Timestamp})
}

func runtimeEvidenceWithMeta(evt models.RuntimeEvent, match ebpf.DetectionMatch, meta runtimeEventMeta) map[string]any {
	evidence := map[string]any{
		"rule_id":         match.RuleID,
		"mitre_technique": match.MITRETechnique,
		"kind":            evt.Kind,
		"uid":             evt.UID,
		"sensor_mode":     evt.SensorMode,
	}
	if evt.PID != 0 {
		evidence["pid"] = evt.PID
	}
	if evt.PPID != 0 {
		evidence["ppid"] = evt.PPID
	}
	if evt.Comm != "" {
		evidence["comm"] = evt.Comm
	}
	if evt.Exe != "" {
		evidence["exe"] = evt.Exe
	}
	if evt.Args != "" {
		evidence["args"] = evt.Args
	}
	if evt.ContainerID != "" {
		evidence["container_id"] = evt.ContainerID
	}
	if evt.CgroupUnit != "" {
		evidence["cgroup_unit"] = evt.CgroupUnit
	}
	if evt.ParentComm != "" {
		evidence["parent_comm"] = evt.ParentComm
	}
	if evt.ParentExe != "" {
		evidence["parent_exe"] = evt.ParentExe
	}
	if len(evt.AncestorExes) > 0 {
		evidence["ancestor_exes"] = evt.AncestorExes
	}
	if evt.DestIP != "" {
		evidence["dest_ip"] = evt.DestIP
	}
	if evt.DestPort != 0 {
		evidence["dest_port"] = int(evt.DestPort)
	}
	if evt.FilePath != "" {
		evidence["file_path"] = evt.FilePath
	}
	if evt.PodName != "" {
		evidence["pod_name"] = evt.PodName
	}
	if evt.PodNamespace != "" {
		evidence["pod_namespace"] = evt.PodNamespace
	}
	if evt.ContainerName != "" {
		evidence["container_name"] = evt.ContainerName
	}
	if evt.ImageDigest != "" {
		evidence["image_digest"] = evt.ImageDigest
	}
	if evt.ExeDeleted {
		evidence["exe_deleted"] = true
	}
	if evt.OpenFlags != 0 {
		evidence["open_flags"] = evt.OpenFlags
	}
	if !meta.origTS.IsZero() {
		evidence["event_timestamp"] = meta.origTS.UTC().Format(time.RFC3339Nano)
	}
	if meta.clamped {
		evidence["timestamp_clamped"] = true
	}
	if meta.historical {
		evidence["historical"] = true
	}
	return evidence
}

func sanitizeRuntimePodEvent(evt *models.RuntimeEvent) {
	if evt == nil {
		return
	}
	evt.PodName = truncateRuntimePodField(evt.PodName, ebpf.MaxPodNameBytes)
	evt.PodNamespace = truncateRuntimePodField(evt.PodNamespace, ebpf.MaxPodNamespaceBytes)
	evt.ContainerName = truncateRuntimePodField(evt.ContainerName, ebpf.MaxContainerNameBytes)
	evt.ImageDigest = truncateRuntimePodField(evt.ImageDigest, ebpf.MaxImageDigestBytes)
}

func sanitizeRuntimeProvenance(evt *models.RuntimeEvent) {
	if evt == nil {
		return
	}
	evt.CgroupUnit = truncateRuntimePodField(evt.CgroupUnit, maxRuntimeShortBytes)
	evt.ParentComm = truncateRuntimePodField(evt.ParentComm, maxRuntimeShortBytes)
	evt.ParentExe = truncateRuntimePodField(evt.ParentExe, maxRuntimeFieldBytes)
	if len(evt.AncestorExes) == 0 {
		evt.AncestorExes = nil
		return
	}
	ancestors := make([]string, 0, min(len(evt.AncestorExes), 4))
	for _, raw := range evt.AncestorExes {
		if len(ancestors) == 4 {
			break
		}
		cleaned := truncateRuntimePodField(raw, maxRuntimeFieldBytes)
		if cleaned != "" {
			ancestors = append(ancestors, cleaned)
		}
	}
	if len(ancestors) == 0 {
		evt.AncestorExes = nil
		return
	}
	evt.AncestorExes = ancestors
}

func truncateRuntimePodField(value string, limit int) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if c := value[i]; c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return truncateRuntimeBytes(b.String(), limit)
}

func runtimeFingerprintTargetForRule(ruleID string, evt models.RuntimeEvent) string {
	if ruleID == ebpf.RuleMemfdExec {
		return ebpf.NormalizeMemfdExecFingerprintTarget(evt)
	}
	return runtimeFingerprintTarget(evt)
}

func runtimeFingerprintTarget(evt models.RuntimeEvent) string {
	if evt.FilePath != "" {
		return evt.FilePath
	}
	if evt.DestIP != "" {
		return evt.DestIP + ":" + strconv.FormatUint(uint64(evt.DestPort), 10)
	}
	if evt.Comm != "" {
		return evt.Comm
	}
	return evt.Kind
}

func truncateRuntimeField(value string) string {
	return truncateRuntimeBytes(value, maxRuntimeFieldBytes)
}

func truncateRuntimeEventFields(evt *models.RuntimeEvent) {
	if evt == nil {
		return
	}
	evt.Args = truncateRuntimeField(evt.Args)
	evt.Exe = truncateRuntimeField(evt.Exe)
	evt.FilePath = truncateRuntimeField(evt.FilePath)
	evt.Comm = truncateRuntimeBytes(evt.Comm, maxRuntimeShortBytes)
	evt.ContainerID = truncateRuntimeBytes(evt.ContainerID, maxRuntimeShortBytes)
	evt.DestIP = truncateRuntimeBytes(evt.DestIP, maxRuntimeShortBytes)
	evt.SensorMode = truncateRuntimeBytes(evt.SensorMode, maxRuntimeShortBytes)
	sanitizeRuntimeProvenance(evt)
}

func truncateRuntimeBytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := value[:limit]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.Clone(cut)
}

func sortRuntimeEventsNewest(events []models.RuntimeEvent) {
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].ID > events[j].ID
		}
		return events[i].Timestamp.After(events[j].Timestamp)
	})
}

func (s *Server) handleRuntimeSummary(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	hostFilter := strings.TrimSpace(r.URL.Query().Get("host_id"))

	hosts, err := s.store.ListHosts(ctx, p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list hosts")
		return
	}
	findings, err := s.store.ListFindings(ctx, p.WorkspaceID, store.FindingFilter{
		HostID:   hostFilter,
		Category: models.CategoryRuntime,
		Status:   models.FindingStatusOpen,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list findings")
		return
	}
	openByHost := make(map[string]int, len(findings))
	for _, finding := range findings {
		openByHost[finding.HostID]++
	}

	resp := models.RuntimeSummaryResponse{
		MITREBreakdown:   []models.RuntimeMITRECount{},
		Hosts:            []models.RuntimeHostSensorSummary{},
		RecentDetections: []models.RuntimeEvent{},
	}
	hosts = filterHostsByID(hosts, hostFilter)
	snapshots, err := s.latestSnapshotProjections(ctx, p.WorkspaceID, hosts, store.SnapshotProjectionRuntime)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load snapshots")
		return
	}
	for _, host := range hosts {
		snap := snapshots[host.ID]
		sensor := models.RuntimeSensorStatus{
			Enabled:        false,
			Active:         false,
			Mode:           models.RuntimeModeDisabled,
			KernelVersion:  host.Kernel,
			ProbesAttached: []string{},
		}
		if snap != nil && snap.Facts.RuntimeSensor != nil {
			sensor = *snap.Facts.RuntimeSensor
			sensor.ProbesAttached = append([]string{}, snap.Facts.RuntimeSensor.ProbesAttached...)
		}
		if sensor.ProbesAttached == nil {
			sensor.ProbesAttached = []string{}
		}
		if sensor.Active && host.Status != models.HostStatusOffline {
			resp.ActiveSensors++
		}
		resp.Hosts = append(resp.Hosts, models.RuntimeHostSensorSummary{
			HostID:         host.ID,
			Hostname:       host.Hostname,
			HostStatus:     host.Status,
			OS:             host.OS,
			Kernel:         host.Kernel,
			Sensor:         sensor,
			OpenDetections: openByHost[host.ID],
		})
	}
	resp.TotalHosts = len(resp.Hosts)
	sort.SliceStable(resp.Hosts, func(i, j int) bool {
		if resp.Hosts[i].Sensor.Active != resp.Hosts[j].Sensor.Active {
			return resp.Hosts[i].Sensor.Active
		}
		return resp.Hosts[i].Hostname < resp.Hosts[j].Hostname
	})

	if s.logStore != nil {
		res, err := s.logStore.Query(ctx, p.WorkspaceID, models.LogQuery{
			HostID: hostFilter,
			Source: "ebpf",
			Limit:  500,
		})
		if err != nil {
			log.Printf("api: query runtime summary events: %v", err)
			res = models.LogQueryResult{Partial: true, Warnings: []string{"unable to query runtime events"}}
		}
		resp.Truncated = res.Truncated
		resp.Partial = res.Partial
		resp.Warnings = append([]string(nil), res.Warnings...)
		if resp.Truncated && len(resp.Warnings) == 0 {
			resp.Warnings = append(resp.Warnings, "runtime summary reflects the newest 500 events")
		}
		resp.TotalEvents = res.Total
		type mitreKey struct {
			technique string
			ruleID    string
		}
		breakdown := make(map[mitreKey]*models.RuntimeMITRECount)
		matchedRecent := make([]models.RuntimeEvent, 0, maxRuntimeRecentDetections)
		otherRecent := make([]models.RuntimeEvent, 0, 32)
		for _, logEvent := range res.Events {
			evt := ebpf.LogEventToRuntimeEvent(logEvent)
			if evt.RuleID != "" {
				switch evt.Severity {
				case models.SeverityCritical:
					resp.SeverityCounts.Critical++
				case models.SeverityHigh:
					resp.SeverityCounts.High++
				case models.SeverityMedium:
					resp.SeverityCounts.Medium++
				case models.SeverityLow:
					resp.SeverityCounts.Low++
				case models.SeverityInfo:
					resp.SeverityCounts.Info++
				}
				matchedRecent = append(matchedRecent, evt)
			} else {
				otherRecent = append(otherRecent, evt)
			}
			if evt.MITRETechnique == "" && evt.RuleID == "" {
				continue
			}
			key := mitreKey{technique: evt.MITRETechnique, ruleID: evt.RuleID}
			entry, ok := breakdown[key]
			if !ok {
				entry = &models.RuntimeMITRECount{
					Technique: evt.MITRETechnique,
					RuleID:    evt.RuleID,
					RuleTitle: evt.RuleTitle,
					Severity:  evt.Severity,
				}
				breakdown[key] = entry
			}
			entry.Count++
		}
		for _, entry := range breakdown {
			resp.MITREBreakdown = append(resp.MITREBreakdown, *entry)
		}
		sort.SliceStable(resp.MITREBreakdown, func(i, j int) bool {
			left, right := resp.MITREBreakdown[i], resp.MITREBreakdown[j]
			if left.Count != right.Count {
				return left.Count > right.Count
			}
			if models.SeverityRank(left.Severity) != models.SeverityRank(right.Severity) {
				return models.SeverityRank(left.Severity) > models.SeverityRank(right.Severity)
			}
			return left.Technique < right.Technique
		})

		sortRuntimeEventsNewest(matchedRecent)
		sortRuntimeEventsNewest(otherRecent)
		recent := matchedRecent
		if len(recent) == 0 {
			recent = otherRecent
		}
		if len(recent) > maxRuntimeRecentDetections {
			recent = recent[:maxRuntimeRecentDetections]
		}
		resp.RecentDetections = recent
	}

	resp.LogDriver = s.logDriver()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRuntimeEvents(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	q := models.LogQuery{
		Cursor:   query.Get("cursor"),
		HostID:   strings.TrimSpace(query.Get("host_id")),
		Source:   "ebpf",
		Category: strings.TrimSpace(query.Get("kind")),
		Severity: models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))),
		Query:    strings.TrimSpace(query.Get("q")),
	}
	ruleID := strings.TrimSpace(query.Get("rule_id"))
	if raw := strings.TrimSpace(query.Get("since")); raw != "" {
		since, err := parseLogSince(raw, time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid since")
			return
		}
		q.Since = since
	}
	limit := 200
	if raw := strings.TrimSpace(query.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 2000 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	q.Limit = limit
	if ruleID != "" {
		q.Limit = 2000
		if q.Query == "" {
			q.Query = ruleID
		}
	}

	if s.logStore == nil {
		writeJSON(w, http.StatusOK, models.RuntimeEventsResponse{
			Events: []models.RuntimeEvent{},
			Total:  0,
			Stats:  models.LogStoreStats{Driver: "none"},
		})
		return
	}

	res, err := s.logStore.Query(r.Context(), p.WorkspaceID, q)
	if errors.Is(err, logstore.ErrInvalidCursor) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to query runtime events")
		return
	}
	events := make([]models.RuntimeEvent, 0, len(res.Events))
	for _, logEvent := range res.Events {
		evt := ebpf.LogEventToRuntimeEvent(logEvent)
		if ruleID != "" && !strings.EqualFold(evt.RuleID, ruleID) {
			continue
		}
		events = append(events, evt)
	}
	matched := len(events)
	if matched > limit {
		events = events[:limit]
	}
	resp := models.RuntimeEventsResponse{
		Events:        events,
		Total:         res.Total,
		MatchedCount:  res.MatchedCount,
		ReturnedCount: len(events),
		ScannedCount:  res.ScannedCount,
		Partial:       res.Partial,
		Truncated:     res.Truncated,
		Warnings:      res.Warnings,
		NextCursor:    res.NextCursor,
		Stats:         res.Stats,
	}
	if ruleID != "" {
		resp.Total = matched
		resp.MatchedCount = matched
		resp.Truncated = resp.Truncated || matched > limit
		if !resp.Truncated {
			resp.NextCursor = ""
		} else if len(events) > 0 {
			last := events[len(events)-1]
			resp.NextCursor = logstore.EncodeCursor(last.Timestamp, last.ID)
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
