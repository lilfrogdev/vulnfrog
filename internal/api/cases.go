package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

const caseActionBodyLimit = 16 << 10

func (s *Server) registerCaseRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/cases", s.withPerm(models.PermFindingsRead, s.handleListCases))
	mux.HandleFunc("GET /api/v1/cases/{id}", s.withPerm(models.PermFindingsRead, s.handleGetCase))
	mux.HandleFunc("POST /api/v1/cases/{id}/acknowledge", s.withPerm(models.PermFindingsSuppress, s.handleAcknowledgeCase))
	mux.HandleFunc("POST /api/v1/cases/{id}/resolve", s.withPerm(models.PermFindingsSuppress, s.handleResolveCase))
	mux.HandleFunc("POST /api/v1/cases/{id}/accept-risk", s.withPerm(models.PermFindingsSuppress, s.handleAcceptCaseRisk))
	mux.HandleFunc("POST /api/v1/cases/{id}/changes", s.withPerm(models.PermCasesLinkChange, s.handleLinkCaseChange))
	mux.HandleFunc("GET /api/v1/cases/{id}/proofs", s.withPerm(models.PermComplianceExport, s.handleListCaseProofs))
	mux.HandleFunc("GET /api/v1/maintenance-windows", s.withPerm(models.PermAlertsRead, s.handleListMaintenanceWindows))
	mux.HandleFunc("POST /api/v1/maintenance-windows", s.withPerm(models.PermAlertsWrite, s.handleCreateMaintenanceWindow))
	mux.HandleFunc("DELETE /api/v1/maintenance-windows/{id}", s.withPerm(models.PermAlertsWrite, s.handleDeleteMaintenanceWindow))
}

func decodeStrictBoundedJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return io.EOF
	}
	if bytes.TrimSpace(raw)[0] != '{' {
		return errors.New("request body must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing json data")
	}
	return nil
}

func principalActor(p *auth.Principal) string {
	if p == nil {
		return "system"
	}
	for _, v := range []string{p.Email, p.Name, p.ID, p.UserID} {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return "system"
}

func principalActorRef(p *auth.Principal) (string, string) {
	if p == nil {
		return "system", ""
	}
	actorID := strings.TrimSpace(p.ID)
	if actorID == "" {
		actorID = strings.TrimSpace(p.UserID)
	}
	if actorID == "" {
		actorID = strings.TrimSpace(p.Email)
	}
	return string(p.Kind), actorID
}

func validateBoundedReason(name, value string, maxRunes int) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", errors.New(name + " is required")
	}
	if utf8.RuneCountInString(trimmed) > maxRunes {
		return "", errors.New(name + " is too long")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", errors.New(name + " contains control characters")
		}
	}
	return trimmed, nil
}

func validateBoundedRef(name, value string, maxRunes int) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", errors.New(name + " is required")
	}
	if utf8.RuneCountInString(trimmed) > maxRunes {
		return "", errors.New(name + " is too long")
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", errors.New(name + " contains control characters")
		}
	}
	return trimmed, nil
}

func projectedCaseFindings(proj cases.ProjectedCase) []models.Finding {
	out := make([]models.Finding, 0, len(proj.VisibleActive)+len(proj.VisibleHistorical))
	out = append(out, proj.VisibleActive...)
	out = append(out, proj.VisibleHistorical...)
	return out
}

func writeCaseLifecycleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "case not found")
	case errors.Is(err, store.ErrStaleCaseVersion), errors.Is(err, store.ErrInvalidTransition),
		errors.Is(err, store.ErrCaseDetached), errors.Is(err, store.ErrIdempotencyConflict),
		errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "case state conflict")
	case errors.Is(err, store.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden")
	default:
		writeError(w, http.StatusInternalServerError, "unable to update case")
	}
}

func (s *Server) handleListCases(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	limit, ok := parseLimitParam(r, 50, 100)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	filter := store.CaseFilter{
		HostID: strings.TrimSpace(query.Get("host_id")),
		Kind:   models.CaseKind(strings.ToLower(strings.TrimSpace(query.Get("kind")))),
		Cursor: strings.TrimSpace(query.Get("cursor")),
	}
	if raw := strings.ToLower(strings.TrimSpace(query.Get("state"))); raw != "" {
		state := models.CaseState(raw)
		if !models.ValidCaseState(state) {
			writeError(w, http.StatusBadRequest, "invalid case state")
			return
		}
		filter.State = state
	}
	if filter.Kind != "" && !models.ValidCaseKind(filter.Kind) {
		writeError(w, http.StatusBadRequest, "invalid case kind")
		return
	}
	var severityFilter models.Severity
	if raw := models.Severity(strings.ToLower(strings.TrimSpace(query.Get("severity")))); raw != "" {
		if !validSeverity(raw) {
			writeError(w, http.StatusBadRequest, "invalid severity")
			return
		}
		severityFilter = raw
	}

	ctx := r.Context()
	const minCaseListBatchLimit = 32
	out := make([]models.Case, 0, limit)
	nextCursor := ""
	cursor := filter.Cursor
	for len(out) <= limit {
		batchLimit := limit + 1 - len(out)
		if batchLimit < minCaseListBatchLimit {
			batchLimit = minCaseListBatchLimit
		}
		if batchLimit > 100 {
			batchLimit = 100
		}
		batchFilter := filter
		batchFilter.Cursor = cursor
		batchFilter.Limit = batchLimit
		batch, err := s.store.ListCases(ctx, p.WorkspaceID, batchFilter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list cases")
			return
		}
		if len(batch) == 0 {
			break
		}
		projected, err := cases.ProjectCasesForPrincipal(ctx, s.store, p, batch)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list cases")
			return
		}
		for _, proj := range projected {
			if !proj.Visible {
				continue
			}
			if severityFilter != "" && proj.Case.Severity != severityFilter {
				continue
			}
			out = append(out, proj.Case)
			if len(out) == limit+1 {
				break
			}
		}
		cursor = batch[len(batch)-1].ID
		if len(out) == limit+1 || len(batch) < batchLimit {
			break
		}
	}
	if len(out) > limit {
		out = out[:limit]
		nextCursor = out[len(out)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cases":       nonNil(out),
		"next_cursor": nextCursor,
	})
}

func (s *Server) handleGetCase(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	caseProj, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	c := caseProj.Case
	visibleFindings := projectedCaseFindings(caseProj)
	changes, err := s.store.ListCaseChanges(ctx, p.WorkspaceID, c.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case changes")
		return
	}
	changes, _ = cases.FilterChangesForPrincipal(changes, caseProj.VisibleFindingIDs, caseProj.AllMembersVisible)
	resp := map[string]any{
		"case":     c,
		"findings": nonNil(visibleFindings),
		"changes":  nonNil(changes),
	}
	proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, c.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case proofs")
		return
	}
	authorizedProofs, err := cases.AuthorizedProofs(ctx, s.store, p, proofs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case proofs")
		return
	}
	if p.HasPermission(models.PermComplianceExport) {
		resp["proofs"] = nonNil(authorizedProofs)
	}
	attackPaths := []models.AttackPath{}
	detailProj := auth.HostDetailProjectionFor(p)
	if detailProj.CanReadAttackSurface && len(visibleFindings) > 0 {
		if host, herr := s.store.GetHost(ctx, p.WorkspaceID, c.HostID); herr == nil && host != nil {
			var snap *models.Snapshot
			if snap, err = s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusInternalServerError, "unable to load case attack paths")
				return
			}
			paths := analyzer.BuildAttackPaths(p.WorkspaceID, []analyzer.GraphHostInput{{
				Host:     *host,
				Snapshot: auth.ProjectSnapshotForAnalysis(snap, detailProj),
				Findings: visibleFindings,
			}}, analyzer.AttackPathFilter{HostID: host.ID, Limit: 50}, s.graphOptions())
			if projected := auth.ProjectAttackPathsResponse(&paths, detailProj); projected != nil {
				paths = *projected
			}
			caseFindingIDs := make(map[string]struct{}, len(visibleFindings))
			for _, f := range visibleFindings {
				caseFindingIDs[f.ID] = struct{}{}
			}
			for _, path := range paths.Paths {
				for _, findingID := range path.FindingIDs {
					if _, ok := caseFindingIDs[findingID]; ok {
						attackPaths = append(attackPaths, path)
						break
					}
				}
			}
		}
	}
	resp["attack_paths"] = nonNil(attackPaths)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAcknowledgeCase(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		ExpectedCaseVersion int64 `json:"expected_case_version"`
	}
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ExpectedCaseVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid expected_case_version")
		return
	}
	s.runCaseLifecycle(w, r, p, caseLifecyclePlan{
		caseID:              strings.TrimSpace(r.PathValue("id")),
		expectedCaseVersion: req.ExpectedCaseVersion,
		webhookEvent:        models.WebhookEventCaseAcknowledged,
		auditAction:         "case.acknowledge",
		auditMessage:        "acknowledged case",
		transition:          s.store.AcknowledgeCase,
	})
}

func (s *Server) handleResolveCase(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		ResolutionKind      string `json:"resolution_kind"`
		Reason              string `json:"reason"`
		ExpectedCaseVersion int64  `json:"expected_case_version"`
	}
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	resolutionKind := strings.ToLower(strings.TrimSpace(req.ResolutionKind))
	if !models.ValidManualResolutionKind(resolutionKind) {
		writeError(w, http.StatusBadRequest, "invalid resolution_kind")
		return
	}
	reason, err := validateBoundedReason("reason", req.Reason, 1024)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ExpectedCaseVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid expected_case_version")
		return
	}
	s.runCaseLifecycle(w, r, p, caseLifecyclePlan{
		caseID:              strings.TrimSpace(r.PathValue("id")),
		expectedCaseVersion: req.ExpectedCaseVersion,
		reason:              reason,
		resolutionKind:      resolutionKind,
		webhookEvent:        models.WebhookEventCaseResolved,
		revokeOAuthTokens:   true,
		auditAction:         "case.resolve",
		auditMessage:        "resolved case manually",
		transition:          s.store.ResolveCaseManual,
	})
}

func (s *Server) handleAcceptCaseRisk(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Reason              string     `json:"reason"`
		AcceptedUntil       *time.Time `json:"accepted_until"`
		AcceptedUntilMs     *int64     `json:"accepted_until_ms"`
		ExpectedCaseVersion int64      `json:"expected_case_version"`
	}
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	reason, err := validateBoundedReason("reason", req.Reason, 1024)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ExpectedCaseVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid expected_case_version")
		return
	}
	now := time.Now().UTC()
	var untilMs int64
	switch {
	case req.AcceptedUntilMs != nil && *req.AcceptedUntilMs > 0:
		untilMs = *req.AcceptedUntilMs
	case req.AcceptedUntil != nil && !req.AcceptedUntil.IsZero():
		untilMs = req.AcceptedUntil.UTC().UnixMilli()
	default:
		writeError(w, http.StatusBadRequest, "accepted_until is required")
		return
	}
	if untilMs <= now.UnixMilli() || untilMs > now.Add(365*24*time.Hour).UnixMilli() {
		writeError(w, http.StatusBadRequest, "accepted_until must be in the future and within 365 days")
		return
	}
	s.runCaseLifecycle(w, r, p, caseLifecyclePlan{
		caseID:              strings.TrimSpace(r.PathValue("id")),
		expectedCaseVersion: req.ExpectedCaseVersion,
		now:                 now,
		reason:              reason,
		acceptedUntilMs:     &untilMs,
		webhookEvent:        models.WebhookEventCaseResolved,
		auditAction:         "case.accept_risk",
		auditMessage:        "accepted case risk",
		transition:          s.store.AcceptCaseRisk,
	})
}

type caseLifecyclePlan struct {
	caseID              string
	expectedCaseVersion int64
	now                 time.Time
	reason              string
	resolutionKind      string
	acceptedUntilMs     *int64
	webhookEvent        string
	revokeOAuthTokens   bool
	auditAction         string
	auditMessage        string
	transition          func(context.Context, store.CaseLifecycleTransitionParams) (*models.Case, error)
}

func (s *Server) runCaseLifecycle(w http.ResponseWriter, r *http.Request, p *auth.Principal, plan caseLifecyclePlan) {
	ctx := r.Context()
	caseProj, visible, err := cases.LoadProjectedCase(ctx, s.store, p, plan.caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	c := caseProj.Case
	now := plan.now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	params := store.CaseLifecycleTransitionParams{
		WorkspaceID:         p.WorkspaceID,
		CaseID:              c.ID,
		ExpectedCaseVersion: plan.expectedCaseVersion,
		Actor:               principalActor(p),
		Reason:              plan.reason,
		ResolutionKind:      plan.resolutionKind,
		AcceptedUntilMs:     plan.acceptedUntilMs,
		NowMs:               now.UnixMilli(),
		OutboxItems:         caseWebhookOutbox(p.WorkspaceID, c, plan.webhookEvent, now),
	}
	updated, err := plan.transition(ctx, params)
	if err != nil {
		writeCaseLifecycleError(w, err)
		return
	}
	if s.metrics != nil && updated != nil && updated.State != c.State {
		s.metrics.IncCaseTransition(string(updated.State))
	}
	if plan.revokeOAuthTokens {
		_ = s.store.RevokeCaseOAuthTokens(ctx, p.WorkspaceID, c.ID, now)
	}
	s.recordAudit(ctx, p.WorkspaceID, p, plan.auditAction, "case", c.ID, "success", plan.auditMessage)
	s.wakeDeliveryOutboxWorkers()
	proj, err := cases.ProjectCaseForPrincipal(ctx, s.store, p, *updated)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": proj.Case})
}

// Case events are committed with the transition; the dispatcher queues individual retries.
const caseEventPrefix = "case_event:"

type caseEventPayload struct {
	CaseID    string `json:"case_id"`
	HostID    string `json:"host_id"`
	EventType string `json:"event_type"`
}

func caseWebhookOutbox(workspaceID string, c models.Case, event string, now time.Time) []models.DeliveryOutboxItem {
	payload, _ := json.Marshal(caseEventPayload{CaseID: c.ID, HostID: c.HostID, EventType: event})
	return []models.DeliveryOutboxItem{{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindCaseWebhook,
		DedupeKey:     fmt.Sprintf("%s%s:%s:%d", caseEventPrefix, c.ID, event, c.Version+1),
		PayloadJSON:   string(payload),
		NextAttemptAt: now,
	}}
}

func (s *Server) deliverCaseEvent(ctx context.Context, item models.DeliveryOutboxItem) error {
	var payload caseEventPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil || payload.CaseID == "" {
		return webhooks.ErrInvalidWebhookPayload
	}
	switch payload.EventType {
	case models.WebhookEventCaseAcknowledged, models.WebhookEventCaseResolved, models.WebhookEventCaseVerified:
		return s.deliverQueuedCaseEvent(ctx, item, payload.CaseID, payload.EventType)
	default:
		return webhooks.ErrInvalidWebhookPayload
	}
}

type linkCaseChangeRequest struct {
	Phase               string `json:"phase"`
	Kind                string `json:"kind"`
	RepositoryRef       string `json:"repository_ref"`
	ChangeRef           string `json:"change_ref"`
	CommitDigest        string `json:"commit_digest"`
	ArtifactDigest      string `json:"artifact_digest,omitempty"`
	ExpectedCaseVersion int64  `json:"expected_case_version"`
	IdempotencyKey      string `json:"idempotency_key,omitempty"`
}

func caseChangeRequestHash(req linkCaseChangeRequest, actorKind, actorID string) []byte {
	canonical := struct {
		Phase               string `json:"phase"`
		Kind                string `json:"kind"`
		RepositoryRef       string `json:"repository_ref"`
		ChangeRef           string `json:"change_ref"`
		CommitDigest        string `json:"commit_digest"`
		ArtifactDigest      string `json:"artifact_digest"`
		ExpectedCaseVersion int64  `json:"expected_case_version"`
		ActorKind           string `json:"actor_kind"`
		ActorID             string `json:"actor_id"`
	}{
		Phase:               req.Phase,
		Kind:                req.Kind,
		RepositoryRef:       req.RepositoryRef,
		ChangeRef:           req.ChangeRef,
		CommitDigest:        req.CommitDigest,
		ArtifactDigest:      req.ArtifactDigest,
		ExpectedCaseVersion: req.ExpectedCaseVersion,
		ActorKind:           actorKind,
		ActorID:             actorID,
	}
	raw, _ := json.Marshal(canonical)
	sum := sha256.Sum256(raw)
	return append([]byte(nil), sum[:]...)
}

func (s *Server) handleLinkCaseChange(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req linkCaseChangeRequest
	if err := decodeStrictBoundedJSON(w, r, &req, caseActionBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if idempotencyKey == "" {
		idempotencyKey = strings.TrimSpace(req.IdempotencyKey)
	}
	if idempotencyKey == "" || len(idempotencyKey) > 128 {
		writeError(w, http.StatusBadRequest, "Idempotency-Key is required")
		return
	}
	for _, c := range idempotencyKey {
		if unicode.IsControl(c) {
			writeError(w, http.StatusBadRequest, "invalid Idempotency-Key")
			return
		}
	}
	phase := models.CaseChangePhase(strings.ToLower(strings.TrimSpace(req.Phase)))
	if phase != models.CaseChangePhaseProposed && phase != models.CaseChangePhaseDeployed {
		writeError(w, http.StatusBadRequest, "phase must be proposed or deployed")
		return
	}
	kind := models.CaseChangeKind(strings.ToLower(strings.TrimSpace(req.Kind)))
	if !models.ValidCaseChangeKind(kind) {
		writeError(w, http.StatusBadRequest, "invalid change kind")
		return
	}
	repositoryRef, err := validateBoundedRef("repository_ref", req.RepositoryRef, 256)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	changeRef, err := validateBoundedRef("change_ref", req.ChangeRef, 256)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	commitDigest := strings.TrimSpace(req.CommitDigest)
	if !models.ValidCommitDigest(commitDigest) {
		writeError(w, http.StatusBadRequest, "invalid commit_digest")
		return
	}
	artifactDigest := strings.TrimSpace(req.ArtifactDigest)
	if !models.ValidArtifactDigest(artifactDigest) {
		writeError(w, http.StatusBadRequest, "invalid artifact_digest")
		return
	}
	if req.ExpectedCaseVersion < 1 {
		writeError(w, http.StatusBadRequest, "invalid expected_case_version")
		return
	}
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	actorKind, actorID := principalActorRef(p)
	normalized := linkCaseChangeRequest{
		Phase:               string(phase),
		Kind:                string(kind),
		RepositoryRef:       repositoryRef,
		ChangeRef:           changeRef,
		CommitDigest:        commitDigest,
		ArtifactDigest:      artifactDigest,
		ExpectedCaseVersion: req.ExpectedCaseVersion,
	}
	requestHash := caseChangeRequestHash(normalized, actorKind, actorID)
	existingChange, err := s.store.GetCaseChangeByIdempotencyKey(ctx, p.WorkspaceID, caseID, idempotencyKey)
	if err == nil && existingChange != nil {
		c, cerr := s.store.GetCase(ctx, p.WorkspaceID, caseID)
		if errors.Is(cerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "case not found")
			return
		}
		if cerr != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case")
			return
		}
		if !bytes.Equal(existingChange.RequestHash, requestHash) {
			writeError(w, http.StatusConflict, "idempotency key conflict")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"change_id":    existingChange.ID,
			"case_id":      c.ID,
			"case_version": c.Version,
			"phase":        existingChange.Phase,
			"idempotent":   true,
		})
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "unable to check idempotency key")
		return
	}
	c, err := s.store.GetCase(ctx, p.WorkspaceID, caseID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	change := models.CaseChange{
		IdempotencyKey: idempotencyKey,
		RequestHash:    requestHash,
		Kind:           kind,
		RepositoryRef:  repositoryRef,
		ChangeRef:      changeRef,
		CommitDigest:   commitDigest,
		ArtifactDigest: artifactDigest,
		Phase:          phase,
		ActorKind:      actorKind,
		ActorID:        actorID,
		CreatedMs:      nowMs,
	}
	newEpoch := ""
	var expectedCaseGeneration int64
	if phase == models.CaseChangePhaseDeployed {
		host, herr := s.store.GetHost(ctx, p.WorkspaceID, c.HostID)
		if herr != nil {
			if errors.Is(herr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "host not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load host")
			return
		}
		hostState, herr := s.store.GetHostCaseState(ctx, p.WorkspaceID, c.HostID)
		if herr != nil {
			if errors.Is(herr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "host not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load host state")
			return
		}
		expectedCaseGeneration = hostState.CaseGeneration
		var snap *models.Snapshot
		if latest, serr := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, host.ID); serr == nil {
			snap = latest
		} else if !errors.Is(serr, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to load snapshot")
			return
		}
		activeLinks, err := s.store.ListCaseFindings(ctx, p.WorkspaceID, c.ID, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case findings")
			return
		}
		findingIDs := make([]string, 0, len(activeLinks))
		for _, cf := range activeLinks {
			findingIDs = append(findingIDs, cf.FindingID)
		}
		findingsByID, err := s.store.GetFindingsByIDs(ctx, p.WorkspaceID, findingIDs)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case findings")
			return
		}
		activeFindings := make([]models.Finding, 0, len(activeLinks))
		for _, cf := range activeLinks {
			if f, ok := findingsByID[cf.FindingID]; ok {
				activeFindings = append(activeFindings, f)
			}
		}
		policy, perr := s.loadWorkspacePolicy(ctx, p.WorkspaceID)
		if perr != nil {
			writeError(w, http.StatusInternalServerError, "unable to load policy")
			return
		}
		set, err := cases.FreezePredicatesWithPolicy(*c, activeFindings, snap, nil, *policy)
		if err != nil {
			writeError(w, http.StatusConflict, "unable to freeze case predicates")
			return
		}
		predJSON, err := json.Marshal(set)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to freeze case predicates")
			return
		}
		epoch, err := cases.GenerateEvidenceEpoch()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to generate evidence epoch")
			return
		}
		newEpoch = epoch
		version := cases.CurrentPredicateVersion
		revision := host.Revision
		change.DeployedMs = &nowMs
		change.DeploymentRevision = &revision
		change.BaselineSnapshotID = host.LatestSnapshotID
		change.BaselineMemberHash = append([]byte(nil), c.MemberHash...)
		change.PredicateVersion = &version
		change.PredicatesJSON = string(predJSON)
	}
	res, err := s.store.RecordCaseChange(ctx, store.RecordCaseChangeParams{
		WorkspaceID:            p.WorkspaceID,
		CaseID:                 c.ID,
		ExpectedCaseVersion:    req.ExpectedCaseVersion,
		ExpectedCaseGeneration: expectedCaseGeneration,
		Change:                 change,
		NewEvidenceEpoch:       newEpoch,
		NowMs:                  nowMs,
	})
	if err != nil {
		writeCaseLifecycleError(w, err)
		return
	}
	if s.metrics != nil && res != nil && !res.IdempotentHit && res.Case.State != c.State {
		s.metrics.IncCaseTransition(string(res.Case.State))
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "case.link_change", "case", c.ID, "success", "linked case change")
	writeJSON(w, http.StatusOK, map[string]any{
		"change_id":    res.Change.ID,
		"case_id":      res.Case.ID,
		"case_version": res.Case.Version,
		"phase":        res.Change.Phase,
		"idempotent":   res.IdempotentHit,
	})
}

func (s *Server) handleListCaseProofs(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !p.HasPermission(models.PermComplianceExport) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermComplianceExport)
		return
	}
	if !p.HasPermission(models.PermFindingsRead) {
		writeError(w, http.StatusForbidden, "forbidden: missing permission "+models.PermFindingsRead)
		return
	}
	ctx := r.Context()
	caseID := strings.TrimSpace(r.PathValue("id"))
	_, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case")
		return
	}
	if !visible {
		writeError(w, http.StatusNotFound, "case not found")
		return
	}
	proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, caseID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case proofs")
		return
	}
	authorized, err := cases.AuthorizedProofs(ctx, s.store, p, proofs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load case proofs")
		return
	}
	envelopes := make([]proof.OfflineEnvelope, 0, len(authorized))
	for _, pr := range authorized {
		env, err := cases.BuildProofEnvelope(ctx, s.store, p.WorkspaceID, pr)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load case proofs")
			return
		}
		envelopes = append(envelopes, env)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proofs":    nonNil(authorized),
		"envelopes": envelopes,
	})
}

func newMaintenanceWindowID() string { return id.New("mwin") }
