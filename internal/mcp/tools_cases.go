package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/cases"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func (s *Server) registerCaseTools() {
	s.register("list_cases", "List visible cases, newest first. Pass next_cursor as cursor for the next page.", models.PermFindingsRead, objectSchema(map[string]any{
		"host_id":  stringSchema("Filter by host ID."),
		"state":    stringSchema("Filter by case state."),
		"kind":     stringSchema("Filter by case kind."),
		"severity": stringSchema("Filter by visible severity."),
		"limit":    integerSchema("Page size, default 50 and maximum 100.", 1),
		"cursor":   stringSchema("Previous page cursor."),
	}), s.listCases)
	s.register("get_case", "Get a case with visible findings, changes, authorized proofs and attack paths.", models.PermFindingsRead, objectSchema(map[string]any{
		"case_id": stringSchema("Case ID."),
	}, "case_id"), s.getCase)
	s.register("update_case", "Acknowledge, resolve or accept risk for a case at the expected version.", models.PermFindingsSuppress, objectSchema(map[string]any{
		"case_id":               stringSchema("Case ID."),
		"action":                enumSchema("Lifecycle transition.", "acknowledge", "resolve", "accept_risk"),
		"expected_case_version": integerSchema("Current case version.", 1),
		"resolution_kind":       enumSchema("Required for resolve.", "manual", "false_positive", "mitigated", "wont_fix"),
		"reason":                stringSchema("Reason for resolution or acceptance, up to 1024 characters."),
		"notes":                 stringSchema("Alternative to reason, optional for acknowledgment."),
		"accepted_until":        stringSchema("Risk expiration in RFC3339, within 365 days."),
		"accepted_until_ms":     integerSchema("Alternative expiration in Unix milliseconds.", 1),
	}, "case_id", "action", "expected_case_version"), s.updateCase)
	s.register("link_case_change", "Link a proposed or deployed change. Deployment freezes verification predicates and starts a new evidence epoch.", models.PermCasesLinkChange, objectSchema(map[string]any{
		"case_id":               stringSchema("Case ID."),
		"phase":                 enumSchema("Change phase.", "proposed", "deployed"),
		"kind":                  enumSchema("Change kind.", "commit", "pull_request", "deployment"),
		"repository_ref":        stringSchema("Repository reference, up to 256 characters."),
		"change_ref":            stringSchema("Change reference, up to 256 characters."),
		"commit_digest":         stringSchema("Commit digest with sha1 or sha256 prefix."),
		"artifact_digest":       stringSchema("Optional artifact digest."),
		"expected_case_version": integerSchema("Current case version.", 1),
		"idempotency_key":       stringSchema("Unique retry key, up to 128 bytes."),
	}, "case_id", "phase", "kind", "repository_ref", "change_ref", "commit_digest", "expected_case_version", "idempotency_key"), s.linkCaseChange)
}

// Only callTool resolves workspace names. Handlers always use the effective principal.
type workspaceArgs struct {
	Workspace string `json:"workspace"`
}

func decodeWorkspaceArgs(p *auth.Principal, raw json.RawMessage, dst any) error {
	if p == nil || p.IsCaseToken() || strings.TrimSpace(p.WorkspaceID) == "" {
		return auth.ErrForbidden
	}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if len(raw) > 16<<10 || !utf8.Valid(raw) {
		return errors.New("invalid or oversized tool arguments")
	}
	if err := decodeStrict(raw, dst); err != nil {
		return errors.New("invalid tool arguments or unknown field")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return errors.New("tool arguments must be an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		field, err := dec.Token()
		key, ok := field.(string)
		if err != nil || !ok || key != strings.ToLower(key) || seen[key] {
			return errors.New("invalid or duplicate argument")
		}
		seen[key] = true
		value, err := dec.Token()
		if err != nil || value == nil {
			return fmt.Errorf("invalid %s", key)
		}
		if key == "limit" && value == float64(0) {
			return errors.New("limit must be positive")
		}
		if str, ok := value.(string); ok {
			maxRunes := 4096
			switch key {
			case "reason", "notes":
				maxRunes = 1024
			case "repository_ref", "change_ref":
				maxRunes = 256
			case "idempotency_key":
				maxRunes = 128
			}
			if utf8.RuneCountInString(str) > maxRunes || strings.IndexFunc(str, unicode.IsControl) >= 0 {
				return fmt.Errorf("invalid or oversized %s", key)
			}
		}
	}
	return nil
}

func toolLimit(n, maximum int) (int, error) {
	if n == 0 {
		return 50, nil
	}
	if n < 1 || n > maximum {
		return 0, fmt.Errorf("limit must be between 1 and %d", maximum)
	}
	return n, nil
}

func optionalSeverity(raw string) (models.Severity, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	return parseSeverity(raw)
}

func (s *Server) listCases(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		HostID   string `json:"host_id"`
		State    string `json:"state"`
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Limit    int    `json:"limit"`
		Cursor   string `json:"cursor"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	limit, err := toolLimit(args.Limit, 100)
	if err != nil {
		return nil, err
	}
	filter := store.CaseFilter{HostID: strings.TrimSpace(args.HostID), Cursor: strings.TrimSpace(args.Cursor),
		State: models.CaseState(strings.ToLower(strings.TrimSpace(args.State))), Kind: models.CaseKind(strings.ToLower(strings.TrimSpace(args.Kind)))}
	if filter.State != "" && !models.ValidCaseState(filter.State) || filter.Kind != "" && !models.ValidCaseKind(filter.Kind) {
		return nil, errors.New("invalid case state or kind")
	}
	severity, err := optionalSeverity(args.Severity)
	if err != nil {
		return nil, err
	}
	out := make([]models.Case, 0, limit)
	next := ""
	for {
		filter.Limit = min(100, max(32, limit+1-len(out)))
		batch, err := s.store.ListCases(ctx, p.WorkspaceID, filter)
		if err != nil {
			return nil, err
		}
		projected, err := cases.ProjectCasesForPrincipal(ctx, s.store, p, batch)
		if err != nil {
			return nil, err
		}
		for _, proj := range projected {
			if !proj.Visible || severity != "" && proj.Case.Severity != severity {
				continue
			}
			if len(out) == limit {
				next = out[limit-1].ID
				break
			}
			out = append(out, proj.Case)
		}
		if next != "" || len(batch) < filter.Limit {
			break
		}
		filter.Cursor = batch[len(batch)-1].ID
	}
	return map[string]any{"cases": out, "next_cursor": next}, nil
}

func (s *Server) visibleCase(ctx context.Context, p *auth.Principal, caseID string) (cases.ProjectedCase, error) {
	caseID = strings.TrimSpace(caseID)
	if err := requireValue("case_id", caseID); err != nil {
		return cases.ProjectedCase{}, err
	}
	proj, visible, err := cases.LoadProjectedCase(ctx, s.store, p, caseID)
	if err != nil {
		return cases.ProjectedCase{}, err
	}
	if !visible {
		return cases.ProjectedCase{}, store.ErrNotFound
	}
	return proj, nil
}

func (s *Server) getCase(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		CaseID string `json:"case_id"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	proj, err := s.visibleCase(ctx, p, args.CaseID)
	if err != nil {
		return nil, err
	}
	c := proj.Case
	findings := append(append([]models.Finding{}, proj.VisibleActive...), proj.VisibleHistorical...)
	changes, err := s.store.ListCaseChanges(ctx, p.WorkspaceID, c.ID)
	if err != nil {
		return nil, err
	}
	changes, _ = cases.FilterChangesForPrincipal(changes, proj.VisibleFindingIDs, proj.AllMembersVisible)
	resp := map[string]any{"case": c, "findings": findings, "changes": nonNilToolSlice(changes)}
	if p.HasPermission(models.PermComplianceExport) {
		proofs, err := s.store.ListCaseProofs(ctx, p.WorkspaceID, c.ID)
		if err != nil {
			return nil, err
		}
		proofs, err = cases.AuthorizedProofs(ctx, s.store, p, proofs)
		if err != nil {
			return nil, err
		}
		resp["proofs"] = nonNilToolSlice(proofs)
	}
	paths := []models.AttackPath{}
	detail := auth.HostDetailProjectionFor(p)
	if detail.CanReadAttackSurface && len(findings) > 0 {
		host, err := s.store.GetHost(ctx, p.WorkspaceID, c.HostID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if host != nil {
			snap, err := s.store.GetLatestSnapshot(ctx, p.WorkspaceID, c.HostID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			all := analyzer.BuildAttackPaths(p.WorkspaceID, []analyzer.GraphHostInput{{
				Host: *host, Snapshot: auth.ProjectSnapshotForAnalysis(snap, detail), Findings: findings,
			}}, analyzer.AttackPathFilter{HostID: c.HostID, Limit: 50}, s.graphOptions())
			if projected := auth.ProjectAttackPathsResponse(&all, detail); projected != nil {
				for _, path := range projected.Paths {
					for _, id := range path.FindingIDs {
						if _, ok := proj.VisibleFindingIDs[id]; ok {
							paths = append(paths, path)
							break
						}
					}
				}
			}
		}
	}
	resp["attack_paths"] = paths
	return resp, nil
}

func nonNilToolSlice[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func (s *Server) updateCase(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		CaseID         string     `json:"case_id"`
		Action         string     `json:"action"`
		Version        int64      `json:"expected_case_version"`
		ResolutionKind string     `json:"resolution_kind"`
		Reason         string     `json:"reason"`
		Notes          string     `json:"notes"`
		Until          *time.Time `json:"accepted_until"`
		UntilMS        *int64     `json:"accepted_until_ms"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	if args.Version < 1 {
		return nil, errors.New("invalid expected_case_version")
	}
	now := time.Now().UTC()
	params := store.CaseLifecycleTransitionParams{
		WorkspaceID: p.WorkspaceID, CaseID: strings.TrimSpace(args.CaseID), ExpectedCaseVersion: args.Version,
		Actor: firstNonEmpty(p.Email, p.Name, p.ID, p.UserID, "system"), NowMs: now.UnixMilli(),
		Reason: firstNonEmpty(args.Reason, args.Notes),
	}
	if args.Action != "acknowledge" && params.Reason == "" {
		return nil, errors.New("reason is required")
	}
	var transition func(context.Context, store.CaseLifecycleTransitionParams) (*models.Case, error)
	var webhookEvent, message string
	switch args.Action {
	case "acknowledge":
		transition, webhookEvent, message = s.store.AcknowledgeCase, models.WebhookEventCaseAcknowledged, "acknowledged case"
	case "resolve":
		params.ResolutionKind = strings.ToLower(strings.TrimSpace(args.ResolutionKind))
		if !models.ValidManualResolutionKind(params.ResolutionKind) {
			return nil, errors.New("invalid resolution_kind")
		}
		transition, webhookEvent, message = s.store.ResolveCaseManual, models.WebhookEventCaseResolved, "resolved case manually"
	case "accept_risk":
		if (args.Until == nil) == (args.UntilMS == nil) {
			return nil, errors.New("supply one of accepted_until or accepted_until_ms")
		}
		if args.Until != nil {
			ms := args.Until.UnixMilli()
			args.UntilMS = &ms
		}
		if *args.UntilMS <= params.NowMs || *args.UntilMS > now.Add(365*24*time.Hour).UnixMilli() {
			return nil, errors.New("accepted_until must be in the future and within 365 days")
		}
		params.AcceptedUntilMs = args.UntilMS
		transition, webhookEvent, message = s.store.AcceptCaseRisk, models.WebhookEventCaseResolved, "accepted case risk"
	default:
		return nil, errors.New("invalid case action")
	}
	proj, err := s.visibleCase(ctx, p, params.CaseID)
	if err != nil {
		return nil, err
	}
	c := proj.Case
	params.OutboxItems = webhooks.CaseEventOutbox(p.WorkspaceID, c, webhookEvent, now)
	updated, err := transition(ctx, params)
	if err != nil {
		return nil, err
	}
	if args.Action == "resolve" {
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = s.store.RevokeCaseOAuthTokens(revokeCtx, p.WorkspaceID, c.ID, now)
	}
	if auditErr := s.recordCaseAudit(ctx, p, "case."+args.Action, c.ID, message); auditErr != nil {
		return nil, auditErr
	}
	if err != nil {
		return nil, errors.New("case resolved but token revocation failed")
	}
	projected, err := cases.ProjectCaseForPrincipal(ctx, s.store, p, *updated)
	if err != nil {
		return nil, err
	}
	if !projected.Visible {
		return nil, store.ErrNotFound
	}
	return map[string]any{"case": projected.Case}, nil
}

func (s *Server) recordCaseAudit(ctx context.Context, p *auth.Principal, action, caseID, message string) error {
	if s.logStore != nil && s.services != nil && s.services.Audit != nil {
		s.recordAudit(ctx, p, action, "case", caseID, "success", message)
		return nil
	}
	// Audit.Record skips the chain when no log backend is configured.
	event, params, err := s.prepareToolAudit(p, time.Now().UTC(), action, "case", caseID, message, map[string]string{})
	if err != nil {
		return errors.New("case changed but audit preparation failed")
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	result, err := s.store.AppendGovernanceAudit(recordCtx, params)
	if err != nil {
		return errors.New("case changed but audit recording failed")
	}
	s.deliverToolAudit(recordCtx, event, result)
	return nil
}

// Field order and empty artifact_digest match the REST idempotency hash.
type caseChangeFields struct {
	Phase          models.CaseChangePhase `json:"phase"`
	Kind           models.CaseChangeKind  `json:"kind"`
	RepositoryRef  string                 `json:"repository_ref"`
	ChangeRef      string                 `json:"change_ref"`
	CommitDigest   string                 `json:"commit_digest"`
	ArtifactDigest string                 `json:"artifact_digest"`
	Version        int64                  `json:"expected_case_version"`
}

func (s *Server) linkCaseChange(ctx context.Context, p *auth.Principal, raw json.RawMessage) (any, error) {
	var args struct {
		workspaceArgs
		caseChangeFields
		CaseID string `json:"case_id"`
		Key    string `json:"idempotency_key"`
	}
	if err := decodeWorkspaceArgs(p, raw, &args); err != nil {
		return nil, err
	}
	args.Key = strings.TrimSpace(args.Key)
	args.RepositoryRef = strings.TrimSpace(args.RepositoryRef)
	args.ChangeRef = strings.TrimSpace(args.ChangeRef)
	args.CommitDigest = strings.TrimSpace(args.CommitDigest)
	args.ArtifactDigest = strings.TrimSpace(args.ArtifactDigest)
	args.Phase = models.CaseChangePhase(strings.ToLower(strings.TrimSpace(string(args.Phase))))
	args.Kind = models.CaseChangeKind(strings.ToLower(strings.TrimSpace(string(args.Kind))))
	switch {
	case args.Key == "" || len(args.Key) > 128:
		return nil, errors.New("invalid idempotency_key")
	case args.Version < 1:
		return nil, errors.New("invalid expected_case_version")
	case args.Phase != models.CaseChangePhaseProposed && args.Phase != models.CaseChangePhaseDeployed:
		return nil, errors.New("invalid change phase")
	case !models.ValidCaseChangeKind(args.Kind):
		return nil, errors.New("invalid change kind")
	case args.RepositoryRef == "" || args.ChangeRef == "":
		return nil, errors.New("repository_ref and change_ref are required")
	case !models.ValidCommitDigest(args.CommitDigest) || !models.ValidArtifactDigest(args.ArtifactDigest):
		return nil, errors.New("invalid commit_digest or artifact_digest")
	}
	proj, err := s.visibleCase(ctx, p, args.CaseID)
	if err != nil {
		return nil, err
	}
	c := proj.Case
	canonical := struct {
		caseChangeFields
		ActorKind string `json:"actor_kind"`
		ActorID   string `json:"actor_id"`
	}{args.caseChangeFields, string(p.Kind), firstNonEmpty(p.ID, p.UserID, p.Email)}
	body, err := json.Marshal(canonical)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(body)
	existing, err := s.store.GetCaseChangeByIdempotencyKey(ctx, p.WorkspaceID, c.ID, args.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if existing != nil {
		if !bytes.Equal(existing.RequestHash, hash[:]) {
			return nil, store.ErrIdempotencyConflict
		}
		return changeResult(c, *existing, true), nil
	}
	now := time.Now().UTC().UnixMilli()
	params := store.RecordCaseChangeParams{
		WorkspaceID: p.WorkspaceID, CaseID: c.ID, ExpectedCaseVersion: args.Version, NowMs: now,
		Change: models.CaseChange{
			IdempotencyKey: args.Key, RequestHash: hash[:], Phase: args.Phase, Kind: args.Kind,
			RepositoryRef: args.RepositoryRef, ChangeRef: args.ChangeRef, CommitDigest: args.CommitDigest,
			ArtifactDigest: args.ArtifactDigest, ActorKind: canonical.ActorKind, ActorID: canonical.ActorID, CreatedMs: now,
		},
	}
	if args.Phase == models.CaseChangePhaseDeployed {
		if err := s.freezeCaseChange(ctx, c, &params); err != nil {
			return nil, err
		}
	}
	res, err := s.store.RecordCaseChange(ctx, params)
	if err != nil {
		return nil, err
	}
	if !res.IdempotentHit {
		if err := s.recordCaseAudit(ctx, p, "case.link_change", c.ID, "linked case change"); err != nil {
			return nil, err
		}
	}
	return changeResult(res.Case, res.Change, res.IdempotentHit), nil
}

func changeResult(c models.Case, ch models.CaseChange, retry bool) map[string]any {
	return map[string]any{"change_id": ch.ID, "case_id": c.ID, "case_version": c.Version, "phase": ch.Phase, "idempotent": retry}
}

func (s *Server) freezeCaseChange(ctx context.Context, c models.Case, params *store.RecordCaseChangeParams) error {
	ws := params.WorkspaceID
	host, err := s.store.GetHost(ctx, ws, c.HostID)
	if err != nil {
		return err
	}
	state, err := s.store.GetHostCaseState(ctx, ws, c.HostID)
	if err != nil {
		return err
	}
	snap, err := s.store.GetLatestSnapshot(ctx, ws, host.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	links, err := s.store.ListCaseFindings(ctx, ws, c.ID, true)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(links))
	for _, link := range links {
		ids = append(ids, link.FindingID)
	}
	byID, err := s.store.GetFindingsByIDs(ctx, ws, ids)
	if err != nil {
		return err
	}
	findings := make([]models.Finding, 0, len(ids))
	for _, id := range ids {
		f, ok := byID[id]
		if !ok {
			return store.ErrStaleCaseVersion
		}
		findings = append(findings, f)
	}
	policy, err := s.policyOrDefault(ctx, ws)
	if err != nil {
		return err
	}
	set, err := cases.FreezePredicatesWithPolicy(c, findings, snap, nil, *policy)
	if err != nil {
		return errors.New("unable to freeze case predicates")
	}
	predicates, err := json.Marshal(set)
	if err != nil {
		return err
	}
	epoch, err := cases.GenerateEvidenceEpoch()
	if err != nil {
		return err
	}
	params.NewEvidenceEpoch = epoch
	params.ExpectedCaseGeneration = state.CaseGeneration
	version := cases.CurrentPredicateVersion
	ch := &params.Change
	ch.DeployedMs = &params.NowMs
	ch.DeploymentRevision = &host.Revision
	ch.BaselineSnapshotID = host.LatestSnapshotID
	ch.BaselineMemberHash = c.MemberHash
	ch.PredicateVersion = &version
	ch.PredicatesJSON = string(predicates)
	return nil
}
