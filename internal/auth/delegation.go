package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const PrincipalDelegated PrincipalKind = "delegated"

var (
	ErrDelegationCaseTokenForbidden = errors.New("case tokens cannot delegate")
	ErrDelegationScopeEscalation    = store.ErrDelegationScopeEscalation
	ErrDelegationTTLExceeded        = store.ErrDelegationTTLExceeded
	ErrDelegationDepthExceeded      = errors.New("delegation depth exceeded")
)

func (p *Principal) IsDelegatedGrant() bool {
	return p != nil && p.Kind == PrincipalDelegated
}

func (a *LocalAdminAuth) authenticateDelegatedRequest(r *http.Request, raw string) (*Principal, error) {
	p, err := a.VerifyDelegatedGrantToken(r.Context(), raw)
	if err != nil {
		return nil, err
	}
	switch r.URL.Path {
	case "/mcp", "/mcp/":
		return p, nil
	case "/api/v1/delegation/grants":
		if r.Method == http.MethodPost {
			if p.DelegatedWorkspaceAllowed(r) {
				return p, nil
			}
			if g, gerr := a.st.GetDelegatedGrant(r.Context(), p.WorkspaceID, p.ID); gerr == nil && g != nil {
				return nil, &DelegatedGrantDeniedError{Grant: *g, Reason: "workspace mismatch", Err: ErrForbidden}
			}
		}
	}
	return nil, ErrForbidden
}

func (p *Principal) DelegatedWorkspaceAllowed(r *http.Request) bool {
	for _, refs := range [][]string{r.Header.Values("X-Workspace-ID"), r.URL.Query()["workspace"]} {
		for _, ref := range refs {
			if ref = strings.TrimSpace(ref); ref != "" && ref != p.WorkspaceID {
				return false
			}
		}
	}
	return true
}

type DelegatedGrantDeniedError struct {
	Grant  models.DelegatedGrant
	Reason string
	Err    error
}

func (e *DelegatedGrantDeniedError) Error() string {
	return "forbidden: delegated grant denied (" + e.Reason + ")"
}

func (e *DelegatedGrantDeniedError) Is(err error) bool { return err == ErrForbidden }
func (e *DelegatedGrantDeniedError) Unwrap() error     { return e.Err }

type MintDelegatedGrantRequest struct {
	WorkspaceID   string                         `json:"workspace_id,omitempty"`
	ChildSubject  string                         `json:"child_subject"`
	AllowedTools  []string                       `json:"allowed_tools"`
	AllowedPerms  []string                       `json:"allowed_perms"`
	ResourceScope models.DelegationResourceScope `json:"resource_scope"`
	TTL           time.Duration                  `json:"ttl,omitempty"`
	ExpiresAt     time.Time                      `json:"expires_at,omitempty"`
	SingleUse     bool                           `json:"single_use"`
	MaxUses       int                            `json:"max_uses"`
}

type MintDelegatedGrantResult struct {
	Grant   *models.DelegatedGrant    `json:"grant"`
	Token   string                    `json:"token"`
	Receipt *models.DelegationReceipt `json:"receipt"`
}

func delegationText(value string) string {
	if strings.Contains(value, models.DelegationTokenPrefix+"_") {
		return "[redacted]"
	}
	return secret.ScrubSecrets(value)
}

func delegationAudit(actor string) store.DelegationAuditBuilder {
	return func(r models.DelegationReceipt) (store.GovernanceAuditAppendParams, error) {
		identity := actor
		if identity == "" {
			identity = r.ChildIdentity
			if r.EventType == models.DelegationEventMinted {
				identity = r.ParentIdentity
			}
		}
		_, params, err := audit.PrepareGovernanceAuditEvent(models.SecurityLogEvent{
			ID: r.ID, WorkspaceID: r.WorkspaceID, Hostname: "server", Timestamp: r.CreatedAt,
			Source: "audit", Category: "delegation." + r.EventType, Severity: models.SeverityInfo,
			Actor: delegationText(identity), Process: "mcp", Message: "Delegated grant " + r.EventType,
			Fields: map[string]string{
				"resource_type": "delegated_grant", "resource_id": r.GrantID, "root_grant_id": r.RootGrantID,
				"parent_grant_id": r.ParentGrantID, "parent_identity": r.ParentIdentity, "child_identity": r.ChildIdentity,
				"tool_name": r.ToolName, "outcome": r.Outcome, "reason": r.Reason,
				"receipt_content_hash": models.ComputeDelegationReceiptHash(r),
			},
		}, r.CreatedAt, audit.DefaultLeaseDuration)
		params.Now = r.CreatedAt
		return params, err
	}
}

func delegationExpiry(req MintDelegatedGrantRequest, parent *Principal, now time.Time) (time.Time, error) {
	expires := req.ExpiresAt.UTC()
	if expires.IsZero() {
		expires = now.Add(req.TTL)
	}
	if req.TTL < 0 || req.TTL > models.MaxDelegationTTL || !expires.After(now) || expires.After(now.Add(models.MaxDelegationTTL)) ||
		(req.TTL > 0 && expires.After(now.Add(req.TTL))) || (parent.ExpiresAt != nil && expires.After(*parent.ExpiresAt)) {
		return time.Time{}, ErrDelegationTTLExceeded
	}
	return expires, nil
}

func (a *LocalAdminAuth) MintDelegatedGrant(ctx context.Context, parent *Principal, req MintDelegatedGrantRequest) (*MintDelegatedGrantResult, error) {
	if parent.IsCaseToken() {
		return nil, ErrDelegationCaseTokenForbidden
	}
	if parent == nil || parent.Kind == PrincipalAgent || parent.WorkspaceID == "" ||
		(req.WorkspaceID != "" && req.WorkspaceID != parent.WorkspaceID) {
		return nil, ErrForbidden
	}
	now := a.now().UTC()
	expires, err := delegationExpiry(req, parent, now)
	if err != nil {
		return nil, err
	}
	subject := strings.TrimSpace(req.ChildSubject)
	if subject == "" || len(subject) > 256 || strings.ContainsAny(subject, "\r\n\x00") || delegationText(subject) != subject {
		return nil, ErrInvalidName
	}
	perms, err := models.NormalizePermissions(req.AllowedPerms)
	if err != nil || !permCovers(parent.EffectivePermissions(), perms) ||
		(parent.TokenPermissions != nil && !permCovers(parent.TokenPermissions, perms)) {
		return nil, ErrDelegationScopeEscalation
	}
	tools := make([]string, 0, len(req.AllowedTools))
	for _, name := range req.AllowedTools {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 128 || strings.ContainsAny(name, "*\r\n\x00") || delegationText(name) != name {
			return nil, ErrDelegationScopeEscalation
		}
		tools = append(tools, name)
	}
	slices.Sort(tools)
	scope := req.ResourceScope.Normalized()
	for _, ids := range [][]string{scope.HostIDs, scope.CaseIDs} {
		for _, resourceID := range ids {
			if len(resourceID) > 128 || strings.ContainsAny(resourceID, "*\r\n\x00") || delegationText(resourceID) != resourceID {
				return nil, ErrDelegationScopeEscalation
			}
		}
	}
	if (len(req.ResourceScope.CaseIDs) != 0 && len(scope.CaseIDs) == 0) ||
		(len(req.ResourceScope.HostIDs) != 0 && len(scope.HostIDs) == 0) || (len(tools) == 0 && scope.IsEmpty()) {
		return nil, ErrDelegationScopeEscalation
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
		req.SingleUse = true
	}
	if req.MaxUses < 1 || req.MaxUses > models.MaxDelegationUses || (req.SingleUse && req.MaxUses != 1) {
		return nil, ErrDelegationScopeEscalation
	}
	grantID := id.New("dgt")
	grant := models.DelegatedGrant{
		ID: grantID, RootGrantID: grantID, WorkspaceID: parent.WorkspaceID, Depth: 1,
		ParentPrincipalID: parent.ID, ParentPrincipalType: string(parent.Kind), ChildSubject: subject,
		AllowedTools: slices.Compact(tools), AllowedPerms: perms, ResourceScope: scope,
		SingleUse: req.SingleUse, MaxUses: req.MaxUses, ExpiresAt: expires, CreatedAt: now,
	}
	switch parent.Kind {
	case PrincipalDelegated:
		if parent.Delegation == nil || parent.Delegation.GrantID != parent.ID || parent.Delegation.WorkspaceID != parent.WorkspaceID {
			return nil, ErrForbidden
		}
		prev, err := a.st.GetDelegatedGrant(ctx, parent.WorkspaceID, parent.ID)
		if err != nil {
			return nil, ErrForbidden
		}
		if prev.Depth >= models.MaxDelegationDepth {
			return nil, ErrDelegationDepthExceeded
		}
		if err := a.validateDelegatedGrant(ctx, *prev, now); err != nil {
			return nil, err
		}
		if grant.ExpiresAt.After(prev.ExpiresAt) {
			return nil, ErrDelegationTTLExceeded
		}
		if !grant.Attenuates(*prev) || grant.MaxUses > prev.MaxUses-prev.UseCount {
			return nil, ErrDelegationScopeEscalation
		}
		grant.RootGrantID, grant.ParentGrantID, grant.Depth = prev.RootGrantID, prev.ID, prev.Depth+1
	case PrincipalUser, PrincipalAPIKey, PrincipalOAuth:
		if parent.Kind == PrincipalUser && parent.UserID != "" {
			grant.ParentPrincipalID = parent.UserID
		}
		if err := store.CheckDelegationRoot(ctx, a.st, grant, now); err != nil {
			return nil, delegationMintError(err)
		}
	default:
		return nil, ErrForbidden
	}
	raw, hash, _, err := a.GenerateToken(models.DelegationTokenPrefix)
	if err != nil {
		return nil, err
	}
	grant.TokenHash = hash
	created, receipt, _, err := a.st.CreateDelegatedGrant(ctx, store.CreateDelegatedGrantParams{
		Grant: grant, NowFunc: a.now, BuildAudit: delegationAudit(""),
	})
	if err != nil {
		return nil, delegationMintError(err)
	}
	return &MintDelegatedGrantResult{Grant: created, Token: raw, Receipt: receipt}, nil
}

func delegationMintError(err error) error {
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrForbidden) {
		return ErrForbidden
	}
	return err
}

func (a *LocalAdminAuth) validateDelegatedGrant(ctx context.Context, grant models.DelegatedGrant, now time.Time) error {
	chain, err := store.DelegationChain(ctx, a.st, grant)
	if err != nil {
		return &DelegatedGrantDeniedError{Grant: grant, Reason: "invalid chain", Err: err}
	}
	for _, g := range chain {
		if reason := g.DenyReason(now); reason != "" {
			if g.ID != grant.ID {
				reason = "ancestor " + reason
			}
			return &DelegatedGrantDeniedError{Grant: grant, Reason: reason, Err: ErrForbidden}
		}
	}
	if err := store.CheckDelegationRoot(ctx, a.st, chain[len(chain)-1], now); err != nil {
		return &DelegatedGrantDeniedError{Grant: grant, Reason: "invalid parent", Err: err}
	}
	return nil
}

func (a *LocalAdminAuth) VerifyDelegatedGrantToken(ctx context.Context, rawToken string) (*Principal, error) {
	if !strings.HasPrefix(rawToken, models.DelegationTokenPrefix+"_") {
		return nil, ErrInvalidToken
	}
	g, err := a.st.GetDelegatedGrantByTokenHash(ctx, a.HashToken(rawToken))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if err := a.validateDelegatedGrant(ctx, *g, a.now().UTC()); err != nil {
		return nil, err
	}
	p := &Principal{
		Kind: PrincipalDelegated, ID: g.ID, WorkspaceID: g.WorkspaceID, Name: g.ChildSubject,
		Permissions: slices.Clone(g.AllowedPerms), TokenPermissions: slices.Clone(g.AllowedPerms),
		ExpiresAt: &g.ExpiresAt, Delegation: g.Binding(),
	}
	p.IndexPermissions()
	return p, nil
}

func (a *LocalAdminAuth) ConsumeDelegatedGrant(ctx context.Context, binding *models.DelegatedGrantBinding, toolName string) (*store.ConsumeDelegatedGrantResult, error) {
	if binding == nil || binding.GrantID == "" || binding.WorkspaceID == "" {
		return nil, ErrForbidden
	}
	return a.st.ConsumeDelegatedGrant(ctx, store.ConsumeDelegatedGrantParams{
		WorkspaceID: binding.WorkspaceID, GrantID: binding.GrantID, ToolName: delegationText(toolName),
		BuildAudit: delegationAudit(""), NowFunc: a.now,
	})
}

func (a *LocalAdminAuth) RevokeDelegatedGrant(ctx context.Context, workspaceID, grantID, actorIdentity, reason string) (*store.RevokeDelegatedGrantResult, error) {
	return a.st.RevokeDelegatedGrant(ctx, store.RevokeDelegatedGrantParams{
		WorkspaceID: workspaceID, GrantID: grantID, Reason: delegationText(reason),
		BuildAudit: delegationAudit(actorIdentity), NowFunc: a.now,
	})
}

func (a *LocalAdminAuth) RevokeDelegatedGrantsByParentPrincipal(ctx context.Context, workspaceID, principalType, principalID, actorIdentity, reason string) (*store.RevokeDelegatedGrantResult, error) {
	return a.st.RevokeDelegatedGrantsByParentPrincipal(ctx, store.RevokeDelegatedGrantsByPrincipalParams{
		WorkspaceID: workspaceID, ParentPrincipalType: principalType, ParentPrincipalID: principalID,
		Reason: delegationText(reason), BuildAudit: delegationAudit(actorIdentity), NowFunc: a.now,
	})
}

func (a *LocalAdminAuth) RecordDelegationDenial(ctx context.Context, grant models.DelegatedGrant, toolName, reason string) (*models.DelegationReceipt, error) {
	r := store.NewDelegationReceipt(grant, models.DelegationEventDenied, delegationText(toolName), delegationText(reason), a.now())
	receipt, _, err := a.st.RecordDelegationReceipt(ctx, store.RecordDelegationReceiptParams{Receipt: r, BuildAudit: delegationAudit("")})
	return receipt, err
}

func (a *LocalAdminAuth) GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error) {
	return a.st.GetDelegatedGrant(ctx, workspaceID, grantID)
}

func (a *LocalAdminAuth) ListDelegatedGrants(ctx context.Context, workspaceID string, filter store.DelegatedGrantFilter) ([]models.DelegatedGrant, error) {
	return a.st.ListDelegatedGrants(ctx, workspaceID, filter)
}

func (a *LocalAdminAuth) ListDelegationReceipts(ctx context.Context, workspaceID string, filter store.DelegationReceiptFilter) ([]models.DelegationReceipt, error) {
	return a.st.ListDelegationReceipts(ctx, workspaceID, filter)
}
