package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type mintDelegatedGrantBody struct {
	WorkspaceID   string                         `json:"workspace_id,omitempty"`
	ChildSubject  string                         `json:"child_subject"`
	AllowedTools  []string                       `json:"allowed_tools"`
	AllowedPerms  []string                       `json:"allowed_perms"`
	ResourceScope models.DelegationResourceScope `json:"resource_scope"`
	TTL           *string                        `json:"ttl,omitempty"`
	TTLSeconds    *int                           `json:"ttl_seconds,omitempty"`
	ExpiresAt     *string                        `json:"expires_at,omitempty"`
	SingleUse     *bool                          `json:"single_use,omitempty"`
	MaxUses       int                            `json:"max_uses,omitempty"`
}

func (s *Server) registerDelegationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/delegation/grants", withNoStore(s.withDelegationMint(s.handleMintDelegatedGrant)))
	mux.HandleFunc("GET /api/v1/delegation/grants", s.withPerm("", s.handleListDelegatedGrants))
	mux.HandleFunc("DELETE /api/v1/delegation/grants/{id}", s.withPerm("", s.handleRevokeDelegatedGrant))
	mux.HandleFunc("GET /api/v1/delegation/receipts", s.withPerm("", s.handleListDelegationReceipts))
}

func (s *Server) withDelegationMint(next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.userPrincipal(r)
		if err != nil {
			var denied *auth.DelegatedGrantDeniedError
			if errors.As(err, &denied) {
				_, _ = s.auth.RecordDelegationDenial(r.Context(), denied.Grant, "delegation.mint", denied.Reason)
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			if errors.Is(err, auth.ErrForbidden) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if p == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if p.IsCaseToken() {
			writeError(w, http.StatusForbidden, "forbidden: case-scoped token cannot delegate")
			return
		}
		if p.Kind == auth.PrincipalAgent {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if crossOriginBlocked(r, p) && s.checkCrossOrigin(r) != nil {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if p.IsDelegatedGrant() && !p.DelegatedWorkspaceAllowed(r) {
			if grant, gerr := s.auth.GetDelegatedGrant(r.Context(), p.WorkspaceID, p.ID); gerr == nil && grant != nil {
				_, _ = s.auth.RecordDelegationDenial(r.Context(), *grant, "delegation.mint", "workspace mismatch")
			}
			writeError(w, http.StatusForbidden, "forbidden: workspace mismatch")
			return
		}
		next(w, r, p)
	}
}

func (s *Server) handleMintDelegatedGrant(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	denyMint := func(status int, msg, reason string) {
		if p.IsDelegatedGrant() {
			if grant, gerr := s.auth.GetDelegatedGrant(r.Context(), p.WorkspaceID, p.ID); gerr == nil && grant != nil {
				_, _ = s.auth.RecordDelegationDenial(r.Context(), *grant, "delegation.mint", reason)
			}
		}
		writeError(w, status, msg)
	}
	var body mintDelegatedGrantBody
	if err := decodeStrictJSON(w, r, &body, defaultBodyLimit); err != nil {
		denyMint(http.StatusBadRequest, "invalid request body", "invalid request body")
		return
	}
	if body.TTL != nil && body.TTLSeconds != nil {
		denyMint(http.StatusBadRequest, "specify only one of ttl and ttl_seconds", "invalid delegation lifetime")
		return
	}
	req := auth.MintDelegatedGrantRequest{
		WorkspaceID:   body.WorkspaceID,
		ChildSubject:  body.ChildSubject,
		AllowedTools:  body.AllowedTools,
		AllowedPerms:  body.AllowedPerms,
		ResourceScope: body.ResourceScope,
	}
	if body.TTL == nil && body.TTLSeconds == nil && body.ExpiresAt == nil {
		req.TTL = models.DefaultDelegationTTL
	}
	if body.TTL != nil {
		ttl, err := time.ParseDuration(strings.TrimSpace(*body.TTL))
		if err != nil || ttl <= 0 || ttl > models.MaxDelegationTTL {
			denyMint(http.StatusBadRequest, "invalid delegation ttl", "invalid delegation lifetime")
			return
		}
		req.TTL = ttl
	}
	if body.TTLSeconds != nil {
		seconds := *body.TTLSeconds
		if seconds <= 0 || seconds > int(models.MaxDelegationTTL/time.Second) {
			denyMint(http.StatusBadRequest, "invalid delegation ttl_seconds", "invalid delegation lifetime")
			return
		}
		req.TTL = time.Duration(seconds) * time.Second
	}
	if body.ExpiresAt != nil {
		expires, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*body.ExpiresAt))
		if err != nil || expires.IsZero() || !expires.After(s.currentTime()) {
			denyMint(http.StatusBadRequest, "invalid expires_at", "invalid delegation lifetime")
			return
		}
		req.ExpiresAt = expires.UTC()
	}
	if body.MaxUses < 0 {
		denyMint(http.StatusBadRequest, "invalid max_uses", "invalid max_uses")
		return
	}
	switch {
	case body.SingleUse != nil:
		if *body.SingleUse && body.MaxUses > 1 {
			denyMint(http.StatusBadRequest, "single_use grants cannot set max_uses above 1", "invalid max_uses")
			return
		}
		if !*body.SingleUse && body.MaxUses <= 0 {
			denyMint(http.StatusBadRequest, "max_uses is required when single_use is false", "invalid max_uses")
			return
		}
		req.SingleUse = *body.SingleUse
		req.MaxUses = body.MaxUses
	case body.MaxUses == 0:
		req.SingleUse = true
		req.MaxUses = 1
	case body.MaxUses == 1:
		req.SingleUse = true
		req.MaxUses = 1
	default:
		req.SingleUse = false
		req.MaxUses = body.MaxUses
	}
	res, err := s.auth.MintDelegatedGrant(r.Context(), p, req)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrDelegationTTLExceeded):
			denyMint(http.StatusBadRequest, "invalid delegation lifetime", err.Error())
		case errors.Is(err, auth.ErrInvalidName):
			denyMint(http.StatusBadRequest, "invalid child_subject", err.Error())
		case errors.Is(err, auth.ErrDelegationCaseTokenForbidden),
			errors.Is(err, auth.ErrDelegationDepthExceeded),
			errors.Is(err, auth.ErrDelegationScopeEscalation),
			errors.Is(err, auth.ErrForbidden):
			denyMint(http.StatusForbidden, "forbidden", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "unable to mint delegated grant")
		}
		return
	}
	if res == nil {
		writeError(w, http.StatusInternalServerError, "unable to mint delegated grant")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"grant":   res.Grant,
		"token":   res.Token,
		"receipt": res.Receipt,
	})
}

func callerPrincipalID(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.Kind == auth.PrincipalUser {
		return firstNonEmpty(p.UserID, p.ID)
	}
	return p.ID
}

func callerOwnsDelegatedGrant(p *auth.Principal, g *models.DelegatedGrant) bool {
	return p != nil && g != nil && g.ParentPrincipalType == string(p.Kind) && g.ParentPrincipalID == callerPrincipalID(p)
}

func parseOptionalNonNegativeInt(q map[string][]string, key string) (int, bool, bool) {
	raw := strings.TrimSpace(firstQueryValue(q, key))
	if raw == "" {
		return 0, true, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false, false
	}
	return n, true, true
}

func firstQueryValue(q map[string][]string, key string) string {
	if values := q[key]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func (s *Server) handleListDelegatedGrants(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	filter := store.DelegatedGrantFilter{
		RootGrantID:   strings.TrimSpace(query.Get("root_grant_id")),
		ParentGrantID: strings.TrimSpace(query.Get("parent_grant_id")),
		ChildSubject:  strings.TrimSpace(query.Get("child_subject")),
		Now:           s.currentTime(),
	}
	if raw := strings.TrimSpace(query.Get("active_only")); raw != "" {
		active, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid active_only")
			return
		}
		filter.ActiveOnly = active
	}
	limit, ok, valid := parseOptionalNonNegativeInt(r.URL.Query(), "limit")
	if !valid || !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	filter.Limit = limit
	offset, ok, valid := parseOptionalNonNegativeInt(r.URL.Query(), "offset")
	if !valid || !ok {
		writeError(w, http.StatusBadRequest, "invalid offset")
		return
	}
	filter.Offset = offset
	if !p.HasPermission(models.PermKeysManage) {
		filter.ParentPrincipalType = string(p.Kind)
		filter.ParentPrincipalID = callerPrincipalID(p)
	}
	grants, err := s.auth.ListDelegatedGrants(r.Context(), p.WorkspaceID, filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list delegated grants")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": nonNil(grants)})
}

func (s *Server) handleRevokeDelegatedGrant(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	grantID := strings.TrimSpace(r.PathValue("id"))
	if grantID == "" {
		writeError(w, http.StatusBadRequest, "grant id is required")
		return
	}
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	if reason == "" {
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decodeOptionalBody(w, r, &body, defaultBodyLimit); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		reason = strings.TrimSpace(body.Reason)
	}
	ctx := r.Context()
	grant, err := s.auth.GetDelegatedGrant(ctx, p.WorkspaceID, grantID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "delegated grant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load delegated grant")
		return
	}
	if !p.HasPermission(models.PermKeysManage) {
		if !callerOwnsDelegatedGrant(p, grant) {
			root := grant
			if grant.RootGrantID != "" && grant.RootGrantID != grant.ID {
				root, err = s.auth.GetDelegatedGrant(ctx, p.WorkspaceID, grant.RootGrantID)
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusForbidden, "forbidden")
					return
				}
				if err != nil {
					writeError(w, http.StatusInternalServerError, "unable to load delegated grant")
					return
				}
			}
			if !callerOwnsDelegatedGrant(p, root) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
		}
	}
	actor := firstNonEmpty(p.Email, p.Name, p.ClientID, string(p.Kind)+":"+callerPrincipalID(p))
	res, err := s.auth.RevokeDelegatedGrant(ctx, p.WorkspaceID, grantID, actor, reason)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "delegated grant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to revoke delegated grant")
		return
	}
	revokedCount := 0
	revokedIDs := []string{}
	receipts := []models.DelegationReceipt{}
	if res != nil {
		revokedCount = res.RevokedCount
		revokedIDs = nonNil(res.RevokedGrantIDs)
		receipts = nonNil(res.Receipts)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"revoked_count":     revokedCount,
		"revoked_grant_ids": revokedIDs,
		"receipts":          receipts,
	})
}

func (s *Server) handleListDelegationReceipts(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	query := r.URL.Query()
	childIdentity := strings.TrimSpace(query.Get("child_identity"))
	if childIdentity == "" {
		childIdentity = strings.TrimSpace(query.Get("child_subject"))
	}
	filter := store.DelegationReceiptFilter{
		GrantID:       strings.TrimSpace(query.Get("grant_id")),
		RootGrantID:   strings.TrimSpace(query.Get("root_grant_id")),
		ParentGrantID: strings.TrimSpace(query.Get("parent_grant_id")),
		ChildIdentity: childIdentity,
		EventType:     strings.TrimSpace(query.Get("event_type")),
		ToolName:      strings.TrimSpace(query.Get("tool_name")),
		Outcome:       strings.TrimSpace(query.Get("outcome")),
	}
	limit, ok, valid := parseOptionalNonNegativeInt(r.URL.Query(), "limit")
	if !valid || !ok {
		writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	filter.Limit = limit
	offset, ok, valid := parseOptionalNonNegativeInt(r.URL.Query(), "offset")
	if !valid || !ok {
		writeError(w, http.StatusBadRequest, "invalid offset")
		return
	}
	filter.Offset = offset
	if !p.HasPermission(models.PermKeysManage) {
		filter.ParentIdentity = string(p.Kind) + ":" + callerPrincipalID(p)
	}
	receipts, err := s.auth.ListDelegationReceipts(r.Context(), p.WorkspaceID, filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list delegation receipts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipts": nonNil(receipts)})
}
