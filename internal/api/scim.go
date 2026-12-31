package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/auth/scim"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func (s *Server) registerSCIMRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/scim/tokens", s.withPerm(models.PermMembersRead, s.handleListSCIMTokens))
	mux.HandleFunc("POST /api/v1/scim/tokens", withNoStore(s.withPerm(models.PermWorkspaceManage, s.handleCreateSCIMToken)))
	mux.HandleFunc("DELETE /api/v1/scim/tokens/{id}", withNoStore(s.withPerm(models.PermWorkspaceManage, s.handleRevokeSCIMToken)))
	mux.HandleFunc("GET /api/v1/scim/group-mappings", s.withPerm(models.PermMembersRead, s.handleListSCIMGroupMappings))
	mux.HandleFunc("PUT /api/v1/scim/group-mappings/{group_id}", s.withPerm(models.PermMembersManage, s.handleUpdateSCIMGroupMapping))

	handler := scim.NewHandler(scim.HandlerOptions{
		Store: s.store,
		Audit: s.auditService(),
		BaseURL: func(r *http.Request) string {
			return s.oauthBaseURL(r)
		},
		Now: s.currentTime,
	})
	handler.RegisterRoutes(mux)
}

func (s *Server) handleListSCIMTokens(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tokens, err := s.store.ListSCIMTokens(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SCIM tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": nonNil(tokens)})
}

func (s *Server) handleCreateSCIMToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name        string `json:"name"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.ExpiresDays < 0 || req.ExpiresDays > 3650 {
		writeError(w, http.StatusBadRequest, "expires_days must be between 0 and 3650")
		return
	}
	raw, hash, prefix, err := scim.GenerateSCIMToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate SCIM token")
		return
	}
	now := s.currentTime()
	creator := strings.TrimSpace(p.UserID)
	if creator == "" {
		creator = strings.TrimSpace(p.ID)
	}
	token := models.SCIMToken{
		ID:          id.New("sct"),
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		TokenHash:   hash,
		TokenPrefix: prefix,
		CreatedBy:   creator,
		CreatedAt:   now,
	}
	if req.ExpiresDays > 0 {
		expires := now.Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		token.ExpiresAt = &expires
	}
	if err := s.store.CreateSCIMToken(r.Context(), token); err != nil {
		mapEnterpriseStoreError(w, err, "unable to create SCIM token")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "scim.token.create", "scim_token", token.ID, "success", "created SCIM token")
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "raw_token": raw})
}

func (s *Server) handleRevokeSCIMToken(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tokenID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.RevokeSCIMToken(r.Context(), p.WorkspaceID, tokenID, s.currentTime()); err != nil {
		mapEnterpriseStoreError(w, err, "unable to revoke SCIM token")
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "scim.token.revoke", "scim_token", tokenID, "success", "revoked SCIM token")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": tokenID})
}

func (s *Server) handleListSCIMGroupMappings(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	groups, _, err := s.store.ListSCIMGroups(r.Context(), p.WorkspaceID, store.SCIMGroupFilter{})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list SCIM groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": nonNil(groups)})
}

func (s *Server) handleUpdateSCIMGroupMapping(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	groupID := strings.TrimSpace(r.PathValue("group_id"))
	var req struct {
		MappedRole string `json:"mapped_role"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	now := s.currentTime()
	var captured models.SecurityLogEvent
	params := store.SCIMGroupRoleParams{
		WorkspaceID: p.WorkspaceID,
		SCIMGroupID: groupID,
		MappedRole:  strings.TrimSpace(req.MappedRole),
		Now:         now,
		BuildAudit: func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, at time.Time) (store.GovernanceAuditAppendParams, error) {
			event := s.buildAuditEvent(p.WorkspaceID, p, "scim.group.role", "Group", group.ID, "success", "updated SCIM group role mapping", false)
			event.Timestamp = at
			event.Fields["display_name"] = group.DisplayName
			event.Fields["mapped_role"] = group.MappedRole
			event.Fields["revoked_users"] = strconv.Itoa(len(revocations))
			return s.prepareHostTokenGovernanceAudit(event, at, &captured)
		},
	}
	res, err := s.store.SetSCIMGroupMappedRoleAuthorized(ctx, s.mutationActorFromRequest(r, p), params)
	if err != nil {
		mapEnterpriseStoreError(w, err, "unable to update SCIM group mapping")
		return
	}
	if res != nil && res.AuditResult != nil && captured.ID != "" {
		s.deliverGovernanceAuditRecorded(ctx, captured, res.AuditResult)
	}
	writeJSON(w, http.StatusOK, res.Group)
}
