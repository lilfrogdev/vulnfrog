package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var workspaceSlugPattern = regexp.MustCompile(`^[a-z0-9_-]+$`)

type acceptInviteResult struct {
	Workspace    models.Workspace `json:"workspace"`
	Role         string           `json:"role"`
	Email        string           `json:"email"`
	UserID       string           `json:"user_id"`
	Created      bool             `json:"created"`
	LoginCommand string           `json:"login_command,omitempty"`
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	if p.AllWorkspaces && p.UserID != "" {
		list, err := s.store.ListUserWorkspaces(ctx, p.UserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to list workspaces")
			return
		}
		if len(p.TokenPermissions) > 0 {
			for i := range list {
				list[i].Permissions = models.IntersectPermissions(list[i].Permissions, p.TokenPermissions)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"workspaces": nonNil(list)})
		return
	}
	ws, err := s.store.GetWorkspace(ctx, p.WorkspaceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "workspace not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load workspace")
		return
	}
	hostCount, err := s.store.CountHosts(ctx, p.WorkspaceID)
	if err != nil {
		hostCount = 0
	}
	summary := models.WorkspaceSummary{
		ID:          ws.ID,
		Name:        ws.Name,
		RoleName:    p.Role,
		Permissions: nonNil(p.Permissions),
		HostCount:   hostCount,
		CreatedAt:   ws.CreatedAt,
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": []models.WorkspaceSummary{summary}})
}

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !callerCanGrantPermissions(p, models.AllPermissions()) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	ctx := r.Context()
	if _, err := s.store.GetWorkspaceByName(ctx, name); err == nil {
		writeError(w, http.StatusConflict, "workspace name already exists")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "unable to check workspace name")
		return
	}

	wsID := ""
	if slug := strings.ToLower(strings.TrimSpace(req.Slug)); slug != "" {
		if !workspaceSlugPattern.MatchString(slug) {
			writeError(w, http.StatusBadRequest, "invalid slug")
			return
		}
		wsID = "ws_" + slug
		if _, err := s.store.GetWorkspace(ctx, wsID); err == nil {
			writeError(w, http.StatusConflict, "workspace already exists")
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "unable to check workspace")
			return
		}
	} else {
		wsID = id.New("ws")
	}

	ws := models.Workspace{ID: wsID, Name: name, CreatedAt: time.Now().UTC()}
	if err := s.store.EnsureWorkspace(ctx, ws); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create workspace")
		return
	}
	if p.UserID != "" {
		ownerRole, err := s.store.GetWorkspaceRoleByName(ctx, ws.ID, models.SystemRoleOwner)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to load owner role")
			return
		}
		if err := s.store.UpsertWorkspaceMember(ctx, ws.ID, p.UserID, ownerRole.ID); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to add workspace owner")
			return
		}
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "workspace.create", "workspace", ws.ID, "success", "created workspace")
	writeJSON(w, http.StatusCreated, map[string]any{"workspace": ws})
}

func (s *Server) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx := r.Context()
	target, err := s.lookupWorkspace(ctx, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "workspace not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load workspace")
		return
	}
	targetP, err := s.auth.ResolvePrincipalWorkspace(ctx, p, target.ID)
	if err != nil || !targetP.HasPermission(models.PermWorkspaceManage) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	const maxAuditDestRetries = 16
	excluded := map[string]struct{}{}
	for attempt := 0; attempt < maxAuditDestRetries; attempt++ {
		auditWS, globalFallback, err := s.resolveDeleteWorkspaceAuditTarget(ctx, p, target.ID, excluded)
		if err != nil {
			if errors.Is(err, store.ErrLastWorkspace) {
				writeError(w, http.StatusBadRequest, "cannot delete the last workspace")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to resolve audit workspace")
			return
		}
		resourceID := target.ID
		if globalFallback {
			resourceID = opaqueDeletedWorkspaceID(target.ID)
		}
		event := s.buildAuditEvent(auditWS, p, "workspace.delete", "workspace", resourceID, "success", "deleted workspace", globalFallback)
		normEvent, auditParams, err := s.auditService().PrepareGovernanceAudit(event)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to delete workspace")
			return
		}
		unlockAll, err := s.acquireAllHostWriteLocks(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "request canceled")
			return
		}
		res, err := s.store.DeleteWorkspaceWithAudit(ctx, target.ID, auditParams)
		if err == nil {
			if s.behavioral != nil {
				s.behavioral.ResetWorkspace(target.ID)
			}
			if s.ebpfBaselines != nil {
				s.ebpfBaselines.ResetWorkspace(target.ID)
			}
			if s.overseer != nil {
				s.overseer.DeleteWorkspace(target.ID)
			}
			s.deleteWorkspaceDecoyWindows(target.ID)
		}
		unlockAll()
		if errors.Is(err, store.ErrAuditWorkspaceNotFound) {
			excluded[auditWS] = struct{}{}
			continue
		}
		if err != nil {
			switch {
			case errors.Is(err, store.ErrLastWorkspace):
				writeError(w, http.StatusBadRequest, "cannot delete the last workspace")
			case errors.Is(err, store.ErrNotFound):
				writeError(w, http.StatusNotFound, "workspace not found")
			default:
				writeError(w, http.StatusInternalServerError, "unable to delete workspace")
			}
			return
		}
		if entry, deliverErr := s.auditService().DeliverRecorded(ctx, normEvent, res); deliverErr != nil {
			eventID := normEvent.ID
			if entry != nil {
				eventID = entry.EventID
			}
			log.Printf("audit: immediate delivery failed for %s: %v", eventID, collectors.ScrubSecrets(deliverErr.Error()))
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	log.Printf("audit: workspace.delete exhausted audit destinations for %s", target.ID)
	writeError(w, http.StatusInternalServerError, "unable to delete workspace")
}

func opaqueDeletedWorkspaceID(workspaceID string) string {
	sum := sha256.Sum256([]byte("workspace:" + workspaceID))
	return "ws_sha256_" + hex.EncodeToString(sum[:16])
}

func (s *Server) resolveDeleteWorkspaceAuditTarget(ctx context.Context, p *auth.Principal, deletedWorkspaceID string, excluded map[string]struct{}) (string, bool, error) {
	isExcluded := func(wsID string) bool {
		if wsID == "" || wsID == deletedWorkspaceID {
			return true
		}
		_, skip := excluded[wsID]
		return skip
	}
	type candidate struct {
		id        string
		createdAt time.Time
	}
	selectBest := func(candidates []candidate) string {
		best := ""
		var bestAt time.Time
		for _, c := range candidates {
			if isExcluded(c.id) {
				continue
			}
			if c.id == models.DefaultWorkspaceID {
				return c.id
			}
			if best == "" || c.createdAt.Before(bestAt) || (c.createdAt.Equal(bestAt) && c.id < best) {
				best, bestAt = c.id, c.createdAt
			}
		}
		return best
	}

	if p != nil && !isExcluded(p.WorkspaceID) {
		if _, err := s.store.GetWorkspace(ctx, p.WorkspaceID); err == nil {
			return p.WorkspaceID, false, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", false, err
		}
	}
	if p != nil && p.UserID != "" && p.Kind != auth.PrincipalAPIKey {
		memberships, err := s.store.ListUserWorkspaces(ctx, p.UserID)
		if err != nil {
			return "", false, err
		}
		candidates := make([]candidate, 0, len(memberships))
		for _, m := range memberships {
			candidates = append(candidates, candidate{id: m.ID, createdAt: m.CreatedAt})
		}
		if best := selectBest(candidates); best != "" {
			return best, false, nil
		}
	}
	workspaces, err := s.store.ListWorkspaces(ctx)
	if err != nil {
		return "", false, err
	}
	candidates := make([]candidate, 0, len(workspaces))
	for _, ws := range workspaces {
		candidates = append(candidates, candidate{id: ws.ID, createdAt: ws.CreatedAt})
	}
	if best := selectBest(candidates); best != "" {
		return best, true, nil
	}
	return "", false, store.ErrLastWorkspace
}

func (s *Server) handleMoveHost(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		TargetWorkspaceID string `json:"target_workspace_id"`
		Workspace         string `json:"workspace"`
		TargetWorkspace   string `json:"target_workspace"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ref := firstNonEmpty(req.TargetWorkspaceID, req.TargetWorkspace, req.Workspace)
	if ref == "" {
		writeError(w, http.StatusBadRequest, "target workspace is required")
		return
	}
	ctx := r.Context()
	target, err := s.lookupWorkspace(ctx, ref)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load target workspace")
		return
	}
	targetP, err := s.auth.ResolvePrincipalWorkspace(ctx, p, target.ID)
	if err != nil || !targetP.HasPermission(models.PermHostsMove) {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	hostID := r.PathValue("id")
	unlockHost, err := s.acquireHostWriteLock(ctx, p.WorkspaceID, hostID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "request canceled")
		return
	}
	err = s.store.MoveHost(ctx, p.WorkspaceID, target.ID, hostID)
	if err == nil && p.WorkspaceID != target.ID {
		if s.behavioral != nil {
			s.behavioral.ResetHost(hostID)
		}
		if s.ebpfBaselines != nil {
			s.ebpfBaselines.ResetHost(hostID)
		}
		if s.overseer != nil {
			s.overseer.DeleteHost(p.WorkspaceID, hostID)
		}
	}
	unlockHost()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "host not found")
			return
		}
		if errors.Is(err, store.ErrHostTokenOverlapActive) {
			writeError(w, http.StatusConflict, "cannot move host while agent token overlap is active")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to move host")
		return
	}
	now := time.Now().UTC()
	s.wakeAnalysisWorkers()
	s.recordFleetPosture(ctx, p.WorkspaceID, now)
	s.recordFleetPosture(ctx, target.ID, now)
	s.recordAudit(ctx, p.WorkspaceID, p, "host.move", "host", hostID, "success", "moved host to another workspace")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"host_id":           hostID,
		"from_workspace_id": p.WorkspaceID,
		"to_workspace_id":   target.ID,
	})
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	roles, err := s.store.ListWorkspaceRoles(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list roles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": nonNil(roles)})
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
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
	if _, reserved := models.SystemRolePermissions(name); reserved {
		writeError(w, http.StatusConflict, "role name is reserved")
		return
	}
	perms, err := models.NormalizePermissions(req.Permissions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(perms) == 0 {
		writeError(w, http.StatusBadRequest, "at least one permission is required")
		return
	}
	if !callerCanGrantPermissions(p, perms) {
		writeError(w, http.StatusForbidden, "forbidden: cannot grant permissions you do not hold")
		return
	}
	ctx := r.Context()
	now := time.Now().UTC()
	role := models.WorkspaceRole{
		ID:          id.New("rol"),
		WorkspaceID: p.WorkspaceID,
		Name:        name,
		Description: strings.TrimSpace(req.Description),
		Permissions: perms,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	created, err := s.store.CreateWorkspaceRoleAuthorized(ctx, s.mutationActorFromRequest(r, p), role)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "role already exists")
		default:
			writeError(w, http.StatusInternalServerError, "unable to create role")
		}
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "role.create", "role", created.ID, "success", "created role")
	writeJSON(w, http.StatusCreated, map[string]any{"role": created})
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Name        *string   `json:"name"`
		Description *string   `json:"description"`
		Permissions *[]string `json:"permissions"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	patch := store.RolePatch{Description: req.Description}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		if _, reserved := models.SystemRolePermissions(name); reserved {
			writeError(w, http.StatusConflict, "role name is reserved")
			return
		}
		patch.Name = &name
	}
	if req.Permissions != nil {
		perms, err := models.NormalizePermissions(*req.Permissions)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(perms) == 0 {
			writeError(w, http.StatusBadRequest, "at least one permission is required")
			return
		}
		if !callerCanGrantPermissions(p, perms) {
			writeError(w, http.StatusForbidden, "forbidden: cannot grant permissions you do not hold")
			return
		}
		patch.Permissions = &perms
	}
	ctx := r.Context()
	updated, err := s.store.UpdateWorkspaceRoleAuthorized(ctx, s.mutationActorFromRequest(r, p), p.WorkspaceID, r.PathValue("id"), patch)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrRoleHasPendingInvites):
			writeError(w, http.StatusConflict, "cannot expand role permissions while pending invitations exist; revoke or reissue invites first")
		case errors.Is(err, store.ErrSystemRole):
			writeError(w, http.StatusBadRequest, "system role cannot be modified")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "role already exists")
		case errors.Is(err, store.ErrInUse):
			writeError(w, http.StatusConflict, "role is in use")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "role not found")
		default:
			writeError(w, http.StatusInternalServerError, "unable to update role")
		}
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "role.update", "role", updated.ID, "success", "updated role")
	writeJSON(w, http.StatusOK, map[string]any{"role": updated})
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	roleID := r.PathValue("id")
	err := s.store.DeleteWorkspaceRoleAuthorized(r.Context(), s.mutationActorFromRequest(r, p), p.WorkspaceID, roleID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "role not found")
		case errors.Is(err, store.ErrSystemRole):
			writeError(w, http.StatusBadRequest, "system role cannot be deleted")
		case errors.Is(err, store.ErrInUse):
			writeError(w, http.StatusConflict, "role is assigned to members or invites")
		default:
			writeError(w, http.StatusInternalServerError, "unable to delete role")
		}
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "role.delete", "role", roleID, "success", "deleted role")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	members, err := s.store.ListWorkspaceMembers(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list members")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": nonNil(members)})
}

func (s *Server) handleUpdateMember(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		RoleID   string `json:"role_id"`
		RoleName string `json:"role_name"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	role, err := s.resolveWorkspaceRole(ctx, p.WorkspaceID, req.RoleID, req.RoleName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, errMissingRole) {
			writeError(w, http.StatusBadRequest, "role not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load role")
		return
	}
	userID := r.PathValue("user_id")
	if !callerCanGrantPermissions(p, role.Permissions) {
		writeError(w, http.StatusForbidden, "forbidden: cannot grant permissions you do not hold")
		return
	}
	member, err := s.store.UpdateWorkspaceMemberAuthorized(ctx, s.mutationActorFromRequest(r, p), p.WorkspaceID, userID, role.ID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrLastOwner):
			writeError(w, http.StatusConflict, "cannot demote the last workspace owner")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "member not found")
		default:
			writeError(w, http.StatusInternalServerError, "unable to update member")
		}
		return
	}
	s.recordAudit(ctx, p.WorkspaceID, p, "member.update", "member", userID, "success", "updated workspace member")
	writeJSON(w, http.StatusOK, map[string]any{"member": member})
}

func (s *Server) handleDeleteMember(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	userID := r.PathValue("user_id")
	err := s.store.DeleteWorkspaceMemberAuthorized(r.Context(), s.mutationActorFromRequest(r, p), p.WorkspaceID, userID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "member not found")
		case errors.Is(err, store.ErrLastOwner):
			writeError(w, http.StatusConflict, "cannot remove the last workspace owner")
		default:
			writeError(w, http.StatusInternalServerError, "unable to remove member")
		}
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "member.delete", "member", userID, "success", "removed workspace member")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	invites, err := s.store.ListWorkspaceInvites(r.Context(), p.WorkspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to list invites")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": nonNil(invites)})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req struct {
		Email    string `json:"email"`
		RoleID   string `json:"role_id"`
		RoleName string `json:"role_name"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "valid email is required")
		return
	}
	if req.TTLHours > 8760 {
		writeError(w, http.StatusBadRequest, "ttl_hours must not exceed 8760")
		return
	}
	ctx := r.Context()
	roleName := strings.TrimSpace(req.RoleName)
	if strings.TrimSpace(req.RoleID) == "" && roleName == "" {
		roleName = models.SystemRoleMember
	}
	role, err := s.resolveWorkspaceRole(ctx, p.WorkspaceID, req.RoleID, roleName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, errMissingRole) {
			writeError(w, http.StatusBadRequest, "role not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to load role")
		return
	}
	if !callerCanGrantPermissions(p, role.Permissions) {
		writeError(w, http.StatusForbidden, "forbidden: cannot grant permissions you do not hold")
		return
	}
	ttl := req.TTLHours
	if ttl <= 0 {
		ttl = 72
	}
	raw, hash, prefix, err := s.auth.GenerateToken("vfi")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to generate invite token")
		return
	}
	now := time.Now().UTC()
	invitedBy := p.UserID
	if invitedBy == "" {
		invitedBy = p.ID
	}
	invite := models.WorkspaceInvite{
		ID:          id.New("inv"),
		WorkspaceID: p.WorkspaceID,
		Email:       email,
		RoleID:      role.ID,
		RoleName:    role.Name,
		TokenHash:   hash,
		TokenPrefix: prefix,
		InvitedBy:   invitedBy,
		ExpiresAt:   now.Add(time.Duration(ttl) * time.Hour),
		CreatedAt:   now,
	}
	created, err := s.store.CreateWorkspaceInviteAuthorized(ctx, s.mutationActorFromRequest(r, p), invite)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "invite already exists")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusBadRequest, "role not found")
		default:
			writeError(w, http.StatusInternalServerError, "unable to create invite")
		}
		return
	}
	baseURL := s.effectiveBaseURL(r)
	s.recordAudit(ctx, p.WorkspaceID, p, "invite.create", "invite", created.ID, "success", "created workspace invite")
	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":     created,
		"raw_token":  raw,
		"invite_url": baseURL + "/invite/" + raw,
	})
}

func (s *Server) handleDeleteInvite(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	inviteID := r.PathValue("id")
	err := s.store.DeleteWorkspaceInviteAuthorized(r.Context(), s.mutationActorFromRequest(r, p), p.WorkspaceID, inviteID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrForbidden):
			writeError(w, http.StatusForbidden, "forbidden")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "invite not found")
		default:
			writeError(w, http.StatusInternalServerError, "unable to delete invite")
		}
		return
	}
	s.recordAudit(r.Context(), p.WorkspaceID, p, "invite.revoke", "invite", inviteID, "success", "revoked workspace invite")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decodeBody(w, r, &req, defaultBodyLimit); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var caller *auth.Principal
	if p, err := s.auth.AuthenticateRequest(r); err == nil {
		caller = p
	}
	if caller != nil && caller.Kind == auth.PrincipalUser {
		if err := s.checkCrossOrigin(r); err != nil {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
	}
	result, status, msg := s.acceptInvite(r.Context(), req.Token, req.Password, caller, s.effectiveBaseURL(r))
	if msg != "" {
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "2")
		}
		writeError(w, status, msg)
		return
	}
	if result != nil {
		if inv, err := s.store.GetWorkspaceInviteByHash(r.Context(), s.auth.HashToken(strings.TrimSpace(req.Token))); err == nil {
			acceptedP := &auth.Principal{
				Kind:        auth.PrincipalUser,
				ID:          result.UserID,
				UserID:      result.UserID,
				Email:       result.Email,
				WorkspaceID: result.Workspace.ID,
			}
			s.recordAudit(r.Context(), result.Workspace.ID, acceptedP, "invite.accept", "invite", inv.ID, "success", "accepted workspace invite")
		}
	}
	writeJSON(w, status, result)
}

func (s *Server) acceptInvite(ctx context.Context, rawToken, password string, caller *auth.Principal, baseURL string) (*acceptInviteResult, int, string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, http.StatusBadRequest, "invite token is required"
	}
	inv, err := s.store.GetWorkspaceInviteByHash(ctx, s.auth.HashToken(rawToken))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusNotFound, "invite not found"
		}
		return nil, http.StatusInternalServerError, "unable to load invite"
	}
	now := time.Now().UTC()
	if inv.AcceptedAt != nil {
		return nil, http.StatusConflict, "invite already accepted"
	}
	if !inv.ExpiresAt.After(now) {
		return nil, http.StatusBadRequest, "invite expired"
	}
	ws, err := s.store.GetWorkspace(ctx, inv.WorkspaceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusNotFound, "workspace not found"
		}
		return nil, http.StatusInternalServerError, "unable to load workspace"
	}
	role, err := s.store.GetWorkspaceRole(ctx, inv.WorkspaceID, inv.RoleID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusNotFound, "role not found"
		}
		return nil, http.StatusInternalServerError, "unable to load role"
	}

	created := false
	user, err := s.store.GetUserByEmailGlobal(ctx, inv.Email)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusInternalServerError, "unable to load account"
		}
		prepared, perr := s.auth.PrepareUserForInvite(ctx, inv.WorkspaceID, inv.Email, password, role.Name)
		if perr != nil {
			if errors.Is(perr, auth.ErrAuthBusy) {
				return nil, http.StatusTooManyRequests, "authentication temporarily overloaded"
			}
			if errors.Is(perr, auth.ErrInvalidEmail) || errors.Is(perr, auth.ErrWeakPassword) {
				return nil, http.StatusBadRequest, perr.Error()
			}
			return nil, http.StatusInternalServerError, "unable to create account"
		}
		if cerr := s.store.AcceptWorkspaceInviteWithNewUser(ctx, inv.ID, inv.WorkspaceID, inv.RoleID, *prepared, time.Now().UTC()); cerr != nil {
			switch {
			case errors.Is(cerr, store.ErrSCIMUserDisabled):
				return nil, http.StatusForbidden, "user is not permitted to join this workspace"
			case errors.Is(cerr, store.ErrConflict):
				return nil, http.StatusConflict, "invite already accepted"
			case errors.Is(cerr, store.ErrNotFound):
				return nil, http.StatusNotFound, "invite not found"
			default:
				return nil, http.StatusInternalServerError, "unable to accept invite"
			}
		}
		user = prepared
		created = true
	} else if user == nil {
		return nil, http.StatusInternalServerError, "unable to load account"
	} else {
		if denied, derr := s.store.IsSCIMDeniedInWorkspace(ctx, inv.WorkspaceID, user.ID, user.Email); derr != nil {
			return nil, http.StatusInternalServerError, "unable to check workspace access"
		} else if denied {
			return nil, http.StatusForbidden, "user is not permitted to join this workspace"
		}
		if !(caller != nil && strings.EqualFold(caller.Email, inv.Email)) {
			if password == "" {
				return nil, http.StatusUnauthorized, "existing account password required"
			}
			ok, verr := s.auth.VerifyPasswordContext(ctx, user.PasswordHash, password)
			if verr != nil {
				if errors.Is(verr, auth.ErrAuthBusy) {
					return nil, http.StatusTooManyRequests, "authentication temporarily overloaded"
				}
				return nil, http.StatusInternalServerError, "unable to verify password"
			}
			if !ok {
				return nil, http.StatusUnauthorized, "existing account password required"
			}
		}
		if err := s.store.AcceptWorkspaceInvite(ctx, inv.ID, inv.WorkspaceID, user.ID, inv.RoleID, time.Now().UTC()); err != nil {
			switch {
			case errors.Is(err, store.ErrSCIMUserDisabled):
				return nil, http.StatusForbidden, "user is not permitted to join this workspace"
			case errors.Is(err, store.ErrConflict):
				return nil, http.StatusConflict, "invite already accepted"
			case errors.Is(err, store.ErrLastOwner):
				return nil, http.StatusConflict, "cannot demote the last workspace owner"
			case errors.Is(err, store.ErrNotFound):
				return nil, http.StatusNotFound, "invite not found"
			default:
				return nil, http.StatusInternalServerError, "unable to accept invite"
			}
		}
	}

	return &acceptInviteResult{
		Workspace:    *ws,
		Role:         role.Name,
		Email:        user.Email,
		UserID:       user.ID,
		Created:      created,
		LoginCommand: fmt.Sprintf("vulnfrog login %s", shellSingleQuote(baseURL)),
	}, http.StatusOK, ""
}

var errMissingRole = errors.New("role reference is required")

func (s *Server) mutationActorFromRequest(r *http.Request, p *auth.Principal) store.MutationActor {
	actor := mutationActorFromPrincipal(p)
	if p != nil && p.Kind == auth.PrincipalUser && s.auth != nil {
		actor.SessionID = s.auth.SessionIDFromRequest(r, p.UserID)
	}
	return actor
}

func mutationActorFromPrincipal(p *auth.Principal) store.MutationActor {
	if p == nil {
		return store.MutationActor{}
	}
	switch p.Kind {
	case auth.PrincipalUser:
		return store.MutationActor{
			Kind:          store.MutationActorUser,
			ID:            p.ID,
			UserID:        p.UserID,
			WorkspaceID:   p.WorkspaceID,
			AllWorkspaces: p.AllWorkspaces,
			PermCeiling:   append([]string(nil), p.TokenPermissions...),
		}
	case auth.PrincipalOAuth:
		return store.MutationActor{
			Kind:          store.MutationActorOAuth,
			ID:            p.ID,
			UserID:        p.UserID,
			WorkspaceID:   p.WorkspaceID,
			AllWorkspaces: p.AllWorkspaces,
			PermCeiling:   append([]string(nil), p.TokenPermissions...),
		}
	case auth.PrincipalAPIKey:
		return store.MutationActor{
			Kind:        store.MutationActorAPIKey,
			ID:          p.ID,
			WorkspaceID: p.WorkspaceID,
			PermCeiling: p.EffectivePermissions(),
		}
	default:
		return store.MutationActor{}
	}
}

// callerCanGrantPermissions reports whether the caller holds every permission being granted.
func callerCanGrantPermissions(p *auth.Principal, perms []string) bool {
	for _, perm := range perms {
		if !p.HasPermission(perm) {
			return false
		}
	}
	return true
}

func (s *Server) resolveWorkspaceRole(ctx context.Context, workspaceID, roleID, roleName string) (*models.WorkspaceRole, error) {
	roleID = strings.TrimSpace(roleID)
	roleName = strings.TrimSpace(roleName)
	switch {
	case roleID != "":
		return s.store.GetWorkspaceRole(ctx, workspaceID, roleID)
	case roleName != "":
		return s.store.GetWorkspaceRoleByName(ctx, workspaceID, roleName)
	default:
		return nil, errMissingRole
	}
}

func (s *Server) lookupWorkspace(ctx context.Context, ref string) (*models.Workspace, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, store.ErrNotFound
	}
	ws, err := s.store.GetWorkspace(ctx, ref)
	if err == nil {
		return ws, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return s.store.GetWorkspaceByName(ctx, ref)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
