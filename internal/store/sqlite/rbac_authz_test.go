package sqlite

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type authzFixture struct {
	s           *SQLiteStore
	ws          string
	now         time.Time
	ownerRole   string
	adminRole   string
	memberRole  string
	viewerRole  string
	ownerActor  store.MutationActor
	adminActor  store.MutationActor
	memberActor store.MutationActor
}

func userActor(userID, workspaceID, sessionID string) store.MutationActor {
	return store.MutationActor{
		Kind:        store.MutationActorUser,
		ID:          userID,
		SessionID:   sessionID,
		UserID:      userID,
		WorkspaceID: workspaceID,
	}
}

func newAuthzFixture(t *testing.T) *authzFixture {
	t.Helper()
	ctx := context.Background()
	s := newTestStore(t)
	ws := models.DefaultWorkspaceID
	f := &authzFixture{s: s, ws: ws, now: time.Now().UTC().Truncate(time.Second)}
	f.ownerRole = mustRoleID(t, s, ws, models.SystemRoleOwner)
	f.adminRole = mustRoleID(t, s, ws, models.SystemRoleAdmin)
	f.memberRole = mustRoleID(t, s, ws, models.SystemRoleMember)
	f.viewerRole = mustRoleID(t, s, ws, models.SystemRoleViewer)

	seed := []struct {
		id    string
		email string
		role  string
	}{
		{"usr_owner", "owner@example.com", f.ownerRole},
		{"usr_admin", "admin@example.com", f.adminRole},
		{"usr_member", "member@example.com", f.memberRole},
		{"usr_viewer", "viewer@example.com", f.viewerRole},
	}
	for _, u := range seed {
		mustUser(t, s, ws, u.id, u.email)
		if err := s.UpsertWorkspaceMember(ctx, ws, u.id, u.role); err != nil {
			t.Fatalf("assign role to %s: %v", u.id, err)
		}
		if err := s.CreateAuthSession(ctx, models.AuthSession{
			ID:          "ses_" + u.id,
			UserID:      u.id,
			WorkspaceID: ws,
			CreatedAt:   f.now,
			ExpiresAt:   f.now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create session for %s: %v", u.id, err)
		}
	}
	f.ownerActor = userActor("usr_owner", ws, "ses_usr_owner")
	f.adminActor = userActor("usr_admin", ws, "ses_usr_admin")
	f.memberActor = userActor("usr_member", ws, "ses_usr_member")
	return f
}

func (f *authzFixture) addMember(t *testing.T, userID, roleID string) {
	t.Helper()
	mustUser(t, f.s, f.ws, userID, userID+"@example.com")
	if err := f.s.UpsertWorkspaceMember(context.Background(), f.ws, userID, roleID); err != nil {
		t.Fatalf("add member %s: %v", userID, err)
	}
}

func TestAuthorizedMemberMutations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	f.addMember(t, "usr_target", f.viewerRole)
	f.addMember(t, "usr_gone", f.viewerRole)

	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.memberActor, f.ws, "usr_target", f.memberRole); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor update error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_missing", f.memberRole); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update absent member error = %v, want ErrNotFound", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_target", f.ownerRole); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin promote to owner error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_owner", f.memberRole); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin demote owner error = %v, want ErrForbidden", err)
	}

	updated, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_target", f.adminRole)
	if err != nil {
		t.Fatalf("admin promote to equal-authority role: %v", err)
	}
	if updated.RoleID != f.adminRole || updated.RoleName != models.SystemRoleAdmin || updated.UserID != "usr_target" {
		t.Fatalf("updated member = %+v", updated)
	}

	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_owner", f.adminRole); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("demote last owner error = %v, want ErrLastOwner", err)
	}
	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_owner"); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("delete last owner error = %v, want ErrLastOwner", err)
	}

	f.addMember(t, "usr_owner2", f.ownerRole)
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_owner2", f.adminRole); err != nil {
		t.Fatalf("demote non-last owner: %v", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_owner2", f.ownerRole); err != nil {
		t.Fatalf("promote equal-authority owner: %v", err)
	}
	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_owner2"); err != nil {
		t.Fatalf("delete non-last owner: %v", err)
	}
	if _, err := f.s.GetWorkspaceMember(ctx, f.ws, "usr_owner2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted owner lookup error = %v, want ErrNotFound", err)
	}

	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_owner"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin delete owner error = %v, want ErrForbidden", err)
	}
	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete absent member error = %v, want ErrNotFound", err)
	}
	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.memberActor, f.ws, "usr_gone"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor delete error = %v, want ErrForbidden", err)
	}

	const otherWS = "ws_other"
	if err := f.s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	if err := f.s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_gone", UserID: "usr_gone", WorkspaceID: f.ws, CreatedAt: f.now, ExpiresAt: f.now.Add(time.Hour)}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := f.s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_gone_other", UserID: "usr_gone", WorkspaceID: otherWS, CreatedAt: f.now, ExpiresAt: f.now.Add(time.Hour)}); err != nil {
		t.Fatalf("create other session: %v", err)
	}
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_gone", TokenHash: "hash_gone", UserID: "usr_gone", WorkspaceID: f.ws,
		Permissions: []string{models.PermHostsRead}, ExpiresAt: f.now.Add(time.Hour), CreatedAt: f.now,
	}); err != nil {
		t.Fatalf("create oauth token: %v", err)
	}

	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_gone"); err != nil {
		t.Fatalf("delete member: %v", err)
	}
	if _, err := f.s.GetWorkspaceMember(ctx, f.ws, "usr_gone"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted member lookup error = %v, want ErrNotFound", err)
	}
	session, err := f.s.GetAuthSession(ctx, "ses_gone")
	if err != nil || session.RevokedAt == nil {
		t.Fatalf("revoked session = %+v, %v", session, err)
	}
	otherSession, err := f.s.GetAuthSession(ctx, "ses_gone_other")
	if err != nil || otherSession.RevokedAt != nil {
		t.Fatalf("other workspace session = %+v, %v, want not revoked", otherSession, err)
	}
	token, err := f.s.GetOAuthTokenByAccessHash(ctx, "hash_gone")
	if err != nil || token.RevokedAt == nil {
		t.Fatalf("revoked oauth token = %+v, %v", token, err)
	}
}

func TestAuthorizedRoleMutations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	adminRoleObj, err := f.s.GetWorkspaceRoleByName(ctx, f.ws, models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("get admin role: %v", err)
	}

	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.memberActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "member_created", Permissions: []string{models.PermHostsRead},
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor create role error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "too_wide", Permissions: []string{models.PermWorkspaceManage},
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin escalate create error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "Owner", Permissions: []string{models.PermHostsRead},
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reserved role name error = %v, want ErrConflict", err)
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "   ", Permissions: []string{models.PermHostsRead},
	}); err == nil {
		t.Fatal("empty role name accepted")
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "no_perms",
	}); err == nil {
		t.Fatal("role with no permissions accepted")
	}

	auditor, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws,
		Name:        "  auditor  ",
		Description: "reads",
		Permissions: []string{models.PermFindingsRead, models.PermHostsRead, models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create auditor role: %v", err)
	}
	if auditor.ID == "" || auditor.Name != "auditor" || auditor.IsSystem || len(auditor.Permissions) != 2 {
		t.Fatalf("created auditor = %+v", auditor)
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "AUDITOR", Permissions: []string{models.PermHostsRead},
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate role name error = %v, want ErrConflict", err)
	}

	clone, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "admin_clone", Permissions: append([]string(nil), adminRoleObj.Permissions...),
	})
	if err != nil {
		t.Fatalf("create equal-authority role: %v", err)
	}
	sameDesc := "equal authority"
	cloneUpdated, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, clone.ID, store.RolePatch{
		Description: &sameDesc,
		Permissions: &adminRoleObj.Permissions,
	})
	if err != nil {
		t.Fatalf("update equal-authority role: %v", err)
	}
	if cloneUpdated.Description != sameDesc || len(cloneUpdated.Permissions) != len(adminRoleObj.Permissions) {
		t.Fatalf("equal-authority updated role = %+v", cloneUpdated)
	}

	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.memberActor, f.ws, auditor.ID, store.RolePatch{Description: &sameDesc}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor update role error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, f.ownerRole, store.RolePatch{Description: &sameDesc}); !errors.Is(err, store.ErrSystemRole) {
		t.Fatalf("update system role error = %v, want ErrSystemRole", err)
	}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, "rol_missing", store.RolePatch{Description: &sameDesc}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing role error = %v, want ErrNotFound", err)
	}
	widePerms := []string{models.PermHostsRead, models.PermWorkspaceManage}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Permissions: &widePerms}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin expand beyond authority error = %v, want ErrForbidden", err)
	}
	for _, name := range []string{"Member", "ADMIN_CLONE"} {
		badName := name
		if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Name: &badName}); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("rename to %q error = %v, want ErrConflict", name, err)
		}
	}
	empty := "   "
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Name: &empty}); err == nil {
		t.Fatal("empty patched role name accepted")
	}
	noPerms := []string{}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Permissions: &noPerms}); err == nil {
		t.Fatal("empty patched permissions accepted")
	}

	newName := "  Senior Auditor  "
	newDesc := "  reads hosts and logs  "
	newPerms := []string{models.PermLogsRead, models.PermHostsRead}
	updated, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{
		Name: &newName, Description: &newDesc, Permissions: &newPerms,
	})
	if err != nil {
		t.Fatalf("update auditor role: %v", err)
	}
	if updated.Name != "Senior Auditor" || updated.Description != "reads hosts and logs" ||
		len(updated.Permissions) != 2 || updated.Permissions[0] != models.PermHostsRead || updated.Permissions[1] != models.PermLogsRead {
		t.Fatalf("updated auditor role = %+v", updated)
	}

	invite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "pending@example.com", RoleID: auditor.ID,
		TokenHash: "inv_role_pending", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create pending invite: %v", err)
	}
	expandPerms := []string{models.PermHostsRead, models.PermLogsRead, models.PermFindingsRead}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Permissions: &expandPerms}); !errors.Is(err, store.ErrRoleHasPendingInvites) {
		t.Fatalf("expand role with pending invite error = %v, want ErrRoleHasPendingInvites", err)
	}
	descOnly := "desc with pending invite"
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Description: &descOnly}); err != nil {
		t.Fatalf("unchanged perms with pending invite: %v", err)
	}
	shrinkPerms := []string{models.PermHostsRead}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Permissions: &shrinkPerms}); err != nil {
		t.Fatalf("shrink perms with pending invite: %v", err)
	}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, auditor.ID, store.RolePatch{Permissions: &expandPerms}); !errors.Is(err, store.ErrRoleHasPendingInvites) {
		t.Fatalf("re-expand with pending invite error = %v, want ErrRoleHasPendingInvites", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.adminActor, f.ws, invite.ID); err != nil {
		t.Fatalf("delete pending invite: %v", err)
	}

	expiredGuard, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "expired_guard", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create expired_guard role: %v", err)
	}
	if _, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "expired@example.com", RoleID: expiredGuard.ID,
		TokenHash: "inv_role_expired", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create expired invite: %v", err)
	}
	expanded := []string{models.PermHostsRead, models.PermLogsRead}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, expiredGuard.ID, store.RolePatch{Permissions: &expanded}); err != nil {
		t.Fatalf("expand role with expired invite: %v", err)
	}

	acceptedGuard, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "accepted_guard", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create accepted_guard role: %v", err)
	}
	acceptedInvite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "accepted@example.com", RoleID: acceptedGuard.ID,
		TokenHash: "inv_role_accepted", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create accepted invite: %v", err)
	}
	if err := f.s.MarkWorkspaceInviteAccepted(ctx, acceptedInvite.ID, "usr_viewer", f.now); err != nil {
		t.Fatalf("mark invite accepted: %v", err)
	}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, acceptedGuard.ID, store.RolePatch{Permissions: &expanded}); err != nil {
		t.Fatalf("expand role after invite accepted: %v", err)
	}

	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.memberActor, f.ws, auditor.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor delete role error = %v, want ErrForbidden", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, f.memberRole); !errors.Is(err, store.ErrSystemRole) {
		t.Fatalf("delete system role error = %v, want ErrSystemRole", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, "rol_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing role error = %v, want ErrNotFound", err)
	}
	ownerOnly, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.ownerActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "owner_only", Permissions: []string{models.PermWorkspaceManage, models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("owner create restricted role: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, ownerOnly.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin delete wider role error = %v, want ErrForbidden", err)
	}

	pendingRole, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "pending_role", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create pending_role: %v", err)
	}
	pendingInvite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "pending-role@example.com", RoleID: pendingRole.ID,
		TokenHash: "inv_pending_role", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create invite for pending_role: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, pendingRole.ID); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete role with pending invite error = %v, want ErrInUse", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.adminActor, f.ws, pendingInvite.ID); err != nil {
		t.Fatalf("delete invite before role delete: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, pendingRole.ID); err != nil {
		t.Fatalf("delete unused role: %v", err)
	}

	acceptedRole, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "accepted_role", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create accepted_role: %v", err)
	}
	acceptedRoleInvite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "accepted-role@example.com", RoleID: acceptedRole.ID,
		TokenHash: "inv_accepted_role", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create invite for accepted_role: %v", err)
	}
	if err := f.s.MarkWorkspaceInviteAccepted(ctx, acceptedRoleInvite.ID, "usr_viewer", f.now); err != nil {
		t.Fatalf("accept accepted_role invite: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, acceptedRole.ID); err != nil {
		t.Fatalf("delete role with accepted invite: %v", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_accepted_role"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accepted invite after role delete error = %v, want ErrNotFound", err)
	}

	inUseRole, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "in_use_role", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create in_use_role: %v", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_viewer", inUseRole.ID); err != nil {
		t.Fatalf("assign in_use_role: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, inUseRole.ID); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete role with member error = %v, want ErrInUse", err)
	}
	if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.adminActor, f.ws, "usr_viewer", f.viewerRole); err != nil {
		t.Fatalf("remove member from in_use_role: %v", err)
	}
	if err := f.s.DeleteWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, inUseRole.ID); err != nil {
		t.Fatalf("delete role after member removed: %v", err)
	}
}

func TestAuthorizedInviteMutations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)

	baseInvite := func(email, roleID, tokenHash string, expires time.Time) models.WorkspaceInvite {
		return models.WorkspaceInvite{
			WorkspaceID: f.ws, Email: email, RoleID: roleID,
			TokenHash: tokenHash, TokenPrefix: "vf_inv", InvitedBy: "usr_owner",
			ExpiresAt: expires,
		}
	}

	if _, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.memberActor, baseInvite("m@example.com", f.memberRole, "inv_member_actor", f.now.Add(time.Hour))); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor create invite error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, baseInvite("o@example.com", f.ownerRole, "inv_admin_owner", f.now.Add(time.Hour))); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin invite to owner error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, baseInvite("x@example.com", "rol_missing", "inv_missing_role", f.now.Add(time.Hour))); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invite to missing role error = %v, want ErrNotFound", err)
	}

	inv, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, baseInvite("invitee@example.com", f.memberRole, "inv_member_role", f.now.Add(time.Hour)))
	if err != nil {
		t.Fatalf("create member invite: %v", err)
	}
	if inv.ID == "" || inv.RoleName != models.SystemRoleMember || inv.CreatedAt.IsZero() {
		t.Fatalf("created invite = %+v", inv)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_member_role"); err != nil {
		t.Fatalf("stored invite lookup: %v", err)
	}

	ownerInv, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.ownerActor, baseInvite("owner-invite@example.com", f.ownerRole, "inv_owner_role", f.now.Add(time.Hour)))
	if err != nil {
		t.Fatalf("owner create owner invite: %v", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.adminActor, f.ws, ownerInv.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("admin delete owner invite error = %v, want ErrForbidden", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.memberActor, f.ws, inv.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member actor delete invite error = %v, want ErrForbidden", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.adminActor, f.ws, "inv_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing invite error = %v, want ErrNotFound", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.adminActor, f.ws, inv.ID); err != nil {
		t.Fatalf("delete member invite: %v", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_member_role"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted invite lookup error = %v, want ErrNotFound", err)
	}
	if err := f.s.DeleteWorkspaceInviteAuthorized(ctx, f.ownerActor, f.ws, ownerInv.ID); err != nil {
		t.Fatalf("owner delete owner invite: %v", err)
	}
}

func TestAuthorizedActorPermissionResolution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	const otherWS = "ws_other"
	if err := f.s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	adminRoleObj, err := f.s.GetWorkspaceRoleByName(ctx, f.ws, models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("get admin role: %v", err)
	}
	adminPerms := append([]string(nil), adminRoleObj.Permissions...)
	role, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "patch_target", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create patch target role: %v", err)
	}
	updateDesc := func(actor store.MutationActor, label string) error {
		desc := label
		_, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, actor, f.ws, role.ID, store.RolePatch{Description: &desc})
		return err
	}

	now := time.Now().UTC()
	validToken := models.OAuthToken{
		ID: "otok_valid", TokenHash: "hash_valid", UserID: "usr_admin", WorkspaceID: f.ws,
		Permissions: append([]string(nil), adminPerms...), ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := f.s.CreateOAuthToken(ctx, validToken); err != nil {
		t.Fatalf("create valid oauth token: %v", err)
	}
	oauthActor := store.MutationActor{
		Kind: store.MutationActorOAuth, ID: validToken.ID, UserID: "usr_admin", WorkspaceID: f.ws,
	}
	if err := updateDesc(oauthActor, "oauth ok"); err != nil {
		t.Fatalf("valid oauth actor: %v", err)
	}
	ceilingActor := oauthActor
	ceilingActor.PermCeiling = []string{models.PermHostsRead}
	if err := updateDesc(ceilingActor, "oauth ceiling"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth ceiling error = %v, want ErrForbidden", err)
	}
	emptyUser := oauthActor
	emptyUser.UserID = ""
	if err := updateDesc(emptyUser, "oauth empty user"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth empty user error = %v, want ErrForbidden", err)
	}

	revokedAt := now
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_revoked", TokenHash: "hash_revoked", UserID: "usr_admin", WorkspaceID: f.ws,
		Permissions: adminPerms, ExpiresAt: now.Add(time.Hour), RevokedAt: &revokedAt, CreatedAt: now,
	}); err != nil {
		t.Fatalf("create revoked oauth token: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_revoked", UserID: "usr_admin", WorkspaceID: f.ws}, "revoked"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("revoked oauth error = %v, want ErrForbidden", err)
	}
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_expired", TokenHash: "hash_expired", UserID: "usr_admin", WorkspaceID: f.ws,
		Permissions: adminPerms, ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("create expired oauth token: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_expired", UserID: "usr_admin", WorkspaceID: f.ws}, "expired"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("expired oauth error = %v, want ErrForbidden", err)
	}
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_other_user", TokenHash: "hash_other_user", UserID: "usr_owner", WorkspaceID: f.ws,
		Permissions: adminPerms, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create mismatched oauth token: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_other_user", UserID: "usr_admin", WorkspaceID: f.ws}, "other user"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth user mismatch error = %v, want ErrForbidden", err)
	}
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_other_ws", TokenHash: "hash_other_ws", UserID: "usr_admin", WorkspaceID: otherWS,
		Permissions: adminPerms, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create other-workspace oauth token: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_other_ws", UserID: "usr_admin", WorkspaceID: f.ws}, "other ws"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth workspace mismatch error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_missing", UserID: "usr_admin", WorkspaceID: f.ws}, "missing"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("missing oauth token error = %v, want ErrForbidden", err)
	}

	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_multi", TokenHash: "hash_multi", UserID: "usr_admin", WorkspaceID: "",
		Permissions: append([]string(nil), adminPerms...), ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create multi-workspace oauth token: %v", err)
	}
	multiActor := store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_multi", UserID: "usr_admin", WorkspaceID: f.ws}
	if err := updateDesc(multiActor, "multi ok"); err != nil {
		t.Fatalf("multi-workspace oauth actor: %v", err)
	}
	multiWrongWS := multiActor
	multiWrongWS.WorkspaceID = otherWS
	if err := updateDesc(multiWrongWS, "multi wrong ws"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("multi-workspace oauth actor workspace mismatch error = %v, want ErrForbidden", err)
	}
	multiAll := multiActor
	multiAll.AllWorkspaces = true
	multiAll.WorkspaceID = ""
	if err := updateDesc(multiAll, "multi all workspaces"); err != nil {
		t.Fatalf("multi-workspace oauth actor all workspaces: %v", err)
	}

	idlessNoCeiling := store.MutationActor{Kind: store.MutationActorOAuth, UserID: "usr_admin", WorkspaceID: f.ws}
	if err := updateDesc(idlessNoCeiling, "idless no ceiling"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth idless without ceiling error = %v, want ErrForbidden", err)
	}
	idlessWithCeiling := idlessNoCeiling
	idlessWithCeiling.PermCeiling = adminPerms
	if err := updateDesc(idlessWithCeiling, "idless with ceiling"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth idless with ceiling error = %v, want ErrForbidden", err)
	}
	idlessAll := idlessWithCeiling
	idlessAll.AllWorkspaces = true
	idlessAll.WorkspaceID = ""
	if err := updateDesc(idlessAll, "idless all workspaces"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth idless all workspaces error = %v, want ErrForbidden", err)
	}

	mustUser(t, f.s, f.ws, "usr_outsider", "outsider@example.com")
	if err := f.s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_outsider", TokenHash: "hash_outsider", UserID: "usr_outsider", WorkspaceID: f.ws,
		Permissions: adminPerms, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("create outsider oauth token: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorOAuth, ID: "otok_outsider", UserID: "usr_outsider", WorkspaceID: f.ws}, "outsider token"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth non-member error = %v, want ErrForbidden", err)
	}
	outsiderIdless := store.MutationActor{Kind: store.MutationActorOAuth, UserID: "usr_outsider", WorkspaceID: f.ws, PermCeiling: adminPerms}
	if err := updateDesc(outsiderIdless, "outsider idless"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("oauth idless non-member error = %v, want ErrForbidden", err)
	}

	apiKey := models.APIKey{
		ID: "key_admin", WorkspaceID: f.ws, Name: "admin", KeyHash: "key_hash_admin", KeyPrefix: "vf_",
		Scopes: []string{"admin"}, CreatedAt: now,
	}
	if err := f.s.CreateAPIKey(ctx, apiKey); err != nil {
		t.Fatalf("create api key: %v", err)
	}
	apiActor := store.MutationActor{Kind: store.MutationActorAPIKey, ID: apiKey.ID, WorkspaceID: f.ws}
	if err := updateDesc(apiActor, "api key ok"); err != nil {
		t.Fatalf("valid api key actor: %v", err)
	}
	apiCeiling := apiActor
	apiCeiling.PermCeiling = []string{models.PermHostsRead}
	if err := updateDesc(apiCeiling, "api key ceiling"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("api key ceiling error = %v, want ErrForbidden", err)
	}
	apiWrongWS := apiActor
	apiWrongWS.WorkspaceID = otherWS
	if err := updateDesc(apiWrongWS, "api key wrong ws"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("api key workspace mismatch error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorAPIKey, WorkspaceID: f.ws}, "api key empty id"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("api key empty id error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorAPIKey, ID: "key_missing", WorkspaceID: f.ws}, "api key missing"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("api key missing error = %v, want ErrForbidden", err)
	}
	expiredKeyAt := now.Add(-time.Minute)
	if err := f.s.CreateAPIKey(ctx, models.APIKey{
		ID: "key_expired", WorkspaceID: f.ws, Name: "expired", KeyHash: "key_hash_expired", KeyPrefix: "vf_",
		Scopes: []string{"admin"}, ExpiresAt: &expiredKeyAt, CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("create expired api key: %v", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorAPIKey, ID: "key_expired", WorkspaceID: f.ws}, "api key expired"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("expired api key error = %v, want ErrForbidden", err)
	}

	userWrongWS := userActor("usr_admin", otherWS, "ses_usr_admin")
	if err := updateDesc(userWrongWS, "user wrong ws"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("user workspace mismatch error = %v, want ErrForbidden", err)
	}
	userAll := f.adminActor
	userAll.AllWorkspaces = true
	userAll.WorkspaceID = ""
	if err := updateDesc(userAll, "user all workspaces"); err != nil {
		t.Fatalf("user all workspaces: %v", err)
	}
	userCeiling := f.adminActor
	userCeiling.PermCeiling = []string{models.PermHostsRead}
	if err := updateDesc(userCeiling, "user ceiling"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("user ceiling error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorUser, ID: "usr_admin", WorkspaceID: f.ws}, "user empty id"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("user empty id error = %v, want ErrForbidden", err)
	}
	if err := f.s.CreateAuthSession(ctx, models.AuthSession{
		ID: "ses_usr_outsider", UserID: "usr_outsider", WorkspaceID: f.ws, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create outsider session: %v", err)
	}
	if err := updateDesc(userActor("usr_missing", f.ws, "ses_missing"), "user missing"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("missing user error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(userActor("usr_outsider", f.ws, "ses_usr_outsider"), "user non-member"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("non-member user error = %v, want ErrForbidden", err)
	}
	if err := updateDesc(store.MutationActor{Kind: store.MutationActorKind("unknown"), UserID: "usr_owner", WorkspaceID: f.ws}, "unknown kind"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("unknown actor kind error = %v, want ErrForbidden", err)
	}
}

func TestAcceptWorkspaceInviteRejectsExpiredAfterExpansion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	role, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "invite_expiry_guard", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	invite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "invite-expiry@example.com", RoleID: role.ID,
		TokenHash: "inv_expiry_guard", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	mustUser(t, f.s, f.ws, "usr_invite_expiry", "invite-expiry@example.com")

	staleAcceptedAt := time.Now().UTC().Add(-time.Minute)
	expiredAt := time.Now().UTC().Add(-time.Millisecond)
	if _, err := f.s.db.ExecContext(ctx, `UPDATE workspace_invites SET expires_at = ? WHERE id = ?`, formatTime(expiredAt), invite.ID); err != nil {
		t.Fatalf("expire invite: %v", err)
	}
	expanded := []string{models.PermHostsRead, models.PermLogsRead}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, role.ID, store.RolePatch{Permissions: &expanded}); err != nil {
		t.Fatalf("expand role after invite expiry: %v", err)
	}
	if err := f.s.AcceptWorkspaceInvite(ctx, invite.ID, f.ws, "usr_invite_expiry", role.ID, staleAcceptedAt); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale-clock accept of expired invite error = %v, want ErrConflict", err)
	}
	if _, err := f.s.GetWorkspaceMember(ctx, f.ws, "usr_invite_expiry"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale-clock expired accept created member: %v", err)
	}
}

func TestUpdateWorkspaceRoleExpansionRevokesPendingInvites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	if err := f.s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "declarative_guard",
		Permissions: []string{models.PermHostsRead, models.PermLogsRead},
	}); err != nil {
		t.Fatalf("create declarative_guard role: %v", err)
	}
	role, err := f.s.GetWorkspaceRoleByName(ctx, f.ws, "declarative_guard")
	if err != nil {
		t.Fatalf("get declarative_guard role: %v", err)
	}
	if err := f.s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "other_guard", Permissions: []string{models.PermHostsRead},
	}); err != nil {
		t.Fatalf("create other_guard role: %v", err)
	}
	otherRole, err := f.s.GetWorkspaceRoleByName(ctx, f.ws, "other_guard")
	if err != nil {
		t.Fatalf("get other_guard role: %v", err)
	}

	newInvite := func(email, roleID, tokenHash string) models.WorkspaceInvite {
		if err := f.s.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
			WorkspaceID: f.ws, Email: email, RoleID: roleID,
			TokenHash: tokenHash, TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
			ExpiresAt: f.now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create invite %s: %v", tokenHash, err)
		}
		inv, err := f.s.GetWorkspaceInviteByHash(ctx, tokenHash)
		if err != nil {
			t.Fatalf("get invite %s: %v", tokenHash, err)
		}
		return *inv
	}

	newInvite("declarative@example.com", role.ID, "inv_decl_pending")
	accepted := newInvite("accepted@example.com", role.ID, "inv_decl_accepted")
	if err := f.s.MarkWorkspaceInviteAccepted(ctx, accepted.ID, "usr_viewer", f.now); err != nil {
		t.Fatalf("accept invite: %v", err)
	}
	newInvite("other@example.com", otherRole.ID, "inv_other_pending")

	expanded := *role
	expanded.Permissions = []string{models.PermHostsRead, models.PermLogsRead, models.PermFindingsRead}
	if err := f.s.UpdateWorkspaceRole(ctx, expanded); err != nil {
		t.Fatalf("expand role with pending invite: %v", err)
	}
	current, err := f.s.GetWorkspaceRole(ctx, f.ws, role.ID)
	if err != nil {
		t.Fatalf("get expanded role: %v", err)
	}
	if !permCovers(current.Permissions, expanded.Permissions) {
		t.Fatalf("expanded role perms = %v, want %v", current.Permissions, expanded.Permissions)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_decl_pending"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending invite after expansion error = %v, want ErrNotFound", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_decl_accepted"); err != nil {
		t.Fatalf("accepted invite after expansion: %v", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_other_pending"); err != nil {
		t.Fatalf("other role invite after expansion: %v", err)
	}

	newInvite("shrink@example.com", role.ID, "inv_decl_shrink")
	shrunk := *current
	shrunk.Permissions = []string{models.PermHostsRead, models.PermLogsRead}
	if err := f.s.UpdateWorkspaceRole(ctx, shrunk); err != nil {
		t.Fatalf("shrink role with pending invite: %v", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_decl_shrink"); err != nil {
		t.Fatalf("pending invite after shrink: %v", err)
	}
	descOnly := shrunk
	descOnly.Description = "updated description"
	if err := f.s.UpdateWorkspaceRole(ctx, descOnly); err != nil {
		t.Fatalf("description update with pending invite: %v", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_decl_shrink"); err != nil {
		t.Fatalf("pending invite after description update: %v", err)
	}

	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.ownerActor, f.ws, role.ID, store.RolePatch{Permissions: &expanded.Permissions}); !errors.Is(err, store.ErrRoleHasPendingInvites) {
		t.Fatalf("authorized expansion with pending invite error = %v, want ErrRoleHasPendingInvites", err)
	}
	if _, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_decl_shrink"); err != nil {
		t.Fatalf("pending invite after authorized expansion rejection: %v", err)
	}
}

func TestAuthorizedUserSessionVerification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	role, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.adminActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "session_guard", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create session_guard role: %v", err)
	}
	f.addMember(t, "usr_session_target", f.viewerRole)

	roleDesc := "session mutation"
	createRole := func(actor store.MutationActor, name string) error {
		_, err := f.s.CreateWorkspaceRoleAuthorized(ctx, actor, models.WorkspaceRole{
			WorkspaceID: f.ws, Name: name, Permissions: []string{models.PermHostsRead},
		})
		return err
	}
	updateRole := func(actor store.MutationActor) error {
		_, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, actor, f.ws, role.ID, store.RolePatch{Description: &roleDesc})
		return err
	}
	updateMember := func(actor store.MutationActor) error {
		_, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, actor, f.ws, "usr_session_target", f.memberRole)
		return err
	}
	now := time.Now().UTC()
	createSession := func(id, userID, workspaceID string, expiresAt time.Time) {
		t.Helper()
		if err := f.s.CreateAuthSession(ctx, models.AuthSession{
			ID: id, UserID: userID, WorkspaceID: workspaceID, CreatedAt: now, ExpiresAt: expiresAt,
		}); err != nil {
			t.Fatalf("create session %s: %v", id, err)
		}
	}
	requireForbidden := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrForbidden) {
			t.Fatalf("%s error = %v, want ErrForbidden", label, err)
		}
	}

	if err := updateRole(f.adminActor); err != nil {
		t.Fatalf("baseline update role: %v", err)
	}
	if err := createRole(f.adminActor, "session_baseline"); err != nil {
		t.Fatalf("baseline create role: %v", err)
	}
	if err := updateMember(f.adminActor); err != nil {
		t.Fatalf("baseline update member: %v", err)
	}

	noSession := f.adminActor
	noSession.SessionID = ""
	requireForbidden("empty session", updateRole(noSession))
	blankSession := f.adminActor
	blankSession.SessionID = "   "
	requireForbidden("blank session", updateRole(blankSession))
	missingSession := f.adminActor
	missingSession.SessionID = "ses_missing"
	requireForbidden("missing session", updateRole(missingSession))

	createSession("ses_expired", "usr_admin", f.ws, now.Add(-time.Minute))
	expiredActor := f.adminActor
	expiredActor.SessionID = "ses_expired"
	requireForbidden("expired session", updateRole(expiredActor))
	requireForbidden("expired session create role", createRole(expiredActor, "session_expired_denied"))
	requireForbidden("expired session update member", updateMember(expiredActor))

	createSession("ses_wrong_user", "usr_owner", f.ws, now.Add(time.Hour))
	wrongUserActor := f.adminActor
	wrongUserActor.SessionID = "ses_wrong_user"
	requireForbidden("wrong user session", updateRole(wrongUserActor))

	const otherWS = "ws_session_other"
	if err := f.s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Session Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	createSession("ses_other_ws", "usr_admin", otherWS, now.Add(time.Hour))
	wrongWSActor := f.adminActor
	wrongWSActor.SessionID = "ses_other_ws"
	requireForbidden("other workspace session", updateRole(wrongWSActor))

	createSession("ses_revoked", "usr_admin", f.ws, now.Add(time.Hour))
	if err := f.s.RevokeAuthSession(ctx, "ses_revoked", now); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	revokedActor := f.adminActor
	revokedActor.SessionID = "ses_revoked"
	requireForbidden("revoked session update role", updateRole(revokedActor))
	requireForbidden("revoked session create role", createRole(revokedActor, "session_revoked_denied"))
	requireForbidden("revoked session update member", updateMember(revokedActor))

	f.addMember(t, "usr_session_admin", f.adminRole)
	createSession("ses_user_revoke", "usr_session_admin", f.ws, now.Add(time.Hour))
	userRevokeActor := userActor("usr_session_admin", f.ws, "ses_user_revoke")
	if err := updateRole(userRevokeActor); err != nil {
		t.Fatalf("baseline user-revoke actor: %v", err)
	}
	if err := f.s.RevokeUserAuthSessions(ctx, "usr_session_admin", now); err != nil {
		t.Fatalf("revoke user sessions: %v", err)
	}
	requireForbidden("user-revoked session update role", updateRole(userRevokeActor))
	requireForbidden("user-revoked session create role", createRole(userRevokeActor, "session_user_revoked_denied"))
	requireForbidden("user-revoked session update member", updateMember(userRevokeActor))

	f.addMember(t, "usr_session_removed", f.adminRole)
	createSession("ses_member_removed", "usr_session_removed", f.ws, now.Add(time.Hour))
	removedActor := userActor("usr_session_removed", f.ws, "ses_member_removed")
	if err := updateRole(removedActor); err != nil {
		t.Fatalf("baseline removed-member actor: %v", err)
	}
	if err := f.s.DeleteWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_session_removed"); err != nil {
		t.Fatalf("delete member: %v", err)
	}
	requireForbidden("deleted member session update role", updateRole(removedActor))
	requireForbidden("deleted member session create role", createRole(removedActor, "session_removed_denied"))
	requireForbidden("deleted member session update member", updateMember(removedActor))

	const crossWS = "ws_session_cross"
	if err := f.s.EnsureWorkspace(ctx, models.Workspace{ID: crossWS, Name: "Session Cross"}); err != nil {
		t.Fatalf("ensure cross workspace: %v", err)
	}
	f.addMember(t, "usr_cross", f.adminRole)
	crossAdminRole, err := f.s.GetWorkspaceRoleByName(ctx, crossWS, models.SystemRoleAdmin)
	if err != nil {
		t.Fatalf("get cross admin role: %v", err)
	}
	if err := f.s.UpsertWorkspaceMember(ctx, crossWS, "usr_cross", crossAdminRole.ID); err != nil {
		t.Fatalf("assign cross workspace admin: %v", err)
	}
	createSession("ses_cross", "usr_cross", f.ws, now.Add(time.Hour))
	crossActor := store.MutationActor{
		Kind: store.MutationActorUser, ID: "usr_cross", UserID: "usr_cross",
		SessionID: "ses_cross", AllWorkspaces: true,
	}
	crossRole, err := f.s.CreateWorkspaceRoleAuthorized(ctx, crossActor, models.WorkspaceRole{
		WorkspaceID: crossWS, Name: "cross_created", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("cross-workspace create with active session: %v", err)
	}
	crossDesc := "cross update"
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, crossActor, crossWS, crossRole.ID, store.RolePatch{Description: &crossDesc}); err != nil {
		t.Fatalf("cross-workspace update with active session: %v", err)
	}
	if err := f.s.RevokeAuthSession(ctx, "ses_cross", now); err != nil {
		t.Fatalf("revoke cross session: %v", err)
	}
	if _, err := f.s.CreateWorkspaceRoleAuthorized(ctx, crossActor, models.WorkspaceRole{
		WorkspaceID: crossWS, Name: "cross_revoked_denied", Permissions: []string{models.PermHostsRead},
	}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("cross-workspace create after session revoke error = %v, want ErrForbidden", err)
	}
	if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, crossActor, crossWS, crossRole.ID, store.RolePatch{Description: &crossDesc}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("cross-workspace update after session revoke error = %v, want ErrForbidden", err)
	}
}

func TestAuthorizedCallerDowngradeRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)
	role, err := f.s.CreateWorkspaceRoleAuthorized(ctx, f.ownerActor, models.WorkspaceRole{
		WorkspaceID: f.ws, Name: "race_role", Permissions: []string{models.PermHostsRead},
	})
	if err != nil {
		t.Fatalf("create race role: %v", err)
	}
	basePerms := []string{models.PermHostsRead}
	expandedPerms := []string{models.PermHostsRead, models.PermLogsRead}

	for i := 0; i < 20; i++ {
		if _, err := f.s.UpdateWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_admin", f.adminRole); err != nil {
			t.Fatalf("iteration %d reset admin role: %v", i, err)
		}
		resetPerms := append([]string(nil), basePerms...)
		if _, err := f.s.UpdateWorkspaceRoleAuthorized(ctx, f.ownerActor, f.ws, role.ID, store.RolePatch{Permissions: &resetPerms}); err != nil {
			t.Fatalf("iteration %d reset role perms: %v", i, err)
		}

		start := make(chan struct{})
		var mutateErr, demoteErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			perms := append([]string(nil), expandedPerms...)
			_, mutateErr = f.s.UpdateWorkspaceRoleAuthorized(ctx, f.adminActor, f.ws, role.ID, store.RolePatch{Permissions: &perms})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, demoteErr = f.s.UpdateWorkspaceMemberAuthorized(ctx, f.ownerActor, f.ws, "usr_admin", f.viewerRole)
		}()
		close(start)
		wg.Wait()

		if demoteErr != nil {
			t.Fatalf("iteration %d demote error: %v", i, demoteErr)
		}
		if mutateErr != nil && !errors.Is(mutateErr, store.ErrForbidden) {
			t.Fatalf("iteration %d mutation error = %v, want nil or ErrForbidden", i, mutateErr)
		}
		member, err := f.s.GetWorkspaceMember(ctx, f.ws, "usr_admin")
		if err != nil || member.RoleID != f.viewerRole {
			t.Fatalf("iteration %d admin membership = %+v, %v", i, member, err)
		}
		current, err := f.s.GetWorkspaceRole(ctx, f.ws, role.ID)
		if err != nil {
			t.Fatalf("iteration %d get role: %v", i, err)
		}
		wantPerms := basePerms
		if mutateErr == nil {
			wantPerms = expandedPerms
		}
		if len(current.Permissions) != len(wantPerms) {
			t.Fatalf("iteration %d role perms = %v, want %v (mutateErr=%v)", i, current.Permissions, wantPerms, mutateErr)
		}
		for j := range wantPerms {
			if current.Permissions[j] != wantPerms[j] {
				t.Fatalf("iteration %d role perms = %v, want %v", i, current.Permissions, wantPerms)
			}
		}
	}
}

func TestAcceptWorkspaceInviteWithNewUserRejectsMissingAndExpiredInvite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)

	missing, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "missing-invite@example.com", RoleID: f.memberRole,
		TokenHash: "inv_missing_new_user", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create missing invite: %v", err)
	}
	if err := f.s.DeleteWorkspaceInvite(ctx, f.ws, missing.ID); err != nil {
		t.Fatalf("delete invite: %v", err)
	}
	if err := f.s.AcceptWorkspaceInviteWithNewUser(ctx, missing.ID, f.ws, f.memberRole, models.User{
		Email: "missing-invite@example.com", PasswordHash: "hash", Role: models.SystemRoleMember,
	}, f.now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accept deleted invite error = %v, want ErrNotFound", err)
	}
	if _, err := f.s.GetUserByEmailGlobal(ctx, "missing-invite@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted invite created user: %v", err)
	}

	expired, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "expired-invite@example.com", RoleID: f.memberRole,
		TokenHash: "inv_expired_new_user", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("create expired invite: %v", err)
	}
	if err := f.s.AcceptWorkspaceInviteWithNewUser(ctx, expired.ID, f.ws, f.memberRole, models.User{
		Email: "expired-invite@example.com", PasswordHash: "hash", Role: models.SystemRoleMember,
	}, f.now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("accept expired invite error = %v, want ErrConflict", err)
	}
	if _, err := f.s.GetUserByEmailGlobal(ctx, "expired-invite@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired invite created user: %v", err)
	}
}

func TestAcceptWorkspaceInviteWithNewUserCreatesAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAuthzFixture(t)

	invite, err := f.s.CreateWorkspaceInviteAuthorized(ctx, f.adminActor, models.WorkspaceInvite{
		WorkspaceID: f.ws, Email: "valid-new@example.com", RoleID: f.memberRole,
		TokenHash: "inv_valid_new_user", TokenPrefix: "vf_inv", InvitedBy: "usr_admin",
		ExpiresAt: f.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if err := f.s.AcceptWorkspaceInviteWithNewUser(ctx, invite.ID, f.ws, f.memberRole, models.User{
		Email: " Valid-New@Example.com ", PasswordHash: "hash", Role: models.SystemRoleMember,
	}, f.now); err != nil {
		t.Fatalf("accept invite with new user: %v", err)
	}

	user, err := f.s.GetUserByEmailGlobal(ctx, "valid-new@example.com")
	if err != nil {
		t.Fatalf("load created user: %v", err)
	}
	if user.ID == "" || user.WorkspaceID != f.ws || user.Email != "valid-new@example.com" || user.AuthProvider != "local" {
		t.Fatalf("created user = %+v", user)
	}
	claimed, err := f.s.GetWorkspaceInviteByHash(ctx, "inv_valid_new_user")
	if err != nil {
		t.Fatalf("reload invite: %v", err)
	}
	if claimed.AcceptedAt == nil || claimed.AcceptedBy != user.ID {
		t.Fatalf("invite not claimed: %+v", claimed)
	}
	member, err := f.s.GetWorkspaceMember(ctx, f.ws, user.ID)
	if err != nil {
		t.Fatalf("load member: %v", err)
	}
	if member.RoleID != f.memberRole || member.Email != "valid-new@example.com" {
		t.Fatalf("member = %+v", member)
	}
	if err := f.s.AcceptWorkspaceInviteWithNewUser(ctx, invite.ID, f.ws, f.memberRole, models.User{
		Email: "valid-new@example.com", PasswordHash: "hash", Role: models.SystemRoleMember,
	}, f.now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second accept error = %v, want ErrConflict", err)
	}
}
