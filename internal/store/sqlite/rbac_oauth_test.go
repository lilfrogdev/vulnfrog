package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func mustRoleID(t *testing.T, s *SQLiteStore, workspaceID, name string) string {
	t.Helper()
	role, err := s.GetWorkspaceRoleByName(context.Background(), workspaceID, name)
	if err != nil {
		t.Fatalf("get role %s: %v", name, err)
	}
	return role.ID
}

func mustUser(t *testing.T, s *SQLiteStore, workspaceID, userID, email string) {
	t.Helper()
	if err := s.CreateUser(context.Background(), models.User{ID: userID, WorkspaceID: workspaceID, Email: email, Role: "member"}); err != nil {
		t.Fatalf("create user %s: %v", userID, err)
	}
}

func TestMigrationV4Backfill(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vulnfrog.db")

	raw, err := sql.Open("sqlite", buildDSN(path))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		raw.Close()
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 4 {
			break
		}
		for _, stmt := range m.statements {
			if _, err := raw.Exec(stmt); err != nil {
				raw.Close()
				t.Fatalf("apply v%d statement: %v", m.version, err)
			}
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
			raw.Close()
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	now := formatTime(time.Now().UTC())
	if _, err := raw.Exec(`INSERT INTO workspaces(id, name, created_at) VALUES(?, ?, ?)`, "ws_legacy", "Legacy", now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy workspace: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO policies(workspace_id, min_alert_severity, alert_cooldown_minutes, cert_warn_days, cert_high_days, heartbeat_offline_mins, enable_osv, fedramp_mode, compliance_baseline, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"ws_legacy", string(models.SeverityHigh), 60, 14, 7, 5, 1, 0, models.BaselineStandard, now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy policy: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO users(id, workspace_id, email, password_hash, role, created_at) VALUES(?, ?, ?, ?, ?, ?)`,
		"usr_admin", "ws_legacy", "admin@example.com", "hash", "admin", now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy user: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO api_keys(id, workspace_id, name, key_hash, key_prefix, scopes_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		"key_legacy", "ws_legacy", "legacy", "hash-legacy", "vf_", `["read"]`, now); err != nil {
		raw.Close()
		t.Fatalf("insert legacy api key: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open migrated store: %v", err)
	}
	defer s.Close()

	var applied int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 4`).Scan(&applied); err != nil {
		t.Fatalf("count v4 migration: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration v4 applied = %d, want 1", applied)
	}

	roles, err := s.ListWorkspaceRoles(ctx, "ws_legacy")
	if err != nil {
		t.Fatalf("list legacy roles: %v", err)
	}
	if len(roles) != 4 {
		t.Fatalf("legacy system roles = %d, want 4", len(roles))
	}
	for _, role := range roles {
		if !role.IsSystem {
			t.Fatalf("role %q is not system", role.Name)
		}
	}

	member, err := s.GetWorkspaceMember(ctx, "ws_legacy", "usr_admin")
	if err != nil {
		t.Fatalf("get backfilled member: %v", err)
	}
	if member.RoleName != models.SystemRoleOwner || member.Email != "admin@example.com" {
		t.Fatalf("backfilled member = %+v, want owner", member)
	}

	key, err := s.GetAPIKeyByHash(ctx, "hash-legacy")
	if err != nil || key.WorkspaceID != "ws_legacy" || key.Name != "legacy" {
		t.Fatalf("legacy api key = %+v, %v", key, err)
	}

	p, err := s.GetPolicy(ctx, "ws_legacy")
	if err != nil {
		t.Fatalf("get legacy policy: %v", err)
	}
	if p.RuntimeAllowlist == nil || len(p.RuntimeAllowlist) != 0 {
		t.Fatalf("runtime allowlist = %#v, want empty non-nil", p.RuntimeAllowlist)
	}
	if p.MinAlertSeverity != models.SeverityHigh || !p.EnableOSV {
		t.Fatalf("legacy policy values lost: %+v", p)
	}
}

func TestWorkspaceRoleCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	system, err := s.ListWorkspaceRoles(ctx, ws)
	if err != nil || len(system) != 4 {
		t.Fatalf("system roles = %+v, %v", system, err)
	}

	custom := models.WorkspaceRole{
		WorkspaceID: ws,
		Name:        "  Auditor  ",
		Description: "reads everything",
		Permissions: []string{models.PermFindingsRead, models.PermHostsRead, models.PermHostsRead},
	}
	if err := s.CreateWorkspaceRole(ctx, custom); err != nil {
		t.Fatalf("create role: %v", err)
	}
	got, err := s.GetWorkspaceRoleByName(ctx, ws, "auditor")
	if err != nil {
		t.Fatalf("get role by name: %v", err)
	}
	if got.Name != "Auditor" || got.IsSystem || len(got.Permissions) != 2 {
		t.Fatalf("created role = %+v", got)
	}

	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{WorkspaceID: ws, Name: "Auditor"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate role error = %v, want ErrConflict", err)
	}

	got.Description = "updated"
	got.Permissions = []string{models.PermLogsRead}
	if err := s.UpdateWorkspaceRole(ctx, *got); err != nil {
		t.Fatalf("update custom role: %v", err)
	}
	updated, err := s.GetWorkspaceRole(ctx, ws, got.ID)
	if err != nil || updated.Description != "updated" || len(updated.Permissions) != 1 || updated.Permissions[0] != models.PermLogsRead {
		t.Fatalf("updated role = %+v, %v", updated, err)
	}

	owner, err := s.GetWorkspaceRoleByName(ctx, ws, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("get owner role: %v", err)
	}
	owner.Description = "hacked"
	if err := s.UpdateWorkspaceRole(ctx, *owner); !errors.Is(err, store.ErrSystemRole) {
		t.Fatalf("update system role error = %v, want ErrSystemRole", err)
	}
	if err := s.DeleteWorkspaceRole(ctx, ws, owner.ID); !errors.Is(err, store.ErrSystemRole) {
		t.Fatalf("delete system role error = %v, want ErrSystemRole", err)
	}

	mustUser(t, s, ws, "usr_auditor", "auditor@example.com")
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_auditor", got.ID); err != nil {
		t.Fatalf("assign custom role: %v", err)
	}
	if err := s.DeleteWorkspaceRole(ctx, ws, got.ID); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete role with member error = %v, want ErrInUse", err)
	}
	if err := s.DeleteWorkspaceMember(ctx, ws, "usr_auditor"); err != nil {
		t.Fatalf("remove member: %v", err)
	}

	if err := s.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: ws, Email: "invitee@example.com", RoleID: got.ID,
		TokenHash: "invite-hash", TokenPrefix: "vf_inv", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("create invite for role: %v", err)
	}
	if err := s.DeleteWorkspaceRole(ctx, ws, got.ID); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("delete role with invite error = %v, want ErrInUse", err)
	}

	invites, err := s.ListWorkspaceInvites(ctx, ws)
	if err != nil || len(invites) != 1 {
		t.Fatalf("list invites = %+v, %v", invites, err)
	}
	if err := s.DeleteWorkspaceInvite(ctx, ws, invites[0].ID); err != nil {
		t.Fatalf("delete invite: %v", err)
	}
	if err := s.DeleteWorkspaceRole(ctx, ws, got.ID); err != nil {
		t.Fatalf("delete unused custom role: %v", err)
	}
	if _, err := s.GetWorkspaceRole(ctx, ws, got.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted role lookup error = %v, want ErrNotFound", err)
	}
}

func TestWorkspaceMembersAndGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	ownerID := mustRoleID(t, s, ws, models.SystemRoleOwner)
	viewerID := mustRoleID(t, s, ws, models.SystemRoleViewer)

	mustUser(t, s, ws, "usr_a", "a@example.com")
	mustUser(t, s, ws, "usr_b", "b@example.com")
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_a", ownerID); err != nil {
		t.Fatalf("add owner a: %v", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_b", ownerID); err != nil {
		t.Fatalf("add owner b: %v", err)
	}

	member, err := s.GetWorkspaceMember(ctx, ws, "usr_a")
	if err != nil {
		t.Fatalf("get member: %v", err)
	}
	if member.Email != "a@example.com" || member.RoleName != models.SystemRoleOwner || len(member.Permissions) == 0 {
		t.Fatalf("member details = %+v", member)
	}
	members, err := s.ListWorkspaceMembers(ctx, ws)
	if err != nil || len(members) != 2 || members[0].Email != "a@example.com" {
		t.Fatalf("list members = %+v, %v", members, err)
	}

	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_a", viewerID); err != nil {
		t.Fatalf("demote a with two owners: %v", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_b", viewerID); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("demote last owner error = %v, want ErrLastOwner", err)
	}
	if err := s.DeleteWorkspaceMember(ctx, ws, "usr_b"); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("remove last owner error = %v, want ErrLastOwner", err)
	}

	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_a", ownerID); err != nil {
		t.Fatalf("promote a: %v", err)
	}
	if err := s.DeleteWorkspaceMember(ctx, ws, "usr_b"); err != nil {
		t.Fatalf("remove owner b: %v", err)
	}
	if err := s.DeleteWorkspaceMember(ctx, ws, "usr_a"); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("remove only owner error = %v, want ErrLastOwner", err)
	}

	mustHost(t, s, ws, "host_ws", "ws-host")
	workspaces, err := s.ListUserWorkspaces(ctx, "usr_a")
	if err != nil || len(workspaces) != 1 || workspaces[0].HostCount != 1 || workspaces[0].RoleName != models.SystemRoleOwner {
		t.Fatalf("user workspaces = %+v, %v", workspaces, err)
	}

	if err := s.DeleteWorkspace(ctx, ws); !errors.Is(err, store.ErrLastWorkspace) {
		t.Fatalf("delete only workspace error = %v, want ErrLastWorkspace", err)
	}

	const ws2 = "ws_second"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ws2, Name: "Second"}); err != nil {
		t.Fatalf("ensure second workspace: %v", err)
	}
	ws2Viewer := mustRoleID(t, s, ws2, models.SystemRoleViewer)
	if err := s.UpsertWorkspaceMember(ctx, ws2, "usr_a", ws2Viewer); err != nil {
		t.Fatalf("add usr_a to second workspace: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, ws); err != nil {
		t.Fatalf("delete first workspace: %v", err)
	}

	moved, err := s.GetUserByIDGlobal(ctx, "usr_a")
	if err != nil {
		t.Fatalf("get reassigned user: %v", err)
	}
	if moved.WorkspaceID != ws2 {
		t.Fatalf("reassigned user workspace = %q, want %q", moved.WorkspaceID, ws2)
	}
	remaining, err := s.ListWorkspaces(ctx)
	if err != nil || len(remaining) != 1 || remaining[0].ID != ws2 {
		t.Fatalf("remaining workspaces = %+v, %v", remaining, err)
	}
	if _, err := s.GetUserByIDGlobal(ctx, "usr_b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("single-workspace user should be deleted, err = %v", err)
	}
}

func TestMoveHostTransfersData(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const src = models.DefaultWorkspaceID
	const dst = "ws_destination"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: dst, Name: "Destination"}); err != nil {
		t.Fatalf("ensure destination: %v", err)
	}

	mustHost(t, s, src, "host_move", "move-me")
	now := ts(2026, 3, 1, 12, 0, 0)
	if err := s.CreateSnapshot(ctx, models.Snapshot{
		WorkspaceID: src, HostID: "host_move", CollectedAt: now,
		Facts: models.SnapshotFacts{Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.1", Ecosystem: "os", Manager: "apt"}}},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	if _, err := s.ReplaceHostFindings(ctx, src, "host_move", []models.Finding{{Fingerprint: "fp-move", Title: "exposed", Severity: models.SeverityHigh}}, now); err != nil {
		t.Fatalf("create findings: %v", err)
	}
	if err := s.CreateDriftEvents(ctx, []models.DriftEvent{{WorkspaceID: src, HostID: "host_move", Kind: "port_opened", Severity: models.SeverityLow, Title: "opened", CreatedAt: now}}); err != nil {
		t.Fatalf("create drift: %v", err)
	}

	if err := s.MoveHost(ctx, src, dst, "host_move"); err != nil {
		t.Fatalf("move host: %v", err)
	}
	if _, err := s.GetHost(ctx, dst, "host_move"); err != nil {
		t.Fatalf("host in destination: %v", err)
	}
	if _, err := s.GetHost(ctx, src, "host_move"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("host still in source, err = %v", err)
	}
	if snaps, err := s.ListHostSnapshots(ctx, dst, "host_move", 0); err != nil || len(snaps) != 1 {
		t.Fatalf("destination snapshots = %+v, %v", snaps, err)
	}
	if snaps, err := s.ListHostSnapshots(ctx, src, "host_move", 0); err != nil || len(snaps) != 0 {
		t.Fatalf("source snapshots = %+v, %v", snaps, err)
	}
	if findings, err := s.ListFindings(ctx, dst, store.FindingFilter{HostID: "host_move"}); err != nil || len(findings) != 1 {
		t.Fatalf("destination findings = %+v, %v", findings, err)
	}
	if findings, err := s.ListFindings(ctx, src, store.FindingFilter{}); err != nil || len(findings) != 0 {
		t.Fatalf("source findings = %+v, %v", findings, err)
	}
	if drift, err := s.ListDriftEvents(ctx, dst, "host_move", 0); err != nil || len(drift) != 1 {
		t.Fatalf("destination drift = %+v, %v", drift, err)
	}
	if drift, err := s.ListDriftEvents(ctx, src, "", 0); err != nil || len(drift) != 0 {
		t.Fatalf("source drift = %+v, %v", drift, err)
	}
	if pkgs, err := s.SearchInventoryPackages(ctx, dst, store.InventoryFilter{HostID: "host_move"}); err != nil || len(pkgs) != 1 || pkgs[0].Name != "openssl" {
		t.Fatalf("destination inventory = %+v, %v", pkgs, err)
	}
	if pkgs, err := s.SearchInventoryPackages(ctx, src, store.InventoryFilter{}); err != nil || len(pkgs) != 0 {
		t.Fatalf("source inventory = %+v, %v", pkgs, err)
	}

	if err := s.MoveHost(ctx, dst, dst, "host_move"); err != nil {
		t.Fatalf("move host within same workspace: %v", err)
	}
	if err := s.MoveHost(ctx, src, dst, "host_move"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("move missing host error = %v, want ErrNotFound", err)
	}
	if err := s.MoveHost(ctx, dst, "ws_missing", "host_move"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("move to missing workspace error = %v, want ErrNotFound", err)
	}
}

func TestWorkspaceInvitesLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	memberRole := mustRoleID(t, s, ws, models.SystemRoleMember)

	invite := models.WorkspaceInvite{
		WorkspaceID: ws,
		Email:       "new@example.com",
		RoleID:      memberRole,
		TokenHash:   "invite-token-hash",
		TokenPrefix: "vf_inv",
		InvitedBy:   "usr_owner",
		ExpiresAt:   time.Now().UTC().Add(24 * time.Hour),
	}
	if err := s.CreateWorkspaceInvite(ctx, invite); err != nil {
		t.Fatalf("create invite: %v", err)
	}
	if err := s.CreateWorkspaceInvite(ctx, invite); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate token error = %v, want ErrConflict", err)
	}

	got, err := s.GetWorkspaceInviteByHash(ctx, "invite-token-hash")
	if err != nil {
		t.Fatalf("get invite by hash: %v", err)
	}
	if got.RoleName != models.SystemRoleMember || got.Email != "new@example.com" || got.AcceptedAt != nil {
		t.Fatalf("invite = %+v", got)
	}

	invites, err := s.ListWorkspaceInvites(ctx, ws)
	if err != nil || len(invites) != 1 {
		t.Fatalf("list invites = %+v, %v", invites, err)
	}

	acceptedAt := time.Now().UTC()
	if err := s.MarkWorkspaceInviteAccepted(ctx, got.ID, "usr_new", acceptedAt); err != nil {
		t.Fatalf("accept invite: %v", err)
	}
	if err := s.MarkWorkspaceInviteAccepted(ctx, got.ID, "usr_new", acceptedAt); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second accept error = %v, want ErrConflict", err)
	}
	if err := s.MarkWorkspaceInviteAccepted(ctx, "inv_missing", "usr_new", acceptedAt); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accept missing invite error = %v, want ErrNotFound", err)
	}

	if err := s.DeleteWorkspaceInvite(ctx, ws, got.ID); err != nil {
		t.Fatalf("delete invite: %v", err)
	}
	if err := s.DeleteWorkspaceInvite(ctx, ws, got.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetWorkspaceInviteByHash(ctx, "invite-token-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted invite lookup error = %v, want ErrNotFound", err)
	}
}

func TestOAuthFlowSingleUseAndTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustUser(t, s, ws, "usr_oauth", "oauth@example.com")
	now := time.Now().UTC()

	client := models.OAuthClient{
		ClientID:     "client_1",
		ClientName:   "CLI",
		RedirectURIs: []string{"http://localhost/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	}
	if err := s.CreateOAuthClient(ctx, client); err != nil {
		t.Fatalf("create client: %v", err)
	}
	gotClient, err := s.GetOAuthClient(ctx, "client_1")
	if err != nil || gotClient.TokenEndpointAuthMethod != "none" || len(gotClient.RedirectURIs) != 1 {
		t.Fatalf("client = %+v, %v", gotClient, err)
	}
	if _, err := s.GetOAuthClient(ctx, "client_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing client error = %v, want ErrNotFound", err)
	}

	code := models.OAuthAuthCode{
		CodeHash: "code-hash", ClientID: "client_1", UserID: "usr_oauth", WorkspaceID: ws,
		RedirectURI: "http://localhost/callback", Scope: "read",
		Permissions: []string{models.PermHostsRead}, CodeChallenge: "challenge", ExpiresAt: now.Add(time.Minute),
	}
	if err := s.CreateOAuthAuthCode(ctx, code); err != nil {
		t.Fatalf("create auth code: %v", err)
	}
	consumed, err := s.ConsumeOAuthAuthCode(ctx, "code-hash", now)
	if err != nil {
		t.Fatalf("consume auth code: %v", err)
	}
	if consumed.UsedAt == nil || consumed.CodeChallengeMethod != "S256" || len(consumed.Permissions) != 1 {
		t.Fatalf("consumed auth code = %+v", consumed)
	}
	if _, err := s.ConsumeOAuthAuthCode(ctx, "code-hash", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replayed auth code error = %v, want ErrConflict", err)
	}
	if _, err := s.ConsumeOAuthAuthCode(ctx, "code_missing", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing auth code error = %v, want ErrNotFound", err)
	}

	device := models.OAuthDeviceCode{
		DeviceCodeHash: "device-hash", UserCode: "ABCD-1234", ClientID: "client_1",
		Scope: "read", ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := s.CreateOAuthDeviceCode(ctx, device); err != nil {
		t.Fatalf("create device code: %v", err)
	}
	byUserCode, err := s.GetOAuthDeviceCodeByUserCode(ctx, "abcd-1234")
	if err != nil || byUserCode.Status != models.DeviceCodeStatusPending || byUserCode.IntervalSeconds != 5 {
		t.Fatalf("device code by user code = %+v, %v", byUserCode, err)
	}
	if _, err := s.ConsumeOAuthDeviceCode(ctx, "device-hash"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("consume pending device code error = %v, want ErrConflict", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "ABCD-1234", "usr_oauth", ws, []string{models.PermHostsRead}); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "ABCD-1234", "usr_oauth", ws, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("re-approve device code error = %v, want ErrConflict", err)
	}
	consumedDevice, err := s.ConsumeOAuthDeviceCode(ctx, "device-hash")
	if err != nil {
		t.Fatalf("consume device code: %v", err)
	}
	if consumedDevice.Status != models.DeviceCodeStatusConsumed || consumedDevice.UserID != "usr_oauth" {
		t.Fatalf("consumed device code = %+v", consumedDevice)
	}
	if _, err := s.ConsumeOAuthDeviceCode(ctx, "device-hash"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replayed device code error = %v, want ErrConflict", err)
	}
	if _, err := s.ConsumeOAuthDeviceCode(ctx, "device_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing device code error = %v, want ErrNotFound", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "NOPE-0000", "usr_oauth", ws, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("approve missing device code error = %v, want ErrNotFound", err)
	}

	denied := models.OAuthDeviceCode{
		DeviceCodeHash: "denied-hash", UserCode: "DENY-0001", ClientID: "client_1", ExpiresAt: now.Add(time.Minute),
	}
	if err := s.CreateOAuthDeviceCode(ctx, denied); err != nil {
		t.Fatalf("create denied device code: %v", err)
	}
	if err := s.DenyOAuthDeviceCode(ctx, "DENY-0001"); err != nil {
		t.Fatalf("deny device code: %v", err)
	}
	if _, err := s.ConsumeOAuthDeviceCode(ctx, "denied-hash"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("consume denied device code error = %v, want ErrConflict", err)
	}

	for _, id := range []string{"tok_1", "tok_2"} {
		if err := s.CreateOAuthToken(ctx, models.OAuthToken{
			ID: id, TokenHash: id + "-access", ClientID: "client_1", UserID: "usr_oauth", WorkspaceID: ws,
			Scope: "read", Permissions: []string{models.PermHostsRead}, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("create token %s without refresh: %v", id, err)
		}
	}

	refreshToken := models.OAuthToken{
		ID: "tok_refresh", TokenHash: "refresh-access", RefreshTokenHash: "refresh-value",
		ClientID: "client_1", UserID: "usr_oauth", WorkspaceID: ws, Scope: "read",
		Permissions: []string{models.PermHostsRead}, ExpiresAt: now.Add(time.Hour),
	}
	refreshExpiry := now.Add(24 * time.Hour)
	refreshToken.RefreshExpiresAt = &refreshExpiry
	if err := s.CreateOAuthToken(ctx, refreshToken); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}

	byAccess, err := s.GetOAuthTokenByAccessHash(ctx, "refresh-access")
	if err != nil || byAccess.RefreshTokenHash != "refresh-value" || byAccess.RefreshExpiresAt == nil {
		t.Fatalf("token by access hash = %+v, %v", byAccess, err)
	}
	if _, err := s.GetOAuthTokenByRefreshHash(ctx, "refresh-value"); err != nil {
		t.Fatalf("token by refresh hash: %v", err)
	}
	if _, err := s.GetOAuthTokenByRefreshHash(ctx, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty refresh lookup error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing access lookup error = %v, want ErrNotFound", err)
	}

	if err := s.TouchOAuthToken(ctx, "tok_1", now.Add(time.Minute)); err != nil {
		t.Fatalf("touch token: %v", err)
	}
	if err := s.RevokeOAuthToken(ctx, "tok_1", now); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	revoked, err := s.GetOAuthTokenByAccessHash(ctx, "tok_1-access")
	if err != nil || revoked.RevokedAt == nil || revoked.LastUsedAt == nil {
		t.Fatalf("revoked token = %+v, %v", revoked, err)
	}
	if err := s.RevokeOAuthTokenByHash(ctx, "refresh-value", now); err != nil {
		t.Fatalf("revoke token by refresh hash: %v", err)
	}
	revokedByHash, err := s.GetOAuthTokenByRefreshHash(ctx, "refresh-value")
	if err != nil || revokedByHash.RevokedAt == nil {
		t.Fatalf("revoked by hash token = %+v, %v", revokedByHash, err)
	}
}

func TestOpenRelativePath(t *testing.T) {
	t.Chdir(t.TempDir())

	s, err := Open("./vulnfrog.db")
	if err != nil {
		t.Fatalf("open relative path: %v", err)
	}
	defer s.Close()

	if _, err := s.GetWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("bootstrap default workspace: %v", err)
	}
}

func TestDeleteWorkspaceRoleAfterAcceptedInvite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		WorkspaceID: ws, Name: "Invitee", Permissions: []string{models.PermHostsRead},
	}); err != nil {
		t.Fatalf("create role: %v", err)
	}
	role, err := s.GetWorkspaceRoleByName(ctx, ws, "Invitee")
	if err != nil {
		t.Fatalf("get role: %v", err)
	}

	if err := s.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: ws, Email: "invitee@example.com", RoleID: role.ID,
		TokenHash: "accepted-hash", TokenPrefix: "vf_inv", ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("create invite: %v", err)
	}
	invite, err := s.GetWorkspaceInviteByHash(ctx, "accepted-hash")
	if err != nil {
		t.Fatalf("get invite: %v", err)
	}
	if err := s.MarkWorkspaceInviteAccepted(ctx, invite.ID, "usr_invitee", time.Now().UTC()); err != nil {
		t.Fatalf("accept invite: %v", err)
	}

	if err := s.DeleteWorkspaceRole(ctx, ws, role.ID); err != nil {
		t.Fatalf("delete role after accepted invite: %v", err)
	}
	invites, err := s.ListWorkspaceInvites(ctx, ws)
	if err != nil {
		t.Fatalf("list invites: %v", err)
	}
	if len(invites) != 0 {
		t.Fatalf("accepted invites remaining = %+v, want none", invites)
	}
}

func TestCreateWorkspaceInviteRejectsForeignRole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const other = "ws_other"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: other, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	foreignRole := mustRoleID(t, s, other, models.SystemRoleMember)

	err := s.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
		WorkspaceID: ws, Email: "invitee@example.com", RoleID: foreignRole,
		TokenHash: "foreign-hash", TokenPrefix: "vf_inv", ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("foreign role invite error = %v, want ErrNotFound", err)
	}
}

func TestDeleteWorkspaceNotFoundIsDistinctFromLastWorkspace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)

	if _, err := s.ListWorkspaces(ctx); err != nil {
		t.Fatalf("list workspaces: %v", err)
	}
	if err := s.DeleteWorkspace(ctx, "ws_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing workspace error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteWorkspace(ctx, models.DefaultWorkspaceID); !errors.Is(err, store.ErrLastWorkspace) {
		t.Fatalf("delete only workspace error = %v, want ErrLastWorkspace", err)
	}
}

func TestDeleteWorkspaceMemberRevokesPinnedTokens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	const other = "ws_other"
	now := time.Now().UTC()

	mustUser(t, s, ws, "usr_pinned", "pinned@example.com")
	memberRole := mustRoleID(t, s, ws, models.SystemRoleMember)
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_pinned", memberRole); err != nil {
		t.Fatalf("add member: %v", err)
	}

	for _, tok := range []models.OAuthToken{
		{ID: "tok_pinned", TokenHash: "pinned-access", UserID: "usr_pinned", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_other", TokenHash: "other-access", UserID: "usr_pinned", WorkspaceID: other, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := s.CreateOAuthToken(ctx, tok); err != nil {
			t.Fatalf("create token %s: %v", tok.ID, err)
		}
	}

	if err := s.DeleteWorkspaceMember(ctx, ws, "usr_pinned"); err != nil {
		t.Fatalf("remove member: %v", err)
	}

	pinned, err := s.GetOAuthTokenByAccessHash(ctx, "pinned-access")
	if err != nil || pinned.RevokedAt == nil {
		t.Fatalf("pinned token = %+v, %v, want revoked", pinned, err)
	}
	otherTok, err := s.GetOAuthTokenByAccessHash(ctx, "other-access")
	if err != nil || otherTok.RevokedAt != nil {
		t.Fatalf("other-workspace token = %+v, %v, want not revoked", otherTok, err)
	}
}

func TestRevokeOAuthTokenFamilyIsolatesFamilies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()

	for _, tok := range []models.OAuthToken{
		{ID: "tok_a1", TokenHash: "a1-access", FamilyID: "fam_a", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_a2", TokenHash: "a2-access", FamilyID: "fam_a", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_b1", TokenHash: "b1-access", FamilyID: "fam_b", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_free", TokenHash: "free-access", ExpiresAt: now.Add(time.Hour)},
	} {
		if err := s.CreateOAuthToken(ctx, tok); err != nil {
			t.Fatalf("create token %s: %v", tok.ID, err)
		}
	}

	if err := s.RevokeOAuthTokenFamily(ctx, "fam_a", now); err != nil {
		t.Fatalf("revoke family: %v", err)
	}
	for _, hash := range []string{"a1-access", "a2-access"} {
		tok, err := s.GetOAuthTokenByAccessHash(ctx, hash)
		if err != nil || tok.RevokedAt == nil {
			t.Fatalf("family a token %s = %+v, %v, want revoked", hash, tok, err)
		}
	}
	for _, hash := range []string{"b1-access", "free-access"} {
		tok, err := s.GetOAuthTokenByAccessHash(ctx, hash)
		if err != nil || tok.RevokedAt != nil {
			t.Fatalf("unrelated token %s = %+v, %v, want active", hash, tok, err)
		}
	}

	if err := s.RevokeOAuthTokenFamily(ctx, "  ", now); err != nil {
		t.Fatalf("blank family should be a no-op: %v", err)
	}
}

func TestRevokeOAuthTokensByAuthCodeHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()

	for _, tok := range []models.OAuthToken{
		{ID: "tok_ac1", TokenHash: "ac1-access", AuthCodeHash: "code-hash-1", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_ac2", TokenHash: "ac2-access", AuthCodeHash: "code-hash-1", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_ac3", TokenHash: "ac3-access", AuthCodeHash: "code-hash-2", ExpiresAt: now.Add(time.Hour)},
	} {
		if err := s.CreateOAuthToken(ctx, tok); err != nil {
			t.Fatalf("create token %s: %v", tok.ID, err)
		}
	}

	if err := s.RevokeOAuthTokensByAuthCodeHash(ctx, "code-hash-1", now); err != nil {
		t.Fatalf("revoke by auth code hash: %v", err)
	}
	for _, hash := range []string{"ac1-access", "ac2-access"} {
		tok, err := s.GetOAuthTokenByAccessHash(ctx, hash)
		if err != nil || tok.RevokedAt == nil {
			t.Fatalf("replayed-code token %s = %+v, %v, want revoked", hash, tok, err)
		}
	}
	other, err := s.GetOAuthTokenByAccessHash(ctx, "ac3-access")
	if err != nil || other.RevokedAt != nil {
		t.Fatalf("unrelated code token = %+v, %v, want active", other, err)
	}

	if err := s.RevokeOAuthTokensByAuthCodeHash(ctx, "", now); err != nil {
		t.Fatalf("blank auth code hash should be a no-op: %v", err)
	}
}

func TestGetOAuthAuthCodeReadDoesNotConsume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()
	mustUser(t, s, ws, "usr_peek", "peek@example.com")

	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "peek-hash", ClientID: "client_peek", UserID: "usr_peek", WorkspaceID: ws,
		RedirectURI: "http://localhost/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("create auth code: %v", err)
	}

	for i := 0; i < 2; i++ {
		code, err := s.GetOAuthAuthCode(ctx, "peek-hash")
		if err != nil {
			t.Fatalf("peek %d: %v", i, err)
		}
		if code.UsedAt != nil {
			t.Fatalf("peek %d consumed the code: %+v", i, code)
		}
	}

	consumed, err := s.ConsumeOAuthAuthCode(ctx, "peek-hash", now)
	if err != nil || consumed.UsedAt == nil {
		t.Fatalf("consume after peek = %+v, %v", consumed, err)
	}
	if _, err := s.ConsumeOAuthAuthCode(ctx, "peek-hash", now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second consume error = %v, want ErrConflict", err)
	}
	replayed, err := s.GetOAuthAuthCode(ctx, "peek-hash")
	if err != nil || replayed.UsedAt == nil {
		t.Fatalf("replay peek = %+v, %v, want used_at visible for replay detection", replayed, err)
	}
	if _, err := s.GetOAuthAuthCode(ctx, "peek-missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing code error = %v, want ErrNotFound", err)
	}
}

func TestAcceptWorkspaceInviteAtomicity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	memberRole := mustRoleID(t, s, ws, models.SystemRoleMember)
	ownerRole := mustRoleID(t, s, ws, models.SystemRoleOwner)
	now := time.Now().UTC()

	for _, userID := range []string{"usr_accept", "usr_escalate", "usr_deleted", "usr_expired"} {
		mustUser(t, s, ws, userID, userID+"@example.com")
	}

	newInvite := func(hash string, roleID string, expiresAt time.Time) string {
		t.Helper()
		if err := s.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
			WorkspaceID: ws, Email: "invitee@example.com", RoleID: roleID,
			TokenHash: hash, TokenPrefix: "vf_inv", ExpiresAt: expiresAt,
		}); err != nil {
			t.Fatalf("create invite %s: %v", hash, err)
		}
		inv, err := s.GetWorkspaceInviteByHash(ctx, hash)
		if err != nil {
			t.Fatalf("get invite %s: %v", hash, err)
		}
		return inv.ID
	}

	inviteID := newInvite("accept-hash", memberRole, now.Add(time.Hour))
	if err := s.AcceptWorkspaceInvite(ctx, inviteID, ws, "usr_accept", memberRole, now); err != nil {
		t.Fatalf("accept invite: %v", err)
	}
	member, err := s.GetWorkspaceMember(ctx, ws, "usr_accept")
	if err != nil || member.RoleID != memberRole {
		t.Fatalf("accepted member = %+v, %v", member, err)
	}
	accepted, err := s.GetWorkspaceInviteByHash(ctx, "accept-hash")
	if err != nil || accepted.AcceptedAt == nil || accepted.AcceptedBy != "usr_accept" {
		t.Fatalf("accepted invite record = %+v, %v", accepted, err)
	}
	if err := s.AcceptWorkspaceInvite(ctx, inviteID, ws, "usr_accept", memberRole, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second accept error = %v, want ErrConflict", err)
	}

	escalateID := newInvite("escalate-hash", memberRole, now.Add(time.Hour))
	if err := s.AcceptWorkspaceInvite(ctx, escalateID, ws, "usr_escalate", ownerRole, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("role-swapped accept error = %v, want ErrConflict", err)
	}
	if _, err := s.GetWorkspaceMember(ctx, ws, "usr_escalate"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("role-swapped accept created a member: %v", err)
	}
	unchanged, err := s.GetWorkspaceInviteByHash(ctx, "escalate-hash")
	if err != nil || unchanged.AcceptedAt != nil {
		t.Fatalf("rejected accept mutated invite = %+v, %v", unchanged, err)
	}

	deletedID := newInvite("deleted-hash", memberRole, now.Add(time.Hour))
	if err := s.DeleteWorkspaceInvite(ctx, ws, deletedID); err != nil {
		t.Fatalf("delete invite: %v", err)
	}
	if err := s.AcceptWorkspaceInvite(ctx, deletedID, ws, "usr_deleted", memberRole, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("accept deleted invite error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetWorkspaceMember(ctx, ws, "usr_deleted"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted invite created a member: %v", err)
	}

	expiredID := newInvite("expired-hash", memberRole, now.Add(-time.Minute))
	if err := s.AcceptWorkspaceInvite(ctx, expiredID, ws, "usr_expired", memberRole, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("accept expired invite error = %v, want ErrConflict", err)
	}
	if _, err := s.GetWorkspaceMember(ctx, ws, "usr_expired"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired invite created a member: %v", err)
	}

	const otherWS = "ws_other_accept"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	otherInviteID := newInvite("other-ws-hash", memberRole, now.Add(time.Hour))
	if err := s.AcceptWorkspaceInvite(ctx, otherInviteID, otherWS, "usr_accept", memberRole, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace accept error = %v, want ErrNotFound", err)
	}

	mustUser(t, s, ws, "usr_owner", "owner@example.com")
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_owner", ownerRole); err != nil {
		t.Fatalf("add owner: %v", err)
	}
	demoteID := newInvite("demote-hash", memberRole, now.Add(time.Hour))
	if err := s.AcceptWorkspaceInvite(ctx, demoteID, ws, "usr_owner", memberRole, now); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("last-owner demote error = %v, want ErrLastOwner", err)
	}
	owner, err := s.GetWorkspaceMember(ctx, ws, "usr_owner")
	if err != nil || owner.RoleID != ownerRole {
		t.Fatalf("last owner role after rejected accept = %+v, %v", owner, err)
	}
	unclaimed, err := s.GetWorkspaceInviteByHash(ctx, "demote-hash")
	if err != nil || unclaimed.AcceptedAt != nil {
		t.Fatalf("last-owner reject mutated invite = %+v, %v", unclaimed, err)
	}

	mustUser(t, s, ws, "usr_owner2", "owner2@example.com")
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_owner2", ownerRole); err != nil {
		t.Fatalf("add second owner: %v", err)
	}
	if err := s.AcceptWorkspaceInvite(ctx, demoteID, ws, "usr_owner", memberRole, now); err != nil {
		t.Fatalf("demote with another owner present: %v", err)
	}
}

func TestExchangeOAuthAuthCodeIsAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()
	mustUser(t, s, ws, "usr_exchange", "exchange@example.com")
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_exchange", mustRoleID(t, s, ws, models.SystemRoleMember)); err != nil {
		t.Fatalf("add exchange member: %v", err)
	}

	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "exchange-hash", ClientID: "c", UserID: "usr_exchange", WorkspaceID: ws,
		RedirectURI: "http://localhost/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("create auth code: %v", err)
	}

	winner := models.OAuthToken{ID: "tok_winner", TokenHash: "winner-access", ClientID: "c", UserID: "usr_exchange", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour), FamilyID: "fam_1", AuthCodeHash: "exchange-hash"}
	if err := s.ExchangeOAuthAuthCode(ctx, "exchange-hash", now, winner); err != nil {
		t.Fatalf("exchange auth code: %v", err)
	}
	code, err := s.GetOAuthAuthCode(ctx, "exchange-hash")
	if err != nil || code.UsedAt == nil {
		t.Fatalf("exchanged code = %+v, %v, want used", code, err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "winner-access"); err != nil {
		t.Fatalf("winner token missing: %v", err)
	}

	loser := models.OAuthToken{ID: "tok_loser", TokenHash: "loser-access", ClientID: "c", UserID: "usr_exchange", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}
	if err := s.ExchangeOAuthAuthCode(ctx, "exchange-hash", now, loser); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replayed exchange error = %v, want ErrConflict", err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "loser-access"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("losing exchange inserted a token: %v", err)
	}
	if err := s.ExchangeOAuthAuthCode(ctx, "missing-hash", now, loser); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("missing code exchange error = %v, want ErrConflict", err)
	}
}

func TestPruneExpiredOAuthArtifacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()
	mustUser(t, s, ws, "usr_prune", "prune@example.com")

	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "auth-expired", ClientID: "c", UserID: "usr_prune", WorkspaceID: ws,
		RedirectURI: "http://localhost/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("create expired auth code: %v", err)
	}
	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "auth-active", ClientID: "c", UserID: "usr_prune", WorkspaceID: ws,
		RedirectURI: "http://localhost/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create active auth code: %v", err)
	}

	for _, dc := range []models.OAuthDeviceCode{
		{DeviceCodeHash: "device-expired", UserCode: "EXPR-0001", ClientID: "c", ExpiresAt: now.Add(-time.Hour)},
		{DeviceCodeHash: "device-active", UserCode: "ACTV-0001", ClientID: "c", ExpiresAt: now.Add(time.Hour)},
	} {
		if err := s.CreateOAuthDeviceCode(ctx, dc); err != nil {
			t.Fatalf("create device code %s: %v", dc.DeviceCodeHash, err)
		}
	}

	oldRevoked := now.Add(-8 * 24 * time.Hour)
	recentRevoked := now.Add(-24 * time.Hour)
	oldRefreshExpiry := now.Add(-8 * 24 * time.Hour)
	for _, tok := range []models.OAuthToken{
		{ID: "tok_old", TokenHash: "old-access", RevokedAt: &oldRevoked, ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_recent", TokenHash: "recent-access", RevokedAt: &recentRevoked, ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_active", TokenHash: "active-access", ExpiresAt: now.Add(time.Hour)},
		{ID: "tok_expired_access", TokenHash: "expired-access", ExpiresAt: now.Add(-8 * 24 * time.Hour)},
		{ID: "tok_expired_refresh", TokenHash: "expired-refresh", ExpiresAt: now.Add(-time.Hour), RefreshExpiresAt: &oldRefreshExpiry},
		{ID: "tok_recent_expiry", TokenHash: "recent-expiry", ExpiresAt: now.Add(-2 * time.Hour)},
	} {
		if err := s.CreateOAuthToken(ctx, tok); err != nil {
			t.Fatalf("create token %s: %v", tok.ID, err)
		}
	}

	if err := s.PruneExpiredOAuthArtifacts(ctx, now); err != nil {
		t.Fatalf("prune: %v", err)
	}

	if _, err := s.GetOAuthAuthCode(ctx, "auth-expired"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired auth code still present: %v", err)
	}
	if _, err := s.GetOAuthAuthCode(ctx, "auth-active"); err != nil {
		t.Fatalf("active auth code pruned: %v", err)
	}
	if _, err := s.GetOAuthDeviceCodeByHash(ctx, "device-expired"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired device code still present: %v", err)
	}
	if _, err := s.GetOAuthDeviceCodeByHash(ctx, "device-active"); err != nil {
		t.Fatalf("active device code pruned: %v", err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "old-access"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("long-revoked token still present: %v", err)
	}
	recent, err := s.GetOAuthTokenByAccessHash(ctx, "recent-access")
	if err != nil || recent.RevokedAt == nil {
		t.Fatalf("recently revoked token = %+v, %v, want retained for replay detection", recent, err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "active-access"); err != nil {
		t.Fatalf("active token pruned: %v", err)
	}
	for _, hash := range []string{"expired-access", "expired-refresh"} {
		if _, err := s.GetOAuthTokenByAccessHash(ctx, hash); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired token %s still present: %v", hash, err)
		}
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "recent-expiry"); err != nil {
		t.Fatalf("recently expired access token pruned: %v", err)
	}
}

func TestBootstrapInitialAdmin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID

	admin := models.User{ID: "usr_boot", Email: "boot@example.com", PasswordHash: "hash", Role: models.SystemRoleAdmin}
	if err := s.BootstrapInitialAdmin(ctx, ws, admin); err != nil {
		t.Fatalf("bootstrap initial admin: %v", err)
	}
	stored, err := s.GetUserByID(ctx, ws, "usr_boot")
	if err != nil || stored.Email != "boot@example.com" || stored.AuthProvider != "local" || stored.Role != models.SystemRoleAdmin {
		t.Fatalf("bootstrapped user = %+v, %v", stored, err)
	}
	roles, err := s.ListWorkspaceRoles(ctx, ws)
	if err != nil || len(roles) != 4 {
		t.Fatalf("system roles = %+v, %v", roles, err)
	}
	member, err := s.GetWorkspaceMember(ctx, ws, "usr_boot")
	if err != nil || member.RoleName != models.SystemRoleOwner {
		t.Fatalf("bootstrapped member = %+v, %v", member, err)
	}

	intruder := models.User{ID: "usr_intruder", Email: "intruder@example.com", PasswordHash: "hash", Role: models.SystemRoleOwner}
	if err := s.BootstrapInitialAdmin(ctx, ws, intruder); !errors.Is(err, store.ErrAlreadyInitialized) {
		t.Fatalf("second bootstrap error = %v, want ErrAlreadyInitialized", err)
	}
	if _, err := s.GetUserByIDGlobal(ctx, "usr_intruder"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second bootstrap created a user: %v", err)
	}
	if unchanged, err := s.GetWorkspaceMember(ctx, ws, "usr_boot"); err != nil || unchanged.RoleName != models.SystemRoleOwner {
		t.Fatalf("original admin changed = %+v, %v", unchanged, err)
	}

	missing := models.User{ID: "usr_missing_ws", Email: "missing@example.com", PasswordHash: "hash", Role: models.SystemRoleAdmin}
	if err := s.BootstrapInitialAdmin(ctx, "ws_missing", missing); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing workspace bootstrap error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserByIDGlobal(ctx, "usr_missing_ws"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing workspace bootstrap created a user: %v", err)
	}
	if roles, err := s.ListWorkspaceRoles(ctx, "ws_missing"); err != nil || len(roles) != 0 {
		t.Fatalf("missing workspace roles = %+v, %v", roles, err)
	}
}

func TestReconcileOIDCUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	now := time.Now().UTC()

	if err := s.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		WorkspaceID: ws,
		Name:        "operator",
		Permissions: []string{models.PermWorkspaceManage, models.PermRolesManage},
	}); err != nil {
		t.Fatalf("create custom operator role: %v", err)
	}

	res, err := s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ws, Issuer: "https://idp.example.com", Subject: "sub-1",
		Email: "oidc@example.com", EmailVerified: true, RoleName: "member",
		AutoProvision: true, NewUserID: "usr_oidc", Now: now,
	})
	if err != nil {
		t.Fatalf("reconcile new user: %v", err)
	}
	if !res.Provisioned || res.User.ID != "usr_oidc" || res.User.WorkspaceID != ws || res.User.AuthProvider != "oidc" || res.User.PasswordHash != "" {
		t.Fatalf("provisioned result = %+v", res)
	}
	member, err := s.GetWorkspaceMember(ctx, ws, "usr_oidc")
	if err != nil || member.RoleName != models.SystemRoleMember {
		t.Fatalf("reconciled member = %+v, %v", member, err)
	}
	for _, perm := range member.Permissions {
		if perm == models.PermWorkspaceManage || perm == models.PermRolesManage {
			t.Fatalf("custom operator role hijacked built-in member permissions: %v", member.Permissions)
		}
	}

	const ownerWS = "ws_owner_oidc"
	if err := s.EnsureWorkspace(ctx, models.Workspace{ID: ownerWS, Name: "Owner"}); err != nil {
		t.Fatalf("ensure owner workspace: %v", err)
	}
	if err := s.BootstrapInitialAdmin(ctx, ownerWS, models.User{ID: "usr_owner", Email: "owner@example.com", PasswordHash: "hash", Role: models.SystemRoleAdmin}); err != nil {
		t.Fatalf("bootstrap owner: %v", err)
	}
	res, err = s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ownerWS, Issuer: "https://idp.example.com", Subject: "sub-owner",
		Email: "owner@example.com", EmailVerified: true, RoleName: "viewer",
		AutoProvision: true, NewUserID: "usr_owner_oidc", Now: now,
	})
	if err != nil {
		t.Fatalf("reconcile existing owner: %v", err)
	}
	if res.Provisioned || res.User.ID != "usr_owner" {
		t.Fatalf("owner reconcile = %+v, want linked existing user", res)
	}
	ownerMember, err := s.GetWorkspaceMember(ctx, ownerWS, "usr_owner")
	if err != nil || ownerMember.RoleName != models.SystemRoleOwner {
		t.Fatalf("owner membership not preserved: %+v, %v", ownerMember, err)
	}
	linked, err := s.GetUserByOIDCIdentity(ctx, "https://idp.example.com", "sub-owner")
	if err != nil || linked.ID != "usr_owner" {
		t.Fatalf("owner identity not linked: %+v, %v", linked, err)
	}

	_, err = s.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID: ws, Issuer: "https://idp.example.com", Subject: "sub-bad",
		Email: "bad@example.com", EmailVerified: true, RoleName: "operator",
		AutoProvision: true, NewUserID: "usr_bad", Now: now,
	})
	if err == nil {
		t.Fatal("invalid role accepted")
	}
	if _, err := s.GetUserByIDGlobal(ctx, "usr_bad"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invalid role created a user: %v", err)
	}
	if _, err := s.GetUserByOIDCIdentity(ctx, "https://idp.example.com", "sub-bad"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invalid role created an identity: %v", err)
	}
}

func TestAuthSessionsLifecycleAndPasswordRevocation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustUser(t, s, ws, "usr_a", "a@example.com")
	mustUser(t, s, ws, "usr_b", "b@example.com")

	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_1", UserID: "usr_a", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_2", UserID: "usr_a", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create session 2: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_other", UserID: "usr_b", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create other session: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "", UserID: "usr_a", ExpiresAt: now}); err == nil {
		t.Fatal("empty session id accepted")
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_x", UserID: "", ExpiresAt: now}); err == nil {
		t.Fatal("empty user id accepted")
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_y", UserID: "usr_a", WorkspaceID: "  ", ExpiresAt: now}); err == nil {
		t.Fatal("empty workspace id accepted")
	}

	got, err := s.GetAuthSession(ctx, "ses_1")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if got.UserID != "usr_a" || got.WorkspaceID != ws || got.RevokedAt != nil || !got.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("session = %+v", got)
	}
	if _, err := s.GetAuthSession(ctx, "ses_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing session err = %v", err)
	}

	revokedAt := now.Add(time.Minute)
	if err := s.RevokeAuthSession(ctx, "ses_1", revokedAt); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if err := s.RevokeAuthSession(ctx, "ses_1", revokedAt.Add(time.Minute)); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
	if err := s.RevokeAuthSession(ctx, "ses_missing", revokedAt); err != nil {
		t.Fatalf("revoke missing: %v", err)
	}
	revoked, err := s.GetAuthSession(ctx, "ses_1")
	if err != nil || revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(revokedAt) {
		t.Fatalf("revoked session = %+v, %v", revoked, err)
	}

	if err := s.UpdateUserPasswordHash(ctx, "usr_missing", "hash", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing user password update err = %v", err)
	}
	if err := s.UpdateUserPasswordHash(ctx, "usr_a", "new-hash", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("update password hash: %v", err)
	}
	user, err := s.GetUserByID(ctx, ws, "usr_a")
	if err != nil || user.PasswordHash != "new-hash" {
		t.Fatalf("user password hash = %+v, %v", user, err)
	}
	ses2, err := s.GetAuthSession(ctx, "ses_2")
	if err != nil || ses2.RevokedAt == nil {
		t.Fatalf("ses_2 not revoked: %+v, %v", ses2, err)
	}
	other, err := s.GetAuthSession(ctx, "ses_other")
	if err != nil || other.RevokedAt != nil {
		t.Fatalf("other user session revoked: %+v, %v", other, err)
	}

	if err := s.RevokeUserAuthSessions(ctx, "usr_b", now); err != nil {
		t.Fatalf("revoke user sessions: %v", err)
	}
	other, _ = s.GetAuthSession(ctx, "ses_other")
	if other.RevokedAt == nil {
		t.Fatal("usr_b session not revoked")
	}

	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_expired", UserID: "usr_b", WorkspaceID: ws, ExpiresAt: now.Add(-time.Minute)}); err != nil {
		t.Fatalf("create expired: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_old_revoked", UserID: "usr_b", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour), RevokedAt: ptrTime(now.Add(-25 * time.Hour))}); err != nil {
		t.Fatalf("create old revoked: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_new_revoked", UserID: "usr_b", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour), RevokedAt: ptrTime(now.Add(-time.Hour))}); err != nil {
		t.Fatalf("create new revoked: %v", err)
	}
	if err := s.CreateAuthSession(ctx, models.AuthSession{ID: "ses_active", UserID: "usr_b", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatalf("create active: %v", err)
	}
	if err := s.PruneAuthSessions(ctx, now); err != nil {
		t.Fatalf("prune sessions: %v", err)
	}
	for _, id := range []string{"ses_expired", "ses_old_revoked"} {
		if _, err := s.GetAuthSession(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s not pruned: %v", id, err)
		}
	}
	for _, id := range []string{"ses_new_revoked", "ses_active"} {
		if _, err := s.GetAuthSession(ctx, id); err != nil {
			t.Fatalf("%s pruned unexpectedly: %v", id, err)
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestDynamicOAuthClientCapPruningAndPreservation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	mustUser(t, s, ws, "usr_oauth", "oauth@example.com")

	now := time.Now().UTC().Truncate(time.Second)
	stale := now.Add(-48 * time.Hour)

	if err := s.CreateOAuthClient(ctx, models.OAuthClient{ClientID: "static_client", ClientName: "Static", CreatedAt: stale}); err != nil {
		t.Fatalf("create static client: %v", err)
	}
	recent := now.Add(-2 * time.Hour)
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_1", ClientName: "One"}, 2, now.Add(-24*time.Hour), recent); err != nil {
		t.Fatalf("register cli_1: %v", err)
	}
	client, err := s.GetOAuthClient(ctx, "cli_1")
	if err != nil || !client.Dynamic || client.TokenEndpointAuthMethod != "none" || !client.CreatedAt.Equal(recent) {
		t.Fatalf("cli_1 = %+v, %v", client, err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_2", ClientName: "Two"}, 2, now.Add(-24*time.Hour), now); err != nil {
		t.Fatalf("register cli_2: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_3", ClientName: "Three"}, 2, now.Add(-24*time.Hour), now); !errors.Is(err, store.ErrOAuthClientLimitReached) {
		t.Fatalf("cap err = %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE oauth_clients SET created_at = ? WHERE client_id = ?`, formatTime(stale), "cli_1"); err != nil {
		t.Fatalf("backdate cli_1: %v", err)
	}

	// Registering cli_4 prunes stale cli_1 atomically to free a slot.
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_4", ClientName: "Four"}, 2, now.Add(-24*time.Hour), now); err != nil {
		t.Fatalf("register cli_4 after prune: %v", err)
	}
	if _, err := s.GetOAuthClient(ctx, "cli_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale cli_1 not pruned: %v", err)
	}

	// Active auth code, pending device code, and active token keep clients alive.
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_code", ClientName: "Code"}, 0, now.Add(-24*time.Hour), stale); err != nil {
		t.Fatalf("register cli_code: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_token", ClientName: "Token"}, 0, now.Add(-24*time.Hour), stale); err != nil {
		t.Fatalf("register cli_token: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_device", ClientName: "Device"}, 0, now.Add(-24*time.Hour), stale); err != nil {
		t.Fatalf("register cli_device: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_unused", ClientName: "Unused"}, 0, now.Add(-24*time.Hour), stale); err != nil {
		t.Fatalf("register cli_unused: %v", err)
	}
	if err := s.CreateOAuthAuthCode(ctx, models.OAuthAuthCode{
		CodeHash: "code_hash", ClientID: "cli_code", UserID: "usr_oauth", WorkspaceID: ws,
		RedirectURI: "http://localhost/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create auth code: %v", err)
	}
	if err := s.CreateOAuthToken(ctx, models.OAuthToken{
		TokenHash: "token_hash", ClientID: "cli_token", UserID: "usr_oauth", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create token: %v", err)
	}
	if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "device_hash", UserCode: "ABCD", ClientID: "cli_device", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create device code: %v", err)
	}

	if err := s.PruneExpiredOAuthArtifacts(ctx, now); err != nil {
		t.Fatalf("prune oauth artifacts: %v", err)
	}
	for _, id := range []string{"cli_code", "cli_token", "cli_device", "static_client"} {
		if _, err := s.GetOAuthClient(ctx, id); err != nil {
			t.Fatalf("%s pruned unexpectedly: %v", id, err)
		}
	}
	if _, err := s.GetOAuthClient(ctx, "cli_unused"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cli_unused not pruned: %v", err)
	}
	if _, err := s.GetOAuthClient(ctx, "cli_2"); err != nil {
		t.Fatalf("recent cli_2 pruned unexpectedly: %v", err)
	}
	static, err := s.GetOAuthClient(ctx, "static_client")
	if err != nil || static.Dynamic {
		t.Fatalf("static client = %+v, %v", static, err)
	}

	n, err := s.PruneStaleDynamicOAuthClients(ctx, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatalf("prune stale dynamic: %v", err)
	}
	if n != 0 {
		t.Fatalf("pruned %d active dynamic clients, want 0", n)
	}
}

func TestCreateAuthSessionIfPasswordHashAndDeviceCodeExchange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	const ws = models.DefaultWorkspaceID
	if err := s.CreateUser(ctx, models.User{ID: "usr_pw", WorkspaceID: ws, Email: "pw@example.com", PasswordHash: "hash-v1", Role: "member"}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := s.UpsertWorkspaceMember(ctx, ws, "usr_pw", mustRoleID(t, s, ws, models.SystemRoleMember)); err != nil {
		t.Fatalf("add member: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	session := models.AuthSession{ID: "ses_pw", UserID: "usr_pw", WorkspaceID: ws, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateAuthSessionIfPasswordHash(ctx, session, "wrong-hash"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("mismatched password hash err = %v, want ErrConflict", err)
	}
	if err := s.UpdateUserPasswordHash(ctx, "usr_pw", "hash-v2", now); err != nil {
		t.Fatalf("rotate password hash: %v", err)
	}
	if err := s.CreateAuthSessionIfPasswordHash(ctx, session, "hash-v1"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale password hash err = %v, want ErrConflict", err)
	}
	if err := s.CreateAuthSessionIfPasswordHash(ctx, session, "hash-v2"); err != nil {
		t.Fatalf("matching password hash: %v", err)
	}
	if _, err := s.GetAuthSession(ctx, "ses_pw"); err != nil {
		t.Fatalf("get created session: %v", err)
	}
	if err := s.CreateAuthSessionIfPasswordHash(ctx, models.AuthSession{ID: "ses_bad", UserID: "usr_pw", WorkspaceID: " ", ExpiresAt: now}, "hash-v2"); err == nil {
		t.Fatal("empty workspace id accepted")
	}

	dc := models.OAuthDeviceCode{DeviceCodeHash: "dc_hash", UserCode: "EXCH-0001", ClientID: "cli_x", Scope: "read", ExpiresAt: now.Add(time.Minute)}
	if err := s.CreateOAuthDeviceCode(ctx, dc); err != nil {
		t.Fatalf("create device code: %v", err)
	}
	tok := models.OAuthToken{ID: "otok_dc", TokenHash: "dc-access", ClientID: "cli_x", UserID: "usr_pw", WorkspaceID: ws, Scope: "read", Permissions: models.ReadOnlyPermissions(), ExpiresAt: now.Add(time.Hour)}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_hash", now, tok); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("pending device exchange err = %v, want ErrConflict", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "EXCH-0001", "usr_pw", ws, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	consumed, err := s.ExchangeOAuthDeviceCode(ctx, "dc_hash", now, tok)
	if err != nil {
		t.Fatalf("exchange approved device code: %v", err)
	}
	if consumed.Status != models.DeviceCodeStatusConsumed || consumed.UserID != "usr_pw" {
		t.Fatalf("exchanged device code = %+v", consumed)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "dc-access"); err != nil {
		t.Fatalf("token not inserted: %v", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_hash", now, tok); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("replayed device exchange err = %v, want ErrConflict", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_missing", now, tok); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing device exchange err = %v, want ErrNotFound", err)
	}
}

func TestExchangeOAuthDeviceCodeRejectsExpiredApprovedCode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "dc_expired", UserCode: "EXPD-0001", ClientID: "cli_x", Scope: "read", ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create device code: %v", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "EXPD-0001", "usr_pw", models.DefaultWorkspaceID, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	tok := models.OAuthToken{ID: "otok_expired", TokenHash: "expired-access", ClientID: "cli_x", UserID: "usr_pw", WorkspaceID: models.DefaultWorkspaceID, Scope: "read", Permissions: models.ReadOnlyPermissions(), ExpiresAt: now.Add(time.Hour)}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_expired", now, tok); !errors.Is(err, store.ErrTokenExpired) {
		t.Fatalf("expired device exchange err = %v, want ErrTokenExpired", err)
	}
	if _, err := s.GetOAuthTokenByAccessHash(ctx, "expired-access"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired device exchange inserted token: err = %v, want ErrNotFound", err)
	}
}

func TestDynamicOAuthClientApprovedDeviceCodeAndPruneCommitOnLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	staleCutoff := now.Add(-24 * time.Hour)
	stale := now.Add(-48 * time.Hour)

	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_approved", ClientName: "Approved"}, 0, staleCutoff, stale); err != nil {
		t.Fatalf("register cli_approved: %v", err)
	}
	if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "approved_hash", UserCode: "APPR-0001", ClientID: "cli_approved", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create device code: %v", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "APPR-0001", "usr_x", models.DefaultWorkspaceID, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	if _, err := s.PruneStaleDynamicOAuthClients(ctx, staleCutoff, now); err != nil {
		t.Fatalf("prune stale clients: %v", err)
	}
	if _, err := s.GetOAuthClient(ctx, "cli_approved"); err != nil {
		t.Fatalf("approved device code client pruned: %v", err)
	}

	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_stale", ClientName: "Stale"}, 0, staleCutoff, stale); err != nil {
		t.Fatalf("register cli_stale: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_fresh", ClientName: "Fresh"}, 0, staleCutoff, now); err != nil {
		t.Fatalf("register cli_fresh: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE oauth_clients SET created_at = ? WHERE client_id = ?`, formatTime(now), "cli_approved"); err != nil {
		t.Fatalf("freshen cli_approved: %v", err)
	}
	if err := s.RegisterDynamicOAuthClient(ctx, models.OAuthClient{ClientID: "cli_new", ClientName: "New"}, 2, staleCutoff, now); !errors.Is(err, store.ErrOAuthClientLimitReached) {
		t.Fatalf("limit err = %v, want ErrOAuthClientLimitReached", err)
	}
	if _, err := s.GetOAuthClient(ctx, "cli_stale"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale client not committed as pruned: %v", err)
	}
	for _, id := range []string{"cli_approved", "cli_fresh", "cli_new"} {
		_, err := s.GetOAuthClient(ctx, id)
		if id == "cli_new" {
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("cli_new should not exist: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s missing: %v", id, err)
		}
	}
}

func TestExchangeOAuthDeviceCodeRollbackAndAuthCodePasswordGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	mustUser(t, s, models.DefaultWorkspaceID, "usr_exch", "exch@example.com")
	if err := s.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, "usr_exch", mustRoleID(t, s, models.DefaultWorkspaceID, models.SystemRoleMember)); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if err := s.UpdateUserPasswordHash(ctx, "usr_exch", "hash-v1", now); err != nil {
		t.Fatalf("set password hash: %v", err)
	}

	if err := s.CreateOAuthAuthCodeIfPasswordHash(ctx, models.OAuthAuthCode{
		CodeHash: "code_stale", ClientID: "cli_x", UserID: "usr_exch", WorkspaceID: models.DefaultWorkspaceID,
		RedirectURI: "https://app.example/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Hour),
	}, "hash-old"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale password auth code err = %v, want ErrConflict", err)
	}
	if err := s.CreateOAuthAuthCodeIfPasswordHash(ctx, models.OAuthAuthCode{
		CodeHash: "code_ok", ClientID: "cli_x", UserID: "usr_exch", WorkspaceID: models.DefaultWorkspaceID,
		RedirectURI: "https://app.example/cb", CodeChallenge: "challenge", ExpiresAt: now.Add(time.Hour),
	}, "hash-v1"); err != nil {
		t.Fatalf("valid password auth code err = %v", err)
	}

	if err := s.CreateOAuthToken(ctx, models.OAuthToken{
		ID: "otok_existing", TokenHash: "dup-access", ClientID: "cli_x", UserID: "usr_exch",
		WorkspaceID: models.DefaultWorkspaceID, Scope: "read", Permissions: models.ReadOnlyPermissions(), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed existing token: %v", err)
	}
	if err := s.CreateOAuthDeviceCode(ctx, models.OAuthDeviceCode{
		DeviceCodeHash: "dc_rollback", UserCode: "ROLL-0001", ClientID: "cli_x", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create device code: %v", err)
	}
	if err := s.ApproveOAuthDeviceCode(ctx, "ROLL-0001", "usr_exch", models.DefaultWorkspaceID, models.ReadOnlyPermissions()); err != nil {
		t.Fatalf("approve device code: %v", err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_rollback", now, models.OAuthToken{
		ID: "otok_fail", TokenHash: "dup-access", ClientID: "cli_x", UserID: "usr_exch",
		WorkspaceID: models.DefaultWorkspaceID, Scope: "read", Permissions: models.ReadOnlyPermissions(), ExpiresAt: now.Add(time.Hour),
	}); err == nil {
		t.Fatal("expected duplicate token hash insert to fail")
	}
	dc, err := s.GetOAuthDeviceCodeByHash(ctx, "dc_rollback")
	if err != nil || dc.Status != models.DeviceCodeStatusApproved {
		t.Fatalf("device code after rollback = %+v, err=%v, want approved", dc, err)
	}
	if _, err := s.ExchangeOAuthDeviceCode(ctx, "dc_rollback", now, models.OAuthToken{
		ID: "otok_retry", TokenHash: "fresh-access", ClientID: "cli_x", UserID: "usr_exch",
		WorkspaceID: models.DefaultWorkspaceID, Scope: "read", Permissions: models.ReadOnlyPermissions(), ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("retry exchange after rollback failed: %v", err)
	}
}
