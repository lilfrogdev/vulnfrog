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
