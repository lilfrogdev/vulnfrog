package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type workspaceJSON struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type workspaceSummaryJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	RoleID      string   `json:"role_id"`
	RoleName    string   `json:"role_name"`
	Permissions []string `json:"permissions"`
	HostCount   int      `json:"host_count"`
}

type roleJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	IsSystem    bool     `json:"is_system"`
}

type inviteJSON struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	Email       string    `json:"email"`
	RoleID      string    `json:"role_id"`
	RoleName    string    `json:"role_name"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type acceptInviteJSON struct {
	Workspace struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"workspace"`
	Role         string `json:"role"`
	Email        string `json:"email"`
	UserID       string `json:"user_id"`
	Created      bool   `json:"created"`
	LoginCommand string `json:"login_command"`
}

func newJarClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &http.Client{Jar: jar}
}

func (e *testEnv) wsRequest(client *http.Client, method, path string, body any, token, workspaceID string, out any) *http.Response {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("encode %s %s: %v", method, path, err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if workspaceID != "" {
		req.Header.Set("X-Workspace-ID", workspaceID)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("request %s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		e.t.Fatalf("read %s %s: %v", method, path, err)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("decode %s %s: %v: %s", method, path, err, string(raw))
		}
	}
	return resp
}

func (e *testEnv) createWorkspace(t *testing.T, name, slug string) string {
	t.Helper()
	var out struct {
		Workspace workspaceJSON `json:"workspace"`
	}
	resp := e.wsRequest(e.client, http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": name,
		"slug": slug,
	}, "", "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.Workspace.ID == "" {
		t.Fatalf("workspace %q has no id", name)
	}
	return out.Workspace.ID
}

func (e *testEnv) createRole(t *testing.T, workspaceID, name string, permissions []string) roleJSON {
	t.Helper()
	var out struct {
		Role roleJSON `json:"role"`
	}
	resp := e.wsRequest(e.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        name,
		"permissions": permissions,
	}, "", workspaceID, &out)
	requireStatus(t, resp, http.StatusCreated)
	return out.Role
}

func (e *testEnv) createInvite(t *testing.T, workspaceID, email, roleName string) string {
	t.Helper()
	var out struct {
		Invite    inviteJSON `json:"invite"`
		RawToken  string     `json:"raw_token"`
		InviteURL string     `json:"invite_url"`
	}
	resp := e.wsRequest(e.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     email,
		"role_name": roleName,
	}, "", workspaceID, &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.RawToken == "" {
		t.Fatal("invite response has no raw token")
	}
	if want := "http://hub.test/invite/" + out.RawToken; out.InviteURL != want {
		t.Fatalf("invite_url = %q, want %q", out.InviteURL, want)
	}
	return out.RawToken
}

func (e *testEnv) loginAs(t *testing.T, email, password string) *http.Client {
	t.Helper()
	client := newJarClient(t)
	var out struct {
		User userJSON `json:"user"`
	}
	resp := e.wsRequest(client, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"email":    email,
		"password": password,
	}, "", "", &out)
	requireStatus(t, resp, http.StatusOK)
	return client
}

type passwordHashEntry struct {
	once sync.Once
	hash string
	err  error
}

var testPasswordHashes = struct {
	sync.Mutex
	m map[string]*passwordHashEntry
}{m: map[string]*passwordHashEntry{}}

func prehashedPassword(password string) (string, error) {
	testPasswordHashes.Lock()
	entry := testPasswordHashes.m[password]
	if entry == nil {
		entry = &passwordHashEntry{}
		testPasswordHashes.m[password] = entry
	}
	testPasswordHashes.Unlock()
	entry.once.Do(func() {
		entry.hash, entry.err = auth.HashPassword(password)
	})
	return entry.hash, entry.err
}

func (e *testEnv) seedWorkspaceUser(t *testing.T, workspaceID, email, roleName string) (*http.Client, string) {
	t.Helper()
	hash, err := prehashedAdminPassword()
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	return e.seedWorkspaceUserWithHash(t, workspaceID, email, roleName, hash)
}

func (e *testEnv) seedWorkspaceUserWithPassword(t *testing.T, workspaceID, email, roleName, password string) (*http.Client, string) {
	t.Helper()
	hash, err := prehashedPassword(password)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	return e.seedWorkspaceUserWithHash(t, workspaceID, email, roleName, hash)
}

func (e *testEnv) seedWorkspaceUserWithHash(t *testing.T, workspaceID, email, roleName, hash string) (*http.Client, string) {
	t.Helper()
	ctx := context.Background()
	role, err := e.store.GetWorkspaceRoleByName(ctx, workspaceID, roleName)
	if err != nil {
		t.Fatalf("load workspace role %q: %v", roleName, err)
	}
	user := models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        email,
		PasswordHash: hash,
		Role:         role.Name,
		AuthProvider: "local",
		CreatedAt:    time.Now().UTC(),
	}
	if err := e.store.CreateUser(ctx, user); err != nil {
		t.Fatalf("create workspace user: %v", err)
	}
	if err := e.store.UpsertWorkspaceMember(ctx, workspaceID, user.ID, role.ID); err != nil {
		t.Fatalf("add workspace member: %v", err)
	}
	token, err := e.auth.CreateSessionTokenContext(ctx, user)
	if err != nil {
		t.Fatalf("create session token: %v", err)
	}
	rec := httptest.NewRecorder()
	e.auth.SetSessionCookie(rec, token)
	client := newJarClient(t)
	u, err := url.Parse(e.server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	client.Jar.SetCookies(u, rec.Result().Cookies())
	return client, user.ID
}

func (e *testEnv) memberIDByEmail(t *testing.T, workspaceID, email string) string {
	t.Helper()
	var out struct {
		Members []struct {
			UserID string `json:"user_id"`
			Email  string `json:"email"`
		} `json:"members"`
	}
	resp := e.wsRequest(e.client, http.MethodGet, "/api/v1/members", nil, "", workspaceID, &out)
	requireStatus(t, resp, http.StatusOK)
	for _, member := range out.Members {
		if member.Email == email {
			return member.UserID
		}
	}
	t.Fatalf("member %q not found in workspace %s", email, workspaceID)
	return ""
}

func TestWorkspaceCRUDAndIsolation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	wsA := env.createWorkspace(t, "Team A", "teama")
	wsB := env.createWorkspace(t, "Team B", "teamb")
	if wsA != "ws_teama" || wsB != "ws_teamb" {
		t.Fatalf("slug ids = %q, %q", wsA, wsB)
	}

	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": "team a",
		"slug": "other",
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": "Other",
		"slug": "teama",
	}, "", nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": "Bad",
		"slug": "Bad Slug!",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]string{"name": "  "}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var list struct {
		Workspaces []workspaceSummaryJSON `json:"workspaces"`
	}
	resp = env.request(http.MethodGet, "/api/v1/workspaces", nil, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if len(list.Workspaces) != 3 {
		t.Fatalf("workspaces = %+v, want 3", list.Workspaces)
	}
	roles := map[string]string{}
	for _, ws := range list.Workspaces {
		roles[ws.ID] = ws.RoleName
	}
	if roles[wsA] != models.SystemRoleOwner || roles[wsB] != models.SystemRoleOwner {
		t.Fatalf("creator is not owner of new workspaces: %+v", roles)
	}

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "workspace-a",
		"scopes": []string{"admin"},
	}, "", wsA, &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	apiKey := keyResp.RawKey

	var keyList struct {
		Workspaces []workspaceSummaryJSON `json:"workspaces"`
	}
	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/workspaces", nil, apiKey, "", &keyList)
	requireStatus(t, resp, http.StatusOK)
	if len(keyList.Workspaces) != 1 || keyList.Workspaces[0].ID != wsA {
		t.Fatalf("API key workspace list = %+v", keyList.Workspaces)
	}

	wsC := env.createWorkspace(t, "Team C", "teamc")

	resp = env.wsRequest(&http.Client{}, http.MethodDelete, "/api/v1/workspaces/"+wsB, nil, apiKey, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+wsC, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+wsB, nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+url.PathEscape("Team A"), nil, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/"+models.DefaultWorkspaceID, nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.request(http.MethodDelete, "/api/v1/workspaces/ws_missing", nil, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestCustomRoleCRUD(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")

	var roles struct {
		Roles []roleJSON `json:"roles"`
	}
	resp := env.wsRequest(env.client, http.MethodGet, "/api/v1/roles", nil, "", wsA, &roles)
	requireStatus(t, resp, http.StatusOK)
	if len(roles.Roles) != 4 {
		t.Fatalf("system roles = %d, want 4", len(roles.Roles))
	}
	systemRoles := map[string]string{}
	for _, role := range roles.Roles {
		if !role.IsSystem {
			t.Fatalf("seeded role %q is not a system role", role.Name)
		}
		systemRoles[role.Name] = role.ID
	}

	auditor := env.createRole(t, wsA, "auditor", []string{"hosts:read", "compliance:export"})
	if auditor.IsSystem || auditor.ID == "" {
		t.Fatalf("unexpected custom role: %+v", auditor)
	}
	if len(auditor.Permissions) != 2 {
		t.Fatalf("custom role permissions = %v", auditor.Permissions)
	}

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "auditor",
		"permissions": []string{"hosts:read"},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        models.SystemRoleOwner,
		"permissions": []string{"hosts:read"},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "bad-perm",
		"permissions": []string{"not:a:permission"},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "no-perms",
		"permissions": []string{},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var updated struct {
		Role roleJSON `json:"role"`
	}
	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+auditor.ID, map[string]any{
		"description": "Read-only auditor",
		"permissions": []string{"hosts:read", "compliance:export", "findings:read"},
	}, "", wsA, &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.Role.Description != "Read-only auditor" || len(updated.Role.Permissions) != 3 {
		t.Fatalf("unexpected updated role: %+v", updated.Role)
	}

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+systemRoles[models.SystemRoleOwner], map[string]any{
		"description": "nope",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/roles/"+systemRoles[models.SystemRoleViewer], nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/rol_missing", map[string]any{"name": "x"}, "", wsA, nil)
	requireStatus(t, resp, http.StatusNotFound)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+auditor.ID, map[string]any{
		"permissions": []string{},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	_, auditorID := env.seedWorkspaceUser(t, wsA, "auditor@example.com", "auditor")

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/roles/"+auditor.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	var members struct {
		Members []struct {
			UserID   string `json:"user_id"`
			Email    string `json:"email"`
			RoleName string `json:"role_name"`
		} `json:"members"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/members", nil, "", wsA, &members)
	requireStatus(t, resp, http.StatusOK)
	var adminID, auditorMemberID string
	for _, member := range members.Members {
		switch member.Email {
		case "admin@example.com":
			adminID = member.UserID
		case "auditor@example.com":
			auditorMemberID = member.UserID
		}
	}
	if adminID == "" || auditorMemberID != auditorID {
		t.Fatalf("unexpected members: %+v", members.Members)
	}

	var memberResp struct {
		Member struct {
			RoleName string `json:"role_name"`
		} `json:"member"`
	}
	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/"+auditorID, map[string]any{
		"role_name": models.SystemRoleViewer,
	}, "", wsA, &memberResp)
	requireStatus(t, resp, http.StatusOK)
	if memberResp.Member.RoleName != models.SystemRoleViewer {
		t.Fatalf("member role = %q", memberResp.Member.RoleName)
	}

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/"+adminID, map[string]any{
		"role_name": models.SystemRoleViewer,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/"+auditorID, map[string]any{
		"role_name": "missing-role",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/usr_missing", map[string]any{
		"role_name": models.SystemRoleViewer,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusNotFound)

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/members/"+adminID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/members/"+auditorID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/members/"+auditorID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusNotFound)

	temp := env.createRole(t, wsA, "temp", []string{"logs:read"})
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/roles/"+temp.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestWorkspaceInviteFlowAndPermissions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	env.createRole(t, wsA, "auditor", []string{"hosts:read", "compliance:export"})

	var created struct {
		Invite    inviteJSON `json:"invite"`
		RawToken  string     `json:"raw_token"`
		InviteURL string     `json:"invite_url"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     " Auditor@Example.com ",
		"role_name": "auditor",
		"ttl_hours": 12,
	}, "", wsA, &created)
	requireStatus(t, resp, http.StatusCreated)
	if created.Invite.Email != "auditor@example.com" || created.Invite.WorkspaceID != wsA {
		t.Fatalf("unexpected invite: %+v", created.Invite)
	}
	if !created.Invite.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("invite already expired: %+v", created.Invite)
	}
	if created.InviteURL != "http://hub.test/invite/"+created.RawToken {
		t.Fatalf("invite_url = %q", created.InviteURL)
	}

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "not-an-email",
		"role_name": "auditor",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "unknown@example.com",
		"role_name": "missing-role",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	anon := newJarClient(t)
	resp = env.wsRequest(anon, http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    created.RawToken,
		"password": "short",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var accepted acceptInviteJSON
	resp = env.wsRequest(anon, http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    created.RawToken,
		"password": "supersecret",
	}, "", "", &accepted)
	requireStatus(t, resp, http.StatusOK)
	if !accepted.Created || accepted.UserID == "" || accepted.Email != "auditor@example.com" || accepted.Role != "auditor" {
		t.Fatalf("unexpected accept response: %+v", accepted)
	}
	if accepted.Workspace.ID != wsA || accepted.LoginCommand != "vulnfrog login 'http://hub.test'" {
		t.Fatalf("unexpected accept response: %+v", accepted)
	}
	if memberID := env.memberIDByEmail(t, wsA, accepted.Email); memberID != accepted.UserID {
		t.Fatalf("accepted user_id = %q, persisted member id = %q", accepted.UserID, memberID)
	}

	resp = env.wsRequest(anon, http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    created.RawToken,
		"password": "supersecret",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusConflict)

	user := env.loginAs(t, "auditor@example.com", "supersecret")

	resp = env.wsRequest(user, http.MethodGet, "/api/v1/hosts", nil, "", "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(user, http.MethodGet, "/api/v1/compliance/poam.csv", nil, "", "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(user, http.MethodPost, "/api/v1/findings/suppress", map[string]any{
		"fingerprint": "x",
		"reason":      "x",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(user, http.MethodPut, "/api/v1/policy", map[string]any{"enable_osv": false}, "", "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(user, http.MethodDelete, "/api/v1/hosts/hst_missing", nil, "", "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	var invites struct {
		Invites []inviteJSON `json:"invites"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/invites", nil, "", wsA, &invites)
	requireStatus(t, resp, http.StatusOK)
	if len(invites.Invites) != 1 {
		t.Fatalf("invites = %+v", invites.Invites)
	}
	env.createInvite(t, wsA, "pending@example.com", models.SystemRoleMember)
	var list struct {
		Invites []inviteJSON `json:"invites"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/invites", nil, "", wsA, &list)
	requireStatus(t, resp, http.StatusOK)
	var pendingID string
	for _, inv := range list.Invites {
		if inv.Email == "pending@example.com" {
			pendingID = inv.ID
		}
	}
	if pendingID == "" {
		t.Fatalf("pending invite missing from list: %+v", list.Invites)
	}
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/invites/"+pendingID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/invites/"+pendingID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusNotFound)

	// Existing accounts must prove ownership of the account when accepting without a session.
	existingInvite := env.createInvite(t, wsA, "auditor@example.com", models.SystemRoleViewer)
	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token": existingInvite,
	}, "", "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    existingInvite,
		"password": "wrong-password",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    existingInvite,
		"password": "supersecret",
	}, "", "", &accepted)
	requireStatus(t, resp, http.StatusOK)
	if accepted.Created {
		t.Fatalf("accepting for an existing account reported created=true")
	}

	// Expired invites are rejected even when they were never accepted.
	expiredRaw := "vfi_expired-token"
	sum := sha256.Sum256([]byte(expiredRaw))
	now := time.Now().UTC()
	if err := env.store.CreateWorkspaceInvite(t.Context(), models.WorkspaceInvite{
		ID:          "inv_expired",
		WorkspaceID: wsA,
		Email:       "expired@example.com",
		RoleID:      roleIDByName(t, env, wsA, models.SystemRoleMember),
		TokenHash:   hex.EncodeToString(sum[:]),
		TokenPrefix: expiredRaw[:12],
		ExpiresAt:   now.Add(-time.Hour),
		CreatedAt:   now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("create expired invite: %v", err)
	}
	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    expiredRaw,
		"password": "supersecret",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestWorkspaceAdminCannotEscalatePrivileges(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	adminClient, adminID := env.seedWorkspaceUser(t, wsA, "wsadmin@example.com", models.SystemRoleAdmin)

	resp := env.wsRequest(adminClient, http.MethodPatch, "/api/v1/members/"+adminID, map[string]any{
		"role_name": models.SystemRoleOwner,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "newowner@example.com",
		"role_name": models.SystemRoleOwner,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "escalated",
		"permissions": []string{models.PermWorkspaceManage},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	ops := env.createRole(t, wsA, "ops", []string{models.PermHostsRead})
	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/roles/"+ops.ID, map[string]any{
		"permissions": []string{models.PermHostsRead, models.PermWorkspaceManage},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "escalated-key",
		"scopes": []string{"admin"},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "analyst",
		"permissions": []string{models.PermHostsRead, models.PermFindingsRead},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "newmember@example.com",
		"role_name": models.SystemRoleMember,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "read-key",
		"scopes": []string{"read"},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusCreated)
}

func TestLastOwnerInviteAcceptDoesNotBurnInvite(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")

	raw := env.createInvite(t, wsA, "admin@example.com", models.SystemRoleViewer)
	resp := env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    raw,
		"password": "supersecret",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusConflict)

	_, secondID := env.seedWorkspaceUser(t, wsA, "second@example.com", models.SystemRoleMember)
	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/"+secondID, map[string]any{
		"role_name": models.SystemRoleOwner,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	var accepted acceptInviteJSON
	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    raw,
		"password": "supersecret",
	}, "", "", &accepted)
	requireStatus(t, resp, http.StatusOK)
	if accepted.Role != models.SystemRoleViewer {
		t.Fatalf("accepted role = %q, want viewer", accepted.Role)
	}
}

func roleIDByName(t *testing.T, env *testEnv, workspaceID, name string) string {
	t.Helper()
	var roles struct {
		Roles []roleJSON `json:"roles"`
	}
	resp := env.wsRequest(env.client, http.MethodGet, "/api/v1/roles", nil, "", workspaceID, &roles)
	requireStatus(t, resp, http.StatusOK)
	for _, role := range roles.Roles {
		if role.Name == name {
			return role.ID
		}
	}
	t.Fatalf("role %q not found in workspace %s", name, workspaceID)
	return ""
}

func TestCrossWorkspaceRoleIsolation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	wsB := env.createWorkspace(t, "Team B", "teamb")
	wsC := env.createWorkspace(t, "Team C", "teamc")

	user, _ := env.seedWorkspaceUser(t, wsA, "iso@example.com", models.SystemRoleOwner)
	wsBInvite := env.createInvite(t, wsB, "iso@example.com", models.SystemRoleViewer)

	var accepted acceptInviteJSON
	resp := env.wsRequest(user, http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token": wsBInvite,
	}, "", "", &accepted)
	requireStatus(t, resp, http.StatusOK)
	if accepted.Created || accepted.Role != models.SystemRoleViewer || accepted.Workspace.ID != wsB {
		t.Fatalf("unexpected authenticated accept: %+v", accepted)
	}

	resp = env.wsRequest(user, http.MethodPut, "/api/v1/policy", map[string]any{"enable_osv": false}, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(user, http.MethodGet, "/api/v1/hosts", nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.wsRequest(user, http.MethodGet, "/api/v1/hosts", nil, "", wsB, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(user, http.MethodPut, "/api/v1/policy", map[string]any{"enable_osv": false}, "", wsB, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp = env.wsRequest(user, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "nope",
		"permissions": []string{"hosts:read"},
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(user, http.MethodGet, "/api/v1/hosts", nil, "", wsC, nil)
	requireStatus(t, resp, http.StatusForbidden)
	var memberships struct {
		Workspaces []workspaceSummaryJSON `json:"workspaces"`
	}
	resp = env.wsRequest(user, http.MethodGet, "/api/v1/workspaces", nil, "", "", &memberships)
	requireStatus(t, resp, http.StatusOK)
	if len(memberships.Workspaces) != 2 {
		t.Fatalf("user workspaces = %+v, want 2", memberships.Workspaces)
	}

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "team-a-key",
		"scopes": []string{"admin"},
	}, "", wsA, &keyResp)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/hosts", nil, keyResp.RawKey, wsA, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/hosts", nil, keyResp.RawKey, "", nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/hosts", nil, keyResp.RawKey, wsB, nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestHostMoveAcrossWorkspaces(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	wsB := env.createWorkspace(t, "Team B", "teamb")

	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "team-a",
	}, "", wsA, &tokenResp)
	requireStatus(t, resp, http.StatusCreated)

	var enroll struct {
		HostID     string `json:"host_id"`
		AgentToken string `json:"agent_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
		"enrollment_token": tokenResp.RawToken,
		"hostname":         "move-me",
		"os":               "linux",
		"distro":           "ubuntu",
		"distro_version":   "24.04",
		"kernel":           "6.8",
		"arch":             "amd64",
		"agent_version":    "0.1.0",
		"ips":              []string{"10.0.0.9"},
	}, "", &enroll)
	requireStatus(t, resp, http.StatusOK)

	mover, _ := env.seedWorkspaceUser(t, wsA, "mover@example.com", models.SystemRoleOwner)
	viewerInvite := env.createInvite(t, wsB, "mover@example.com", models.SystemRoleViewer)
	resp = env.wsRequest(mover, http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token": viewerInvite,
	}, "", "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.wsRequest(mover, http.MethodPost, "/api/v1/hosts/"+enroll.HostID+"/move", map[string]any{
		"target_workspace_id": wsB,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	var hosts struct {
		Hosts []models.Host `json:"hosts"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts", nil, "", wsA, &hosts)
	requireStatus(t, resp, http.StatusOK)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].ID != enroll.HostID {
		t.Fatalf("host was moved despite forbidden target: %+v", hosts.Hosts)
	}

	var moveResp struct {
		OK              bool   `json:"ok"`
		HostID          string `json:"host_id"`
		FromWorkspaceID string `json:"from_workspace_id"`
		ToWorkspaceID   string `json:"to_workspace_id"`
	}
	resp = env.wsRequest(env.client, http.MethodPost, "/api/v1/hosts/"+enroll.HostID+"/move", map[string]any{
		"workspace": "Team B",
	}, "", wsA, &moveResp)
	requireStatus(t, resp, http.StatusOK)
	if !moveResp.OK || moveResp.FromWorkspaceID != wsA || moveResp.ToWorkspaceID != wsB {
		t.Fatalf("unexpected move response: %+v", moveResp)
	}

	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts", nil, "", wsA, &hosts)
	requireStatus(t, resp, http.StatusOK)
	if len(hosts.Hosts) != 0 {
		t.Fatalf("source workspace still lists moved host: %+v", hosts.Hosts)
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts", nil, "", wsB, &hosts)
	requireStatus(t, resp, http.StatusOK)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].ID != enroll.HostID {
		t.Fatalf("target workspace does not list moved host: %+v", hosts.Hosts)
	}

	resp = env.request(http.MethodPost, "/api/v1/ingest/heartbeat", map[string]any{
		"agent_version": "0.1.1",
	}, enroll.AgentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts": testSnapshotFacts(),
	}, enroll.AgentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var detail struct {
		Host           models.Host `json:"host"`
		LatestSnapshot any         `json:"latest_snapshot"`
	}
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/hosts/"+enroll.HostID, nil, "", wsB, &detail)
	requireStatus(t, resp, http.StatusOK)
	if detail.Host.ID != enroll.HostID || detail.LatestSnapshot == nil {
		t.Fatalf("moved host cannot ingest in target workspace: %+v", detail)
	}

	resp = env.request(http.MethodPost, "/api/v1/hosts/"+enroll.HostID+"/move", map[string]any{
		"target_workspace_id": wsA,
	}, "", nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestWorkspaceManageOnlyRoleCannotCreateWorkspace(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Manage Only", "manage-only")
	env.createRole(t, wsA, "manager", []string{models.PermWorkspaceManage})
	manager, _ := env.seedWorkspaceUser(t, wsA, "manager@example.com", "manager")

	resp := env.wsRequest(manager, http.MethodPost, "/api/v1/workspaces", map[string]string{
		"name": "Escalated",
		"slug": "escalated",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestRevokedInviteLeavesNoMembership(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Revoked Invite", "revoked-invite")

	var created struct {
		Invite   inviteJSON `json:"invite"`
		RawToken string     `json:"raw_token"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "revoked@example.com",
		"role_name": models.SystemRoleMember,
	}, "", wsA, &created)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/invites/"+created.Invite.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
		"token":    created.RawToken,
		"password": "supersecret",
	}, "", "", nil)
	requireStatus(t, resp, http.StatusNotFound)

	ctx := context.Background()
	members, err := env.store.ListWorkspaceMembers(ctx, wsA)
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	for _, member := range members {
		if member.Email == "revoked@example.com" {
			t.Fatalf("revoked invite created a member row: %+v", member)
		}
	}
	if _, err := env.store.GetUserByEmailGlobal(ctx, "revoked@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked invite created a user: %v", err)
	}
}

func TestFailedInviteAcceptLeavesNoOrphanAccount(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Invite Retry", "invite-retry")
	ctx := context.Background()

	t.Run("revoked invite", func(t *testing.T) {
		email := "revoked-orphan@example.com"
		var created struct {
			Invite   inviteJSON `json:"invite"`
			RawToken string     `json:"raw_token"`
		}
		resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
			"email":     email,
			"role_name": models.SystemRoleMember,
		}, "", wsA, &created)
		requireStatus(t, resp, http.StatusCreated)

		resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/invites/"+created.Invite.ID, nil, "", wsA, nil)
		requireStatus(t, resp, http.StatusOK)

		resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
			"token":    created.RawToken,
			"password": "supersecret",
		}, "", "", nil)
		requireStatus(t, resp, http.StatusNotFound)
		if _, err := env.store.GetUserByEmailGlobal(ctx, email); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("revoked invite created an orphan account: %v", err)
		}

		raw := env.createInvite(t, wsA, email, models.SystemRoleMember)
		var accepted acceptInviteJSON
		resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
			"token":    raw,
			"password": "supersecret",
		}, "", "", &accepted)
		requireStatus(t, resp, http.StatusOK)
		if !accepted.Created || accepted.Email != email {
			t.Fatalf("reissued invite did not create account cleanly: %+v", accepted)
		}
	})

	t.Run("expired invite", func(t *testing.T) {
		email := "expired-orphan@example.com"
		rawExpired := "vfi_expired_orphan-token"
		sum := sha256.Sum256([]byte(rawExpired))
		now := time.Now().UTC()
		if err := env.store.CreateWorkspaceInvite(ctx, models.WorkspaceInvite{
			ID:          "inv_expired_orphan",
			WorkspaceID: wsA,
			Email:       email,
			RoleID:      roleIDByName(t, env, wsA, models.SystemRoleMember),
			TokenHash:   hex.EncodeToString(sum[:]),
			TokenPrefix: rawExpired[:12],
			ExpiresAt:   now.Add(-time.Hour),
			CreatedAt:   now.Add(-2 * time.Hour),
		}); err != nil {
			t.Fatalf("create expired invite: %v", err)
		}

		resp := env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
			"token":    rawExpired,
			"password": "supersecret",
		}, "", "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
		if _, err := env.store.GetUserByEmailGlobal(ctx, email); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired invite created an orphan account: %v", err)
		}

		raw := env.createInvite(t, wsA, email, models.SystemRoleMember)
		var accepted acceptInviteJSON
		resp = env.wsRequest(newJarClient(t), http.MethodPost, "/api/v1/invites/accept", map[string]any{
			"token":    raw,
			"password": "supersecret",
		}, "", "", &accepted)
		requireStatus(t, resp, http.StatusOK)
		if !accepted.Created || accepted.Email != email {
			t.Fatalf("reissued invite did not create account cleanly: %+v", accepted)
		}
	})
}

func TestMoveHostUnknownTargetWorkspaceIsForbidden(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	hostID, _ := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/hosts/"+hostID+"/move", map[string]any{
		"target_workspace_id": "ws_missing",
	}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestWorkspaceAdminCannotManageHigherAuthority(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	adminClient, _ := env.seedWorkspaceUser(t, wsA, "wsadmin@example.com", models.SystemRoleAdmin)
	_, memberID := env.seedWorkspaceUser(t, wsA, "member@example.com", models.SystemRoleMember)
	_, admin2ID := env.seedWorkspaceUser(t, wsA, "wsadmin2@example.com", models.SystemRoleAdmin)
	_, admin3ID := env.seedWorkspaceUser(t, wsA, "wsadmin3@example.com", models.SystemRoleAdmin)
	ownerID := env.memberIDByEmail(t, wsA, "admin@example.com")
	wsManager := env.createRole(t, wsA, "workspace-manager", []string{models.PermWorkspaceManage, models.PermHostsRead})

	var ownerInvite struct {
		Invite inviteJSON `json:"invite"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "pending-owner@example.com",
		"role_name": models.SystemRoleOwner,
	}, "", wsA, &ownerInvite)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/members/"+memberID, map[string]any{
		"role_name": models.SystemRoleOwner,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/members/"+ownerID, map[string]any{
		"role_name": models.SystemRoleMember,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/members/"+ownerID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/roles/"+wsManager.ID, map[string]any{
		"description": "hijacked",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/roles/"+wsManager.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "newowner@example.com",
		"role_name": models.SystemRoleOwner,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/invites/"+ownerInvite.Invite.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	ctx := context.Background()
	roleAfter, err := env.store.GetWorkspaceRole(ctx, wsA, wsManager.ID)
	if err != nil {
		t.Fatalf("load workspace manager role: %v", err)
	}
	if roleAfter.Description != "" || len(roleAfter.Permissions) != 2 {
		t.Fatalf("admin mutated privileged role: %+v", roleAfter)
	}
	ownerMember, err := env.store.GetWorkspaceMember(ctx, wsA, ownerID)
	if err != nil || ownerMember.RoleName != models.SystemRoleOwner {
		t.Fatalf("owner membership changed: %+v, %v", ownerMember, err)
	}
	invites, err := env.store.ListWorkspaceInvites(ctx, wsA)
	if err != nil {
		t.Fatalf("list workspace invites: %v", err)
	}
	foundOwnerInvite := false
	for _, inv := range invites {
		if inv.ID == ownerInvite.Invite.ID {
			foundOwnerInvite = true
		}
	}
	if !foundOwnerInvite {
		t.Fatal("admin revoked privileged invite")
	}

	var promoted struct {
		Member struct {
			RoleName string `json:"role_name"`
		} `json:"member"`
	}
	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/members/"+memberID, map[string]any{
		"role_name": models.SystemRoleAdmin,
	}, "", wsA, &promoted)
	requireStatus(t, resp, http.StatusOK)
	if promoted.Member.RoleName != models.SystemRoleAdmin {
		t.Fatalf("promoted member role = %q, want admin", promoted.Member.RoleName)
	}

	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/members/"+admin2ID, map[string]any{
		"role_name": models.SystemRoleMember,
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/members/"+admin3ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	var createdRole struct {
		Role roleJSON `json:"role"`
	}
	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "analyst",
		"permissions": []string{models.PermHostsRead, models.PermFindingsRead},
	}, "", wsA, &createdRole)
	requireStatus(t, resp, http.StatusCreated)

	var updatedRole struct {
		Role roleJSON `json:"role"`
	}
	resp = env.wsRequest(adminClient, http.MethodPatch, "/api/v1/roles/"+createdRole.Role.ID, map[string]any{
		"description": "Read-only analyst",
		"permissions": []string{models.PermHostsRead},
	}, "", wsA, &updatedRole)
	requireStatus(t, resp, http.StatusOK)
	if updatedRole.Role.Description != "Read-only analyst" || len(updatedRole.Role.Permissions) != 1 {
		t.Fatalf("unexpected updated analyst role: %+v", updatedRole.Role)
	}

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/roles/"+createdRole.Role.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	var memberInvite struct {
		Invite inviteJSON `json:"invite"`
	}
	resp = env.wsRequest(adminClient, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "newmember@example.com",
		"role_name": models.SystemRoleMember,
	}, "", wsA, &memberInvite)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(adminClient, http.MethodDelete, "/api/v1/invites/"+memberInvite.Invite.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)
}

func TestWorkspaceMemberUpdateRequiresExistingMembership(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	wsB := env.createWorkspace(t, "Team B", "teamb")
	_, outsiderID := env.seedWorkspaceUser(t, wsA, "outsider@example.com", models.SystemRoleMember)

	resp := env.wsRequest(env.client, http.MethodPatch, "/api/v1/members/"+outsiderID, map[string]any{
		"role_name": models.SystemRoleAdmin,
	}, "", wsB, nil)
	requireStatus(t, resp, http.StatusNotFound)

	if _, err := env.store.GetWorkspaceMember(context.Background(), wsB, outsiderID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("PATCH upserted absent membership: %v", err)
	}
}

func TestWorkspaceOAuthTokenCannotGrantBeyondCeiling(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	ownerID := env.memberIDByEmail(t, wsA, "admin@example.com")
	alertRole := env.createRole(t, wsA, "alert-writer", []string{models.PermHostsRead, models.PermAlertsWrite})
	env.createRole(t, wsA, "hosts-reader", []string{models.PermHostsRead})
	scopedRole := env.createRole(t, wsA, "scoped-member", []string{models.PermHostsRead, models.PermMembersManage})
	_, memberID := env.seedWorkspaceUser(t, wsA, "member@example.com", "hosts-reader")

	tokenPerms := []string{models.PermMembersManage, models.PermHostsRead}
	rawToken := "vfo_restricted-mutation-token"
	sum := sha256.Sum256([]byte(rawToken))
	now := time.Now().UTC()
	if err := env.store.CreateOAuthToken(t.Context(), models.OAuthToken{
		ID:          "otok_restricted",
		TokenHash:   hex.EncodeToString(sum[:]),
		ClientID:    "cli_test",
		UserID:      ownerID,
		WorkspaceID: wsA,
		Scope:       "read",
		Permissions: tokenPerms,
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create oauth token: %v", err)
	}
	tokenClient := &http.Client{}

	resp := env.wsRequest(tokenClient, http.MethodPatch, "/api/v1/members/"+memberID, map[string]any{
		"role_id": alertRole.ID,
	}, rawToken, wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(tokenClient, http.MethodPatch, "/api/v1/members/"+memberID, map[string]any{
		"role_name": models.SystemRoleOwner,
	}, rawToken, wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp = env.wsRequest(tokenClient, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "newowner@example.com",
		"role_name": models.SystemRoleOwner,
	}, rawToken, wsA, nil)
	requireStatus(t, resp, http.StatusForbidden)

	var updated struct {
		Member struct {
			RoleName string `json:"role_name"`
		} `json:"member"`
	}
	resp = env.wsRequest(tokenClient, http.MethodPatch, "/api/v1/members/"+memberID, map[string]any{
		"role_id": scopedRole.ID,
	}, rawToken, wsA, &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.Member.RoleName != "scoped-member" {
		t.Fatalf("member role = %q, want scoped-member", updated.Member.RoleName)
	}
}

func TestWorkspaceRoleExpansionBlockedByPendingInvite(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Team A", "teama")
	ops := env.createRole(t, wsA, "ops", []string{models.PermHostsRead, models.PermLogsRead})

	var created struct {
		Invite inviteJSON `json:"invite"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/invites", map[string]any{
		"email":     "pending@example.com",
		"role_name": "ops",
	}, "", wsA, &created)
	requireStatus(t, resp, http.StatusCreated)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+ops.ID, map[string]any{
		"permissions": []string{models.PermHostsRead, models.PermLogsRead, models.PermFindingsRead},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusConflict)

	var shrunk struct {
		Role roleJSON `json:"role"`
	}
	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+ops.ID, map[string]any{
		"permissions": []string{models.PermHostsRead},
	}, "", wsA, &shrunk)
	requireStatus(t, resp, http.StatusOK)
	if len(shrunk.Role.Permissions) != 1 || shrunk.Role.Permissions[0] != models.PermHostsRead {
		t.Fatalf("shrunk role permissions = %v", shrunk.Role.Permissions)
	}

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/invites/"+created.Invite.ID, nil, "", wsA, nil)
	requireStatus(t, resp, http.StatusOK)

	var expanded struct {
		Role roleJSON `json:"role"`
	}
	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+ops.ID, map[string]any{
		"permissions": []string{models.PermHostsRead, models.PermFindingsRead},
	}, "", wsA, &expanded)
	requireStatus(t, resp, http.StatusOK)
	if len(expanded.Role.Permissions) != 2 {
		t.Fatalf("expanded role permissions = %v", expanded.Role.Permissions)
	}
}

func TestWorkspaceMutationRejectsRevokedSession(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	wsA := env.createWorkspace(t, "Revoked Session", "revoked-session")
	role := env.createRole(t, wsA, "ops", []string{models.PermHostsRead})

	ctx := context.Background()
	admin, err := env.store.GetUserByEmailGlobal(ctx, "admin@example.com")
	if err != nil {
		t.Fatalf("load admin user: %v", err)
	}
	if err := env.store.RevokeUserAuthSessions(ctx, admin.ID, time.Now().UTC()); err != nil {
		t.Fatalf("revoke admin sessions: %v", err)
	}

	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/roles", map[string]any{
		"name":        "revoked-create",
		"permissions": []string{models.PermHostsRead},
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.wsRequest(env.client, http.MethodPatch, "/api/v1/roles/"+role.ID, map[string]any{
		"name": "revoked-update",
	}, "", wsA, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

type workspaceHostStore struct {
	*sqlite.SQLiteStore
	countHosts atomic.Int64
	listHosts  atomic.Int64
}

func (s *workspaceHostStore) CountHosts(ctx context.Context, workspaceID string) (int, error) {
	s.countHosts.Add(1)
	return s.SQLiteStore.CountHosts(ctx, workspaceID)
}

func (s *workspaceHostStore) ListHosts(ctx context.Context, workspaceID string) ([]models.Host, error) {
	s.listHosts.Add(1)
	return s.SQLiteStore.ListHosts(ctx, workspaceID)
}

func TestListWorkspacesUsesCountHosts(t *testing.T) {
	t.Parallel()
	var tracking *workspaceHostStore
	env := newCasesTestEnvWithStoreWrapper(t, func(st *sqlite.SQLiteStore) store.Store {
		tracking = &workspaceHostStore{SQLiteStore: st}
		return tracking
	})
	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "workspace-count",
		"scopes": []string{"admin"},
	}, "", models.DefaultWorkspaceID, &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	tracking.countHosts.Store(0)
	tracking.listHosts.Store(0)
	var list struct {
		Workspaces []workspaceSummaryJSON `json:"workspaces"`
	}
	resp = env.wsRequest(&http.Client{}, http.MethodGet, "/api/v1/workspaces", nil, keyResp.RawKey, "", &list)
	requireStatus(t, resp, http.StatusOK)
	if gotCount, gotList := tracking.countHosts.Load(), tracking.listHosts.Load(); gotCount != 1 || gotList != 0 {
		t.Fatalf("ListWorkspaces queries: CountHosts=%d ListHosts=%d, want 1 and 0", gotCount, gotList)
	}
	if len(list.Workspaces) != 1 || list.Workspaces[0].HostCount != 0 {
		t.Fatalf("ListWorkspaces response = %+v", list.Workspaces)
	}
}
