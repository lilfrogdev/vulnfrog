package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type enterpriseStubStore struct {
	store.Store
	users          map[string]models.User
	members        map[string]models.WorkspaceMember
	apiKeys        map[string]models.APIKey
	apiKeysByID    map[string]models.APIKey
	sessions       map[string]models.AuthSession
	oauthTokens    map[string]models.OAuthToken
	workspaces     map[string]models.Workspace
	userWorkspaces map[string][]models.WorkspaceSummary
	deniedUsers    map[string]bool
	deniedEmails   map[string]bool
	deniedErr      error
	mintWebhookFn  func(context.Context, store.WebhookTokenMintParams) error
	revalidateFn   func(context.Context, models.OAuthToken, time.Time) error
}

func newEnterpriseStubStore() *enterpriseStubStore {
	return &enterpriseStubStore{
		users:          map[string]models.User{},
		members:        map[string]models.WorkspaceMember{},
		apiKeys:        map[string]models.APIKey{},
		apiKeysByID:    map[string]models.APIKey{},
		sessions:       map[string]models.AuthSession{},
		oauthTokens:    map[string]models.OAuthToken{},
		workspaces:     map[string]models.Workspace{},
		userWorkspaces: map[string][]models.WorkspaceSummary{},
		deniedUsers:    map[string]bool{},
		deniedEmails:   map[string]bool{},
	}
}

func enterpriseMemberKey(workspaceID, value string) string {
	return workspaceID + "|" + value
}

func (s *enterpriseStubStore) addUser(u models.User) {
	s.users[u.ID] = u
}

func (s *enterpriseStubStore) addMember(workspaceID, userID, roleName string, perms []string) {
	u := s.users[userID]
	s.members[enterpriseMemberKey(workspaceID, userID)] = models.WorkspaceMember{
		WorkspaceID: workspaceID,
		UserID:      userID,
		Email:       u.Email,
		RoleID:      "role_" + roleName,
		RoleName:    roleName,
		Permissions: append([]string(nil), perms...),
	}
}

func (s *enterpriseStubStore) denyUser(workspaceID, userID string) {
	s.deniedUsers[enterpriseMemberKey(workspaceID, userID)] = true
}

func (s *enterpriseStubStore) CreateAPIKey(ctx context.Context, key models.APIKey) error {
	s.apiKeys[key.KeyHash] = key
	s.apiKeysByID[key.ID] = key
	return nil
}

func (s *enterpriseStubStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (*models.APIKey, error) {
	key, ok := s.apiKeys[keyHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := key
	cp.Scopes = append([]string(nil), key.Scopes...)
	return &cp, nil
}

func (s *enterpriseStubStore) TouchAPIKey(ctx context.Context, workspaceID, keyID string, usedAt time.Time) error {
	key, ok := s.apiKeysByID[keyID]
	if !ok {
		return store.ErrNotFound
	}
	key.LastUsedAt = &usedAt
	s.apiKeysByID[keyID] = key
	s.apiKeys[key.KeyHash] = key
	return nil
}

func (s *enterpriseStubStore) CreateAuthSession(ctx context.Context, session models.AuthSession) error {
	s.sessions[session.ID] = session
	return nil
}

func (s *enterpriseStubStore) CreateAuthSessionIfPasswordHash(ctx context.Context, session models.AuthSession, expectedPasswordHash string) error {
	s.sessions[session.ID] = session
	return nil
}

func (s *enterpriseStubStore) GetAuthSession(ctx context.Context, sessionID string) (*models.AuthSession, error) {
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := sess
	return &cp, nil
}

func (s *enterpriseStubStore) GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, u := range s.users {
		if strings.ToLower(u.Email) != email {
			continue
		}
		if u.WorkspaceID == workspaceID {
			cp := u
			return &cp, nil
		}
		if _, ok := s.members[enterpriseMemberKey(workspaceID, u.ID)]; ok {
			cp := u
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *enterpriseStubStore) GetUserByEmailGlobal(ctx context.Context, email string) (*models.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, u := range s.users {
		if strings.ToLower(u.Email) == email {
			cp := u
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *enterpriseStubStore) GetUserByIDGlobal(ctx context.Context, userID string) (*models.User, error) {
	u, ok := s.users[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := u
	return &cp, nil
}

func (s *enterpriseStubStore) GetUserByID(ctx context.Context, workspaceID, userID string) (*models.User, error) {
	u, ok := s.users[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	if u.WorkspaceID != workspaceID {
		if _, ok := s.members[enterpriseMemberKey(workspaceID, userID)]; !ok {
			return nil, store.ErrNotFound
		}
	}
	cp := u
	return &cp, nil
}

func (s *enterpriseStubStore) GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	member, ok := s.members[enterpriseMemberKey(workspaceID, userID)]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := member
	cp.Permissions = append([]string(nil), member.Permissions...)
	return &cp, nil
}

func (s *enterpriseStubStore) ListWorkspaceRoles(ctx context.Context, workspaceID string) ([]models.WorkspaceRole, error) {
	return nil, nil
}

func (s *enterpriseStubStore) ListUserWorkspaces(ctx context.Context, userID string) ([]models.WorkspaceSummary, error) {
	list := s.userWorkspaces[userID]
	out := make([]models.WorkspaceSummary, 0, len(list))
	for _, ws := range list {
		cp := ws
		cp.Permissions = append([]string(nil), ws.Permissions...)
		out = append(out, cp)
	}
	return out, nil
}

func (s *enterpriseStubStore) GetWorkspace(ctx context.Context, workspaceID string) (*models.Workspace, error) {
	ws, ok := s.workspaces[workspaceID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := ws
	return &cp, nil
}

func (s *enterpriseStubStore) GetWorkspaceByName(ctx context.Context, name string) (*models.Workspace, error) {
	for _, ws := range s.workspaces {
		if strings.EqualFold(ws.Name, name) {
			cp := ws
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (s *enterpriseStubStore) GetOAuthTokenByAccessHash(ctx context.Context, tokenHash string) (*models.OAuthToken, error) {
	tok, ok := s.oauthTokens[tokenHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := tok
	cp.Permissions = append([]string(nil), tok.Permissions...)
	return &cp, nil
}

func (s *enterpriseStubStore) TouchOAuthToken(ctx context.Context, tokenID string, usedAt time.Time) error {
	for hash, tok := range s.oauthTokens {
		if tok.ID != tokenID {
			continue
		}
		tok.LastUsedAt = &usedAt
		s.oauthTokens[hash] = tok
		return nil
	}
	return store.ErrNotFound
}

func (s *enterpriseStubStore) IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error) {
	if s.deniedErr != nil {
		return false, s.deniedErr
	}
	if userID != "" && s.deniedUsers[enterpriseMemberKey(workspaceID, userID)] {
		return true, nil
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email != "" && s.deniedEmails[enterpriseMemberKey(workspaceID, email)] {
		return true, nil
	}
	return false, nil
}

func (s *enterpriseStubStore) MintWebhookOAuthTokenAtomic(ctx context.Context, params store.WebhookTokenMintParams) error {
	if s.mintWebhookFn != nil {
		return s.mintWebhookFn(ctx, params)
	}
	tok := params.Token
	tok.CaseID = params.CaseID
	tok.WakeupID = params.WebhookID
	tok.WakeupUpdatedAt = params.ExpectedUpdatedAt.UTC().Format(time.RFC3339Nano)
	tok.WakeupBindingHash = store.ComputeWebhookBindingHash(params.WorkspaceID, params.WebhookID, tok.WakeupUpdatedAt, params.ExpectedURL, models.WebhookDelegatorSession, "usr_admin", "", params.CaseID, params.Resource)
	tok.Resource = params.Resource
	s.oauthTokens[tok.TokenHash] = tok
	return nil
}

func (s *enterpriseStubStore) RevalidateCaseWebhookToken(ctx context.Context, tok models.OAuthToken, now time.Time) error {
	if s.revalidateFn != nil {
		return s.revalidateFn(ctx, tok, now)
	}
	return nil
}

func seedEnterpriseOAuthToken(st *enterpriseStubStore, a *LocalAdminAuth, tok models.OAuthToken) string {
	raw := "vfo_" + tok.ID
	if tok.ExpiresAt.IsZero() {
		tok.ExpiresAt = a.now().Add(time.Hour)
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = a.now()
	}
	tok.TokenHash = a.HashToken(raw)
	st.oauthTokens[tok.TokenHash] = tok
	return raw
}

func TestEnterpriseAPIKeyUserBound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	st := newEnterpriseStubStore()
	a := NewLocalAdminAuth(st, "enterprise-session-secret", false)
	a.now = func() time.Time { return now }

	st.addUser(models.User{ID: "usr_1", WorkspaceID: "ws_a", Email: "user@example.com", Role: models.SystemRoleMember})
	st.addMember("ws_a", "usr_1", models.SystemRoleMember, []string{models.PermHostsRead, models.PermAlertsRead})

	key, raw, err := a.CreateAPIKeyForUser(ctx, "ws_a", " usr_1 ", "ci", []string{ScopeRead, ScopeWrite}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKeyForUser: %v", err)
	}
	if key.UserID != "usr_1" || key.Name != "ci" || key.WorkspaceID != "ws_a" {
		t.Fatalf("unexpected user-bound key: %+v", key)
	}

	principal, err := a.VerifyAPIKey(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	if principal.Kind != PrincipalAPIKey || principal.WorkspaceID != "ws_a" || principal.UserID != "usr_1" || principal.Role != models.SystemRoleMember {
		t.Fatalf("unexpected principal: %+v", principal)
	}
	wantPerms := []string{models.PermAlertsRead, models.PermHostsRead}
	if !slices.Equal(principal.Permissions, wantPerms) {
		t.Fatalf("permissions = %v, want %v", principal.Permissions, wantPerms)
	}
	if !slices.Equal(principal.Scopes, models.ScopesFromPermissions(wantPerms)) {
		t.Fatalf("scopes = %v, want %v", principal.Scopes, models.ScopesFromPermissions(wantPerms))
	}
	if !principal.HasPermission(models.PermHostsRead) || principal.HasPermission(models.PermCompliancePolicy) {
		t.Fatalf("effective permissions escaped membership ceiling: %v", principal.Permissions)
	}

	st.addMember("ws_a", "usr_1", models.SystemRoleViewer, []string{models.PermWorkspaceManage})
	if _, err := a.VerifyAPIKey(ctx, raw); !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty permission intersection error = %v, want ErrForbidden", err)
	}
	st.addMember("ws_a", "usr_1", models.SystemRoleViewer, nil)
	if _, err := a.VerifyAPIKey(ctx, raw); !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty member permissions error = %v, want ErrForbidden", err)
	}
	st.addMember("ws_a", "usr_1", models.SystemRoleMember, []string{models.PermHostsRead, models.PermAlertsRead})

	st.addUser(models.User{ID: "usr_nomember", WorkspaceID: "ws_a", Email: "ghost@example.com", Role: models.SystemRoleMember})
	_, ghostRaw, err := a.CreateAPIKeyForUser(ctx, "ws_a", "usr_nomember", "ghost", []string{ScopeRead}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKeyForUser ghost: %v", err)
	}
	if _, err := a.VerifyAPIKey(ctx, ghostRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("missing membership error = %v, want ErrInvalidToken", err)
	}

	st.denyUser("ws_a", "usr_1")
	if _, err := a.VerifyAPIKey(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("SCIM-denied key error = %v, want ErrInvalidToken", err)
	}
	st.deniedUsers = map[string]bool{}
	st.deniedErr = errors.New("denial lookup failed")
	if _, err := a.VerifyAPIKey(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("SCIM denial lookup error = %v, want ErrInvalidToken", err)
	}
	st.deniedErr = nil

	legacy, legacyRaw, err := a.CreateAPIKey(ctx, "ws_a", "legacy", []string{ScopeRead}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if legacy.UserID != "" {
		t.Fatalf("legacy key UserID = %q, want empty", legacy.UserID)
	}
	legacyPrincipal, err := a.VerifyAPIKey(ctx, legacyRaw)
	if err != nil {
		t.Fatalf("VerifyAPIKey legacy: %v", err)
	}
	if legacyPrincipal.UserID != "" || legacyPrincipal.Role != "" {
		t.Fatalf("unexpected legacy principal: %+v", legacyPrincipal)
	}
	if !slices.Equal(legacyPrincipal.Scopes, []string{ScopeRead}) {
		t.Fatalf("legacy scopes = %v, want [read]", legacyPrincipal.Scopes)
	}
	if !slices.Equal(legacyPrincipal.Permissions, models.PermissionsForScopes([]string{ScopeRead})) {
		t.Fatalf("legacy permissions = %v", legacyPrincipal.Permissions)
	}
}

func TestEnterpriseWorkspaceBoundSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	st := newEnterpriseStubStore()
	a := NewLocalAdminAuth(st, "enterprise-session-secret", false)
	a.now = func() time.Time { return now }

	u := models.User{ID: "usr_saml", WorkspaceID: "ws_a", Email: "saml@example.com", Role: models.SystemRoleMember, AuthProvider: "saml"}
	st.addUser(u)
	st.addMember("ws_a", u.ID, models.SystemRoleMember, []string{models.PermHostsRead, models.PermMembersRead})
	st.addMember("ws_b", u.ID, models.SystemRoleOwner, models.AllPermissions())
	st.workspaces["ws_a"] = models.Workspace{ID: "ws_a", Name: "Alpha"}
	st.workspaces["ws_b"] = models.Workspace{ID: "ws_b", Name: "Beta"}
	st.userWorkspaces[u.ID] = []models.WorkspaceSummary{
		{ID: "ws_a", Name: "Alpha", RoleName: models.SystemRoleMember, Permissions: []string{models.PermHostsRead, models.PermMembersRead}},
		{ID: "ws_b", Name: "Beta", RoleName: models.SystemRoleOwner, Permissions: models.AllPermissions()},
	}

	token, err := a.CreateWorkspaceBoundSessionTokenContext(ctx, u)
	if err != nil {
		t.Fatalf("CreateWorkspaceBoundSessionTokenContext: %v", err)
	}
	payload, err := a.parseSessionToken(token)
	if err != nil || !payload.WorkspaceBound {
		t.Fatalf("session payload workspace_bound = %v err = %v, want true", payload.WorkspaceBound, err)
	}
	if stored := st.sessions[payload.SID]; !stored.WorkspaceBound {
		t.Fatalf("stored session workspace_bound = false, want true")
	}

	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.AllWorkspaces {
		t.Fatal("workspace-bound session must not allow all workspaces")
	}
	if principal.WorkspaceID != "ws_a" || principal.Role != models.SystemRoleMember || !principal.HasPermission(models.PermHostsRead) {
		t.Fatalf("unexpected bound principal: %+v", principal)
	}
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_b"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-workspace switch error = %v, want ErrForbidden", err)
	}
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "Beta"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-workspace name switch error = %v, want ErrForbidden", err)
	}
	same, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_a")
	if err != nil || same.WorkspaceID != "ws_a" {
		t.Fatalf("same-workspace resolve = %+v err = %v", same, err)
	}

	st.denyUser("ws_a", u.ID)
	if _, err := a.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("SCIM-denied session error = %v, want ErrInvalidToken", err)
	}
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SCIM-denied workspace resolve error = %v, want ErrForbidden", err)
	}
	delete(st.deniedUsers, enterpriseMemberKey("ws_a", u.ID))

	legacyToken, err := a.CreateSessionTokenContext(ctx, u)
	if err != nil {
		t.Fatalf("CreateSessionTokenContext: %v", err)
	}
	legacyPayload, err := a.parseSessionToken(legacyToken)
	if err != nil || legacyPayload.WorkspaceBound {
		t.Fatalf("legacy payload workspace_bound = %v err = %v, want false", legacyPayload.WorkspaceBound, err)
	}
	legacyPrincipal, err := a.VerifySessionToken(ctx, legacyToken)
	if err != nil {
		t.Fatalf("VerifySessionToken legacy: %v", err)
	}
	if !legacyPrincipal.AllWorkspaces {
		t.Fatal("legacy session should remain multi-workspace capable")
	}
	switched, err := a.ResolvePrincipalWorkspace(ctx, legacyPrincipal, "ws_b")
	if err != nil || switched.WorkspaceID != "ws_b" || !switched.AllWorkspaces {
		t.Fatalf("legacy switch = %+v err = %v", switched, err)
	}

	serverBoundToken, err := a.CreateSessionTokenContext(ctx, u)
	if err != nil {
		t.Fatalf("CreateSessionTokenContext server-bound: %v", err)
	}
	serverBoundPayload, err := a.parseSessionToken(serverBoundToken)
	if err != nil {
		t.Fatalf("parseSessionToken server-bound: %v", err)
	}
	sess := st.sessions[serverBoundPayload.SID]
	sess.WorkspaceBound = true
	st.sessions[serverBoundPayload.SID] = sess
	serverBoundPrincipal, err := a.VerifySessionToken(ctx, serverBoundToken)
	if err != nil {
		t.Fatalf("VerifySessionToken server-bound: %v", err)
	}
	if serverBoundPrincipal.AllWorkspaces {
		t.Fatal("server-side workspace_bound session must not allow all workspaces")
	}
}

func TestEnterpriseSCIMDenialAuthFlows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	pwHash, err := prehashedTestPassword()
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	st := newEnterpriseStubStore()
	a := NewLocalAdminAuth(st, "enterprise-session-secret", false)
	a.now = func() time.Time { return now }

	u := models.User{ID: "usr_local", WorkspaceID: "ws_a", Email: "local@example.com", PasswordHash: pwHash, Role: models.SystemRoleMember}
	st.addUser(u)
	st.addMember("ws_a", u.ID, models.SystemRoleMember, []string{models.PermHostsRead, models.PermAlertsRead})
	st.addMember("ws_b", u.ID, models.SystemRoleViewer, []string{models.PermHostsRead})
	st.workspaces["ws_a"] = models.Workspace{ID: "ws_a", Name: "Alpha"}
	st.workspaces["ws_b"] = models.Workspace{ID: "ws_b", Name: "Beta"}
	st.userWorkspaces[u.ID] = []models.WorkspaceSummary{
		{ID: "ws_a", Name: "Alpha", RoleName: models.SystemRoleMember, Permissions: []string{models.PermHostsRead, models.PermAlertsRead}},
		{ID: "ws_b", Name: "Beta", RoleName: models.SystemRoleViewer, Permissions: []string{models.PermHostsRead}},
	}

	loggedIn, _, err := a.Login(ctx, "ws_a", u.Email, "supersecret")
	if err != nil || loggedIn.ID != u.ID {
		t.Fatalf("baseline Login = %+v err = %v", loggedIn, err)
	}

	st.denyUser("ws_a", u.ID)
	if _, _, err := a.Login(ctx, "ws_a", u.Email, "supersecret"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SCIM-denied Login error = %v, want ErrForbidden", err)
	}
	if _, _, err := a.Login(ctx, "ws_a", u.Email, "wrong-password"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("SCIM-denied bad password error = %v, want ErrInvalidCreds", err)
	}
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, u.Email, "supersecret"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("default-entry SCIM-denied Login error = %v, want ErrForbidden", err)
	}
	if _, err := a.AuthenticateCredentials(ctx, u.Email, "supersecret"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SCIM-denied AuthenticateCredentials error = %v, want ErrForbidden", err)
	}

	principal := &Principal{
		Kind:             PrincipalUser,
		ID:               u.ID,
		UserID:           u.ID,
		WorkspaceID:      "ws_b",
		AllWorkspaces:    true,
		Email:            u.Email,
		Permissions:      []string{models.PermHostsRead},
		TokenPermissions: []string{models.PermHostsRead},
	}
	principal.IndexPermissions()
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SCIM-denied ResolvePrincipalWorkspace error = %v, want ErrForbidden", err)
	}
	allowed, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_b")
	if err != nil || allowed.WorkspaceID != "ws_b" {
		t.Fatalf("allowed ResolvePrincipalWorkspace = %+v err = %v", allowed, err)
	}

	delete(st.deniedUsers, enterpriseMemberKey("ws_a", u.ID))

	pinnedRaw := seedEnterpriseOAuthToken(st, a, models.OAuthToken{
		ID:          "tok_pinned",
		UserID:      u.ID,
		WorkspaceID: "ws_a",
		Permissions: []string{models.PermHostsRead},
	})
	st.denyUser("ws_a", u.ID)
	if _, err := a.VerifyOAuthToken(ctx, pinnedRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("SCIM-denied pinned OAuth token error = %v, want ErrInvalidToken", err)
	}

	multiRaw := seedEnterpriseOAuthToken(st, a, models.OAuthToken{
		ID:          "tok_multi",
		UserID:      u.ID,
		Permissions: []string{models.PermHostsRead},
	})
	multiPrincipal, err := a.VerifyOAuthToken(ctx, multiRaw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken multi: %v", err)
	}
	if multiPrincipal.WorkspaceID != "ws_b" || !multiPrincipal.AllWorkspaces {
		t.Fatalf("multi-workspace token should skip denied workspace: %+v", multiPrincipal)
	}
	st.denyUser("ws_b", u.ID)
	if _, err := a.VerifyOAuthToken(ctx, multiRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("all-denied OAuth token error = %v, want ErrInvalidToken", err)
	}
}

func TestWebhookMCPTokenDelegationMintAndRevalidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	st := newEnterpriseStubStore()
	a := NewLocalAdminAuth(st, "enterprise-session-secret", false)
	a.now = func() time.Time { return now }

	adminPerms := append(models.ReadOnlyPermissions(), models.PermAlertsWrite)
	admin := &Principal{Kind: PrincipalUser, ID: "usr_admin", UserID: "usr_admin", WorkspaceID: "ws_a", Permissions: adminPerms}
	admin.IndexPermissions()
	viewer := &Principal{Kind: PrincipalUser, ID: "usr_view", UserID: "usr_view", WorkspaceID: "ws_a", Permissions: models.ReadOnlyPermissions()}
	viewer.IndexPermissions()
	caseTok := &Principal{Kind: PrincipalOAuth, ID: "otok_1", WorkspaceID: "ws_a", CaseBinding: &models.CaseBinding{CaseID: "cas_1"}}

	if !CanDelegateWebhookMCPToken(admin) {
		t.Fatal("admin should be able to delegate webhook MCP tokens")
	}
	if CanDelegateWebhookMCPToken(viewer) || CanDelegateWebhookMCPToken(caseTok) || CanDelegateWebhookMCPToken(nil) {
		t.Fatal("viewer, case token, and nil must not delegate webhook MCP tokens")
	}

	wh := models.Webhook{
		ID:              "whk_1",
		WorkspaceID:     "ws_a",
		URL:             "https://hooks.example.com/vulnfrog",
		Enabled:         true,
		IncludeMCPToken: true,
		UpdatedAt:       now,
	}
	if err := ApplyWebhookDelegation(&wh, admin); err != nil {
		t.Fatalf("ApplyWebhookDelegation admin: %v", err)
	}
	if wh.DelegatedByType != models.WebhookDelegatorSession || wh.DelegatedByUserID != "usr_admin" || !slices.Equal(wh.DelegatedPerms, models.ReadOnlyPermissions()) {
		t.Fatalf("unexpected delegation fields: %+v", wh)
	}
	if err := ApplyWebhookDelegation(&wh, viewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer delegation error = %v, want ErrForbidden", err)
	}

	// Non-HTTPS destination must fail closed even before touching store.
	httpWH := wh
	httpWH.URL = "http://hooks.example.com/vulnfrog"
	if _, _, err := a.MintCaseWebhookMCPToken(ctx, "ws_a", httpWH, "cas_1", 1, "fnd_1", models.WebhookEventCaseOpened, "https://hub.example.com/mcp", 10*time.Minute); !errors.Is(err, ErrWebhookDelegationDenied) {
		t.Fatalf("HTTP webhook token mint error = %v, want ErrWebhookDelegationDenied", err)
	}

	// TTL > 15m must be clamped to 15m and token must verify with CaseBinding.
	raw, exp, err := a.MintCaseWebhookMCPToken(ctx, "ws_a", wh, "cas_1", 1, "fnd_1", models.WebhookEventCaseOpened, "https://hub.example.com/mcp", time.Hour)
	if err != nil {
		t.Fatalf("MintCaseWebhookMCPToken: %v", err)
	}
	if !strings.HasPrefix(raw, "vfo_") {
		t.Fatalf("token prefix = %q, want vfo_", raw)
	}
	if got := exp.Sub(now); got != MaxWebhookTokenTTL {
		t.Fatalf("ttl = %v, want %v", got, MaxWebhookTokenTTL)
	}

	principal, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if !principal.IsCaseToken() || principal.ClientID != WebhookOAuthClientID || principal.CaseBinding.CaseID != "cas_1" || principal.CaseBinding.WakeupID != "whk_1" {
		t.Fatalf("unexpected webhook token principal: %+v", principal)
	}
	if len(principal.Permissions) != 0 || principal.HasPermission(models.PermFindingsRead) {
		t.Fatalf("case-scoped webhook token must have no workspace-wide permissions: %+v", principal)
	}

	// Fail closed when store revalidation rejects token (e.g. delegator revoked or webhook edited).
	st.revalidateFn = func(context.Context, models.OAuthToken, time.Time) error {
		return store.ErrWebhookDelegationDenied
	}
	if _, err := a.VerifyOAuthToken(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked delegation VerifyOAuthToken error = %v, want ErrInvalidToken", err)
	}
}
