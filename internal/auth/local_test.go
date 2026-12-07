package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type fakeStore struct {
	mu      sync.Mutex
	users   map[string]models.User
	apiKeys map[string]models.APIKey
	hosts   map[string]models.Host
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:   make(map[string]models.User),
		apiKeys: make(map[string]models.APIKey),
		hosts:   make(map[string]models.Host),
	}
}

func (f *fakeStore) Close() error { return nil }

func (f *fakeStore) EnsureWorkspace(context.Context, models.Workspace) error { return nil }

func (f *fakeStore) GetWorkspace(context.Context, string) (*models.Workspace, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetPolicy(context.Context, string) (*models.Policy, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) UpsertPolicy(context.Context, models.Policy) error { return nil }

func (f *fakeStore) CountUsers(_ context.Context, workspaceID string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, u := range f.users {
		if u.WorkspaceID == workspaceID {
			count++
		}
	}
	return count, nil
}

func (f *fakeStore) CreateUser(_ context.Context, user models.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.WorkspaceID == user.WorkspaceID && u.Email == user.Email {
			return store.ErrConflict
		}
	}
	if _, ok := f.users[user.ID]; ok {
		return store.ErrConflict
	}
	f.users[user.ID] = user
	return nil
}

func (f *fakeStore) GetUserByEmail(_ context.Context, workspaceID, email string) (*models.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.WorkspaceID == workspaceID && u.Email == email {
			found := u
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetUserByID(_ context.Context, workspaceID, userID string) (*models.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok || u.WorkspaceID != workspaceID {
		return nil, store.ErrNotFound
	}
	return &u, nil
}

func (f *fakeStore) CreateAPIKey(_ context.Context, key models.APIKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.apiKeys[key.KeyHash]; ok {
		return store.ErrConflict
	}
	f.apiKeys[key.KeyHash] = key
	return nil
}

func (f *fakeStore) ListAPIKeys(_ context.Context, workspaceID string) ([]models.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []models.APIKey
	for _, k := range f.apiKeys {
		if k.WorkspaceID == workspaceID {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (f *fakeStore) GetAPIKeyByHash(_ context.Context, keyHash string) (*models.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.apiKeys[keyHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &k, nil
}

func (f *fakeStore) TouchAPIKey(_ context.Context, workspaceID, keyID string, usedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for hash, k := range f.apiKeys {
		if k.WorkspaceID == workspaceID && k.ID == keyID {
			k.LastUsedAt = &usedAt
			f.apiKeys[hash] = k
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) DeleteAPIKey(_ context.Context, workspaceID, keyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for hash, k := range f.apiKeys {
		if k.WorkspaceID == workspaceID && k.ID == keyID {
			delete(f.apiKeys, hash)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) CreateEnrollmentToken(context.Context, models.EnrollmentToken) error {
	return nil
}

func (f *fakeStore) ListEnrollmentTokens(context.Context, string) ([]models.EnrollmentToken, error) {
	return nil, nil
}

func (f *fakeStore) GetEnrollmentTokenByHash(context.Context, string) (*models.EnrollmentToken, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) MarkEnrollmentTokenUsed(context.Context, string, string, string, time.Time) error {
	return store.ErrNotFound
}

func (f *fakeStore) UpsertHost(_ context.Context, host models.Host) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := host.AgentTokenHash
	if key == "" {
		key = host.ID
	}
	f.hosts[key] = host
	return nil
}

func (f *fakeStore) GetHost(_ context.Context, workspaceID, hostID string) (*models.Host, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.hosts {
		if h.WorkspaceID == workspaceID && h.ID == hostID {
			found := h
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetHostByAgentTokenHash(_ context.Context, tokenHash string) (*models.Host, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.hosts[tokenHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &h, nil
}

func (f *fakeStore) ListHosts(context.Context, string) ([]models.Host, error) {
	return nil, nil
}

func (f *fakeStore) UpdateHostHeartbeat(context.Context, string, string, time.Time, models.HostStatus) error {
	return nil
}

func (f *fakeStore) DeleteHost(context.Context, string, string) error { return nil }

func (f *fakeStore) CreateSnapshot(context.Context, models.Snapshot) error { return nil }

func (f *fakeStore) GetSnapshot(context.Context, string, string) (*models.Snapshot, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetLatestSnapshot(context.Context, string, string) (*models.Snapshot, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) ListHostSnapshots(context.Context, string, string, int) ([]models.Snapshot, error) {
	return nil, nil
}

func (f *fakeStore) ReplaceHostFindings(context.Context, string, string, []models.Finding, time.Time) ([]models.Finding, error) {
	return nil, nil
}
func (f *fakeStore) UpsertFindings(context.Context, string, string, []models.Finding, time.Time) ([]models.Finding, error) {
	return nil, nil
}

func (f *fakeStore) ListFindings(context.Context, string, store.FindingFilter) ([]models.Finding, error) {
	return nil, nil
}

func (f *fakeStore) GetFinding(context.Context, string, string) (*models.Finding, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetFindingByFingerprint(context.Context, string, string) (*models.Finding, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) UpsertSuppression(context.Context, models.Suppression) error { return nil }

func (f *fakeStore) ListSuppressions(context.Context, string) ([]models.Suppression, error) {
	return nil, nil
}

func (f *fakeStore) DeleteSuppressionByFingerprint(context.Context, string, string) error {
	return nil
}

func (f *fakeStore) CreateDriftEvents(context.Context, []models.DriftEvent) error { return nil }

func (f *fakeStore) ListDriftEvents(context.Context, string, string, int) ([]models.DriftEvent, error) {
	return nil, nil
}

func (f *fakeStore) UpsertAlertChannel(context.Context, models.AlertChannel) error { return nil }

func (f *fakeStore) GetAlertChannel(context.Context, string, string) (*models.AlertChannel, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) ListAlertChannels(context.Context, string) ([]models.AlertChannel, error) {
	return nil, nil
}

func (f *fakeStore) DeleteAlertChannel(context.Context, string, string) error { return nil }

func (f *fakeStore) CreateAlertEvent(context.Context, models.AlertEvent) error { return nil }

func (f *fakeStore) ListAlertEvents(context.Context, string, int) ([]models.AlertEvent, error) {
	return nil, nil
}

func (f *fakeStore) GetLastAlertSentAt(context.Context, string, string, string) (*time.Time, error) {
	return nil, nil
}

func (f *fakeStore) ReplaceHostInventory(context.Context, string, string, string, models.SnapshotFacts, time.Time) error {
	return nil
}

func (f *fakeStore) SearchInventoryPackages(context.Context, string, store.InventoryFilter) ([]models.InventoryPackage, error) {
	return nil, nil
}

func (f *fakeStore) SearchInventoryContainers(context.Context, string, store.InventoryFilter) ([]models.InventoryContainer, error) {
	return nil, nil
}

func (f *fakeStore) SearchInventoryServices(context.Context, string, store.InventoryFilter) ([]models.InventoryService, error) {
	return nil, nil
}

func (f *fakeStore) RecordPostureHistory(context.Context, models.PosturePoint) error { return nil }

func (f *fakeStore) ListPostureHistory(context.Context, string, time.Time, int) ([]models.PosturePoint, error) {
	return nil, nil
}

func newTestAuth(t *testing.T) (*LocalAdminAuth, *fakeStore) {
	t.Helper()
	st := newFakeStore()
	return NewLocalAdminAuth(st, "test-secret", false), st
}

func mustSetupAdmin(t *testing.T, a *LocalAdminAuth, workspaceID, email, password string) *models.User {
	t.Helper()
	user, err := a.SetupAdmin(context.Background(), workspaceID, email, password)
	if err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}
	return user
}

func TestSetupAdmin(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)

	needsSetup, err := a.NeedsSetup(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("NeedsSetup: %v", err)
	}
	if !needsSetup {
		t.Fatal("expected setup to be required on an empty store")
	}

	user, err := a.SetupAdmin(ctx, models.DefaultWorkspaceID, "  Admin@Example.COM ", "supersecret")
	if err != nil {
		t.Fatalf("SetupAdmin: %v", err)
	}
	if user.Email != "admin@example.com" {
		t.Errorf("email not normalized: %q", user.Email)
	}
	if user.Role != "admin" {
		t.Errorf("role = %q, want admin", user.Role)
	}
	if !strings.HasPrefix(user.ID, "usr_") {
		t.Errorf("user ID = %q, want usr_ prefix", user.ID)
	}
	if user.PasswordHash == "" || user.PasswordHash == "supersecret" {
		t.Error("password was not hashed")
	}

	needsSetup, err = a.NeedsSetup(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("NeedsSetup: %v", err)
	}
	if needsSetup {
		t.Fatal("expected setup not to be required after admin creation")
	}

	if _, err := a.SetupAdmin(ctx, models.DefaultWorkspaceID, "other@example.com", "anotherpass"); !errors.Is(err, ErrAlreadySetup) {
		t.Fatalf("duplicate setup error = %v, want ErrAlreadySetup", err)
	}

	fresh, _ := newTestAuth(t)
	if _, err := fresh.SetupAdmin(ctx, models.DefaultWorkspaceID, "not-an-email", "supersecret"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("invalid email error = %v, want ErrInvalidEmail", err)
	}
	if _, err := fresh.SetupAdmin(ctx, models.DefaultWorkspaceID, "admin@example.com", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password error = %v, want ErrWeakPassword", err)
	}
}

func TestLogin(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")

	user, token, err := a.Login(ctx, models.DefaultWorkspaceID, " ADMIN@example.com ", "supersecret")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if user.Email != "admin@example.com" {
		t.Errorf("email = %q, want normalized", user.Email)
	}
	if token == "" {
		t.Fatal("expected a session token")
	}

	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "wrong-password"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("bad password error = %v, want ErrInvalidCreds", err)
	}
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "ghost@example.com", "supersecret"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("unknown user error = %v, want ErrInvalidCreds", err)
	}
}

func TestSessionToken(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")

	token, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.Kind != PrincipalUser || principal.ID != user.ID || principal.WorkspaceID != user.WorkspaceID || principal.Email != user.Email {
		t.Errorf("unexpected principal: %+v", principal)
	}
	for _, scope := range []string{ScopeRead, ScopeWrite, ScopeAdmin} {
		if !principal.HasScope(scope) {
			t.Errorf("missing scope %q", scope)
		}
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("token has %d parts, want 2", len(parts))
	}
	if _, err := a.VerifySessionToken(ctx, tamperToken(t, token)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered token error = %v, want ErrInvalidToken", err)
	}

	other := NewLocalAdminAuth(newFakeStore(), "different-secret", false)
	if _, err := other.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("foreign secret error = %v, want ErrInvalidToken", err)
	}

	expiredAuth, _ := newTestAuth(t)
	expiredUser := mustSetupAdmin(t, expiredAuth, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	expiredToken, err := expiredAuth.CreateSessionToken(*expiredUser)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	expiredAuth.now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	if _, err := expiredAuth.VerifySessionToken(ctx, expiredToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidToken", err)
	}
}

func TestEmptySecretStillSigns(t *testing.T) {
	ctx := context.Background()
	a := NewLocalAdminAuth(newFakeStore(), "", false)
	other := NewLocalAdminAuth(newFakeStore(), "", false)

	user := models.User{ID: "usr_1", WorkspaceID: models.DefaultWorkspaceID, Email: "a@b.c", Role: "admin"}
	token, err := a.CreateSessionToken(user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	if _, err := other.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token from another instance error = %v, want ErrInvalidToken", err)
	}
}

func TestSessionCookieHelpers(t *testing.T) {
	a := NewLocalAdminAuth(newFakeStore(), "secret", true)

	rec := httptest.NewRecorder()
	a.SetSessionCookie(rec, "token-value")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != SessionCookieName || c.Value != "token-value" {
		t.Errorf("cookie = %q=%q", c.Name, c.Value)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Errorf("unexpected cookie attributes: %+v", c)
	}
	if c.MaxAge != 7*24*60*60 {
		t.Errorf("MaxAge = %d, want 604800", c.MaxAge)
	}

	rec = httptest.NewRecorder()
	a.ClearSessionCookie(rec)
	c = rec.Result().Cookies()[0]
	if c.Value != "" || c.MaxAge >= 0 || !c.Expires.Before(time.Now()) {
		t.Errorf("clear cookie not expired: %+v", c)
	}
}

func TestGenerateTokenAndHashToken(t *testing.T) {
	a := NewLocalAdminAuth(newFakeStore(), "secret", false)

	raw, hash, shortPrefix, err := a.GenerateToken("vfk")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if !strings.HasPrefix(raw, "vfk_") {
		t.Errorf("raw = %q, want vfk_ prefix", raw)
	}
	if hash != a.HashToken(raw) {
		t.Error("hash does not match HashToken")
	}
	if shortPrefix != raw[:12] {
		t.Errorf("shortPrefix = %q, want first 12 chars", shortPrefix)
	}
	if a.HashToken(raw) != a.HashToken(raw) || len(a.HashToken(raw)) != 64 {
		t.Error("HashToken is not a stable 64-char hex string")
	}

	other, _, _, err := a.GenerateToken("vfk")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if other == raw {
		t.Error("two generated tokens are identical")
	}
}

func TestSessionTokenScopesByRole(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)

	cases := []struct {
		role   string
		scopes []string
	}{
		{"admin", []string{ScopeRead, ScopeWrite, ScopeAdmin}},
		{"editor", []string{ScopeRead, ScopeWrite}},
		{"write", []string{ScopeRead, ScopeWrite}},
		{"viewer", []string{ScopeRead}},
		{"", []string{ScopeRead}},
	}
	for _, tc := range cases {
		user := models.User{ID: "usr_" + tc.role, WorkspaceID: models.DefaultWorkspaceID, Email: tc.role + "@example.com", Role: tc.role}
		if err := st.CreateUser(ctx, user); err != nil {
			t.Fatalf("create user %q: %v", tc.role, err)
		}
		token, err := a.CreateSessionToken(user)
		if err != nil {
			t.Fatalf("create token %q: %v", tc.role, err)
		}
		principal, err := a.VerifySessionToken(ctx, token)
		if err != nil {
			t.Fatalf("verify token %q: %v", tc.role, err)
		}
		if len(principal.Scopes) != len(tc.scopes) {
			t.Fatalf("role %q scopes = %v, want %v", tc.role, principal.Scopes, tc.scopes)
		}
		for _, scope := range tc.scopes {
			if !principal.HasScope(scope) {
				t.Fatalf("role %q missing scope %q", tc.role, scope)
			}
		}
		if tc.role != "admin" && principal.HasScope(ScopeAdmin) {
			t.Fatalf("role %q unexpectedly has admin scope", tc.role)
		}
	}
}

func TestAPIKeys(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := models.DefaultWorkspaceID

	key, raw, err := a.CreateAPIKey(ctx, ws, " CI key ", nil, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if key.Name != "CI key" {
		t.Errorf("name = %q, want trimmed", key.Name)
	}
	if len(key.Scopes) != 1 || key.Scopes[0] != ScopeRead {
		t.Errorf("scopes = %v, want [read]", key.Scopes)
	}
	if key.KeyHash != a.HashToken(raw) {
		t.Error("stored key hash does not match raw token hash")
	}
	if key.KeyPrefix != raw[:12] {
		t.Errorf("prefix = %q, want %q", key.KeyPrefix, raw[:12])
	}

	principal, err := a.VerifyAPIKey(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	if principal.Kind != PrincipalAPIKey || principal.ID != key.ID || principal.Name != key.Name || principal.WorkspaceID != ws {
		t.Errorf("unexpected principal: %+v", principal)
	}
	if !principal.HasScope(ScopeRead) || principal.HasScope(ScopeWrite) {
		t.Errorf("unexpected scopes: %v", principal.Scopes)
	}
	stored, err := st.GetAPIKeyByHash(ctx, key.KeyHash)
	if err != nil {
		t.Fatalf("GetAPIKeyByHash: %v", err)
	}
	if stored.LastUsedAt == nil {
		t.Error("LastUsedAt was not touched")
	}

	if _, _, err := a.CreateAPIKey(ctx, ws, "", nil, nil); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("empty name error = %v, want ErrInvalidName", err)
	}
	if _, _, err := a.CreateAPIKey(ctx, ws, "bad scope", []string{"root"}, nil); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("bad scope error = %v, want ErrInvalidScope", err)
	}
	if _, err := a.VerifyAPIKey(ctx, "vfk_unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown key error = %v, want ErrInvalidToken", err)
	}

	past := time.Now().Add(-time.Minute)
	_, expiredRaw, err := a.CreateAPIKey(ctx, ws, "expired", []string{ScopeRead}, &past)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := a.VerifyAPIKey(ctx, expiredRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired key error = %v, want ErrInvalidToken", err)
	}
}

func TestAgentTokenVerification(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := models.DefaultWorkspaceID

	raw, hash, _, err := a.GenerateToken("vfa")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	host := models.Host{ID: "host_1", WorkspaceID: ws, Hostname: "web-1", AgentTokenHash: hash}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	principal, err := a.VerifyAgentToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyAgentToken: %v", err)
	}
	if principal.Kind != PrincipalAgent || principal.ID != host.ID || principal.HostID != host.ID || principal.Name != host.Hostname || principal.WorkspaceID != ws {
		t.Errorf("unexpected principal: %+v", principal)
	}
	if len(principal.Scopes) != 1 || principal.Scopes[0] != agentScope {
		t.Errorf("scopes = %v, want [ingest]", principal.Scopes)
	}

	if _, err := a.VerifyAgentToken(ctx, "vfa_unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown agent token error = %v, want ErrInvalidToken", err)
	}
}

func TestAuthenticateRequestSeparation(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := models.DefaultWorkspaceID

	user := mustSetupAdmin(t, a, ws, "admin@example.com", "supersecret")
	sessionToken, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	_, rawAPIKey, err := a.CreateAPIKey(ctx, ws, "reader", nil, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	agentRaw, agentHash, _, err := a.GenerateToken("vfa")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{ID: "host_1", WorkspaceID: ws, Hostname: "web-1", AgentTokenHash: agentHash}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	agentReq := httptest.NewRequest("GET", "/api/agent", nil)
	agentReq.Header.Set("Authorization", "Bearer "+agentRaw)
	if _, err := a.AuthenticateRequest(agentReq); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("AuthenticateRequest accepted agent token: %v", err)
	}
	principal, err := a.AuthenticateAgentRequest(agentReq)
	if err != nil || principal.Kind != PrincipalAgent {
		t.Fatalf("AuthenticateAgentRequest: principal=%+v err=%v", principal, err)
	}

	keyReq := httptest.NewRequest("GET", "/api/hosts", nil)
	keyReq.Header.Set("Authorization", "Bearer "+rawAPIKey)
	principal, err = a.AuthenticateRequest(keyReq)
	if err != nil || principal.Kind != PrincipalAPIKey {
		t.Fatalf("AuthenticateRequest with API key: principal=%+v err=%v", principal, err)
	}
	if _, err := a.AuthenticateAgentRequest(keyReq); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("AuthenticateAgentRequest accepted API key: %v", err)
	}

	cookieReq := httptest.NewRequest("GET", "/api/hosts", nil)
	cookieReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionToken})
	principal, err = a.AuthenticateRequest(cookieReq)
	if err != nil || principal.Kind != PrincipalUser {
		t.Fatalf("AuthenticateRequest with session: principal=%+v err=%v", principal, err)
	}

	emptyReq := httptest.NewRequest("GET", "/api/hosts", nil)
	if _, err := a.AuthenticateRequest(emptyReq); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("AuthenticateRequest with no credentials error = %v, want ErrUnauthorized", err)
	}
	if _, err := a.AuthenticateAgentRequest(emptyReq); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("AuthenticateAgentRequest with no credentials error = %v, want ErrUnauthorized", err)
	}
}

func tamperToken(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("token has %d parts, want 2", len(parts))
	}
	if parts[1] == "" {
		t.Fatal("empty signature segment")
	}
	sig := []byte(parts[1])
	sig[0] = flipChar(sig[0])
	return parts[0] + "." + string(sig)
}

func flipChar(c byte) byte {
	if c == 'A' {
		return 'B'
	}
	return 'A'
}
