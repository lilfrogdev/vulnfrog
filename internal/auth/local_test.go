package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func newTestStore(t *testing.T) *sqlite.SQLiteStore {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestAuth(t *testing.T) (*LocalAdminAuth, *sqlite.SQLiteStore) {
	t.Helper()
	st := newTestStore(t)
	return NewLocalAdminAuth(st, "test-session-secret-16b", false), st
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

	other := NewLocalAdminAuth(newTestStore(t), "different-secret", false)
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
	a := NewLocalAdminAuth(newTestStore(t), "", false)
	other := NewLocalAdminAuth(newTestStore(t), "", false)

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
	a := NewLocalAdminAuth(newTestStore(t), "session-secret-key-16b", true)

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
	a := NewLocalAdminAuth(newTestStore(t), "session-secret-key-16b", false)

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
		roleName := "legacy-" + tc.role
		if tc.role == "" {
			roleName = "legacy-default"
		}
		role := models.WorkspaceRole{
			ID:          id.New("rol"),
			WorkspaceID: models.DefaultWorkspaceID,
			Name:        roleName,
			Permissions: models.PermissionsForLegacyRole(tc.role),
		}
		if err := st.CreateWorkspaceRole(ctx, role); err != nil {
			t.Fatalf("create role %q: %v", tc.role, err)
		}
		user := models.User{ID: "usr_" + tc.role, WorkspaceID: models.DefaultWorkspaceID, Email: tc.role + "@example.com", Role: tc.role}
		if err := st.CreateUser(ctx, user); err != nil {
			t.Fatalf("create user %q: %v", tc.role, err)
		}
		if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID, role.ID); err != nil {
			t.Fatalf("assign role %q: %v", tc.role, err)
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

type noRolesStore struct {
	*sqlite.SQLiteStore
}

func (n *noRolesStore) ListWorkspaceRoles(context.Context, string) ([]models.WorkspaceRole, error) {
	return nil, nil
}

func TestSessionTokenScopesLegacyFallback(t *testing.T) {
	ctx := context.Background()
	st := &noRolesStore{SQLiteStore: newTestStore(t)}
	a := NewLocalAdminAuth(st, "test-session-secret-16b", false)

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
		user := models.User{ID: "usr_legacy_" + tc.role, WorkspaceID: models.DefaultWorkspaceID, Email: "legacy-" + tc.role + "@example.com", Role: tc.role}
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
			t.Fatalf("legacy role %q scopes = %v, want %v", tc.role, principal.Scopes, tc.scopes)
		}
		for _, scope := range tc.scopes {
			if !principal.HasScope(scope) {
				t.Fatalf("legacy role %q missing scope %q", tc.role, scope)
			}
		}
		if tc.role != "admin" && principal.HasScope(ScopeAdmin) {
			t.Fatalf("legacy role %q unexpectedly has admin scope", tc.role)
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

func TestPasswordHashing(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=1,p=4$") {
		t.Fatalf("hash = %q, want argon2id PHC encoding", hash)
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Error("argon2id hash did not verify")
	}
	if VerifyPassword(hash, "wrong password") {
		t.Error("argon2id hash verified a wrong password")
	}
	if VerifyPassword("not-a-password-hash", "whatever") {
		t.Error("invalid hash verified")
	}

	legacy, err := bcrypt.GenerateFromPassword([]byte("legacy-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if !VerifyPassword(string(legacy), "legacy-password") {
		t.Error("bcrypt fallback did not verify a legacy hash")
	}
	if VerifyPassword(string(legacy), "wrong password") {
		t.Error("bcrypt fallback verified a wrong password")
	}
}

func TestPrincipalHasPermission(t *testing.T) {
	manual := Principal{Scopes: []string{ScopeRead}}
	if !manual.HasPermission(models.PermHostsRead) {
		t.Error("read-scoped principal lacks hosts:read")
	}
	if manual.HasPermission(models.PermHostsEnroll) {
		t.Error("read-scoped principal unexpectedly has hosts:enroll")
	}

	explicit := Principal{Permissions: []string{models.PermComplianceExport}}
	if !explicit.HasPermission(models.PermComplianceExport) {
		t.Error("explicit permission missing")
	}
	if explicit.HasPermission(models.PermHostsRead) {
		t.Error("explicit principal granted an unlisted permission")
	}
}

func TestSignedValues(t *testing.T) {
	a := NewLocalAdminAuth(newTestStore(t), "session-secret-key-16b", true)
	if !a.CookieSecure() {
		t.Error("CookieSecure() = false, want true")
	}
	nonce := base64.RawURLEncoding.EncodeToString([]byte("csrf-nonce"))
	value := "oauth-state-123"
	token := a.SignCSRFToken(nonce, value)
	if token == "" {
		t.Fatal("SignCSRFToken returned an empty token")
	}
	if !a.VerifyCSRFToken(token, func(got string) string {
		if got != nonce {
			t.Errorf("signed value nonce = %q, want %q", got, nonce)
		}
		return value
	}) {
		t.Error("valid signature rejected")
	}
	if a.VerifyCSRFToken(token, func(string) string { return "other-value" }) {
		t.Error("signature accepted for a different value")
	}
	if a.VerifyCSRFToken(nonce+".not base64!", func(string) string { return value }) {
		t.Error("malformed signature accepted")
	}
	other := NewLocalAdminAuth(newTestStore(t), "different-secret", false)
	if other.VerifyCSRFToken(token, func(string) string { return value }) {
		t.Error("signature accepted with a different secret")
	}
}

func TestAPIKeyPermissions(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	ws := models.DefaultWorkspaceID

	key, raw, err := a.CreateAPIKey(ctx, ws, "granular", []string{" Hosts:Read ", "Compliance:Export"}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if !slices.Equal(key.Scopes, []string{models.PermHostsRead, models.PermComplianceExport}) {
		t.Fatalf("scopes = %v, want normalized granular permissions", key.Scopes)
	}
	principal, err := a.VerifyAPIKey(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	if !principal.HasPermission(models.PermHostsRead) || !principal.HasPermission(models.PermComplianceExport) {
		t.Errorf("missing granular permissions: %v", principal.Permissions)
	}
	if principal.HasPermission(models.PermHostsEnroll) {
		t.Errorf("unexpected permission granted: %v", principal.Permissions)
	}
	if principal.HasScope(ScopeRead) {
		t.Error("granular key should not gain a legacy read scope")
	}

	_, adminRaw, err := a.CreateAPIKey(ctx, ws, "legacy admin", []string{ScopeAdmin}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	adminPrincipal, err := a.VerifyAPIKey(ctx, adminRaw)
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	for _, perm := range models.AllPermissions() {
		if !adminPrincipal.HasPermission(perm) {
			t.Errorf("admin legacy scope missing permission %q", perm)
		}
	}
	if !adminPrincipal.HasScope(ScopeAdmin) {
		t.Error("admin legacy scope lost")
	}

	_, writeRaw, err := a.CreateAPIKey(ctx, ws, "legacy writer", []string{" WRITE "}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	writePrincipal, err := a.VerifyAPIKey(ctx, writeRaw)
	if err != nil {
		t.Fatalf("VerifyAPIKey: %v", err)
	}
	if !writePrincipal.HasPermission(models.PermHostsEnroll) {
		t.Error("write legacy scope missing hosts:enroll")
	}
	if writePrincipal.HasPermission(models.PermWorkspaceManage) {
		t.Error("write legacy scope unexpectedly grants workspace:manage")
	}
}

func TestLoginCrossWorkspace(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	wsB := models.Workspace{ID: "ws_b", Name: "Beta"}
	if err := st.EnsureWorkspace(ctx, wsB); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, wsB.ID); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	user, err := a.CreateUserWithPassword(ctx, wsB.ID, " Cross@Example.com ", "supersecret", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	if user.Email != "cross@example.com" {
		t.Errorf("email = %q, want normalized", user.Email)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, wsB.ID, models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, wsB.ID, user.ID, viewerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}

	loggedIn, token, err := a.Login(ctx, models.DefaultWorkspaceID, " cross@example.com ", "supersecret")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if loggedIn.WorkspaceID != wsB.ID {
		t.Errorf("login workspace = %q, want %q", loggedIn.WorkspaceID, wsB.ID)
	}
	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.WorkspaceID != wsB.ID || principal.Role != models.SystemRoleViewer {
		t.Errorf("unexpected principal: %+v", principal)
	}
	if !principal.HasPermission(models.PermHostsRead) || principal.HasPermission(models.PermHostsEnroll) {
		t.Errorf("unexpected viewer permissions: %v", principal.Permissions)
	}

	if _, _, err := a.Login(ctx, "ws_other", "cross@example.com", "supersecret"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("login into foreign workspace error = %v, want ErrInvalidCreds", err)
	}

	credUser, err := a.AuthenticateCredentials(ctx, " CROSS@example.com ", "supersecret")
	if err != nil || credUser.ID != user.ID {
		t.Fatalf("AuthenticateCredentials: user=%+v err=%v", credUser, err)
	}
	if _, err := a.AuthenticateCredentials(ctx, "cross@example.com", "wrong"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("AuthenticateCredentials bad password error = %v, want ErrInvalidCreds", err)
	}

	if _, err := a.CreateUserWithPassword(ctx, wsB.ID, "not-an-email", "supersecret", models.SystemRoleViewer); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("invalid email error = %v, want ErrInvalidEmail", err)
	}
	if _, err := a.CreateUserWithPassword(ctx, wsB.ID, "short@example.com", "short", models.SystemRoleViewer); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password error = %v, want ErrWeakPassword", err)
	}
}

func setupMultiWorkspace(t *testing.T) (*LocalAdminAuth, *sqlite.SQLiteStore, *models.User) {
	t.Helper()
	ctx := context.Background()
	a, st := newTestAuth(t)
	for _, ws := range []models.Workspace{
		{ID: "ws_a", Name: "Alpha"},
		{ID: "ws_b", Name: "Beta"},
		{ID: "ws_c", Name: "Gamma"},
	} {
		if err := st.EnsureWorkspace(ctx, ws); err != nil {
			t.Fatalf("EnsureWorkspace %q: %v", ws.ID, err)
		}
		if err := st.EnsureSystemRoles(ctx, ws.ID); err != nil {
			t.Fatalf("EnsureSystemRoles %q: %v", ws.ID, err)
		}
	}
	user, err := a.CreateUserWithPassword(ctx, "ws_a", "owner@example.com", "supersecret", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	ownerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_a", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_a", user.ID, ownerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_b", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_b", user.ID, viewerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	return a, st, user
}

func seedOAuthToken(t *testing.T, a *LocalAdminAuth, st *sqlite.SQLiteStore, tok models.OAuthToken) string {
	t.Helper()
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	tok.TokenHash = hash
	if tok.ID == "" {
		tok.ID = id.New("otk")
	}
	if tok.ExpiresAt.IsZero() {
		tok.ExpiresAt = time.Now().Add(time.Hour)
	}
	if err := st.CreateOAuthToken(context.Background(), tok); err != nil {
		t.Fatalf("CreateOAuthToken: %v", err)
	}
	return raw
}

func TestOAuthTokenPinnedWorkspace(t *testing.T) {
	a, st, user := setupMultiWorkspace(t)
	ctx := context.Background()

	raw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_pinned",
		UserID:      user.ID,
		WorkspaceID: "ws_a",
		Permissions: []string{models.PermHostsRead, models.PermComplianceExport, models.PermWorkspaceManage},
	})
	principal, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if principal.Kind != PrincipalOAuth || principal.ID != "tok_pinned" || principal.UserID != user.ID {
		t.Errorf("unexpected principal: %+v", principal)
	}
	if principal.WorkspaceID != "ws_a" || principal.AllWorkspaces {
		t.Errorf("workspace = %q all=%v, want pinned ws_a", principal.WorkspaceID, principal.AllWorkspaces)
	}
	if principal.Role != models.SystemRoleOwner || principal.Email != user.Email {
		t.Errorf("unexpected role/email: %+v", principal)
	}
	if !principal.HasPermission(models.PermComplianceExport) || principal.HasPermission(models.PermHostsDelete) {
		t.Errorf("unexpected effective permissions: %v", principal.Permissions)
	}
	if !slices.Equal(principal.TokenPermissions, []string{models.PermHostsRead, models.PermComplianceExport, models.PermWorkspaceManage}) {
		t.Errorf("token permissions = %v", principal.TokenPermissions)
	}
	stored, err := st.GetOAuthTokenByAccessHash(ctx, a.HashToken(raw))
	if err != nil {
		t.Fatalf("GetOAuthTokenByAccessHash: %v", err)
	}
	if stored.LastUsedAt == nil {
		t.Error("LastUsedAt was not touched")
	}

	if _, err := a.VerifyOAuthToken(ctx, "vfo_unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown token error = %v, want ErrInvalidToken", err)
	}

	expiredRaw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_expired",
		UserID:      user.ID,
		WorkspaceID: "ws_a",
		Permissions: []string{models.PermHostsRead},
		ExpiresAt:   time.Now().Add(-time.Minute),
	})
	if _, err := a.VerifyOAuthToken(ctx, expiredRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidToken", err)
	}

	revokedAt := time.Now().UTC()
	revokedRaw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_revoked",
		UserID:      user.ID,
		WorkspaceID: "ws_a",
		Permissions: []string{models.PermHostsRead},
		RevokedAt:   &revokedAt,
	})
	if _, err := a.VerifyOAuthToken(ctx, revokedRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked token error = %v, want ErrInvalidToken", err)
	}

	removedRaw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_removed",
		UserID:      user.ID,
		WorkspaceID: "ws_b",
		Permissions: []string{models.PermHostsRead},
	})
	if err := st.DeleteWorkspaceMember(ctx, "ws_b", user.ID); err != nil {
		t.Fatalf("DeleteWorkspaceMember: %v", err)
	}
	if _, err := a.VerifyOAuthToken(ctx, removedRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token after member removal error = %v, want ErrInvalidToken", err)
	}
}

func TestOAuthTokenMultiWorkspace(t *testing.T) {
	a, st, user := setupMultiWorkspace(t)
	ctx := context.Background()

	raw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_multi",
		UserID:      user.ID,
		Permissions: []string{models.PermHostsRead, models.PermWorkspaceManage},
	})
	principal, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if !principal.AllWorkspaces || principal.WorkspaceID != "ws_a" || principal.Role != models.SystemRoleOwner {
		t.Errorf("unexpected default workspace: %+v", principal)
	}
	if !principal.HasPermission(models.PermHostsRead) || !principal.HasPermission(models.PermWorkspaceManage) {
		t.Errorf("missing token permissions: %v", principal.Permissions)
	}
	if principal.HasPermission(models.PermComplianceExport) {
		t.Errorf("token scope exceeded: %v", principal.Permissions)
	}

	scoped, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_b")
	if err != nil {
		t.Fatalf("ResolvePrincipalWorkspace: %v", err)
	}
	if scoped.WorkspaceID != "ws_b" || scoped.Role != models.SystemRoleViewer || !scoped.AllWorkspaces {
		t.Errorf("unexpected scoped principal: %+v", scoped)
	}
	if !scoped.HasPermission(models.PermHostsRead) || scoped.HasPermission(models.PermWorkspaceManage) {
		t.Errorf("unexpected viewer permissions: %v", scoped.Permissions)
	}

	named, err := a.ResolvePrincipalWorkspace(ctx, principal, "Beta")
	if err != nil || named.WorkspaceID != "ws_b" {
		t.Fatalf("resolve by name: principal=%+v err=%v", named, err)
	}
	same, err := a.ResolvePrincipalWorkspace(ctx, principal, "  ")
	if err != nil || same != principal {
		t.Fatalf("empty ref should return the same principal: %+v err=%v", same, err)
	}
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "ws_c"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-member workspace error = %v, want ErrForbidden", err)
	}
	if _, err := a.ResolvePrincipalWorkspace(ctx, principal, "missing"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown workspace error = %v, want ErrForbidden", err)
	}

	pinnedRaw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_pinned_isolation",
		UserID:      user.ID,
		WorkspaceID: "ws_a",
		Permissions: models.AllPermissions(),
	})
	req := httptest.NewRequest("GET", "/api/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+pinnedRaw)
	req.Header.Set("X-Workspace-ID", "ws_b")
	if _, err := a.AuthenticateRequest(req); !errors.Is(err, ErrForbidden) {
		t.Fatalf("pinned token cross-workspace error = %v, want ErrForbidden", err)
	}

	req = httptest.NewRequest("GET", "/api/hosts?workspace=ws_b", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	switched, err := a.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("AuthenticateRequest with multi-workspace token: %v", err)
	}
	if switched.WorkspaceID != "ws_b" || switched.Role != models.SystemRoleViewer || !switched.HasPermission(models.PermHostsRead) {
		t.Errorf("unexpected switched principal: %+v", switched)
	}

	req = httptest.NewRequest("GET", "/api/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	direct, err := a.AuthenticateRequest(req)
	if err != nil || direct.WorkspaceID != "ws_a" {
		t.Fatalf("AuthenticateRequest default workspace: principal=%+v err=%v", direct, err)
	}
}

func TestMintWakeupMCPToken(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := "ws_wakeup"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Wakeup"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}

	before := time.Now().UTC()
	wakeup := persistWakeup(t, st, declarativeWakeup(ws))
	raw, expiresAt, err := a.MintWakeupMCPToken(ctx, "  "+ws+"  ", wakeup, 0)
	if err != nil {
		t.Fatalf("MintWakeupMCPToken: %v", err)
	}
	if !strings.HasPrefix(raw, "vfo_") {
		t.Errorf("raw token = %q, want vfo_ prefix", raw)
	}
	if ttl := expiresAt.Sub(before); ttl < DefaultWakeupTokenTTL-time.Second || ttl > DefaultWakeupTokenTTL+time.Second {
		t.Errorf("ttl = %v, want %v", ttl, DefaultWakeupTokenTTL)
	}

	stored, err := st.GetOAuthTokenByAccessHash(ctx, a.HashToken(raw))
	if err != nil {
		t.Fatalf("GetOAuthTokenByAccessHash: %v", err)
	}
	if stored.ClientID != WakeupOAuthClientID || stored.UserID != "" || stored.WorkspaceID != ws {
		t.Errorf("unexpected stored token: %+v", stored)
	}
	if stored.RefreshTokenHash != "" {
		t.Error("wakeup token stored a refresh token hash")
	}
	if stored.Scope != ScopeRead {
		t.Errorf("scope = %q, want %q", stored.Scope, ScopeRead)
	}
	if !slices.Equal(stored.Permissions, models.ReadOnlyPermissions()) {
		t.Errorf("permissions = %v, want read-only", stored.Permissions)
	}

	for _, tc := range []struct {
		name string
		ttl  time.Duration
	}{{"negative", -time.Minute}, {"oversized", 2 * time.Hour}} {
		start := time.Now().UTC()
		_, exp, err := a.MintWakeupMCPToken(ctx, ws, wakeup, tc.ttl)
		if err != nil {
			t.Fatalf("MintWakeupMCPToken(%s): %v", tc.name, err)
		}
		if got := exp.Sub(start); got < MaxWakeupTokenTTL-time.Second || got > MaxWakeupTokenTTL+time.Second {
			t.Errorf("%s ttl = %v, want capped to %v", tc.name, got, MaxWakeupTokenTTL)
		}
	}

	if _, _, err := a.MintWakeupMCPToken(ctx, "   ", wakeup, time.Minute); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("empty workspace error = %v, want ErrInvalidWorkspace", err)
	}
}

func declarativeWakeup(workspaceID string) models.AgentWakeup {
	return models.AgentWakeup{
		WorkspaceID:     workspaceID,
		Name:            "declarative wakeup",
		TargetType:      models.WakeupTargetAgentWebhook,
		Enabled:         true,
		IncludeMCPToken: true,
		Config:          map[string]string{"url": "https://hooks.example.com/wakeup"},
		DelegatedByType: models.WakeupDelegatorDeclarative,
		DelegatedPerms:  models.ReadOnlyPermissions(),
	}
}

func persistWakeup(t *testing.T, st *sqlite.SQLiteStore, w models.AgentWakeup) models.AgentWakeup {
	t.Helper()
	if w.ID == "" {
		w.ID = id.New("wkp")
	}
	if w.Config == nil {
		w.Config = map[string]string{"url": "https://hooks.example.com/wakeup"}
	}
	if err := st.UpsertAgentWakeup(context.Background(), w); err != nil {
		t.Fatalf("UpsertAgentWakeup: %v", err)
	}
	stored, err := st.GetAgentWakeup(context.Background(), w.WorkspaceID, w.ID)
	if err != nil {
		t.Fatalf("GetAgentWakeup: %v", err)
	}
	return *stored
}

func TestCreateSessionTokenRequiresWorkspace(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	if _, err := a.CreateSessionTokenContext(ctx, models.User{ID: "usr_no_ws", Email: "a@example.com", Role: "admin"}); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("empty workspace error = %v, want ErrInvalidWorkspace", err)
	}
	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	sid := "ses_wrong_ws"
	now := time.Now().UTC()
	if err := st.CreateAuthSession(ctx, models.AuthSession{
		ID: sid, UserID: user.ID, WorkspaceID: models.DefaultWorkspaceID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateAuthSession: %v", err)
	}
	payload, err := json.Marshal(sessionPayload{
		SID: sid, UID: user.ID, WID: "ws_other", Email: user.Email, Role: user.Role, Exp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("marshal session payload: %v", err)
	}
	token := base64.RawURLEncoding.EncodeToString(payload) + "." + a.sign(payload)
	if _, err := a.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("mismatched session workspace error = %v, want ErrInvalidToken", err)
	}
}

type rotatePasswordStore struct {
	*sqlite.SQLiteStore
}

func (s *rotatePasswordStore) GetUserByEmail(ctx context.Context, workspaceID, email string) (*models.User, error) {
	user, err := s.SQLiteStore.GetUserByEmail(ctx, workspaceID, email)
	if err == nil && user != nil {
		if uerr := s.SQLiteStore.UpdateUserPasswordHash(ctx, user.ID, "rotated-password-hash", time.Now().UTC()); uerr != nil {
			return nil, uerr
		}
	}
	return user, err
}

func TestLoginRejectsSessionWhenPasswordChangesDuringLogin(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	a.st = &rotatePasswordStore{SQLiteStore: st}

	user, token, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	if !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("Login error = %v, want ErrInvalidCreds", err)
	}
	if user != nil || token != "" {
		t.Fatalf("Login minted a session after password rotation: user=%v token=%q", user, token)
	}
}

type mintErrorStore struct {
	*sqlite.SQLiteStore
	err error
}

func (m *mintErrorStore) MintWakeupOAuthTokenAtomic(context.Context, store.WakeupTokenMintParams) error {
	return m.err
}

func TestMintWakeupMCPTokenAtomicFailures(t *testing.T) {
	ctx := context.Background()
	newEnv := func(t *testing.T) (*LocalAdminAuth, *sqlite.SQLiteStore, string, models.AgentWakeup) {
		t.Helper()
		a, st := newTestAuth(t)
		ws := "ws_wakeup"
		if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Wakeup"}); err != nil {
			t.Fatalf("EnsureWorkspace: %v", err)
		}
		w := persistWakeup(t, st, declarativeWakeup(ws))
		return a, st, ws, w
	}

	t.Run("stale updated_at", func(t *testing.T) {
		a, st, ws, w := newEnv(t)
		updated := w
		updated.UpdatedAt = w.UpdatedAt.Add(time.Second)
		if err := st.UpsertAgentWakeup(ctx, updated); err != nil {
			t.Fatalf("UpsertAgentWakeup: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, ws, w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("stale wakeup error = %v, want ErrWakeupDelegationDenied", err)
		}
	})

	t.Run("changed url", func(t *testing.T) {
		a, st, ws, w := newEnv(t)
		updated := w
		updated.Config = map[string]string{"url": "https://hooks.example.com/moved"}
		updated.UpdatedAt = w.UpdatedAt.Add(time.Second)
		if err := st.UpsertAgentWakeup(ctx, updated); err != nil {
			t.Fatalf("UpsertAgentWakeup: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, ws, w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("changed url error = %v, want ErrWakeupDelegationDenied", err)
		}
	})

	t.Run("deleted wakeup", func(t *testing.T) {
		a, st, ws, w := newEnv(t)
		if err := st.DeleteAgentWakeup(ctx, ws, w.ID); err != nil {
			t.Fatalf("DeleteAgentWakeup: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, ws, w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("deleted wakeup error = %v, want ErrWakeupDelegationDenied", err)
		}
	})

	t.Run("transient store error preserved", func(t *testing.T) {
		a, st, ws, w := newEnv(t)
		transient := errors.New("transient db failure")
		a.st = &mintErrorStore{SQLiteStore: st, err: transient}
		_, _, err := a.MintWakeupMCPToken(ctx, ws, w, time.Minute)
		if !errors.Is(err, transient) {
			t.Fatalf("transient error = %v, want %v", err, transient)
		}
		if errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("transient error was wrapped as delegation denial: %v", err)
		}
	})
}

func TestWakeupTokenAuthentication(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := "ws_wakeup"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Wakeup"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}

	raw, _, err := a.MintWakeupMCPToken(ctx, ws, persistWakeup(t, st, declarativeWakeup(ws)), 0)
	if err != nil {
		t.Fatalf("MintWakeupMCPToken: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	p, err := a.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("AuthenticateRequest: %v", err)
	}
	if p.Kind != PrincipalOAuth || p.WorkspaceID != ws || p.AllWorkspaces || p.UserID != "" {
		t.Errorf("unexpected principal: %+v", p)
	}
	if p.Role != models.SystemRoleViewer || p.Name != "wakeup-agent" {
		t.Errorf("unexpected role/name: %+v", p)
	}
	if !slices.Equal(p.Permissions, models.ReadOnlyPermissions()) {
		t.Errorf("permissions = %v, want read-only", p.Permissions)
	}
	for _, perm := range models.ReadOnlyPermissions() {
		if !p.HasPermission(perm) {
			t.Errorf("missing read permission %q", perm)
		}
	}
	for _, perm := range []string{
		models.PermHostsEnroll,
		models.PermHostsDelete,
		models.PermFindingsSuppress,
		models.PermAlertsWrite,
		models.PermMembersManage,
		models.PermWorkspaceManage,
		models.PermRolesManage,
	} {
		if p.HasPermission(perm) {
			t.Errorf("unexpected permission %q", perm)
		}
	}
	if p.HasScope(ScopeWrite) || p.HasScope(ScopeAdmin) {
		t.Errorf("unexpected scopes: %v", p.Scopes)
	}

	req = httptest.NewRequest("GET", "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	req.Header.Set("X-Workspace-ID", ws)
	if same, err := a.AuthenticateRequest(req); err != nil || same.WorkspaceID != ws {
		t.Fatalf("same-workspace request: principal=%+v err=%v", same, err)
	}

	req = httptest.NewRequest("GET", "/api/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	req.Header.Set("X-Workspace-ID", "ws_other")
	if _, err := a.AuthenticateRequest(req); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-workspace header error = %v, want ErrForbidden", err)
	}

	req = httptest.NewRequest("GET", "/api/v1/hosts?workspace=ws_other", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	if _, err := a.AuthenticateRequest(req); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-workspace query error = %v, want ErrForbidden", err)
	}

	tamperedNow := time.Now().UTC()
	tampered := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_wakeup_tampered",
		ClientID:    WakeupOAuthClientID,
		WorkspaceID: ws,
		Permissions: models.AllPermissions(),
		CreatedAt:   tamperedNow,
		ExpiresAt:   tamperedNow.Add(time.Minute),
	})
	scoped, err := a.VerifyOAuthToken(ctx, tampered)
	if err != nil {
		t.Fatalf("VerifyOAuthToken tampered row: %v", err)
	}
	if !slices.Equal(scoped.Permissions, models.ReadOnlyPermissions()) {
		t.Errorf("tampered permissions escaped read-only: %v", scoped.Permissions)
	}
	if scoped.HasPermission(models.PermHostsEnroll) || scoped.HasPermission(models.PermWorkspaceManage) {
		t.Errorf("tampered row granted write access: %v", scoped.Permissions)
	}

	for _, tc := range []struct {
		name string
		tok  models.OAuthToken
	}{
		{"non-wakeup client", models.OAuthToken{ID: "tok_rogue", ClientID: "rogue-client", WorkspaceID: ws, Permissions: models.ReadOnlyPermissions()}},
		{"wakeup without workspace", models.OAuthToken{ID: "tok_no_ws", ClientID: WakeupOAuthClientID, Permissions: models.ReadOnlyPermissions()}},
	} {
		badRaw := seedOAuthToken(t, a, st, tc.tok)
		if _, err := a.VerifyOAuthToken(ctx, badRaw); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s error = %v, want ErrInvalidToken", tc.name, err)
		}
	}

	stored, err := st.GetOAuthTokenByAccessHash(ctx, a.HashToken(raw))
	if err != nil {
		t.Fatalf("GetOAuthTokenByAccessHash: %v", err)
	}
	if stored.LastUsedAt == nil {
		t.Error("LastUsedAt was not touched")
	}
	if err := st.RevokeOAuthToken(ctx, stored.ID, time.Now().UTC()); err != nil {
		t.Fatalf("RevokeOAuthToken: %v", err)
	}
	if _, err := a.VerifyOAuthToken(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked wakeup token error = %v, want ErrInvalidToken", err)
	}

	expiringRaw, expiringAt, err := a.MintWakeupMCPToken(ctx, ws, persistWakeup(t, st, declarativeWakeup(ws)), 0)
	if err != nil {
		t.Fatalf("MintWakeupMCPToken: %v", err)
	}
	a.now = func() time.Time { return expiringAt.Add(time.Second) }
	if _, err := a.VerifyOAuthToken(ctx, expiringRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired wakeup token error = %v, want ErrInvalidToken", err)
	}
}

func TestWakeupTokenRejectsExcessiveLifetime(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := "ws_wakeup"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Wakeup"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}

	now := time.Now().UTC()
	raw := seedOAuthToken(t, a, st, models.OAuthToken{
		ID:          "tok_wakeup_tampered_ttl",
		ClientID:    WakeupOAuthClientID,
		WorkspaceID: ws,
		Permissions: models.ReadOnlyPermissions(),
		CreatedAt:   now,
		ExpiresAt:   now.Add(24 * time.Hour),
	})
	if _, err := a.VerifyOAuthToken(ctx, raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered lifetime error = %v, want ErrInvalidToken", err)
	}
}

func TestRevokeSessionToken(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	_, token, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := a.VerifySessionToken(ctx, token); err != nil {
		t.Fatalf("VerifySessionToken before revoke: %v", err)
	}
	if err := a.RevokeSessionToken(ctx, token); err != nil {
		t.Fatalf("RevokeSessionToken: %v", err)
	}
	if _, err := a.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifySessionToken after revoke error = %v, want ErrInvalidToken", err)
	}
	if err := a.RevokeSessionToken(ctx, "not-a-token"); err != nil {
		t.Fatalf("RevokeSessionToken invalid token: %v", err)
	}
}

func TestLegacySessionTokenWithoutSIDRejected(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	payload, err := json.Marshal(sessionPayload{
		UID:   user.ID,
		WID:   user.WorkspaceID,
		Email: user.Email,
		Role:  user.Role,
		Exp:   time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("marshal session payload: %v", err)
	}
	legacy := base64.RawURLEncoding.EncodeToString(payload) + "." + a.sign(payload)
	if _, err := a.VerifySessionToken(ctx, legacy); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("legacy sid-less token error = %v, want ErrInvalidToken", err)
	}
}

func TestChangeUserPasswordRevokesUserSessions(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_b", Name: "Beta"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, "ws_b"); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	mustSetupAdmin(t, a, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	mustSetupAdmin(t, a, "ws_b", "other@example.com", "supersecret")

	_, firstToken, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	if err != nil {
		t.Fatalf("Login first: %v", err)
	}
	_, secondToken, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret")
	if err != nil {
		t.Fatalf("Login second: %v", err)
	}
	_, otherToken, err := a.Login(ctx, "ws_b", "other@example.com", "supersecret")
	if err != nil {
		t.Fatalf("Login other: %v", err)
	}
	user, err := st.GetUserByEmail(ctx, models.DefaultWorkspaceID, "admin@example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if err := a.ChangeUserPassword(ctx, user.ID, "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password error = %v, want ErrWeakPassword", err)
	}
	if err := a.ChangeUserPassword(ctx, user.ID, "newpassword123"); err != nil {
		t.Fatalf("ChangeUserPassword: %v", err)
	}
	for _, token := range []string{firstToken, secondToken} {
		if _, err := a.VerifySessionToken(ctx, token); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("changed user's token error = %v, want ErrInvalidToken", err)
		}
	}
	if _, err := a.VerifySessionToken(ctx, otherToken); err != nil {
		t.Fatalf("other user's session should remain valid: %v", err)
	}
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("old password login error = %v, want ErrInvalidCreds", err)
	}
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "admin@example.com", "newpassword123"); err != nil {
		t.Fatalf("new password login: %v", err)
	}
}

func assertWakeupTokenReadOnly(t *testing.T, a *LocalAdminAuth, st *sqlite.SQLiteStore, ctx context.Context, workspaceID string, w models.AgentWakeup) {
	t.Helper()
	w = persistWakeup(t, st, w)
	raw, _, err := a.MintWakeupMCPToken(ctx, workspaceID, w, time.Minute)
	if err != nil {
		t.Fatalf("MintWakeupMCPToken(%s): %v", w.DelegatedByType, err)
	}
	if !strings.HasPrefix(raw, "vfo_") {
		t.Fatalf("token = %q, want vfo_ prefix", raw)
	}
	p, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if p.WorkspaceID != workspaceID || !slices.Equal(p.Permissions, models.ReadOnlyPermissions()) {
		t.Fatalf("unexpected wakeup principal: workspace=%q perms=%v", p.WorkspaceID, p.Permissions)
	}
}

func TestMintWakeupMCPTokenLiveReverification(t *testing.T) {
	ctx := context.Background()
	t.Run("authorized delegators", func(t *testing.T) {
		a, st, owner := setupMultiWorkspace(t)
		key, _, err := a.CreateAPIKey(ctx, "ws_a", "delegator", []string{ScopeRead, ScopeWrite}, nil)
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		readOnly := models.ReadOnlyPermissions()
		cases := []models.AgentWakeup{
			{WorkspaceID: "ws_a", IncludeMCPToken: true, DelegatedByType: models.WakeupDelegatorSession, DelegatedByUserID: owner.ID, DelegatedPerms: readOnly},
			{WorkspaceID: "ws_a", IncludeMCPToken: true, DelegatedByType: models.WakeupDelegatorOAuth, DelegatedByUserID: owner.ID, DelegatedPerms: readOnly},
			{WorkspaceID: "ws_a", IncludeMCPToken: true, DelegatedByType: models.WakeupDelegatorAPIKey, DelegatedByKeyID: key.ID, DelegatedByUserID: owner.ID, DelegatedPerms: readOnly},
			{WorkspaceID: "ws_a", IncludeMCPToken: true, DelegatedByType: models.WakeupDelegatorAPIKey, DelegatedByKeyID: key.ID, DelegatedPerms: readOnly},
			declarativeWakeup("ws_a"),
		}
		for i := range cases {
			assertWakeupTokenReadOnly(t, a, st, ctx, "ws_a", cases[i])
		}
	})

	t.Run("legacy provenance fails closed", func(t *testing.T) {
		a, st, _ := setupMultiWorkspace(t)
		w := models.AgentWakeup{WorkspaceID: "ws_a", IncludeMCPToken: true, DelegatedPerms: models.ReadOnlyPermissions()}
		w = persistWakeup(t, st, w)
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("legacy wakeup error = %v, want ErrWakeupDelegationDenied", err)
		}
	})

	t.Run("membership removal and role downgrade", func(t *testing.T) {
		a, st, _ := setupMultiWorkspace(t)
		user, err := a.CreateUserWithPassword(ctx, "ws_a", "member@example.com", "supersecret", models.SystemRoleAdmin)
		if err != nil {
			t.Fatalf("CreateUserWithPassword: %v", err)
		}
		adminRole, err := st.GetWorkspaceRoleByName(ctx, "ws_a", models.SystemRoleAdmin)
		if err != nil {
			t.Fatalf("GetWorkspaceRoleByName admin: %v", err)
		}
		if err := st.UpsertWorkspaceMember(ctx, "ws_a", user.ID, adminRole.ID); err != nil {
			t.Fatalf("UpsertWorkspaceMember admin: %v", err)
		}
		w := models.AgentWakeup{
			WorkspaceID:       "ws_a",
			IncludeMCPToken:   true,
			DelegatedByType:   models.WakeupDelegatorSession,
			DelegatedByUserID: user.ID,
			DelegatedPerms:    models.ReadOnlyPermissions(),
		}
		w = persistWakeup(t, st, w)
		assertWakeupTokenReadOnly(t, a, st, ctx, "ws_a", w)

		viewerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_a", models.SystemRoleViewer)
		if err != nil {
			t.Fatalf("GetWorkspaceRoleByName viewer: %v", err)
		}
		if err := st.UpsertWorkspaceMember(ctx, "ws_a", user.ID, viewerRole.ID); err != nil {
			t.Fatalf("UpsertWorkspaceMember viewer: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("viewer downgrade error = %v, want ErrWakeupDelegationDenied", err)
		}

		missingHostRead := make([]string, 0, len(models.ReadOnlyPermissions()))
		for _, perm := range models.ReadOnlyPermissions() {
			if perm != models.PermHostsRead {
				missingHostRead = append(missingHostRead, perm)
			}
		}
		missingHostRead = append(missingHostRead, models.PermAlertsWrite)
		customRole := models.WorkspaceRole{
			ID:          "rol_missing_host_read",
			WorkspaceID: "ws_a",
			Name:        "missing-host-read",
			Permissions: missingHostRead,
		}
		if err := st.CreateWorkspaceRole(ctx, customRole); err != nil {
			t.Fatalf("CreateWorkspaceRole: %v", err)
		}
		if err := st.UpsertWorkspaceMember(ctx, "ws_a", user.ID, customRole.ID); err != nil {
			t.Fatalf("UpsertWorkspaceMember custom: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("missing read perm error = %v, want ErrWakeupDelegationDenied", err)
		}

		if err := st.UpsertWorkspaceMember(ctx, "ws_a", user.ID, adminRole.ID); err != nil {
			t.Fatalf("restore admin role: %v", err)
		}
		assertWakeupTokenReadOnly(t, a, st, ctx, "ws_a", w)
		if err := st.DeleteWorkspaceMember(ctx, "ws_a", user.ID); err != nil {
			t.Fatalf("DeleteWorkspaceMember: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("membership removal error = %v, want ErrWakeupDelegationDenied", err)
		}
	})

	t.Run("API key deletion and expiry", func(t *testing.T) {
		a, st, _ := setupMultiWorkspace(t)
		key, _, err := a.CreateAPIKey(ctx, "ws_a", "delegator", []string{ScopeRead, ScopeWrite}, nil)
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		w := models.AgentWakeup{
			WorkspaceID:      "ws_a",
			IncludeMCPToken:  true,
			DelegatedByType:  models.WakeupDelegatorAPIKey,
			DelegatedByKeyID: key.ID,
			DelegatedPerms:   models.ReadOnlyPermissions(),
		}
		w = persistWakeup(t, st, w)
		assertWakeupTokenReadOnly(t, a, st, ctx, "ws_a", w)
		if err := st.DeleteAPIKey(ctx, "ws_a", key.ID); err != nil {
			t.Fatalf("DeleteAPIKey: %v", err)
		}
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("deleted key error = %v, want ErrWakeupDelegationDenied", err)
		}

		now := time.Now().UTC()
		keyExpiry := now.Add(time.Hour)
		expiring, _, err := a.CreateAPIKey(ctx, "ws_a", "expiring", []string{ScopeRead, ScopeWrite}, &keyExpiry)
		if err != nil {
			t.Fatalf("CreateAPIKey expiring: %v", err)
		}
		w.DelegatedByKeyID = expiring.ID
		w = persistWakeup(t, st, w)
		assertWakeupTokenReadOnly(t, a, st, ctx, "ws_a", w)
		originalNow := a.now
		a.now = func() time.Time { return now.Add(48 * time.Hour) }
		defer func() { a.now = originalNow }()
		if _, _, err := a.MintWakeupMCPToken(ctx, "ws_a", w, time.Minute); !errors.Is(err, ErrWakeupDelegationDenied) {
			t.Fatalf("expired key error = %v, want ErrWakeupDelegationDenied", err)
		}
	})
}

func TestApplyWakeupDelegation(t *testing.T) {
	readOnly := models.ReadOnlyPermissions()
	admin := &Principal{Kind: PrincipalUser, ID: "usr_1", WorkspaceID: "ws_a", Permissions: append([]string{models.PermAlertsWrite}, readOnly...)}
	w := models.AgentWakeup{IncludeMCPToken: true}
	if err := ApplyWakeupDelegation(&w, admin); err != nil {
		t.Fatalf("ApplyWakeupDelegation: %v", err)
	}
	if w.DelegatedByType != models.WakeupDelegatorSession || w.DelegatedByUserID != "usr_1" || w.DelegatedByKeyID != "" || !slices.Equal(w.DelegatedPerms, readOnly) {
		t.Fatalf("unexpected delegation: %+v", w)
	}
	if err := ApplyWakeupDelegation(&w, &Principal{Kind: PrincipalAPIKey, ID: "key_1", UserID: "usr_1", Permissions: admin.Permissions}); err != nil {
		t.Fatalf("ApplyWakeupDelegation api key: %v", err)
	}
	if w.DelegatedByType != models.WakeupDelegatorAPIKey || w.DelegatedByKeyID != "key_1" || w.DelegatedByUserID != "usr_1" {
		t.Fatalf("unexpected api key delegation: %+v", w)
	}
	viewer := &Principal{Kind: PrincipalUser, ID: "usr_1", Permissions: readOnly}
	if err := ApplyWakeupDelegation(&w, viewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer delegation error = %v, want ErrForbidden", err)
	}
	disabled := models.AgentWakeup{IncludeMCPToken: false}
	if err := ApplyWakeupDelegation(&disabled, nil); err != nil || disabled.DelegatedPerms != nil || disabled.DelegatedByType != "" {
		t.Fatalf("disabled delegation: err=%v wakeup=%+v", err, disabled)
	}
	if err := ApplyWakeupDelegation(nil, admin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("nil wakeup error = %v, want ErrForbidden", err)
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

func fillArgonSlots(t *testing.T) {
	t.Helper()
	for i := 0; i < cap(argonSem); i++ {
		argonSem <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < cap(argonSem); i++ {
			<-argonSem
		}
	})
}

func TestCanceledContextDoesNotWaitForArgonSlot(t *testing.T) {
	a, _ := newTestAuth(t)
	fillArgonSlots(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "missing@example.com", "supersecret"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Login error = %v, want context.Canceled", err)
	}
	if _, err := a.AuthenticateCredentials(ctx, "missing@example.com", "supersecret"); !errors.Is(err, context.Canceled) {
		t.Fatalf("AuthenticateCredentials error = %v, want context.Canceled", err)
	}
	if _, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "new@example.com", "supersecret", models.SystemRoleViewer); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateUserWithPassword error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled requests took %s, want to return immediately", elapsed)
	}
}

func TestSaturatedArgonSlotsReturnBusy(t *testing.T) {
	a, _ := newTestAuth(t)
	fillArgonSlots(t)

	prev := argonSlotWait
	argonSlotWait = 20 * time.Millisecond
	t.Cleanup(func() { argonSlotWait = prev })

	if _, _, err := a.Login(context.Background(), models.DefaultWorkspaceID, "missing@example.com", "supersecret"); !errors.Is(err, ErrAuthBusy) {
		t.Fatalf("Login error = %v, want ErrAuthBusy", err)
	}
	if _, err := a.AuthenticateCredentials(context.Background(), "missing@example.com", "supersecret"); !errors.Is(err, ErrAuthBusy) {
		t.Fatalf("AuthenticateCredentials error = %v, want ErrAuthBusy", err)
	}
}

func TestSealValueRoundTripAndTamper(t *testing.T) {
	a, _ := newTestAuth(t)
	plaintext := []byte("oauth-state-and-pkce-verifier")

	sealed, err := a.SealOIDCTx(plaintext)
	if err != nil {
		t.Fatalf("SealOIDCTx: %v", err)
	}
	opened, err := a.OpenOIDCTx(sealed)
	if err != nil {
		t.Fatalf("OpenOIDCTx: %v", err)
	}
	if string(opened) != string(plaintext) {
		t.Fatalf("opened = %q, want %q", opened, plaintext)
	}

	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		t.Fatalf("decode sealed: %v", err)
	}
	raw[len(raw)-1] ^= 0x01
	tampered := base64.RawURLEncoding.EncodeToString(raw)
	if _, err := a.OpenOIDCTx(tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered value error = %v, want ErrInvalidToken", err)
	}

	other := NewLocalAdminAuth(newTestStore(t), "different-secret", false)
	if _, err := other.OpenOIDCTx(sealed); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong secret error = %v, want ErrInvalidToken", err)
	}

	for _, bad := range []string{
		"",
		"not-base64!",
		base64.RawURLEncoding.EncodeToString(make([]byte, 8)),
	} {
		if _, err := a.OpenOIDCTx(bad); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("invalid sealed value %q error = %v, want ErrInvalidToken", bad, err)
		}
	}
}

func TestVerifyPasswordRejectsEmptyHash(t *testing.T) {
	if VerifyPassword("", "") {
		t.Fatal("empty hash verified an empty password")
	}
	if VerifyPassword("", "anything") {
		t.Fatal("empty hash verified a password")
	}
}

func TestLoginOrProvisionOIDCJITProvisioning(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		role string
		want string
	}{
		{"admin", models.SystemRoleAdmin},
		{"Operator", models.SystemRoleMember},
		{" viewer ", models.SystemRoleViewer},
	}
	for _, tc := range cases {
		t.Run(strings.TrimSpace(tc.role), func(t *testing.T) {
			a, st := newTestAuth(t)
			claims := OIDCClaims{
				Issuer:        " https://idp.example.com/ ",
				Subject:       " sub-1 ",
				Email:         " Alice@Example.com ",
				EmailVerified: true,
			}
			user, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, "", claims, tc.role, true)
			if err != nil {
				t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
			}
			if !provisioned {
				t.Fatal("expected JIT provisioning")
			}
			if user.WorkspaceID != models.DefaultWorkspaceID {
				t.Errorf("workspace = %q, want default", user.WorkspaceID)
			}
			if user.Email != "alice@example.com" || user.PasswordHash != "" {
				t.Errorf("unexpected user: email=%q hash=%q", user.Email, user.PasswordHash)
			}
			if user.AuthProvider != "oidc" || user.OIDCIssuer != "https://idp.example.com" || user.OIDCSubject != "sub-1" {
				t.Errorf("unexpected OIDC identity: %+v", user)
			}
			member, err := st.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID)
			if err != nil {
				t.Fatalf("GetWorkspaceMember: %v", err)
			}
			if member.RoleName != tc.want {
				t.Errorf("role = %q, want %q", member.RoleName, tc.want)
			}
			principal, err := a.VerifySessionToken(ctx, token)
			if err != nil {
				t.Fatalf("VerifySessionToken: %v", err)
			}
			if principal.UserID != user.ID || principal.Role != tc.want {
				t.Errorf("unexpected principal: %+v", principal)
			}

			for _, password := range []string{"", "hunter2"} {
				if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, user.Email, password); !errors.Is(err, ErrInvalidCreds) {
					t.Errorf("Login(%q) error = %v, want ErrInvalidCreds", password, err)
				}
				if _, err := a.AuthenticateCredentials(ctx, user.Email, password); !errors.Is(err, ErrInvalidCreds) {
					t.Errorf("AuthenticateCredentials(%q) error = %v, want ErrInvalidCreds", password, err)
				}
			}
		})
	}
}

func TestLoginOrProvisionOIDCValidation(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	valid := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-1", Email: "a@example.com", EmailVerified: true}

	if _, _, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, OIDCClaims{Subject: "sub-1", Email: "a@example.com"}, "viewer", true); !errors.Is(err, ErrOIDCInvalidToken) {
		t.Errorf("missing issuer error = %v, want ErrOIDCInvalidToken", err)
	}
	if _, _, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, OIDCClaims{Issuer: "https://idp.example.com", Email: "a@example.com"}, "viewer", true); !errors.Is(err, ErrOIDCInvalidToken) {
		t.Errorf("missing subject error = %v, want ErrOIDCInvalidToken", err)
	}
	if _, _, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-1", Email: "not-an-email"}, "viewer", true); !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("invalid email error = %v, want ErrInvalidEmail", err)
	}
	if _, _, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, valid, "viewer", false); !errors.Is(err, ErrOIDCUserNotProvisioned) {
		t.Errorf("auto-provision disabled error = %v, want ErrOIDCUserNotProvisioned", err)
	}
}

func TestLoginOrProvisionOIDCReusesIdentity(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	claims := OIDCClaims{Issuer: "https://idp.example.com/", Subject: "sub-1", Email: "first@example.com", EmailVerified: true}
	user, _, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "admin", true)
	if err != nil || !provisioned {
		t.Fatalf("initial login: provisioned=%v err=%v", provisioned, err)
	}

	changed := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-1", Email: "changed@example.com", EmailVerified: false}
	again, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, changed, "viewer", false)
	if err != nil {
		t.Fatalf("repeat login: %v", err)
	}
	if provisioned {
		t.Fatal("repeat login provisioned a new user")
	}
	if again.ID != user.ID || token == "" {
		t.Fatalf("identity not reused: got %q want %q", again.ID, user.ID)
	}
	stored, err := st.GetUserByIDGlobal(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByIDGlobal: %v", err)
	}
	if stored.Email != "first@example.com" {
		t.Errorf("stored email = %q, want original", stored.Email)
	}
}

func TestLoginOrProvisionOIDCLinksVerifiedEmail(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	local, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "local@example.com", "supersecret", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, local.ID, viewerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-link", Email: " LOCAL@example.com ", EmailVerified: true}
	user, _, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "admin", true)
	if err != nil {
		t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
	}
	if provisioned || user.ID != local.ID {
		t.Fatalf("expected link to existing user, provisioned=%v id=%q want %q", provisioned, user.ID, local.ID)
	}
	if user.PasswordHash != local.PasswordHash || user.PasswordHash == "" {
		t.Error("password hash was clobbered while linking")
	}
	if _, _, err := a.Login(ctx, models.DefaultWorkspaceID, "local@example.com", "supersecret"); err != nil {
		t.Fatalf("password login after linking: %v", err)
	}
	stored, err := st.GetUserByIDGlobal(ctx, local.ID)
	if err != nil {
		t.Fatalf("GetUserByIDGlobal: %v", err)
	}
	if stored.OIDCIssuer != "https://idp.example.com" || stored.OIDCSubject != "sub-link" {
		t.Errorf("identity not linked: %+v", stored)
	}
	member, err := st.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, local.ID)
	if err != nil {
		t.Fatalf("GetWorkspaceMember: %v", err)
	}
	if member.RoleName != models.SystemRoleAdmin {
		t.Errorf("role = %q, want admin", member.RoleName)
	}
}

func TestLoginOrProvisionOIDCUnverifiedEmailDoesNotLink(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	const otherWS = "ws_oidc_unverified"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: otherWS, Name: "Other"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	local, err := a.CreateUserWithPassword(ctx, otherWS, "shared@example.com", "supersecret", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-unverified", Email: "shared@example.com", EmailVerified: false}
	user, _, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "viewer", true)
	if err != nil {
		t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
	}
	if !provisioned || user.ID == local.ID {
		t.Fatalf("expected a separate provisioned user, provisioned=%v id=%q", provisioned, user.ID)
	}
	stored, err := st.GetUserByIDGlobal(ctx, local.ID)
	if err != nil {
		t.Fatalf("GetUserByIDGlobal: %v", err)
	}
	if stored.OIDCSubject != "" || stored.OIDCIssuer != "" {
		t.Errorf("unverified email was linked: %+v", stored)
	}
	if stored.PasswordHash != local.PasswordHash {
		t.Error("local password hash changed")
	}
}

func TestLoginOrProvisionOIDCIdentityConflict(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	local, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "linked@example.com", "supersecret", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	if err := a.st.LinkUserOIDCIdentity(ctx, local.ID, "https://idp.example.com", "sub-1"); err != nil {
		t.Fatalf("LinkUserOIDCIdentity: %v", err)
	}

	for _, claims := range []OIDCClaims{
		{Issuer: "https://idp.example.com", Subject: "sub-2", Email: "linked@example.com", EmailVerified: true},
		{Issuer: "https://other-idp.example.com", Subject: "sub-1", Email: "linked@example.com", EmailVerified: true},
	} {
		if _, _, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "viewer", true); !errors.Is(err, ErrOIDCIdentityConflict) {
			t.Errorf("conflicting identity error = %v, want ErrOIDCIdentityConflict", err)
		}
	}
}

func TestLoginOrProvisionOIDCPreservesLastOwner(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	owner, err := a.CreateUserWithPassword(ctx, models.DefaultWorkspaceID, "owner@example.com", "supersecret", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("CreateUserWithPassword: %v", err)
	}
	ownerRole, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, owner.ID, ownerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-owner", Email: "owner@example.com", EmailVerified: true}
	user, token, _, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "viewer", true)
	if err != nil {
		t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
	}
	if user.ID != owner.ID {
		t.Fatalf("user = %q, want existing owner %q", user.ID, owner.ID)
	}
	member, err := st.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, owner.ID)
	if err != nil {
		t.Fatalf("GetWorkspaceMember: %v", err)
	}
	if member.RoleName != models.SystemRoleOwner {
		t.Errorf("role = %q, want owner preserved", member.RoleName)
	}
	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.Role != models.SystemRoleOwner {
		t.Errorf("session role = %q, want owner", principal.Role)
	}
}

func TestLoginOrProvisionOIDCCustomRoleCannotHijackMember(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	if err := st.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		WorkspaceID: models.DefaultWorkspaceID,
		Name:        "operator",
		Permissions: []string{models.PermWorkspaceManage, models.PermRolesManage},
	}); err != nil {
		t.Fatalf("create custom operator role: %v", err)
	}

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-operator", Email: "operator@example.com", EmailVerified: true}
	user, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "operator", true)
	if err != nil {
		t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
	}
	if !provisioned || user.Role != models.SystemRoleMember {
		t.Fatalf("provisioned user = %+v, provisioned=%v", user, provisioned)
	}
	member, err := st.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, user.ID)
	if err != nil {
		t.Fatalf("GetWorkspaceMember: %v", err)
	}
	if member.RoleName != models.SystemRoleMember {
		t.Fatalf("role = %q, want built-in member", member.RoleName)
	}
	for _, perm := range member.Permissions {
		if perm == models.PermWorkspaceManage || perm == models.PermRolesManage {
			t.Fatalf("custom operator role hijacked permissions: %v", member.Permissions)
		}
	}
	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.Role != models.SystemRoleMember {
		t.Fatalf("session role = %q, want member", principal.Role)
	}
}

func TestLoginOrProvisionOIDCRejectsUnknownRole(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-role", Email: "role@example.com", EmailVerified: true}

	for _, role := range []string{"", "   ", "root", "owner", "superuser"} {
		user, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, role, true)
		if !errors.Is(err, ErrOIDCRoleDenied) {
			t.Fatalf("role %q error = %v, want ErrOIDCRoleDenied", role, err)
		}
		if user != nil || token != "" || provisioned {
			t.Fatalf("role %q minted a session: user=%v token=%q provisioned=%v", role, user, token, provisioned)
		}
	}
	if _, err := st.GetUserByOIDCIdentity(ctx, "https://idp.example.com", "sub-role"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("denied role created a user: %v", err)
	}
}

type reconcileErrorStore struct {
	*sqlite.SQLiteStore
}

func (r *reconcileErrorStore) ReconcileOIDCUser(context.Context, store.OIDCReconcileParams) (*store.OIDCReconcileResult, error) {
	return nil, errors.New("reconcile failed")
}

func TestLoginOrProvisionOIDCStoreErrorFailsClosed(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	a := NewLocalAdminAuth(&reconcileErrorStore{SQLiteStore: st}, "test-session-secret-16b", false)

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-store-error", Email: "error@example.com", EmailVerified: true}
	user, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "viewer", true)
	if err == nil || !strings.Contains(err.Error(), "reconcile failed") {
		t.Fatalf("store error = %v, want reconcile failure", err)
	}
	if user != nil || token != "" || provisioned {
		t.Fatalf("store error minted a session: user=%v token=%q provisioned=%v", user, token, provisioned)
	}
	if _, err := st.GetUserByOIDCIdentity(ctx, "https://idp.example.com", "sub-store-error"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("store error left a provisioned user: %v", err)
	}
}

func TestLoginOrProvisionOIDCOwnerNotDowngraded(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	owner := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "owner@example.com", "supersecret")

	claims := OIDCClaims{Issuer: "https://idp.example.com", Subject: "sub-owner", Email: "owner@example.com", EmailVerified: true}
	user, token, provisioned, err := a.LoginOrProvisionOIDCUser(ctx, models.DefaultWorkspaceID, claims, "viewer", true)
	if err != nil {
		t.Fatalf("LoginOrProvisionOIDCUser: %v", err)
	}
	if provisioned || user.ID != owner.ID {
		t.Fatalf("user = %+v, want linked owner %q", user, owner.ID)
	}
	member, err := st.GetWorkspaceMember(ctx, models.DefaultWorkspaceID, owner.ID)
	if err != nil || member.RoleName != models.SystemRoleOwner {
		t.Fatalf("owner membership = %+v, %v", member, err)
	}
	principal, err := a.VerifySessionToken(ctx, token)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if principal.Role != models.SystemRoleOwner {
		t.Fatalf("session role = %q, want owner", principal.Role)
	}
}

func TestResolvePrincipalWorkspaceEmptyEffectivePermissionsNoLeak(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "multi@example.com", "supersecret")
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "ws_empty_eff", Name: "EmptyEff"}); err != nil {
		t.Fatalf("ensure ws: %v", err)
	}
	viewer, err := st.GetWorkspaceRoleByName(ctx, "ws_empty_eff", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("get viewer role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_empty_eff", user.ID, viewer.ID); err != nil {
		t.Fatalf("upsert member: %v", err)
	}
	base := &Principal{
		Kind:             PrincipalOAuth,
		ID:               "tok_1",
		UserID:           user.ID,
		WorkspaceID:      models.DefaultWorkspaceID,
		AllWorkspaces:    true,
		Scopes:           []string{ScopeAdmin},
		Permissions:      []string{models.PermHostsDelete},
		TokenPermissions: []string{models.PermHostsDelete},
	}
	base.IndexPermissions()
	resolved, err := a.ResolvePrincipalWorkspace(ctx, base, "ws_empty_eff")
	if err != nil {
		t.Fatalf("ResolvePrincipalWorkspace: %v", err)
	}
	if len(resolved.Permissions) != 0 || len(resolved.Scopes) != 0 {
		t.Fatalf("resolved perms=%v scopes=%v, want empty", resolved.Permissions, resolved.Scopes)
	}
	if resolved.HasPermission(models.PermHostsRead) || resolved.HasPermission(models.PermHostsDelete) {
		t.Fatalf("empty effective permissions leaked prior workspace permissions")
	}
}

func TestVerifyAPIKeyTouchDebounceAndCachedAEAD(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }

	created, raw, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "ci", []string{ScopeRead}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := a.VerifyAPIKey(ctx, raw); err != nil {
		t.Fatalf("first VerifyAPIKey: %v", err)
	}
	k1, err := st.GetAPIKeyByHash(ctx, created.KeyHash)
	if err != nil || k1.LastUsedAt == nil || !k1.LastUsedAt.Equal(now) {
		t.Fatalf("first LastUsedAt = %v, want %v (err=%v)", k1, now, err)
	}

	now = now.Add(2 * time.Minute)
	if _, err := a.VerifyAPIKey(ctx, raw); err != nil {
		t.Fatalf("second VerifyAPIKey: %v", err)
	}
	k2, err := st.GetAPIKeyByHash(ctx, created.KeyHash)
	if err != nil || k2.LastUsedAt == nil || !k2.LastUsedAt.Equal(k1.LastUsedAt.UTC()) {
		t.Fatalf("debounced LastUsedAt changed to %v, want %v", k2.LastUsedAt, k1.LastUsedAt)
	}

	now = now.Add(3 * time.Minute)
	if _, err := a.VerifyAPIKey(ctx, raw); err != nil {
		t.Fatalf("third VerifyAPIKey: %v", err)
	}
	k3, err := st.GetAPIKeyByHash(ctx, created.KeyHash)
	if err != nil || k3.LastUsedAt == nil || !k3.LastUsedAt.Equal(now) {
		t.Fatalf("post-window LastUsedAt = %v, want %v", k3.LastUsedAt, now)
	}

	sealed, err := a.SealEventCursor([]byte("secret-payload"))
	if err != nil {
		t.Fatalf("SealEventCursor: %v", err)
	}
	opened, err := a.OpenEventCursor(sealed)
	if err != nil || string(opened) != "secret-payload" {
		t.Fatalf("OpenEventCursor = %q, %v", opened, err)
	}
}

func TestPrincipalExpiresAt(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }

	user := mustSetupAdmin(t, a, models.DefaultWorkspaceID, "exp@example.com", "supersecret")
	sessionToken, err := a.CreateSessionToken(*user)
	if err != nil {
		t.Fatalf("CreateSessionToken: %v", err)
	}
	session, err := a.VerifySessionToken(ctx, sessionToken)
	if err != nil {
		t.Fatalf("VerifySessionToken: %v", err)
	}
	if session.ExpiresAt == nil || !session.ExpiresAt.Equal(now.Add(sessionTTL)) || session.ExpiresAt.Location() != time.UTC {
		t.Fatalf("session ExpiresAt = %v, want %v UTC", session.ExpiresAt, now.Add(sessionTTL))
	}

	expiresAt := now.Add(time.Hour).In(time.FixedZone("PST", -8*3600))
	_, expiringRaw, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "expiring", []string{ScopeRead}, &expiresAt)
	if err != nil {
		t.Fatalf("CreateAPIKey expiring: %v", err)
	}
	expiringPrincipal, err := a.VerifyAPIKey(ctx, expiringRaw)
	if err != nil {
		t.Fatalf("VerifyAPIKey expiring: %v", err)
	}
	if expiringPrincipal.ExpiresAt == nil || !expiringPrincipal.ExpiresAt.Equal(expiresAt) || expiringPrincipal.ExpiresAt.Location() != time.UTC {
		t.Fatalf("expiring API key ExpiresAt = %v, want %v UTC", expiringPrincipal.ExpiresAt, expiresAt)
	}
	a.now = func() time.Time { return expiresAt.UTC() }
	if _, err := a.VerifyAPIKey(ctx, expiringRaw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("API key at exact expiry error = %v, want ErrInvalidToken", err)
	}
	a.now = func() time.Time { return now }

	_, permanentRaw, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "permanent", []string{ScopeRead}, nil)
	if err != nil {
		t.Fatalf("CreateAPIKey permanent: %v", err)
	}
	permanentPrincipal, err := a.VerifyAPIKey(ctx, permanentRaw)
	if err != nil {
		t.Fatalf("VerifyAPIKey permanent: %v", err)
	}
	if permanentPrincipal.ExpiresAt != nil {
		t.Fatalf("non-expiring API key ExpiresAt = %v, want nil", permanentPrincipal.ExpiresAt)
	}

	a2, st2, user2 := setupMultiWorkspace(t)
	now2 := time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC)
	a2.now = func() time.Time { return now2 }

	wakeupExp := now2.Add(time.Minute)
	wakeupRaw := seedOAuthToken(t, a2, st2, models.OAuthToken{
		ID:          "tok_exp_wakeup",
		ClientID:    WakeupOAuthClientID,
		WorkspaceID: "ws_a",
		Permissions: models.ReadOnlyPermissions(),
		CreatedAt:   now2,
		ExpiresAt:   wakeupExp,
	})
	wakeupPrincipal, err := a2.VerifyOAuthToken(ctx, wakeupRaw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken wakeup: %v", err)
	}
	if wakeupPrincipal.ExpiresAt == nil || !wakeupPrincipal.ExpiresAt.Equal(wakeupExp) || wakeupPrincipal.ExpiresAt.Location() != time.UTC {
		t.Fatalf("wakeup ExpiresAt = %v, want %v UTC", wakeupPrincipal.ExpiresAt, wakeupExp)
	}

	pinnedExp := now2.Add(30 * time.Minute)
	pinnedRaw := seedOAuthToken(t, a2, st2, models.OAuthToken{
		ID:          "tok_exp_pinned",
		UserID:      user2.ID,
		WorkspaceID: "ws_a",
		Permissions: []string{models.PermHostsRead},
		ExpiresAt:   pinnedExp,
	})
	pinnedPrincipal, err := a2.VerifyOAuthToken(ctx, pinnedRaw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken pinned: %v", err)
	}
	if pinnedPrincipal.ExpiresAt == nil || !pinnedPrincipal.ExpiresAt.Equal(pinnedExp) || pinnedPrincipal.ExpiresAt.Location() != time.UTC {
		t.Fatalf("pinned OAuth ExpiresAt = %v, want %v UTC", pinnedPrincipal.ExpiresAt, pinnedExp)
	}

	multiExp := now2.Add(45 * time.Minute)
	multiRaw := seedOAuthToken(t, a2, st2, models.OAuthToken{
		ID:          "tok_exp_multi",
		UserID:      user2.ID,
		Permissions: []string{models.PermHostsRead},
		ExpiresAt:   multiExp,
	})
	multiPrincipal, err := a2.VerifyOAuthToken(ctx, multiRaw)
	if err != nil {
		t.Fatalf("VerifyOAuthToken multi: %v", err)
	}
	if multiPrincipal.ExpiresAt == nil || !multiPrincipal.ExpiresAt.Equal(multiExp) || multiPrincipal.ExpiresAt.Location() != time.UTC {
		t.Fatalf("multi OAuth ExpiresAt = %v, want %v UTC", multiPrincipal.ExpiresAt, multiExp)
	}
	resolved, err := a2.ResolvePrincipalWorkspace(ctx, multiPrincipal, "ws_b")
	if err != nil {
		t.Fatalf("ResolvePrincipalWorkspace: %v", err)
	}
	if resolved.ExpiresAt == nil || !resolved.ExpiresAt.Equal(multiExp) {
		t.Fatalf("resolved ExpiresAt = %v, want %v", resolved.ExpiresAt, multiExp)
	}

	for label, principal := range map[string]*Principal{
		"session":   session,
		"api_key":   expiringPrincipal,
		"permanent": permanentPrincipal,
		"wakeup":    wakeupPrincipal,
		"pinned":    pinnedPrincipal,
		"multi":     multiPrincipal,
		"resolved":  resolved,
	} {
		raw, err := json.Marshal(principal)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", label, err)
		}
		if strings.Contains(string(raw), "expires_at") || strings.Contains(string(raw), "ExpiresAt") {
			t.Fatalf("%s JSON leaked expiry: %s", label, raw)
		}
	}
}
