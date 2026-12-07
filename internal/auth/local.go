package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	sessionTTL   = 7 * 24 * time.Hour
	agentScope   = "ingest"
	apiKeyPrefix = "vfk"
)

var (
	ErrInvalidName  = errors.New("name is required")
	ErrInvalidEmail = errors.New("valid email is required")
	ErrWeakPassword = errors.New("password must be at least 8 characters")
	ErrInvalidScope = errors.New("invalid scope")
)

var dummyPasswordHash = func() []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("vulnfrog-dummy-password"), bcrypt.DefaultCost)
	if err != nil {
		panic("auth: unable to generate dummy password hash: " + err.Error())
	}
	return hash
}()

type LocalAdminAuth struct {
	st           store.Store
	secret       []byte
	cookieSecure bool
	now          func() time.Time
}

var _ Authenticator = (*LocalAdminAuth)(nil)

func NewLocalAdminAuth(st store.Store, sessionSecret string, cookieSecure bool) *LocalAdminAuth {
	secret := []byte(sessionSecret)
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			panic("auth: unable to generate session secret: " + err.Error())
		}
	}
	return &LocalAdminAuth{
		st:           st,
		secret:       secret,
		cookieSecure: cookieSecure,
		now:          time.Now,
	}
}

func (a *LocalAdminAuth) NeedsSetup(ctx context.Context, workspaceID string) (bool, error) {
	count, err := a.st.CountUsers(ctx, workspaceID)
	if err != nil {
		return false, err
	}
	return count == 0, nil
}

func (a *LocalAdminAuth) SetupAdmin(ctx context.Context, workspaceID, email, password string) (*models.User, error) {
	email = normalizeEmail(email)
	if !strings.Contains(email, "@") {
		return nil, ErrInvalidEmail
	}
	if len(password) < 8 {
		return nil, ErrWeakPassword
	}
	count, err := a.st.CountUsers(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, ErrAlreadySetup
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	user := models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        email,
		PasswordHash: string(hash),
		Role:         "admin",
		CreatedAt:    a.now().UTC(),
	}
	if err := a.st.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	return &user, nil
}

func (a *LocalAdminAuth) Login(ctx context.Context, workspaceID, email, password string) (*models.User, string, error) {
	email = normalizeEmail(email)
	user, err := a.st.GetUserByEmail(ctx, workspaceID, email)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(password))
		return nil, "", ErrInvalidCreds
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		return nil, "", ErrInvalidCreds
	}
	token, err := a.CreateSessionToken(*user)
	if err != nil {
		return nil, "", err
	}
	return user, token, nil
}

type sessionPayload struct {
	UID   string `json:"uid"`
	WID   string `json:"wid"`
	Email string `json:"email"`
	Role  string `json:"role"`
	Exp   int64  `json:"exp"`
}

func (a *LocalAdminAuth) CreateSessionToken(user models.User) (string, error) {
	payload, err := json.Marshal(sessionPayload{
		UID:   user.ID,
		WID:   user.WorkspaceID,
		Email: user.Email,
		Role:  user.Role,
		Exp:   a.now().Add(sessionTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + a.sign(payload), nil
}

func (a *LocalAdminAuth) VerifySessionToken(ctx context.Context, token string) (*Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, ErrInvalidToken
	}
	var p sessionPayload
	if err := json.Unmarshal(payload, &p); err != nil || p.UID == "" || p.WID == "" {
		return nil, ErrInvalidToken
	}
	if !a.now().Before(time.Unix(p.Exp, 0)) {
		return nil, ErrInvalidToken
	}
	user, err := a.st.GetUserByID(ctx, p.WID, p.UID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	return &Principal{
		Kind:        PrincipalUser,
		ID:          user.ID,
		WorkspaceID: user.WorkspaceID,
		Email:       user.Email,
		Scopes:      scopesForRole(user.Role),
	}, nil
}

func scopesForRole(role string) []string {
	switch role {
	case "admin":
		return []string{ScopeRead, ScopeWrite, ScopeAdmin}
	case "editor", "write":
		return []string{ScopeRead, ScopeWrite}
	default:
		return []string{ScopeRead}
	}
}

func (a *LocalAdminAuth) sign(payload []byte) string {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *LocalAdminAuth) SetSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(sessionTTL / time.Second),
		HttpOnly: true,
		Secure:   a.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  a.now().Add(sessionTTL),
	})
}

func (a *LocalAdminAuth) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.cookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
	})
}

func (a *LocalAdminAuth) HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (a *LocalAdminAuth) GenerateToken(prefix string) (string, string, string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", err
	}
	raw := prefix + "_" + base64.RawURLEncoding.EncodeToString(buf)
	shortPrefix := raw
	if len(shortPrefix) > 12 {
		shortPrefix = shortPrefix[:12]
	}
	return raw, a.HashToken(raw), shortPrefix, nil
}

func (a *LocalAdminAuth) CreateAPIKey(ctx context.Context, workspaceID, name string, scopes []string, expiresAt *time.Time) (*models.APIKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", ErrInvalidName
	}
	if len(scopes) == 0 {
		scopes = []string{ScopeRead}
	}
	for _, s := range scopes {
		if !validScope(s) {
			return nil, "", fmt.Errorf("%w: %q", ErrInvalidScope, s)
		}
	}
	raw, hash, shortPrefix, err := a.GenerateToken(apiKeyPrefix)
	if err != nil {
		return nil, "", err
	}
	key := models.APIKey{
		ID:          id.New("key"),
		WorkspaceID: workspaceID,
		Name:        name,
		KeyHash:     hash,
		KeyPrefix:   shortPrefix,
		Scopes:      append([]string(nil), scopes...),
		ExpiresAt:   expiresAt,
		CreatedAt:   a.now().UTC(),
	}
	if err := a.st.CreateAPIKey(ctx, key); err != nil {
		return nil, "", err
	}
	return &key, raw, nil
}

func (a *LocalAdminAuth) VerifyAPIKey(ctx context.Context, rawKey string) (*Principal, error) {
	key, err := a.st.GetAPIKeyByHash(ctx, a.HashToken(rawKey))
	if err != nil {
		return nil, ErrInvalidToken
	}
	if key.ExpiresAt != nil && a.now().After(*key.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	_ = a.st.TouchAPIKey(ctx, key.WorkspaceID, key.ID, a.now().UTC())
	return &Principal{
		Kind:        PrincipalAPIKey,
		ID:          key.ID,
		WorkspaceID: key.WorkspaceID,
		Name:        key.Name,
		Scopes:      key.Scopes,
	}, nil
}

func (a *LocalAdminAuth) VerifyAgentToken(ctx context.Context, rawToken string) (*Principal, error) {
	host, err := a.st.GetHostByAgentTokenHash(ctx, a.HashToken(rawToken))
	if err != nil {
		return nil, ErrInvalidToken
	}
	return &Principal{
		Kind:        PrincipalAgent,
		ID:          host.ID,
		WorkspaceID: host.WorkspaceID,
		HostID:      host.ID,
		Name:        host.Hostname,
		Scopes:      []string{agentScope},
	}, nil
}

func (a *LocalAdminAuth) AuthenticateAgentRequest(r *http.Request) (*Principal, error) {
	raw, ok := bearerToken(r)
	if !ok {
		return nil, ErrUnauthorized
	}
	return a.VerifyAgentToken(r.Context(), raw)
}

func (a *LocalAdminAuth) AuthenticateRequest(r *http.Request) (*Principal, error) {
	if raw, ok := bearerToken(r); ok {
		return a.VerifyAPIKey(r.Context(), raw)
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return a.VerifySessionToken(r.Context(), c.Value)
	}
	return nil, ErrUnauthorized
}

func normalizeEmail(email string) string {
	return strings.TrimSpace(strings.ToLower(email))
}

func validScope(scope string) bool {
	switch scope {
	case ScopeRead, ScopeWrite, ScopeAdmin:
		return true
	default:
		return false
	}
}

func bearerToken(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}
