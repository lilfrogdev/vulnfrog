package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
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

const (
	WakeupOAuthClientID   = "vulnfrog-wakeup"
	DefaultWakeupTokenTTL = 15 * time.Minute
	MaxWakeupTokenTTL     = 15 * time.Minute
)

var (
	ErrInvalidName      = errors.New("name is required")
	ErrInvalidEmail     = errors.New("valid email is required")
	ErrWeakPassword     = errors.New("password must be at least 8 characters")
	ErrInvalidScope     = errors.New("invalid scope")
	ErrInvalidWorkspace = errors.New("workspace ID is required")
	ErrAuthBusy         = errors.New("authentication temporarily overloaded")

	ErrOIDCUserNotProvisioned = errors.New("sso user does not exist and auto-provisioning is disabled")
	ErrOIDCIdentityConflict   = errors.New("email is already linked to a different SSO identity")
)

const (
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
)

const argonMaxConcurrent = 8

var (
	argonSem      = make(chan struct{}, argonMaxConcurrent)
	argonSlotWait = 2 * time.Second
)

// acquireArgonSlot bounds concurrent Argon2id work so password verification cannot exhaust memory.
func acquireArgonSlot(ctx context.Context) (func(), error) {
	select {
	case argonSem <- struct{}{}:
		return func() { <-argonSem }, nil
	default:
	}
	timer := time.NewTimer(argonSlotWait)
	defer timer.Stop()
	select {
	case argonSem <- struct{}{}:
		return func() { <-argonSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, ErrAuthBusy
	}
}

func verifyPasswordWithSlot(ctx context.Context, hash, password string) (bool, error) {
	release, err := acquireArgonSlot(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return VerifyPassword(hash, password), nil
}

// verifyPasswordHash burns dummy hash work for passwordless users so timing stays uniform.
func verifyPasswordHash(ctx context.Context, hash, password string) (bool, error) {
	if hash == "" {
		if _, err := verifyPasswordWithSlot(ctx, dummyPasswordHash, password); err != nil {
			return false, err
		}
		return false, nil
	}
	return verifyPasswordWithSlot(ctx, hash, password)
}

func hashPasswordWithSlot(ctx context.Context, password string) (string, error) {
	release, err := acquireArgonSlot(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return HashPassword(password)
}

var dummyPasswordHash = func() string {
	hash, err := HashPassword("vulnfrog-dummy-password")
	if err != nil {
		panic("auth: unable to generate dummy password hash: " + err.Error())
	}
	return hash
}()

// HashPassword hashes a password with Argon2id in PHC string format.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword verifies Argon2id hashes, falling back to bcrypt for legacy users.
func VerifyPassword(hash, password string) bool {
	if hash == "" {
		return false
	}
	if strings.HasPrefix(hash, "$argon2id$") {
		return verifyArgon2id(hash, password)
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func verifyArgon2id(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil || memory == 0 || iterations == 0 || threads == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(key)))
	return subtle.ConstantTimeCompare(computed, key) == 1
}

type LocalAdminAuth struct {
	sealOnce     sync.Once
	sealGCM      cipher.AEAD
	sealErr      error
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
	// Fast-fail before Argon2id hashing; BootstrapInitialAdmin remains the atomic source of truth.
	if needs, err := a.NeedsSetup(ctx, workspaceID); err != nil {
		return nil, err
	} else if !needs {
		return nil, ErrAlreadySetup
	}
	hash, err := hashPasswordWithSlot(ctx, password)
	if err != nil {
		return nil, err
	}
	user := models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        email,
		PasswordHash: hash,
		Role:         models.SystemRoleAdmin,
		AuthProvider: "local",
		CreatedAt:    a.now().UTC(),
	}
	if err := a.st.BootstrapInitialAdmin(ctx, workspaceID, user); err != nil {
		if errors.Is(err, store.ErrAlreadyInitialized) {
			return nil, ErrAlreadySetup
		}
		return nil, err
	}
	return &user, nil
}

func (a *LocalAdminAuth) Login(ctx context.Context, workspaceID, email, password string) (*models.User, string, error) {
	email = normalizeEmail(email)
	user, err := a.st.GetUserByEmail(ctx, workspaceID, email)
	sessionWS := workspaceID
	if errors.Is(err, store.ErrNotFound) {
		user, err = a.st.GetUserByEmailGlobal(ctx, email)
		if err != nil || user == nil {
			if _, verr := verifyPasswordWithSlot(ctx, dummyPasswordHash, password); verr != nil {
				return nil, "", verr
			}
			return nil, "", ErrInvalidCreds
		}
		ok, verr := verifyPasswordHash(ctx, user.PasswordHash, password)
		if verr != nil {
			return nil, "", verr
		}
		if !ok {
			return nil, "", ErrInvalidCreds
		}
		sessionWS = user.WorkspaceID
		if workspaceID != "" {
			if _, merr := a.st.GetWorkspaceMember(ctx, workspaceID, user.ID); merr == nil {
				sessionWS = workspaceID
			} else if workspaceID == models.DefaultWorkspaceID {
				if list, lerr := a.st.ListUserWorkspaces(ctx, user.ID); lerr == nil && len(list) > 0 {
					sessionWS = list[0].ID
				}
			} else {
				return nil, "", ErrInvalidCreds
			}
		}
	} else if err != nil || user == nil {
		if _, verr := verifyPasswordWithSlot(ctx, dummyPasswordHash, password); verr != nil {
			return nil, "", verr
		}
		return nil, "", ErrInvalidCreds
	} else {
		ok, verr := verifyPasswordHash(ctx, user.PasswordHash, password)
		if verr != nil {
			return nil, "", verr
		}
		if !ok {
			return nil, "", ErrInvalidCreds
		}
	}
	if sessionWS == "" {
		sessionWS = user.WorkspaceID
	}
	sessionUser := *user
	sessionUser.WorkspaceID = sessionWS
	token, err := a.createSessionTokenWithOptions(ctx, sessionUser, user.PasswordHash)
	if err != nil {
		return nil, "", err
	}
	return &sessionUser, token, nil
}

// AuthenticateCredentials verifies an email/password pair across all workspaces.
func (a *LocalAdminAuth) AuthenticateCredentials(ctx context.Context, email, password string) (*models.User, error) {
	email = normalizeEmail(email)
	user, err := a.st.GetUserByEmailGlobal(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		user, err = a.st.GetUserByEmail(ctx, models.DefaultWorkspaceID, email)
	}
	if err != nil || user == nil {
		if _, verr := verifyPasswordWithSlot(ctx, dummyPasswordHash, password); verr != nil {
			return nil, verr
		}
		return nil, ErrInvalidCreds
	}
	ok, verr := verifyPasswordHash(ctx, user.PasswordHash, password)
	if verr != nil {
		return nil, verr
	}
	if !ok {
		return nil, ErrInvalidCreds
	}
	return user, nil
}

// CreateUserWithPassword creates a user with a hashed password in a workspace.
func (a *LocalAdminAuth) CreateUserWithPassword(ctx context.Context, workspaceID, email, password, roleName string) (*models.User, error) {
	email = normalizeEmail(email)
	if !strings.Contains(email, "@") {
		return nil, ErrInvalidEmail
	}
	if len(password) < 8 {
		return nil, ErrWeakPassword
	}
	hash, err := hashPasswordWithSlot(ctx, password)
	if err != nil {
		return nil, err
	}
	user := models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        email,
		PasswordHash: hash,
		Role:         roleName,
		CreatedAt:    a.now().UTC(),
	}
	if err := a.st.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	return &user, nil
}

// LoginOrProvisionOIDCUser maps a verified OIDC identity to a user, optionally provisioning one.
func (a *LocalAdminAuth) LoginOrProvisionOIDCUser(ctx context.Context, workspaceID string, claims OIDCClaims, roleName string, autoProvision bool) (*models.User, string, bool, error) {
	issuer := strings.TrimRight(strings.TrimSpace(claims.Issuer), "/")
	subject := strings.TrimSpace(claims.Subject)
	email := normalizeEmail(claims.Email)
	if issuer == "" || subject == "" {
		return nil, "", false, ErrOIDCInvalidToken
	}
	if !strings.Contains(email, "@") {
		return nil, "", false, ErrInvalidEmail
	}
	if workspaceID == "" {
		workspaceID = models.DefaultWorkspaceID
	}
	canonicalRole, ok := CanonicalOIDCRole(roleName)
	if !ok {
		return nil, "", false, ErrOIDCRoleDenied
	}

	result, err := a.st.ReconcileOIDCUser(ctx, store.OIDCReconcileParams{
		WorkspaceID:   workspaceID,
		Issuer:        issuer,
		Subject:       subject,
		Email:         email,
		EmailVerified: claims.EmailVerified,
		RoleName:      canonicalRole,
		AutoProvision: autoProvision,
		NewUserID:     id.New("usr"),
		Now:           a.now().UTC(),
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrOIDCIdentityConflict):
			return nil, "", false, ErrOIDCIdentityConflict
		case errors.Is(err, store.ErrOIDCUserNotProvisioned):
			return nil, "", false, ErrOIDCUserNotProvisioned
		default:
			return nil, "", false, err
		}
	}
	if result == nil {
		return nil, "", false, ErrOIDCUserNotProvisioned
	}

	sessionUser := result.User
	token, err := a.CreateSessionTokenContext(ctx, sessionUser)
	if err != nil {
		return nil, "", false, err
	}
	return &sessionUser, token, result.Provisioned, nil
}

// VerifyPasswordContext hashes off the hot path and respects the Argon2 concurrency cap.
func (a *LocalAdminAuth) VerifyPasswordContext(ctx context.Context, hash, password string) (bool, error) {
	return verifyPasswordWithSlot(ctx, hash, password)
}

type sessionPayload struct {
	SID   string `json:"sid"`
	UID   string `json:"uid"`
	WID   string `json:"wid"`
	Email string `json:"email"`
	Role  string `json:"role"`
	Exp   int64  `json:"exp"`
}

func (a *LocalAdminAuth) CreateSessionToken(user models.User) (string, error) {
	return a.CreateSessionTokenContext(context.Background(), user)
}

func (a *LocalAdminAuth) CreateSessionTokenContext(ctx context.Context, user models.User) (string, error) {
	return a.createSessionTokenWithOptions(ctx, user, "")
}

func (a *LocalAdminAuth) CreateSessionTokenWithPasswordHash(ctx context.Context, user models.User, expectedPasswordHash string) (string, error) {
	return a.createSessionTokenWithOptions(ctx, user, expectedPasswordHash)
}

func (a *LocalAdminAuth) createSessionTokenWithOptions(ctx context.Context, user models.User, expectedPasswordHash string) (string, error) {
	if strings.TrimSpace(user.WorkspaceID) == "" {
		return "", ErrInvalidWorkspace
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	sid := "ses_" + base64.RawURLEncoding.EncodeToString(buf)
	now := a.now().UTC()
	expiresAt := now.Add(sessionTTL)
	sess := models.AuthSession{
		ID:          sid,
		UserID:      user.ID,
		WorkspaceID: user.WorkspaceID,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
	}
	if expectedPasswordHash != "" {
		if err := a.st.CreateAuthSessionIfPasswordHash(ctx, sess, expectedPasswordHash); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return "", ErrInvalidCreds
			}
			return "", err
		}
	} else if err := a.st.CreateAuthSession(ctx, sess); err != nil {
		return "", err
	}
	payload, err := json.Marshal(sessionPayload{
		SID:   sid,
		UID:   user.ID,
		WID:   user.WorkspaceID,
		Email: user.Email,
		Role:  user.Role,
		Exp:   expiresAt.Unix(),
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + a.sign(payload), nil
}

func (a *LocalAdminAuth) parseSessionToken(token string) (*sessionPayload, error) {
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
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, ErrInvalidToken
	}
	return &p, nil
}

func (a *LocalAdminAuth) VerifySessionToken(ctx context.Context, token string) (*Principal, error) {
	p, err := a.parseSessionToken(token)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if p.SID == "" || p.UID == "" || p.WID == "" {
		return nil, ErrInvalidToken
	}
	now := a.now().UTC()
	if !now.Before(time.Unix(p.Exp, 0)) {
		return nil, ErrInvalidToken
	}
	sess, err := a.st.GetAuthSession(ctx, p.SID)
	if err != nil || sess == nil {
		return nil, ErrInvalidToken
	}
	if sess.UserID != p.UID || sess.WorkspaceID != p.WID || sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	user, err := a.st.GetUserByIDGlobal(ctx, p.UID)
	if err != nil {
		user, err = a.st.GetUserByID(ctx, p.WID, p.UID)
		if err != nil {
			return nil, ErrInvalidToken
		}
	}
	role, scopes, perms, err := a.resolveWorkspaceRole(ctx, p.WID, user)
	if err != nil {
		return nil, err
	}
	principal := &Principal{
		Kind:          PrincipalUser,
		ID:            user.ID,
		UserID:        user.ID,
		WorkspaceID:   p.WID,
		AllWorkspaces: true,
		Email:         user.Email,
		Role:          role,
		Scopes:        scopes,
		Permissions:   perms,
	}
	exp := time.Unix(p.Exp, 0).UTC()
	principal.ExpiresAt = &exp
	principal.IndexPermissions()
	return principal, nil
}

func (a *LocalAdminAuth) RevokeSessionToken(ctx context.Context, token string) error {
	p, err := a.parseSessionToken(token)
	if err != nil || p.SID == "" {
		return nil
	}
	return a.st.RevokeAuthSession(ctx, p.SID, a.now().UTC())
}

func (a *LocalAdminAuth) RevokeUserSessions(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return nil
	}
	return a.st.RevokeUserAuthSessions(ctx, userID, a.now().UTC())
}

func (a *LocalAdminAuth) ChangeUserPassword(ctx context.Context, userID, newPassword string) error {
	if len(newPassword) < 8 {
		return ErrWeakPassword
	}
	hash, err := hashPasswordWithSlot(ctx, newPassword)
	if err != nil {
		return err
	}
	return a.st.UpdateUserPasswordHash(ctx, userID, hash, a.now().UTC())
}

func (a *LocalAdminAuth) resolveWorkspaceRole(ctx context.Context, workspaceID string, user *models.User) (string, []string, []string, error) {
	member, err := a.st.GetWorkspaceMember(ctx, workspaceID, user.ID)
	if err == nil {
		perms := append([]string(nil), member.Permissions...)
		return member.RoleName, models.ScopesFromPermissions(perms), perms, nil
	}
	roles, rolesErr := a.st.ListWorkspaceRoles(ctx, workspaceID)
	if rolesErr == nil && len(roles) == 0 && user.WorkspaceID == workspaceID {
		return user.Role, scopesForRole(user.Role), models.PermissionsForLegacyRole(user.Role), nil
	}
	if list, listErr := a.st.ListUserWorkspaces(ctx, user.ID); listErr == nil {
		for _, ws := range list {
			if ws.ID == workspaceID {
				perms := append([]string(nil), ws.Permissions...)
				return ws.RoleName, models.ScopesFromPermissions(perms), perms, nil
			}
		}
	}
	return "", nil, nil, ErrInvalidToken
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

func (a *LocalAdminAuth) CookieSecure() bool {
	return a.cookieSecure
}

// SignValue returns an HMAC-SHA256 signature usable for OAuth state and CSRF tokens.
func (a *LocalAdminAuth) SignValue(value string) string {
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *LocalAdminAuth) VerifySignedValue(value, sig string) bool {
	expected, err := base64.RawURLEncoding.DecodeString(a.SignValue(value))
	if err != nil {
		return false
	}
	actual, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	return hmac.Equal(actual, expected)
}

func (a *LocalAdminAuth) sealAEAD() (cipher.AEAD, error) {
	a.sealOnce.Do(func() {
		key := sha256.Sum256(append([]byte("vf-seal-v1|"), a.secret...))
		block, err := aes.NewCipher(key[:])
		if err != nil {
			a.sealErr = err
			return
		}
		a.sealGCM, a.sealErr = cipher.NewGCMWithRandomNonce(block)
	})
	return a.sealGCM, a.sealErr
}

// SealValue encrypts a value with AES-256-GCM using a random nonce prepended to the ciphertext.
func (a *LocalAdminAuth) SealValue(plaintext []byte) (string, error) {
	gcm, err := a.sealAEAD()
	if err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nil, plaintext, nil)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (a *LocalAdminAuth) OpenValue(sealed string) ([]byte, error) {
	gcm, err := a.sealAEAD()
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) <= gcm.Overhead() {
		return nil, ErrInvalidToken
	}
	plaintext, err := gcm.Open(nil, nil, raw, nil)
	if err != nil {
		return nil, ErrInvalidToken
	}
	return plaintext, nil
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
	normalized := make([]string, 0, len(scopes))
	for _, s := range scopes {
		s = strings.ToLower(strings.TrimSpace(s))
		if !validScope(s) {
			return nil, "", fmt.Errorf("%w: %q", ErrInvalidScope, s)
		}
		normalized = append(normalized, s)
	}
	scopes = normalized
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
	now := a.now().UTC()
	if key.ExpiresAt != nil && !now.Before(*key.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	if key.LastUsedAt == nil || now.Sub(*key.LastUsedAt) >= 5*time.Minute {
		_ = a.st.TouchAPIKey(ctx, key.WorkspaceID, key.ID, now)
	}
	p := &Principal{
		Kind:          PrincipalAPIKey,
		ID:            key.ID,
		WorkspaceID:   key.WorkspaceID,
		AllWorkspaces: false,
		Name:          key.Name,
		Scopes:        key.Scopes,
		Permissions:   models.PermissionsForScopes(key.Scopes),
	}
	if key.ExpiresAt != nil {
		exp := key.ExpiresAt.UTC()
		p.ExpiresAt = &exp
	}
	p.IndexPermissions()
	return p, nil
}

func strictIntersectPermissions(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(b))
	for _, p := range b {
		allowed[p] = struct{}{}
	}
	seen := make(map[string]struct{}, len(a))
	out := make([]string, 0, len(a))
	for _, p := range a {
		if _, ok := allowed[p]; !ok {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func permContains(list []string, perm string) bool {
	for _, candidate := range list {
		if candidate == perm {
			return true
		}
	}
	return false
}

func permCovers(list, required []string) bool {
	for _, perm := range required {
		if !permContains(list, perm) {
			return false
		}
	}
	return true
}

// MintWakeupMCPToken mints a short-lived, read-only service token pinned to one workspace.
func (a *LocalAdminAuth) MintWakeupMCPToken(ctx context.Context, workspaceID string, wakeup models.AgentWakeup, ttl time.Duration) (string, time.Time, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return "", time.Time{}, ErrInvalidWorkspace
	}
	if !wakeup.IncludeMCPToken || strings.TrimSpace(wakeup.ID) == "" || (wakeup.WorkspaceID != "" && wakeup.WorkspaceID != workspaceID) {
		return "", time.Time{}, fmt.Errorf("%w: wakeup token delegation is not enabled for workspace", ErrWakeupDelegationDenied)
	}
	if ttl <= 0 {
		ttl = DefaultWakeupTokenTTL
	}
	if ttl > MaxWakeupTokenTTL {
		ttl = MaxWakeupTokenTTL
	}
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		return "", time.Time{}, err
	}
	now := a.now().UTC()
	expiresAt := now.Add(ttl)
	params := store.WakeupTokenMintParams{
		WorkspaceID:       workspaceID,
		WakeupID:          wakeup.ID,
		ExpectedUpdatedAt: wakeup.UpdatedAt,
		ExpectedURL:       strings.TrimSpace(wakeup.Config["url"]),
		Token: models.OAuthToken{
			ID:          id.New("otok"),
			TokenHash:   hash,
			ClientID:    WakeupOAuthClientID,
			WorkspaceID: workspaceID,
			Scope:       ScopeRead,
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
		},
		NowFunc: a.now,
	}
	if err := a.st.MintWakeupOAuthTokenAtomic(ctx, params); err != nil {
		return "", time.Time{}, err
	}
	return raw, expiresAt, nil
}

func (a *LocalAdminAuth) VerifyOAuthToken(ctx context.Context, rawToken string) (*Principal, error) {
	tok, err := a.st.GetOAuthTokenByAccessHash(ctx, a.HashToken(rawToken))
	if err != nil {
		return nil, ErrInvalidToken
	}
	now := a.now().UTC()
	if tok.RevokedAt != nil || !now.Before(tok.ExpiresAt) {
		return nil, ErrInvalidToken
	}
	if tok.UserID == "" {
		if tok.ClientID != WakeupOAuthClientID || strings.TrimSpace(tok.WorkspaceID) == "" {
			return nil, ErrInvalidToken
		}
		if !tok.CreatedAt.IsZero() && tok.ExpiresAt.Sub(tok.CreatedAt) > MaxWakeupTokenTTL {
			return nil, ErrInvalidToken
		}
		if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= 5*time.Minute {
			_ = a.st.TouchOAuthToken(ctx, tok.ID, now)
		}
		effPerms := models.IntersectPermissions(models.ReadOnlyPermissions(), tok.Permissions)
		exp := tok.ExpiresAt.UTC()
		p := &Principal{
			Kind:             PrincipalOAuth,
			ID:               tok.ID,
			ClientID:         tok.ClientID,
			WorkspaceID:      tok.WorkspaceID,
			AllWorkspaces:    false,
			Name:             "wakeup-agent",
			Role:             models.SystemRoleViewer,
			Scopes:           []string{ScopeRead},
			Permissions:      effPerms,
			TokenPermissions: effPerms,
			ExpiresAt:        &exp,
		}
		p.IndexPermissions()
		return p, nil
	}
	user, err := a.st.GetUserByIDGlobal(ctx, tok.UserID)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= 5*time.Minute {
		_ = a.st.TouchOAuthToken(ctx, tok.ID, now)
	}
	tokenPerms := append([]string(nil), tok.Permissions...)
	if tok.WorkspaceID != "" {
		member, err := a.st.GetWorkspaceMember(ctx, tok.WorkspaceID, user.ID)
		if err != nil {
			return nil, ErrInvalidToken
		}
		effPerms := models.IntersectPermissions(member.Permissions, tok.Permissions)
		exp := tok.ExpiresAt.UTC()
		p := &Principal{
			Kind:             PrincipalOAuth,
			ID:               tok.ID,
			UserID:           user.ID,
			ClientID:         tok.ClientID,
			WorkspaceID:      tok.WorkspaceID,
			AllWorkspaces:    false,
			Email:            user.Email,
			Role:             member.RoleName,
			Scopes:           models.ScopesFromPermissions(effPerms),
			Permissions:      effPerms,
			TokenPermissions: tokenPerms,
			ExpiresAt:        &exp,
		}
		p.IndexPermissions()
		return p, nil
	}
	workspaces, err := a.st.ListUserWorkspaces(ctx, user.ID)
	if err != nil || len(workspaces) == 0 {
		return nil, ErrInvalidToken
	}
	chosen := workspaces[0]
	for _, ws := range workspaces {
		if ws.ID == user.WorkspaceID {
			chosen = ws
			break
		}
	}
	effPerms := models.IntersectPermissions(chosen.Permissions, tok.Permissions)
	exp := tok.ExpiresAt.UTC()
	p := &Principal{
		Kind:             PrincipalOAuth,
		ID:               tok.ID,
		UserID:           user.ID,
		ClientID:         tok.ClientID,
		WorkspaceID:      chosen.ID,
		AllWorkspaces:    true,
		Email:            user.Email,
		Role:             chosen.RoleName,
		Scopes:           models.ScopesFromPermissions(effPerms),
		Permissions:      effPerms,
		TokenPermissions: tokenPerms,
		ExpiresAt:        &exp,
	}
	p.IndexPermissions()
	return p, nil
}

func (a *LocalAdminAuth) ResolvePrincipalWorkspace(ctx context.Context, p *Principal, workspaceRef string) (*Principal, error) {
	workspaceRef = strings.TrimSpace(workspaceRef)
	if workspaceRef == "" {
		return p, nil
	}
	targetWSID := ""
	if workspaceRef == p.WorkspaceID {
		targetWSID = p.WorkspaceID
	} else {
		ws, err := a.st.GetWorkspace(ctx, workspaceRef)
		if err != nil {
			ws, err = a.st.GetWorkspaceByName(ctx, workspaceRef)
		}
		if err != nil || ws == nil {
			return nil, ErrForbidden
		}
		targetWSID = ws.ID
	}
	if !p.AllWorkspaces {
		if targetWSID != p.WorkspaceID {
			return nil, ErrForbidden
		}
		return p, nil
	}
	member, err := a.st.GetWorkspaceMember(ctx, targetWSID, p.UserID)
	if err != nil {
		return nil, ErrForbidden
	}
	effPerms := models.IntersectPermissions(member.Permissions, p.TokenPermissions)
	cp := *p
	cp.WorkspaceID = targetWSID
	cp.Role = member.RoleName
	cp.Permissions = effPerms
	cp.Scopes = models.ScopesFromPermissions(effPerms)
	cp.IndexPermissions()
	return &cp, nil
}

func (a *LocalAdminAuth) VerifyAgentToken(ctx context.Context, rawToken string) (*Principal, error) {
	host, err := a.st.GetHostByAgentTokenHash(ctx, a.HashToken(rawToken))
	if err != nil {
		return nil, ErrInvalidToken
	}
	p := &Principal{
		Kind:        PrincipalAgent,
		ID:          host.ID,
		WorkspaceID: host.WorkspaceID,
		HostID:      host.ID,
		Name:        host.Hostname,
		Scopes:      []string{agentScope},
	}
	p.IndexPermissions()
	return p, nil
}

func (a *LocalAdminAuth) AuthenticateAgentRequest(r *http.Request) (*Principal, error) {
	raw, ok := bearerToken(r)
	if !ok {
		return nil, ErrUnauthorized
	}
	return a.VerifyAgentToken(r.Context(), raw)
}

func (a *LocalAdminAuth) AuthenticateRequest(r *http.Request) (*Principal, error) {
	var (
		p   *Principal
		err error
	)
	if raw, ok := bearerToken(r); ok {
		if strings.HasPrefix(raw, "vfo_") {
			p, err = a.VerifyOAuthToken(r.Context(), raw)
		} else {
			p, err = a.VerifyAPIKey(r.Context(), raw)
		}
	} else if c, cerr := r.Cookie(SessionCookieName); cerr == nil && c.Value != "" {
		p, err = a.VerifySessionToken(r.Context(), c.Value)
	} else {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	wsRef := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
	if wsRef == "" {
		wsRef = strings.TrimSpace(r.URL.Query().Get("workspace"))
	}
	if wsRef != "" {
		return a.ResolvePrincipalWorkspace(r.Context(), p, wsRef)
	}
	return p, nil
}

func normalizeEmail(email string) string {
	return strings.TrimSpace(strings.ToLower(email))
}

func validScope(scope string) bool {
	switch scope {
	case ScopeRead, ScopeWrite, ScopeAdmin:
		return true
	default:
		return models.ValidPermission(scope)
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
