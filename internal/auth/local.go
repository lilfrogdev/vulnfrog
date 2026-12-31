package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	sessionTTL     = 7 * 24 * time.Hour
	agentScope     = "ingest"
	apiKeyPrefix   = "vfk"
	encodedHMACLen = 43
)

const (
	WebhookOAuthClientID   = "vulnfrog-webhook"
	DefaultWebhookTokenTTL = 15 * time.Minute
	MaxWebhookTokenTTL     = 15 * time.Minute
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
	argonSem         = make(chan struct{}, argonMaxConcurrent)
	argonSlotWait    = 2 * time.Second
	fastArgonForTest atomic.Bool
)

func EnableFastArgon2ForTest() func() {
	if flag.Lookup("test.v") == nil {
		panic("auth: EnableFastArgon2ForTest may only be called under go test")
	}
	prev := fastArgonForTest.Swap(true)
	return func() { fastArgonForTest.Store(prev) }
}

func currentArgonParams() (memory uint32, iterations uint32, threads uint8) {
	if fastArgonForTest.Load() {
		return 1024, 1, 1
	}
	return argonMemory, argonTime, argonThreads
}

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
		if _, err := verifyPasswordWithSlot(ctx, currentDummyPasswordHash(), password); err != nil {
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

func hashPasswordWithParams(password string, memory, iterations uint32, threads uint8) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, iterations, memory, threads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, iterations, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func mustDummyPasswordHash(password string, memory, iterations uint32, threads uint8) string {
	hash, err := hashPasswordWithParams(password, memory, iterations, threads)
	if err != nil {
		panic("auth: unable to generate dummy password hash: " + err.Error())
	}
	return hash
}

var (
	dummyPasswordHashProd = sync.OnceValue(func() string {
		return mustDummyPasswordHash("vulnfrog-dummy-password", argonMemory, argonTime, argonThreads)
	})
	dummyPasswordHashFast = sync.OnceValue(func() string {
		return mustDummyPasswordHash("vulnfrog-dummy-password", 1024, 1, 1)
	})
)

func currentDummyPasswordHash() string {
	if fastArgonForTest.Load() {
		return dummyPasswordHashFast()
	}
	return dummyPasswordHashProd()
}

// HashPassword hashes a password with Argon2id in PHC string format.
func HashPassword(password string) (string, error) {
	memory, iterations, threads := currentArgonParams()
	return hashPasswordWithParams(password, memory, iterations, threads)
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

const (
	hkdfInfoSessionHMAC = "vulnfrog/v2/session-hmac-sha256"
	hkdfInfoCSRFHMAC    = "vulnfrog/v2/oauth-csrf-hmac-sha256"
	hkdfInfoOIDCAEAD    = "vulnfrog/v2/oidc-tx-aes256-gcm"
	hkdfInfoCursorAEAD  = "vulnfrog/v2/mcp-event-cursor-aes256-gcm"
)

type tokenFormatVersion uint8

const (
	tokenFormatV1 tokenFormatVersion = 1
	tokenFormatV2 tokenFormatVersion = 2

	defaultTokenFormatVersion = tokenFormatV1
)

type purposeKeys struct {
	sessionHMAC [32]byte
	csrfHMAC    [32]byte
	oidcAEAD    cipher.AEAD
	cursorAEAD  cipher.AEAD
}

func deriveKey(secret []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, nil, info, 32)
}

func mustNewAEAD(key []byte) cipher.AEAD {
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("auth: unable to initialize AES cipher: " + err.Error())
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic("auth: unable to initialize AES-GCM: " + err.Error())
	}
	return aead
}

func decodeCanonicalBase64URL(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != s {
		return nil, false
	}
	return decoded, true
}

type LocalAdminAuth struct {
	st            store.Store
	secret        []byte
	keys          purposeKeys
	keysReady     bool
	legacyAEAD    cipher.AEAD
	formatVersion tokenFormatVersion
	cookieSecure  bool
	now           func() time.Time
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
	a := &LocalAdminAuth{
		st:            st,
		secret:        secret,
		cookieSecure:  cookieSecure,
		now:           time.Now,
		formatVersion: defaultTokenFormatVersion,
	}
	a.initKeys()
	return a
}

func (a *LocalAdminAuth) initKeys() {
	sessionKey, err := deriveKey(a.secret, hkdfInfoSessionHMAC)
	if err != nil {
		panic("auth: unable to derive session HMAC key: " + err.Error())
	}
	copy(a.keys.sessionHMAC[:], sessionKey)
	clear(sessionKey)

	csrfKey, err := deriveKey(a.secret, hkdfInfoCSRFHMAC)
	if err != nil {
		panic("auth: unable to derive CSRF HMAC key: " + err.Error())
	}
	copy(a.keys.csrfHMAC[:], csrfKey)
	clear(csrfKey)

	oidcKey, err := deriveKey(a.secret, hkdfInfoOIDCAEAD)
	if err != nil {
		panic("auth: unable to derive OIDC AEAD key: " + err.Error())
	}
	a.keys.oidcAEAD = mustNewAEAD(oidcKey)

	cursorKey, err := deriveKey(a.secret, hkdfInfoCursorAEAD)
	if err != nil {
		panic("auth: unable to derive cursor AEAD key: " + err.Error())
	}
	a.keys.cursorAEAD = mustNewAEAD(cursorKey)

	h := sha256.New()
	h.Write([]byte("vf-seal-v1|"))
	h.Write(a.secret)
	a.legacyAEAD = mustNewAEAD(h.Sum(nil))
	a.keysReady = true
}

func (a *LocalAdminAuth) initialized() bool {
	return a != nil && a.keysReady && len(a.secret) > 0 && a.legacyAEAD != nil && a.keys.oidcAEAD != nil && a.keys.cursorAEAD != nil
}

func (a *LocalAdminAuth) WithTokenFormatV2ForTest() *LocalAdminAuth {
	if flag.Lookup("test.v") == nil {
		panic("auth: WithTokenFormatV2ForTest may only be called under go test")
	}
	if !a.initialized() {
		panic("auth: WithTokenFormatV2ForTest requires an initialized LocalAdminAuth")
	}
	cp := *a
	cp.formatVersion = tokenFormatV2
	return &cp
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
			if _, verr := verifyPasswordWithSlot(ctx, currentDummyPasswordHash(), password); verr != nil {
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
		if _, verr := verifyPasswordWithSlot(ctx, currentDummyPasswordHash(), password); verr != nil {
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
	if a.scimDenied(ctx, workspaceID, user.ID, user.Email) || (sessionWS != workspaceID && a.scimDenied(ctx, sessionWS, user.ID, user.Email)) {
		return nil, "", ErrForbidden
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
		if _, verr := verifyPasswordWithSlot(ctx, currentDummyPasswordHash(), password); verr != nil {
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
	if a.scimDenied(ctx, user.WorkspaceID, user.ID, user.Email) {
		return nil, ErrForbidden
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

func (a *LocalAdminAuth) scimDenied(ctx context.Context, workspaceID, userID, email string) bool {
	if strings.TrimSpace(workspaceID) == "" {
		return false
	}
	denied, err := a.st.IsSCIMDeniedInWorkspace(ctx, workspaceID, userID, email)
	return err != nil || denied
}

// VerifyPasswordContext hashes off the hot path and respects the Argon2 concurrency cap.
func (a *LocalAdminAuth) VerifyPasswordContext(ctx context.Context, hash, password string) (bool, error) {
	return verifyPasswordWithSlot(ctx, hash, password)
}

type sessionPayload struct {
	SID            string `json:"sid"`
	UID            string `json:"uid"`
	WID            string `json:"wid"`
	Email          string `json:"email"`
	Role           string `json:"role"`
	Exp            int64  `json:"exp"`
	WorkspaceBound bool   `json:"wb,omitempty"`
}

func (a *LocalAdminAuth) CreateSessionToken(user models.User) (string, error) {
	return a.CreateSessionTokenContext(context.Background(), user)
}

func (a *LocalAdminAuth) CreateSessionTokenContext(ctx context.Context, user models.User) (string, error) {
	return a.createSessionTokenWithOptions(ctx, user, "")
}

func (a *LocalAdminAuth) CreateWorkspaceBoundSessionTokenContext(ctx context.Context, user models.User) (string, error) {
	return a.createSessionToken(ctx, user, "", true)
}

func (a *LocalAdminAuth) CreateSessionTokenWithPasswordHash(ctx context.Context, user models.User, expectedPasswordHash string) (string, error) {
	return a.createSessionTokenWithOptions(ctx, user, expectedPasswordHash)
}

func (a *LocalAdminAuth) createSessionTokenWithOptions(ctx context.Context, user models.User, expectedPasswordHash string) (string, error) {
	return a.createSessionToken(ctx, user, expectedPasswordHash, false)
}

func (a *LocalAdminAuth) createSessionToken(ctx context.Context, user models.User, expectedPasswordHash string, workspaceBound bool) (string, error) {
	if !a.initialized() {
		return "", ErrInvalidToken
	}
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
		ID:             sid,
		UserID:         user.ID,
		WorkspaceID:    user.WorkspaceID,
		WorkspaceBound: workspaceBound,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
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
		SID:            sid,
		UID:            user.ID,
		WID:            user.WorkspaceID,
		Email:          user.Email,
		Role:           user.Role,
		Exp:            expiresAt.Unix(),
		WorkspaceBound: workspaceBound,
	})
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	if a.formatVersion == tokenFormatV2 {
		mac := hmac.New(sha256.New, a.keys.sessionHMAC[:])
		mac.Write([]byte("s2."))
		mac.Write([]byte(encoded))
		return "s2." + encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
	}
	return encoded + "." + a.sign(payload), nil
}

func (a *LocalAdminAuth) parseSessionToken(token string) (*sessionPayload, error) {
	if !a.initialized() {
		return nil, ErrInvalidToken
	}
	parts := strings.SplitN(token, ".", 4)
	var payload, sig []byte
	switch len(parts) {
	case 2:
		if len(parts[1]) != encodedHMACLen {
			return nil, ErrInvalidToken
		}
		var ok bool
		payload, ok = decodeCanonicalBase64URL(parts[0])
		if !ok {
			return nil, ErrInvalidToken
		}
		sig, ok = decodeCanonicalBase64URL(parts[1])
		if !ok || len(sig) != sha256.Size {
			return nil, ErrInvalidToken
		}
		mac := hmac.New(sha256.New, a.secret)
		mac.Write(payload)
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return nil, ErrInvalidToken
		}
	case 3:
		if parts[0] != "s2" || len(parts[2]) != encodedHMACLen {
			return nil, ErrInvalidToken
		}
		var ok bool
		payload, ok = decodeCanonicalBase64URL(parts[1])
		if !ok {
			return nil, ErrInvalidToken
		}
		sig, ok = decodeCanonicalBase64URL(parts[2])
		if !ok || len(sig) != sha256.Size {
			return nil, ErrInvalidToken
		}
		mac := hmac.New(sha256.New, a.keys.sessionHMAC[:])
		mac.Write([]byte("s2."))
		mac.Write([]byte(parts[1]))
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return nil, ErrInvalidToken
		}
	default:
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
	if a.scimDenied(ctx, p.WID, user.ID, user.Email) {
		return nil, ErrInvalidToken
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
		AllWorkspaces: !(sess.WorkspaceBound || p.WorkspaceBound),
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

func (a *LocalAdminAuth) SignCSRFToken(nonce, signedValue string) string {
	if !a.initialized() {
		return ""
	}
	if _, ok := decodeCanonicalBase64URL(nonce); !ok {
		return ""
	}
	if a.formatVersion == tokenFormatV2 {
		mac := hmac.New(sha256.New, a.keys.csrfHMAC[:])
		mac.Write([]byte("c2."))
		mac.Write([]byte(signedValue))
		return nonce + ".c2." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signedValue))
	return nonce + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *LocalAdminAuth) VerifyCSRFToken(token string, signedValueForNonce func(nonce string) string) bool {
	if !a.initialized() || signedValueForNonce == nil {
		return false
	}
	parts := strings.SplitN(token, ".", 4)
	switch len(parts) {
	case 2:
		if len(parts[1]) != encodedHMACLen {
			return false
		}
		if _, ok := decodeCanonicalBase64URL(parts[0]); !ok {
			return false
		}
		sig, ok := decodeCanonicalBase64URL(parts[1])
		if !ok || len(sig) != sha256.Size {
			return false
		}
		mac := hmac.New(sha256.New, a.secret)
		mac.Write([]byte(signedValueForNonce(parts[0])))
		return hmac.Equal(sig, mac.Sum(nil))
	case 3:
		if parts[1] != "c2" || len(parts[2]) != encodedHMACLen {
			return false
		}
		if _, ok := decodeCanonicalBase64URL(parts[0]); !ok {
			return false
		}
		sig, ok := decodeCanonicalBase64URL(parts[2])
		if !ok || len(sig) != sha256.Size {
			return false
		}
		mac := hmac.New(sha256.New, a.keys.csrfHMAC[:])
		mac.Write([]byte("c2."))
		mac.Write([]byte(signedValueForNonce(parts[0])))
		return hmac.Equal(sig, mac.Sum(nil))
	default:
		return false
	}
}

func (a *LocalAdminAuth) SealOIDCTx(plaintext []byte) (string, error) {
	if !a.initialized() {
		return "", ErrInvalidToken
	}
	return a.sealVersionedAEAD(plaintext, "o2.", a.legacyAEAD, a.keys.oidcAEAD), nil
}

func (a *LocalAdminAuth) OpenOIDCTx(sealed string) ([]byte, error) {
	if !a.initialized() {
		return nil, ErrInvalidToken
	}
	return a.openVersionedAEAD(sealed, "o2.", a.legacyAEAD, a.keys.oidcAEAD)
}

func (a *LocalAdminAuth) SealEventCursor(plaintext []byte) (string, error) {
	if !a.initialized() {
		return "", ErrInvalidToken
	}
	return a.sealVersionedAEAD(plaintext, "m2.", a.legacyAEAD, a.keys.cursorAEAD), nil
}

func (a *LocalAdminAuth) OpenEventCursor(sealed string) ([]byte, error) {
	if !a.initialized() {
		return nil, ErrInvalidToken
	}
	return a.openVersionedAEAD(sealed, "m2.", a.legacyAEAD, a.keys.cursorAEAD)
}

func (a *LocalAdminAuth) sealVersionedAEAD(plaintext []byte, v2Tag string, v1, v2 cipher.AEAD) string {
	if a.formatVersion == tokenFormatV2 {
		ct := v2.Seal(nil, nil, plaintext, []byte(v2Tag))
		return v2Tag + base64.RawURLEncoding.EncodeToString(ct)
	}
	ct := v1.Seal(nil, nil, plaintext, nil)
	return base64.RawURLEncoding.EncodeToString(ct)
}

func (a *LocalAdminAuth) openVersionedAEAD(sealed, v2Tag string, v1, v2 cipher.AEAD) ([]byte, error) {
	var (
		raw []byte
		gcm cipher.AEAD
		aad []byte
	)
	if strings.HasPrefix(sealed, v2Tag) {
		decoded, ok := decodeCanonicalBase64URL(sealed[len(v2Tag):])
		if !ok {
			return nil, ErrInvalidToken
		}
		raw, gcm, aad = decoded, v2, []byte(v2Tag)
	} else {
		if strings.Contains(sealed, ".") {
			return nil, ErrInvalidToken
		}
		decoded, ok := decodeCanonicalBase64URL(sealed)
		if !ok {
			return nil, ErrInvalidToken
		}
		raw, gcm = decoded, v1
	}
	if len(raw) <= gcm.Overhead() {
		return nil, ErrInvalidToken
	}
	plaintext, err := gcm.Open(nil, nil, raw, aad)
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
	return a.CreateAPIKeyForUser(ctx, workspaceID, "", name, scopes, expiresAt)
}

func (a *LocalAdminAuth) CreateAPIKeyForUser(ctx context.Context, workspaceID, userID, name string, scopes []string, expiresAt *time.Time) (*models.APIKey, string, error) {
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
		UserID:      strings.TrimSpace(userID),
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
	}
	if key.UserID != "" {
		member, merr := a.st.GetWorkspaceMember(ctx, key.WorkspaceID, key.UserID)
		if merr != nil || member == nil {
			return nil, ErrInvalidToken
		}
		if a.scimDenied(ctx, key.WorkspaceID, key.UserID, member.Email) {
			return nil, ErrInvalidToken
		}
		effPerms := strictIntersectPermissions(models.PermissionsForScopes(key.Scopes), member.Permissions)
		if len(effPerms) == 0 {
			return nil, ErrForbidden
		}
		p.UserID = key.UserID
		p.Email = member.Email
		p.Role = member.RoleName
		p.Permissions = effPerms
		p.Scopes = models.ScopesFromPermissions(effPerms)
	} else {
		p.Scopes = key.Scopes
		p.Permissions = models.PermissionsForScopes(key.Scopes)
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

// CanonicalMCPEndpoint validates a base URL and returns its canonical MCP endpoint.
func CanonicalMCPEndpoint(baseURL string) (string, error) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return "", errors.New("mcp endpoint is required")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f || trimmed[i] == '?' || trimmed[i] == '#' {
			return "", errors.New("invalid mcp endpoint")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", errors.New("invalid mcp endpoint")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("invalid mcp endpoint")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", errors.New("invalid mcp endpoint")
		}
	default:
		return "", errors.New("invalid mcp endpoint")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("invalid mcp endpoint")
		}
	}
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/mcp") {
		path += "/mcp"
	}
	return scheme + "://" + u.Host + path, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// ValidateCaseTokenResource requires a canonical MCP endpoint URL for case tokens.
func ValidateCaseTokenResource(resource string) error {
	if resource == "" || resource != strings.TrimSpace(resource) {
		return errors.New("invalid case token resource")
	}
	if !strings.HasSuffix(resource, "/mcp") || strings.HasSuffix(resource, "/mcp/mcp") {
		return errors.New("invalid case token resource")
	}
	canonical, err := CanonicalMCPEndpoint(resource)
	if err != nil || canonical != resource {
		return errors.New("invalid case token resource")
	}
	return nil
}

func CanDelegateWebhookMCPToken(p *Principal) bool {
	if p == nil || p.IsCaseToken() || !p.HasPermission(models.PermAlertsWrite) {
		return false
	}
	for _, perm := range models.ReadOnlyPermissions() {
		if !p.HasPermission(perm) {
			return false
		}
	}
	return true
}

func ApplyWebhookDelegation(w *models.Webhook, p *Principal) error {
	if w == nil {
		return ErrForbidden
	}
	if !w.IncludeMCPToken {
		w.DelegatedByUserID = ""
		w.DelegatedByType = ""
		w.DelegatedByKeyID = ""
		w.DelegatedPerms = nil
		return nil
	}
	if !CanDelegateWebhookMCPToken(p) {
		return ErrForbidden
	}
	required := models.ReadOnlyPermissions()
	delegated := strictIntersectPermissions(p.EffectivePermissions(), required)
	if !permCovers(delegated, required) {
		return ErrForbidden
	}
	switch p.Kind {
	case PrincipalUser:
		uid := strings.TrimSpace(p.UserID)
		if uid == "" {
			uid = strings.TrimSpace(p.ID)
		}
		if uid == "" {
			return ErrForbidden
		}
		w.DelegatedByType = models.WebhookDelegatorSession
		w.DelegatedByUserID = uid
		w.DelegatedByKeyID = ""
	case PrincipalOAuth:
		uid := strings.TrimSpace(p.UserID)
		if uid == "" {
			return ErrForbidden
		}
		w.DelegatedByType = models.WebhookDelegatorOAuth
		w.DelegatedByUserID = uid
		w.DelegatedByKeyID = ""
	case PrincipalAPIKey:
		kid := strings.TrimSpace(p.ID)
		if kid == "" {
			return ErrForbidden
		}
		w.DelegatedByType = models.WebhookDelegatorAPIKey
		w.DelegatedByUserID = strings.TrimSpace(p.UserID)
		w.DelegatedByKeyID = kid
	default:
		return ErrForbidden
	}
	w.DelegatedPerms = delegated
	return nil
}

// MintCaseWebhookMCPToken mints a short-lived read-only vfo_ token bound to one active case and webhook.
func (a *LocalAdminAuth) MintCaseWebhookMCPToken(ctx context.Context, workspaceID string, webhook models.Webhook, caseID string, caseVersion int64, triggerFindingID, triggerEvent, resource string, ttl time.Duration) (string, time.Time, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return "", time.Time{}, ErrInvalidWorkspace
	}
	triggerFindingID = strings.TrimSpace(triggerFindingID)
	triggerEvent = strings.TrimSpace(triggerEvent)
	destinationURL := strings.TrimSpace(webhook.URL)
	if !webhook.IncludeMCPToken || strings.TrimSpace(webhook.ID) == "" || (webhook.WorkspaceID != "" && webhook.WorkspaceID != workspaceID) || strings.TrimSpace(caseID) == "" || strings.TrimSpace(resource) == "" {
		return "", time.Time{}, fmt.Errorf("%w: webhook token delegation is not enabled for workspace", ErrWebhookDelegationDenied)
	}
	if caseVersion < 1 || webhook.UpdatedAt.IsZero() || destinationURL == "" || triggerEvent == "" {
		return "", time.Time{}, fmt.Errorf("%w: case version, webhook revision, destination, and trigger event are required", ErrWebhookDelegationDenied)
	}
	parsedDest, err := url.Parse(destinationURL)
	if err != nil || !strings.EqualFold(parsedDest.Scheme, "https") || strings.TrimSpace(parsedDest.Hostname()) == "" {
		return "", time.Time{}, fmt.Errorf("%w: webhook token delivery requires an HTTPS destination URL", ErrWebhookDelegationDenied)
	}
	if err := ValidateCaseTokenResource(resource); err != nil {
		return "", time.Time{}, fmt.Errorf("%w: %v", ErrWebhookDelegationDenied, err)
	}
	if ttl <= 0 {
		ttl = DefaultWebhookTokenTTL
	}
	if ttl > MaxWebhookTokenTTL {
		ttl = MaxWebhookTokenTTL
	}
	raw, hash, _, err := a.GenerateToken("vfo")
	if err != nil {
		return "", time.Time{}, err
	}
	now := a.now().UTC()
	expiresAt := now.Add(ttl)
	params := store.WebhookTokenMintParams{
		WorkspaceID:         workspaceID,
		WebhookID:           webhook.ID,
		ExpectedUpdatedAt:   webhook.UpdatedAt,
		ExpectedURL:         destinationURL,
		CaseID:              caseID,
		ExpectedCaseVersion: caseVersion,
		TriggerFindingID:    triggerFindingID,
		TriggerEvent:        triggerEvent,
		Resource:            resource,
		Token: models.OAuthToken{
			ID:          id.New("otok"),
			TokenHash:   hash,
			ClientID:    WebhookOAuthClientID,
			WorkspaceID: workspaceID,
			Scope:       "",
			Permissions: []string{},
			ExpiresAt:   expiresAt,
			CreatedAt:   now,
		},
		NowFunc: a.now,
	}
	if err := a.st.MintWebhookOAuthTokenAtomic(ctx, params); err != nil {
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
		if tok.ClientID != WebhookOAuthClientID ||
			strings.TrimSpace(tok.WorkspaceID) == "" ||
			strings.TrimSpace(tok.CaseID) == "" ||
			strings.TrimSpace(tok.WakeupID) == "" ||
			strings.TrimSpace(tok.Resource) == "" ||
			len(tok.WakeupBindingHash) != 32 ||
			tok.RefreshTokenHash != "" ||
			tok.RefreshExpiresAt != nil {
			return nil, ErrInvalidToken
		}
		if !tok.CreatedAt.IsZero() && tok.ExpiresAt.Sub(tok.CreatedAt) > MaxWebhookTokenTTL {
			return nil, ErrInvalidToken
		}
		if err := ValidateCaseTokenResource(tok.Resource); err != nil {
			return nil, ErrInvalidToken
		}
		if err := a.st.RevalidateCaseWebhookToken(ctx, *tok, now); err != nil {
			return nil, ErrInvalidToken
		}
		if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= 5*time.Minute {
			_ = a.st.TouchOAuthToken(ctx, tok.ID, now)
		}
		exp := tok.ExpiresAt.UTC()
		p := &Principal{
			Kind:          PrincipalOAuth,
			ID:            tok.ID,
			ClientID:      tok.ClientID,
			WorkspaceID:   tok.WorkspaceID,
			AllWorkspaces: false,
			Name:          "webhook-agent",
			Role:          "case_reader",
			Scopes:        nil,
			Permissions:   nil,
			CaseBinding: &models.CaseBinding{
				WorkspaceID:     tok.WorkspaceID,
				CaseID:          tok.CaseID,
				WakeupID:        tok.WakeupID,
				WakeupUpdatedAt: tok.WakeupUpdatedAt,
				BindingHash:     append([]byte(nil), tok.WakeupBindingHash...),
				Resource:        tok.Resource,
			},
			ExpiresAt: &exp,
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
		if a.scimDenied(ctx, tok.WorkspaceID, user.ID, user.Email) {
			return nil, ErrInvalidToken
		}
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
	var chosen models.WorkspaceSummary
	found := false
	for _, ws := range workspaces {
		if a.scimDenied(ctx, ws.ID, user.ID, user.Email) {
			continue
		}
		if !found || ws.ID == user.WorkspaceID {
			chosen = ws
			found = true
		}
		if ws.ID == user.WorkspaceID {
			break
		}
	}
	if !found {
		return nil, ErrInvalidToken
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
	if p.IsCaseToken() && workspaceRef != "" {
		return nil, ErrForbidden
	}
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
	if p.UserID != "" || p.Email != "" {
		if a.scimDenied(ctx, targetWSID, p.UserID, p.Email) {
			return nil, ErrForbidden
		}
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
	hash := a.HashToken(rawToken)
	match, err := a.st.MatchHostByAgentTokenHash(ctx, hash, a.now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrBusy) {
			return nil, err
		}
		return nil, ErrInvalidToken
	}
	if match == nil {
		return nil, ErrInvalidToken
	}
	p := &Principal{
		Kind:                 PrincipalAgent,
		ID:                   match.HostID,
		WorkspaceID:          match.WorkspaceID,
		HostID:               match.HostID,
		Name:                 match.Hostname,
		Scopes:               []string{agentScope},
		AgentTokenHash:       hash,
		AgentTokenGeneration: match.Generation,
		AgentTokenPrevious:   match.Previous,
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
		if strings.HasPrefix(raw, "vfg_") {
			return a.authenticateDelegatedRequest(r, raw)
		}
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
	if p.IsCaseToken() {
		if strings.TrimSpace(r.Header.Get("X-Workspace-ID")) != "" || strings.TrimSpace(r.URL.Query().Get("workspace")) != "" {
			return nil, ErrForbidden
		}
		return p, nil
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
