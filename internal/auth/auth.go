package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	ScopeRead  = "read"
	ScopeWrite = "write"
	ScopeAdmin = "admin"

	SessionCookieName = "vf_session"
)

var (
	ErrUnauthorized  = errors.New("unauthorized")
	ErrForbidden     = errors.New("forbidden")
	ErrSetupRequired = errors.New("initial admin setup required")
	ErrAlreadySetup  = errors.New("admin user already exists")
	ErrInvalidCreds  = errors.New("invalid email or password")
	ErrInvalidToken  = errors.New("invalid or expired token")

	ErrWakeupDelegationDenied = store.ErrWakeupDelegationDenied
)

type PrincipalKind string

const (
	PrincipalUser   PrincipalKind = "user"
	PrincipalAPIKey PrincipalKind = "api_key"
	PrincipalAgent  PrincipalKind = "agent"
	PrincipalOAuth  PrincipalKind = "oauth"
)

type Principal struct {
	permSet              map[string]struct{}
	Kind                 PrincipalKind       `json:"kind"`
	ID                   string              `json:"id"`
	UserID               string              `json:"user_id,omitempty"`
	ClientID             string              `json:"client_id,omitempty"`
	WorkspaceID          string              `json:"workspace_id"`
	AllWorkspaces        bool                `json:"all_workspaces,omitempty"`
	Email                string              `json:"email,omitempty"`
	Name                 string              `json:"name,omitempty"`
	Role                 string              `json:"role,omitempty"`
	HostID               string              `json:"host_id,omitempty"`
	CaseBinding          *models.CaseBinding `json:"case_binding,omitempty"`
	Scopes               []string            `json:"scopes"`
	Permissions          []string            `json:"permissions"`
	TokenPermissions     []string            `json:"-"`
	ExpiresAt            *time.Time          `json:"-"`
	AgentTokenHash       string              `json:"-"`
	AgentTokenGeneration int64               `json:"-"`
	AgentTokenPrevious   bool                `json:"-"`
}

func (p *Principal) IsCaseToken() bool {
	return p != nil && p.CaseBinding != nil && strings.TrimSpace(p.CaseBinding.CaseID) != ""
}

func (p Principal) HasScope(scope string) bool {
	if p.IsCaseToken() {
		return false
	}
	for _, s := range p.Scopes {
		if s == ScopeAdmin || s == scope {
			return true
		}
	}
	return false
}

func (p *Principal) IndexPermissions() {
	if p.IsCaseToken() {
		p.permSet = map[string]struct{}{}
		return
	}
	perms := p.Permissions
	if len(perms) == 0 && len(p.Scopes) > 0 {
		perms = models.PermissionsForScopes(p.Scopes)
	}
	p.permSet = make(map[string]struct{}, len(perms))
	for _, perm := range perms {
		p.permSet[perm] = struct{}{}
	}
}

func (p Principal) EffectivePermissions() []string {
	if p.IsCaseToken() {
		return nil
	}
	if len(p.Permissions) > 0 {
		return append([]string(nil), p.Permissions...)
	}
	if len(p.Scopes) > 0 {
		return models.PermissionsForScopes(p.Scopes)
	}
	return nil
}

func (p Principal) HasPermission(perm string) bool {
	if p.IsCaseToken() {
		return false
	}
	if p.permSet != nil {
		_, ok := p.permSet[perm]
		return ok
	}
	for _, candidate := range p.Permissions {
		if candidate == perm {
			return true
		}
	}
	if len(p.Permissions) == 0 && len(p.Scopes) > 0 {
		for _, candidate := range models.PermissionsForScopes(p.Scopes) {
			if candidate == perm {
				return true
			}
		}
	}
	return false
}

func CanDelegateWakeupMCPToken(p *Principal) bool {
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

func ApplyWakeupDelegation(w *models.AgentWakeup, p *Principal) error {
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
	if !CanDelegateWakeupMCPToken(p) {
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
		w.DelegatedByType = models.WakeupDelegatorSession
		w.DelegatedByUserID = uid
		w.DelegatedByKeyID = ""
	case PrincipalOAuth:
		uid := strings.TrimSpace(p.UserID)
		if uid == "" {
			return ErrForbidden
		}
		w.DelegatedByType = models.WakeupDelegatorOAuth
		w.DelegatedByUserID = uid
		w.DelegatedByKeyID = ""
	case PrincipalAPIKey:
		kid := strings.TrimSpace(p.ID)
		if kid == "" {
			return ErrForbidden
		}
		w.DelegatedByType = models.WakeupDelegatorAPIKey
		w.DelegatedByUserID = strings.TrimSpace(p.UserID)
		w.DelegatedByKeyID = kid
	default:
		return ErrForbidden
	}
	w.DelegatedPerms = delegated
	return nil
}

type Authenticator interface {
	NeedsSetup(ctx context.Context, workspaceID string) (bool, error)
	SetupAdmin(ctx context.Context, workspaceID, email, password string) (*models.User, error)
	Login(ctx context.Context, workspaceID, email, password string) (*models.User, string, error)
	CreateSessionToken(user models.User) (string, error)
	VerifySessionToken(ctx context.Context, token string) (*Principal, error)
	CreateAPIKey(ctx context.Context, workspaceID, name string, scopes []string, expiresAt *time.Time) (*models.APIKey, string, error)
	VerifyAPIKey(ctx context.Context, rawKey string) (*Principal, error)
	VerifyAgentToken(ctx context.Context, rawToken string) (*Principal, error)
	AuthenticateRequest(r *http.Request) (*Principal, error)
	HashToken(raw string) string
	GenerateToken(prefix string) (raw string, hash string, shortPrefix string, err error)
}

type principalCtxKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalCtxKey{}).(*Principal)
	return p, ok && p != nil
}

// SessionIDFromRequest extracts the verified session ID from the session cookie for userID.
func (a *LocalAdminAuth) SessionIDFromRequest(r *http.Request, userID string) string {
	if a == nil || r == nil {
		return ""
	}
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	p, err := a.parseSessionToken(cookie.Value)
	if err != nil || p.SID == "" || p.UID == "" {
		return ""
	}
	if userID != "" && p.UID != userID {
		return ""
	}
	return p.SID
}

// PrepareUserForInvite validates and hashes credentials outside DB write locks.
func (a *LocalAdminAuth) PrepareUserForInvite(ctx context.Context, workspaceID, email, password, roleName string) (*models.User, error) {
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
	return &models.User{
		ID:           id.New("usr"),
		WorkspaceID:  workspaceID,
		Email:        email,
		PasswordHash: hash,
		Role:         roleName,
		AuthProvider: "local",
		CreatedAt:    a.now().UTC(),
	}, nil
}
