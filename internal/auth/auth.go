package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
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
)

type PrincipalKind string

const (
	PrincipalUser   PrincipalKind = "user"
	PrincipalAPIKey PrincipalKind = "api_key"
	PrincipalAgent  PrincipalKind = "agent"
	PrincipalOAuth  PrincipalKind = "oauth"
)

type Principal struct {
	permSet          map[string]struct{}
	Kind             PrincipalKind `json:"kind"`
	ID               string        `json:"id"`
	UserID           string        `json:"user_id,omitempty"`
	ClientID         string        `json:"client_id,omitempty"`
	WorkspaceID      string        `json:"workspace_id"`
	AllWorkspaces    bool          `json:"all_workspaces,omitempty"`
	Email            string        `json:"email,omitempty"`
	Name             string        `json:"name,omitempty"`
	Role             string        `json:"role,omitempty"`
	HostID           string        `json:"host_id,omitempty"`
	Scopes           []string      `json:"scopes"`
	Permissions      []string      `json:"permissions"`
	TokenPermissions []string      `json:"-"`
	ExpiresAt        *time.Time    `json:"-"`
}

func (p Principal) HasScope(scope string) bool {
	for _, s := range p.Scopes {
		if s == ScopeAdmin || s == scope {
			return true
		}
	}
	return false
}

func (p *Principal) IndexPermissions() {
	perms := p.Permissions
	if len(perms) == 0 && len(p.Scopes) > 0 {
		perms = models.PermissionsForScopes(p.Scopes)
	}
	p.permSet = make(map[string]struct{}, len(perms))
	for _, perm := range perms {
		p.permSet[perm] = struct{}{}
	}
}

func (p Principal) HasPermission(perm string) bool {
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
