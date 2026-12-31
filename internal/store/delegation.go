package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	ErrDelegationScopeEscalation = errors.New("delegation exceeds parent scope")
	ErrDelegationTTLExceeded     = errors.New("invalid delegation lifetime")
)

type DelegationStore interface {
	CreateDelegatedGrant(context.Context, CreateDelegatedGrantParams) (*models.DelegatedGrant, *models.DelegationReceipt, *GovernanceAuditAppendResult, error)
	GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error)
	GetDelegatedGrantByTokenHash(ctx context.Context, tokenHash string) (*models.DelegatedGrant, error)
	ListDelegatedGrants(ctx context.Context, workspaceID string, filter DelegatedGrantFilter) ([]models.DelegatedGrant, error)
	ConsumeDelegatedGrant(context.Context, ConsumeDelegatedGrantParams) (*ConsumeDelegatedGrantResult, error)
	RevokeDelegatedGrant(context.Context, RevokeDelegatedGrantParams) (*RevokeDelegatedGrantResult, error)
	RevokeDelegatedGrantsByParentPrincipal(context.Context, RevokeDelegatedGrantsByPrincipalParams) (*RevokeDelegatedGrantResult, error)
	RecordDelegationReceipt(context.Context, RecordDelegationReceiptParams) (*models.DelegationReceipt, *GovernanceAuditAppendResult, error)
	ListDelegationReceipts(ctx context.Context, workspaceID string, filter DelegationReceiptFilter) ([]models.DelegationReceipt, error)
	GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error)
	GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error)
}

type DelegationAuditBuilder func(models.DelegationReceipt) (GovernanceAuditAppendParams, error)

type CreateDelegatedGrantParams struct {
	Grant      models.DelegatedGrant
	BuildAudit DelegationAuditBuilder
	NowFunc    func() time.Time
}

type DelegatedGrantFilter struct {
	RootGrantID         string
	ParentGrantID       string
	ParentPrincipalID   string
	ParentPrincipalType string
	ChildSubject        string
	ActiveOnly          bool
	Now                 time.Time
	Limit               int
	Offset              int
}

type ConsumeDelegatedGrantParams struct {
	WorkspaceID string
	GrantID     string
	ToolName    string
	BuildAudit  DelegationAuditBuilder
	NowFunc     func() time.Time
}

type ConsumeDelegatedGrantResult struct {
	Consumed    bool                         `json:"consumed"`
	DenyReason  string                       `json:"deny_reason,omitempty"`
	Receipt     *models.DelegationReceipt    `json:"receipt"`
	AuditResult *GovernanceAuditAppendResult `json:"-"`
}

type RevokeDelegatedGrantParams struct {
	WorkspaceID string
	GrantID     string
	Reason      string
	BuildAudit  DelegationAuditBuilder
	NowFunc     func() time.Time
}

type RevokeDelegatedGrantsByPrincipalParams struct {
	WorkspaceID         string
	ParentPrincipalType string
	ParentPrincipalID   string
	Reason              string
	BuildAudit          DelegationAuditBuilder
	NowFunc             func() time.Time
}

type RevokeDelegatedGrantResult struct {
	RevokedCount    int                            `json:"revoked_count"`
	RevokedGrantIDs []string                       `json:"revoked_grant_ids"`
	Receipts        []models.DelegationReceipt     `json:"receipts"`
	AuditResults    []*GovernanceAuditAppendResult `json:"-"`
}

type RecordDelegationReceiptParams struct {
	Receipt    models.DelegationReceipt
	BuildAudit DelegationAuditBuilder
}

func NewDelegationReceipt(g models.DelegatedGrant, event, tool, reason string, now time.Time) models.DelegationReceipt {
	outcome := models.DelegationOutcomeAllowed
	switch event {
	case models.DelegationEventDenied:
		outcome = models.DelegationOutcomeDenied
	case models.DelegationEventRevoked, models.DelegationEventCascadeRevoked:
		outcome = models.DelegationOutcomeRevoked
	}
	return models.DelegationReceipt{
		ID: id.New("dgr"), WorkspaceID: g.WorkspaceID, GrantID: g.ID, RootGrantID: g.RootGrantID, ParentGrantID: g.ParentGrantID,
		ParentIdentity: g.ParentPrincipalType + ":" + g.ParentPrincipalID, ChildIdentity: g.ChildSubject,
		EventType: event, ToolName: tool, AttenuatedScope: g.AttenuatedScope(), Outcome: outcome, Reason: reason, CreatedAt: now.UTC(),
	}
}

type DelegationReceiptFilter struct {
	GrantID        string
	RootGrantID    string
	ParentGrantID  string
	ParentIdentity string
	ChildIdentity  string
	EventType      string
	ToolName       string
	Outcome        string
	Limit          int
	Offset         int
}

// DelegationReader keeps read-only authentication and transactional revalidation identical.
type DelegationReader interface {
	GetDelegatedGrant(ctx context.Context, workspaceID, grantID string) (*models.DelegatedGrant, error)
	GetOAuthTokenByID(ctx context.Context, tokenID string) (*models.OAuthToken, error)
	GetAPIKeyByID(ctx context.Context, workspaceID, keyID string) (*models.APIKey, error)
	GetWorkspaceMember(ctx context.Context, workspaceID, userID string) (*models.WorkspaceMember, error)
	IsSCIMDeniedInWorkspace(ctx context.Context, workspaceID, userID, email string) (bool, error)
}

func DelegationChain(ctx context.Context, reader DelegationReader, grant models.DelegatedGrant) ([]models.DelegatedGrant, error) {
	if grant.Depth < 1 || grant.Depth > models.MaxDelegationDepth || grant.ID == "" || grant.RootGrantID == "" {
		return nil, ErrForbidden
	}
	chain := []models.DelegatedGrant{grant}
	for grant.Depth > 1 {
		if grant.ParentGrantID == "" || grant.ParentPrincipalType != "delegated" || grant.ParentPrincipalID != grant.ParentGrantID {
			return nil, ErrForbidden
		}
		parent, err := reader.GetDelegatedGrant(ctx, grant.WorkspaceID, grant.ParentGrantID)
		if err != nil {
			return nil, err
		}
		if parent.Depth != grant.Depth-1 || parent.RootGrantID != grant.RootGrantID ||
			parent.WorkspaceID != grant.WorkspaceID || !grant.Attenuates(*parent) {
			return nil, ErrDelegationScopeEscalation
		}
		if grant.ExpiresAt.After(parent.ExpiresAt) {
			return nil, ErrDelegationTTLExceeded
		}
		chain = append(chain, *parent)
		grant = *parent
	}
	if grant.ID != grant.RootGrantID || grant.ParentGrantID != "" {
		return nil, ErrForbidden
	}
	return chain, nil
}

func CheckDelegationRoot(ctx context.Context, reader DelegationReader, root models.DelegatedGrant, now time.Time) error {
	ws, principalID := root.WorkspaceID, root.ParentPrincipalID
	if ws == "" || principalID == "" {
		return ErrForbidden
	}
	covers := func(perms []string) bool {
		for _, required := range root.AllowedPerms {
			if !slices.Contains(perms, required) {
				return false
			}
		}
		return true
	}
	var userID string
	switch MutationActorKind(root.ParentPrincipalType) {
	case MutationActorUser:
		userID = principalID
	case MutationActorAPIKey:
		key, err := reader.GetAPIKeyByID(ctx, ws, principalID)
		if err != nil {
			return err
		}
		if key.WorkspaceID != ws || !covers(models.PermissionsForScopes(key.Scopes)) {
			return ErrDelegationScopeEscalation
		}
		if key.ExpiresAt != nil && (!now.Before(*key.ExpiresAt) || root.ExpiresAt.After(*key.ExpiresAt)) {
			return ErrDelegationTTLExceeded
		}
		if key.UserID == "" {
			return nil
		}
		userID = key.UserID
	case MutationActorOAuth:
		token, err := reader.GetOAuthTokenByID(ctx, principalID)
		if err != nil {
			return err
		}
		if token.UserID == "" || token.CaseID != "" || token.WakeupID != "" || token.RevokedAt != nil ||
			(token.WorkspaceID != "" && token.WorkspaceID != ws) {
			return ErrForbidden
		}
		if !now.Before(token.ExpiresAt) || root.ExpiresAt.After(token.ExpiresAt) {
			return ErrDelegationTTLExceeded
		}
		if !covers(token.Permissions) {
			return ErrDelegationScopeEscalation
		}
		userID = token.UserID
	default:
		return ErrForbidden
	}
	member, err := reader.GetWorkspaceMember(ctx, ws, userID)
	if err != nil {
		return err
	}
	if !covers(member.Permissions) {
		return ErrDelegationScopeEscalation
	}
	denied, err := reader.IsSCIMDeniedInWorkspace(ctx, ws, userID, member.Email)
	if err != nil {
		return err
	}
	if denied {
		return ErrForbidden
	}
	return nil
}
