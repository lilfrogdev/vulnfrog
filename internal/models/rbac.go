package models

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	PermHostsRead        = "hosts:read"
	PermHostsEnroll      = "hosts:enroll"
	PermHostsDelete      = "hosts:delete"
	PermHostsMove        = "hosts:move"
	PermHostsRotateToken = "hosts:rotate-token"
	PermFindingsRead     = "findings:read"
	PermFindingsSuppress = "findings:suppress"
	PermComplianceRead   = "compliance:read"
	PermComplianceExport = "compliance:export"
	PermCompliancePolicy = "compliance:policy"
	PermLogsRead         = "logs:read"
	PermFIMRead          = "fim:read"
	PermRuntimeRead      = "runtime:read"
	PermAlertsRead       = "alerts:read"
	PermAlertsWrite      = "alerts:write"
	PermMembersRead      = "members:read"
	PermMembersManage    = "members:manage"
	PermRolesManage      = "roles:manage"
	PermKeysManage       = "keys:manage"
	PermWorkspaceManage  = "workspace:manage"
	PermCasesLinkChange  = "cases:link_change"
	PermScansEvaluate    = "scans:evaluate"
)

const (
	SystemRoleOwner  = "owner"
	SystemRoleAdmin  = "admin"
	SystemRoleMember = "member"
	SystemRoleViewer = "viewer"
)

const (
	DeviceCodeStatusPending  = "pending"
	DeviceCodeStatusApproved = "approved"
	DeviceCodeStatusDenied   = "denied"
	DeviceCodeStatusConsumed = "consumed"
)

var permissionCatalog = []string{
	PermHostsRead,
	PermHostsEnroll,
	PermHostsDelete,
	PermHostsMove,
	PermHostsRotateToken,
	PermFindingsRead,
	PermFindingsSuppress,
	PermComplianceRead,
	PermComplianceExport,
	PermCompliancePolicy,
	PermLogsRead,
	PermFIMRead,
	PermRuntimeRead,
	PermAlertsRead,
	PermAlertsWrite,
	PermMembersRead,
	PermMembersManage,
	PermRolesManage,
	PermKeysManage,
	PermWorkspaceManage,
	PermCasesLinkChange,
	PermScansEvaluate,
}

var readPermissions = []string{
	PermHostsRead,
	PermFindingsRead,
	PermComplianceRead,
	PermComplianceExport,
	PermLogsRead,
	PermFIMRead,
	PermRuntimeRead,
	PermAlertsRead,
	PermMembersRead,
}

var writePermissions = []string{
	PermHostsEnroll,
	PermHostsDelete,
	PermHostsMove,
	PermHostsRotateToken,
	PermFindingsSuppress,
	PermCompliancePolicy,
	PermAlertsWrite,
	PermMembersManage,
	PermRolesManage,
	PermKeysManage,
	PermCasesLinkChange,
	PermScansEvaluate,
}

var memberPermissions = []string{
	PermHostsRead,
	PermHostsEnroll,
	PermFindingsRead,
	PermFindingsSuppress,
	PermComplianceRead,
	PermComplianceExport,
	PermLogsRead,
	PermFIMRead,
	PermRuntimeRead,
	PermAlertsRead,
	PermMembersRead,
}

var legacyWritePermissions = []string{
	PermHostsRead,
	PermHostsEnroll,
	PermHostsDelete,
	PermFindingsRead,
	PermFindingsSuppress,
	PermComplianceRead,
	PermComplianceExport,
	PermCompliancePolicy,
	PermLogsRead,
	PermFIMRead,
	PermRuntimeRead,
	PermAlertsRead,
	PermAlertsWrite,
	PermMembersRead,
	PermKeysManage,
}

func AllPermissions() []string {
	out := make([]string, len(permissionCatalog))
	copy(out, permissionCatalog)
	return out
}

func ReadOnlyPermissions() []string {
	return sortedCopy(readPermissions)
}

func ValidPermission(perm string) bool {
	return contains(permissionCatalog, perm)
}

func NormalizePermissions(perms []string) ([]string, error) {
	seen := make(map[string]struct{}, len(perms))
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !ValidPermission(p) {
			return nil, fmt.Errorf("invalid permission %q", p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func SystemRolePermissions(roleName string) ([]string, bool) {
	switch strings.ToLower(strings.TrimSpace(roleName)) {
	case SystemRoleOwner:
		return sortedCopy(AllPermissions()), true
	case SystemRoleAdmin:
		out := make([]string, 0, len(permissionCatalog))
		for _, p := range permissionCatalog {
			if p != PermWorkspaceManage {
				out = append(out, p)
			}
		}
		return sortedCopy(out), true
	case SystemRoleMember:
		return sortedCopy(memberPermissions), true
	case SystemRoleViewer:
		return sortedCopy(readPermissions), true
	default:
		return nil, false
	}
}

func SystemRoleSpecs() []WorkspaceRole {
	specs := []struct {
		name string
		desc string
	}{
		{SystemRoleOwner, "Full control of the workspace, including membership and workspace management."},
		{SystemRoleAdmin, "Manage hosts, findings, policies, and members, except workspace-level settings."},
		{SystemRoleMember, "Operate hosts and triage findings, with read access across the workspace."},
		{SystemRoleViewer, "Read-only access to hosts, findings, compliance, and alerts."},
	}
	out := make([]WorkspaceRole, 0, len(specs))
	for _, s := range specs {
		perms, _ := SystemRolePermissions(s.name)
		out = append(out, WorkspaceRole{
			Name:        s.name,
			Description: s.desc,
			Permissions: perms,
			IsSystem:    true,
		})
	}
	return out
}

func PermissionsForScopes(scopes []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(perms ...string) {
		for _, p := range perms {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, scope := range scopes {
		scope = strings.ToLower(strings.TrimSpace(scope))
		switch scope {
		case "read":
			add(readPermissions...)
		case "write":
			add(legacyWritePermissions...)
		case "admin":
			add(permissionCatalog...)
		default:
			if ValidPermission(scope) {
				add(scope)
			}
		}
	}
	out = nonNil(out)
	sort.Strings(out)
	return out
}

func PermissionsForLegacyRole(role string) []string {
	out := make([]string, 0, len(permissionCatalog))
	switch strings.ToLower(strings.TrimSpace(role)) {
	case SystemRoleOwner, SystemRoleAdmin:
		out = append(out, permissionCatalog...)
	case "editor", "write":
		out = append(out, legacyWritePermissions...)
	case SystemRoleMember:
		out = append(out, memberPermissions...)
	default:
		out = append(out, readPermissions...)
	}
	out = nonNil(out)
	sort.Strings(out)
	return out
}

func ScopesFromPermissions(perms []string) []string {
	set := make(map[string]struct{}, len(perms))
	for _, p := range perms {
		set[p] = struct{}{}
	}
	allPresent := true
	for _, p := range permissionCatalog {
		if _, ok := set[p]; !ok {
			allPresent = false
			break
		}
	}
	if allPresent {
		return []string{"read", "write", "admin"}
	}
	if _, ok := set[PermWorkspaceManage]; ok {
		if _, ok := set[PermRolesManage]; ok {
			return []string{"read", "write", "admin"}
		}
	}
	scopes := []string{}
	for _, p := range readPermissions {
		if _, ok := set[p]; ok {
			scopes = append(scopes, "read")
			break
		}
	}
	for _, p := range writePermissions {
		if _, ok := set[p]; ok {
			scopes = append(scopes, "write")
			break
		}
	}
	return scopes
}

func IntersectPermissions(base, allowed []string) []string {
	if len(allowed) == 0 {
		return sortedDedup(base)
	}
	allow := make(map[string]struct{}, len(allowed))
	for _, p := range allowed {
		allow[p] = struct{}{}
	}
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base))
	for _, p := range base {
		if _, ok := allow[p]; !ok {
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

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func sortedCopy(list []string) []string {
	out := make([]string, len(list))
	copy(out, list)
	sort.Strings(out)
	return out
}

func sortedDedup(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, v := range list {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

type WorkspaceRole struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type WorkspaceMember struct {
	WorkspaceID string    `json:"workspace_id"`
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	RoleID      string    `json:"role_id"`
	RoleName    string    `json:"role_name"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
}

type WorkspaceSummary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	RoleID      string    `json:"role_id,omitempty"`
	RoleName    string    `json:"role_name,omitempty"`
	Permissions []string  `json:"permissions,omitempty"`
	HostCount   int       `json:"host_count"`
	CreatedAt   time.Time `json:"created_at"`
}

type WorkspaceInvite struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Email       string     `json:"email"`
	RoleID      string     `json:"role_id"`
	RoleName    string     `json:"role_name,omitempty"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	InvitedBy   string     `json:"invited_by"`
	ExpiresAt   time.Time  `json:"expires_at"`
	AcceptedAt  *time.Time `json:"accepted_at,omitempty"`
	AcceptedBy  string     `json:"accepted_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type OAuthClient struct {
	ClientID                string    `json:"client_id"`
	ClientName              string    `json:"client_name"`
	RedirectURIs            []string  `json:"redirect_uris"`
	GrantTypes              []string  `json:"grant_types"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method"`
	CreatedAt               time.Time `json:"created_at"`
	Dynamic                 bool      `json:"-"`
}

type OAuthAuthCode struct {
	CodeHash            string     `json:"-"`
	ClientID            string     `json:"client_id"`
	UserID              string     `json:"user_id"`
	WorkspaceID         string     `json:"workspace_id"`
	RedirectURI         string     `json:"redirect_uri"`
	Scope               string     `json:"scope"`
	Permissions         []string   `json:"permissions"`
	CodeChallenge       string     `json:"code_challenge"`
	CodeChallengeMethod string     `json:"code_challenge_method"`
	ExpiresAt           time.Time  `json:"expires_at"`
	UsedAt              *time.Time `json:"used_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

type OAuthDeviceCode struct {
	DeviceCodeHash  string    `json:"-"`
	UserCode        string    `json:"user_code"`
	ClientID        string    `json:"client_id"`
	Scope           string    `json:"scope"`
	WorkspaceID     string    `json:"workspace_id"`
	UserID          string    `json:"user_id"`
	Permissions     []string  `json:"permissions"`
	Status          string    `json:"status"`
	IntervalSeconds int       `json:"interval_seconds"`
	ExpiresAt       time.Time `json:"expires_at"`
	CreatedAt       time.Time `json:"created_at"`
}

type OAuthToken struct {
	ID                string     `json:"id"`
	TokenHash         string     `json:"-"`
	RefreshTokenHash  string     `json:"-"`
	ClientID          string     `json:"client_id"`
	UserID            string     `json:"user_id"`
	WorkspaceID       string     `json:"workspace_id"`
	Scope             string     `json:"scope"`
	Permissions       []string   `json:"permissions"`
	ExpiresAt         time.Time  `json:"expires_at"`
	RefreshExpiresAt  *time.Time `json:"refresh_expires_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	FamilyID          string     `json:"-"`
	AuthCodeHash      string     `json:"-"`
	CaseID            string     `json:"case_id,omitempty"`
	WakeupID          string     `json:"wakeup_id,omitempty"`
	WakeupUpdatedAt   string     `json:"wakeup_updated_at,omitempty"`
	WakeupBindingHash []byte     `json:"-"`
	Resource          string     `json:"resource,omitempty"`
}
