package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type fakeStore struct {
	mu           sync.Mutex
	users        map[string]models.User
	apiKeys      map[string]models.APIKey
	hosts        map[string]models.Host
	workspaces   map[string]models.Workspace
	roles        map[string]models.WorkspaceRole
	members      map[string]models.WorkspaceMember
	invites      map[string]models.WorkspaceInvite
	oauthClients map[string]models.OAuthClient
	oauthCodes   map[string]models.OAuthAuthCode
	oauthDevices map[string]models.OAuthDeviceCode
	oauthTokens  map[string]models.OAuthToken
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:        make(map[string]models.User),
		apiKeys:      make(map[string]models.APIKey),
		hosts:        make(map[string]models.Host),
		workspaces:   make(map[string]models.Workspace),
		roles:        make(map[string]models.WorkspaceRole),
		members:      make(map[string]models.WorkspaceMember),
		invites:      make(map[string]models.WorkspaceInvite),
		oauthClients: make(map[string]models.OAuthClient),
		oauthCodes:   make(map[string]models.OAuthAuthCode),
		oauthDevices: make(map[string]models.OAuthDeviceCode),
		oauthTokens:  make(map[string]models.OAuthToken),
	}
}

func (f *fakeStore) Close() error { return nil }

func (f *fakeStore) EnsureWorkspace(_ context.Context, ws models.Workspace) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ws.CreatedAt.IsZero() {
		ws.CreatedAt = time.Now().UTC()
	}
	f.workspaces[ws.ID] = ws
	return nil
}

func (f *fakeStore) GetWorkspace(_ context.Context, workspaceID string) (*models.Workspace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ws, ok := f.workspaces[workspaceID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &ws, nil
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

func (f *fakeStore) ListWorkspaces(context.Context) ([]models.Workspace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.Workspace, 0, len(f.workspaces))
	for _, ws := range f.workspaces {
		out = append(out, ws)
	}
	return out, nil
}

func (f *fakeStore) GetWorkspaceByName(_ context.Context, name string) (*models.Workspace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ws := range f.workspaces {
		if ws.Name == name {
			found := ws
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) DeleteWorkspace(_ context.Context, workspaceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.workspaces[workspaceID]; !ok {
		return store.ErrNotFound
	}
	delete(f.workspaces, workspaceID)
	for roleID, role := range f.roles {
		if role.WorkspaceID == workspaceID {
			delete(f.roles, roleID)
		}
	}
	for key, member := range f.members {
		if member.WorkspaceID == workspaceID {
			delete(f.members, key)
		}
	}
	return nil
}

func (f *fakeStore) CountWorkspaces(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.workspaces), nil
}

func (f *fakeStore) GetUserByEmailGlobal(_ context.Context, email string) (*models.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.Email == email {
			found := u
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) GetUserByIDGlobal(_ context.Context, userID string) (*models.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &u, nil
}

func (f *fakeStore) MoveHost(_ context.Context, fromWorkspaceID, toWorkspaceID, hostID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, h := range f.hosts {
		if h.WorkspaceID == fromWorkspaceID && h.ID == hostID {
			h.WorkspaceID = toWorkspaceID
			f.hosts[key] = h
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) EnsureSystemRoles(_ context.Context, workspaceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	for _, spec := range models.SystemRoleSpecs() {
		roleID := "role_" + workspaceID + "_" + spec.Name
		if _, ok := f.roles[roleID]; ok {
			continue
		}
		spec.ID = roleID
		spec.WorkspaceID = workspaceID
		spec.CreatedAt = now
		spec.UpdatedAt = now
		f.roles[roleID] = spec
	}
	return nil
}

func (f *fakeStore) CreateWorkspaceRole(_ context.Context, role models.WorkspaceRole) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if role.ID == "" {
		role.ID = id.New("role")
	}
	if _, ok := f.roles[role.ID]; ok {
		return store.ErrConflict
	}
	now := time.Now().UTC()
	if role.CreatedAt.IsZero() {
		role.CreatedAt = now
	}
	if role.UpdatedAt.IsZero() {
		role.UpdatedAt = now
	}
	role.Permissions = append([]string(nil), role.Permissions...)
	f.roles[role.ID] = role
	return nil
}

func (f *fakeStore) UpdateWorkspaceRole(_ context.Context, role models.WorkspaceRole) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.roles[role.ID]
	if !ok || existing.WorkspaceID != role.WorkspaceID {
		return store.ErrNotFound
	}
	role.CreatedAt = existing.CreatedAt
	role.UpdatedAt = time.Now().UTC()
	role.Permissions = append([]string(nil), role.Permissions...)
	f.roles[role.ID] = role
	return nil
}

func (f *fakeStore) DeleteWorkspaceRole(_ context.Context, workspaceID, roleID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	role, ok := f.roles[roleID]
	if !ok || role.WorkspaceID != workspaceID {
		return store.ErrNotFound
	}
	if role.IsSystem {
		return store.ErrSystemRole
	}
	delete(f.roles, roleID)
	return nil
}

func (f *fakeStore) GetWorkspaceRole(_ context.Context, workspaceID, roleID string) (*models.WorkspaceRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	role, ok := f.roles[roleID]
	if !ok || role.WorkspaceID != workspaceID {
		return nil, store.ErrNotFound
	}
	return &role, nil
}

func (f *fakeStore) GetWorkspaceRoleByName(_ context.Context, workspaceID, name string) (*models.WorkspaceRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, role := range f.roles {
		if role.WorkspaceID == workspaceID && role.Name == name {
			found := role
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) ListWorkspaceRoles(_ context.Context, workspaceID string) ([]models.WorkspaceRole, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.WorkspaceRole, 0, len(f.roles))
	for _, role := range f.roles {
		if role.WorkspaceID == workspaceID {
			out = append(out, role)
		}
	}
	return out, nil
}

func memberKey(workspaceID, userID string) string {
	return workspaceID + "|" + userID
}

func (f *fakeStore) UpsertWorkspaceMember(_ context.Context, workspaceID, userID, roleID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	role, ok := f.roles[roleID]
	if !ok || role.WorkspaceID != workspaceID {
		return store.ErrNotFound
	}
	member := models.WorkspaceMember{
		WorkspaceID: workspaceID,
		UserID:      userID,
		RoleID:      roleID,
		RoleName:    role.Name,
		Permissions: append([]string(nil), role.Permissions...),
		CreatedAt:   time.Now().UTC(),
	}
	if u, ok := f.users[userID]; ok {
		member.Email = u.Email
	}
	key := memberKey(workspaceID, userID)
	if existing, ok := f.members[key]; ok {
		member.CreatedAt = existing.CreatedAt
	}
	f.members[key] = member
	return nil
}

func (f *fakeStore) GetWorkspaceMember(_ context.Context, workspaceID, userID string) (*models.WorkspaceMember, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	member, ok := f.members[memberKey(workspaceID, userID)]
	if !ok {
		return nil, store.ErrNotFound
	}
	member.Permissions = append([]string(nil), member.Permissions...)
	return &member, nil
}

func (f *fakeStore) ListWorkspaceMembers(_ context.Context, workspaceID string) ([]models.WorkspaceMember, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.WorkspaceMember, 0, len(f.members))
	for _, member := range f.members {
		if member.WorkspaceID == workspaceID {
			member.Permissions = append([]string(nil), member.Permissions...)
			out = append(out, member)
		}
	}
	return out, nil
}

func (f *fakeStore) ListUserWorkspaces(_ context.Context, userID string) ([]models.WorkspaceSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.WorkspaceSummary, 0, len(f.members))
	for _, member := range f.members {
		if member.UserID != userID {
			continue
		}
		summary := models.WorkspaceSummary{
			ID:          member.WorkspaceID,
			RoleID:      member.RoleID,
			RoleName:    member.RoleName,
			Permissions: append([]string(nil), member.Permissions...),
			CreatedAt:   member.CreatedAt,
		}
		if ws, ok := f.workspaces[member.WorkspaceID]; ok {
			summary.Name = ws.Name
			if summary.CreatedAt.IsZero() {
				summary.CreatedAt = ws.CreatedAt
			}
		}
		for _, h := range f.hosts {
			if h.WorkspaceID == member.WorkspaceID {
				summary.HostCount++
			}
		}
		out = append(out, summary)
	}
	return out, nil
}

func (f *fakeStore) DeleteWorkspaceMember(_ context.Context, workspaceID, userID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := memberKey(workspaceID, userID)
	if _, ok := f.members[key]; !ok {
		return store.ErrNotFound
	}
	delete(f.members, key)
	return nil
}

func (f *fakeStore) CreateWorkspaceInvite(_ context.Context, invite models.WorkspaceInvite) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if invite.ID == "" {
		invite.ID = id.New("inv")
	}
	if invite.CreatedAt.IsZero() {
		invite.CreatedAt = time.Now().UTC()
	}
	if role, ok := f.roles[invite.RoleID]; ok {
		invite.RoleName = role.Name
	}
	f.invites[invite.ID] = invite
	return nil
}

func (f *fakeStore) ListWorkspaceInvites(_ context.Context, workspaceID string) ([]models.WorkspaceInvite, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]models.WorkspaceInvite, 0, len(f.invites))
	for _, invite := range f.invites {
		if invite.WorkspaceID == workspaceID {
			out = append(out, invite)
		}
	}
	return out, nil
}

func (f *fakeStore) GetWorkspaceInviteByHash(_ context.Context, tokenHash string) (*models.WorkspaceInvite, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, invite := range f.invites {
		if invite.TokenHash == tokenHash {
			found := invite
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) DeleteWorkspaceInvite(_ context.Context, workspaceID, inviteID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	invite, ok := f.invites[inviteID]
	if !ok || invite.WorkspaceID != workspaceID {
		return store.ErrNotFound
	}
	delete(f.invites, inviteID)
	return nil
}

func (f *fakeStore) MarkWorkspaceInviteAccepted(_ context.Context, inviteID, userID string, acceptedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	invite, ok := f.invites[inviteID]
	if !ok {
		return store.ErrNotFound
	}
	accepted := acceptedAt
	invite.AcceptedAt = &accepted
	invite.AcceptedBy = userID
	f.invites[inviteID] = invite
	return nil
}

func (f *fakeStore) AcceptWorkspaceInvite(_ context.Context, inviteID, workspaceID, userID, roleID string, acceptedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	invite, ok := f.invites[inviteID]
	if !ok || invite.WorkspaceID != workspaceID {
		return store.ErrNotFound
	}
	if invite.AcceptedAt != nil || !acceptedAt.Before(invite.ExpiresAt) || invite.RoleID != roleID {
		return store.ErrConflict
	}
	accepted := acceptedAt
	invite.AcceptedAt = &accepted
	invite.AcceptedBy = userID
	f.invites[inviteID] = invite
	member := models.WorkspaceMember{WorkspaceID: workspaceID, UserID: userID, RoleID: roleID, CreatedAt: acceptedAt}
	if role, ok := f.roles[roleID]; ok {
		member.RoleName = role.Name
		member.Permissions = append([]string(nil), role.Permissions...)
	}
	if u, ok := f.users[userID]; ok {
		member.Email = u.Email
	}
	f.members[memberKey(workspaceID, userID)] = member
	return nil
}

func (f *fakeStore) CreateOAuthClient(_ context.Context, client models.OAuthClient) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.oauthClients[client.ClientID]; ok {
		return store.ErrConflict
	}
	f.oauthClients[client.ClientID] = client
	return nil
}

func (f *fakeStore) GetOAuthClient(_ context.Context, clientID string) (*models.OAuthClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	client, ok := f.oauthClients[clientID]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &client, nil
}

func (f *fakeStore) CreateOAuthAuthCode(_ context.Context, code models.OAuthAuthCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.oauthCodes[code.CodeHash]; ok {
		return store.ErrConflict
	}
	f.oauthCodes[code.CodeHash] = code
	return nil
}

func (f *fakeStore) GetOAuthAuthCode(_ context.Context, codeHash string) (*models.OAuthAuthCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	code, ok := f.oauthCodes[codeHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &code, nil
}

func (f *fakeStore) ConsumeOAuthAuthCode(_ context.Context, codeHash string, usedAt time.Time) (*models.OAuthAuthCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	code, ok := f.oauthCodes[codeHash]
	if !ok || code.UsedAt != nil || !usedAt.Before(code.ExpiresAt) {
		return nil, store.ErrNotFound
	}
	used := usedAt
	code.UsedAt = &used
	f.oauthCodes[codeHash] = code
	return &code, nil
}

func (f *fakeStore) ExchangeOAuthAuthCode(_ context.Context, codeHash string, usedAt time.Time, tok models.OAuthToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	code, ok := f.oauthCodes[codeHash]
	if !ok || code.UsedAt != nil {
		return store.ErrConflict
	}
	used := usedAt
	code.UsedAt = &used
	f.oauthCodes[codeHash] = code
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	tok.Permissions = append([]string(nil), tok.Permissions...)
	f.oauthTokens[tok.TokenHash] = tok
	return nil
}

func (f *fakeStore) CreateOAuthDeviceCode(_ context.Context, dc models.OAuthDeviceCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.oauthDevices[dc.DeviceCodeHash]; ok {
		return store.ErrConflict
	}
	f.oauthDevices[dc.DeviceCodeHash] = dc
	return nil
}

func (f *fakeStore) GetOAuthDeviceCodeByHash(_ context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	dc, ok := f.oauthDevices[deviceCodeHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	return &dc, nil
}

func (f *fakeStore) GetOAuthDeviceCodeByUserCode(_ context.Context, userCode string) (*models.OAuthDeviceCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, dc := range f.oauthDevices {
		if dc.UserCode == userCode {
			found := dc
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) ApproveOAuthDeviceCode(_ context.Context, userCode, userID, workspaceID string, perms []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, dc := range f.oauthDevices {
		if dc.UserCode == userCode {
			dc.UserID = userID
			dc.WorkspaceID = workspaceID
			dc.Permissions = append([]string(nil), perms...)
			dc.Status = models.DeviceCodeStatusApproved
			f.oauthDevices[key] = dc
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) DenyOAuthDeviceCode(_ context.Context, userCode string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, dc := range f.oauthDevices {
		if dc.UserCode == userCode {
			dc.Status = models.DeviceCodeStatusDenied
			f.oauthDevices[key] = dc
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) ConsumeOAuthDeviceCode(_ context.Context, deviceCodeHash string) (*models.OAuthDeviceCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	dc, ok := f.oauthDevices[deviceCodeHash]
	if !ok || dc.Status != models.DeviceCodeStatusApproved {
		return nil, store.ErrNotFound
	}
	dc.Status = models.DeviceCodeStatusConsumed
	f.oauthDevices[deviceCodeHash] = dc
	return &dc, nil
}

func (f *fakeStore) CreateOAuthToken(_ context.Context, tok models.OAuthToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.oauthTokens[tok.TokenHash]; ok {
		return store.ErrConflict
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	tok.Permissions = append([]string(nil), tok.Permissions...)
	f.oauthTokens[tok.TokenHash] = tok
	return nil
}

func (f *fakeStore) GetOAuthTokenByAccessHash(_ context.Context, tokenHash string) (*models.OAuthToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, ok := f.oauthTokens[tokenHash]
	if !ok {
		return nil, store.ErrNotFound
	}
	tok.Permissions = append([]string(nil), tok.Permissions...)
	return &tok, nil
}

func (f *fakeStore) GetOAuthTokenByRefreshHash(_ context.Context, refreshHash string) (*models.OAuthToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, tok := range f.oauthTokens {
		if refreshHash != "" && tok.RefreshTokenHash == refreshHash {
			found := tok
			found.Permissions = append([]string(nil), tok.Permissions...)
			return &found, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeStore) TouchOAuthToken(_ context.Context, tokenID string, usedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, tok := range f.oauthTokens {
		if tok.ID == tokenID {
			used := usedAt
			tok.LastUsedAt = &used
			f.oauthTokens[key] = tok
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) RevokeOAuthToken(_ context.Context, tokenID string, revokedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, tok := range f.oauthTokens {
		if tok.ID == tokenID {
			revoked := revokedAt
			tok.RevokedAt = &revoked
			f.oauthTokens[key] = tok
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeStore) RevokeOAuthTokenByHash(_ context.Context, hash string, revokedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	revoked := false
	for key, tok := range f.oauthTokens {
		if tok.TokenHash == hash || (tok.RefreshTokenHash != "" && tok.RefreshTokenHash == hash) {
			at := revokedAt
			tok.RevokedAt = &at
			f.oauthTokens[key] = tok
			revoked = true
		}
	}
	if !revoked {
		return store.ErrNotFound
	}
	return nil
}

func (f *fakeStore) RevokeOAuthTokenFamily(_ context.Context, familyID string, revokedAt time.Time) error {
	if strings.TrimSpace(familyID) == "" {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, tok := range f.oauthTokens {
		if tok.FamilyID == familyID && tok.RevokedAt == nil {
			at := revokedAt
			tok.RevokedAt = &at
			f.oauthTokens[key] = tok
		}
	}
	return nil
}

func (f *fakeStore) RevokeOAuthTokensByAuthCodeHash(_ context.Context, authCodeHash string, revokedAt time.Time) error {
	if strings.TrimSpace(authCodeHash) == "" {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, tok := range f.oauthTokens {
		if tok.AuthCodeHash == authCodeHash && tok.RevokedAt == nil {
			at := revokedAt
			tok.RevokedAt = &at
			f.oauthTokens[key] = tok
		}
	}
	return nil
}

func (f *fakeStore) PruneExpiredOAuthArtifacts(_ context.Context, now time.Time) error { return nil }

func (f *fakeStore) CreateHostPairing(context.Context, models.HostPairing) error { return nil }

func (f *fakeStore) GetHostPairing(context.Context, string) (*models.HostPairing, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) ListHostPairings(context.Context, models.PairingStatus, int) ([]models.HostPairing, error) {
	return nil, nil
}

func (f *fakeStore) ApproveHostPairing(context.Context, string, string, string, time.Time) (*models.HostPairing, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) RejectHostPairing(context.Context, string, string, time.Time) (*models.HostPairing, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) ConsumeHostPairing(context.Context, string, string, string, time.Time) (*models.HostPairing, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) PruneExpiredHostPairings(context.Context, time.Time) error { return nil }

func (f *fakeStore) UpsertAgentWakeup(context.Context, models.AgentWakeup) error { return nil }

func (f *fakeStore) GetAgentWakeup(context.Context, string, string) (*models.AgentWakeup, error) {
	return nil, store.ErrNotFound
}

func (f *fakeStore) ListAgentWakeups(context.Context, string) ([]models.AgentWakeup, error) {
	return nil, nil
}

func (f *fakeStore) DeleteAgentWakeup(context.Context, string, string) error { return nil }

func (f *fakeStore) CreateWakeupEvent(context.Context, models.WakeupEvent) error { return nil }

func (f *fakeStore) ListWakeupEvents(context.Context, string, int) ([]models.WakeupEvent, error) {
	return nil, nil
}

func (f *fakeStore) GetLastWakeupSentAt(context.Context, string, string, string) (*time.Time, error) {
	return nil, nil
}

func (f *fakeStore) CountWakeupEventsSince(context.Context, string, string, time.Time) (int, error) {
	return 0, nil
}

func newTestAuth(t *testing.T) (*LocalAdminAuth, *fakeStore) {
	t.Helper()
	st := newFakeStore()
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
	a := NewLocalAdminAuth(newFakeStore(), "session-secret-key-16b", true)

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
	a := NewLocalAdminAuth(newFakeStore(), "session-secret-key-16b", false)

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
	a := NewLocalAdminAuth(newFakeStore(), "session-secret-key-16b", true)
	if !a.CookieSecure() {
		t.Error("CookieSecure() = false, want true")
	}
	value := "oauth-state-123"
	sig := a.SignValue(value)
	if !a.VerifySignedValue(value, sig) {
		t.Error("valid signature rejected")
	}
	if a.VerifySignedValue("other-value", sig) {
		t.Error("signature accepted for a different value")
	}
	if a.VerifySignedValue(value, "not base64!") {
		t.Error("malformed signature accepted")
	}
	other := NewLocalAdminAuth(newFakeStore(), "different-secret", false)
	if other.VerifySignedValue(value, sig) {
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

func setupMultiWorkspace(t *testing.T) (*LocalAdminAuth, *fakeStore, *models.User) {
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

func seedOAuthToken(t *testing.T, a *LocalAdminAuth, st *fakeStore, tok models.OAuthToken) string {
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
	raw, expiresAt, err := a.MintWakeupMCPToken(ctx, "  "+ws+"  ", 0)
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
		_, exp, err := a.MintWakeupMCPToken(ctx, ws, tc.ttl)
		if err != nil {
			t.Fatalf("MintWakeupMCPToken(%s): %v", tc.name, err)
		}
		if got := exp.Sub(start); got < MaxWakeupTokenTTL-time.Second || got > MaxWakeupTokenTTL+time.Second {
			t.Errorf("%s ttl = %v, want capped to %v", tc.name, got, MaxWakeupTokenTTL)
		}
	}

	if _, _, err := a.MintWakeupMCPToken(ctx, "   ", time.Minute); !errors.Is(err, ErrInvalidWorkspace) {
		t.Fatalf("empty workspace error = %v, want ErrInvalidWorkspace", err)
	}
}

func TestWakeupTokenAuthentication(t *testing.T) {
	ctx := context.Background()
	a, st := newTestAuth(t)
	ws := "ws_wakeup"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: "Wakeup"}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}

	raw, _, err := a.MintWakeupMCPToken(ctx, ws, 0)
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

	expiringRaw, expiringAt, err := a.MintWakeupMCPToken(ctx, ws, 0)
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
