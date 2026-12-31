package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func ioReadAllClose(body io.Reader) string {
	raw, _ := io.ReadAll(body)
	return string(raw)
}

func requestWithClientRaw(t *testing.T, client *http.Client, method, rawURL string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		reader = strings.NewReader(string(body))
	} else {
		reader = strings.NewReader("")
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, rawURL, err)
	}
	raw := []byte(ioReadAllClose(resp.Body))
	resp.Body.Close()
	return resp, raw
}

func scimAuthHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/scim+json",
	}
}

func TestSCIMProvisioningRevocationAndGroupCeiling(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()

	var createdToken struct {
		Token    models.SCIMToken `json:"token"`
		RawToken string           `json:"raw_token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "okta", "expires_days": 30}, "", &createdToken)
	requireStatus(t, resp, http.StatusCreated)
	requireNoStoreHeaders(t, resp)
	if createdToken.RawToken == "" || !strings.HasPrefix(createdToken.RawToken, "vf_scim_") || createdToken.Token.ID == "" {
		t.Fatalf("unexpected SCIM token response: %+v", createdToken)
	}
	_, rawTokens := env.rawRequest(http.MethodGet, "/api/v1/scim/tokens", nil, "")
	if strings.Contains(string(rawTokens), createdToken.RawToken) || strings.Contains(string(rawTokens), "token_hash") {
		t.Fatalf("SCIM token list leaked raw token or hash: %s", rawTokens)
	}
	_, readKey := createTestAPIKey(t, env, "members-reader", []string{models.PermMembersRead})
	resp = env.request(http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "denied"}, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	scimToken := createdToken.RawToken
	var scimBob struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
		Active   bool   `json:"active"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "bob@corp.example.com",
		"externalId":  "ext-bob",
		"displayName": "Bob Example",
		"emails":      []map[string]any{{"value": "bob@corp.example.com", "primary": true}},
		"active":      true,
	}, scimToken, &scimBob)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(scimBob.ID, "scu_") || !scimBob.Active {
		t.Fatalf("unexpected SCIM user: %+v", scimBob)
	}
	scimUser, err := env.store.GetSCIMUser(ctx, models.DefaultWorkspaceID, scimBob.ID)
	if err != nil || scimUser == nil || scimUser.UserID == "" {
		t.Fatalf("load SCIM user: %+v err=%v", scimUser, err)
	}
	bobID := scimUser.UserID
	hash, err := auth.HashPassword("bobpassword123")
	if err != nil {
		t.Fatalf("hash bob password: %v", err)
	}
	if err := env.store.UpdateUserPasswordHash(ctx, bobID, hash, time.Now().UTC()); err != nil {
		t.Fatalf("set bob password: %v", err)
	}
	bobUser, err := env.store.GetUserByIDGlobal(ctx, bobID)
	if err != nil || bobUser == nil {
		t.Fatalf("load bob user: %+v err=%v", bobUser, err)
	}
	bobSession, err := env.auth.CreateSessionTokenContext(ctx, *bobUser)
	if err != nil {
		t.Fatalf("create bob session: %v", err)
	}
	oauthRaw := "vfo_scim_test_token"
	now := time.Now().UTC()
	if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
		ID:          id.New("otok"),
		TokenHash:   env.auth.HashToken(oauthRaw),
		ClientID:    "test-client",
		UserID:      bobID,
		WorkspaceID: models.DefaultWorkspaceID,
		Scope:       "read",
		Permissions: []string{models.PermFindingsRead},
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create bob oauth token: %v", err)
	}
	bobKey, bobKeyRaw, err := env.auth.CreateAPIKeyForUser(ctx, models.DefaultWorkspaceID, bobID, "bob-api-key", []string{models.PermFindingsRead}, nil)
	if err != nil || bobKey == nil || bobKey.UserID != bobID {
		t.Fatalf("create bob API key: %+v err=%v", bobKey, err)
	}

	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Other", "slug": "other"}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	if err := env.store.EnsureSystemRoles(ctx, "ws_other"); err != nil {
		t.Fatalf("seed other roles: %v", err)
	}
	otherRole, err := env.store.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleMember)
	if err != nil {
		t.Fatalf("other member role: %v", err)
	}
	if err := env.store.UpsertWorkspaceMember(ctx, "ws_other", bobID, otherRole.ID); err != nil {
		t.Fatalf("add bob to other workspace: %v", err)
	}
	otherUser := *bobUser
	otherUser.WorkspaceID = "ws_other"
	otherSession, err := env.auth.CreateSessionTokenContext(ctx, otherUser)
	if err != nil {
		t.Fatalf("create other workspace session: %v", err)
	}

	noJar := &http.Client{}
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusOK)

	var putBob struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPut, "/scim/v2/Users/"+scimBob.ID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "bob@corp.example.com",
		"externalId":  "ext-bob",
		"displayName": "Bob Example",
		"emails":      []map[string]any{{"value": "bob@corp.example.com", "primary": true}},
	}, scimToken, &putBob)
	requireStatus(t, resp, http.StatusOK)
	if putBob.ID != scimBob.ID || !putBob.Active {
		t.Fatalf("SCIM PUT omitting active deactivated user: %+v", putBob)
	}
	storedBob, err := env.store.GetSCIMUser(ctx, models.DefaultWorkspaceID, scimBob.ID)
	if err != nil || storedBob == nil || !storedBob.Active {
		t.Fatalf("SCIM PUT omitting active mutated stored user: %+v err=%v", storedBob, err)
	}
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusOK)

	var patched struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPatch, "/scim/v2/Users/"+scimBob.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{
			"op":    "replace",
			"path":  "active",
			"value": false,
		}},
	}, scimToken, &patched)
	requireStatus(t, resp, http.StatusOK)
	if patched.Active {
		t.Fatalf("SCIM patch did not deactivate user: %+v", patched)
	}

	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "bob@corp.example.com", "password": "bobpassword123"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	var inviteResp struct {
		RawToken string `json:"raw_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/invites", map[string]any{"email": "bob@corp.example.com", "role_name": "member"}, "", &inviteResp)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/invites/accept", map[string]any{"token": inviteResp.RawToken, "password": "bobpassword123"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/hosts?workspace="+url.QueryEscape(models.DefaultWorkspaceID), nil, map[string]string{"Cookie": "vf_session=" + otherSession})
	requireStatus(t, resp, http.StatusForbidden)
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/hosts", nil, map[string]string{"Cookie": "vf_session=" + otherSession})
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/scim/v2/Users/"+scimBob.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNoContent)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+scimBob.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)

	var scimCharlie struct {
		ID string `json:"id"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "charlie@corp.example.com",
		"externalId":  "ext-charlie",
		"displayName": "Charlie Example",
		"emails":      []map[string]any{{"value": "charlie@corp.example.com", "primary": true}},
		"active":      true,
	}, scimToken, &scimCharlie)
	requireStatus(t, resp, http.StatusCreated)
	var group struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
		Members     []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Engineering",
		"members":     []map[string]string{{"value": scimCharlie.ID}},
	}, scimToken, &group)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(group.ID, "scg_") {
		t.Fatalf("unexpected SCIM group: %+v", group)
	}
	var mappings struct {
		Groups []models.SCIMGroup `json:"groups"`
	}
	resp = env.request(http.MethodGet, "/api/v1/scim/group-mappings", nil, "", &mappings)
	requireStatus(t, resp, http.StatusOK)
	if len(mappings.Groups) != 1 || mappings.Groups[0].ID != group.ID {
		t.Fatalf("unexpected SCIM group mappings: %+v", mappings.Groups)
	}
	resp = env.request(http.MethodPut, "/api/v1/scim/group-mappings/"+group.ID, map[string]any{"mapped_role": "owner"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	ownerScimResult, err := env.store.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: models.DefaultWorkspaceID,
		SCIMUserID:  id.New("scu"),
		UserName:    "admin@example.com",
		Email:       "admin@example.com",
		DisplayName: "Admin Owner",
		Active:      true,
		IsCreate:    true,
		Now:         time.Now().UTC(),
	})
	if err != nil || ownerScimResult == nil {
		t.Fatalf("provision owner SCIM user: %+v err=%v", ownerScimResult, err)
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Owners",
		"members":     []map[string]string{{"value": ownerScimResult.User.ID}},
	}, scimToken, &group)
	requireStatus(t, resp, http.StatusCreated)
	ownersGroupID := group.ID

	_, adminSession := createMemberUser(t, env, "admin2@example.com", "admin2pass123", models.SystemRoleAdmin)
	resp, _ = requestWithClientRaw(t, noJar, http.MethodPut, env.server.URL+"/api/v1/scim/group-mappings/"+ownersGroupID, []byte(`{"mapped_role":"member"}`), map[string]string{
		"Content-Type": "application/json",
		"Cookie":       "vf_session=" + adminSession,
	})
	requireStatus(t, resp, http.StatusForbidden)
	var mappedGroup models.SCIMGroup
	var regularGroup struct {
		ID string `json:"id"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Regulars",
		"members":     []map[string]string{{"value": scimCharlie.ID}},
	}, scimToken, &regularGroup)
	requireStatus(t, resp, http.StatusCreated)
	resp, raw := requestWithClientRaw(t, noJar, http.MethodPut, env.server.URL+"/api/v1/scim/group-mappings/"+regularGroup.ID, []byte(`{"mapped_role":"member"}`), map[string]string{
		"Content-Type": "application/json",
		"Cookie":       "vf_session=" + adminSession,
	})
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &mappedGroup); err != nil || mappedGroup.MappedRole != "member" {
		t.Fatalf("unexpected mapped group: %+v err=%v raw=%s", mappedGroup, err, raw)
	}

	var revokeResp struct {
		Revoked bool   `json:"revoked"`
		ID      string `json:"id"`
	}
	resp = env.request(http.MethodDelete, "/api/v1/scim/tokens/"+createdToken.Token.ID, nil, "", &revokeResp)
	requireStatus(t, resp, http.StatusOK)
	requireNoStoreHeaders(t, resp)
	if !revokeResp.Revoked || revokeResp.ID != createdToken.Token.ID {
		t.Fatalf("unexpected revoke response: %+v", revokeResp)
	}
	resp = env.request(http.MethodGet, "/scim/v2/Users", nil, scimToken, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestSCIMHTTPReprovisioningAfterDelete(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	scimToken := createSCIMTokenForTest(t, env)
	payload := map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "reprovision@corp.example.com",
		"externalId":  "ext-reprovision",
		"displayName": "Reprovision User",
		"emails":      []map[string]any{{"value": "reprovision@corp.example.com", "primary": true}},
		"active":      true,
	}
	var first struct {
		ID string `json:"id"`
	}
	resp := env.request(http.MethodPost, "/scim/v2/Users", payload, scimToken, &first)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(first.ID, "scu_") {
		t.Fatalf("first SCIM user id=%q", first.ID)
	}
	resp = env.request(http.MethodDelete, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNoContent)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)

	var second struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", payload, scimToken, &second)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(second.ID, "scu_") || second.ID == first.ID || !second.Active {
		t.Fatalf("reprovisioned SCIM user=%+v first=%+v", second, first)
	}
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+second.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusOK)
}
