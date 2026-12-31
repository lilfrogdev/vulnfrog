package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type delegationMintResponse struct {
	Grant   *models.DelegatedGrant    `json:"grant"`
	Token   string                    `json:"token"`
	Receipt *models.DelegationReceipt `json:"receipt"`
}

type delegationListResponse struct {
	Grants []models.DelegatedGrant `json:"grants"`
}

type delegationReceiptsResponse struct {
	Receipts []models.DelegationReceipt `json:"receipts"`
}

type delegationRevokeResponse struct {
	OK              bool                       `json:"ok"`
	RevokedCount    int                        `json:"revoked_count"`
	RevokedGrantIDs []string                   `json:"revoked_grant_ids"`
	Receipts        []models.DelegationReceipt `json:"receipts"`
}

func mintDelegatedGrantREST(t *testing.T, env *testEnv, client *http.Client, token string, body map[string]any) delegationMintResponse {
	t.Helper()
	var out delegationMintResponse
	resp := env.wsRequest(client, http.MethodPost, "/api/v1/delegation/grants", body, token, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.Grant == nil || out.Token == "" || out.Receipt == nil {
		t.Fatalf("incomplete mint response: %+v", out)
	}
	if !strings.HasPrefix(out.Token, "vfg_") || out.Receipt.EventType != models.DelegationEventMinted {
		t.Fatalf("unexpected mint response: token prefix ok=%t event=%q", strings.HasPrefix(out.Token, "vfg_"), out.Receipt.EventType)
	}
	if out.Receipt.GrantID != out.Grant.ID {
		t.Fatalf("mint receipt grant id = %q, want %q", out.Receipt.GrantID, out.Grant.ID)
	}
	return out
}

func listDelegationReceiptsREST(t *testing.T, env *testEnv, query string) []models.DelegationReceipt {
	t.Helper()
	var out delegationReceiptsResponse
	path := "/api/v1/delegation/receipts"
	if query != "" {
		path += "?" + query
	}
	resp := env.wsRequest(env.client, http.MethodGet, path, nil, "", "", &out)
	requireStatus(t, resp, http.StatusOK)
	if out.Receipts == nil {
		t.Fatalf("%s returned null receipts", path)
	}
	return out.Receipts
}

func TestDelegationMintAndList(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	body := map[string]any{
		"child_subject": "worker-a",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	}
	rawBody, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal mint body: %v", err)
	}
	resp, raw := env.requestRawWithClient(env.client, http.MethodPost, "/api/v1/delegation/grants", rawBody, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var minted delegationMintResponse
	if err := json.Unmarshal(raw, &minted); err != nil {
		t.Fatalf("decode mint response: %v: %s", err, raw)
	}
	if minted.Grant == nil || minted.Receipt == nil || !strings.HasPrefix(minted.Token, "vfg_") {
		t.Fatalf("unexpected mint response: %s", raw)
	}
	if minted.Grant.ChildSubject != "worker-a" || minted.Grant.Depth != 1 || !minted.Grant.SingleUse || minted.Grant.MaxUses != 1 {
		t.Fatalf("unexpected minted grant: %+v", minted.Grant)
	}
	if minted.Grant.TokenHash != "" {
		t.Fatalf("mint response exposed token hash: %q", minted.Grant.TokenHash)
	}
	if minted.Receipt.EventType != models.DelegationEventMinted || minted.Receipt.GrantID != minted.Grant.ID {
		t.Fatalf("unexpected minted receipt: %+v", minted.Receipt)
	}
	if count := strings.Count(string(raw), minted.Token); count != 1 {
		t.Fatalf("plaintext token appeared %d times in mint response", count)
	}

	listResp, listRaw := env.rawRequest(http.MethodGet, "/api/v1/delegation/grants", nil, "")
	requireStatus(t, listResp, http.StatusOK)
	if strings.Contains(string(listRaw), minted.Token) || strings.Contains(string(listRaw), "token_hash") || strings.Contains(string(listRaw), `"token"`) {
		t.Fatalf("grant list leaked credential data: %s", listRaw)
	}
	var listed delegationListResponse
	if err := json.Unmarshal(listRaw, &listed); err != nil {
		t.Fatalf("decode grant list: %v: %s", err, listRaw)
	}
	if len(listed.Grants) != 1 || listed.Grants[0].ID != minted.Grant.ID || listed.Grants[0].TokenHash != "" {
		t.Fatalf("unexpected grant list: %+v", listed.Grants)
	}

	filteredResp, filteredRaw := env.rawRequest(http.MethodGet, "/api/v1/delegation/grants?child_subject=missing", nil, "")
	requireStatus(t, filteredResp, http.StatusOK)
	if !strings.Contains(string(filteredRaw), `"grants":[]`) {
		t.Fatalf("empty grant list must encode as []: %s", filteredRaw)
	}

	for _, query := range []string{"active_only=maybe", "limit=abc", "offset=abc", "limit=-1", "offset=-2"} {
		resp, _ := env.rawRequest(http.MethodGet, "/api/v1/delegation/grants?"+query, nil, "")
		requireStatus(t, resp, http.StatusBadRequest)
	}
	activeResp, activeRaw := env.rawRequest(http.MethodGet, "/api/v1/delegation/grants?active_only=true&child_subject=worker-a", nil, "")
	requireStatus(t, activeResp, http.StatusOK)
	var active delegationListResponse
	if err := json.Unmarshal(activeRaw, &active); err != nil || len(active.Grants) != 1 || active.Grants[0].ID != minted.Grant.ID {
		t.Fatalf("active grant filter: err=%v grants=%+v", err, active.Grants)
	}
}

func TestDelegationMintValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	base := func() map[string]any {
		return map[string]any{
			"child_subject": "worker",
			"allowed_tools": []string{"list_hosts"},
			"allowed_perms": []string{models.PermHostsRead},
			"ttl":           "1m",
		}
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   int
	}{
		{name: "both ttl forms", mutate: func(b map[string]any) { b["ttl_seconds"] = 60 }, want: http.StatusBadRequest},
		{name: "invalid ttl", mutate: func(b map[string]any) { b["ttl"] = "nope" }, want: http.StatusBadRequest},
		{name: "zero ttl", mutate: func(b map[string]any) { b["ttl"] = "0s" }, want: http.StatusBadRequest},
		{name: "ttl too long", mutate: func(b map[string]any) { b["ttl"] = "16m" }, want: http.StatusBadRequest},
		{name: "ttl seconds zero", mutate: func(b map[string]any) { delete(b, "ttl"); b["ttl_seconds"] = 0 }, want: http.StatusBadRequest},
		{name: "ttl seconds too long", mutate: func(b map[string]any) { delete(b, "ttl"); b["ttl_seconds"] = 901 }, want: http.StatusBadRequest},
		{name: "invalid expires at", mutate: func(b map[string]any) { delete(b, "ttl"); b["expires_at"] = "not-a-time" }, want: http.StatusBadRequest},
		{name: "single use max uses", mutate: func(b map[string]any) { b["single_use"] = true; b["max_uses"] = 2 }, want: http.StatusBadRequest},
		{name: "unknown field", mutate: func(b map[string]any) { b["unexpected"] = true }, want: http.StatusBadRequest},
		{name: "invalid child subject", mutate: func(b map[string]any) { b["child_subject"] = "bad\nname" }, want: http.StatusBadRequest},
		{name: "ttl seconds accepted", mutate: func(b map[string]any) { delete(b, "ttl"); b["ttl_seconds"] = 60 }, want: http.StatusCreated},
		{name: "expires at accepted", mutate: func(b map[string]any) {
			delete(b, "ttl")
			b["expires_at"] = time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339)
		}, want: http.StatusCreated},
		{name: "multi use accepted", mutate: func(b map[string]any) { b["single_use"] = false; b["max_uses"] = 3 }, want: http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := base()
			tc.mutate(body)
			resp := env.wsRequest(env.client, http.MethodPost, "/api/v1/delegation/grants", body, "", "", nil)
			requireStatus(t, resp, tc.want)
		})
	}
}

func TestDelegationChainedRedelegation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	root := mintDelegatedGrantREST(t, env, env.client, "", map[string]any{
		"child_subject": "depth-1",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "10m",
	})
	parent := root
	parentToken := root.Token
	ttls := map[int]string{2: "5m", 3: "2m", 4: "1m"}
	for depth := 2; depth <= 4; depth++ {
		child := mintDelegatedGrantREST(t, env, &http.Client{}, parentToken, map[string]any{
			"child_subject": fmt.Sprintf("depth-%d", depth),
			"allowed_tools": []string{"list_hosts"},
			"allowed_perms": []string{models.PermHostsRead},
			"ttl":           ttls[depth],
		})
		if child.Grant.Depth != depth || child.Grant.RootGrantID != root.Grant.ID || child.Grant.ParentGrantID != parent.Grant.ID {
			t.Fatalf("depth %d lineage: %+v", depth, child.Grant)
		}
		if child.Receipt.ParentGrantID != parent.Grant.ID || child.Receipt.RootGrantID != root.Grant.ID {
			t.Fatalf("depth %d receipt lineage: %+v", depth, child.Receipt)
		}
		parent = child
		parentToken = child.Token
	}

	nextBody := map[string]any{
		"child_subject": "depth-5",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "30s",
	}
	resp := env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", nextBody, parentToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	scopeBody := map[string]any{
		"child_subject": "wider",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsDelete},
		"ttl":           "30s",
	}
	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", scopeBody, parentToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	toolBody := map[string]any{
		"child_subject": "wider-tool",
		"allowed_tools": []string{"delete_host"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "30s",
	}
	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", toolBody, parentToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	ttlBody := map[string]any{
		"child_subject": "longer",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "2m",
	}
	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", ttlBody, parentToken, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestDelegationRESTIsolation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	minted := mintDelegatedGrantREST(t, env, env.client, "", map[string]any{
		"child_subject": "isolated",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	client := &http.Client{}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/hosts", nil},
		{http.MethodGet, "/api/v1/delegation/grants", nil},
		{http.MethodDelete, "/api/v1/delegation/grants/" + minted.Grant.ID, nil},
		{http.MethodGet, "/api/v1/delegation/receipts", nil},
	} {
		resp := env.wsRequest(client, tc.method, tc.path, tc.body, minted.Token, "", nil)
		requireStatus(t, resp, http.StatusForbidden)
	}
}

func TestDelegationCaseTokenRejected(t *testing.T) {
	t.Parallel()
	env := newCasesTestEnv(t)
	ctx := context.Background()
	workspaceID := models.DefaultWorkspaceID

	var webhookResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	resp := env.request(http.MethodPost, "/api/v1/webhooks", map[string]any{
		"name":              "case-agent",
		"url":               "https://hooks.example.com/agent",
		"enabled":           true,
		"include_mcp_token": true,
		"events":            []string{models.WebhookEventCaseOpened},
		"min_severity":      "info",
	}, "", &webhookResp)
	requireStatus(t, resp, http.StatusCreated)

	_, agentToken := env.enrollNamedHost("case-host")
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{"facts": caseTestFacts("3.0.0")}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	foundCase := env.findPackageCase("", "openssl")

	webhook, err := env.store.GetWebhook(ctx, workspaceID, webhookResp.Webhook.ID)
	if err != nil {
		t.Fatalf("load webhook: %v", err)
	}
	caseToken, _, err := env.auth.MintCaseWebhookMCPToken(ctx, workspaceID, *webhook, foundCase.ID, foundCase.Version, "", models.WebhookEventCaseOpened, "https://hub.test/mcp", time.Minute)
	if err != nil {
		t.Fatalf("mint case token: %v", err)
	}
	if !strings.HasPrefix(caseToken, "vfo_") {
		t.Fatalf("case token = %q, want vfo_ prefix", caseToken)
	}

	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", map[string]any{
		"child_subject": "worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "1m",
	}, caseToken, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestDelegationRevocationTreeAndReceipts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	root := mintDelegatedGrantREST(t, env, env.client, "", map[string]any{
		"child_subject": "root-worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "10m",
	})
	childA := mintDelegatedGrantREST(t, env, &http.Client{}, root.Token, map[string]any{
		"child_subject": "branch-a",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	childB := mintDelegatedGrantREST(t, env, &http.Client{}, root.Token, map[string]any{
		"child_subject": "branch-b",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	grandchild := mintDelegatedGrantREST(t, env, &http.Client{}, childA.Token, map[string]any{
		"child_subject": "grandchild-worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "2m",
	})
	leaf := mintDelegatedGrantREST(t, env, &http.Client{}, grandchild.Token, map[string]any{
		"child_subject": "leaf-worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "1m",
	})
	treeIDs := map[string]bool{
		root.Grant.ID: true, childA.Grant.ID: true, childB.Grant.ID: true,
		grandchild.Grant.ID: true, leaf.Grant.ID: true,
	}

	var revoked delegationRevokeResponse
	resp := env.request(http.MethodDelete, "/api/v1/delegation/grants/"+root.Grant.ID+"?reason=finished", nil, "", &revoked)
	requireStatus(t, resp, http.StatusOK)
	if !revoked.OK || revoked.RevokedCount != len(treeIDs) || len(revoked.RevokedGrantIDs) != len(treeIDs) || len(revoked.Receipts) != len(treeIDs) {
		t.Fatalf("unexpected revoke response: %+v", revoked)
	}
	revokedEvents := map[string]int{}
	for _, id := range revoked.RevokedGrantIDs {
		if !treeIDs[id] {
			t.Fatalf("revoked unexpected grant %q", id)
		}
	}
	for _, receipt := range revoked.Receipts {
		revokedEvents[receipt.EventType]++
		if receipt.Reason != "finished" {
			t.Fatalf("receipt reason = %q, want finished", receipt.Reason)
		}
	}
	if revokedEvents[models.DelegationEventRevoked] != 1 || revokedEvents[models.DelegationEventCascadeRevoked] != len(treeIDs)-1 {
		t.Fatalf("revoked receipt events = %+v", revokedEvents)
	}

	byGrant := listDelegationReceiptsREST(t, env, "grant_id="+leaf.Grant.ID)
	if len(byGrant) != 2 {
		t.Fatalf("receipts for leaf grant = %d, want 2", len(byGrant))
	}
	for _, receipt := range byGrant {
		if receipt.GrantID != leaf.Grant.ID {
			t.Fatalf("grant_id filter returned %q", receipt.GrantID)
		}
	}
	byRootCascade := listDelegationReceiptsREST(t, env, "root_grant_id="+root.Grant.ID+"&event_type="+models.DelegationEventCascadeRevoked)
	if len(byRootCascade) != len(treeIDs)-1 {
		t.Fatalf("cascade receipts = %d, want %d", len(byRootCascade), len(treeIDs)-1)
	}
	for _, receipt := range byRootCascade {
		if receipt.RootGrantID != root.Grant.ID || receipt.EventType != models.DelegationEventCascadeRevoked {
			t.Fatalf("unexpected cascade receipt: %+v", receipt)
		}
	}
	for _, query := range []string{"child_identity=leaf-worker", "child_subject=leaf-worker"} {
		byChild := listDelegationReceiptsREST(t, env, query)
		if len(byChild) != 2 {
			t.Fatalf("%s receipts = %d, want 2", query, len(byChild))
		}
		for _, receipt := range byChild {
			if receipt.ChildIdentity != "leaf-worker" || receipt.RootGrantID != root.Grant.ID {
				t.Fatalf("%s returned unexpected receipt: %+v", query, receipt)
			}
		}
	}
	byEvent := listDelegationReceiptsREST(t, env, "event_type="+models.DelegationEventRevoked)
	if len(byEvent) != 1 || byEvent[0].GrantID != root.Grant.ID || byEvent[0].Outcome != models.DelegationOutcomeRevoked {
		t.Fatalf("revoked event filter: %+v", byEvent)
	}
	byParent := listDelegationReceiptsREST(t, env, "parent_grant_id="+root.Grant.ID+"&event_type="+models.DelegationEventMinted)
	if len(byParent) != 2 {
		t.Fatalf("parent_grant_id minted receipts = %d, want 2", len(byParent))
	}
	byOutcome := listDelegationReceiptsREST(t, env, "outcome="+models.DelegationOutcomeRevoked)
	if len(byOutcome) != len(treeIDs) {
		t.Fatalf("revoked outcome receipts = %d, want %d", len(byOutcome), len(treeIDs))
	}
	for _, query := range []string{"limit=abc", "offset=abc", "limit=-1"} {
		resp, _ := env.rawRequest(http.MethodGet, "/api/v1/delegation/receipts?"+query, nil, "")
		requireStatus(t, resp, http.StatusBadRequest)
	}

	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", map[string]any{
		"child_subject": "revoked-child",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "30s",
	}, leaf.Token, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	byDenied := listDelegationReceiptsREST(t, env, "grant_id="+leaf.Grant.ID+"&event_type="+models.DelegationEventDenied)
	if len(byDenied) != 1 || byDenied[0].ToolName != "delegation.mint" || byDenied[0].Outcome != models.DelegationOutcomeDenied || byDenied[0].Reason == "" {
		t.Fatalf("mint denial receipt: %+v", byDenied)
	}

	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/delegation/grants/dgt_missing", nil, "", "", nil)
	requireStatus(t, resp, http.StatusNotFound)
}

func TestDelegationCrossPrincipalIsolation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	adminGrant := mintDelegatedGrantREST(t, env, env.client, "", map[string]any{
		"child_subject": "admin-worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	memberClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "member@example.com", models.SystemRoleMember)
	var memberList delegationListResponse
	resp := env.wsRequest(memberClient, http.MethodGet, "/api/v1/delegation/grants", nil, "", "", &memberList)
	requireStatus(t, resp, http.StatusOK)
	if len(memberList.Grants) != 0 {
		t.Fatalf("member can see admin grants: %+v", memberList.Grants)
	}
	memberGrant := mintDelegatedGrantREST(t, env, memberClient, "", map[string]any{
		"child_subject": "member-worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "5m",
	})
	memberChild := mintDelegatedGrantREST(t, env, &http.Client{}, memberGrant.Token, map[string]any{
		"child_subject": "member-child",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "2m",
	})

	memberList = delegationListResponse{}
	resp = env.wsRequest(memberClient, http.MethodGet, "/api/v1/delegation/grants", nil, "", "", &memberList)
	requireStatus(t, resp, http.StatusOK)
	if len(memberList.Grants) != 1 || memberList.Grants[0].ID != memberGrant.Grant.ID {
		t.Fatalf("member grant list = %+v, want only %s", memberList.Grants, memberGrant.Grant.ID)
	}

	resp = env.wsRequest(memberClient, http.MethodDelete, "/api/v1/delegation/grants/"+adminGrant.Grant.ID, nil, "", "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	var childRevoked delegationRevokeResponse
	resp = env.wsRequest(memberClient, http.MethodDelete, "/api/v1/delegation/grants/"+memberChild.Grant.ID, nil, "", "", &childRevoked)
	requireStatus(t, resp, http.StatusOK)
	if childRevoked.RevokedCount != 1 || len(childRevoked.RevokedGrantIDs) != 1 || childRevoked.RevokedGrantIDs[0] != memberChild.Grant.ID {
		t.Fatalf("member root-owner descendant revoke: %+v", childRevoked)
	}

	var adminList delegationListResponse
	resp = env.wsRequest(env.client, http.MethodGet, "/api/v1/delegation/grants", nil, "", "", &adminList)
	requireStatus(t, resp, http.StatusOK)
	seen := map[string]bool{}
	for _, grant := range adminList.Grants {
		seen[grant.ID] = true
	}
	if !seen[adminGrant.Grant.ID] || !seen[memberGrant.Grant.ID] || len(adminList.Grants) != 3 {
		t.Fatalf("admin grant list = %+v", adminList.Grants)
	}

	var adminRevoked delegationRevokeResponse
	resp = env.wsRequest(env.client, http.MethodDelete, "/api/v1/delegation/grants/"+adminGrant.Grant.ID, nil, "", "", &adminRevoked)
	requireStatus(t, resp, http.StatusOK)
	if adminRevoked.RevokedCount != 1 || len(adminRevoked.RevokedGrantIDs) != 1 || adminRevoked.RevokedGrantIDs[0] != adminGrant.Grant.ID {
		t.Fatalf("admin revoke: %+v", adminRevoked)
	}

	var memberRevoked delegationRevokeResponse
	resp = env.wsRequest(memberClient, http.MethodDelete, "/api/v1/delegation/grants/"+memberGrant.Grant.ID, nil, "", "", &memberRevoked)
	requireStatus(t, resp, http.StatusOK)
	if memberRevoked.RevokedCount != 1 || len(memberRevoked.RevokedGrantIDs) != 1 || memberRevoked.RevokedGrantIDs[0] != memberGrant.Grant.ID {
		t.Fatalf("member own revoke: %+v", memberRevoked)
	}

	// Non-admin roles (member and viewer) must not read admin receipts even with logs:read.
	var memberReceipts delegationReceiptsResponse
	resp = env.wsRequest(memberClient, http.MethodGet, "/api/v1/delegation/receipts", nil, "", "", &memberReceipts)
	requireStatus(t, resp, http.StatusOK)
	for _, rcpt := range memberReceipts.Receipts {
		if rcpt.GrantID == adminGrant.Grant.ID {
			t.Fatalf("member saw admin receipt: %+v", rcpt)
		}
	}
	viewerClient, _ := env.seedWorkspaceUser(t, models.DefaultWorkspaceID, "viewer@example.com", models.SystemRoleViewer)
	var viewerReceipts delegationReceiptsResponse
	resp = env.wsRequest(viewerClient, http.MethodGet, "/api/v1/delegation/receipts", nil, "", "", &viewerReceipts)
	requireStatus(t, resp, http.StatusOK)
	if len(viewerReceipts.Receipts) != 0 {
		t.Fatalf("viewer saw other principals' receipts: %+v", viewerReceipts.Receipts)
	}
}

func TestDelegationMintValidationAndDenialReceipt(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	// Explicit zero expires_at alongside valid ttl must fail with 400.
	resp, _ := env.rawRequest(http.MethodPost, "/api/v1/delegation/grants", map[string]any{
		"child_subject": "worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"ttl":           "1m",
		"expires_at":    "0001-01-01T00:00:00Z",
	}, "")
	requireStatus(t, resp, http.StatusBadRequest)

	// Explicit single_use: false without max_uses must fail with 400 rather than inverting to single_use: true.
	resp, _ = env.rawRequest(http.MethodPost, "/api/v1/delegation/grants", map[string]any{
		"child_subject": "worker",
		"allowed_tools": []string{"list_hosts"},
		"allowed_perms": []string{models.PermHostsRead},
		"single_use":    false,
	}, "")
	requireStatus(t, resp, http.StatusBadRequest)

	// Failed depth-5 mint by an active vfg_ parent must record an immutable denied receipt.
	g1 := mintDelegatedGrantREST(t, env, env.client, "", map[string]any{
		"child_subject": "d1", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "5m",
	})
	g2 := mintDelegatedGrantREST(t, env, &http.Client{}, g1.Token, map[string]any{
		"child_subject": "d2", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "4m",
	})
	g3 := mintDelegatedGrantREST(t, env, &http.Client{}, g2.Token, map[string]any{
		"child_subject": "d3", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "3m",
	})
	g4 := mintDelegatedGrantREST(t, env, &http.Client{}, g3.Token, map[string]any{
		"child_subject": "d4", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "2m",
	})
	resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", map[string]any{
		"child_subject": "d5", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "1m",
	}, g4.Token, "", nil)
	requireStatus(t, resp, http.StatusForbidden)
	denied := listDelegationReceiptsREST(t, env, "grant_id="+g4.Grant.ID+"&event_type="+models.DelegationEventDenied)
	if len(denied) != 1 || denied[0].ToolName != "delegation.mint" || denied[0].Outcome != models.DelegationOutcomeDenied {
		t.Fatalf("expected denied receipt for depth-5 mint, got %+v", denied)
	}

	// Early 400 validation failures by an active vfg_ parent must also record denied receipts.
	for _, invalidPayload := range []map[string]any{
		{"child_subject": "bad-ttl", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl": "16m"},
		{"child_subject": "bad-secs", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "ttl_seconds": 901},
		{"child_subject": "bad-exp", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "expires_at": "0001-01-01T00:00:00Z"},
		{"child_subject": "bad-uses", "allowed_tools": []string{"list_hosts"}, "allowed_perms": []string{models.PermHostsRead}, "single_use": false},
	} {
		resp = env.wsRequest(&http.Client{}, http.MethodPost, "/api/v1/delegation/grants", invalidPayload, g1.Token, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)
	}
	earlyDenied := listDelegationReceiptsREST(t, env, "grant_id="+g1.Grant.ID+"&event_type="+models.DelegationEventDenied)
	if len(earlyDenied) != 4 {
		t.Fatalf("expected 4 denied receipts for early validation failures, got %d (%+v)", len(earlyDenied), earlyDenied)
	}
}
