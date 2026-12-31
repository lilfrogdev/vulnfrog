package auth

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func delegationKey(t *testing.T, a *LocalAdminAuth, ws string, scopes ...string) *Principal {
	t.Helper()
	_, raw, err := a.CreateAPIKey(t.Context(), ws, "delegator", scopes, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.VerifyAPIKey(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func delegationRequest() MintDelegatedGrantRequest {
	return MintDelegatedGrantRequest{
		ChildSubject: "worker", AllowedTools: []string{"list_hosts"}, AllowedPerms: []string{models.PermHostsRead},
		TTL: models.DefaultDelegationTTL, SingleUse: true, MaxUses: 1,
	}
}

func mintGrant(t *testing.T, a *LocalAdminAuth, parent *Principal, req MintDelegatedGrantRequest) (*MintDelegatedGrantResult, *Principal) {
	t.Helper()
	minted, err := a.MintDelegatedGrant(t.Context(), parent, req)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	g := minted.Grant
	if !strings.HasPrefix(minted.Token, "vfg_") || g.TokenHash != a.HashToken(minted.Token) ||
		minted.Receipt.EventType != models.DelegationEventMinted || minted.Receipt.GrantID != g.ID {
		t.Fatal("invalid mint result")
	}
	data, err := json.Marshal(g)
	if err != nil || bytes.Contains(data, []byte(g.TokenHash)) || bytes.Contains(data, []byte(minted.Token)) {
		t.Fatal("grant JSON must exclude credentials")
	}
	p, err := a.VerifyDelegatedGrantToken(t.Context(), minted.Token)
	if err != nil || !p.IsDelegatedGrant() || p.AllWorkspaces || p.Delegation.GrantID != g.ID || p.WorkspaceID != parent.WorkspaceID {
		t.Fatalf("verify: %v", err)
	}
	return minted, p
}

func requireMintError(t *testing.T, a *LocalAdminAuth, parent *Principal, req MintDelegatedGrantRequest, want error) {
	t.Helper()
	if result, err := a.MintDelegatedGrant(t.Context(), parent, req); result != nil || !errors.Is(err, want) {
		t.Fatalf("mint error = %v, want %v", err, want)
	}
}

func requireGrantDenied(t *testing.T, a *LocalAdminAuth, minted *MintDelegatedGrantResult) {
	t.Helper()
	var denied *DelegatedGrantDeniedError
	p, err := a.VerifyDelegatedGrantToken(t.Context(), minted.Token)
	if p != nil || !errors.Is(err, ErrForbidden) || !errors.As(err, &denied) || denied.Grant.ID != minted.Grant.ID || denied.Reason == "" {
		t.Fatalf("known grant denial = %v", err)
	}
}

func TestDelegationRootPermissions(t *testing.T) {
	a, st, user := setupMultiWorkspace(t)
	ctx := t.Context()
	req := delegationRequest()
	requireMintError(t, a, nil, req, ErrForbidden)
	requireMintError(t, a, &Principal{Kind: PrincipalAgent, WorkspaceID: "ws_a"}, req, ErrForbidden)
	if _, err := a.VerifyDelegatedGrantToken(ctx, "vfg_unknown"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown grant = %v", err)
	}
	webhook, _, caseID := setupWebhookCase(t, st, "ws_a", "delegation", models.WebhookDelegatorSession, user.ID, "")
	raw, _ := mintCaseWebhookToken(t, a, st, "ws_a", webhook, caseID, "", time.Minute)
	wakeup, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	requireMintError(t, a, wakeup, req, ErrDelegationCaseTokenForbidden)

	oauthRaw := seedOAuthToken(t, a, st, models.OAuthToken{WorkspaceID: "ws_a", UserID: user.ID, Permissions: req.AllowedPerms})
	oauth, err := a.VerifyOAuthToken(ctx, oauthRaw)
	if err != nil {
		t.Fatal(err)
	}
	key := delegationKey(t, a, "ws_a", models.PermHostsRead)
	viewer := &Principal{Kind: PrincipalUser, ID: user.ID, WorkspaceID: "ws_b", Permissions: models.AllPermissions()}
	for _, p := range []*Principal{oauth, key, viewer} {
		mintGrant(t, a, p, req)
		wider := req
		wider.AllowedPerms = []string{models.PermHostsDelete}
		requireMintError(t, a, p, wider, ErrDelegationScopeEscalation)
		stale := *p
		stale.Permissions, stale.TokenPermissions = models.AllPermissions(), models.AllPermissions()
		requireMintError(t, a, &stale, wider, ErrDelegationScopeEscalation)
	}
	wrongWorkspace := req
	wrongWorkspace.WorkspaceID = "ws_b"
	requireMintError(t, a, key, wrongWorkspace, ErrForbidden)
}

func TestDelegationRequestSeparation(t *testing.T) {
	a, st := newTestAuth(t)
	ws := models.DefaultWorkspaceID
	m, _ := mintGrant(t, a, delegationKey(t, a, ws, ScopeRead), delegationRequest())
	for _, tc := range []struct {
		method, path string
		allowed      bool
	}{
		{"POST", "/mcp", true},
		{"POST", "/api/v1/delegation/grants", true},
		{"POST", "/api/v1/delegation/grants?workspace=other", false},
		{"GET", "/api/v1/delegation/grants", false},
		{"GET", "/api/v1/hosts", false},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+m.Token)
		p, err := a.AuthenticateRequest(req)
		if tc.allowed && (err != nil || !p.IsDelegatedGrant()) || !tc.allowed && (p != nil || !errors.Is(err, ErrForbidden)) {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
	}
	checkDelegationChain(t, st, ws, 1)
}

func TestDelegationAttenuationAndLifetime(t *testing.T) {
	a, _ := newTestAuth(t)
	now := time.Now().UTC()
	a.now = func() time.Time { return now }
	key := delegationKey(t, a, models.DefaultWorkspaceID, ScopeAdmin)
	req := delegationRequest()
	for _, ttl := range []time.Duration{-time.Minute, 0, models.MaxDelegationTTL + 1} {
		bad := req
		bad.TTL = ttl
		requireMintError(t, a, key, bad, ErrDelegationTTLExceeded)
	}
	for _, expires := range []time.Time{now.Add(-time.Minute), now, now.Add(models.MaxDelegationTTL + 1)} {
		bad := req
		bad.TTL, bad.ExpiresAt = 0, expires
		requireMintError(t, a, key, bad, ErrDelegationTTLExceeded)
	}
	exp := now.Add(time.Minute)
	key.ExpiresAt = &exp
	requireMintError(t, a, key, req, ErrDelegationTTLExceeded)
	key.ExpiresAt = nil
	req.ResourceScope = models.DelegationResourceScope{HostIDs: []string{"h2", "h1", "h1"}, CaseIDs: []string{"c1"}}
	req.AllowedTools = []string{"get_case", "get_host_detail"}
	root, child := mintGrant(t, a, key, req)
	if child.HasPermission(models.PermFindingsRead) || len(child.Delegation.ResourceScope.HostIDs) != 2 {
		t.Fatal("unexpected permissions or resource scope")
	}
	for _, change := range []func(*MintDelegatedGrantRequest){
		func(r *MintDelegatedGrantRequest) { r.AllowedTools = []string{"list_hosts"} },
		func(r *MintDelegatedGrantRequest) { r.AllowedPerms = []string{models.PermFindingsRead} },
		func(r *MintDelegatedGrantRequest) { r.ResourceScope.HostIDs = nil },
		func(r *MintDelegatedGrantRequest) { r.ResourceScope.HostIDs = []string{"h3"} },
		func(r *MintDelegatedGrantRequest) { r.ResourceScope.CaseIDs = []string{"c2"} },
		func(r *MintDelegatedGrantRequest) { r.ResourceScope.CaseIDs = nil },
		func(r *MintDelegatedGrantRequest) { r.SingleUse = false },
		func(r *MintDelegatedGrantRequest) { r.MaxUses = 2 },
	} {
		bad := req
		change(&bad)
		requireMintError(t, a, child, bad, ErrDelegationScopeEscalation)
	}
	long := req
	long.TTL++
	requireMintError(t, a, child, long, ErrDelegationTTLExceeded)
	req.AllowedTools, req.ResourceScope.HostIDs = []string{"get_case"}, []string{"h1"}
	for depth := 2; depth <= 4; depth++ {
		prev := child
		_, child = mintGrant(t, a, prev, req)
		if child.Delegation.Depth != depth || child.Delegation.RootGrantID != root.Grant.ID || child.Delegation.ParentGrantID != prev.ID {
			t.Fatalf("bad lineage at depth %d", depth)
		}
	}
	requireMintError(t, a, child, req, ErrDelegationDepthExceeded)
	now = root.Grant.ExpiresAt
	requireGrantDenied(t, a, root)
}

func checkDelegationChain(t *testing.T, st store.Store, ws string, want int) map[string]int {
	t.Helper()
	ctx := t.Context()
	receipts, err := st.ListDelegationReceipts(ctx, ws, store.DelegationReceiptFilter{})
	if err != nil || len(receipts) != want {
		t.Fatalf("receipts = %d, want %d, err = %v", len(receipts), want, err)
	}
	entries, err := st.ListGovernanceChainPage(ctx, ws, 0, 1000, 1000)
	if err != nil || len(entries) != want {
		t.Fatalf("chain entries = %d, want %d, err = %v", len(entries), want, err)
	}
	prev := store.GovernanceGenesisPrevHash
	for i, e := range entries {
		if e.Seq != int64(i+1) || !bytes.Equal(e.PrevHash, prev[:]) {
			t.Fatalf("broken governance link %d", i+1)
		}
		prev = store.ComputeGovernanceEntryHash(ws, e.Seq, prev, e.EventID, e.EventTimeMs, [32]byte(e.PayloadHash))
		if !bytes.Equal(e.EntryHash, prev[:]) {
			t.Fatalf("bad entry hash at %d", i+1)
		}
	}
	counts := map[string]int{}
	for _, r := range receipts {
		if r.GovernanceSeq < 1 || r.GovernanceSeq > int64(len(entries)) || entries[r.GovernanceSeq-1].EventID != r.ID ||
			len(r.ReceiptHash) != 64 || models.ComputeDelegationReceiptHash(r) != r.ReceiptHash {
			t.Fatalf("bad receipt %s at %d", r.ID, r.GovernanceSeq)
		}
		r.GovernanceSeq++
		if models.ComputeDelegationReceiptHash(r) == r.ReceiptHash {
			t.Fatal("governance sequence missing from hash")
		}
		counts[r.EventType]++
	}
	return counts
}

func TestDelegationSingleUseRace(t *testing.T) {
	for _, subtree := range []bool{false, true} {
		t.Run(map[bool]string{false: "same grant", true: "sibling grants"}[subtree], func(t *testing.T) {
			a, st, _ := newTestAuthAtPath(t)
			ws, ctx := models.DefaultWorkspaceID, t.Context()
			req := delegationRequest()
			root, p := mintGrant(t, a, delegationKey(t, a, ws, ScopeRead), req)
			bindings := []*models.DelegatedGrantBinding{p.Delegation}
			if subtree {
				req.TTL = time.Minute
				for range 3 {
					_, child := mintGrant(t, a, p, req)
					bindings = append(bindings, child.Delegation)
				}
			}
			const n = 20
			start := make(chan struct{})
			var wg sync.WaitGroup
			var consumed [n]bool
			for i := range n {
				wg.Go(func() {
					<-start
					res, err := a.ConsumeDelegatedGrant(ctx, bindings[i%len(bindings)], "list_hosts")
					if err != nil || res == nil || (!res.Consumed && res.DenyReason == "") {
						t.Errorf("consume %d: %v", i, err)
						return
					}
					consumed[i] = res.Consumed
				})
			}
			close(start)
			wg.Wait()
			winner := -1
			for i, ok := range consumed {
				if ok {
					if winner != -1 {
						t.Fatal("more than one caller consumed the grant")
					}
					winner = i % len(bindings)
				}
			}
			if winner == -1 {
				t.Fatal("no caller consumed the grant")
			}
			for i, b := range bindings {
				g, err := st.GetDelegatedGrant(ctx, ws, b.GrantID)
				used := i == 0 || i == winner
				if err != nil || (g.UseCount == 1) != used || (g.ConsumedAt != nil) != used {
					t.Fatalf("partial consumption at %d: %v", i, err)
				}
			}
			requireGrantDenied(t, a, root)
			counts := checkDelegationChain(t, st, ws, n+len(bindings))
			if counts["consumed"] != 1 || counts["denied"] != n-1 {
				t.Fatalf("receipt counts = %v", counts)
			}
		})
	}
}

func TestDelegationRemainingBudgetAndRollback(t *testing.T) {
	a, st := newTestAuth(t)
	ctx, ws := t.Context(), models.DefaultWorkspaceID
	req := delegationRequest()
	req.SingleUse, req.MaxUses = false, 2
	_, p := mintGrant(t, a, delegationKey(t, a, ws, ScopeRead), req)
	req.TTL = time.Minute
	_, child := mintGrant(t, a, p, req)
	if res, err := a.ConsumeDelegatedGrant(ctx, p.Delegation, "list_hosts"); err != nil || !res.Consumed {
		t.Fatal("initial use failed")
	}
	requireMintError(t, a, p, req, ErrDelegationScopeEscalation)
	if res, err := a.ConsumeDelegatedGrant(ctx, child.Delegation, "list_hosts"); err != nil || !res.Consumed {
		t.Fatal("child use failed")
	}
	res, err := a.ConsumeDelegatedGrant(ctx, child.Delegation, "list_hosts")
	if err != nil || res.Consumed || res.DenyReason != "ancestor exhausted" {
		t.Fatalf("expected exhausted ancestor: %v", err)
	}
	g, err := st.GetDelegatedGrant(ctx, ws, child.ID)
	if err != nil || g.UseCount != 1 || g.ConsumedAt != nil {
		t.Fatal("failed use was not rolled back")
	}
	checkDelegationChain(t, st, ws, 5)
}

func TestDelegationRevocationTree(t *testing.T) {
	a, st := newTestAuth(t)
	ctx, ws := t.Context(), models.DefaultWorkspaceID
	key := delegationKey(t, a, ws, ScopeRead)
	req := delegationRequest()
	root, p := mintGrant(t, a, key, req)
	tree := []*MintDelegatedGrantResult{root}
	for depth := 2; depth <= 4; depth++ {
		req.TTL -= time.Minute
		next, child := mintGrant(t, a, p, req)
		sibling, _ := mintGrant(t, a, p, req)
		tree = append(tree, next, sibling)
		p = child
	}
	if _, err := a.RevokeDelegatedGrant(ctx, "wrong", root.Grant.ID, "manager", "test"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("wrong workspace: %v", err)
	}
	failed := errors.New("audit unavailable")
	if _, err := st.RevokeDelegatedGrant(ctx, store.RevokeDelegatedGrantParams{
		WorkspaceID: ws, GrantID: root.Grant.ID, BuildAudit: func(r models.DelegationReceipt) (store.GovernanceAuditAppendParams, error) {
			if r.EventType == models.DelegationEventCascadeRevoked {
				return store.GovernanceAuditAppendParams{}, failed
			}
			return delegationAudit("manager")(r)
		},
	}); !errors.Is(err, failed) {
		t.Fatalf("expected atomic revoke failure: %v", err)
	}
	checkDelegationChain(t, st, ws, len(tree))
	res, err := a.RevokeDelegatedGrant(ctx, ws, root.Grant.ID, "manager", "finished")
	if err != nil || res.RevokedCount != len(tree) {
		t.Fatalf("revoke: %v", err)
	}
	for _, m := range tree {
		requireGrantDenied(t, a, m)
		g, err := st.GetDelegatedGrant(ctx, ws, m.Grant.ID)
		if err != nil || g.RevokedAt == nil || g.RevokedReason != "finished" {
			t.Fatalf("grant %s not revoked", m.Grant.ID)
		}
	}
	res, err = a.RevokeDelegatedGrant(ctx, ws, root.Grant.ID, "manager", "again")
	if err != nil || res.RevokedCount != 0 {
		t.Fatal("second revoke was not idempotent")
	}
	counts := checkDelegationChain(t, st, ws, 2*len(tree))
	if counts["revoked"] != 1 || counts["cascade_revoked"] != len(tree)-1 {
		t.Fatalf("counts = %v", counts)
	}
}

func TestDelegationPrincipalRevocation(t *testing.T) {
	a, st := newTestAuth(t)
	ctx, ws := t.Context(), models.DefaultWorkspaceID
	key := delegationKey(t, a, ws, ScopeRead)
	req := delegationRequest()
	first, p := mintGrant(t, a, key, req)
	second, _ := mintGrant(t, a, key, req)
	other, _ := mintGrant(t, a, delegationKey(t, a, ws, ScopeRead), req)
	req.TTL = time.Minute
	child, p := mintGrant(t, a, p, req)
	req.TTL = time.Second * 30
	leaf, _ := mintGrant(t, a, p, req)
	res, err := a.RevokeDelegatedGrantsByParentPrincipal(ctx, ws, string(key.Kind), key.ID, "manager", "offboard")
	if err != nil || res.RevokedCount != 4 {
		t.Fatalf("principal revoke: %v", err)
	}
	for _, m := range []*MintDelegatedGrantResult{first, second, child, leaf} {
		requireGrantDenied(t, a, m)
	}
	if _, err := a.VerifyDelegatedGrantToken(ctx, other.Token); err != nil {
		t.Fatalf("unrelated grant: %v", err)
	}
	counts := checkDelegationChain(t, st, ws, 9)
	if counts["revoked"] != 2 || counts["cascade_revoked"] != 2 {
		t.Fatalf("receipt counts = %v", counts)
	}
}

func TestDelegationLiveRootRevalidation(t *testing.T) {
	a, st, user, path := setupMultiWorkspaceAtPath(t)
	ctx, req := t.Context(), delegationRequest()
	key := delegationKey(t, a, "ws_a", ScopeRead)
	apiGrant, apiPrincipal := mintGrant(t, a, key, req)
	if err := st.DeleteAPIKey(ctx, "ws_a", key.ID); err != nil {
		t.Fatal(err)
	}
	requireGrantDenied(t, a, apiGrant)
	if res, err := a.ConsumeDelegatedGrant(ctx, apiPrincipal.Delegation, "list_hosts"); err != nil || res.Consumed || res.Receipt.EventType != "denied" {
		t.Fatalf("stale binding: %v", err)
	}
	raw := seedOAuthToken(t, a, st, models.OAuthToken{WorkspaceID: "ws_a", UserID: user.ID, Permissions: req.AllowedPerms})
	oauth, err := a.VerifyOAuthToken(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	oauthGrant, _ := mintGrant(t, a, oauth, req)
	if err := st.RevokeOAuthToken(ctx, oauth.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	requireGrantDenied(t, a, oauthGrant)
	parent := &Principal{Kind: PrincipalUser, ID: user.ID, WorkspaceID: "ws_b", Permissions: models.AllPermissions()}
	userGrant, _ := mintGrant(t, a, parent, req)
	if err := st.DeleteWorkspaceMember(ctx, "ws_b", user.ID); err != nil {
		t.Fatal(err)
	}
	requireGrantDenied(t, a, userGrant)
	parent.WorkspaceID = "ws_a"
	scimGrant, _ := mintGrant(t, a, parent, req)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `INSERT INTO scim_workspace_denials (id,workspace_id,user_id,denied_at) VALUES ('blocked','ws_a',?,?)`, user.ID, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	requireGrantDenied(t, a, scimGrant)
	requireMintError(t, a, parent, req, ErrForbidden)
}

func TestDelegationReceiptImmutability(t *testing.T) {
	a, st, _, path := setupMultiWorkspaceAtPath(t)
	ctx := t.Context()
	minted, p := mintGrant(t, a, delegationKey(t, a, "ws_b", ScopeRead), delegationRequest())
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, query := range []string{
		`UPDATE delegation_receipts SET reason='tampered' WHERE id=?`,
		`DELETE FROM delegation_receipts WHERE id=?`,
		`INSERT OR REPLACE INTO delegation_receipts SELECT * FROM delegation_receipts WHERE id=?`,
	} {
		if _, err := db.ExecContext(ctx, query, minted.Receipt.ID); err == nil || !strings.Contains(err.Error(), "delegation_receipts is immutable") {
			t.Fatalf("immutable receipt query %q: %v", query, err)
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_consume BEFORE INSERT ON delegation_receipts
		WHEN NEW.event_type = 'consumed' BEGIN SELECT RAISE(ABORT, 'receipt failed'); END`); err != nil {
		t.Fatal(err)
	}
	if res, err := a.ConsumeDelegatedGrant(ctx, p.Delegation, "list_hosts"); err == nil || res != nil {
		t.Fatal("consumed without a receipt")
	}
	if _, err := a.VerifyDelegatedGrantToken(ctx, minted.Token); err != nil {
		t.Fatalf("grant should be unconsumed after rollback: %v", err)
	}
	checkDelegationChain(t, st, "ws_b", 1)
	if err := st.DeleteWorkspace(ctx, "ws_b"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetDelegatedGrant(ctx, "ws_b", minted.Grant.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("grant retained: %v", err)
	}
	receipts, err := st.ListDelegationReceipts(ctx, "ws_b", store.DelegationReceiptFilter{GrantID: minted.Grant.ID})
	if err != nil || len(receipts) != 1 || receipts[0].ReceiptHash != minted.Receipt.ReceiptHash {
		t.Fatalf("receipt not retained: %v", err)
	}
}

func TestDelegationGovernanceLinkageRequiredAndActiveOnlyAncestorBudget(t *testing.T) {
	a, st, _, _ := setupMultiWorkspaceAtPath(t)
	ctx := t.Context()
	ws := "ws_a"
	key := delegationKey(t, a, ws, ScopeRead)
	root, rootPrincipal := mintGrant(t, a, key, delegationRequest())
	childReq := delegationRequest()
	childReq.TTL = 2 * time.Minute
	child, _ := mintGrant(t, a, rootPrincipal, childReq)

	// Store mutations without a governance audit builder must fail closed and leave no partial state.
	if _, err := st.RevokeDelegatedGrant(ctx, store.RevokeDelegatedGrantParams{WorkspaceID: ws, GrantID: root.Grant.ID}); err == nil {
		t.Fatal("RevokeDelegatedGrant succeeded without governance audit builder")
	}
	if _, err := st.RevokeDelegatedGrantsByParentPrincipal(ctx, store.RevokeDelegatedGrantsByPrincipalParams{
		WorkspaceID: ws, ParentPrincipalType: string(key.Kind), ParentPrincipalID: key.ID,
	}); err == nil {
		t.Fatal("RevokeDelegatedGrantsByParentPrincipal succeeded without governance audit builder")
	}
	if _, err := a.VerifyDelegatedGrantToken(ctx, root.Token); err != nil {
		t.Fatalf("failed revoke without audit builder mutated root: %v", err)
	}

	activeBefore, err := st.ListDelegatedGrants(ctx, ws, store.DelegatedGrantFilter{ActiveOnly: true})
	if err != nil || len(activeBefore) != 2 {
		t.Fatalf("active grants before consume = %d, err = %v", len(activeBefore), err)
	}
	if res, err := a.ConsumeDelegatedGrant(ctx, rootPrincipal.Delegation, "list_hosts"); err != nil || !res.Consumed {
		t.Fatalf("consume root: %+v %v", res, err)
	}
	activeAfter, err := st.ListDelegatedGrants(ctx, ws, store.DelegatedGrantFilter{ActiveOnly: true})
	if err != nil || len(activeAfter) != 0 {
		t.Fatalf("active grants after root exhausted = %+v (child %s should be excluded), err = %v", activeAfter, child.Grant.ID, err)
	}
}
