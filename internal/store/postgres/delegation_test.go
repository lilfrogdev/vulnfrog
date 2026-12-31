package postgres

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func delegationAudit(r models.DelegationReceipt) (store.GovernanceAuditAppendParams, error) {
	if r.GovernanceSeq != 0 || r.ReceiptHash != "" {
		return store.GovernanceAuditAppendParams{}, errors.New("receipt was linked before audit")
	}
	return governanceAuditParams(r.WorkspaceID, r.ID, r.CreatedAt), nil
}

func grantFixture(t *testing.T, s *PostgresStore, uses int) (models.DelegatedGrant, time.Time) {
	t.Helper()
	now := time.Unix(1700000000, 123456789).UTC()
	ws := models.DefaultWorkspaceID
	mustNoErr(t, s.CreateAPIKey(t.Context(), models.APIKey{
		ID: "key", WorkspaceID: ws, Name: "reader", KeyHash: "key-hash", KeyPrefix: "vf", Scopes: []string{"read"}, CreatedAt: now,
	}))
	return models.DelegatedGrant{
		ID: "root", RootGrantID: "root", WorkspaceID: ws, Depth: 1, ChildSubject: "worker", TokenHash: "root-hash",
		ParentPrincipalID: "key", ParentPrincipalType: "api_key", AllowedTools: []string{"get_host"},
		AllowedPerms: []string{models.PermHostsRead}, ResourceScope: models.DelegationResourceScope{HostIDs: []string{"host"}},
		SingleUse: uses == 1, MaxUses: uses, ExpiresAt: now.Add(5 * time.Minute),
	}, now
}

func childGrant(parent models.DelegatedGrant, id string) models.DelegatedGrant {
	child := parent
	child.ID, child.TokenHash, child.ChildSubject = id, id+"-hash", id+"-worker"
	child.Depth, child.ParentGrantID = parent.Depth+1, parent.ID
	child.ParentPrincipalType, child.ParentPrincipalID = "delegated", parent.ID
	return child
}

func mintGrant(t *testing.T, s *PostgresStore, g models.DelegatedGrant, now time.Time) {
	t.Helper()
	got, r, audit, err := s.CreateDelegatedGrant(t.Context(), store.CreateDelegatedGrantParams{
		Grant: g, BuildAudit: delegationAudit, NowFunc: fixedClock(now),
	})
	mustNoErr(t, err)
	if got.ID != g.ID || r.GrantID != g.ID || r.EventType != models.DelegationEventMinted || r.GovernanceSeq != audit.Entry.Seq ||
		r.ReceiptHash != models.ComputeDelegationReceiptHash(*r) || audit.OutboxID == "" {
		t.Fatalf("incorrect mint linkage: %+v", r)
	}
}

func raceReplicas(t *testing.T, s *PostgresStore, n int, attempt func(*PostgresStore) (bool, error)) int {
	t.Helper()
	replicas := []*PostgresStore{s, openReplica(t, s)}
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			ok, err := attempt(replicas[i%2])
			if err != nil {
				t.Error(err)
			} else if ok {
				winners.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(winners.Load())
}

func TestPostgresDelegationSingleUseRaceAndReceipts(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	root, now := grantFixture(t, s, 1)
	ws := root.WorkspaceID
	mintGrant(t, s, root, now)
	g, err := s.GetDelegatedGrantByTokenHash(ctx, root.TokenHash)
	mustNoErr(t, err)
	if g.ID != root.ID || !g.ExpiresAt.Equal(root.ExpiresAt) || !g.SingleUse || !g.ResourceScope.AllowsHost("host") {
		t.Fatal("grant did not round trip")
	}
	_, err = s.GetDelegatedGrant(ctx, "foreign", root.ID)
	mustErrIs(t, err, store.ErrNotFound)
	_, err = s.GetAPIKeyByID(ctx, "foreign", root.ParentPrincipalID)
	mustErrIs(t, err, store.ErrNotFound)
	use := store.ConsumeDelegatedGrantParams{WorkspaceID: ws, GrantID: root.ID, ToolName: "get_host", NowFunc: fixedClock(now)}
	if res, err := s.ConsumeDelegatedGrant(ctx, use); err == nil || res != nil {
		t.Fatal("consumed without a governance audit")
	}
	use.BuildAudit = delegationAudit
	const attempts = 16
	winners := raceReplicas(t, s, attempts, func(replica *PostgresStore) (bool, error) {
		res, err := replica.ConsumeDelegatedGrant(ctx, use)
		if err != nil {
			return false, err
		}
		if !res.Consumed && (res.DenyReason != "exhausted" || res.Receipt.EventType != models.DelegationEventDenied) {
			return false, errors.New("incorrect denial")
		}
		return res.Consumed, nil
	})
	g, err = s.GetDelegatedGrant(ctx, ws, root.ID)
	mustNoErr(t, err)
	if winners != 1 || g.UseCount != 1 || g.ConsumedAt == nil || !g.ConsumedAt.Equal(now) {
		t.Fatalf("winners=%d uses=%d consumed=%v", winners, g.UseCount, g.ConsumedAt)
	}
	receipts, err := s.ListDelegationReceipts(ctx, ws, store.DelegationReceiptFilter{GrantID: root.ID})
	mustNoErr(t, err)
	if len(receipts) != attempts+1 {
		t.Fatalf("expected mint plus one receipt per attempt, got %d", len(receipts))
	}
	for _, r := range receipts {
		entry, err := s.GetGovernanceChainEntryByEventID(ctx, ws, r.ID)
		mustNoErr(t, err)
		if r.GovernanceSeq != entry.Seq || r.ReceiptHash != models.ComputeDelegationReceiptHash(r) || !r.CreatedAt.Equal(now) {
			t.Fatalf("broken receipt linkage: %+v", r)
		}
	}
	denied, err := s.ListDelegationReceipts(ctx, ws, store.DelegationReceiptFilter{ToolName: use.ToolName, Outcome: models.DelegationOutcomeDenied})
	mustNoErr(t, err)
	if len(denied) != attempts-1 {
		t.Fatalf("denial receipts=%d", len(denied))
	}
	for _, query := range []string{`UPDATE delegation_receipts SET reason='changed'`, `DELETE FROM delegation_receipts`, `TRUNCATE delegation_receipts`} {
		var pgErr *pgconn.PgError
		if _, err := s.db.ExecContext(ctx, query); !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
			t.Fatalf("append-only trigger failed for %s: %v", query, SanitizeError(err))
		}
	}
}

func TestPostgresDelegationAncestorValidityAndRevocation(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	root, now := grantFixture(t, s, 3)
	ws := root.WorkspaceID
	child := childGrant(root, "child")
	leaf := childGrant(child, "leaf")
	for _, g := range []models.DelegatedGrant{root, child, leaf} {
		mintGrant(t, s, g, now)
	}
	active := func(at time.Time, want int) {
		t.Helper()
		grants, err := s.ListDelegatedGrants(ctx, ws, store.DelegatedGrantFilter{ActiveOnly: true, RootGrantID: root.ID, Now: at})
		mustNoErr(t, err)
		if len(grants) != want {
			t.Fatalf("active grants=%d want=%d", len(grants), want)
		}
	}
	active(root.ExpiresAt.Add(-time.Nanosecond), 3)
	active(root.ExpiresAt, 0)
	_, err := s.db.ExecContext(ctx, `UPDATE delegated_grants SET revoked_at=$1 WHERE id=$2`, formatTime(now), root.ID)
	mustNoErr(t, err)
	active(now, 0)
	use := store.ConsumeDelegatedGrantParams{WorkspaceID: ws, GrantID: leaf.ID, BuildAudit: delegationAudit, NowFunc: fixedClock(now)}
	result, err := s.ConsumeDelegatedGrant(ctx, use)
	mustNoErr(t, err)
	if result.Consumed || result.DenyReason != "ancestor revoked" {
		t.Fatalf("ancestor denial=%+v", result)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE delegated_grants SET revoked_at=NULL WHERE id=$1`, root.ID)
	mustNoErr(t, err)
	result, err = s.ConsumeDelegatedGrant(ctx, use)
	mustNoErr(t, err)
	if !result.Consumed {
		t.Fatal(result.DenyReason)
	}
	for _, id := range []string{root.ID, child.ID, leaf.ID} {
		g, err := s.GetDelegatedGrant(ctx, ws, id)
		mustNoErr(t, err)
		if g.UseCount != 1 || g.ConsumedAt != nil {
			t.Fatalf("incorrect use budget for %s: %d", id, g.UseCount)
		}
	}
	_, _, _, err = s.CreateDelegatedGrant(ctx, store.CreateDelegatedGrantParams{
		Grant: childGrant(root, "over-budget"), BuildAudit: delegationAudit, NowFunc: fixedClock(now),
	})
	mustErrIs(t, err, store.ErrDelegationScopeEscalation)
	rev, err := s.RevokeDelegatedGrant(ctx, store.RevokeDelegatedGrantParams{
		WorkspaceID: ws, GrantID: child.ID, Reason: "retired", BuildAudit: delegationAudit, NowFunc: fixedClock(now),
	})
	mustNoErr(t, err)
	if !slices.Equal(rev.RevokedGrantIDs, []string{child.ID, leaf.ID}) || rev.Receipts[0].EventType != models.DelegationEventRevoked ||
		rev.Receipts[1].EventType != models.DelegationEventCascadeRevoked {
		t.Fatalf("unexpected revocation: %+v", rev)
	}
	active(now, 1)
	revoked, err := s.GetDelegatedGrant(ctx, ws, leaf.ID)
	mustNoErr(t, err)
	if revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(now) || revoked.RevokedReason != "retired" {
		t.Fatal("cascade did not preserve revocation time and reason")
	}
	sibling := childGrant(root, "sibling")
	sibling.MaxUses = 2
	mintGrant(t, s, sibling, now)
	params := store.RevokeDelegatedGrantsByPrincipalParams{WorkspaceID: ws, ParentPrincipalType: root.ParentPrincipalType,
		ParentPrincipalID: root.ParentPrincipalID, Reason: "key revoked", BuildAudit: delegationAudit, NowFunc: fixedClock(now)}
	rev, err = s.RevokeDelegatedGrantsByParentPrincipal(ctx, params)
	mustNoErr(t, err)
	if !slices.Equal(rev.RevokedGrantIDs, []string{root.ID, sibling.ID}) || rev.Receipts[1].EventType != models.DelegationEventCascadeRevoked {
		t.Fatalf("principal cascade: %+v", rev)
	}
	rev, err = s.RevokeDelegatedGrantsByParentPrincipal(ctx, params)
	mustNoErr(t, err)
	if rev.RevokedCount != 0 {
		t.Fatal("duplicate revocation")
	}
	active(now, 0)
	mustNoErr(t, s.EnsureWorkspace(ctx, models.Workspace{ID: "other", Name: "Other", CreatedAt: now}))
	mustNoErr(t, s.DeleteWorkspace(ctx, ws))
	_, err = s.GetDelegatedGrantByTokenHash(ctx, root.TokenHash)
	mustErrIs(t, err, store.ErrNotFound)
	receipts, err := s.ListDelegationReceipts(ctx, ws, store.DelegationReceiptFilter{RootGrantID: root.ID})
	mustNoErr(t, err)
	if len(receipts) != 10 {
		t.Fatalf("wrong receipt count after workspace deletion: %d", len(receipts))
	}
}

func TestPostgresDelegationSharedAncestorBudget(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	root, now := grantFixture(t, s, 3)
	mintGrant(t, s, root, now)
	for _, id := range []string{"a", "b"} {
		mintGrant(t, s, childGrant(root, id), now)
	}
	var next atomic.Int32
	winners := raceReplicas(t, s, 16, func(replica *PostgresStore) (bool, error) {
		id := []string{"a", "b"}[next.Add(1)%2]
		res, err := replica.ConsumeDelegatedGrant(ctx, store.ConsumeDelegatedGrantParams{
			WorkspaceID: root.WorkspaceID, GrantID: id, BuildAudit: delegationAudit, NowFunc: fixedClock(now),
		})
		if err != nil {
			return false, err
		}
		return res.Consumed, nil
	})
	list, err := s.ListDelegatedGrants(ctx, root.WorkspaceID, store.DelegatedGrantFilter{ParentGrantID: root.ID})
	mustNoErr(t, err)
	if winners != 3 || len(list) != 2 || list[0].UseCount+list[1].UseCount != 3 {
		t.Fatalf("winners=%d children=%+v", winners, list)
	}
	active, err := s.ListDelegatedGrants(ctx, root.WorkspaceID, store.DelegatedGrantFilter{ActiveOnly: true, Now: now})
	mustNoErr(t, err)
	if len(active) != 0 {
		t.Fatal("exhausted ancestor left active grants")
	}
}

func TestPostgresDelegationRootRevalidationAndAuditRollback(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	g, now := grantFixture(t, s, 1)
	ws := g.WorkspaceID
	owner := models.User{ID: "owner", Email: "owner@example.org", Role: models.SystemRoleOwner, PasswordHash: "hash", CreatedAt: now}
	mustNoErr(t, s.BootstrapInitialAdmin(ctx, ws, owner))
	tok := models.OAuthToken{ID: "token", TokenHash: "oauth-hash", UserID: owner.ID, WorkspaceID: ws,
		Permissions: g.AllowedPerms, ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	mustNoErr(t, s.CreateOAuthToken(ctx, tok))
	g.ParentPrincipalID, g.ParentPrincipalType = tok.ID, "oauth"
	mintGrant(t, s, g, now)
	mustNoErr(t, s.RevokeOAuthToken(ctx, tok.ID, now))
	res, err := s.ConsumeDelegatedGrant(ctx, store.ConsumeDelegatedGrantParams{
		WorkspaceID: ws, GrantID: g.ID, BuildAudit: delegationAudit, NowFunc: fixedClock(now),
	})
	mustNoErr(t, err)
	if res.Consumed || res.DenyReason != "invalid parent" {
		t.Fatal("revoked OAuth parent accepted")
	}
	r := store.NewDelegationReceipt(g, models.DelegationEventDenied, "get_host", "scope", now)
	r.GovernanceSeq, r.ReceiptHash = 500, "untrusted"
	got, audit, err := s.RecordDelegationReceipt(ctx, store.RecordDelegationReceiptParams{Receipt: r, BuildAudit: delegationAudit})
	mustNoErr(t, err)
	if got.GovernanceSeq != audit.Entry.Seq || got.ReceiptHash != models.ComputeDelegationReceiptHash(*got) {
		t.Fatalf("receipt link not rebuilt: %+v", got)
	}
	r.EventType, r.ID = "invalid-event", "invalid"
	if _, _, err := s.RecordDelegationReceipt(ctx, store.RecordDelegationReceiptParams{Receipt: r, BuildAudit: delegationAudit}); err == nil {
		t.Fatal("invalid receipt accepted")
	}
	_, err = s.GetGovernanceChainEntryByEventID(ctx, ws, r.ID)
	mustErrIs(t, err, store.ErrNotFound)
	var count int
	mustNoErr(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery_outbox WHERE dedupe_key='audit:invalid'`).Scan(&count))
	if count != 0 {
		t.Fatal("failed receipt left an audit delivery")
	}
}
