package postgres

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func TestPostgresDecoyReplayAndWorkspaceCascade(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws, other := models.DefaultWorkspaceID, "other"
	now := time.Unix(1700000000, 123456789).UTC()
	mustNoErr(t, s.EnsureWorkspace(ctx, models.Workspace{ID: other, Name: "Other", CreatedAt: now}))
	for _, workspace := range []string{ws, other} {
		d := models.DecoyIntegration{ID: "dec-" + workspace, WorkspaceID: workspace, Name: "shared", Enabled: true,
			TokenHash: "hash-" + workspace, TokenPrefix: "vfd", MaxEventsPerMinute: 60, CreatedBy: "owner", CreatedAt: now, UpdatedAt: now}
		mustNoErr(t, s.CreateDecoyIntegration(ctx, d))
		d.ID, d.TokenHash = "another", "another-hash"
		mustErrIs(t, s.CreateDecoyIntegration(ctx, d), store.ErrConflict)
	}
	id := "dec-" + ws
	d, err := s.GetDecoyIntegration(ctx, ws, id)
	mustNoErr(t, err)
	if d.Name != "shared" || !d.Enabled || d.MaxEventsPerMinute != 60 || d.LastEventAt != nil || !d.CreatedAt.Equal(now) {
		t.Fatalf("unexpected integration: %+v", d)
	}
	d.WorkspaceID = other
	mustErrIs(t, s.UpdateDecoyIntegration(ctx, *d), store.ErrNotFound)
	mustErrIs(t, s.DeleteDecoyIntegration(ctx, other, id), store.ErrNotFound)
	mustErrIs(t, s.TouchDecoyIntegrationLastEvent(ctx, other, id, now), store.ErrNotFound)
	_, err = s.GetDecoyIntegration(ctx, other, id)
	mustErrIs(t, err, store.ErrNotFound)
	expiry := now.Add(time.Minute + 789*time.Nanosecond)
	_, err = s.ClaimDecoyReplayNonce(ctx, other, id, "same", expiry, now)
	mustErrIs(t, err, store.ErrNotFound)
	d.WorkspaceID, d.Name, d.HostID, d.MaxEventsPerMinute, d.TokenHash = ws, "updated", "host", 12, "ignored"
	mustNoErr(t, s.UpdateDecoyIntegration(ctx, *d))
	mustNoErr(t, s.TouchDecoyIntegrationLastEvent(ctx, ws, id, now))
	mustNoErr(t, s.TouchDecoyIntegrationLastEvent(ctx, ws, id, now.Add(-time.Hour)))
	d, err = s.GetDecoyIntegrationByTokenHash(ctx, "hash-"+ws)
	mustNoErr(t, err)
	if d.LastEventAt == nil || !d.LastEventAt.Equal(now) || d.MaxEventsPerMinute != 12 || d.HostID != "host" || d.Name != "updated" {
		t.Fatal("quota, host or last-event update lost")
	}
	list, err := s.ListDecoyIntegrations(ctx, ws)
	mustNoErr(t, err)
	if len(list) != 1 || list[0].ID != id {
		t.Fatal("cross-workspace list")
	}
	winners := raceReplicas(t, s, 16, func(replica *PostgresStore) (bool, error) {
		return replica.ClaimDecoyReplayNonce(ctx, ws, id, "same", expiry, now)
	})
	if winners != 1 {
		t.Fatalf("nonce winners=%d", winners)
	}
	claim := func(workspace string, at, until time.Time, want bool) {
		t.Helper()
		ok, err := s.ClaimDecoyReplayNonce(ctx, workspace, "dec-"+workspace, "same", until, at)
		if err != nil || ok != want {
			t.Fatalf("claim at %v: got %v, want %v, err=%v", at, ok, want, err)
		}
	}
	claim(other, now, expiry, true)
	claim(ws, expiry.Add(-time.Nanosecond), expiry.Add(time.Hour), false)
	claim(ws, expiry, expiry.Add(time.Hour), true)
	n, err := s.PruneExpiredDecoyReplayNonces(ctx, expiry)
	mustNoErr(t, err)
	if n != 1 {
		t.Fatalf("pruned %d nonces, want 1", n)
	}
	claim(other, expiry, expiry.Add(time.Hour), true)
	d.Enabled = false
	mustNoErr(t, s.UpdateDecoyIntegration(ctx, *d))
	_, err = s.ClaimDecoyReplayNonce(ctx, ws, id, "disabled", expiry.Add(time.Hour), expiry)
	mustErrIs(t, err, store.ErrNotFound)
	mustNoErr(t, s.DeleteDecoyIntegration(ctx, ws, id))
	_, err = s.GetDecoyIntegrationByTokenHash(ctx, d.TokenHash)
	mustErrIs(t, err, store.ErrNotFound)
	claim(other, expiry, expiry.Add(time.Hour), false)
	mustNoErr(t, s.DeleteWorkspace(ctx, other))
	_, err = s.GetDecoyIntegration(ctx, other, "dec-"+other)
	mustErrIs(t, err, store.ErrNotFound)
	n, err = s.PruneExpiredDecoyReplayNonces(ctx, expiry.Add(time.Hour))
	mustNoErr(t, err)
	if n != 0 {
		t.Fatalf("cascades left %d replay nonces", n)
	}
}

func TestPostgresDecoyCorroboration(t *testing.T) {
	ctx, s := t.Context(), testPostgres(t)
	ws := models.DefaultWorkspaceID
	now := time.Unix(1700000000, 0).UTC()
	since := now.Add(-time.Minute)
	mustNoErr(t, s.UpsertHost(ctx, models.Host{ID: "host", WorkspaceID: ws, Hostname: "host", CreatedAt: now}))
	add := func(id, rule string, category models.FindingCategory, status, evidence string, seen time.Time) {
		t.Helper()
		_, err := s.db.ExecContext(ctx, `INSERT INTO findings(id, workspace_id, host_id, fingerprint, rule_id,
			category, status, evidence_json, first_seen_at, last_seen_at) VALUES ($1,$2,'host',$1,$3,$4,$5,$6,$7,$7)`,
			id, ws, rule, category, status, evidence, seen)
		mustNoErr(t, err)
	}
	add("runtime", "rule", models.CategoryRuntime, "open", `{}`, now)
	add("fim", "rule", models.CategoryFIM, "open", `{}`, since)
	add("logs", "rule", models.CategoryLogs, "open", `{"evidence_observed_at":"`+since.Format(time.RFC3339Nano)+`"}`, since)
	add("expired", "rule", models.CategoryRuntime, "open", `{}`, since.Add(-time.Second))
	add("closed", "rule", models.CategoryRuntime, "resolved", `{}`, now)
	add("decoy", models.RuleExternalDecoyAlert, models.CategoryLogs, "open", `{}`, now)
	add("other", "rule", "other", "open", `{}`, now)
	for i, evidence := range []string{
		`{"source":" EXTERNAL_DECOY "}`, `{"evidence_unverified":true}`, `{"evidence_carried_forward":1}`,
		`{"evidence_observed_at":"invalid"}`, `{"evidence_observed_at":"2000-01-01T00:00:00Z"}`, `{"evidence_observed_at":"2099-01-01T00:00:00Z"}`,
	} {
		add(fmt.Sprint(i), "rule", models.CategoryRuntime, "open", evidence, now)
	}
	ids, err := s.ListDecoyCorroboratingFindingIDs(ctx, ws, "host", since, now)
	mustNoErr(t, err)
	if !slices.Equal(ids, []string{"runtime", "fim", "logs"}) {
		t.Fatalf("corroboration: %v", ids)
	}
	for i := range 20 {
		add(fmt.Sprintf("valid-%02d", i), "rule", models.CategoryLogs, "open", `{}`, now)
	}
	ids, err = s.ListDecoyCorroboratingFindingIDs(ctx, ws, "host", since, now)
	mustNoErr(t, err)
	if len(ids) != 16 || ids[15] != "valid-14" {
		t.Fatalf("corroboration limit: %v", ids)
	}
}

func TestPostgresDecoyCorroborationParity(t *testing.T) {
	pg := testPostgres(t)
	lite, err := sqlite.Open(":memory:")
	mustNoErr(t, err)
	t.Cleanup(func() { mustNoErr(t, lite.Close()) })

	ws := models.DefaultWorkspaceID
	at := time.Unix(1700000000, 123456000).UTC()
	since := at.Add(time.Nanosecond)
	next := at.Add(time.Microsecond)
	finding := func(id string, evidence map[string]any) models.Finding {
		return models.Finding{ID: id, Fingerprint: id, RuleID: "rule", Category: models.CategoryRuntime, Evidence: evidence}
	}
	for name, s := range map[string]store.Store{"sqlite": lite, "postgres": pg} {
		t.Run(name+"/since", func(t *testing.T) {
			ctx := t.Context()
			mustNoErr(t, s.UpsertHost(ctx, models.Host{ID: "bounds", WorkspaceID: ws, Hostname: "bounds", CreatedAt: at}))
			_, err := s.UpsertFindings(ctx, ws, "bounds", []models.Finding{finding("first", nil)}, at)
			mustNoErr(t, err)
			_, err = s.UpsertFindings(ctx, ws, "bounds", []models.Finding{
				finding("next", nil),
				finding("observed-at", map[string]any{"evidence_observed_at": since.Format(time.RFC3339Nano)}),
				finding("observed-before", map[string]any{"evidence_observed_at": at.Format(time.RFC3339Nano)}),
			}, next)
			mustNoErr(t, err)
			for _, tc := range []struct {
				start time.Time
				want  []string
			}{
				{at, []string{"next", "observed-at", "observed-before", "first"}},
				{since, []string{"next", "observed-at"}},
			} {
				ids, err := s.ListDecoyCorroboratingFindingIDs(ctx, ws, "bounds", tc.start, next)
				mustNoErr(t, err)
				if !slices.Equal(ids, tc.want) {
					t.Errorf("since %s: got %v, want %v", tc.start, ids, tc.want)
				}
			}
		})
		t.Run(name+"/escaped-NUL", func(t *testing.T) {
			ctx := t.Context()
			mustNoErr(t, s.UpsertHost(ctx, models.Host{ID: "nul", WorkspaceID: ws, Hostname: "nul", CreatedAt: at}))
			// Source and flag exclusions precede LIMIT 64. Invalid observations consume a slot.
			var findings []models.Finding
			excluded := []map[string]any{
				{"detail": "ok\x00note", "source": "external_decoy"},
				{"detail": "ok\x00note", "evidence_unverified": true},
				{"detail": "ok\x00note", "evidence_carried_forward": 1},
			}
			for i := range 65 {
				findings = append(findings, finding(fmt.Sprintf("excluded-%02d", i), excluded[i%len(excluded)]))
			}
			for i := range 63 {
				findings = append(findings, finding(fmt.Sprintf("invalid-%02d", i), map[string]any{"evidence_observed_at": "invalid"}))
			}
			findings = append(findings,
				finding("valid-64", map[string]any{"detail": "ok\x00note", "literal": `\u0000`}),
				finding("valid-65", nil))
			_, err := s.UpsertFindings(ctx, ws, "nul", findings, at)
			mustNoErr(t, err)
			ids, err := s.ListDecoyCorroboratingFindingIDs(ctx, ws, "nul", at, next)
			mustNoErr(t, err)
			if !slices.Equal(ids, []string{"valid-64"}) {
				t.Fatalf("got %v, want only valid-64", ids)
			}
			stored, err := s.GetFinding(ctx, ws, "valid-64")
			mustNoErr(t, err)
			if stored.Evidence["detail"] != "ok\x00note" || stored.Evidence["literal"] != `\u0000` {
				t.Fatal("stored evidence changed")
			}
		})
	}
}
