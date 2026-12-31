package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestWebhooksStoreCRUDDeliveriesStormAndTokenLifecycle(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ctx := context.Background()
	ws := "ws_whk"
	seedEnterpriseWorkspace(t, s, ws)
	seedEnterpriseWorkspace(t, s, "ws_other")
	seedEnterpriseUser(t, s, ws, "usr_owner", "owner@whk.test", models.SystemRoleOwner)

	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	wh := models.Webhook{
		ID:                "whk_main",
		WorkspaceID:       ws,
		Name:              "SOAR Hook",
		URL:               "https://soar.example.com/hook",
		Enabled:           true,
		PayloadFormat:     models.WebhookFormatOCSF,
		SigningSecret:     "super-secret-hmac-key-12345",
		Headers:           map[string]string{"Authorization": "Bearer abc"},
		MinSeverity:       models.SeverityHigh,
		Events:            []string{models.WebhookEventCaseOpened, models.WebhookEventFindingCritical},
		CooldownMinutes:   15,
		MaxPerHour:        5,
		RepeatMode:        models.WebhookRepeatCooldown,
		IncludeMCPToken:   true,
		PromptTemplate:    "Inspect {{case_id}}",
		RouteOptions:      models.NotificationRouteOptions{HostTags: map[string]string{"env": "prod"}},
		DelegatedByType:   models.WebhookDelegatorSession,
		DelegatedByUserID: "usr_owner",
		DelegatedPerms:    models.ReadOnlyPermissions(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := s.UpsertWebhookIfAuthorized(ctx, wh, false); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("unauthorized token webhook upsert = %v, want ErrForbidden", err)
	}
	if err := s.UpsertWebhookIfAuthorized(ctx, wh, true); err != nil {
		t.Fatalf("UpsertWebhookIfAuthorized: %v", err)
	}

	// Non-delegator cannot overwrite an existing token-bearing webhook even if disabling IncludeMCPToken.
	downgrade := wh
	downgrade.IncludeMCPToken = false
	if err := s.UpsertWebhookIfAuthorized(ctx, downgrade, false); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("unauthorized downgrade of token webhook = %v, want ErrForbidden", err)
	}

	// Cross-workspace overwrite must fail with ErrConflict.
	cross := wh
	cross.WorkspaceID = "ws_other"
	if err := s.UpsertWebhookIfAuthorized(ctx, cross, true); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("cross-workspace webhook hijack = %v, want ErrConflict", err)
	}

	got, err := s.GetWebhook(ctx, ws, wh.ID)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if got.Name != wh.Name || got.PayloadFormat != models.WebhookFormatOCSF || !got.SigningSecretConfigured || got.RouteOptions.HostTags["env"] != "prod" {
		t.Fatalf("unexpected stored webhook: %+v", got)
	}
	list, err := s.ListWebhooks(ctx, ws)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListWebhooks = %d, err=%v", len(list), err)
	}

	// Deliveries, cooldown, and rate limit counting.
	if err := s.CreateWebhookDelivery(ctx, models.WebhookDelivery{
		ID: "wdl_1", WorkspaceID: ws, WebhookID: wh.ID, WebhookName: wh.Name,
		EventType: models.WebhookEventCaseOpened, PayloadFormat: models.WebhookFormatOCSF,
		CaseID: "cas_1", HostID: "hst_1", Hostname: "web-1", Fingerprint: "fp_1",
		Severity: models.SeverityHigh, Title: "High CVE", Status: models.WebhookDeliveryStatusSent,
		HTTPStatus: 200, SentAt: now,
	}); err != nil {
		t.Fatalf("CreateWebhookDelivery: %v", err)
	}
	lastSent, err := s.GetLastWebhookSentAt(ctx, ws, wh.ID, "fp_1")
	if err != nil || lastSent == nil || !lastSent.Equal(now) {
		t.Fatalf("GetLastWebhookSentAt = %v, err=%v", lastSent, err)
	}
	cnt, err := s.CountWebhookDeliveriesSince(ctx, ws, wh.ID, now.Add(-time.Minute))
	if err != nil || cnt != 1 {
		t.Fatalf("CountWebhookDeliveriesSince = %d, err=%v", cnt, err)
	}
	deliveries, err := s.ListWebhookDeliveries(ctx, ws, wh.ID, 10)
	if err != nil || len(deliveries) != 1 || deliveries[0].ID != "wdl_1" {
		t.Fatalf("ListWebhookDeliveries = %+v, err=%v", deliveries, err)
	}

	// Storm breaker on webhooks table.
	paused, justPaused, _, err := s.RecordWebhookStorm(ctx, ws, wh.ID, now, time.Minute, 2, 5*time.Minute)
	if err != nil || paused || justPaused {
		t.Fatalf("storm hit 1: paused=%v justPaused=%v err=%v", paused, justPaused, err)
	}
	paused, justPaused, _, err = s.RecordWebhookStorm(ctx, ws, wh.ID, now.Add(time.Second), time.Minute, 2, 5*time.Minute)
	if err != nil || !paused || !justPaused {
		t.Fatalf("storm hit 2: paused=%v justPaused=%v err=%v", paused, justPaused, err)
	}

	// Atomic MCP token mint + revalidation + delegator revocation fail-closed.
	if err := s.UpsertHost(ctx, models.Host{ID: "hst_1", WorkspaceID: ws, Hostname: "web-1", OS: "linux", AgentTokenHash: "h1"}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	if _, err := s.UpsertFindings(ctx, ws, "hst_1", []models.Finding{{
		ID: "fnd_1", WorkspaceID: ws, HostID: "hst_1", Hostname: "web-1", Fingerprint: "fp_1",
		RuleID: "cve-pkg", Category: models.CategoryCVE, Severity: models.SeverityCritical,
		Status: models.FindingStatusOpen, Title: "Critical CVE", FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms)
		 VALUES(?, 'cas_1', 'hst_1', X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 1, 'package', '{}', 'open', 'critical', 1, X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', ?, ?, ?)`,
		ws, now.UnixMilli(), now.UnixMilli(), now.UnixMilli()); err != nil {
		t.Fatalf("seed case: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO case_findings(workspace_id, case_id, finding_id, fingerprint, rule_id, category, target_hash, first_seen_ms, last_seen_ms, active)
		 VALUES(?, 'cas_1', 'fnd_1', 'fp_1', 'cve-pkg', 'cve', X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', ?, ?, 1)`,
		ws, now.UnixMilli(), now.UnixMilli()); err != nil {
		t.Fatalf("seed case_finding: %v", err)
	}

	mintParams := store.WebhookTokenMintParams{
		WorkspaceID:         ws,
		WebhookID:           wh.ID,
		ExpectedUpdatedAt:   wh.UpdatedAt,
		ExpectedURL:         wh.URL,
		CaseID:              "cas_1",
		ExpectedCaseVersion: 1,
		TriggerFindingID:    "fnd_1",
		TriggerEvent:        models.WebhookEventCaseOpened,
		Resource:            "https://hub.example.com/mcp",
		Token: models.OAuthToken{
			ID:          "otok_whk_1",
			TokenHash:   "hash_whk_1",
			ClientID:    "vulnfrog-webhook",
			WorkspaceID: ws,
			ExpiresAt:   now.Add(15 * time.Minute),
			CreatedAt:   now,
		},
		Now: now,
	}
	if err := s.MintWebhookOAuthTokenAtomic(ctx, mintParams); err != nil {
		t.Fatalf("MintWebhookOAuthTokenAtomic: %v", err)
	}
	storedTok, err := s.GetOAuthTokenByAccessHash(ctx, "hash_whk_1")
	if err != nil {
		t.Fatalf("GetOAuthTokenByAccessHash: %v", err)
	}
	if err := s.RevalidateCaseWebhookToken(ctx, *storedTok, now.Add(time.Minute)); err != nil {
		t.Fatalf("RevalidateCaseWebhookToken valid: %v", err)
	}

	// Demoting delegator to viewer immediately invalidates the live token.
	viewerRoleID := enterpriseRoleID(t, s, ws, models.SystemRoleViewer)
	if _, err := s.db.ExecContext(ctx, `UPDATE workspace_members SET role_id = ? WHERE workspace_id = ? AND user_id = 'usr_owner'`, viewerRoleID, ws); err != nil {
		t.Fatalf("demote delegator: %v", err)
	}
	if err := s.RevalidateCaseWebhookToken(ctx, *storedTok, now.Add(time.Minute)); !errors.Is(err, store.ErrWebhookDelegationDenied) {
		t.Fatalf("revalidation after delegator demotion = %v, want ErrWebhookDelegationDenied", err)
	}

	// Delete webhook cleans up row.
	if err := s.DeleteWebhook(ctx, ws, wh.ID); err != nil {
		t.Fatalf("DeleteWebhook: %v", err)
	}
	if _, err := s.GetWebhook(ctx, ws, wh.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetWebhook after delete = %v, want ErrNotFound", err)
	}
}

func TestCaseExternalLinksStoreCRUDUniqueAndCascade(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ctx := context.Background()
	ws := "ws_links"
	seedEnterpriseWorkspace(t, s, ws)
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	if err := s.UpsertHost(ctx, models.Host{ID: "hst_l1", WorkspaceID: ws, Hostname: "api-1", OS: "linux", AgentTokenHash: "hl1"}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO cases(workspace_id, id, host_id, case_key, episode, kind, target_json, state, severity, version, member_hash, created_ms, updated_ms, last_seen_ms)
		 VALUES(?, 'cas_l1', 'hst_l1', X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', 1, 'package', '{}', 'open', 'high', 1, X'0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20', ?, ?, ?)`,
		ws, now.UnixMilli(), now.UnixMilli(), now.UnixMilli()); err != nil {
		t.Fatalf("seed case: %v", err)
	}

	// Non-existent case returns ErrNotFound.
	if err := s.CreateCaseExternalLink(ctx, models.CaseExternalLink{
		WorkspaceID: ws, CaseID: "cas_missing", Provider: "jira", ExternalID: "SEC-1", ExternalURL: "https://jira.example.com/SEC-1",
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing case link err = %v, want ErrNotFound", err)
	}

	link := models.CaseExternalLink{
		ID:          "clk_1",
		WorkspaceID: ws,
		CaseID:      "cas_l1",
		Provider:    "jira",
		ExternalID:  "SEC-42",
		ExternalURL: "https://jira.example.com/browse/SEC-42",
		Title:       "Patch OpenSSL",
		Status:      "open",
		Metadata:    map[string]string{"project": "SEC"},
		CreatedBy:   "admin@example.com",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.CreateCaseExternalLink(ctx, link); err != nil {
		t.Fatalf("CreateCaseExternalLink: %v", err)
	}
	// Duplicate (workspace_id, case_id, provider, external_id) returns ErrConflict.
	dup := link
	dup.ID = "clk_2"
	if err := s.CreateCaseExternalLink(ctx, dup); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate case link err = %v, want ErrConflict", err)
	}

	got, err := s.GetCaseExternalLink(ctx, ws, "cas_l1", "clk_1")
	if err != nil || got.ExternalID != "SEC-42" || got.Metadata["project"] != "SEC" {
		t.Fatalf("GetCaseExternalLink = %+v, err=%v", got, err)
	}
	list, err := s.ListCaseExternalLinks(ctx, ws, "cas_l1")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCaseExternalLinks = %+v, err=%v", list, err)
	}
	if err := s.DeleteCaseExternalLink(ctx, ws, "cas_l1", "clk_1"); err != nil {
		t.Fatalf("DeleteCaseExternalLink: %v", err)
	}
	if err := s.DeleteCaseExternalLink(ctx, ws, "cas_l1", "clk_1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete missing link err = %v, want ErrNotFound", err)
	}
}

func TestListWorkspaceSignalsCursorAndFilters(t *testing.T) {
	t.Parallel()
	s := newTestStore(t)
	ctx := context.Background()
	ws := "ws_sig_list"
	seedEnterpriseWorkspace(t, s, ws)
	seedEnterpriseWorkspace(t, s, "ws_sig_other")
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	insertSig := func(workspaceID, kind string, seq int64, eventID, hostID, findingID string, sevRank int) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO mcp_signals(workspace_id, kind, seq, event_id, occurred_at, host_id, finding_id, category, severity_rank, rule_id, change_kind)
			 VALUES(?, ?, ?, ?, ?, ?, ?, 'runtime', ?, 'runtime-reverse-shell', 'opened')`,
			workspaceID, kind, seq, eventID, formatTime(now), hostID, findingID, sevRank); err != nil {
			t.Fatalf("insert signal %s: %v", eventID, err)
		}
	}
	insertSig(ws, store.SignalKindRuntimeDetected, 1, "evt_1", "hst_a", "fnd_1", 5)
	insertSig("ws_sig_other", store.SignalKindFindingCritical, 1, "evt_other", "hst_x", "fnd_x", 5)
	insertSig(ws, store.SignalKindFIMChanged, 1, "evt_2", "hst_b", "fnd_2", 4)
	insertSig(ws, store.SignalKindFindingCritical, 1, "evt_3", "hst_a", "fnd_3", 5)

	page1, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{
		WorkspaceID: ws,
		Limit:       2,
	})
	if err != nil {
		t.Fatalf("ListWorkspaceSignals page1: %v", err)
	}
	if len(page1.Records) != 2 || !page1.HasMore || page1.Records[0].EventID != "evt_1" || page1.Records[1].EventID != "evt_2" {
		t.Fatalf("page1 = %+v", page1)
	}

	// Numeric cursor resume.
	page2, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{
		WorkspaceID: ws,
		AfterID:     page1.NextAfterID,
		Limit:       2,
	})
	if err != nil {
		t.Fatalf("ListWorkspaceSignals page2: %v", err)
	}
	if len(page2.Records) != 1 || page2.HasMore || page2.Records[0].EventID != "evt_3" {
		t.Fatalf("page2 = %+v", page2)
	}

	// Event ID cursor lookup.
	byEvt, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{
		WorkspaceID:     ws,
		AfterID:         "evt_1",
		Kinds:           []string{store.SignalKindFindingCritical, store.SignalKindFIMChanged},
		HostID:          "hst_a",
		MinSeverityRank: 5,
	})
	if err != nil {
		t.Fatalf("ListWorkspaceSignals event_id cursor: %v", err)
	}
	if len(byEvt.Records) != 1 || byEvt.Records[0].EventID != "evt_3" {
		t.Fatalf("byEvt = %+v", byEvt)
	}

	// Cross-workspace event_id cursor must fail closed with ErrNotFound.
	if _, err := s.ListWorkspaceSignals(ctx, store.WorkspaceSignalQuery{
		WorkspaceID: ws,
		AfterID:     "evt_other",
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace event_id cursor err = %v, want ErrNotFound", err)
	}
}
