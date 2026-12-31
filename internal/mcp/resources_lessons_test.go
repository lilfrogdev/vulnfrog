package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

const lessonsURI = "vulnfrog://lessons"

func TestLessonsResourceVisibilityRedactionAndAudit(t *testing.T) {
	t.Parallel()
	logs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	s, st, a := newTestServerWithLogStore(t, logs)
	defer s.Close()
	if len(s.toolList()) != 48 {
		t.Fatalf("got %d tools", len(s.toolList()))
	}
	ctx := t.Context()
	const ws = models.DefaultWorkspaceID
	seedCasesWithFindings(t, st, ws, "host-1", []string{"closed", "hidden", "risk"}, map[string][]models.Finding{
		"closed": {{ID: "f-closed", Category: models.CategoryExposure}},
		"hidden": {{ID: "f-hidden", Category: models.CategoryCompliance}},
		"risk":   {{ID: "f-risk", Category: models.CategoryExposure}},
	})
	admin := createKey(t, a, "admin", auth.ScopeAdmin)
	reader := createKey(t, a, "findings", models.PermFindingsRead)
	for caseID, reason := range map[string]string{"closed": "Replaced key vfk_caseleak and password=passleak", "hidden": "hidden rationale"} {
		laneTool(t, s, admin, "update_case", map[string]any{"case_id": caseID, "action": "resolve", "resolution_kind": "manual", "reason": reason, "expected_case_version": 1})
	}
	deadline := time.Now().UTC().Add(time.Hour)
	ra := laneTool(t, s, admin, "create_risk_acceptance", map[string]any{
		"target_type": "finding", "target_value": "f-risk", "host_id": "host-1", "owner": "team", "vex_status": "affected", "expires_at": deadline,
		"justification": "Temporary API_KEY=keyleak vfd_decoyleak vfg_grantleak", "impact_statement": "https://user:urlleak@example.org/?token=queryleak",
	})
	riskID := "ra-" + ra["id"].(string)
	read := func(key, uri string) map[string]any {
		t.Helper()
		result := evResultMap(t, evRequest(t, s, key, "resources/read", map[string]any{"uri": uri}, nil))
		if strings.Contains(readResourceText(t, result), "leak") {
			t.Fatal("lesson exposed a secret")
		}
		return readResourceContent(t, result)
	}
	head := func() int64 {
		t.Helper()
		snapshot, err := st.GetGovernanceChainSnapshot(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot.HeadSeq
	}
	before := head()
	list := asSlice(t, read(reader, lessonsURI)["lessons"])
	if len(list) != 2 {
		t.Fatalf("got %d lessons, want 2", len(list))
	}
	for _, item := range list {
		lesson := asMap(t, item)
		single := read(reader, lessonsURI+"/"+lesson["id"].(string))
		if !strings.Contains(single["rationale"].(string), secret.RedactedValue) || single["rationale"] != lesson["rationale"] {
			t.Fatal("missing redacted rationale")
		}
		switch single["id"] {
		case riskID:
			if single["kind"] != "risk_acceptance" || single["target_value"] != "f-risk" || !strings.Contains(single["impact_statement"].(string), secret.RedactedValue) {
				t.Fatal("incorrect risk projection")
			}
		case "case-closed":
			if single["kind"] != "case_closure" || single["resolution_kind"] != "manual" || single["state"] != "closed" {
				t.Fatal("incorrect closure projection")
			}
		default:
			t.Fatal("hidden or open case listed")
		}
	}
	if head() != before+3 {
		t.Fatal("missing lesson audit entries")
	}
	audit, err := logs.Query(ctx, ws, models.LogQuery{Source: "audit", Category: "mcp.resource.lessons.read", Limit: 10})
	if err != nil || len(audit.Events) != 3 {
		t.Fatalf("lesson audits=%d err=%v", len(audit.Events), err)
	}
	for _, e := range audit.Events {
		if e.Fields["resource_type"] != "mcp_resource" || !strings.HasPrefix(e.Fields["resource_id"], lessonsURI) || e.Fields["outcome"] != "success" {
			t.Fatal("missing lesson audit context")
		}
	}
	if got := read(admin, lessonsURI+"/case-hidden"); got["rationale"] != "hidden rationale" {
		t.Fatal("admin missing restricted closure")
	}
	missing := func(key, lessonID string) {
		t.Helper()
		evExpectError(t, evRequest(t, s, key, "resources/read", map[string]any{"uri": lessonsURI + "/" + lessonID}, nil), -32602, "Resource not found")
	}
	before = head()
	for _, id := range []string{"case-hidden", "case-risk", "ra-missing", "case-missing", "invalid"} {
		missing(reader, id)
	}
	if head() != before {
		t.Fatal("unsuccessful reads recorded as successes")
	}
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "other", Name: "Other"}); err != nil {
		t.Fatal(err)
	}
	_, foreign, err := a.CreateAPIKey(ctx, "other", "foreign", []string{auth.ScopeAdmin}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(asSlice(t, read(foreign, lessonsURI)["lessons"])) != 0 {
		t.Fatal("cross-workspace lessons")
	}
	missing(foreign, riskID)
	missing(foreign, "case-closed")
	laneTool(t, s, admin, "revoke_risk_acceptance", map[string]any{"acceptance_id": ra["id"], "reason": "no longer needed"})
	missing(reader, riskID)
	if len(asSlice(t, read(reader, lessonsURI)["lessons"])) != 1 {
		t.Fatal("revoked risk was listed")
	}
}

func TestDelegatedMCPLessonsDenied(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	admin := createKey(t, a, "parent", auth.ScopeAdmin)
	seedCaseResourceFixture(t, st, models.DefaultWorkspaceID, "host", "closed", "finding", models.CategoryExposure)
	laneTool(t, s, admin, "update_case", map[string]any{
		"case_id": "closed", "action": "resolve", "resolution_kind": "manual", "reason": "private rationale", "expected_case_version": 1,
	})
	scope := models.DelegationResourceScope{HostIDs: []string{"host"}, CaseIDs: []string{"closed"}}
	for _, perm := range []string{models.PermHostsRead, models.PermFindingsRead} {
		t.Run(perm, func(t *testing.T) {
			m := delegatedMCPGrant(t, a, admin, nil, []string{perm}, scope, 1)
			p, err := a.VerifyDelegatedGrantToken(t.Context(), m.Token)
			if err != nil || canReadLessonsResource(p) {
				t.Fatalf("unexpected delegated lesson access: %v", err)
			}
			uris := []string{lessonsURI, lessonsURI + "/case-closed", lessonsURI + "/case-other", lessonsURI + "/ra-other"}
			for _, uri := range uris {
				resp := evRequest(t, s, m.Token, "resources/read", map[string]any{"uri": uri}, nil)
				evExpectError(t, resp, errCodeForbidden, "")
				if bytes.Contains(resp.Body.Bytes(), []byte("private rationale")) {
					t.Fatal("delegated response included a lesson")
				}
			}
			resp := evRequest(t, s, m.Token, "resources/read", map[string]any{"uri": lessonsURI}, map[string]string{"X-Workspace-ID": "other"})
			if resp.Code != http.StatusForbidden {
				t.Fatalf("cross-workspace lesson status = %d", resp.Code)
			}
			checkMCPGrant(t, st, m, 0, len(uris)+1)
		})
	}
}

func TestLessonsResourceDiscoveryAndCaseWakeup(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()
	const ws = models.DefaultWorkspaceID
	seedCaseResourceFixture(t, st, ws, "host", "case1", "finding", models.CategoryExposure)
	w := models.Webhook{
		ID: "webhook", WorkspaceID: ws, Name: "wakeup", Enabled: true, IncludeMCPToken: true,
		MinSeverity: models.SeverityHigh, Events: []string{models.WebhookEventCaseOpened}, URL: "https://agent.example/hook",
		DelegatedByType: models.WebhookDelegatorDeclarative, DelegatedPerms: models.ReadOnlyPermissions(), UpdatedAt: time.Now().UTC(),
	}
	if err := st.UpsertWebhook(ctx, w); err != nil {
		t.Fatal(err)
	}
	hook, err := st.GetWebhook(ctx, ws, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	bound, _, err := a.MintCaseWebhookMCPToken(ctx, ws, *hook, "case1", 1, "finding", models.WebhookEventCaseOpened, "https://vulnfrog.test/mcp", 15*time.Minute)
	if err != nil || !strings.HasPrefix(bound, "vfo_") {
		t.Fatalf("mint wakeup: %v", err)
	}
	denied := createKey(t, a, "hosts", models.PermHostsRead)
	reader := createKey(t, a, "reader", auth.ScopeRead)
	for _, key := range []string{bound, denied, reader} {
		for _, method := range []string{"resources/list", "resources/templates/list"} {
			result := evResultMap(t, evRequest(t, s, key, method, nil, nil))
			raw, err := json.Marshal(result)
			if err != nil || bytes.Contains(raw, []byte(lessonsURI)) != (key == reader) {
				t.Fatalf("incorrect %s permissions", method)
			}
		}
	}
	for _, uri := range []string{lessonsURI, lessonsURI + "/ra-one", lessonsURI + "/case-case1"} {
		params := map[string]any{"uri": uri}
		evExpectError(t, evRequest(t, s, bound, "resources/read", params, nil), errCodeForbidden, caseTokenForbiddenMessage)
		evExpectError(t, evRequest(t, s, denied, "resources/read", params, nil), errCodeForbidden, "Forbidden: missing permission findings:read")
	}
	first := evResultMap(t, evRequest(t, s, reader, "resources/list", map[string]any{"limit": 5}, nil))
	if asMap(t, asSlice(t, first["resources"])[4])["uri"] != "vulnfrog://crypto/cbom" {
		t.Fatal("expected CBOM at page boundary")
	}
	last := evResultMap(t, evRequest(t, s, reader, "resources/list", map[string]any{"cursor": first["nextCursor"]}, nil))
	if items := asSlice(t, last["resources"]); len(items) != 2 || asMap(t, items[0])["uri"] != lessonsURI || asMap(t, items[1])["uri"] != "vulnfrog://cloud/posture" || last["nextCursor"] != nil {
		t.Fatal("lessons pagination boundary")
	}
	evResultMap(t, evRequest(t, s, reader, "resources/read", map[string]any{"uri": lessonsURI}, nil))
	snapshot, err := st.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || snapshot.HeadSeq != 1 {
		t.Fatalf("no durable lesson read audit without log backend: %v", err)
	}
}

type lessonRiskStore struct {
	store.Store
	risks []models.RiskAcceptance
}

func (s *lessonRiskStore) ListRiskAcceptances(context.Context, string) ([]models.RiskAcceptance, error) {
	return s.risks, nil
}

func (s *lessonRiskStore) GetRiskAcceptance(ctx context.Context, workspaceID, id string) (*models.RiskAcceptance, error) {
	for _, ra := range s.risks {
		if ra.WorkspaceID == workspaceID && ra.ID == id {
			return &ra, nil
		}
	}
	return nil, store.ErrNotFound
}

func TestLessonsResourceBoundsAndExpiry(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	reader := createKey(t, a, "reader", models.PermFindingsRead)
	fixture := &lessonRiskStore{Store: st}
	s.store = fixture
	now := time.Now().UTC()
	ra := models.RiskAcceptance{WorkspaceID: models.DefaultWorkspaceID, ID: "expired", Status: models.RiskAcceptanceStatusActive, ExpiresAt: now.Add(-time.Hour), UpdatedAt: now}
	fixture.risks = append(fixture.risks, ra)
	evExpectError(t, evRequest(t, s, reader, "resources/read", map[string]any{"uri": lessonsURI + "/ra-expired"}, nil), -32602, "Resource not found")
	ra.ExpiresAt = now.Add(time.Hour)
	ra.Justification = strings.Repeat("界", 6000)
	for i := 50; i >= 0; i-- {
		ra.ID = fmt.Sprintf("item-%02d", i)
		fixture.risks = append(fixture.risks, ra)
	}
	params := map[string]any{"uri": lessonsURI}
	rec := evRequest(t, s, reader, "resources/read", params, nil)
	if rec.Body.Len() > maxResourceResponseBytes {
		t.Fatal("resource response exceeds cap")
	}
	list := asSlice(t, readResourceContent(t, evResultMap(t, rec))["lessons"])
	if len(list) != 50 || asMap(t, list[0])["id"] != "ra-item-00" || asMap(t, list[49])["id"] != "ra-item-49" {
		t.Fatal("incorrect active lesson ordering or limit")
	}
	for i := range fixture.risks {
		fixture.risks[i].ImpactStatement = strings.Repeat("<", 1024)
		fixture.risks[i].Justification = strings.Repeat(">", 1024)
	}
	evExpectError(t, evRequest(t, s, reader, "resources/read", params, nil), errCodeLimitExceeded, "resource response exceeds 512 KiB limit; narrow scope or use REST export")
}

func TestLessonRationaleIsolatedFromWebhookPrompt(t *testing.T) {
	t.Parallel()
	const sentinel = "private-resolution-sentinel-7851"
	c := models.Case{ID: "closed", State: models.CaseStateClosed, ResolutionKind: models.CaseResolutionManual, ResolutionReason: sentinel}
	raw, err := webhooks.BuildPayload(webhooks.PayloadInput{
		EventType: models.WebhookEventCaseResolved, Case: &c, IncludeMCPToken: true, Format: models.WebhookFormatNative,
		SentAt: time.Unix(1700000000, 0).UTC(), MCPResourceURL: "https://hub.test/mcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload webhooks.NativePayload
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Prompt == "" || strings.Contains(payload.Prompt, sentinel) || bytes.Contains(raw, []byte(sentinel)) {
		t.Fatal("webhook prompt missing or resolution leaked")
	}
}

func TestLessonsMixedCategoryProjectedSeverity(t *testing.T) {
	t.Parallel()
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()
	ws := models.DefaultWorkspaceID
	seedCasesWithFindings(t, st, ws, "host-mix", []string{"case-mix"}, map[string][]models.Finding{
		"case-mix": {
			{ID: "fnd-exp", Category: models.CategoryExposure, Severity: models.SeverityHigh},
			{ID: "fnd-comp", Category: models.CategoryCompliance, Severity: models.SeverityCritical},
		},
	})
	if _, err := st.ResolveCaseManual(ctx, store.CaseLifecycleTransitionParams{
		WorkspaceID: ws, CaseID: "case-mix", ExpectedCaseVersion: 1,
		Actor: "ops", Reason: "mitigated exposure", ResolutionKind: models.CaseResolutionManual,
		NowMs: time.Now().UTC().UnixMilli(),
	}); err != nil {
		t.Fatalf("resolve mixed case: %v", err)
	}
	reader := createKey(t, a, "findings-only", models.PermFindingsRead)
	item := readResourceContent(t, evResultMap(t, evRequest(t, s, reader, "resources/read", map[string]any{"uri": lessonsURI + "/case-case-mix"}, nil)))
	if item["severity"] != string(models.SeverityHigh) {
		t.Fatalf("mixed-category lesson item severity = %v, want projected high", item["severity"])
	}
	list := asSlice(t, readResourceContent(t, evResultMap(t, evRequest(t, s, reader, "resources/read", map[string]any{"uri": lessonsURI}, nil)))["lessons"])
	if len(list) != 1 || asMap(t, list[0])["severity"] != string(models.SeverityHigh) {
		t.Fatalf("mixed-category lesson list = %+v, want projected high", list)
	}
}
