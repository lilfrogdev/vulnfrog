package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

func TestWebhooksCLICRUDTestAndDeliveries(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)

	var hits atomic.Int32
	var mu sync.Mutex
	var gotEvent string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			http.Error(w, "empty body", http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotEvent = r.Header.Get("X-Vulnfrog-Event")
		mu.Unlock()
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)

	code, out, errOut := h.run("webhooks", "add", "--name", "Ops Hook", "--url", receiver.URL+"/hook",
		"--secret", "signing-secret-0123456789", "--header", "X-Team=secops",
		"--min-severity", "high", "--events", "case.opened,finding.critical",
		"--cooldown", "15", "--max-per-hour", "25", "--repeat-mode", "once",
		"--format", "compact", "--json")
	if code != 0 {
		t.Fatalf("webhooks add exit=%d stderr=%s", code, errOut)
	}
	if strings.Contains(out, "signing-secret-0123456789") {
		t.Fatalf("webhooks add leaked secret: %s", out)
	}
	var addResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("decode webhooks add JSON: %v\n%s", err, out)
	}
	wh := addResp.Webhook
	if !strings.HasPrefix(wh.ID, "whk_") || wh.Name != "Ops Hook" || !wh.Enabled ||
		wh.PayloadFormat != models.WebhookFormatCompact || wh.MinSeverity != models.SeverityHigh ||
		wh.CooldownMinutes != 15 || wh.MaxPerHour != 25 || wh.RepeatMode != models.WebhookRepeatOnce ||
		!wh.SigningSecretConfigured || wh.Headers["X-Team"] != "secops" {
		t.Fatalf("created webhook = %+v", wh)
	}
	if len(wh.Events) != 2 || wh.Events[0] != models.WebhookEventCaseOpened || wh.Events[1] != models.WebhookEventFindingCritical {
		t.Fatalf("created webhook events = %+v", wh.Events)
	}

	code, out, errOut = h.run("webhooks", "list")
	if code != 0 {
		t.Fatalf("webhooks list exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"ID", "NAME", "Ops Hook", wh.ID, "compact", "once"} {
		requireContains(t, out, want)
	}
	code, out, errOut = h.run("webhooks", "list", "--json")
	if code != 0 {
		t.Fatalf("webhooks list --json exit=%d stderr=%s", code, errOut)
	}
	var listResp struct {
		Webhooks []models.Webhook `json:"webhooks"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Webhooks) != 1 || listResp.Webhooks[0].ID != wh.ID {
		t.Fatalf("webhooks list JSON = %s err=%v", out, err)
	}

	code, out, errOut = h.run("webhooks", "get", wh.ID, "--json")
	if code != 0 {
		t.Fatalf("webhooks get exit=%d stderr=%s", code, errOut)
	}
	var getResp struct {
		Webhook models.Webhook `json:"webhook"`
	}
	if err := json.Unmarshal([]byte(out), &getResp); err != nil || getResp.Webhook.ID != wh.ID || getResp.Webhook.Name != "Ops Hook" {
		t.Fatalf("webhooks get JSON = %s err=%v", out, err)
	}
	code, out, errOut = h.run("webhooks", "get", wh.ID)
	if code != 0 || !strings.Contains(out, "Ops Hook") || !strings.Contains(out, "Min severity: high") {
		t.Fatalf("webhooks get exit=%d out=%s stderr=%s", code, out, errOut)
	}

	code, out, errOut = h.run("webhooks", "test", wh.ID, "--json")
	if code != 0 {
		t.Fatalf("webhooks test exit=%d stderr=%s out=%s", code, errOut, out)
	}
	var testResp WebhookTestResponse
	if err := json.Unmarshal([]byte(out), &testResp); err != nil {
		t.Fatalf("decode webhooks test JSON: %v\n%s", err, out)
	}
	if !testResp.OK || testResp.Delivery == nil || testResp.Delivery.Status != models.WebhookDeliveryStatusSent || testResp.Delivery.HTTPStatus != http.StatusOK {
		t.Fatalf("webhooks test response = %+v delivery=%+v", testResp, testResp.Delivery)
	}
	if hits.Load() != 1 {
		t.Fatalf("receiver hits = %d, want 1", hits.Load())
	}
	mu.Lock()
	event := gotEvent
	mu.Unlock()
	if event != models.WebhookEventTest {
		t.Fatalf("test delivery event header = %q, want %q", event, models.WebhookEventTest)
	}
	code, out, errOut = h.run("webhooks", "test", wh.ID)
	if code != 0 || !strings.Contains(out, "test succeeded") {
		t.Fatalf("webhooks test text exit=%d out=%s stderr=%s", code, out, errOut)
	}

	code, out, errOut = h.run("webhooks", "deliveries", wh.ID, "--limit", "10", "--json")
	if code != 0 {
		t.Fatalf("webhooks deliveries per-id exit=%d stderr=%s", code, errOut)
	}
	var delivResp struct {
		Deliveries []models.WebhookDelivery `json:"deliveries"`
	}
	if err := json.Unmarshal([]byte(out), &delivResp); err != nil || len(delivResp.Deliveries) != 2 || delivResp.Deliveries[0].WebhookID != wh.ID {
		t.Fatalf("webhooks deliveries JSON = %s err=%v", out, err)
	}
	code, out, errOut = h.run("webhooks", "deliveries", "--limit", "10")
	if code != 0 {
		t.Fatalf("webhooks deliveries exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"WEBHOOK", "Ops Hook", "webhook.test", "sent"} {
		requireContains(t, out, want)
	}
	code, out, errOut = h.run("webhooks", "deliveries", "--json")
	if code != 0 {
		t.Fatalf("webhooks deliveries workspace exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &delivResp); err != nil || len(delivResp.Deliveries) != 2 {
		t.Fatalf("webhooks deliveries workspace JSON = %s err=%v", out, err)
	}

	code, out, errOut = h.run("webhooks", "update", wh.ID,
		"--name", "Renamed Hook", "--format", "ocsf", "--enabled=false", "--include-mcp-token=false", "--json")
	if code != 0 {
		t.Fatalf("webhooks update exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("decode webhooks update JSON: %v\n%s", err, out)
	}
	updated := addResp.Webhook
	if updated.Name != "Renamed Hook" || updated.PayloadFormat != models.WebhookFormatOCSF || updated.Enabled ||
		updated.MinSeverity != models.SeverityHigh || updated.CooldownMinutes != 15 || updated.MaxPerHour != 25 ||
		updated.RepeatMode != models.WebhookRepeatOnce || !updated.SigningSecretConfigured || updated.Headers["X-Team"] != "secops" {
		t.Fatalf("updated webhook = %+v", updated)
	}

	code, out, errOut = h.run("webhooks", "update", wh.ID, "--enabled=true", "--json")
	if code != 0 || json.Unmarshal([]byte(out), &addResp) != nil || !addResp.Webhook.Enabled {
		t.Fatalf("webhooks re-enable exit=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = h.run("webhooks", "update", wh.ID, "--disabled", "--json")
	if code != 0 || json.Unmarshal([]byte(out), &addResp) != nil || addResp.Webhook.Enabled {
		t.Fatalf("webhooks update --disabled exit=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, _, errOut = h.run("webhooks", "update", wh.ID, "--enabled=true", "--disabled"); code == 0 || !strings.Contains(errOut, "mutually exclusive") {
		t.Fatalf("expected conflict for --enabled + --disabled, got code=%d stderr=%s", code, errOut)
	}

	code, out, errOut = h.run("webhooks", "delete", wh.ID, "--json")
	if code != 0 {
		t.Fatalf("webhooks delete exit=%d stderr=%s", code, errOut)
	}
	var deleteResp map[string]any
	if err := json.Unmarshal([]byte(out), &deleteResp); err != nil || deleteResp["deleted"] != wh.ID || deleteResp["ok"] != true {
		t.Fatalf("webhooks delete JSON = %s err=%v", out, err)
	}
	code, out, errOut = h.run("webhooks", "list", "--json")
	if code != 0 {
		t.Fatalf("webhooks list after delete exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Webhooks) != 0 {
		t.Fatalf("webhooks after delete = %s err=%v", out, err)
	}
}

func TestEventsCLICursorFiltersAndOCSF(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	host := models.Host{
		ID: "hst_events_cli", WorkspaceID: ws, Hostname: "events-cli", OS: "linux", AgentTokenHash: "hash_events_cli",
	}
	if err := h.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	findings := []models.Finding{
		{
			ID: "fnd_ev_rt", WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
			Fingerprint: "fp_ev_rt", RuleID: "runtime-shell", Category: models.CategoryRuntime,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "Reverse shell",
			FirstSeenAt: now, LastSeenAt: now,
		},
		{
			ID: "fnd_ev_fim", WorkspaceID: ws, HostID: host.ID, Hostname: host.Hostname,
			Fingerprint: "fp_ev_fim", RuleID: "fim-critical-file-changed", Category: models.CategoryFIM,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "FIM change",
			FirstSeenAt: now, LastSeenAt: now,
		},
	}
	if _, err := h.store.UpsertFindings(ctx, ws, host.ID, findings, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}

	code, out, errOut := h.run("events", "--limit", "1", "--json")
	if code != 0 {
		t.Fatalf("events page1 exit=%d stderr=%s", code, errOut)
	}
	var page1 EventsResponse
	if err := json.Unmarshal([]byte(out), &page1); err != nil {
		t.Fatalf("decode events page1: %v\n%s", err, out)
	}
	if page1.Format != "native" || len(page1.Events) != 1 || !page1.HasMore || page1.NextAfterID == "" {
		t.Fatalf("events page1 = %+v", page1)
	}
	code, out, errOut = h.run("events", "--after-id", page1.NextAfterID, "--limit", "10", "--json")
	if code != 0 {
		t.Fatalf("events page2 exit=%d stderr=%s", code, errOut)
	}
	var page2 EventsResponse
	if err := json.Unmarshal([]byte(out), &page2); err != nil {
		t.Fatalf("decode events page2: %v\n%s", err, out)
	}
	if page2.Format != "native" || len(page2.Events) != 1 || page2.HasMore {
		t.Fatalf("events page2 = %+v", page2)
	}

	code, out, errOut = h.run("events", "--kind", "runtime.detected", "--min-severity", "critical", "--host", host.ID, "--json")
	if code != 0 {
		t.Fatalf("events filter exit=%d stderr=%s", code, errOut)
	}
	var filtered EventsResponse
	if err := json.Unmarshal([]byte(out), &filtered); err != nil {
		t.Fatalf("decode filtered events: %v\n%s", err, out)
	}
	if len(filtered.Events) != 1 {
		t.Fatalf("filtered events = %+v", filtered)
	}
	var ev nativeEventRow
	if err := json.Unmarshal(filtered.Events[0], &ev); err != nil {
		t.Fatalf("decode native event: %v", err)
	}
	if ev.Kind != store.SignalKindRuntimeDetected || ev.HostID != host.ID || ev.Severity != string(models.SeverityCritical) {
		t.Fatalf("filtered event = %+v", ev)
	}

	code, out, errOut = h.run("events", "--format", "ocsf", "--json")
	if code != 0 {
		t.Fatalf("events ocsf exit=%d stderr=%s", code, errOut)
	}
	var ocsfPage EventsResponse
	if err := json.Unmarshal([]byte(out), &ocsfPage); err != nil {
		t.Fatalf("decode ocsf events: %v\n%s", err, out)
	}
	if ocsfPage.Format != "ocsf" || len(ocsfPage.Events) != 2 {
		t.Fatalf("ocsf events page = %+v", ocsfPage)
	}
	for i, raw := range ocsfPage.Events {
		var ev ocsf.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("decode ocsf event %d: %v", i, err)
		}
		if err := ocsf.ValidateEvent(ev); err != nil {
			t.Fatalf("invalid ocsf event %d: %v", i, err)
		}
		if ev.ClassUID == 0 || ev.Metadata.Version != ocsf.OCSFVersion {
			t.Fatalf("ocsf event %d = %+v", i, ev)
		}
	}
	code, out, errOut = h.run("events", "--limit", "1")
	if code != 0 || !strings.Contains(out, "KIND") || !strings.Contains(out, "Next after_id:") {
		t.Fatalf("events text exit=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = h.run("events", "--format", "ocsf", "--limit", "1")
	if code != 0 || !strings.Contains(out, "CLASS") || !strings.Contains(out, "TIME") {
		t.Fatalf("events ocsf text exit=%d out=%s stderr=%s", code, out, errOut)
	}
	code, _, errOut = h.run("events", "--after-id", "evt_missing")
	if code != 1 || !strings.Contains(errOut, "invalid after_id") {
		t.Fatalf("invalid after-id exit=%d stderr=%s", code, errOut)
	}
}

func seedCLICaseForLinks(t *testing.T, h *policyE2EHarness, workspaceID string) string {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	host := models.Host{
		ID: "hst_cli_links_" + workspaceID, WorkspaceID: workspaceID, Hostname: "links-host",
		OS: "linux", AgentTokenHash: "hcli_links_" + workspaceID,
	}
	if err := h.store.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	finding := models.Finding{
		ID: "fnd_cli_links_" + workspaceID, WorkspaceID: workspaceID, HostID: host.ID, Hostname: host.Hostname,
		Fingerprint: "fp_cli_links_" + workspaceID, RuleID: "cve-pkg", Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "OpenSSL vulnerability",
		FirstSeenAt: now, LastSeenAt: now,
	}
	if _, err := h.store.UpsertFindings(ctx, workspaceID, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	hstate, err := h.store.GetHostCaseState(ctx, workspaceID, host.ID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	key := make([]byte, 32)
	key[0] = 0x22
	caseID := "cas_cli_links_" + workspaceID
	c := models.Case{
		WorkspaceID: workspaceID, ID: caseID, HostID: host.ID, Hostname: host.Hostname, CaseKey: key, Episode: 1,
		Kind: models.CaseKindPackage, Target: models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		TargetJSON: `{"kind":"package","package_name":"openssl"}`, State: models.CaseStateOpen,
		Severity: models.SeverityHigh, Version: 0, MemberHash: key,
		CreatedMs: now.UnixMilli(), UpdatedMs: now.UnixMilli(), LastSeenMs: now.UnixMilli(),
	}
	cf := models.CaseFinding{
		WorkspaceID: workspaceID, CaseID: caseID, FindingID: finding.ID, Fingerprint: finding.Fingerprint,
		RuleID: finding.RuleID, Category: finding.Category, TargetHash: key,
		FirstSeenMs: now.UnixMilli(), LastSeenMs: now.UnixMilli(), Active: true,
	}
	if err := h.store.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID: workspaceID, HostID: host.ID,
		ExpectedHostRevision: hstate.Revision, ExpectedCaseGeneration: hstate.CaseGeneration,
		NowMs: now.UnixMilli(), UpsertCases: []models.Case{c},
		CaseFindings: map[string][]models.CaseFinding{caseID: {cf}},
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
	return caseID
}

func TestCaseLinksCLICRUD(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	caseID := seedCLICaseForLinks(t, h, models.DefaultWorkspaceID)

	code, out, errOut := h.run("cases", "links", "list", caseID, "--json")
	if code != 0 {
		t.Fatalf("cases links list exit=%d stderr=%s", code, errOut)
	}
	var listResp struct {
		Links []models.CaseExternalLink `json:"links"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Links) != 0 {
		t.Fatalf("initial links = %s err=%v", out, err)
	}

	code, out, errOut = h.run("cases", "links", "add", caseID,
		"--provider", "jira", "--external-id", "SEC-42",
		"--url", "https://jira.example.com/browse/SEC-42",
		"--title", "SEC-42", "--status", "open", "--json")
	if code != 0 {
		t.Fatalf("cases links add exit=%d stderr=%s", code, errOut)
	}
	var addResp struct {
		Link models.CaseExternalLink `json:"link"`
	}
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("decode link add: %v\n%s", err, out)
	}
	link := addResp.Link
	if !strings.HasPrefix(link.ID, "clk_") || link.CaseID != caseID || link.Provider != "jira" ||
		link.ExternalID != "SEC-42" || link.ExternalURL != "https://jira.example.com/browse/SEC-42" ||
		link.Title != "SEC-42" || link.Status != "open" {
		t.Fatalf("created link = %+v", link)
	}

	code, out, errOut = h.run("cases", "links", "list", caseID)
	if code != 0 {
		t.Fatalf("cases links list text exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{link.ID, "jira", "SEC-42", "https://jira.example.com/browse/SEC-42", "open"} {
		requireContains(t, out, want)
	}
	code, out, errOut = h.run("cases", "links", "list", caseID, "--json")
	if code != 0 {
		t.Fatalf("cases links list JSON exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Links) != 1 || listResp.Links[0].ID != link.ID {
		t.Fatalf("cases links list = %s err=%v", out, err)
	}

	code, out, errOut = h.run("cases", "links", "delete", caseID, link.ID, "--json")
	if code != 0 {
		t.Fatalf("cases links delete exit=%d stderr=%s", code, errOut)
	}
	var delResp map[string]any
	if err := json.Unmarshal([]byte(out), &delResp); err != nil || delResp["deleted"] != true || delResp["id"] != link.ID {
		t.Fatalf("cases links delete = %s err=%v", out, err)
	}
	code, out, errOut = h.run("cases", "links", "list", caseID, "--json")
	if code != 0 {
		t.Fatalf("cases links list after delete exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil || len(listResp.Links) != 0 {
		t.Fatalf("links after delete = %s err=%v", out, err)
	}
}

func TestWebhooksCLIGeneratedSecretAndBearerToken(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	received := make(chan http.Header, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(receiver.Close)
	const token, replacement, supplied = "cli-token-1234", "new-cli-token-5678", "supplied-signing-secret-0011"
	run := func(args ...string) string {
		t.Helper()
		code, out, stderr := h.run(append([]string{"webhooks"}, args...)...)
		if code != 0 || stderr != "" {
			t.Fatalf("webhooks %s exited with %d or wrote to stderr", args[0], code)
		}
		if strings.Contains(out, token) || strings.Contains(out, replacement) || strings.Contains(out, supplied) {
			t.Fatal("CLI printed a supplied credential")
		}
		return out
	}
	jsonResult := func(out string) WebhookMutationResult {
		t.Helper()
		var res WebhookMutationResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		if len(res.GeneratedSigningSecret) != 64 || strings.Count(out, res.GeneratedSigningSecret) != 1 ||
			strings.Count(out, "generated_signing_secret") != 1 || !res.Webhook.SigningSecretConfigured {
			t.Fatal("expected the generated signing secret once in JSON")
		}
		return res
	}
	created := jsonResult(run("add", "--name", "agent", "--url", receiver.URL, "--generate-secret",
		"--bearer-token", token, "--header", "X-Team=ops", "--json"))
	id := created.Webhook.ID
	checkDelivery := func(want string) {
		t.Helper()
		run("test", id)
		headers := <-received
		if headers.Get("Authorization") != want || headers.Get("X-Team") != "ops" {
			t.Fatal("unexpected CLI-configured delivery headers")
		}
	}
	checkDelivery("Bearer " + token)
	rotated := jsonResult(run("update", id, "--generate-secret", "--bearer-token", "bEaReR\t "+replacement, "--json"))
	if created.GeneratedSigningSecret == rotated.GeneratedSigningSecret || rotated.Webhook.Headers["Authorization"] != "****5678" {
		t.Fatal("rotation did not replace the signing secret or mask Authorization")
	}
	checkDelivery("Bearer " + replacement)
	out := run("update", id, "--bearer-token=", "--secret", supplied, "--json")
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &fields); err != nil || len(fields) != 1 || fields["webhook"] == nil {
		t.Fatal("expected only the webhook in ordinary mutation JSON")
	}
	checkDelivery("")
	textSecret := func(out string) string {
		t.Helper()
		const label = "Signing secret (shown once): "
		_, after, ok := strings.Cut(out, label)
		key, _, _ := strings.Cut(after, "\n")
		if !ok || len(key) != 64 || strings.Count(out, label) != 1 || strings.Count(out, key) != 1 {
			t.Fatal("expected one generated signing secret in text output")
		}
		return key
	}
	first := textSecret(run("add", "--name", "text", "--url", receiver.URL, "--bearer-token", token, "--generate-secret"))
	second := textSecret(run("update", id, "--generate-secret"))
	if first == second {
		t.Fatal("text mode reused a generated signing secret")
	}
	for _, out := range []string{run("get", id, "--json"), run("list", "--json"), run("update", id, "--secret", supplied, "--bearer-token", token)} {
		for _, hidden := range []string{first, second, created.GeneratedSigningSecret, rotated.GeneratedSigningSecret, "generated_signing_secret", "shown once"} {
			if strings.Contains(out, hidden) {
				t.Fatal("ordinary CLI output exposed a generated signing secret")
			}
		}
	}
}

func TestWebhooksCLIRejectsInvalidCredentials(t *testing.T) {
	t.Parallel()
	h := newConfigE2EHarness(t)
	const private = "private-cli-credential"
	for _, command := range [][]string{
		{"webhooks", "add", "--name", "invalid", "--url", "https://hooks.example.com/"},
		{"webhooks", "update", "whk_missing"},
	} {
		for i, flags := range [][]string{
			{"--secret", private, "--generate-secret"},
			{"--generate-secret", "--secret="},
			{"--bearer-token", private, "--header", "authorization=value"},
			{"--bearer-token=", "--headers", " AuThOrIzAtIoN =" + private},
			{"--bearer-token", private + "\n"},
			{"--bearer-token", private + " other"},
			{"--bearer-token", "Bearer ****1234"},
			{"--bearer-token", "********"},
		} {
			code, out, stderr := h.run(append(command, flags...)...)
			if code != 2 || out != "" || stderr == "" || strings.Contains(stderr, private) || strings.Contains(stderr, "****") {
				t.Errorf("webhooks %s did not safely reject case %d, exit %d", command[1], i, code)
			}
		}
	}
}
