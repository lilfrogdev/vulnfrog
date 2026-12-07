package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type fakeStore struct {
	store.Store
	channels []models.AlertChannel
	events   []models.AlertEvent
	lastSent map[string]time.Time
}

func newFakeStore(channels ...models.AlertChannel) *fakeStore {
	return &fakeStore{channels: channels, lastSent: map[string]time.Time{}}
}

func (f *fakeStore) ListAlertChannels(ctx context.Context, workspaceID string) ([]models.AlertChannel, error) {
	return f.channels, nil
}

func (f *fakeStore) CreateAlertEvent(ctx context.Context, ev models.AlertEvent) error {
	f.events = append(f.events, ev)
	if ev.Status == "sent" {
		f.lastSent[ev.ChannelID+"|"+ev.Fingerprint] = ev.SentAt
	}
	return nil
}

func (f *fakeStore) GetLastAlertSentAt(ctx context.Context, workspaceID, channelID, fingerprint string) (*time.Time, error) {
	at, ok := f.lastSent[channelID+"|"+fingerprint]
	if !ok {
		return nil, nil
	}
	return &at, nil
}

type recordedRequest struct {
	path   string
	header http.Header
	body   []byte
}

func newRecorder(t *testing.T) (*httptest.Server, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []recordedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{path: r.URL.Path, header: r.Header.Clone(), body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func testHost() models.Host {
	return models.Host{ID: "host_1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "web-01"}
}

func testFinding(severity models.Severity) models.Finding {
	return models.Finding{
		ID:          "finding_1",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      "host_1",
		Fingerprint: "fp-1",
		Category:    models.CategoryExposure,
		Severity:    severity,
		Status:      models.FindingStatusOpen,
		Title:       "Port 22 exposed",
		Description: "SSH is reachable from the internet.",
		Remediation: "Restrict SSH with a firewall.",
	}
}

func testPolicy() models.Policy {
	return models.Policy{
		WorkspaceID:          models.DefaultWorkspaceID,
		MinAlertSeverity:     models.SeverityLow,
		AlertCooldownMinutes: 0,
	}
}

func webhookChannel(id string, srv *httptest.Server, min models.Severity) models.AlertChannel {
	return models.AlertChannel{
		ID:          id,
		WorkspaceID: models.DefaultWorkspaceID,
		Name:        id,
		Type:        models.AlertChannelWebhook,
		Enabled:     true,
		MinSeverity: min,
		Config:      map[string]string{"url": srv.URL},
	}
}

func requireEqual[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func requireContains(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("expected %q to contain %q", got, want)
	}
}

func TestDiscordNotifier(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_discord", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityCritical)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	var got struct {
		Embeds []struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			URL         string `json:"url"`
			Color       int    `json:"color"`
			Timestamp   string `json:"timestamp"`
			Fields      []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"fields"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode discord payload: %v", err)
	}
	requireEqual(t, len(got.Embeds), 1)
	requireEqual(t, got.Embeds[0].Title, "Port 22 exposed")
	requireEqual(t, got.Embeds[0].Description, "SSH is reachable from the internet.")
	requireEqual(t, got.Embeds[0].URL, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.Embeds[0].Color, 0xE01E37)
	if got.Embeds[0].Timestamp == "" {
		t.Fatal("expected a timestamp")
	}
	fields := map[string]string{}
	for _, f := range got.Embeds[0].Fields {
		fields[f.Name] = f.Value
	}
	requireEqual(t, fields["Host"], "web-01")
	requireEqual(t, fields["Severity"], "CRITICAL")
	requireEqual(t, fields["Category"], "exposure")
	requireEqual(t, fields["Remediation"], "Restrict SSH with a firewall.")
}

func TestSlackNotifier(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	type slackText struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	var got struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type     string      `json:"type"`
			Text     *slackText  `json:"text"`
			Elements []slackText `json:"elements"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	requireContains(t, got.Text, "Port 22 exposed")
	if len(got.Blocks) < 3 {
		t.Fatalf("expected header, section and context blocks, got %d", len(got.Blocks))
	}
	requireEqual(t, got.Blocks[0].Type, "header")
	requireEqual(t, got.Blocks[0].Text.Text, "Port 22 exposed")
	requireEqual(t, got.Blocks[1].Type, "section")
	requireEqual(t, got.Blocks[1].Text.Text, "SSH is reachable from the internet.")
	requireEqual(t, got.Blocks[2].Type, "context")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Severity:* HIGH")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Host:* web-01")
}

func TestSlackNotifierEscapesMrkdwn(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Title = "SSH <b>open</b> & exposed"
	finding.Description = "a < b & c > d"
	finding.Remediation = "run <cmd> & verify"
	finding.Hostname = "web<01>&"
	finding.ToxicFactors = []string{"priv&leged", "root<user>"}

	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	reqs := requests()
	requireEqual(t, len(reqs), 1)

	type slackText struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	var got struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type     string      `json:"type"`
			Text     *slackText  `json:"text"`
			Elements []slackText `json:"elements"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	if strings.Contains(got.Text, "<b>") || strings.Contains(got.Text, "& exposed") {
		t.Fatalf("slack text is not escaped: %q", got.Text)
	}
	requireContains(t, got.Text, "&lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireEqual(t, got.Blocks[0].Text.Text, "SSH &lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireEqual(t, got.Blocks[1].Text.Text, "a &lt; b &amp; c &gt; d")
	requireContains(t, got.Blocks[2].Elements[0].Text, "*Host:* web&lt;01&gt;&amp;")
	requireContains(t, got.Blocks[3].Text.Text, "run &lt;cmd&gt; &amp; verify")
	requireContains(t, got.Blocks[4].Elements[0].Text, "priv&amp;leged, root&lt;user&gt;")
}

func TestSlackNotifierTruncatesLongDescription(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_slack", Name: "Slack", Type: models.AlertChannelSlack, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Description = strings.Repeat("é", 5000)

	r := NewRouter(newFakeStore(ch), nil)
	if events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), ""); len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got struct {
		Blocks []struct {
			Text *struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode slack payload: %v", err)
	}
	if len(got.Blocks) < 2 || got.Blocks[1].Text == nil {
		t.Fatal("missing slack description block")
	}
	if runes := []rune(got.Blocks[1].Text.Text); len(runes) > 2800 {
		t.Fatalf("slack section length = %d, want <= 2800", len(runes))
	}
}

func TestDiscordNotifierTruncatesLongDescription(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_discord", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
		Config: map[string]string{"webhook_url": srv.URL},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Description = strings.Repeat("é", 5000)

	r := NewRouter(newFakeStore(ch), nil)
	if events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), ""); len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got struct {
		Embeds []struct {
			Description string `json:"description"`
		} `json:"embeds"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode discord payload: %v", err)
	}
	if len(got.Embeds) != 1 {
		t.Fatalf("embeds = %d, want 1", len(got.Embeds))
	}
	if runes := []rune(got.Embeds[0].Description); len(runes) > 3800 {
		t.Fatalf("discord description length = %d, want <= 3800", len(runes))
	}
}

func TestTelegramNotifier(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_telegram", Name: "Telegram", Type: models.AlertChannelTelegram, Enabled: true,
		Config: map[string]string{"bot_token": "TOKEN", "chat_id": "-100", "api_base": srv.URL},
	}
	finding := testFinding(models.SeverityMedium)
	finding.Title = "SSH <b>open</b> & exposed"
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].path, "/botTOKEN/sendMessage")

	var got struct {
		ChatID    string `json:"chat_id"`
		Text      string `json:"text"`
		ParseMode string `json:"parse_mode"`
	}
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode telegram payload: %v", err)
	}
	requireEqual(t, got.ChatID, "-100")
	requireEqual(t, got.ParseMode, "HTML")
	requireContains(t, got.Text, "&lt;b&gt;open&lt;/b&gt; &amp; exposed")
	requireContains(t, got.Text, "<b>Severity:</b> MEDIUM")
	requireContains(t, got.Text, "<b>Host:</b> web-01")
}

func TestWebhookNotifier(t *testing.T) {
	srv, requests := newRecorder(t)
	secret := "s3cr3t"
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": secret, "auth_header": "Bearer token-123"},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].header.Get("Authorization"), "Bearer token-123")

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(reqs[0].body)
	requireEqual(t, reqs[0].header.Get("X-Vulnfrog-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)))

	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	requireEqual(t, got.Fingerprint, "fp-1")
	requireEqual(t, got.Title, "Port 22 exposed")
	requireEqual(t, got.Hostname, "web-01")
	requireEqual(t, got.Severity, models.SeverityHigh)
	requireEqual(t, got.Category, models.CategoryExposure)
	requireEqual(t, got.URL, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.SentAt.IsZero(), false)
}

func TestSeverityFiltering(t *testing.T) {
	srv, requests := newRecorder(t)
	policy := testPolicy()
	policy.MinAlertSeverity = models.SeverityHigh
	channels := []models.AlertChannel{
		webhookChannel("ch_policy", srv, ""),
		webhookChannel("ch_critical", srv, models.SeverityCritical),
	}
	findings := []models.Finding{
		testFinding(models.SeverityCritical),
		testFinding(models.SeverityHigh),
		testFinding(models.SeverityMedium),
	}
	r := NewRouter(newFakeStore(channels...), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")

	requireEqual(t, len(events), 3)
	requireEqual(t, len(requests()), 3)
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.ChannelID+"|"+string(ev.Severity)]++
	}
	requireEqual(t, counts["ch_policy|critical"], 1)
	requireEqual(t, counts["ch_policy|high"], 1)
	requireEqual(t, counts["ch_critical|critical"], 1)
	requireEqual(t, counts["ch_critical|high"], 0)
}

func TestSuppressedFindingsExcluded(t *testing.T) {
	srv, requests := newRecorder(t)
	open := testFinding(models.SeverityHigh)
	suppressed := testFinding(models.SeverityCritical)
	suppressed.Fingerprint = "fp-suppressed"
	suppressed.Status = models.FindingStatusSuppressed
	resolved := testFinding(models.SeverityCritical)
	resolved.Fingerprint = "fp-resolved"
	resolved.Status = models.FindingStatusResolved

	r := NewRouter(newFakeStore(webhookChannel("ch_webhook", srv, "")), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{open, suppressed, resolved}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Fingerprint, open.Fingerprint)
	requireEqual(t, len(requests()), 1)
}

func TestCooldownDeduplication(t *testing.T) {
	srv, requests := newRecorder(t)
	fixed := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	policy := testPolicy()
	policy.AlertCooldownMinutes = 60
	st := newFakeStore(webhookChannel("ch_webhook", srv, ""))
	r := NewRouter(st, nil)
	r.now = func() time.Time { return fixed }
	findings := []models.Finding{testFinding(models.SeverityHigh)}

	first := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(first), 1)
	requireEqual(t, len(requests()), 1)

	second := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(second), 0)
	requireEqual(t, len(requests()), 1)
	requireEqual(t, len(st.events), 1)

	r.now = func() time.Time { return fixed.Add(61 * time.Minute) }
	third := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), findings, policy, "")
	requireEqual(t, len(third), 1)
	requireEqual(t, len(requests()), 2)
	requireEqual(t, len(st.events), 2)
}

func TestDispatchHostOffline(t *testing.T) {
	srv, requests := newRecorder(t)
	r := NewRouter(newFakeStore(webhookChannel("ch_webhook", srv, "")), nil)
	events := r.DispatchHostOffline(context.Background(), models.DefaultWorkspaceID, testHost(), testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, events[0].Fingerprint, "host-offline:host_1")
	requireEqual(t, events[0].Severity, models.SeverityHigh)
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	var got AlertPayload
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	requireEqual(t, got.Fingerprint, "host-offline:host_1")
	requireEqual(t, got.Severity, models.SeverityHigh)
	requireEqual(t, got.URL, "https://vulnfrog.example/hosts/host_1")
}

func TestTestChannel(t *testing.T) {
	t.Run("sends and records", func(t *testing.T) {
		srv, requests := newRecorder(t)
		st := newFakeStore()
		r := NewRouter(st, nil)
		ch := webhookChannel("ch_webhook", srv, models.SeverityCritical)
		if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, ch, "https://vulnfrog.example"); err != nil {
			t.Fatalf("TestChannel: %v", err)
		}
		reqs := requests()
		requireEqual(t, len(reqs), 1)
		var got AlertPayload
		if err := json.Unmarshal(reqs[0].body, &got); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		requireEqual(t, got.Fingerprint, "test:ch_webhook")
		requireContains(t, got.Title, "test notification")
		requireEqual(t, len(st.events), 1)
		requireEqual(t, st.events[0].Fingerprint, "test:ch_webhook")
		requireEqual(t, st.events[0].Status, "sent")
	})

	t.Run("records failure", func(t *testing.T) {
		st := newFakeStore()
		r := NewRouter(st, nil)
		ch := models.AlertChannel{ID: "ch_email", Name: "Email", Type: models.AlertChannelEmail, Enabled: true}
		if err := r.TestChannel(context.Background(), models.DefaultWorkspaceID, ch, ""); err == nil {
			t.Fatal("expected missing config error")
		}
		requireEqual(t, len(st.events), 1)
		requireEqual(t, st.events[0].Fingerprint, "test:ch_email")
		requireEqual(t, st.events[0].Status, "failed")
		requireContains(t, st.events[0].Error, "smtp_host")
	})
}

func TestEmailNotifier(t *testing.T) {
	var gotHost, gotPort, gotUser, gotPass, gotFrom string
	var gotTo []string
	var gotMsg []byte
	ch := models.AlertChannel{
		ID: "ch_email", Name: "Email", Type: models.AlertChannelEmail, Enabled: true,
		Config: map[string]string{
			"smtp_host": "smtp.example.com",
			"username":  "alerts",
			"password":  "hunter2",
			"from":      "alerts@example.com",
			"to":        "a@example.com, b@example.com",
		},
	}
	r := NewRouter(newFakeStore(ch), nil)
	r.smtpSend = func(host, port, username, password, from string, to []string, msg []byte) error {
		gotHost, gotPort, gotUser, gotPass, gotFrom = host, port, username, password, from
		gotTo = to
		gotMsg = msg
		return nil
	}
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, gotHost, "smtp.example.com")
	requireEqual(t, gotPort, "587")
	requireEqual(t, gotUser, "alerts")
	requireEqual(t, gotPass, "hunter2")
	requireEqual(t, gotFrom, "alerts@example.com")
	requireEqual(t, len(gotTo), 2)
	requireEqual(t, gotTo[0], "a@example.com")
	requireEqual(t, gotTo[1], "b@example.com")

	msg := string(gotMsg)
	requireContains(t, msg, "From: alerts@example.com\r\n")
	requireContains(t, msg, "To: a@example.com, b@example.com\r\n")
	requireContains(t, msg, "Subject: [Vulnfrog][HIGH] Port 22 exposed\r\n")
	requireContains(t, msg, "MIME-Version: 1.0")
	requireContains(t, msg, "Severity: HIGH")
	requireContains(t, msg, "Host: web-01")
	requireContains(t, msg, "Fingerprint: fp-1")
	requireContains(t, msg, "Details: https://vulnfrog.example/findings/finding_1")
}
