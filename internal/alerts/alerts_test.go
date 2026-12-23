//go:debug x509usefallbackroots=1

package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

var alertsTestServerCertificate tls.Certificate

func TestMain(m *testing.M) {
	cert, ca, err := newAlertsTestCertificate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate alerts test certificate: %v\n", err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	x509.SetFallbackRoots(roots)
	alertsTestServerCertificate = cert
	os.Exit(m.Run())
}

func newAlertsTestCertificate() (tls.Certificate, *x509.Certificate, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vulnfrog-alerts-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, ca, nil
}

func newAlertsTLSServer(t *testing.T, minVersion, maxVersion uint16) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{alertsTestServerCertificate},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func (s *fakeStore) GetAlertChannel(_ context.Context, workspaceID, id string) (*models.AlertChannel, error) {
	for _, v := range s.channels {
		if v.ID == id && (v.WorkspaceID == "" || v.WorkspaceID == workspaceID) {
			return &v, nil
		}
	}
	return nil, store.ErrNotFound
}
func (s *fakeStore) EnqueueDelivery(_ context.Context, item models.DeliveryOutboxItem) (bool, error) {
	s.outbox = append(s.outbox, item)
	return true, nil
}

type fakeStore struct {
	outbox []models.DeliveryOutboxItem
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
	secret := "s3cr3t-webhook-signing-key"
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

func TestChannelInheritsDefaultAlertSeverity(t *testing.T) {
	t.Run("critical suppresses high", func(t *testing.T) {
		srv, requests := newRecorder(t)
		policy := testPolicy()
		policy.DefaultAlertSeverity = models.SeverityCritical
		channels := []models.AlertChannel{webhookChannel("ch_default", srv, "")}
		r := NewRouter(newFakeStore(channels...), nil)

		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, policy, "")
		requireEqual(t, len(events), 0)
		requireEqual(t, len(requests()), 0)
	})

	t.Run("medium permits medium", func(t *testing.T) {
		srv, requests := newRecorder(t)
		policy := testPolicy()
		policy.DefaultAlertSeverity = models.SeverityMedium
		channels := []models.AlertChannel{webhookChannel("ch_default", srv, "")}
		r := NewRouter(newFakeStore(channels...), nil)

		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityMedium)}, policy, "")
		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "sent")
		requireEqual(t, len(requests()), 1)
	})
}

func TestChannelExplicitMinSeverityOverridesDefault(t *testing.T) {
	srv, requests := newRecorder(t)
	policy := testPolicy()
	policy.DefaultAlertSeverity = models.SeverityCritical
	channels := []models.AlertChannel{webhookChannel("ch_explicit", srv, models.SeverityMedium)}
	r := NewRouter(newFakeStore(channels...), nil)

	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityMedium)}, policy, "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, len(requests()), 1)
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

type pagerDutyRequest struct {
	RoutingKey  string `json:"routing_key"`
	EventAction string `json:"event_action"`
	DedupKey    string `json:"dedup_key"`
	Payload     struct {
		Summary       string         `json:"summary"`
		Source        string         `json:"source"`
		Severity      string         `json:"severity"`
		Timestamp     string         `json:"timestamp"`
		Component     string         `json:"component"`
		Group         string         `json:"group"`
		Class         string         `json:"class"`
		CustomDetails map[string]any `json:"custom_details"`
	} `json:"payload"`
	Links []struct {
		Href string `json:"href"`
		Text string `json:"text"`
	} `json:"links"`
}

func pagerDutyChannel(id string, srv *httptest.Server) models.AlertChannel {
	return models.AlertChannel{
		ID: id, Name: id, Type: models.AlertChannelPagerDuty, Enabled: true,
		Config: map[string]string{"routing_key": "rk-test", "endpoint": srv.URL},
	}
}

func TestPagerDutyNotifier(t *testing.T) {
	srv, requests := newRecorder(t)
	finding := testFinding(models.SeverityCritical)
	finding.RuleID = "rule-ssh-exposed"
	finding.Controls = []string{"AC-17", "SC-7"}
	finding.RemediationCmd = "ufw deny 22/tcp"
	finding.ToxicFactors = []string{"internet_exposed", "root_ssh"}

	r := NewRouter(newFakeStore(pagerDutyChannel("ch_pd", srv)), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "https://vulnfrog.example")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	reqs := requests()
	requireEqual(t, len(reqs), 1)
	requireEqual(t, reqs[0].path, "/")

	var got pagerDutyRequest
	if err := json.Unmarshal(reqs[0].body, &got); err != nil {
		t.Fatalf("decode pagerduty payload: %v", err)
	}
	requireEqual(t, got.RoutingKey, "rk-test")
	requireEqual(t, got.EventAction, "trigger")
	requireEqual(t, got.DedupKey, "fp-1")
	requireEqual(t, got.Payload.Severity, "critical")
	requireEqual(t, got.Payload.Source, "web-01")
	requireEqual(t, got.Payload.Component, "exposure")
	requireEqual(t, got.Payload.Group, models.DefaultWorkspaceID)
	requireEqual(t, got.Payload.Class, "rule-ssh-exposed")
	requireContains(t, got.Payload.Summary, "[CRITICAL] Port 22 exposed (web-01)")
	if got.Payload.Timestamp == "" {
		t.Fatal("expected a timestamp")
	}

	details := got.Payload.CustomDetails
	requireEqual(t, details["host"], "web-01")
	requireEqual(t, details["host_id"], "host_1")
	requireEqual(t, details["workspace_id"], models.DefaultWorkspaceID)
	requireEqual(t, details["rule_id"], "rule-ssh-exposed")
	requireEqual(t, details["category"], "exposure")
	requireEqual(t, details["fingerprint"], "fp-1")
	requireEqual(t, details["description"], "SSH is reachable from the internet.")
	requireEqual(t, details["remediation"], "Restrict SSH with a firewall.")
	requireEqual(t, details["remediation_cmd"], "ufw deny 22/tcp")
	controls, err := json.Marshal(details["controls"])
	if err != nil {
		t.Fatalf("encode controls: %v", err)
	}
	requireEqual(t, string(controls), `["AC-17","SC-7"]`)
	toxic, err := json.Marshal(details["toxic_factors"])
	if err != nil {
		t.Fatalf("encode toxic factors: %v", err)
	}
	requireEqual(t, string(toxic), `["internet_exposed","root_ssh"]`)

	requireEqual(t, len(got.Links), 1)
	requireEqual(t, got.Links[0].Href, "https://vulnfrog.example/findings/finding_1")
	requireEqual(t, got.Links[0].Text, "View in Vulnfrog")
}

func TestPagerDutySeverityMapping(t *testing.T) {
	cases := []struct {
		severity models.Severity
		want     string
	}{
		{models.SeverityCritical, "critical"},
		{models.SeverityHigh, "error"},
		{models.SeverityMedium, "warning"},
		{models.SeverityLow, "info"},
	}
	for _, tc := range cases {
		t.Run(string(tc.severity), func(t *testing.T) {
			srv, requests := newRecorder(t)
			r := NewRouter(newFakeStore(pagerDutyChannel("ch_pd", srv)), nil)
			policy := testPolicy()
			policy.MinAlertSeverity = models.SeverityInfo
			events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(tc.severity)}, policy, "")
			requireEqual(t, len(events), 1)
			requireEqual(t, events[0].Status, "sent")
			reqs := requests()
			requireEqual(t, len(reqs), 1)
			var got pagerDutyRequest
			if err := json.Unmarshal(reqs[0].body, &got); err != nil {
				t.Fatalf("decode pagerduty payload: %v", err)
			}
			requireEqual(t, got.Payload.Severity, tc.want)
		})
	}
}

func TestPagerDutyNotifierRequiresRoutingKey(t *testing.T) {
	r := NewRouter(newFakeStore(), nil)
	_, err := r.notifierFor(models.AlertChannel{ID: "ch_pd", Type: models.AlertChannelPagerDuty})
	if err == nil {
		t.Fatal("expected routing_key error")
	}
	requireContains(t, err.Error(), "pagerduty: routing_key is required")
}

func TestPagerDutyNotifierRejectsBadEndpoint(t *testing.T) {
	r := NewRouter(newFakeStore(), nil)
	for _, endpoint := range []string{"ftp://example.com", "not a url", "https://"} {
		ch := models.AlertChannel{
			ID: "ch_pd", Type: models.AlertChannelPagerDuty,
			Config: map[string]string{"routing_key": "rk", "endpoint": endpoint},
		}
		if _, err := r.notifierFor(ch); err == nil {
			t.Fatalf("expected invalid endpoint error for %q", endpoint)
		}
	}
}

func TestPagerDutyNotifierRecordsFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	st := newFakeStore(pagerDutyChannel("ch_pd", srv))
	r := NewRouter(st, nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "unexpected status 503")
	requireEqual(t, len(st.events), 1)
}

func TestMaskChannelSecrets(t *testing.T) {
	src := map[string]string{
		"routing_key": "abcdefghijkl",
		"secret":      "shh",
		"webhook_url": "https://hooks.example/very-secret",
		"bot_token":   "1234567890:ABC",
		"password":    "hunter2",
		"auth_header": "Bearer token",
		"url":         "https://example.com/hook",
		"chat_id":     "-100",
	}
	masked := MaskChannelSecrets(models.AlertChannel{ID: "ch", Config: src})

	requireEqual(t, masked.Config["routing_key"], "****ijkl")
	requireEqual(t, masked.Config["secret"], RedactedPlaceholder)
	requireEqual(t, masked.Config["webhook_url"], "****cret")
	requireEqual(t, masked.Config["bot_token"], "****:ABC")
	requireEqual(t, masked.Config["password"], RedactedPlaceholder)
	requireEqual(t, masked.Config["auth_header"], "****oken")
	requireEqual(t, masked.Config["url"], "https://example.com/hook")
	requireEqual(t, masked.Config["chat_id"], "-100")

	requireEqual(t, src["routing_key"], "abcdefghijkl")
	requireEqual(t, src["secret"], "shh")
	requireEqual(t, src["auth_header"], "Bearer token")

	if got := MaskChannelSecrets(models.AlertChannel{}).Config; got != nil {
		t.Fatalf("nil config should stay nil, got %v", got)
	}
}

func TestMergeMaskedConfig(t *testing.T) {
	existing := map[string]string{
		"routing_key": "abcdefghijkl",
		"secret":      "shh",
		"password":    "hunter2",
		"webhook_url": "https://hooks.example/very-secret",
		"bot_token":   "1234567890:ABC",
		"auth_header": "Bearer token",
		"url":         "https://old.example",
	}
	masked := MaskChannelSecrets(models.AlertChannel{Config: existing})
	incoming := map[string]string{
		"routing_key": masked.Config["routing_key"],
		"secret":      RedactedPlaceholder,
		"password":    "newpass123",
		"webhook_url": masked.Config["webhook_url"],
		"bot_token":   masked.Config["bot_token"],
		"auth_header": masked.Config["auth_header"],
		"url":         "https://new.example",
	}
	merged := MergeMaskedConfig(incoming, existing)

	requireEqual(t, merged["routing_key"], "abcdefghijkl")
	requireEqual(t, merged["secret"], "shh")
	requireEqual(t, merged["password"], "newpass123")
	requireEqual(t, merged["webhook_url"], "https://hooks.example/very-secret")
	requireEqual(t, merged["bot_token"], "1234567890:ABC")
	requireEqual(t, merged["auth_header"], "Bearer token")
	requireEqual(t, merged["url"], "https://new.example")

	requireEqual(t, incoming["routing_key"], "****ijkl")
	requireEqual(t, incoming["secret"], RedactedPlaceholder)
	requireEqual(t, existing["password"], "hunter2")

	if got := MergeMaskedConfig(nil, existing); got != nil {
		t.Fatalf("nil incoming should stay nil, got %v", got)
	}
}

func TestMergeMaskedConfigPreservesOmittedKeys(t *testing.T) {
	existing := map[string]string{
		"bot_token":   "real-bot-token",
		"webhook_url": "https://hooks.example/secret",
		"chat_id":     "-100",
		"url":         "https://old.example",
	}
	merged := MergeMaskedConfig(map[string]string{"url": "https://new.example"}, existing)

	requireEqual(t, merged["bot_token"], "real-bot-token")
	requireEqual(t, merged["webhook_url"], "https://hooks.example/secret")
	requireEqual(t, merged["chat_id"], "-100")
	requireEqual(t, merged["url"], "https://new.example")

	cleared := MergeMaskedConfig(map[string]string{"chat_id": ""}, existing)
	requireEqual(t, cleared["chat_id"], "")
	requireEqual(t, cleared["bot_token"], "real-bot-token")

	fresh := MergeMaskedConfig(map[string]string{"secret": RedactedPlaceholder}, nil)
	if fresh["secret"] == RedactedPlaceholder {
		t.Fatalf("unresolved mask stored literally: %v", fresh)
	}
	if !HasUnresolvedMask(map[string]string{"secret": RedactedPlaceholder}) {
		t.Fatal("HasUnresolvedMask should flag a literal redacted secret")
	}
	if !HasUnresolvedMask(map[string]string{"secret": "****real-secret"}) {
		t.Fatal("HasUnresolvedMask should flag a masked prefix sentinel")
	}
	if HasUnresolvedMask(map[string]string{"secret": "real-secret"}) {
		t.Fatal("HasUnresolvedMask should not flag a genuine secret")
	}
}

func closedServerURL(t *testing.T, suffix string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	raw := srv.URL + suffix
	srv.Close()
	return raw
}

func TestNotifierErrorsRedactSecrets(t *testing.T) {
	t.Run("telegram bot token", func(t *testing.T) {
		const token = "123456:SECRET-TELEGRAM-TOKEN"
		ch := models.AlertChannel{
			ID: "ch_tg", Name: "Telegram", Type: models.AlertChannelTelegram, Enabled: true,
			Config: map[string]string{"bot_token": token, "chat_id": "-100", "api_base": closedServerURL(t, "")},
		}
		r := NewRouter(newFakeStore(ch), nil)
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "failed")
		if events[0].Error == "" {
			t.Fatal("expected a send error")
		}
		if strings.Contains(events[0].Error, token) {
			t.Fatalf("error leaked bot_token: %q", events[0].Error)
		}
	})

	t.Run("discord webhook path", func(t *testing.T) {
		const secretPath = "SECRET-WEBHOOK-PATH"
		ch := models.AlertChannel{
			ID: "ch_dc", Name: "Discord", Type: models.AlertChannelDiscord, Enabled: true,
			Config: map[string]string{"webhook_url": closedServerURL(t, "/api/webhooks/1/"+secretPath)},
		}
		r := NewRouter(newFakeStore(ch), nil)
		events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

		requireEqual(t, len(events), 1)
		requireEqual(t, events[0].Status, "failed")
		if events[0].Error == "" {
			t.Fatal("expected a send error")
		}
		if strings.Contains(events[0].Error, secretPath) {
			t.Fatalf("error leaked webhook path: %q", events[0].Error)
		}
	})
}

var metadataEgressURLs = []string{
	"http://169.254.169.254/latest/meta-data/",
	"http://[::ffff:169.254.169.254]/",
	"http://metadata.google.internal/",
	"http://0.0.0.0/",
	"http://168.63.129.16/",
}

func TestValidateChannelConfigRejectsMetadataEgress(t *testing.T) {
	cases := []struct{ chType, field string }{
		{"webhook", "url"},
		{"discord", "webhook_url"},
		{"slack", "webhook_url"},
		{"telegram", "api_base"},
		{"pagerduty", "endpoint"},
	}
	for _, tc := range cases {
		for _, raw := range metadataEgressURLs {
			if err := ValidateChannelConfig(tc.chType, map[string]string{tc.field: raw}); err == nil {
				t.Fatalf("ValidateChannelConfig(%s, %s=%s) = nil, want error", tc.chType, tc.field, raw)
			}
		}
	}

	srv, _ := newRecorder(t)
	if err := ValidateChannelConfig("webhook", map[string]string{"url": srv.URL}); err != nil {
		t.Fatalf("loopback relay rejected: %v", err)
	}
	if err := ValidateChannelConfig("webhook", map[string]string{"url": RedactedPlaceholder}); err != nil {
		t.Fatalf("masked sentinel should be skipped: %v", err)
	}
}

func TestNotifiersRejectMetadataEgress(t *testing.T) {
	r := NewRouter(newFakeStore(), nil)
	build := func(raw string) []models.AlertChannel {
		return []models.AlertChannel{
			{Type: models.AlertChannelWebhook, Config: map[string]string{"url": raw}},
			{Type: models.AlertChannelDiscord, Config: map[string]string{"webhook_url": raw}},
			{Type: models.AlertChannelSlack, Config: map[string]string{"webhook_url": raw}},
			{Type: models.AlertChannelTelegram, Config: map[string]string{"bot_token": "t", "chat_id": "1", "api_base": raw}},
			{Type: models.AlertChannelPagerDuty, Config: map[string]string{"routing_key": "rk", "endpoint": raw}},
		}
	}
	for _, raw := range metadataEgressURLs {
		for _, ch := range build(raw) {
			if _, err := r.notifierFor(ch); err == nil {
				t.Fatalf("notifierFor(%s, %s) = nil, want error", ch.Type, raw)
			}
		}
	}
}

func TestAlertRedirectToMetadataNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	r := NewRouter(newFakeStore(webhookChannel("ch_redirect", srv, "")), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "302")
}

func TestEmailNotifierHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	n, err := newEmailNotifier(map[string]string{
		"smtp_host": "127.0.0.1",
		"smtp_port": "1",
		"from":      "from@example.com",
		"to":        "to@example.com",
	}, nil, tls.VersionTLS12)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := n.Notify(ctx, AlertPayload{Title: "test", SentAt: time.Now()}); err == nil {
		t.Fatal("expected canceled context error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("email Notify took %v, want immediate return on canceled ctx", elapsed)
	}
}

func TestEmailNotifierRejectsMetadataHost(t *testing.T) {
	_, err := newEmailNotifier(map[string]string{
		"smtp_host": "169.254.169.254",
		"from":      "a@b.c",
		"to":        "d@e.f",
	}, nil, tls.VersionTLS12)
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("newEmailNotifier error = %v, want blocked SMTP metadata host error", err)
	}
}

func TestNewEmailNotifierRejectsRawControlSMTPConfig(t *testing.T) {
	for _, cfg := range []map[string]string{
		{"smtp_host": "smtp.example.com\r\n", "from": "a@example.com", "to": "b@example.com"},
		{"smtp_host": "smtp.example.com", "smtp_port": "587\n", "from": "a@example.com", "to": "b@example.com"},
		{"smtp_host": "smtp.example.com", "require_starttls": "true\r\n", "from": "a@example.com", "to": "b@example.com"},
	} {
		if _, err := newEmailNotifier(cfg, nil, tls.VersionTLS12); err == nil {
			t.Fatalf("newEmailNotifier(%v) = nil, want error", cfg)
		}
	}
}

func TestValidateChannelConfigEmail(t *testing.T) {
	cases := []struct {
		name    string
		cfg     map[string]string
		wantErr bool
	}{
		{"valid public host", map[string]string{"smtp_host": "smtp.example.com"}, false},
		{"valid host and port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "2525"}, false},
		{"valid loopback relay", map[string]string{"smtp_host": "127.0.0.1", "smtp_port": "25"}, false},
		{"valid private relay", map[string]string{"smtp_host": "10.0.0.5"}, false},
		{"valid require_starttls true", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "true"}, false},
		{"valid require_starttls false", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "false"}, false},
		{"valid port only", map[string]string{"smtp_port": "587"}, false},
		{"reject metadata ip", map[string]string{"smtp_host": "169.254.169.254"}, true},
		{"reject metadata hostname", map[string]string{"smtp_host": "metadata.google.internal"}, true},
		{"reject scheme", map[string]string{"smtp_host": "smtps://smtp.example.com"}, true},
		{"reject path", map[string]string{"smtp_host": "smtp.example.com/path"}, true},
		{"reject userinfo", map[string]string{"smtp_host": "user@smtp.example.com"}, true},
		{"reject invalid port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "70000"}, true},
		{"reject nonnumeric port", map[string]string{"smtp_port": "abc"}, true},
		{"reject zero port", map[string]string{"smtp_port": "0"}, true},
		{"reject invalid require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "maybe"}, true},
		{"reject control smtp_host", map[string]string{"smtp_host": "smtp.example.com\r\n"}, true},
		{"reject control smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "587\n"}, true},
		{"reject control require_starttls", map[string]string{"smtp_host": "smtp.example.com", "require_starttls": "true\r\n"}, true},
		{"reject masked prefix smtp_host", map[string]string{"smtp_host": "****smtp.example.com"}, true},
		{"reject masked smtp_host", map[string]string{"smtp_host": secret.Masked}, true},
		{"reject masked prefix smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": "****\r\n"}, true},
		{"reject masked smtp_port", map[string]string{"smtp_host": "smtp.example.com", "smtp_port": secret.Masked}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateChannelConfig("email", tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateChannelConfig(email, %v) = nil, want error", tc.cfg)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateChannelConfig(email, %v) = %v, want nil", tc.cfg, err)
			}
		})
	}
}

type loopbackSMTP struct {
	ln       net.Listener
	host     string
	port     string
	mu       sync.Mutex
	commands []string
	data     string
}

func newLoopbackSMTP(t *testing.T) *loopbackSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srv := &loopbackSMTP{ln: ln, host: "127.0.0.1", port: port}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func (s *loopbackSMTP) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 localhost ESMTP")
	var body strings.Builder
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				s.mu.Lock()
				s.data = body.String()
				s.mu.Unlock()
				write("250 OK")
				continue
			}
			body.WriteString(line)
			body.WriteByte('\n')
			continue
		}
		s.mu.Lock()
		s.commands = append(s.commands, line)
		s.mu.Unlock()
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			_, _ = conn.Write([]byte("250-localhost\r\n250 OK\r\n"))
		case strings.HasPrefix(upper, "HELO"), strings.HasPrefix(upper, "MAIL FROM"), strings.HasPrefix(upper, "RCPT TO"):
			write("250 OK")
		case strings.HasPrefix(upper, "AUTH"):
			write("535 5.7.8 Authentication failed")
		case strings.HasPrefix(upper, "DATA"):
			inData = true
			write("354 End data with <CR><LF>.<CR><LF>")
		case strings.HasPrefix(upper, "QUIT"):
			write("221 Bye")
			return
		default:
			write("500 unexpected command")
		}
	}
}

func (s *loopbackSMTP) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func (s *loopbackSMTP) delivered() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

func TestEmailNotifierRequireStartTLS(t *testing.T) {
	t.Run("require_starttls fails closed without auth or mail", func(t *testing.T) {
		srv := newLoopbackSMTP(t)
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        srv.host,
			"smtp_port":        srv.port,
			"username":         "alerts",
			"password":         "hunter2",
			"from":             "alerts@example.com",
			"to":               "ops@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS12)
		if err != nil {
			t.Fatal(err)
		}
		err = n.Notify(context.Background(), AlertPayload{Title: "test", Severity: models.SeverityHigh, SentAt: time.Now()})
		if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
			t.Fatalf("Notify error = %v, want STARTTLS failure", err)
		}
		for _, cmd := range srv.recorded() {
			upper := strings.ToUpper(cmd)
			if strings.HasPrefix(upper, "AUTH") || strings.HasPrefix(upper, "MAIL FROM") || strings.HasPrefix(upper, "DATA") {
				t.Fatalf("SMTP server received %q after STARTTLS failure", cmd)
			}
		}
		if got := srv.delivered(); got != "" {
			t.Fatalf("SMTP server received message body after STARTTLS failure: %q", got)
		}
	})

	for _, tc := range []struct {
		name string
		tls  string
	}{
		{"default", ""},
		{"explicit false", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newLoopbackSMTP(t)
			cfg := map[string]string{
				"smtp_host": srv.host,
				"smtp_port": srv.port,
				"from":      "alerts@example.com",
				"to":        "ops@example.com",
			}
			if tc.tls != "" {
				cfg["require_starttls"] = tc.tls
			}
			n, err := newEmailNotifier(cfg, nil, tls.VersionTLS12)
			if err != nil {
				t.Fatal(err)
			}
			err = n.Notify(context.Background(), AlertPayload{Title: "test", Severity: models.SeverityHigh, SentAt: time.Now()})
			if err != nil {
				t.Fatalf("Notify error = %v, want success against loopback relay", err)
			}
			var sawMail, sawRcpt, sawData bool
			for _, cmd := range srv.recorded() {
				upper := strings.ToUpper(cmd)
				if strings.HasPrefix(upper, "MAIL FROM") {
					sawMail = true
				}
				if strings.HasPrefix(upper, "RCPT TO") {
					sawRcpt = true
				}
				if strings.HasPrefix(upper, "DATA") {
					sawData = true
				}
			}
			if !sawMail || !sawRcpt || !sawData {
				t.Fatalf("SMTP commands = %v, want MAIL, RCPT, and DATA", srv.recorded())
			}
			if got := srv.delivered(); !strings.Contains(got, "Subject: [Vulnfrog][HIGH] test") {
				t.Fatalf("delivered body = %q, want alert message", got)
			}
		})
	}
}

func TestMaskChannelSecretsSanitizesURLSecrets(t *testing.T) {
	masked := MaskChannelSecrets(models.AlertChannel{Config: map[string]string{
		"url": "https://user:pass@example.com/hook?token=sekret&page=2",
	}})
	got := masked.Config["url"]
	for _, leak := range []string{"pass", "sekret"} {
		if strings.Contains(got, leak) {
			t.Fatalf("url leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "page=2") {
		t.Fatalf("non-sensitive query lost: %s", got)
	}

	clean := "https://example.com/hook?page=2"
	if got := MaskChannelSecrets(models.AlertChannel{Config: map[string]string{"url": clean}}).Config["url"]; got != clean {
		t.Fatalf("clean url changed: %q", got)
	}
}

func TestMergeMaskedConfigURLRoundTrip(t *testing.T) {
	existing := map[string]string{"url": "https://user:pass@example.com/hook?token=sekret&page=2"}
	masked := MaskChannelSecrets(models.AlertChannel{Config: existing}).Config
	if merged := MergeMaskedConfig(masked, existing); merged["url"] != existing["url"] {
		t.Fatalf("url = %q, want original secret url preserved", merged["url"])
	}
}

func TestValidateChannelConfigWebhookSecret(t *testing.T) {
	cases := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{"empty allowed", "", false},
		{"short rejected", "short", true},
		{"15 bytes rejected", strings.Repeat("a", 15), true},
		{"16 bytes accepted", strings.Repeat("a", 16), false},
		{"long accepted", strings.Repeat("a", 32), false},
		{"masked placeholder skipped", RedactedPlaceholder, false},
		{"masked prefix skipped", "****cret", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateChannelConfig("webhook", map[string]string{
				"url":    "https://hooks.example.com/hook",
				"secret": tc.secret,
			})
			if tc.wantErr && err == nil {
				t.Fatalf("ValidateChannelConfig(secret=%q) = nil, want error", tc.secret)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidateChannelConfig(secret=%q) = %v, want nil", tc.secret, err)
			}
		})
	}

	if err := ValidateChannelConfig("slack", map[string]string{
		"webhook_url": "https://hooks.example.com/x",
		"secret":      "short",
	}); err != nil {
		t.Fatalf("non-webhook channel secret should not be HMAC validated: %v", err)
	}
}

func TestWebhookDeliveryRejectsLegacyShortSecret(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": "short"},
	}
	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")

	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "16")
	requireEqual(t, len(requests()), 0)
}

func TestScrubAlertPayload(t *testing.T) {
	src := AlertPayload{
		Title:          "token vf_secret999 leaked",
		Description:    "--password supersecret",
		Remediation:    "postgres://admin:toppass@db:5432/prod",
		RemediationCmd: "Authorization: Bearer vf_secret999",
		ToxicFactors:   []string{"MYSQL_PWD=topsecret", "safe_factor"},
	}
	got := scrubAlertPayload(src)

	for _, leak := range []string{"supersecret", "vf_secret999", "toppass", "topsecret"} {
		for _, field := range []string{got.Title, got.Description, got.Remediation, got.RemediationCmd, strings.Join(got.ToxicFactors, ",")} {
			if strings.Contains(field, leak) {
				t.Fatalf("scrubbed payload still contains %q: %q", leak, field)
			}
		}
	}
	requireContains(t, got.Title, collectors.RedactedValue)
	requireEqual(t, got.ToxicFactors[1], "safe_factor")
	if src.Description != "--password supersecret" {
		t.Fatalf("caller payload mutated: %+v", src)
	}
}

func TestDispatchFindingsScrubsOutboundSecrets(t *testing.T) {
	srv, requests := newRecorder(t)
	ch := models.AlertChannel{
		ID: "ch_webhook", Name: "Webhook", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": srv.URL, "secret": strings.Repeat("k", 16)},
	}
	finding := testFinding(models.SeverityHigh)
	finding.Title = "Leaked token vf_leak123 in process args"
	finding.Description = "process ran --password supersecret then Authorization: Bearer vf_tokenabc1234"
	finding.Remediation = "rotate postgres://admin:toppass@db:5432/prod credentials"
	finding.RemediationCmd = "psql postgres://admin:toppass@db:5432/prod"
	finding.ToxicFactors = []string{"MYSQL_PWD=topsecret", "internet_exposed"}

	r := NewRouter(newFakeStore(ch), nil)
	events := r.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{finding}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")

	reqs := requests()
	requireEqual(t, len(reqs), 1)
	body := string(reqs[0].body)
	for _, leak := range []string{"supersecret", "vf_leak123", "vf_tokenabc1234", "toppass", "topsecret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("delivered payload leaked %q: %s", leak, body)
		}
	}
	requireContains(t, body, collectors.RedactedValue)

	if strings.Contains(events[0].Title, "vf_leak123") {
		t.Fatalf("alert event title leaked secret: %q", events[0].Title)
	}
	requireContains(t, events[0].Title, collectors.RedactedValue)
	if finding.Description != "process ran --password supersecret then Authorization: Bearer vf_tokenabc1234" {
		t.Fatalf("source finding mutated: %q", finding.Description)
	}
}

func TestRouterWithTLSMinVersionWebhook(t *testing.T) {
	srv12, hits12 := newAlertsTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
	r12 := NewRouterWithTLS(newFakeStore(webhookChannel("ch_tls12", srv12, "")), nil, tls.VersionTLS13)
	if r12.tlsMinVersion != tls.VersionTLS13 {
		t.Fatalf("tlsMinVersion = %#x, want %#x", r12.tlsMinVersion, tls.VersionTLS13)
	}
	events := r12.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "protocol version")
	requireEqual(t, hits12.Load(), 0)

	srv13, hits13 := newAlertsTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	r13 := NewRouterWithTLS(newFakeStore(webhookChannel("ch_tls13", srv13, "")), nil, tls.VersionTLS13)
	events = r13.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "sent")
	requireEqual(t, hits13.Load(), 1)

	metaCh := models.AlertChannel{
		ID: "ch_meta", Name: "Metadata", Type: models.AlertChannelWebhook, Enabled: true,
		Config: map[string]string{"url": "http://169.254.169.254/latest/meta-data/"},
	}
	rMeta := NewRouterWithTLS(newFakeStore(metaCh), nil, tls.VersionTLS13)
	events = rMeta.DispatchFindings(context.Background(), models.DefaultWorkspaceID, testHost(), []models.Finding{testFinding(models.SeverityHigh)}, testPolicy(), "")
	requireEqual(t, len(events), 1)
	requireEqual(t, events[0].Status, "failed")
	requireContains(t, events[0].Error, "not allowed")
}

type mockSMTPResult struct {
	version uint16
	err     error
}

func startMockSMTPServer(t *testing.T, serverTLS *tls.Config) (string, string, <-chan mockSMTPResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	results := make(chan mockSMTPResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			results <- mockSMTPResult{err: err}
			return
		}
		version, err := serveMockSMTP(conn, serverTLS)
		results <- mockSMTPResult{version: version, err: err}
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split mock smtp address: %v", err)
	}
	return host, port, results
}

func serveMockSMTP(conn net.Conn, serverTLS *tls.Config) (uint16, error) {
	defer conn.Close()
	reader := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) error {
		if _, err := reader.WriteString(line + "\r\n"); err != nil {
			return err
		}
		return reader.Flush()
	}
	if err := writeLine("220 localhost ESMTP"); err != nil {
		return 0, err
	}
	var version uint16
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return version, err
		}
		upper := strings.ToUpper(strings.TrimRight(line, "\r\n"))
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			if version == 0 {
				if err := writeLine("250-localhost"); err != nil {
					return version, err
				}
				if err := writeLine("250 STARTTLS"); err != nil {
					return version, err
				}
			} else if err := writeLine("250 localhost"); err != nil {
				return version, err
			}
		case strings.HasPrefix(upper, "HELO"):
			if err := writeLine("250 localhost"); err != nil {
				return version, err
			}
		case upper == "STARTTLS":
			if err := writeLine("220 2.0.0 Ready to start TLS"); err != nil {
				return version, err
			}
			tlsConn := tls.Server(conn, serverTLS.Clone())
			if err := tlsConn.Handshake(); err != nil {
				return version, err
			}
			version = tlsConn.ConnectionState().Version
			conn = tlsConn
			reader = bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if err := writeLine("250 2.1.0 OK"); err != nil {
				return version, err
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			if err := writeLine("250 2.1.5 OK"); err != nil {
				return version, err
			}
		case upper == "DATA":
			if err := writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return version, err
			}
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return version, err
				}
				if strings.TrimRight(dataLine, "\r\n") == "." {
					break
				}
			}
			if err := writeLine("250 2.0.0 OK"); err != nil {
				return version, err
			}
		case upper == "QUIT":
			_ = writeLine("221 2.0.0 Bye")
			return version, nil
		case upper == "RSET", upper == "NOOP":
			if err := writeLine("250 OK"); err != nil {
				return version, err
			}
		default:
			if err := writeLine("500 Unknown command"); err != nil {
				return version, err
			}
		}
	}
}

func TestEmailNotifierTLSMinVersion(t *testing.T) {
	payload := AlertPayload{
		Title:    "TLS 1.3 SMTP check",
		Severity: models.SeverityHigh,
		SentAt:   time.Now().UTC(),
	}
	t.Run("rejects TLS 1.2 only", func(t *testing.T) {
		host, port, _ := startMockSMTPServer(t, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{alertsTestServerCertificate},
		})
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        host,
			"smtp_port":        port,
			"from":             "from@example.com",
			"to":               "to@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("newEmailNotifier: %v", err)
		}
		err = n.Notify(context.Background(), payload)
		if err == nil {
			t.Fatal("expected TLS 1.2-only SMTP server to be rejected")
		}
		requireContains(t, err.Error(), "protocol version")
	})

	t.Run("accepts TLS 1.3", func(t *testing.T) {
		host, port, results := startMockSMTPServer(t, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{alertsTestServerCertificate},
		})
		n, err := newEmailNotifier(map[string]string{
			"smtp_host":        host,
			"smtp_port":        port,
			"from":             "from@example.com",
			"to":               "to@example.com",
			"require_starttls": "true",
		}, nil, tls.VersionTLS13)
		if err != nil {
			t.Fatalf("newEmailNotifier: %v", err)
		}
		if err := n.Notify(context.Background(), payload); err != nil {
			t.Fatalf("email Notify: %v", err)
		}
		result := <-results
		if result.err != nil {
			t.Fatalf("mock SMTP server: %v", result.err)
		}
		if result.version != tls.VersionTLS13 {
			t.Fatalf("negotiated TLS version %#x, want %#x", result.version, tls.VersionTLS13)
		}
	})
}
