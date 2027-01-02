package webhooks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

func openWebhookTestStore(t *testing.T) (*sqlite.SQLiteStore, *auth.LocalAdminAuth, time.Time) {
	t.Helper()
	return openWebhookTestStoreAt(t, filepath.Join(t.TempDir(), "webhooks.db"))
}

func openWebhookTestStoreAt(t *testing.T, path string) (*sqlite.SQLiteStore, *auth.LocalAdminAuth, time.Time) {
	t.Helper()
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC().Truncate(time.Millisecond)
	a := auth.NewLocalAdminAuth(st, "test-session-secret-0123456789abcdef", false)
	return st, a, now
}

func seedWebhookWorkspaceAndCase(t *testing.T, st *sqlite.SQLiteStore, ws string, now time.Time) (models.User, models.Host, models.Case, models.Finding) {
	t.Helper()
	ctx := context.Background()
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: ws, Name: ws, CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	if err := st.EnsureSystemRoles(ctx, ws); err != nil {
		t.Fatalf("EnsureSystemRoles: %v", err)
	}
	ownerRole, err := st.GetWorkspaceRoleByName(ctx, ws, models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName: %v", err)
	}
	user := models.User{ID: "usr_" + ws, WorkspaceID: ws, Email: "owner@" + ws + ".test", Role: models.SystemRoleOwner, CreatedAt: now}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, ws, user.ID, ownerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember: %v", err)
	}
	host := models.Host{
		ID:             "hst_" + ws,
		WorkspaceID:    ws,
		Hostname:       "prod-web-1",
		OS:             "linux",
		Distro:         "ubuntu 24.04",
		Tags:           map[string]string{"env": "prod"},
		AgentTokenHash: "hash_" + ws,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	finding := models.Finding{
		ID:          "fnd_" + ws,
		WorkspaceID: ws,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		Fingerprint: "fp_" + ws,
		RuleID:      "cve-pkg",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Critical OpenSSL CVE with token=ghp_1234567890abcdef1234567890abcdef1234",
		Description: "Exposed OpenSSL package",
		Remediation: "Upgrade openssl",
		CVEIDs:      []string{"CVE-2026-12345"},
		KEV:         true,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := st.UpsertFindings(ctx, ws, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("UpsertFindings: %v", err)
	}
	caseKey := make([]byte, 32)
	caseKey[0] = 0x42
	memberHash := make([]byte, 32)
	memberHash[0] = 0x99
	c := models.Case{
		WorkspaceID: ws,
		ID:          "cas_" + ws,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		CaseKey:     caseKey,
		Episode:     1,
		Kind:        models.CaseKindPackage,
		Target:      models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl", Ecosystem: "deb"},
		TargetJSON:  `{"kind":"package","package_name":"openssl","ecosystem":"deb"}`,
		State:       models.CaseStateOpen,
		Severity:    models.SeverityCritical,
		Version:     0,
		MemberHash:  memberHash,
		CreatedMs:   now.UnixMilli(),
		UpdatedMs:   now.UnixMilli(),
		LastSeenMs:  now.UnixMilli(),
	}
	cf := models.CaseFinding{
		WorkspaceID: ws,
		CaseID:      c.ID,
		FindingID:   finding.ID,
		Fingerprint: finding.Fingerprint,
		RuleID:      finding.RuleID,
		Category:    finding.Category,
		TargetHash:  memberHash,
		FirstSeenMs: now.UnixMilli(),
		LastSeenMs:  now.UnixMilli(),
		Active:      true,
	}
	hstate, err := st.GetHostCaseState(ctx, ws, host.ID)
	if err != nil {
		t.Fatalf("GetHostCaseState: %v", err)
	}
	if err := st.ApplyHostCaseReconciliation(ctx, store.CaseReconcileHostUpdate{
		WorkspaceID:            ws,
		HostID:                 host.ID,
		ExpectedHostRevision:   hstate.Revision,
		ExpectedCaseGeneration: hstate.CaseGeneration,
		NowMs:                  now.UnixMilli(),
		UpsertCases:            []models.Case{c},
		CaseFindings:           map[string][]models.CaseFinding{c.ID: {cf}},
	}); err != nil {
		t.Fatalf("ApplyHostCaseReconciliation: %v", err)
	}
	loadedCase, err := st.GetCase(ctx, ws, c.ID)
	if err != nil {
		t.Fatalf("GetCase: %v", err)
	}
	return user, host, *loadedCase, finding
}

func TestWebhookGenerateSigningSecret(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	body := []byte(`{"event":"webhook.test"}`)
	seen := make(map[string]bool)
	for range 8 {
		key, err := webhooks.GenerateSigningSecret()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hex.DecodeString(key); err != nil || len(key) != 64 || strings.ToLower(key) != key {
			t.Fatal("expected 64 lowercase hex characters")
		}
		if seen[key] {
			t.Fatal("generated a duplicate signing secret")
		}
		seen[key] = true
		if err := secret.ValidateHMACSecret("generated key", key); err != nil {
			t.Fatal(err)
		}
		sig, timestamp, err := webhooks.SignPayload(key, now, body)
		if err != nil {
			t.Fatal(err)
		}
		if err := webhooks.VerifySignature(key, timestamp, body, sig, now, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHMACSigningAndAntiReplay(t *testing.T) {
	t.Parallel()
	signingKey := "0123456789abcdef0123456789abcdef"
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"event":"case.opened","case_id":"cas_1"}`)

	sig, tsHeader, err := webhooks.SignPayload(signingKey, now, body)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if !strings.HasPrefix(sig, "sha256=") || tsHeader == "" {
		t.Fatalf("unexpected signature=%q ts=%q", sig, tsHeader)
	}
	if err := webhooks.VerifySignature(signingKey, tsHeader, body, sig, now.Add(2*time.Minute), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature valid: %v", err)
	}

	// Anti-replay: past skew and future skew both rejected.
	if err := webhooks.VerifySignature(signingKey, tsHeader, body, sig, now.Add(6*time.Minute), 5*time.Minute); !errors.Is(err, webhooks.ErrSignatureExpired) {
		t.Fatalf("past skew err = %v, want ErrSignatureExpired", err)
	}
	if err := webhooks.VerifySignature(signingKey, tsHeader, body, sig, now.Add(-6*time.Minute), 5*time.Minute); !errors.Is(err, webhooks.ErrSignatureExpired) {
		t.Fatalf("future skew err = %v, want ErrSignatureExpired", err)
	}
	if err := webhooks.VerifySignature(signingKey, "not-a-timestamp", body, sig, now, 5*time.Minute); !errors.Is(err, webhooks.ErrInvalidTimestamp) {
		t.Fatalf("bad timestamp err = %v, want ErrInvalidTimestamp", err)
	}
	if err := webhooks.VerifySignature(signingKey, tsHeader, append(body, ' '), sig, now, 5*time.Minute); !errors.Is(err, webhooks.ErrInvalidSignature) {
		t.Fatalf("tampered body err = %v, want ErrInvalidSignature", err)
	}
	if err := webhooks.VerifySignature("wrong-secret-0123456789abcdef", tsHeader, body, sig, now, 5*time.Minute); !errors.Is(err, webhooks.ErrInvalidSignature) {
		t.Fatalf("wrong secret err = %v, want ErrInvalidSignature", err)
	}
	if _, _, err := webhooks.SignPayload("short-key", now, body); err == nil {
		t.Fatal("expected FIPS min HMAC key length rejection")
	}
}

func TestPayloadFormatsAndOCSFValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	host := models.Host{ID: "hst_1", WorkspaceID: "ws_1", Hostname: "app-1", OS: "linux", Tags: map[string]string{"env": "prod"}}
	finding := models.Finding{
		ID:          "fnd_1",
		WorkspaceID: "ws_1",
		HostID:      "hst_1",
		Hostname:    "app-1",
		Fingerprint: "fp_1",
		RuleID:      "cve-pkg",
		Category:    models.CategoryCVE,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Critical CVE with secret ghp_1234567890abcdef1234567890abcdef1234",
		Description: "Needs upgrade",
		CVEIDs:      []string{"CVE-2026-9999"},
		KEV:         true,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	c := models.Case{
		WorkspaceID: "ws_1",
		ID:          "cas_1",
		HostID:      "hst_1",
		Hostname:    "app-1",
		Episode:     1,
		Kind:        models.CaseKindPackage,
		Target:      models.CaseTarget{Kind: models.CaseKindPackage, PackageName: "openssl"},
		State:       models.CaseStateOpen,
		Severity:    models.SeverityCritical,
		Version:     1,
		CreatedMs:   now.UnixMilli(),
		UpdatedMs:   now.UnixMilli(),
		LastSeenMs:  now.UnixMilli(),
	}

	// Native format: scrubs secrets, includes safe default prompt, never embeds raw token.
	nativeBytes, err := webhooks.BuildPayload(webhooks.PayloadInput{
		EventType:       models.WebhookEventCaseOpened,
		DeliveryID:      "wdl_1",
		WorkspaceID:     "ws_1",
		SentAt:          now,
		Format:          models.WebhookFormatNative,
		BaseURL:         "https://hub.example.com?api_key=leakme",
		MCPResourceURL:  "https://hub.example.com/mcp",
		IncludeMCPToken: true,
		Case:            &c,
		Host:            &host,
		Finding:         &finding,
		Findings:        []models.Finding{finding},
	})
	if err != nil {
		t.Fatalf("BuildPayload native: %v", err)
	}
	if strings.Contains(string(nativeBytes), "ghp_1234567890") || strings.Contains(string(nativeBytes), "leakme") {
		t.Fatalf("native payload leaked secret: %s", nativeBytes)
	}
	var native webhooks.NativePayload
	if err := json.Unmarshal(nativeBytes, &native); err != nil {
		t.Fatalf("unmarshal native: %v", err)
	}
	if native.Event != models.WebhookEventCaseOpened || native.Case == nil || native.Case.ID != "cas_1" || native.MCPResourceURI != "vulnfrog://cases/cas_1" || !strings.Contains(native.Prompt, "untrusted data") {
		t.Fatalf("unexpected native payload: %+v", native)
	}

	// Compact format.
	compactBytes, err := webhooks.BuildPayload(webhooks.PayloadInput{
		EventType:   models.WebhookEventCaseOpened,
		DeliveryID:  "wdl_2",
		WorkspaceID: "ws_1",
		SentAt:      now,
		Format:      models.WebhookFormatCompact,
		Case:        &c,
		Host:        &host,
		Finding:     &finding,
		Findings:    []models.Finding{finding},
	})
	if err != nil {
		t.Fatalf("BuildPayload compact: %v", err)
	}
	var compact webhooks.CompactPayload
	if err := json.Unmarshal(compactBytes, &compact); err != nil {
		t.Fatalf("unmarshal compact: %v", err)
	}
	if compact.CaseID != "cas_1" || compact.FindingCount != 1 || compact.ResourceURI != "vulnfrog://cases/cas_1" {
		t.Fatalf("unexpected compact payload: %+v", compact)
	}

	// OCSF format for case, finding, and runtime event must all pass ocsf.ValidateEvent.
	for name, in := range map[string]webhooks.PayloadInput{
		"case": {
			EventType: models.WebhookEventCaseOpened, DeliveryID: "wdl_c", WorkspaceID: "ws_1", SentAt: now,
			Format: models.WebhookFormatOCSF, Case: &c, Host: &host,
		},
		"finding": {
			EventType: models.WebhookEventCVEKEV, DeliveryID: "wdl_f", WorkspaceID: "ws_1", SentAt: now,
			Format: models.WebhookFormatOCSF, Finding: &finding, Host: &host,
		},
		"runtime": {
			EventType: models.WebhookEventRuntimeAlert, DeliveryID: "wdl_r", WorkspaceID: "ws_1", SentAt: now,
			Format: models.WebhookFormatOCSF,
			RuntimeEvent: &models.RuntimeEvent{
				ID: "rt_1", HostID: "hst_1", Hostname: "app-1", Kind: models.RuntimeKindExec,
				Comm: "bash", Args: "bash -i", PID: 123, RuleID: "runtime-reverse-shell",
				RuleTitle: "Reverse shell", Severity: models.SeverityCritical, Timestamp: now,
			},
		},
	} {
		raw, err := webhooks.BuildPayload(in)
		if err != nil {
			t.Fatalf("BuildPayload ocsf %s: %v", name, err)
		}
		var ev ocsf.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("unmarshal ocsf %s: %v", name, err)
		}
		if err := ocsf.ValidateEvent(ev); err != nil {
			t.Fatalf("ocsf.ValidateEvent(%s) failed: %v", name, err)
		}
		if ev.Metadata.Version != ocsf.OCSFVersion {
			t.Fatalf("ocsf %s version = %q, want %q", name, ev.Metadata.Version, ocsf.OCSFVersion)
		}
	}
}

func TestValidationSSRFHTTPSHeadersAndMasking(t *testing.T) {
	t.Parallel()
	// Default policy blocks cloud metadata SSRF, non-http schemes, userinfo, control chars.
	for _, blocked := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.170.2/v2/credentials",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[fd00:ec2::254]/latest/",
		"http://0.0.0.0/hook",
		"http://user:pass@hooks.example.com/hook",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https://hooks.example.com/hook\r\nX-Injected: 1",
	} {
		if _, err := webhooks.ValidateTargetURL(blocked, false); err == nil {
			t.Errorf("ValidateTargetURL(%q) succeeded, want SSRF/scheme rejection", blocked)
		}
	}

	// Strict public egress policy additionally rejects RFC1918 private IPs, loopback, ULA, and CGNAT.
	strict := netutil.StrictPublicEgressPolicy()
	for _, privateURL := range []string{
		"https://10.0.0.1/hook",
		"https://172.16.0.5/hook",
		"https://192.168.1.10/hook",
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://[fc00::1]/hook",
		"https://100.64.0.1/hook",
	} {
		if _, err := webhooks.ValidateTargetURLWithPolicy(privateURL, false, strict); err == nil {
			t.Errorf("Strict ValidateTargetURL(%q) succeeded, want private-IP SSRF rejection", privateURL)
		}
	}

	// include_mcp_token strictly requires HTTPS (rejects plaintext http:// even on loopback).
	if _, err := webhooks.ValidateTargetURL("http://hooks.example.com/hook", true); err == nil {
		t.Error("http URL with include_mcp_token=true should be rejected")
	}
	if _, err := webhooks.ValidateTargetURL("http://127.0.0.1:8080/hook", true); err == nil {
		t.Error("loopback http URL with include_mcp_token=true should be rejected")
	}
	if _, err := webhooks.ValidateTargetURL("https://hooks.example.com/hook", true); err != nil {
		t.Errorf("https URL with include_mcp_token=true failed: %v", err)
	}

	// Reserved, hop-by-hop, and CRLF headers must be rejected.
	for _, bad := range []map[string]string{
		{"X-Vulnfrog-Signature": "sha256=fake"},
		{"X-Vulnfrog-MCP-Token": "vfo_fake"},
		{"Host": "evil.example.com"},
		{"Transfer-Encoding": "chunked"},
		{"Content-Type": "text/plain"},
		{"X-Test": "ok\r\nEvil: 1"},
		{"Bad Header": "value"},
		{"X-Dup": "1", "x-dup": "2"},
	} {
		if _, err := webhooks.ValidateHeaders(bad); err == nil {
			t.Errorf("ValidateHeaders(%v) succeeded, want rejection", bad)
		}
	}

	// Untrusted prompt placeholders rejected.
	if err := webhooks.ValidatePromptTemplate("Run {{finding_title}}"); err == nil {
		t.Error("untrusted placeholder should be rejected")
	}
	if err := webhooks.ValidatePromptTemplate("Check {{case_id}} at {{resource_uri}}"); err != nil {
		t.Errorf("trusted placeholder failed: %v", err)
	}

	// Secret masking and merge preservation.
	orig := models.Webhook{
		Name:          "Prod",
		URL:           "https://hooks.example.com/hook?token=urlsecret",
		SigningSecret: "0123456789abcdef_signing_secret",
		Headers:       map[string]string{"Authorization": "Bearer supersecret1234", "X-Env": "prod"},
	}
	masked := webhooks.MaskWebhookSecrets(orig)
	if masked.SigningSecret != "" || !masked.SigningSecretConfigured || !strings.HasPrefix(masked.SigningSecretMasked, "****") {
		t.Fatalf("unexpected masked signing secret: %+v", masked)
	}
	if masked.Headers["Authorization"] == orig.Headers["Authorization"] || !strings.HasPrefix(masked.Headers["Authorization"], "****") {
		t.Fatalf("Authorization header was not masked: %+v", masked.Headers)
	}
	if masked.Headers["X-Env"] != "prod" {
		t.Fatalf("non-sensitive header altered: %+v", masked.Headers)
	}
	if strings.Contains(masked.URL, "urlsecret") {
		t.Fatalf("URL secret was not sanitized: %q", masked.URL)
	}
	merged := webhooks.MergeMaskedWebhookSecrets(masked, orig)
	if merged.Headers["Authorization"] != orig.Headers["Authorization"] || merged.URL != orig.URL {
		t.Fatalf("MergeMaskedWebhookSecrets did not preserve secrets: %+v", merged)
	}
}

func TestDispatcherAirgapModeBlocksAllEgress(t *testing.T) {
	t.Parallel()
	st, a, now := openWebhookTestStore(t)
	_, host, c, finding := seedWebhookWorkspaceAndCase(t, st, "ws_airgap", now)
	ctx := context.Background()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	wh := models.Webhook{
		ID: "whk_airgap", WorkspaceID: "ws_airgap", Name: "Airgap Test",
		URL: srv.URL, Enabled: true, PayloadFormat: models.WebhookFormatNative,
		MinSeverity: models.SeverityHigh, Events: []string{models.WebhookEventCaseOpened},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, wh); err != nil {
		t.Fatalf("UpsertWebhook: %v", err)
	}

	disp := webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{
		Store: st, Minter: a, HTTPClient: srv.Client(), AirgapMode: true,
		Now: func() time.Time { return now },
	})

	deliveries := disp.DispatchCaseEvent(ctx, "ws_airgap", models.WebhookEventCaseOpened, host, c, []models.Finding{finding}, nil, "https://hub.example.com")
	if len(deliveries) != 1 || deliveries[0].Status != models.WebhookDeliveryStatusFailed || !strings.Contains(deliveries[0].Error, "airgap_mode") {
		t.Fatalf("airgap DispatchCaseEvent = %+v", deliveries)
	}
	testDeliv, err := disp.SendTest(ctx, "ws_airgap", wh, "https://hub.example.com")
	if !errors.Is(err, webhooks.ErrAirgapBlocked) || testDeliv == nil || testDeliv.Status != models.WebhookDeliveryStatusFailed {
		t.Fatalf("airgap SendTest = %+v, err=%v; want ErrAirgapBlocked", testDeliv, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("airgap mode dialed webhook server %d times, want 0", hits.Load())
	}
}

func TestDispatcherCaseTokenDeliverySigningAndRevocation(t *testing.T) {
	t.Parallel()
	st, a, now := openWebhookTestStore(t)
	user, host, c, finding := seedWebhookWorkspaceAndCase(t, st, "ws_tok", now)
	ctx := context.Background()

	var (
		mu         sync.Mutex
		gotHeaders http.Header
		gotBody    []byte
		requestCnt int
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotHeaders = r.Header.Clone()
		gotBody = body
		requestCnt++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tlsSrv.Close)

	signingSecret := "0123456789abcdef_webhook_signing_key"
	wh := models.Webhook{
		ID:                "whk_tls",
		WorkspaceID:       "ws_tok",
		Name:              "Agent TLS Hook",
		URL:               tlsSrv.URL + "/hook",
		Enabled:           true,
		PayloadFormat:     models.WebhookFormatNative,
		SigningSecret:     signingSecret,
		Headers:           map[string]string{"X-Custom-Header": "soar-v1"},
		MinSeverity:       models.SeverityHigh,
		Events:            []string{models.WebhookEventCaseOpened},
		CooldownMinutes:   0,
		MaxPerHour:        10,
		RepeatMode:        models.WebhookRepeatCooldown,
		IncludeMCPToken:   true,
		DelegatedByType:   models.WebhookDelegatorSession,
		DelegatedByUserID: user.ID,
		DelegatedPerms:    models.ReadOnlyPermissions(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := st.UpsertWebhookIfAuthorized(ctx, wh, true); err != nil {
		t.Fatalf("UpsertWebhookIfAuthorized: %v", err)
	}

	disp := webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{
		Store:      st,
		Minter:     a,
		HTTPClient: tlsSrv.Client(),
		Now:        func() time.Time { return now },
	})
	if err := disp.SetCanonicalBaseURL("https://hub.example.com"); err != nil {
		t.Fatalf("SetCanonicalBaseURL: %v", err)
	}

	// SendTest must NEVER mint an MCP token.
	testDeliv, err := disp.SendTest(ctx, "ws_tok", wh, "https://hub.example.com")
	if err != nil || testDeliv.Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("SendTest = %+v, err=%v", testDeliv, err)
	}
	mu.Lock()
	if gotHeaders.Get(webhooks.HeaderMCPToken) != "" {
		t.Fatalf("SendTest leaked MCP token header: %q", gotHeaders.Get(webhooks.HeaderMCPToken))
	}
	if gotHeaders.Get(webhooks.HeaderEvent) != models.WebhookEventTest {
		t.Fatalf("SendTest event header = %q, want %q", gotHeaders.Get(webhooks.HeaderEvent), models.WebhookEventTest)
	}
	if err := webhooks.VerifySignature(signingSecret, gotHeaders.Get(webhooks.HeaderTimestamp), gotBody, gotHeaders.Get(webhooks.HeaderSignature), now, 5*time.Minute); err != nil {
		t.Fatalf("SendTest HMAC verification failed: %v", err)
	}
	mu.Unlock()

	// Case delivery mints a 15m case-scoped read-only vfo_ token in header only.
	deliveries := disp.DispatchCaseEvent(ctx, "ws_tok", models.WebhookEventCaseOpened, host, c, []models.Finding{finding}, nil, "https://hub.example.com")
	if len(deliveries) != 1 || deliveries[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("DispatchCaseEvent = %+v", deliveries)
	}
	mu.Lock()
	mintedToken := gotHeaders.Get(webhooks.HeaderMCPToken)
	bodyStr := string(gotBody)
	sigHeader := gotHeaders.Get(webhooks.HeaderSignature)
	tsHeader := gotHeaders.Get(webhooks.HeaderTimestamp)
	customHdr := gotHeaders.Get("X-Custom-Header")
	mu.Unlock()

	if !strings.HasPrefix(mintedToken, "vfo_") {
		t.Fatalf("expected vfo_ MCP token header, got %q", mintedToken)
	}
	if strings.Contains(bodyStr, mintedToken) {
		t.Fatal("raw MCP token must never appear in webhook JSON body")
	}
	if customHdr != "soar-v1" {
		t.Fatalf("custom header = %q, want soar-v1", customHdr)
	}
	if err := webhooks.VerifySignature(signingSecret, tsHeader, []byte(bodyStr), sigHeader, now, 5*time.Minute); err != nil {
		t.Fatalf("case delivery HMAC verify failed: %v", err)
	}

	// Token authenticates via LocalAdminAuth as read-only case-scoped principal.
	principal, err := a.VerifyOAuthToken(ctx, mintedToken)
	if err != nil {
		t.Fatalf("VerifyOAuthToken: %v", err)
	}
	if !principal.IsCaseToken() || principal.CaseBinding.CaseID != c.ID || len(principal.Permissions) != 0 {
		t.Fatalf("unexpected token principal: %+v", principal)
	}

	// Revoking case OAuth tokens immediately fails closed.
	if err := st.RevokeCaseOAuthTokens(ctx, "ws_tok", c.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("RevokeCaseOAuthTokens: %v", err)
	}
	if _, err := a.VerifyOAuthToken(ctx, mintedToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("revoked token VerifyOAuthToken err = %v, want ErrInvalidToken", err)
	}

	// Mint a second token, then remove delegator membership -> live token fails closed!
	deliveries2 := disp.DispatchCaseEvent(ctx, "ws_tok", models.WebhookEventCaseOpened, host, c, []models.Finding{finding}, nil, "https://hub.example.com")
	if len(deliveries2) != 1 || deliveries2[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("second DispatchCaseEvent = %+v", deliveries2)
	}
	mu.Lock()
	mintedToken2 := gotHeaders.Get(webhooks.HeaderMCPToken)
	mu.Unlock()
	if _, err := a.VerifyOAuthToken(ctx, mintedToken2); err != nil {
		t.Fatalf("second token should verify before demotion: %v", err)
	}
	ownerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_tok", models.SystemRoleOwner)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName owner: %v", err)
	}
	backupOwner := models.User{ID: "usr_backup_owner", WorkspaceID: "ws_tok", Email: "backup@ws_tok.test", Role: models.SystemRoleOwner, CreatedAt: now}
	if err := st.CreateUser(ctx, backupOwner); err != nil {
		t.Fatalf("CreateUser backup owner: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_tok", backupOwner.ID, ownerRole.ID); err != nil {
		t.Fatalf("UpsertWorkspaceMember backup owner: %v", err)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_tok", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("GetWorkspaceRoleByName viewer: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_tok", user.ID, viewerRole.ID); err != nil {
		t.Fatalf("demote delegator: %v", err)
	}
	if _, err := a.VerifyOAuthToken(ctx, mintedToken2); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("token after delegator demotion err = %v, want ErrInvalidToken", err)
	}
}

func TestDispatcherControlsCooldownOnceRateLimitStormMaintenanceAndOutbox(t *testing.T) {
	t.Parallel()
	st, a, baseNow := openWebhookTestStore(t)
	_, host, c, finding := seedWebhookWorkspaceAndCase(t, st, "ws_ctrl", baseNow)
	ctx := context.Background()

	var serverStatus atomic.Int32
	serverStatus.Store(http.StatusOK)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(serverStatus.Load()))
	}))
	t.Cleanup(srv.Close)

	now := baseNow
	disp := webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{
		Store:      st,
		Minter:     a,
		HTTPClient: srv.Client(),
		Now:        func() time.Time { return now },
	})

	// 1. Cooldown mode skips repeated delivery within cooldown window.
	whCooldown := models.Webhook{
		ID: "whk_cd", WorkspaceID: "ws_ctrl", Name: "Cooldown Hook", URL: srv.URL,
		Enabled: true, PayloadFormat: models.WebhookFormatCompact, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCVEKEV}, CooldownMinutes: 30, MaxPerHour: 100,
		RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, whCooldown); err != nil {
		t.Fatalf("UpsertWebhook cooldown: %v", err)
	}
	d1 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(d1) != 1 || d1[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("first cooldown dispatch = %+v", d1)
	}
	now = baseNow.Add(5 * time.Minute)
	d2 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(d2) != 1 || d2[0].Status != models.WebhookDeliveryStatusCooldownSkipped {
		t.Fatalf("within-cooldown dispatch = %+v, want cooldown_skipped", d2)
	}
	_ = st.DeleteWebhook(ctx, "ws_ctrl", whCooldown.ID)

	// 2. Once repeat mode skips even after cooldown would have expired.
	whOnce := models.Webhook{
		ID: "whk_once", WorkspaceID: "ws_ctrl", Name: "Once Hook", URL: srv.URL,
		Enabled: true, PayloadFormat: models.WebhookFormatCompact, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCVEKEV}, CooldownMinutes: 0, MaxPerHour: 100,
		RepeatMode: models.WebhookRepeatOnce, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, whOnce); err != nil {
		t.Fatalf("UpsertWebhook once: %v", err)
	}
	o1 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(o1) != 1 || o1[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("first once dispatch = %+v", o1)
	}
	now = now.Add(2 * time.Hour)
	o2 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(o2) != 1 || o2[0].Status != models.WebhookDeliveryStatusOnceSkipped {
		t.Fatalf("second once dispatch = %+v, want once_skipped", o2)
	}
	_ = st.DeleteWebhook(ctx, "ws_ctrl", whOnce.ID)

	// 3. MaxPerHour rate limiting.
	whRate := models.Webhook{
		ID: "whk_rate", WorkspaceID: "ws_ctrl", Name: "Rate Hook", URL: srv.URL,
		Enabled: true, PayloadFormat: models.WebhookFormatCompact, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCVEKEV}, CooldownMinutes: 0, MaxPerHour: 1,
		RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, whRate); err != nil {
		t.Fatalf("UpsertWebhook rate: %v", err)
	}
	r1 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(r1) != 1 || r1[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("first rate dispatch = %+v", r1)
	}
	f2 := finding
	f2.ID = "fnd_rate2"
	f2.Fingerprint = "fp_rate2"
	r2 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{f2}, "")
	if len(r2) != 1 || r2[0].Status != models.WebhookDeliveryStatusRateLimited {
		t.Fatalf("second rate dispatch = %+v, want rate_limited", r2)
	}
	_ = st.DeleteWebhook(ctx, "ws_ctrl", whRate.ID)

	// 4. Storm breaker pauses after policy threshold.
	pol := models.DefaultPolicy("ws_ctrl")
	pol.Storm = &models.StormPolicy{WindowSeconds: 60, Threshold: 2, PauseSeconds: 300}
	if err := st.UpsertPolicy(ctx, pol); err != nil {
		t.Fatalf("UpsertPolicy: %v", err)
	}
	whStorm := models.Webhook{
		ID: "whk_storm", WorkspaceID: "ws_ctrl", Name: "Storm Hook", URL: srv.URL,
		Enabled: true, PayloadFormat: models.WebhookFormatCompact, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCVEKEV}, CooldownMinutes: 0, MaxPerHour: 100,
		RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, whStorm); err != nil {
		t.Fatalf("UpsertWebhook storm: %v", err)
	}
	s1 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{finding}, "")
	if len(s1) != 1 || s1[0].Status != models.WebhookDeliveryStatusSent {
		t.Fatalf("storm 1 = %+v", s1)
	}
	s2 := disp.DispatchFindings(ctx, "ws_ctrl", host, []models.Finding{f2}, "")
	if len(s2) != 1 || s2[0].Status != models.WebhookDeliveryStatusStormPaused {
		t.Fatalf("storm 2 = %+v, want storm_paused", s2)
	}
	_ = st.DeleteWebhook(ctx, "ws_ctrl", whStorm.ID)

	// 5. Maintenance window defers delivery and enqueues outbox item for after window ends.
	pol.Storm = nil
	_ = st.UpsertPolicy(ctx, pol)
	winEnd := now.Add(time.Hour)
	if err := st.CreateMaintenanceWindow(ctx, models.MaintenanceWindow{
		WorkspaceID: "ws_ctrl", ID: "mwin_1", Scope: models.MaintenanceScopeHost, HostID: host.ID,
		StartsMs: now.Add(-time.Minute).UnixMilli(), EndsMs: winEnd.UnixMilli(),
		Reason: "patching", CreatedBy: "admin", CreatedMs: now.UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateMaintenanceWindow: %v", err)
	}
	whMaint := models.Webhook{
		ID: "whk_maint", WorkspaceID: "ws_ctrl", Name: "Maint Hook", URL: srv.URL,
		Enabled: true, PayloadFormat: models.WebhookFormatNative, MinSeverity: models.SeverityHigh,
		Events: []string{models.WebhookEventCaseOpened}, CooldownMinutes: 0, MaxPerHour: 100,
		RepeatMode: models.WebhookRepeatCooldown, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(ctx, whMaint); err != nil {
		t.Fatalf("UpsertWebhook maint: %v", err)
	}
	beforeHits := hits.Load()
	m1 := disp.DispatchCaseEvent(ctx, "ws_ctrl", models.WebhookEventCaseOpened, host, c, []models.Finding{finding}, nil, "")
	if len(m1) != 1 || m1[0].Status != models.WebhookDeliveryStatusMaintenanceDeferred {
		t.Fatalf("maintenance dispatch = %+v, want maintenance_deferred", m1)
	}
	if hits.Load() != beforeHits {
		t.Fatal("webhook dialed during maintenance window")
	}

	// Claim deferred outbox item once maintenance window expires and deliver via outbox handler.
	now = winEnd.Add(time.Second)
	items, err := st.ClaimPendingDeliveriesByKinds(ctx, []string{models.DeliveryKindCaseWebhook}, now, time.Minute, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("ClaimPendingDeliveriesByKinds = %d, err=%v", len(items), err)
	}
	cancelled, err := disp.DeliverOutboxItemWithOutcome(ctx, items[0])
	if err != nil || cancelled {
		t.Fatalf("DeliverOutboxItemWithOutcome = cancelled=%v err=%v", cancelled, err)
	}
	if hits.Load() != beforeHits+1 {
		t.Fatalf("expected outbox delivery after maintenance end, hits=%d", hits.Load())
	}
}

type webhookReplayTest struct {
	st         *sqlite.SQLiteStore
	db         *sql.DB
	now        time.Time
	dispatcher *webhooks.Dispatcher
	hook       models.Webhook
	host       models.Host
	c          models.Case
	finding    models.Finding
}

func newWebhookReplayTest(t *testing.T, event string, handler http.HandlerFunc) *webhookReplayTest {
	t.Helper()
	path := filepath.Join(t.TempDir(), "webhooks.db")
	st, _, now := openWebhookTestStoreAt(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, host, c, finding := seedWebhookWorkspaceAndCase(t, st, "ws_replay", now)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	hook := models.Webhook{
		ID: "whk_replay", WorkspaceID: c.WorkspaceID, Name: "Replay", URL: srv.URL, Enabled: true,
		Events: []string{event}, PayloadFormat: models.WebhookFormatNative, MinSeverity: models.SeverityHigh,
		SigningSecret: "0123456789abcdef_webhook_signing_key", CooldownMinutes: 30, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.UpsertWebhook(t.Context(), hook); err != nil {
		t.Fatal(err)
	}
	f := &webhookReplayTest{st: st, db: db, now: now, hook: hook, host: host, c: c, finding: finding}
	f.dispatcher = webhooks.NewDispatcherWithOptions(webhooks.DispatcherOptions{
		Store: st, HTTPClient: srv.Client(), Now: func() time.Time { return f.now },
	})
	return f
}

func (f *webhookReplayTest) startMaintenance(t *testing.T) {
	t.Helper()
	if err := f.st.CreateMaintenanceWindow(t.Context(), models.MaintenanceWindow{
		WorkspaceID: f.hook.WorkspaceID, ID: "mwin_replay", Scope: models.MaintenanceScopeHost, HostID: f.host.ID,
		StartsMs: f.now.UnixMilli(), EndsMs: f.now.Add(time.Minute).UnixMilli(),
		Reason: "patching", CreatedBy: "admin", CreatedMs: f.now.UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *webhookReplayTest) pauseStorm(t *testing.T) {
	t.Helper()
	for i := 1; i <= 2; i++ {
		paused, _, _, err := f.st.RecordWebhookStorm(t.Context(), f.hook.WorkspaceID, f.hook.ID, f.now, time.Minute, 2, 5*time.Minute)
		if err != nil || paused != (i == 2) {
			t.Fatalf("storm trigger %d: paused=%v err=%v", i, paused, err)
		}
	}
}

func (f *webhookReplayTest) claim(t *testing.T) models.DeliveryOutboxItem {
	t.Helper()
	kinds := []string{models.DeliveryKindWebhook, models.DeliveryKindCaseWebhook}
	items, err := f.st.ClaimPendingDeliveriesByKinds(t.Context(), kinds, f.now, time.Minute, 2)
	if err != nil || len(items) != 1 {
		t.Fatalf("claimed %d webhook items, want 1, err=%v", len(items), err)
	}
	return items[0]
}

func (f *webhookReplayTest) expectCancellation(t *testing.T) models.DeliveryOutboxItem {
	t.Helper()
	item := f.claim(t)
	cancelled, err := f.dispatcher.DeliverOutboxItemWithOutcome(t.Context(), item)
	if err != nil || !cancelled {
		t.Fatalf("replay cancelled=%v err=%v, want cancellation", cancelled, err)
	}
	if exists, err := f.st.HasDeliveryDedupeKey(t.Context(), item.WorkspaceID, item.DedupeKey); err != nil || exists {
		t.Fatalf("cancelled item still present=%v err=%v", exists, err)
	}
	return item
}

func (f *webhookReplayTest) seedProof(t *testing.T) *models.CaseProof {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hash := "sha256:" + hex.EncodeToString(f.c.MemberHash)
	p := proof.Payload{
		Schema: proof.SchemaVersion, WorkspaceID: f.c.WorkspaceID, CaseID: f.c.ID, HostID: f.host.ID,
		ChangeID: "chg_replay", SnapshotID: "snap_replay", GovernanceEventID: "aud_replay",
		HostRevision: 1, PredicateVersion: 1, VerifierVersion: "v1", Result: "passed",
		MemberHash: hash, EvidenceHash: hash, ObservedAtMs: f.now.UnixMilli(), VerifiedAtMs: f.now.UnixMilli(),
		Predicates: []proof.PredicateResult{{
			ID: "openssl", Family: "package", Status: "passed",
			EvidenceRefs: []proof.EvidenceRef{{Kind: "package", Collector: "packages", ID: "openssl", Hash: hash}},
		}},
	}
	signed, err := proof.Sign(p, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.db.ExecContext(t.Context(), `INSERT INTO case_proofs(
		workspace_id, id, case_id, change_id, snapshot_id, host_revision, predicate_version, verifier_version,
		observed_ms, verified_ms, member_hash, evidence_hash, payload_json, payload_hash, signature_der,
		signing_key_id, governance_event_id, governance_seq, governance_entry_hash)
		VALUES (?, 'prf_replay', ?, ?, ?, 1, 1, 'v1', ?, ?, ?, ?, ?, ?, ?, ?, ?, 42, zeroblob(32))`,
		p.WorkspaceID, p.CaseID, p.ChangeID, p.SnapshotID, p.ObservedAtMs, p.VerifiedAtMs, f.c.MemberHash, f.c.MemberHash,
		signed.PayloadJSON, signed.PayloadHash[:], signed.SignatureDER, signed.SigningKeyID, p.GovernanceEventID)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := f.st.ListCaseProofs(t.Context(), p.WorkspaceID, p.CaseID)
	if err != nil || len(proofs) != 1 {
		t.Fatalf("stored proofs=%d err=%v", len(proofs), err)
	}
	return &proofs[0]
}

type caseEventFaultStore struct {
	store.Store
	fault   string
	advance time.Duration
}

func (s *caseEventFaultStore) ListWebhooks(ctx context.Context, ws string) ([]models.Webhook, error) {
	if s.fault == "ListWebhooks" {
		return nil, errors.New("injected ListWebhooks failure")
	}
	return s.Store.ListWebhooks(ctx, ws)
}

func (s *caseEventFaultStore) EnqueueDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if s.fault == "EnqueueDelivery" {
		return false, errors.New("injected EnqueueDelivery failure")
	}
	return s.Store.EnqueueDelivery(ctx, item)
}

func (s *caseEventFaultStore) MarkDeliverySucceededFenced(ctx context.Context, id string, attempts int, now time.Time) error {
	if s.fault == "MarkDeliverySucceededFenced" {
		return errors.New("injected MarkDeliverySucceededFenced failure")
	}
	return s.Store.MarkDeliverySucceededFenced(ctx, id, attempts, now)
}

func (s *caseEventFaultStore) ClaimPendingDeliveriesByKinds(ctx context.Context, kinds []string, now time.Time, lease time.Duration, limit int) ([]models.DeliveryOutboxItem, error) {
	return s.Store.ClaimPendingDeliveriesByKinds(ctx, kinds, now.Add(s.advance), lease, limit)
}

func TestQueuedCaseVerificationRecoversFromStoreFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fault, status string
		firstRequests int
	}{
		{"ListWebhooks", models.DeliveryStatusPending, 0},
		{"EnqueueDelivery", models.DeliveryStatusPending, 1},
		{"MarkDeliverySucceededFenced", models.DeliveryStatusLeased, 1},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			ctx := t.Context()
			var mu sync.Mutex
			var keys []string
			f := newWebhookReplayTest(t, models.WebhookEventCaseVerified, func(w http.ResponseWriter, r *http.Request) {
				var body webhooks.NativePayload
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				key := r.Header.Get("Idempotency-Key")
				if key == "" || r.Header.Get(webhooks.HeaderDeliveryID) != key || body.DeliveryID != key || body.Proof == nil {
					t.Errorf("verification key=%q header=%q body=%q proof=%v", key, r.Header.Get(webhooks.HeaderDeliveryID), body.DeliveryID, body.Proof)
				}
				mu.Lock()
				defer mu.Unlock()
				keys = append(keys, key)
				if tc.fault == "EnqueueDelivery" && len(keys) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			})
			f.seedProof(t)
			if _, err := f.db.ExecContext(ctx, `UPDATE cases SET state = ?, closed_ms = ? WHERE id = ?`, models.CaseStateVerified, f.now.UnixMilli(), f.c.ID); err != nil {
				t.Fatal(err)
			}
			f.hook.CooldownMinutes = 0
			if err := f.st.UpsertWebhook(ctx, f.hook); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(map[string]string{"case_id": f.c.ID, "host_id": f.host.ID, "event_type": models.WebhookEventCaseVerified})
			if err != nil {
				t.Fatal(err)
			}
			item := models.DeliveryOutboxItem{
				ID: "dlv_verified", WorkspaceID: f.c.WorkspaceID, Kind: models.DeliveryKindCaseWebhook,
				DedupeKey: "case_event:" + f.c.ID + ":case.verified:1", PayloadJSON: string(raw), NextAttemptAt: f.now,
			}
			if ok, err := f.st.EnqueueDelivery(ctx, item); err != nil || !ok {
				t.Fatalf("enqueue verification: ok=%v err=%v", ok, err)
			}
			st := &caseEventFaultStore{Store: f.st, fault: tc.fault}
			srv := api.NewServer(api.Options{Store: st, DisableAnalysisWorkers: true, DisableOutboxWorkers: true, DisableOSVNetwork: true})
			process := func(attempt int, wantStatus string, wantRequests int) {
				t.Helper()
				if n := srv.ProcessDeliveryOutboxOnce(ctx); n != 1 {
					t.Fatalf("claimed %d items, want 1", n)
				}
				var status, lastError string
				var attempts int
				if err := f.db.QueryRowContext(ctx, `SELECT status, attempts, last_error FROM delivery_outbox WHERE id = ?`, item.ID).Scan(&status, &attempts, &lastError); err != nil {
					t.Fatal(err)
				}
				if status != wantStatus || attempts != attempt || (status == models.DeliveryStatusPending && !strings.Contains(lastError, tc.fault)) {
					t.Fatalf("outer event: status=%q attempts=%d error=%q, want %s on attempt %d", status, attempts, lastError, wantStatus, attempt)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(keys) != wantRequests || (len(keys) == 2 && keys[0] != keys[1]) {
					t.Fatalf("delivery IDs = %q, want %d requests with a stable ID", keys, wantRequests)
				}
			}
			process(1, tc.status, tc.firstRequests)
			st.fault = ""
			st.advance = 2 * time.Minute
			process(2, models.DeliveryStatusDelivered, tc.firstRequests+1)
		})
	}
}

func TestClosureEventsBypassMaintenanceAndStormOnDispatchAndRetry(t *testing.T) {
	t.Parallel()
	for _, event := range []string{models.WebhookEventCaseVerified, models.WebhookEventCaseResolved} {
		t.Run(event, func(t *testing.T) {
			ctx := t.Context()
			type request struct {
				headers http.Header
				body    []byte
			}
			var mu sync.Mutex
			var requests []request
			f := newWebhookReplayTest(t, event, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				requests = append(requests, request{r.Header.Clone(), body})
				if len(requests) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			})
			var committed *models.CaseProof
			f.c.State = models.CaseStateClosed
			if event == models.WebhookEventCaseVerified {
				f.c.State = models.CaseStateVerified
				committed = f.seedProof(t)
			}
			if _, err := f.db.ExecContext(ctx, `UPDATE cases SET state = ?, closed_ms = ? WHERE id = ?`, f.c.State, f.now.UnixMilli(), f.c.ID); err != nil {
				t.Fatal(err)
			}
			f.pauseStorm(t)
			f.startMaintenance(t)
			first := f.dispatcher.DispatchCaseEvent(ctx, f.c.WorkspaceID, event, f.host, f.c, nil, committed, "")
			if len(first) != 1 || first[0].HTTPStatus != http.StatusServiceUnavailable {
				t.Fatalf("first delivery = %+v, want HTTP 503 during maintenance and storm pause", first)
			}
			f.now = f.now.Add(10 * time.Second)
			item := f.claim(t)
			if cancelled, err := f.dispatcher.DeliverOutboxItemWithOutcome(ctx, item); err != nil || cancelled {
				t.Fatalf("retry cancelled=%v err=%v", cancelled, err)
			}
			rows, err := f.st.ListWebhookDeliveries(ctx, f.c.WorkspaceID, f.hook.ID, 10)
			if err != nil || len(rows) != 2 || rows[0].ID == rows[1].ID ||
				rows[0].Status != models.WebhookDeliveryStatusSent || rows[1].Status != models.WebhookDeliveryStatusFailed {
				t.Fatalf("want distinct failed and sent attempt rows, got %+v err=%v", rows, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(requests) != 2 {
				t.Fatalf("received %d requests, want 2", len(requests))
			}
			wantID := requests[0].headers.Get(webhooks.HeaderDeliveryID)
			for i, req := range requests {
				h := req.headers
				if err := webhooks.VerifySignature(f.hook.SigningSecret, h.Get(webhooks.HeaderTimestamp), req.body, h.Get(webhooks.HeaderSignature), f.now, webhooks.DefaultMaxSignatureSkew); err != nil {
					t.Fatalf("attempt %d signature: %v", i+1, err)
				}
				var payload webhooks.NativePayload
				if err := json.Unmarshal(req.body, &payload); err != nil {
					t.Fatal(err)
				}
				if payload.Event != event || wantID == "" || payload.DeliveryID != wantID ||
					h.Get(webhooks.HeaderDeliveryID) != wantID || h.Get("Idempotency-Key") != wantID {
					t.Fatalf("attempt %d event=%q delivery=%q headers=%v", i+1, payload.Event, payload.DeliveryID, h)
				}
				if committed != nil && (payload.Proof == nil || payload.Proof.ID != committed.ID ||
					payload.Proof.SigningKeyID != committed.SigningKeyID || payload.Proof.GovernanceSeq != committed.GovernanceSeq) {
					t.Fatalf("attempt %d missing committed proof: %+v", i+1, payload.Proof)
				}
			}
		})
	}
}

func TestMaintenanceDeferredFindingChecksCooldownAndStormOnReplay(t *testing.T) {
	t.Parallel()
	for _, want := range []string{models.WebhookDeliveryStatusCooldownSkipped, models.WebhookDeliveryStatusStormPaused} {
		t.Run(want, func(t *testing.T) {
			ctx := t.Context()
			var hits atomic.Int32
			f := newWebhookReplayTest(t, models.WebhookEventCVEKEV, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
			dispatch := func(wantStatus string) {
				t.Helper()
				got := f.dispatcher.DispatchFindings(ctx, f.host.WorkspaceID, f.host, []models.Finding{f.finding}, "")
				if len(got) != 1 || got[0].Status != wantStatus {
					t.Fatalf("finding dispatch = %+v, want %s", got, wantStatus)
				}
			}
			if want == models.WebhookDeliveryStatusCooldownSkipped {
				dispatch(models.WebhookDeliveryStatusSent)
			}
			before := hits.Load()
			f.startMaintenance(t)
			dispatch(models.WebhookDeliveryStatusMaintenanceDeferred)
			f.now = f.now.Add(2 * time.Minute)
			if want == models.WebhookDeliveryStatusStormPaused {
				f.pauseStorm(t)
			}
			f.expectCancellation(t)
			rows, err := f.st.ListWebhookDeliveries(ctx, f.hook.WorkspaceID, f.hook.ID, 1)
			if err != nil || len(rows) != 1 || rows[0].Status != want || hits.Load() != before {
				t.Fatalf("replay = %+v err=%v requests=%d, want %s without HTTP", rows, err, hits.Load()-before, want)
			}
		})
	}
}

func TestReclaimedMaintenanceDeliveryRespectsStormPause(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var hits atomic.Int32
	f := newWebhookReplayTest(t, models.WebhookEventCVEKEV, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	f.startMaintenance(t)
	got := f.dispatcher.DispatchFindings(ctx, f.host.WorkspaceID, f.host, []models.Finding{f.finding}, "")
	if len(got) != 1 || got[0].Status != models.WebhookDeliveryStatusMaintenanceDeferred {
		t.Fatalf("expected maintenance deferral, got %+v", got)
	}
	f.now = f.now.Add(2 * time.Minute)
	first := f.claim(t)
	if first.Attempts != 1 || first.LeaseUntil == nil {
		t.Fatalf("expected first lease, got %+v", first)
	}
	f.now = first.LeaseUntil.Add(time.Second)
	f.pauseStorm(t)
	reclaimed := f.expectCancellation(t)
	if reclaimed.ID != first.ID || reclaimed.Attempts != 2 {
		t.Fatalf("expected second lease of %s, got %+v", first.ID, reclaimed)
	}
	rows, err := f.st.ListWebhookDeliveries(ctx, f.hook.WorkspaceID, f.hook.ID, 1)
	if err != nil || len(rows) != 1 || rows[0].Status != models.WebhookDeliveryStatusStormPaused || hits.Load() != 0 {
		t.Fatalf("reclaimed delivery = %+v err=%v requests=%d, want storm_paused without HTTP", rows, err, hits.Load())
	}
}

func TestMaintenanceDeliveryRechecksCategoryAndEnforcedFloor(t *testing.T) {
	t.Parallel()
	for _, event := range []string{models.WebhookEventCVEKEV, models.WebhookEventCaseOpened} {
		for _, change := range []string{"category", "workspace floor"} {
			t.Run(event+"/"+change, func(t *testing.T) {
				ctx := t.Context()
				var hits atomic.Int32
				f := newWebhookReplayTest(t, event, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
				ws := f.hook.WorkspaceID
				f.hook.RouteOptions.Categories = []models.FindingCategory{models.CategoryCVE}
				if err := f.st.UpsertWebhook(ctx, f.hook); err != nil {
					t.Fatal(err)
				}
				f.finding.Severity = models.SeverityHigh
				findings := []models.Finding{f.finding}
				if _, err := f.st.UpsertFindings(ctx, ws, f.host.ID, findings, f.now); err != nil {
					t.Fatal(err)
				}
				f.startMaintenance(t)
				var got []models.WebhookDelivery
				if event == models.WebhookEventCaseOpened {
					f.c.Severity = models.SeverityHigh
					if _, err := f.db.ExecContext(ctx, `UPDATE cases SET severity = ? WHERE id = ?`, f.c.Severity, f.c.ID); err != nil {
						t.Fatal(err)
					}
					got = f.dispatcher.DispatchCaseEvent(ctx, ws, event, f.host, f.c, findings, nil, "")
				} else {
					got = f.dispatcher.DispatchFindings(ctx, ws, f.host, findings, "")
				}
				if len(got) != 1 || got[0].Status != models.WebhookDeliveryStatusMaintenanceDeferred {
					t.Fatalf("expected maintenance deferral, got %+v", got)
				}
				if change == "category" {
					f.hook.RouteOptions.Categories = []models.FindingCategory{models.CategoryRuntime}
					if err := f.st.UpsertWebhook(ctx, f.hook); err != nil {
						t.Fatal(err)
					}
				} else {
					policy := models.DefaultPolicy(ws)
					policy.EnforceMinAlertSeverity = true
					policy.MinAlertSeverity = models.SeverityCritical
					if err := f.st.UpsertPolicy(ctx, policy); err != nil {
						t.Fatal(err)
					}
				}
				f.now = f.now.Add(2 * time.Minute)
				f.expectCancellation(t)
				if hits.Load() != 0 {
					t.Fatalf("received %d requests after route changed", hits.Load())
				}
			})
		}
	}
}

func TestDeferredFindingCountsOnceTowardStormAcrossRetries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var hits atomic.Int32
	f := newWebhookReplayTest(t, models.WebhookEventCVEKEV, func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	policy := models.DefaultPolicy(f.hook.WorkspaceID)
	policy.Storm = &models.StormPolicy{WindowSeconds: 60, Threshold: 2, PauseSeconds: 300}
	if err := f.st.UpsertPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	f.startMaintenance(t)
	got := f.dispatcher.DispatchFindings(ctx, f.host.WorkspaceID, f.host, []models.Finding{f.finding}, "")
	if len(got) != 1 || got[0].Status != models.WebhookDeliveryStatusMaintenanceDeferred {
		t.Fatalf("expected maintenance deferral, got %+v", got)
	}
	f.now = f.now.Add(2 * time.Minute)
	item := f.claim(t)
	cancelled, err := f.dispatcher.DeliverOutboxItemWithOutcome(ctx, item)
	if cancelled || err == nil || hits.Load() != 1 {
		t.Fatalf("first HTTP attempt: cancelled=%v err=%v hits=%d", cancelled, err, hits.Load())
	}
	next := f.now.Add(10 * time.Second)
	if dead, err := f.st.MarkDeliveryRetryOrDeadLetterFenced(ctx, item.ID, item.Attempts, err.Error(), next, f.now); err != nil || dead {
		t.Fatalf("schedule retry: dead=%v err=%v", dead, err)
	}
	f.now = next
	if cancelled, err := f.dispatcher.DeliverOutboxItemWithOutcome(ctx, f.claim(t)); cancelled || err != nil || hits.Load() != 2 {
		t.Fatalf("retry: cancelled=%v err=%v hits=%d", cancelled, err, hits.Load())
	}
	_, justPaused, state, err := f.st.RecordWebhookStorm(ctx, f.hook.WorkspaceID, f.hook.ID, f.now, time.Minute, 2, 5*time.Minute)
	if err != nil || !justPaused || state.StormCount != 2 {
		t.Fatalf("next trigger should reach the storm threshold: state=%+v err=%v", state, err)
	}
}

func TestOutboxCancelsStaleCaseDeliveries(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, event string
		state       models.CaseState
		detached    bool
		closed      bool
	}{
		{"detached", models.WebhookEventCaseAcknowledged, models.CaseStateInvestigating, true, false},
		{"opened closed", models.WebhookEventCaseOpened, models.CaseStateClosed, false, true},
		{"reopened closed", models.WebhookEventCaseReopened, models.CaseStateClosed, false, false},
		{"closed timestamp", models.WebhookEventCaseOpened, models.CaseStateOpen, false, true},
		{"verified", models.WebhookEventCaseReopened, models.CaseStateVerified, false, false},
		{"accepted risk", models.WebhookEventCaseOpened, models.CaseStateAcceptedRisk, false, false},
		{"missing proof", models.WebhookEventCaseVerified, models.CaseStateVerified, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			var hits atomic.Int32
			f := newWebhookReplayTest(t, tc.event, func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			})
			first := f.dispatcher.DispatchCaseEvent(ctx, f.c.WorkspaceID, tc.event, f.host, f.c, nil, nil, "")
			if len(first) != 1 || first[0].HTTPStatus != http.StatusServiceUnavailable {
				t.Fatalf("first attempt = %+v", first)
			}
			f.now = f.now.Add(time.Minute)
			if _, err := f.db.ExecContext(ctx, `UPDATE cases SET state = ?, detached_ms = iif(?, ?, NULL), closed_ms = iif(?, ?, NULL) WHERE id = ?`,
				tc.state, tc.detached, f.now.UnixMilli(), tc.closed, f.now.UnixMilli(), f.c.ID); err != nil {
				t.Fatal(err)
			}
			f.expectCancellation(t)
			if hits.Load() != 1 {
				t.Fatalf("received %d requests, want only the original attempt", hits.Load())
			}
		})
	}
}

func TestCaseEventReplayDoesNotDoubleCountStorm(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var hits atomic.Int32
	f := newWebhookReplayTest(t, models.WebhookEventCaseOpened, func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	policy := models.DefaultPolicy(f.host.WorkspaceID)
	policy.Storm = &models.StormPolicy{WindowSeconds: 60, Threshold: 2, PauseSeconds: 300}
	if err := f.st.UpsertPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	first, _ := f.dispatcher.DispatchCaseEventAttempt(ctx, f.c.WorkspaceID, models.WebhookEventCaseOpened, f.host, f.c, []models.Finding{f.finding}, nil, "", "dlv_case_1", true)
	if len(first) != 1 || first[0].HTTPStatus != http.StatusServiceUnavailable || hits.Load() != 1 {
		t.Fatalf("first attempt = %+v hits=%d", first, hits.Load())
	}
	replay, err := f.dispatcher.DispatchCaseEventAttempt(ctx, f.c.WorkspaceID, models.WebhookEventCaseOpened, f.host, f.c, []models.Finding{f.finding}, nil, "", "dlv_case_1", false)
	if err != nil || len(replay) != 1 || replay[0].Status != models.WebhookDeliveryStatusSent || hits.Load() != 2 {
		t.Fatalf("replay = %+v err=%v hits=%d", replay, err, hits.Load())
	}
	state, err := f.st.GetWebhookStorm(ctx, f.hook.WorkspaceID, f.hook.ID)
	if err != nil || state.StormCount != 1 || state.StormPausedUntilMs != 0 {
		t.Fatalf("storm state after replay = %+v err=%v, want count=1 unpaused", state, err)
	}
	// A distinct case's own first attempt counts toward the storm threshold and triggers pause.
	caseB := f.c
	caseB.ID = "cas_batch_b"
	batchB, err := f.dispatcher.DispatchCaseEventAttempt(ctx, f.c.WorkspaceID, models.WebhookEventCaseOpened, f.host, caseB, []models.Finding{f.finding}, nil, "", "dlv_case_2", true)
	if err != nil || len(batchB) != 1 || batchB[0].Status != models.WebhookDeliveryStatusStormPaused || hits.Load() != 2 {
		t.Fatalf("distinct case B = %+v err=%v hits=%d, want storm_paused with no HTTP send", batchB, err, hits.Load())
	}
}
