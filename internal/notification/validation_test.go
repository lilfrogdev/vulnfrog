package notification

import (
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestNormalizeWebhookBearerToken(t *testing.T) {
	t.Parallel()
	limit := strings.Repeat("a", MaxWebhookHeaderValueBytes-len("Bearer "))
	for raw, want := range map[string]string{
		"": "", " \t ": "",
		"tok": "Bearer tok", "\t tok \t": "Bearer tok",
		"Bearer tok": "Bearer tok", "bearer tok": "Bearer tok",
		"Bearer   tok": "Bearer tok", " bEaReR\t tok\t ": "Bearer tok",
		"bearerValue": "Bearer bearerValue", limit: "Bearer " + limit,
	} {
		got, err := NormalizeWebhookBearerToken(raw)
		if err != nil || got != want {
			t.Errorf("normalization mismatch for input length %d: %v", len(raw), err)
		}
	}
	for i, raw := range []string{
		"\rprivate", "pri\nvate", "private\n", "\n", "private\x00", "private\x1f",
		"private\x7f", "private\v", "\fprivate", "********", "****1234",
		"Bearer ****1234", "bearer\t********", "Bearer", "Bearer   ", "BEARER\t",
		"Bearer Bearer tok", "private token", "private\ttoken", "private\u00a0token",
		"\u2003private", "private\u009ftoken", limit + "x",
	} {
		got, err := NormalizeWebhookBearerToken(raw)
		if err == nil || got != "" {
			t.Errorf("invalid input %d was accepted", i)
		} else if strings.Contains(err.Error(), raw) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "****") {
			t.Errorf("error for input %d exposed the token", i)
		}
	}
}

func TestWebhookCredentialHeaderIsolation(t *testing.T) {
	t.Parallel()
	existing := models.Webhook{
		URL:     "https://hooks.example.com",
		Headers: map[string]string{"aUTHORIZATION": "Bearer old-credential", "X-Team": "ops"},
	}
	wh := existing
	token := "abcd"
	if err := ApplyWebhookCredentials(&wh, &existing, nil, false, nil, &token); err != nil {
		t.Fatal(err)
	}
	if len(wh.Headers) != 2 || wh.Headers["Authorization"] != "Bearer abcd" || wh.Headers["X-Team"] != "ops" {
		t.Fatal("did not replace Authorization case-insensitively")
	}
	if existing.Headers["aUTHORIZATION"] != "Bearer old-credential" || len(existing.Headers) != 2 {
		t.Fatal("modified existing headers in place")
	}
	if MaskWebhookSecrets(wh).Headers["Authorization"] != "********" {
		t.Fatal("short token was not fully masked")
	}
	lowerBearer := models.Webhook{Headers: map[string]string{"authorization": "bearer abcd"}}
	if MaskWebhookSecrets(lowerBearer).Headers["authorization"] != "********" {
		t.Fatal("lowercase short bearer token was not fully masked")
	}
	input := map[string]string{"X-Team": "new"}
	wh.URL += "/new"
	if err := ApplyWebhookCredentials(&wh, &existing, nil, false, input, &token); err != nil {
		t.Fatal(err)
	}
	if len(input) != 1 || wh.Headers["X-Team"] != "new" || wh.Headers["Authorization"] != "Bearer abcd" {
		t.Fatal("explicit headers were lost or modified in place")
	}
}

func TestValidFindingCategory(t *testing.T) {
	for _, cat := range AllowedFindingCategories() {
		if !ValidFindingCategory(cat) {
			t.Fatalf("ValidFindingCategory(%q) = false, want true", cat)
		}
	}
	for _, cat := range []models.FindingCategory{"", "unknown", "CVE", " cve ", "host_offline"} {
		if ValidFindingCategory(cat) {
			t.Fatalf("ValidFindingCategory(%q) = true, want false", cat)
		}
	}
}

func TestValidateCategories(t *testing.T) {
	got, err := ValidateCategories(nil)
	if err != nil || got != nil {
		t.Fatalf("nil categories = (%v, %v), want (nil, nil)", got, err)
	}
	got, err = ValidateCategories([]models.FindingCategory{})
	if err != nil || got != nil {
		t.Fatalf("empty categories = (%v, %v), want (nil, nil)", got, err)
	}
	all := AllowedFindingCategories()
	allWrapped := make([]models.FindingCategory, len(all))
	for i, cat := range all {
		allWrapped[i] = models.FindingCategory(" " + strings.ToUpper(string(cat)) + " ")
	}
	got, err = ValidateCategories(allWrapped)
	if err != nil {
		t.Fatalf("ValidateCategories(all upper) error: %v", err)
	}
	if len(got) != len(all) {
		t.Fatalf("ValidateCategories returned %d categories, want %d", len(got), len(all))
	}
	for i := range all {
		if got[i] != all[i] {
			t.Fatalf("ValidateCategories[%d] = %q, want %q", i, got[i], all[i])
		}
	}
	got, err = ValidateCategories([]models.FindingCategory{"cve", " SSH ", "cve", "CVE", "ssh", "tls"})
	if err != nil {
		t.Fatalf("dedupe validation error: %v", err)
	}
	want := []models.FindingCategory{models.CategoryCVE, models.CategorySSH, models.CategoryTLS}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("dedupe result = %v, want %v", got, want)
	}
	if _, err := ValidateCategories([]models.FindingCategory{models.CategoryCVE, "unknown"}); err == nil {
		t.Fatal("expected unknown category error")
	}
	if _, err := ValidateCategories([]models.FindingCategory{""}); err == nil {
		t.Fatal("expected empty category error")
	}
	if _, err := ValidateCategories([]models.FindingCategory{"   "}); err == nil {
		t.Fatal("expected whitespace category error")
	}
}

func TestValidateHostTagSelector(t *testing.T) {
	got, err := ValidateHostTagSelector(nil)
	if err != nil || got != nil {
		t.Fatalf("nil selector = (%v, %v), want (nil, nil)", got, err)
	}
	got, err = ValidateHostTagSelector(map[string]string{})
	if err != nil || got != nil {
		t.Fatalf("empty selector = (%v, %v), want (nil, nil)", got, err)
	}
	input := map[string]string{"env": "prod", "maintenance": ""}
	got, err = ValidateHostTagSelector(input)
	if err != nil {
		t.Fatalf("valid selector error: %v", err)
	}
	if got["env"] != "prod" || got["maintenance"] != "" {
		t.Fatalf("selector copy = %v", got)
	}
	got["env"] = "mutated"
	if input["env"] != "prod" {
		t.Fatal("ValidateHostTagSelector did not return a clean copy")
	}
	for _, bad := range []map[string]string{
		{"": "x"},
		{"bad key": "x"},
		{"env": "bad\nvalue"},
		{strings.Repeat("a", models.MaxHostTagKeyLen+1): "x"},
	} {
		if _, err := ValidateHostTagSelector(bad); err == nil {
			t.Fatalf("expected validation error for selector %v", bad)
		}
	}
}

func TestValidateRouteOptions(t *testing.T) {
	if err := ValidateRouteOptions(nil); err != nil {
		t.Fatalf("nil options error: %v", err)
	}
	opts := &models.RouteOptions{
		HostTags:       map[string]string{"env": "prod", "maintenance": ""},
		Categories:     append([]models.FindingCategory{models.CategoryCVE}, AllowedFindingCategories()...),
		TimeoutSeconds: intPtr(30),
		PayloadMode:    "  COMPACT ",
	}
	if err := ValidateRouteOptions(opts); err != nil {
		t.Fatalf("valid route options error: %v", err)
	}
	if opts.PayloadMode != PayloadModeCompact {
		t.Fatalf("PayloadMode = %q, want compact", opts.PayloadMode)
	}
	if len(opts.Categories) != 11 {
		t.Fatalf("Categories length = %d, want 11 deduplicated", len(opts.Categories))
	}
	if opts.Categories[0] != models.CategoryCVE {
		t.Fatalf("first category = %q, want cve preserved", opts.Categories[0])
	}
	if opts.HostTags["maintenance"] != "" {
		t.Fatalf("empty tag selector value not preserved: %v", opts.HostTags)
	}

	for _, mode := range []string{"", "standard", "compact", " STANDARD "} {
		if err := ValidateRouteOptions(&models.RouteOptions{PayloadMode: mode}); err != nil {
			t.Fatalf("PayloadMode %q rejected: %v", mode, err)
		}
	}
	for _, mode := range []string{"full", "tiny", "standard compact"} {
		if err := ValidateRouteOptions(&models.RouteOptions{PayloadMode: mode}); err == nil {
			t.Fatalf("PayloadMode %q accepted, want error", mode)
		}
	}

	for _, timeout := range []int{1, 10, 30} {
		if err := ValidateRouteOptions(&models.RouteOptions{TimeoutSeconds: intPtr(timeout)}); err != nil {
			t.Fatalf("timeout %d rejected: %v", timeout, err)
		}
	}
	for _, timeout := range []int{-1, 0, 31, 1000} {
		if err := ValidateRouteOptions(&models.RouteOptions{TimeoutSeconds: intPtr(timeout)}); err == nil {
			t.Fatalf("timeout %d accepted, want error", timeout)
		}
	}

	if err := ValidateRouteOptions(&models.RouteOptions{Categories: []models.FindingCategory{"nope"}}); err == nil {
		t.Fatal("unknown category accepted")
	}
	if err := ValidateRouteOptions(&models.RouteOptions{HostTags: map[string]string{"bad key": "x"}}); err == nil {
		t.Fatal("unsafe host tag key accepted")
	}

	normalized := &models.RouteOptions{PayloadMode: " Standard "}
	if err := ValidateRouteOptions(normalized); err != nil {
		t.Fatalf("standard mode error: %v", err)
	}
	if normalized.PayloadMode != PayloadModeStandard {
		t.Fatalf("PayloadMode = %q, want standard", normalized.PayloadMode)
	}
}

func TestValidateAlertCooldown(t *testing.T) {
	if err := ValidateAlertCooldown(nil); err != nil {
		t.Fatalf("nil cooldown error: %v", err)
	}
	for _, v := range []int{0, 1, 60, 43200} {
		if err := ValidateAlertCooldown(intPtr(v)); err != nil {
			t.Fatalf("cooldown %d rejected: %v", v, err)
		}
	}
	for _, v := range []int{-1, 43201} {
		if err := ValidateAlertCooldown(intPtr(v)); err == nil {
			t.Fatalf("cooldown %d accepted, want error", v)
		}
	}
}

func TestValidateStormPolicy(t *testing.T) {
	if err := ValidateStormPolicy(nil); err != nil {
		t.Fatalf("nil storm error: %v", err)
	}
	if err := ValidateStormPolicy(&models.StormPolicy{WindowSeconds: 10, Threshold: 2, PauseSeconds: 30}); err != nil {
		t.Fatalf("min storm rejected: %v", err)
	}
	if err := ValidateStormPolicy(&models.StormPolicy{WindowSeconds: 3600, Threshold: 1000, PauseSeconds: 86400}); err != nil {
		t.Fatalf("max storm rejected: %v", err)
	}
	bad := []models.StormPolicy{
		{WindowSeconds: 9, Threshold: 20, PauseSeconds: 900},
		{WindowSeconds: 3601, Threshold: 20, PauseSeconds: 900},
		{WindowSeconds: 60, Threshold: 1, PauseSeconds: 900},
		{WindowSeconds: 60, Threshold: 1001, PauseSeconds: 900},
		{WindowSeconds: 60, Threshold: 20, PauseSeconds: 29},
		{WindowSeconds: 60, Threshold: 20, PauseSeconds: 86401},
		{},
	}
	for _, storm := range bad {
		if err := ValidateStormPolicy(&storm); err == nil {
			t.Fatalf("storm %+v accepted, want error", storm)
		}
	}
}

func TestValidateNotificationAttemptsAndRetry(t *testing.T) {
	if err := ValidateNotificationMaxAttempts(nil); err != nil {
		t.Fatalf("nil attempts error: %v", err)
	}
	for _, v := range []int{1, 5, 10} {
		if err := ValidateNotificationMaxAttempts(intPtr(v)); err != nil {
			t.Fatalf("attempts %d rejected: %v", v, err)
		}
	}
	for _, v := range []int{-1, 0, 11} {
		if err := ValidateNotificationMaxAttempts(intPtr(v)); err == nil {
			t.Fatalf("attempts %d accepted, want error", v)
		}
	}

	if err := ValidateNotificationRetrySeconds(nil); err != nil {
		t.Fatalf("nil retry seconds error: %v", err)
	}
	for _, v := range []int{1, 5, 300} {
		if err := ValidateNotificationRetrySeconds(intPtr(v)); err != nil {
			t.Fatalf("retry seconds %d rejected: %v", v, err)
		}
	}
	for _, v := range []int{-1, 0, 301} {
		if err := ValidateNotificationRetrySeconds(intPtr(v)); err == nil {
			t.Fatalf("retry seconds %d accepted, want error", v)
		}
	}
}

func TestValidateVerificationFreshnessMinutes(t *testing.T) {
	if err := ValidateVerificationFreshnessMinutes(nil); err != nil {
		t.Fatalf("nil freshness error: %v", err)
	}
	for _, v := range []int{1, 10, 15} {
		if err := ValidateVerificationFreshnessMinutes(intPtr(v)); err != nil {
			t.Fatalf("freshness %d rejected: %v", v, err)
		}
	}
	for _, v := range []int{-1, 0, 16, 60} {
		if err := ValidateVerificationFreshnessMinutes(intPtr(v)); err == nil {
			t.Fatalf("freshness %d accepted, want error", v)
		}
	}
}

func TestValidatePromptTemplate(t *testing.T) {
	valid := []string{
		"",
		"plain static prompt",
		"{{case_id}} {{resource_uri}} {{severity}} {{event}} {{workspace_id}} {{mcp_resource}}",
		"Case {{ case_id }} severity {{severity}}",
	}
	for _, tmpl := range valid {
		if err := ValidatePromptTemplate(tmpl); err != nil {
			t.Fatalf("ValidatePromptTemplate(%q) error: %v", tmpl, err)
		}
	}

	untrusted := []string{
		"{{title}}",
		"{{host}}",
		"{{hostname}}",
		"{{host_id}}",
		"{{description}}",
		"{{remediation}}",
		"{{remediation_cmd}}",
		"{{fingerprint}}",
		"{{rule_id}}",
		"{{mcp_token}}",
		"{{mcp_url}}",
		"{{}}",
		"{{   }}",
		"{{case_id}} {{host}}",
	}
	for _, tmpl := range untrusted {
		err := ValidatePromptTemplate(tmpl)
		if err == nil {
			t.Fatalf("ValidatePromptTemplate(%q) = nil, want error", tmpl)
		}
		if !strings.Contains(err.Error(), "untrusted placeholder") {
			t.Fatalf("ValidatePromptTemplate(%q) error = %q, want untrusted placeholder", tmpl, err.Error())
		}
	}

	malformed := []string{
		"case_id}}",
		"{{case_id",
		"{{case_id {{severity}}}}",
		"{{case_id {{severity}}",
		"{{severity}}}}",
	}
	for _, tmpl := range malformed {
		err := ValidatePromptTemplate(tmpl)
		if err == nil {
			t.Fatalf("ValidatePromptTemplate(%q) = nil, want error", tmpl)
		}
		if strings.Contains(err.Error(), "untrusted placeholder") {
			t.Fatalf("ValidatePromptTemplate(%q) should fail as malformed, got %q", tmpl, err.Error())
		}
	}

	if err := ValidatePromptTemplate("{{case_id}} literal }} after"); err == nil {
		t.Fatal("stray closing delimiter after placeholder accepted")
	}
}
