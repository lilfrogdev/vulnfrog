package notification

import (
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func intPtr(v int) *int { return &v }

func TestMatchesHostTags(t *testing.T) {
	tags := map[string]string{"env": "prod", "team": "sec", "empty": ""}
	cases := []struct {
		name     string
		selector map[string]string
		hostTags map[string]string
		want     bool
	}{
		{name: "empty selector matches everything", selector: nil, hostTags: nil, want: true},
		{name: "empty selector matches populated host", selector: map[string]string{}, hostTags: tags, want: true},
		{name: "exact match", selector: map[string]string{"env": "prod"}, hostTags: tags, want: true},
		{name: "all tags must match", selector: map[string]string{"env": "prod", "team": "sec"}, hostTags: tags, want: true},
		{name: "value mismatch", selector: map[string]string{"env": "dev"}, hostTags: tags, want: false},
		{name: "key presence empty value", selector: map[string]string{"empty": ""}, hostTags: tags, want: true},
		{name: "key presence for populated key", selector: map[string]string{"env": ""}, hostTags: tags, want: true},
		{name: "missing key", selector: map[string]string{"region": "us"}, hostTags: tags, want: false},
		{name: "missing key with empty value", selector: map[string]string{"region": ""}, hostTags: tags, want: false},
		{name: "nil host tags with selector", selector: map[string]string{"env": "prod"}, hostTags: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MatchesHostTags(tc.selector, tc.hostTags); got != tc.want {
				t.Fatalf("MatchesHostTags(%v, %v) = %v, want %v", tc.selector, tc.hostTags, got, tc.want)
			}
		})
	}
}

func TestMatchesCategory(t *testing.T) {
	cases := []struct {
		name       string
		categories []models.FindingCategory
		cat        models.FindingCategory
		want       bool
	}{
		{name: "empty categories matches cve", categories: nil, cat: models.CategoryCVE, want: true},
		{name: "empty categories matches empty category", categories: nil, cat: "", want: true},
		{name: "empty categories matches whitespace category", categories: []models.FindingCategory{}, cat: "  ", want: true},
		{name: "matching category", categories: []models.FindingCategory{models.CategorySSH, models.CategoryCVE}, cat: models.CategoryCVE, want: true},
		{name: "non-matching category", categories: []models.FindingCategory{models.CategorySSH}, cat: models.CategoryCVE, want: false},
		{name: "case insensitive trimmed match", categories: []models.FindingCategory{" CVE "}, cat: "cve", want: true},
		{name: "empty category excluded by restricted channel", categories: []models.FindingCategory{models.CategorySSH}, cat: "", want: false},
		{name: "whitespace category excluded by restricted channel", categories: []models.FindingCategory{models.CategorySSH}, cat: "   ", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MatchesCategory(tc.categories, tc.cat); got != tc.want {
				t.Fatalf("MatchesCategory(%v, %q) = %v, want %v", tc.categories, tc.cat, got, tc.want)
			}
		})
	}
}

func TestMatchesFinding(t *testing.T) {
	opts := models.RouteOptions{
		HostTags:   map[string]string{"env": "prod"},
		Categories: []models.FindingCategory{models.CategoryCVE},
	}
	hostTags := map[string]string{"env": "prod"}
	if !MatchesFinding(opts, hostTags, models.Finding{Category: models.CategoryCVE}) {
		t.Fatal("expected matching finding")
	}
	if MatchesFinding(opts, map[string]string{"env": "dev"}, models.Finding{Category: models.CategoryCVE}) {
		t.Fatal("expected host tag mismatch to reject finding")
	}
	if MatchesFinding(opts, hostTags, models.Finding{Category: models.CategorySSH}) {
		t.Fatal("expected category mismatch to reject finding")
	}
	if MatchesFinding(opts, hostTags, models.Finding{}) {
		t.Fatal("expected empty category to be rejected by restricted route")
	}
}

func TestFilterFindings(t *testing.T) {
	findings := []models.Finding{
		{ID: "1", Category: models.CategoryCVE},
		{ID: "2", Category: models.CategorySSH},
		{ID: "3", Category: models.CategoryCVE},
		{ID: "4", Category: ""},
	}
	opts := models.RouteOptions{Categories: []models.FindingCategory{models.CategoryCVE}}
	got := FilterFindings(opts, map[string]string{"env": "prod"}, findings)
	if len(got) != 2 || got[0].ID != "1" || got[1].ID != "3" {
		t.Fatalf("FilterFindings = %+v, want findings 1 and 3 in order", got)
	}
	all := FilterFindings(models.RouteOptions{}, nil, findings)
	if len(all) != len(findings) {
		t.Fatalf("unrestricted FilterFindings returned %d findings, want %d", len(all), len(findings))
	}
	mismatched := FilterFindings(models.RouteOptions{HostTags: map[string]string{"env": "prod"}}, map[string]string{"env": "dev"}, findings)
	if mismatched != nil {
		t.Fatalf("FilterFindings with mismatched host tags = %v, want nil", mismatched)
	}
}

func TestMaxSeverity(t *testing.T) {
	cases := []struct {
		name     string
		findings []models.Finding
		want     models.Severity
	}{
		{name: "empty", findings: nil, want: ""},
		{name: "only unknown severities", findings: []models.Finding{{Severity: "unknown"}, {Severity: ""}}, want: ""},
		{name: "mixed", findings: []models.Finding{{Severity: models.SeverityLow}, {Severity: models.SeverityCritical}, {Severity: models.SeverityMedium}}, want: models.SeverityCritical},
		{name: "info ranks lowest", findings: []models.Finding{{Severity: models.SeverityInfo}}, want: models.SeverityInfo},
		{name: "high beats medium and low", findings: []models.Finding{{Severity: models.SeverityLow}, {Severity: models.SeverityHigh}, {Severity: models.SeverityMedium}}, want: models.SeverityHigh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MaxSeverity(tc.findings); got != tc.want {
				t.Fatalf("MaxSeverity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEffectiveThreshold(t *testing.T) {
	cases := []struct {
		name             string
		targetMin        models.Severity
		workspaceDefault models.Severity
		workspaceMin     models.Severity
		enforceFloor     bool
		want             models.Severity
	}{
		{name: "target wins legacy", targetMin: models.SeverityLow, workspaceDefault: models.SeverityCritical, workspaceMin: models.SeverityCritical, enforceFloor: false, want: models.SeverityLow},
		{name: "workspace default when no target", targetMin: "", workspaceDefault: models.SeverityMedium, workspaceMin: models.SeverityHigh, enforceFloor: false, want: models.SeverityMedium},
		{name: "workspace min when default invalid", targetMin: "", workspaceDefault: "bogus", workspaceMin: models.SeverityLow, enforceFloor: false, want: models.SeverityLow},
		{name: "fallback high", targetMin: "", workspaceDefault: "", workspaceMin: "", enforceFloor: false, want: models.SeverityHigh},
		{name: "info default is invalid alert severity so falls back", targetMin: "", workspaceDefault: models.SeverityInfo, workspaceMin: "", enforceFloor: false, want: models.SeverityHigh},
		{name: "floor raises target", targetMin: models.SeverityLow, workspaceDefault: models.SeverityLow, workspaceMin: models.SeverityHigh, enforceFloor: true, want: models.SeverityHigh},
		{name: "floor raises workspace default", targetMin: "", workspaceDefault: models.SeverityMedium, workspaceMin: models.SeverityHigh, enforceFloor: true, want: models.SeverityHigh},
		{name: "floor does not lower strict target", targetMin: models.SeverityCritical, workspaceDefault: models.SeverityLow, workspaceMin: models.SeverityHigh, enforceFloor: true, want: models.SeverityCritical},
		{name: "floor equal rank unchanged", targetMin: models.SeverityHigh, workspaceMin: models.SeverityHigh, enforceFloor: true, want: models.SeverityHigh},
		{name: "normalizes case and whitespace", targetMin: "  MeDiUm ", workspaceDefault: "", workspaceMin: " HIGH ", enforceFloor: true, want: models.SeverityHigh},
		{name: "normalizes target only", targetMin: " LOW ", workspaceDefault: "", workspaceMin: "", enforceFloor: false, want: models.SeverityLow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EffectiveThreshold(tc.targetMin, tc.workspaceDefault, tc.workspaceMin, tc.enforceFloor); got != tc.want {
				t.Fatalf("EffectiveThreshold(%q, %q, %q, %v) = %q, want %q", tc.targetMin, tc.workspaceDefault, tc.workspaceMin, tc.enforceFloor, got, tc.want)
			}
		})
	}
}

func TestEffectiveTimeout(t *testing.T) {
	if got := EffectiveTimeout(models.RouteOptions{}); got != DefaultTimeoutSeconds*time.Second {
		t.Fatalf("nil timeout = %v, want %v", got, DefaultTimeoutSeconds*time.Second)
	}
	if got := EffectiveTimeout(models.RouteOptions{TimeoutSeconds: intPtr(1)}); got != time.Second {
		t.Fatalf("min timeout = %v, want 1s", got)
	}
	if got := EffectiveTimeout(models.RouteOptions{TimeoutSeconds: intPtr(30)}); got != 30*time.Second {
		t.Fatalf("max timeout = %v, want 30s", got)
	}
	for _, bad := range []int{0, -1, 31, 100} {
		if got := EffectiveTimeout(models.RouteOptions{TimeoutSeconds: intPtr(bad)}); got != DefaultTimeoutSeconds*time.Second {
			t.Fatalf("out of range timeout %d = %v, want default", bad, got)
		}
	}
}

func TestEffectivePayloadMode(t *testing.T) {
	cases := []struct {
		mode string
		want string
	}{
		{"", PayloadModeStandard},
		{"standard", PayloadModeStandard},
		{"compact", PayloadModeCompact},
		{"  COMPACT ", PayloadModeCompact},
		{"other", PayloadModeStandard},
	}
	for _, tc := range cases {
		if got := EffectivePayloadMode(models.RouteOptions{PayloadMode: tc.mode}); got != tc.want {
			t.Fatalf("EffectivePayloadMode(%q) = %q, want %q", tc.mode, got, tc.want)
		}
	}
}

func TestEffectiveStormPolicy(t *testing.T) {
	window, threshold, pause := EffectiveStormPolicy(nil)
	if window != DefaultStormWindowSeconds*time.Second || threshold != DefaultStormThreshold || pause != DefaultStormPauseSeconds*time.Second {
		t.Fatalf("nil policy = (%v, %d, %v), want defaults", window, threshold, pause)
	}
	empty := &models.Policy{}
	window, threshold, pause = EffectiveStormPolicy(empty)
	if window != DefaultStormWindowSeconds*time.Second || threshold != DefaultStormThreshold || pause != DefaultStormPauseSeconds*time.Second {
		t.Fatalf("nil storm = (%v, %d, %v), want defaults", window, threshold, pause)
	}
	override := &models.Policy{PolicyOptions: models.PolicyOptions{Storm: &models.StormPolicy{WindowSeconds: 120, Threshold: 50, PauseSeconds: 1800}}}
	window, threshold, pause = EffectiveStormPolicy(override)
	if window != 120*time.Second || threshold != 50 || pause != 1800*time.Second {
		t.Fatalf("override storm = (%v, %d, %v), want (2m, 50, 30m)", window, threshold, pause)
	}
	partial := &models.Policy{PolicyOptions: models.PolicyOptions{Storm: &models.StormPolicy{WindowSeconds: 0, Threshold: 7, PauseSeconds: 0}}}
	window, threshold, pause = EffectiveStormPolicy(partial)
	if window != DefaultStormWindowSeconds*time.Second || threshold != 7 || pause != DefaultStormPauseSeconds*time.Second {
		t.Fatalf("partial storm = (%v, %d, %v), want window and pause defaults with threshold 7", window, threshold, pause)
	}
}

func TestEffectiveNotificationPolicyHelpers(t *testing.T) {
	if got := EffectiveMaxAttempts(nil); got != DefaultNotificationMaxAttempts {
		t.Fatalf("nil max attempts = %d, want %d", got, DefaultNotificationMaxAttempts)
	}
	if got := EffectiveMaxAttempts(&models.Policy{PolicyOptions: models.PolicyOptions{NotificationMaxAttempts: intPtr(3)}}); got != 3 {
		t.Fatalf("configured max attempts = %d, want 3", got)
	}
	for _, bad := range []int{0, -1, 11} {
		if got := EffectiveMaxAttempts(&models.Policy{PolicyOptions: models.PolicyOptions{NotificationMaxAttempts: intPtr(bad)}}); got != DefaultNotificationMaxAttempts {
			t.Fatalf("out of range max attempts %d = %d, want default", bad, got)
		}
	}

	if got := EffectiveRetryDelay(nil); got != DefaultNotificationRetrySeconds*time.Second {
		t.Fatalf("nil retry delay = %v, want default", got)
	}
	if got := EffectiveRetryDelay(&models.Policy{PolicyOptions: models.PolicyOptions{NotificationRetrySeconds: intPtr(300)}}); got != 300*time.Second {
		t.Fatalf("configured retry delay = %v, want 300s", got)
	}
	for _, bad := range []int{0, -1, 301} {
		if got := EffectiveRetryDelay(&models.Policy{PolicyOptions: models.PolicyOptions{NotificationRetrySeconds: intPtr(bad)}}); got != DefaultNotificationRetrySeconds*time.Second {
			t.Fatalf("out of range retry delay %d = %v, want default", bad, got)
		}
	}
}

func TestEffectiveVerificationFreshness(t *testing.T) {
	cases := []struct {
		name string
		val  *int
		want time.Duration
	}{
		{name: "nil policy", val: nil, want: 15 * time.Minute},
		{name: "nil value", val: nil, want: 15 * time.Minute},
		{name: "zero defaults", val: intPtr(0), want: 15 * time.Minute},
		{name: "negative defaults", val: intPtr(-3), want: 15 * time.Minute},
		{name: "stricter 5 minutes", val: intPtr(5), want: 5 * time.Minute},
		{name: "minimum 1 minute", val: intPtr(1), want: time.Minute},
		{name: "max 15 minutes", val: intPtr(15), want: 15 * time.Minute},
		{name: "above max clamps to 15", val: intPtr(60), want: 15 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := &models.Policy{PolicyOptions: models.PolicyOptions{VerificationFreshnessMinutes: tc.val}}
			if tc.name == "nil policy" {
				policy = nil
			}
			if got := EffectiveVerificationFreshness(policy); got != tc.want {
				t.Fatalf("EffectiveVerificationFreshness = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAllowedCategoriesMutationIsolation(t *testing.T) {
	got := AllowedFindingCategories()
	if len(got) != 11 {
		t.Fatalf("AllowedFindingCategories returned %d entries, want 11", len(got))
	}
	got[0] = "mutated"
	if fresh := AllowedFindingCategories(); fresh[0] == "mutated" {
		t.Fatal("AllowedFindingCategories did not return a fresh slice")
	}
}
