package externalscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestValidateJSONBounds(t *testing.T) {
	if err := ValidateJSONBounds([]byte(`{"a":[1,2,{"b":"ok"}]}`), MaxJSONDepth, MaxStringBytes); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	deep := strings.Repeat(`{"a":`, MaxJSONDepth+1) + `1` + strings.Repeat(`}`, MaxJSONDepth+1)
	if err := ValidateJSONBounds([]byte(deep), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("deep JSON error = %v, want ErrLimitExceeded", err)
	}
	long := `{"a":"` + strings.Repeat("x", MaxStringBytes+1) + `"}`
	if err := ValidateJSONBounds([]byte(long), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("long string error = %v, want ErrLimitExceeded", err)
	}
	for _, raw := range []string{`{} {}`, `{"a":1} trailing`, `{"a":`, ``, `   `} {
		if err := ValidateJSONBounds([]byte(raw), MaxJSONDepth, MaxStringBytes); err == nil {
			t.Fatalf("expected error for %q", raw)
		}
	}
}

func TestParsePURL(t *testing.T) {
	cases := []struct {
		raw, typ, ns, name, version, eco, arch, distro string
	}{
		{"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2", "rpm", "redhat", "openssl", "3.0.7-24.el9", "rpm", "x86_64", "rhel-9.2"},
		{"pkg:deb/ubuntu/openssl@1.1.1f-1ubuntu2?arch=amd64&distro=ubuntu-20.04", "deb", "ubuntu", "openssl", "1.1.1f-1ubuntu2", "ubuntu", "amd64", "ubuntu-20.04"},
		{"pkg:apk/alpine/musl@1.2.3-r0?arch=x86_64&distro=alpine-3.18", "apk", "alpine", "musl", "1.2.3-r0", "alpine", "x86_64", "alpine-3.18"},
		{"pkg:golang/github.com/foo/bar@v1.2.3", "golang", "github.com/foo", "bar", "v1.2.3", "golang", "", ""},
		{"pkg:npm/%40angular/core@17.0.0", "npm", "@angular", "core", "17.0.0", "npm", "", ""},
		{"pkg:pypi/requests@2.31.0", "pypi", "", "requests", "2.31.0", "pypi", "", ""},
		{"pkg:oci/nginx@sha256:abc123?repository_url=registry.example.com/nginx&tag=latest", "oci", "", "nginx", "sha256:abc123", "oci", "", ""},
	}
	for _, tc := range cases {
		p, err := ParsePURL(tc.raw)
		if err != nil {
			t.Fatalf("ParsePURL(%q): %v", tc.raw, err)
		}
		if p.Type != tc.typ || p.Namespace != tc.ns || p.Name != tc.name || p.Version != tc.version || p.Ecosystem() != tc.eco || p.Arch() != tc.arch || p.Distro() != tc.distro {
			t.Fatalf("ParsePURL(%q) = %+v", tc.raw, p)
		}
	}
	for _, raw := range []string{"", "http://example.com", "pkg:", "pkg:rpm/", "pkg:rpm/foo@1?bad"} {
		if _, err := ParsePURL(raw); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ParsePURL(%q) error = %v, want ErrInvalidInput", raw, err)
		}
	}
}

func sarifReportJSON(results []map[string]any, rules []map[string]any) []byte {
	doc := map[string]any{
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "trivy", "rules": rules}},
			"results": results,
		}},
	}
	b, _ := json.Marshal(doc)
	return b
}

func TestEvaluateTrivySARIFPolicyAndParsing(t *testing.T) {
	rules := []map[string]any{
		{
			"id":         "CVE-2024-0001",
			"properties": map[string]any{"security-severity": "9.8", "tags": []string{"security", "CVE-2024-0001"}},
		},
		{
			"id":                   "CVE-2024-0002",
			"defaultConfiguration": map[string]any{"level": "warning"},
			"properties":           map[string]any{"tags": []string{"medium"}},
		},
	}
	results := []map[string]any{
		{
			"ruleId":    "CVE-2024-0001",
			"ruleIndex": 0,
			"level":     "error",
			"message":   map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.7\nFixed Version: 3.0.8"},
			"properties": map[string]any{
				"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64&distro=rhel-9.2",
			},
		},
		{
			"ruleId":    "CVE-2024-0002",
			"ruleIndex": 1,
			"level":     "warning",
			"message":   map[string]any{"text": "some finding without package identity"},
		},
	}
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityHigh},
		Report: sarifReportJSON(results, rules),
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if resp.Decision != DecisionFail || !resp.Complete {
		t.Fatalf("decision=%s complete=%v", resp.Decision, resp.Complete)
	}
	if resp.Summary.Critical != 1 || resp.Summary.Medium != 1 {
		t.Fatalf("summary=%+v", resp.Summary)
	}
	if len(resp.Violations) != 1 {
		t.Fatalf("violations=%+v", resp.Violations)
	}
	v := resp.Violations[0]
	if v.ID != "CVE-2024-0001" || v.Severity != models.SeverityCritical || v.PackageName != "openssl" || v.Version != "3.0.7" || v.FixedVersion != "3.0.8" || v.Ecosystem != "rpm" {
		t.Fatalf("violation=%+v", v)
	}

	passResp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityCritical},
		Report: sarifReportJSON([]map[string]any{{
			"ruleId": "CVE-2024-0002", "ruleIndex": 1, "level": "warning", "message": map[string]any{"text": "low"},
		}}, rules),
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate pass: %v", err)
	}
	if passResp.Decision != DecisionPass || !passResp.Complete || len(passResp.Violations) != 0 {
		t.Fatalf("pass resp=%+v", passResp)
	}
}

func TestEvaluateFailOnKEVUnavailableReason(t *testing.T) {
	rules := []map[string]any{{"id": "CVE-2024-0002", "properties": map[string]any{"security-severity": "2.0"}}}
	report := sarifReportJSON([]map[string]any{{
		"ruleId": "CVE-2024-0002", "ruleIndex": 0, "level": "warning", "message": map[string]any{"text": "low"},
	}}, rules)
	reason := "offline advisory bundle is expired; KEV coverage cannot be verified"

	withoutKEVGate, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityCritical},
		Report: report,
	}, EvaluateOptions{KEVUnavailableReason: reason})
	if err != nil {
		t.Fatalf("Evaluate without fail_on_kev: %v", err)
	}
	if !withoutKEVGate.Complete || withoutKEVGate.Decision != DecisionPass || len(withoutKEVGate.Warnings) != 0 {
		t.Fatalf("without fail_on_kev resp=%+v", withoutKEVGate)
	}

	noFail := false
	cases := []struct {
		name   string
		policy Policy
		want   string
	}{
		{name: "fail_on_unknown default", policy: Policy{FailOn: models.SeverityCritical, FailOnKEV: true}, want: DecisionFail},
		{name: "fail_on_unknown false", policy: Policy{FailOn: models.SeverityCritical, FailOnKEV: true, FailOnUnknown: &noFail}, want: DecisionUnknown},
	}
	for _, tc := range cases {
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatTrivySARIF,
			Policy: tc.policy,
			Report: report,
		}, EvaluateOptions{KEVUnavailableReason: reason})
		if err != nil {
			t.Fatalf("%s: Evaluate: %v", tc.name, err)
		}
		if resp.Complete || resp.Decision != tc.want {
			t.Fatalf("%s resp=%+v, want decision %s with complete=false", tc.name, resp, tc.want)
		}
		found := false
		for _, w := range resp.Warnings {
			if strings.Contains(w, "KEV coverage cannot be verified") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s warnings=%+v, want KEV unavailable warning", tc.name, resp.Warnings)
		}
	}

	criticalReport := sarifReportJSON([]map[string]any{{
		"ruleId": "CVE-2024-0001", "ruleIndex": 0, "level": "error", "message": map[string]any{"text": "critical"},
	}}, []map[string]any{{"id": "CVE-2024-0001", "properties": map[string]any{"security-severity": "9.8"}}})
	violating, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityCritical, FailOnKEV: true},
		Report: criticalReport,
	}, EvaluateOptions{KEVUnavailableReason: reason})
	if err != nil {
		t.Fatalf("Evaluate violating: %v", err)
	}
	if violating.Complete || violating.Decision != DecisionFail || len(violating.Violations) != 1 {
		t.Fatalf("violating resp=%+v", violating)
	}
	found := false
	for _, w := range violating.Warnings {
		if strings.Contains(w, "KEV coverage cannot be verified") {
			found = true
		}
	}
	if !found {
		t.Fatalf("violating warnings=%+v, want KEV unavailable warning", violating.Warnings)
	}
}

func TestSARIFValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"version", []byte(`{"version":"2.0.0","runs":[]}`), ErrUnsupportedFormat},
		{"runs limit", mustJSON(t, map[string]any{"version": "2.1.0", "runs": make([]any, MaxSARIFRuns+1)}), ErrLimitExceeded},
		{"ruleIndex range", sarifReportJSON([]map[string]any{{"ruleId": "R1", "ruleIndex": 3}}, []map[string]any{{"id": "R1"}}), ErrInvalidInput},
		{"ruleIndex mismatch", sarifReportJSON([]map[string]any{{"ruleId": "R2", "ruleIndex": 0}}, []map[string]any{{"id": "R1"}}), ErrInvalidInput},
	}
	for _, tc := range cases {
		_, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: tc.raw}, EvaluateOptions{})
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := Evaluate(context.Background(), EvaluateRequest{Format: "unknown", Report: []byte(`{}`)}, EvaluateOptions{}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("unsupported format error = %v", err)
	}
	if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Policy: Policy{FailOn: "bogus"}, Report: []byte(`{"version":"2.1.0","runs":[]}`)}, EvaluateOptions{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid fail_on error = %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testBundle(t *testing.T) *analyzer.OfflineBundle {
	t.Helper()
	bundle, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"generated_at": "2026-01-01T00:00:00Z",
		"advisories": []models.TriageAdvisory{{
			ID:       "CVE-2025-1111",
			Summary:  "rpm issue",
			Severity: models.SeverityCritical,
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name:      "openssl",
				Ecosystem: "Red Hat:9.2",
				Versions:  []string{"3.0.7-24.el9"},
				Fixed:     "3.0.7-25.el9",
			}},
		}},
		"kev_cves": []string{"CVE-2025-1111"},
	}))
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	return bundle
}

func TestCycloneDXInventoryWithAndWithoutBundle(t *testing.T) {
	bom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"components": []map[string]any{{
			"bom-ref": "pkg-1",
			"type":    "library",
			"name":    "openssl",
			"version": "3.0.7-24.el9",
			"purl":    "pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2",
		}},
	}
	raw := mustJSON(t, bom)
	noBundle, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: raw}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate no bundle: %v", err)
	}
	if noBundle.Complete || noBundle.Decision != DecisionFail {
		t.Fatalf("no bundle resp=%+v", noBundle)
	}
	unknownPolicy := false
	unknown, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatCycloneDXJSON,
		Policy: Policy{FailOnUnknown: &unknownPolicy},
		Report: raw,
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate unknown policy: %v", err)
	}
	if unknown.Complete || unknown.Decision != DecisionUnknown {
		t.Fatalf("unknown policy resp=%+v", unknown)
	}

	withBundle, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatCycloneDXJSON,
		Policy: Policy{FailOn: models.SeverityHigh, FailOnKEV: true},
		Report: raw,
	}, EvaluateOptions{
		OfflineBundle:  testBundle(t),
		BundleVerified: true,
		BundleDigest:   "sha256:deadbeef",
		AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:deadbeef"},
		IsKEV:          func(id string) bool { return id == "CVE-2025-1111" },
	})
	if err != nil {
		t.Fatalf("Evaluate with bundle: %v", err)
	}
	if !withBundle.Complete || withBundle.Decision != DecisionFail {
		t.Fatalf("with bundle resp=%+v", withBundle)
	}
	if withBundle.ComponentsAssessed != 1 || len(withBundle.Violations) != 1 {
		t.Fatalf("with bundle resp=%+v", withBundle)
	}
	v := withBundle.Violations[0]
	if v.ID != "CVE-2025-1111" || !v.KEV || v.FixedVersion != "3.0.7-25.el9" || v.Ecosystem != "rpm" || v.Version != "3.0.7-24.el9" {
		t.Fatalf("violation=%+v", v)
	}
	if withBundle.AdvisorySource == nil || withBundle.AdvisorySource.Kind != "signed_bundle" || withBundle.AdvisorySource.Digest != "sha256:deadbeef" {
		t.Fatalf("advisory source=%+v", withBundle.AdvisorySource)
	}
	unsigned, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatCycloneDXJSON,
		Policy: Policy{FailOn: models.SeverityHigh, FailOnKEV: true},
		Report: raw,
	}, EvaluateOptions{
		OfflineBundle: testBundle(t),
		BundleDigest:  "sha256:deadbeef",
		IsKEV:         func(id string) bool { return id == "CVE-2025-1111" },
	})
	if err != nil {
		t.Fatalf("Evaluate unsigned bundle: %v", err)
	}
	if unsigned.Complete || len(unsigned.Violations) != 0 || unsigned.AdvisorySource == nil || unsigned.AdvisorySource.Kind != "none" {
		t.Fatalf("unsigned bundle resp=%+v", unsigned)
	}
	foundUnsignedWarn := false
	for _, w := range unsigned.Warnings {
		if w == "offline advisory bundle is not signature-verified; inventory evaluation requires a verified bundle" {
			foundUnsignedWarn = true
		}
	}
	if !foundUnsignedWarn {
		t.Fatalf("unsigned bundle warnings=%+v", unsigned.Warnings)
	}
}

func TestCycloneDXSuppliedVulnerabilitiesAndVersions(t *testing.T) {
	for _, spec := range []string{"1.4", "1.5", "1.6"} {
		bom := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": spec,
			"components": []map[string]any{{
				"bom-ref": "c1", "type": "library", "name": "openssl", "version": "1.0.0",
				"purl": "pkg:rpm/redhat/openssl@1.0.0?arch=x86_64",
			}},
			"vulnerabilities": []map[string]any{{
				"id": "CVE-2025-2222",
				"ratings": []map[string]any{{
					"severity": "high",
				}},
				"affects": []map[string]any{{"ref": "c1"}},
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("spec %s: %v", spec, err)
		}
		if !resp.Complete || resp.Decision != DecisionFail || len(resp.Violations) != 1 {
			t.Fatalf("spec %s resp=%+v", spec, resp)
		}
		if resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "supplied" {
			t.Fatalf("spec %s advisory source=%+v", spec, resp.AdvisorySource)
		}
		if v := resp.Violations[0]; v.PackageName != "openssl" || v.Ecosystem != "rpm" || v.Severity != models.SeverityHigh {
			t.Fatalf("spec %s violation=%+v", spec, v)
		}
	}
	for _, raw := range []string{
		`{"bomFormat":"Other","specVersion":"1.5"}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.5","vulnerabilities":[{"id":""}]}`,
	} {
		if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: []byte(raw)}, EvaluateOptions{}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("raw %s error=%v", raw, err)
		}
	}
	if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.3"}`)}, EvaluateOptions{}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("unsupported specVersion error=%v, want ErrUnsupportedFormat", err)
	}
}

func TestCycloneDXLimits(t *testing.T) {
	components := make([]map[string]any, MaxComponents+1)
	for i := range components {
		components[i] = map[string]any{"bom-ref": "c", "name": "pkg", "version": "1"}
	}
	_, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components,
	})}, EvaluateOptions{})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("components limit error=%v", err)
	}
	vulns := make([]map[string]any, MaxVulnerabilities+1)
	for i := range vulns {
		vulns[i] = map[string]any{"id": "CVE-2025-0001"}
	}
	_, err = Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "vulnerabilities": vulns,
	})}, EvaluateOptions{})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("vulnerabilities limit error=%v", err)
	}
}

func TestLiveCorrelationConfidenceAndImmutability(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	otherDigest := "sha256:" + strings.Repeat("b", 64)
	snap := &models.Snapshot{
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "prod-1"},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "ctr1", Name: "web", Image: "nginx:latest", ImageID: "sha256:configid", ImageDigest: digest,
			}}},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"},
				{Name: "openssl-libs", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"},
				{Name: "curl", Version: "7.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
			},
			ContainerPackages: []models.ContainerPackageInfo{{
				ContainerID: "ctr1", ContainerName: "web", Image: "nginx:latest", ImageDigest: digest,
				Name: "musl", Version: "1.2.3", Arch: "x86_64", Ecosystem: "Alpine",
			}},
		},
	}
	beforeFacts := snap.Facts
	live := []LiveHostInput{{Host: models.Host{ID: "hst1", Hostname: "prod-1"}, Snapshot: snap}}

	raw := sarifReportJSON([]map[string]any{
		{"ruleId": "CVE-2025-0001", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"}},
		{"ruleId": "CVE-2025-0002", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/curl@9.9.9?arch=x86_64"}},
		{"ruleId": "CVE-2025-0003", "level": "error", "message": map[string]any{"text": "x"}},
	}, []map[string]any{
		{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}},
		{"id": "CVE-2025-0002", "properties": map[string]any{"security-severity": "9.8"}},
		{"id": "CVE-2025-0003", "properties": map[string]any{"security-severity": "9.8"}},
	})
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format:        FormatTrivySARIF,
		Subject:       &Subject{Kind: "oci-manifest", Digest: digest},
		CorrelateLive: true,
		Report:        raw,
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !reflect.DeepEqual(beforeFacts, snap.Facts) || snap != live[0].Snapshot {
		t.Fatal("input snapshot was mutated")
	}
	byID := map[string]Violation{}
	for _, v := range resp.Violations {
		byID[v.ID] = v
	}
	if !byID["CVE-2025-0001"].LiveMatched || !byID["CVE-2025-0002"].LiveMatched {
		t.Fatalf("expected package matches: %+v", resp.Violations)
	}
	conf := map[string]string{}
	for _, m := range resp.Matches {
		conf[m.PackageName] = m.Confidence
	}
	if conf["openssl"] != ConfidenceExactPackage {
		t.Fatalf("openssl confidence = %q matches=%+v", conf["openssl"], resp.Matches)
	}
	if conf["curl"] != ConfidenceContextual {
		t.Fatalf("curl confidence = %q matches=%+v", conf["curl"], resp.Matches)
	}
	for _, m := range resp.Matches {
		if m.PackageName == "openssl-libs" {
			t.Fatalf("substring package matched: %+v", m)
		}
	}
	hasDigest := false
	for _, m := range resp.Matches {
		if m.Confidence == ConfidenceExactDigest && m.ContainerID == "ctr1" && m.ImageDigest == digest {
			hasDigest = true
		}
		if m.ImageDigest == "sha256:configid" {
			t.Fatalf("matched mutable/config image id: %+v", m)
		}
	}
	if !hasDigest {
		t.Fatalf("missing exact digest match: %+v", resp.Matches)
	}
	if resp.Overlay == nil || resp.Overlay.Source != "external_scan" || len(resp.Overlay.Nodes) == 0 || len(resp.Overlay.Edges) == 0 {
		t.Fatalf("overlay=%+v", resp.Overlay)
	}

	// Digest must be immutable sha256 and never match ImageID or tag.
	badDigest, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF, CorrelateLive: true,
		Subject: &Subject{Digest: "sha256:configid"},
		Report:  sarifReportJSON([]map[string]any{{"ruleId": "R1", "level": "error", "message": map[string]any{"text": "x"}}}, []map[string]any{{"id": "R1"}}),
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate bad digest: %v", err)
	}
	for _, m := range badDigest.Matches {
		if m.Confidence == ConfidenceExactDigest {
			t.Fatalf("invalid digest matched: %+v", m)
		}
	}

	// Missing package identity never gets a fabricated package correlation.
	noPkg, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF, CorrelateLive: true,
		Subject: &Subject{Digest: otherDigest},
		Report:  sarifReportJSON([]map[string]any{{"ruleId": "R1", "level": "error", "message": map[string]any{"text": "no package"}}}, []map[string]any{{"id": "R1"}}),
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate no pkg: %v", err)
	}
	if len(noPkg.Matches) != 0 {
		t.Fatalf("unexpected fabricated matches: %+v", noPkg.Matches)
	}
}

func TestBuildSARIF(t *testing.T) {
	resp := EvaluateResponse{
		Violations: []Violation{{
			ID: "CVE-2025-0001", RuleID: "CVE-2025-0001", Severity: models.SeverityCritical,
			PackageName: "openssl", Version: "3.0.7", FixedVersion: "3.0.8", Ecosystem: "rpm", KEV: true,
		}},
	}
	data, err := BuildSARIF(resp)
	if err != nil {
		t.Fatalf("BuildSARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version=%v", doc["version"])
	}
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs=%v", doc["runs"])
	}
	run := runs[0].(map[string]any)
	results, _ := run["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("results=%v", run["results"])
	}
	result := results[0].(map[string]any)
	if result["ruleId"] != "CVE-2025-0001" || result["level"] != "error" {
		t.Fatalf("result=%v", result)
	}
	if _, ok := result["locations"]; ok {
		t.Fatal("SARIF output must not carry untrusted locations")
	}
	empty, err := BuildSARIF(EvaluateResponse{})
	if err != nil {
		t.Fatalf("BuildSARIF empty: %v", err)
	}
	if err := ValidateJSONBounds(empty, MaxJSONDepth, MaxStringBytes); err != nil {
		t.Fatalf("empty SARIF invalid: %v", err)
	}
}

func TestEvaluateTimeoutAndEmptyReport(t *testing.T) {
	if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: nil}, EvaluateOptions{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty report error=%v", err)
	}
	if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: []byte(strings.Repeat(" ", MaxPayloadBytes+1))}, EvaluateOptions{}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("oversize error=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Evaluate(ctx, EvaluateRequest{Format: FormatTrivySARIF, Report: sarifReportJSON(nil, nil)}, EvaluateOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error=%v, want context.Canceled", err)
	}
}

const trivyV058SARIF = `{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {
      "name": "Trivy",
      "informationUri": "https://trivy.dev/",
      "version": "0.58.1",
      "rules": [
        {"id": "CVE-2024-1111", "shortDescription": {"text": "critical rpm issue"}, "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["security", "CVE-2024-1111"], "security-severity": "9.8"}},
        {"id": "CVE-2024-2222", "shortDescription": {"text": "medium issue"}, "defaultConfiguration": {"level": "warning"}, "properties": {"tags": ["medium"], "security-severity": "5.0"}}
      ]
    }},
    "invocations": [{"executionSuccessful": true}],
    "results": [
      {"ruleId": "CVE-2024-1111", "ruleIndex": 0, "level": "error", "message": {"text": "Package: openssl\nInstalled Version: 3.0.7\nFixed Version: 3.0.8"}, "properties": {"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64&distro=rhel-9.2"}},
      {"ruleId": "CVE-2024-2222", "ruleIndex": 1, "level": "warning", "message": {"text": "medium finding"}}
    ]
  }]
}`

func TestTrivySARIFPinnedEmitterFixture(t *testing.T) {
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityHigh},
		Report: []byte(trivyV058SARIF),
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !resp.Complete || resp.Decision != DecisionFail || len(resp.Violations) != 1 {
		t.Fatalf("resp=%+v", resp)
	}
	v := resp.Violations[0]
	if v.ID != "CVE-2024-1111" || v.Severity != models.SeverityCritical || v.PackageName != "openssl" || v.Version != "3.0.7" || v.FixedVersion != "3.0.8" || v.Ecosystem != "rpm" {
		t.Fatalf("violation=%+v", v)
	}
	if resp.Summary.Critical != 1 || resp.Summary.Medium != 1 {
		t.Fatalf("summary=%+v", resp.Summary)
	}
}

func TestSARIFIncompleteAndInvalidRuns(t *testing.T) {
	failedDoc := map[string]any{
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name":  "Trivy",
				"rules": []map[string]any{{"id": "CVE-2024-2222", "properties": map[string]any{"security-severity": "5.0"}}},
			}},
			"invocations": []map[string]any{{"executionSuccessful": false}},
			"results": []map[string]any{{
				"ruleId": "CVE-2024-2222", "ruleIndex": 0, "level": "warning", "message": map[string]any{"text": "medium finding"},
			}},
		}},
	}
	failedInvocation := mustJSON(t, failedDoc)
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityCritical},
		Report: failedInvocation,
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate failed invocation: %v", err)
	}
	if resp.Complete || resp.Decision != DecisionFail {
		t.Fatalf("failed invocation resp=%+v", resp)
	}
	noFail := false
	resp, err = Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityCritical, FailOnUnknown: &noFail},
		Report: failedInvocation,
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate failed invocation no-fail: %v", err)
	}
	if resp.Complete || resp.Decision != DecisionUnknown {
		t.Fatalf("failed invocation no-fail resp=%+v", resp)
	}

	for _, raw := range []string{
		`{"version":"2.1.0","runs":[]}`,
		`{"version":"2.1.0","runs":null}`,
		`{"version":"2.1.0"}`,
	} {
		if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: []byte(raw)}, EvaluateOptions{}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("raw %s error=%v, want ErrInvalidInput", raw, err)
		}
	}
	for _, tool := range []string{"", "other-scanner"} {
		doc := map[string]any{
			"version": "2.1.0",
			"runs": []map[string]any{{
				"tool": map[string]any{"driver": map[string]any{"name": tool}}, "results": []any{},
			}},
		}
		if _, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: mustJSON(t, doc)}, EvaluateOptions{}); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("tool %q error=%v, want ErrUnsupportedFormat", tool, err)
		}
	}
}

func TestCycloneDXAffectsBlankRefRetainsFinding(t *testing.T) {
	for _, affects := range [][]map[string]any{
		{{"ref": ""}},
		{{"ref": "   "}},
		{{"ref": "missing-ref"}},
		{},
	} {
		bom := map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.5",
			"components": []map[string]any{{"bom-ref": "c1", "name": "openssl", "version": "1.0.0", "purl": "pkg:rpm/redhat/openssl@1.0.0?arch=x86_64"}},
			"vulnerabilities": []map[string]any{{
				"id": "CVE-2025-3333", "ratings": []map[string]any{{"severity": "critical"}}, "affects": affects,
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("affects %v: %v", affects, err)
		}
		if resp.Decision != DecisionFail || len(resp.Violations) != 1 {
			t.Fatalf("affects %v resp=%+v", affects, resp)
		}
		v := resp.Violations[0]
		if v.PackageName != "" {
			t.Fatalf("affects %v fabricated package=%+v", affects, v)
		}
		if len(affects) > 0 && v.Reason != "affected component reference missing or unresolved" {
			t.Fatalf("affects %v reason=%q", affects, v.Reason)
		}
	}
}

func TestCycloneDXCompletenessWarnings(t *testing.T) {
	emptyBundle, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{"advisories": []any{}}))
	if err != nil {
		t.Fatal(err)
	}
	otherEcoBundle, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"advisories": []models.TriageAdvisory{{
			ID: "CVE-2025-4444", Severity: models.SeverityHigh,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "zlib", Ecosystem: "PyPI", Versions: []string{"1.0.0"}}},
		}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	signed := &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:test"}
	bom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []map[string]any{
			{"bom-ref": "c1", "name": "openssl", "version": "3.0.7-24.el9", "purl": "pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64"},
			{"bom-ref": "c2", "name": "broken-no-version"},
		},
	}
	resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{
		OfflineBundle: testBundle(t), BundleVerified: true, BundleDigest: "sha256:test", AdvisorySource: signed,
	})
	if err != nil {
		t.Fatalf("skipped component: %v", err)
	}
	if resp.Complete || len(resp.Warnings) == 0 {
		t.Fatalf("skipped component resp=%+v", resp)
	}

	inventoryBom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []map[string]any{{"bom-ref": "c1", "name": "openssl", "version": "3.0.7-24.el9", "purl": "pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64"}},
	}
	for _, bundle := range []*analyzer.OfflineBundle{emptyBundle, otherEcoBundle} {
		resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, inventoryBom)}, EvaluateOptions{
			OfflineBundle: bundle, BundleVerified: true, BundleDigest: "sha256:test", AdvisorySource: signed,
		})
		if err != nil {
			t.Fatalf("no coverage: %v", err)
		}
		if resp.Complete || resp.Decision == DecisionPass {
			t.Fatalf("no coverage resp=%+v", resp)
		}
		found := false
		for _, w := range resp.Warnings {
			if w == "advisory bundle lacks coverage for scanned ecosystem(s): Red Hat" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing coverage warning: %+v", resp.Warnings)
		}
	}
}

func TestCycloneDXScopedPURLAndEcosystemCollision(t *testing.T) {
	scoped := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []map[string]any{
			{"bom-ref": "npm", "name": "pkg", "version": "1.0.0", "purl": "pkg:npm/@scope/pkg@1.0.0"},
			{"bom-ref": "go", "name": "mod", "version": "v1.2.3", "purl": "pkg:golang/github.com/org/mod@v1.2.3"},
		},
		"vulnerabilities": []map[string]any{{
			"id": "CVE-2025-5555", "ratings": []map[string]any{{"severity": "high"}},
			"affects": []map[string]any{{"ref": "npm"}, {"ref": "go"}},
		}},
	}
	resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, scoped)}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("scoped purl: %v", err)
	}
	if len(resp.Violations) != 2 {
		t.Fatalf("scoped violations=%+v", resp.Violations)
	}
	names := map[string]string{}
	for _, v := range resp.Violations {
		names[v.PackageName] = v.Ecosystem
	}
	if names["@scope/pkg"] != "npm" || names["github.com/org/mod"] != "golang" {
		t.Fatalf("scoped names=%+v", names)
	}

	bundle, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"advisories": []models.TriageAdvisory{{
			ID: "CVE-2025-6666", Summary: "debian only", Severity: models.SeverityCritical,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "shared", Ecosystem: "Debian", Versions: []string{"1.0.0"}}},
		}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	collision := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []map[string]any{
			{"bom-ref": "rpm", "name": "shared", "version": "1.0.0", "purl": "pkg:rpm/redhat/shared@1.0.0?arch=x86_64"},
			{"bom-ref": "deb", "name": "shared", "version": "1.0.0", "purl": "pkg:deb/debian/shared@1.0.0?arch=x86_64"},
		},
	}
	resp, err = Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Policy: Policy{FailOn: models.SeverityHigh}, Report: mustJSON(t, collision)}, EvaluateOptions{
		OfflineBundle: bundle, BundleVerified: true, BundleDigest: "sha256:test",
		AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:test"},
	})
	if err != nil {
		t.Fatalf("collision: %v", err)
	}
	if resp.Complete || resp.Decision != DecisionFail || len(resp.Violations) != 1 || resp.Violations[0].Ecosystem != "debian" {
		t.Fatalf("collision resp=%+v", resp)
	}
	hasCoverageWarning := false
	for _, w := range resp.Warnings {
		if strings.Contains(w, "Red Hat") && strings.Contains(w, "coverage") {
			hasCoverageWarning = true
		}
	}
	if !hasCoverageWarning {
		t.Fatalf("collision warnings=%+v", resp.Warnings)
	}
	noUnknownFail := false
	resp, err = Evaluate(context.Background(), EvaluateRequest{
		Format: FormatCycloneDXJSON,
		Policy: Policy{FailOn: models.SeverityHigh, FailOnUnknown: &noUnknownFail},
		Report: mustJSON(t, collision),
	}, EvaluateOptions{
		OfflineBundle: bundle, BundleVerified: true, BundleDigest: "sha256:test",
		AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:test"},
	})
	if err != nil {
		t.Fatalf("collision no-fail-unknown: %v", err)
	}
	if resp.Complete || resp.Decision != DecisionFail || len(resp.Violations) != 1 {
		t.Fatalf("collision no-fail-unknown resp=%+v", resp)
	}
}

func TestLiveCorrelationExactIdentityRules(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	snap := &models.Snapshot{
		Facts: models.SnapshotFacts{
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "ctr1", Name: "web", ImageDigest: digest,
			}}},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"},
			},
		},
	}
	live := []LiveHostInput{{Host: models.Host{ID: "h1", Hostname: "prod-1"}, Snapshot: snap}}

	raw := sarifReportJSON([]map[string]any{
		{"ruleId": "CVE-2025-0001", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7"}},
		{"ruleId": "CVE-2025-0002", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:npm/openssl@3.0.7"}},
	}, []map[string]any{
		{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}},
		{"id": "CVE-2025-0002", "properties": map[string]any{"security-severity": "9.8"}},
	})
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format:        FormatTrivySARIF,
		Subject:       &Subject{Kind: "git-commit", Digest: digest},
		CorrelateLive: true,
		Report:        raw,
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for _, m := range resp.Matches {
		if m.Confidence == ConfidenceExactDigest {
			t.Fatalf("incompatible subject kind matched digest: %+v", m)
		}
		if m.Confidence == ConfidenceExactPackage && m.PackageName == "openssl" {
			t.Fatalf("missing arch must be contextual, got exact: %+v", m)
		}
	}
	byID := map[string]Violation{}
	for _, v := range resp.Violations {
		byID[v.ID] = v
	}
	if !byID["CVE-2025-0001"].LiveMatched || byID["CVE-2025-0002"].LiveMatched {
		t.Fatalf("per-finding linkage wrong: %+v", resp.Violations)
	}
}

func TestDetectFormatCycloneDXIntegerVersion(t *testing.T) {
	format, err := DetectFormat([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[]}`))
	if err != nil || format != FormatCycloneDXJSON {
		t.Fatalf("format=%q err=%v", format, err)
	}
	format, err = DetectFormat([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":[]}]}`))
	if err != nil || format != FormatTrivySARIF {
		t.Fatalf("format=%q err=%v", format, err)
	}
	if _, err := DetectFormat([]byte(`{"foo":"bar"}`)); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("unknown format err=%v", err)
	}
}

func TestValidateJSONBoundsAggregateCaseInsensitiveLimits(t *testing.T) {
	components := make([]int, MaxComponents+1)
	if err := ValidateJSONBounds(mustJSON(t, map[string]any{"COMPONENTS": components}), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("uppercase components error=%v", err)
	}
	rules := make([]int, MaxVulnerabilities+1)
	if err := ValidateJSONBounds(mustJSON(t, map[string]any{"runs": []any{map[string]any{"RULES": rules}}}), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("uppercase rules error=%v", err)
	}
	half := make([]int, MaxVulnerabilities/2+1)
	if err := ValidateJSONBounds(mustJSON(t, map[string]any{"runs": []any{
		map[string]any{"results": half},
		map[string]any{"results": half},
	}}), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("split results error=%v", err)
	}
	halfComponents := make([]int, MaxComponents/2+1)
	if err := ValidateJSONBounds(mustJSON(t, map[string]any{"components": []any{
		map[string]any{"components": halfComponents},
		map[string]any{"components": halfComponents},
	}}), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("nested components error=%v", err)
	}
	runs := make([]any, MaxSARIFRuns+1)
	if err := ValidateJSONBounds(mustJSON(t, map[string]any{"RUNS": runs}), MaxJSONDepth, MaxStringBytes); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("uppercase runs error=%v", err)
	}
}

func TestCycloneDXEcosystemReleaseQualifiers(t *testing.T) {
	bom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []map[string]any{
			{"bom-ref": "c11", "name": "shared", "version": "1.0.0", "purl": "pkg:deb/debian/shared@1.0.0?arch=amd64&distro=debian-11"},
			{"bom-ref": "c12", "name": "shared", "version": "1.0.0", "purl": "pkg:deb/debian/shared@1.0.0?arch=amd64&distro=debian-12"},
		},
	}
	bundleBoth, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"advisories": []models.TriageAdvisory{
			{ID: "CVE-2026-0011", Severity: models.SeverityCritical, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "shared", Ecosystem: "Debian:11", Versions: []string{"1.0.0"}}}},
			{ID: "CVE-2026-0012", Severity: models.SeverityHigh, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "shared", Ecosystem: "Debian:12", Versions: []string{"1.0.0"}}}},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	src := &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:test"}
	resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{
		OfflineBundle: bundleBoth, BundleVerified: true, BundleDigest: "sha256:test", AdvisorySource: src,
	})
	if err != nil {
		t.Fatalf("release qualifiers: %v", err)
	}
	if !resp.Complete || len(resp.Violations) != 2 {
		t.Fatalf("release qualifiers resp=%+v", resp)
	}
	got := map[string]bool{}
	for _, v := range resp.Violations {
		got[v.ID] = true
	}
	if !got["CVE-2026-0011"] || !got["CVE-2026-0012"] {
		t.Fatalf("release qualifiers violations=%+v", resp.Violations)
	}

	bundle11, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"advisories": []models.TriageAdvisory{
			{ID: "CVE-2026-0011", Severity: models.SeverityCritical, AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "shared", Ecosystem: "Debian:11", Versions: []string{"1.0.0"}}}},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{
		OfflineBundle: bundle11, BundleVerified: true, BundleDigest: "sha256:test", AdvisorySource: src,
	})
	if err != nil {
		t.Fatalf("debian-11 bundle: %v", err)
	}
	if resp.Complete || len(resp.Violations) != 1 || resp.Violations[0].ID != "CVE-2026-0011" {
		t.Fatalf("debian-11 bundle resp=%+v", resp)
	}
	foundUncovered := false
	for _, w := range resp.Warnings {
		if strings.Contains(w, "Debian:12") && strings.Contains(w, "coverage") {
			foundUncovered = true
		}
	}
	if !foundUncovered {
		t.Fatalf("debian-11 bundle warnings=%+v", resp.Warnings)
	}
}

func TestCycloneDXUnknownSeverityIncomplete(t *testing.T) {
	for _, ratings := range [][]map[string]any{
		nil,
		{{"severity": "unknown"}},
		{{"severity": "unknown", "score": 9.8}},
	} {
		bom := map[string]any{
			"bomFormat": "CycloneDX", "specVersion": "1.5",
			"components": []map[string]any{{"bom-ref": "c1", "name": "openssl", "version": "1.0.0", "purl": "pkg:rpm/redhat/openssl@1.0.0?arch=x86_64"}},
			"vulnerabilities": []map[string]any{{
				"id": "CVE-2026-0021", "ratings": ratings, "affects": []map[string]any{{"ref": "c1"}},
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: mustJSON(t, bom)}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("ratings %v: %v", ratings, err)
		}
		if resp.Complete || resp.Summary.Unknown != 1 || resp.Decision != DecisionFail {
			t.Fatalf("ratings %v resp=%+v", ratings, resp)
		}
		foundWarn := false
		for _, w := range resp.Warnings {
			if strings.Contains(strings.ToLower(w), "unknown") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("ratings %v warnings=%+v", ratings, resp.Warnings)
		}
	}
}

func TestSARIFExplicitUnknownBlocksSeverityScore(t *testing.T) {
	cases := []struct {
		name        string
		rules       []map[string]any
		resultProps map[string]any
	}{
		{
			name:        "result UNKNOWN tag",
			rules:       []map[string]any{{"id": "CVE-2026-0031", "properties": map[string]any{"security-severity": "9.8"}}},
			resultProps: map[string]any{"security-severity": "9.8", "tags": []string{"UNKNOWN"}},
		},
		{
			name:        "result severity UNKNOWN",
			rules:       []map[string]any{{"id": "CVE-2026-0032", "properties": map[string]any{"security-severity": "9.8"}}},
			resultProps: map[string]any{"security-severity": "9.8", "severity": "UNKNOWN"},
		},
		{
			name:        "rule severity UNKNOWN",
			rules:       []map[string]any{{"id": "CVE-2026-0033", "properties": map[string]any{"security-severity": "9.8", "severity": "UNKNOWN"}}},
			resultProps: map[string]any{"security-severity": "9.8"},
		},
	}
	for _, tc := range cases {
		raw := sarifReportJSON([]map[string]any{{
			"ruleId": tc.rules[0]["id"], "ruleIndex": 0, "level": "error",
			"message": map[string]any{"text": "x"}, "properties": tc.resultProps,
		}}, tc.rules)
		resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: raw}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if resp.Complete || resp.Summary.Unknown != 1 || resp.Summary.Critical != 0 || resp.Decision != DecisionFail {
			t.Fatalf("%s resp=%+v", tc.name, resp)
		}
	}
}

func TestLiveCorrelationSaturationLiveMatched(t *testing.T) {
	const hostCount = maxLiveMatches + 10
	live := make([]LiveHostInput, 0, hostCount)
	for i := 0; i < hostCount; i++ {
		live = append(live, LiveHostInput{
			Host: models.Host{ID: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("host-%d", i)},
			Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"},
					{Name: "curl", Version: "7.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
				},
			}},
		})
	}
	raw := sarifReportJSON([]map[string]any{
		{"ruleId": "CVE-2026-0041", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"}},
		{"ruleId": "CVE-2026-0042", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/curl@7.0.0?arch=x86_64"}},
	}, []map[string]any{
		{"id": "CVE-2026-0041", "properties": map[string]any{"security-severity": "9.8"}},
		{"id": "CVE-2026-0042", "properties": map[string]any{"security-severity": "9.8"}},
	})
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF, CorrelateLive: true, Report: raw,
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate saturation: %v", err)
	}
	if len(resp.Matches) != maxLiveMatches {
		t.Fatalf("matches=%d want %d", len(resp.Matches), maxLiveMatches)
	}
	if len(resp.Violations) != 2 {
		t.Fatalf("violations=%+v", resp.Violations)
	}
	byID := map[string]Violation{}
	for _, v := range resp.Violations {
		byID[v.ID] = v
	}
	if !byID["CVE-2026-0041"].LiveMatched || byID["CVE-2026-0042"].LiveMatched {
		t.Fatalf("saturation live_matched wrong: %+v", resp.Violations)
	}
	for _, m := range resp.Matches {
		if m.PackageName != "openssl" {
			t.Fatalf("unexpected retained match: %+v", m)
		}
	}
}

func TestCycloneDXMetadataComponentEvaluation(t *testing.T) {
	bundle, err := analyzer.ParseOfflineBundle(mustJSON(t, map[string]any{
		"generated_at": "2026-01-01T00:00:00Z",
		"advisories": []models.TriageAdvisory{
			{
				ID:       "CVE-2026-9001",
				Summary:  "primary app vuln",
				Severity: models.SeverityCritical,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:      "example.com/myapp",
					Ecosystem: "Go",
					Versions:  []string{"v1.0.0"},
					Fixed:     "v1.0.1",
				}},
			},
			{
				ID:       "CVE-2026-9002",
				Summary:  "nested component vuln",
				Severity: models.SeverityHigh,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name:      "example.com/submod",
					Ecosystem: "Go",
					Versions:  []string{"v0.4.0"},
					Fixed:     "v0.4.1",
				}},
			},
		},
	}))
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}

	t.Run("inventory-only metadata component and nested component evaluated", func(t *testing.T) {
		bom := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "app-root",
					"type":    "application",
					"name":    "myapp",
					"version": "v1.0.0",
					"purl":    "pkg:golang/example.com/myapp@v1.0.0",
					"components": []map[string]any{{
						"bom-ref": "app-nested",
						"type":    "library",
						"name":    "submod",
						"version": "v0.4.0",
						"purl":    "pkg:golang/example.com/submod@v0.4.0",
					}},
				},
			},
			"components": []map[string]any{{
				"bom-ref": "dep-clean",
				"type":    "library",
				"name":    "cleanlib",
				"version": "v2.0.0",
				"purl":    "pkg:golang/example.com/cleanlib@v2.0.0",
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Policy: Policy{FailOn: models.SeverityHigh},
			Report: mustJSON(t, bom),
		}, EvaluateOptions{
			OfflineBundle:  bundle,
			BundleVerified: true,
			BundleDigest:   "sha256:deadbeef",
			AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:deadbeef"},
		})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if !resp.Complete || resp.Decision != DecisionFail || resp.ComponentsAssessed != 3 {
			t.Fatalf("resp=%+v", resp)
		}
		if len(resp.Violations) != 2 {
			t.Fatalf("violations=%+v, want 2", resp.Violations)
		}
		got := map[string]string{}
		for _, v := range resp.Violations {
			got[v.ID] = v.PackageName
		}
		if got["CVE-2026-9001"] != "example.com/myapp" || got["CVE-2026-9002"] != "example.com/submod" {
			t.Fatalf("got violations=%+v", got)
		}
	})

	t.Run("uncovered ecosystem on metadata component marks incomplete", func(t *testing.T) {
		bom := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "app-npm",
					"type":    "application",
					"name":    "web-ui",
					"version": "1.0.0",
					"purl":    "pkg:npm/web-ui@1.0.0",
				},
			},
			"components": []map[string]any{{
				"bom-ref": "dep-clean",
				"type":    "library",
				"name":    "cleanlib",
				"version": "v2.0.0",
				"purl":    "pkg:golang/example.com/cleanlib@v2.0.0",
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Policy: Policy{FailOn: models.SeverityHigh},
			Report: mustJSON(t, bom),
		}, EvaluateOptions{
			OfflineBundle:  bundle,
			BundleVerified: true,
			BundleDigest:   "sha256:deadbeef",
			AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:deadbeef"},
		})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if resp.Complete || resp.Decision != DecisionFail || resp.ComponentsAssessed != 2 {
			t.Fatalf("expected incomplete fail-closed with 2 assessed components, got resp=%+v", resp)
		}
		joinedWarnings := strings.Join(resp.Warnings, "\n")
		if !strings.Contains(joinedWarnings, "advisory bundle lacks coverage for scanned ecosystem(s): npm") {
			t.Fatalf("warnings=%v, want npm coverage warning", resp.Warnings)
		}
		if strings.Contains(joinedWarnings, "could not be evaluated") {
			t.Fatalf("warnings=%v, unexpected skipped-component warning", resp.Warnings)
		}
	})

	t.Run("container and OS metadata subject descriptors pass clean packages and preserve refs", func(t *testing.T) {
		for _, meta := range []map[string]any{
			{
				"bom-ref": "subject-container-oci",
				"type":    "container",
				"name":    "ghcr.io/example/app:1.0",
				"purl":    "pkg:oci/app@sha256:abcdef123456?repository_url=ghcr.io/example/app&tag=1.0",
			},
			{
				"bom-ref": "subject-container-docker",
				"type":    "container",
				"name":    "docker.io/example/app:1.0",
				"purl":    "pkg:docker/example/app@sha256:abcdef123456",
			},
			{
				"bom-ref": "subject-os",
				"type":    "operating-system",
				"name":    "ubuntu",
				"version": "24.04",
			},
		} {
			bom := map[string]any{
				"bomFormat":   "CycloneDX",
				"specVersion": "1.6",
				"metadata":    map[string]any{"component": meta},
				"components": []map[string]any{{
					"bom-ref": "dep-clean",
					"type":    "library",
					"name":    "cleanlib",
					"version": "v2.0.0",
					"purl":    "pkg:golang/example.com/cleanlib@v2.0.0",
				}},
			}
			resp, err := Evaluate(context.Background(), EvaluateRequest{
				Format: FormatCycloneDXJSON,
				Policy: Policy{FailOn: models.SeverityHigh},
				Report: mustJSON(t, bom),
			}, EvaluateOptions{
				OfflineBundle:  bundle,
				BundleVerified: true,
				BundleDigest:   "sha256:deadbeef",
				AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:deadbeef"},
			})
			if err != nil {
				t.Fatalf("Evaluate(%v): %v", meta["type"], err)
			}
			if !resp.Complete || resp.Decision != DecisionPass || resp.ComponentsAssessed != 1 || len(resp.Warnings) != 0 {
				t.Fatalf("subject %v: resp=%+v", meta["type"], resp)
			}
		}

		// Descriptor still traverses nested components and resolves affects refs.
		nestedBOM := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "subject-container",
					"type":    "container",
					"name":    "ghcr.io/example/app:1.0",
					"components": []map[string]any{{
						"bom-ref": "nested-app",
						"type":    "application",
						"name":    "myapp",
						"version": "v1.0.0",
						"purl":    "pkg:golang/example.com/myapp@v1.0.0",
					}},
				},
			},
		}
		nestedResp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Policy: Policy{FailOn: models.SeverityHigh},
			Report: mustJSON(t, nestedBOM),
		}, EvaluateOptions{
			OfflineBundle:  bundle,
			BundleVerified: true,
			BundleDigest:   "sha256:deadbeef",
			AdvisorySource: &AdvisorySourceInfo{Kind: "signed_bundle", Digest: "sha256:deadbeef"},
		})
		if err != nil {
			t.Fatalf("Evaluate nested under container descriptor: %v", err)
		}
		if !nestedResp.Complete || nestedResp.Decision != DecisionFail || nestedResp.ComponentsAssessed != 1 || len(nestedResp.Violations) != 1 || nestedResp.Violations[0].ID != "CVE-2026-9001" {
			t.Fatalf("nested under descriptor resp=%+v", nestedResp)
		}

		refBOM := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "subject-os",
					"type":    "operating-system",
					"name":    "ubuntu",
					"version": "24.04",
				},
			},
			"vulnerabilities": []map[string]any{{
				"id":      "CVE-2026-9999",
				"ratings": []map[string]any{{"severity": "high"}},
				"affects": []map[string]any{{"ref": "subject-os"}},
			}},
		}
		refResp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Policy: Policy{FailOn: models.SeverityHigh},
			Report: mustJSON(t, refBOM),
		}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("Evaluate descriptor ref: %v", err)
		}
		if !refResp.Complete || refResp.Decision != DecisionFail || len(refResp.Violations) != 1 || refResp.Violations[0].PackageName != "ubuntu" {
			t.Fatalf("descriptor ref resp=%+v", refResp)
		}
	})

	t.Run("duplicate bom-ref is rejected", func(t *testing.T) {
		cases := []struct {
			name string
			meta map[string]any
			comp map[string]any
		}{
			{
				name: "different packages",
				meta: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "application",
					"name":    "myapp",
					"version": "v1.0.0",
					"purl":    "pkg:golang/example.com/myapp@v1.0.0",
				},
				comp: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "library",
					"name":    "otherlib",
					"version": "v2.0.0",
					"purl":    "pkg:golang/example.com/otherlib@v2.0.0",
				},
			},
			{
				name: "distinct CycloneDX groups without purl",
				meta: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "library",
					"group":   "org.example.alpha",
					"name":    "core",
					"version": "1.0.0",
				},
				comp: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "library",
					"group":   "org.example.beta",
					"name":    "core",
					"version": "1.0.0",
				},
			},
			{
				name: "distinct Maven classifiers",
				meta: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "library",
					"name":    "guava",
					"version": "33.0.0",
					"purl":    "pkg:maven/com.google.guava/guava@33.0.0?classifier=jre",
				},
				comp: map[string]any{
					"bom-ref": "shared-ref",
					"type":    "library",
					"name":    "guava",
					"version": "33.0.0",
					"purl":    "pkg:maven/com.google.guava/guava@33.0.0?classifier=android",
				},
			},
		}
		for _, tc := range cases {
			bom := map[string]any{
				"bomFormat":   "CycloneDX",
				"specVersion": "1.6",
				"metadata":    map[string]any{"component": tc.meta},
				"components":  []map[string]any{tc.comp},
				"vulnerabilities": []map[string]any{{
					"id":      "CVE-2026-9001",
					"ratings": []map[string]any{{"severity": "critical"}},
					"affects": []map[string]any{{"ref": "shared-ref"}},
				}},
			}
			_, err := Evaluate(context.Background(), EvaluateRequest{
				Format: FormatCycloneDXJSON,
				Policy: Policy{FailOn: models.SeverityHigh},
				Report: mustJSON(t, bom),
			}, EvaluateOptions{})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("%s: error = %v, want ErrInvalidInput", tc.name, err)
			}
		}
	})

	t.Run("vulnerability affects ref resolves metadata component", func(t *testing.T) {
		bom := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "app-root",
					"type":    "application",
					"name":    "myapp",
					"version": "v1.0.0",
					"purl":    "pkg:golang/example.com/myapp@v1.0.0",
				},
			},
			"vulnerabilities": []map[string]any{{
				"id":      "CVE-2026-9001",
				"ratings": []map[string]any{{"severity": "critical"}},
				"affects": []map[string]any{{"ref": "app-root"}},
			}},
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Policy: Policy{FailOn: models.SeverityHigh},
			Report: mustJSON(t, bom),
		}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if !resp.Complete || resp.Decision != DecisionFail || len(resp.Violations) != 1 {
			t.Fatalf("resp=%+v", resp)
		}
		v := resp.Violations[0]
		if v.PackageName != "example.com/myapp" || v.Version != "v1.0.0" || v.Ecosystem != "golang" {
			t.Fatalf("unresolved metadata ref: %+v", v)
		}
	})

	t.Run("metadata component counts toward MaxComponents cap", func(t *testing.T) {
		comps := make([]map[string]any, MaxComponents)
		for i := range comps {
			comps[i] = map[string]any{"type": "library", "name": fmt.Sprintf("p%d", i), "version": "1.0.0"}
		}
		bom := map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.6",
			"metadata": map[string]any{
				"component": map[string]any{
					"bom-ref": "app-root",
					"type":    "application",
					"name":    "myapp",
					"version": "v1.0.0",
				},
			},
			"components": comps,
		}
		_, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatCycloneDXJSON,
			Report: mustJSON(t, bom),
		}, EvaluateOptions{})
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("error = %v, want ErrLimitExceeded", err)
		}
	})
}

func TestSARIFTagsScalarBoundaryAndPrecedence(t *testing.T) {
	props := func(raw json.RawMessage) map[string]json.RawMessage {
		return map[string]json.RawMessage{"tags": raw}
	}

	info := decodeSarifTags(props(json.RawMessage(`"  critical  "`)))
	if info.Severity != models.SeverityCritical || info.UnknownSeverity {
		t.Fatalf("scalar severity tags = %+v", info)
	}
	info = decodeSarifTags(props(json.RawMessage(`"CVE-2026-7788"`)))
	if info.CVE != "CVE-2026-7788" {
		t.Fatalf("scalar CVE tags = %+v", info)
	}
	info = decodeSarifTags(props(json.RawMessage(`["low", "critical", "CVE-2026-0002", "CVE-2026-0001"]`)))
	if info.Severity != models.SeverityLow || info.CVE != "CVE-2026-0002" {
		t.Fatalf("first-match precedence tags = %+v", info)
	}
	info = decodeSarifTags(props(json.RawMessage(`"low/critical"`)))
	if info.Severity != models.SeverityLow {
		t.Fatalf("per-token first-match precedence tags = %+v", info)
	}
	for _, raw := range []json.RawMessage{
		json.RawMessage(`123`),
		json.RawMessage(`{"x":"critical"}`),
		json.RawMessage(`true`),
		json.RawMessage(`null`),
		json.RawMessage(`""`),
	} {
		if got := decodeSarifTags(props(raw)); got != (sarifTagInfo{}) {
			t.Fatalf("invalid tags %s decoded to %+v", raw, got)
		}
	}

	at64 := make([]string, 64)
	for i := range at64 {
		at64[i] = "security"
	}
	at64[62] = "CVE-2026-0064"
	at64[63] = "critical"
	info = decodeSarifTags(props(json.RawMessage(mustJSON(t, at64))))
	if info.Severity != models.SeverityCritical || info.CVE != "CVE-2026-0064" {
		t.Fatalf("64-tag boundary info = %+v", info)
	}

	at65 := make([]string, 65)
	for i := range at65 {
		at65[i] = "security"
	}
	at65[63] = "CVE-2026-0063"
	at65[64] = "critical CVE-2026-0064"
	info = decodeSarifTags(props(json.RawMessage(mustJSON(t, at65))))
	if info.Severity != "" || info.CVE != "CVE-2026-0063" {
		t.Fatalf("65-tag truncation info = %+v", info)
	}

	raw := sarifReportJSON([]map[string]any{{
		"ruleId": "rule-no-cve", "ruleIndex": 0, "level": "warning",
		"message":    map[string]any{"text": "scalar tag"},
		"properties": map[string]any{"tags": "CVE-2026-7788:critical"},
	}}, []map[string]any{{"id": "rule-no-cve"}})
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format: FormatTrivySARIF,
		Policy: Policy{FailOn: models.SeverityHigh},
		Report: raw,
	}, EvaluateOptions{})
	if err != nil {
		t.Fatalf("Evaluate scalar tags: %v", err)
	}
	if !resp.Complete || len(resp.Violations) != 1 {
		t.Fatalf("scalar tags resp=%+v", resp)
	}
	v := resp.Violations[0]
	if v.ID != "CVE-2026-7788" || v.Severity != models.SeverityCritical {
		t.Fatalf("scalar tags violation=%+v", v)
	}
}

func TestLiveCorrelationPreservesOriginalFindingIndexes(t *testing.T) {
	snap := &models.Snapshot{Facts: models.SnapshotFacts{
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"},
			{Name: "curl", Version: "7.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
		},
	}}
	live := []LiveHostInput{{Host: models.Host{ID: "h1", Hostname: "prod-1"}, Snapshot: snap}}
	raw := sarifReportJSON([]map[string]any{
		{"ruleId": "CVE-2026-0100", "level": "note", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"}},
		{"ruleId": "CVE-2026-0101", "level": "error", "message": map[string]any{"text": "x"}},
		{"ruleId": "CVE-2026-0102", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:rpm/redhat/curl@7.0.0?arch=x86_64"}},
	}, []map[string]any{
		{"id": "CVE-2026-0100", "properties": map[string]any{"security-severity": "2.0"}},
		{"id": "CVE-2026-0101", "properties": map[string]any{"security-severity": "9.8"}},
		{"id": "CVE-2026-0102", "properties": map[string]any{"security-severity": "9.8"}},
	})
	resp, err := Evaluate(context.Background(), EvaluateRequest{
		Format:        FormatTrivySARIF,
		Policy:        Policy{FailOn: models.SeverityHigh},
		CorrelateLive: true,
		Report:        raw,
	}, EvaluateOptions{Live: live})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(resp.Violations) != 2 {
		t.Fatalf("violations=%+v", resp.Violations)
	}
	if resp.Violations[0].ID != "CVE-2026-0101" || resp.Violations[0].LiveMatched {
		t.Fatalf("first violation=%+v", resp.Violations[0])
	}
	if resp.Violations[1].ID != "CVE-2026-0102" || !resp.Violations[1].LiveMatched {
		t.Fatalf("second violation=%+v", resp.Violations[1])
	}
	for _, m := range resp.Matches {
		if m.PackageName != "curl" {
			t.Fatalf("filtered finding matched live host: %+v", m)
		}
	}
	if resp.Overlay == nil {
		t.Fatal("missing overlay")
	}
	hasVuln2 := false
	for _, n := range resp.Overlay.Nodes {
		if strings.HasPrefix(n.ID, "ext:vuln:2:") {
			hasVuln2 = true
		}
		if strings.HasPrefix(n.ID, "ext:vuln:0:") || strings.HasPrefix(n.ID, "ext:vuln:1:") {
			t.Fatalf("unexpected overlay node id after filtering: %s", n.ID)
		}
	}
	if !hasVuln2 {
		t.Fatalf("missing original-index overlay node: %+v", resp.Overlay.Nodes)
	}
}

func TestLiveOverlaySaturation(t *testing.T) {
	t.Run("nodes capped at 128", func(t *testing.T) {
		const hostCount = maxOverlayNodes + 2
		live := make([]LiveHostInput, 0, hostCount)
		for i := 0; i < hostCount; i++ {
			live = append(live, LiveHostInput{
				Host: models.Host{ID: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("host-%d", i)},
				Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{
					Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"}},
				}},
			})
		}
		raw := sarifReportJSON([]map[string]any{{
			"ruleId": "CVE-2026-0200", "level": "error", "message": map[string]any{"text": "x"},
			"properties": map[string]any{"purl": "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"},
		}}, []map[string]any{{"id": "CVE-2026-0200", "properties": map[string]any{"security-severity": "9.8"}}})
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatTrivySARIF, CorrelateLive: true, Report: raw,
		}, EvaluateOptions{Live: live})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if len(resp.Matches) != hostCount {
			t.Fatalf("matches=%d want %d", len(resp.Matches), hostCount)
		}
		if resp.Overlay == nil {
			t.Fatalf("overlay = nil, want non-nil")
		}
		if len(resp.Overlay.Nodes) != maxOverlayNodes {
			t.Fatalf("overlay nodes=%d want %d", len(resp.Overlay.Nodes), maxOverlayNodes)
		}
		if len(resp.Overlay.Edges) != maxOverlayNodes-1 {
			t.Fatalf("overlay edges=%d want %d", len(resp.Overlay.Edges), maxOverlayNodes-1)
		}
	})

	t.Run("edges capped at 256", func(t *testing.T) {
		const hostCount = maxOverlayNodes - 3
		pkgs := []models.PackageInfo{
			{Name: "p0", Version: "1.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
			{Name: "p1", Version: "1.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
			{Name: "p2", Version: "1.0.0", Arch: "x86_64", Ecosystem: "Red Hat"},
		}
		live := make([]LiveHostInput, 0, hostCount)
		for i := 0; i < hostCount; i++ {
			live = append(live, LiveHostInput{
				Host:     models.Host{ID: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("host-%d", i)},
				Snapshot: &models.Snapshot{Facts: models.SnapshotFacts{Packages: pkgs}},
			})
		}
		results := make([]map[string]any, 0, 3)
		rules := make([]map[string]any, 0, 3)
		for i := 0; i < 3; i++ {
			id := fmt.Sprintf("CVE-2026-030%d", i)
			results = append(results, map[string]any{
				"ruleId": id, "level": "error", "message": map[string]any{"text": "x"},
				"properties": map[string]any{"purl": fmt.Sprintf("pkg:rpm/redhat/p%d@1.0.0?arch=x86_64", i)},
			})
			rules = append(rules, map[string]any{"id": id, "properties": map[string]any{"security-severity": "9.8"}})
		}
		resp, err := Evaluate(context.Background(), EvaluateRequest{
			Format: FormatTrivySARIF, CorrelateLive: true, Report: sarifReportJSON(results, rules),
		}, EvaluateOptions{Live: live})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if len(resp.Matches) != 3*hostCount {
			t.Fatalf("matches=%d want %d", len(resp.Matches), 3*hostCount)
		}
		if resp.Overlay == nil {
			t.Fatal("missing overlay")
		}
		if len(resp.Overlay.Nodes) != maxOverlayNodes {
			t.Fatalf("overlay nodes=%d want %d", len(resp.Overlay.Nodes), maxOverlayNodes)
		}
		if len(resp.Overlay.Edges) != maxOverlayEdges {
			t.Fatalf("overlay edges=%d want %d", len(resp.Overlay.Edges), maxOverlayEdges)
		}
	})
}
