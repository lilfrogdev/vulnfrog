package externalscan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func externalscanFuzzJSONExceedsDepth(raw []byte, maxDepth int) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			continue
		}
		switch delim {
		case '{', '[':
			depth++
			if depth > maxDepth {
				return true
			}
		case '}', ']':
			depth--
		}
	}
}

func externalscanFuzzRoundTripString(s string) string {
	raw, err := json.Marshal(s)
	if err != nil {
		return s
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return s
	}
	return out
}

func FuzzEvaluateSARIFAndCycloneDX(f *testing.F) {
	marshal := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return raw
	}
	sarif := func(results, rules []map[string]any) []byte {
		return marshal(map[string]any{
			"version": "2.1.0",
			"runs": []map[string]any{{
				"tool":        map[string]any{"driver": map[string]any{"name": "trivy", "rules": rules}},
				"invocations": []map[string]any{{"executionSuccessful": true}},
				"results":     results,
			}},
		})
	}
	cdx := func(spec string, components, vulns []map[string]any) []byte {
		doc := map[string]any{"bomFormat": "CycloneDX", "specVersion": spec}
		if components != nil {
			doc["components"] = components
		}
		if vulns != nil {
			doc["vulnerabilities"] = vulns
		}
		return marshal(doc)
	}

	validPURL := "pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2"
	baseRules := []map[string]any{{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}}}
	baseResults := []map[string]any{{
		"ruleId": "CVE-2025-0001", "ruleIndex": 0, "level": "error",
		"message":    map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.7"},
		"properties": map[string]any{"purl": validPURL},
	}}
	validSARIF := sarif(baseResults, baseRules)
	validCDX := cdx("1.6", []map[string]any{{
		"bom-ref": "c1", "type": "library", "name": "openssl", "version": "3.0.7-24.el9", "purl": validPURL,
	}}, []map[string]any{{
		"id": "CVE-2025-0001", "ratings": []map[string]any{{"severity": "critical"}}, "affects": []map[string]any{{"ref": "c1"}},
	}})

	deep := []byte(strings.Repeat(`{"a":`, MaxJSONDepth+1) + `1` + strings.Repeat(`}`, MaxJSONDepth+1))
	oversized := []byte(`{"version":"2.1.0","x":"` + strings.Repeat("A", MaxStringBytes+64) + `"}`)
	reportSeeds := [][]byte{
		validSARIF,
		sarif(nil, nil),
		sarif([]map[string]any{
			{"ruleId": "CVE-2025-0001", "level": "error", "message": map[string]any{"text": "x"}, "properties": map[string]any{"purl": "pkg:deb//openssl@1.0"}},
			{"ruleId": "CVE-2025-0002", "level": "warning", "message": map[string]any{"text": "missing properties"}},
			{"ruleId": "CVE-2025-0003", "level": "error", "message": map[string]any{"text": "Package: openssl\nInstalled Version: 1.0.0"}, "properties": map[string]any{"package": "openssl", "installed_version": "1.0.0", "purl": "pkg:rpm/redhat/openssl@2.0.0"}},
		}, []map[string]any{{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}}}),
		validCDX,
		cdx("1.5", []map[string]any{
			{"bom-ref": "c1", "type": "library", "name": "openssl", "version": "1.0.0", "purl": "pkg:rpm/redhat/openssl@1.0.0?arch=x86_64"},
			{"bom-ref": "c2", "type": "library", "name": "openssl", "purl": "pkg:rpm/redhat/openssl@"},
			{"bom-ref": "c3", "type": "library", "purl": "pkg:deb//openssl@1.0"},
		}, nil),
		cdx("1.6", nil, []map[string]any{{
			"id": "CVE-2025-0001", "ratings": []map[string]any{{"severity": "high"}},
			"affects": []map[string]any{{"ref": "c1"}},
		}}),
		cdx("1.6", []map[string]any{
			{"bom-ref": "dup", "type": "library", "name": "a", "version": "1.0.0"},
			{"bom-ref": "dup", "type": "library", "name": "b", "version": "2.0.0"},
		}, []map[string]any{{"id": "CVE-2025-0002", "ratings": []map[string]any{{"severity": "critical"}}, "affects": []map[string]any{{"ref": "dup"}}}}),
		cdx("1.5", []map[string]any{{"bom-ref": "c1", "purl": "pkg:rpm/redhat/openssl@1.0.0"}}, nil),
		deep,
		oversized,
		append(append([]byte(nil), validSARIF...), []byte(` {"trailing":true}`)...),
		append(append([]byte(nil), validCDX...), []byte(` garbage`)...),
		[]byte(`{"version":"2.1.0","runs":[{`),
		[]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`),
		[]byte(`{"bomFormat":"Other","version":"1.0"}`),
		[]byte(`{"message":"unsupported format"}`),
		[]byte{},
	}
	for _, raw := range reportSeeds {
		f.Add(raw, validPURL)
	}

	malformedPURLs := []string{
		"",
		" ",
		"not-a-purl",
		"pkg:",
		"pkg:rpm/",
		"pkg:deb//openssl@1.0",
		"pkg:deb/debian/openssl",
		"pkg:deb/debian/openssl@",
		"pkg:deb/debian/openssl@1.0?",
		"pkg:deb/debian/openssl@1.0?arch=x86_64&",
		"pkg:deb/debian/openssl@1.0?=val",
		"pkg:deb/debian/openssl@1.0?bad",
		"pkg:deb/debian/openssl@1.0?x=%ZZ",
		"pkg:deb/debian/opens%ZZsl@1.0",
		"pkg:deb/debian/openssl@1.0#../etc/passwd",
		" pkg:deb/debian/openssl@1.0\u0000",
		"pkg:deb/debian/opens\x01sl@1.0",
		"pkg:deb/debian/openssl@1.0?arch=x\x00",
		"PKG:DEB/openssl@1.0",
		"pkg:rpm/redhat/openssl@3.0.7?arch=x86_64&distro=rhel-9.2",
		"pkg:" + strings.Repeat("x", MaxStringBytes+1024) + "/openssl@1.0",
	}
	for _, rawPURL := range malformedPURLs {
		f.Add(validSARIF, rawPURL)
		f.Add(validCDX, rawPURL)
	}

	f.Fuzz(func(t *testing.T, raw []byte, rawPURL string) {
		_, _ = ParsePURL(rawPURL)
		_, _ = DetectFormat(raw)
		boundsErr := ValidateJSONBounds(raw, MaxJSONDepth, MaxStringBytes)
		if !json.Valid(raw) && boundsErr == nil {
			t.Fatalf("ValidateJSONBounds accepted invalid JSON: %q", raw)
		}
		if externalscanFuzzJSONExceedsDepth(raw, MaxJSONDepth) && boundsErr == nil {
			t.Fatalf("ValidateJSONBounds accepted excessive depth: %q", raw)
		}
		if boundsErr != nil {
			if _, err := DetectFormat(raw); err == nil {
				t.Fatalf("DetectFormat accepted invalid report: %q", raw)
			}
			for _, format := range []string{FormatTrivySARIF, FormatCycloneDXJSON} {
				if _, err := Evaluate(context.Background(), EvaluateRequest{Format: format, Report: raw}, EvaluateOptions{}); err == nil {
					t.Fatalf("Evaluate(%s) accepted invalid report: %q", format, raw)
				}
			}
		} else {
			for _, format := range []string{FormatTrivySARIF, FormatCycloneDXJSON} {
				_, _ = Evaluate(context.Background(), EvaluateRequest{Format: format, Report: raw}, EvaluateOptions{})
			}
		}

		roundTripPURL := externalscanFuzzRoundTripString(rawPURL)
		_, purlErr := ParsePURL(roundTripPURL)
		sarifPayload := marshal(map[string]any{
			"version": "2.1.0",
			"runs": []map[string]any{{
				"tool": map[string]any{"driver": map[string]any{
					"name":  "trivy",
					"rules": []map[string]any{{"id": "CVE-2025-0001", "properties": map[string]any{"security-severity": "9.8"}}},
				}},
				"invocations": []map[string]any{{"executionSuccessful": true}},
				"results": []map[string]any{{
					"ruleId": "CVE-2025-0001", "level": "error", "message": map[string]any{"text": "crafted"},
					"properties": map[string]any{"purl": rawPURL},
				}},
			}},
		})
		if resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatTrivySARIF, Report: sarifPayload}, EvaluateOptions{}); err == nil {
			if resp == nil {
				t.Fatal("crafted SARIF returned nil response")
			}
			if resp.Complete && resp.Decision == DecisionPass {
				t.Fatalf("crafted SARIF complete pass for purl %q", rawPURL)
			}
			if len(resp.Violations) != 1 {
				t.Fatalf("crafted SARIF violations=%d for purl %q", len(resp.Violations), rawPURL)
			}
			if purlErr != nil {
				v := resp.Violations[0]
				if v.PackageName != "" || v.Version != "" || v.Ecosystem != "" {
					t.Fatalf("crafted SARIF fabricated identity from malformed purl %q: %+v", rawPURL, v)
				}
			}
		}

		cdxSupplied := marshal(map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.5",
			"components":  []map[string]any{{"bom-ref": "c1", "type": "library", "purl": rawPURL}},
			"vulnerabilities": []map[string]any{{
				"id":      "CVE-2025-0001",
				"ratings": []map[string]any{{"severity": "critical"}},
				"affects": []map[string]any{{"ref": "c1"}},
			}},
		})
		if resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: cdxSupplied}, EvaluateOptions{}); err == nil {
			if resp == nil {
				t.Fatal("crafted CycloneDX returned nil response")
			}
			if resp.Complete && resp.Decision == DecisionPass {
				t.Fatalf("crafted CycloneDX complete pass for purl %q", rawPURL)
			}
			if len(resp.Violations) != 1 {
				t.Fatalf("crafted CycloneDX violations=%d for purl %q", len(resp.Violations), rawPURL)
			}
			if purlErr != nil {
				v := resp.Violations[0]
				if v.PackageName != "" || v.Version != "" || v.Ecosystem != "" {
					t.Fatalf("crafted CycloneDX fabricated identity from malformed purl %q: %+v", rawPURL, v)
				}
			}
		}

		cdxInventory := marshal(map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.5",
			"components":  []map[string]any{{"bom-ref": "c1", "type": "library", "purl": rawPURL}},
		})
		if resp, err := Evaluate(context.Background(), EvaluateRequest{Format: FormatCycloneDXJSON, Report: cdxInventory}, EvaluateOptions{}); err == nil {
			if resp == nil {
				t.Fatal("crafted CycloneDX inventory returned nil response")
			}
			if resp.Complete {
				t.Fatalf("crafted CycloneDX inventory complete for purl %q", rawPURL)
			}
			if resp.Decision == DecisionPass {
				t.Fatalf("crafted CycloneDX inventory passed for purl %q", rawPURL)
			}
		}
	})
}
