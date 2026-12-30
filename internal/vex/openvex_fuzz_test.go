package vex

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func vexFuzzJSONExceedsDepth(raw []byte, maxDepth int) bool {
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

func vexFuzzMalformedPURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 4 || !strings.EqualFold(trimmed[:4], "pkg:") {
		return true
	}
	if len(trimmed) > 2048 {
		return true
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	body := trimmed[4:]
	subpath := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		subpath = body[idx+1:]
		if subpath == "" || strings.HasPrefix(subpath, "/") || strings.HasSuffix(subpath, "/") {
			return true
		}
		for _, seg := range strings.Split(subpath, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return true
			}
			for i := 0; i < len(seg); i++ {
				if seg[i] == '%' && (i+2 >= len(seg) || !vexFuzzHex(seg[i+1]) || !vexFuzzHex(seg[i+2])) {
					return true
				}
			}
			dec := strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", ".")
			dec = strings.ReplaceAll(strings.ReplaceAll(dec, "%2f", "/"), "%2F", "/")
			if dec == "." || dec == ".." || strings.Contains(dec, "/") {
				return true
			}
		}
		body = body[:idx]
	}
	qualifiers := ""
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		qualifiers = body[idx+1:]
		body = body[:idx]
		if qualifiers == "" || strings.HasSuffix(qualifiers, "&") || strings.HasPrefix(qualifiers, "&") || strings.Contains(qualifiers, "&&") {
			return true
		}
		for _, pair := range strings.Split(qualifiers, "&") {
			key, value, ok := strings.Cut(pair, "=")
			if !ok || key == "" || value == "" {
				return true
			}
			if strings.Contains(key, "%") || strings.Contains(value, "%%") {
				return true
			}
		}
	}
	for i := 0; i < len(body); i++ {
		if body[i] != '%' {
			continue
		}
		if i+2 >= len(body) || !vexFuzzHex(body[i+1]) || !vexFuzzHex(body[i+2]) {
			return true
		}
		i += 2
	}
	slash := strings.IndexByte(body, '/')
	if slash <= 0 || slash == len(body)-1 {
		return true
	}
	rest := body[slash+1:]
	at := strings.LastIndexByte(rest, '@')
	if at <= 0 || at+1 >= len(rest) {
		return true
	}
	pathRaw := rest[:at]
	versionRaw := rest[at+1:]
	if versionRaw == "" || strings.Contains(versionRaw, "/") {
		return true
	}
	for _, seg := range strings.Split(pathRaw, "/") {
		if seg == "" {
			return true
		}
	}
	return false
}

func vexFuzzHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func FuzzVEXProductMatch(f *testing.F) {
	pinnedProduct := "pkg:deb/openssl@3.0.1"
	pinnedKey := canonicalProductIdentityKey(pinnedProduct)
	pinnedFindings := []models.Finding{{
		ID:          "fnd_1",
		WorkspaceID: "ws_1",
		HostID:      "host_1",
		Fingerprint: "fp_1",
		Status:      models.FindingStatusOpen,
		CVEIDs:      []string{"CVE-2026-1111"},
		Evidence: map[string]any{
			"product_id":      pinnedProduct,
			"package_name":    "openssl",
			"package_version": "3.0.1",
			"ecosystem":       "deb",
		},
	}}

	marshalDoc := func(doc Document) []byte {
		raw, err := json.Marshal(doc)
		if err != nil {
			panic(err)
		}
		return raw
	}
	validNotAffected := marshalDoc(Document{
		Context:   OpenVEXContext,
		ID:        "https://example.test/vex/doc-1",
		Author:    "Vulnfrog",
		Timestamp: "2026-01-02T03:04:05Z",
		Version:   1,
		Statements: []Statement{{
			Vulnerability: Vulnerability{Name: "CVE-2026-1111"},
			Products:      []Product{{ID: pinnedProduct}},
			Status:        VEXStatusNotAffected,
			Justification: JustificationComponentNotPresent,
		}},
	})
	validAffected := marshalDoc(Document{
		Context:   OpenVEXContext,
		ID:        "https://example.test/vex/doc-2",
		Author:    "Vulnfrog",
		Timestamp: "2026-01-02T03:04:05Z",
		Version:   1,
		Statements: []Statement{{
			Vulnerability:   Vulnerability{Name: "CVE-2026-2222"},
			Products:        []Product{{ID: "pkg:rpm/redhat/openssl@3.0.7-24.el9"}},
			Status:          VEXStatusAffected,
			ActionStatement: "Upgrade openssl",
		}},
	})
	validFixed := marshalDoc(Document{
		Context:   OpenVEXContext,
		ID:        "https://example.test/vex/doc-3",
		Author:    "Vulnfrog",
		Timestamp: "2026-01-02T03:04:05Z",
		Version:   1,
		Statements: []Statement{{
			Vulnerability: Vulnerability{Name: "CVE-2026-3333"},
			Products:      []Product{{ID: "pkg:npm/%40scope/pkg@1.0.0"}},
			Status:        VEXStatusFixed,
		}},
	})
	deep := strings.Repeat(`{"a":`, openVEXMaxJSONDepth+1) + `1` + strings.Repeat(`}`, openVEXMaxJSONDepth+1)
	dupKeys := `{"@context":"https://openvex.dev/ns/v0.2.0","@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/dup","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"fixed"}]}`
	unknownField := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/unk","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"extra":true,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"fixed"}]}`
	invalidStatus := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex/bad","author":"a","timestamp":"2026-01-02T03:04:05Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1111"},"products":[{"@id":"pkg:deb/openssl@3.0.1"}],"status":"bogus"}]}`

	docSeeds := [][]byte{
		validNotAffected,
		validAffected,
		validFixed,
		[]byte(dupKeys),
		[]byte(unknownField),
		[]byte(invalidStatus),
		[]byte(deep),
		append(append([]byte(nil), validNotAffected...), []byte(` {"x":1}`)...),
		[]byte(`{"@context":"https://openvex.dev/ns/v0.2.0"`),
		[]byte(`not json`),
		[]byte(`{}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte{},
	}
	for _, raw := range docSeeds {
		f.Add(pinnedProduct, raw)
	}

	productSeeds := []string{
		pinnedProduct,
		"PKG:deb/openssl@3.0.1",
		"pkg:DEB/openssl@3.0.1",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2",
		"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9",
		"pkg:apk/alpine/musl@1.2.4-r2",
		"pkg:golang/stdlib@1.22.0",
		"pkg:npm/%40scope/pkg@1.0.0",
		"pkg:pypi/requests@2.31.0",
		"pkg:deb/openssl@3.0.1?=val",
		"pkg:deb/openssl@3.0.1?arch=x86_64&",
		"pkg:deb/openssl@3.0.1?",
		"pkg:deb/openssl@3.0.1#../etc/passwd",
		"pkg:generic/widget@1.0#docs/release..notes",
		"pkg:deb/openssl@3.0.1?x=%ZZ",
		"pkg:deb/opens%ZZsl@3.0.1",
		"pkg:deb//openssl@3.0.1",
		"pkg:deb/openssl",
		"pkg:deb/openssl@",
		"pkg:0/0@/",
		"pkg:deb/openssl@3.0.1\x00",
		"pkg:deb/\x00openssl@3.0.1",
		"pkg:deb/openssl@3.0.1\x01",
		"pkg:deb/openssl@3.0.1?" + strings.Repeat("x", 4096),
		"pkg:deb/" + strings.Repeat("a", 4096) + "@3.0.1",
		"pkg:rpm/redhat/openssl@3.0.1",
		"pkg:deb/openssl@3.0.2",
		"pkg:deb/curl@3.0.1",
		"",
		"   ",
		"pkg:",
		"not-a-purl",
		"pkg:npm/@scope/pkg@1.0.0",
	}
	for _, rawProduct := range productSeeds {
		f.Add(rawProduct, validNotAffected)
	}

	f.Fuzz(func(t *testing.T, rawProduct string, rawDoc []byte) {
		parsed, ok := parseProductPURL(rawProduct)
		key := canonicalProductIdentityKey(rawProduct)
		_ = normalizedProductKey(rawProduct)
		matches, err := matchFindingsForProduct("CVE-2026-1111", rawProduct, parsed, pinnedFindings)
		_ = err
		if key != pinnedKey && len(matches) != 0 {
			t.Fatalf("different product identity matched finding: %q", rawProduct)
		}
		if vexFuzzMalformedPURL(rawProduct) {
			if len(matches) != 0 {
				t.Fatalf("malformed PURL matched finding: %q", rawProduct)
			}
			if ok && parsed.version != "" {
				t.Fatalf("malformed PURL accepted by parseProductPURL: %q", rawProduct)
			}
		}
		if ok && parsed.version == "" && len(matches) != 0 {
			t.Fatalf("versionless PURL matched finding: %q", rawProduct)
		}

		doc, parseErr := ParseAndValidateOpenVEX(rawDoc)
		if !json.Valid(rawDoc) && parseErr == nil {
			t.Fatalf("ParseAndValidateOpenVEX accepted invalid JSON: %q", rawDoc)
		}
		if vexFuzzJSONExceedsDepth(rawDoc, openVEXMaxJSONDepth) && parseErr == nil {
			t.Fatalf("ParseAndValidateOpenVEX accepted excessive depth")
		}
		if parseErr == nil && doc == nil {
			t.Fatal("ParseAndValidateOpenVEX returned nil document without error")
		}
	})
}
