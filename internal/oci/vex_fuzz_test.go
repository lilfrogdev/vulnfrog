package oci

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func ociFuzzJSONExceedsDepth(raw []byte, maxDepth int) bool {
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

func ociFuzzHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func ociFuzzMalformedPURLBase(raw string) bool {
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return true
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 4 || len(trimmed) > 2048 || !strings.EqualFold(trimmed[:4], "pkg:") {
		return true
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	body := trimmed[4:]
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		subpath := body[idx+1:]
		body = body[:idx]
		if subpath == "" || strings.HasPrefix(subpath, "/") || strings.HasSuffix(subpath, "/") {
			return true
		}
		for _, seg := range strings.Split(subpath, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return true
			}
			for i := 0; i < len(seg); i++ {
				if seg[i] == '%' && (i+2 >= len(seg) || !ociFuzzHexByte(seg[i+1]) || !ociFuzzHexByte(seg[i+2])) {
					return true
				}
			}
			dec := strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", ".")
			dec = strings.ReplaceAll(strings.ReplaceAll(dec, "%2f", "/"), "%2F", "/")
			if dec == "." || dec == ".." || strings.Contains(dec, "/") {
				return true
			}
		}
	}
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		qualifiers := body[idx+1:]
		body = body[:idx]
		if strings.Contains(qualifiers, "?") {
			return true
		}
		seen := make(map[string]struct{})
		for _, pair := range strings.Split(qualifiers, "&") {
			if pair == "" {
				continue
			}
			key, val, ok := strings.Cut(pair, "=")
			decKey, kerr := url.PathUnescape(key)
			decVal, verr := url.PathUnescape(val)
			if !ok || kerr != nil || verr != nil || decKey == "" {
				return true
			}
			lk := strings.ToLower(decKey)
			for i := 0; i < len(lk); i++ {
				c := lk[i]
				if i == 0 && (c < 'a' || c > 'z') {
					return true
				}
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
					return true
				}
			}
			if decVal == "" {
				continue
			}
			if !utf8.ValidString(decVal) || strings.TrimSpace(decVal) != decVal || strings.IndexFunc(decVal, unicode.IsControl) >= 0 {
				return true
			}
			if _, dup := seen[lk]; dup {
				return true
			}
			seen[lk] = struct{}{}
		}
	}
	if len(body) == 0 {
		return true
	}
	for i := 0; i < len(body); i++ {
		if body[i] != '%' {
			continue
		}
		if i+2 >= len(body) || !ociFuzzHexByte(body[i+1]) || !ociFuzzHexByte(body[i+2]) {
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
	if strings.Contains(versionRaw, "/") {
		return true
	}
	decVer, err := url.PathUnescape(versionRaw)
	if err != nil || decVer == "" || !utf8.ValidString(decVer) || strings.TrimSpace(decVer) != decVer || strings.IndexFunc(decVer, unicode.IsControl) >= 0 {
		return true
	}
	for _, seg := range strings.Split(pathRaw, "/") {
		decSeg, err := url.PathUnescape(seg)
		if err != nil || decSeg == "" || decSeg == "." || decSeg == ".." || strings.ContainsAny(decSeg, `/\`) || !utf8.ValidString(decSeg) || strings.TrimSpace(decSeg) != decSeg || strings.IndexFunc(decSeg, unicode.IsControl) >= 0 {
			return true
		}
	}
	return false
}

func FuzzVEXProductMatch(f *testing.F) {
	targetPkg := ImagePackage{Name: "openssl", Version: "3.0.11-1~deb12u2", Ecosystem: "Debian:12", Arch: "amd64"}
	imageDigest := "sha256:" + strings.Repeat("e", 64)
	if !productMatchesPURL("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64", targetPkg) {
		f.Fatal("positive control failed: valid PURL with qualifier did not match targetPkg")
	}

	validVEX := `{"statements":[{"vulnerability":{"name":"CVE-2024-1000"},"products":["pkg:deb/debian/openssl@3.0.11-1~deb12u2"],"status":"not_affected","justification":"component_not_present"}]}`
	htmlVEX := `{"statements":[{"vulnerability":{"@id":"CVE-2024-1001","name":"CVE-2024-1001","aliases":["CVE-2024-1002"]},"products":[{"@id":"pkg:rpm/redhat/openssl@3.0.7-24.el9","purl":"pkg:rpm/redhat/openssl@3.0.7-24.el9"},{"identifiers":{"purl":"pkg:apk/alpine/musl@1.2.4-r2","pkg:nuget/foo":"1.0"}}],"status":"fixed"}]}`
	deep := strings.Repeat(`{"a":`, maxVEXDepth+1) + `1` + strings.Repeat(`}`, maxVEXDepth+1)
	manyStatements := make([]string, maxVEXStatements+1)
	for i := range manyStatements {
		manyStatements[i] = `{}`
	}
	hugeStatement := `{"statements":[{"vulnerability":{"name":"CVE-2024-1003"},"products":["pkg:deb/debian/openssl@3.0.11-1~deb12u2"],"status":"not_affected","justification":"` + strings.Repeat("j", 8192) + `"}]}`

	vexSeeds := [][]byte{
		[]byte(validVEX),
		[]byte(htmlVEX),
		[]byte(`{"statements":[]}`),
		[]byte(`null`),
		[]byte(deep),
		[]byte(`{"statements":[]} {"trailing":true}`),
		[]byte(`{"statements":[]} trailing`),
		[]byte(`{"statements":[`),
		[]byte(`{"statements":[{"vulnerability":{"name":"CVE-2024-1000"},"products":["pkg:deb/debian/openssl@3.0.11-1~deb12u2"],"status":"not_affected"}]}`),
		[]byte(`{"statements":[{"vulnerability":123,"products":"x","status":7}]}`),
		[]byte(`{"statements":[{"vulnerability":{"name":1},"products":[null,42],"status":[]}]}`),
		[]byte(`{"statements":[{"vulnerability":{"name":"CVE-2024-1000"},"products":["pkg:deb/debian/openssl@3.0.11-1~deb12u2"],"status":"not_affected"}]} `),
		[]byte(`not json`),
		[]byte(`{}`),
		[]byte{},
		[]byte(`{"statements":[` + strings.Join(manyStatements, ",") + `]}`),
		[]byte(hugeStatement),
	}
	for _, raw := range vexSeeds {
		f.Add("pkg:deb/debian/openssl@3.0.11-1~deb12u2", raw)
	}

	malformedVerticals := []string{
		"",
		"   ",
		"pkg:",
		"pkg:deb",
		"pkg:deb/",
		"pkg:deb//openssl@3.0.11-1~deb12u2",
		"pkg:deb/debian//openssl@3.0.11-1~deb12u2",
		"pkg:deb/debian/openssl@",
		"pkg:deb/debian/openssl",
		"pkg:deb/debian/opens%ZZsl@3.0.11-1~deb12u2",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?x=%ZZ",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2\x00",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2\x01",
		"pkg:deb/debian/\x00openssl@3.0.11-1~deb12u2",
		"pkg:deb /debian/openssl@3.0.11-1~deb12u2",
		"pkg:deb/ubuntu/openssl@3.0.11-1~deb12u2",
		"pkg:apk/alpine/openssl@3.0.11-1~deb12u2",
		"pkg:rpm/redhat/openssl@3.0.11-1~deb12u2",
		"pkg:pypi/openssl@3.0.11-1~deb12u2",
		"pkg:deb/debian/" + strings.Repeat("a", 4096) + "@3.0.11-1~deb12u2",
		"pkg:deb/debian/openssl@" + strings.Repeat("1", 4096),
		"sha256:" + strings.Repeat("e", 64),
		"sha256:short",
		"sha256:" + strings.Repeat("E", 64),
		"pkg:oci/example/app@" + imageDigest,
	}
	for _, product := range malformedVerticals {
		f.Add(product, []byte(validVEX))
	}

	seedProducts := []string{
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2",
		"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9",
		"pkg:apk/alpine/musl@1.2.4-r2",
		"pkg:golang/stdlib@1.22.0",
		"pkg:npm/%40scope/pkg@1.0.0",
		"pkg:pypi/requests@2.31.0",
		"PKG:deb/debian/openssl@3.0.11-1~deb12u2",
		"pkg:DEB/Debian/openssl@3.0.11-1~deb12u2",
		" pkg:deb/debian/openssl@3.0.11-1~deb12u2 ",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=x86_64&",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?%61rch=amd64",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?%61rch=",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=%00",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2\u0085",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2%00",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?=val",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=x86_64\x00",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2#../../etc/passwd",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=x86_64&" + strings.Repeat("x", 4096),
		"pkg:deb/debian/openssl@" + imageDigest,
		"pkg:oci/example/app@" + imageDigest + "?x=y",
	}
	for _, product := range seedProducts {
		f.Add(product, []byte(validVEX))
	}

	f.Fuzz(func(t *testing.T, rawProduct string, rawVEXJSON []byte) {
		_ = productMatchesPURL(rawProduct, targetPkg)
		_ = productMatchesDigest(rawProduct, imageDigest)
		_ = canonicalPackageEcosystem(rawProduct)

		if ociFuzzMalformedPURLBase(rawProduct) {
			if productMatchesPURL(rawProduct, targetPkg) {
				t.Fatalf("malformed PURL matched target package: %q", rawProduct)
			}
			if !productMatchesDigest(rawProduct, imageDigest) {
				doc := &VEXDocument{Statements: []VEXStatement{{
					VulnIDs:  []string{"CVE-2024-1000"},
					Products: []string{rawProduct},
					Status:   "not_affected",
				}}}
				if _, suppressed := doc.match([]string{"CVE-2024-1000"}, imageDigest, targetPkg); suppressed {
					t.Fatalf("malformed PURL suppressed finding: %q", rawProduct)
				}
			}
		}

		doc, err := ParseVEX(rawVEXJSON)
		if len(rawVEXJSON) > maxVEXBytes {
			if err == nil {
				t.Fatalf("ParseVEX accepted oversized document")
			}
			return
		}
		if !json.Valid(rawVEXJSON) && err == nil {
			t.Fatalf("ParseVEX accepted invalid JSON: %q", rawVEXJSON)
		}
		if ociFuzzJSONExceedsDepth(rawVEXJSON, maxVEXDepth) && err == nil {
			t.Fatalf("ParseVEX accepted excessive depth")
		}
		if err == nil && doc == nil {
			t.Fatal("ParseVEX returned nil document without error")
		}
		if err != nil {
			return
		}
		if _, suppressed := doc.match([]string{"CVE-2024-1000", "CVE-2024-1001", "CVE-2024-1002"}, imageDigest, targetPkg); suppressed {
			// Suppression is only expected when a parsed statement carries a valid matching product.
			foundValid := false
			for _, stmt := range doc.Statements {
				if stmt.Status != "not_affected" && stmt.Status != "fixed" {
					continue
				}
				idMatch := false
				for _, id := range stmt.VulnIDs {
					switch strings.ToLower(strings.TrimSpace(id)) {
					case "cve-2024-1000", "cve-2024-1001", "cve-2024-1002":
						idMatch = true
					}
				}
				if !idMatch {
					continue
				}
				for _, product := range stmt.Products {
					if productMatchesPURL(product, targetPkg) || productMatchesDigest(product, imageDigest) {
						foundValid = true
					}
				}
			}
			if !foundValid {
				t.Fatal("VEX document suppressed without a valid matching product")
			}
		}
		for _, stmt := range doc.Statements {
			for _, product := range stmt.Products {
				if ociFuzzMalformedPURLBase(product) && productMatchesPURL(product, targetPkg) {
					t.Fatalf("parsed malformed PURL matched target package: %q", product)
				}
			}
		}
	})
}
