package vex

import (
	"strings"
	"testing"
)

func TestParseAndMatchVEX(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	raw := `{"statements":[
		{"vulnerability":{"name":"CVE-2026-1000","aliases":["GHSA-1"]},"products":["pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64"],"status":"not_affected","justification":"vulnerable_code_not_present"},
		{"vulnerability":"CVE-2026-1001","products":["pkg:oci/example/app@` + digest + `"],"status":"fixed"},
		{"vulnerability":"CVE-2026-1002","products":[],"status":"not_affected"}
	]}`
	doc, err := ParseVEX([]byte(raw))
	if err != nil {
		t.Fatalf("ParseVEX: %v", err)
	}
	pkg := ImagePackage{Name: "openssl", Version: "3.0.11-1~deb12u2", Arch: "amd64", Ecosystem: "Debian:12"}
	suppression, ok := doc.Match([]string{"GHSA-1"}, "", pkg)
	if !ok || suppression.VulnID != "GHSA-1" || suppression.Status != "not_affected" || suppression.Justification != "vulnerable_code_not_present" {
		t.Fatalf("unexpected suppression: %+v ok=%v", suppression, ok)
	}
	suppression, ok = doc.Match([]string{"CVE-2026-1001"}, digest, ImagePackage{Name: "app", Version: "1", Ecosystem: "npm"})
	if !ok || suppression.Status != "fixed" {
		t.Fatalf("digest suppression failed: %+v ok=%v", suppression, ok)
	}
	if _, ok := doc.Match([]string{"CVE-2026-1002"}, "", pkg); ok {
		t.Fatal("empty products should not match")
	}
	if _, ok := doc.Match([]string{"CVE-2026-1000"}, "", ImagePackage{Name: "openssl", Version: "3.0.11-1~deb12u2", Arch: "arm64", Ecosystem: "Debian:12"}); ok {
		t.Fatal("wrong architecture should not match")
	}
}

func TestParseVEXBounds(t *testing.T) {
	if _, err := ParseVEX(nil); err == nil {
		t.Fatal("empty VEX should fail")
	}
	if _, err := ParseVEX([]byte(`{"statements":[`)); err == nil {
		t.Fatal("malformed VEX should fail")
	}
	deep := strings.Repeat("[", MaxVEXDepth+1) + strings.Repeat("]", MaxVEXDepth+1)
	if _, err := ParseVEX([]byte(deep)); err == nil {
		t.Fatal("deep VEX should fail")
	}
	var b strings.Builder
	b.WriteString(`{"statements":[`)
	for i := 0; i < MaxVEXStatements+1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{}`)
	}
	b.WriteString(`]}`)
	if _, err := ParseVEX([]byte(b.String())); err == nil {
		t.Fatal("excess statements should fail")
	}
	if _, err := ParseVEX([]byte(strings.Repeat(" ", MaxVEXBytes+1))); err == nil {
		t.Fatal("oversized VEX should fail")
	}
}

func TestProductMatchingStrictness(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	if !ProductMatchesDigest("pkg:oci/example/app@"+digest, strings.ToUpper(digest)) {
		t.Fatal("valid digest did not match")
	}
	if !ProductMatchesDigest("registry.example/app@"+digest, digest) {
		t.Fatal("valid image reference digest did not match")
	}
	if !ProductMatchesDigest("LOCALHOST/team/web@"+digest, digest) {
		t.Fatal("uppercase localhost image reference digest did not match")
	}
	for _, bad := range []string{
		"pkg:npm/lodash@4.17.21",
		"pkg:oci/app@latest",
		"pkg:oci/app@sha256:" + strings.Repeat("z", 64),
		"pkg:oci/app@latest?repository_url=@" + digest,
		"registry.example//app@" + digest,
		"@@",
	} {
		if ProductMatchesDigest(bad, digest) {
			t.Fatalf("invalid product matched digest: %s", bad)
		}
	}
	pkg := ImagePackage{Name: "openssl", Version: "3.0.11-1~deb12u2", Arch: "amd64", Ecosystem: "Debian:12"}
	if !ProductMatchesPURL("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64", pkg) {
		t.Fatal("valid PURL did not match")
	}
	if !ProductMatchesPURL("pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9", ImagePackage{Name: "openssl", Version: "3.0.7-24.el9", Arch: "x86_64", Ecosystem: "Red Hat:9"}) {
		t.Fatal("rpm PURL did not match")
	}
	if ProductMatchesPURL("pkg:deb/ubuntu/openssl@3.0.11-1~deb12u2", pkg) {
		t.Fatal("cross-distro PURL matched")
	}
	if ProductMatchesPURL("pkg:npm/foo@1.0.0?x=@2.0.0", ImagePackage{Name: "foo", Version: "2.0.0", Ecosystem: "npm"}) {
		t.Fatal("qualifier version matched")
	}
	if got := CanonicalPackageEcosystem("Oracle Linux:9"); got != "rpm" {
		t.Fatalf("CanonicalPackageEcosystem = %q", got)
	}
}
