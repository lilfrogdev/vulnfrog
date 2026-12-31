package vex

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeReleaseFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateReleaseVEXWithSBOM(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "vex.json")
	sbomDir := filepath.Join(dir, "sbom")
	writeReleaseFixture(t, source, `{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "role": "project maintainer",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-2001"},
      "products": [{
        "@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog",
        "subcomponents": [{"@id": "pkg:golang/golang.org/x/crypto@v0.31.0"}]
      }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    },
    {
      "vulnerability": {"name": "CVE-2026-2002"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.16.0"}],
      "status": "fixed"
    }
  ]
}`)
	writeReleaseFixture(t, filepath.Join(sbomDir, "vulnfrog-linux-amd64.cdx.json"), `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog"
    }
  },
  "components": [{"purl": "pkg:golang/golang.org/x/crypto@v0.31.0"}]
}`)
	outA := filepath.Join(dir, "out-a.openvex.json")
	outB := filepath.Join(dir, "out-b.openvex.json")
	opts := ReleaseOptions{Source: source, Version: "0.17.1", SBOMDir: sbomDir, Timestamp: "2026-01-01T00:00:00Z", Output: outA}
	res, err := GenerateReleaseVEX(opts)
	if err != nil || !res.Written || res.Tag != "v0.17.1" {
		t.Fatalf("GenerateReleaseVEX: res=%+v err=%v", res, err)
	}
	opts.Output = outB
	if _, err := GenerateReleaseVEX(opts); err != nil {
		t.Fatalf("GenerateReleaseVEX second run: %v", err)
	}
	a, err := os.ReadFile(outA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(outB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("generated release VEX is not deterministic")
	}
	if !bytes.Contains(a, []byte(`"CVE-2026-2001"`)) || bytes.Contains(a, []byte(`"CVE-2026-2002"`)) {
		t.Fatalf("unexpected matched statements:\n%s", a)
	}
	if err := ValidateReleaseVEXFile(outA, ""); err != nil {
		t.Fatalf("generated document failed validation: %v", err)
	}
}

func TestGenerateReleaseVEXZeroStatementsRemovesOutput(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "vex.json")
	writeReleaseFixture(t, source, `{"schema":"vulnfrog-vex-source/v1","author":"Test","document_version":1,"statements":[]}`)
	output := filepath.Join(dir, "stale.openvex.json")
	writeReleaseFixture(t, output, `{}`)
	res, err := GenerateReleaseVEX(ReleaseOptions{Source: source, Version: "0.17.1", Timestamp: "2026-01-01T00:00:00Z", Output: output, WorkDir: dir})
	if err != nil {
		t.Fatalf("GenerateReleaseVEX: %v", err)
	}
	if res.Written {
		t.Fatal("empty source should not write output")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("stale output still exists: %v", err)
	}
}

func TestValidateReleaseVEXRejections(t *testing.T) {
	dir := t.TempDir()
	valid := `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex.json",
  "author": "Test",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": [{
    "vulnerability": {"name": "CVE-2026-3000"},
    "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
    "status": "fixed"
  }]
}`
	validPath := filepath.Join(dir, "valid.json")
	writeReleaseFixture(t, validPath, valid)
	if err := ValidateReleaseVEXFile(validPath, dir); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	badDocs := map[string]string{
		"bad-context": strings.Replace(valid, "ns/v0.2.0", "ns/v0.1.0", 1),
		"bad-purl":    strings.Replace(valid, "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1", "not-a-purl", 1),
		"bad-iri":     strings.Replace(valid, "https://example.com/vex.json", "not-an-iri", 1),
		"bad-time":    strings.Replace(valid, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00+00:75", 1),
		"unknown":     strings.Replace(valid, `"version": 1,`, `"version": 1, "unexpected": true,`, 1),
		"no-stmts":    strings.Replace(valid, `"status": "fixed"`, `"status": "not_affected"`, 1),
	}
	for name, doc := range badDocs {
		path := filepath.Join(dir, name+".json")
		writeReleaseFixture(t, path, doc)
		if err := ValidateReleaseVEXFile(path, dir); err == nil {
			t.Errorf("%s should be rejected", name)
		}
	}
	relativeDoc := filepath.Join(dir, "relative.json")
	writeReleaseFixture(t, relativeDoc, valid)
	if err := ValidateReleaseVEXFile("relative.json", dir); err != nil {
		t.Fatalf("workdir-relative validation failed: %v", err)
	}
}

func TestResolveReleaseTimestampFallbacks(t *testing.T) {
	t.Setenv("BUILD_DATE", "")
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	got, err := relResolveTimestamp("", "")
	if err != nil || got != "1970-01-01T00:00:00Z" {
		t.Fatalf("timestamp = %q err=%v", got, err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1704067200")
	got, err = relResolveTimestamp("", "")
	if err != nil || got != "2024-01-01T00:00:00Z" {
		t.Fatalf("epoch timestamp = %q err=%v", got, err)
	}
	t.Setenv("BUILD_DATE", "2025-02-03T04:05:06Z")
	got, err = relResolveTimestamp("", "")
	if err != nil || got != "2025-02-03T04:05:06Z" {
		t.Fatalf("build date timestamp = %q err=%v", got, err)
	}
	if _, err := relResolveTimestamp("bad", ""); err == nil {
		t.Fatal("invalid explicit timestamp should fail")
	}
}
