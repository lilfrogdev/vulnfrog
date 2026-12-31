package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const publicBucket = `resource "aws_s3_bucket" "bucket" { acl = "public-read" }`

func TestContainment(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	parent := t.TempDir()
	dir := filepath.Join(parent, "root")
	file := fixture(t, dir, "sub/public.tf", publicBucket)
	outside := fixture(t, parent, "root-other/external.tf", publicBucket)
	for name, target := range map[string]string{
		"root/link.tf": outside, "root/dir": filepath.Dir(outside),
		"root/internal": "sub", "root/local.tf": "sub/public.tf", "link": dir,
	} {
		if err := os.Symlink(target, filepath.Join(parent, name)); err != nil {
			t.Fatal(err)
		}
	}
	wantFindings(t, mustScan(t, dir), "IAC-TF-AWS-001 critical sub/public.tf:1")
	for _, args := range []scanArgs{
		{Path: filepath.Join(dir, "link.tf")}, {Path: filepath.Join(dir, "dir") + "/"},
		{Path: file, Root: filepath.Join(parent, "link")}, {Path: "sub/public.tf", Root: filepath.Join(parent, "link")},
		{Path: outside, Root: dir}, {Path: "dir/external.tf", Root: dir},
		{Path: "internal/public.tf", Root: dir}, {Path: "local.tf", Root: dir},
		{Path: "sub/../sub/public.tf", Root: dir}, {Path: ".", Root: dir + "/sub/.."},
		{Path: `sub\..\sub\public.tf`, Root: dir}, {Path: "..", Root: dir},
		{Path: "a\x00b"}, {Path: "a\nb"}, {Path: "a\u0085b"}, {Path: ".", Root: dir + "\t"},
		{Path: strings.Repeat("x", 4097)}, {Path: ""}, {Path: file, Checks: []string{"unknown"}},
	} {
		if _, err := scan(request{scanArgs: args}, maxScanBytes); err == nil {
			t.Errorf("accepted %+v", args)
		}
	}
	t.Setenv("IAC_ALLOWED_ROOT", dir)
	for _, req := range []request{
		{scanArgs: scanArgs{Path: outside}},
		{scanArgs: scanArgs{Path: outside, Root: parent}},
		{scanArgs: scanArgs{Path: ".", Root: "internal"}},
		{scanArgs: scanArgs{Path: "."}, HostRoot: parent},
		{scanArgs: scanArgs{Path: ".", Root: dir}, HostRoot: filepath.Join(dir, "sub")},
	} {
		if _, err := scan(req, maxScanBytes); err == nil {
			t.Errorf("boundary bypass: %+v", req)
		}
	}
	out, err := scan(request{scanArgs: scanArgs{Path: "public.tf", Root: "sub"}, HostRoot: dir}, maxScanBytes)
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, out, "IAC-TF-AWS-001 critical public.tf:1")
	wantFindings(t, mustScan(t, file), "IAC-TF-AWS-001 critical public.tf:1")
}

func wantPartial(t *testing.T, out *ScanResult, truncated bool) {
	t.Helper()
	reason := "partial"
	if truncated {
		reason = "truncated"
	}
	r := out.Report
	if r.Status != "partial" || r.Authoritative || r.Error == "" || r.Truncated != truncated ||
		r.Observation.State != "unknown" || r.Observation.Reason != reason {
		t.Fatalf("invalid partial report: %+v", r)
	}
}

func TestBounds(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	t.Run("bytes", func(t *testing.T) {
		dir := t.TempDir()
		content := publicBucket + strings.Repeat(" ", maxFileBytes-len(publicBucket))
		path := fixture(t, dir, "a.tf", content)
		wantFindings(t, mustScan(t, path), "IAC-TF-AWS-001 critical a.tf:1")
		fixture(t, dir, "b.tf", content+" ")
		out := mustScan(t, dir)
		wantPartial(t, out, true)
		if len(out.Findings) != 1 {
			t.Fatal("oversized file was evaluated")
		}
	})
	t.Run("files", func(t *testing.T) {
		dir := t.TempDir()
		for i := range maxFiles {
			fixture(t, dir, fmt.Sprintf("a%04d.tf", i), "")
		}
		wantFindings(t, mustScan(t, dir))
		fixture(t, dir, "z.tf", publicBucket)
		out := mustScan(t, dir)
		wantPartial(t, out, true)
		if out.Summary.FilesScanned != 1000 || len(out.Findings) != 0 {
			t.Fatalf("unexpected file count: %+v", out.Summary)
		}
	})
	t.Run("directory depth", func(t *testing.T) {
		dir := t.TempDir()
		sub := strings.Repeat("d/", 16)
		fixture(t, dir, sub+"a.tf", publicBucket)
		wantFindings(t, mustScan(t, dir), "IAC-TF-AWS-001 critical "+sub+"a.tf:1")
		fixture(t, dir, sub+"e/b.tf", publicBucket)
		out := mustScan(t, dir)
		wantPartial(t, out, true)
		if len(out.Findings) != 1 {
			t.Fatal("walked past directory depth cap")
		}
	})
	t.Run("parser depth", func(t *testing.T) {
		nested := strings.Repeat("[", 33) + "0" + strings.Repeat("]", 33)
		for file, src := range map[string]string{
			"a.tf": "locals { x = " + nested + " }", "b.tf.json": nested, "c.yaml": "k: " + nested,
			"d.yml": strings.Repeat("- ", 33) + "end", "e.tf": strings.Repeat("block { ", 33) + strings.Repeat("}", 33),
		} {
			out := mustScan(t, fixture(t, t.TempDir(), file, src))
			wantPartial(t, out, true)
			if out.Summary.ParseErrors != 1 {
				t.Errorf("%s depth cap did not count as a parser error", file)
			}
		}
	})
	t.Run("deadline", func(t *testing.T) {
		out, err := scan(request{scanArgs: scanArgs{Path: t.TempDir()}, Deadline: 1}, maxScanBytes)
		if err != nil {
			t.Fatal(err)
		}
		wantPartial(t, out, true)
	})
}

func TestInvalidSyntax(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	for file, src := range map[string]string{
		"a.tf": `resource "aws_kms_key" "key" {`, "b.tf": `locals { x = "unclosed }`,
		"c.tf": `/*`, "d.tf": "locals { x = <<EOF\nunterminated\n", "e.tf": `x = [1,`,
		"f.tf.json": `{"resource":`, "g.json": `{} true`, "h.yaml": "kind: Pod\nspec: {containers: [",
		"i.yml": "kind: Secret\nstringData: {key: 'do-not-print}",
	} {
		path := fixture(t, dir, file, src)
		out := mustScan(t, path)
		wantPartial(t, out, false)
		if out.Summary.ParseErrors != 1 || strings.Contains(out.Report.Error, "do-not-print") {
			t.Errorf("unsafe or missing parse error: %s", file)
		}
	}
	fixture(t, dir, "valid.tf", publicBucket)
	out := mustScan(t, dir)
	wantPartial(t, out, false)
	if len(out.Findings) != 1 || out.Summary.ParseErrors != 9 {
		t.Fatalf("failed to retain valid findings: %+v", out.Summary)
	}
}

func TestAmbiguousAttributes(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	for file, src := range map[string]string{
		"a.tf":      `resource "aws_s3_bucket" "b" { acl="private" acl="public-read" }`,
		"b.tf.json": `{"resource": {}, "resource": {}}`,
		"c.yml":     "kind: Pod\nkind: Secret",
		"d.yaml":    "spec: {hostPID: false, hostPID: true}",
	} {
		wantPartial(t, mustScan(t, fixture(t, t.TempDir(), file, src)), false)
	}
}
