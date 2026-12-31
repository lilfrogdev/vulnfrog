package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var binaryPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vfvet-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binaryPath = filepath.Join(dir, "vfvet")
	cmd := exec.Command("go", "build", "-o", binaryPath, "main.go")
	cmd.Env = mergeEnv("CGO_ENABLED=0", "GOFIPS140=v1.0.0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build vfvet: %v\n%s\n", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func mergeEnv(extra ...string) []string {
	drop := map[string]bool{"VULNFROG_ALLOW_DEP_CHANGE": true}
	for _, kv := range extra {
		if i := strings.Index(kv, "="); i >= 0 {
			drop[kv[:i]] = true
		}
	}
	out := make([]string, 0, len(os.Environ())+len(extra))
	for _, kv := range os.Environ() {
		key := kv
		if i := strings.Index(kv, "="); i >= 0 {
			key = kv[:i]
		}
		if !drop[key] {
			out = append(out, kv)
		}
	}
	return append(out, extra...)
}

type runResult struct {
	stdout string
	stderr string
	exit   int
}

func runVfvet(t *testing.T, root string, extraEnv []string, args ...string) runResult {
	t.Helper()
	fullArgs := append([]string{"-root", root}, args...)
	cmd := exec.Command(binaryPath, fullArgs...)
	cmd.Env = mergeEnv(extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := runResult{stdout: stdout.String(), stderr: stderr.String()}
	if err == nil {
		res.exit = 0
		return res
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run vfvet: %v", err)
	}
	res.exit = exitErr.ExitCode()
	return res
}

func requirePass(t *testing.T, res runResult) {
	t.Helper()
	if res.exit != 0 {
		t.Fatalf("expected exit 0, got %d\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
	}
}

func requireFail(t *testing.T, res runResult, needles ...string) {
	t.Helper()
	if res.exit != 1 {
		t.Fatalf("expected exit 1, got %d\nstdout:\n%s\nstderr:\n%s", res.exit, res.stdout, res.stderr)
	}
	for _, needle := range needles {
		if !strings.Contains(res.stderr, needle) {
			t.Fatalf("stderr missing %q\nstderr:\n%s", needle, res.stderr)
		}
	}
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDualClockFreshness(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "internal/analyzer/analyzer.go", "package analyzer\nimport \"time\"\nfunc ok() time.Time { return time.Now() }\n")
	writeFile(t, passRoot, "internal/cases/reconciler_verify.go", "package cases\nfunc ok() {}\n")
	res := runVfvet(t, passRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "internal/analyzer/new.go", "package analyzer\nimport \"time\"\nfunc bad() time.Time { return time.Now() }\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requireFail(t, res, "vf-dual-clock-freshness", "internal/analyzer/new.go", "time.Now")

	ratchetRoot := t.TempDir()
	writeFile(t, ratchetRoot, "internal/analyzer/analyzer.go", "package analyzer\nimport \"time\"\nfunc bad() [4]time.Time { return [4]time.Time{time.Now(), time.Now(), time.Now(), time.Now()} }\n")
	res = runVfvet(t, ratchetRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requireFail(t, res, "per-file ratchet max 3", "internal/analyzer/analyzer.go")

	rawRoot := t.TempDir()
	writeFile(t, rawRoot, "internal/cases/raw.go", "package cases\ntype Report struct { Status string; Authoritative bool }\ntype Facts struct { CollectorReports map[string]Report }\nfunc direct(f Facts) string { return f.CollectorReports[\"x\"].Status }\nfunc viaVar(f Facts) string { rep := f.CollectorReports[\"y\"]; return rep.Status }\nfunc viaRange(f Facts) bool { for _, rep := range f.CollectorReports { if rep.Authoritative { return true } }; return false }\n")
	res = runVfvet(t, rawRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requireFail(t, res, "raw CollectorReports", "internal/cases/raw.go")

	crossRoot := t.TempDir()
	writeFile(t, crossRoot, "internal/analyzer/fresh.go", "package analyzer\nfunc f(IngestReferenceNow int) { ValidateSnapshotEvidence(); CollectorFresh() }\n")
	res = runVfvet(t, crossRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requireFail(t, res, "single-clock freshness helper ValidateSnapshotEvidence", "single-clock freshness helper CollectorFresh")

	okFreshRoot := t.TempDir()
	writeFile(t, okFreshRoot, "internal/analyzer/fresh.go", "package analyzer\nfunc f(IngestReferenceNow int) { ValidateSnapshotEvidence(IngestReferenceNow); IsFresh(IngestReferenceNow) }\n")
	res = runVfvet(t, okFreshRoot, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requirePass(t, res)
}

func TestSinglePURL(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "internal/purl/purl.go", "package purl\nimport \"strings\"\nfunc f(v string) bool { return strings.EqualFold(v, \"pkg:\") }\n")
	writeFile(t, passRoot, "internal/foo/ok.go", "package foo\nimport \"strings\"\nfunc f(v string) bool { return strings.HasPrefix(v, \"pkg:foo\") }\n")
	writeFile(t, passRoot, "internal/detection/health.go", "package detection\nimport \"strings\"\nfunc f(v string) bool { return strings.EqualFold(v, \"pkg:\") }\n")
	writeFile(t, passRoot, "internal/vex/openvex.go", "package vex\nimport \"strings\"\nfunc f(v string) bool { _, _, _ = strings.Cut(v, \"pkg:\"); return strings.HasPrefix(v, \"pkg:\") }\n")
	res := runVfvet(t, passRoot, nil, "-checks", "vf-single-purl", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "internal/newpkg/bad.go", "package newpkg\nimport \"strings\"\nfunc f(v string) bool { return strings.EqualFold(v, \"PKG:\") }\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-single-purl", "-skip-deps")
	requireFail(t, res, "vf-single-purl", "internal/newpkg/bad.go", "per-file ratchet max 0")

	ratchetRoot := t.TempDir()
	writeFile(t, ratchetRoot, "internal/detection/health.go", "package detection\nimport \"strings\"\nfunc f(v string) bool { return strings.EqualFold(v, \"pkg:\") || strings.HasPrefix(v, \"pkg:\") }\n")
	res = runVfvet(t, ratchetRoot, nil, "-checks", "vf-single-purl", "-skip-deps")
	requireFail(t, res, "internal/detection/health.go", "per-file ratchet max 1")
}

func TestAgentReadonly(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "internal/collectors/open.go", "package collectors\nimport (\"os\"; \"syscall\")\nfunc f(p string) (*os.File, error) { return os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) }\n")
	writeFile(t, passRoot, "internal/collectors/logs.go", "package collectors\nimport \"os\"\nfunc f() { _, _ = os.CreateTemp(\"\", \"x\") }\n")
	writeFile(t, passRoot, "cmd/agent/upgrade_lock_unix.go", "package main\nimport \"os\"\nfunc f(p string) { _, _ = os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600) }\n")
	writeFile(t, passRoot, "cmd/agent/main.go", "package main\nimport \"os\"\nfunc f() { _ = os.WriteFile(\"x\", nil, 0o600) }\n")
	writeFile(t, passRoot, "internal/ebpf/ok.go", "package ebpf\ntype srv struct{}\nfunc (srv) Serve() {}\nfunc use(s srv) { s.Serve() }\n")
	res := runVfvet(t, passRoot, nil, "-checks", "vf-agent-readonly", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "cmd/agent/net.go", "package main\nimport \"net\"\nfunc f() { _, _ = net.Listen(\"tcp\", \":0\") }\n")
	writeFile(t, badRoot, "cmd/agent/server.go", "package main\nimport \"net/http\"\nfunc f(srv *http.Server) { _ = srv.ListenAndServe() }\nfunc g() { _ = (&http.Server{}).Serve(nil) }\n")
	writeFile(t, badRoot, "internal/collectors/write.go", "package collectors\nimport \"os\"\nfunc f() { _ = os.WriteFile(\"x\", nil, 0o600) }\n")
	writeFile(t, badRoot, "internal/ebpf/open.go", "package ebpf\nimport \"os\"\nfunc f(p string, flags int) { _, _ = os.OpenFile(p, flags, 0) }\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-agent-readonly", "-skip-deps")
	requireFail(t, res, "cmd/agent/net.go", "network listener", "cmd/agent/server.go", "http.Server", "internal/collectors/write.go", "forbidden file write", "internal/ebpf/open.go", "non-read-only os.OpenFile")
}

func TestAgentDepsRejectPluginHostAndPostgres(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module github.com/lilfrogdev/vulnfrog\ngo 1.26.12\nrequire github.com/jackc/pgx/v5 v5.14.1\nreplace github.com/jackc/pgx/v5 => ./pgx\n")
	writeFile(t, root, "pgx/go.mod", "module github.com/jackc/pgx/v5\ngo 1.26.12\n")
	writeFile(t, root, "pgx/pgx.go", "package pgx\n")
	writeFile(t, root, "internal/pluginhost/host.go", "package pluginhost\n")
	writeFile(t, root, "internal/store/postgres/postgres.go", "package postgres\nimport _ \"github.com/jackc/pgx/v5\"\n")
	writeFile(t, root, "cmd/agent/main.go", `package main
import (
	_ "github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	_ "github.com/lilfrogdev/vulnfrog/internal/store/postgres"
)
func main() {}
`)
	findings := checkAgentDeps(root)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, dep := range []string{"github.com/jackc/pgx/v5", "github.com/lilfrogdev/vulnfrog/internal/pluginhost", "github.com/lilfrogdev/vulnfrog/internal/store/postgres"} {
			want := "forbidden agent dependency (linux/" + arch + "): " + dep
			if !strings.Contains(fmt.Sprint(findings), want) {
				t.Errorf("missing %q in %v", want, findings)
			}
		}
	}
}

func TestNoTestSleepRatchet(t *testing.T) {
	root := t.TempDir()
	allow := "# ratchet\ninternal/bar/zero_test.go 5\ninternal/foo/listed_test.go 2\n"
	writeFile(t, root, "tools/vfvet/sleep-allowlist.txt", allow)
	writeFile(t, root, "internal/bar/zero_test.go", "package bar\nimport \"testing\"\nfunc TestZero(t *testing.T) {}\n")
	writeFile(t, root, "internal/foo/listed_test.go", "package foo\nimport (\n\t\"testing\"\n\ttt \"time\"\n)\nfunc TestListed(t *testing.T) {\n\t// time.Sleep(0) in comment\n\t_ = \"time.Sleep(0)\"\n\ttt.Sleep(0)\n}\n")
	res := runVfvet(t, root, nil, "-checks", "vf-no-test-sleep", "-skip-deps")
	requirePass(t, res)

	writeFile(t, root, "internal/foo/listed_test.go", "package foo\nimport (\n\t\"testing\"\n\t\"time\"\n)\nfunc TestListed(t *testing.T) {\n\ttime.Sleep(0)\n\ttime.Sleep(0)\n\ttime.Sleep(0)\n}\n")
	res = runVfvet(t, root, nil, "-checks", "vf-no-test-sleep", "-skip-deps")
	requireFail(t, res, "internal/foo/listed_test.go", "found 3 time.Sleep", "lines 7, 8, 9", "allowed max 2")

	writeFile(t, root, "internal/foo/extra_test.go", "package foo\nimport \"time\"\nfunc helper() { time.Sleep(0) }\n")
	res = runVfvet(t, root, nil, "-checks", "vf-no-test-sleep", "-skip-deps")
	requireFail(t, res, "internal/foo/extra_test.go", "allowed max 0")
}

func TestStorageBoundary(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "internal/store/sqlite/ok.go", "package sqlite\nconst q = `CREATE TABLE IF NOT EXISTS hosts (id TEXT)`\n")
	writeFile(t, passRoot, "internal/logstore/ok.go", "package logstore\nconst x = 1\n")
	res := runVfvet(t, passRoot, nil, "-checks", "vf-storage-boundary", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "internal/store/sqlite/raw.go", "package sqlite\nconst q = `create temp table if not exists \"audit_logs\" (id TEXT)`\n")
	writeFile(t, badRoot, "internal/store/sqlite/parquet.go", "package sqlite\nimport _ \"github.com/parquet-go/parquet-go/compress\"\n")
	writeFile(t, badRoot, "internal/logstore/sql.go", "package logstore\nimport (\n\t\"database/sql\"\n\t_ \"modernc.org/sqlite\"\n)\nvar _ *sql.DB\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-storage-boundary", "-skip-deps")
	requireFail(t, res, "internal/store/sqlite/raw.go", "audit_logs", "internal/store/sqlite/parquet.go", "parquet-go", "internal/logstore/sql.go", "database/sql", "sqlite")
}

func TestSecretLeak(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "internal/models/ok.go", "package models\ntype User struct {\n\tPasswordHash string `json:\"-\"`\n\tSigningSecretConfigured bool `json:\"signing_secret_configured\"`\n\tSigningSecretMasked string `json:\"signing_secret_masked,omitempty\"`\n\tPrivateKeyFingerprint string `json:\"private_key_fingerprint\"`\n\tTokenHashAlgo string `json:\"token_hash_algo\"`\n}\ntype RawMint struct {\n\tRawToken string `json:\"raw_token\"`\n\tPollSecret string `json:\"poll_secret\"`\n}\ntype LoginRequest struct {\n\tPasswordHash string `json:\"password_hash\"`\n}\n")
	writeFile(t, passRoot, "internal/api/req.go", "package api\nfunc handle() {\n\tvar req struct {\n\t\tClientSecret string `json:\"client_secret\"`\n\t}\n\t_ = req\n}\n")
	writeFile(t, passRoot, "internal/auth/oidc.go", "package auth\ntype OIDCConfig struct { ClientSecret string }\n")
	writeFile(t, passRoot, "internal/audit/ok.go", "package audit\nimport \"log\"\nfunc f(err error, hostID string) {\n\tlog.Printf(\"failed %v\", err)\n\tlog.Printf(\"event %s: %v\", hostID, ScrubSecrets(err.Error()))\n}\n")
	res := runVfvet(t, passRoot, nil, "-checks", "vf-secret-leak", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "internal/models/bad.go", "package models\ntype DTO struct {\n\tSigningSecret string `json:\"signing_secret\"`\n}\n")
	writeFile(t, badRoot, "internal/auth/bad.go", "package auth\ntype Creds struct {\n\tTokenHash string `json:\"token_hash\"`\n}\n")
	writeFile(t, badRoot, "internal/api/bad.go", "package api\ntype DTO struct {\n\tCodeHash string\n}\n")
	writeFile(t, badRoot, "internal/webhooks/log.go", "package webhooks\nimport (\n\t\"log\"\n\t\"log/slog\"\n)\nfunc f(cfg struct{ ClientSecret string }, token string) {\n\tlog.Printf(\"secret=%s\", cfg.ClientSecret)\n\tslog.Info(\"token\", token)\n}\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-secret-leak", "-skip-deps")
	requireFail(t, res, "internal/models/bad.go", "SigningSecret", "internal/auth/bad.go", "TokenHash", "internal/api/bad.go", "CodeHash", "internal/webhooks/log.go", "log call passes secret-like", "sanitizer")
}

func TestTypographyDash(t *testing.T) {
	em := string(rune(0x2014))
	en := string(rune(0x2013))
	passRoot := t.TempDir()
	writeFile(t, passRoot, "docs/ok.md", "plain ascii\n")
	writeFile(t, passRoot, "bin/skipped.txt", "bad "+em+"\n")
	writeFile(t, passRoot, "internal/mcp/prompts.go", strings.Repeat("x\n", 115)+em+"\n")
	writeFile(t, passRoot, "site/src/components/ui/xevrion-tab-bar.tsx", en+"\n")
	if err := os.WriteFile(filepath.Join(passRoot, "binary.bin"), []byte{'a', 0, 'b'}, 0o644); err != nil {
		t.Fatal(err)
	}
	res := runVfvet(t, passRoot, nil, "-checks", "vf-typography-dash", "-skip-deps")
	requirePass(t, res)

	badRoot := t.TempDir()
	writeFile(t, badRoot, "docs/bad.md", "line one\nline "+en+" two\n")
	writeFile(t, badRoot, "internal/mcp/prompts.go", strings.Repeat("x\n", 116)+em+"\n")
	res = runVfvet(t, badRoot, nil, "-checks", "vf-typography-dash", "-skip-deps")
	requireFail(t, res, "docs/bad.md:2", "U+2013", "internal/mcp/prompts.go:117", "U+2014")

	gitRoot := t.TempDir()
	initCmd := exec.Command("git", "init", gitRoot)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, out)
	}
	writeFile(t, gitRoot, "tracked.txt", "clean\n")
	addCmd := exec.Command("git", "-C", gitRoot, "add", "tracked.txt")
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v\n%s", err, out)
	}
	writeFile(t, gitRoot, "untracked_new.sh", "echo bad "+em+"\n")
	res = runVfvet(t, gitRoot, nil, "-checks", "vf-typography-dash", "-skip-deps")
	requireFail(t, res, "untracked_new.sh:1", "U+2014")
}

const validGoMod = `module github.com/lilfrogdev/vulnfrog

go 1.26.12

require github.com/cilium/ebpf v0.22.0

require (
	github.com/jackc/pgx/v5 v5.14.1
	github.com/parquet-go/parquet-go v0.33.0
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
)

require modernc.org/sqlite v1.64.0
`

const validAgentService = `[Unit]
Description=Vulnfrog agent

[Service]
Type=simple
ProtectSystem=strict
ReadWritePaths=/var/lib/vulnfrog-agent
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true
RestrictSUIDSGID=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
RemoveIPC=true
UMask=0077

[Install]
WantedBy=multi-user.target
`

func TestGate1Surface(t *testing.T) {
	passRoot := t.TempDir()
	writeFile(t, passRoot, "go.mod", validGoMod)
	writeFile(t, passRoot, "deploy/systemd/vulnfrog-agent.service", validAgentService)
	res := runVfvet(t, passRoot, nil, "-checks", "vf-gate1-surface", "-skip-deps")
	requirePass(t, res)

	depRoot := t.TempDir()
	writeFile(t, depRoot, "go.mod", validGoMod+"\nrequire golang.org/x/tools v0.30.0\n")
	writeFile(t, depRoot, "deploy/systemd/vulnfrog-agent.service", validAgentService)
	res = runVfvet(t, depRoot, nil, "-checks", "vf-gate1-surface", "-skip-deps")
	requireFail(t, res, "go.mod", "direct require set mismatch", "golang.org/x/tools")
	res = runVfvet(t, depRoot, []string{"VULNFROG_ALLOW_DEP_CHANGE=1"}, "-checks", "vf-gate1-surface", "-skip-deps")
	requirePass(t, res)

	svcRoot := t.TempDir()
	writeFile(t, svcRoot, "go.mod", validGoMod)
	badService := strings.Replace(validAgentService, "ReadWritePaths=/var/lib/vulnfrog-agent\n", "ReadWritePaths=/var/lib/vulnfrog-agent\nReadWritePaths=/etc\n", 1)
	badService = strings.Replace(badService, "RemoveIPC=true\n", "", 1)
	writeFile(t, svcRoot, "deploy/systemd/vulnfrog-agent.service", badService)
	res = runVfvet(t, svcRoot, nil, "-checks", "vf-gate1-surface", "-skip-deps")
	requireFail(t, res, "points outside", "RemoveIPC")
}

func TestLayerDAG(t *testing.T) {
	valid := []layerPkg{
		{Path: "internal/models"},
		{Path: "internal/notification", Imports: []string{"internal/models"}},
		{Path: "internal/collectors", Imports: []string{"internal/models", "internal/pkgidentity", "internal/config"}},
		{Path: "internal/service"},
		{Path: "internal/api", Imports: []string{"internal/collectors", "internal/service", "internal/config"}},
		{Path: "cmd/vulnfrog", Imports: []string{"internal/api"}},
	}
	if findings := checkLayerDAGGraph(valid); len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", findings)
	}

	upward := []struct {
		name    string
		pkgs    []layerPkg
		needles []string
	}{
		{"L0->L1", []layerPkg{{Path: "internal/models", Imports: []string{"internal/notification"}}}, []string{"internal/models (L0)", "internal/notification (L1)"}},
		{"L1->L2", []layerPkg{{Path: "internal/pkgidentity", Imports: []string{"internal/collectors"}}}, []string{"internal/pkgidentity (L1)", "internal/collectors (L2)"}},
		{"L2->L3", []layerPkg{{Path: "internal/collectors", Imports: []string{"internal/service"}}}, []string{"internal/collectors (L2)", "internal/service (L3)"}},
		{"postgres->pluginhost", []layerPkg{{Path: "internal/store/postgres", Imports: []string{"internal/pluginhost"}}}, []string{"internal/store/postgres (L2)", "internal/pluginhost (L3)"}},
		{"L3->L4", []layerPkg{{Path: "internal/api", Imports: []string{"cmd/vulnfrog"}}}, []string{"internal/api (L3)", "cmd/vulnfrog (L4)"}},
	}
	for _, tc := range upward {
		t.Run(tc.name, func(t *testing.T) {
			findings := checkLayerDAGGraph(tc.pkgs)
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding, got %d: %v", len(findings), findings)
			}
			for _, needle := range tc.needles {
				if !strings.Contains(findings[0].Message, needle) {
					t.Fatalf("finding %q missing %q", findings[0].Message, needle)
				}
			}
		})
	}

	unclassified := checkLayerDAGGraph([]layerPkg{{Path: "internal/newpkg"}})
	if len(unclassified) != 1 || !strings.Contains(unclassified[0].Message, "unclassified package internal/newpkg") {
		t.Fatalf("expected unclassified package finding, got %v", unclassified)
	}

	ratcheted := checkLayerDAGGraph([]layerPkg{{Path: "internal/config", Imports: []string{"internal/ebpf"}}})
	if len(ratcheted) != 0 {
		t.Fatalf("expected ratcheted edge allowed, got %v", ratcheted)
	}
	unratcheted := checkLayerDAGGraph([]layerPkg{{Path: "internal/pkgidentity", Imports: []string{"internal/ebpf"}}})
	if len(unratcheted) != 1 || !strings.Contains(unratcheted[0].Message, "layer DAG violation") {
		t.Fatalf("expected unratcheted edge violation, got %v", unratcheted)
	}

	res := runVfvet(t, t.TempDir(), nil, "-checks", "vf-layer-dag", "-skip-deps")
	requirePass(t, res)
}

func TestCheckSelection(t *testing.T) {
	root := t.TempDir()
	res := runVfvet(t, root, nil, "-checks", "not-a-check")
	requireFail(t, res, "unknown check ID")
	res = runVfvet(t, root, nil, "-checks", "vf-dual-clock-freshness", "-skip-deps")
	requirePass(t, res)
}

func TestRealRepoSmoke(t *testing.T) {
	root := filepath.Join("..", "..")
	cmd := exec.Command(binaryPath, "-root", root)
	cmd.Env = mergeEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real repo smoke failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "0 findings") {
		t.Fatalf("unexpected smoke output: %s", out)
	}
}
