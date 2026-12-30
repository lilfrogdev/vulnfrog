package vfmutate_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var toolBin string

func TestMain(m *testing.M) {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	repoRoot := filepath.Clean(filepath.Join(cwd, "..", ".."))
	dir, err := os.MkdirTemp("", "vftestbin-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	toolBin = filepath.Join(dir, "vfmutate")
	cmd := exec.Command("go", "build", "-o", toolBin, filepath.Join(repoRoot, "tools", "vfmutate", "main.go"))
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build vfmutate: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/m\n\ngo 1.26\n")
	for name, content := range files {
		writeFile(t, filepath.Join(dir, name), content)
	}
	return dir
}

func runTool(t *testing.T, dir string, args ...string) (string, string, int) {
	t.Helper()
	return runToolWithEnv(t, dir, nil, args...)
}

func runToolWithEnv(t *testing.T, dir string, extraEnv []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(toolBin, args...)
	cmd.Dir = dir
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run vfmutate: %v", err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func processAlive(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return syscall.Kill(pid, 0) == nil
	}
	s := string(data)
	if i := strings.LastIndexByte(s, ')'); i >= 0 && i+2 < len(s) {
		return s[i+2] != 'Z'
	}
	return false
}

func hasMutantAt(out, prefix string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func lineOf(t *testing.T, src, needle string) int {
	t.Helper()
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	t.Fatalf("needle %q not found", needle)
	return 0
}

func vfmutateTempDirsIn(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "vfmutate-*"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestAllFamiliesGenerateCompilingMutants(t *testing.T) {
	src := `package pkg

import (
	"crypto/ecdsa"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

var ErrForbidden = errors.New("forbidden")

const DomainSeparator = "d"

func Boundary(v int) bool { return v <= 10 }

func Guard(ok, ready bool) bool {
	if !ok || !ready {
		return false
	}
	return true
}

func FailClosed(v string) error {
	if v == "" {
		return ErrForbidden
	}
	return nil
}

func Crypto(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func Prefix(buf []byte) []byte {
	buf = append(buf, DomainSeparator...)
	buf = binary.BigEndian.AppendUint32(buf, 1)
	return buf
}

func VerifyASN1Check(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	return ecdsa.VerifyASN1(pub, digest, sig)
}

func validatePublicKey(pub *ecdsa.PublicKey) error { return nil }

func CheckKey(pub *ecdsa.PublicKey) error {
	if err := validatePublicKey(pub); err != nil {
		return err
	}
	return nil
}
`
	dir := writeModule(t, map[string]string{
		"pkg/pkg.go":      src,
		"pkg/pkg_test.go": "package pkg\n\nimport \"testing\"\n\nfunc TestSmoke(t *testing.T) {}\n",
	})
	out, errOut, code := runTool(t, dir, "-pkg", "./pkg", "-list")
	if code != 0 {
		t.Fatalf("list exited %d: %s %s", code, out, errOut)
	}
	for _, op := range []string{"boundary", "guard", "fail-closed", "crypto"} {
		if !strings.Contains(out, "["+op+"]") {
			t.Fatalf("list missing operator %s:\n%s", op, out)
		}
	}
	out, errOut, code = runTool(t, dir, "-pkg", "./pkg", "-min-kill=0", "-workers=4", "-v")
	if code != 0 {
		t.Fatalf("real run exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "Build errors: 0") {
		t.Fatalf("expected zero build errors:\n%s", out)
	}
	for _, op := range []string{"boundary", "guard", "fail-closed", "crypto"} {
		if !strings.Contains(out, "["+op+"]") {
			t.Fatalf("run output missing operator %s:\n%s", op, out)
		}
	}
}

func TestInlineSuppressionRequiresReason(t *testing.T) {
	src := `package pkg

func A(x int) bool {
	//vfmutate:ignore reviewed boundary
	return x < 1
}

func B(x int) bool {
	//vfmutate:ignore
	return x < 2
}

func C(x int) bool {
	return x < 3 // vfmutate:ignore same line reason
}

func D(x int) bool {
	// vfmutate:ignore spaced reason
	return x < 4
}
`
	dir := writeModule(t, map[string]string{"pkg/pkg.go": src})
	out, errOut, code := runTool(t, dir, "-pkg", "./pkg", "-list")
	if code != 0 {
		t.Fatalf("list exited %d: %s %s", code, out, errOut)
	}
	lineA := lineOf(t, src, "return x < 1")
	lineB := lineOf(t, src, "return x < 2")
	lineC := lineOf(t, src, "return x < 3")
	lineD := lineOf(t, src, "return x < 4")
	if hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineA)) {
		t.Fatalf("reasoned preceding ignore did not suppress line %d:\n%s", lineA, out)
	}
	if !hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineB)) {
		t.Fatalf("bare ignore without reason suppressed line %d:\n%s", lineB, out)
	}
	if hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineC)) {
		t.Fatalf("same-line reasoned ignore did not suppress line %d:\n%s", lineC, out)
	}
	if hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineD)) {
		t.Fatalf("spaced preceding ignore did not suppress line %d:\n%s", lineD, out)
	}
	if !strings.Contains(out, "Total mutants: 1") {
		t.Fatalf("expected one unsuppressed mutant:\n%s", out)
	}
}

func TestOverlayStrongWeakAndCleanup(t *testing.T) {
	strongDir := writeModule(t, map[string]string{
		"pkg/sec.go": "package pkg\n\nfunc IsAdmin(role string) bool { return role == \"admin\" }\n",
		"pkg/sec_test.go": `package pkg

import "testing"

func TestIsAdmin(t *testing.T) {
	if !IsAdmin("admin") || IsAdmin("user") {
		t.Fatal("bad")
	}
}
`,
	})
	tmpDir := t.TempDir()
	env := []string{"TMPDIR=" + tmpDir}
	out, errOut, code := runToolWithEnv(t, strongDir, env, "-pkg", "./pkg", "-min-kill=1.0", "-workers=2")
	if code != 0 {
		t.Fatalf("strong run exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "Killed: 1") || !strings.Contains(out, "Kill rate: 100.00%") {
		t.Fatalf("unexpected strong summary:\n%s", out)
	}
	if afterStrong := vfmutateTempDirsIn(t, tmpDir); len(afterStrong) != 0 {
		t.Fatalf("leftover vfmutate temp dirs after strong run: %v", afterStrong)
	}

	weakSrc := "package pkg\n\nfunc Allowed(role string) bool { return role == \"admin\" }\n"
	weakDir := writeModule(t, map[string]string{
		"pkg/sec.go":      weakSrc,
		"pkg/sec_test.go": "package pkg\n\nimport \"testing\"\n\nfunc TestWeak(t *testing.T) {}\n",
	})
	weakFile := filepath.Join(weakDir, "pkg", "sec.go")
	hashBefore := sha256.Sum256(mustRead(t, weakFile))
	out, errOut, code = runToolWithEnv(t, weakDir, env, "-pkg", "./pkg", "-min-kill=0.85", "-workers=1")
	if code == 0 {
		t.Fatalf("weak run should fail min-kill: %s %s", out, errOut)
	}
	line := lineOf(t, weakSrc, "return role ==")
	expected := fmt.Sprintf("SURVIVED pkg/sec.go:%d [boundary]", line)
	if !strings.Contains(out, expected) {
		t.Fatalf("missing survivor %q:\n%s", expected, out)
	}
	if !strings.Contains(out, "Survived: 1") {
		t.Fatalf("weak summary should report one survivor:\n%s", out)
	}
	hashAfter := sha256.Sum256(mustRead(t, weakFile))
	if hashBefore != hashAfter {
		t.Fatalf("working tree file changed: before %x after %x", hashBefore, hashAfter)
	}
	if afterWeak := vfmutateTempDirsIn(t, tmpDir); len(afterWeak) != 0 {
		t.Fatalf("leftover vfmutate temp dirs after weak run: %v", afterWeak)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func TestDiffBaseFiltersMutantsToChangedLines(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/m\n\ngo 1.26\n")
	writeFile(t, filepath.Join(dir, "pkg", "pkg.go"), "package pkg\n\nfunc Changed(x int) bool { return x < 10 }\n\nfunc Unchanged(x int) bool { return x > 0 }\n")
	gitRun(t, dir, "init")
	gitRun(t, dir, "config", "user.email", "test@example.com")
	gitRun(t, dir, "config", "user.name", "Test")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "initial")
	writeFile(t, filepath.Join(dir, "pkg", "pkg.go"), "package pkg\n\nfunc Changed(x int) bool { return x < 20 }\n\nfunc Unchanged(x int) bool { return x > 0 }\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "change")
	out, errOut, code := runTool(t, dir, "-pkg", "./pkg", "-diff-base", "HEAD~1", "-list")
	if code != 0 {
		t.Fatalf("diff list exited %d: %s %s", code, out, errOut)
	}
	if !hasMutantAt(out, "pkg/pkg.go:3 [") {
		t.Fatalf("changed line mutant missing:\n%s", out)
	}
	if hasMutantAt(out, "pkg/pkg.go:5 [") {
		t.Fatalf("unchanged line mutant leaked:\n%s", out)
	}
	if !strings.Contains(out, "Total mutants: 1") {
		t.Fatalf("expected exactly one diff mutant:\n%s", out)
	}
}

func TestAuthRunMappingRegexesMatchRealTests(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(cwd, "..", ".."))
	out, errOut, code := runTool(t, repoRoot, "-pkg", "./internal/auth", "-list", "-v")
	if code != 0 {
		t.Fatalf("auth list exited %d: %s %s", code, out, errOut)
	}
	mapping := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "# run-map ") {
			continue
		}
		rest := strings.TrimPrefix(line, "# run-map ")
		parts := strings.SplitN(rest, ": ", 2)
		if len(parts) == 2 {
			mapping[parts[0]] = parts[1]
		}
	}
	testNames := authTestNames(t, repoRoot)
	for _, file := range []string{"oidc.go", "projection.go", "auth.go", "crypto_validate.go", "local.go"} {
		re, ok := mapping[file]
		if !ok || strings.TrimSpace(re) == "" {
			t.Fatalf("missing run mapping for %s: %v", file, mapping)
		}
		compiled, err := regexp.Compile(re)
		if err != nil {
			t.Fatalf("invalid run regex for %s: %v", file, err)
		}
		matched := false
		for _, name := range testNames {
			if compiled.MatchString(name) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("run regex for %s matches no tests: %s", file, re)
		}
	}
}

func authTestNames(t *testing.T, repoRoot string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, "internal", "auth", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^func (Test\w+)\(`)
	var names []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if m := re.FindStringSubmatch(line); m != nil {
				names = append(names, m[1])
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("no auth test names found")
	}
	return names
}

func TestBrokenGoFlagsNeverReportKilled(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"pkg/pkg.go": "package pkg\n\nfunc Check(x int) bool { return x < 10 }\n",
		"pkg/pkg_test.go": `package pkg

import "testing"

func TestCheck(t *testing.T) {
	if Check(10) {
		t.Fatal("bad")
	}
}
`,
	})
	out, errOut, code := runToolWithEnv(t, dir, []string{"GOFLAGS=-vet=missing"}, "-pkg", "./pkg", "-workers=1", "-min-kill=0")
	if code != 1 {
		t.Fatalf("broken GOFLAGS should exit 1, got %d: %s %s", code, out, errOut)
	}
	if strings.Contains(out, "Kill rate: 100.00%") || strings.Contains(out, "Killed: 1") {
		t.Fatalf("broken GOFLAGS reported false kill:\n%s", out)
	}
	if !strings.Contains(errOut, "baseline test failed") {
		t.Fatalf("broken GOFLAGS should fail baseline check, got stderr=%q stdout=%q", errOut, out)
	}

	out, errOut, code = runTool(t, dir, "-pkg", "./pkg", "-timeout=0s", "-list")
	if code != 1 {
		t.Fatalf("zero timeout should exit 1, got %d: %s %s", code, out, errOut)
	}
	if strings.TrimSpace(errOut) == "" {
		t.Fatalf("zero timeout should print an error to stderr")
	}

	for _, badMinKill := range []string{"NaN", "+Inf", "-Inf", "-0.1", "1.1"} {
		out, errOut, code = runTool(t, dir, "-pkg", "./pkg", "-min-kill="+badMinKill, "-list")
		if code != 1 {
			t.Fatalf("-min-kill=%s should exit 1, got %d: %s %s", badMinKill, code, out, errOut)
		}
		if !strings.Contains(errOut, "-min-kill") {
			t.Fatalf("-min-kill=%s should print validation error, got %q", badMinKill, errOut)
		}
	}

	redDir := writeModule(t, map[string]string{
		"pkg/pkg.go": "package pkg\n\nfunc Allowed(role string) bool { return role == \"admin\" }\n",
		"pkg/pkg_test.go": `package pkg

import "testing"

func TestUnrelated(t *testing.T) {
	t.Fatal("pre-existing failure")
}
`,
	})
	out, errOut, code = runTool(t, redDir, "-pkg", "./pkg", "-workers=1", "-min-kill=1.0")
	if code != 1 {
		t.Fatalf("failing baseline should exit 1, got %d: %s %s", code, out, errOut)
	}
	if strings.Contains(out, "Kill rate: 100.00%") || !strings.Contains(errOut, "baseline test failed") {
		t.Fatalf("failing baseline should abort before scoring mutants: out=%q err=%q", out, errOut)
	}
}

func TestTrailingIgnoreOnlySuppressesSameLine(t *testing.T) {
	src := `package pkg

func A(x int) bool {
	a := x < 1 //vfmutate:ignore reviewed boundary
	b := x > 2
	return a && b
}

func B(x int) bool {
	//vfmutate:ignore reviewed boundary
	c := x < 3
	return c
}
`
	dir := writeModule(t, map[string]string{"pkg/pkg.go": src})
	out, errOut, code := runTool(t, dir, "-pkg", "./pkg", "-list")
	if code != 0 {
		t.Fatalf("list exited %d: %s %s", code, out, errOut)
	}
	lineA := lineOf(t, src, "a := x < 1")
	lineB := lineOf(t, src, "b := x > 2")
	lineC := lineOf(t, src, "c := x < 3")
	if hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineA)) {
		t.Fatalf("trailing ignore did not suppress line %d:\n%s", lineA, out)
	}
	if !hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineB)) {
		t.Fatalf("trailing ignore leaked to next line %d:\n%s", lineB, out)
	}
	if hasMutantAt(out, fmt.Sprintf("pkg/pkg.go:%d [", lineC)) {
		t.Fatalf("standalone preceding ignore did not suppress line %d:\n%s", lineC, out)
	}
}

func TestDiffBaseFromSubdirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/m\n\ngo 1.26\n")
	writeFile(t, filepath.Join(dir, "pkg", "pkg.go"), "package pkg\n\nfunc Changed(x int) bool { return x < 10 }\n\nfunc Unchanged(x int) bool { return x > 0 }\n")
	gitRun(t, dir, "init")
	gitRun(t, dir, "config", "user.email", "test@example.com")
	gitRun(t, dir, "config", "user.name", "Test")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "initial")
	writeFile(t, filepath.Join(dir, "pkg", "pkg.go"), "package pkg\n\nfunc Changed(x int) bool { return x < 20 }\n\nfunc Unchanged(x int) bool { return x > 0 }\n")
	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-m", "change")
	out, errOut, code := runTool(t, filepath.Join(dir, "pkg"), "-pkg", ".", "-diff-base", "HEAD~1", "-list")
	if code != 0 {
		t.Fatalf("subdir diff list exited %d: %s %s", code, out, errOut)
	}
	if !hasMutantAt(out, "pkg.go:3 [") {
		t.Fatalf("subdir diff mutant missing:\n%s", out)
	}
	if hasMutantAt(out, "pkg.go:5 [") {
		t.Fatalf("subdir unchanged line leaked:\n%s", out)
	}
	if !strings.Contains(out, "Total mutants: 1") {
		t.Fatalf("expected exactly one subdir diff mutant:\n%s", out)
	}
}

func TestListAllPackagesWithTestOnlyPackage(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"pkg/pkg.go":                "package pkg\n\nfunc Check(x int) bool { return x < 10 }\n",
		"onlytest/onlytest_test.go": "package onlytest\n\nimport \"testing\"\n\nfunc TestOnly(t *testing.T) {}\n",
	})
	out, errOut, code := runTool(t, dir, "-pkg", "./...", "-list")
	if code != 0 {
		t.Fatalf("list ./... exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "pkg/pkg.go:3 [boundary]") {
		t.Fatalf("list ./... missing pkg mutant:\n%s", out)
	}
	if !strings.Contains(out, "Total mutants: 1") {
		t.Fatalf("expected one mutant from pkg:\n%s", out)
	}
}

func TestPruneUnusedImportsPreservesVersionedImport(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"bar.v3/bar.go": "package bar\n\nfunc Value() int { return 1 }\n",
		"pkg/pkg.go": `package pkg

import "example.com/m/bar.v3"

func Check(x int) bool { return x < 10 && bar.Value() == 1 }
`,
		"pkg/pkg_test.go": `package pkg

import "testing"

func TestCheck(t *testing.T) {
	if !Check(5) {
		t.Fatal("bad")
	}
}
`,
	})
	out, errOut, code := runTool(t, dir, "-pkg", "./pkg", "-workers=1", "-min-kill=0")
	if code != 0 {
		t.Fatalf("versioned import run exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "Build errors: 0") {
		t.Fatalf("versioned import was pruned or build failed:\n%s", out)
	}
}

func TestAuthRunFallbackOnNoTestsToRun(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"internal/auth/auth.go": "package auth\n\nfunc Check(x int) bool { return x < 10 }\n",
		"internal/auth/auth_test.go": `package auth

import "testing"

func TestOther(t *testing.T) {
	if Check(10) {
		t.Fatal("bad")
	}
}
`,
	})
	out, errOut, code := runTool(t, dir, "-pkg", "./internal/auth", "-workers=1", "-min-kill=1.0")
	if code != 0 {
		t.Fatalf("auth fallback run exited %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "Killed: 1") || !strings.Contains(out, "Build errors: 0") || !strings.Contains(out, "Survived: 0") {
		t.Fatalf("unexpected auth fallback summary:\n%s", out)
	}
	if strings.Contains(out, "ERROR ") {
		t.Fatalf("auth fallback reported an error:\n%s", out)
	}
}

func TestSigtermTerminatesChildProcessesAndCleansTemp(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	dir := writeModule(t, map[string]string{
		"pkg/pkg.go": "package pkg\n\nfunc Check(x int) bool { return x < 10 }\n",
		"pkg/pkg_test.go": `package pkg

import (
	"os"
	"strconv"
	"testing"
	"time"
)

func TestSlow(t *testing.T) {
	if path := os.Getenv("VFMUTATE_TEST_PID_FILE"); path != "" {
		_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o644)
	}
	time.Sleep(30 * time.Second)
}
`,
	})
	tmpDir := t.TempDir()
	cmd := exec.Command(toolBin, "-pkg", "./pkg", "-workers=1", "-timeout=60s")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TMPDIR="+tmpDir, "VFMUTATE_TEST_PID_FILE="+pidFile)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := 0
	deadline := time.Now().Add(20 * time.Second)
	for {
		data, err := os.ReadFile(pidFile)
		if err == nil {
			if v, convErr := strconv.Atoi(strings.TrimSpace(string(data))); convErr == nil && v > 0 {
				pid = v
				break
			}
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("child test process did not start:\n%s", out.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer func() {
		if pid > 0 && processAlive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	select {
	case err := <-waitCh:
		if err == nil {
			t.Fatalf("vfmutate exited 0 after SIGTERM:\n%s", out.String())
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
		t.Fatalf("vfmutate did not exit after SIGTERM:\n%s", out.String())
	}
	deadline = time.Now().Add(5 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("child test process %d still alive after SIGTERM", pid)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := vfmutateTempDirsIn(t, tmpDir); len(after) != 0 {
		t.Fatalf("leftover vfmutate temp dirs after SIGTERM: %v", after)
	}
}
