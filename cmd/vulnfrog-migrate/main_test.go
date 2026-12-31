package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runMigrate(args ...string) (int, string, string) {
	var stdout, stderr strings.Builder
	code := run(args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func tempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err == nil {
		return resolved
	}
	return dir
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestWazuhOfflineExportJSONAndArtifacts(t *testing.T) {
	dir := tempDir(t)
	exportPath := filepath.Join(dir, "agents.json")
	export := `[{"id":"001","name":"web-1","ip":"10.0.0.1","group":["web"],"os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`
	writeTestFile(t, exportPath, export)
	outDir := filepath.Join(dir, "out")
	code, stdout, stderr := runMigrate("wazuh", "--export-file", exportPath, "--out-dir", outDir, "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	var out struct {
		Coverage struct {
			TotalAgents    int `json:"total_agents"`
			SupportedLinux int `json:"supported_linux"`
		} `json:"coverage"`
		OutDir    string   `json:"out_dir"`
		Artifacts []string `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if out.Coverage.TotalAgents != 1 || out.Coverage.SupportedLinux != 1 {
		t.Fatalf("unexpected coverage: %+v", out.Coverage)
	}
	if out.OutDir != filepath.Clean(outDir) {
		t.Fatalf("out_dir=%q want %q", out.OutDir, filepath.Clean(outDir))
	}
	if len(out.Artifacts) != 4 {
		t.Fatalf("artifacts=%v want 4", out.Artifacts)
	}
	for _, name := range []string{"parity-report.json", "parity-report.md", "inventory.ini", "rollout-parallel.sh"} {
		info, err := os.Stat(filepath.Join(outDir, name))
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("artifact %s missing or not regular: %v", name, err)
		}
	}
}

func TestSigmaImportJSONAndNativeOutput(t *testing.T) {
	dir := tempDir(t)
	sigmaPath := filepath.Join(dir, "sigma.yaml")
	sigmaRule := `title: Shell Spawn
id: sigma-test-shell
level: high
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    Image|endswith: 'sh'
  condition: sel
`
	writeTestFile(t, sigmaPath, sigmaRule)
	outPath := filepath.Join(dir, "native.yaml")
	code, stdout, stderr := runMigrate("sigma", "--file", sigmaPath, "--out", outPath, "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var res struct {
		Imported int `json:"imported"`
		Skipped  int `json:"skipped"`
		Rules    []struct {
			ID     string `json:"id"`
			Source string `json:"source"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if res.Imported != 1 || res.Skipped != 0 || len(res.Rules) != 1 {
		t.Fatalf("unexpected import result: %+v", res)
	}
	if res.Rules[0].ID != "sigma-test-shell" || res.Rules[0].Source != "runtime" {
		t.Fatalf("unexpected rule: %+v", res.Rules[0])
	}
	native, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read native rules: %v", err)
	}
	if !strings.Contains(string(native), "rules:") || !strings.Contains(string(native), "sigma-test-shell") {
		t.Fatalf("native rules missing expected content:\n%s", native)
	}
}

func TestFalcoImportJSON(t *testing.T) {
	dir := tempDir(t)
	falcoPath := filepath.Join(dir, "falco.yaml")
	falcoRule := `- rule: Bash Exec
  desc: bash spawned
  condition: evt.type = execve and proc.name = bash
  output: shell
  priority: High
  tags: [mitre_T1059_004]
`
	writeTestFile(t, falcoPath, falcoRule)
	code, stdout, stderr := runMigrate("falco", "--file", falcoPath, "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var res struct {
		Imported int `json:"imported"`
		Skipped  int `json:"skipped"`
		Rules    []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if res.Imported != 1 || res.Skipped != 0 || len(res.Rules) != 1 || res.Rules[0].ID != "falco-bash-exec" {
		t.Fatalf("unexpected falco import: %+v", res)
	}
}

func TestFalcoShadowReplayJSON(t *testing.T) {
	dir := tempDir(t)
	falcoPath := filepath.Join(dir, "falco.yaml")
	falcoRule := `- rule: Bash Exec
  desc: bash spawned
  condition: evt.type = execve and proc.name = bash
  output: shell
  priority: High
`
	writeTestFile(t, falcoPath, falcoRule)
	eventsPath := filepath.Join(dir, "events.jsonl")
	events := `{"id":"e1","host_id":"h1","hostname":"host1","timestamp":"2026-12-01T10:00:00Z","kind":"exec","comm":"bash","uid":0,"args":"bash"}` + "\n"
	writeTestFile(t, eventsPath, events)
	code, stdout, stderr := runMigrate("falco", "--file", falcoPath, "--shadow", "--events", eventsPath, "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var res struct {
		EventsScanned  int `json:"events_scanned"`
		FalcoTotalHits int `json:"falco_total_hits"`
		Imported       int `json:"imported"`
		Rules          []struct {
			ID string `json:"id"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if res.EventsScanned != 1 || res.FalcoTotalHits < 1 || res.Imported != 1 {
		t.Fatalf("unexpected shadow report: %+v", res)
	}
}

func TestDatadogDryRunJSON(t *testing.T) {
	dir := tempDir(t)
	inputPath := filepath.Join(dir, "events.jsonl")
	records := `{"id":"dd-1","timestamp":"2024-01-02T03:04:05Z","host":"h1","source":"app","severity":"info","message":"one"}` + "\n" +
		`{"id":"dd-2","timestamp":"2024-01-02T03:04:06Z","host":"h1","source":"app","severity":"info","message":"two"}` + "\n"
	writeTestFile(t, inputPath, records)
	code, stdout, stderr := runMigrate("datadog", "--input", inputPath, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var out struct {
		Format        string `json:"format"`
		DryRun        bool   `json:"dry_run"`
		Parsed        int    `json:"parsed"`
		ParseErrors   int    `json:"parse_errors"`
		EventsParsed  int    `json:"events_parsed"`
		EventsEmitted int    `json:"events_emitted"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if out.Format != "datadog-s3" || !out.DryRun || out.Parsed != 2 || out.ParseErrors != 0 || out.EventsParsed != 2 || out.EventsEmitted != 0 {
		t.Fatalf("unexpected datadog dry run: %+v", out)
	}
}

func TestDatadogOutJSONL(t *testing.T) {
	dir := tempDir(t)
	inputPath := filepath.Join(dir, "events.jsonl")
	records := `{"id":"dd-1","timestamp":"2024-01-02T03:04:05Z","source":"app","severity":"info","message":"one"}` + "\n" +
		`{"id":"dd-2","timestamp":"2024-01-02T03:04:06Z","source":"app","severity":"info","message":"two"}` + "\n"
	writeTestFile(t, inputPath, records)
	outPath := filepath.Join(dir, "normalized.jsonl")
	code, stdout, stderr := runMigrate("datadog", "--input", inputPath, "--host", "host_1", "--hostname", "web-1", "--out", outPath, "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var out struct {
		Out           string `json:"out"`
		EventsEmitted int    `json:"events_emitted"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if out.Out != outPath || out.EventsEmitted != 2 {
		t.Fatalf("unexpected datadog output: %+v", out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("output lines=%d want 2:\n%s", len(lines), data)
	}
	var ev struct {
		ID       string `json:"id"`
		HostID   string `json:"host_id"`
		Hostname string `json:"hostname"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	if ev.HostID != "host_1" || ev.Hostname != "web-1" || ev.Message != "one" {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestInvalidFlagsAndMissingArgs(t *testing.T) {
	dir := tempDir(t)
	exportPath := filepath.Join(dir, "agents.json")
	writeTestFile(t, exportPath, `[]`)
	sigmaPath := filepath.Join(dir, "sigma.yaml")
	writeTestFile(t, sigmaPath, "title: x\n")
	datadogPath := filepath.Join(dir, "dd.jsonl")
	writeTestFile(t, datadogPath, "")
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{name: "no args", args: nil, wantCode: 2, wantStderr: "usage:"},
		{name: "unknown command", args: []string{"bogus"}, wantCode: 2, wantStderr: "unknown command"},
		{name: "wazuh export and url", args: []string{"wazuh", "--export-file", exportPath, "--url", "https://wazuh.example", "--user", "admin"}, wantCode: 2, wantStderr: "cannot combine"},
		{name: "wazuh missing user", args: []string{"wazuh", "--url", "https://wazuh.example", "--json"}, wantCode: 2, wantStderr: "requires --url and --user"},
		{name: "wazuh password flags", args: []string{"wazuh", "--url", "https://wazuh.example", "--user", "admin", "--password-env", "X", "--password-file", exportPath}, wantCode: 2, wantStderr: "mutually exclusive"},
		{name: "wazuh invalid flag", args: []string{"wazuh", "--bogus"}, wantCode: 2},
		{name: "wazuh invalid port", args: []string{"wazuh", "--export-file", exportPath, "--ssh-port", "nope"}, wantCode: 2},
		{name: "sigma missing file", args: []string{"sigma", "--json"}, wantCode: 2, wantStderr: "usage:"},
		{name: "sigma bad flag", args: []string{"sigma", "--file", sigmaPath, "--bogus"}, wantCode: 2},
		{name: "falco missing file", args: []string{"falco"}, wantCode: 2, wantStderr: "usage:"},
		{name: "falco shadow without events", args: []string{"falco", "--file", sigmaPath, "--shadow"}, wantCode: 2, wantStderr: "--shadow requires --events"},
		{name: "datadog missing input", args: []string{"datadog", "--json"}, wantCode: 2, wantStderr: "usage:"},
		{name: "datadog stdin rejected", args: []string{"datadog", "--input", "-", "--dry-run"}, wantCode: 2, wantStderr: "not stdin"},
		{name: "datadog out with dry run", args: []string{"datadog", "--input", datadogPath, "--dry-run", "--out", filepath.Join(dir, "o.jsonl")}, wantCode: 2, wantStderr: "cannot be combined"},
		{name: "datadog reserved source", args: []string{"datadog", "--input", datadogPath, "--source", "ebpf", "--dry-run"}, wantCode: 1, wantStderr: "reserved log source"},
		{name: "version extra arg", args: []string{"version", "extra"}, wantCode: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runMigrate(tc.args...)
			if code != tc.wantCode {
				t.Fatalf("code=%d want %d stderr=%q", code, tc.wantCode, stderr)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr, tc.wantStderr) {
				t.Fatalf("stderr=%q want substring %q", stderr, tc.wantStderr)
			}
		})
	}
}

func TestVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, stdout, stderr := runMigrate(args...)
		if code != 0 {
			t.Fatalf("%v code=%d stderr=%q", args, code, stderr)
		}
		if !strings.Contains(stdout, "vulnfrog-migrate") {
			t.Fatalf("%v stdout=%q", args, stdout)
		}
	}
	code, stdout, stderr := runMigrate("version", "--json")
	if code != 0 {
		t.Fatalf("version --json code=%d stderr=%q", code, stderr)
	}
	var ver struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(stdout), &ver); err != nil || ver.Version == "" {
		t.Fatalf("version json invalid: %v %q", err, stdout)
	}
	for _, args := range [][]string{{"help"}, {"--help"}} {
		code, stdout, stderr := runMigrate(args...)
		if code != 0 {
			t.Fatalf("%v code=%d stderr=%q", args, code, stderr)
		}
		if !strings.Contains(stdout, "usage: vulnfrog-migrate") {
			t.Fatalf("%v stdout=%q", args, stdout)
		}
	}
}

func TestRejectsSymlinkAndOversizedInputs(t *testing.T) {
	dir := tempDir(t)
	exportPath := filepath.Join(dir, "agents.json")
	writeTestFile(t, exportPath, `[{"id":"001","name":"web-1","ip":"10.0.0.1","os":{"name":"Ubuntu","platform":"ubuntu","arch":"x86_64"}}]`)
	linkPath := filepath.Join(dir, "agents-link.json")
	if err := os.Symlink(exportPath, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	code, _, stderr := runMigrate("wazuh", "--export-file", linkPath, "--json")
	if code != 1 || !strings.Contains(stderr, "symlink") {
		t.Fatalf("symlink input code=%d stderr=%q", code, stderr)
	}
	bigPath := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("a", (1<<20)+1)), 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	code, _, stderr = runMigrate("sigma", "--file", bigPath, "--json")
	if code != 1 || !strings.Contains(stderr, "exceeds") {
		t.Fatalf("oversized input code=%d stderr=%q", code, stderr)
	}
	passwordPath := filepath.Join(dir, "password")
	writeTestFile(t, passwordPath, "secret\n")
	passwordLink := filepath.Join(dir, "password-link")
	if err := os.Symlink(passwordPath, passwordLink); err == nil {
		code, _, stderr = runMigrate("wazuh", "--url", "https://wazuh.example", "--user", "admin", "--password-file", passwordLink, "--json")
		if code != 1 || !strings.Contains(stderr, "symlink") {
			t.Fatalf("symlink password code=%d stderr=%q", code, stderr)
		}
	}
}

func TestDatadogRejectsOutOverlappingInput(t *testing.T) {
	dir := tempDir(t)
	inputDir := filepath.Join(dir, "input")
	nestedDir := filepath.Join(inputDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatalf("mkdir input dir: %v", err)
	}
	records := `{"id":"dd-1","timestamp":"2024-01-02T03:04:05Z","source":"app","severity":"info","message":"one"}` + "\n"
	inputFile := filepath.Join(inputDir, "events.jsonl")
	writeTestFile(t, inputFile, records)
	rejectCases := []struct {
		name string
		out  string
	}{
		{"inside directory", filepath.Join(inputDir, "out.jsonl")},
		{"nested inside directory", filepath.Join(nestedDir, "out.jsonl")},
		{"same as directory", inputDir},
		{"traversal inside directory", filepath.Join(nestedDir, "..", "out.jsonl")},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runMigrate("datadog", "--input", inputDir, "--out", tc.out, "--json")
			if code == 0 {
				t.Fatalf("code=0 stdout=%q want rejection", stdout)
			}
			if !strings.Contains(stderr, "--out") {
				t.Fatalf("stderr=%q want --out error", stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout=%q want empty", stdout)
			}
		})
	}
	code, _, stderr := runMigrate("datadog", "--input", inputFile, "--out", inputFile, "--json")
	if code == 0 || !strings.Contains(stderr, "--out") {
		t.Fatalf("same file code=%d stderr=%q", code, stderr)
	}
	gotInput, err := os.ReadFile(inputFile)
	if err != nil {
		t.Fatalf("read input: %v", err)
	}
	if string(gotInput) != records {
		t.Fatalf("input modified: %q", gotInput)
	}
	entries, err := os.ReadDir(inputDir)
	if err != nil {
		t.Fatalf("read input dir: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != "events.jsonl" && entry.Name() != "nested" {
			t.Fatalf("unexpected entry created in input dir: %s", entry.Name())
		}
	}
	nestedEntries, err := os.ReadDir(nestedDir)
	if err != nil {
		t.Fatalf("read nested dir: %v", err)
	}
	if len(nestedEntries) != 0 {
		t.Fatalf("unexpected nested entries: %v", nestedEntries)
	}
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("mkdir out dir: %v", err)
	}
	outPath := filepath.Join(outDir, "normalized.jsonl")
	code, stdout, stderr := runMigrate("datadog", "--input", inputDir, "--out", outPath, "--json")
	if code != 0 {
		t.Fatalf("sibling out code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var out struct {
		Out           string `json:"out"`
		EventsEmitted int    `json:"events_emitted"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode json: %v\n%s", err, stdout)
	}
	if out.Out != outPath || out.EventsEmitted != 1 {
		t.Fatalf("unexpected output: %+v", out)
	}
}
