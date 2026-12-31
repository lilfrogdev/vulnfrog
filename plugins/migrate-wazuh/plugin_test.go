package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testExport = `[
  {"id":"000","name":"manager","ip":"10.0.0.1","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","arch":"amd64"}},
  {"id":"001","name":"web-1","ip":"10.0.0.10","status":"active","group":["web","prod"],"os":{"name":"Ubuntu","platform":"ubuntu","version":"24.04","arch":"amd64"}},
  {"id":"002","name":"win-1","ip":"10.0.0.20","status":"active","os":{"name":"Windows","platform":"windows","arch":"amd64"}},
  {"id":"003","name":"mac-1","ip":"10.0.0.30","status":"active","os":{"name":"macOS","platform":"darwin","arch":"arm64"}},
  {"id":"004","name":"bad;host","ip":"10.0.0.40;touch /tmp/pwn","status":"active","os":{"name":"Ubuntu","platform":"ubuntu","arch":"amd64"}},
  {"id":"005","name":"arm-1","ip":"10.0.0.50","status":"active","os":{"name":"Debian","platform":"debian","arch":"aarch64"}},
  {"id":"006","name":"weird-arch","ip":"10.0.0.60","status":"active","os":{"name":"Linux","platform":"linux","arch":"riscv64"}}
]`

func writeTestExport(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIOfflineJSONAndArtifacts(t *testing.T) {
	dir := t.TempDir()
	exportPath := writeTestExport(t, dir, "agents.json", testExport)
	outDir := filepath.Join(dir, "artifacts")
	var out, errOut bytes.Buffer
	code := runPluginCLI([]string{
		"--export-file", exportPath,
		"--out-dir", outDir,
		"--server-url", "https://vulnfrog.example.com",
		"--ssh-user", "ops",
		"--ssh-port", "2222",
		"--json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("cli code=%d stderr=%q", code, errOut.String())
	}
	var res cliOutput
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("decode cli json: %v out=%s", err, out.String())
	}
	cov := res.Coverage
	if cov.TotalAgents != 7 || cov.SkippedManager != 1 || cov.SupportedLinux != 4 || cov.LinuxReady != 2 || cov.LinuxPreflightRequired != 2 || cov.UnsupportedWindows != 1 || cov.UnsupportedMacOS != 1 || cov.UnsafeTargets != 1 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	if len(res.Parity) != 10 || len(res.SupportedHosts) != 4 || len(res.UnsupportedHosts) != 2 || len(res.Artifacts) != 4 {
		t.Fatalf("unexpected plan shape: parity=%d supported=%d unsupported=%d artifacts=%v", len(res.Parity), len(res.SupportedHosts), len(res.UnsupportedHosts), res.Artifacts)
	}
	if res.OutDir != filepath.Clean(outDir) {
		t.Fatalf("out_dir=%q want %q", res.OutDir, filepath.Clean(outDir))
	}
	modes := map[string]os.FileMode{
		"parity-report.json":  0o600,
		"parity-report.md":    0o600,
		"inventory.ini":       0o600,
		"rollout-parallel.sh": 0o700,
	}
	contents := map[string]string{}
	for name, wantMode := range modes {
		path := filepath.Join(outDir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("%s mode=%o want %o", name, info.Mode().Perm(), wantMode)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		contents[name] = string(raw)
	}
	if !json.Valid([]byte(contents["parity-report.json"])) {
		t.Fatal("parity-report.json is invalid")
	}
	if !strings.Contains(contents["inventory.ini"], "[linux_hosts]") || !strings.Contains(contents["inventory.ini"], `hostname="web-1"`) {
		t.Fatalf("inventory.ini missing expected host: %s", contents["inventory.ini"])
	}
	if strings.Contains(contents["rollout-parallel.sh"], "10.0.0.40") || strings.Contains(contents["rollout-parallel.sh"], "tmp/pwn") {
		t.Fatalf("unsafe target leaked into rollout script: %s", contents["rollout-parallel.sh"])
	}
	if !strings.Contains(contents["rollout-parallel.sh"], "'ops@10.0.0.10'") || !strings.Contains(contents["rollout-parallel.sh"], "--ssh-port 2222") || !strings.Contains(contents["rollout-parallel.sh"], "'https://vulnfrog.example.com'") {
		t.Fatalf("rollout script missing expected content: %s", contents["rollout-parallel.sh"])
	}

	var human, humanErr bytes.Buffer
	code = runPluginCLI([]string{"--export-file", exportPath}, &human, &humanErr)
	if code != 0 {
		t.Fatalf("human cli code=%d stderr=%q", code, humanErr.String())
	}
	for _, want := range []string{"Coverage:", "Feature parity:", "web-1", "unsupported_windows: 1"} {
		if !strings.Contains(human.String(), want) {
			t.Fatalf("human output missing %q:\n%s", want, human.String())
		}
	}

	var ver bytes.Buffer
	if code := runPluginCLI([]string{"version"}, &ver, &humanErr); code != 0 || !strings.Contains(ver.String(), PluginVersion) {
		t.Fatalf("version code=%d out=%q", code, ver.String())
	}
	code = runPluginCLI([]string{"--export-file", filepath.Join(dir, "missing.json")}, &bytes.Buffer{}, &errOut)
	if code == 0 {
		t.Fatal("missing export must fail")
	}
	code = runPluginCLI([]string{"--export-file", exportPath, "--ssh-port", "99999"}, &bytes.Buffer{}, &errOut)
	if code == 0 {
		t.Fatal("invalid ssh port must fail")
	}
}

func TestCLIRejectsSymlinkExport(t *testing.T) {
	dir := t.TempDir()
	target := writeTestExport(t, dir, "agents.json", testExport)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	var out, errOut bytes.Buffer
	code := runPluginCLI([]string{"--export-file", link, "--json"}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "symlink") {
		t.Fatalf("symlink code=%d stderr=%q", code, errOut.String())
	}
}

func TestCLIRejectsSymlinkParentExport(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestExport(t, realDir, "agents.json", testExport)
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	exportPath := filepath.Join(linkDir, "agents.json")
	if _, err := readExportFile(exportPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink parent read err=%v", err)
	}
	var out, errOut bytes.Buffer
	code := runPluginCLI([]string{"--export-file", exportPath, "--json"}, &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "symlink") {
		t.Fatalf("symlink parent code=%d stderr=%q", code, errOut.String())
	}
}

func TestParseAgentsExportFormats(t *testing.T) {
	flat := `[{"id":"001","name":"web-1","ip":"10.0.0.10","os":{"platform":"ubuntu","arch":"amd64"}}]`
	res, err := ParseAgentsExportWithMeta(strings.NewReader(flat))
	if err != nil || len(res.Agents) != 1 || res.Agents[0].ID != "001" || res.Truncated {
		t.Fatalf("flat parse = %+v err=%v", res, err)
	}
	env := `{"error":0,"data":{"affected_items":[{"id":"001","name":"web-1","ip":"10.0.0.10","groups":["prod"],"os":{"platform":"ubuntu","arch":"amd64"}}],"total_affected_items":5,"total_failed_items":1}}`
	res, err = ParseAgentsExportWithMeta(strings.NewReader(env))
	if err != nil || len(res.Agents) != 1 || !res.Truncated || len(res.Agents[0].Groups) != 1 || res.Agents[0].Groups[0] != "prod" {
		t.Fatalf("envelope parse = %+v err=%v", res, err)
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected partial and failed warnings: %v", res.Warnings)
	}
	for _, bad := range []string{"", "null", `{"data":{}}`, `{"data":{"affected_items":"x"}}`, `[{}] trailing`, `{"error":5,"data":{"affected_items":[]}}`} {
		if _, err := ParseAgentsExportWithMeta(strings.NewReader(bad)); err == nil {
			t.Fatalf("expected parse error for %q", bad)
		}
	}
}

func TestUnsafeTargetDetectionAndOSClassification(t *testing.T) {
	agents := []Agent{
		{ID: "001", Name: "safe", IP: "10.0.0.10", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "amd64"}},
		{ID: "002", Name: "win", IP: "10.0.0.11", OS: AgentOS{Name: "Windows", Platform: "windows", Arch: "amd64"}},
		{ID: "003", Name: "mac", IP: "10.0.0.12", OS: AgentOS{Name: "macOS", Platform: "darwin", Arch: "arm64"}},
		{ID: "004", Name: "inj", IP: "10.0.0.13;curl evil", OS: AgentOS{Name: "Ubuntu", Platform: "ubuntu", Arch: "amd64"}},
		{ID: "005", Name: "sub;host", IP: "", OS: AgentOS{Name: "Debian", Platform: "debian", Arch: "amd64"}},
		{ID: "006", Name: "loop", IP: "127.0.0.1", OS: AgentOS{Name: "Linux", Platform: "linux", Arch: "amd64"}},
		{ID: "007", Name: "v6", IP: "fd00::10", OS: AgentOS{Name: "Linux", Platform: "linux", Arch: "arm64"}},
		{ID: "008", Name: "other", IP: "10.0.0.15", OS: AgentOS{Name: "FreeBSD", Platform: "freebsd", Arch: "amd64"}},
	}
	plan, err := BuildPlan(agents, DefaultPlanOptions())
	if err != nil {
		t.Fatal(err)
	}
	cov := plan.Coverage
	if cov.TotalAgents != 8 || cov.SupportedLinux != 5 || cov.LinuxReady != 1 || cov.LinuxPreflightRequired != 4 || cov.UnsupportedWindows != 1 || cov.UnsupportedMacOS != 1 || cov.UnsupportedOther != 1 || cov.UnsafeTargets != 4 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	findings := buildFindings("tgt-1", plan, plan.GeneratedAt)
	counts := map[string]int{}
	for _, f := range findings {
		if f.SchemaVersion != FindingSchemaV1 || f.Schema != FindingSchemaV1 || f.TargetID != "tgt-1" || len(f.Evidence) == 0 || f.ID == "" {
			t.Fatalf("malformed finding: %+v", f)
		}
		counts[f.RuleID]++
	}
	if counts["WAZUH-MIGRATE-001"] != 3 || counts["WAZUH-MIGRATE-002"] != 4 || counts["WAZUH-MIGRATE-003"] != 4 {
		t.Fatalf("unexpected finding counts: %v", counts)
	}
}

func TestMCPPlanArgsValidation(t *testing.T) {
	path := writeTestExport(t, t.TempDir(), "agents.json", testExport)
	plan, err := runMCPPlan(json.RawMessage(`{"export_file":` + mustJSON(t, path) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Coverage.TotalAgents != 7 || plan.Coverage.SupportedLinux != 4 || len(plan.Parity) != 10 || plan.ParitySummary.Total != 10 || plan.ParitySummary.Gap != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	agentsPlan, err := runMCPPlan(json.RawMessage(`{"agents":[{"id":"001","name":"web","ip":"10.0.0.10","os":{"platform":"ubuntu","arch":"amd64"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if agentsPlan.Coverage.TotalAgents != 1 || agentsPlan.Coverage.LinuxReady != 1 || len(agentsPlan.SupportedHosts) != 1 {
		t.Fatalf("unexpected agents plan: %+v", agentsPlan)
	}
	for _, bad := range []string{
		`{}`,
		`{"export_file":"a","agents":[]}`,
		`{"export_file":"a","unknown":true}`,
		`{"agents":"not-array"}`,
		`{"agents":{}}`,
		`{"export_file":""}`,
	} {
		if _, err := runMCPPlan(json.RawMessage(bad)); err == nil {
			t.Fatalf("expected rejection for %s", bad)
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
