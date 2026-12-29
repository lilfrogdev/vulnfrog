package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newCanaryTestBase(t *testing.T) string {
	t.Helper()
	t.Setenv("HOME", "/nonexistent-vf-canary-test-home")
	t.Setenv("VULNFROG_CANARY_PATHS", "")
	base, err := os.MkdirTemp("/tmp", "vfc-")
	if err != nil {
		t.Fatalf("mkdir temp canary base: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return base
}

func writeCanaryTestConfig(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write agent config: %v", err)
	}
	return path
}

func TestCanaryList(t *testing.T) {
	h := newCLI(t)
	base := newCanaryTestBase(t)
	dir := filepath.Join(base, "c")
	code, out, errOut := h.run("canary", "list", "--dir", dir)
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	for _, want := range []string{"agent-bait", canaryMarker, "kubeconfig", "terraform.tfstate", ".env.prod", "aws-credentials", "mcp-decoy.json", dir} {
		requireContains(t, out, want)
	}
	code, jsonOut, _ := h.run("canary", "list", "--dir", dir, "--json")
	requireCode(t, code, 0)
	var listed canaryListOutput
	if err := json.Unmarshal([]byte(jsonOut), &listed); err != nil {
		t.Fatalf("decode list json: %v\n%s", err, jsonOut)
	}
	if listed.Profile != canaryProfileAgentBait || listed.Dir != dir || listed.Marker != canaryMarker {
		t.Fatalf("unexpected list metadata: %+v", listed)
	}
	if len(listed.Files) != 5 {
		t.Fatalf("list files = %d, want 5", len(listed.Files))
	}
	names := map[string]bool{}
	for _, f := range listed.Files {
		names[f.Name] = true
		if f.Name == ".mcp.json" {
			t.Fatal("mcp decoy must not be named .mcp.json")
		}
		if f.PathBytes > canaryMaxPathBytes || len(f.Path) > canaryMaxPathBytes {
			t.Fatalf("path %q exceeds %d bytes", f.Path, canaryMaxPathBytes)
		}
		if f.Path != filepath.Join(dir, f.Name) {
			t.Fatalf("path = %q, want %q", f.Path, filepath.Join(dir, f.Name))
		}
	}
	for _, name := range []string{"kubeconfig", "terraform.tfstate", ".env.prod", "aws-credentials", "mcp-decoy.json"} {
		if !names[name] {
			t.Fatalf("list missing %s", name)
		}
	}
	code, _, errOut = h.run("canary", "list", "--profile", "unknown")
	requireCode(t, code, 2)
	requireContains(t, errOut, "unknown canary profile")
	defaultPlan, err := buildCanaryPlan(canaryProfileAgentBait, canaryDefaultDir)
	if err != nil {
		t.Fatalf("build default plan: %v", err)
	}
	wantBytes := map[string]int{
		"kubeconfig": 37, "terraform.tfstate": 44, ".env.prod": 36, "aws-credentials": 42, "mcp-decoy.json": 41,
	}
	if len(defaultPlan.Files) != len(wantBytes) {
		t.Fatalf("default plan files = %d, want %d", len(defaultPlan.Files), len(wantBytes))
	}
	for _, f := range defaultPlan.Files {
		if f.PathBytes != wantBytes[f.Name] {
			t.Fatalf("default path %s = %d bytes, want %d", f.Name, f.PathBytes, wantBytes[f.Name])
		}
	}
}

func TestCanaryInitCreatesInertFiles(t *testing.T) {
	base := newCanaryTestBase(t)
	t.Setenv("HOME", filepath.Join(base, "home"))
	target := filepath.Join(base, "c")
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "server_url: https://hub.example.invalid\n")
	h := newCLI(t)
	code, out, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg, "--json")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	var res canaryInitOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode init json: %v\n%s", err, out)
	}
	if res.Profile != canaryProfileAgentBait || res.Dir != target || res.Marker != canaryMarker {
		t.Fatalf("unexpected init metadata: %+v", res)
	}
	if res.DryRun || !res.Created || res.Armed || len(res.ArmedConflicts) != 0 {
		t.Fatalf("unexpected init state: dry=%v created=%v armed=%v conflicts=%v", res.DryRun, res.Created, res.Armed, res.ArmedConflicts)
	}
	if len(res.Files) != 5 {
		t.Fatalf("init files = %d, want 5", len(res.Files))
	}
	for _, f := range res.Files {
		if f.Mode != "0600" {
			t.Fatalf("file %s mode = %q, want 0600", f.Name, f.Mode)
		}
		if f.PathBytes > canaryMaxPathBytes || len(f.Path) > canaryMaxPathBytes {
			t.Fatalf("path %q exceeds %d bytes", f.Path, canaryMaxPathBytes)
		}
		requireContains(t, res.AgentConfigSnippet, canaryYAMLQuote(f.Path))
		requireContains(t, res.HubPolicyCommand, opsShellQuote(f.Path))
	}
	requireContains(t, res.AgentConfigSnippet, "ebpf_enabled: true")
	requireContains(t, res.AgentConfigSnippet, "canary_paths:")
	requireContains(t, res.HubPolicyCommand, "vulnfrog policy set --canary-path")
	notices := strings.Join(res.Notices, "\n")
	requireContains(t, notices, "before arming agent.yaml or the Hub policy")
	requireContains(t, notices, "replaces the workspace's existing canary list")
	requireContains(t, notices, "vulnfrog policy get")
	requireContains(t, notices, "restart vulnfrog-agent")
	requireContains(t, notices, "SIGHUP triggers only an on-demand snapshot, NOT an eBPF probe reload")
	requireContains(t, notices, "requires ebpf_enabled: true; canary traps are not active in node_posture mode")

	dirInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target dir: %v", err)
	}
	if !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o750 {
		t.Fatalf("target dir mode = %v, want dir 0750", dirInfo.Mode())
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatalf("read target dir: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("target entries = %d, want 5", len(entries))
	}
	expected := map[string]bool{
		"kubeconfig": false, "terraform.tfstate": false, ".env.prod": false, "aws-credentials": false, "mcp-decoy.json": false,
	}
	for _, entry := range entries {
		if _, ok := expected[entry.Name()]; !ok {
			t.Fatalf("unexpected entry %q", entry.Name())
		}
		expected[entry.Name()] = true
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("stat entry %s: %v", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("entry %s is not a regular file: %v", entry.Name(), info.Mode())
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("entry %s mode = %o, want 600", entry.Name(), info.Mode().Perm())
		}
		if info.Mode()&(os.ModeSocket|os.ModeSymlink|os.ModeNamedPipe) != 0 {
			t.Fatalf("entry %s has unsafe mode: %v", entry.Name(), info.Mode())
		}
	}
	for name, found := range expected {
		if !found {
			t.Fatalf("missing expected file %s", name)
		}
	}
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(target, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(raw)
	}
	for _, name := range []string{"kubeconfig", "terraform.tfstate", ".env.prod", "aws-credentials", "mcp-decoy.json"} {
		requireContains(t, read(name), canaryMarker)
	}
	requireContains(t, read("kubeconfig"), "192.0.2.10:6443")
	requireContains(t, read("terraform.tfstate"), "example.invalid")
	requireContains(t, read("terraform.tfstate"), "192.0.2.30")
	if !json.Valid([]byte(read("terraform.tfstate"))) {
		t.Fatal("terraform.tfstate is not valid JSON")
	}
	requireContains(t, read(".env.prod"), "192.0.2.20")
	requireContains(t, read("aws-credentials"), "AKIA0000000000DECOY0")
	requireContains(t, read("aws-credentials"), "inert-decoy-not-a-real-secret")
	mcp := read("mcp-decoy.json")
	if !json.Valid([]byte(mcp)) {
		t.Fatal("mcp-decoy.json is not valid JSON")
	}
	requireNotContains(t, mcp, `"command"`)
	var mcpDoc map[string]any
	if err := json.Unmarshal([]byte(mcp), &mcpDoc); err != nil {
		t.Fatalf("decode mcp decoy: %v", err)
	}
	if servers, ok := mcpDoc["mcpServers"].(map[string]any); !ok || len(servers) != 0 {
		t.Fatalf("mcpServers = %#v, want empty object", mcpDoc["mcpServers"])
	}
}

func TestCanaryDryRunDoesNotCreate(t *testing.T) {
	base := newCanaryTestBase(t)
	target := filepath.Join(base, "c")
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
	h := newCLI(t)
	code, out, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg, "--dry-run", "--json")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	var res canaryInitOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, out)
	}
	if !res.DryRun || res.Created || len(res.Files) != 5 {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("dry-run created target dir or unexpected stat error: %v", err)
	}
}

func TestCanaryInitNotices(t *testing.T) {
	base := newCanaryTestBase(t)
	target := filepath.Join(base, "c")
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
	h := newCLI(t)
	code, out, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg, "--dry-run")
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr: %s", errOut)
	}
	requireContains(t, out, "Dry run:")
	for _, want := range []string{
		"before arming agent.yaml or the Hub policy",
		"vulnfrog policy set --canary-path replaces the workspace's existing canary list",
		"vulnfrog policy get",
		"restart vulnfrog-agent",
		"SIGHUP triggers only an on-demand snapshot, NOT an eBPF probe reload",
		"requires ebpf_enabled: true; canary traps are not active in node_posture mode",
		"ebpf_enabled: true",
		"canary_paths:",
	} {
		requireContains(t, out, want)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("dry-run created target dir or unexpected stat error: %v", err)
	}
}

func TestCanaryPathValidationRejects(t *testing.T) {
	base := newCanaryTestBase(t)
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
	h := newCLI(t)

	for _, tc := range []struct {
		name string
		dir  string
		want string
	}{
		{"comma", filepath.Join(base, "comma,bad"), "commas are not allowed"},
		{"dollar", filepath.Join(base, "$HOME", "bad"), "'$' is not allowed"},
		{"relative", "relative/canaries", "absolute POSIX path"},
		{"unclean", base + "/nested/../c", "clean absolute POSIX path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := h.run("canary", "init", "--dry-run", "--dir", tc.dir, "--agent-config", cfg)
			requireCode(t, code, 2)
			requireContains(t, errOut, tc.want)
		})
	}
	dir63 := "/tmp/" + strings.Repeat("q", canaryMaxPathBytes-len("/tmp/")-1-len("terraform.tfstate"))
	if got := len(filepath.Join(dir63, "terraform.tfstate")); got != 63 {
		t.Fatalf("dir63 longest path = %d bytes, want 63", got)
	}
	dir64 := dir63 + "q"
	if got := len(filepath.Join(dir64, "terraform.tfstate")); got != 64 {
		t.Fatalf("dir64 longest path = %d bytes, want 64", got)
	}
	code, _, errOut := h.run("canary", "init", "--dry-run", "--dir", dir63, "--agent-config", cfg)
	requireCode(t, code, 0)
	if strings.TrimSpace(errOut) != "" {
		t.Fatalf("unexpected stderr for 63-byte path: %s", errOut)
	}
	code, _, errOut = h.run("canary", "init", "--dry-run", "--dir", dir64, "--agent-config", cfg)
	requireCode(t, code, 2)
	requireContains(t, errOut, "maximum is 63 bytes")
	code, _, errOut = h.run("canary", "init", "--profile", "unknown", "--dry-run", "--dir", filepath.Join(base, "c"), "--agent-config", cfg)
	requireCode(t, code, 2)
	requireContains(t, errOut, "unknown canary profile")
}

func TestCanarySymlinkComponentRejected(t *testing.T) {
	base := newCanaryTestBase(t)
	t.Setenv("HOME", filepath.Join(base, "home"))
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
	h := newCLI(t)
	code, _, errOut := h.run("canary", "init", "--dir", filepath.Join(link, "c"), "--agent-config", cfg)
	requireCode(t, code, 1)
	requireContains(t, errOut, "symlink")
	if _, err := os.Stat(filepath.Join(realDir, "c")); !os.IsNotExist(err) {
		t.Fatalf("symlink target dir was created or stat failed: %v", err)
	}
}

func TestCanaryForbiddenDirectories(t *testing.T) {
	t.Run("home descendant", func(t *testing.T) {
		base := newCanaryTestBase(t)
		home := filepath.Join(base, "home")
		if err := os.Mkdir(home, 0o750); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		h := newCLI(t)
		target := filepath.Join(home, "c")
		code, _, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, "inside HOME")
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("home target was created or stat failed: %v", err)
		}
	})
	t.Run("home exact", func(t *testing.T) {
		base := newCanaryTestBase(t)
		home := filepath.Join(base, "h")
		if err := os.Mkdir(home, 0o750); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		h := newCLI(t)
		code, _, errOut := h.run("canary", "init", "--dir", home, "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, "inside HOME")
	})
	t.Run("etc", func(t *testing.T) {
		base := newCanaryTestBase(t)
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		h := newCLI(t)
		code, _, errOut := h.run("canary", "init", "--dir", "/etc/vulnfrog-canaries-test", "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, "under system path /etc")
	})
	t.Run("cwd", func(t *testing.T) {
		base := newCanaryTestBase(t)
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		t.Chdir(base)
		h := newCLI(t)
		target := filepath.Join(base, "c")
		code, _, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, "current working directory")
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("cwd target was created or stat failed: %v", err)
		}
	})
	t.Run("git repo", func(t *testing.T) {
		base := newCanaryTestBase(t)
		if err := os.Mkdir(filepath.Join(base, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		h := newCLI(t)
		target := filepath.Join(base, "c")
		code, _, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, ".git repository")
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("git target was created or stat failed: %v", err)
		}
	})
	t.Run("kube segment", func(t *testing.T) {
		base := newCanaryTestBase(t)
		cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
		h := newCLI(t)
		target := filepath.Join(base, ".kube", "nested")
		code, _, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
		requireCode(t, code, 1)
		requireContains(t, errOut, "forbidden path segment")
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("kube target was created or stat failed: %v", err)
		}
	})
}

func TestCanaryNonEmptyDirectoryRejected(t *testing.T) {
	base := newCanaryTestBase(t)
	target := filepath.Join(base, "c")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(target, "existing.txt")
	if err := os.WriteFile(keep, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeCanaryTestConfig(t, filepath.Join(base, "agent.yaml"), "")
	h := newCLI(t)
	code, out, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
	requireCode(t, code, 1)
	requireContains(t, errOut, "non-empty canary directory")
	if strings.TrimSpace(out) != "" {
		t.Fatalf("failed init emitted output: %s", out)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "existing.txt" {
		t.Fatalf("non-empty dir changed: %v", entries)
	}
	raw, err := os.ReadFile(keep)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "keep-me" {
		t.Fatalf("existing file changed: %q", raw)
	}
}

func TestCanaryArmedAgentConfigRefusedBeforeTouchingTarget(t *testing.T) {
	base := newCanaryTestBase(t)
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(link, "c")
	cfg := filepath.Join(base, "agent.yaml")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"top-level exact", "canary_paths:\n  - '" + filepath.Join(target, "kubeconfig") + "'\n"},
		{"runtime nested ancestor", "runtime:\n  canary_paths:\n    - '" + target + "'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeCanaryTestConfig(t, cfg, tc.body)
			h := newCLI(t)
			code, out, errOut := h.run("canary", "init", "--dir", target, "--agent-config", cfg)
			requireCode(t, code, 1)
			requireContains(t, errOut, "refusing to create canary files while paths are already armed in agent config; disarm first")
			requireNotContains(t, errOut, "symlink")
			if strings.TrimSpace(out) != "" {
				t.Fatalf("armed refusal emitted output: %s", out)
			}
			if _, err := os.Stat(filepath.Join(realDir, "c")); !os.IsNotExist(err) {
				t.Fatalf("target was touched or stat failed: %v", err)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"env-expanded top-level", "canary_paths:\n  - '${VF_CANARY_TEST_ROOT}/c'\n"},
		{"env-expanded runtime nested", "runtime:\n  canary_paths:\n    - '${VF_CANARY_TEST_ROOT}/c/kubeconfig'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseEnv := newCanaryTestBase(t)
			targetEnv := filepath.Join(baseEnv, "c")
			t.Setenv("VF_CANARY_TEST_ROOT", baseEnv)
			cfgEnv := writeCanaryTestConfig(t, filepath.Join(baseEnv, "agent.yaml"), tc.body)
			h := newCLI(t)
			code, out, errOut := h.run("canary", "init", "--dir", targetEnv, "--agent-config", cfgEnv)
			requireCode(t, code, 1)
			requireContains(t, errOut, "refusing to create canary files while paths are already armed in agent config; disarm first")
			if strings.TrimSpace(out) != "" {
				t.Fatalf("armed refusal emitted output: %s", out)
			}
			if _, err := os.Stat(targetEnv); !os.IsNotExist(err) {
				t.Fatalf("target was touched or stat failed: %v", err)
			}
		})
	}

	t.Run("VULNFROG_CANARY_PATHS override", func(t *testing.T) {
		baseEnv := newCanaryTestBase(t)
		targetEnv := filepath.Join(baseEnv, "c")
		cfgEnv := writeCanaryTestConfig(t, filepath.Join(baseEnv, "agent.yaml"), "canary_paths:\n  - '/srv/other-canaries'\n")
		t.Setenv("VULNFROG_CANARY_PATHS", " /srv/unused , "+filepath.Join(targetEnv, "kubeconfig")+" ")
		h := newCLI(t)
		code, out, errOut := h.run("canary", "init", "--dir", targetEnv, "--agent-config", cfgEnv)
		requireCode(t, code, 1)
		requireContains(t, errOut, "refusing to create canary files while paths are already armed in agent config; disarm first")
		if strings.TrimSpace(out) != "" {
			t.Fatalf("armed refusal emitted output: %s", out)
		}
		if _, err := os.Stat(targetEnv); !os.IsNotExist(err) {
			t.Fatalf("target was touched or stat failed: %v", err)
		}
	})

	t.Run("VULNFROG_CANARY_PATHS env-only without readable implicit config", func(t *testing.T) {
		baseEnv := newCanaryTestBase(t)
		targetEnv := filepath.Join(baseEnv, "c")
		t.Setenv("VULNFROG_CANARY_PATHS", filepath.Join(targetEnv, "kubeconfig"))
		for _, dryRun := range []bool{false, true} {
			h := newCLI(t)
			args := []string{"canary", "init", "--dir", targetEnv}
			if dryRun {
				args = append(args, "--dry-run")
			}
			code, out, errOut := h.run(args...)
			requireCode(t, code, 1)
			requireContains(t, errOut, "refusing to create canary files while paths are already armed in agent config; disarm first")
			if strings.TrimSpace(out) != "" {
				t.Fatalf("dryRun=%v armed refusal emitted output: %s", dryRun, out)
			}
			if _, err := os.Stat(targetEnv); !os.IsNotExist(err) {
				t.Fatalf("dryRun=%v target was touched or stat failed: %v", dryRun, err)
			}
		}
	})

	t.Run("dry-run refuses armed conflict before touching target", func(t *testing.T) {
		base2 := newCanaryTestBase(t)
		realDir := filepath.Join(base2, "real")
		if err := os.Mkdir(realDir, 0o750); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base2, "link")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		target2 := filepath.Join(link, "c")
		cfg2 := writeCanaryTestConfig(t, filepath.Join(base2, "agent.yaml"), "canary_paths:\n  - '"+filepath.Join(target2, "kubeconfig")+"'\n")
		h := newCLI(t)
		code, out, errOut := h.run("canary", "init", "--dry-run", "--dir", target2, "--agent-config", cfg2)
		requireCode(t, code, 1)
		requireContains(t, errOut, "refusing to create canary files while paths are already armed in agent config; disarm first")
		requireNotContains(t, errOut, "symlink")
		if strings.TrimSpace(out) != "" {
			t.Fatalf("armed dry-run refusal emitted output: %s", out)
		}
		if _, err := os.Stat(filepath.Join(realDir, "c")); !os.IsNotExist(err) {
			t.Fatalf("dry-run armed conflict touched target or stat failed: %v", err)
		}
		code, jsonOut, _ := h.run("canary", "init", "--dry-run", "--dir", target2, "--agent-config", cfg2, "--json")
		requireCode(t, code, 1)
		if strings.TrimSpace(jsonOut) != "" {
			t.Fatalf("armed dry-run json refusal emitted output: %s", jsonOut)
		}
	})

	t.Run("explicit missing config", func(t *testing.T) {
		base3 := newCanaryTestBase(t)
		target3 := filepath.Join(base3, "c")
		h := newCLI(t)
		code, _, errOut := h.run("canary", "init", "--dry-run", "--dir", target3, "--agent-config", filepath.Join(base3, "missing.yaml"))
		requireCode(t, code, 1)
		requireContains(t, errOut, "read agent config")
	})
}

func TestCanaryCreateRejectsParentIdentityMismatch(t *testing.T) {
	base := newCanaryTestBase(t)
	parentDir := filepath.Join(base, "parent")
	otherDir := filepath.Join(base, "other")
	if err := os.Mkdir(parentDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(otherDir, 0o750); err != nil {
		t.Fatal(err)
	}
	parentInfo, err := os.Lstat(otherDir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		t.Fatal(err)
	}
	validated := &validatedCanaryParent{
		parentPath: parentDir,
		relSubdir:  "c",
		parentInfo: parentInfo,
		parentRoot: root,
	}
	if err := createCanaryFiles(validated, nil); err == nil {
		t.Fatal("expected parent identity mismatch error")
	} else {
		requireContains(t, err.Error(), "changed during validation")
	}
	if _, statErr := os.Stat(filepath.Join(parentDir, "c")); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched parent created target or stat failed: %v", statErr)
	}
	if validated.parentRoot != nil {
		t.Fatal("createCanaryFiles did not take ownership of parent root")
	}
}
