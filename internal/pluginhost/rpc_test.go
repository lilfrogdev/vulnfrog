package pluginhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/testkit"
)

var forbiddenEnv = []string{
	"VULNFROG_API_KEY", "VULNFROG_SESSION_SECRET", "VULNFROG_PROOF_SIGNING_KEY", "OIDC_CLIENT_SECRET", "DATABASE_URL", "LD_PRELOAD",
	"DYLD_INSERT_LIBRARIES", "SCIM_SECRET", "DB_CREDENTIALS", "SESSION_SECRET", "PROOF_KEY", "GODEBUG", "GOFIPS140", "IFS", "BASH_ENV", "ENV",
}

func TestChildEnvironment(t *testing.T) {
	base := []string{"PATH", "HOME", "TMPDIR", "LANG", "TZ"}
	var host []string
	extra := map[string]string{"APP_REGION": "local"}
	for _, name := range append(slices.Clone(base), forbiddenEnv...) {
		if ValidateAllowedEnvName(name) == nil {
			t.Fatalf("allowed reserved name %q", name)
		}
		m := testManifest()
		m.Capabilities.AllowedEnvVars = []string{name}
		if ValidateManifest(m) == nil {
			t.Fatalf("manifest can request %q", name)
		}
		host = append(host, name+"=host")
		extra[name] = "override"
	}
	host = append(host, "NOT_ALLOWED=hidden", "APP_MODE=test", "APP_REGION=remote")
	got := ScrubChildEnv(host, append(slices.Clone(forbiddenEnv), "APP_MODE", "APP_REGION"), extra)
	want := []string{"APP_MODE=test", "APP_REGION=local", "HOME=host", "LANG=host", "PATH=host", "TMPDIR=host", "TZ=host"}
	if !slices.Equal(got, want) || ScrubChildEnv(nil, nil, nil) == nil {
		t.Fatalf("unexpected environment %v", got)
	}
	for _, invalid := range []string{"", "1BAD", "bad", "NO-KEY", "BAD=KEY", "NAME\n"} {
		if ValidateAllowedEnvName(invalid) == nil {
			t.Fatalf("accepted invalid environment variable %q", invalid)
		}
	}
}

func assertRedacted(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(text, "vfk_") || strings.Contains(text, "AKIA") || strings.Contains(text, "PRIVATE KEY") ||
		strings.Contains(text, "fixture-pem") || strings.Count(text, secret.RedactedValue) < 3 {
		t.Fatalf("expected scrubbed token, access key and PEM, got %.180q", text)
	}
}

func TestDescribeRejectsUntrustedDeclarations(t *testing.T) {
	m := testManifest()
	for _, bad := range []DescribeResult{
		{Name: "other", Version: m.Version},
		{Name: m.Name, Version: "v1.0.1"},
		{Name: m.Name, Version: m.Version, CLICommands: []CLICommandSpec{{Name: "other"}}},
		{Name: m.Name, Version: m.Version, Scanners: []ScannerSpec{{Name: "other"}}},
		{Name: m.Name, Version: m.Version, MCPTools: []RPCMCPToolDescriptor{{Name: "other_lookup"}}},
		{Name: m.Name, Version: m.Version, MCPTools: []RPCMCPToolDescriptor{{Name: "demo_lookup", ReadOnly: false}}},
		{Name: m.Name, Version: m.Version, MCPResources: []MCPResourceDecl{{URI: "vulnfrog://plugins/other/status"}}},
		{Name: m.Name, Version: m.Version, MCPResources: []MCPResourceDecl{{URI: "vulnfrog://plugins/demo/other"}}},
	} {
		if validateDescription(m, bad) == nil {
			t.Errorf("accepted unauthorized descriptor %+v", bad)
		}
	}
}

func TestRPCAndLifecycle(t *testing.T) {
	pack, opts := fixtureOptions(t)
	requireOK(t, os.Remove(filepath.Join(pack.SourceDir, "demo-bin")))
	cmd := exec.Command("go", "build", "-o", filepath.Join(pack.SourceDir, "demo-bin"), "./testdata/plugin.go")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v: %s", err, output)
	}
	_, err := PackBundle(pack)
	requireOK(t, err)
	installed, err := InstallOfflineBundle(opts)
	requireOK(t, err)
	entry := installed.Entry
	v, err := VerifyInstalledPlugin(VerifyOptions{PluginDir: opts.PluginDir, PluginName: "demo", Keyring: opts.Keyring, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion})
	requireOK(t, err)
	if !v.matches(entry) {
		t.Fatal("verification lost lockfile identity")
	}
	ctx := t.Context()
	hostOpts := HostOptions{Mode: ModeCLI, PluginDir: opts.PluginDir, Keyring: opts.Keyring, AirgapMode: true, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion, ExtraEnv: map[string]string{"FIXTURE_MODE": "normal", "NOT_ALLOWED": "hidden"}}
	host, err := NewHost(hostOpts)
	requireOK(t, err)
	hostOpts.ExtraEnv["FIXTURE_MODE"] = "undeclared"
	other, err := NewHost(hostOpts)
	requireOK(t, err)
	if _, err := other.Load(ctx, "demo"); err == nil || !strings.Contains(err.Error(), "undeclared") {
		t.Fatalf("did not reject undeclared MCP tool: %v", err)
	}
	t.Setenv("FIXTURE_INPUT", "allowed")
	t.Setenv("NOT_ALLOWED", "hidden")
	for _, k := range forbiddenEnv[:6] {
		t.Setenv(k, "hidden")
	}
	plugins, err := host.LoadAll(ctx)
	requireOK(t, err)
	if len(plugins) != 1 || plugins[0].LockEntry() != entry {
		t.Fatal("wrong plugin set")
	}
	p := plugins[0]
	assertRedacted(t, p.Describe().Description)
	registry := extension.NewRegistry()
	requireOK(t, registry.RegisterModule(p.Module()))

	t.Run("command", func(t *testing.T) {
		command, ok := registry.LookupCommand("echo")
		if !ok || command.Summary() != "Echo arguments" {
			t.Fatal("command missing")
		}
		var stdout, stderr bytes.Buffer
		rc := command.Run(ctx, []string{"hello"}, extension.IOStreams{Out: &stdout, ErrOut: &stderr})
		if rc != 0 || !strings.HasPrefix(stdout.String(), "echo hello ") {
			t.Fatalf("command exit %d: %s %s", rc, stdout.String(), stderr.String())
		}
		assertRedacted(t, stdout.String())
		assertRedacted(t, stderr.String())
	})

	t.Run("collector", func(t *testing.T) {
		c, ok := registry.LookupCollector("inventory")
		if !ok || !slices.Equal(c.Capabilities(), []string{"fixture"}) {
			t.Fatal("missing signed collector capabilities")
		}
		collected, err := c.Collect(ctx, extension.CollectorTarget{HostRoot: "/fixture", TargetID: "asset-1", Options: map[string]string{"region": "test"}})
		requireOK(t, err)
		if collected.Name != "inventory" || collected.Report.Status != models.CollectorStatusComplete || !collected.Report.Authoritative || collected.Report.StartedAt.IsZero() {
			t.Fatalf("unexpected collector report: %+v", collected.Report)
		}
		var scan ScanRunResult
		requireOK(t, json.Unmarshal(collected.Payload, &scan))
		if scan.SchemaVersion != FindingSchemaVersion || len(scan.Findings) != 1 || scan.Findings[0].SchemaVersion != FindingSchemaVersion || scan.Findings[0].TargetID != "asset-1" {
			t.Fatalf("wrong finding payload %s", collected.Payload)
		}
		assertRedacted(t, string(collected.Payload))
	})

	provider := p.MCPProvider()
	t.Run("tool and environment", func(t *testing.T) {
		_, spec, ok := registry.LookupMCPTool("demo_lookup")
		if !ok || !spec.ReadOnly || provider.PluginName() != "demo" || len(provider.Resources()) != 1 || provider.Resources()[0].Perm != models.PermHostsRead {
			t.Fatal("lost signed provider metadata")
		}
		assertRedacted(t, string(spec.InputSchema))
		p.Manifest().Capabilities.MCPTools[0].Perm = models.PermKeysManage
		p.Describe().MCPTools[0].Name = "other"
		perm, _, _, ok := provider.ToolPolicy("demo_lookup")
		if !ok || perm != models.PermHostsRead {
			t.Fatal("public copies mutated tool policy")
		}
		got, err := provider.CallToolWithWorkspace(ctx, "ws-1", "demo_lookup", json.RawMessage(`{"value":"query"}`))
		requireOK(t, err)
		m := got.(map[string]any)
		if m["name"] != "demo_lookup" || m["workspace"] != "ws-1" || m["argument"] != "query" || m["input"] != "allowed" || m["mode"] != "normal" || m["airgap"] != "1" {
			t.Fatalf("incorrect RPC parameters or environment %v", m)
		}
		assertRedacted(t, fmt.Sprint(m["nested"]))
		if _, err := provider.CallTool(ctx, "demo_other", nil); err == nil {
			t.Fatal("undeclared tool called")
		}
	})
	for _, action := range []string{"error", "exit", "oversize", "stderr", "extra", "wrong-id"} {
		t.Run(action, func(t *testing.T) {
			_, err := provider.CallTool(ctx, "demo_lookup", json.RawMessage(fmt.Sprintf(`{"action":%q}`, action)))
			if err == nil {
				t.Fatal("expected RPC failure")
			}
			switch action {
			case "exit", "error":
				assertRedacted(t, err.Error())
			case "oversize", "stderr":
				if !strings.Contains(err.Error(), "limit") {
					t.Fatalf("output cap not enforced: %v", err)
				}
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := provider.CallTool(ctx, "demo_lookup", json.RawMessage(`{"action":"hang"}`))
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
			t.Fatalf("timeout did not terminate process promptly: %v", err)
		}
	})
	if runtime.GOOS == "linux" {
		t.Run("process group", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "marker")
			args, err := json.Marshal(map[string]string{"action": "child", "path": path})
			requireOK(t, err)
			childCtx, stop := context.WithCancel(ctx)
			defer stop()
			done := make(chan error, 1)
			go func() {
				_, err := provider.CallTool(childCtx, "demo_lookup", args)
				done <- err
			}()
			var pid string
			testkit.WaitUntil(t, 3*time.Second, func() bool {
				data, err := os.ReadFile(path)
				if err != nil {
					return false
				}
				pid = strings.TrimSpace(string(data))
				return pid != ""
			}, "subprocess never started")
			stop()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected cancellation error: %v", err)
			}
			testkit.WaitUntil(t, 3*time.Second, func() bool {
				_, err := os.Stat(filepath.Join("/proc", pid))
				return errors.Is(err, os.ErrNotExist)
			}, "child survived process group cancellation")
			if strings.TrimSpace(string(readFile(t, path))) != pid {
				t.Fatal("child wrote after process group cancellation")
			}
		})
	}
	t.Run("hub pins", func(t *testing.T) {
		pin := HubPluginPin{Name: "demo", Version: entry.Version, SHA256: entry.SHA256, AllowedEnv: []string{"FIXTURE_INPUT"}, Perm: models.PermFindingsRead}
		opts := HostOptions{PluginDir: opts.PluginDir, Mode: ModeHub, Keyring: opts.Keyring, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion, TrustOpts: &releaseverify.FileTrustOptions{}, HubPins: map[string]HubPluginPin{"demo": pin}, ExtraEnv: map[string]string{"FIXTURE_MODE": "undeclared"}}
		hub, err := NewHostForTest(t, opts)
		requireOK(t, err)
		loaded, err := hub.Load(ctx, "demo")
		requireOK(t, err)
		provider := loaded.MCPProvider()
		perm, _, all, ok := provider.ToolPolicy("demo_lookup")
		if !ok || perm != models.PermFindingsRead || !slices.Contains(all, models.PermHostsRead) {
			t.Fatal("lost hub or manifest permission constraint")
		}
		rperm, _, rall, rok := provider.ResourcePolicy("vulnfrog://plugins/demo/status")
		if !rok || rperm != models.PermFindingsRead || !slices.Contains(rall, models.PermHostsRead) {
			t.Fatal("lost hub or manifest resource permission constraint")
		}
		if _, _, _, ok := provider.ResourcePolicy("vulnfrog://plugins/demo/other"); ok {
			t.Fatal("accepted undeclared MCP resource")
		}
		pin.SHA256 = strings.Repeat("0", 64)
		opts.HubPins["demo"] = pin
		hub, err = NewHostForTest(t, opts)
		requireOK(t, err)
		if _, err := hub.Load(ctx, "demo"); err == nil {
			t.Fatal("ignored hub digest pin")
		}
	})
	t.Run("lock and execution revalidation", func(t *testing.T) {
		path := filepath.Join(opts.PluginDir, LockfileName)
		lf, err := LoadLockfile(path)
		requireOK(t, err)
		modified := entry
		modified.Version = "v1.0.1"
		lf.Plugins["demo"] = modified
		requireOK(t, SaveLockfileAtomic(path, lf))
		if _, err := host.Load(ctx, "demo"); err == nil {
			t.Fatal("ignored lockfile version mismatch")
		}
		if _, err := VerifyInstalledPlugin(VerifyOptions{PluginDir: opts.PluginDir, PluginName: "demo", Keyring: opts.Keyring, CurrentVulnfrogVersion: opts.CurrentVulnfrogVersion}); err == nil {
			t.Fatal("direct verification ignored lockfile version mismatch")
		}
		lf.Plugins["demo"] = entry
		requireOK(t, SaveLockfileAtomic(path, lf))
		requireOK(t, os.WriteFile(entry.BinPath, []byte("#!/bin/sh\necho replaced\n"), 0o755))
		if _, err := provider.CallTool(ctx, "demo_lookup", nil); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("did not reverify binary before RPC: %v", err)
		}
		if p.RunCLI(ctx, nil, extension.IOStreams{}) == 0 {
			t.Fatal("executed changed CLI binary")
		}
	})
	requireOK(t, RemovePlugin(opts.PluginDir, "demo"))
	entries, err := host.List(ctx)
	requireOK(t, err)
	if _, err := os.Lstat(filepath.Dir(entry.BinPath)); !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatal("remove left plugin or lock entry")
	}
}

func TestRunCLIReservedFlagVariants(t *testing.T) {
	ctx := t.Context()
	p := &LoadedPlugin{}
	for _, arg := range []string{"-vulnfrog-plugin-rpc", "--vulnfrog-plugin-rpc=true", "-vulnfrog-plugin-rpc=1", "---vulnfrog-plugin-rpc"} {
		var errOut bytes.Buffer
		if rc := p.RunCLI(ctx, []string{arg}, extension.IOStreams{ErrOut: &errOut}); rc != 2 || !strings.Contains(errOut.String(), "reserved") {
			t.Fatalf("arg %q: rc=%d err=%q", arg, rc, errOut.String())
		}
	}
}

func TestSignedToolSchemaVerificationAndPreference(t *testing.T) {
	m := testManifest()
	signedSchema := map[string]any{"type": "object", "properties": map[string]any{"value": map[string]any{"type": "string"}}}
	m.Capabilities.MCPTools[0].InputSchema = signedSchema
	matches := DescribeResult{Name: m.Name, Version: m.Version, MCPTools: []RPCMCPToolDescriptor{{
		Name: "demo_lookup", ReadOnly: true,
		InputSchema: json.RawMessage(`{"properties":{"value":{"type":"string"}},"type":"object"}`),
	}}}
	requireOK(t, validateDescription(m, matches))
	omitted := matches
	omitted.MCPTools = []RPCMCPToolDescriptor{{Name: "demo_lookup", ReadOnly: true}}
	requireOK(t, validateDescription(m, omitted))
	mismatch := matches
	mismatch.MCPTools = []RPCMCPToolDescriptor{{
		Name: "demo_lookup", ReadOnly: true,
		InputSchema: json.RawMessage(`{"properties":{"value":{"type":"number"}},"type":"object"}`),
	}}
	if validateDescription(m, mismatch) == nil {
		t.Fatal("accepted mismatched MCP tool input schema")
	}
	runtimeSchema := json.RawMessage(`{"properties":{"value":{"type":"number"}},"type":"object"}`)
	p := &LoadedPlugin{
		manifest:   m,
		descriptor: DescribeResult{Name: m.Name, Version: m.Version, MCPTools: []RPCMCPToolDescriptor{{Name: "demo_lookup", ReadOnly: true, InputSchema: runtimeSchema}}},
	}
	tools := p.MCPProvider().Tools()
	want, err := json.Marshal(signedSchema)
	requireOK(t, err)
	if len(tools) != 1 || string(tools[0].InputSchema) != string(want) {
		t.Fatalf("did not prefer signed input schema: %s", tools[0].InputSchema)
	}

	mLarge := testManifest()
	mLarge.Capabilities.MCPTools[0].InputSchema = map[string]any{
		"type":       "object",
		"properties": map[string]any{"n": map[string]any{"type": "integer", "maximum": int64(9007199254740992)}},
	}
	descMismatch := DescribeResult{Name: mLarge.Name, Version: mLarge.Version, MCPTools: []RPCMCPToolDescriptor{{
		Name: "demo_lookup", ReadOnly: true,
		InputSchema: json.RawMessage(`{"type":"object","properties":{"n":{"type":"integer","maximum":9007199254740993}}}`),
	}}}
	if validateDescription(mLarge, descMismatch) == nil {
		t.Fatal("conflated 9007199254740992 and 9007199254740993 in schema comparison")
	}
}

func TestFinalizeCollectorReportFailClosed(t *testing.T) {
	empty := models.CollectorReport{}
	requireOK(t, finalizeCollectorReport(&empty))
	if empty.Status != models.CollectorStatusUnavailable || empty.Authoritative {
		t.Fatalf("empty status must fail closed to unavailable: %+v", empty)
	}
	nonAuth := models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: false}
	requireOK(t, finalizeCollectorReport(&nonAuth))
	if nonAuth.Status != models.CollectorStatusPartial || nonAuth.Authoritative {
		t.Fatalf("complete with authoritative=false must downgrade to partial: %+v", nonAuth)
	}
	now := time.Now().UTC()
	unknownObs := models.CollectorReport{
		Status:        models.CollectorStatusComplete,
		Authoritative: true,
		Observation:   &models.Observation{SchemaVersion: 1, State: "unknown", Reason: "partial", ObservedAt: &now},
	}
	requireOK(t, finalizeCollectorReport(&unknownObs))
	if unknownObs.Status != models.CollectorStatusPartial || unknownObs.Authoritative {
		t.Fatalf("complete with unknown observation must downgrade to partial: %+v", unknownObs)
	}
}
