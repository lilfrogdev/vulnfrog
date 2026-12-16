package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

type policyE2EHarness struct {
	app    *cliApp
	out    bytes.Buffer
	errOut bytes.Buffer
	base   []string
	store  *sqlite.SQLiteStore
}

func newPolicyE2EHarness(t *testing.T) *policyE2EHarness {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "vulnfrog.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	ctx := context.Background()
	if _, err := a.SetupAdmin(ctx, models.DefaultWorkspaceID, "admin@example.com", "supersecret"); err != nil {
		_ = st.Close()
		t.Fatalf("setup admin: %v", err)
	}
	_, rawKey, err := a.CreateAPIKey(ctx, models.DefaultWorkspaceID, "policy-e2e", []string{auth.ScopeRead, auth.ScopeWrite}, nil)
	if err != nil {
		_ = st.Close()
		t.Fatalf("create api key: %v", err)
	}
	server := api.NewServer(api.Options{
		Store:                  st,
		Auth:                   a,
		BaseURL:                "http://hub.test",
		DisableRateLimit:       true,
		AllowHTTPBootstrap:     true,
		DisableAnalysisWorkers: true,
		DisableOutboxWorkers:   true,
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})
	h := &policyE2EHarness{
		store: st,
		base:  []string{"--url", ts.URL, "--key", rawKey},
	}
	h.app = newApp(&h.out, &h.errOut)
	h.app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	return h
}

func (h *policyE2EHarness) run(args ...string) (int, string, string) {
	h.out.Reset()
	h.errOut.Reset()
	full := append(args, h.base...)
	code := h.app.run(full)
	return code, h.out.String(), h.errOut.String()
}

func (h *policyE2EHarness) storedCanaryPaths(t *testing.T) []string {
	t.Helper()
	policy, err := h.store.GetPolicy(context.Background(), models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("load stored policy: %v", err)
	}
	return policy.CanaryPaths
}

func decodePolicyJSON(t *testing.T, out string) models.Policy {
	t.Helper()
	var resp struct {
		Policy models.Policy `json:"policy"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode policy JSON: %v\n%s", err, out)
	}
	return resp.Policy
}

func requireCanaryPaths(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("canary paths = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("canary paths = %#v, want %#v", got, want)
		}
	}
}

func TestPolicyCanaryPathsE2E(t *testing.T) {
	h := newPolicyE2EHarness(t)
	want := []string{"/etc/secret", "/root/trap"}

	code, out, errOut := h.run("policy", "set", "--canary-path", "/etc/secret", "--canary-path", "/root/trap")
	if code != 0 {
		t.Fatalf("set exit = %d, stderr = %s", code, errOut)
	}
	if !strings.Contains(out, "Policy updated") || !strings.Contains(out, "Canary paths:") {
		t.Fatalf("set output missing update confirmation:\n%s", out)
	}
	requireCanaryPaths(t, h.storedCanaryPaths(t), want)

	code, out, errOut = h.run("policy", "get")
	if code != 0 {
		t.Fatalf("get exit = %d, stderr = %s", code, errOut)
	}
	if !strings.Contains(out, "/etc/secret") || !strings.Contains(out, "/root/trap") {
		t.Fatalf("get output missing canary paths:\n%s", out)
	}

	code, out, errOut = h.run("policy", "set", "--canary-paths", "/etc/secret,/root/trap", "--json")
	if code != 0 {
		t.Fatalf("set --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, want)
	requireCanaryPaths(t, h.storedCanaryPaths(t), want)

	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, want)

	wantCSV := []string{"/etc/one", "/etc/two"}
	code, out, errOut = h.run("policy", "set", "--canary-path", "/etc/one,/etc/two")
	if code != 0 {
		t.Fatalf("set comma --canary-path exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, h.storedCanaryPaths(t), wantCSV)
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, wantCSV)

	code, _, errOut = h.run("policy", "set", "--canary-paths", "")
	if code != 0 {
		t.Fatalf("clear exit = %d, stderr = %s", code, errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("stored canary paths after clear = %#v, want empty", got)
	}
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("get --json after clear exit = %d, stderr = %s", code, errOut)
	}
	cleared := decodePolicyJSON(t, out).CanaryPaths
	if cleared == nil || len(cleared) != 0 {
		t.Fatalf("get --json after clear canary_paths = %#v, want empty array:\n%s", cleared, out)
	}

	code, _, errOut = h.run("policy", "--canary-path", "/etc/secret")
	if code != 2 {
		t.Fatalf("policy --canary-path exit = %d, want 2; stderr = %s", code, errOut)
	}
	if !strings.Contains(errOut, "policy update flags require 'vulnfrog policy set'") {
		t.Fatalf("policy --canary-path stderr = %q", errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("policy --canary-path mutated stored canary paths: %#v", got)
	}

	saved := []string{"/etc/saved"}
	code, _, errOut = h.run("policy", "set", "--canary-path", "/etc/saved")
	if code != 0 {
		t.Fatalf("set saved exit = %d, stderr = %s", code, errOut)
	}
	for _, bad := range []string{"relative/path", "C:/Program Files/Git/etc/secret"} {
		code, _, errOut = h.run("policy", "set", "--canary-path", bad)
		if code != 2 {
			t.Fatalf("invalid canary path %q exit = %d, want 2; stderr = %s", bad, code, errOut)
		}
		requireCanaryPaths(t, h.storedCanaryPaths(t), saved)
	}
	code, out, errOut = h.run("policy", "get", "--json")
	if code != 0 {
		t.Fatalf("final get --json exit = %d, stderr = %s", code, errOut)
	}
	requireCanaryPaths(t, decodePolicyJSON(t, out).CanaryPaths, saved)

	code, _, errOut = h.run("policy", "set", "--canary-path", "")
	if code != 0 {
		t.Fatalf("clear via --canary-path empty exit = %d, stderr = %s", code, errOut)
	}
	if got := h.storedCanaryPaths(t); len(got) != 0 {
		t.Fatalf("stored canary paths after --canary-path clear = %#v, want empty", got)
	}
}
