package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type scanGateFakeHub struct {
	server   *httptest.Server
	status   int
	response externalscan.EvaluateResponse
	lastReq  externalscan.EvaluateRequestInput
	calls    int
}

func newScanGateFakeHub(t *testing.T) *scanGateFakeHub {
	t.Helper()
	h := &scanGateFakeHub{status: http.StatusOK}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.calls++
		if r.URL.Path != "/api/v1/scans/evaluate" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		h.lastReq = externalscan.EvaluateRequestInput{}
		if err := json.NewDecoder(r.Body).Decode(&h.lastReq); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(h.status)
		if h.status >= 400 {
			_, _ = w.Write([]byte(`{"error":"scan failed"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(h.response)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func runScanGate(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := newApp(&out, &errBuf)
	app.stdin = strings.NewReader(stdin)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	code := app.cmdScanGate(args, globalFlags{})
	return code, out.String(), errBuf.String()
}

func writeScanFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const scanGateSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"trivy","rules":[{"id":"CVE-2025-0001","properties":{"security-severity":"9.8"}}]}},"results":[{"ruleId":"CVE-2025-0001","ruleIndex":0,"level":"error","message":{"text":"Package: openssl\nInstalled Version: 3.0.7"}}]}]}`

const scanGateCDX = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"bom-ref":"c1","type":"library","name":"openssl","version":"3.0.7","purl":"pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"}]}`

func TestCmdScanGateExitCodes(t *testing.T) {
	t.Parallel()
	hub := newScanGateFakeHub(t)
	reportPath := writeScanFile(t, scanGateSARIF)
	baseArgs := func(extra ...string) []string {
		args := []string{"--url", hub.server.URL, "--key", "test-key", "--input", reportPath}
		return append(args, extra...)
	}

	hub.response = externalscan.EvaluateResponse{SchemaVersion: 1, Decision: externalscan.DecisionPass, Complete: true, Matches: []externalscan.LiveMatch{}, Violations: []externalscan.Violation{}}
	if code, _, errOut := runScanGate(t, "", baseArgs()...); code != 0 {
		t.Fatalf("pass exit=%d stderr=%s", code, errOut)
	}

	hub.response = externalscan.EvaluateResponse{
		SchemaVersion: 1, Decision: externalscan.DecisionFail, Complete: true,
		Violations: []externalscan.Violation{{ID: "CVE-2025-0001", RuleID: "CVE-2025-0001", Severity: models.SeverityCritical, Reason: "critical"}},
	}
	if code, _, errOut := runScanGate(t, "", baseArgs()...); code != 1 {
		t.Fatalf("violation exit=%d stderr=%s", code, errOut)
	}

	hub.response = externalscan.EvaluateResponse{SchemaVersion: 1, Decision: externalscan.DecisionFail, Complete: false}
	if code, _, errOut := runScanGate(t, "", baseArgs()...); code != 4 {
		t.Fatalf("incomplete fail-on-unknown exit=%d stderr=%s", code, errOut)
	}
	hub.response = externalscan.EvaluateResponse{SchemaVersion: 1, Decision: externalscan.DecisionUnknown, Complete: false}
	if code, _, errOut := runScanGate(t, "", baseArgs("--fail-on-unknown=false")...); code != 4 {
		t.Fatalf("incomplete unknown exit=%d stderr=%s", code, errOut)
	}

	hub.response = externalscan.EvaluateResponse{
		SchemaVersion: 1, Decision: externalscan.DecisionFail, Complete: false,
		Violations: []externalscan.Violation{{ID: "CVE-2025-0001", RuleID: "CVE-2025-0001", Severity: models.SeverityCritical, Reason: "critical"}},
	}
	if code, _, errOut := runScanGate(t, "", baseArgs()...); code != 1 {
		t.Fatalf("incomplete with violations exit=%d stderr=%s", code, errOut)
	}

	// exit 2: CLI usage and local input validation
	if code, _, _ := runScanGate(t, "", "--url", hub.server.URL, "--key", "test-key"); code != 2 {
		t.Fatalf("missing input exit=%d", code)
	}
	badPath := writeScanFile(t, "{not json")
	if code, _, _ := runScanGate(t, "", "--url", hub.server.URL, "--key", "test-key", "--input", badPath); code != 2 {
		t.Fatalf("malformed JSON exit=%d", code)
	}
	if code, _, _ := runScanGate(t, "", "--url", hub.server.URL, "--key", "test-key", "--input", reportPath, "--format", "bogus"); code != 2 {
		t.Fatalf("invalid format exit=%d", code)
	}
	bigPath := writeScanFile(t, strings.Repeat(" ", externalscan.MaxPayloadBytes+1))
	if code, _, _ := runScanGate(t, "", "--url", hub.server.URL, "--key", "test-key", "--input", bigPath); code != 2 {
		t.Fatalf("oversize input exit=%d", code)
	}

	// exit 2: server rejects invalid input
	hub.status = http.StatusBadRequest
	if code, _, _ := runScanGate(t, "", baseArgs()...); code != 2 {
		t.Fatalf("server 400 exit=%d", code)
	}

	// exit 4: unsupported evaluation
	hub.status = http.StatusUnprocessableEntity
	if code, _, _ := runScanGate(t, "", baseArgs()...); code != 4 {
		t.Fatalf("server 422 exit=%d", code)
	}
	unknownReport := writeScanFile(t, `{"foo":"bar"}`)
	if code, _, _ := runScanGate(t, "", "--url", hub.server.URL, "--key", "test-key", "--input", unknownReport); code != 4 {
		t.Fatalf("unsupported local report exit=%d", code)
	}

	// exit 3: auth/server/transport failure
	hub.status = http.StatusForbidden
	if code, _, _ := runScanGate(t, "", baseArgs()...); code != 3 {
		t.Fatalf("server 403 exit=%d", code)
	}
	hub.status = http.StatusInternalServerError
	if code, _, _ := runScanGate(t, "", baseArgs()...); code != 3 {
		t.Fatalf("server 500 exit=%d", code)
	}
	hub.status = http.StatusOK
	if code, _, _ := runScanGate(t, "", "--url", "http://127.0.0.1:1", "--key", "k", "--input", reportPath); code != 3 {
		t.Fatalf("network error exit=%d", code)
	}
}

func TestCmdScanGateStdinAutoDetectAndCorrelate(t *testing.T) {
	t.Parallel()
	hub := newScanGateFakeHub(t)
	hub.response = externalscan.EvaluateResponse{SchemaVersion: 1, Decision: externalscan.DecisionPass, Complete: true}

	code, _, errOut := runScanGate(t, scanGateSARIF,
		"--url", hub.server.URL, "--key", "k", "--input", "-", "--correlate-live", "--subject-digest", "sha256:"+strings.Repeat("a", 64))
	if code != 0 {
		t.Fatalf("stdin sarif exit=%d stderr=%s", code, errOut)
	}
	if hub.lastReq.Format != externalscan.FormatTrivySARIF || !hub.lastReq.CorrelateLive {
		t.Fatalf("request=%+v", hub.lastReq)
	}
	if hub.lastReq.Subject == nil || hub.lastReq.Subject.Digest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("subject=%+v", hub.lastReq.Subject)
	}

	code, _, errOut = runScanGate(t, scanGateCDX, "--url", hub.server.URL, "--key", "k", "--input", "-", "--format", "auto")
	if code != 0 {
		t.Fatalf("stdin cdx exit=%d stderr=%s", code, errOut)
	}
	if hub.lastReq.Format != externalscan.FormatCycloneDXJSON {
		t.Fatalf("cdx format=%q", hub.lastReq.Format)
	}

	// --json implies JSON output; --output sarif overrides.
	hub.response = externalscan.EvaluateResponse{
		SchemaVersion: 1, Decision: externalscan.DecisionFail, Complete: true,
		Violations: []externalscan.Violation{{ID: "CVE-2025-0001", RuleID: "CVE-2025-0001", Severity: models.SeverityHigh, Reason: "high"}},
	}
	code, out, errOut := runScanGate(t, scanGateSARIF, "--url", hub.server.URL, "--key", "k", "--input", "-", "--output", "sarif")
	if code != 1 {
		t.Fatalf("sarif exit=%d stderr=%s", code, errOut)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid SARIF output: %v\n%s", err, out)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("SARIF version=%v", doc["version"])
	}
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("SARIF runs=%v", doc["runs"])
	}
	run := runs[0].(map[string]any)
	results, _ := run["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["ruleId"] != "CVE-2025-0001" {
		t.Fatalf("SARIF results=%v", run["results"])
	}

	code, out, errOut = runScanGate(t, scanGateSARIF, "--url", hub.server.URL, "--key", "k", "--input", "-", "--json")
	if code != 1 {
		t.Fatalf("json exit=%d stderr=%s", code, errOut)
	}
	var resp externalscan.EvaluateResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if resp.Decision != externalscan.DecisionFail {
		t.Fatalf("json resp=%+v", resp)
	}
}

func TestCmdScanGateVisitedPolicyFlags(t *testing.T) {
	t.Parallel()
	hub := newScanGateFakeHub(t)
	reportPath := writeScanFile(t, scanGateSARIF)
	hub.response = externalscan.EvaluateResponse{SchemaVersion: 1, Decision: externalscan.DecisionPass, Complete: true}
	base := []string{"--url", hub.server.URL, "--key", "k", "--input", reportPath}

	if code, _, errOut := runScanGate(t, "", base...); code != 0 {
		t.Fatalf("default exit=%d stderr=%s", code, errOut)
	}
	if hub.lastReq.Policy != nil {
		t.Fatalf("omitted policy flags sent policy=%+v, want nil", *hub.lastReq.Policy)
	}

	if code, _, errOut := runScanGate(t, "", append(base, "--fail-on-kev=false", "--fail-on-unknown=false")...); code != 0 {
		t.Fatalf("explicit false exit=%d stderr=%s", code, errOut)
	}
	pol := hub.lastReq.Policy
	if pol == nil || pol.FailOn != nil || pol.FailOnKEV == nil || *pol.FailOnKEV || pol.FailOnUnknown == nil || *pol.FailOnUnknown {
		t.Fatalf("explicit false policy = %+v", pol)
	}

	if code, _, errOut := runScanGate(t, "", append(base, "--fail-on", " Medium ", "--fail-on-kev")...); code != 0 {
		t.Fatalf("explicit flags exit=%d stderr=%s", code, errOut)
	}
	pol = hub.lastReq.Policy
	if pol == nil || pol.FailOn == nil || *pol.FailOn != models.SeverityMedium || pol.FailOnKEV == nil || !*pol.FailOnKEV || pol.FailOnUnknown != nil {
		t.Fatalf("explicit true policy = %+v", pol)
	}

	if code, _, _ := runScanGate(t, "", append(base, "--fail-on", "bogus")...); code != 2 {
		t.Fatalf("invalid fail-on exit=%d, want 2", code)
	}
}

func TestCmdScanGatePrintsAppliedExceptions(t *testing.T) {
	t.Parallel()
	hub := newScanGateFakeHub(t)
	reportPath := writeScanFile(t, scanGateSARIF)
	expires := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	hub.response = externalscan.EvaluateResponse{
		SchemaVersion: 1, Decision: externalscan.DecisionPass, Complete: true,
		ExceptionsApplied: []externalscan.AppliedException{{
			ExceptionID: "EX-1", FindingID: "fnd_1", RuleID: "CVE-2025-0001", PackageName: "openssl",
			Ecosystem: "rpm", Reason: "risk accepted", ExpiresAt: expires,
		}},
	}
	code, out, errOut := runScanGate(t, "", "--url", hub.server.URL, "--key", "k", "--input", reportPath)
	if code != 0 {
		t.Fatalf("exception scan exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"Exceptions applied: 1", "exception=EX-1", "finding=fnd_1", "package=openssl", "risk accepted", expires.Format(time.RFC3339)} {
		if !strings.Contains(out, want) {
			t.Fatalf("scan-gate output missing %q:\n%s", want, out)
		}
	}
}
