package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type cbomCLIRequest struct {
	Path   string
	Query  url.Values
	Accept string
	Auth   string
}

func newCBOMCLIServer(t *testing.T, body []byte, status int) (*httptest.Server, *[]cbomCLIRequest) {
	t.Helper()
	requests := make([]cbomCLIRequest, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, cbomCLIRequest{
			Path:   r.URL.Path,
			Query:  r.URL.Query(),
			Accept: r.Header.Get("Accept"),
			Auth:   r.Header.Get("Authorization"),
		})
		w.Header().Set("Content-Type", compliance.CBOMMediaType)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

func TestCmdCryptoCBOMStdoutAndFilters(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	srv, requests := newCBOMCLIServer(t, body, http.StatusOK)
	h := newCLI(t)

	code, out, errOut := h.run("crypto", "cbom", "--url", srv.URL, "--key", "test-key",
		"--host", "prod-api-1", "--tag", "env=prod", "--tag", "role=api")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if out != string(body) {
		t.Fatalf("stdout = %q, want raw CBOM %q", out, string(body))
	}
	if len(*requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(*requests))
	}
	req := (*requests)[0]
	if req.Path != "/api/v1/crypto/cbom" {
		t.Fatalf("path = %q", req.Path)
	}
	if req.Accept != compliance.CBOMMediaType {
		t.Fatalf("Accept = %q, want %q", req.Accept, compliance.CBOMMediaType)
	}
	if req.Auth != "Bearer test-key" {
		t.Fatalf("Authorization = %q", req.Auth)
	}
	if got := req.Query.Get("host"); got != "prod-api-1" {
		t.Fatalf("host query = %q", got)
	}
	if got := req.Query["tag"]; len(got) != 2 || got[0] != "env=prod" || got[1] != "role=api" {
		t.Fatalf("tag query = %v", got)
	}
}

func TestCmdCryptoCBOMOutputFile(t *testing.T) {
	body := []byte("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}\n")
	srv, requests := newCBOMCLIServer(t, body, http.StatusOK)
	h := newCLI(t)
	outPath := filepath.Join(t.TempDir(), "cbom.json")

	code, out, errOut := h.run("crypto", "cbom", "--url", srv.URL, "--key", "test-key",
		"--tag", "env=prod", "--output", outPath)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if out != "" {
		t.Fatalf("stdout = %q, want empty when writing file", out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if string(data) != string(body) {
		t.Fatalf("file content = %q, want %q", string(data), string(body))
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("output mode = %o, want 644", info.Mode().Perm())
	}
	if len(*requests) != 1 || len((*requests)[0].Query["tag"]) != 1 || (*requests)[0].Query["tag"][0] != "env=prod" {
		t.Fatalf("requests = %+v", *requests)
	}
}

func TestCmdCryptoCBOMErrors(t *testing.T) {
	srv, _ := newCBOMCLIServer(t, []byte(`{"error":"forbidden"}`), http.StatusForbidden)
	h := newCLI(t)
	code, _, errOut := h.run("crypto", "cbom", "--url", srv.URL, "--key", "test-key")
	if code != 1 {
		t.Fatalf("HTTP error exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut, "crypto cbom") || !strings.Contains(errOut, "403") {
		t.Fatalf("unexpected stderr: %s", errOut)
	}

	for _, tc := range [][]string{
		{"crypto", "cbom", "extra"},
		{"crypto", "cbom", "--tag", "bad key=x"},
		{"crypto", "cbom", "--unknown"},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestCmdCryptoBackwardCompatible(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"crypto"}, base...)...)
	if code != 0 {
		t.Fatalf("crypto exit code = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"PQC readiness:", "KEX ready:", "TLS endpoints:", "66.7% (2/3 hosts)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("crypto output missing %q:\n%s", want, out)
		}
	}
	reqs := hub.requestsFor("/api/v1/crypto")
	if len(reqs) != 1 {
		t.Fatalf("crypto requests = %d, want 1", len(reqs))
	}
	if len(hub.requestsFor("/api/v1/crypto/cbom")) != 0 {
		t.Fatal("plain crypto command requested CBOM endpoint")
	}

	code, out, errOut = h.run(append([]string{"crypto", "--host", "prod-api-1", "--tag", "env=prod", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("crypto json exit code = %d, stderr: %s", code, errOut)
	}
	if !json.Valid([]byte(strings.TrimSpace(out))) {
		t.Fatalf("crypto --json output invalid: %s", out)
	}
	reqs = hub.requestsFor("/api/v1/crypto")
	if len(reqs) != 2 {
		t.Fatalf("crypto requests = %d, want 2", len(reqs))
	}
	query, err := url.ParseQuery(reqs[1].RawQuery)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if query.Get("host") != "prod-api-1" || len(query["tag"]) != 1 || query["tag"][0] != "env=prod" {
		t.Fatalf("crypto query = %v", query)
	}
}

func TestCryptoGraphCLI(t *testing.T) {
	yes, no := true, false
	rate := 66.7
	graph := compliance.CryptoAssetGraph{
		GeneratedAt:    time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		TotalHosts:     2,
		ObservedHosts:  2,
		KEXReady:       models.PQCMetric{Ready: 1, Assessed: 2, Pct: &rate},
		SignatureReady: models.PQCMetric{Ready: 1, Assessed: 2, Pct: &rate},
		LibraryReady:   models.PQCMetric{Ready: 1, Assessed: 2, Pct: &rate},
		ProtocolReady:  models.PQCMetric{Ready: 1, Assessed: 2, Pct: &rate},
		NodeCounts:     map[string]int{"host": 2, "tls_cert": 1},
		Nodes: []compliance.CryptoGraphNode{
			{ID: "host:hst-1", Kind: "host", Label: "api-1", HostID: "hst-1", PQCReady: &yes},
		},
		Edges: []compliance.CryptoGraphEdge{
			{From: "host:hst-1", To: "ssh:hst-1", Relation: "configures_ssh"},
		},
		Hosts: []compliance.HostCryptoReadiness{
			{
				HostID:           "hst-1",
				Hostname:         "api-1",
				FIPSEnabled:      true,
				CryptoPolicy:     "DEFAULT",
				KEXReady:         &yes,
				SignatureReady:   &no,
				LibraryReady:     &yes,
				ProtocolReady:    &yes,
				LoadedLibCount:   3,
				TrustAnchorCount: 5,
			},
		},
	}
	var gotPath string
	var gotTags []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotTags = r.URL.Query()["tag"]
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/crypto/graph" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(graph)
	}))
	defer srv.Close()

	h := newCLI(t)
	code, out, errOut := h.run("crypto", "graph", "--tag", "env=prod", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if gotPath != "/api/v1/crypto/graph" || len(gotTags) != 1 || gotTags[0] != "env=prod" {
		t.Fatalf("request path=%q tags=%v", gotPath, gotTags)
	}
	for _, want := range []string{
		"KEX ready:", "Signatures:", "Libraries:", "Protocol:", "Nodes:", "Edges:",
		"HOST", "KEX", "SIGNATURES", "LIBRARIES", "PROTOCOL", "api-1", "DEFAULT",
	} {
		requireContains(t, out, want)
	}

	code, out, errOut = h.run("crypto", "graph", "--json", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("json exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var decoded compliance.CryptoAssetGraph
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode graph JSON: %v", err)
	}
	if decoded.TotalHosts != 2 || len(decoded.Hosts) != 1 || decoded.Hosts[0].Hostname != "api-1" ||
		decoded.NodeCounts["host"] != 2 || len(decoded.Edges) != 1 {
		t.Fatalf("decoded graph = %+v", decoded)
	}

	for _, tc := range [][]string{
		{"crypto", "graph", "extra", "--url", srv.URL, "--key", "test-key"},
		{"crypto", "graph", "--tag", "bad key=x", "--url", srv.URL, "--key", "test-key"},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
}

func TestCryptoPlanCLI(t *testing.T) {
	yes, no := true, false
	plan := compliance.CryptoMigrationPlan{
		Policy: compliance.CryptoPolicyInfo{
			ID:          compliance.CryptoPolicyCNSA20,
			Name:        "NSA CNSA 2.0",
			Version:     "2.0",
			Timeline:    "2025-2033 phased NSS transition",
			Description: "CNSA 2.0 migration guidance.",
		},
		GeneratedAt:    time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
		TotalHosts:     2,
		CompliantHosts: 1,
		NonCompliant:   1,
		UnknownHosts:   0,
		CriticalCount:  1,
		HighCount:      2,
		MediumCount:    0,
		LowCount:       0,
		Hosts: []compliance.HostMigrationPlanItem{
			{
				Rank:             1,
				HostID:           "hst-1",
				Hostname:         "api-1",
				UrgencyScore:     88,
				Urgency:          "critical",
				ExposureState:    compliance.ExposureConfirmedPublic,
				PolicyCompliant:  &no,
				Gaps:             []compliance.CryptoPolicyGap{{Dimension: "kex", Severity: "critical", Code: "cnsa2_tls_kex_classical"}},
				RemediationSteps: []string{"Rotate TLS certificate to pure ML-KEM-1024"},
			},
			{
				Rank:            2,
				HostID:          "hst-2",
				Hostname:        "db-1",
				UrgencyScore:    0,
				Urgency:         "compliant",
				ExposureState:   compliance.ExposureInternal,
				PolicyCompliant: &yes,
			},
		},
	}
	var gotPath, gotPolicy string
	var gotTags []string
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotPath = r.URL.Path
		gotPolicy = r.URL.Query().Get("policy")
		gotTags = r.URL.Query()["tag"]
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/crypto/plan" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(plan)
	}))
	defer srv.Close()

	h := newCLI(t)
	code, out, errOut := h.run("crypto", "plan", "--tag", "env=prod", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	if gotPath != "/api/v1/crypto/plan" || gotPolicy != compliance.CryptoPolicyCNSA20 ||
		len(gotTags) != 1 || gotTags[0] != "env=prod" {
		t.Fatalf("request path=%q policy=%q tags=%v", gotPath, gotPolicy, gotTags)
	}
	for _, want := range []string{
		"Policy:", "NSA CNSA 2.0", "Timeline:", "Fleet:", "Gaps:", "RANK", "HOST", "URGENCY", "SCORE",
		"EXPOSURE", "COMPLIANT", "GAPS", "TOP REMEDIATION", "api-1", "critical", "88", "confirmed_public",
		"Rotate TLS certificate", "db-1", "compliant", "yes",
	} {
		requireContains(t, out, want)
	}

	code, out, errOut = h.run("crypto", "plan", "--policy", "eu_dora", "--json", "--url", srv.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("json exit code = %d, stderr: %s", code, errOut)
	}
	if gotPolicy != compliance.CryptoPolicyEUDORA {
		t.Fatalf("policy query = %q, want %q", gotPolicy, compliance.CryptoPolicyEUDORA)
	}
	requireValidJSON(t, out)
	var decoded compliance.CryptoMigrationPlan
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode plan JSON: %v", err)
	}
	if decoded.TotalHosts != 2 || len(decoded.Hosts) != 2 || decoded.Hosts[0].UrgencyScore != 88 {
		t.Fatalf("decoded plan = %+v", decoded)
	}

	before := requests
	for _, tc := range [][]string{
		{"crypto", "plan", "--policy", "bogus", "--url", srv.URL, "--key", "test-key"},
		{"crypto", "plan", "extra", "--url", srv.URL, "--key", "test-key"},
		{"crypto", "plan", "--tag", "bad key=x", "--url", srv.URL, "--key", "test-key"},
	} {
		code, _, _ = h.run(tc...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2", tc, code)
		}
	}
	if requests != before {
		t.Fatalf("invalid invocations made %d HTTP requests", requests-before)
	}
}

func TestCryptoLegacyDispatchUnchanged(t *testing.T) {
	hub := newTestHub(t)
	h := newCLI(t)
	base := []string{"--url", hub.url(), "--key", "test-key"}

	code, out, errOut := h.run(append([]string{"crypto", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("crypto posture exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	if len(hub.requestsFor("/api/v1/crypto")) != 1 {
		t.Fatal("plain crypto command did not hit /api/v1/crypto")
	}
	if len(hub.requestsFor("/api/v1/crypto/graph")) != 0 || len(hub.requestsFor("/api/v1/crypto/plan")) != 0 {
		t.Fatal("plain crypto command unexpectedly hit graph or plan endpoints")
	}

	cbomBody := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	cbomSrv, cbomReqs := newCBOMCLIServer(t, cbomBody, http.StatusOK)
	code, out, errOut = h.run("crypto", "cbom", "--url", cbomSrv.URL, "--key", "test-key", "--tag", "env=prod")
	if code != 0 {
		t.Fatalf("crypto cbom exit code = %d, stderr: %s", code, errOut)
	}
	if out != string(cbomBody) {
		t.Fatalf("cbom output = %q, want %q", out, string(cbomBody))
	}
	if len(*cbomReqs) != 1 || (*cbomReqs)[0].Path != "/api/v1/crypto/cbom" {
		t.Fatalf("cbom requests = %+v", *cbomReqs)
	}
}
