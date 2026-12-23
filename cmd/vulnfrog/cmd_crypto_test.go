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

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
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
