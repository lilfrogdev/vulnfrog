package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type entRecordedRequest struct {
	Method    string
	Path      string
	RawQuery  string
	Auth      string
	Workspace string
	Body      []byte
}

type entRecorder struct {
	mu   sync.Mutex
	reqs []entRecordedRequest
}

func (r *entRecorder) record(req *http.Request) []byte {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.reqs = append(r.reqs, entRecordedRequest{
		Method:    req.Method,
		Path:      req.URL.Path,
		RawQuery:  req.URL.RawQuery,
		Auth:      req.Header.Get("Authorization"),
		Workspace: req.Header.Get("X-Workspace-ID"),
		Body:      body,
	})
	r.mu.Unlock()
	return body
}

func (r *entRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func (r *entRecorder) last(t *testing.T) entRecordedRequest {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		t.Fatal("no HTTP request recorded")
	}
	return r.reqs[len(r.reqs)-1]
}

func entWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func entRun(t *testing.T, h *cliHarness, args ...string) (string, string) {
	t.Helper()
	code, out, errOut := h.run(args...)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, errOut)
	}
	return out, errOut
}

func entTestCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "idp.example"},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func entTestMetadataXML(certDER []byte) string {
	certB64 := base64.StdEncoding.EncodeToString(certDER)
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/entity"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>`, certB64)
}

func TestCmdEnterpriseUsage(t *testing.T) {
	h := newCLI(t)
	code, out, errOut := h.run("help")
	if code != 0 {
		t.Fatalf("help exit code = %d, stderr: %s", code, errOut)
	}
	for _, want := range []string{"export", "tickets", "saml", "scim", "risk", "Enterprise workflow"} {
		requireContains(t, out, want)
	}
}

func TestCmdEnterpriseArgumentValidation(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer srv.Close()

	tmp := t.TempDir()
	validDocPath := filepath.Join(tmp, "doc.json")
	if err := os.WriteFile(validDocPath, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[]}`), 0o600); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	certPath := filepath.Join(tmp, "idp.pem")
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	metaPath := filepath.Join(tmp, "idp-meta.xml")
	if err := os.WriteFile(metaPath, []byte(entTestMetadataXML(entTestCertDER(t))), 0o600); err != nil {
		t.Fatalf("write metadata: %v", err)
	}
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	usageCases := [][]string{
		{"export"},
		{"export", "bogus"},
		{"export", "ocsf", "--types", "bogus"},
		{"export", "ocsf", "--format", "xml"},
		{"export", "ocsf", "extra"},
		{"export", "sinks"},
		{"export", "sinks", "bogus"},
		{"export", "sinks", "list", "extra"},
		{"export", "sinks", "add"},
		{"export", "sinks", "add", "--name", "n", "--kind", "bogus"},
		{"export", "sinks", "add", "--name", "n", "--kind", "datadog", "--min-severity", "bogus"},
		{"export", "sinks", "add", "--name", "n", "--kind", "datadog", "--types", "bogus"},
		{"export", "sinks", "add", "--name", "n", "--kind", "datadog", "--config", "bad"},
		{"export", "sinks", "add", "--name", "n", "--kind", "datadog", "extra"},
		{"export", "sinks", "delete"},
		{"export", "sinks", "delete", "a", "b"},
		{"export", "dispatch", "--types", "bogus"},
		{"export", "dispatch", "extra"},
		{"tickets"},
		{"tickets", "bogus"},
		{"tickets", "integrations"},
		{"tickets", "integrations", "bogus"},
		{"tickets", "integrations", "list", "extra"},
		{"tickets", "integrations", "add"},
		{"tickets", "integrations", "add", "--name", "n", "--provider", "bogus"},
		{"tickets", "integrations", "add", "--name", "n", "--provider", "jira", "--config", "bad"},
		{"tickets", "integrations", "add", "--name", "n", "--provider", "jira", "extra"},
		{"tickets", "integrations", "delete"},
		{"tickets", "integrations", "delete", "a", "b"},
		{"tickets", "list", "extra"},
		{"tickets", "sync"},
		{"tickets", "sync", "--integration-id", "i", "--entity-type", "bogus", "--entity-id", "e"},
		{"tickets", "sync", "--integration-id", "i", "--entity-type", "case", "--entity-id", "e", "extra"},
		{"tickets", "pull"},
		{"tickets", "pull", "a", "b"},
		{"tickets", "sync-proof"},
		{"tickets", "sync-proof", "a", "b"},
		{"saml"},
		{"saml", "bogus"},
		{"saml", "list", "extra"},
		{"saml", "add"},
		{"saml", "add", "--name", "p"},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-entity-id", "idp", "--idp-sso-url", "https://idp.example/sso", "--idp-cert", certPath, "--binding", "artifact"},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-entity-id", "idp", "--idp-sso-url", "https://idp.example/sso", "--idp-cert", certPath, "--default-role", "owner"},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-metadata", metaPath, "--idp-entity-id", "idp"},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "extra"},
		{"saml", "delete"},
		{"saml", "delete", "a", "b"},
		{"saml", "metadata"},
		{"saml", "metadata", "a", "b"},
		{"scim"},
		{"scim", "bogus"},
		{"scim", "tokens"},
		{"scim", "tokens", "bogus"},
		{"scim", "tokens", "list", "extra"},
		{"scim", "tokens", "create"},
		{"scim", "tokens", "create", "--name", "ci", "--expires-days", "-1"},
		{"scim", "tokens", "create", "--name", "ci", "extra"},
		{"scim", "tokens", "revoke"},
		{"scim", "tokens", "revoke", "a", "b"},
		{"scim", "mappings"},
		{"scim", "mappings", "bogus"},
		{"scim", "mappings", "list", "extra"},
		{"scim", "mappings", "set"},
		{"scim", "mappings", "set", "grp_1"},
		{"scim", "mappings", "set", "grp_1", "--role", "owner"},
		{"scim", "mappings", "set", "grp_1", "--role", "viewer", "extra"},
		{"risk"},
		{"risk", "bogus"},
		{"risk", "list", "extra"},
		{"risk", "accept"},
		{"risk", "accept", "--target-type", "bogus", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification", "not present", "--expires-at", future, "--vex-status", "not_affected"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", "bogus"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future, "--vex-status", "fixed"},
		{"risk", "accept", "--target-type", "finding", "--target", "x", "--owner", "o", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future, "extra"},
		{"risk", "revoke"},
		{"risk", "revoke", "ra_1"},
		{"risk", "revoke", "ra_1", "--reason", "   "},
		{"risk", "revoke", "a", "b"},
		{"risk", "vex"},
		{"risk", "vex", "bogus"},
		{"risk", "vex", "export", "extra"},
		{"risk", "vex", "import"},
		{"risk", "vex", "import", "--file", validDocPath, "--owner", "o", "--expires-at", "bogus"},
		{"risk", "vex", "import", "--file", validDocPath, "--owner", "o", "--expires-at", future, "extra"},
	}
	h := newCLI(t)
	for _, tc := range usageCases {
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("invalid invocations made %d HTTP requests", got)
	}

	badJSONPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	nonObjectPath := filepath.Join(tmp, "array.json")
	if err := os.WriteFile(nonObjectPath, []byte(`[1,2,3]`), 0o600); err != nil {
		t.Fatalf("write array json: %v", err)
	}
	badMetaPath := filepath.Join(tmp, "bad-meta.xml")
	if err := os.WriteFile(badMetaPath, []byte("<not-metadata/>"), 0o600); err != nil {
		t.Fatalf("write bad metadata: %v", err)
	}
	emptyCertPath := filepath.Join(tmp, "empty.pem")
	if err := os.WriteFile(emptyCertPath, nil, 0o600); err != nil {
		t.Fatalf("write empty cert: %v", err)
	}
	errorCases := [][]string{
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-entity-id", "idp", "--idp-sso-url", "https://idp.example/sso", "--idp-cert", filepath.Join(tmp, "missing.pem")},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-entity-id", "idp", "--idp-sso-url", "https://idp.example/sso", "--idp-cert", emptyCertPath},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-metadata", badMetaPath},
		{"risk", "vex", "import", "--file", filepath.Join(tmp, "missing.json"), "--owner", "o", "--expires-at", future},
		{"risk", "vex", "import", "--file", badJSONPath, "--owner", "o", "--expires-at", future},
		{"risk", "vex", "import", "--file", nonObjectPath, "--owner", "o", "--expires-at", future},
	}
	for _, tc := range errorCases {
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 1 {
			t.Errorf("%v exit code = %d, want 1 (stderr: %s)", tc, code, errOut)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("invalid file invocations made %d HTTP requests", got)
	}
}

func TestCmdEnterpriseExport(t *testing.T) {
	const ocsfJSON = `{"version":"1.3.0","events":[{"class_uid":2002}]}`
	const ndjsonBody = "{\"class_uid\":2002}\n{\"class_uid\":2004}\n"
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	sink := models.SIEMExportSink{
		ID: "snk_1", WorkspaceID: "ws_default", Name: "prod-splunk", Kind: models.SIEMSinkSplunkHEC,
		Enabled: true, MinSeverity: models.SeverityHigh, EventTypes: []string{"finding", "case"},
		Config: map[string]string{"url": "https://splunk.example"}, CreatedAt: now, UpdatedAt: now,
	}
	rec := &entRecorder{}
	var gotSinkBody struct {
		Name        string            `json:"name"`
		Kind        string            `json:"kind"`
		Enabled     bool              `json:"enabled"`
		MinSeverity string            `json:"min_severity"`
		EventTypes  []string          `json:"event_types"`
		Config      map[string]string `json:"config"`
	}
	var gotDispatchBody struct {
		Types  []string `json:"types"`
		SinkID string   `json:"sink_id"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/export/ocsf":
			if r.URL.Query().Get("format") == "ndjson" {
				w.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = io.WriteString(w, ndjsonBody)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, ocsfJSON)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/export/siem/sinks":
			entWriteJSON(w, map[string]any{"sinks": []models.SIEMExportSink{sink}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/export/siem/sinks":
			if err := json.Unmarshal(body, &gotSinkBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := sink
			out.Name = gotSinkBody.Name
			out.Kind = models.SIEMSinkKind(gotSinkBody.Kind)
			out.Enabled = gotSinkBody.Enabled
			out.MinSeverity = models.Severity(gotSinkBody.MinSeverity)
			out.EventTypes = gotSinkBody.EventTypes
			out.Config = gotSinkBody.Config
			entWriteJSON(w, out)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/export/siem/sinks/snk_1":
			entWriteJSON(w, map[string]bool{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/export/siem/dispatch":
			if err := json.Unmarshal(body, &gotDispatchBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			entWriteJSON(w, SIEMDispatchResponse{Enqueued: 2, Events: 4})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"export", "ocsf", "--types", "finding,runtime", "--format", "ndjson"}, base...)...)
	if out != ndjsonBody {
		t.Fatalf("ocsf ndjson output = %q, want %q", out, ndjsonBody)
	}
	req := rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/export/ocsf" || req.Auth != "Bearer test-key" {
		t.Fatalf("ocsf request = %+v", req)
	}
	if req.RawQuery != "format=ndjson&types=finding%2Cruntime" {
		t.Fatalf("ocsf query = %q", req.RawQuery)
	}

	outPath := filepath.Join(t.TempDir(), "ocsf.json")
	out, _ = entRun(t, h, append([]string{"export", "ocsf", "--out", outPath, "--json"}, base...)...)
	requireValidJSON(t, out)
	var confirm struct {
		OK     bool     `json:"ok"`
		Out    string   `json:"out"`
		Bytes  int      `json:"bytes"`
		Format string   `json:"format"`
		Types  []string `json:"types"`
	}
	if err := json.Unmarshal([]byte(out), &confirm); err != nil {
		t.Fatalf("decode ocsf confirmation: %v", err)
	}
	if !confirm.OK || confirm.Out != outPath || confirm.Bytes != len(ocsfJSON) || confirm.Format != "json" || len(confirm.Types) != 0 {
		t.Fatalf("ocsf confirmation = %+v", confirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read ocsf output: %v", err)
	}
	if string(data) != ocsfJSON {
		t.Fatalf("ocsf file = %q, want %q", string(data), ocsfJSON)
	}
	if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ocsf file mode = %v err=%v", info, err)
	}
	req = rec.last(t)
	if req.RawQuery != "format=json" {
		t.Fatalf("default ocsf query = %q", req.RawQuery)
	}

	out, _ = entRun(t, h, append([]string{"export", "sinks", "list"}, base...)...)
	for _, want := range []string{"ID", "NAME", "KIND", "MIN SEV", "snk_1", "prod-splunk", "splunk_hec", "high"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"export", "sinks", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var sinksResp struct {
		Sinks []models.SIEMExportSink `json:"sinks"`
	}
	if err := json.Unmarshal([]byte(out), &sinksResp); err != nil {
		t.Fatalf("decode sinks JSON: %v", err)
	}
	if len(sinksResp.Sinks) != 1 || sinksResp.Sinks[0].ID != "snk_1" {
		t.Fatalf("sinks JSON = %+v", sinksResp.Sinks)
	}

	out, _ = entRun(t, h, append([]string{
		"export", "sinks", "add", "--name", "prod-splunk", "--kind", "splunk_hec",
		"--min-severity", "high", "--types", "finding,case",
		"--config", "url=https://splunk.example/services/collector", "--config", "token=secret123", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var addResp models.SIEMExportSink
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("decode sink add JSON: %v", err)
	}
	if addResp.ID != "snk_1" || addResp.Name != "prod-splunk" {
		t.Fatalf("sink add JSON = %+v", addResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/export/siem/sinks" {
		t.Fatalf("sink add request = %+v", req)
	}
	if !gotSinkBody.Enabled || gotSinkBody.Name != "prod-splunk" || gotSinkBody.Kind != "splunk_hec" || gotSinkBody.MinSeverity != "high" ||
		len(gotSinkBody.EventTypes) != 2 || gotSinkBody.EventTypes[0] != "finding" || gotSinkBody.EventTypes[1] != "case" ||
		gotSinkBody.Config["url"] != "https://splunk.example/services/collector" || gotSinkBody.Config["token"] != "secret123" {
		t.Fatalf("sink add body = %+v", gotSinkBody)
	}

	out, _ = entRun(t, h, append([]string{"export", "sinks", "delete", "snk_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var delResp map[string]any
	if err := json.Unmarshal([]byte(out), &delResp); err != nil {
		t.Fatalf("decode delete JSON: %v", err)
	}
	if delResp["ok"] != true || delResp["deleted"] != "snk_1" {
		t.Fatalf("delete JSON = %v", delResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/export/siem/sinks/snk_1" {
		t.Fatalf("sink delete request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"export", "dispatch", "--types", "finding", "--sink-id", "snk_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var dispatchResp SIEMDispatchResponse
	if err := json.Unmarshal([]byte(out), &dispatchResp); err != nil {
		t.Fatalf("decode dispatch JSON: %v", err)
	}
	if dispatchResp.Enqueued != 2 || dispatchResp.Events != 4 {
		t.Fatalf("dispatch JSON = %+v", dispatchResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/export/siem/dispatch" {
		t.Fatalf("dispatch request = %+v", req)
	}
	if len(gotDispatchBody.Types) != 1 || gotDispatchBody.Types[0] != "finding" || gotDispatchBody.SinkID != "snk_1" {
		t.Fatalf("dispatch body = %+v", gotDispatchBody)
	}

	out, _ = entRun(t, h, append([]string{"export", "dispatch"}, base...)...)
	requireContains(t, out, "enqueued=2")
	requireContains(t, out, "events=4")
	req = rec.last(t)
	var emptyDispatch map[string]any
	if err := json.Unmarshal(req.Body, &emptyDispatch); err != nil {
		t.Fatalf("decode empty dispatch body: %v", err)
	}
	if types, ok := emptyDispatch["types"].([]any); !ok || len(types) != 0 {
		t.Fatalf("empty dispatch types = %#v", emptyDispatch["types"])
	}
	if _, ok := emptyDispatch["sink_id"]; !ok {
		t.Fatalf("empty dispatch missing sink_id: %v", emptyDispatch)
	}
}

func TestCmdEnterpriseTickets(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	integ := models.TicketIntegration{
		ID: "int_1", WorkspaceID: "ws_default", Name: "jira-prod", Provider: models.TicketProviderJira,
		Enabled: true, Config: map[string]string{"url": "https://jira.example"}, CreatedAt: now, UpdatedAt: now,
	}
	link := models.TicketLink{
		ID: "link_1", WorkspaceID: "ws_default", IntegrationID: "int_1", EntityType: "case", EntityID: "case_1",
		Status: "open", SyncState: "synced", ExternalID: "SEC-42", ExternalURL: "https://jira.example/browse/SEC-42",
		OwnerTag: "team-a", CreatedAt: now, UpdatedAt: now,
	}
	rec := &entRecorder{}
	var gotIntegrationBody struct {
		Name     string            `json:"name"`
		Provider string            `json:"provider"`
		Enabled  bool              `json:"enabled"`
		Config   map[string]string `json:"config"`
	}
	var gotSyncBody struct {
		IntegrationID string `json:"integration_id"`
		EntityType    string `json:"entity_type"`
		EntityID      string `json:"entity_id"`
		OwnerTag      string `json:"owner_tag"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tickets/integrations":
			entWriteJSON(w, map[string]any{"integrations": []models.TicketIntegration{integ}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tickets/integrations":
			if err := json.Unmarshal(body, &gotIntegrationBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := integ
			out.Name = gotIntegrationBody.Name
			out.Provider = models.TicketProvider(gotIntegrationBody.Provider)
			out.Enabled = gotIntegrationBody.Enabled
			out.Config = gotIntegrationBody.Config
			entWriteJSON(w, out)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/tickets/integrations/int_1":
			entWriteJSON(w, map[string]bool{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tickets":
			entWriteJSON(w, map[string]any{"tickets": []models.TicketLink{link}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tickets/sync":
			if err := json.Unmarshal(body, &gotSyncBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			outLink := link
			outLink.ID = "link_2"
			outLink.OwnerTag = gotSyncBody.OwnerTag
			entWriteJSON(w, TicketSyncResponse{Ticket: outLink, Created: true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tickets/link_1/pull":
			entWriteJSON(w, link)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/cases/case_1/tickets/sync-proof":
			entWriteJSON(w, TicketSyncProofResponse{Closed: 2, CaseID: "case_1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"tickets", "integrations", "list"}, base...)...)
	for _, want := range []string{"ID", "NAME", "PROVIDER", "int_1", "jira-prod", "jira"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"tickets", "integrations", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var integrationsResp struct {
		Integrations []models.TicketIntegration `json:"integrations"`
	}
	if err := json.Unmarshal([]byte(out), &integrationsResp); err != nil {
		t.Fatalf("decode integrations JSON: %v", err)
	}
	if len(integrationsResp.Integrations) != 1 || integrationsResp.Integrations[0].ID != "int_1" {
		t.Fatalf("integrations JSON = %+v", integrationsResp.Integrations)
	}

	out, _ = entRun(t, h, append([]string{
		"tickets", "integrations", "add", "--name", "jira-prod", "--provider", "jira",
		"--config", "url=https://jira.example", "--config", "project=SEC", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var addIntegrationResp models.TicketIntegration
	if err := json.Unmarshal([]byte(out), &addIntegrationResp); err != nil {
		t.Fatalf("decode integration add JSON: %v", err)
	}
	if addIntegrationResp.ID != "int_1" || addIntegrationResp.Name != "jira-prod" {
		t.Fatalf("integration add JSON = %+v", addIntegrationResp)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/tickets/integrations" {
		t.Fatalf("integration add request = %+v", req)
	}
	if !gotIntegrationBody.Enabled || gotIntegrationBody.Name != "jira-prod" || gotIntegrationBody.Provider != "jira" ||
		gotIntegrationBody.Config["url"] != "https://jira.example" || gotIntegrationBody.Config["project"] != "SEC" {
		t.Fatalf("integration add body = %+v", gotIntegrationBody)
	}

	out, _ = entRun(t, h, append([]string{"tickets", "integrations", "delete", "int_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/tickets/integrations/int_1" {
		t.Fatalf("integration delete request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"tickets", "list", "--integration-id", "int_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var ticketsResp struct {
		Tickets []models.TicketLink `json:"tickets"`
	}
	if err := json.Unmarshal([]byte(out), &ticketsResp); err != nil {
		t.Fatalf("decode tickets JSON: %v", err)
	}
	if len(ticketsResp.Tickets) != 1 || ticketsResp.Tickets[0].ID != "link_1" {
		t.Fatalf("tickets JSON = %+v", ticketsResp.Tickets)
	}
	req = rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/tickets" || req.RawQuery != "integration_id=int_1" {
		t.Fatalf("tickets list request = %+v", req)
	}
	out, _ = entRun(t, h, append([]string{"tickets", "list"}, base...)...)
	for _, want := range []string{"link_1", "int_1", "case", "case_1", "open", "synced", "team-a", "https://jira.example/browse/SEC-42"} {
		requireContains(t, out, want)
	}

	out, _ = entRun(t, h, append([]string{
		"tickets", "sync", "--integration-id", "int_1", "--entity-type", "case", "--entity-id", "case_1",
		"--owner", "team-a", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var syncResp TicketSyncResponse
	if err := json.Unmarshal([]byte(out), &syncResp); err != nil {
		t.Fatalf("decode sync JSON: %v", err)
	}
	if !syncResp.Created || syncResp.Ticket.ID != "link_2" || syncResp.Ticket.OwnerTag != "team-a" {
		t.Fatalf("sync JSON = %+v", syncResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/tickets/sync" {
		t.Fatalf("sync request = %+v", req)
	}
	if gotSyncBody.IntegrationID != "int_1" || gotSyncBody.EntityType != "case" || gotSyncBody.EntityID != "case_1" || gotSyncBody.OwnerTag != "team-a" {
		t.Fatalf("sync body = %+v", gotSyncBody)
	}
	out, _ = entRun(t, h, append([]string{"tickets", "sync", "--integration-id", "int_1", "--entity-type", "finding", "--entity-id", "fp_1"}, base...)...)
	requireContains(t, out, "link_2")
	requireContains(t, out, "created")
	requireContains(t, out, "https://jira.example/browse/SEC-42")
	req = rec.last(t)
	var findingSync map[string]any
	if err := json.Unmarshal(req.Body, &findingSync); err != nil {
		t.Fatalf("decode finding sync body: %v", err)
	}
	if findingSync["entity_type"] != "finding" {
		t.Fatalf("finding sync body = %v", findingSync)
	}
	if _, has := findingSync["owner_tag"]; has {
		t.Fatalf("finding sync body unexpectedly included owner_tag: %v", findingSync)
	}

	out, _ = entRun(t, h, append([]string{"tickets", "pull", "link_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var pulled models.TicketLink
	if err := json.Unmarshal([]byte(out), &pulled); err != nil {
		t.Fatalf("decode pull JSON: %v", err)
	}
	if pulled.ID != "link_1" || pulled.ExternalID != "SEC-42" {
		t.Fatalf("pull JSON = %+v", pulled)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/tickets/link_1/pull" {
		t.Fatalf("pull request = %+v", req)
	}
	out, _ = entRun(t, h, append([]string{"tickets", "pull", "link_1"}, base...)...)
	requireContains(t, out, "Ticket link link_1")
	requireContains(t, out, "SEC-42")

	out, _ = entRun(t, h, append([]string{"tickets", "sync-proof", "case_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	var proofResp TicketSyncProofResponse
	if err := json.Unmarshal([]byte(out), &proofResp); err != nil {
		t.Fatalf("decode sync-proof JSON: %v", err)
	}
	if proofResp.Closed != 2 || proofResp.CaseID != "case_1" {
		t.Fatalf("sync-proof JSON = %+v", proofResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/cases/case_1/tickets/sync-proof" {
		t.Fatalf("sync-proof request = %+v", req)
	}
	out, _ = entRun(t, h, append([]string{"tickets", "sync-proof", "case_1"}, base...)...)
	requireContains(t, out, "Closed 2 ticket(s) for case case_1")
}

func TestCmdEnterpriseSAML(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	provider := models.SAMLProvider{
		ID: "sp_1", WorkspaceID: "ws_default", Name: "corp-idp", Enabled: true,
		SPEntityID: "https://vulnfrog.example/saml/sp", IDPEntityID: "https://idp.example/entity",
		IDPSSOURL: "https://idp.example/sso", IDPSSOBinding: "redirect",
		IDPCertsPEM: "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
		DefaultRole: "viewer", AutoProvision: true, CreatedAt: now, UpdatedAt: now,
	}
	certDER := entTestCertDER(t)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	metadataXML := `<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://vulnfrog.example/saml/sp"/>`
	rec := &entRecorder{}
	var gotCreateBody struct {
		Name          string `json:"name"`
		Enabled       bool   `json:"enabled"`
		SPEntityID    string `json:"sp_entity_id"`
		IDPEntityID   string `json:"idp_entity_id"`
		IDPSSOURL     string `json:"idp_sso_url"`
		IDPSSOBinding string `json:"idp_sso_binding"`
		IDPCertsPEM   string `json:"idp_certs_pem"`
		DefaultRole   string `json:"default_role"`
		AutoProvision bool   `json:"auto_provision"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/saml/providers":
			entWriteJSON(w, map[string]any{"providers": []models.SAMLProvider{provider}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/saml/providers":
			gotCreateBody = struct {
				Name          string `json:"name"`
				Enabled       bool   `json:"enabled"`
				SPEntityID    string `json:"sp_entity_id"`
				IDPEntityID   string `json:"idp_entity_id"`
				IDPSSOURL     string `json:"idp_sso_url"`
				IDPSSOBinding string `json:"idp_sso_binding"`
				IDPCertsPEM   string `json:"idp_certs_pem"`
				DefaultRole   string `json:"default_role"`
				AutoProvision bool   `json:"auto_provision"`
			}{}
			if err := json.Unmarshal(body, &gotCreateBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := provider
			out.Name = gotCreateBody.Name
			out.Enabled = gotCreateBody.Enabled
			out.SPEntityID = gotCreateBody.SPEntityID
			out.IDPEntityID = gotCreateBody.IDPEntityID
			out.IDPSSOURL = gotCreateBody.IDPSSOURL
			out.IDPSSOBinding = gotCreateBody.IDPSSOBinding
			out.IDPCertsPEM = gotCreateBody.IDPCertsPEM
			out.DefaultRole = gotCreateBody.DefaultRole
			out.AutoProvision = gotCreateBody.AutoProvision
			entWriteJSON(w, out)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/saml/providers/sp_1":
			entWriteJSON(w, map[string]bool{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/auth/saml/sp_1/metadata":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, metadataXML)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "idp.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	metaPath := filepath.Join(tmp, "idp-meta.xml")
	if err := os.WriteFile(metaPath, []byte(entTestMetadataXML(certDER)), 0o600); err != nil {
		t.Fatalf("write metadata: %v", err)
	}

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"saml", "list"}, base...)...)
	for _, want := range []string{"ID", "NAME", "SP ENTITY ID", "sp_1", "corp-idp", "https://idp.example/entity", "redirect"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"saml", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var listResp struct {
		Providers []models.SAMLProvider `json:"providers"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode SAML list JSON: %v", err)
	}
	if len(listResp.Providers) != 1 || listResp.Providers[0].ID != "sp_1" {
		t.Fatalf("SAML list JSON = %+v", listResp.Providers)
	}

	out, _ = entRun(t, h, append([]string{
		"saml", "add", "--name", "corp-idp", "--sp-entity-id", "https://vulnfrog.example/saml/sp",
		"--idp-entity-id", "https://idp.example/entity", "--idp-sso-url", "https://idp.example/sso",
		"--idp-cert", certPath, "--default-role", "viewer", "--auto-provision", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var addResp models.SAMLProvider
	if err := json.Unmarshal([]byte(out), &addResp); err != nil {
		t.Fatalf("decode SAML add JSON: %v", err)
	}
	if addResp.ID != "sp_1" || addResp.Name != "corp-idp" {
		t.Fatalf("SAML add JSON = %+v", addResp)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/saml/providers" {
		t.Fatalf("SAML add request = %+v", req)
	}
	if !gotCreateBody.Enabled || gotCreateBody.Name != "corp-idp" || gotCreateBody.SPEntityID != "https://vulnfrog.example/saml/sp" ||
		gotCreateBody.IDPEntityID != "https://idp.example/entity" || gotCreateBody.IDPSSOURL != "https://idp.example/sso" ||
		gotCreateBody.IDPSSOBinding != "redirect" || gotCreateBody.IDPCertsPEM != strings.TrimSpace(certPEM) ||
		gotCreateBody.DefaultRole != "viewer" || !gotCreateBody.AutoProvision {
		t.Fatalf("SAML add body = %+v", gotCreateBody)
	}

	out, _ = entRun(t, h, append([]string{
		"saml", "add", "--name", "meta-idp", "--sp-entity-id", "sp-meta",
		"--idp-metadata", metaPath, "--json",
	}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/saml/providers" {
		t.Fatalf("SAML metadata add request = %+v", req)
	}
	if gotCreateBody.Name != "meta-idp" || gotCreateBody.SPEntityID != "sp-meta" ||
		gotCreateBody.IDPEntityID != "https://idp.example/entity" || gotCreateBody.IDPSSOURL != "https://idp.example/sso" ||
		gotCreateBody.IDPSSOBinding != "post" || !strings.Contains(gotCreateBody.IDPCertsPEM, "BEGIN CERTIFICATE") ||
		gotCreateBody.DefaultRole != "" || gotCreateBody.AutoProvision {
		t.Fatalf("SAML metadata add body = %+v", gotCreateBody)
	}
	var metaAddResp models.SAMLProvider
	if err := json.Unmarshal([]byte(out), &metaAddResp); err != nil {
		t.Fatalf("decode metadata SAML add JSON: %v", err)
	}
	if metaAddResp.ID != "sp_1" {
		t.Fatalf("metadata add JSON = %+v", metaAddResp)
	}

	out, _ = entRun(t, h, append([]string{"saml", "delete", "sp_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/saml/providers/sp_1" {
		t.Fatalf("SAML delete request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"saml", "metadata", "sp_1"}, base...)...)
	if out != metadataXML {
		t.Fatalf("SAML metadata output = %q, want %q", out, metadataXML)
	}
	req = rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/auth/saml/sp_1/metadata" {
		t.Fatalf("SAML metadata request = %+v", req)
	}
	outPath := filepath.Join(tmp, "sp-metadata.xml")
	out, _ = entRun(t, h, append([]string{"saml", "metadata", "sp_1", "--out", outPath, "--json"}, base...)...)
	requireValidJSON(t, out)
	var metaConfirm struct {
		OK    bool   `json:"ok"`
		Out   string `json:"out"`
		Bytes int    `json:"bytes"`
	}
	if err := json.Unmarshal([]byte(out), &metaConfirm); err != nil {
		t.Fatalf("decode metadata confirmation: %v", err)
	}
	if !metaConfirm.OK || metaConfirm.Out != outPath || metaConfirm.Bytes != len(metadataXML) {
		t.Fatalf("metadata confirmation = %+v", metaConfirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read metadata file: %v", err)
	}
	if string(data) != metadataXML {
		t.Fatalf("metadata file = %q, want %q", string(data), metadataXML)
	}
	if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("metadata file mode = %v err=%v", info, err)
	}
}

func TestCmdEnterpriseSCIM(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	expires := now.Add(30 * 24 * time.Hour)
	token := models.SCIMToken{ID: "sct_1", WorkspaceID: "ws_default", Name: "ci", TokenPrefix: "vf_scim_ab", CreatedAt: now}
	group := models.SCIMGroup{
		ID: "scg_1", WorkspaceID: "ws_default", DisplayName: "Engineering", MappedRole: "member",
		MemberIDs: []string{"scu_1", "scu_2"}, CreatedAt: now, UpdatedAt: now,
	}
	rec := &entRecorder{}
	var gotTokenBody map[string]any
	var gotMappingBody struct {
		MappedRole string `json:"mapped_role"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scim/tokens":
			entWriteJSON(w, map[string]any{"tokens": []models.SCIMToken{token}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/scim/tokens":
			gotTokenBody = nil
			if err := json.Unmarshal(body, &gotTokenBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := token
			out.ExpiresAt = &expires
			entWriteJSON(w, SCIMTokenCreateResponse{Token: out, RawToken: "vf_scim_ab_live_secret"})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/scim/tokens/sct_1":
			entWriteJSON(w, map[string]bool{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/scim/group-mappings":
			entWriteJSON(w, map[string]any{"groups": []models.SCIMGroup{group}})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/scim/group-mappings/scg_1":
			if err := json.Unmarshal(body, &gotMappingBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := group
			out.MappedRole = gotMappingBody.MappedRole
			entWriteJSON(w, out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"scim", "tokens", "list"}, base...)...)
	for _, want := range []string{"ID", "NAME", "PREFIX", "sct_1", "ci", "vf_scim_ab"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"scim", "tokens", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var tokensResp struct {
		Tokens []models.SCIMToken `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(out), &tokensResp); err != nil {
		t.Fatalf("decode SCIM tokens JSON: %v", err)
	}
	if len(tokensResp.Tokens) != 1 || tokensResp.Tokens[0].ID != "sct_1" {
		t.Fatalf("SCIM tokens JSON = %+v", tokensResp.Tokens)
	}

	out, _ = entRun(t, h, append([]string{"scim", "tokens", "create", "--name", "ci", "--expires-days", "30", "--json"}, base...)...)
	requireValidJSON(t, out)
	var createResp SCIMTokenCreateResponse
	if err := json.Unmarshal([]byte(out), &createResp); err != nil {
		t.Fatalf("decode SCIM token create JSON: %v", err)
	}
	if createResp.RawToken != "vf_scim_ab_live_secret" || createResp.Token.ID != "sct_1" {
		t.Fatalf("SCIM token create JSON = %+v", createResp)
	}
	if gotTokenBody["name"] != "ci" || gotTokenBody["expires_days"] != float64(30) {
		t.Fatalf("SCIM token create body = %v", gotTokenBody)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/scim/tokens" {
		t.Fatalf("SCIM token create request = %+v", req)
	}
	out, _ = entRun(t, h, append([]string{"scim", "tokens", "create", "--name", "ci"}, base...)...)
	requireContains(t, out, "vf_scim_ab_live_secret")
	requireContains(t, out, "sct_1")
	req = rec.last(t)
	gotTokenBody = nil
	if err := json.Unmarshal(req.Body, &gotTokenBody); err != nil {
		t.Fatalf("decode SCIM token body: %v", err)
	}
	if _, has := gotTokenBody["expires_days"]; has {
		t.Fatalf("SCIM token body unexpectedly included expires_days: %v", gotTokenBody)
	}

	out, _ = entRun(t, h, append([]string{"scim", "tokens", "revoke", "sct_1", "--json"}, base...)...)
	requireValidJSON(t, out)
	req = rec.last(t)
	if req.Method != http.MethodDelete || req.Path != "/api/v1/scim/tokens/sct_1" {
		t.Fatalf("SCIM token revoke request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"scim", "mappings", "list"}, base...)...)
	for _, want := range []string{"ID", "DISPLAY NAME", "MAPPED ROLE", "scg_1", "Engineering", "member", "scu_1"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"scim", "mappings", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var groupsResp struct {
		Groups []models.SCIMGroup `json:"groups"`
	}
	if err := json.Unmarshal([]byte(out), &groupsResp); err != nil {
		t.Fatalf("decode SCIM groups JSON: %v", err)
	}
	if len(groupsResp.Groups) != 1 || groupsResp.Groups[0].ID != "scg_1" {
		t.Fatalf("SCIM groups JSON = %+v", groupsResp.Groups)
	}

	out, _ = entRun(t, h, append([]string{"scim", "mappings", "set", "scg_1", "--role", "admin", "--json"}, base...)...)
	requireValidJSON(t, out)
	var setResp models.SCIMGroup
	if err := json.Unmarshal([]byte(out), &setResp); err != nil {
		t.Fatalf("decode SCIM mapping set JSON: %v", err)
	}
	if setResp.ID != "scg_1" || setResp.MappedRole != "admin" {
		t.Fatalf("SCIM mapping set JSON = %+v", setResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPut || req.Path != "/api/v1/scim/group-mappings/scg_1" {
		t.Fatalf("SCIM mapping set request = %+v", req)
	}
	if gotMappingBody.MappedRole != "admin" {
		t.Fatalf("SCIM mapping body = %+v", gotMappingBody)
	}
	_, _ = entRun(t, h, append([]string{"scim", "mappings", "set", "scg_1", "--role", ""}, base...)...)
	req = rec.last(t)
	gotMappingBody = struct {
		MappedRole string `json:"mapped_role"`
	}{}
	if err := json.Unmarshal(req.Body, &gotMappingBody); err != nil {
		t.Fatalf("decode empty mapping body: %v", err)
	}
	if gotMappingBody.MappedRole != "" {
		t.Fatalf("empty mapped role body = %+v", gotMappingBody)
	}
	var rawMapping map[string]any
	if err := json.Unmarshal(req.Body, &rawMapping); err != nil {
		t.Fatalf("decode raw mapping body: %v", err)
	}
	if v, ok := rawMapping["mapped_role"]; !ok || v != "" {
		t.Fatalf("raw empty mapped role body = %v", rawMapping)
	}
}

func TestCmdEnterpriseRisk(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	expires := now.Add(72 * time.Hour)
	ra := models.RiskAcceptance{
		ID: "ra_1", WorkspaceID: "ws_default", TargetType: models.RiskAcceptanceTargetCVE, TargetValue: "CVE-2024-1234",
		HostID: "hst_1", Owner: "sec-team", ApproverID: "usr_1", JustificationCode: "accepted_business_risk",
		Justification: "accepted risk for test", VEXStatus: "affected", ImpactStatement: "mitigated by waf",
		Status: models.RiskAcceptanceStatusActive, ExpiresAt: expires, CreatedAt: now, UpdatedAt: now,
	}
	openVEX := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://vulnfrog.example/vex/1","author":"sec-team","timestamp":"2026-12-27T12:00:00Z","version":1,"statements":[]}`
	rec := &entRecorder{}
	var gotAcceptBody map[string]any
	var gotRevokeBody map[string]any
	var gotImportBody struct {
		Owner     string          `json:"owner"`
		ExpiresAt string          `json:"expires_at"`
		Document  json.RawMessage `json:"document"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/risk-acceptances":
			entWriteJSON(w, map[string]any{"risk_acceptances": []models.RiskAcceptance{ra}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/risk-acceptances":
			gotAcceptBody = nil
			if err := json.Unmarshal(body, &gotAcceptBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := ra
			out.TargetType = models.RiskAcceptanceTargetType(fmt.Sprint(gotAcceptBody["target_type"]))
			out.TargetValue = fmt.Sprint(gotAcceptBody["target_value"])
			out.Owner = fmt.Sprint(gotAcceptBody["owner"])
			out.JustificationCode = fmt.Sprint(gotAcceptBody["justification_code"])
			out.Justification = fmt.Sprint(gotAcceptBody["justification"])
			out.VEXStatus = fmt.Sprint(gotAcceptBody["vex_status"])
			if v, ok := gotAcceptBody["host_id"]; ok {
				out.HostID = fmt.Sprint(v)
			} else {
				out.HostID = ""
			}
			if v, ok := gotAcceptBody["impact_statement"]; ok {
				out.ImpactStatement = fmt.Sprint(v)
			} else {
				out.ImpactStatement = ""
			}
			entWriteJSON(w, out)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/risk-acceptances/ra_1/revoke":
			gotRevokeBody = nil
			if err := json.Unmarshal(body, &gotRevokeBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			out := ra
			out.Status = models.RiskAcceptanceStatusRevoked
			out.RevokeReason = fmt.Sprint(gotRevokeBody["reason"])
			revokedAt := now
			out.RevokedAt = &revokedAt
			entWriteJSON(w, out)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vex/openvex.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, openVEX)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/vex/import":
			if err := json.Unmarshal(body, &gotImportBody); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			entWriteJSON(w, OpenVEXImportResponse{Imported: 1, RiskAcceptances: []models.RiskAcceptance{ra}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	expiresStr := future.Format(time.RFC3339)
	docPath := filepath.Join(t.TempDir(), "openvex.json")
	if err := os.WriteFile(docPath, []byte(openVEX), 0o600); err != nil {
		t.Fatalf("write openvex doc: %v", err)
	}

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	out, _ := entRun(t, h, append([]string{"risk", "list"}, base...)...)
	for _, want := range []string{"ID", "TARGET TYPE", "TARGET", "ra_1", "cve", "CVE-2024-1234", "sec-team", "active", "affected"} {
		requireContains(t, out, want)
	}
	out, _ = entRun(t, h, append([]string{"risk", "list", "--json"}, base...)...)
	requireValidJSON(t, out)
	var listResp struct {
		RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
	}
	if err := json.Unmarshal([]byte(out), &listResp); err != nil {
		t.Fatalf("decode risk list JSON: %v", err)
	}
	if len(listResp.RiskAcceptances) != 1 || listResp.RiskAcceptances[0].ID != "ra_1" {
		t.Fatalf("risk list JSON = %+v", listResp.RiskAcceptances)
	}

	out, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "sec-team",
		"--justification-code", "accepted_business_risk", "--justification", "accepted risk for test",
		"--expires-at", expiresStr, "--host-id", "hst_1", "--vex-status", "affected", "--impact", "mitigated by waf", "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var acceptResp models.RiskAcceptance
	if err := json.Unmarshal([]byte(out), &acceptResp); err != nil {
		t.Fatalf("decode risk accept JSON: %v", err)
	}
	if acceptResp.ID != "ra_1" || acceptResp.TargetValue != "CVE-2024-1234" {
		t.Fatalf("risk accept JSON = %+v", acceptResp)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/risk-acceptances" {
		t.Fatalf("risk accept request = %+v", req)
	}
	if gotAcceptBody["target_type"] != "cve" || gotAcceptBody["target_value"] != "CVE-2024-1234" ||
		gotAcceptBody["owner"] != "sec-team" || gotAcceptBody["justification_code"] != "accepted_business_risk" ||
		gotAcceptBody["justification"] != "accepted risk for test" || gotAcceptBody["expires_at"] != expiresStr ||
		gotAcceptBody["host_id"] != "hst_1" || gotAcceptBody["vex_status"] != "affected" ||
		gotAcceptBody["impact_statement"] != "mitigated by waf" {
		t.Fatalf("risk accept body = %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "finding", "--target", "fp_1", "--owner", "team",
		"--justification-code", "component_not_present", "--justification", "not present", "--expires-at", expiresStr,
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode minimal risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "not_affected" {
		t.Fatalf("default vex_status = %v", gotAcceptBody["vex_status"])
	}
	if _, has := gotAcceptBody["host_id"]; has {
		t.Fatalf("minimal risk accept unexpectedly included host_id: %v", gotAcceptBody)
	}
	if _, has := gotAcceptBody["impact_statement"]; has {
		t.Fatalf("minimal risk accept unexpectedly included impact_statement: %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "team",
		"--justification", "not reachable from untrusted networks", "--impact", "not reachable from untrusted networks",
		"--expires-at", expiresStr, "--vex-status", "not_affected", "--json",
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode impact-only risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "not_affected" || gotAcceptBody["justification_code"] != "" ||
		gotAcceptBody["impact_statement"] != "not reachable from untrusted networks" {
		t.Fatalf("impact-only risk accept body = %v", gotAcceptBody)
	}
	_, _ = entRun(t, h, append([]string{
		"risk", "accept", "--target-type", "cve", "--target", "CVE-2024-1234", "--owner", "team",
		"--justification", "investigating reachability of vulnerable code",
		"--expires-at", expiresStr, "--vex-status", "under_investigation", "--json",
	}, base...)...)
	req = rec.last(t)
	gotAcceptBody = nil
	if err := json.Unmarshal(req.Body, &gotAcceptBody); err != nil {
		t.Fatalf("decode under_investigation risk accept body: %v", err)
	}
	if gotAcceptBody["vex_status"] != "under_investigation" || gotAcceptBody["justification_code"] != "" {
		t.Fatalf("under_investigation risk accept body = %v", gotAcceptBody)
	}

	out, _ = entRun(t, h, append([]string{"risk", "revoke", "ra_1", "--reason", "upgraded", "--json"}, base...)...)
	requireValidJSON(t, out)
	var revokeResp models.RiskAcceptance
	if err := json.Unmarshal([]byte(out), &revokeResp); err != nil {
		t.Fatalf("decode risk revoke JSON: %v", err)
	}
	if revokeResp.Status != models.RiskAcceptanceStatusRevoked || revokeResp.RevokeReason != "upgraded" {
		t.Fatalf("risk revoke JSON = %+v", revokeResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/risk-acceptances/ra_1/revoke" {
		t.Fatalf("risk revoke request = %+v", req)
	}
	if gotRevokeBody["reason"] != "upgraded" {
		t.Fatalf("risk revoke body = %v", gotRevokeBody)
	}
	beforeReasonless := rec.count()
	if code, _, errOut := h.run(append([]string{"risk", "revoke", "ra_1"}, base...)...); code != 2 || !strings.Contains(errOut, "--reason") {
		t.Fatalf("reasonless revoke code = %d stderr = %q, want usage error", code, errOut)
	}
	if rec.count() != beforeReasonless {
		t.Fatal("reasonless revoke made an HTTP request")
	}

	out, _ = entRun(t, h, append([]string{"risk", "vex", "export"}, base...)...)
	if out != openVEX {
		t.Fatalf("vex export output = %q, want %q", out, openVEX)
	}
	req = rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/vex/openvex.json" {
		t.Fatalf("vex export request = %+v", req)
	}
	outPath := filepath.Join(t.TempDir(), "openvex.json")
	out, _ = entRun(t, h, append([]string{"risk", "vex", "export", "--out", outPath, "--json"}, base...)...)
	requireValidJSON(t, out)
	var exportConfirm struct {
		OK    bool   `json:"ok"`
		Out   string `json:"out"`
		Bytes int    `json:"bytes"`
	}
	if err := json.Unmarshal([]byte(out), &exportConfirm); err != nil {
		t.Fatalf("decode vex export confirmation: %v", err)
	}
	if !exportConfirm.OK || exportConfirm.Out != outPath || exportConfirm.Bytes != len(openVEX) {
		t.Fatalf("vex export confirmation = %+v", exportConfirm)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read vex export file: %v", err)
	}
	if string(data) != openVEX {
		t.Fatalf("vex export file = %q, want %q", string(data), openVEX)
	}
	if info, err := os.Stat(outPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("vex export file mode = %v err=%v", info, err)
	}

	out, _ = entRun(t, h, append([]string{
		"risk", "vex", "import", "--file", docPath, "--owner", "sec-team", "--expires-at", expiresStr, "--json",
	}, base...)...)
	requireValidJSON(t, out)
	var importResp OpenVEXImportResponse
	if err := json.Unmarshal([]byte(out), &importResp); err != nil {
		t.Fatalf("decode vex import JSON: %v", err)
	}
	if importResp.Imported != 1 || len(importResp.RiskAcceptances) != 1 || importResp.RiskAcceptances[0].ID != "ra_1" {
		t.Fatalf("vex import JSON = %+v", importResp)
	}
	req = rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/vex/import" {
		t.Fatalf("vex import request = %+v", req)
	}
	if gotImportBody.Owner != "sec-team" || gotImportBody.ExpiresAt != expiresStr {
		t.Fatalf("vex import body = %+v", gotImportBody)
	}
	var docObj map[string]any
	if err := json.Unmarshal(gotImportBody.Document, &docObj); err != nil {
		t.Fatalf("vex import document is invalid: %v", err)
	}
	if docObj["@context"] != "https://openvex.dev/ns/v0.2.0" {
		t.Fatalf("vex import document = %v", docObj)
	}
	out, _ = entRun(t, h, append([]string{
		"risk", "vex", "import", "--file", docPath, "--owner", "sec-team", "--expires-at", expiresStr,
	}, base...)...)
	requireContains(t, out, "Imported 1 risk acceptance(s)")
}

func TestCmdEnterpriseExportTruncationWarnings(t *testing.T) {
	const line = "{\"class_uid\":2002}\n"
	var ocsfCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/export/ocsf":
			w.Header().Set("Content-Type", "application/x-ndjson")
			switch ocsfCalls.Add(1) {
			case 1:
				w.Header().Set("X-Vulnfrog-Truncated", "true")
			case 2:
				w.Header().Set("X-Vulnfrog-Partial", "true")
			}
			_, _ = io.WriteString(w, line)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/export/siem/dispatch":
			var req SIEMDispatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			resp := map[string]any{"enqueued": 1, "events": 2}
			if req.SinkID == "snk_partial" {
				resp["partial"] = true
				resp["truncated"] = true
			}
			entWriteJSON(w, resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	h := newCLI(t)
	base := []string{"--url", srv.URL, "--key", "test-key"}

	for i := 0; i < 2; i++ {
		code, out, errOut := h.run(append([]string{"export", "ocsf", "--format", "ndjson"}, base...)...)
		if code != 0 {
			t.Fatalf("ocsf truncated run %d exit code = %d, stderr: %s", i+1, code, errOut)
		}
		if out != line {
			t.Fatalf("ocsf truncated run %d output = %q, want %q", i+1, out, line)
		}
		lower := strings.ToLower(errOut)
		if !strings.Contains(lower, "warning") || !strings.Contains(lower, "truncated") || !strings.Contains(lower, "partial") {
			t.Fatalf("ocsf truncated run %d stderr = %q, want warning", i+1, errOut)
		}
	}
	code, out, errOut := h.run(append([]string{"export", "ocsf", "--format", "ndjson"}, base...)...)
	if code != 0 || out != line {
		t.Fatalf("ocsf complete run code=%d out=%q stderr=%q", code, out, errOut)
	}
	if strings.Contains(strings.ToLower(errOut), "warning") {
		t.Fatalf("ocsf complete run stderr = %q, want no warning", errOut)
	}

	code, out, errOut = h.run(append([]string{"export", "dispatch", "--types", "finding", "--sink-id", "snk_partial", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("partial dispatch exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	var dispatchResp SIEMDispatchResponse
	if err := json.Unmarshal([]byte(out), &dispatchResp); err != nil {
		t.Fatalf("decode partial dispatch JSON: %v", err)
	}
	if dispatchResp.Enqueued != 1 || dispatchResp.Events != 2 || !dispatchResp.Partial || !dispatchResp.Truncated {
		t.Fatalf("partial dispatch JSON = %+v", dispatchResp)
	}
	lower := strings.ToLower(errOut)
	if !strings.Contains(lower, "warning") || !strings.Contains(lower, "truncated") || !strings.Contains(lower, "partial") {
		t.Fatalf("partial dispatch stderr = %q, want warning", errOut)
	}

	code, out, errOut = h.run(append([]string{"export", "dispatch", "--types", "finding", "--json"}, base...)...)
	if code != 0 {
		t.Fatalf("complete dispatch exit code = %d, stderr: %s", code, errOut)
	}
	requireValidJSON(t, out)
	dispatchResp = SIEMDispatchResponse{}
	if err := json.Unmarshal([]byte(out), &dispatchResp); err != nil {
		t.Fatalf("decode complete dispatch JSON: %v", err)
	}
	if dispatchResp.Partial || dispatchResp.Truncated {
		t.Fatalf("complete dispatch JSON = %+v", dispatchResp)
	}
	if strings.Contains(strings.ToLower(errOut), "warning") {
		t.Fatalf("complete dispatch stderr = %q, want no warning", errOut)
	}
}

func TestCmdEnterpriseErrorStatuses(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "upstream unavailable"})
	}))
	defer srv.Close()

	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "idp.pem")
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	docPath := filepath.Join(tmp, "doc.json")
	if err := os.WriteFile(docPath, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","version":1,"statements":[]}`), 0o600); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)

	cases := [][]string{
		{"export", "ocsf"},
		{"export", "sinks", "list"},
		{"export", "sinks", "add", "--name", "n", "--kind", "datadog"},
		{"export", "sinks", "delete", "snk_1"},
		{"export", "dispatch"},
		{"tickets", "integrations", "list"},
		{"tickets", "integrations", "add", "--name", "n", "--provider", "jira"},
		{"tickets", "integrations", "delete", "int_1"},
		{"tickets", "list"},
		{"tickets", "sync", "--integration-id", "int_1", "--entity-type", "case", "--entity-id", "case_1"},
		{"tickets", "pull", "link_1"},
		{"tickets", "sync-proof", "case_1"},
		{"saml", "list"},
		{"saml", "add", "--name", "p", "--sp-entity-id", "sp", "--idp-entity-id", "idp", "--idp-sso-url", "https://idp.example/sso", "--idp-cert", certPath},
		{"saml", "delete", "sp_1"},
		{"saml", "metadata", "sp_1"},
		{"scim", "tokens", "list"},
		{"scim", "tokens", "create", "--name", "ci"},
		{"scim", "tokens", "revoke", "sct_1"},
		{"scim", "mappings", "list"},
		{"scim", "mappings", "set", "scg_1", "--role", "viewer"},
		{"risk", "list"},
		{"risk", "accept", "--target-type", "finding", "--target", "fp_1", "--owner", "team", "--justification-code", "component_not_present", "--justification", "not present", "--expires-at", future},
		{"risk", "revoke", "ra_1", "--reason", "done"},
		{"risk", "vex", "export"},
		{"risk", "vex", "import", "--file", docPath, "--owner", "team", "--expires-at", future},
	}
	h := newCLI(t)
	for _, tc := range cases {
		before := hits.Load()
		args := append(append([]string{}, tc...), "--url", srv.URL, "--key", "test-key")
		code, _, errOut := h.run(args...)
		if code != 1 {
			t.Errorf("%v exit code = %d, want 1 (stderr: %s)", tc, code, errOut)
		}
		if !strings.Contains(errOut, "HTTP 503") || !strings.Contains(errOut, "upstream unavailable") {
			t.Errorf("%v stderr = %q, want HTTP 503 error", tc, errOut)
		}
		if hits.Load() != before+1 {
			t.Errorf("%v did not make exactly one HTTP request", tc)
		}
	}
}
