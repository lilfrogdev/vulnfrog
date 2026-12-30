package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
)

const k8sCleanSnapshotJSON = `{
  "cluster_name": "clean-cluster",
  "collected_at": "2026-01-01T00:00:00Z"
}`

const k8sDangerousSnapshotJSON = `{
  "cluster_name": "test-cluster",
  "cloud_provider": "eks",
  "collected_at": "2026-01-01T00:00:00Z",
  "pods": [
    {
      "name": "web",
      "namespace": "prod",
      "containers": [
        {
          "name": "app",
          "image": "nginx:1.25",
          "security_context": {
            "privileged": true
          }
        }
      ]
    }
  ]
}`

const k8sCleanAuditLog = `{"auditID":"h1","stage":"ResponseComplete","verb":"get","requestURI":"/healthz","user":{"username":"system:anonymous"},"responseStatus":{"code":200},"stageTimestamp":"2026-01-01T00:00:00Z"}`

const k8sDangerousAuditLog = `{"auditID":"a1","stage":"ResponseComplete","verb":"create","requestURI":"/api/v1/namespaces/prod/pods/web/exec","user":{"username":"alice","groups":["system:authenticated"]},"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"web"},"responseStatus":{"code":101},"stageTimestamp":"2026-01-01T00:00:00Z"}`

const k8sOCIBundleJSON = `{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [
    {
      "id": "CVE-2024-2001",
      "aliases": ["GHSA-offline-1"],
      "summary": "offline openssl issue",
      "severity": "high",
      "affected_packages": [{"name": "openssl", "ecosystem": "Ubuntu", "introduced": "0", "fixed": "1.0.2"}],
      "fixed_versions": ["1.0.2"]
    },
    {
      "id": "CVE-2024-2002",
      "summary": "offline openssl medium issue",
      "severity": "medium",
      "affected_packages": [{"name": "openssl", "ecosystem": "Ubuntu", "introduced": "0", "fixed": "1.0.2"}],
      "fixed_versions": ["1.0.2"]
    }
  ],
  "kev_cves": {"CVE-2024-2001": "2024-01-01"},
  "epss_scores": {"CVE-2024-2001": {"score": 0.42, "percentile": 0.9}}
}`

const k8sOCIVEXJSON = `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "statements": [
    {
      "vulnerability": "CVE-2024-2002",
      "products": ["pkg:deb/ubuntu/openssl@1.0.1"],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    }
  ]
}`

func runK8sOCICLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	app := newApp(&out, &errBuf)
	app.stdin = strings.NewReader(stdin)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	code := app.run(args)
	return code, out.String(), errBuf.String()
}

func writeK8sOCIFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type k8sFakeHub struct {
	server *httptest.Server
	mu     sync.Mutex
	reqs   []api.K8sEvaluateRequest
	raw    []string
	auth   []string
	status int
	resp   api.K8sEvaluateResponse
}

func newK8sFakeHub(t *testing.T, resp api.K8sEvaluateResponse) *k8sFakeHub {
	t.Helper()
	h := &k8sFakeHub{resp: resp, status: http.StatusOK}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/k8s/evaluate" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req api.K8sEvaluateRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.reqs = append(h.reqs, req)
		h.raw = append(h.raw, string(body))
		h.auth = append(h.auth, r.Header.Get("Authorization"))
		status := h.status
		resp := h.resp
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"hub failed"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func (h *k8sFakeHub) snapshot() ([]api.K8sEvaluateRequest, []string, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]api.K8sEvaluateRequest(nil), h.reqs...), append([]string(nil), h.raw...), append([]string(nil), h.auth...)
}

func TestK8sScanCLIJSONTableFailOnAndHub(t *testing.T) {
	t.Parallel()
	cleanSnap := writeK8sOCIFile(t, "snapshot.json", k8sCleanSnapshotJSON)
	cleanAudit := writeK8sOCIFile(t, "audit.jsonl", k8sCleanAuditLog)
	dangerSnap := writeK8sOCIFile(t, "danger-snapshot.json", k8sDangerousSnapshotJSON)
	dangerAudit := writeK8sOCIFile(t, "danger-audit.jsonl", k8sDangerousAuditLog)

	t.Run("json local", func(t *testing.T) {
		code, out, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", cleanSnap, "--audit-log", cleanAudit, "--json")
		if code != 0 {
			t.Fatalf("exit=%d stderr=%s", code, errOut)
		}
		var resp api.K8sEvaluateResponse
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode output: %v\n%s", err, out)
		}
		if !resp.Complete || resp.ClusterName != "clean-cluster" || resp.Posture == nil || resp.Audit == nil {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if resp.Audit.LinesScanned != 1 || len(resp.Posture.Findings) != 0 || len(resp.Audit.Findings) != 0 {
			t.Fatalf("unexpected findings: posture=%+v audit=%+v", resp.Posture, resp.Audit)
		}
	})

	t.Run("table and fail-on", func(t *testing.T) {
		code, out, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", dangerSnap, "--audit-log", dangerAudit)
		if code != 1 {
			t.Fatalf("exit=%d want 1 stderr=%s", code, errOut)
		}
		for _, want := range []string{"K8S-001", "Privileged container", "K8S-AUDIT-001", "Interactive pod access", "Complete: true"} {
			if !strings.Contains(out, want) {
				t.Fatalf("table output missing %q:\n%s", want, out)
			}
		}
		code, _, errOut = runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", dangerSnap, "--fail-on", "critical")
		if code != 1 {
			t.Fatalf("critical fail-on exit=%d want 1 stderr=%s", code, errOut)
		}
		code, _, errOut = runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", cleanSnap, "--audit-log", cleanAudit, "--fail-on", "critical")
		if code != 0 {
			t.Fatalf("clean fail-on exit=%d stderr=%s", code, errOut)
		}
		code, _, _ = runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", dangerSnap, "--fail-on", "bogus")
		if code != 2 {
			t.Fatalf("invalid fail-on exit=%d want 2", code)
		}
	})

	t.Run("hub", func(t *testing.T) {
		hubResp := api.K8sEvaluateResponse{
			ClusterName: "hub-cluster",
			Complete:    true,
			Posture: &k8s.PostureReport{
				ClusterName: "hub-cluster",
				Complete:    true,
				Summary:     k8s.PostureSummary{TotalFindings: 1, Critical: 1},
				Findings: []k8s.PostureFinding{{
					RuleID:   "K8S-001",
					Severity: models.SeverityCritical,
					Title:    "Privileged container",
					Resource: "web",
					Kind:     "Pod",
				}},
			},
			AttackPaths: []models.AttackPath{},
		}
		hub := newK8sFakeHub(t, hubResp)
		code, out, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", dangerSnap, "--audit-log", dangerAudit,
			"--hub", "--url", hub.server.URL, "--key", "test-key", "--json")
		if code != 1 {
			t.Fatalf("hub exit=%d want 1 stderr=%s", code, errOut)
		}
		var resp api.K8sEvaluateResponse
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode hub output: %v\n%s", err, out)
		}
		if resp.ClusterName != "hub-cluster" || !resp.Complete {
			t.Fatalf("unexpected hub response: %+v", resp)
		}
		reqs, raw, auth := hub.snapshot()
		if len(reqs) != 1 {
			t.Fatalf("hub calls = %d, want 1", len(reqs))
		}
		if reqs[0].Cluster == nil || reqs[0].Cluster.ClusterName != "test-cluster" {
			t.Fatalf("hub request cluster missing: %+v", reqs[0])
		}
		if !strings.Contains(reqs[0].AuditLog, `"auditID":"a1"`) {
			t.Fatalf("hub request audit missing: %q", reqs[0].AuditLog)
		}
		if len(raw) != 1 || len(auth) != 1 || auth[0] != "Bearer test-key" {
			t.Fatalf("unexpected hub transport details: auth=%v", auth)
		}

		hub.mu.Lock()
		hub.status = http.StatusInternalServerError
		hub.mu.Unlock()
		code, _, _ = runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", dangerSnap,
			"--hub", "--url", hub.server.URL, "--key", "test-key", "--json")
		if code != 3 {
			t.Fatalf("hub error exit=%d want 3", code)
		}
	})
}

func TestK8sAuditCLIStdinAndFailOn(t *testing.T) {
	t.Parallel()
	code, out, errOut := runK8sOCICLI(t, k8sDangerousAuditLog+"\n", "k8s", "audit", "--file", "-", "--json")
	if code != 1 {
		t.Fatalf("audit exit=%d want 1 stderr=%s", code, errOut)
	}
	var resp api.K8sEvaluateResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode output: %v\n%s", err, out)
	}
	if resp.Posture != nil || resp.Audit == nil || !resp.Complete || len(resp.Audit.Findings) != 1 {
		t.Fatalf("unexpected audit response: %+v", resp)
	}
	if resp.Audit.Findings[0].RuleID != "K8S-AUDIT-001" || resp.Audit.Findings[0].Severity != models.SeverityHigh {
		t.Fatalf("unexpected audit finding: %+v", resp.Audit.Findings[0])
	}

	code, _, errOut = runK8sOCICLI(t, k8sDangerousAuditLog+"\n", "k8s", "audit", "--file", "-", "--fail-on", "critical")
	if code != 0 {
		t.Fatalf("critical audit exit=%d want 0 stderr=%s", code, errOut)
	}
	code, out, errOut = runK8sOCICLI(t, k8sDangerousAuditLog+"\n", "k8s", "audit", "--file", "-", "--fail-on", "high")
	if code != 1 {
		t.Fatalf("high audit exit=%d want 1 stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "K8S-AUDIT-001") || !strings.Contains(out, "Interactive pod access") {
		t.Fatalf("audit table output missing finding:\n%s", out)
	}
	code, _, _ = runK8sOCICLI(t, "", "k8s", "audit")
	if code != 2 {
		t.Fatalf("missing --file exit=%d want 2", code)
	}
	code, _, _ = runK8sOCICLI(t, "", "k8s", "audit", "--file", "-", "--fail-on", "bogus")
	if code != 2 {
		t.Fatalf("invalid fail-on exit=%d want 2", code)
	}
}

type k8sOCITestFile struct {
	name string
	body []byte
}

func k8sOCITestDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func k8sOCITestTar(t *testing.T, files []k8sOCITestFile) []byte {
	t.Helper()
	sorted := append([]k8sOCITestFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, file := range sorted {
		hdr := &tar.Header{
			Name:     file.name,
			Mode:     0o644,
			Size:     int64(len(file.body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if _, err := tw.Write(file.body); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func writeK8sOCILayout(t *testing.T, dir, ref string) string {
	t.Helper()
	return writeK8sOCILayoutFiles(t, dir, ref, []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.0.1\nArchitecture: amd64\nOrigin: Ubuntu\n\n")},
	})
}

func writeK8sOCILayoutFiles(t *testing.T, dir, ref string, files []k8sOCITestFile) string {
	t.Helper()
	layer := k8sOCITestTar(t, files)
	config := []byte(`{"architecture":"amd64","os":"linux","config":{}}`)
	configDigest := k8sOCITestDigest(config)
	layerDigest := k8sOCITestDigest(layer)
	manifestObj := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(config),
		},
		"layers": []map[string]any{{
			"mediaType": "application/vnd.oci.image.layer.v1.tar",
			"digest":    layerDigest,
			"size":      len(layer),
		}},
	}
	manifest, err := json.Marshal(manifestObj)
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := k8sOCITestDigest(manifest)
	indexObj := map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    manifestDigest,
			"size":      len(manifest),
			"platform":  map[string]any{"os": "linux", "architecture": "amd64"},
			"annotations": map[string]string{
				"org.opencontainers.image.ref.name": ref,
			},
		}},
	}
	indexData, err := json.Marshal(indexObj)
	if err != nil {
		t.Fatal(err)
	}
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeBlob := func(digest string, data []byte) {
		if err := os.WriteFile(filepath.Join(blobsDir, strings.TrimPrefix(digest, "sha256:")), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeBlob(configDigest, config)
	writeBlob(layerDigest, layer)
	writeBlob(manifestDigest, manifest)
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), indexData, 0o644); err != nil {
		t.Fatal(err)
	}
	return manifestDigest
}

type ociFakeHub struct {
	server *httptest.Server
	mu     sync.Mutex
	reqs   []api.OCIScanRequest
	raw    []string
	status int
	resp   oci.ScanReport
}

func newOCIFakeHub(t *testing.T, resp oci.ScanReport) *ociFakeHub {
	t.Helper()
	h := &ociFakeHub{resp: resp, status: http.StatusOK}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/oci/scan" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req api.OCIScanRequest
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.reqs = append(h.reqs, req)
		h.raw = append(h.raw, string(body))
		status := h.status
		resp := h.resp
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"hub failed"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func (h *ociFakeHub) snapshot() ([]api.OCIScanRequest, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]api.OCIScanRequest(nil), h.reqs...), append([]string(nil), h.raw...)
}

func TestOCIScanLocalLayoutBundleVEXAndExitCodes(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	manifestDigest := writeK8sOCILayout(t, layoutDir, "example.local/app:1.0")
	bundlePath := writeK8sOCIFile(t, "bundle.json", k8sOCIBundleJSON)
	vexPath := writeK8sOCIFile(t, "vex.json", k8sOCIVEXJSON)

	base := []string{"oci", "scan", "--layout", layoutDir, "--offline", "--bundle", bundlePath, "--vex", vexPath, "--json"}

	code, out, errOut := runK8sOCICLI(t, "", base...)
	if code != 1 {
		t.Fatalf("high finding exit=%d want 1 stderr=%s\n%s", code, errOut, out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if !report.Complete || report.Image.Digest != manifestDigest || report.Image.Reference != "example.local/app:1.0" {
		t.Fatalf("unexpected report metadata: %+v", report.Image)
	}
	if len(report.Packages) != 1 || report.Packages[0].Name != "openssl" || report.Packages[0].Version != "1.0.1" {
		t.Fatalf("unexpected packages: %+v", report.Packages)
	}
	if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].VulnID != "CVE-2024-2001" || !report.Vulnerabilities[0].KEV {
		t.Fatalf("unexpected vulnerabilities: %+v", report.Vulnerabilities)
	}
	if report.Vulnerabilities[0].EPSSScore != 0.42 || report.Vulnerabilities[0].LayerIndex != 0 {
		t.Fatalf("unexpected vuln metadata: %+v", report.Vulnerabilities[0])
	}
	if len(report.VEXSuppressed) != 1 || report.VEXSuppressed[0].VulnID != "CVE-2024-2002" {
		t.Fatalf("unexpected VEX suppressions: %+v", report.VEXSuppressed)
	}

	code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--offline",
		"--bundle", bundlePath, "--vex", vexPath, "--fail-on", "critical", "--json")
	if code != 0 {
		t.Fatalf("critical fail-on exit=%d want 0 stderr=%s", code, errOut)
	}

	code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--offline",
		"--bundle", bundlePath, "--vex", vexPath, "--fail-on", "critical", "--fail-on-kev", "--json")
	if code != 1 {
		t.Fatalf("fail-on-kev exit=%d want 1 stderr=%s", code, errOut)
	}

	code, out, errOut = runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--offline",
		"--bundle", bundlePath, "--vex", vexPath, "--fail-on", "critical")
	if code != 0 {
		t.Fatalf("table exit=%d want 0 stderr=%s", code, errOut)
	}
	for _, want := range []string{"example.local/app:1.0", manifestDigest, "linux/amd64", "openssl@1.0.1", "CVE-2024-2001", "yes", "0.4200", "CVE-2024-2002"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}

	t.Run("incomplete exit codes", func(t *testing.T) {
		code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--offline", "--json", "--fail-on-unknown=true")
		if code != 4 {
			t.Fatalf("incomplete fail-on-unknown exit=%d want 4 stderr=%s", code, errOut)
		}
		var incomplete oci.ScanReport
		if err := json.Unmarshal([]byte(out), &incomplete); err != nil {
			t.Fatalf("decode incomplete report: %v\n%s", err, out)
		}
		if incomplete.Complete {
			t.Fatalf("expected incomplete report: %+v", incomplete)
		}
		code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--offline", "--json", "--fail-on-unknown=false")
		if code != 0 {
			t.Fatalf("incomplete allowed exit=%d want 0 stderr=%s", code, errOut)
		}
		if !strings.Contains(errOut, "WARNING: evaluation incomplete") {
			t.Fatalf("missing incomplete warning on stderr: %q", errOut)
		}
	})

	t.Run("usage errors", func(t *testing.T) {
		for _, args := range [][]string{
			{"oci", "scan"},
			{"oci", "scan", "--archive", "a.tar", "--layout", layoutDir},
			{"oci", "scan", "example.com/app:1", "--archive", "a.tar"},
			{"oci", "scan", "--layout", layoutDir, "--fail-on", "bogus"},
			{"oci", "scan", "--layout", layoutDir, "--platform", "linux"},
		} {
			if code, _, _ := runK8sOCICLI(t, "", args...); code != 2 {
				t.Fatalf("args %v exit=%d want 2", args, code)
			}
		}
	})
}

func TestOCIScanHubLayoutAndImageRef(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	manifestDigest := writeK8sOCILayout(t, layoutDir, "example.local/app:1.0")
	bundlePath := writeK8sOCIFile(t, "bundle.json", k8sOCIBundleJSON)
	vexPath := writeK8sOCIFile(t, "vex.json", k8sOCIVEXJSON)

	hubResp := oci.ScanReport{
		Image: oci.ImageMetadata{
			Reference: "example.local/app:1.0",
			Digest:    manifestDigest,
			OS:        "linux",
			Arch:      "amd64",
		},
		Complete: true,
		Summary:  oci.ScanSummary{TotalPackages: 1, TotalVulns: 1, High: 1, KEVCount: 1},
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		Vulnerabilities: []oci.ImageVulnerability{{
			VulnID:   "CVE-2024-2001",
			CVEIDs:   []string{"CVE-2024-2001"},
			Severity: models.SeverityHigh,
			Package:  "openssl",
			Version:  "1.0.1",
			KEV:      true,
		}},
	}
	hub := newOCIFakeHub(t, hubResp)

	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--hub",
		"--vex", vexPath, "--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 1 {
		t.Fatalf("hub layout exit=%d want 1 stderr=%s\n%s", code, errOut, out)
	}
	var resp oci.ScanReport
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode hub output: %v\n%s", err, out)
	}
	if !resp.Complete || resp.Image.Digest != manifestDigest {
		t.Fatalf("unexpected hub response: %+v", resp)
	}
	reqs, raw := hub.snapshot()
	if len(reqs) != 1 || len(raw) != 1 {
		t.Fatalf("hub calls = %d", len(reqs))
	}
	req := reqs[0]
	if req.ImageDigest != manifestDigest || req.ImageRef != "" {
		t.Fatalf("unexpected hub request metadata: %+v", req)
	}
	if strings.Contains(raw[0], `"image_ref"`) {
		t.Fatalf("packages-mode hub request must omit image_ref: %s", raw[0])
	}
	if resp.Image.Reference != "example.local/app:1.0" || resp.Image.Digest != manifestDigest {
		t.Fatalf("local image metadata not preserved: %+v", resp.Image)
	}
	if len(req.Packages) != 1 || req.Packages[0].Name != "openssl" || req.Packages[0].Version != "1.0.1" {
		t.Fatalf("unexpected hub packages: %+v", req.Packages)
	}
	if len(req.VEX) == 0 || !strings.Contains(string(req.VEX), "CVE-2024-2002") {
		t.Fatalf("unexpected hub VEX: %s", string(req.VEX))
	}
	if strings.Contains(raw[0], layoutDir) || strings.Contains(raw[0], bundlePath) {
		t.Fatalf("local path leaked to hub: %s", raw[0])
	}

	cleanResp := oci.ScanReport{
		Image:    oci.ImageMetadata{Reference: "example.local/app:1.0"},
		Complete: true,
		Packages: []oci.ImagePackage{},
	}
	hub.mu.Lock()
	hub.resp = cleanResp
	hub.mu.Unlock()
	code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "example.local/app:1.0", "--platform", "linux/amd64",
		"--hub", "--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub image-ref exit=%d want 0 stderr=%s", code, errOut)
	}
	reqs, _ = hub.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("hub calls = %d, want 2", len(reqs))
	}
	if reqs[1].ImageRef != "example.local/app:1.0" || reqs[1].Platform != "linux/amd64" || len(reqs[1].Packages) != 0 {
		t.Fatalf("unexpected image-ref hub request: %+v", reqs[1])
	}

	hub.mu.Lock()
	hub.status = http.StatusBadGateway
	hub.mu.Unlock()
	code, _, _ = runK8sOCICLI(t, "", "oci", "scan", "example.local/app:1.0",
		"--hub", "--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 3 {
		t.Fatalf("hub error exit=%d want 3", code)
	}
}

func TestK8sOCIClientClonesMinTimeout(t *testing.T) {
	t.Parallel()
	base := &http.Client{Timeout: 5 * time.Second}
	c := newHubClient("https://hub.example.com", "test-key", base)
	cloned := c.k8sOCIHTTPClient()
	if cloned == c.httpClient {
		t.Fatal("expected cloned http client, got same pointer")
	}
	if cloned.Timeout < 60*time.Second {
		t.Fatalf("cloned timeout = %s, want >= 60s", cloned.Timeout)
	}
	if c.httpClient.Timeout != 5*time.Second {
		t.Fatalf("original client timeout mutated to %s", c.httpClient.Timeout)
	}
	long := &http.Client{Timeout: 2 * time.Minute}
	c2 := newHubClient("https://hub.example.com", "test-key", long)
	if got := c2.k8sOCIHTTPClient().Timeout; got != 2*time.Minute {
		t.Fatalf("long timeout = %s, want 2m", got)
	}
	unbounded := newHubClient("https://hub.example.com", "test-key", &http.Client{})
	if got := unbounded.k8sOCIHTTPClient().Timeout; got < 60*time.Second {
		t.Fatalf("unbounded timeout = %s, want >= 60s", got)
	}
}

func TestOCIScanHubRejectsLocalOnlyFlags(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	writeK8sOCILayout(t, layoutDir, "example.local/app:1.0")
	bundlePath := writeK8sOCIFile(t, "bundle.json", k8sOCIBundleJSON)
	dockerConfig := writeK8sOCIFile(t, "config.json", `{}`)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "offline", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--offline"}},
		{name: "bundle", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--bundle", bundlePath}},
		{name: "docker-config", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--docker-config", dockerConfig}},
		{name: "allow-private-registry", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--allow-private-registry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string(nil), tc.args...), "--url", "https://hub.example.com", "--key", "test-key", "--json")
			code, _, errOut := runK8sOCICLI(t, "", args...)
			if code != 2 {
				t.Fatalf("exit=%d want 2 stderr=%s", code, errOut)
			}
			if !strings.Contains(errOut, "--hub cannot be combined with") {
				t.Fatalf("missing usage error: %q", errOut)
			}
		})
	}
}

func TestOCIScanHubLayoutPreservesExtractionPartialAndWarnings(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	manifestDigest := writeK8sOCILayoutFiles(t, layoutDir, "example.local/app:1.0", []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.0.1\nArchitecture: amd64\nOrigin: Ubuntu\n\n")},
		{name: "var/lib/rpm/Packages", body: []byte("not a rpm database")},
	})
	hubResp := oci.ScanReport{
		Image:    oci.ImageMetadata{Digest: manifestDigest},
		Complete: true,
		Summary:  oci.ScanSummary{TotalPackages: 1},
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}},
	}
	hub := newOCIFakeHub(t, hubResp)
	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--hub",
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub partial exit=%d want 0 stderr=%s\n%s", code, errOut, out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if report.Complete || !report.Partial {
		t.Fatalf("partial extraction not preserved: complete=%t partial=%t", report.Complete, report.Partial)
	}
	if report.Image.Digest != manifestDigest || report.Image.Reference != "example.local/app:1.0" {
		t.Fatalf("image metadata not preserved: %+v", report.Image)
	}
	if len(report.Packages) != 1 || len(report.Vulnerabilities) != 0 {
		t.Fatalf("unexpected packages/vulns: %+v", report)
	}
	foundWarning := false
	for _, warning := range report.Warnings {
		if strings.Contains(warning, "RPM database") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("extraction warning not preserved: %v", report.Warnings)
	}
	reqs, raw := hub.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("hub calls = %d, want 1", len(reqs))
	}
	if reqs[0].ImageRef != "" || strings.Contains(raw[0], `"image_ref"`) {
		t.Fatalf("hub packages request leaked image_ref: %s", raw[0])
	}
	if reqs[0].ImageDigest != manifestDigest || len(reqs[0].Packages) != 1 {
		t.Fatalf("unexpected hub request: %+v", reqs[0])
	}
}

func TestOCIScanHubLayoutEmptyInventorySkipsHub(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	manifestDigest := writeK8sOCILayoutFiles(t, layoutDir, "example.local/empty:1.0", []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
	})
	hub := newOCIFakeHub(t, oci.ScanReport{Complete: true})
	hub.mu.Lock()
	hub.status = http.StatusBadRequest
	hub.mu.Unlock()
	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--layout", layoutDir, "--hub",
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub empty layout exit=%d want 0 stderr=%s\n%s", code, errOut, out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if !report.Complete || report.Partial {
		t.Fatalf("empty extraction should be complete: %+v", report)
	}
	if report.Packages == nil || len(report.Packages) != 0 || len(report.Vulnerabilities) != 0 {
		t.Fatalf("empty inventory must return empty arrays: %+v", report)
	}
	if report.Image.Digest != manifestDigest || report.Image.Reference != "example.local/empty:1.0" {
		t.Fatalf("image metadata not preserved: %+v", report.Image)
	}
	reqs, _ := hub.snapshot()
	if len(reqs) != 0 {
		t.Fatalf("empty inventory should not call hub, got %d calls", len(reqs))
	}
}

func TestK8sAuditCLIMalformedReportsIncomplete(t *testing.T) {
	t.Parallel()
	malformed := writeK8sOCIFile(t, "malformed-audit.jsonl", "not json\n{broken}\n")
	code, out, errOut := runK8sOCICLI(t, "", "k8s", "audit", "--file", malformed, "--fail-on-unknown", "--json")
	if code != 4 {
		t.Fatalf("malformed audit exit=%d want 4 stderr=%s\n%s", code, errOut, out)
	}
	var resp api.K8sEvaluateResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode output: %v\n%s", err, out)
	}
	if resp.Complete {
		t.Fatalf("malformed audit must be incomplete: %+v", resp)
	}
	if resp.Audit == nil || resp.Audit.MalformedLines != 2 {
		t.Fatalf("unexpected audit report: %+v", resp.Audit)
	}
	foundWarning := false
	for _, warning := range resp.Warnings {
		if strings.Contains(warning, "2 malformed audit log line(s) skipped") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing malformed line warning: %v", resp.Warnings)
	}
	foundAuditWarning := false
	for _, warning := range resp.Audit.Warnings {
		if strings.Contains(warning, "2 malformed audit log line(s) skipped") {
			foundAuditWarning = true
		}
	}
	if !foundAuditWarning {
		t.Fatalf("missing audit malformed line warning: %v", resp.Audit.Warnings)
	}
}

func TestK8sScanInvalidKubeconfigExitCodeAndSanitizedDiagnostics(t *testing.T) {
	t.Parallel()
	badKubeconfig := writeK8sOCIFile(t, "bad-kubeconfig.yaml", "not: [valid\n")
	code, _, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--kubeconfig", badKubeconfig, "--json")
	if code != 2 {
		t.Fatalf("invalid kubeconfig exit=%d want 2 stderr=%s", code, errOut)
	}

	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"error\":\"bad \\u001b]0;pwn\\u0007 diagnostic\"}"))
	}))
	t.Cleanup(hub.Close)
	snapshot := writeK8sOCIFile(t, "snapshot.json", k8sCleanSnapshotJSON)
	code, _, errOut = runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", snapshot, "--hub",
		"--url", hub.URL, "--key", "test-key", "--json")
	if code != 3 {
		t.Fatalf("hub error exit=%d want 3 stderr=%s", code, errOut)
	}
	if strings.ContainsAny(errOut, "\x1b\x07") {
		t.Fatalf("diagnostics not sanitized: %q", errOut)
	}
	if !strings.Contains(errOut, "diagnostic") {
		t.Fatalf("diagnostics missing message: %q", errOut)
	}
}

func TestK8sScanInvalidKubeconfigTLSExitCode(t *testing.T) {
	t.Parallel()
	invalidCert := base64.StdEncoding.EncodeToString([]byte("not a pem certificate"))
	invalidKey := base64.StdEncoding.EncodeToString([]byte("not a private key"))
	cases := []struct {
		name       string
		kubeconfig string
	}{
		{
			name: "invalid CA PEM",
			kubeconfig: fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
contexts:
- name: test
  context:
    cluster: test
    user: test
clusters:
- name: test
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority-data: %s
users:
- name: test
  user:
    token: dummy
`, invalidCert),
		},
		{
			name: "invalid client cert and key",
			kubeconfig: fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test
contexts:
- name: test
  context:
    cluster: test
    user: test
clusters:
- name: test
  cluster:
    server: https://127.0.0.1:6443
users:
- name: test
  user:
    client-certificate-data: %s
    client-key-data: %s
`, invalidCert, invalidKey),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeK8sOCIFile(t, "kubeconfig.yaml", tc.kubeconfig)
			code, _, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--kubeconfig", path, "--json")
			if code != 2 {
				t.Fatalf("exit=%d want 2 stderr=%s", code, errOut)
			}
			if !strings.Contains(errOut, "invalid kubeconfig") {
				t.Fatalf("missing kubeconfig diagnostic: %q", errOut)
			}
		})
	}
}

func writeK8sOCIDockerSaveArchive(t *testing.T, files []k8sOCITestFile) string {
	t.Helper()
	layer := k8sOCITestTar(t, files)
	config := []byte(`{"architecture":"amd64","os":"linux","config":{}}`)
	configDigest := k8sOCITestDigest(config)
	configName := strings.TrimPrefix(configDigest, "sha256:") + ".json"
	manifest, err := json.Marshal([]map[string]any{{
		"Config":   configName,
		"RepoTags": []string{"myrepo/app:1.0"},
		"Layers":   []string{"layer0/layer.tar"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	tarBytes := k8sOCITestTar(t, []k8sOCITestFile{
		{name: "manifest.json", body: manifest},
		{name: configName, body: config},
		{name: "layer0/layer.tar", body: layer},
	})
	path := filepath.Join(t.TempDir(), "docker-save.tar")
	if err := os.WriteFile(path, tarBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOCIScanLocalDockerSaveHonestMetadata(t *testing.T) {
	t.Parallel()
	tarPath := writeK8sOCIDockerSaveArchive(t, []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.0.1\nArchitecture: amd64\nOrigin: Ubuntu\n\n")},
	})
	bundlePath := writeK8sOCIFile(t, "bundle.json", k8sOCIBundleJSON)

	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--archive", tarPath, "--offline", "--bundle", bundlePath, "--fail-on", "critical", "--json")
	if code != 0 {
		t.Fatalf("docker save scan exit=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, `"digest_verified": false`) {
		t.Fatalf("docker save JSON missing digest_verified false:\n%s", out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode docker save report: %v\n%s", err, out)
	}
	if report.DigestVerified || report.Image.Digest != "" {
		t.Fatalf("docker save should not be digest verified: %+v", report)
	}
	if report.CorrelationStatus != "uncorrelated" || report.CorrelationReason != "docker_save_missing_verified_manifest_digest" {
		t.Fatalf("docker save correlation = %q / %q", report.CorrelationStatus, report.CorrelationReason)
	}
	if report.FindingOrigin != "oci_image" {
		t.Fatalf("docker save finding origin = %q", report.FindingOrigin)
	}
	wantLimitation := "Lockfile entries do not prove runtime module loading, and package.json ranges do not establish installed versions."
	foundLimitation := false
	for _, limitation := range report.Limitations {
		if limitation == wantLimitation {
			foundLimitation = true
		}
	}
	if !foundLimitation {
		t.Fatalf("docker save limitations = %v", report.Limitations)
	}

	code, out, errOut = runK8sOCICLI(t, "", "oci", "scan", "--archive", tarPath, "--offline", "--bundle", bundlePath, "--fail-on", "critical")
	if code != 0 {
		t.Fatalf("docker save table exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"Origin: oci_image",
		"Digest Verified: false",
		"Correlation: uncorrelated (docker_save_missing_verified_manifest_digest)",
		"LIMITATION: " + wantLimitation,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("docker save table missing %q:\n%s", want, out)
		}
	}
}

func TestOCIScanLocalCorrelateContainers(t *testing.T) {
	t.Parallel()
	layoutDir := t.TempDir()
	manifestDigest := writeK8sOCILayout(t, layoutDir, "example.local/app:1.0")
	bundlePath := writeK8sOCIFile(t, "bundle.json", k8sOCIBundleJSON)
	baseArgs := []string{"oci", "scan", "--layout", layoutDir, "--offline", "--bundle", bundlePath, "--fail-on", "critical"}

	runningTargets := writeK8sOCIFile(t, "targets-running.json", fmt.Sprintf(`[
  {"host_id":"h1","hostname":"edge-1","container_id":"c-run","container_name":"web","state":"running","image":"example.local/app:1.0","image_digest":%q,"platform":"linux/amd64"}
]`, manifestDigest))
	code, out, errOut := runK8sOCICLI(t, "", append(append([]string(nil), baseArgs...), "--correlate-containers", runningTargets, "--json")...)
	if code != 0 {
		t.Fatalf("correlated scan exit=%d stderr=%s\n%s", code, errOut, out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode correlated report: %v\n%s", err, out)
	}
	if !report.DigestVerified || report.CorrelationStatus != "correlated" || report.CorrelationReason != "verified_manifest_digest_and_platform_match" {
		t.Fatalf("unexpected correlation metadata: verified=%t status=%q reason=%q", report.DigestVerified, report.CorrelationStatus, report.CorrelationReason)
	}
	if len(report.CorrelatedContainers) != 1 || report.CorrelatedContainers[0].ContainerID != "c-run" || report.CorrelatedContainers[0].PlatformSource != "container_explicit" || report.CorrelatedContainers[0].MatchedDigest != manifestDigest {
		t.Fatalf("unexpected correlated containers: %+v", report.CorrelatedContainers)
	}

	code, out, errOut = runK8sOCICLI(t, "", append(append([]string(nil), baseArgs...), "--correlate-containers", runningTargets)...)
	if code != 0 {
		t.Fatalf("correlated table exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"Digest Verified: true", "Correlation: correlated (verified_manifest_digest_and_platform_match)", "c-run", "linux/amd64", "LIMITATION: "} {
		if !strings.Contains(out, want) {
			t.Fatalf("correlated table missing %q:\n%s", want, out)
		}
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "stopped",
			body: fmt.Sprintf(`[{"host_id":"h1","container_id":"c-stop","state":"exited","image_digest":%q,"platform":"linux/amd64"}]`, manifestDigest),
		},
		{
			name: "wrong-platform",
			body: fmt.Sprintf(`[{"host_id":"h1","container_id":"c-arm","state":"running","image_digest":%q,"platform":"linux/arm64"}]`, manifestDigest),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targets := writeK8sOCIFile(t, tc.name+".json", tc.body)
			code, out, errOut := runK8sOCICLI(t, "", append(append([]string(nil), baseArgs...), "--correlate-containers", targets, "--json")...)
			if code != 0 {
				t.Fatalf("uncorrelated scan exit=%d stderr=%s\n%s", code, errOut, out)
			}
			var report oci.ScanReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("decode uncorrelated report: %v\n%s", err, out)
			}
			if !report.DigestVerified || report.CorrelationStatus != "uncorrelated" || report.CorrelationReason != "no_matching_running_container_digest_and_platform" || len(report.CorrelatedContainers) != 0 {
				t.Fatalf("unexpected uncorrelated report: status=%q reason=%q containers=%+v", report.CorrelationStatus, report.CorrelationReason, report.CorrelatedContainers)
			}
		})
	}

	snapshotPath := writeK8sOCIFile(t, "snapshot.json", fmt.Sprintf(`{
  "host_id": "h1",
  "facts": {
    "host": {"hostname": "edge-1", "os": "linux", "arch": "x86_64"},
    "docker": {
      "available": true,
      "containers": [
        {"id": "c-snap-run", "name": "web", "image": "example.local/app:1.0", "image_digest": %q, "state": "running"},
        {"id": "c-snap-stop", "name": "old", "image": "example.local/app:1.0", "image_digest": %q, "state": "exited"}
      ]
    }
  }
}`, manifestDigest, manifestDigest))
	code, out, errOut = runK8sOCICLI(t, "", append(append([]string(nil), baseArgs...), "--correlate-containers", snapshotPath, "--json")...)
	if code != 0 {
		t.Fatalf("snapshot correlate exit=%d stderr=%s\n%s", code, errOut, out)
	}
	report = oci.ScanReport{}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode snapshot correlated report: %v\n%s", err, out)
	}
	if !report.DigestVerified || report.CorrelationStatus != "correlated" || len(report.CorrelatedContainers) != 1 {
		t.Fatalf("snapshot correlation failed: verified=%t status=%q containers=%+v", report.DigestVerified, report.CorrelationStatus, report.CorrelatedContainers)
	}
	correlated := report.CorrelatedContainers[0]
	if correlated.ContainerID != "c-snap-run" || correlated.Hostname != "edge-1" || correlated.Platform != "linux/amd64" || correlated.PlatformSource != "host_inferred" {
		t.Fatalf("unexpected snapshot correlation: %+v", correlated)
	}
}

func TestOCIScanHubCacheFlagsAndMetadataPreservation(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + strings.Repeat("a", 64)
	hubResp := oci.ScanReport{
		Image:               oci.ImageMetadata{Reference: "example.local/app@" + digest, Digest: digest, OS: "linux", Arch: "amd64"},
		Complete:            true,
		Packages:            []oci.ImagePackage{},
		Vulnerabilities:     []oci.ImageVulnerability{},
		DigestVerified:      true,
		FindingOrigin:       oci.FindingOriginOCIImage,
		CacheHit:            true,
		AdvisoryReevaluated: true,
	}
	hub := newOCIFakeHub(t, hubResp)
	targetsPath := writeK8sOCIFile(t, "targets.json", fmt.Sprintf(`[{"host_id":"h1","container_id":"c1","state":"running","image_digest":%q,"platform":"linux/amd64"}]`, digest))

	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "example.local/app@"+digest,
		"--platform", "linux/amd64", "--hub", "--use-cache",
		"--correlate-containers", targetsPath, "--correlate-workspace",
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub use-cache exit=%d stderr=%s\n%s", code, errOut, out)
	}
	var report oci.ScanReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode use-cache report: %v\n%s", err, out)
	}
	if !report.CacheHit || !report.AdvisoryReevaluated {
		t.Fatalf("cache flags missing: %+v", report)
	}
	reqs, _ := hub.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("hub calls = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if !req.UseDigestCache || req.ReevaluateCached || req.Platform != "linux/amd64" ||
		req.Registry != "example.local" || req.Repository != "app" || req.ImageDigest != digest ||
		!req.CorrelateWorkspaceContainers || len(req.CorrelateContainers) != 1 || req.CorrelateContainers[0].ContainerID != "c1" {
		t.Fatalf("unexpected use-cache hub request: %+v", req)
	}

	code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "--platform", "linux/amd64", "--hub", "--reevaluate-cached",
		"--registry", "example.local", "--repository", "org/app", "--digest", digest,
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub reevaluate exit=%d stderr=%s", code, errOut)
	}
	reqs, _ = hub.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("hub calls = %d, want 2", len(reqs))
	}
	req = reqs[1]
	if !req.ReevaluateCached || req.UseDigestCache || req.Platform != "linux/amd64" ||
		req.Registry != "example.local" || req.Repository != "org/app" || req.ImageDigest != digest || req.ImageRef != "" {
		t.Fatalf("unexpected reevaluate hub request: %+v", req)
	}

	code, out, errOut = runK8sOCICLI(t, "", "oci", "scan", "--platform", "linux/amd64", "--hub", "--reevaluate-cached",
		"--registry", "example.local", "--repository", "org/app", "--digest", digest,
		"--url", hub.server.URL, "--key", "test-key")
	if code != 0 {
		t.Fatalf("hub reevaluate table exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{"Cache Hit: true", "Advisory Reevaluated: true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("reevaluate table missing %q:\n%s", want, out)
		}
	}

	code, _, errOut = runK8sOCICLI(t, "", "oci", "scan", "--platform", "linux/amd64", "--hub", "--use-cache",
		"--registry", "docker.io", "--repository", "library/alpine", "--digest", digest,
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("docker.io explicit registry exit=%d stderr=%s", code, errOut)
	}

	layoutDir := t.TempDir()
	writeK8sOCILayout(t, layoutDir, "example.local/app:1.0")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "use-cache without hub", args: []string{"oci", "scan", "example.local/app@" + digest, "--platform", "linux/amd64", "--use-cache"}},
		{name: "reevaluate without hub", args: []string{"oci", "scan", "example.local/app@" + digest, "--platform", "linux/amd64", "--reevaluate-cached"}},
		{name: "correlate-workspace without hub", args: []string{"oci", "scan", "--layout", layoutDir, "--correlate-workspace"}},
		{name: "correlate-workspace with archive", args: []string{"oci", "scan", "--archive", "a.tar", "--hub", "--correlate-workspace"}},
		{name: "correlate-workspace with layout", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--correlate-workspace"}},
		{name: "ambiguous single-label registry", args: []string{"oci", "scan", "--platform", "linux/amd64", "--hub", "--use-cache", "--registry", "myreg", "--repository", "org/app", "--digest", digest}},
		{name: "use-cache with layout", args: []string{"oci", "scan", "--layout", layoutDir, "--hub", "--use-cache", "--platform", "linux/amd64"}},
		{name: "reevaluate with archive", args: []string{"oci", "scan", "--archive", "a.tar", "--hub", "--reevaluate-cached", "--platform", "linux/amd64", "--registry", "example.local", "--repository", "app", "--digest", digest}},
		{name: "use-cache missing platform", args: []string{"oci", "scan", "example.local/app@" + digest, "--hub", "--use-cache"}},
		{name: "reevaluate missing platform", args: []string{"oci", "scan", "example.local/app@" + digest, "--hub", "--reevaluate-cached"}},
		{name: "use-cache tag ref", args: []string{"oci", "scan", "example.local/app:1.0", "--platform", "linux/amd64", "--hub", "--use-cache"}},
		{name: "reevaluate missing digest", args: []string{"oci", "scan", "--platform", "linux/amd64", "--hub", "--reevaluate-cached", "--registry", "example.local", "--repository", "app"}},
		{name: "cache flags without cache mode", args: []string{"oci", "scan", "example.local/app:1.0", "--platform", "linux/amd64", "--hub", "--registry", "example.local"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string(nil), tc.args...), "--url", hub.server.URL, "--key", "test-key", "--json")
			code, _, errOut := runK8sOCICLI(t, "", args...)
			if code != 2 {
				t.Fatalf("exit=%d want 2 stderr=%s", code, errOut)
			}
		})
	}
}

func TestOCIScanHubArchivePreservesLocalMetadata(t *testing.T) {
	t.Parallel()
	nonEmptyTar := writeK8sOCIDockerSaveArchive(t, []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
		{name: "var/lib/dpkg/status", body: []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.0.1\nArchitecture: amd64\nOrigin: Ubuntu\n\n")},
	})
	emptyTar := writeK8sOCIDockerSaveArchive(t, []k8sOCITestFile{
		{name: "etc/os-release", body: []byte("ID=ubuntu\nVERSION_ID=\"22.04\"\n")},
	})
	hub := newOCIFakeHub(t, oci.ScanReport{
		Complete: true,
		Summary:  oci.ScanSummary{TotalPackages: 1},
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}},
	})
	check := func(t *testing.T, raw string) {
		t.Helper()
		if !strings.Contains(raw, `"digest_verified": false`) || !strings.Contains(raw, `"correlation_status": "uncorrelated"`) {
			t.Fatalf("JSON missing honest docker-save metadata:\n%s", raw)
		}
		var report oci.ScanReport
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			t.Fatalf("decode hub archive report: %v\n%s", err, raw)
		}
		if report.DigestVerified || report.CorrelationStatus != "uncorrelated" || report.CorrelationReason != "docker_save_missing_verified_manifest_digest" {
			t.Fatalf("local docker-save metadata not preserved: %+v", report)
		}
		if report.FindingOrigin != "oci_image" || len(report.Limitations) != 2 {
			t.Fatalf("local finding identity not preserved: origin=%q limitations=%v", report.FindingOrigin, report.Limitations)
		}
	}

	code, out, errOut := runK8sOCICLI(t, "", "oci", "scan", "--archive", nonEmptyTar, "--hub",
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub non-empty archive exit=%d stderr=%s\n%s", code, errOut, out)
	}
	check(t, out)
	reqs, _ := hub.snapshot()
	if len(reqs) != 1 || len(reqs[0].Packages) != 1 {
		t.Fatalf("unexpected non-empty hub request: %+v", reqs)
	}

	code, out, errOut = runK8sOCICLI(t, "", "oci", "scan", "--archive", emptyTar, "--hub",
		"--url", hub.server.URL, "--key", "test-key", "--json")
	if code != 0 {
		t.Fatalf("hub empty archive exit=%d stderr=%s\n%s", code, errOut, out)
	}
	check(t, out)
	reqs, _ = hub.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("empty archive should not call hub, got %d calls", len(reqs))
	}
}

func TestK8sScanCLIGraphTruncationMarksIncomplete(t *testing.T) {
	t.Parallel()
	const podCount = 501
	pods := make([]k8s.Pod, 0, podCount)
	for i := 0; i < podCount; i++ {
		pods = append(pods, k8s.Pod{
			Name:               fmt.Sprintf("pod-%03d", i),
			Namespace:          "prod",
			ServiceAccountName: "shared-sa",
			Labels:             map[string]string{"app": "web"},
		})
	}
	snap := k8s.ClusterSnapshot{
		ClusterName: "prod",
		Pods:        pods,
		Services: []k8s.Service{{
			Name: "web-lb", Namespace: "prod", Type: "LoadBalancer", Selector: map[string]string{"app": "web"},
		}},
		ClusterRoleBindings: []k8s.RBACBinding{{
			Name: "shared-admin", RoleKind: "ClusterRole", RoleName: "cluster-admin",
			Subjects: []k8s.RBACSubject{{Kind: "ServiceAccount", Name: "shared-sa", Namespace: "prod"}},
		}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	snapshotPath := writeK8sOCIFile(t, "truncated-snapshot.json", string(raw))
	code, out, errOut := runK8sOCICLI(t, "", "k8s", "scan", "--snapshot", snapshotPath, "--json")
	if code != 0 && code != 1 {
		t.Fatalf("scan exit=%d stderr=%s", code, errOut)
	}
	var resp api.K8sEvaluateResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode output: %v\n%s", err, out)
	}
	if resp.Complete {
		t.Fatalf("expected Complete=false on graph truncation: %+v", resp)
	}
	foundWarning := false
	for _, warning := range resp.Warnings {
		if strings.Contains(warning, "attack graph correlation reached safety bounds") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing graph truncation warning: %v", resp.Warnings)
	}
}
