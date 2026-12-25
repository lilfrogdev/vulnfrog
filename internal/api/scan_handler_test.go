package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func newScanHandlerServer(t *testing.T, triage *analyzer.TriageEngine) (*Server, *sqlite.SQLiteStore) {
	t.Helper()
	return newScanHandlerServerWithOptions(t, Options{
		Analyzer:               analyzer.New(nil),
		Triage:                 triage,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
}

func newScanHandlerServerWithOptions(t *testing.T, opts Options) (*Server, *sqlite.SQLiteStore) {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	opts.Store = st
	opts.Auth = auth.NewLocalAdminAuth(st, "test-session-secret", false)
	if opts.Analyzer == nil {
		opts.Analyzer = analyzer.New(nil)
	}
	opts.DisableRateLimit = true
	opts.DisableOutboxWorkers = true
	opts.DisableAnalysisWorkers = true
	return NewServer(opts), st
}

func newScanSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	privPEM, _, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("generate bundle key: %v", err)
	}
	priv, err := analyzer.ParseBundlePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("parse bundle private key: %v", err)
	}
	return priv
}

func writeScanSignedBundle(t *testing.T, priv *ecdsa.PrivateKey, bundlePath string, data []byte, signedAt time.Time) {
	t.Helper()
	if err := os.WriteFile(bundlePath, data, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	sig, _, err := analyzer.SignOfflineBundleBytes(data, priv, signedAt)
	if err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), sig, 0o600); err != nil {
		t.Fatalf("write bundle signature: %v", err)
	}
}

func decodeScanResponse(t *testing.T, rr *httptest.ResponseRecorder) externalscan.EvaluateResponse {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp externalscan.EvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode scan response: %v", err)
	}
	return resp
}

func scanPrincipal(perms ...string) *auth.Principal {
	p := &auth.Principal{
		Kind:        auth.PrincipalAPIKey,
		ID:          "key_scan",
		WorkspaceID: models.DefaultWorkspaceID,
		Permissions: perms,
	}
	p.IndexPermissions()
	return p
}

func postScan(t *testing.T, s *Server, p *auth.Principal, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scans/evaluate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.handleEvaluateScan(rr, req, p)
	return rr
}

func encodeScanRequest(t *testing.T, req externalscan.EvaluateRequest) []byte {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scanSARIF(ruleID string, score string, purl string) json.RawMessage {
	props := map[string]any{"security-severity": score}
	resultProps := map[string]any{}
	if purl != "" {
		resultProps["purl"] = purl
	}
	doc := map[string]any{
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name":  "trivy",
				"rules": []map[string]any{{"id": ruleID, "properties": props}},
			}},
			"results": []map[string]any{{
				"ruleId":     ruleID,
				"ruleIndex":  0,
				"level":      "error",
				"message":    map[string]any{"text": "Package: openssl\nInstalled Version: 3.0.7\nFixed Version: 3.0.8"},
				"properties": resultProps,
			}},
		}},
	}
	b, _ := json.Marshal(doc)
	return b
}

func scanBundleBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"advisories": []models.TriageAdvisory{{
			ID:       "CVE-2025-1111",
			Summary:  "rpm issue",
			Severity: models.SeverityCritical,
			AffectedPackages: []models.AdvisoryAffectedPackage{{
				Name: "openssl", Ecosystem: "Red Hat:9.2", Versions: []string{"3.0.7-24.el9"}, Fixed: "3.0.7-25.el9",
			}},
		}},
		"kev_cves": []string{"CVE-2025-1111"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func scanBundle(t *testing.T) *analyzer.OfflineBundle {
	t.Helper()
	bundle, err := analyzer.ParseOfflineBundle(scanBundleBytes(t))
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	return bundle
}

func TestHandleEvaluateScanSARIFPassFail(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServer(t, nil)
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)

	failBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: scanSARIF("CVE-2025-0001", "9.8", "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"),
	})
	rr := postScan(t, s, p, failBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("fail status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp externalscan.EvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Decision != externalscan.DecisionFail || len(resp.Violations) != 1 || resp.ReportDigest == "" {
		t.Fatalf("fail resp=%+v", resp)
	}

	passBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Policy: externalscan.Policy{FailOn: models.SeverityCritical},
		Report: scanSARIF("CVE-2025-0002", "5.0", "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"),
	})
	rr = postScan(t, s, p, passBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("pass status=%d body=%s", rr.Code, rr.Body.String())
	}
	resp = externalscan.EvaluateResponse{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Decision != externalscan.DecisionPass || !resp.Complete || len(resp.Violations) != 0 {
		t.Fatalf("pass resp=%+v", resp)
	}
}

func TestHandleEvaluateScanCycloneDXWithOfflineBundle(t *testing.T) {
	bundle := scanBundle(t)
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true, OfflineBundle: bundle})
	s, _ := newScanHandlerServer(t, triage)
	origLookup := offlineBundleLookup
	offlineBundleLookup = func(*Server) *analyzer.OfflineBundle { return bundle }
	t.Cleanup(func() { offlineBundleLookup = origLookup })
	s.bundleSHA256 = "sha256:bundle"
	s.bundleLoaded = true
	s.bundleVerified = true
	s.offlineBundlePath = "bundle"
	s.airgapMode = true
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)

	report := json.RawMessage(`{
	  "bomFormat":"CycloneDX","specVersion":"1.5",
	  "components":[{"bom-ref":"c1","type":"library","name":"openssl","version":"3.0.7-24.el9","purl":"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2"}]
	}`)
	rr := postScan(t, s, p, encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: report,
	}))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp externalscan.EvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Complete || resp.Decision != externalscan.DecisionFail || len(resp.Violations) != 1 {
		t.Fatalf("resp=%+v", resp)
	}
	if resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "signed_bundle" || resp.AdvisorySource.Digest != "sha256:bundle" {
		t.Fatalf("advisory source=%+v", resp.AdvisorySource)
	}

	s.bundleVerified = false
	if !s.airgapMode || s.bundleSHA256 == "" {
		t.Fatal("unverified bundle subcase must keep airgap mode and bundle digest configured")
	}
	rr = postScan(t, s, p, encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: report,
	}))
	if rr.Code != http.StatusOK {
		t.Fatalf("unverified bundle status=%d body=%s", rr.Code, rr.Body.String())
	}
	resp = externalscan.EvaluateResponse{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Complete || len(resp.Violations) != 0 || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "none" {
		t.Fatalf("unverified bundle resp=%+v", resp)
	}

	offlineBundleLookup = func(*Server) *analyzer.OfflineBundle { return nil }
	rr = postScan(t, s, p, encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Report: report,
	}))
	if rr.Code != http.StatusOK {
		t.Fatalf("no bundle status=%d body=%s", rr.Code, rr.Body.String())
	}
	resp = externalscan.EvaluateResponse{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Complete || resp.Decision != externalscan.DecisionFail {
		t.Fatalf("no bundle resp=%+v", resp)
	}
}

func TestHandleEvaluateScanOfflineBundleExpiryHealthAndRecovery(t *testing.T) {
	t.Parallel()
	priv := newScanSigningKey(t)
	bundleData := scanBundleBytes(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	writeScanSignedBundle(t, priv, bundlePath, bundleData, signedAt)
	now := signedAt.Add(10 * time.Minute)
	s, _ := newScanHandlerServerWithOptions(t, Options{
		AirgapMode:          true,
		OfflineBundlePath:   bundlePath,
		OfflineBundlePubKey: &priv.PublicKey,
		OfflineBundleMaxAge: maxAge,
		Now:                 func() time.Time { return now },
	})
	if s.advisoryRefreshInterval != 0 {
		t.Fatalf("test requires automatic advisory refresh disabled, got %s", s.advisoryRefreshInterval)
	}
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)
	cdxBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: json.RawMessage(`{
		  "bomFormat":"CycloneDX","specVersion":"1.5",
		  "components":[{"bom-ref":"c1","type":"library","name":"openssl","version":"3.0.7-24.el9","purl":"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2"}]
		}`),
	})
	sarifBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Policy: externalscan.Policy{FailOn: models.SeverityCritical, FailOnKEV: true},
		Report: scanSARIF("CVE-2025-1111", "2.0", ""),
	})

	resp := decodeScanResponse(t, postScan(t, s, p, cdxBody))
	if resp.Complete || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "none" {
		t.Fatalf("scan before bundle load resp=%+v", resp)
	}

	if _, err := s.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("initial bundle reload: %v", err)
	}
	resp = decodeScanResponse(t, postScan(t, s, p, cdxBody))
	if !resp.Complete || resp.Decision != externalscan.DecisionFail || len(resp.Violations) != 1 {
		t.Fatalf("verified CycloneDX resp=%+v", resp)
	}
	sum := sha256.Sum256(bundleData)
	digest := hex.EncodeToString(sum[:])
	if resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "signed_bundle" || resp.AdvisorySource.Digest != digest {
		t.Fatalf("verified CycloneDX advisory source=%+v, want signed_bundle %s", resp.AdvisorySource, digest)
	}
	sarifResp := decodeScanResponse(t, postScan(t, s, p, sarifBody))
	if !sarifResp.Complete || sarifResp.Decision != externalscan.DecisionFail || len(sarifResp.Violations) != 1 || !sarifResp.Violations[0].KEV {
		t.Fatalf("fresh SARIF fail_on_kev resp=%+v", sarifResp)
	}

	now = signedAt.Add(maxAge + time.Minute)
	adv := s.AdvisoryHealth()
	if adv.Status != models.AdvisoryStatusDegraded || !strings.Contains(adv.LastError, "expired") {
		t.Fatalf("AdvisoryHealth with expired bundle = %+v, want degraded expiry", adv)
	}
	_, health := s.evaluateHealth(context.Background(), false)
	if health["advisory_status"] != models.AdvisoryStatusDegraded || health["offline_bundle_expired"] != true {
		t.Fatalf("health with expired bundle = %+v, want degraded expired", health)
	}
	resp = decodeScanResponse(t, postScan(t, s, p, cdxBody))
	if resp.Complete || len(resp.Violations) != 0 || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "none" {
		t.Fatalf("expired CycloneDX resp=%+v", resp)
	}
	sarifResp = decodeScanResponse(t, postScan(t, s, p, sarifBody))
	if sarifResp.Complete || sarifResp.Decision != externalscan.DecisionFail || len(sarifResp.Violations) != 0 {
		t.Fatalf("expired SARIF fail_on_kev default resp=%+v, want incomplete fail", sarifResp)
	}
	foundKEVWarning := false
	for _, w := range sarifResp.Warnings {
		if strings.Contains(w, "expired") && strings.Contains(w, "KEV") {
			foundKEVWarning = true
		}
	}
	if !foundKEVWarning {
		t.Fatalf("expired SARIF fail_on_kev warnings=%+v, want expired KEV coverage warning", sarifResp.Warnings)
	}
	noFail := false
	sarifUnknownBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Policy: externalscan.Policy{FailOn: models.SeverityCritical, FailOnKEV: true, FailOnUnknown: &noFail},
		Report: scanSARIF("CVE-2025-1111", "2.0", ""),
	})
	sarifResp = decodeScanResponse(t, postScan(t, s, p, sarifUnknownBody))
	if sarifResp.Complete || sarifResp.Decision != externalscan.DecisionUnknown || len(sarifResp.Violations) != 0 {
		t.Fatalf("expired SARIF fail_on_kev fail_on_unknown=false resp=%+v, want incomplete unknown", sarifResp)
	}

	freshAt := now
	writeScanSignedBundle(t, priv, bundlePath, bundleData, freshAt)
	if _, err := s.ReevaluateWorkspace(context.Background(), models.DefaultWorkspaceID); err != nil {
		t.Fatalf("fresh bundle reload: %v", err)
	}
	adv = s.AdvisoryHealth()
	if adv.Status != models.AdvisoryStatusAirgap || adv.LastError != "" {
		t.Fatalf("AdvisoryHealth after recovery = %+v, want airgap", adv)
	}
	_, health = s.evaluateHealth(context.Background(), false)
	if health["advisory_status"] != models.AdvisoryStatusAirgap || health["offline_bundle_expired"] != false || health["offline_bundle_signed_at"] != freshAt.Format(time.RFC3339) {
		t.Fatalf("health after recovery = %+v", health)
	}
	resp = decodeScanResponse(t, postScan(t, s, p, cdxBody))
	if !resp.Complete || len(resp.Violations) != 1 || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "signed_bundle" {
		t.Fatalf("recovered CycloneDX resp=%+v", resp)
	}
	sarifResp = decodeScanResponse(t, postScan(t, s, p, sarifBody))
	if !sarifResp.Complete || sarifResp.Decision != externalscan.DecisionFail || len(sarifResp.Violations) != 1 || !sarifResp.Violations[0].KEV {
		t.Fatalf("recovered SARIF fail_on_kev resp=%+v", sarifResp)
	}
}

func TestHandleEvaluateScanLiveCorrelationPermissions(t *testing.T) {
	t.Parallel()
	s, st := newScanHandlerServer(t, nil)
	ctx := context.Background()
	now := time.Now().UTC()
	digest := "sha256:" + strings.Repeat("a", 64)
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_scan", WorkspaceID: models.DefaultWorkspaceID, Hostname: "prod-1",
		Status: models.HostStatusOnline, CreatedAt: now, LastHeartbeatAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_scan", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_scan",
		CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "prod-1"},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{
				ID: "ctr_scan", Name: "web", Image: "nginx:latest", ImageDigest: digest,
			}}},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.7", Arch: "x86_64", Ecosystem: "Red Hat"}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	body := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format:        externalscan.FormatTrivySARIF,
		Subject:       &externalscan.Subject{Kind: "oci-manifest", Digest: digest},
		CorrelateLive: true,
		Report:        scanSARIF("CVE-2025-0001", "9.8", "pkg:rpm/redhat/openssl@3.0.7?arch=x86_64"),
	})

	for _, perms := range [][]string{
		{models.PermHostsRead},
		{models.PermFindingsRead},
		{},
	} {
		rr := postScan(t, s, scanPrincipal(perms...), body)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("perms %v status=%d body=%s", perms, rr.Code, rr.Body.String())
		}
	}

	rr := postScan(t, s, scanPrincipal(models.PermHostsRead, models.PermFindingsRead), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp externalscan.EvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	foundDigest := false
	foundPkg := false
	for _, m := range resp.Matches {
		if m.Confidence == externalscan.ConfidenceExactDigest && m.ContainerID == "ctr_scan" && m.ImageDigest == digest {
			foundDigest = true
		}
		if m.Confidence == externalscan.ConfidenceExactPackage && m.PackageName == "openssl" {
			foundPkg = true
		}
	}
	if !foundDigest || !foundPkg {
		t.Fatalf("matches=%+v", resp.Matches)
	}
	if resp.Overlay == nil || resp.Overlay.Source != "external_scan" {
		t.Fatalf("overlay=%+v", resp.Overlay)
	}
	if len(resp.Violations) != 1 || !resp.Violations[0].LiveMatched {
		t.Fatalf("violations=%+v", resp.Violations)
	}

	if rr := postScan(t, s, nil, body); rr.Code != http.StatusUnauthorized {
		t.Fatalf("nil principal status=%d", rr.Code)
	}
	noWS := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)
	noWS.WorkspaceID = ""
	if rr := postScan(t, s, noWS, body); rr.Code != http.StatusForbidden {
		t.Fatalf("missing workspace status=%d", rr.Code)
	}
}

func TestHandleEvaluateScanPayloadAndJSONLimits(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServer(t, nil)
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)

	oversized := bytes.Repeat([]byte(" "), externalscan.MaxPayloadBytes+1)
	if rr := postScan(t, s, p, oversized); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status=%d body=%s", rr.Code, rr.Body.String())
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(bytes.Repeat([]byte("a"), externalscan.MaxPayloadBytes+1024))
	_ = gz.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/scans/evaluate", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Encoding", "gzip")
	rr := httptest.NewRecorder()
	s.handleEvaluateScan(rr, req, p)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip bomb status=%d body=%s", rr.Code, rr.Body.String())
	}

	deep := strings.Repeat(`{"a":`, externalscan.MaxJSONDepth+5) + `1` + strings.Repeat(`}`, externalscan.MaxJSONDepth+5)
	if rr := postScan(t, s, p, []byte(deep)); rr.Code != http.StatusBadRequest {
		t.Fatalf("deep JSON status=%d body=%s", rr.Code, rr.Body.String())
	}

	malformed := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Report: json.RawMessage(`{"version":"2.1.0","runs":[]}`),
	})
	if rr := postScan(t, s, p, append(malformed, []byte(" trailing")...)); rr.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON status=%d body=%s", rr.Code, rr.Body.String())
	}

	unsupported := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: "unknown-format",
		Report: json.RawMessage(`{}`),
	})
	if rr := postScan(t, s, p, unsupported); rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported format status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestHandleEvaluateScanIsStateless(t *testing.T) {
	t.Parallel()
	s, st := newScanHandlerServer(t, nil)
	ctx := context.Background()
	now := time.Now().UTC()
	digest := "sha256:" + strings.Repeat("c", 64)
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_state", WorkspaceID: models.DefaultWorkspaceID, Hostname: "prod-state",
		Status: models.HostStatusOnline, CreatedAt: now, LastHeartbeatAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_state", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_state",
		CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:   models.HostMetadata{Hostname: "prod-state"},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{{ID: "ctr_state", Name: "web", ImageDigest: digest}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, "hst_state", []models.Finding{{
		ID: "fnd_state", WorkspaceID: models.DefaultWorkspaceID, HostID: "hst_state", Hostname: "prod-state",
		SnapshotID: "snap_state", Fingerprint: "fp-state", Category: models.CategoryCVE,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "seed",
		FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatal(err)
	}
	beforeHosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	beforeFindings, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	beforeSnaps, err := st.GetLatestSnapshots(ctx, models.DefaultWorkspaceID, []string{"hst_state"})
	if err != nil {
		t.Fatal(err)
	}

	body := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format:        externalscan.FormatTrivySARIF,
		Subject:       &externalscan.Subject{Digest: digest},
		CorrelateLive: true,
		Report:        scanSARIF("CVE-2025-0001", "9.8", ""),
	})
	rr := postScan(t, s, scanPrincipal(models.PermHostsRead, models.PermFindingsRead), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	afterHosts, _ := st.ListHosts(ctx, models.DefaultWorkspaceID)
	afterFindings, _ := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{})
	afterSnaps, _ := st.GetLatestSnapshots(ctx, models.DefaultWorkspaceID, []string{"hst_state"})
	if len(afterHosts) != len(beforeHosts) || len(afterFindings) != len(beforeFindings) {
		t.Fatalf("store mutated: hosts %d->%d findings %d->%d", len(beforeHosts), len(afterHosts), len(beforeFindings), len(afterFindings))
	}
	if len(afterSnaps) != len(beforeSnaps) {
		t.Fatalf("snapshots mutated: %d->%d", len(beforeSnaps), len(afterSnaps))
	}
}

func TestHandleEvaluateScanConcurrentBundleReloadProvenance(t *testing.T) {
	t.Parallel()
	privPEM, pubPEM, _, err := analyzer.GenerateBundleKeyPair()
	if err != nil {
		t.Fatalf("GenerateBundleKeyPair: %v", err)
	}
	priv, err := analyzer.ParseBundlePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParseBundlePrivateKeyPEM: %v", err)
	}
	keyring, err := analyzer.ParseBundlePublicKeyringPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseBundlePublicKeyringPEM: %v", err)
	}
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")

	makeBundle := func(cveID string) []byte {
		raw, err := json.Marshal(map[string]any{
			"advisories": []models.TriageAdvisory{{
				ID:       cveID,
				Summary:  "rpm issue",
				Severity: models.SeverityCritical,
				AffectedPackages: []models.AdvisoryAffectedPackage{{
					Name: "openssl", Ecosystem: "Red Hat:9.2", Versions: []string{"3.0.7-24.el9"}, Fixed: "3.0.7-25.el9",
				}},
			}},
			"kev_cves": []string{cveID},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	bundleAJSON := makeBundle("CVE-2025-1111")
	bundleBJSON := makeBundle("CVE-2025-2222")
	sumA := sha256.Sum256(bundleAJSON)
	sumB := sha256.Sum256(bundleBJSON)
	shaA := hex.EncodeToString(sumA[:])
	shaB := hex.EncodeToString(sumB[:])

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if err := os.WriteFile(bundlePath, bundleAJSON, 0o600); err != nil {
		t.Fatalf("write bundle A: %v", err)
	}
	sigA, _, err := analyzer.SignOfflineBundleBytes(bundleAJSON, priv, now)
	if err != nil {
		t.Fatalf("SignOfflineBundleBytes A: %v", err)
	}
	if err := os.WriteFile(analyzer.DefaultBundleSignaturePath(bundlePath), sigA, 0o600); err != nil {
		t.Fatalf("write sig A: %v", err)
	}
	initial, err := analyzer.LoadOfflineBundleWithOptions(bundlePath, analyzer.BundleLoadOptions{
		Keyring:          keyring,
		RequireSignature: true,
		MaxAge:           time.Hour,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("LoadOfflineBundleWithOptions: %v", err)
	}
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true, OfflineBundle: initial.Bundle})
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:               analyzer.New(nil),
		Triage:                 triage,
		AirgapMode:             true,
		OfflineBundlePath:      bundlePath,
		OfflineBundleKeyring:   keyring,
		OfflineBundleSHA256:    initial.BundleSHA256,
		OfflineBundleKeyID:     initial.KeyID,
		OfflineBundleSignedAt:  initial.SignedAt,
		OfflineBundleVerified:  initial.Verified,
		OfflineBundleMaxAge:    time.Hour,
		Now:                    func() time.Time { return now },
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)
	report := json.RawMessage(`{
	  "bomFormat":"CycloneDX","specVersion":"1.5",
	  "components":[{"bom-ref":"c1","type":"library","name":"openssl","version":"3.0.7-24.el9","purl":"pkg:rpm/redhat/openssl@3.0.7-24.el9?arch=x86_64&distro=rhel-9.2"}]
	}`)
	reqBody := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: report,
	})

	sigB, _, err := analyzer.SignOfflineBundleBytes(bundleBJSON, priv, now)
	if err != nil {
		t.Fatalf("SignOfflineBundleBytes B: %v", err)
	}
	writeAndReload := func(payload, sig []byte) error {
		tmpBundle := filepath.Join(dir, "bundle.tmp")
		tmpSig := filepath.Join(dir, "bundle.sig.tmp")
		if err := os.WriteFile(tmpBundle, payload, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(tmpSig, sig, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmpBundle, bundlePath); err != nil {
			return err
		}
		if err := os.Rename(tmpSig, analyzer.DefaultBundleSignaturePath(bundlePath)); err != nil {
			return err
		}
		used, err := s.reloadOfflineBundleIfChanged()
		if err != nil {
			return err
		}
		if !used {
			return errors.New("reload returned used=false")
		}
		return nil
	}

	done := make(chan struct{})
	failCh := make(chan struct{})
	var failOnce sync.Once
	signalFail := func() { failOnce.Do(func() { close(failCh) }) }
	seenACh := make(chan struct{})
	seenBCh := make(chan struct{})
	var seenAOnce, seenBOnce sync.Once
	var seenA, seenB atomic.Int64

	waitSeen := func(ch <-chan struct{}, label string) bool {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		select {
		case <-ch:
			return true
		case <-failCh:
			return false
		case <-timer.C:
			t.Errorf("timed out waiting for scans to observe %s", label)
			signalFail()
			return false
		}
	}

	var reloadWG sync.WaitGroup
	reloadWG.Add(1)
	go func() {
		defer reloadWG.Done()
		defer close(done)
		if !waitSeen(seenACh, "bundle A") {
			return
		}
		if err := writeAndReload(bundleBJSON, sigB); err != nil {
			t.Errorf("reload to bundle B: %v", err)
			signalFail()
			return
		}
		if !waitSeen(seenBCh, "bundle B") {
			return
		}
		for i := 0; i < 20; i++ {
			payload, sig := bundleAJSON, sigA
			if i%2 == 1 {
				payload, sig = bundleBJSON, sigB
			}
			if err := writeAndReload(payload, sig); err != nil {
				t.Errorf("reload iteration %d: %v", i, err)
				signalFail()
				return
			}
		}
	}()

	var scanWG sync.WaitGroup
	for g := 0; g < 4; g++ {
		scanWG.Add(1)
		go func() {
			defer scanWG.Done()
			for {
				select {
				case <-done:
					return
				case <-failCh:
					return
				default:
				}
				rr := postScan(t, s, p, reqBody)
				if rr.Code != http.StatusOK {
					t.Errorf("scan status=%d body=%s", rr.Code, rr.Body.String())
					signalFail()
					return
				}
				var resp externalscan.EvaluateResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
					t.Errorf("decode scan resp: %v", err)
					signalFail()
					return
				}
				if !resp.Complete || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "signed_bundle" || len(resp.Violations) != 1 {
					t.Errorf("unexpected scan resp: %+v", resp)
					signalFail()
					return
				}
				gotDigest := resp.AdvisorySource.Digest
				gotCVE := resp.Violations[0].ID
				switch gotDigest {
				case shaA:
					if gotCVE != "CVE-2025-1111" {
						t.Errorf("provenance mismatch: digest=%s violation=%s", gotDigest, gotCVE)
						signalFail()
						return
					}
					seenA.Add(1)
					seenAOnce.Do(func() { close(seenACh) })
				case shaB:
					if gotCVE != "CVE-2025-2222" {
						t.Errorf("provenance mismatch: digest=%s violation=%s", gotDigest, gotCVE)
						signalFail()
						return
					}
					seenB.Add(1)
					seenBOnce.Do(func() { close(seenBCh) })
				default:
					t.Errorf("unexpected digest=%s violation=%s", gotDigest, gotCVE)
					signalFail()
					return
				}
			}
		}()
	}
	reloadWG.Wait()
	scanWG.Wait()
	if seenA.Load() == 0 || seenB.Load() == 0 {
		t.Fatalf("expected scans to observe both bundles: seenA=%d seenB=%d", seenA.Load(), seenB.Load())
	}
}

func TestHandleEvaluateScanAirgapWithoutBundleFailsKEVCoverage(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{AirgapMode: true})
	p := scanPrincipal(models.PermHostsRead, models.PermFindingsRead)
	body := encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatTrivySARIF,
		Policy: externalscan.Policy{FailOn: models.SeverityCritical, FailOnKEV: true},
		Report: scanSARIF("CVE-2025-1111", "2.0", ""),
	})
	resp := decodeScanResponse(t, postScan(t, s, p, body))
	if resp.Complete {
		t.Fatalf("airgap without bundle scan marked complete: %+v", resp)
	}
	if resp.Decision == externalscan.DecisionPass || resp.Decision != externalscan.DecisionFail {
		t.Fatalf("airgap without bundle fail_on_kev decision = %q, want %q", resp.Decision, externalscan.DecisionFail)
	}
	found := false
	for _, w := range resp.Warnings {
		if strings.Contains(w, "airgap") && strings.Contains(w, "KEV") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("airgap without bundle warnings = %+v, want missing verified bundle KEV warning", resp.Warnings)
	}
}
