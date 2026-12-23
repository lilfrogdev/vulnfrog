package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func newScanHandlerServer(t *testing.T, triage *analyzer.TriageEngine) (*Server, *sqlite.SQLiteStore) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	opts := Options{
		Store:                  st,
		Auth:                   a,
		Analyzer:               analyzer.New(nil),
		Triage:                 triage,
		DisableRateLimit:       true,
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	}
	return NewServer(opts), st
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

func scanBundle(t *testing.T) *analyzer.OfflineBundle {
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
	bundle, err := analyzer.ParseOfflineBundle(raw)
	if err != nil {
		t.Fatalf("ParseOfflineBundle: %v", err)
	}
	return bundle
}

func TestHandleEvaluateScanSARIFPassFail(t *testing.T) {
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

	s.airgapMode = false
	s.offlineBundlePath = ""
	rr = postScan(t, s, p, encodeScanRequest(t, externalscan.EvaluateRequest{
		Format: externalscan.FormatCycloneDXJSON,
		Policy: externalscan.Policy{FailOn: models.SeverityHigh},
		Report: report,
	}))
	if rr.Code != http.StatusOK {
		t.Fatalf("unsigned bundle status=%d body=%s", rr.Code, rr.Body.String())
	}
	resp = externalscan.EvaluateResponse{}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Complete || len(resp.Violations) != 0 || resp.AdvisorySource == nil || resp.AdvisorySource.Kind != "none" {
		t.Fatalf("unsigned bundle resp=%+v", resp)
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

func TestHandleEvaluateScanLiveCorrelationPermissions(t *testing.T) {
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
