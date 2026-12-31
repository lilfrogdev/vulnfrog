package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func TestK8sOCIPersistenceAcrossRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "hub.db")
	db, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p := k8sOCIAdminPrincipal()
	p.WorkspaceID = "tenant"
	if err := db.EnsureWorkspace(ctx, models.Workspace{ID: p.WorkspaceID, Name: "Tenant"}); err != nil {
		t.Fatal(err)
	}
	mock := &k8sOCIMockOSV{resp: map[string][]analyzer.Vulnerability{
		"openssl@1.0.0": {{ID: "CVE-2026-0009", Severity: models.SeverityHigh, Summary: "package advisory"}},
	}}
	s := NewServer(Options{
		Store: db, Auth: auth.NewLocalAdminAuth(db, "test-session-secret", false),
		Analyzer: analyzer.New(nil), Triage: offlineTriage(), OCIOnlineOSVQuerier: mock,
		DisableOutboxWorkers: true, DisableAnalysisWorkers: true, DisableRateLimit: true,
	})
	if rr := postK8sEvaluate(t, s, p, []byte(`{"cluster":{"cluster_name":"prod"}}`)); rr.Code != http.StatusOK {
		t.Fatal(rr.Body.String())
	}
	privileged := true
	digest := "sha256:" + strings.Repeat("b", 64)
	req := K8sEvaluateRequest{
		Cluster: &k8s.ClusterSnapshot{
			ClusterName: " prod ", CloudProvider: " EKS ", APIServer: "https://no-persistence.invalid",
			Warnings: []string{"Authorization: Bearer TOPSECRET1234567890"},
			Pods: []k8s.Pod{{Namespace: "prod", Name: "web", HostPID: true, Volumes: []k8s.Volume{{Name: "host", HostPath: "/etc"}},
				Containers: []k8s.Container{{Name: "web", ImageDigest: digest, Image: "ghcr.io/team/web:v1", HostPorts: []int{80}, SecurityContext: &k8s.ContainerSecurityContext{Privileged: &privileged}}},
			}},
		},
		Images: []oci.ScanReport{{
			Image:           oci.ImageMetadata{Digest: digest, Reference: "ghcr.io/team/web:v1"},
			Vulnerabilities: []oci.ImageVulnerability{{VulnID: "CVE-2026-0009", CVEIDs: []string{"CVE-2026-0009"}, Severity: models.SeverityCritical, Package: "openssl", Version: "1.0.0"}},
		}},
		AuditLog: `{"auditID":"audit-1","stage":"ResponseComplete","verb":"create","user":{"username":"alice"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"web"},"responseStatus":{"code":101},"requestObject":{"secret":"raw-audit-input"},"requestReceivedTimestamp":"2026-01-01T00:00:00Z"}`,
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rr := postK8sEvaluate(t, s, p, raw)
	if rr.Code != http.StatusOK {
		t.Fatalf("evaluate %d: %s", rr.Code, rr.Body.String())
	}
	var evaluation K8sEvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &evaluation); err != nil {
		t.Fatal(err)
	}
	if evaluation.ClusterName != "prod" || evaluation.CloudProvider != "eks" || len(evaluation.AttackPaths) == 0 || evaluation.Audit == nil || len(evaluation.Audit.Findings) == 0 {
		t.Fatalf("missing evaluation evidence: %s", rr.Body.String())
	}
	image := OCIScanRequest{
		Registry: "ghcr.io", Repository: "team/web", ImageDigest: strings.ToUpper(digest), Platform: " Linux/AMD64 ",
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Manager: "npm", Ecosystem: "npm"}},
	}
	for _, scan := range []struct {
		digest string
		repo   string
	}{
		{digest: image.ImageDigest, repo: "team/web"},
		{digest: "", repo: "team/web"},
		{digest: "", repo: "team/api"},
	} {
		image.ImageDigest = scan.digest
		image.Repository = scan.repo
		raw, err = json.Marshal(image)
		if err != nil {
			t.Fatal(err)
		}
		if rr := postOCIScan(t, s, p, raw); rr.Code != http.StatusOK {
			t.Fatalf("scan %d: %s", rr.Code, rr.Body.String())
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	result, err := service.LatestK8sPosture(ctx, db, p.WorkspaceID, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if result.Drift == nil || result.Drift.NewFindingCount == 0 || result.Drift.ScoreDelta >= 0 || result.AuditFindingsCount != 1 ||
		result.AttackPathsCount != len(evaluation.AttackPaths) || result.PostureFindingsCount != len(evaluation.Posture.Findings) || result.Audit == nil || len(result.Audit.Findings) != 1 || result.Audit.Findings[0].User != "alice" {
		t.Fatalf("persisted evaluation=%+v", result)
	}
	var paths []models.AttackPath
	if err := json.Unmarshal(result.AttackPathsJSON, &paths); err != nil || len(paths) == 0 || paths[0].ID != evaluation.AttackPaths[0].ID {
		t.Fatalf("attack paths=%+v err=%v", paths, err)
	}
	for _, part := range []json.RawMessage{result.PostureJSON, result.AuditJSON, result.AttackPathsJSON, result.WarningsJSON} {
		if strings.Contains(string(part), "TOPSECRET") || strings.Contains(string(part), "no-persistence") || strings.Contains(string(part), "raw-audit-input") {
			t.Fatal("stored unsanitized input")
		}
	}
	webKey := fmt.Sprintf("ref:%x", sha256.Sum256([]byte("ghcr.io/team/web")))
	apiKey := fmt.Sprintf("ref:%x", sha256.Sum256([]byte("ghcr.io/team/api")))
	for _, tc := range []struct {
		key  string
		repo string
	}{
		{key: digest, repo: "team/web"},
		{key: webKey, repo: "team/web"},
		{key: apiKey, repo: "team/api"},
	} {
		rec, err := db.GetOCIScanMetadata(ctx, p.WorkspaceID, tc.key, "linux/amd64")
		if err != nil {
			t.Fatalf("lookup %s (%s): %v", tc.repo, tc.key, err)
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rec.ReportJSON, &report); err != nil {
			t.Fatal(err)
		}
		if rec.Registry != "ghcr.io" || rec.Repository != tc.repo || rec.TotalVulns != 1 || rec.HighVulns != 1 || rec.TotalPackages != 1 || len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].VulnID != "CVE-2026-0009" {
			t.Fatalf("scan metadata=%+v report=%+v", rec, report)
		}
	}
	if _, err := db.GetLatestK8sPostureSnapshot(ctx, models.DefaultWorkspaceID, "prod"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace cluster lookup: %v", err)
	}
	if _, err := db.GetOCIScanMetadata(ctx, models.DefaultWorkspaceID, digest, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-workspace image lookup: %v", err)
	}

	// Registry-only package scans with empty repository/ref/digest must not overwrite each other.
	s2 := NewServer(Options{
		Store: db, Auth: auth.NewLocalAdminAuth(db, "test-session-secret", false),
		Analyzer: analyzer.New(nil), Triage: offlineTriage(), OCIOnlineOSVQuerier: mock,
		DisableOutboxWorkers: true, DisableAnalysisWorkers: true, DisableRateLimit: true,
	})
	for _, pkgName := range []string{"openssl", "curl"} {
		regOnly := OCIScanRequest{
			Registry: "ghcr.io",
			Platform: "linux/amd64",
			Packages: []oci.ImagePackage{{Name: pkgName, Version: "1.0.0", Ecosystem: "Debian:12"}},
		}
		raw, err = json.Marshal(regOnly)
		if err != nil {
			t.Fatal(err)
		}
		if rr := postOCIScan(t, s2, p, raw); rr.Code != http.StatusOK {
			t.Fatalf("registry-only scan %s: %d %s", pkgName, rr.Code, rr.Body.String())
		}
	}
	allScans, err := db.ListOCIScanMetadata(ctx, p.WorkspaceID, store.OCIScanFilter{Registry: "ghcr.io", Platform: "linux/amd64", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(allScans) != 5 {
		t.Fatalf("expected 5 distinct ghcr.io linux/amd64 scan rows (digest + web + api + 2 registry-only), got %d", len(allScans))
	}
}
