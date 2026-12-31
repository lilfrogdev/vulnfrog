package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

func cloudCLIScanJSON() string {
	return `{
		"schema":"vulnfrog.scan.v1", "scanner":"aws-cspm",
		"collector_report":{"status":"complete","authoritative":true,"collected_at":"2026-06-01T12:00:00Z",
			"domains":{"s3":"observed","ec2_sg":"observed"}},
		"summary":{"account_id":"123456789012","complete":true,"authoritative":true,"finding_count":2},
		"findings":[
			{"rule_id":"AWS-S3-001","fingerprint":"fp-bucket","resource":"arn:aws:s3:::cli-bucket",
			 "resource_type":"aws_s3_bucket","severity":"high","title":"Public bucket",
			 "evidence":{"bucket_name":"cli-bucket","public_acl":true,"apiToken":"supersecret"}},
			{"rule_id":"AWS-EC2-001","resource":"sg-cli","resource_type":"aws_ec2_security_group",
			 "severity":"critical","evidence":{"open_cidrs":["0.0.0.0/0"]}}
		]
	}`
}

func TestCmdCloudImport(t *testing.T) {
	tmp := t.TempDir()
	scanPath := filepath.Join(tmp, "aws-scan.json")
	if err := os.WriteFile(scanPath, []byte(cloudCLIScanJSON()), 0o600); err != nil {
		t.Fatalf("write scan fixture: %v", err)
	}
	oversizePath := filepath.Join(tmp, "oversize.json")
	if err := os.WriteFile(oversizePath, []byte(strings.Repeat(" ", models.MaxCloudPostureJSONBytes+1)), 0o600); err != nil {
		t.Fatalf("write oversize fixture: %v", err)
	}
	invalidPath := filepath.Join(tmp, "invalid.json")
	if err := os.WriteFile(invalidPath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write invalid fixture: %v", err)
	}

	rec := &entRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := rec.record(r)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/cloud/snapshots" {
			http.NotFound(w, r)
			return
		}
		var snap models.CloudPostureSnapshot
		if err := json.Unmarshal(body, &snap); err != nil {
			http.Error(w, "bad snapshot", http.StatusBadRequest)
			return
		}
		if snap.ID == "" {
			snap.ID = "cps_cli_1"
		}
		if snap.WorkspaceID == "" {
			snap.WorkspaceID = models.DefaultWorkspaceID
		}
		if snap.ReceivedAt.IsZero() {
			snap.ReceivedAt = time.Date(2026, 6, 1, 12, 5, 0, 0, time.UTC)
		}
		if snap.CollectedAt.IsZero() {
			snap.CollectedAt = snap.ReceivedAt
		}
		snap.ContentHash = models.ComputeCloudPostureContentHash(snap)
		entWriteJSON(w, cloudSnapshotResponse{Snapshot: snap})
	}))
	defer srv.Close()
	base := []string{"--url", srv.URL, "--key", "test-key"}
	h := newCLI(t)

	out, _ := entRun(t, h, append([]string{"cloud", "import", "--file", scanPath, "--region", "us-west-2"}, base...)...)
	for _, want := range []string{
		"Imported cloud posture snapshot cps_cli_1", "Provider:", "aws", "Account:", "123456789012",
		"Region:", "us-west-2", "Coverage:", "complete", "Assets:", "2", "Findings:", "2",
	} {
		requireContains(t, out, want)
	}
	req := rec.last(t)
	if req.Method != http.MethodPost || req.Path != "/api/v1/cloud/snapshots" {
		t.Fatalf("import request = %+v", req)
	}
	if strings.Contains(string(req.Body), "supersecret") || !strings.Contains(string(req.Body), secret.RedactedValue) {
		t.Fatalf("import body was not scrubbed: %s", req.Body)
	}
	var sent models.CloudPostureSnapshot
	if err := json.Unmarshal(req.Body, &sent); err != nil {
		t.Fatalf("decode sent snapshot: %v", err)
	}
	if sent.Provider != "aws" || sent.AccountID != "123456789012" || sent.Region != "us-west-2" || sent.ContentHash == "" {
		t.Fatalf("unexpected sent snapshot: %+v", sent)
	}
	if sent.Findings[0].Evidence["apiToken"] != secret.RedactedValue {
		t.Fatalf("sent evidence not scrubbed: %+v", sent.Findings[0].Evidence)
	}

	out, _ = entRun(t, h, append([]string{"cloud", "import", "--file", scanPath, "--region", "us-west-2", "--json"}, base...)...)
	requireValidJSON(t, out)
	var decoded cloudSnapshotResponse
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode import JSON: %v", err)
	}
	if decoded.Snapshot.ID != "cps_cli_1" || decoded.Snapshot.Provider != "aws" || decoded.Snapshot.AssetCount != 2 {
		t.Fatalf("import JSON snapshot = %+v", decoded.Snapshot)
	}

	before := rec.count()
	usageCases := [][]string{
		{"cloud", "import"},
		{"cloud", "import", "--provider", "aws"},
		{"cloud", "import", "--file", scanPath, "--provider", "bogus"},
		{"cloud", "import", "--file", scanPath, "extra"},
	}
	for _, tc := range usageCases {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatal("usage errors made HTTP requests")
	}
	errorCases := [][]string{
		{"cloud", "import", "--file", oversizePath},
		{"cloud", "import", "--file", invalidPath},
		{"cloud", "import", "--file", filepath.Join(tmp, "missing.json")},
	}
	for _, tc := range errorCases {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 1 {
			t.Errorf("%v exit code = %d, want 1 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatal("file validation errors made HTTP requests")
	}
}

func TestCmdCloudPostureAndSnapshots(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	coverage := models.CloudCollectorCoverage{
		Collector: "aws-cspm", Status: models.CloudCoverageComplete, Authoritative: true,
		Domains: map[string]string{"s3": "observed", "ec2_sg": "observed"},
	}
	account := cloudPostureAccount{
		SnapshotID: "cps_1", Provider: "aws", AccountID: "123456789012", Region: "us-east-1",
		CollectedAt: now, ReceivedAt: now, Coverage: coverage, AssetCount: 2, FindingCount: 1,
		ContentHash: "abc123",
		Drift: models.CloudPostureDrift{
			CurrentSnapshotID: "cps_1", Changed: true, AddedFindingFingerprints: []string{"fp-new"},
		},
	}
	posture := cloudPostureResponse{
		WorkspaceID: models.DefaultWorkspaceID, GeneratedAt: now, AccountCount: 1, TotalAssets: 2, TotalFindings: 1,
		ByProvider: map[string]int{"aws": 1}, BySeverity: map[string]int{"high": 1}, IncompleteCoverage: 0,
		CoverageCaveats: []string{"Cloud coverage is partial for aws/123456789012; missing evidence was not confirmed resolved"},
		Accounts:        []cloudPostureAccount{account},
		AttackPaths: []models.AttackPath{{
			ID: "ap_cloud_1", HostID: "hst_1", Hostname: "web-1", Severity: models.SeverityCritical,
			Kind: models.AttackPathPublicCloudNetworkToVulnHost, Title: "Public cloud network path to web-1",
		}},
	}
	snap := models.CloudPostureSnapshot{
		ID: "cps_1", WorkspaceID: models.DefaultWorkspaceID, Provider: "aws", AccountID: "123456789012",
		Region: "us-east-1", CollectedAt: now, ReceivedAt: now, Coverage: coverage,
		AssetCount: 2, FindingCount: 1, ContentHash: "abc123",
	}
	rec := &entRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/cloud/posture":
			entWriteJSON(w, posture)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/cloud/snapshots":
			entWriteJSON(w, cloudSnapshotListResponse{Snapshots: []models.CloudPostureSnapshot{snap}, Limit: 10, Offset: 5})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	base := []string{"--url", srv.URL, "--key", "test-key"}
	h := newCLI(t)

	out, _ := entRun(t, h, append([]string{"cloud", "posture", "--provider", "aws"}, base...)...)
	for _, want := range []string{
		"Cloud posture", "SNAPSHOT", "PROVIDER", "ACCOUNT", "REGION", "COVERAGE", "ASSETS", "FINDINGS", "COLLECTED", "DRIFT",
		"cps_1", "aws", "123456789012", "us-east-1", "complete", "Coverage caveats:",
		"Cloud coverage is partial for aws/123456789012", "Cloud attack paths", "web-1", "Public cloud network path to web-1",
	} {
		requireContains(t, out, want)
	}
	req := rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/cloud/posture" || req.RawQuery != "provider=aws" {
		t.Fatalf("posture request = %+v", req)
	}

	out, _ = entRun(t, h, append([]string{"cloud", "posture", "--provider", "aws", "--json"}, base...)...)
	requireValidJSON(t, out)
	var decodedPosture cloudPostureResponse
	if err := json.Unmarshal([]byte(out), &decodedPosture); err != nil {
		t.Fatalf("decode posture JSON: %v", err)
	}
	if decodedPosture.AccountCount != 1 || len(decodedPosture.Accounts) != 1 || len(decodedPosture.AttackPaths) != 1 ||
		decodedPosture.Accounts[0].SnapshotID != "cps_1" || decodedPosture.CoverageCaveats[0] == "" {
		t.Fatalf("posture JSON = %+v", decodedPosture)
	}

	out, _ = entRun(t, h, append([]string{
		"cloud", "snapshots", "--provider", "aws", "--account-id", "123456789012", "--limit", "10", "--offset", "5",
	}, base...)...)
	for _, want := range []string{
		"ID", "PROVIDER", "ACCOUNT", "REGION", "COVERAGE", "ASSETS", "FINDINGS", "COLLECTED",
		"cps_1", "aws", "123456789012", "us-east-1", "complete", "2", "1",
	} {
		requireContains(t, out, want)
	}
	req = rec.last(t)
	if req.Method != http.MethodGet || req.Path != "/api/v1/cloud/snapshots" {
		t.Fatalf("snapshots request = %+v", req)
	}
	if req.RawQuery != "account_id=123456789012&limit=10&offset=5&provider=aws" {
		t.Fatalf("snapshots query = %q", req.RawQuery)
	}

	out, _ = entRun(t, h, append([]string{"cloud", "snapshots", "--provider", "aws", "--json"}, base...)...)
	requireValidJSON(t, out)
	var decodedSnapshots cloudSnapshotListResponse
	if err := json.Unmarshal([]byte(out), &decodedSnapshots); err != nil {
		t.Fatalf("decode snapshots JSON: %v", err)
	}
	if len(decodedSnapshots.Snapshots) != 1 || decodedSnapshots.Snapshots[0].ID != "cps_1" || decodedSnapshots.Limit != 10 || decodedSnapshots.Offset != 5 {
		t.Fatalf("snapshots JSON = %+v", decodedSnapshots)
	}

	before := rec.count()
	usageCases := [][]string{
		{"cloud"},
		{"cloud", "bogus"},
		{"cloud", "posture", "--provider", "bogus"},
		{"cloud", "posture", "extra"},
		{"cloud", "snapshots", "--provider", "bogus"},
		{"cloud", "snapshots", "--limit", "0"},
		{"cloud", "snapshots", "--limit", "201"},
		{"cloud", "snapshots", "--offset", "-1"},
		{"cloud", "snapshots", "extra"},
	}
	for _, tc := range usageCases {
		code, _, errOut := h.run(append(append([]string{}, tc...), base...)...)
		if code != 2 {
			t.Errorf("%v exit code = %d, want 2 (stderr: %s)", tc, code, errOut)
		}
	}
	if rec.count() != before {
		t.Fatal("invalid cloud subcommands made HTTP requests")
	}
}
