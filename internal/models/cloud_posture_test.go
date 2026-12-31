package models

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

func TestCloudImportScan(t *testing.T) {
	raw := []byte(`{
		"schema":"vulnfrog.scan.v1", "scanner":"aws-cspm",
		"collector_report":{"status":"complete","authoritative":true,"collected_at":"2026-05-21T11:00:00Z",
			"domains":{"s3":"observed","iam":"observed"},"capabilities":["aws-iam","aws-s3"]},
		"summary":{"account_id":"1234","complete":true,"authoritative":true,"finding_count":3},
		"findings":[
			{"rule_id":"AWS-S3-001","fingerprint":"one","resource":"arn:aws:s3:::a","resource_type":"aws_s3_bucket",
			 "severity":"HIGH","evidence":{"bucket_name":"a","public_acl":true,"version":9007199254740993}},
			{"rule_id":"AWS-S3-002","resource":"arn:aws:s3:::a","severity":"Medium"},
			{"rule_id":"AWS-IAM-001","resource":"root","resource_type":"aws_iam_root","severity":"low"}
		]
	}`)
	s, err := ParseCloudPluginScanJSON(raw, "", "", "us-east-1")
	if err != nil {
		t.Fatal(err)
	}
	if s.Provider != "aws" || s.AccountID != "1234" || s.Region != "us-east-1" || !s.Coverage.IsComplete() ||
		s.Coverage.Collector != "aws-cspm" || s.CollectedAt.Format(time.RFC3339) != "2026-05-21T11:00:00Z" {
		t.Fatalf("wrong scope or coverage: %+v", s)
	}
	if s.AssetCount != 1 || s.Assets[0].Kind != CloudAssetKindStorageBucket || s.Assets[0].Name != "a" ||
		s.Assets[0].ARNOrURI != "arn:aws:s3:::a" || !s.Assets[0].PublicExposed {
		t.Fatalf("unexpected derived assets: %+v", s.Assets)
	}
	if s.FindingCount != 3 || s.Findings[0].FindingFingerprint != "one" || s.Findings[0].Severity != SeverityHigh ||
		s.Findings[0].ResourceID != "arn:aws:s3:::a" || s.Findings[1].FindingFingerprint == "" || s.Findings[1].Severity != SeverityMedium {
		t.Fatalf("unexpected findings: %+v", s.Findings)
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Contains(canonical, []byte("9007199254740993")) || bytes.Contains(canonical, []byte(`"resource":`)) {
		t.Fatalf("finding data lost: %s, %v", canonical, err)
	}
	again, err := ParseCloudPluginScanJSON(canonical, "", "", "")
	if err != nil || again.ContentHash != s.ContentHash {
		t.Fatalf("canonical reimport: %+v, %v", again, err)
	}
	for _, change := range [][2]string{
		{`"finding_count":3`, `"finding_count":4`},
		{`"complete":true`, `"complete":false`},
		{`"iam":"observed"`, `"iam":"skipped"`},
		{`"account_id":"1234"`, `"account_id":"1234","unknown_domains":["kms"]`},
	} {
		partial, err := ParseCloudPluginScanJSON(bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1), "", "", "")
		if err != nil || partial.Coverage.IsComplete() {
			t.Errorf("imported conflicting coverage %s: %+v, %v", change[1], partial, err)
		}
	}
}

func TestCloudImportScopesAndAliases(t *testing.T) {
	for _, tc := range []struct{ raw, provider, account string }{
		{`{"scanner":"gcp-cspm","summary":{"project_id":"proj"}}`, "gcp", "proj"},
		{`{"scanner":"cloud-azure","summary":{"subscription_id":"sub"}}`, "azure", "sub"},
		{`{"provider":" AWS ","account_id":"123"}`, "aws", "123"},
		{`{"coverage":{"status":"partial"}}`, "gcp", "default"},
	} {
		s, err := ParseCloudPluginScanJSON([]byte(tc.raw), "gcp", "default", "region")
		if err != nil || s.Provider != tc.provider || s.AccountID != tc.account || s.Coverage.IsComplete() {
			t.Errorf("import %s: %+v, %v", tc.raw, s, err)
		}
	}
	raw := []byte(`{"schema":"vulnfrog.scan.v1","assets":[],"findings":[{"resource_id":"canonical","resource":"alias",
		"resource_type":"storage_bucket","finding_fingerprint":"original","fingerprint":"copy"}]}`)
	s, err := ParseCloudPluginScanJSON(raw, "gcp", "project", "")
	if err != nil || s.AssetCount != 0 || s.Findings[0].ResourceID != "canonical" || s.Findings[0].FindingFingerprint != "original" {
		t.Fatalf("explicit fields overridden: %+v, %v", s, err)
	}
}

func TestCloudRedactionAndStableHash(t *testing.T) {
	const token = "ghp_1234567890abcdef"
	input := CloudPostureSnapshot{
		ID: "first", WorkspaceID: "w", Provider: " GCP ", AccountID: " project ", Region: "us",
		Coverage: CloudCollectorCoverage{Status: "degraded", Error: "token=" + token, UnknownDomains: []string{"b", "a"}},
		Assets: []CloudAsset{
			{ID: "a", Kind: "storage_bucket", RiskFlags: []string{token, "flag"}, Labels: map[string]string{"password": "plaintext", "tag": token}},
			{ID: "b", Kind: "service_account"},
		},
		Findings: []CloudFinding{
			{RuleID: "rule", ResourceID: token, Title: token, Description: token, Remediation: token, Controls: []string{"b", "a"},
				Evidence: map[string]any{"trace": []map[string]any{{"example": []string{token}, "privateKey": "plaintext",
					"Access-Key": "plaintext", "authorization": "plaintext", "secret": "plaintext", "token": "plaintext",
					"credential": map[string]string{"x": "plaintext"}, "cookie": "plaintext", "keep": "visible"}}}},
			{RuleID: "other", ResourceID: "id"},
		},
	}
	before := ComputeCloudPostureContentHash(input)
	if input.Assets[0].Labels["tag"] != token || input.Findings[0].Controls[0] != "b" {
		t.Fatal("hash mutated the original snapshot")
	}
	if err := NormalizeAndValidateCloudSnapshot(&input); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(input)
	if err != nil || bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte("plaintext")) ||
		!bytes.Contains(data, []byte("visible")) || input.Findings[0].Description != secret.RedactedValue {
		t.Fatal("redaction failed or removed unrelated evidence")
	}
	input.ID, input.WorkspaceID, input.ReceivedAt, input.CollectedAt = "second", "x", time.Unix(100, 0), time.Unix(90, 0)
	slices.Reverse(input.Findings)
	slices.Reverse(input.Assets)
	slices.Reverse(input.Coverage.UnknownDomains)
	if len(before) != 64 || before != input.ContentHash || before != ComputeCloudPostureContentHash(input) {
		t.Fatal("content hash depends on input order, formatting or envelope")
	}
	input.Findings[0].Title = "changed"
	if before == ComputeCloudPostureContentHash(input) {
		t.Fatal("finding change not hashed")
	}
}

func TestCloudValidationAndLimits(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{} {}`, `{"provider":"aws","account_id":"a\n"}`, `{"provider":"other","account_id":"a"}`,
		`{"provider":"aws","account_id":"x","assets":[{"kind":"invented","id":"a"}]}`,
		`{"provider":"aws","account_id":"x","assets":[{"kind":"iam_role","id":"a","provider":"azure"}]}`,
		`{"provider":"aws","account_id":"x","findings":[{"rule_id":"r","account_id":"y"}]}`,
		`{"provider":"aws","account_id":"x","findings":[{"rule_id":"r","evidence":{"value":"bad\u0000"}}]}`,
	} {
		if _, err := ParseCloudPluginScanJSON([]byte(raw), "", "", ""); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	if _, err := ParseCloudPluginScanJSON(make([]byte, MaxCloudPostureJSONBytes+1), "", "", ""); !errors.Is(err, ErrCloudPostureTooLarge) {
		t.Fatal(err)
	}
	records := `{"findings":[` + strings.Repeat(`{},`, MaxCloudFindingsPerSnapshot) + `{}]}`
	if _, err := ParseCloudPluginScanJSON([]byte(records), "azure", "sub", ""); !errors.Is(err, ErrCloudPostureTooLarge) {
		t.Fatalf("oversized record array: %v", err)
	}
	for _, s := range []CloudPostureSnapshot{
		{Assets: make([]CloudAsset, MaxCloudAssetsPerSnapshot+1)},
		{Findings: make([]CloudFinding, MaxCloudFindingsPerSnapshot+1)},
	} {
		s.Provider, s.AccountID = "azure", "sub"
		if err := NormalizeAndValidateCloudSnapshot(&s); !errors.Is(err, ErrCloudPostureTooLarge) {
			t.Fatal(err)
		}
	}
}

func TestCloudCoverageCannotPromoteMissingEvidence(t *testing.T) {
	for _, status := range []string{"partial", "skipped", "truncated", "error", "degraded", "unavailable", "unknown"} {
		if got := NormalizeCloudCoverageStatus(status, false); !ValidCloudCoverageStatus(got) || got == CloudCoverageComplete {
			t.Fatalf("%q normalized to %q", status, got)
		}
	}
	for _, status := range []string{"ok", "complete"} {
		if NormalizeCloudCoverageStatus(status, true) != CloudCoverageTruncated || NormalizeCloudCoverageStatus(status, false) != CloudCoverageComplete {
			t.Fatalf("truncation override failed for %q", status)
		}
	}
	summary := []byte(`{"finding_count":2,"coverage":{"status":"complete","authoritative":true}}`)
	snap, err := ParseCloudPluginScanJSON(summary, "azure", "sub", "")
	if err != nil || snap.Coverage.Status != CloudCoverageTruncated || snap.Coverage.IsComplete() {
		t.Fatalf("summary became authoritative: %+v, %v", snap, err)
	}
}

func TestCloudDriftRequiresCompleteEvidence(t *testing.T) {
	full := CloudCollectorCoverage{Status: "complete", Authoritative: true, Domains: map[string]string{"a": "ok", "b": "complete"}}
	prev := &CloudPostureSnapshot{ID: "prev", Coverage: full, Findings: []CloudFinding{{FindingFingerprint: "lost"}}, Assets: []CloudAsset{{ID: "old"}}}
	curr := &CloudPostureSnapshot{ID: "curr", Coverage: full, Findings: []CloudFinding{{FindingFingerprint: "b"}, {FindingFingerprint: "a"}}, Assets: []CloudAsset{{ID: "new"}}}
	d := ComputeCloudPostureDrift(prev, curr)
	if !d.Changed || d.CoverageRegressed || !slices.Equal(d.ResolvedFindingFingerprints, []string{"lost"}) ||
		!slices.Equal(d.RemovedAssetIDs, []string{"old"}) || !slices.Equal(d.AddedFindingFingerprints, []string{"a", "b"}) {
		t.Fatalf("full drift: %+v", d)
	}
	for _, c := range []CloudCollectorCoverage{
		{Status: "partial", Authoritative: true}, {Status: "skipped", Authoritative: true}, {Status: "truncated", Authoritative: true},
		{Status: "complete", Authoritative: false}, {Status: "complete", Authoritative: true, Error: "failed"},
		{Status: "complete", Authoritative: true, Truncated: true}, {Status: "complete", Authoritative: true, UnknownDomains: []string{"a"}},
		{Status: "complete", Authoritative: true, Domains: map[string]string{"a": "observed", "b": "skipped"}},
	} {
		curr.Coverage = c
		d = ComputeCloudPostureDrift(prev, curr)
		if c.IsComplete() || !d.CoverageRegressed || d.CoverageCaveat == "" || len(d.RemovedAssetIDs)+len(d.ResolvedFindingFingerprints) != 0 ||
			!slices.Equal(d.AddedAssetIDs, []string{"new"}) {
			t.Errorf("overstated drift for %+v: %+v", c, d)
		}
	}
	curr.Coverage = CloudCollectorCoverage{Status: "complete", Authoritative: true, Domains: map[string]string{"a": "ok"}}
	if d = ComputeCloudPostureDrift(prev, curr); !d.CoverageRegressed || len(d.ResolvedFindingFingerprints) != 0 || d.CoverageCaveat == "" {
		t.Fatalf("missing domain reported as complete: %+v", d)
	}
	curr.Coverage, curr.FindingCount = full, 3
	if d = ComputeCloudPostureDrift(prev, curr); d.Changed || !strings.Contains(d.CoverageCaveat, "full") {
		t.Fatal("compared a summary as a complete snapshot")
	}
	prevPartial := &CloudPostureSnapshot{ID: "p1", Coverage: CloudCollectorCoverage{Status: CloudCoveragePartial, Authoritative: true}}
	currSkipped := &CloudPostureSnapshot{ID: "p2", Coverage: CloudCollectorCoverage{Status: CloudCoverageSkipped, Authoritative: true}}
	if d = ComputeCloudPostureDrift(prevPartial, currSkipped); !d.CoverageRegressed || !d.Changed {
		t.Fatalf("partial -> skipped did not report regression: %+v", d)
	}
	sameIDPrev := &CloudPostureSnapshot{ID: "c1", Coverage: full, ContentHash: "aaa", Findings: []CloudFinding{{FindingFingerprint: "fp1"}}}
	sameIDCurr := &CloudPostureSnapshot{ID: "c2", Coverage: full, ContentHash: "bbb", Findings: []CloudFinding{{FindingFingerprint: "fp1"}}}
	if d = ComputeCloudPostureDrift(sameIDPrev, sameIDCurr); !d.Changed {
		t.Fatalf("content hash mutation not marked changed: %+v", d)
	}
}

func TestCloudPostureKeysMultilineObservedAndDerivedAssets(t *testing.T) {
	obs := CloudCollectorCoverage{Status: CloudCoverageComplete, Authoritative: true, Domains: map[string]string{"iam": "observed"}}
	if !obs.IsComplete() {
		t.Fatal("observed domain must be complete")
	}
	raw := []byte(`{
		"schema":"vulnfrog.scan.v1","scanner":"aws-cspm",
		"collector_report":{"status":"ok","authoritative":true,"observation":{"observed_at":"2026-06-01T12:00:00Z"},"domains":{"imds_eks":"observed","ec2_sg":"observed","kms":"observed"}},
		"summary":{"account_id":"123456789012","complete":true,"authoritative":true,"finding_count":3},
		"findings":[
			{"rule_id":"AWS-IMDS-001","resource":"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123","resource_type":"aws_ec2_instance","severity":"high",
			 "description":"Line 1\n\tLine 2","remediation":"Step 1\nStep 2",
			 "evidence":{"instance_id":"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123","http_tokens":"optional","secrets_encryption_enabled":false,"active_access_key_count":2,"apiToken":"secretval","note":"ok\nline"}},
			{"rule_id":"AWS-EC2-001","resource":"sg-123","resource_type":"aws_ec2_security_group","severity":"critical","evidence":{"open_cidrs":["0.0.0.0/0"]}},
			{"rule_id":"AWS-KMS-002","resource":"arn:aws:kms:us-east-1:123456789012:key/k-1","resource_type":"aws_kms_key","severity":"high","evidence":{"wildcard_statement_count":1}}
		]
	}`)
	snap, err := ParseCloudPluginScanJSON(raw, "", "", "us-east-1")
	if err != nil {
		t.Fatalf("parse plugin scan: %v", err)
	}
	if snap.CollectedAt.Format(time.RFC3339) != "2026-06-01T12:00:00Z" {
		t.Fatalf("collected_at fallback failed: %v", snap.CollectedAt)
	}
	if snap.Findings[0].Evidence["http_tokens"] != "optional" || snap.Findings[0].Evidence["secrets_encryption_enabled"] != false {
		t.Fatalf("non-secret AWS posture evidence was redacted: %+v", snap.Findings[0].Evidence)
	}
	if snap.Findings[0].Evidence["apiToken"] != secret.RedactedValue {
		t.Fatalf("apiToken was not redacted: %+v", snap.Findings[0].Evidence)
	}
	if snap.Findings[0].Description != "Line 1\n\tLine 2" {
		t.Fatalf("multiline description mangled: %q", snap.Findings[0].Description)
	}
	byID := map[string]CloudAsset{}
	for _, a := range snap.Assets {
		byID[a.ID] = a
	}
	vm := byID["arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123"]
	if vm.Kind != CloudAssetKindVMInstance || vm.InstanceID != "i-0abc123" || !slices.Contains(vm.RiskFlags, "imds_v1") {
		t.Fatalf("derived VM asset = %+v", vm)
	}
	sg := byID["sg-123"]
	if !sg.PublicExposed || !slices.Contains(sg.RiskFlags, "public_ingress") {
		t.Fatalf("derived SG asset = %+v", sg)
	}
	kms := byID["arn:aws:kms:us-east-1:123456789012:key/k-1"]
	if !kms.PublicExposed || !slices.Contains(kms.RiskFlags, "wildcard_principal") {
		t.Fatalf("derived KMS asset = %+v", kms)
	}
}

func TestCloudImportNeverPromotesTopLevelIncompleteCoverage(t *testing.T) {
	prev := &CloudPostureSnapshot{
		ID: "prev_1", WorkspaceID: "ws", Provider: CloudProviderAWS, AccountID: "123456789012",
		Coverage: CloudCollectorCoverage{Status: CloudCoverageComplete, Authoritative: true, Domains: map[string]string{"s3": "complete"}},
		Assets:   []CloudAsset{{ID: "bucket-old", Provider: CloudProviderAWS, AccountID: "123456789012", Kind: CloudAssetKindStorageBucket}},
		Findings: []CloudFinding{{RuleID: "AWS-S3-001", ResourceID: "bucket-old", FindingFingerprint: "fp-old", Severity: SeverityHigh}},
	}
	for _, status := range []string{"partial", "skipped", "truncated"} {
		raw := []byte(`{
			"schema":"vulnfrog.scan.v1","scanner":"aws-cspm",
			"coverage":{"status":"` + status + `","authoritative":true},
			"collector_report":{"status":"complete","authoritative":true,"domains":{"s3":"observed"}},
			"summary":{"account_id":"123456789012","complete":true,"authoritative":true,"finding_count":0},
			"assets":[],"findings":[]
		}`)
		snap, err := ParseCloudPluginScanJSON(raw, "", "", "")
		if err != nil {
			t.Fatalf("status=%s parse: %v", status, err)
		}
		if snap.Coverage.IsComplete() || snap.Coverage.Status != status {
			t.Fatalf("status=%s promoted by collector_report: %+v", status, snap.Coverage)
		}
		snap.ID, snap.WorkspaceID = "curr_1", "ws"
		drift := ComputeCloudPostureDrift(prev, snap)
		if len(drift.ResolvedFindingFingerprints) != 0 || len(drift.RemovedAssetIDs) != 0 || drift.CoverageCaveat == "" || !drift.CoverageRegressed {
			t.Fatalf("status=%s produced false resolution/removal: %+v", status, drift)
		}
	}
	for _, bad := range []string{"", "report.1", "snap/1", "snap?a=1", strings.Repeat("a", MaxCloudSnapshotIDLen+1)} {
		if ValidCloudSnapshotID(bad) {
			t.Fatalf("ValidCloudSnapshotID accepted %q", bad)
		}
	}
	for _, good := range []string{"cps_123", "snap-1", "A_Z-09"} {
		if !ValidCloudSnapshotID(good) {
			t.Fatalf("ValidCloudSnapshotID rejected %q", good)
		}
	}
	canonicalWithSummary := []byte(`{
		"provider":"aws","account_id":"123456789012",
		"coverage":{"status":"complete","authoritative":true,"domains":{"s3":"complete"}},
		"summary":{"status":"partial","complete":false,"truncated":true},
		"assets":[],"findings":[]
	}`)
	if snap, err := ParseCloudPluginScanJSON(canonicalWithSummary, "", "", ""); err != nil || snap.Coverage.IsComplete() || !snap.Coverage.Truncated {
		t.Fatalf("canonical summary truncation ignored: %+v err=%v", snap, err)
	}
	whitespaceErr := []byte(`{
		"schema":"vulnfrog.scan.v1","scanner":"aws-cspm",
		"coverage":{"status":"complete","authoritative":true,"error":"   "},
		"collector_report":{"status":"complete","authoritative":true,"error":"iam api throttled","domains":{"s3":"observed"}},
		"summary":{"account_id":"123456789012","complete":true,"authoritative":true,"finding_count":0},
		"assets":[],"findings":[]
	}`)
	if snap, err := ParseCloudPluginScanJSON(whitespaceErr, "", "", ""); err != nil || snap.Coverage.IsComplete() || snap.Coverage.Error != "iam api throttled" {
		t.Fatalf("whitespace top-level error masked collector error: %+v err=%v", snap, err)
	}
}
