package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func mustTime(t *testing.T, value string) *time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("parse time %q: %v", value, err)
	}
	utc := parsed.UTC()
	return &utc
}

func intPtr(v int) *int {
	return &v
}

func completeFixture(t *testing.T) *AccountSnapshot {
	t.Helper()
	collected := mustTime(t, "2026-01-15T00:00:00Z")
	return &AccountSnapshot{
		AccountID:   "123456789012",
		Region:      "us-east-1",
		CollectedAt: collected,
		IAM: &IAMSnapshot{
			AccountSummary: AccountSummary{
				AccountID:             "123456789012",
				RootAccessKeysPresent: true,
				RootMFAEnabled:        false,
			},
			Users: []IAMUser{
				{
					UserName:     "alice",
					ARN:          "arn:aws:iam::123456789012:user/alice",
					ConsoleLogin: true,
					MFAEnabled:   false,
					AccessKeys: []IAMAccessKey{
						{AccessKeyID: "AKIAALICE", Status: "Active", CreatedAt: mustTime(t, "2025-12-01T00:00:00Z")},
					},
				},
				{
					UserName:   "bob",
					ARN:        "arn:aws:iam::123456789012:user/bob",
					MFAEnabled: true,
					AccessKeys: []IAMAccessKey{
						{AccessKeyID: "AKIABOB", Status: "Active", CreatedAt: mustTime(t, "2025-09-01T00:00:00Z")},
					},
				},
				{
					UserName:     "carol",
					ARN:          "arn:aws:iam::123456789012:user/carol",
					ConsoleLogin: true,
					MFAEnabled:   true,
					AccessKeys: []IAMAccessKey{
						{AccessKeyID: "AKIACAROL", Status: "Active", CreatedAt: mustTime(t, "2025-12-20T00:00:00Z")},
					},
				},
				{
					UserName:   "dave",
					MFAEnabled: false,
					AccessKeys: []IAMAccessKey{
						{AccessKeyID: "AKIADAVID", Status: "Inactive", CreatedAt: mustTime(t, "2024-01-01T00:00:00Z")},
					},
				},
			},
			Policies: []IAMPolicy{
				{
					PolicyName: "admin-star",
					ARN:        "arn:aws:iam::123456789012:policy/admin-star",
					Statements: []IAMStatement{
						{Effect: "Allow", Action: StringList{"*"}, Resource: StringList{"*"}},
					},
				},
				{
					PolicyName: "scoped",
					ARN:        "arn:aws:iam::123456789012:policy/scoped",
					Statements: []IAMStatement{
						{Effect: "Allow", Action: StringList{"s3:GetObject"}, Resource: StringList{"*"}},
					},
				},
			},
		},
		S3: &S3Snapshot{
			Buckets: []S3Bucket{
				{
					Name:              "public-bucket",
					PublicAccessBlock: &S3PublicAccessBlock{BlockPublicAcls: true},
					PublicACL:         true,
				},
				{
					Name:              "kms-bucket",
					PublicAccessBlock: &S3PublicAccessBlock{BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true},
					PublicACL:         true,
					PublicPolicy:      true,
					Encryption:        &S3Encryption{Algorithm: "aws:kms", KMSKeyID: "key-1"},
					HTTPSOnly:         true,
					AccessLogging:     true,
				},
				{
					Name:                 "no-log-bucket",
					PublicAccessBlock:    &S3PublicAccessBlock{BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true},
					ServerSideEncryption: "AES256",
					HTTPSOnly:            true,
					AccessLogging:        false,
				},
			},
		},
		EC2SG: &EC2SGSnapshot{
			SecurityGroups: []SecurityGroup{
				{
					GroupID:   "sg-open",
					GroupName: "open",
					Ingress: []SecurityGroupRule{
						{Protocol: "tcp", FromPort: 0, ToPort: 65535, IPRanges: []string{"0.0.0.0/0"}},
					},
				},
				{
					GroupID:   "sg-ipv6",
					GroupName: "ipv6",
					Ingress: []SecurityGroupRule{
						{Protocol: "tcp", FromPort: 6379, ToPort: 6379, IPv6Ranges: []string{"::/0"}},
					},
				},
				{
					GroupID:   "sg-default",
					GroupName: "default",
					IsDefault: true,
					Ingress: []SecurityGroupRule{
						{Protocol: "tcp", FromPort: 80, ToPort: 80, IPRanges: []string{"0.0.0.0/0"}},
					},
					Egress: []SecurityGroupRule{
						{Protocol: "-1", IPRanges: []string{"0.0.0.0/0"}},
					},
				},
				{
					GroupID:   "sg-clean",
					GroupName: "clean",
					Ingress: []SecurityGroupRule{
						{Protocol: "tcp", FromPort: 443, ToPort: 443, IPRanges: []string{"10.0.0.0/8"}},
					},
				},
			},
		},
		KMS: &KMSSnapshot{
			Keys: []KMSKey{
				{
					KeyID:           "key-customer-no-rotate",
					ARN:             "arn:aws:kms:us-east-1:123456789012:key/key-customer-no-rotate",
					KeyManager:      "CUSTOMER",
					KeySpec:         "SYMMETRIC_DEFAULT",
					RotationEnabled: false,
				},
				{
					KeyID:           "key-wildcard-policy",
					ARN:             "arn:aws:kms:us-east-1:123456789012:key/key-wildcard-policy",
					KeyManager:      "CUSTOMER",
					KeySpec:         "SYMMETRIC_DEFAULT",
					RotationEnabled: true,
					Policy:          json.RawMessage(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}`),
				},
				{
					KeyID:                "key-aws-managed",
					ARN:                  "arn:aws:kms:us-east-1:123456789012:key/key-aws-managed",
					KeyManager:           "AWS",
					KeySpec:              "SYMMETRIC_DEFAULT",
					RotationEnabled:      false,
					RotationPeriodInDays: 0,
					Policy:               json.RawMessage(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}]}`),
				},
				{
					KeyID:           "key-conditional",
					ARN:             "arn:aws:kms:us-east-1:123456789012:key/key-conditional",
					KeyManager:      "CUSTOMER",
					KeySpec:         "SYMMETRIC_DEFAULT",
					RotationEnabled: true,
					Policy:          json.RawMessage(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"123456789012"}}}]}`),
				},
				{
					KeyID:                "key-asymmetric",
					ARN:                  "arn:aws:kms:us-east-1:123456789012:key/key-asymmetric",
					KeyManager:           "CUSTOMER",
					KeySpec:              "RSA_2048",
					KeyUsage:             "SIGN_VERIFY",
					RotationEnabled:      false,
					RotationPeriodInDays: 0,
				},
			},
		},
		IMDSEKS: &IMDSEKSSnapshot{
			Instances: []EC2Instance{
				{InstanceID: "i-optional", HTTPTokens: "optional"},
				{InstanceID: "i-required", HTTPTokens: "required"},
				{InstanceID: "i-missing"},
			},
			EKSClusters: []EKSCluster{
				{
					Name:                  "prod-public",
					ARN:                   "arn:aws:eks:us-east-1:123456789012:cluster/prod-public",
					EndpointPublicAccess:  true,
					PublicAccessCIDRs:     []string{"0.0.0.0/0"},
					EndpointPrivateAccess: false,
					EncryptionEnabled:     false,
					AuditLoggingEnabled:   false,
				},
				{
					Name:                   "secure",
					ARN:                    "arn:aws:eks:us-east-1:123456789012:cluster/secure",
					EndpointPublicAccess:   true,
					PublicAccessCIDRs:      []string{"10.0.0.0/8"},
					EndpointPrivateAccess:  true,
					EncryptionEnabled:      true,
					EnabledClusterLogTypes: []string{"api", "audit"},
				},
				{
					Name:                   "partial-logs",
					ARN:                    "arn:aws:eks:us-east-1:123456789012:cluster/partial-logs",
					EndpointPublicAccess:   false,
					EndpointPrivateAccess:  true,
					EncryptionConfig:       []EKSEncryptionConfig{{KeyARN: "arn:aws:kms:us-east-1:123456789012:key/key-1"}},
					EnabledClusterLogTypes: []string{"api", "authenticator"},
				},
			},
		},
	}
}

func expectedFingerprint(accountID, ruleID, resource string) string {
	sum := sha256.Sum256([]byte(accountID + "|" + ruleID + "|" + resource))
	return hex.EncodeToString(sum[:])[:24]
}

func TestEvaluateCompleteSnapshotAllDomains(t *testing.T) {
	snapshot := completeFixture(t)
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if result.CollectorReport.Status != "complete" {
		t.Fatalf("collector_report.status = %q, want complete (error=%q)", result.CollectorReport.Status, result.CollectorReport.Error)
	}
	if !result.CollectorReport.Authoritative {
		t.Fatalf("collector_report.authoritative = false, want true")
	}
	if result.CollectorReport.Observation == nil || !result.CollectorReport.Observation.Authoritative {
		t.Fatalf("collector_report.observation.authoritative = false, want true: %+v", result.CollectorReport.Observation)
	}
	if result.CollectorReport.Error != "" {
		t.Fatalf("collector_report.error = %q, want empty", result.CollectorReport.Error)
	}
	if len(result.Summary.UnknownDomains) != 0 {
		t.Fatalf("summary.unknown_domains = %v, want empty", result.Summary.UnknownDomains)
	}
	if !result.Summary.Authoritative || !result.Summary.Complete {
		t.Fatalf("summary should be authoritative and complete: %+v", result.Summary)
	}
	if result.Summary.FindingCount != len(result.Findings) || len(result.Findings) != 18 {
		t.Fatalf("finding count = %d (summary %d), want 18", len(result.Findings), result.Summary.FindingCount)
	}
	if result.Summary.AccountID != "123456789012" {
		t.Fatalf("summary.account_id = %q", result.Summary.AccountID)
	}

	expectedCounts := map[string]int{
		RuleIAM001: 1, RuleIAM002: 2, RuleIAM003: 1,
		RuleS3001: 1, RuleS3002: 1, RuleS3003: 2,
		RuleEC2001: 2, RuleEC2002: 1,
		RuleKMS001: 1, RuleKMS002: 1,
		RuleIMDS001: 2, RuleEKS001: 1, RuleEKS002: 2,
	}
	gotCounts := map[string]int{}
	expectedSeverity := map[string]string{
		RuleIAM001: "critical", RuleIAM002: "high", RuleIAM003: "critical",
		RuleS3001: "critical", RuleS3002: "high", RuleS3003: "medium",
		RuleEC2001: "critical", RuleEC2002: "high",
		RuleKMS001: "medium", RuleKMS002: "high",
		RuleIMDS001: "high", RuleEKS001: "critical", RuleEKS002: "high",
	}
	expectedControls := map[string][]string{
		RuleIAM001:  {"IA-2", "AC-2", "AC-6"},
		RuleIAM002:  {"IA-2", "IA-5", "AC-2"},
		RuleIAM003:  {"AC-6", "AC-3"},
		RuleS3001:   {"AC-3", "SC-7", "SC-28"},
		RuleS3002:   {"SC-28", "SC-13"},
		RuleS3003:   {"SC-8", "AU-2", "AU-12"},
		RuleEC2001:  {"SC-7", "AC-3"},
		RuleEC2002:  {"SC-7", "CM-7"},
		RuleKMS001:  {"SC-12", "SC-13"},
		RuleKMS002:  {"AC-3", "SC-12"},
		RuleIMDS001: {"CM-6", "SC-8"},
		RuleEKS001:  {"SC-7", "AC-3"},
		RuleEKS002:  {"AU-2", "AU-12", "SC-28", "SC-13"},
	}
	fingerprints := map[string]bool{}
	seenFindings := map[string]bool{}
	for _, finding := range result.Findings {
		gotCounts[finding.RuleID]++
		if finding.Schema != FindingSchema {
			t.Fatalf("finding schema = %q, want %q", finding.Schema, FindingSchema)
		}
		if finding.Severity != expectedSeverity[finding.RuleID] {
			t.Fatalf("%s severity = %q, want %q", finding.RuleID, finding.Severity, expectedSeverity[finding.RuleID])
		}
		if !slices.Equal(finding.Controls, expectedControls[finding.RuleID]) {
			t.Fatalf("%s controls = %v, want %v", finding.RuleID, finding.Controls, expectedControls[finding.RuleID])
		}
		if finding.Collector != CollectorName || finding.Status != "open" || finding.Category != "compliance" {
			t.Fatalf("%s unexpected canonical metadata: %+v", finding.RuleID, finding)
		}
		wantFP := expectedFingerprint(snapshot.AccountID, finding.RuleID, finding.Resource)
		if finding.Fingerprint != wantFP {
			t.Fatalf("%s resource %q fingerprint = %q, want %q", finding.RuleID, finding.Resource, finding.Fingerprint, wantFP)
		}
		if fingerprints[finding.Fingerprint] {
			t.Fatalf("duplicate fingerprint %q", finding.Fingerprint)
		}
		fingerprints[finding.Fingerprint] = true
		seenFindings[finding.RuleID+"|"+finding.Resource] = true
	}
	if !reflect.DeepEqual(gotCounts, expectedCounts) {
		t.Fatalf("rule counts = %v, want %v", gotCounts, expectedCounts)
	}
	for _, want := range []string{
		RuleIAM001 + "|root",
		RuleIAM002 + "|arn:aws:iam::123456789012:user/alice",
		RuleIAM002 + "|arn:aws:iam::123456789012:user/bob",
		RuleIAM003 + "|arn:aws:iam::123456789012:policy/admin-star",
		RuleS3001 + "|public-bucket",
		RuleS3002 + "|public-bucket",
		RuleS3003 + "|public-bucket",
		RuleS3003 + "|no-log-bucket",
		RuleEC2001 + "|sg-open",
		RuleEC2001 + "|sg-ipv6",
		RuleEC2002 + "|sg-default",
		RuleKMS001 + "|arn:aws:kms:us-east-1:123456789012:key/key-customer-no-rotate",
		RuleKMS002 + "|arn:aws:kms:us-east-1:123456789012:key/key-wildcard-policy",
		RuleIMDS001 + "|i-optional",
		RuleIMDS001 + "|i-missing",
		RuleEKS001 + "|arn:aws:eks:us-east-1:123456789012:cluster/prod-public",
		RuleEKS002 + "|arn:aws:eks:us-east-1:123456789012:cluster/prod-public",
		RuleEKS002 + "|arn:aws:eks:us-east-1:123456789012:cluster/partial-logs",
	} {
		if !seenFindings[want] {
			t.Fatalf("missing expected finding %s; got %v", want, seenFindings)
		}
	}
	if result.Summary.BySeverity["critical"] != 6 || result.Summary.BySeverity["high"] != 9 || result.Summary.BySeverity["medium"] != 3 {
		t.Fatalf("severity summary = %v", result.Summary.BySeverity)
	}
	if result.Summary.ByCheck["aws-iam"] != 4 || result.Summary.ByCheck["aws-s3"] != 4 ||
		result.Summary.ByCheck["aws-ec2-sg"] != 3 || result.Summary.ByCheck["aws-kms"] != 2 ||
		result.Summary.ByCheck["aws-imds-eks"] != 5 {
		t.Fatalf("check summary = %v", result.Summary.ByCheck)
	}

	first, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal first result: %v", err)
	}
	secondResult, err := EvaluateSnapshot(completeFixture(t), EvaluateOptions{})
	if err != nil {
		t.Fatalf("second EvaluateSnapshot: %v", err)
	}
	second, err := json.Marshal(secondResult)
	if err != nil {
		t.Fatalf("marshal second result: %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("evaluation is not deterministic:\nfirst=%s\nsecond=%s", first, second)
	}
}

func TestEvaluatePartialAndUnavailableCoverage(t *testing.T) {
	t.Run("partial missing domains", func(t *testing.T) {
		snapshot := &AccountSnapshot{
			AccountID: "123456789012",
			IAM: &IAMSnapshot{
				AccountSummary: AccountSummary{RootMFAEnabled: true},
			},
			EC2SG: &EC2SGSnapshot{},
		}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		if result.CollectorReport.Status != "partial" {
			t.Fatalf("status = %q, want partial", result.CollectorReport.Status)
		}
		if result.CollectorReport.Authoritative || result.CollectorReport.Observation.Authoritative {
			t.Fatalf("partial report must not be authoritative")
		}
		if result.CollectorReport.Error == "" {
			t.Fatalf("partial report error must be populated")
		}
		wantUnknown := []string{"s3", "kms", "imds_eks"}
		if !slices.Equal(result.Summary.UnknownDomains, wantUnknown) {
			t.Fatalf("unknown_domains = %v, want %v", result.Summary.UnknownDomains, wantUnknown)
		}
		if !strings.Contains(result.CollectorReport.Error, "s3") || !strings.Contains(result.CollectorReport.Error, "kms") || !strings.Contains(result.CollectorReport.Error, "imds_eks") {
			t.Fatalf("collector_report.error missing unknown domains: %q", result.CollectorReport.Error)
		}
		if result.CollectorReport.Observation.State != "unknown" || result.CollectorReport.Observation.Reason != "partial" {
			t.Fatalf("observation = %+v", result.CollectorReport.Observation)
		}
		if result.CollectorReport.Domains["iam"] != "observed" || result.CollectorReport.Domains["s3"] != "unknown" {
			t.Fatalf("domains = %v", result.CollectorReport.Domains)
		}
		if result.Summary.Complete || result.Summary.Authoritative {
			t.Fatalf("partial summary must not be complete/authoritative: %+v", result.Summary)
		}
		if len(result.Findings) != 0 {
			t.Fatalf("unexpected findings for clean partial snapshot: %+v", result.Findings)
		}
	})

	t.Run("section errors and collection errors", func(t *testing.T) {
		snapshot := &AccountSnapshot{
			AccountID: "123456789012",
			IAM: &IAMSnapshot{
				AccountSummary: AccountSummary{RootMFAEnabled: true},
				SectionStatus:  SectionStatus{Error: "AccessDenied: iam:GetAccountSummary"},
			},
			S3: &S3Snapshot{
				Buckets: []S3Bucket{{Name: "clean-bucket", PublicAccessBlock: &S3PublicAccessBlock{BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}, Encryption: &S3Encryption{Algorithm: "AES256"}, HTTPSOnly: true, AccessLogging: true}},
			},
			EC2SG: &EC2SGSnapshot{},
			KMS:   &KMSSnapshot{SectionStatus: SectionStatus{Unavailable: true}},
			IMDSEKS: &IMDSEKSSnapshot{
				Instances: []EC2Instance{{InstanceID: "i-1", HTTPTokens: "required"}},
			},
			CollectionErrors: map[string]string{
				"s3": "AccessDenied: s3:GetPublicAccessBlock",
			},
		}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative || result.CollectorReport.Observation.Authoritative {
			t.Fatalf("unexpected report status: %+v", result.CollectorReport)
		}
		wantUnknown := []string{"iam", "s3", "kms"}
		if !slices.Equal(result.Summary.UnknownDomains, wantUnknown) {
			t.Fatalf("unknown_domains = %v, want %v", result.Summary.UnknownDomains, wantUnknown)
		}
		if !strings.Contains(result.CollectorReport.Error, "AccessDenied") {
			t.Fatalf("collector_report.error = %q, want AccessDenied detail", result.CollectorReport.Error)
		}
		if len(result.Findings) != 0 {
			t.Fatalf("unavailable/error sections must not produce clean or noisy findings: %+v", result.Findings)
		}
	})

	t.Run("unavailable when nothing observed", func(t *testing.T) {
		result, err := EvaluateSnapshot(&AccountSnapshot{}, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		if result.CollectorReport.Status != "unavailable" {
			t.Fatalf("status = %q, want unavailable", result.CollectorReport.Status)
		}
		if result.CollectorReport.Authoritative || result.CollectorReport.Observation.Authoritative {
			t.Fatalf("unavailable report must not be authoritative")
		}
		wantUnknown := []string{"iam", "s3", "ec2_sg", "kms", "imds_eks"}
		if !slices.Equal(result.Summary.UnknownDomains, wantUnknown) {
			t.Fatalf("unknown_domains = %v, want %v", result.Summary.UnknownDomains, wantUnknown)
		}
		if result.CollectorReport.Error == "" {
			t.Fatalf("unavailable report error must be populated")
		}
		if result.Findings == nil || len(result.Findings) != 0 {
			t.Fatalf("findings must be non-nil empty slice: %#v", result.Findings)
		}
	})

	t.Run("all sections observed but collection error is not authoritative", func(t *testing.T) {
		snapshot := completeFixture(t)
		snapshot.CollectionErrors = map[string]string{"sts": "AccessDenied: sts:GetCallerIdentity"}
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		if result.CollectorReport.Status != "partial" || result.CollectorReport.Authoritative {
			t.Fatalf("report must be partial when collection errors exist: %+v", result.CollectorReport)
		}
		if result.CollectorReport.Observation.Authoritative {
			t.Fatalf("observation must not be authoritative")
		}
		if !strings.Contains(result.CollectorReport.Error, "sts") {
			t.Fatalf("collector_report.error = %q, want sts detail", result.CollectorReport.Error)
		}
		if len(result.Summary.UnknownDomains) != 0 {
			t.Fatalf("all sections are observed, unknown_domains = %v", result.Summary.UnknownDomains)
		}
	})
}

func TestEvaluateCoverageAndBoundaries(t *testing.T) {
	clean := func() *AccountSnapshot {
		return &AccountSnapshot{
			AccountID: "111122223333",
			IAM: &IAMSnapshot{
				AccountSummary: AccountSummary{RootMFAEnabled: true},
			},
			S3:      &S3Snapshot{Buckets: []S3Bucket{}},
			EC2SG:   &EC2SGSnapshot{SecurityGroups: []SecurityGroup{}},
			KMS:     &KMSSnapshot{Keys: []KMSKey{}},
			IMDSEKS: &IMDSEKSSnapshot{},
		}
	}
	findingsFor := func(t *testing.T, snapshot *AccountSnapshot) []Finding {
		t.Helper()
		result, err := EvaluateSnapshot(snapshot, EvaluateOptions{})
		if err != nil {
			t.Fatalf("EvaluateSnapshot: %v", err)
		}
		return result.Findings
	}
	ruleIDs := func(findings []Finding) []string {
		ids := make([]string, 0, len(findings))
		for _, f := range findings {
			ids = append(ids, f.RuleID)
		}
		return ids
	}

	t.Run("iam boundaries", func(t *testing.T) {
		s := clean()
		s.IAM.Policies = []IAMPolicy{
			{PolicyName: "deny-star", ARN: "p1", Statements: []IAMStatement{{Effect: "Deny", Action: StringList{"*"}, Resource: StringList{"*"}}}},
			{PolicyName: "action-only", ARN: "p2", Statements: []IAMStatement{{Effect: "Allow", Action: StringList{"s3:*"}, Resource: StringList{"*"}}}},
			{PolicyName: "resource-only", ARN: "p3", Statements: []IAMStatement{{Effect: "Allow", Action: StringList{"*"}, Resource: StringList{"arn:aws:s3:::bucket"}}}},
		}
		s.IAM.Users = []IAMUser{
			{UserName: "inactive-old", ARN: "u1", MFAEnabled: false, AccessKeys: []IAMAccessKey{{AccessKeyID: "AKIA1", Status: "Inactive", CreatedAt: mustTime(t, "2020-01-01T00:00:00Z")}}},
			{UserName: "console-mfa", ARN: "u2", ConsoleLogin: true, MFAEnabled: true},
			{UserName: "age-days", ARN: "u3", MFAEnabled: true, AccessKeys: []IAMAccessKey{{AccessKeyID: "AKIA2", Status: "Active", AgeDays: intPtr(91)}}},
			{UserName: "exact-90", ARN: "u4", MFAEnabled: true, AccessKeys: []IAMAccessKey{{AccessKeyID: "AKIA3", Status: "Active", AgeDays: intPtr(90)}}},
		}
		got := ruleIDs(findingsFor(t, s))
		want := []string{RuleIAM002}
		if !slices.Equal(got, want) {
			t.Fatalf("rule ids = %v, want %v", got, want)
		}
	})

	t.Run("s3 boundaries", func(t *testing.T) {
		s := clean()
		s.S3.Buckets = []S3Bucket{
			{Name: "pab-allows-public-policy", PublicAccessBlock: &S3PublicAccessBlock{BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}, PublicPolicy: true, Encryption: &S3Encryption{Algorithm: "SSE-KMS"}, HTTPSOnly: true, AccessLogging: true},
			{Name: "public-policy-no-pab", PublicPolicy: true, Encryption: &S3Encryption{Algorithm: "aws:kms:dsse"}, HTTPSOnly: true, AccessLogging: true},
			{Name: "sse-s3-alias", PublicAccessBlock: &S3PublicAccessBlock{BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}, Encryption: &S3Encryption{Algorithm: "SSE-S3"}, HTTPSOnly: false, AccessLogging: true},
		}
		got := ruleIDs(findingsFor(t, s))
		want := []string{RuleS3001, RuleS3003}
		if !slices.Equal(got, want) {
			t.Fatalf("rule ids = %v, want %v", got, want)
		}
	})

	t.Run("ec2 sg boundaries", func(t *testing.T) {
		s := clean()
		s.EC2SG.SecurityGroups = []SecurityGroup{
			{GroupID: "sg-range", Ingress: []SecurityGroupRule{{Protocol: "tcp", FromPort: 20, ToPort: 25, IPRanges: []string{"0.0.0.0/0"}}}},
			{GroupID: "sg-all", Ingress: []SecurityGroupRule{{Protocol: "-1", IPRanges: []string{"0.0.0.0/0"}}}},
			{GroupID: "sg-web", Ingress: []SecurityGroupRule{{Protocol: "tcp", FromPort: 80, ToPort: 80, IPRanges: []string{"0.0.0.0/0"}}}},
			{GroupID: "sg-default-egress-only", GroupName: "default", IsDefault: true, Egress: []SecurityGroupRule{{Protocol: "-1", IPRanges: []string{"0.0.0.0/0"}}}},
			{GroupID: "sg-default-clean", GroupName: "default-clean", IsDefault: true},
		}
		got := ruleIDs(findingsFor(t, s))
		want := []string{RuleEC2001, RuleEC2001, RuleEC2002}
		if !slices.Equal(got, want) {
			t.Fatalf("rule ids = %v, want %v", got, want)
		}
	})

	t.Run("kms boundaries", func(t *testing.T) {
		s := clean()
		s.KMS.Keys = []KMSKey{
			{KeyID: "aws", ARN: "k1", KeyManager: "AWS", KeySpec: "SYMMETRIC_DEFAULT", RotationEnabled: false, Policy: json.RawMessage(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"kms:*","Resource":"*"}}`)},
			{KeyID: "asym", ARN: "k2", KeyManager: "CUSTOMER", KeySpec: "ECC_NIST_P256", RotationEnabled: false},
			{KeyID: "rotated", ARN: "k3", KeyManager: "CUSTOMER", KeySpec: "SYMMETRIC_DEFAULT", RotationEnabled: true, Policy: json.RawMessage(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/env":"prod"}}}]}`)},
			{KeyID: "wildcard-string", ARN: "k4", KeyManager: "CUSTOMER", KeySpec: "SYMMETRIC_DEFAULT", RotationEnabled: true, Policy: json.RawMessage(`"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"`)},
		}
		got := ruleIDs(findingsFor(t, s))
		want := []string{RuleKMS002}
		if !slices.Equal(got, want) {
			t.Fatalf("rule ids = %v, want %v", got, want)
		}
	})

	t.Run("imds and eks boundaries", func(t *testing.T) {
		s := clean()
		s.IMDSEKS = &IMDSEKSSnapshot{
			Instances: []EC2Instance{
				{InstanceID: "i-nested", MetadataOptions: &InstanceMetadataOptions{HTTPTokens: "required"}},
				{InstanceID: "i-optional", HTTPTokens: "optional"},
			},
			EKSClusters: []EKSCluster{
				{Name: "default-open", ARN: "c1", EndpointPublicAccess: true, EndpointPrivateAccess: false, EncryptionEnabled: true, AuditLoggingEnabled: true},
				{Name: "private", ARN: "c2", EndpointPublicAccess: true, PublicAccessCIDRs: []string{"0.0.0.0/0"}, EndpointPrivateAccess: true, EncryptionConfig: []EKSEncryptionConfig{{KeyARN: "k"}}, EnabledClusterLogTypes: []string{"audit"}},
				{Name: "no-audit", ARN: "c3", EndpointPublicAccess: false, EndpointPrivateAccess: true, EncryptionEnabled: true, EnabledClusterLogTypes: []string{"api"}},
			},
		}
		got := ruleIDs(findingsFor(t, s))
		want := []string{RuleEKS001, RuleEKS002, RuleIMDS001}
		if !slices.Equal(got, want) {
			t.Fatalf("rule ids = %v, want %v", got, want)
		}
	})

	t.Run("checks filter and validation", func(t *testing.T) {
		s := completeFixture(t)
		result, err := EvaluateSnapshot(s, EvaluateOptions{Checks: []string{"aws-kms", "kms"}})
		if err != nil {
			t.Fatalf("EvaluateSnapshot with checks: %v", err)
		}
		if len(result.Findings) != 2 {
			t.Fatalf("filtered findings = %d, want 2", len(result.Findings))
		}
		for _, finding := range result.Findings {
			if finding.Domain != "aws-kms" {
				t.Fatalf("unexpected finding domain %q", finding.Domain)
			}
		}
		if result.Summary.ByCheck["aws-kms"] != 2 || result.Summary.ByCheck["aws-iam"] != 0 {
			t.Fatalf("by_check = %v", result.Summary.ByCheck)
		}
		if _, err := EvaluateSnapshot(s, EvaluateOptions{Checks: []string{"aws-unknown"}}); err == nil {
			t.Fatalf("expected error for unknown check")
		}
		if _, err := EvaluateSnapshot(nil, EvaluateOptions{}); err == nil {
			t.Fatalf("expected error for nil snapshot")
		}
	})
}

func TestEvaluateFilteredChecksCoverageContract(t *testing.T) {
	snapshot := completeFixture(t)
	result, err := EvaluateSnapshot(snapshot, EvaluateOptions{Checks: []string{"aws-kms"}})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if result.CollectorReport.Status != "partial" {
		t.Fatalf("collector_report.status = %q, want partial", result.CollectorReport.Status)
	}
	if result.CollectorReport.Authoritative || result.Summary.Authoritative || result.Summary.Complete {
		t.Fatalf("filtered report must not be authoritative or complete: report=%+v summary=%+v", result.CollectorReport, result.Summary)
	}
	obs := result.CollectorReport.Observation
	if obs == nil || obs.State != "unknown" || obs.Authoritative || obs.Reason != "skipped" {
		t.Fatalf("observation = %+v, want unknown/skipped non-authoritative", obs)
	}
	wantUnknown := []string{"iam", "s3", "ec2_sg", "imds_eks"}
	if !slices.Equal(result.Summary.UnknownDomains, wantUnknown) {
		t.Fatalf("unknown_domains = %v, want %v", result.Summary.UnknownDomains, wantUnknown)
	}
	for _, domain := range wantUnknown {
		if result.CollectorReport.Domains[domain] != "skipped" {
			t.Fatalf("domains[%s] = %q, want skipped", domain, result.CollectorReport.Domains[domain])
		}
	}
	if result.CollectorReport.Domains["kms"] != "observed" {
		t.Fatalf("domains[kms] = %q, want observed", result.CollectorReport.Domains["kms"])
	}
	if result.CollectorReport.Error == "" || len(result.Findings) != 2 {
		t.Fatalf("unexpected filtered result: error=%q findings=%d", result.CollectorReport.Error, len(result.Findings))
	}
}

func TestEvaluateJSONAliasesAndSnapshotRoundTrip(t *testing.T) {
	raw := `{
		"account_id": "999988887777",
		"collected_at": "2026-02-01T00:00:00Z",
		"iam": {
			"account_summary": {"root_access_keys_present": false, "root_mfa_enabled": true},
			"users": [{
				"username": "legacy",
				"console_login_enabled": true,
				"mfa_active": false,
				"access_keys": [{"key_id": "AKIAOLD", "status": "Active", "create_date": "2025-01-01"}]
			}],
			"policies": [{
				"policy_name": "star",
				"document": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}}"
			}]
		},
		"s3": {
			"buckets": [{
				"bucket_name": "b1",
				"public_access_block": {"block_public_acls": true},
				"acl_public": true,
				"encryption": "AES256",
				"https_only_transport": true,
				"access_logging_enabled": true
			}]
		},
		"ec2_sg": {
			"groups": [{
				"id": "sg-1",
				"name": "default",
				"ingress": [{"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "ip_ranges": ["0.0.0.0/0"]}]
			}]
		},
		"kms": {
			"keys": [{
				"id": "k1",
				"manager": "CUSTOMER",
				"spec": "SYMMETRIC_DEFAULT",
				"auto_rotation_enabled": false,
				"policy": {"Statement": {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}}
			}]
		},
		"imds_eks": {
			"ec2_instances": [{"id": "i-1", "metadata_options": {"http_tokens": "optional"}}],
			"clusters": [{"cluster_name": "c1", "public_access": true, "public_access_cidrs": ["0.0.0.0/0"], "private_access": false, "secrets_encryption": false, "enabled_log_types": []}]
		}
	}`
	var snapshot AccountSnapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		t.Fatalf("unmarshal snapshot aliases: %v", err)
	}
	if snapshot.IMDSEKS == nil || len(snapshot.IMDSEKS.Instances) != 1 || snapshot.IMDSEKS.Instances[0].tokens() != "optional" {
		t.Fatalf("imds_eks aliases not decoded: %+v", snapshot.IMDSEKS)
	}
	result, err := EvaluateSnapshot(&snapshot, EvaluateOptions{})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, finding := range result.Findings {
		gotIDs[finding.RuleID] = true
	}
	for _, want := range []string{RuleIAM002, RuleIAM003, RuleS3001, RuleEC2001, RuleEC2002, RuleKMS001, RuleKMS002, RuleIMDS001, RuleEKS001, RuleEKS002} {
		if !gotIDs[want] {
			t.Fatalf("missing %s after alias decode; got %v", want, ruleIDsList(result.Findings))
		}
	}
	if result.CollectorReport.Status != "complete" || !result.CollectorReport.Authoritative {
		t.Fatalf("alias snapshot should be complete: %+v", result.CollectorReport)
	}
}

func ruleIDsList(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}
