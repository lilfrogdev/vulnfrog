package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var fixedNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func decodeTestSnapshot(t *testing.T, raw string) *ProjectSnapshot {
	t.Helper()
	s, err := decodeSnapshotBytes([]byte(raw))
	if err != nil {
		t.Fatalf("decodeSnapshotBytes: %v", err)
	}
	return s
}

func compliantSnapshotJSON(collected string) string {
	return `{
  "project_id": "test-project-123",
  "collected_at": "` + collected + `",
  "iam": {
    "policy": {
      "bindings": [
        {"role": "roles/viewer", "members": ["serviceAccount:viewer@test-project-123.iam.gserviceaccount.com", "user:alice@example.com"]},
        {"role": "roles/storage.objectViewer", "members": ["serviceAccount:viewer@test-project-123.iam.gserviceaccount.com"]}
      ]
    },
    "service_accounts": [
      {
        "email": "viewer@test-project-123.iam.gserviceaccount.com",
        "keys": [
          {"name": "projects/test-project-123/serviceAccounts/viewer@test-project-123.iam.gserviceaccount.com/keys/fresh", "keyType": "USER_MANAGED", "validAfterTime": "` + fixedNow.Add(-20*24*time.Hour).Format(time.RFC3339) + `"},
          {"name": "projects/test-project-123/serviceAccounts/viewer@test-project-123.iam.gserviceaccount.com/keys/sys", "keyType": "SYSTEM_MANAGED", "validAfterTime": "` + fixedNow.Add(-400*24*time.Hour).Format(time.RFC3339) + `"}
        ]
      }
    ]
  },
  "gcs": {
    "buckets": [
      {
        "name": "secure-bucket",
        "iamConfiguration": {
          "uniformBucketLevelAccess": {"enabled": true},
          "publicAccessPrevention": "enforced"
        },
        "encryption": {"default_kms_key_name": "projects/test-project-123/locations/global/keyRings/r/cryptoKeys/k"},
        "iam_policy": {
          "bindings": [{"role": "roles/storage.objectViewer", "members": ["user:alice@example.com"]}]
        }
      }
    ]
  },
  "vpc_fw": {
    "firewall_rules": [
      {"name": "https-world", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
      {"name": "ssh-corp", "direction": "INGRESS", "sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
      {"name": "disabled-ssh", "direction": "INGRESS", "disabled": true, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
      {"name": "egress-ssh", "direction": "EGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}
    ]
  },
  "kms": {
    "keys": [
      {
        "name": "projects/test-project-123/locations/global/keyRings/r/cryptoKeys/k",
        "rotationPeriod": "7776000s",
        "iam": {"bindings": [{"role": "roles/cloudkms.cryptoKeyVersions.useToEncrypt", "members": ["user:alice@example.com"]}]}
      },
      {
        "name": "projects/test-project-123/locations/global/keyRings/r/cryptoKeys/k30",
        "rotationPeriod": "2592000s",
        "policy": {"bindings": [{"role": "roles/cloudkms.admin", "members": ["serviceAccount:kmsadmin@test-project-123.iam.gserviceaccount.com"]}]}
      }
    ]
  },
  "gke_imds": {
    "clusters": [
      {
        "name": "secure-cluster",
        "legacyAbac": {"enabled": false},
        "masterAuthorizedNetworks": {"enabled": true, "cidrBlocks": [{"cidrBlock": "10.1.0.0/16"}]},
        "workloadIdentityConfig": {"workloadPool": "test-project-123.svc.id.goog"}
      }
    ],
    "instances": [
      {
        "name": "secure-instance",
        "metadata": {"items": [{"key": "disable-legacy-endpoints", "value": "true"}]},
        "serviceAccounts": [{"scopes": ["https://www.googleapis.com/auth/devstorage.read_only"]}]
      }
    ]
  }
}`
}

func ruleIDs(findings []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		out[f.RuleID]++
	}
	return out
}

func TestCompliantBaselineZeroFindingsComplete(t *testing.T) {
	snap := decodeTestSnapshot(t, compliantSnapshotJSON(fixedNow.Format(time.RFC3339)))
	res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
	if err != nil {
		t.Fatalf("EvaluateSnapshot: %v", err)
	}
	if len(res.Findings) != 0 {
		b, _ := json.Marshal(res.Findings)
		t.Fatalf("expected 0 findings on compliant baseline, got %s", string(b))
	}
	rep := res.CollectorReport
	if rep.Status != "complete" || !rep.Authoritative || rep.Truncated || rep.Error != "" {
		t.Fatalf("expected complete authoritative report, got %+v", rep)
	}
	if rep.Observation == nil || rep.Observation.State != "present" || rep.Observation.Reason != "" || rep.Observation.SchemaVersion != 1 {
		t.Fatalf("unexpected observation: %+v", rep.Observation)
	}
	if err := validateObservationRules(rep.Observation); err != nil {
		t.Fatal(err)
	}
	if res.SchemaVersion != FindingSchema {
		t.Fatalf("schema_version = %q", res.SchemaVersion)
	}
	if res.Summary.Status != "complete" || !res.Summary.Complete || !res.Summary.Authoritative || res.Summary.FindingCount != 0 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}

	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	_ = json.Unmarshal(data, &top)
	for _, key := range []string{"collector_report", "report"} {
		rawRep, ok := top[key]
		if !ok {
			t.Fatalf("missing JSON field %q", key)
		}
		var m map[string]any
		if err := json.Unmarshal(rawRep, &m); err != nil {
			t.Fatalf("decode %s: %v", key, err)
		}
		if m["status"] != "complete" || m["authoritative"] != true || m["truncated"] != false || m["error"] != "" {
			t.Fatalf("%s unexpected map: %v", key, m)
		}
		obsMap := m["observation"].(map[string]any)
		if obsMap["state"] != "present" || obsMap["reason"] != "" || obsMap["schema_version"] != float64(1) {
			t.Fatalf("%s observation map: %v", key, obsMap)
		}
	}
	if string(top["collector_report"]) != string(top["report"]) {
		t.Fatal("collector_report and report must be identical")
	}
}

func TestCSPMDomainPositiveRules(t *testing.T) {
	cases := []struct {
		name     string
		domain   string
		payload  string
		wantRule string
		severity string
	}{
		{
			name: "iam-owner-sa", domain: "iam", wantRule: RuleIAM001, severity: "critical",
			payload: `{"iam":{"bindings":[{"role":"roles/owner","members":["serviceAccount:sa@test-project-123.iam.gserviceaccount.com"]}]}}`,
		},
		{
			name: "iam-editor-sa", domain: "iam", wantRule: RuleIAM001, severity: "critical",
			payload: `{"iam":{"bindings":[{"role":"roles/editor","members":["serviceAccount:sa@test-project-123.iam.gserviceaccount.com"]}]}}`,
		},
		{
			name: "iam-public-allusers", domain: "iam", wantRule: RuleIAM002, severity: "critical",
			payload: `{"iam":{"policy":{"bindings":[{"role":"roles/viewer","members":["allUsers"]}]}}}`,
		},
		{
			name: "iam-public-authenticated", domain: "iam", wantRule: RuleIAM002, severity: "critical",
			payload: `{"iam":{"iam_policy":{"bindings":[{"role":"roles/viewer","members":["allAuthenticatedUsers"]}]}}}`,
		},
		{
			name: "iam-old-key", domain: "iam", wantRule: RuleIAM003, severity: "high",
			payload: `{"iam":{"service_accounts":[{"email":"sa@p.iam.gserviceaccount.com","keys":[{"name":"projects/test-project-123/serviceAccounts/sa@p.iam.gserviceaccount.com/keys/k1","key_type":"USER_MANAGED","status":"ACTIVE","valid_after_time":"` + fixedNow.Add(-120*24*time.Hour).Format(time.RFC3339) + `"}]}]}}`,
		},
		{
			name: "gcs-public-iam", domain: "gcs", wantRule: RuleGCS001, severity: "critical",
			payload: `{"gcs":{"buckets":[{"name":"pub-bucket","iam":{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}}]}}`,
		},
		{
			name: "gcs-public-acl", domain: "gcs", wantRule: RuleGCS001, severity: "critical",
			payload: `{"gcs":{"buckets":[{"name":"pub-acl-bucket","acl":[{"entity":"allAuthenticatedUsers","role":"READER"}]}]}}`,
		},
		{
			name: "gcs-ubla-disabled", domain: "gcs", wantRule: RuleGCS002, severity: "high",
			payload: `{"gcs":{"buckets":[{"name":"ubla-bucket","iam_configuration":{"uniform_bucket_level_access":{"enabled":false},"public_access_prevention":"enforced"},"default_kms_key_name":"projects/p/locations/global/keyRings/r/cryptoKeys/k"}]}}`,
		},
		{
			name: "gcs-no-cmek", domain: "gcs", wantRule: RuleGCS003, severity: "medium",
			payload: `{"gcs":{"buckets":[{"name":"nocmek-bucket","uniform_bucket_level_access":true,"public_access_prevention":"enforced"}]}}`,
		},
		{
			name: "gcs-pap-inherited", domain: "gcs", wantRule: RuleGCS003, severity: "medium",
			payload: `{"gcs":{"buckets":[{"name":"pap-bucket","uniform_bucket_level_access":true,"public_access_prevention":"inherited","default_kms_key_name":"key"}]}}`,
		},
		{
			name: "vpc-world-ssh", domain: "vpc_fw", wantRule: RuleVPC001, severity: "critical",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"ssh-open","direction":"INGRESS","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]}}`,
		},
		{
			name: "vpc-world-ipv6-port-range", domain: "vpc_fw", wantRule: RuleVPC001, severity: "critical",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"range-open","direction":"INGRESS","sourceRanges":["::/0"],"allowed":[{"IPProtocol":"tcp","ports":["1-1024"]}]}]}}`,
		},
		{
			name: "kms-no-rotation", domain: "kms", wantRule: RuleKMS001, severity: "medium",
			payload: `{"kms":{"keys":[{"name":"projects/p/locations/global/keyRings/r/cryptoKeys/k1"}]}}`,
		},
		{
			name: "kms-rotation-too-long", domain: "kms", wantRule: RuleKMS001, severity: "medium",
			payload: `{"kms":{"keys":[{"name":"projects/p/locations/global/keyRings/r/cryptoKeys/k2","rotationPeriod":"8640000s"}]}}`,
		},
		{
			name: "kms-public-binding", domain: "kms", wantRule: RuleKMS002, severity: "high",
			payload: `{"kms":{"keys":[{"name":"projects/p/locations/global/keyRings/r/cryptoKeys/k3","rotationPeriod":"2592000s","bindings":[{"role":"roles/viewer","members":["allUsers"]}]}]}}`,
		},
		{
			name: "kms-admin-domain-broad", domain: "kms", wantRule: RuleKMS002, severity: "high",
			payload: `{"kms":{"keys":[{"name":"projects/p/locations/global/keyRings/r/cryptoKeys/k4","rotationPeriod":"2592000s","policy":{"bindings":[{"role":"roles/cloudkms.admin","members":["domain:example.com"]}]}}]}}`,
		},
		{
			name: "gke-abac", domain: "gke_imds", wantRule: RuleGKE001, severity: "high",
			payload: `{"gke_imds":{"clusters":[{"name":"c1","legacy_abac":{"enabled":true},"master_authorized_networks":{"enabled":true,"cidr_blocks":[{"cidr_block":"10.0.0.0/8"}]},"workload_identity_config":{"workload_pool":"test-project-123.svc.id.goog"}}]}}`,
		},
		{
			name: "gke-public-master-no-networks", domain: "gke_imds", wantRule: RuleGKE002, severity: "critical",
			payload: `{"gke_imds":{"clusters":[{"name":"c2","master_authorized_networks":{"enabled":false},"workload_identity_config":{"workload_pool":"test-project-123.svc.id.goog"}}]}}`,
		},
		{
			name: "gke-public-master-world-cidr", domain: "gke_imds", wantRule: RuleGKE002, severity: "critical",
			payload: `{"gke_imds":{"clusters":[{"name":"c3","master_authorized_networks":{"enabled":true,"cidr_blocks":[{"cidr_block":"0.0.0.0/0"}]},"workload_identity_config":{"workload_pool":"test-project-123.svc.id.goog"}}]}}`,
		},
		{
			name: "gke-workload-identity-disabled", domain: "gke_imds", wantRule: RuleGKE003, severity: "high",
			payload: `{"gke_imds":{"clusters":[{"name":"c4","legacy_abac":{"enabled":false},"master_authorized_networks":{"enabled":true,"cidr_blocks":[{"cidr_block":"10.0.0.0/8"}]},"workload_identity_config":{"workload_pool":""}}]}}`,
		},
		{
			name: "gke-instance-legacy-metadata", domain: "gke_imds", wantRule: RuleGKE004, severity: "high",
			payload: `{"gke_imds":{"instances":[{"name":"vm1","metadata":{"items":[{"key":"disable-legacy-endpoints","value":"false"}]},"service_accounts":[{"scopes":["https://www.googleapis.com/auth/devstorage.read_only"]}]}]}}`,
		},
		{
			name: "gke-instance-cloud-platform-scope", domain: "gke_imds", wantRule: RuleGKE004, severity: "high",
			payload: `{"gke_imds":{"instances":[{"name":"vm2","metadata":{"items":[{"key":"disable-legacy-endpoints","value":"true"}]},"serviceAccounts":[{"scopes":["https://www.googleapis.com/auth/cloud-platform"]}]}]}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := decodeTestSnapshot(t, tc.payload)
			res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
			if err != nil {
				t.Fatalf("EvaluateSnapshot: %v", err)
			}
			var matches []Finding
			for _, f := range res.Findings {
				if f.RuleID == tc.wantRule {
					matches = append(matches, f)
				}
			}
			if len(matches) == 0 {
				t.Fatalf("expected finding %s, got rules %v", tc.wantRule, ruleIDs(res.Findings))
			}
			for _, f := range matches {
				if f.Severity != tc.severity {
					t.Fatalf("rule %s severity = %s, want %s", f.RuleID, f.Severity, tc.severity)
				}
				if f.SchemaVersion != FindingSchema || f.Schema != FindingSchema {
					t.Fatalf("finding schema mismatch: %+v", f)
				}
				if len(f.Fingerprint) != 64 {
					t.Fatalf("fingerprint len = %d, want 64 hex chars", len(f.Fingerprint))
				}
				if _, err := hex.DecodeString(f.Fingerprint); err != nil {
					t.Fatalf("fingerprint not hex: %v", err)
				}
				if len(f.Controls) == 0 || len(f.Title) == 0 || len(f.Remediation) == 0 || f.Resource == "" || f.ResourceType == "" || f.Evidence == nil {
					t.Fatalf("finding missing metadata: %+v", f)
				}
				parsedTime, err := time.Parse(time.RFC3339, f.ObservedAt)
				if err != nil {
					t.Fatalf("observed_at not RFC3339: %v", err)
				}
				if parsedTime.Location() != time.UTC {
					t.Fatalf("observed_at not UTC: %s", f.ObservedAt)
				}
			}
		})
	}
}

func TestCSPMNegativeEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "iam-owner-to-user-not-sa",
			payload: `{"iam":{"bindings":[{"role":"roles/owner","members":["user:alice@example.com"]},{"role":"roles/editor","members":["group:admins@example.com"]}]}}`,
		},
		{
			name:    "iam-key-exact-90d-not-older",
			payload: `{"iam":{"service_accounts":[{"email":"sa@p.iam.gserviceaccount.com","keys":[{"key_type":"USER_MANAGED","valid_after_time":"` + fixedNow.Add(-90*24*time.Hour).Format(time.RFC3339) + `"}]}]}}`,
		},
		{
			name:    "iam-system-managed-old-ignored",
			payload: `{"iam":{"service_accounts":[{"email":"sa@p.iam.gserviceaccount.com","keys":[{"key_type":"SYSTEM_MANAGED","valid_after_time":"` + fixedNow.Add(-500*24*time.Hour).Format(time.RFC3339) + `"}]}]}}`,
		},
		{
			name:    "iam-disabled-old-key-ignored",
			payload: `{"iam":{"service_accounts":[{"email":"sa@p.iam.gserviceaccount.com","keys":[{"key_type":"USER_MANAGED","disabled":true,"valid_after_time":"` + fixedNow.Add(-500*24*time.Hour).Format(time.RFC3339) + `"},{"key_type":"USER_MANAGED","status":"DISABLED","valid_after_time":"` + fixedNow.Add(-500*24*time.Hour).Format(time.RFC3339) + `"}]}]}}`,
		},
		{
			name:    "vpc-non-sensitive-port-443",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"https","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["443"]}]}]}}`,
		},
		{
			name:    "vpc-range-stops-before-sensitive",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"range","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["1-21"]}]}]}}`,
		},
		{
			name:    "vpc-icmp-not-port-rule",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"icmp","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"icmp"}]}]}}`,
		},
		{
			name:    "vpc-egress-disabled",
			payload: `{"vpc_fw":{"firewall_rules":[{"name":"egress","direction":"EGRESS","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]},{"name":"disabled","direction":"INGRESS","disabled":true,"source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]}}`,
		},
		{
			name:    "kms-90d-exact-and-specific-admin-ok",
			payload: `{"kms":{"keys":[{"name":"k","rotationPeriod":"7776000s","bindings":[{"role":"roles/cloudkms.admin","members":["user:alice@example.com","serviceAccount:sa@p.iam.gserviceaccount.com"]},{"role":"roles/owner","members":["user:bob@example.com"]}]}]}}`,
		},
		{
			name:    "gke-private-endpoint-and-restricted-cidr",
			payload: `{"gke_imds":{"clusters":[{"name":"c","legacy_abac":{"enabled":false},"private_cluster_config":{"enable_private_endpoint":true},"master_authorized_networks":{"enabled":false},"workload_identity_config":{"workload_pool":"p.svc.id.goog"}},{"name":"c2","master_authorized_networks":{"enabled":true,"cidr_blocks":[{"cidr_block":"192.168.0.0/16"}]},"workload_identity_config":{"workload_pool":"p.svc.id.goog"}}]}}`,
		},
		{
			name:    "instance-legacy-disabled-and-readonly-scope",
			payload: `{"gke_imds":{"instances":[{"name":"vm","metadata":{"disable-legacy-endpoints":"true"},"scopes":["https://www.googleapis.com/auth/cloud-platform.read-only","https://www.googleapis.com/auth/compute.readonly"]}]}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := decodeTestSnapshot(t, tc.payload)
			res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
			if err != nil {
				t.Fatalf("EvaluateSnapshot: %v", err)
			}
			if len(res.Findings) != 0 {
				b, _ := json.Marshal(res.Findings)
				t.Fatalf("expected 0 findings for negative case %s, got %s", tc.name, string(b))
			}
		})
	}
}

func TestVPCEverySensitivePortAndAllProtocol(t *testing.T) {
	ports := []string{"22", "3389", "5432", "3306", "6379", "2375", "9200", "27017"}
	for _, p := range ports {
		snap := decodeTestSnapshot(t, `{"vpc_fw":{"firewall_rules":[{"name":"fw-`+p+`","direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["`+p+`"]}]}]}}`)
		res, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if ruleIDs(res.Findings)[RuleVPC001] != 1 {
			t.Fatalf("port %s not flagged: %v", p, ruleIDs(res.Findings))
		}
	}
	allProto := decodeTestSnapshot(t, `{"vpc_fw":{"firewall_rules":[{"name":"all-proto","direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}]}]}}`)
	res, _ := EvaluateSnapshot(allProto, EvaluateOptions{Now: fixedNow})
	if ruleIDs(res.Findings)[RuleVPC001] != 1 {
		t.Fatal("IPProtocol all not flagged")
	}
	fullRange := decodeTestSnapshot(t, `{"vpc_fw":{"firewall_rules":[{"name":"0-65535","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["0-65535"]}]}]}}`)
	res2, _ := EvaluateSnapshot(fullRange, EvaluateOptions{Now: fixedNow})
	if ruleIDs(res2.Findings)[RuleVPC001] != 1 {
		t.Fatal("0-65535 port range not flagged")
	}
}

func TestFindingOrderingAndDeterminism(t *testing.T) {
	payload := `{
  "project_id": "test-project-123",
  "iam": {
    "bindings": [
      {"role":"roles/owner","members":["serviceAccount:z@p.iam.gserviceaccount.com","serviceAccount:a@p.iam.gserviceaccount.com"]},
      {"role":"roles/editor","members":["allUsers"]}
    ],
    "service_accounts": [
      {"email":"sa2@p.iam.gserviceaccount.com","keys":[{"key_id":"k2","key_type":"USER_MANAGED","age_days":200}]},
      {"email":"sa1@p.iam.gserviceaccount.com","keys":[{"key_id":"k1","key_type":"USER_MANAGED","age_days":200}]}
    ]
  },
  "gcs": {"buckets":[{"name":"b-bucket","public_acl":true},{"name":"a-bucket"}]},
  "vpc_fw": {"firewall_rules":[{"name":"fw-z","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22","3389"]}]},{"name":"fw-a","source_ranges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}]}]},
  "kms": {"keys":[{"name":"key-z","bindings":[{"role":"roles/viewer","members":["allAuthenticatedUsers"]}]},{"name":"key-a","rotation_period":"100d"}]},
  "gke_imds": {"clusters":[{"name":"gke-z"},{"name":"gke-a","legacy_abac":{"enabled":true}}],"instances":[{"name":"vm-z"},{"name":"vm-a","metadata":{"disable-legacy-endpoints":"true"},"scopes":["cloud-platform"]}]}
}`
	snap := decodeTestSnapshot(t, payload)
	res1, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := EvaluateSnapshot(snap, EvaluateOptions{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(res1)
	b2, _ := json.Marshal(res2)
	if !bytes.Equal(b1, b2) {
		t.Fatal("EvaluateSnapshot output is not byte-identical across runs")
	}
	if len(res1.Findings) < 10 {
		t.Fatalf("expected many findings on dirty snapshot, got %d", len(res1.Findings))
	}
	for i := 1; i < len(res1.Findings); i++ {
		a, b := res1.Findings[i-1], res1.Findings[i]
		lessOrEqual := a.RuleID < b.RuleID ||
			(a.RuleID == b.RuleID && a.Resource < b.Resource) ||
			(a.RuleID == b.RuleID && a.Resource == b.Resource && a.Fingerprint <= b.Fingerprint)
		if !lessOrEqual {
			t.Fatalf("findings not sorted at index %d: %s/%s then %s/%s", i, a.RuleID, a.Resource, b.RuleID, b.Resource)
		}
	}
	for _, wantRule := range []string{RuleIAM001, RuleIAM002, RuleIAM003, RuleGCS001, RuleGCS002, RuleGCS003, RuleVPC001, RuleKMS001, RuleKMS002, RuleGKE001, RuleGKE002, RuleGKE003, RuleGKE004} {
		if ruleIDs(res1.Findings)[wantRule] == 0 {
			t.Fatalf("dirty snapshot missing expected rule %s (got %v)", wantRule, ruleIDs(res1.Findings))
		}
	}
}

func TestCollectorReportAllStatesAndReasons(t *testing.T) {
	snap := decodeTestSnapshot(t, compliantSnapshotJSON(fixedNow.Format(time.RFC3339)))

	t.Run("partial-missing-domain", func(t *testing.T) {
		snapCopy := *snap
		snapCopy.GCS = nil
		res, err := EvaluateSnapshot(&snapCopy, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Status != "partial" || res.CollectorReport.Authoritative {
			t.Fatalf("expected partial non-authoritative, got %+v", res.CollectorReport)
		}
		if err := validateObservationRules(res.CollectorReport.Observation); err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Observation.State != "unknown" {
			t.Fatal("expected unknown observation state")
		}
	})

	t.Run("partial-checks-subset-skips-others", func(t *testing.T) {
		res, err := EvaluateSnapshot(snap, EvaluateOptions{Checks: []string{"gcp-iam", "kms"}, Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Status != "partial" || res.CollectorReport.Authoritative {
			t.Fatalf("expected partial report with subset checks, got %+v", res.CollectorReport)
		}
		if err := validateObservationRules(res.CollectorReport.Observation); err != nil {
			t.Fatal(err)
		}
		if len(res.Summary.UnknownDomains) != 3 {
			t.Fatalf("expected 3 skipped unknown domains, got %v", res.Summary.UnknownDomains)
		}
	})

	t.Run("unavailable-zero-observed", func(t *testing.T) {
		res, err := EvaluateSnapshot(&ProjectSnapshot{ProjectID: "test-project-123"}, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Status != "unavailable" || res.CollectorReport.Authoritative {
			t.Fatalf("expected unavailable report, got %+v", res.CollectorReport)
		}
		if err := validateObservationRules(res.CollectorReport.Observation); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unavailable-denied-reason", func(t *testing.T) {
		s := &ProjectSnapshot{
			ProjectID: "test-project-123",
			IAM:       &IAMSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			GCS:       &GCSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			VPCFW:     &VPCFWSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			KMS:       &KMSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			GKEIMDS:   &GKEIMDSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
		}
		res, err := EvaluateSnapshot(s, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Observation.Reason != "denied" {
			t.Fatalf("expected denied reason, got %q", res.CollectorReport.Observation.Reason)
		}
		if err := validateObservationRules(res.CollectorReport.Observation); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("all-skipped-status", func(t *testing.T) {
		allDisabled := map[string]bool{"iam": false, "gcs": false, "vpc_fw": false, "kms": false, "gke_imds": false}
		rep, _ := buildCollectorReport(snap, allDisabled, fixedNow)
		if rep.Status != "skipped" || rep.Authoritative {
			t.Fatalf("expected skipped status, got %+v", rep)
		}
		if rep.Observation.State != "unknown" || rep.Observation.Reason != "skipped" {
			t.Fatalf("expected unknown/skipped observation, got %+v", rep.Observation)
		}
		if err := validateObservationRules(rep.Observation); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("truncated-section-partial-truncated", func(t *testing.T) {
		snapCopy := *snap
		kmsCopy := *snap.KMS
		kmsCopy.Truncated = true
		snapCopy.KMS = &kmsCopy
		res, err := EvaluateSnapshot(&snapCopy, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		rep := res.CollectorReport
		if rep.Status != "partial" || !rep.Truncated || rep.Authoritative || rep.Observation.Reason != "truncated" {
			t.Fatalf("unexpected truncated report: %+v", rep)
		}
		if err := validateObservationRules(rep.Observation); err != nil {
			t.Fatal(err)
		}
		// Simulate pluginhost.finalizeCollectorReport: complete must remain valid, others stay non-authoritative.
		switch rep.Status {
		case "complete", "partial", "unavailable", "skipped":
		default:
			t.Fatalf("status %q not accepted by pluginhost.finalizeCollectorReport", rep.Status)
		}
	})

	t.Run("unknown-check-rejected", func(t *testing.T) {
		if _, err := EvaluateSnapshot(snap, EvaluateOptions{Checks: []string{"not-a-real-check"}}); err == nil {
			t.Fatal("expected unknown check error")
		}
	})

	t.Run("cherry-picked-invariants", func(t *testing.T) {
		// All-denied empty sections report unavailable, not partial.
		denied := &ProjectSnapshot{
			ProjectID: "demo-12345",
			IAM:       &IAMSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			GCS:       &GCSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			VPCFW:     &VPCFWSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			KMS:       &KMSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
			GKEIMDS:   &GKEIMDSSnapshot{SectionStatus: SectionStatus{AccessDenied: true}},
		}
		res, err := EvaluateSnapshot(denied, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if res.CollectorReport.Status != "unavailable" || res.CollectorReport.Authoritative {
			t.Fatalf("expected unavailable status for all-denied snapshot, got %+v", res.CollectorReport)
		}
		// masterAuthorizedNetworksConfig with restricted CIDR must not FP on GCP-GKE-002.
		var cluster GKECluster
		if err := json.Unmarshal([]byte(`{"name":"ok-gke","masterAuthorizedNetworksConfig":{"enabled":true,"cidrBlocks":[{"cidrBlock":"10.10.0.0/16"}]},"workloadIdentityConfig":{"workloadPool":"demo.svc.id.goog"}}`), &cluster); err != nil {
			t.Fatal(err)
		}
		gkeSnap := decodeTestSnapshot(t, compliantSnapshotJSON(fixedNow.Format(time.RFC3339)))
		gkeSnap.GKEIMDS.Clusters = []GKECluster{cluster}
		gkeRes, err := EvaluateSnapshot(gkeSnap, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if len(gkeRes.Findings) != 0 {
			t.Fatalf("expected 0 findings on clean masterAuthorizedNetworksConfig cluster, got %+v", gkeRes.Findings)
		}
		// Expired SA key must not fire GCP-IAM-003.
		expiredAt := fixedNow.Add(-24 * time.Hour)
		createdAt := fixedNow.Add(-120 * 24 * time.Hour)
		iamSnap := decodeTestSnapshot(t, compliantSnapshotJSON(fixedNow.Format(time.RFC3339)))
		iamSnap.IAM.Keys = []ServiceAccountKey{{
			KeyID: "expired-k1", KeyType: "USER_MANAGED", CreatedAt: &createdAt, ValidBeforeTime: &expiredAt,
		}}
		iamRes, err := EvaluateSnapshot(iamSnap, EvaluateOptions{Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		if len(iamRes.Findings) != 0 {
			t.Fatalf("expected expired SA key to be skipped, got %+v", iamRes.Findings)
		}
		// Env secret scrubbing redacts opaque GCP_ACCESS_TOKEN in non-airgap errors.
		redacted := redactSecrets("failed with opaque-secret-value-999", func(k string) string {
			if k == "GCP_ACCESS_TOKEN" {
				return "opaque-secret-value-999"
			}
			return ""
		})
		if strings.Contains(redacted, "opaque-secret-value-999") {
			t.Fatalf("failed to redact opaque GCP_ACCESS_TOKEN: %q", redacted)
		}
	})
}
