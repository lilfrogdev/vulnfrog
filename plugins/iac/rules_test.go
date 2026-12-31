package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustScan(t *testing.T, path string, groups ...string) *ScanResult {
	t.Helper()
	out, err := scan(request{scanArgs: scanArgs{Path: path, Checks: groups}}, maxScanBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.Report, out.CollectorReport) || out.Report.Observation.SchemaVersion != 1 ||
		out.Report.Observation.ObservedAt.IsZero() || out.Report.StartedAt.After(out.Report.CollectedAt) ||
		out.Findings == nil || out.Summary.FindingCount != len(out.Findings) {
		t.Fatalf("invalid scan result: %+v", out.Report)
	}
	return out
}

func wantFindings(t *testing.T, out *ScanResult, want ...string) {
	t.Helper()
	r := out.Report
	if r.Status != "complete" || !r.Authoritative || r.Error != "" || r.Truncated ||
		r.Observation.State != "present" || r.Observation.Reason != "" {
		t.Fatalf("unexpected report: %+v", r)
	}
	assertFindingLines(t, out, want...)
}

func wantSkippedFindings(t *testing.T, out *ScanResult, want ...string) {
	t.Helper()
	r := out.Report
	if r.Status != "partial" || r.Authoritative || r.Error == "" || r.Truncated ||
		r.Observation.State != "unknown" || r.Observation.Reason != "skipped" {
		t.Fatalf("unexpected filtered report: %+v", r)
	}
	assertFindingLines(t, out, want...)
}

func assertFindingLines(t *testing.T, out *ScanResult, want ...string) {
	t.Helper()
	var got []string
	seen := map[string]bool{}
	for _, f := range out.Findings {
		e := f.Evidence
		pos := fmt.Sprintf("%s:%d", e["file"], e["line"])
		if e["file_line"] != pos || e["attribute"] == "" || f.SchemaVersion != "vulnfrog.finding.v1" ||
			f.Fingerprint == "" || seen[f.Fingerprint] || f.Title == "" || f.ResourceType == "" {
			t.Fatalf("invalid finding: %+v", f)
		}
		seen[f.Fingerprint] = true
		got = append(got, fmt.Sprintf("%s %s %s", f.RuleID, f.Severity, pos))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAWS(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	fixture(t, dir, "env/aws.tf", `# resource "aws_kms_key" "comment" {}
resource "aws_s3_bucket" "bucket" {
  acl = "public\u002dread" // comment
}
/* skip
resource "aws_iam_policy" "ignore" {} */
resource "aws_security_group" "db" {
  ingress { protocol = "tcp" from_port = 20 to_port = 23
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress { protocol = -1 ipv6_cidr_blocks = ["::/0"] }
}
resource "aws_iam_role_policy" "role" {
  policy = jsonencode({ Statement = [{ Effect = "Allow",
    Action = ["*:*"], Resource = "*"
  }] })
}
resource "aws_instance" "vm" {
  root_block_device { encrypted = false }
  metadata_options {
    http_tokens = "optional"
  }
}
resource "aws_kms_key" "key" {}
resource "aws_db_instance" "db" { storage_encrypted = false }
resource "aws_ebs_volume" "ebs" { encrypted = false }
resource "aws_launch_template" "lt" { metadata_options {} }
resource "aws_s3_bucket_public_access_block" "pab" { block_public_policy = false }
resource "aws_security_group_rule" "admin" { type = "ingress" from_port = 3389 to_port = 3389 cidr_blocks = ["0.0.0.0/0"] }
resource "aws_vpc_security_group_ingress_rule" "any" { ip_protocol = "-1" cidr_ipv6 = "::/0" }
`)
	wantFindings(t, mustScan(t, dir),
		"IAC-TF-AWS-001 critical env/aws.tf:3",
		"IAC-TF-AWS-002 critical env/aws.tf:9",
		"IAC-TF-AWS-002 critical env/aws.tf:11",
		"IAC-TF-AWS-003 critical env/aws.tf:15",
		"IAC-TF-AWS-004 high env/aws.tf:19",
		"IAC-TF-AWS-005 high env/aws.tf:21",
		"IAC-TF-AWS-004 high env/aws.tf:24",
		"IAC-TF-AWS-004 high env/aws.tf:25",
		"IAC-TF-AWS-004 high env/aws.tf:26",
		"IAC-TF-AWS-005 high env/aws.tf:27",
		"IAC-TF-AWS-001 critical env/aws.tf:28",
		"IAC-TF-AWS-002 critical env/aws.tf:29",
		"IAC-TF-AWS-002 critical env/aws.tf:30")
}

func TestIAMPolicyForms(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "iam.tf", `data "aws_iam_policy_document" "doc" {
  statement {
    actions = ["s3:ListBucket", "*"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "one" {
  policy = <<-EOF
    {"Statement": [{
      "Action": "*",
      "Effect": "Allow", "Resource": ["*"]}]}
    EOF
}
resource "aws_iam_policy" "two" {
  policy = <<EOF
{"Statement": {"Effect":"Allow","Action":"*","Resource":"*"}}
EOF
}
resource "aws_iam_policy" "three" {
  policy = "{\"Statement\": [\n{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}`)
	wantFindings(t, mustScan(t, path),
		"IAC-TF-AWS-003 critical iam.tf:3",
		"IAC-TF-AWS-003 critical iam.tf:10",
		"IAC-TF-AWS-003 critical iam.tf:16",
		"IAC-TF-AWS-003 critical iam.tf:20")
}

func TestHCLReferencesAndNestedExpressions(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "refs.tf", `resource "aws_s3_bucket" "bucket" {
  count = var.enabled ? 1 : 0
  bucket = "${format("%s.name", var.name)}"
  tags = merge(local.defaults, { Team = var.teams[0].name })
  acl = ("public-read")
}
resource "google_kms_crypto_key" "slow" { rotation_period = "91d" }`)
	wantFindings(t, mustScan(t, path),
		"IAC-TF-AWS-001 critical refs.tf:5", "IAC-TF-GCP-003 high refs.tf:7")
}

func TestAllSensitivePorts(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	var src strings.Builder
	var want []string
	for i, port := range []int{22, 3389, 5432, 3306, 6379, 1433, 2375, 9200, 27017} {
		fmt.Fprintf(&src, "resource \"aws_security_group_rule\" \"p%d\" { type = \"ingress\" cidr_blocks = [\"0.0.0.0/0\"] from_port = %d to_port = %d }\n", port, port, port)
		want = append(want, fmt.Sprintf("IAC-TF-AWS-002 critical ports.tf:%d", i+1))
	}
	wantFindings(t, mustScan(t, fixture(t, dir, "ports.tf", src.String())), want...)
}

func TestGCPAzure(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "main.tf", `resource "google_storage_bucket_iam_member" "public" { member = "allUsers" }
resource "google_storage_bucket_iam_binding" "group" { members = ["allAuthenticatedUsers"] }
resource "google_storage_bucket" "bucket" { uniform_bucket_level_access = false }
resource "google_compute_firewall" "db" {
  source_ranges = ["::/0"]
  allow { protocol = "tcp" ports = ["5430-5440"] }
}
resource "google_compute_firewall" "all" { allow { protocol = "all" } source_ranges = ["0.0.0.0/0"] }
resource "google_kms_crypto_key" "no_rotation" {}
resource "google_kms_crypto_key" "slow" { rotation_period = "7776001s" }
resource "google_container_cluster" "old" {
  enable_legacy_abac = true
  master_authorized_networks_config {
    cidr_blocks { cidr_block = "0.0.0.0/0" }
  }
}
resource "google_project_iam_binding" "all" { members = ["allUsers"] }
resource "azurerm_storage_account" "storage" {
  allow_nested_items_to_be_public = true
  allow_blob_public_access = true
  enable_https_traffic_only = false
  https_traffic_only_enabled = false
  min_tls_version = "TLS1_1"
}
resource "azurerm_network_security_group" "nsg" {
  security_rule { direction = "Inbound" access = "Allow"
    source_address_prefix = "Internet"
    destination_port_ranges = ["3000-3450"]
  }
}
resource "azurerm_network_security_rule" "all" { direction = "Inbound" access = "Allow" source_address_prefixes = ["*"] destination_port_range = "*" }
resource "azurerm_key_vault" "vault" {
  purge_protection_enabled = false
  soft_delete_retention_days = 0
}
resource "azurerm_kubernetes_cluster" "aks" { role_based_access_control_enabled = false }`)
	wantSkippedFindings(t, mustScan(t, path, "tf-gcp"),
		"IAC-TF-GCP-001 critical main.tf:1", "IAC-TF-GCP-001 critical main.tf:2", "IAC-TF-GCP-001 critical main.tf:3",
		"IAC-TF-GCP-002 critical main.tf:5", "IAC-TF-GCP-002 critical main.tf:8",
		"IAC-TF-GCP-003 high main.tf:9", "IAC-TF-GCP-003 high main.tf:10",
		"IAC-TF-GCP-004 high main.tf:12", "IAC-TF-GCP-004 high main.tf:14", "IAC-TF-GCP-004 high main.tf:17")
	wantSkippedFindings(t, mustScan(t, path, "tf-azure"),
		"IAC-TF-AZURE-001 critical main.tf:19", "IAC-TF-AZURE-001 critical main.tf:20",
		"IAC-TF-AZURE-001 critical main.tf:21", "IAC-TF-AZURE-001 critical main.tf:22", "IAC-TF-AZURE-001 critical main.tf:23",
		"IAC-TF-AZURE-002 critical main.tf:27", "IAC-TF-AZURE-002 critical main.tf:31",
		"IAC-TF-AZURE-003 high main.tf:33", "IAC-TF-AZURE-003 high main.tf:34", "IAC-TF-AZURE-003 high main.tf:36")
}

func TestTerraformJSONAndPlan(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	fixture(t, dir, "input.tf.json", `{
 "resource": {
   "aws_s3_bucket": {"ok":{"acl":"private"},"public":{
     "acl": "public-read-write"
   }},
   "aws_instance": {"vm":{"metadata_options":[
      {"http_tokens":"optional"}
   ]}}
 }
}`)
	fixture(t, dir, "plan.json", `{
 "planned_values": {"root_module": {
   "resources": [{"type":"aws_s3_bucket", "address":"aws_s3_bucket.x", "values":{
     "acl": "public-read"
   }}],
   "child_modules":[{"resources":[{"type":"google_compute_firewall","values":{
     "source_ranges":["0.0.0.0/0"],
     "allow":[{"protocol":"tcp","ports":["9200"]}]
   }}]}]
 }},
 "resource_changes": [
   {"type":"aws_s3_bucket","address":"aws_s3_bucket.x","change":{"after":{"acl":"public-read"}}},
   {"type":"aws_kms_key","change":{"before":{},"after":null}},
   {"type":"azurerm_key_vault","change":{"after":{
     "purge_protection_enabled":false
   }}}
 ]
}`)
	wantFindings(t, mustScan(t, dir),
		"IAC-TF-AWS-001 critical input.tf.json:4", "IAC-TF-AWS-005 high input.tf.json:7",
		"IAC-TF-AWS-001 critical plan.json:4", "IAC-TF-GCP-002 critical plan.json:7", "IAC-TF-AZURE-003 high plan.json:15")
}

func TestKubernetes(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "rendered.yaml", `---
# Source: chart/templates/workload.yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: "web#1"}
spec:
  template:
    spec:
      hostNetwork: true # host
      hostIPC: true
      hostPID: true
      volumes:
      - name: system
        hostPath: {path: '/var/log'}
      containers:
        - name: app
          securityContext:
            privileged: true
            runAsUser: 0
          env:
          - name: API_KEY
            value: "never-print #1"
      ephemeralContainers: [{name: debug, securityContext: {privileged: true}}]
      initContainers:
        - securityContext: {privileged: true, runAsNonRoot: false}
---
apiVersion: v1
kind: Secret
data: {token: bmV2ZXItcHJpbnQ=}
stringData:
  password: |-
    never-print #2
    privileged: true
  other: >
    never-print #3
---
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  rules:
    - resources: ["*"]
      verbs: ['*']
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  roleRef: {kind: ClusterRole, name: cluster-admin}
- apiVersion: networking.k8s.io/v1
  kind: Ingress
  spec: {rules: []}
`)
	out := mustScan(t, path)
	wantFindings(t, out,
		"IAC-K8S-002 high rendered.yaml:9", "IAC-K8S-002 high rendered.yaml:10", "IAC-K8S-002 high rendered.yaml:11",
		"IAC-K8S-002 high rendered.yaml:14", "IAC-K8S-001 critical rendered.yaml:18", "IAC-K8S-003 high rendered.yaml:19",
		"IAC-K8S-005 high rendered.yaml:22", "IAC-K8S-001 critical rendered.yaml:23", "IAC-K8S-001 critical rendered.yaml:25",
		"IAC-K8S-003 high rendered.yaml:25", "IAC-K8S-005 high rendered.yaml:29", "IAC-K8S-005 high rendered.yaml:31",
		"IAC-K8S-005 high rendered.yaml:34", "IAC-K8S-004 critical rendered.yaml:43", "IAC-K8S-004 critical rendered.yaml:44",
		"IAC-K8S-004 critical rendered.yaml:47", "IAC-K8S-005 high rendered.yaml:50")
	for _, value := range []any{out, out.sarif()} {
		raw, err := json.Marshal(value)
		if err != nil || strings.Contains(string(raw), "never-print") || strings.Contains(string(raw), "bmV2ZXItcHJpbnQ=") ||
			!strings.Contains(string(raw), "[REDACTED]") {
			t.Fatal("secret redaction failed")
		}
	}
}

func TestWorkloadKinds(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	for _, kind := range []string{"Pod", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"} {
		t.Run(kind, func(t *testing.T) {
			spec := "{containers: [\n {securityContext: {privileged: true}}]}"
			if kind != "Pod" {
				spec = "{template: {spec: " + spec + "}}"
			}
			if kind == "CronJob" {
				spec = "{jobTemplate: {spec: " + spec + "}}"
			}
			path := fixture(t, t.TempDir(), "app.yml", "apiVersion: v1\nkind: "+kind+"\nspec: "+spec)
			wantFindings(t, mustScan(t, path), "IAC-K8S-001 critical app.yml:4")
		})
	}
}

func TestCleanConfigurations(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	fixture(t, dir, "clean.tf", `resource "aws_s3_bucket" "bucket" { acl = "private" }
resource "aws_s3_bucket_public_access_block" "b" { block_public_acls = true block_public_policy = true ignore_public_acls = true restrict_public_buckets = true }
resource "aws_security_group" "sg" {
  ingress { protocol = "tcp" from_port = 443 to_port = 443 cidr_blocks = ["0.0.0.0/0"] }
  ingress { protocol = "-1" cidr_blocks = ["10.0.0.0/8"] }
  egress { protocol = "-1" cidr_blocks = ["0.0.0.0/0"] }
}
resource "aws_security_group_rule" "out" { type = "egress" protocol = "-1" ipv6_cidr_blocks = ["::/0"] }
resource "aws_iam_policy" "limited" {
  policy = jsonencode({ Statement = [
    { Effect = "Deny", Action = "*", Resource = "*" },
    { Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::example" },
    { Effect = "Allow", Action = "s3:GetObject", Resource = "*" }
  ] })
}
resource "aws_ebs_volume" "v" { encrypted = true }
resource "aws_db_instance" "db" { storage_encrypted = true }
resource "aws_kms_key" "kms" { enable_key_rotation = true }
resource "aws_instance" "vm" { metadata_options { http_tokens = "required" } root_block_device { encrypted = true } }
resource "google_storage_bucket" "b" { uniform_bucket_level_access = true }
resource "google_storage_bucket_iam_binding" "b" { members = ["group:team@example.test"] }
resource "google_compute_firewall" "out" { direction = "EGRESS" source_ranges = ["0.0.0.0/0"] allow { protocol = "all" } }
resource "google_compute_firewall" "web" { source_ranges = ["::/0"] allow { protocol = "tcp" ports = ["443"] } }
resource "google_kms_crypto_key" "key" { rotation_period = "7776000s" }
resource "google_container_cluster" "gke" { enable_legacy_abac = false master_authorized_networks_config { cidr_blocks { cidr_block = "10.0.0.0/8" } } }
resource "google_project_iam_member" "m" { member = "user:user@example.test" }
resource "azurerm_storage_account" "st" { allow_nested_items_to_be_public = false https_traffic_only_enabled = true min_tls_version = "TLS1_2" }
resource "azurerm_network_security_rule" "deny" { direction = "Inbound" access = "Deny" source_address_prefix = "*" destination_port_range = "*" }
resource "azurerm_key_vault" "key" { purge_protection_enabled = true soft_delete_retention_days = 7 }
resource "azurerm_kubernetes_cluster" "aks" { role_based_access_control_enabled = true }
`)
	fixture(t, dir, "clean.yml", `apiVersion: v1
kind: Pod
spec:
  hostNetwork: false
  containers:
  - name: web
    securityContext: {privileged: false, runAsUser: 1001, runAsNonRoot: true}
    env:
      - {name: PORT, value: '443'}
      - name: PASSWORD
        valueFrom: {secretKeyRef: {name: credentials, key: pass}}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
spec: {tls: [{secretName: ingress-tls}]}
---
kind: Role
apiVersion: rbac.authorization.k8s.io/v1
rules: [{verbs: [get], resources: [pods]}]
---
apiVersion: v1
kind: Service
spec: {type: ClusterIP}
---
kind: Secret
stringData: {password: ignored}
`)
	wantFindings(t, mustScan(t, dir))
}

func TestCherryPickedEdgeCases(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	dir := t.TempDir()
	fixture(t, dir, "package.json", `{"name":"app","version":"1.0.0"}`)
	fixture(t, dir, "edge.tf", `data "aws_instance" "lookup" {}
data "aws_kms_key" "lookup" {}
resource "aws_security_group" "icmp_ok" {
  ingress { protocol = "icmp" from_port = -1 to_port = -1 cidr_blocks = ["0.0.0.0/0"] }
  dynamic "ingress" {
    for_each = toset([22])
    content {
      protocol = "tcp"
      from_port = 22
      to_port = 22
      cidr_blocks = concat(["10.0.0.0/8"], ["0.0.0.0/0"])
    }
  }
}
resource "aws_ebs_volume" "omitted" { count = var.env == "prod" ? 1 : 0 }
resource "aws_ebs_volume" "dynamic_var" { encrypted = var.encrypted }
resource "aws_db_instance" "omitted" {}
resource "aws_s3_bucket_public_access_block" "partial" { block_public_acls = true }
resource "google_storage_bucket_iam_policy" "pub" {
  policy_data = <<-EOF
    {"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}
  EOF
}
resource "google_kms_crypto_key" "float_days" { rotation_period = "90.5d" }
resource "google_container_cluster" "v6" {
  master_authorized_networks_config {
    cidr_blocks { cidr_block = "::/0" }
  }
}
resource "azurerm_key_vault" "short_ret" { purge_protection_enabled = true soft_delete_retention_days = 5 }
resource "azurerm_kubernetes_cluster" "legacy_rbac" {
  role_based_access_control { enabled = false }
}
`)
	fixture(t, dir, "k8s-edge.yaml", `apiVersion: v1
kind: Pod
metadata: {name: "edge"}
spec:
  volumes:
  - name: empty
    hostPath: null
  containers:
  - name: app
    args:
      - |
        echo "hello \/ world"
        exit 0
    env:
    - name: CONFIG_VAL
      value: "AKIAIOSFODNN7EXAMPLE"
    securityContext: {privileged: false, runAsUser: 1000, runAsNonRoot: true}
`)
	out := mustScan(t, dir)
	wantFindings(t, out,
		"IAC-TF-AWS-002 critical edge.tf:11",
		"IAC-TF-AWS-004 high edge.tf:15",
		"IAC-TF-AWS-004 high edge.tf:17",
		"IAC-TF-AWS-001 critical edge.tf:18",
		"IAC-TF-GCP-001 critical edge.tf:21",
		"IAC-TF-GCP-003 high edge.tf:24",
		"IAC-TF-GCP-004 high edge.tf:27",
		"IAC-TF-AZURE-003 high edge.tf:30",
		"IAC-TF-AZURE-003 high edge.tf:32",
		"IAC-K8S-005 high k8s-edge.yaml:16",
	)
	if out.Summary.FilesScanned != 2 {
		t.Fatalf("expected package.json to be skipped, got FilesScanned=%d", out.Summary.FilesScanned)
	}
	raw, err := json.Marshal(out)
	if err != nil || strings.Contains(string(raw), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("leaked AWS key pattern in IaC output")
	}
}

func TestTerraformPlanExplicitNulls(t *testing.T) {
	t.Setenv("IAC_ALLOWED_ROOT", "")
	path := fixture(t, t.TempDir(), "plan.json", `{
  "format_version": "1.2",
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "type": "google_compute_firewall",
          "address": "google_compute_firewall.all_tcp",
          "values": {
            "direction": "INGRESS",
            "source_ranges": ["0.0.0.0/0"],
            "allow": [{"protocol": "tcp", "ports": null}]
          }
        },
        {
          "mode": "data",
          "type": "aws_iam_policy_document",
          "address": "data.aws_iam_policy_document.admin",
          "values": {
            "statement": [{"effect": null, "actions": ["*"], "resources": ["*"]}]
          }
        },
        {
          "type": "aws_vpc_security_group_ingress_rule",
          "address": "aws_vpc_security_group_ingress_rule.all",
          "values": {
            "protocol": null,
            "ip_protocol": "-1",
            "from_port": null,
            "to_port": null,
            "cidr_ipv4": "0.0.0.0/0"
          }
        }
      ]
    }
  }
}`)
	wantFindings(t, mustScan(t, path),
		"IAC-TF-GCP-002 critical plan.json:11",
		"IAC-TF-AWS-003 critical plan.json:20",
		"IAC-TF-AWS-002 critical plan.json:31",
	)
}
