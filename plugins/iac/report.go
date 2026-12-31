package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	scannerName = "iac-static"
	schema      = "vulnfrog.finding.v1"
	version     = "v0.1.0"
)

type object = map[string]any

type Finding struct {
	SchemaVersion string    `json:"schema_version"`
	ID            string    `json:"id"`
	RuleID        string    `json:"rule_id"`
	TargetID      string    `json:"target_id,omitempty"`
	Category      string    `json:"category"`
	Severity      string    `json:"severity"`
	Title         string    `json:"title"`
	Description   string    `json:"description"`
	Resource      string    `json:"resource"`
	ResourceType  string    `json:"resource_type"`
	Remediation   string    `json:"remediation"`
	Evidence      object    `json:"evidence"`
	Fingerprint   string    `json:"fingerprint"`
	ObservedAt    time.Time `json:"observed_at"`
}

type Observation struct {
	State         string    `json:"state"`
	Reason        string    `json:"reason"`
	SchemaVersion int       `json:"schema_version"`
	ObservedAt    time.Time `json:"observed_at"`
}

type CollectorReport struct {
	Status          string      `json:"status"`
	Error           string      `json:"error"`
	StartedAt       time.Time   `json:"started_at"`
	CollectedAt     time.Time   `json:"collected_at"`
	Authoritative   bool        `json:"authoritative"`
	Truncated       bool        `json:"truncated"`
	CoverageVersion int         `json:"coverage_version"`
	SchemaVersion   int         `json:"schema_version"`
	Capabilities    []string    `json:"capabilities"`
	Observation     Observation `json:"observation"`
}

type Summary struct {
	FilesScanned int            `json:"files_scanned"`
	ParseErrors  int            `json:"parse_errors"`
	ReadErrors   int            `json:"read_errors"`
	FindingCount int            `json:"finding_count"`
	BySeverity   map[string]int `json:"by_severity"`
}

type ScanResult struct {
	SchemaVersion   string          `json:"schema_version"`
	Scanner         string          `json:"scanner"`
	Findings        []Finding       `json:"findings"`
	CollectorReport CollectorReport `json:"collector_report"`
	Report          CollectorReport `json:"report"`
	Summary         Summary         `json:"summary"`
}

type rule struct {
	id, severity, title, remediation string
}

var (
	aws1   = rule{"IAC-TF-AWS-001", "critical", "Public S3 bucket access", "Use a private ACL and enable all four public access blocks."}
	aws2   = rule{"IAC-TF-AWS-002", "critical", "Unrestricted security group ingress", "Restrict ingress to trusted sources and required ports."}
	aws3   = rule{"IAC-TF-AWS-003", "critical", "Unrestricted IAM policy", "Scope allowed actions and resources to the workload."}
	aws4   = rule{"IAC-TF-AWS-004", "high", "Storage encryption or key rotation disabled", "Enable encryption at rest and automatic key rotation."}
	aws5   = rule{"IAC-TF-AWS-005", "high", "EC2 metadata tokens optional", "Require IMDSv2 tokens in metadata_options."}
	gcp1   = rule{"IAC-TF-GCP-001", "critical", "Public or nonuniform bucket access", "Use uniform bucket access and grant only named principals."}
	gcp2   = rule{"IAC-TF-GCP-002", "critical", "Unrestricted firewall ingress", "Restrict the source ranges and allowed ports."}
	gcp3   = rule{"IAC-TF-GCP-003", "high", "KMS rotation missing or overdue", "Rotate the key at least every 90 days."}
	gcp4   = rule{"IAC-TF-GCP-004", "high", "Excessive cluster or project access", "Disable legacy ABAC and restrict networks and principals."}
	azure1 = rule{"IAC-TF-AZURE-001", "critical", "Insecure storage account access", "Disable public access and require HTTPS with TLS 1.2 or later."}
	azure2 = rule{"IAC-TF-AZURE-002", "critical", "Unrestricted inbound network rule", "Restrict source prefixes and destination ports."}
	azure3 = rule{"IAC-TF-AZURE-003", "high", "Vault recovery or cluster RBAC disabled", "Enable vault purge protection, soft delete retention and cluster RBAC."}
	k8s1   = rule{"IAC-K8S-001", "critical", "Privileged container", "Disable privileged mode."}
	k8s2   = rule{"IAC-K8S-002", "high", "Workload shares host resources", "Isolate host namespaces and replace hostPath volumes."}
	k8s3   = rule{"IAC-K8S-003", "high", "Workload permits root", "Require a non-root user and a nonzero UID."}
	k8s4   = rule{"IAC-K8S-004", "critical", "Excessive RBAC privileges", "Grant only required verbs and resources in a scoped role."}
	k8s5   = rule{"IAC-K8S-005", "high", "Embedded credential or missing ingress TLS", "Use external secret references and configure ingress TLS."}
)

type resource struct {
	scan       *scanState
	kind, name string
	body       *node
}

func (r resource) flag(rule rule, at *node, field string) {
	s := r.scan
	if s.stopped {
		return
	}
	if at == nil {
		at = r.body
	}
	// A token can be a substring of the entire input file.
	kind := strings.Clone(r.kind)
	name := kind
	if len(r.name) > 0 && len(r.name) <= 256 {
		name += "." + r.name
	}
	location := fmt.Sprintf("%s:%d", s.file, at.line)
	evidence := object{"file": s.file, "line": at.line, "file_line": location, "attribute": field, "resource_type": kind}
	if rule == k8s5 && r.kind != "Ingress" {
		evidence["value"] = "[REDACTED]"
	}
	key := fmt.Sprintf("%s|%s|%s|%s", rule.id, location, name, field)
	s.occurrences[key]++
	fp := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s|%d", key, s.occurrences[key]))))
	f := Finding{
		SchemaVersion: schema, ID: rule.id + "-" + fp[:16], RuleID: rule.id, TargetID: s.req.TargetID,
		Category: "compliance", Severity: rule.severity, Title: rule.title, Description: rule.title + ": " + field,
		Resource: name, ResourceType: kind, Evidence: evidence, Remediation: rule.remediation,
		Fingerprint: fp, ObservedAt: s.result.Report.StartedAt,
	}
	var item any = f
	if s.req.Format == "sarif" {
		item = sarifResult(f, 99)
	}
	raw, _ := json.Marshal(item)
	s.remaining -= len(raw) + 1
	if s.remaining < 0 {
		s.truncate("response size limit reached")
		s.stopped = true
		return
	}
	s.result.Findings = append(s.result.Findings, f)
}

func (s *scanState) truncate(message string) {
	s.result.Report.Truncated = true
	s.result.Report.Error = message
}

func (s *scanState) finish() *ScanResult {
	out := &s.result
	rep := &out.Report
	rep.CollectedAt = time.Now().UTC()
	rep.Status, rep.Authoritative = "complete", true
	rep.Observation = Observation{"present", "", 1, rep.CollectedAt}
	filtered := len(s.enabled) < len(checks)
	if rep.Truncated || rep.Error != "" || filtered {
		rep.Status, rep.Authoritative = "partial", false
		rep.Observation.State = "unknown"
		switch {
		case rep.Truncated:
			rep.Observation.Reason = "truncated"
		case rep.Error != "":
			rep.Observation.Reason = "partial"
		default:
			rep.Observation.Reason = "skipped"
			rep.Error = "filtered checks skipped one or more IaC domains"
		}
	}
	out.CollectorReport = *rep
	out.Summary.FindingCount = len(out.Findings)
	out.Summary.BySeverity = map[string]int{}
	for _, f := range out.Findings {
		out.Summary.BySeverity[f.Severity]++
	}
	slices.SortStableFunc(out.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Evidence["file"].(string), b.Evidence["file"].(string)),
			cmp.Compare(a.Evidence["line"].(int), b.Evidence["line"].(int)), cmp.Compare(a.RuleID, b.RuleID))
	})
	return out
}
