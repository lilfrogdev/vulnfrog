package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	RuleIAM001 = "GCP-IAM-001"
	RuleIAM002 = "GCP-IAM-002"
	RuleIAM003 = "GCP-IAM-003"
	RuleGCS001 = "GCP-GCS-001"
	RuleGCS002 = "GCP-GCS-002"
	RuleGCS003 = "GCP-GCS-003"
	RuleVPC001 = "GCP-VPC-001"
	RuleKMS001 = "GCP-KMS-001"
	RuleKMS002 = "GCP-KMS-002"
	RuleGKE001 = "GCP-GKE-001"
	RuleGKE002 = "GCP-GKE-002"
	RuleGKE003 = "GCP-GKE-003"
	RuleGKE004 = "GCP-GKE-004"
)

const maxKMSRotationSeconds = 7776000

var sensitivePorts = []int{22, 3389, 5432, 3306, 6379, 2375, 9200, 27017}

type ruleMetadata struct {
	ID          string
	Domain      string
	Check       string
	Severity    string
	Title       string
	Description string
	Remediation string
	Controls    []string
}

var ruleTable = map[string]ruleMetadata{
	RuleIAM001: {
		ID:          RuleIAM001,
		Domain:      "iam",
		Check:       "gcp-iam",
		Severity:    "critical",
		Title:       "Primitive Owner or Editor role bound to a service account",
		Description: "A project IAM binding grants roles/owner or roles/editor to a service account principal.",
		Remediation: "Replace primitive roles with least-privilege predefined or custom roles and remove roles/owner and roles/editor from service accounts.",
		Controls:    []string{"AC-6", "AC-2", "AC-3"},
	},
	RuleIAM002: {
		ID:          RuleIAM002,
		Domain:      "iam",
		Check:       "gcp-iam",
		Severity:    "critical",
		Title:       "Project IAM binding grants public access",
		Description: "A project IAM binding includes allUsers or allAuthenticatedUsers, exposing project resources to the public.",
		Remediation: "Remove allUsers and allAuthenticatedUsers from project IAM bindings and grant access to specific principals.",
		Controls:    []string{"AC-3", "AC-21"},
	},
	RuleIAM003: {
		ID:          RuleIAM003,
		Domain:      "iam",
		Check:       "gcp-iam",
		Severity:    "high",
		Title:       "User-managed service account key older than 90 days",
		Description: "An active user-managed service account key has not been rotated for more than 90 days.",
		Remediation: "Rotate or delete old user-managed service account keys and use Workload Identity or short-lived credentials where possible.",
		Controls:    []string{"IA-5", "AC-2"},
	},
	RuleGCS001: {
		ID:          RuleGCS001,
		Domain:      "gcs",
		Check:       "gcp-gcs",
		Severity:    "critical",
		Title:       "GCS bucket is publicly accessible",
		Description: "A Cloud Storage bucket grants allUsers or allAuthenticatedUsers in IAM or has a public ACL entry.",
		Remediation: "Remove public principals from bucket IAM and ACLs and enforce public access prevention.",
		Controls:    []string{"AC-3", "AC-21"},
	},
	RuleGCS002: {
		ID:          RuleGCS002,
		Domain:      "gcs",
		Check:       "gcp-gcs",
		Severity:    "high",
		Title:       "Uniform Bucket-Level Access is disabled",
		Description: "A Cloud Storage bucket does not enforce Uniform Bucket-Level Access, allowing per-object ACLs to override IAM.",
		Remediation: "Enable Uniform Bucket-Level Access on the bucket and manage permissions exclusively with IAM.",
		Controls:    []string{"AC-3", "AC-6"},
	},
	RuleGCS003: {
		ID:          RuleGCS003,
		Domain:      "gcs",
		Check:       "gcp-gcs",
		Severity:    "medium",
		Title:       "GCS bucket lacks CMEK or public access prevention",
		Description: "A Cloud Storage bucket lacks a default customer-managed encryption key or does not enforce public access prevention.",
		Remediation: "Configure default encryption with a Cloud KMS key and set public access prevention to enforced.",
		Controls:    []string{"SC-28", "SC-13", "AC-3"},
	},
	RuleVPC001: {
		ID:          RuleVPC001,
		Domain:      "vpc_fw",
		Check:       "gcp-vpc-fw",
		Severity:    "critical",
		Title:       "VPC firewall allows internet access to sensitive ports",
		Description: "An enabled ingress allow firewall rule permits 0.0.0.0/0 or ::/0 to sensitive ports or all ports and protocols.",
		Remediation: "Restrict firewall source ranges to trusted CIDRs and limit allowed ports to required services only.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleKMS001: {
		ID:          RuleKMS001,
		Domain:      "kms",
		Check:       "gcp-kms",
		Severity:    "medium",
		Title:       "KMS crypto key lacks automatic rotation or exceeds 90-day rotation",
		Description: "A KMS crypto key does not have automatic rotation enabled or its rotation period exceeds 90 days.",
		Remediation: "Configure automatic rotation with a rotation period of 90 days or less for symmetric KMS crypto keys.",
		Controls:    []string{"SC-12", "SC-13"},
	},
	RuleKMS002: {
		ID:          RuleKMS002,
		Domain:      "kms",
		Check:       "gcp-kms",
		Severity:    "high",
		Title:       "KMS crypto key IAM policy grants public or overly broad access",
		Description: "A KMS crypto key IAM binding grants access to public principals or broad principals with owner, editor, or Cloud KMS admin roles.",
		Remediation: "Remove public principals and broad role grants from KMS key policies and scope roles to specific principals.",
		Controls:    []string{"AC-3", "AC-6", "SC-12"},
	},
	RuleGKE001: {
		ID:          RuleGKE001,
		Domain:      "gke_imds",
		Check:       "gcp-gke-imds",
		Severity:    "high",
		Title:       "GKE legacy ABAC authorization is enabled",
		Description: "A GKE cluster enables legacy attribute-based access control instead of relying solely on RBAC.",
		Remediation: "Disable legacy ABAC on the GKE cluster and enforce Kubernetes RBAC policies.",
		Controls:    []string{"AC-3", "AC-6"},
	},
	RuleGKE002: {
		ID:          RuleGKE002,
		Domain:      "gke_imds",
		Check:       "gcp-gke-imds",
		Severity:    "critical",
		Title:       "GKE control plane endpoint is exposed without restricted authorized networks",
		Description: "A GKE cluster public master endpoint is open without authorized networks or allows 0.0.0.0/0 or ::/0.",
		Remediation: "Enable private control plane endpoints or restrict master authorized networks to trusted CIDR ranges.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleGKE003: {
		ID:          RuleGKE003,
		Domain:      "gke_imds",
		Check:       "gcp-gke-imds",
		Severity:    "high",
		Title:       "GKE Workload Identity is disabled",
		Description: "A GKE cluster does not enable Workload Identity, preventing workload-scoped short-lived GCP credentials.",
		Remediation: "Enable Workload Identity on the cluster and map Kubernetes service accounts to least-privilege GCP service accounts.",
		Controls:    []string{"AC-3", "IA-2", "AC-6"},
	},
	RuleGKE004: {
		ID:          RuleGKE004,
		Domain:      "gke_imds",
		Check:       "gcp-gke-imds",
		Severity:    "high",
		Title:       "Compute instance allows legacy metadata API or full cloud-platform scope",
		Description: "A Compute Engine instance does not disable the legacy metadata endpoint or uses the broad cloud-platform OAuth scope.",
		Remediation: "Set disable-legacy-endpoints metadata to true and restrict service account scopes to required APIs.",
		Controls:    []string{"CM-6", "AC-6", "SC-8"},
	},
}

type EvaluateOptions struct {
	Checks []string
	Now    time.Time
}

type evaluator struct {
	projectID string
	now       time.Time
	findings  []Finding
}

func EvaluateSnapshot(snapshot *ProjectSnapshot, opts EvaluateOptions) (*ScanResult, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	enabled, err := parseChecks(opts.Checks)
	if err != nil {
		return nil, err
	}
	projectID := strings.TrimSpace(snapshot.ProjectID)
	if projectID == "" {
		projectID = "unknown"
	}
	now := opts.Now
	if snapshot.CollectedAt != nil && !snapshot.CollectedAt.IsZero() {
		now = snapshot.CollectedAt.UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ev := &evaluator{projectID: projectID, now: now}
	if snapshot.IAM != nil && enabled["iam"] {
		ev.evalIAM(snapshot.IAM)
	}
	if snapshot.GCS != nil && enabled["gcs"] {
		ev.evalGCS(snapshot.GCS)
	}
	if snapshot.VPCFW != nil && enabled["vpc_fw"] {
		ev.evalVPCFW(snapshot.VPCFW)
	}
	if snapshot.KMS != nil && enabled["kms"] {
		ev.evalKMS(snapshot.KMS)
	}
	if snapshot.GKEIMDS != nil && enabled["gke_imds"] {
		ev.evalGKEIMDS(snapshot.GKEIMDS)
	}
	sort.Slice(ev.findings, func(i, j int) bool {
		if ev.findings[i].RuleID != ev.findings[j].RuleID {
			return ev.findings[i].RuleID < ev.findings[j].RuleID
		}
		if ev.findings[i].Resource != ev.findings[j].Resource {
			return ev.findings[i].Resource < ev.findings[j].Resource
		}
		return ev.findings[i].Fingerprint < ev.findings[j].Fingerprint
	})
	findings := make([]Finding, 0, len(ev.findings))
	seen := map[string]bool{}
	for _, f := range ev.findings {
		key := f.RuleID + "\x00" + f.Resource
		if seen[key] {
			continue
		}
		seen[key] = true
		findings = append(findings, f)
	}
	report, unknown := buildCollectorReport(snapshot, enabled, now)
	summary := buildSummary(projectID, report, unknown, findings)
	return &ScanResult{
		SchemaVersion:   FindingSchema,
		Schema:          ScanSchema,
		Scanner:         CollectorName,
		Findings:        findings,
		CollectorReport: report,
		Report:          report,
		Summary:         summary,
	}, nil
}

func (e *evaluator) add(ruleID, resource, resourceType string, evidence map[string]any) {
	meta, ok := ruleTable[ruleID]
	if !ok {
		return
	}
	resource = strings.TrimSpace(resource)
	if resource == "" {
		resource = "unknown"
	}
	fp := findingFingerprint(e.projectID, ruleID, resource)
	e.findings = append(e.findings, Finding{
		SchemaVersion: FindingSchema,
		Schema:        FindingSchema,
		ID:            "gcp-" + strings.ToLower(ruleID) + "-" + fp[:16],
		Fingerprint:   fp,
		RuleID:        ruleID,
		Title:         meta.Title,
		Description:   meta.Description,
		Severity:      meta.Severity,
		Category:      "compliance",
		Status:        "open",
		Collector:     CollectorName,
		Domain:        meta.Check,
		ProjectID:     e.projectID,
		Resource:      resource,
		ResourceType:  resourceType,
		Evidence:      evidence,
		Remediation:   meta.Remediation,
		Controls:      append([]string(nil), meta.Controls...),
		ObservedAt:    e.now.UTC().Format(time.RFC3339),
	})
}

func findingFingerprint(projectID, ruleID, resource string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{projectID, ruleID, resource}, "|")))
	return hex.EncodeToString(sum[:])
}

func parseChecks(checks []string) (map[string]bool, error) {
	all := func() map[string]bool {
		return map[string]bool{"iam": true, "gcs": true, "vpc_fw": true, "kms": true, "gke_imds": true}
	}
	if len(checks) == 0 {
		return all(), nil
	}
	var parts []string
	for _, raw := range checks {
		for _, piece := range strings.Split(raw, ",") {
			piece = strings.ToLower(strings.TrimSpace(piece))
			if piece != "" {
				parts = append(parts, piece)
			}
		}
	}
	if len(parts) == 0 {
		return all(), nil
	}
	updated := map[string]bool{}
	for _, name := range parts {
		switch name {
		case "gcp-iam", "iam", "iam-security":
			updated["iam"] = true
		case "gcp-gcs", "gcs", "storage", "cloud-storage":
			updated["gcs"] = true
		case "gcp-vpc-fw", "vpc-fw", "vpc_fw", "vpcfw", "vpc", "vpc-firewall", "firewall", "firewalls":
			updated["vpc_fw"] = true
		case "gcp-kms", "kms":
			updated["kms"] = true
		case "gcp-gke-imds", "gke-imds", "gke_imds", "gkeimds", "gke", "imds":
			updated["gke_imds"] = true
		default:
			if meta, ok := ruleTable[strings.ToUpper(name)]; ok {
				updated[meta.Domain] = true
				continue
			}
			return nil, fmt.Errorf("unknown check %q", truncateText(name, 64))
		}
	}
	return updated, nil
}

func projectResource(projectID string) string {
	pid := strings.TrimSpace(projectID)
	if pid == "" || pid == "unknown" {
		return "projects/unknown"
	}
	return "projects/" + pid
}

func (e *evaluator) evalIAM(s *IAMSnapshot) {
	res := projectResource(e.projectID)
	ownerSeen := map[string]bool{}
	var ownerPairs []string
	publicSeen := map[string]bool{}
	var publicPairs []string
	for _, b := range s.Bindings {
		role := strings.TrimSpace(b.Role)
		roleLower := strings.ToLower(role)
		for _, rawMember := range b.Members {
			member := strings.TrimSpace(rawMember)
			if member == "" {
				continue
			}
			if roleLower == "roles/owner" || roleLower == "roles/editor" {
				if strings.HasPrefix(member, "serviceAccount:") && len(strings.TrimPrefix(member, "serviceAccount:")) > 0 {
					key := role + "\x00" + member
					if !ownerSeen[key] {
						ownerSeen[key] = true
						ownerPairs = append(ownerPairs, key)
					}
				}
			}
			if isPublicPrincipal(member) {
				key := role + "\x00" + member
				if !publicSeen[key] {
					publicSeen[key] = true
					publicPairs = append(publicPairs, key)
				}
			}
		}
	}
	if len(ownerPairs) > 0 {
		e.add(RuleIAM001, res, "gcp_project_iam_policy", map[string]any{
			"project_id":         e.projectID,
			"offending_bindings": roleMemberMaps(ownerPairs),
			"offending_count":    len(ownerPairs),
		})
	}
	if len(publicPairs) > 0 {
		e.add(RuleIAM002, res, "gcp_project_iam_policy", map[string]any{
			"project_id":      e.projectID,
			"public_bindings": roleMemberMaps(publicPairs),
			"offending_count": len(publicPairs),
		})
	}

	keysSeen := map[string]bool{}
	checkKey := func(k ServiceAccountKey, defaultSA, resourceHint string) {
		ok, ageDays, createdStr := oldUserManagedKey(k, e.now)
		if !ok {
			return
		}
		resource := strings.TrimSpace(k.Name)
		if resource == "" {
			resource = strings.TrimSpace(resourceHint)
		}
		if resource == "" {
			keyID := strings.TrimSpace(k.KeyID)
			if keyID == "" {
				keyID = "unknown-key"
			}
			saLabel := strings.TrimSpace(defaultSA)
			if saLabel == "" {
				saLabel = "unknown-sa"
			}
			resource = fmt.Sprintf("projects/%s/serviceAccounts/%s/keys/%s", e.projectID, saLabel, keyID)
		}
		if keysSeen[resource] {
			return
		}
		keysSeen[resource] = true
		keyID := strings.TrimSpace(k.KeyID)
		if keyID == "" && strings.Contains(resource, "/keys/") {
			keyID = resource[strings.LastIndex(resource, "/keys/")+6:]
		}
		ev := map[string]any{
			"key_id":          keyID,
			"key_type":        "USER_MANAGED",
			"age_days":        ageDays,
			"service_account": strings.TrimSpace(defaultSA),
		}
		if createdStr != "" {
			ev["created_at"] = createdStr
		}
		e.add(RuleIAM003, resource, "gcp_service_account_key", ev)
	}
	for _, sa := range s.ServiceAccounts {
		saLabel := strings.TrimSpace(sa.Email)
		if saLabel == "" {
			saLabel = strings.TrimSpace(sa.Name)
		}
		for _, k := range sa.Keys {
			hint := ""
			if strings.TrimSpace(k.Name) == "" && k.KeyID != "" {
				hint = fmt.Sprintf("serviceAccounts/%s/keys/%s", saLabel, strings.TrimSpace(k.KeyID))
			}
			checkKey(k, saLabel, hint)
		}
	}
	for _, k := range s.Keys {
		checkKey(k, "", "")
	}
}

func oldUserManagedKey(k ServiceAccountKey, now time.Time) (bool, int, string) {
	kt := strings.ToUpper(strings.TrimSpace(k.KeyType))
	if k.SystemManaged || kt == "SYSTEM_MANAGED" || kt == "GOOGLE_MANAGED" {
		return false, 0, ""
	}
	if kt != "" && kt != "USER_MANAGED" {
		return false, 0, ""
	}
	if k.Disabled {
		return false, 0, ""
	}
	st := strings.ToLower(strings.TrimSpace(k.Status))
	if st != "" && st != "active" && st != "enabled" {
		return false, 0, ""
	}
	if k.ValidBeforeTime != nil && !k.ValidBeforeTime.IsZero() && !k.ValidBeforeTime.UTC().After(now.UTC()) {
		return false, 0, ""
	}
	createdStr := ""
	if k.CreatedAt != nil && !k.CreatedAt.IsZero() {
		createdStr = k.CreatedAt.UTC().Format(time.RFC3339)
	}
	if k.AgeDays != nil {
		age := *k.AgeDays
		return age > 90, age, createdStr
	}
	if k.CreatedAt == nil || k.CreatedAt.IsZero() {
		return false, 0, ""
	}
	ageDays := int(now.UTC().Sub(k.CreatedAt.UTC()).Hours() / 24)
	if ageDays < 0 {
		ageDays = 0
	}
	return now.UTC().Sub(k.CreatedAt.UTC()) > 90*24*time.Hour, ageDays, createdStr
}

func roleMemberMaps(keys []string) []map[string]any {
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		parts := strings.SplitN(key, "\x00", 2)
		if len(parts) == 2 {
			out = append(out, map[string]any{"role": parts[0], "member": parts[1]})
		}
	}
	return out
}

func (e *evaluator) evalGCS(s *GCSSnapshot) {
	for _, b := range s.Buckets {
		name := strings.TrimSpace(b.Name)
		resource := "gs://" + name
		if name == "" {
			resource = "gs://unknown-bucket"
		}
		publicSet := map[string]bool{}
		for _, binding := range b.Bindings {
			for _, member := range binding.Members {
				m := strings.TrimSpace(member)
				if isPublicPrincipal(m) {
					publicSet[m] = true
				}
			}
		}
		if len(publicSet) > 0 || b.PublicACL {
			members := make([]string, 0, len(publicSet))
			for m := range publicSet {
				members = append(members, m)
			}
			sort.Strings(members)
			e.add(RuleGCS001, resource, "gcp_storage_bucket", map[string]any{
				"bucket_name":    name,
				"public_acl":     b.PublicACL,
				"public_members": members,
			})
		}
		if !b.UniformBucketLevelAccess {
			e.add(RuleGCS002, resource, "gcp_storage_bucket", map[string]any{
				"bucket_name":                         name,
				"uniform_bucket_level_access_enabled": false,
			})
		}
		missingCMEK := strings.TrimSpace(b.DefaultKMSKeyName) == ""
		pap := strings.TrimSpace(b.PublicAccessPrevention)
		papEnforced := strings.EqualFold(pap, "enforced")
		if missingCMEK || !papEnforced {
			var reasons []string
			if missingCMEK {
				reasons = append(reasons, "missing_cmek")
			}
			if !papEnforced {
				reasons = append(reasons, "public_access_prevention_not_enforced")
			}
			e.add(RuleGCS003, resource, "gcp_storage_bucket", map[string]any{
				"bucket_name":                       name,
				"default_kms_key_name":              strings.TrimSpace(b.DefaultKMSKeyName),
				"public_access_prevention":          pap,
				"missing_cmek":                      missingCMEK,
				"public_access_prevention_enforced": papEnforced,
				"reasons":                           reasons,
			})
		}
	}
}

func (e *evaluator) evalVPCFW(s *VPCFWSnapshot) {
	for _, rule := range s.FirewallRules {
		if rule.Disabled {
			continue
		}
		dir := strings.ToUpper(strings.TrimSpace(rule.Direction))
		if dir != "" && dir != "INGRESS" {
			continue
		}
		if len(rule.Allowed) == 0 {
			continue
		}
		worldCIDRs := matchingWorldCIDRs(rule.SourceRanges)
		if len(worldCIDRs) == 0 {
			continue
		}
		portSet := map[int]bool{}
		cidrSet := map[string]bool{}
		allPorts := false
		allProtocols := false
		matchedRules := 0
		for _, allow := range rule.Allowed {
			proto := strings.ToLower(strings.TrimSpace(allow.IPProtocol))
			allProtoMatch := proto == "all" || proto == "any" || proto == "-1" || proto == "*" || (proto == "" && len(allow.Ports) == 0)
			switch {
			case allProtoMatch:
				allPorts = true
				allProtocols = true
				for _, p := range sensitivePorts {
					portSet[p] = true
				}
				matchedRules++
				for _, c := range worldCIDRs {
					cidrSet[c] = true
				}
			case proto == "" || protocolIsPortBased(proto):
				ruleMatched := false
				if len(allow.Ports) == 0 {
					allPorts = true
					ruleMatched = true
					for _, p := range sensitivePorts {
						portSet[p] = true
					}
				} else {
					for _, spec := range allow.Ports {
						lo, hi, allSpec, ok := parsePortRange(spec)
						if !ok {
							continue
						}
						if allSpec {
							allPorts = true
							ruleMatched = true
							for _, p := range sensitivePorts {
								portSet[p] = true
							}
							continue
						}
						for _, p := range sensitivePorts {
							if lo <= p && p <= hi {
								portSet[p] = true
								ruleMatched = true
							}
						}
					}
				}
				if ruleMatched {
					matchedRules++
					for _, c := range worldCIDRs {
						cidrSet[c] = true
					}
				}
			}
		}
		if !allPorts && len(portSet) == 0 {
			continue
		}
		ports := make([]int, 0, len(portSet))
		for p := range portSet {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		cidrs := make([]string, 0, len(cidrSet))
		for c := range cidrSet {
			cidrs = append(cidrs, c)
		}
		sort.Strings(cidrs)
		resource := strings.TrimSpace(rule.SelfLink)
		if resource == "" {
			resource = strings.TrimSpace(rule.Name)
		}
		e.add(RuleVPC001, resource, "gcp_compute_firewall", map[string]any{
			"firewall_rule": rule.Name,
			"network":       rule.Network,
			"direction":     "INGRESS",
			"all_ports":     allPorts,
			"all_protocols": allProtocols,
			"exposed_ports": ports,
			"open_cidrs":    cidrs,
			"matched_rules": matchedRules,
		})
	}
}

func parsePortRange(spec string) (int, int, bool, bool) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" {
		return 0, 0, false, false
	}
	if s == "all" || s == "*" || s == "-1" {
		return 0, 65535, true, true
	}
	lo, hi := 0, 0
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			return 0, 0, false, false
		}
		lo, hi = a, b
	} else {
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, 0, false, false
		}
		lo, hi = n, n
	}
	if lo < 0 || hi > 65535 {
		return 0, 0, false, false
	}
	if hi < lo {
		lo, hi = hi, lo
	}
	return lo, hi, false, true
}

func matchingWorldCIDRs(ranges []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range ranges {
		cidr := strings.TrimSpace(raw)
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil || ipNet == nil {
			continue
		}
		ones, _ := ipNet.Mask.Size()
		if ones != 0 {
			continue
		}
		canonical := "::/0"
		if ip.To4() != nil {
			canonical = "0.0.0.0/0"
		}
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	sort.Strings(out)
	return out
}

func protocolIsPortBased(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "tcp" || p == "udp" || p == "6" || p == "17"
}

func (e *evaluator) evalKMS(s *KMSSnapshot) {
	for _, k := range s.Keys {
		resource := strings.TrimSpace(k.Name)
		if resource == "" {
			resource = "unknown-kms-key"
		}
		purpose := strings.ToUpper(strings.TrimSpace(k.Purpose))
		state := strings.ToUpper(strings.TrimSpace(k.State))
		asymmetric := strings.HasPrefix(purpose, "ASYMMETRIC")
		if !asymmetric && state != "DESTROYED" {
			rotationBad := k.RotationPeriodSeconds == nil || *k.RotationPeriodSeconds <= 0 || *k.RotationPeriodSeconds > maxKMSRotationSeconds
			if rotationBad {
				var reasons []string
				if k.RotationPeriodSeconds == nil || *k.RotationPeriodSeconds <= 0 {
					reasons = append(reasons, "automatic_rotation_missing")
				} else {
					reasons = append(reasons, "rotation_period_exceeds_90_days")
				}
				ev := map[string]any{
					"key_name":        k.Name,
					"rotation_period": k.RotationPeriod,
					"reasons":         reasons,
				}
				if k.RotationPeriodSeconds != nil {
					ev["rotation_period_seconds"] = *k.RotationPeriodSeconds
					ev["rotation_period_days"] = *k.RotationPeriodSeconds / 86400
				} else {
					ev["rotation_period_seconds"] = nil
				}
				e.add(RuleKMS001, resource, "gcp_kms_cryptokey", ev)
			}
		}

		broadRoles := map[string]bool{
			"roles/owner":          true,
			"roles/editor":         true,
			"roles/cloudkms.admin": true,
		}
		seenPair := map[string]bool{}
		var badPairs []string
		for _, b := range k.Bindings {
			role := strings.TrimSpace(b.Role)
			for _, rawMember := range b.Members {
				member := strings.TrimSpace(rawMember)
				if member == "" {
					continue
				}
				isBad := false
				if isPublicPrincipal(member) {
					isBad = true
				} else if broadRoles[strings.ToLower(role)] && isBroadPrincipal(member) {
					isBad = true
				}
				if isBad {
					pair := role + "\x00" + member
					if !seenPair[pair] {
						seenPair[pair] = true
						badPairs = append(badPairs, pair)
					}
				}
			}
		}
		if len(badPairs) > 0 {
			e.add(RuleKMS002, resource, "gcp_kms_cryptokey", map[string]any{
				"key_name":           k.Name,
				"offending_bindings": roleMemberMaps(badPairs),
				"offending_count":    len(badPairs),
			})
		}
	}
}

func isBroadPrincipal(member string) bool {
	m := strings.TrimSpace(member)
	if m == "" {
		return false
	}
	if isPublicPrincipal(m) || m == "*" {
		return true
	}
	for _, prefix := range []string{"domain:", "projectOwner:", "projectEditor:"} {
		if strings.HasPrefix(m, prefix) && len(m) > len(prefix) {
			return true
		}
	}
	return false
}

func (e *evaluator) evalGKEIMDS(s *GKEIMDSSnapshot) {
	for _, c := range s.Clusters {
		resource := strings.TrimSpace(c.SelfLink)
		if resource == "" {
			resource = strings.TrimSpace(c.Name)
		}
		if resource == "" {
			resource = "unknown-gke-cluster"
		}
		if c.LegacyABACEnabled {
			e.add(RuleGKE001, resource, "gcp_container_cluster", map[string]any{
				"cluster_name":        c.Name,
				"legacy_abac_enabled": true,
			})
		}
		isPublicMaster := true
		if c.EndpointPublicAccess != nil && !*c.EndpointPublicAccess {
			isPublicMaster = false
		}
		if c.EnablePrivateEndpoint {
			isPublicMaster = false
		}
		openCIDRs := matchingWorldCIDRs(c.MasterAuthorizedNetworksCIDRs)
		authorizedDisabled := !c.MasterAuthorizedNetworksEnabled
		if isPublicMaster && (authorizedDisabled || len(openCIDRs) > 0) {
			var reasons []string
			if authorizedDisabled {
				reasons = append(reasons, "authorized_networks_disabled")
			}
			if len(openCIDRs) > 0 {
				reasons = append(reasons, "world_open_authorized_networks")
			}
			e.add(RuleGKE002, resource, "gcp_container_cluster", map[string]any{
				"cluster_name":                       c.Name,
				"master_authorized_networks_enabled": c.MasterAuthorizedNetworksEnabled,
				"authorized_networks_cidrs":          append([]string{}, c.MasterAuthorizedNetworksCIDRs...),
				"open_cidrs":                         openCIDRs,
				"reasons":                            reasons,
			})
		}
		wp := strings.TrimSpace(c.WorkloadPool)
		wiEnabled := wp != ""
		if wp == "" && c.WorkloadIdentityEnabled != nil {
			wiEnabled = *c.WorkloadIdentityEnabled
		}
		if !wiEnabled {
			e.add(RuleGKE003, resource, "gcp_container_cluster", map[string]any{
				"cluster_name":              c.Name,
				"workload_identity_enabled": false,
				"workload_pool":             c.WorkloadPool,
			})
		}
	}
	for _, in := range s.Instances {
		resource := strings.TrimSpace(in.SelfLink)
		if resource == "" {
			resource = strings.TrimSpace(in.Name)
		}
		if resource == "" {
			resource = strings.TrimSpace(in.ID)
		}
		if resource == "" {
			resource = "unknown-instance"
		}
		legacyRaw := strings.TrimSpace(in.DisableLegacyEndpoints)
		legacyEnabled := !strings.EqualFold(legacyRaw, "true")
		hasCloudPlatformScope := false
		for _, scope := range in.Scopes {
			s := strings.TrimSpace(scope)
			if s == "cloud-platform" || s == "https://www.googleapis.com/auth/cloud-platform" {
				hasCloudPlatformScope = true
				break
			}
		}
		if legacyEnabled || hasCloudPlatformScope {
			var reasons []string
			if legacyEnabled {
				reasons = append(reasons, "legacy_metadata_enabled")
			}
			if hasCloudPlatformScope {
				reasons = append(reasons, "cloud_platform_oauth_scope")
			}
			scopes := append([]string(nil), in.Scopes...)
			sort.Strings(scopes)
			e.add(RuleGKE004, resource, "gcp_compute_instance", map[string]any{
				"instance_name":            in.Name,
				"disable_legacy_endpoints": legacyRaw,
				"legacy_metadata_enabled":  legacyEnabled,
				"cloud_platform_scope":     hasCloudPlatformScope,
				"scopes":                   scopes,
				"reasons":                  reasons,
			})
		}
	}
}

type domainCoverage struct {
	observed      bool
	skipped       bool
	truncatedOnly bool
	denied        bool
	reason        string
}

func buildCollectorReport(snapshot *ProjectSnapshot, enabled map[string]bool, now time.Time) (CollectorReport, []string) {
	domainState := make(map[string]domainCoverage, len(domainOrder))
	unknown := []string{}
	observedCount := 0
	partialObservedCount := 0
	skippedCount := 0
	incompleteNonSkip := 0
	deniedCount := 0
	anyTruncated := false
	var reasons []string

	for _, domain := range domainOrder {
		cov := domainCoverage{}
		if enabled != nil && !enabled[domain] {
			cov.skipped = true
			cov.reason = "skipped"
			domainState[domain] = cov
			skippedCount++
			unknown = append(unknown, domain)
			reasons = append(reasons, domain+": skipped")
			continue
		}
		var section issueSection = snapshot.section(domain)
		sectionTruncated := false
		collErr := ""
		if snapshot != nil && snapshot.CollectionErrors != nil {
			collErr = strings.TrimSpace(snapshot.CollectionErrors[domain])
			if collErr == "" {
				collErr = strings.TrimSpace(snapshot.CollectionErrors[domainCapability[domain]])
			}
		}
		if section != nil && section.isTruncated() {
			sectionTruncated = true
			anyTruncated = true
		}
		switch {
		case collErr != "":
			cov.reason = collErr
			cov.denied = looksDenied(collErr)
			incompleteNonSkip++
			if cov.denied {
				deniedCount++
			}
			if section != nil && sectionHasObservedData(section) {
				partialObservedCount++
			}
		case section == nil:
			cov.reason = "not observed"
			incompleteNonSkip++
		default:
			st := section.sectionStatus()
			iss := strings.TrimSpace(section.issue())
			if iss == "" {
				cov.observed = true
				observedCount++
			} else if sectionTruncated && st.Error == "" && st.CollectionError == "" && !st.AccessDenied && !st.Unavailable {
				cov.truncatedOnly = true
				cov.reason = "pagination limit reached (truncated)"
				partialObservedCount++
			} else {
				cov.reason = iss
				cov.denied = st.denied()
				incompleteNonSkip++
				if cov.denied {
					deniedCount++
				}
				if sectionHasObservedData(section) {
					partialObservedCount++
				}
			}
		}
		domainState[domain] = cov
		if !cov.observed {
			unknown = append(unknown, domain)
			if cov.reason != "" {
				reasons = append(reasons, domain+": "+truncateText(scrubSecrets(cov.reason), 160))
			}
		}
	}

	var extraErrors []string
	if snapshot != nil {
		for key, rawMsg := range snapshot.CollectionErrors {
			if isKnownDomainOrCapability(key) {
				continue
			}
			msg := strings.TrimSpace(rawMsg)
			if msg != "" {
				extraErrors = append(extraErrors, key+": "+truncateText(msg, 160))
			}
		}
	}
	sort.Strings(extraErrors)
	if len(extraErrors) > 0 {
		incompleteNonSkip++
		reasons = append(reasons, extraErrors...)
	}

	authoritative := false
	status := "partial"
	switch {
	case observedCount == len(domainOrder) && !anyTruncated && incompleteNonSkip == 0 && len(unknown) == 0:
		status = "complete"
		authoritative = true
	case skippedCount == len(domainOrder):
		status = "skipped"
	case observedCount == 0 && partialObservedCount == 0:
		if anyTruncated {
			status = "partial"
		} else {
			status = "unavailable"
		}
	default:
		status = "partial"
	}

	errorMessage := ""
	obsReason := ""
	if !authoritative {
		switch {
		case anyTruncated:
			obsReason = "truncated"
		case status == "skipped":
			obsReason = "skipped"
		case skippedCount > 0 && incompleteNonSkip == 0:
			obsReason = "skipped"
		case incompleteNonSkip > 0 && deniedCount == incompleteNonSkip:
			obsReason = "denied"
		default:
			obsReason = "partial"
		}
		if status != "skipped" {
			detail := strings.Join(reasons, "; ")
			errorMessage = scrubSecrets("GCP CSPM collection incomplete; unknown domains: " + strings.Join(unknown, ", ") + "; " + detail)
			errorMessage = truncateText(errorMessage, 1024)
		}
	}

	observedAt := time.Time{}
	if snapshot != nil && snapshot.CollectedAt != nil && !snapshot.CollectedAt.IsZero() {
		observedAt = snapshot.CollectedAt.UTC()
	}
	if observedAt.IsZero() {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		observedAt = now.UTC()
	}
	state := "unknown"
	if authoritative {
		state = "present"
		obsReason = ""
	}
	obs := &Observation{
		State:         state,
		Reason:        obsReason,
		SchemaVersion: ObservationSchema,
		ObservedAt:    &observedAt,
	}
	domains := make(map[string]string, len(domainOrder))
	for _, domain := range domainOrder {
		cov := domainState[domain]
		switch {
		case cov.observed:
			domains[domain] = "observed"
		case cov.skipped:
			domains[domain] = "skipped"
		case cov.truncatedOnly:
			domains[domain] = "truncated"
		default:
			domains[domain] = "unknown"
		}
	}
	report := CollectorReport{
		Collector:       CollectorName,
		Status:          status,
		Error:           errorMessage,
		Authoritative:   authoritative,
		Truncated:       anyTruncated,
		SchemaVersion:   CollectorSchema,
		CoverageVersion: 1,
		StartedAt:       observedAt,
		CollectedAt:     observedAt,
		Capabilities:    append([]string(nil), pluginCapabilities...),
		Observation:     obs,
		Domains:         domains,
	}
	return report, unknown
}

func isKnownDomainOrCapability(key string) bool {
	k := strings.TrimSpace(key)
	for _, d := range domainOrder {
		if k == d || k == domainCapability[d] {
			return true
		}
	}
	return false
}

func sectionHasObservedData(section any) bool {
	switch s := section.(type) {
	case *IAMSnapshot:
		return len(s.Bindings) > 0 || len(s.ServiceAccounts) > 0 || len(s.Keys) > 0
	case *GCSSnapshot:
		return len(s.Buckets) > 0
	case *VPCFWSnapshot:
		return len(s.FirewallRules) > 0
	case *KMSSnapshot:
		return len(s.Keys) > 0
	case *GKEIMDSSnapshot:
		return len(s.Clusters) > 0 || len(s.Instances) > 0
	default:
		return false
	}
}

func buildSummary(projectID string, report CollectorReport, unknown []string, findings []Finding) Summary {
	if unknown == nil {
		unknown = []string{}
	}
	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	byCheck := map[string]int{}
	for _, check := range pluginCapabilities {
		byCheck[check] = 0
	}
	for _, finding := range findings {
		bySeverity[finding.Severity]++
		byCheck[finding.Domain]++
	}
	unknownCopy := make([]string, len(unknown))
	copy(unknownCopy, unknown)
	return Summary{
		ProjectID:      projectID,
		Status:         report.Status,
		FindingCount:   len(findings),
		BySeverity:     bySeverity,
		ByCheck:        byCheck,
		UnknownDomains: unknownCopy,
		Authoritative:  report.Authoritative,
		Complete:       report.Authoritative && report.Status == "complete",
		Truncated:      report.Truncated,
	}
}
