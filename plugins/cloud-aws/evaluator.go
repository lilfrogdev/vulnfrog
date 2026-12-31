package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RuleIAM001  = "AWS-IAM-001"
	RuleIAM002  = "AWS-IAM-002"
	RuleIAM003  = "AWS-IAM-003"
	RuleS3001   = "AWS-S3-001"
	RuleS3002   = "AWS-S3-002"
	RuleS3003   = "AWS-S3-003"
	RuleEC2001  = "AWS-EC2-001"
	RuleEC2002  = "AWS-EC2-002"
	RuleKMS001  = "AWS-KMS-001"
	RuleKMS002  = "AWS-KMS-002"
	RuleIMDS001 = "AWS-IMDS-001"
	RuleEKS001  = "AWS-EKS-001"
	RuleEKS002  = "AWS-EKS-002"
)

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
		Check:       "aws-iam",
		Severity:    "critical",
		Title:       "AWS root account MFA disabled or root access keys present",
		Description: "The AWS account root user does not have MFA enabled or still has active root access keys.",
		Remediation: "Delete root access keys, enable hardware or virtual MFA on the root user, and avoid using the root account for routine operations.",
		Controls:    []string{"IA-2", "AC-2", "AC-6"},
	},
	RuleIAM002: {
		ID:          RuleIAM002,
		Domain:      "iam",
		Check:       "aws-iam",
		Severity:    "high",
		Title:       "IAM user lacks MFA or has an access key older than 90 days",
		Description: "An IAM user with console login or an active access key does not have MFA enabled, or an active access key is older than 90 days.",
		Remediation: "Enable MFA for IAM users with console access or active keys and rotate active access keys at least every 90 days.",
		Controls:    []string{"IA-2", "IA-5", "AC-2"},
	},
	RuleIAM003: {
		ID:          RuleIAM003,
		Domain:      "iam",
		Check:       "aws-iam",
		Severity:    "critical",
		Title:       "IAM policy grants wildcard action on wildcard resource",
		Description: "An IAM policy statement allows Action \"*\" on Resource \"*\", granting full administrative access.",
		Remediation: "Scope the IAM policy statement to the minimum required actions and specific resource ARNs.",
		Controls:    []string{"AC-6", "AC-3"},
	},
	RuleS3001: {
		ID:          RuleS3001,
		Domain:      "s3",
		Check:       "aws-s3",
		Severity:    "critical",
		Title:       "S3 bucket is publicly accessible",
		Description: "An S3 bucket does not block all public access and has a public ACL or a public bucket policy.",
		Remediation: "Enable all four S3 Block Public Access settings and remove public ACLs and bucket policy grants.",
		Controls:    []string{"AC-3", "SC-7", "SC-28"},
	},
	RuleS3002: {
		ID:          RuleS3002,
		Domain:      "s3",
		Check:       "aws-s3",
		Severity:    "high",
		Title:       "S3 bucket lacks default server-side encryption",
		Description: "An S3 bucket does not configure default server-side encryption with SSE-S3 or SSE-KMS.",
		Remediation: "Configure default bucket encryption using SSE-S3 (AES256) or SSE-KMS with a customer-managed key.",
		Controls:    []string{"SC-28", "SC-13"},
	},
	RuleS3003: {
		ID:          RuleS3003,
		Domain:      "s3",
		Check:       "aws-s3",
		Severity:    "medium",
		Title:       "S3 bucket lacks HTTPS-only policy or access logging",
		Description: "An S3 bucket is missing a policy that denies non-TLS requests or is missing server access logging.",
		Remediation: "Add a bucket policy that denies requests when aws:SecureTransport is false and enable S3 server access logging.",
		Controls:    []string{"SC-8", "AU-2", "AU-12"},
	},
	RuleEC2001: {
		ID:          RuleEC2001,
		Domain:      "ec2_sg",
		Check:       "aws-ec2-sg",
		Severity:    "critical",
		Title:       "Security group exposes sensitive ports to the internet",
		Description: "A security group allows unrestricted ingress from 0.0.0.0/0 or ::/0 to sensitive administrative or database ports, or to all ports.",
		Remediation: "Restrict ingress rules to trusted CIDR ranges and require least-privilege source security groups.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleEC2002: {
		ID:          RuleEC2002,
		Domain:      "ec2_sg",
		Check:       "aws-ec2-sg",
		Severity:    "high",
		Title:       "Default security group has ingress or egress rules",
		Description: "The default security group contains rules, which can unintentionally expose resources that use it.",
		Remediation: "Remove all ingress and egress rules from default security groups and use purpose-built security groups.",
		Controls:    []string{"SC-7", "CM-7"},
	},
	RuleKMS001: {
		ID:          RuleKMS001,
		Domain:      "kms",
		Check:       "aws-kms",
		Severity:    "medium",
		Title:       "Customer-managed KMS key lacks automatic rotation",
		Description: "A customer-managed symmetric KMS key does not have automatic annual key rotation enabled.",
		Remediation: "Enable automatic key rotation for the customer-managed symmetric KMS key.",
		Controls:    []string{"SC-12", "SC-13"},
	},
	RuleKMS002: {
		ID:          RuleKMS002,
		Domain:      "kms",
		Check:       "aws-kms",
		Severity:    "high",
		Title:       "KMS key policy allows wildcard principal without condition",
		Description: "A KMS key policy statement allows Principal \"*\" without a restricting condition.",
		Remediation: "Replace the wildcard principal with explicit AWS principals and add conditions that restrict key use.",
		Controls:    []string{"AC-3", "SC-12"},
	},
	RuleIMDS001: {
		ID:          RuleIMDS001,
		Domain:      "imds_eks",
		Check:       "aws-imds-eks",
		Severity:    "high",
		Title:       "EC2 instance permits IMDSv1",
		Description: "An EC2 instance metadata service does not require IMDSv2 session tokens.",
		Remediation: "Set the instance metadata option HttpTokens to required so that IMDSv2 is enforced.",
		Controls:    []string{"CM-6", "SC-8"},
	},
	RuleEKS001: {
		ID:          RuleEKS001,
		Domain:      "imds_eks",
		Check:       "aws-imds-eks",
		Severity:    "critical",
		Title:       "EKS cluster API endpoint is publicly exposed",
		Description: "An EKS cluster enables the public API endpoint with 0.0.0.0/0 access while the private endpoint is disabled.",
		Remediation: "Enable the private API endpoint and restrict public access CIDRs to trusted networks.",
		Controls:    []string{"SC-7", "AC-3"},
	},
	RuleEKS002: {
		ID:          RuleEKS002,
		Domain:      "imds_eks",
		Check:       "aws-imds-eks",
		Severity:    "high",
		Title:       "EKS cluster lacks secrets encryption or audit logging",
		Description: "An EKS cluster does not enable KMS envelope encryption for Kubernetes secrets or control plane audit logging.",
		Remediation: "Enable EKS secrets encryption with a KMS key and enable the audit control plane log type.",
		Controls:    []string{"AU-2", "AU-12", "SC-28", "SC-13"},
	},
}

type EvaluateOptions struct {
	Checks []string
	Now    time.Time
}

type evaluator struct {
	accountID string
	now       time.Time
	findings  []Finding
}

func EvaluateSnapshot(snapshot *AccountSnapshot, opts EvaluateOptions) (*ScanResult, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	enabled, err := parseChecks(opts.Checks)
	if err != nil {
		return nil, err
	}
	accountID := strings.TrimSpace(snapshot.AccountID)
	if accountID == "" && snapshot.IAM != nil {
		accountID = strings.TrimSpace(snapshot.IAM.AccountSummary.AccountID)
	}
	if accountID == "" {
		accountID = "unknown"
	}
	now := opts.Now
	if snapshot.CollectedAt != nil && !snapshot.CollectedAt.IsZero() {
		now = snapshot.CollectedAt.UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ev := &evaluator{accountID: accountID, now: now}
	if snapshot.IAM != nil && snapshot.IAM.issue() == "" && enabled["iam"] {
		ev.evalIAM(snapshot.IAM)
	}
	if snapshot.S3 != nil && snapshot.S3.issue() == "" && enabled["s3"] {
		ev.evalS3(snapshot.S3)
	}
	if snapshot.EC2SG != nil && snapshot.EC2SG.issue() == "" && enabled["ec2_sg"] {
		ev.evalEC2SG(snapshot.EC2SG)
	}
	if snapshot.KMS != nil && snapshot.KMS.issue() == "" && enabled["kms"] {
		ev.evalKMS(snapshot.KMS)
	}
	if snapshot.IMDSEKS != nil && snapshot.IMDSEKS.issue() == "" && enabled["imds_eks"] {
		ev.evalIMDSEKS(snapshot.IMDSEKS)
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
	findings := ev.findings
	if findings == nil {
		findings = []Finding{}
	}
	report, unknown := buildCollectorReport(snapshot, enabled, now)
	summary := buildSummary(accountID, report, unknown, findings)
	return &ScanResult{
		SchemaVersion:   FindingSchema,
		Schema:          "vulnfrog.scan.v1",
		Scanner:         CollectorName,
		Findings:        findings,
		CollectorReport: report,
		Summary:         summary,
	}, nil
}

func (e *evaluator) add(ruleID, resource, resourceType string, evidence map[string]any) {
	meta, ok := ruleTable[ruleID]
	if !ok {
		return
	}
	fp := findingFingerprint(e.accountID, ruleID, resource)
	e.findings = append(e.findings, Finding{
		SchemaVersion: FindingSchema,
		Schema:        FindingSchema,
		ID:            "aws-" + strings.ToLower(ruleID) + "-" + fp[:16],
		Fingerprint:   fp,
		RuleID:        ruleID,
		Title:         meta.Title,
		Description:   meta.Description,
		Severity:      meta.Severity,
		Category:      "compliance",
		Status:        "open",
		Collector:     CollectorName,
		Domain:        meta.Check,
		AccountID:     e.accountID,
		Resource:      resource,
		ResourceType:  resourceType,
		Evidence:      evidence,
		Remediation:   meta.Remediation,
		Controls:      append([]string(nil), meta.Controls...),
	})
}

func findingFingerprint(accountID, ruleID, resource string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{accountID, ruleID, resource}, "|")))
	return hex.EncodeToString(sum[:])[:24]
}

func parseChecks(checks []string) (map[string]bool, error) {
	enabled := map[string]bool{
		"iam": true, "s3": true, "ec2_sg": true, "kms": true, "imds_eks": true,
	}
	if len(checks) == 0 {
		return enabled, nil
	}
	updated := map[string]bool{}
	for _, raw := range checks {
		name := strings.ToLower(strings.TrimSpace(raw))
		var domain string
		switch name {
		case "aws-iam", "iam", "iam-security":
			domain = "iam"
		case "aws-s3", "s3", "s3-security":
			domain = "s3"
		case "aws-ec2-sg", "ec2-sg", "ec2_sg", "ec2sg", "security-groups":
			domain = "ec2_sg"
		case "aws-kms", "kms":
			domain = "kms"
		case "aws-imds-eks", "imds-eks", "imds_eks", "imds", "eks":
			domain = "imds_eks"
		default:
			return nil, fmt.Errorf("unknown check %q", raw)
		}
		updated[domain] = true
	}
	return updated, nil
}

func (e *evaluator) evalIAM(s *IAMSnapshot) {
	if s.AccountSummary.RootAccessKeysPresent || !s.AccountSummary.RootMFAEnabled {
		e.add(RuleIAM001, "root", "aws_iam_root", map[string]any{
			"root_access_keys_present": s.AccountSummary.RootAccessKeysPresent,
			"root_mfa_enabled":         s.AccountSummary.RootMFAEnabled,
		})
	}
	for _, user := range s.Users {
		name := strings.TrimSpace(user.UserName)
		if name == "" {
			name = "unknown-user"
		}
		resource := strings.TrimSpace(user.ARN)
		if resource == "" {
			resource = "user/" + name
		}
		activeKeys := 0
		hasOldKey := false
		var oldest *time.Time
		var keyIDs []string
		for i := range user.AccessKeys {
			key := user.AccessKeys[i]
			status := strings.ToLower(strings.TrimSpace(key.Status))
			if status != "" && status != "active" {
				continue
			}
			activeKeys++
			if strings.TrimSpace(key.AccessKeyID) != "" {
				keyIDs = append(keyIDs, strings.TrimSpace(key.AccessKeyID))
			}
			ageDays := 0
			haveAge := false
			if key.AgeDays != nil {
				ageDays = *key.AgeDays
				haveAge = true
			}
			if key.CreatedAt != nil {
				created := key.CreatedAt.UTC()
				if oldest == nil || created.Before(*oldest) {
					oldest = &created
				}
				if key.AgeDays == nil {
					ageDays = int(e.now.Sub(created).Hours() / 24)
					if ageDays < 0 {
						ageDays = 0
					}
					haveAge = true
				}
			}
			if haveAge && ageDays > 90 {
				hasOldKey = true
			}
		}
		sort.Strings(keyIDs)
		var reasons []string
		if (user.ConsoleLogin || activeKeys > 0) && !user.MFAEnabled {
			reasons = append(reasons, "mfa_missing")
		}
		if hasOldKey {
			reasons = append(reasons, "access_key_older_than_90_days")
		}
		if len(reasons) == 0 {
			continue
		}
		evidence := map[string]any{
			"user_name":               name,
			"console_login":           user.ConsoleLogin,
			"mfa_enabled":             user.MFAEnabled,
			"active_access_key_count": activeKeys,
			"access_key_ids":          keyIDs,
			"reasons":                 reasons,
		}
		if oldest != nil {
			evidence["oldest_access_key_created_at"] = oldest.Format(time.RFC3339)
		}
		e.add(RuleIAM002, resource, "aws_iam_user", evidence)
	}
	for _, policy := range s.Policies {
		statements := policyStatements(policy.Document, policy.Statements)
		count := 0
		for _, stmt := range statements {
			if !strings.EqualFold(strings.TrimSpace(stmt.Effect), "Allow") {
				continue
			}
			if containsString(stmt.Action, "*", "*:*") && containsString(stmt.Resource, "*") {
				count++
			}
		}
		if count == 0 {
			continue
		}
		resource := strings.TrimSpace(policy.ARN)
		if resource == "" && strings.TrimSpace(policy.PolicyName) != "" {
			resource = "policy/" + strings.TrimSpace(policy.PolicyName)
		}
		if resource == "" {
			resource = "policy/unknown"
		}
		e.add(RuleIAM003, resource, "aws_iam_policy", map[string]any{
			"policy_name":              policy.PolicyName,
			"policy_arn":               policy.ARN,
			"wildcard_statement_count": count,
		})
	}
}

func (e *evaluator) evalS3(s *S3Snapshot) {
	for _, bucket := range s.Buckets {
		resource := strings.TrimSpace(bucket.ARN)
		name := strings.TrimSpace(bucket.Name)
		if resource == "" {
			resource = name
		}
		if resource == "" {
			resource = "unknown-bucket"
		}
		if !bucket.PublicAccessBlock.allTrue() && (bucket.PublicACL || bucket.PublicPolicy) {
			pab := map[string]any{
				"block_public_acls":       false,
				"ignore_public_acls":      false,
				"block_public_policy":     false,
				"restrict_public_buckets": false,
			}
			if bucket.PublicAccessBlock != nil {
				pab["block_public_acls"] = bucket.PublicAccessBlock.BlockPublicAcls
				pab["ignore_public_acls"] = bucket.PublicAccessBlock.IgnorePublicAcls
				pab["block_public_policy"] = bucket.PublicAccessBlock.BlockPublicPolicy
				pab["restrict_public_buckets"] = bucket.PublicAccessBlock.RestrictPublicBuckets
			}
			e.add(RuleS3001, resource, "aws_s3_bucket", map[string]any{
				"bucket_name":          name,
				"public_acl":           bucket.PublicACL,
				"public_bucket_policy": bucket.PublicPolicy,
				"public_access_block":  pab,
			})
		}
		algorithm := bucket.encryptionAlgorithm()
		if !validS3Encryption(algorithm) {
			e.add(RuleS3002, resource, "aws_s3_bucket", map[string]any{
				"bucket_name":          name,
				"encryption_algorithm": algorithm,
			})
		}
		if !bucket.HTTPSOnly || !bucket.AccessLogging {
			e.add(RuleS3003, resource, "aws_s3_bucket", map[string]any{
				"bucket_name":    name,
				"https_only":     bucket.HTTPSOnly,
				"access_logging": bucket.AccessLogging,
			})
		}
	}
}

func validS3Encryption(algorithm string) bool {
	lower := strings.ToLower(strings.TrimSpace(algorithm))
	if lower == "" {
		return false
	}
	switch lower {
	case "aes256", "sse-s3", "sse_s3":
		return true
	}
	return strings.HasPrefix(lower, "aws:kms") || strings.HasPrefix(lower, "sse-kms") || strings.HasPrefix(lower, "sse_kms")
}

func (e *evaluator) evalEC2SG(s *EC2SGSnapshot) {
	sensitive := []int{22, 3389, 5432, 3306, 6379, 27017, 2375, 9200}
	for _, group := range s.SecurityGroups {
		resource := strings.TrimSpace(group.ARN)
		if resource == "" {
			resource = strings.TrimSpace(group.GroupID)
		}
		if resource == "" {
			resource = strings.TrimSpace(group.GroupName)
		}
		if resource == "" {
			resource = "unknown-security-group"
		}
		allPorts := false
		portSet := map[int]bool{}
		cidrSet := map[string]bool{}
		matchedRules := 0
		for _, rule := range group.Ingress {
			worldCIDRs := matchingWorldCIDRs(rule.allRanges())
			if len(worldCIDRs) == 0 {
				continue
			}
			if protocolIsAll(rule.Protocol) || rule.FromPort == -1 || rule.ToPort == -1 {
				allPorts = true
				matchedRules++
				for _, c := range worldCIDRs {
					cidrSet[c] = true
				}
				continue
			}
			if !protocolIsPortBased(rule.Protocol) {
				continue
			}
			ruleMatches := false
			from, to := rule.FromPort, rule.ToPort
			if to < from {
				from, to = to, from
			}
			for _, port := range sensitive {
				if from <= port && port <= to {
					portSet[port] = true
					ruleMatches = true
				}
			}
			if ruleMatches {
				matchedRules++
				for _, c := range worldCIDRs {
					cidrSet[c] = true
				}
			}
		}
		if allPorts || len(portSet) > 0 {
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
			e.add(RuleEC2001, resource, "aws_ec2_security_group", map[string]any{
				"group_id":           group.GroupID,
				"group_name":         group.GroupName,
				"all_ports":          allPorts,
				"exposed_ports":      ports,
				"open_cidrs":         cidrs,
				"matched_rule_count": matchedRules,
			})
		}
		if (group.IsDefault || strings.EqualFold(strings.TrimSpace(group.GroupName), "default")) &&
			(len(group.Ingress) > 0 || len(group.Egress) > 0) {
			e.add(RuleEC2002, resource, "aws_ec2_security_group", map[string]any{
				"group_id":           group.GroupID,
				"group_name":         group.GroupName,
				"ingress_rule_count": len(group.Ingress),
				"egress_rule_count":  len(group.Egress),
			})
		}
	}
}

func matchingWorldCIDRs(ranges []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range ranges {
		cidr := strings.TrimSpace(raw)
		lower := strings.ToLower(cidr)
		if cidr == "0.0.0.0/0" || lower == "::/0" || lower == "::0/0" {
			key := "0.0.0.0/0"
			if lower != "0.0.0.0/0" && strings.HasPrefix(lower, "::") {
				key = "::/0"
			}
			if !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	sort.Strings(out)
	return out
}

func protocolIsAll(protocol string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	return p == "" || p == "-1" || p == "all" || p == "any"
}

func protocolIsPortBased(protocol string) bool {
	p := strings.ToLower(strings.TrimSpace(protocol))
	return p == "tcp" || p == "udp" || p == "6" || p == "17"
}

func (e *evaluator) evalKMS(s *KMSSnapshot) {
	for _, key := range s.Keys {
		manager := strings.ToLower(strings.TrimSpace(key.KeyManager))
		if manager != "" && manager != "customer" && !strings.Contains(manager, "customer") {
			continue
		}
		spec := strings.ToLower(strings.TrimSpace(key.KeySpec))
		if strings.Contains(spec, "asymmetric") || strings.HasPrefix(spec, "rsa") || strings.HasPrefix(spec, "ecc") || strings.HasPrefix(spec, "sm2") {
			continue
		}
		usage := strings.ToLower(strings.TrimSpace(key.KeyUsage))
		if usage != "" && usage != "encrypt_decrypt" && usage != "encrypt-decrypt" {
			continue
		}
		resource := strings.TrimSpace(key.ARN)
		if resource == "" {
			resource = strings.TrimSpace(key.KeyID)
		}
		if resource == "" {
			resource = "unknown-kms-key"
		}
		if !key.RotationEnabled {
			e.add(RuleKMS001, resource, "aws_kms_key", map[string]any{
				"key_id":           key.KeyID,
				"key_manager":      key.KeyManager,
				"key_spec":         key.KeySpec,
				"rotation_enabled": false,
			})
		}
		rawPolicy := key.Policy
		if len(rawPolicy) == 0 {
			rawPolicy = key.PolicyDocument
		}
		statements := policyStatements(rawPolicy, nil)
		wildcardCount := 0
		for _, stmt := range statements {
			if !strings.EqualFold(strings.TrimSpace(stmt.Effect), "Allow") {
				continue
			}
			if !principalIsWildcard(stmt.Principal) {
				continue
			}
			if conditionHasValues(stmt.Condition) {
				continue
			}
			wildcardCount++
		}
		if wildcardCount > 0 {
			e.add(RuleKMS002, resource, "aws_kms_key", map[string]any{
				"key_id":                   key.KeyID,
				"key_manager":              key.KeyManager,
				"wildcard_statement_count": wildcardCount,
			})
		}
	}
}

func (e *evaluator) evalIMDSEKS(s *IMDSEKSSnapshot) {
	for _, instance := range s.Instances {
		resource := strings.TrimSpace(instance.ARN)
		if resource == "" {
			resource = strings.TrimSpace(instance.InstanceID)
		}
		if resource == "" {
			resource = "unknown-instance"
		}
		tokens := instance.tokens()
		if !strings.EqualFold(tokens, "required") {
			e.add(RuleIMDS001, resource, "aws_ec2_instance", map[string]any{
				"instance_id": resource,
				"http_tokens": tokens,
			})
		}
	}
	for _, cluster := range s.EKSClusters {
		resource := strings.TrimSpace(cluster.ARN)
		if resource == "" {
			resource = strings.TrimSpace(cluster.Name)
		}
		if resource == "" {
			resource = "unknown-eks-cluster"
		}
		effectiveCIDRs := normalizeCIDRs(cluster.PublicAccessCIDRs)
		publicOpen := len(effectiveCIDRs) == 0 || containsString(StringList(effectiveCIDRs), "0.0.0.0/0")
		if cluster.EndpointPublicAccess && publicOpen && !cluster.EndpointPrivateAccess {
			if len(effectiveCIDRs) == 0 {
				effectiveCIDRs = []string{"0.0.0.0/0"}
			}
			e.add(RuleEKS001, resource, "aws_eks_cluster", map[string]any{
				"cluster_name":            cluster.Name,
				"endpoint_public_access":  cluster.EndpointPublicAccess,
				"endpoint_private_access": cluster.EndpointPrivateAccess,
				"public_access_cidrs":     effectiveCIDRs,
			})
		}
		secrets := cluster.secretsEncryptionEnabled()
		audit := cluster.auditLoggingEnabled()
		if !secrets || !audit {
			e.add(RuleEKS002, resource, "aws_eks_cluster", map[string]any{
				"cluster_name":               cluster.Name,
				"secrets_encryption_enabled": secrets,
				"audit_logging_enabled":      audit,
			})
		}
	}
}

func normalizeCIDRs(cidrs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

type policyStatement struct {
	Effect    string
	Action    StringList
	Resource  StringList
	Principal json.RawMessage
	Condition map[string]any
}

func policyStatements(raw json.RawMessage, direct []IAMStatement) []policyStatement {
	if len(direct) > 0 {
		out := make([]policyStatement, 0, len(direct))
		for _, stmt := range direct {
			out = append(out, policyStatement{
				Effect:    stmt.Effect,
				Action:    stmt.Action,
				Resource:  stmt.Resource,
				Condition: stmt.Condition,
			})
		}
		return out
	}
	if len(raw) == 0 {
		return nil
	}
	body := strings.TrimSpace(string(raw))
	if body == "" || body == "null" {
		return nil
	}
	if strings.HasPrefix(body, "\"") {
		var doc string
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil
		}
		body = strings.TrimSpace(doc)
	}
	if body == "" {
		return nil
	}
	var envelope struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil || len(envelope.Statement) == 0 {
		return nil
	}
	stmtRaw := strings.TrimSpace(string(envelope.Statement))
	if stmtRaw == "" || stmtRaw == "null" {
		return nil
	}
	var list []policyStatement
	if strings.HasPrefix(stmtRaw, "[") {
		if err := json.Unmarshal([]byte(stmtRaw), &list); err != nil {
			return nil
		}
		return list
	}
	var one policyStatement
	if err := json.Unmarshal([]byte(stmtRaw), &one); err != nil {
		return nil
	}
	return []policyStatement{one}
}

func (s *policyStatement) UnmarshalJSON(data []byte) error {
	var raw struct {
		Effect    string          `json:"Effect"`
		Action    StringList      `json:"Action"`
		Resource  StringList      `json:"Resource"`
		Principal json.RawMessage `json:"Principal"`
		Condition map[string]any  `json:"Condition"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Effect = raw.Effect
	s.Action = raw.Action
	s.Resource = raw.Resource
	s.Principal = raw.Principal
	s.Condition = raw.Condition
	return nil
}

func principalIsWildcard(raw json.RawMessage) bool {
	body := strings.TrimSpace(string(raw))
	if body == "" || body == "null" {
		return false
	}
	if strings.HasPrefix(body, "\"") {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return false
		}
		return strings.TrimSpace(value) == "*"
	}
	if strings.HasPrefix(body, "[") {
		var values StringList
		if err := json.Unmarshal(raw, &values); err != nil {
			return false
		}
		return containsString(values, "*")
	}
	if strings.HasPrefix(body, "{") {
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil {
			return false
		}
		for _, value := range values {
			if principalIsWildcard(value) {
				return true
			}
		}
	}
	return false
}

func conditionHasValues(condition map[string]any) bool {
	if len(condition) == 0 {
		return false
	}
	for _, value := range condition {
		if value == nil {
			continue
		}
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) != "" {
				return true
			}
		case []any:
			if len(typed) > 0 {
				return true
			}
		case map[string]any:
			if conditionHasValues(typed) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func containsString(values []string, targets ...string) bool {
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		for _, target := range targets {
			if strings.EqualFold(trimmed, target) {
				return true
			}
		}
	}
	return false
}

func buildCollectorReport(snapshot *AccountSnapshot, enabled map[string]bool, now time.Time) (CollectorReport, []string) {
	domainState := map[string]domainCoverage{}
	unknown := []string{}
	observedCount := 0
	partialObservedCount := 0
	skippedAny := false
	nonSkipIncomplete := false
	anyTruncated := false
	var reasons []string
	var extraErrors []string
	for _, domain := range domainOrder {
		cov := domainCoverage{}
		if enabled != nil && !enabled[domain] {
			cov.skipped = true
			cov.reason = "skipped"
			skippedAny = true
			domainState[domain] = cov
			unknown = append(unknown, domain)
			reasons = append(reasons, domain+": skipped")
			continue
		}
		section := sectionFor(snapshot, domain)
		sectionTruncated := false
		if truncated, ok := section.(interface{ isTruncated() bool }); ok && truncated.isTruncated() {
			anyTruncated = true
			sectionTruncated = true
		}
		if msg := strings.TrimSpace(snapshot.CollectionErrors[domain]); msg != "" {
			cov.reason = msg
			if sectionTruncated {
				partialObservedCount++
			}
		} else if section == nil {
			cov.reason = "not observed"
		} else if issue := sectionIssue(section); issue != "" {
			cov.reason = issue
			if sectionTruncated {
				partialObservedCount++
			}
		} else {
			cov.observed = true
			observedCount++
		}
		domainState[domain] = cov
		if !cov.observed {
			nonSkipIncomplete = true
			unknown = append(unknown, domain)
			if cov.reason != "" {
				reasons = append(reasons, domain+": "+truncateText(cov.reason, 160))
			} else {
				reasons = append(reasons, domain+": not observed")
			}
		}
	}
	for key, raw := range snapshot.CollectionErrors {
		if isDomainName(key) {
			continue
		}
		msg := strings.TrimSpace(raw)
		if msg != "" {
			extraErrors = append(extraErrors, key+": "+truncateText(msg, 160))
		}
	}
	if len(extraErrors) > 0 {
		nonSkipIncomplete = true
	}
	if anyTruncated {
		nonSkipIncomplete = true
		reasons = append(reasons, "pagination limit reached (truncated)")
	}
	sort.Strings(extraErrors)
	reasons = append(reasons, extraErrors...)
	status := "unavailable"
	authoritative := false
	if observedCount == len(domainOrder) && len(extraErrors) == 0 && len(unknown) == 0 && !anyTruncated {
		status = "complete"
		authoritative = true
	} else if observedCount > 0 || partialObservedCount > 0 {
		status = "partial"
	}
	errorMessage := ""
	if !authoritative {
		detail := strings.Join(reasons, "; ")
		if detail == "" {
			detail = "unknown domains: " + strings.Join(unknown, ", ")
		}
		errorMessage = truncateText("AWS CSPM collection incomplete; unknown domains: "+strings.Join(unknown, ", ")+"; "+detail, 1024)
	}
	state := "present"
	reason := ""
	if !authoritative {
		state = "unknown"
		if skippedAny && !nonSkipIncomplete {
			reason = "skipped"
		} else {
			reason = "partial"
		}
	}
	observedAt := snapshot.CollectedAt
	if observedAt == nil || observedAt.IsZero() {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		t := now.UTC()
		observedAt = &t
	}
	obs := &Observation{
		State:         state,
		Reason:        reason,
		SchemaVersion: ObservationSchema,
		ObservedAt:    observedAt,
		Basis:         "snapshot",
		Detail:        truncateText(strings.Join(unknown, ","), 240),
		Authoritative: authoritative,
	}
	if authoritative {
		obs.Detail = ""
	}
	domains := make(map[string]string, len(domainOrder))
	for _, domain := range domainOrder {
		switch {
		case domainState[domain].observed:
			domains[domain] = "observed"
		case domainState[domain].skipped:
			domains[domain] = "skipped"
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
		CollectedAt:     observedAt,
		Capabilities:    append([]string(nil), pluginCapabilities...),
		Observation:     obs,
		Domains:         domains,
	}
	return report, unknown
}

type domainCoverage struct {
	observed bool
	skipped  bool
	reason   string
}

type issueProvider interface {
	issue() string
}

func sectionFor(snapshot *AccountSnapshot, domain string) issueProvider {
	switch domain {
	case "iam":
		if snapshot.IAM == nil {
			return nil
		}
		return snapshot.IAM
	case "s3":
		if snapshot.S3 == nil {
			return nil
		}
		return snapshot.S3
	case "ec2_sg":
		if snapshot.EC2SG == nil {
			return nil
		}
		return snapshot.EC2SG
	case "kms":
		if snapshot.KMS == nil {
			return nil
		}
		return snapshot.KMS
	case "imds_eks":
		if snapshot.IMDSEKS == nil {
			return nil
		}
		return snapshot.IMDSEKS
	}
	return nil
}

func sectionIssue(section issueProvider) string {
	if section == nil {
		return "not observed"
	}
	return strings.TrimSpace(section.issue())
}

func isDomainName(name string) bool {
	for _, domain := range domainOrder {
		if name == domain {
			return true
		}
	}
	return false
}

func buildSummary(accountID string, report CollectorReport, unknown []string, findings []Finding) Summary {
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
	unknownDomains := make([]string, len(unknown))
	copy(unknownDomains, unknown)
	return Summary{
		AccountID:      accountID,
		Status:         report.Status,
		FindingCount:   len(findings),
		BySeverity:     bySeverity,
		ByCheck:        byCheck,
		UnknownDomains: unknownDomains,
		Authoritative:  report.Authoritative,
		Complete:       report.Authoritative,
	}
}

func truncateText(value string, maxLen int) string {
	if maxLen <= 0 || len(value) <= maxLen {
		return value
	}
	return value[:maxLen]
}
