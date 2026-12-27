package k8s

import (
	"context"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type riskyRBACState struct {
	allSAs     bool
	namespaces map[string]bool
	sas        map[string]bool
}

func newRiskyRBACState() *riskyRBACState {
	return &riskyRBACState{
		namespaces: make(map[string]bool),
		sas:        make(map[string]bool),
	}
}

func (r *riskyRBACState) markSubjects(binding RBACBinding, cluster bool) {
	bindingNS := postureString(binding.Namespace)
	for _, subj := range binding.Subjects {
		kind := strings.ToLower(strings.TrimSpace(subj.Kind))
		name := postureString(strings.TrimSpace(subj.Name))
		ns := postureString(strings.TrimSpace(subj.Namespace))
		switch kind {
		case "serviceaccount":
			if !cluster && ns == "" {
				ns = bindingNS
			}
			if ns != "" && name != "" {
				r.sas[ns+"\x00"+name] = true
			}
		case "group":
			g := postureString(strings.ToLower(name))
			switch g {
			case "system:serviceaccounts", "system:authenticated", "system:unauthenticated", "*":
				if cluster {
					r.allSAs = true
				} else if bindingNS != "" {
					r.namespaces[bindingNS] = true
				}
			default:
				if strings.HasPrefix(g, "system:serviceaccounts:") {
					groupNS := postureString(strings.TrimPrefix(g, "system:serviceaccounts:"))
					if groupNS != "" {
						r.namespaces[groupNS] = true
					}
				}
			}
		}
	}
}

func (r *riskyRBACState) isRisky(namespace, serviceAccount string) bool {
	if r == nil {
		return false
	}
	if r.allSAs {
		return true
	}
	ns := postureString(namespace)
	if r.namespaces[ns] {
		return true
	}
	return r.sas[ns+"\x00"+postureString(serviceAccount)]
}

const (
	maxPostureEvidenceItems       = 16
	maxPostureEvidenceStringBytes = 256
	maxRBACSampleRules            = 8
)

func truncatePostureString(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return strings.Clone(s)
	}
	return strings.Clone(strings.ToValidUTF8(s[:limit], ""))
}

func postureString(s string) string {
	return truncatePostureString(s, maxPostureEvidenceStringBytes)
}

func postureKey(a, b string) string {
	return postureString(a) + "\x00" + postureString(b)
}

func postureFold(s string) string {
	return postureString(strings.ToLower(postureString(strings.TrimSpace(s))))
}

func boundRBACBinding(b RBACBinding) RBACBinding {
	out := b
	out.Name = postureString(b.Name)
	out.Namespace = postureString(b.Namespace)
	out.RoleKind = postureString(b.RoleKind)
	out.RoleName = postureString(b.RoleName)
	if b.Subjects != nil {
		out.Subjects = make([]RBACSubject, len(b.Subjects))
		for i := range b.Subjects {
			out.Subjects[i] = RBACSubject{
				Kind:      postureString(b.Subjects[i].Kind),
				Name:      postureString(b.Subjects[i].Name),
				Namespace: postureString(b.Subjects[i].Namespace),
			}
		}
	}
	return out
}

func boundPostureStrings(values []string) []string {
	if values == nil {
		return nil
	}
	n := len(values)
	if n > maxPostureEvidenceItems {
		n = maxPostureEvidenceItems
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = truncatePostureString(values[i], maxPostureEvidenceStringBytes)
	}
	return out
}

func boundPostureInts(values []int) []int {
	if values == nil {
		return nil
	}
	n := len(values)
	if n > maxPostureEvidenceItems {
		n = maxPostureEvidenceItems
	}
	out := make([]int, n)
	copy(out, values[:n])
	return out
}

func boundPostureEvidenceMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxPostureEvidenceItems {
		keys = keys[:maxPostureEvidenceItems]
	}
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		out[truncatePostureString(k, maxPostureEvidenceStringBytes)] = boundPostureEvidenceValue(m[k])
	}
	return out
}

func boundPostureEvidenceValue(v any) any {
	switch x := v.(type) {
	case nil, bool, int, int64, float64:
		return x
	case string:
		return truncatePostureString(x, maxPostureEvidenceStringBytes)
	case []string:
		return boundPostureStrings(x)
	case []int:
		return boundPostureInts(x)
	case []map[string]any:
		if x == nil {
			return nil
		}
		n := len(x)
		if n > maxPostureEvidenceItems {
			n = maxPostureEvidenceItems
		}
		out := make([]map[string]any, n)
		for i := 0; i < n; i++ {
			out[i] = boundPostureEvidenceMap(x[i])
		}
		return out
	case map[string]any:
		return boundPostureEvidenceMap(x)
	case []any:
		if x == nil {
			return nil
		}
		n := len(x)
		if n > maxPostureEvidenceItems {
			n = maxPostureEvidenceItems
		}
		out := make([]any, n)
		for i := 0; i < n; i++ {
			out[i] = boundPostureEvidenceValue(x[i])
		}
		return out
	default:
		return x
	}
}

type postureEvaluator struct {
	snap           ClusterSnapshot
	report         PostureReport
	opts           PostureOptions
	findingCapped  bool
	warningCapped  bool
	risky          *riskyRBACState
	servicesByNS   map[string][]Service
	serviceAccount map[string]*ServiceAccount
}

func (e *postureEvaluator) addWarning(msg string) {
	if msg == "" {
		return
	}
	msg = postureString(msg)
	for _, existing := range e.report.Warnings {
		if existing == msg {
			return
		}
	}
	if len(e.report.Warnings) >= e.opts.MaxWarnings {
		e.warningCapped = true
		return
	}
	e.report.Warnings = append(e.report.Warnings, msg)
}

func (e *postureEvaluator) addFinding(f PostureFinding) {
	if len(e.report.Findings) >= e.opts.MaxFindings {
		e.findingCapped = true
		return
	}
	f.Title = truncatePostureString(f.Title, maxPostureEvidenceStringBytes)
	f.Description = truncatePostureString(f.Description, maxPostureEvidenceStringBytes)
	f.Namespace = truncatePostureString(f.Namespace, maxPostureEvidenceStringBytes)
	f.Resource = truncatePostureString(f.Resource, maxPostureEvidenceStringBytes)
	f.Kind = truncatePostureString(f.Kind, maxPostureEvidenceStringBytes)
	f.Remediation = truncatePostureString(f.Remediation, maxPostureEvidenceStringBytes)
	f.Controls = boundPostureStrings(f.Controls)
	f.Evidence = boundPostureEvidenceMap(f.Evidence)
	e.report.Findings = append(e.report.Findings, f)
}

func EvaluatePosture(snap ClusterSnapshot) PostureReport {
	report, _ := EvaluatePostureContext(context.Background(), snap, DefaultPostureOptions())
	return report
}

func EvaluatePostureContext(ctx context.Context, snap ClusterSnapshot, opts PostureOptions) (PostureReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.MaxFindings <= 0 {
		opts.MaxFindings = DefaultMaxFindings
	}
	if opts.MaxWarnings <= 0 {
		opts.MaxWarnings = DefaultMaxWarnings
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	e := &postureEvaluator{
		snap: snap,
		report: PostureReport{
			ClusterName:   postureString(snap.ClusterName),
			CloudProvider: postureString(snap.CloudProvider),
			Region:        postureString(snap.Region),
			EvaluatedAt:   now(),
			Complete:      true,
			Findings:      make([]PostureFinding, 0),
		},
		opts:           opts,
		risky:          newRiskyRBACState(),
		servicesByNS:   make(map[string][]Service),
		serviceAccount: make(map[string]*ServiceAccount),
	}
	if err := ctx.Err(); err != nil {
		return e.report, err
	}

	for i := range snap.ServiceAccounts {
		if err := ctx.Err(); err != nil {
			return e.report, err
		}
		sa := &snap.ServiceAccounts[i]
		key := postureKey(sa.Namespace, sa.Name)
		if _, exists := e.serviceAccount[key]; !exists {
			e.serviceAccount[key] = sa
		}
	}
	for i := range snap.Services {
		if err := ctx.Err(); err != nil {
			return e.report, err
		}
		svc := snap.Services[i]
		svc.Name = postureString(svc.Name)
		svc.Namespace = postureString(svc.Namespace)
		svc.Type = postureString(svc.Type)
		e.servicesByNS[svc.Namespace] = append(e.servicesByNS[svc.Namespace], svc)
	}
	for ns := range e.servicesByNS {
		list := e.servicesByNS[ns]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Name != list[j].Name {
				return list[i].Name < list[j].Name
			}
			return list[i].Type < list[j].Type
		})
		e.servicesByNS[ns] = list
	}

	e.evaluateRBAC(ctx)
	if err := ctx.Err(); err != nil {
		return e.report, err
	}
	e.evaluatePods(ctx)
	if err := ctx.Err(); err != nil {
		return e.report, err
	}
	e.evaluateDaemonSets(ctx)

	if snap.Partial {
		e.addWarning("cluster snapshot is partial; posture coverage is incomplete")
	}
	if snap.Truncated {
		e.report.Truncated = true
		e.addWarning("cluster snapshot was truncated; posture coverage is incomplete")
	}
	if len(snap.UnavailableResources) > 0 {
		missing := make([]string, len(snap.UnavailableResources))
		for i, resource := range snap.UnavailableResources {
			missing[i] = postureString(resource)
		}
		sort.Strings(missing)
		e.addWarning("cluster snapshot is missing unavailable resources: " + strings.Join(missing, ", "))
	}
	for _, w := range snap.Warnings {
		e.addWarning(w)
	}

	if e.findingCapped || e.warningCapped {
		e.report.Truncated = true
	}
	if snap.Partial || snap.Truncated || len(snap.UnavailableResources) > 0 || e.report.Truncated {
		e.report.Complete = false
	}

	sortPostureFindings(e.report.Findings)
	for _, f := range e.report.Findings {
		switch f.Severity {
		case models.SeverityCritical:
			e.report.Summary.Critical++
		case models.SeverityHigh:
			e.report.Summary.High++
		case models.SeverityMedium:
			e.report.Summary.Medium++
		case models.SeverityLow:
			e.report.Summary.Low++
		}
	}
	e.report.Summary.TotalFindings = len(e.report.Findings)
	e.report.Summary.PodsScanned = len(snap.Pods)
	e.report.Summary.NodesScanned = len(snap.Nodes)

	if err := ctx.Err(); err != nil {
		return e.report, err
	}
	return e.report, nil
}

func evidenceString(f PostureFinding, key string) string {
	if f.Evidence == nil {
		return ""
	}
	v, ok := f.Evidence[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func sortPostureFindings(findings []PostureFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		for _, key := range []string{"container", "container_kind", "volume", "host_path", "host_paths", "binding", "role_name", "service_account"} {
			av, bv := evidenceString(a, key), evidenceString(b, key)
			if av != bv {
				return av < bv
			}
		}
		return false
	})
}

func isBroadGroupName(name string) bool {
	g := strings.ToLower(strings.TrimSpace(name))
	switch g {
	case "system:authenticated", "system:unauthenticated", "system:serviceaccounts", "*":
		return true
	}
	return strings.HasPrefix(g, "system:serviceaccounts:")
}

func adjustSubjectNamespace(binding RBACBinding, subj RBACSubject, cluster bool) RBACSubject {
	if !cluster && strings.EqualFold(strings.TrimSpace(subj.Kind), "ServiceAccount") && strings.TrimSpace(subj.Namespace) == "" {
		subj.Namespace = binding.Namespace
	}
	return subj
}

func isSystemSubject(subj RBACSubject) bool {
	name := strings.TrimSpace(subj.Name)
	switch strings.ToLower(strings.TrimSpace(subj.Kind)) {
	case "user":
		return strings.HasPrefix(name, "system:")
	case "serviceaccount":
		return strings.EqualFold(strings.TrimSpace(subj.Namespace), "kube-system") || strings.HasPrefix(name, "system:")
	case "group":
		return strings.HasPrefix(strings.ToLower(name), "system:")
	default:
		return false
	}
}

type rbacRoleSummary struct {
	isClusterAdmin            bool
	hasWildcard               bool
	secretRead                bool
	podExec                   bool
	escalateVerbs             bool
	serviceAccountTokenCreate bool
	severity                  models.Severity
	sampleRules               []string
}

func (s *rbacRoleSummary) hasRisk() bool {
	return s != nil && (s.hasWildcard || s.secretRead || s.podExec || s.escalateVerbs || s.serviceAccountTokenCreate)
}

func (s *rbacRoleSummary) compactGrants() []map[string]any {
	if s == nil {
		return nil
	}
	grants := make([]map[string]any, 0, 5)
	add := func(reason string, severity models.Severity) {
		grants = append(grants, map[string]any{
			"reason":   reason,
			"severity": string(severity),
		})
	}
	if s.hasWildcard {
		add("wildcard_permission", models.SeverityCritical)
	}
	if s.escalateVerbs {
		add("rbac_escalation_verb", models.SeverityCritical)
	}
	if s.secretRead {
		add("secret_read", models.SeverityHigh)
	}
	if s.podExec {
		add("pod_exec", models.SeverityHigh)
	}
	if s.serviceAccountTokenCreate {
		add("service_account_token_create", models.SeverityHigh)
	}
	return grants
}

func containsFold(values []string, target string) bool {
	for _, v := range values {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

func previewRuleValues(values []string, limit int) string {
	if limit <= 0 || len(values) == 0 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(values) && i < limit; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(truncatePostureString(strings.TrimSpace(values[i]), 64))
	}
	if len(values) > limit {
		b.WriteString(",+")
	}
	return b.String()
}

func ruleSampleSummary(rule *PolicyRule, reasons []string) string {
	var b strings.Builder
	b.WriteString(strings.Join(reasons, "+"))
	b.WriteString(" verbs=")
	b.WriteString(previewRuleValues(rule.Verbs, 4))
	b.WriteString(" resources=")
	b.WriteString(previewRuleValues(rule.Resources, 4))
	b.WriteString(" api_groups=")
	b.WriteString(previewRuleValues(rule.APIGroups, 4))
	if len(rule.ResourceNames) > 0 {
		b.WriteString(" resource_names=")
		b.WriteString(previewRuleValues(rule.ResourceNames, 4))
	}
	return truncatePostureString(b.String(), maxPostureEvidenceStringBytes)
}

func summarizeRBACRole(role *RBACRole) *rbacRoleSummary {
	summary := &rbacRoleSummary{
		isClusterAdmin: strings.EqualFold(strings.TrimSpace(role.Name), "cluster-admin"),
	}
	for i := range role.Rules {
		rule := &role.Rules[i]
		wildcard := false
		escalate := false
		canRead := false
		canCreate := false
		for _, raw := range rule.Verbs {
			switch postureFold(raw) {
			case "*":
				wildcard = true
			case "escalate", "bind", "impersonate":
				escalate = true
			case "get", "list", "watch":
				canRead = true
			case "create":
				canCreate = true
			}
		}
		secretsResource := false
		podExecResource := false
		saTokenResource := false
		for _, raw := range rule.Resources {
			switch postureFold(raw) {
			case "*":
				wildcard = true
			case "secrets", "secrets/*":
				secretsResource = true
			case "pods/exec":
				podExecResource = true
			case "serviceaccounts/token":
				saTokenResource = true
			}
		}
		for _, raw := range rule.APIGroups {
			if postureFold(raw) == "*" {
				wildcard = true
				break
			}
		}
		secretRead := secretsResource && canRead
		podExec := podExecResource && canCreate
		saTokenCreate := saTokenResource && canCreate
		if wildcard {
			summary.hasWildcard = true
		}
		if escalate {
			summary.escalateVerbs = true
		}
		if secretRead {
			summary.secretRead = true
		}
		if podExec {
			summary.podExec = true
		}
		if saTokenCreate {
			summary.serviceAccountTokenCreate = true
		}
		if len(summary.sampleRules) >= maxRBACSampleRules || !(wildcard || escalate || secretRead || podExec || saTokenCreate) {
			continue
		}
		reasons := make([]string, 0, 5)
		if wildcard {
			reasons = append(reasons, "wildcard_permission")
		}
		if escalate {
			reasons = append(reasons, "rbac_escalation_verb")
		}
		if secretRead {
			reasons = append(reasons, "secret_read")
		}
		if podExec {
			reasons = append(reasons, "pod_exec")
		}
		if saTokenCreate {
			reasons = append(reasons, "service_account_token_create")
		}
		summary.sampleRules = append(summary.sampleRules, ruleSampleSummary(rule, reasons))
	}
	if summary.hasWildcard || summary.escalateVerbs {
		summary.severity = models.SeverityCritical
	} else if summary.secretRead || summary.podExec || summary.serviceAccountTokenCreate {
		summary.severity = models.SeverityHigh
	}
	return summary
}

func (e *postureEvaluator) evaluateRBAC(ctx context.Context) {
	roleSummaries := make(map[string]*rbacRoleSummary, len(e.snap.Roles))
	for i := range e.snap.Roles {
		if err := ctx.Err(); err != nil {
			return
		}
		role := &e.snap.Roles[i]
		roleSummaries[postureKey(role.Namespace, role.Name)] = summarizeRBACRole(role)
	}
	clusterRoleSummaries := make(map[string]*rbacRoleSummary, len(e.snap.ClusterRoles))
	for i := range e.snap.ClusterRoles {
		if err := ctx.Err(); err != nil {
			return
		}
		role := &e.snap.ClusterRoles[i]
		clusterRoleSummaries[postureString(role.Name)] = summarizeRBACRole(role)
	}

	evaluateBinding := func(b RBACBinding, cluster bool) {
		b = boundRBACBinding(b)
		bindingKind := "RoleBinding"
		if cluster {
			bindingKind = "ClusterRoleBinding"
		}
		scope := postureString("namespace:" + b.Namespace)
		if cluster {
			scope = "cluster"
		}
		roleKind := strings.TrimSpace(b.RoleKind)
		roleLookup := strings.ToLower(roleKind)
		var summary *rbacRoleSummary
		switch roleLookup {
		case "role":
			if !cluster {
				summary = roleSummaries[postureKey(b.Namespace, b.RoleName)]
			}
		case "clusterrole":
			summary = clusterRoleSummaries[b.RoleName]
		case "":
			if !cluster {
				summary = roleSummaries[postureKey(b.Namespace, b.RoleName)]
			}
			if summary == nil {
				summary = clusterRoleSummaries[b.RoleName]
			}
		}

		clusterAdmin := strings.EqualFold(strings.TrimSpace(b.RoleName), "cluster-admin") || (summary != nil && summary.isClusterAdmin)
		if clusterAdmin {
			qualified := make([]map[string]any, 0, min(len(b.Subjects), maxPostureEvidenceItems))
			for _, subj := range b.Subjects {
				if err := ctx.Err(); err != nil {
					return
				}
				if len(qualified) >= maxPostureEvidenceItems {
					break
				}
				adjusted := adjustSubjectNamespace(b, subj, cluster)
				broad := strings.EqualFold(adjusted.Kind, "Group") && isBroadGroupName(adjusted.Name)
				if !broad && isSystemSubject(adjusted) {
					continue
				}
				if strings.TrimSpace(adjusted.Kind) == "" || strings.TrimSpace(adjusted.Name) == "" {
					continue
				}
				qualified = append(qualified, map[string]any{
					"kind":      adjusted.Kind,
					"name":      adjusted.Name,
					"namespace": adjusted.Namespace,
					"broad":     broad,
				})
			}
			if len(qualified) > 0 {
				sev := models.SeverityHigh
				if cluster {
					sev = models.SeverityCritical
				}
				e.addFinding(PostureFinding{
					RuleID:      "K8S-007",
					Severity:    sev,
					Title:       "cluster-admin bound to risky subjects",
					Description: "A cluster-admin role binding grants full administrative privileges to non-system or broad subjects.",
					Namespace:   bindingNamespace(cluster, b.Namespace),
					Resource:    b.Name,
					Kind:        bindingKind,
					Evidence: map[string]any{
						"binding":   b.Name,
						"role_kind": b.RoleKind,
						"role_name": b.RoleName,
						"scope":     scope,
						"subjects":  qualified,
					},
					Remediation: "Bind cluster-admin only to tightly controlled, audited individual identities and avoid broad groups.",
					Controls:    []string{"CIS Kubernetes 5.1.1", "NIST SP 800-190 4.4"},
				})
			}
		}

		hasRisk := !clusterAdmin && summary.hasRisk()
		if clusterAdmin || hasRisk {
			e.risky.markSubjects(b, cluster)
		}
		if hasRisk {
			subjectMaps := make([]map[string]any, 0, min(len(b.Subjects), maxPostureEvidenceItems))
			for _, subj := range b.Subjects {
				if err := ctx.Err(); err != nil {
					return
				}
				if len(subjectMaps) >= maxPostureEvidenceItems {
					break
				}
				adjusted := adjustSubjectNamespace(b, subj, cluster)
				subjectMaps = append(subjectMaps, map[string]any{
					"kind":      adjusted.Kind,
					"name":      adjusted.Name,
					"namespace": adjusted.Namespace,
				})
			}
			e.addFinding(PostureFinding{
				RuleID:      "K8S-008",
				Severity:    summary.severity,
				Title:       "Risky RBAC permission grant",
				Description: "An RBAC binding grants wildcard, escalation, secret read, pod exec, or service account token permissions.",
				Namespace:   bindingNamespace(cluster, b.Namespace),
				Resource:    b.Name,
				Kind:        bindingKind,
				Evidence: map[string]any{
					"binding":                      b.Name,
					"role_kind":                    b.RoleKind,
					"role_name":                    b.RoleName,
					"scope":                        scope,
					"is_cluster_admin":             summary.isClusterAdmin,
					"has_wildcard":                 summary.hasWildcard,
					"secret_read":                  summary.secretRead,
					"pod_exec":                     summary.podExec,
					"escalate_verbs":               summary.escalateVerbs,
					"service_account_token_create": summary.serviceAccountTokenCreate,
					"sample_rules":                 summary.sampleRules,
					"grants":                       summary.compactGrants(),
					"subjects":                     subjectMaps,
				},
				Remediation: "Restrict RBAC rules to least privilege and avoid wildcard, escalation, secret read, pod exec, and token creation grants.",
				Controls:    []string{"CIS Kubernetes 5.1.2", "CIS Kubernetes 5.1.3"},
			})
		}
	}

	for _, b := range e.snap.RoleBindings {
		if err := ctx.Err(); err != nil {
			return
		}
		evaluateBinding(b, false)
	}
	for _, b := range e.snap.ClusterRoleBindings {
		if err := ctx.Err(); err != nil {
			return
		}
		evaluateBinding(b, true)
	}
}

func bindingNamespace(cluster bool, ns string) string {
	if cluster {
		return ""
	}
	return ns
}

func eachPodContainer(pod *Pod, visit func(c *Container, kind string) bool) {
	for i := range pod.Containers {
		if !visit(&pod.Containers[i], "container") {
			return
		}
	}
	for i := range pod.InitContainers {
		if !visit(&pod.InitContainers[i], "init") {
			return
		}
	}
	for i := range pod.EphemeralContainers {
		if !visit(&pod.EphemeralContainers[i], "ephemeral") {
			return
		}
	}
}

func containerPrivileged(c *Container) bool {
	return c.SecurityContext != nil && boolPtrValue(c.SecurityContext.Privileged)
}

func podAnyPrivileged(ctx context.Context, pod *Pod) bool {
	privileged := false
	eachPodContainer(pod, func(c *Container, _ string) bool {
		if ctx.Err() != nil {
			return false
		}
		if containerPrivileged(c) {
			privileged = true
			return false
		}
		return true
	})
	return privileged
}

func containerRunsAsRoot(pod *Pod, c *Container) bool {
	var user *int64
	var nonRoot *bool
	if c.SecurityContext != nil {
		user = c.SecurityContext.RunAsUser
		nonRoot = c.SecurityContext.RunAsNonRoot
	}
	if user == nil {
		user = pod.RunAsUser
	}
	if nonRoot == nil {
		nonRoot = pod.RunAsNonRoot
	}
	if user != nil {
		return *user == 0
	}
	if nonRoot != nil {
		return !*nonRoot
	}
	return true
}

func dangerousCapabilities(caps []string) []string {
	dangerous := map[string]bool{
		"ALL":          true,
		"SYS_ADMIN":    true,
		"NET_ADMIN":    true,
		"SYS_PTRACE":   true,
		"SYS_MODULE":   true,
		"DAC_OVERRIDE": true,
		"SYS_RAWIO":    true,
	}
	var found []string
	for _, raw := range caps {
		norm := postureString(strings.ToUpper(postureString(strings.TrimSpace(raw))))
		norm = strings.TrimPrefix(norm, "CAP_")
		if dangerous[norm] && !containsFold(found, norm) {
			found = append(found, norm)
		}
	}
	return found
}

func dangerousHostPath(hostPath string) bool {
	hp := strings.TrimSpace(hostPath)
	if !strings.HasPrefix(hp, "/") {
		return false
	}
	clean := path.Clean(hp)
	if clean == "/" {
		return true
	}
	for _, prefix := range []string{"/etc", "/proc", "/sys", "/var/log", "/var/lib/kubelet", "/run/containerd"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	if clean == "/var/run/docker.sock" || strings.HasPrefix(clean, "/var/run/docker.sock/") {
		return true
	}
	return false
}

type volumeMountAccess struct {
	mounted  bool
	writable bool
}

func indexPodVolumeMounts(ctx context.Context, pod *Pod) map[string]volumeMountAccess {
	index := make(map[string]volumeMountAccess)
	eachPodContainer(pod, func(c *Container, _ string) bool {
		if ctx.Err() != nil {
			return false
		}
		for i := range c.VolumeMounts {
			mount := &c.VolumeMounts[i]
			name := postureString(mount.Name)
			state := index[name]
			state.mounted = true
			if !mount.ReadOnly {
				state.writable = true
			}
			index[name] = state
		}
		return true
	})
	return index
}

func hostPathWritable(index map[string]volumeMountAccess, volumeName string) bool {
	state, ok := index[postureString(volumeName)]
	if !ok || !state.mounted {
		return true
	}
	return state.writable
}

func serviceSelectsPod(svc *Service, pod *Pod) bool {
	if len(svc.Selector) == 0 {
		return false
	}
	if svc.Namespace != postureString(pod.Namespace) {
		return false
	}
	for k, v := range svc.Selector {
		podVal, exists := pod.Labels[k]
		if !exists || podVal != v {
			return false
		}
	}
	return true
}

type exposureInfo struct {
	exposed   bool
	high      bool
	service   []string
	kind      []string
	hostPorts []int
}

func (e *postureEvaluator) podExposure(ctx context.Context, pod *Pod) exposureInfo {
	info := exposureInfo{}
	hostPortSet := make(map[int]struct{})
	seenServices := make(map[string]struct{})
	seenKinds := make(map[string]struct{})
	addService := func(name string) {
		key := strings.ToLower(strings.TrimSpace(name))
		if _, exists := seenServices[key]; exists {
			return
		}
		if len(info.service) >= maxPostureEvidenceItems {
			return
		}
		seenServices[key] = struct{}{}
		info.service = append(info.service, name)
	}
	addKind := func(kind string) {
		key := strings.ToLower(kind)
		if _, exists := seenKinds[key]; exists {
			return
		}
		seenKinds[key] = struct{}{}
		info.kind = append(info.kind, kind)
	}
	eachPodContainer(pod, func(c *Container, _ string) bool {
		if ctx.Err() != nil {
			return false
		}
		for _, hp := range c.HostPorts {
			if hp > 0 {
				hostPortSet[hp] = struct{}{}
				info.exposed = true
				info.high = true
			}
		}
		return true
	})
	if len(hostPortSet) > 0 {
		ports := make([]int, 0, len(hostPortSet))
		for hp := range hostPortSet {
			ports = append(ports, hp)
		}
		sort.Ints(ports)
		if len(ports) > maxPostureEvidenceItems {
			ports = ports[:maxPostureEvidenceItems]
		}
		info.hostPorts = ports
		addKind("hostPort")
	}
	services := e.servicesByNS[postureString(pod.Namespace)]
	for i := range services {
		if ctx.Err() != nil {
			return info
		}
		svc := &services[i]
		if !serviceSelectsPod(svc, pod) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(svc.Type)) {
		case "loadbalancer":
			info.exposed = true
			info.high = true
			addService(svc.Name)
			addKind("LoadBalancer")
		case "nodeport":
			info.exposed = true
			addService(svc.Name)
			addKind("NodePort")
		}
	}
	sort.Strings(info.service)
	sort.Strings(info.kind)
	return info
}

func (e *postureEvaluator) evaluatePods(ctx context.Context) {
	for i := range e.snap.Pods {
		if err := ctx.Err(); err != nil {
			return
		}
		pod := &e.snap.Pods[i]
		podNS := postureString(pod.Namespace)
		podName := postureString(pod.Name)

		saName := postureString(strings.TrimSpace(pod.ServiceAccountName))
		if saName == "" {
			saName = "default"
		}
		sa, haveSA := e.serviceAccount[postureKey(podNS, saName)]
		automount := true
		automountSource := "default"
		if pod.AutomountServiceAccountToken != nil {
			automount = *pod.AutomountServiceAccountToken
			automountSource = "pod"
		} else if haveSA && sa.AutomountServiceAccountToken != nil {
			automount = *sa.AutomountServiceAccountToken
			automountSource = "service_account"
		}
		privilegedPod := podAnyPrivileged(ctx, pod)
		if err := ctx.Err(); err != nil {
			return
		}
		riskyRBAC := e.risky.isRisky(podNS, saName)
		exposure := e.podExposure(ctx, pod)
		if err := ctx.Err(); err != nil {
			return
		}

		if pod.HostPID || pod.HostNetwork || pod.HostIPC {
			e.addFinding(PostureFinding{
				RuleID:      "K8S-002",
				Severity:    models.SeverityHigh,
				Title:       "Pod shares host namespaces",
				Description: "The pod enables hostPID, hostNetwork, or hostIPC and can interact with host processes, networking, or IPC.",
				Namespace:   podNS,
				Resource:    podName,
				Kind:        "Pod",
				Evidence: map[string]any{
					"host_pid":     pod.HostPID,
					"host_network": pod.HostNetwork,
					"host_ipc":     pod.HostIPC,
				},
				Remediation: "Disable hostPID, hostNetwork, and hostIPC unless strictly required and isolated.",
				Controls:    []string{"CIS Kubernetes 5.2.2", "CIS Kubernetes 5.2.3", "CIS Kubernetes 5.2.4"},
			})
		}

		mountIndex := indexPodVolumeMounts(ctx, pod)
		if err := ctx.Err(); err != nil {
			return
		}
		for v := range pod.Volumes {
			if err := ctx.Err(); err != nil {
				return
			}
			vol := &pod.Volumes[v]
			hp := postureString(strings.TrimSpace(vol.HostPath))
			if hp == "" {
				continue
			}
			volName := postureString(vol.Name)
			dangerous := dangerousHostPath(hp)
			writable := hostPathWritable(mountIndex, volName)
			if !dangerous && !writable {
				continue
			}
			sev := models.SeverityHigh
			if dangerous {
				sev = models.SeverityCritical
			}
			e.addFinding(PostureFinding{
				RuleID:      "K8S-003",
				Severity:    sev,
				Title:       "HostPath volume mounted",
				Description: "The pod mounts a host filesystem path, which can expose sensitive host files or allow host modification.",
				Namespace:   podNS,
				Resource:    podName,
				Kind:        "Pod",
				Evidence: map[string]any{
					"volume":    volName,
					"host_path": hp,
					"writable":  writable,
					"dangerous": dangerous,
				},
				Remediation: "Remove hostPath volumes or restrict them to read-only, non-sensitive paths.",
				Controls:    []string{"CIS Kubernetes 5.1.4", "NIST SP 800-190 4.1"},
			})
		}

		eachPodContainer(pod, func(c *Container, kind string) bool {
			if err := ctx.Err(); err != nil {
				return false
			}
			containerName := postureString(c.Name)
			image := postureString(c.Image)
			if containerPrivileged(c) {
				e.addFinding(PostureFinding{
					RuleID:      "K8S-001",
					Severity:    models.SeverityCritical,
					Title:       "Privileged container",
					Description: "A container runs with privileged enabled and has full access to the host.",
					Namespace:   podNS,
					Resource:    podName,
					Kind:        "Pod",
					Evidence: map[string]any{
						"container":      containerName,
						"container_kind": kind,
						"image":          image,
						"privileged":     true,
					},
					Remediation: "Remove privileged mode and grant only specific capabilities required by the workload.",
					Controls:    []string{"CIS Kubernetes 5.2.1", "NIST SP 800-190 4.1"},
				})
			}

			var dangerousCaps []string
			escalationRoot := false
			if c.SecurityContext != nil {
				dangerousCaps = dangerousCapabilities(c.SecurityContext.AddCapabilities)
				if c.SecurityContext.AllowPrivilegeEscalation != nil && *c.SecurityContext.AllowPrivilegeEscalation && containerRunsAsRoot(pod, c) {
					escalationRoot = true
				}
			}
			if len(dangerousCaps) > 0 || escalationRoot {
				reasons := make([]string, 0, 2)
				if len(dangerousCaps) > 0 {
					reasons = append(reasons, "dangerous_capabilities")
				}
				if escalationRoot {
					reasons = append(reasons, "allow_privilege_escalation_root")
				}
				ev := map[string]any{
					"container":      containerName,
					"container_kind": kind,
					"reasons":        reasons,
					"runs_as_root":   containerRunsAsRoot(pod, c),
				}
				if len(dangerousCaps) > 0 {
					ev["dangerous_capabilities"] = dangerousCaps
				}
				if escalationRoot {
					ev["allow_privilege_escalation"] = true
				}
				e.addFinding(PostureFinding{
					RuleID:      "K8S-004",
					Severity:    models.SeverityHigh,
					Title:       "Dangerous container security context",
					Description: "A container adds dangerous capabilities or allows privilege escalation while running as root.",
					Namespace:   podNS,
					Resource:    podName,
					Kind:        "Pod",
					Evidence:    ev,
					Remediation: "Drop dangerous capabilities and set allowPrivilegeEscalation false with a non-root user.",
					Controls:    []string{"CIS Kubernetes 5.2.5", "CIS Kubernetes 5.2.6"},
				})
			}

			if exposure.exposed && containerRunsAsRoot(pod, c) {
				e.addFinding(PostureFinding{
					RuleID:      "K8S-010",
					Severity:    models.SeverityMedium,
					Title:       "Container runs as root on an exposed workload",
					Description: "An exposed workload runs a container as root, increasing the impact of a compromise.",
					Namespace:   podNS,
					Resource:    podName,
					Kind:        "Pod",
					Evidence: map[string]any{
						"container":      containerName,
						"container_kind": kind,
						"exposed":        true,
						"services":       exposure.service,
						"exposure_kind":  exposure.kind,
					},
					Remediation: "Set runAsNonRoot true and a non-zero runAsUser for exposed workload containers.",
					Controls:    []string{"CIS Kubernetes 5.2.6", "NIST SP 800-190 4.3"},
				})
			}
			return true
		})
		if err := ctx.Err(); err != nil {
			return
		}

		if automount {
			sev := models.SeverityMedium
			if exposure.exposed || privilegedPod || riskyRBAC {
				sev = models.SeverityHigh
			}
			e.addFinding(PostureFinding{
				RuleID:      "K8S-005",
				Severity:    sev,
				Title:       "ServiceAccount token automounted",
				Description: "The pod automatically mounts a ServiceAccount token that can be used to access the Kubernetes API.",
				Namespace:   podNS,
				Resource:    podName,
				Kind:        "Pod",
				Evidence: map[string]any{
					"service_account":  saName,
					"automount":        true,
					"automount_source": automountSource,
					"exposed":          exposure.exposed,
					"privileged":       privilegedPod,
					"risky_rbac":       riskyRBAC,
				},
				Remediation: "Set automountServiceAccountToken false on pods or ServiceAccounts that do not need API access.",
				Controls:    []string{"CIS Kubernetes 5.1.5", "CIS Kubernetes 5.1.6"},
			})
		}

		if saName == "default" {
			e.addFinding(PostureFinding{
				RuleID:      "K8S-006",
				Severity:    models.SeverityMedium,
				Title:       "Workload uses default ServiceAccount",
				Description: "The pod runs with the namespace default ServiceAccount instead of a dedicated low-privilege identity.",
				Namespace:   podNS,
				Resource:    podName,
				Kind:        "Pod",
				Evidence: map[string]any{
					"service_account": "default",
				},
				Remediation: "Create and assign a dedicated least-privilege ServiceAccount to each workload.",
				Controls:    []string{"CIS Kubernetes 5.1.6"},
			})
		}

		if exposure.exposed {
			sev := models.SeverityMedium
			if exposure.high {
				sev = models.SeverityHigh
			}
			ev := map[string]any{
				"exposed":       true,
				"services":      exposure.service,
				"exposure_kind": exposure.kind,
			}
			if len(exposure.hostPorts) > 0 {
				ev["host_ports"] = exposure.hostPorts
			}
			e.addFinding(PostureFinding{
				RuleID:      "K8S-009",
				Severity:    sev,
				Title:       "Exposed workload",
				Description: "A workload is reachable through a LoadBalancer, NodePort service, or host port.",
				Namespace:   podNS,
				Resource:    podName,
				Kind:        "Pod",
				Evidence:    ev,
				Remediation: "Limit external exposure, prefer internal services, and restrict NodePort or host port usage.",
				Controls:    []string{"CIS Kubernetes 5.3.1", "NIST SP 800-190 4.3"},
			})
		}
	}
}

func (e *postureEvaluator) evaluateDaemonSets(ctx context.Context) {
	for _, ds := range e.snap.DaemonSets {
		if err := ctx.Err(); err != nil {
			return
		}
		dsName := postureString(ds.Name)
		dsNS := postureString(ds.Namespace)
		if ds.Privileged {
			e.addFinding(PostureFinding{
				RuleID:      "K8S-001",
				Severity:    models.SeverityCritical,
				Title:       "Privileged DaemonSet container",
				Description: "A DaemonSet pod template runs a privileged container.",
				Namespace:   dsNS,
				Resource:    dsName,
				Kind:        "DaemonSet",
				Evidence: map[string]any{
					"workload_kind": "DaemonSet",
					"privileged":    true,
				},
				Remediation: "Remove privileged mode from DaemonSet containers.",
				Controls:    []string{"CIS Kubernetes 5.2.1"},
			})
		}
		if ds.HostPID || ds.HostNet {
			e.addFinding(PostureFinding{
				RuleID:      "K8S-002",
				Severity:    models.SeverityHigh,
				Title:       "DaemonSet shares host namespaces",
				Description: "A DaemonSet pod template enables hostPID or hostNetwork.",
				Namespace:   dsNS,
				Resource:    dsName,
				Kind:        "DaemonSet",
				Evidence: map[string]any{
					"workload_kind": "DaemonSet",
					"host_pid":      ds.HostPID,
					"host_network":  ds.HostNet,
				},
				Remediation: "Disable hostPID and hostNetwork on DaemonSet pod templates unless strictly required.",
				Controls:    []string{"CIS Kubernetes 5.2.2", "CIS Kubernetes 5.2.3"},
			})
		}
	}
}
