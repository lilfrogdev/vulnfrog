package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	maxK8sRequestBodyCompressed    = 4 << 20
	maxK8sRequestBodyDecompressed  = 8 << 20
	maxOCIRequestBodyCompressed    = 2 << 20
	maxOCIRequestBodyDecompressed  = 4 << 20
	maxK8sOCIJSONDepth             = 64
	maxK8sOCIJSONArrayElements     = 100000
	maxK8sOCIJSONObjectKeys        = 100000
	maxK8sJSONStringBytes          = 4 << 20
	maxK8sJSONIdentifierBytes      = 4096
	maxK8sJSONTotalIdentifierBytes = 2 << 20
	maxOCIJSONStringBytes          = 1 << 20
	maxOCIJSONTotalStringBytes     = 4 << 20
	maxK8sGraphIdentifierBytes     = 256
	maxK8sOCIResponseBytes         = 8 << 20
	k8sEvalTimeout                 = 30 * time.Second
	ociScanTimeout                 = 45 * time.Second

	maxK8sPods                 = 2000
	maxK8sTotalContainers      = 6000
	maxK8sServices             = 2000
	maxK8sServiceAccounts      = 2000
	maxK8sRBACRoles            = 2000
	maxK8sRBACBindings         = 2000
	maxK8sRBACRulesSubjects    = 20000
	maxK8sImages               = 50
	maxK8sImagePackagesVulns   = 25000
	maxK8sRuntimeEvents        = 2000
	maxK8sAuditLogBytes        = 4 << 20
	maxOCIPackages             = 10000
	maxOCIVEXBytes             = 4 << 20
	maxOCICorrelateContainers  = 1000
	maxOCIWorkspaceHosts       = 5000
	maxOCIPreloadManifestBytes = 1 << 20
	maxOCIPreloadEntries       = 1024
)

const (
	ociWorkspaceCorrelationBatchSize = 100
	ociWorkspaceCorrelationWarning   = "workspace container correlation reached scan limit; additional hosts may not have been checked"
)

type K8sEvaluateRequest struct {
	Cluster       *k8s.ClusterSnapshot  `json:"cluster,omitempty"`
	AuditLog      string                `json:"audit_log,omitempty"`
	Images        []oci.ScanReport      `json:"images,omitempty"`
	RuntimeEvents []models.RuntimeEvent `json:"runtime_events,omitempty"`
}

type K8sEvaluateResponse struct {
	ClusterName   string              `json:"cluster_name,omitempty"`
	CloudProvider string              `json:"cloud_provider,omitempty"`
	Complete      bool                `json:"complete"`
	Posture       *k8s.PostureReport  `json:"posture,omitempty"`
	Audit         *k8s.AuditReport    `json:"audit,omitempty"`
	AttackPaths   []models.AttackPath `json:"attack_paths"`
	Warnings      []string            `json:"warnings,omitempty"`
}

type OCIScanRequest struct {
	ImageRef                     string                       `json:"image_ref,omitempty"`
	Registry                     string                       `json:"registry,omitempty"`
	Repository                   string                       `json:"repository,omitempty"`
	Platform                     string                       `json:"platform,omitempty"`
	ImageDigest                  string                       `json:"image_digest,omitempty"`
	Packages                     []oci.ImagePackage           `json:"packages,omitempty"`
	VEX                          json.RawMessage              `json:"vex,omitempty"`
	UseDigestCache               bool                         `json:"use_digest_cache,omitempty"`
	ReevaluateCached             bool                         `json:"reevaluate_cached,omitempty"`
	CorrelateContainers          []oci.RunningContainerTarget `json:"correlate_containers,omitempty"`
	CorrelateWorkspaceContainers bool                         `json:"correlate_workspace_containers,omitempty"`
}

type OCIScanResponse = oci.ScanReport

var ociImageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func K8sSnapshotToGraphInput(snap k8s.ClusterSnapshot) analyzer.K8sGraphInput {
	out, _ := k8sSnapshotToGraphInputContext(context.Background(), snap)
	return out
}

func k8sClampIdentifier(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > maxK8sGraphIdentifierBytes {
		value = value[:maxK8sGraphIdentifierBytes]
	}
	return strings.Clone(value)
}

type k8sRoleRiskSummary struct {
	wildcard      bool
	secretRead    bool
	podExec       bool
	escalateVerbs []string
}

func k8sRoleRiskSummaryFor(ctx context.Context, role k8s.RBACRole) (k8sRoleRiskSummary, error) {
	var summary k8sRoleRiskSummary
	var escalate []string
	for _, rule := range role.Rules {
		if err := ctx.Err(); err != nil {
			return k8sRoleRiskSummary{}, err
		}
		verbs := k8sNormalizedStrings(rule.Verbs)
		resources := k8sNormalizedStrings(rule.Resources)
		groups := k8sNormalizedStrings(rule.APIGroups)
		if k8sContainsFold(verbs, "*") || k8sContainsFold(resources, "*") || k8sContainsFold(groups, "*") {
			summary.wildcard = true
		}
		for _, res := range resources {
			if res == "secrets" || res == "secrets/*" {
				if k8sHasAnyVerb(verbs, "get", "list", "watch") {
					summary.secretRead = true
				}
				break
			}
		}
		if k8sContainsFold(resources, "pods/exec") && k8sHasAnyVerb(verbs, "create") {
			summary.podExec = true
		}
		for _, verb := range []string{"escalate", "bind", "impersonate"} {
			if k8sContainsFold(verbs, verb) && !k8sContainsFold(escalate, verb) {
				escalate = append(escalate, verb)
			}
		}
	}
	sort.Strings(escalate)
	summary.escalateVerbs = escalate
	return summary, nil
}

func k8sSnapshotToGraphInputContext(ctx context.Context, snap k8s.ClusterSnapshot) (analyzer.K8sGraphInput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return analyzer.K8sGraphInput{}, err
	}
	out := analyzer.K8sGraphInput{
		ClusterName:   k8sClampIdentifier(snap.ClusterName),
		CloudProvider: k8sClampIdentifier(snap.CloudProvider),
	}
	saMap := make(map[string]k8s.ServiceAccount, len(snap.ServiceAccounts))
	for _, sa := range snap.ServiceAccounts {
		if err := ctx.Err(); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		key := sa.Namespace + "\x00" + sa.Name
		if _, exists := saMap[key]; !exists {
			saMap[key] = sa
		}
	}
	servicesByNS := make(map[string][]k8s.Service)
	for _, svc := range snap.Services {
		if err := ctx.Err(); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		servicesByNS[svc.Namespace] = append(servicesByNS[svc.Namespace], svc)
	}

	out.Pods = make([]analyzer.K8sGraphPod, 0, len(snap.Pods))
	for _, pod := range snap.Pods {
		if err := ctx.Err(); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		saName := strings.TrimSpace(pod.ServiceAccountName)
		if saName == "" {
			saName = "default"
		}
		automount := true
		if pod.AutomountServiceAccountToken != nil {
			automount = *pod.AutomountServiceAccountToken
		} else if sa, ok := saMap[pod.Namespace+"\x00"+saName]; ok && sa.AutomountServiceAccountToken != nil {
			automount = *sa.AutomountServiceAccountToken
		}
		containers := make([]analyzer.K8sGraphContainer, 0, len(pod.Containers)+len(pod.InitContainers)+len(pod.EphemeralContainers))
		addContainers := func(list []k8s.Container, kind string) {
			for _, c := range list {
				privileged := c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
				containers = append(containers, analyzer.K8sGraphContainer{
					Name:        k8sClampIdentifier(c.Name),
					Kind:        k8sClampIdentifier(kind),
					Image:       k8sClampIdentifier(c.Image),
					ImageDigest: k8sClampIdentifier(c.ImageDigest),
					Privileged:  privileged,
					HostPorts:   append([]int(nil), c.HostPorts...),
				})
			}
		}
		addContainers(pod.Containers, "container")
		addContainers(pod.InitContainers, "init")
		addContainers(pod.EphemeralContainers, "ephemeral")

		privileged := false
		for _, c := range containers {
			if c.Privileged {
				privileged = true
				break
			}
		}
		hostPorts := make([]int, 0)
		hostPortSet := make(map[int]struct{})
		for _, c := range containers {
			for _, hp := range c.HostPorts {
				if hp > 0 {
					if _, dup := hostPortSet[hp]; !dup {
						hostPortSet[hp] = struct{}{}
						hostPorts = append(hostPorts, hp)
					}
				}
			}
		}
		sort.Ints(hostPorts)

		hostPaths := make([]string, 0)
		for _, vol := range pod.Volumes {
			hp := strings.TrimSpace(vol.HostPath)
			if k8sSensitiveHostPath(hp) {
				hostPaths = append(hostPaths, k8sClampIdentifier(hp))
			}
		}

		exposed := len(hostPorts) > 0
		kinds := make([]string, 0)
		if len(hostPorts) > 0 {
			kinds = append(kinds, "hostPort")
		}
		for si, svc := range servicesByNS[pod.Namespace] {
			if si&0xff == 0 {
				if err := ctx.Err(); err != nil {
					return analyzer.K8sGraphInput{}, err
				}
			}
			if !k8sServiceSelectsPod(svc, pod) {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(svc.Type)) {
			case "loadbalancer":
				exposed = true
				if !k8sContainsFold(kinds, "LoadBalancer") {
					kinds = append(kinds, "LoadBalancer")
				}
			case "nodeport":
				exposed = true
				if !k8sContainsFold(kinds, "NodePort") {
					kinds = append(kinds, "NodePort")
				}
			}
		}
		sort.Strings(kinds)
		exposureKind := strings.Join(kinds, ",")

		out.Pods = append(out.Pods, analyzer.K8sGraphPod{
			Name:           k8sClampIdentifier(pod.Name),
			Namespace:      k8sClampIdentifier(pod.Namespace),
			ServiceAccount: k8sClampIdentifier(saName),
			AutomountToken: automount,
			Privileged:     privileged,
			HostPID:        pod.HostPID,
			HostNetwork:    pod.HostNetwork,
			HostIPC:        pod.HostIPC,
			HostPaths:      hostPaths,
			Exposed:        exposed,
			ExposedPorts:   hostPorts,
			ExposureKind:   k8sClampIdentifier(exposureKind),
			Containers:     containers,
		})
	}

	roleMap := make(map[string]k8s.RBACRole, len(snap.Roles))
	roleRisks := make(map[string]k8sRoleRiskSummary, len(snap.Roles))
	for _, role := range snap.Roles {
		if err := ctx.Err(); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		key := role.Namespace + "\x00" + role.Name
		roleMap[key] = role
		summary, err := k8sRoleRiskSummaryFor(ctx, role)
		if err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		roleRisks[key] = summary
	}
	clusterRoleMap := make(map[string]k8s.RBACRole, len(snap.ClusterRoles))
	clusterRoleRisks := make(map[string]k8sRoleRiskSummary, len(snap.ClusterRoles))
	for _, role := range snap.ClusterRoles {
		if err := ctx.Err(); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		clusterRoleMap[role.Name] = role
		summary, err := k8sRoleRiskSummaryFor(ctx, role)
		if err != nil {
			return analyzer.K8sGraphInput{}, err
		}
		clusterRoleRisks[role.Name] = summary
	}
	out.RBACGrants = nil
	appendBinding := func(b k8s.RBACBinding, cluster bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		scope := "namespace:" + b.Namespace
		if cluster {
			scope = "cluster"
		}
		roleKind := strings.TrimSpace(b.RoleKind)
		lookup := strings.ToLower(roleKind)
		var risk k8sRoleRiskSummary
		switch lookup {
		case "role":
			if !cluster {
				risk = roleRisks[b.Namespace+"\x00"+b.RoleName]
			}
		case "clusterrole":
			risk = clusterRoleRisks[b.RoleName]
		case "":
			if !cluster {
				if _, ok := roleMap[b.Namespace+"\x00"+b.RoleName]; ok {
					roleKind = "Role"
					risk = roleRisks[b.Namespace+"\x00"+b.RoleName]
					break
				}
			}
			if _, ok := clusterRoleMap[b.RoleName]; ok {
				roleKind = "ClusterRole"
				risk = clusterRoleRisks[b.RoleName]
			}
		}
		if roleKind == "" {
			if cluster {
				roleKind = "ClusterRole"
			} else {
				roleKind = "Role"
			}
		}
		clusterAdmin := strings.EqualFold(strings.TrimSpace(b.RoleName), "cluster-admin")
		for _, subj := range b.Subjects {
			if err := ctx.Err(); err != nil {
				return err
			}
			kind := strings.TrimSpace(subj.Kind)
			name := strings.TrimSpace(subj.Name)
			if kind == "" || name == "" {
				continue
			}
			subjNS := strings.TrimSpace(subj.Namespace)
			if !cluster && strings.EqualFold(kind, "ServiceAccount") && subjNS == "" {
				subjNS = b.Namespace
			}
			out.RBACGrants = append(out.RBACGrants, analyzer.K8sGraphRBACGrant{
				BindingName:   k8sClampIdentifier(b.Name),
				Scope:         k8sClampIdentifier(scope),
				RoleKind:      k8sClampIdentifier(roleKind),
				RoleName:      k8sClampIdentifier(b.RoleName),
				SubjectKind:   k8sClampIdentifier(kind),
				SubjectName:   k8sClampIdentifier(name),
				SubjectNS:     k8sClampIdentifier(subjNS),
				ClusterAdmin:  clusterAdmin,
				Wildcard:      risk.wildcard,
				SecretRead:    risk.secretRead,
				PodExec:       risk.podExec,
				EscalateVerbs: append([]string(nil), risk.escalateVerbs...),
			})
		}
		return nil
	}
	for _, b := range snap.RoleBindings {
		if err := appendBinding(b, false); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
	}
	for _, b := range snap.ClusterRoleBindings {
		if err := appendBinding(b, true); err != nil {
			return analyzer.K8sGraphInput{}, err
		}
	}
	return out, nil
}

func OCIScanReportToGraphInput(rep oci.ScanReport) analyzer.OCIGraphInput {
	out := analyzer.OCIGraphInput{
		Reference: k8sClampIdentifier(rep.Image.Reference),
		Digest:    k8sClampIdentifier(rep.Image.Digest),
	}
	if len(rep.Vulnerabilities) == 0 {
		return out
	}
	out.Vulnerabilities = make([]analyzer.OCIGraphVuln, 0, len(rep.Vulnerabilities))
	for _, vuln := range rep.Vulnerabilities {
		var cveIDs []string
		if len(vuln.CVEIDs) > 0 {
			cveIDs = make([]string, 0, len(vuln.CVEIDs))
			for _, cveID := range vuln.CVEIDs {
				cveIDs = append(cveIDs, k8sClampIdentifier(cveID))
			}
		}
		out.Vulnerabilities = append(out.Vulnerabilities, analyzer.OCIGraphVuln{
			VulnID:      k8sClampIdentifier(vuln.VulnID),
			CVEIDs:      cveIDs,
			Severity:    vuln.Severity,
			Package:     k8sClampIdentifier(vuln.Package),
			Version:     k8sClampIdentifier(vuln.Version),
			Ecosystem:   k8sClampIdentifier(vuln.Ecosystem),
			Fixed:       k8sClampIdentifier(vuln.FixedVersion),
			KEV:         vuln.KEV,
			EPSSScore:   vuln.EPSSScore,
			LayerIndex:  vuln.LayerIndex,
			LayerDigest: k8sClampIdentifier(vuln.LayerDigest),
		})
	}
	return out
}

func k8sNormalizedStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		s := strings.ToLower(strings.TrimSpace(value))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func k8sContainsFold(values []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, value := range values {
		if strings.ToLower(strings.TrimSpace(value)) == target {
			return true
		}
	}
	return false
}

func k8sHasAnyVerb(verbs []string, targets ...string) bool {
	for _, target := range targets {
		if k8sContainsFold(verbs, target) {
			return true
		}
	}
	return false
}

func k8sSensitiveHostPath(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return false
	}
	clean := path.Clean(raw)
	if clean == "/" {
		return true
	}
	for _, prefix := range []string{"/etc", "/proc", "/sys", "/var/run/docker.sock", "/run/containerd", "/var/lib/kubelet", "/var/log"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func k8sServiceSelectsPod(svc k8s.Service, pod k8s.Pod) bool {
	if len(svc.Selector) == 0 || svc.Namespace != pod.Namespace {
		return false
	}
	for key, want := range svc.Selector {
		got, exists := pod.Labels[key]
		if !exists || got != want {
			return false
		}
	}
	return true
}

type k8sOCIJSONFrame struct {
	isObject  bool
	expectKey bool
	key       string
}

func validateK8sOCIJSONBounds(raw []byte, maxDepth, maxStringBytes, maxIdentifierBytes, maxTotalIdentifierBytes int, allowRootAuditLog bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth := 0
	started := false
	done := false
	arrayElements := 0
	objectKeys := 0
	totalIdentifierBytes := 0
	stack := make([]k8sOCIJSONFrame, 0, 16)
	bumpArray := func() error {
		arrayElements++
		if arrayElements > maxK8sOCIJSONArrayElements {
			return fmt.Errorf("JSON array elements exceed %d", maxK8sOCIJSONArrayElements)
		}
		return nil
	}
	addIdentifierBytes := func(n int) error {
		totalIdentifierBytes += n
		if maxTotalIdentifierBytes > 0 && totalIdentifierBytes > maxTotalIdentifierBytes {
			return fmt.Errorf("JSON string total exceeds %d bytes", maxTotalIdentifierBytes)
		}
		return nil
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !started {
				return errors.New("empty JSON document")
			}
			if !done || depth != 0 || len(stack) != 0 {
				return errors.New("incomplete JSON document")
			}
			return nil
		}
		if err != nil {
			return errors.New("malformed JSON")
		}
		if done {
			return errors.New("trailing tokens after JSON value")
		}
		started = true
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				if len(stack) > 0 {
					parent := &stack[len(stack)-1]
					if !parent.isObject {
						if err := bumpArray(); err != nil {
							return err
						}
					}
				}
				depth++
				if depth > maxDepth {
					return fmt.Errorf("JSON nesting exceeds %d", maxDepth)
				}
				stack = append(stack, k8sOCIJSONFrame{isObject: v == '{', expectKey: v == '{'})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("malformed JSON")
				}
				stack = stack[:len(stack)-1]
				depth--
				if depth < 0 {
					return errors.New("malformed JSON")
				}
				if depth == 0 {
					done = true
				} else if len(stack) > 0 && stack[len(stack)-1].isObject {
					stack[len(stack)-1].expectKey = true
				}
			}
		case string:
			if len(stack) == 0 {
				if len(v) > maxIdentifierBytes {
					return fmt.Errorf("JSON string exceeds %d bytes", maxIdentifierBytes)
				}
				if err := addIdentifierBytes(len(v)); err != nil {
					return err
				}
				done = true
				continue
			}
			top := &stack[len(stack)-1]
			if top.isObject && top.expectKey {
				if len(v) > maxIdentifierBytes {
					return fmt.Errorf("JSON string exceeds %d bytes", maxIdentifierBytes)
				}
				if err := addIdentifierBytes(len(v)); err != nil {
					return err
				}
				objectKeys++
				if objectKeys > maxK8sOCIJSONObjectKeys {
					return fmt.Errorf("JSON object keys exceed %d", maxK8sOCIJSONObjectKeys)
				}
				top.key = v
				top.expectKey = false
				continue
			}
			allowLong := allowRootAuditLog && top.isObject && len(stack) == 1 && top.key == "audit_log"
			limit := maxIdentifierBytes
			if allowLong {
				limit = maxStringBytes
			}
			if len(v) > limit {
				return fmt.Errorf("JSON string exceeds %d bytes", limit)
			}
			if !allowLong {
				if err := addIdentifierBytes(len(v)); err != nil {
					return err
				}
			}
			if top.isObject {
				top.expectKey = true
			} else if err := bumpArray(); err != nil {
				return err
			}
		default:
			if len(stack) == 0 {
				done = true
				continue
			}
			top := &stack[len(stack)-1]
			if top.isObject {
				top.expectKey = true
			} else if err := bumpArray(); err != nil {
				return err
			}
		}
	}
}

func decodeStrictJSONBytes(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeK8sOCIReadCtxError(w http.ResponseWriter, ctx context.Context, deadlineMessage string) bool {
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, deadlineMessage)
		} else {
			writeError(w, http.StatusRequestTimeout, "request canceled")
		}
		return true
	}
	return false
}

type k8sOCIJSONStream struct {
	buf *boundedResponseBuffer
}

func (s *k8sOCIJSONStream) write(p []byte) error {
	_, err := s.buf.Write(p)
	return err
}

type k8sOCIJSONObject struct {
	stream *k8sOCIJSONStream
	first  bool
}

func (s *k8sOCIJSONStream) beginObject() (*k8sOCIJSONObject, error) {
	if err := s.write([]byte("{")); err != nil {
		return nil, err
	}
	return &k8sOCIJSONObject{stream: s, first: true}, nil
}

func (o *k8sOCIJSONObject) field(name string) error {
	if !o.first {
		if err := o.stream.write([]byte(",")); err != nil {
			return err
		}
	}
	o.first = false
	return o.stream.write([]byte(`"` + name + `":`))
}

func (o *k8sOCIJSONObject) raw(name string, raw []byte) error {
	if err := o.field(name); err != nil {
		return err
	}
	return o.stream.write(raw)
}

func (o *k8sOCIJSONObject) stringField(name, value string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return o.raw(name, raw)
}

func (o *k8sOCIJSONObject) boolField(name string, value bool) error {
	if value {
		return o.raw(name, []byte("true"))
	}
	return o.raw(name, []byte("false"))
}

func (o *k8sOCIJSONObject) intField(name string, value int) error {
	return o.raw(name, strconv.AppendInt(nil, int64(value), 10))
}

func (o *k8sOCIJSONObject) marshalField(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return o.raw(name, raw)
}

func (o *k8sOCIJSONObject) objectField(name string) (*k8sOCIJSONObject, error) {
	if err := o.field(name); err != nil {
		return nil, err
	}
	return o.stream.beginObject()
}

func (o *k8sOCIJSONObject) end() error {
	return o.stream.write([]byte("}"))
}

func (o *k8sOCIJSONObject) arrayField(name string, count int, marshal func(int) ([]byte, error)) error {
	if err := o.field(name); err != nil {
		return err
	}
	if err := o.stream.write([]byte("[")); err != nil {
		return err
	}
	for i := 0; i < count; i++ {
		if i > 0 {
			if err := o.stream.write([]byte(",")); err != nil {
				return err
			}
		}
		raw, err := marshal(i)
		if err != nil {
			return err
		}
		if err := o.stream.write(raw); err != nil {
			return err
		}
	}
	return o.stream.write([]byte("]"))
}

func (o *k8sOCIJSONObject) nullableArrayField(name string, isNil bool, count int, marshal func(int) ([]byte, error)) error {
	if isNil {
		return o.raw(name, []byte("null"))
	}
	return o.arrayField(name, count, marshal)
}

func (o *k8sOCIJSONObject) stringArrayField(name string, values []string) error {
	return o.arrayField(name, len(values), func(i int) ([]byte, error) {
		return json.Marshal(values[i])
	})
}

func k8sOCIElementMarshaler[T any](items []T) func(int) ([]byte, error) {
	return func(i int) ([]byte, error) {
		return json.Marshal(items[i])
	}
}

func writeK8sPostureField(parent *k8sOCIJSONObject, report *k8s.PostureReport) error {
	obj, err := parent.objectField("posture")
	if err != nil {
		return err
	}
	if err := obj.stringField("cluster_name", report.ClusterName); err != nil {
		return err
	}
	if report.CloudProvider != "" {
		if err := obj.stringField("cloud_provider", report.CloudProvider); err != nil {
			return err
		}
	}
	if report.Region != "" {
		if err := obj.stringField("region", report.Region); err != nil {
			return err
		}
	}
	if err := obj.marshalField("evaluated_at", report.EvaluatedAt); err != nil {
		return err
	}
	if err := obj.boolField("complete", report.Complete); err != nil {
		return err
	}
	if report.Truncated {
		if err := obj.boolField("truncated", true); err != nil {
			return err
		}
	}
	if err := obj.marshalField("summary", report.Summary); err != nil {
		return err
	}
	if err := obj.nullableArrayField("findings", report.Findings == nil, len(report.Findings), k8sOCIElementMarshaler(report.Findings)); err != nil {
		return err
	}
	if len(report.Warnings) > 0 {
		if err := obj.stringArrayField("warnings", report.Warnings); err != nil {
			return err
		}
	}
	return obj.end()
}

func writeK8sAuditField(parent *k8sOCIJSONObject, report *k8s.AuditReport) error {
	obj, err := parent.objectField("audit")
	if err != nil {
		return err
	}
	if err := obj.intField("lines_scanned", report.LinesScanned); err != nil {
		return err
	}
	if report.MalformedLines != 0 {
		if err := obj.intField("malformed_lines", report.MalformedLines); err != nil {
			return err
		}
	}
	if report.Truncated {
		if err := obj.boolField("truncated", true); err != nil {
			return err
		}
	}
	if err := obj.nullableArrayField("findings", report.Findings == nil, len(report.Findings), k8sOCIElementMarshaler(report.Findings)); err != nil {
		return err
	}
	if len(report.Warnings) > 0 {
		if err := obj.stringArrayField("warnings", report.Warnings); err != nil {
			return err
		}
	}
	return obj.end()
}

// encodeK8sEvaluateResponse streams bounded JSON without materializing the whole response first.
func encodeK8sEvaluateResponse(resp *K8sEvaluateResponse, limit int) (*boundedResponseBuffer, error) {
	if resp == nil {
		return nil, errors.New("nil k8s evaluate response")
	}
	buf := &boundedResponseBuffer{limit: limit}
	obj, err := (&k8sOCIJSONStream{buf: buf}).beginObject()
	if err != nil {
		return nil, err
	}
	if resp.ClusterName != "" {
		if err := obj.stringField("cluster_name", resp.ClusterName); err != nil {
			return nil, err
		}
	}
	if resp.CloudProvider != "" {
		if err := obj.stringField("cloud_provider", resp.CloudProvider); err != nil {
			return nil, err
		}
	}
	if err := obj.boolField("complete", resp.Complete); err != nil {
		return nil, err
	}
	if resp.Posture != nil {
		if err := writeK8sPostureField(obj, resp.Posture); err != nil {
			return nil, err
		}
	}
	if resp.Audit != nil {
		if err := writeK8sAuditField(obj, resp.Audit); err != nil {
			return nil, err
		}
	}
	if err := obj.nullableArrayField("attack_paths", resp.AttackPaths == nil, len(resp.AttackPaths), k8sOCIElementMarshaler(resp.AttackPaths)); err != nil {
		return nil, err
	}
	if len(resp.Warnings) > 0 {
		if err := obj.stringArrayField("warnings", resp.Warnings); err != nil {
			return nil, err
		}
	}
	if err := obj.end(); err != nil {
		return nil, err
	}
	return buf, nil
}

// encodeOCIScanResponse streams bounded JSON without materializing the whole response first.
func encodeOCIScanResponse(resp *OCIScanResponse, limit int) (*boundedResponseBuffer, error) {
	if resp == nil {
		return nil, errors.New("nil oci scan response")
	}
	buf := &boundedResponseBuffer{limit: limit}
	obj, err := (&k8sOCIJSONStream{buf: buf}).beginObject()
	if err != nil {
		return nil, err
	}
	if err := obj.marshalField("image", resp.Image); err != nil {
		return nil, err
	}
	if err := obj.marshalField("scanned_at", resp.ScannedAt); err != nil {
		return nil, err
	}
	if err := obj.boolField("complete", resp.Complete); err != nil {
		return nil, err
	}
	if resp.Partial {
		if err := obj.boolField("partial", true); err != nil {
			return nil, err
		}
	}
	if err := obj.marshalField("summary", resp.Summary); err != nil {
		return nil, err
	}
	if err := obj.nullableArrayField("packages", resp.Packages == nil, len(resp.Packages), k8sOCIElementMarshaler(resp.Packages)); err != nil {
		return nil, err
	}
	if len(resp.RemovedPackages) > 0 {
		if err := obj.arrayField("removed_packages", len(resp.RemovedPackages), k8sOCIElementMarshaler(resp.RemovedPackages)); err != nil {
			return nil, err
		}
	}
	if err := obj.nullableArrayField("vulnerabilities", resp.Vulnerabilities == nil, len(resp.Vulnerabilities), k8sOCIElementMarshaler(resp.Vulnerabilities)); err != nil {
		return nil, err
	}
	if len(resp.VEXSuppressed) > 0 {
		if err := obj.arrayField("vex_suppressed", len(resp.VEXSuppressed), k8sOCIElementMarshaler(resp.VEXSuppressed)); err != nil {
			return nil, err
		}
	}
	if len(resp.Warnings) > 0 {
		if err := obj.stringArrayField("warnings", resp.Warnings); err != nil {
			return nil, err
		}
	}
	if resp.FindingOrigin != "" {
		if err := obj.stringField("finding_origin", resp.FindingOrigin); err != nil {
			return nil, err
		}
	}
	if err := obj.boolField("digest_verified", resp.DigestVerified); err != nil {
		return nil, err
	}
	if resp.CorrelationStatus != "" {
		if err := obj.stringField("correlation_status", resp.CorrelationStatus); err != nil {
			return nil, err
		}
	}
	if resp.CorrelationReason != "" {
		if err := obj.stringField("correlation_reason", resp.CorrelationReason); err != nil {
			return nil, err
		}
	}
	if len(resp.CorrelatedContainers) > 0 {
		if err := obj.arrayField("correlated_containers", len(resp.CorrelatedContainers), k8sOCIElementMarshaler(resp.CorrelatedContainers)); err != nil {
			return nil, err
		}
	}
	if resp.CacheHit {
		if err := obj.boolField("cache_hit", true); err != nil {
			return nil, err
		}
	}
	if resp.AdvisoryReevaluated {
		if err := obj.boolField("advisory_reevaluated", true); err != nil {
			return nil, err
		}
	}
	if len(resp.Limitations) > 0 {
		if err := obj.stringArrayField("limitations", resp.Limitations); err != nil {
			return nil, err
		}
	}
	if err := obj.end(); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeK8sOCIResultError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errScanResponseTooLarge):
		writeError(w, http.StatusInternalServerError, "response exceeds size limit")
	case errors.Is(err, store.ErrK8sOCITooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "scan results exceed persistence size limit")
	default:
		writeError(w, http.StatusInternalServerError, "unable to save scan results")
	}
}

func writeBoundedK8sOCIResponse(w http.ResponseWriter, buf *boundedResponseBuffer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.buf.Bytes())
}

func sanitizeK8sOCIAuditValue(raw string, maxBytes int) string {
	cleaned := secret.ScrubSecrets(singleLine(raw))
	cleaned = strings.TrimSpace(cleaned)
	return truncateRuntimePodField(cleaned, maxBytes)
}

func appendUniqueString(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func validateK8sEvaluateRequest(req *K8sEvaluateRequest) error {
	if req.Cluster == nil && strings.TrimSpace(req.AuditLog) == "" {
		return errors.New("cluster or audit_log is required")
	}
	if len(req.AuditLog) > maxK8sAuditLogBytes {
		return errors.New("audit_log exceeds size limit")
	}
	if len(req.Images) > maxK8sImages {
		return errors.New("too many embedded images")
	}
	imageItems := 0
	for i := range req.Images {
		img := &req.Images[i]
		imageItems += len(img.Packages) + len(img.RemovedPackages) + len(img.Vulnerabilities)
		if imageItems > maxK8sImagePackagesVulns {
			return errors.New("embedded image packages and vulnerabilities exceed limit")
		}
	}
	if len(req.RuntimeEvents) > maxK8sRuntimeEvents {
		return errors.New("too many runtime events")
	}
	if req.Cluster == nil {
		return nil
	}
	snap := req.Cluster
	if len(snap.Pods) > maxK8sPods {
		return errors.New("too many pods")
	}
	containers := 0
	for i := range snap.Pods {
		pod := &snap.Pods[i]
		containers += len(pod.Containers) + len(pod.InitContainers) + len(pod.EphemeralContainers)
		if containers > maxK8sTotalContainers {
			return errors.New("too many containers")
		}
	}
	if len(snap.Services) > maxK8sServices {
		return errors.New("too many services")
	}
	if len(snap.ServiceAccounts) > maxK8sServiceAccounts {
		return errors.New("too many service accounts")
	}
	if len(snap.Roles)+len(snap.ClusterRoles) > maxK8sRBACRoles {
		return errors.New("too many RBAC roles")
	}
	if len(snap.RoleBindings)+len(snap.ClusterRoleBindings) > maxK8sRBACBindings {
		return errors.New("too many RBAC bindings")
	}
	rbacItems := 0
	for i := range snap.Roles {
		rbacItems += len(snap.Roles[i].Rules)
	}
	for i := range snap.ClusterRoles {
		rbacItems += len(snap.ClusterRoles[i].Rules)
	}
	for i := range snap.RoleBindings {
		rbacItems += len(snap.RoleBindings[i].Subjects)
	}
	for i := range snap.ClusterRoleBindings {
		rbacItems += len(snap.ClusterRoleBindings[i].Subjects)
	}
	if rbacItems > maxK8sRBACRulesSubjects {
		return errors.New("RBAC rules and subjects exceed limit")
	}
	return nil
}

func validateOCIScanRequest(req *OCIScanRequest) error {
	if strings.TrimSpace(req.ImageRef) == "" && len(req.Packages) == 0 && !req.UseDigestCache && !req.ReevaluateCached {
		return errors.New("image_ref or packages is required")
	}
	if len(req.Packages) > maxOCIPackages {
		return errors.New("too many packages")
	}
	if len(req.VEX) > maxOCIVEXBytes {
		return errors.New("vex exceeds size limit")
	}
	if len(req.CorrelateContainers) > maxOCICorrelateContainers {
		return errors.New("too many correlate_containers")
	}
	req.ImageDigest = strings.ToLower(strings.TrimSpace(req.ImageDigest))
	if req.ImageDigest != "" && !ociImageDigestPattern.MatchString(req.ImageDigest) {
		return errors.New("invalid image_digest")
	}
	return nil
}

func (s *Server) handleK8sEvaluate(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), k8sEvalTimeout)
	defer cancel()
	if deadline, ok := ctx.Deadline(); ok {
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
	}
	r = r.WithContext(ctx)
	if p == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	workspaceID := strings.TrimSpace(p.WorkspaceID)
	if workspaceID == "" {
		writeError(w, http.StatusForbidden, "workspace scope required")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.k8sEvalSem != nil {
		select {
		case s.k8sEvalSem <- struct{}{}:
			defer func() { <-s.k8sEvalSem }()
		default:
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, "too many concurrent Kubernetes evaluations")
			return
		}
	}
	if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
		return
	}
	var raw json.RawMessage
	if err := readMaybeGzipJSON(w, r, &raw, maxK8sRequestBodyCompressed, maxK8sRequestBodyDecompressed); err != nil {
		if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
			return
		}
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
		return
	}
	if err := validateK8sOCIJSONBounds(raw, maxK8sOCIJSONDepth, maxK8sJSONStringBytes, maxK8sJSONIdentifierBytes, maxK8sJSONTotalIdentifierBytes, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req K8sEvaluateRequest
	if err := decodeStrictJSONBytes(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateK8sEvaluateRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var (
		posture       *k8s.PostureReport
		audit         *k8s.AuditReport
		warnings      []string
		complete      = true
		clusterName   string
		cloudProvider string
	)
	if req.Cluster != nil {
		*req.Cluster = k8s.NormalizeClusterSnapshot(*req.Cluster)
		opts := k8s.DefaultPostureOptions()
		opts.Now = s.currentTime
		report, err := k8s.EvaluatePostureContext(ctx, *req.Cluster, opts)
		if err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to evaluate Kubernetes posture")
			return
		}
		posture = &report
		clusterName = req.Cluster.ClusterName
		cloudProvider = req.Cluster.CloudProvider
		if !report.Complete {
			complete = false
		}
		for _, warning := range report.Warnings {
			warnings = appendUniqueString(warnings, warning)
		}
	}
	if strings.TrimSpace(req.AuditLog) != "" {
		auditOpts := k8s.DefaultAuditParseOptions()
		report, err := k8s.ParseAuditLogContext(ctx, strings.NewReader(req.AuditLog), auditOpts)
		if err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to parse Kubernetes audit log")
			return
		}
		if report.Truncated || report.MalformedLines > 0 {
			complete = false
		}
		if report.MalformedLines > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%d malformed audit log line(s) skipped", report.MalformedLines))
		}
		audit = &report
		for _, warning := range report.Warnings {
			warnings = appendUniqueString(warnings, warning)
		}
	}
	if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
		return
	}

	graphImages := make([]analyzer.OCIGraphInput, 0, len(req.Images))
	for i := range req.Images {
		if err := ctx.Err(); err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
				return
			}
			return
		}
		graphImages = append(graphImages, OCIScanReportToGraphInput(req.Images[i]))
	}
	var graphCluster *analyzer.K8sGraphInput
	if req.Cluster != nil {
		input, err := k8sSnapshotToGraphInputContext(ctx, *req.Cluster)
		if err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded") {
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to prepare Kubernetes graph input")
			return
		}
		graphCluster = &input
	}
	paths, graphTruncated := analyzer.BuildK8sOCIAttackPathsWithStatus(clusterName, graphCluster, graphImages, req.RuntimeEvents, analyzer.GraphOptions{
		Context: ctx,
		IsKEV:   s.isKEV,
		Now:     s.currentTime(),
	})
	if err := ctx.Err(); err != nil {
		writeK8sOCIReadCtxError(w, ctx, "evaluation deadline exceeded")
		return
	}
	if graphTruncated {
		complete = false
		warnings = appendUniqueString(warnings, "attack graph correlation reached safety bounds; results may be incomplete")
	}

	resp := K8sEvaluateResponse{
		ClusterName:   clusterName,
		CloudProvider: cloudProvider,
		Complete:      complete,
		Posture:       posture,
		Audit:         audit,
		AttackPaths:   nonNil(paths),
		Warnings:      warnings,
	}
	postureFindings := 0
	if posture != nil {
		postureFindings = len(posture.Findings)
	}
	auditFindings := 0
	if audit != nil {
		auditFindings = len(audit.Findings)
	}
	buf, err := encodeK8sEvaluateResponse(&resp, maxK8sOCIResponseBytes)
	if err != nil {
		writeK8sOCIResultError(w, err)
		return
	}
	if posture != nil {
		rec := store.K8sPostureSnapshot{
			WorkspaceID: workspaceID, ClusterName: clusterName, CloudProvider: cloudProvider,
			Complete: complete, EvaluatedAt: posture.EvaluatedAt, PostureScore: k8s.PostureScore(posture),
			PostureFindingsCount: postureFindings, AuditFindingsCount: auditFindings, AttackPathsCount: len(paths),
		}
		if err := service.PersistK8sEvaluation(ctx, s.store, rec, buf.buf.Bytes()); err != nil {
			writeK8sOCIResultError(w, err)
			return
		}
	}
	resourceID := sanitizeK8sOCIAuditValue(clusterName, 128)
	if resourceID == "" {
		resourceID = "cluster"
	}
	outcome := "success"
	if !complete {
		outcome = "incomplete"
	}
	summaryMsg := fmt.Sprintf("cluster=%s posture_findings=%d audit_findings=%d attack_paths=%d complete=%t",
		resourceID, postureFindings, auditFindings, len(paths), complete)
	s.recordAudit(ctx, workspaceID, p, "k8s.evaluate", "k8s_cluster", resourceID, outcome, summaryMsg)
	writeBoundedK8sOCIResponse(w, buf)
}

func splitEnvCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseOCIAllowedRepositories(raw string) map[string][]string {
	out := map[string][]string{}
	for _, item := range splitEnvCSV(raw) {
		workspaceID, entry, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		workspaceID = strings.TrimSpace(workspaceID)
		entry = strings.TrimSpace(entry)
		if workspaceID == "" || entry == "" {
			continue
		}
		out[workspaceID] = append(out[workspaceID], entry)
	}
	return out
}

func envIntClamped(name string, minValue, maxValue int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	if n < minValue {
		n = minValue
	}
	if n > maxValue {
		n = maxValue
	}
	return n
}

func envDurationClamped(name string, minValue, maxValue time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0
	}
	if d < minValue {
		d = minValue
	}
	if d > maxValue {
		d = maxValue
	}
	return d
}

func ociPreloadPathSafe(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return false
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

type ociPreloadManifestEntry struct {
	WorkspaceID string `json:"workspace_id"`
	Registry    string `json:"registry"`
	Repository  string `json:"repository"`
	Path        string `json:"path"`
	Platform    string `json:"platform"`
}

func applyOCIPreloadManifest(ctx context.Context, hub *oci.HubScanner, manifestPath string) {
	if hub == nil {
		return
	}
	trimmed := strings.TrimSpace(manifestPath)
	if !ociPreloadPathSafe(trimmed) {
		log.Printf("api: ignoring oci preload manifest with invalid path")
		return
	}
	file, err := os.Open(trimmed)
	if err != nil {
		log.Printf("api: open oci preload manifest: %v", err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxOCIPreloadManifestBytes {
		log.Printf("api: oci preload manifest must be a regular file up to %d bytes", maxOCIPreloadManifestBytes)
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxOCIPreloadManifestBytes+1))
	if err != nil || len(data) > maxOCIPreloadManifestBytes {
		log.Printf("api: unable to read oci preload manifest")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var entries []ociPreloadManifestEntry
	if err := dec.Decode(&entries); err != nil {
		log.Printf("api: parse oci preload manifest: %v", err)
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		log.Printf("api: oci preload manifest has trailing data")
		return
	}
	if len(entries) > maxOCIPreloadEntries {
		entries = entries[:maxOCIPreloadEntries]
	}
	baseDir := filepath.Dir(trimmed)
	for _, entry := range entries {
		sourcePath := strings.TrimSpace(entry.Path)
		if !ociPreloadPathSafe(sourcePath) {
			log.Printf("api: rejecting oci preload entry with invalid path")
			continue
		}
		if !filepath.IsAbs(sourcePath) {
			sourcePath = filepath.Join(baseDir, sourcePath)
		}
		if _, err := hub.PreloadLocalOCI(ctx, entry.WorkspaceID, entry.Registry, entry.Repository, sourcePath, entry.Platform, oci.DefaultExtractLimits()); err != nil {
			log.Printf("api: oci preload entry rejected: %v", err)
		}
	}
}

func initOCIHubScannerFromEnv(airgapMode bool, tlsMin uint16, now func() time.Time) *oci.HubScanner {
	enabled, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("VULNFROG_OCI_DIGEST_SCAN_ENABLED")))
	if err != nil || !enabled {
		return nil
	}
	allowedRegistries := splitEnvCSV(os.Getenv("VULNFROG_OCI_ALLOWED_REGISTRIES"))
	allowedRepositories := parseOCIAllowedRepositories(os.Getenv("VULNFROG_OCI_ALLOWED_REPOSITORIES"))
	cfg := oci.HubScannerConfig{
		Enabled:             true,
		AirgapMode:          airgapMode,
		AllowedRegistries:   allowedRegistries,
		AllowedRepositories: allowedRepositories,
		TLSMinVersion:       tlsMin,
		MaxCacheEntries:     envIntClamped("VULNFROG_OCI_CACHE_MAX_ENTRIES", 1, 4096),
		CacheTTL:            envDurationClamped("VULNFROG_OCI_CACHE_TTL", time.Second, 7*24*time.Hour),
		MaxConcurrentPulls:  envIntClamped("VULNFROG_OCI_MAX_CONCURRENT_PULLS", 1, 16),
	}
	if now != nil {
		cfg.Now = now
	}
	if dockerConfigPath := strings.TrimSpace(os.Getenv("VULNFROG_OCI_DOCKER_CONFIG")); dockerConfigPath != "" {
		if len(allowedRepositories) == 0 {
			log.Printf("api: ignoring VULNFROG_OCI_DOCKER_CONFIG without VULNFROG_OCI_ALLOWED_REPOSITORIES")
		} else if loaded, err := oci.LoadDockerConfigFile(dockerConfigPath); err != nil {
			log.Printf("api: load VULNFROG_OCI_DOCKER_CONFIG: %v", err)
		} else {
			filtered := oci.NewAuthStore()
			for _, registry := range allowedRegistries {
				if user, pass, identity, ok := loaded.Lookup(registry); ok {
					filtered.Set(registry, user, pass, identity)
				}
			}
			cfg.Auth = filtered
		}
	}
	hub, err := oci.NewHubScanner(cfg)
	if err != nil {
		log.Printf("api: init oci digest scan from env: %v", err)
		return nil
	}
	if preloadPath := strings.TrimSpace(os.Getenv("VULNFROG_OCI_PRELOAD_MANIFEST")); preloadPath != "" {
		applyOCIPreloadManifest(context.Background(), hub, preloadPath)
	}
	return hub
}

func resolveOCIReferenceOrDigest(req *OCIScanRequest, workspaceID string) (oci.DigestCacheKey, string, error) {
	registry := strings.TrimSpace(req.Registry)
	repository := strings.TrimSpace(req.Repository)
	digest := strings.ToLower(strings.TrimSpace(req.ImageDigest))
	if imageRef := strings.TrimSpace(req.ImageRef); imageRef != "" {
		ref, err := oci.ParseReference(imageRef)
		if err != nil {
			return oci.DigestCacheKey{}, "", fmt.Errorf("%w: invalid image_ref", oci.ErrDigestRequired)
		}
		if ref.Digest == "" {
			return oci.DigestCacheKey{}, "", fmt.Errorf("%w: image_ref must reference a sha256 digest", oci.ErrDigestRequired)
		}
		registry = ref.Registry
		repository = ref.Repository
		digest = ref.Digest
	}
	if repository == "" {
		return oci.DigestCacheKey{}, "", oci.ErrRepositoryRequired
	}
	if digest == "" {
		return oci.DigestCacheKey{}, "", oci.ErrDigestRequired
	}
	platform, err := oci.ParseCanonicalPlatform(strings.TrimSpace(req.Platform))
	if err != nil {
		return oci.DigestCacheKey{}, "", err
	}
	return oci.DigestCacheKey{
		WorkspaceID:    workspaceID,
		Registry:       registry,
		ManifestDigest: digest,
		Platform:       platform,
	}, repository, nil
}

func writeOCIHubScannerError(w http.ResponseWriter, ctx context.Context, err error) {
	if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
		return
	}
	switch {
	case errors.Is(err, oci.ErrCacheMiss):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, oci.ErrRegistryNotAllowed), errors.Is(err, oci.ErrRepositoryDenied):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, oci.ErrHubScanDisabled):
		writeError(w, http.StatusUnprocessableEntity, "hub digest-keyed OCI scanning is not enabled")
	case errors.Is(err, oci.ErrAirgapPullDisabled):
		writeError(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, oci.ErrDigestRequired), errors.Is(err, oci.ErrPlatformRequired), errors.Is(err, oci.ErrRepositoryRequired):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadGateway, "unable to pull and scan image")
	}
}

func ociCorrelationScanCriteria(report *oci.ScanReport) (string, string, string, bool) {
	if report == nil || !report.DigestVerified {
		return "", "", "", false
	}
	reportDigest, ok := oci.ExtractVerifiedDigest(report.Image.Digest)
	if !ok {
		return "", "", "", false
	}
	indexDigest, _ := oci.ExtractVerifiedDigest(report.Image.IndexDigest)
	platform := oci.NormalizePlatform(report.Image.OS, report.Image.Arch, report.Image.Variant)
	if platform == "" {
		return "", "", "", false
	}
	return reportDigest, indexDigest, platform, true
}

func ociCorrelationTargetMatchesReport(target oci.RunningContainerTarget, reportDigest, indexDigest, platform string) bool {
	if !strings.EqualFold(strings.TrimSpace(target.State), "running") {
		return false
	}
	digest, ok := oci.ExtractVerifiedDigest(target.ImageDigest)
	if !ok {
		return false
	}
	if digest != reportDigest && (indexDigest == "" || digest != indexDigest) {
		return false
	}
	targetPlatform, err := oci.ParseCanonicalPlatform(target.Platform)
	if err != nil || targetPlatform != platform {
		return false
	}
	return true
}

const ociMatchLimitCorrelationWarning = "container correlation reached 500-container limit; additional matches were omitted"

func (s *Server) ociWorkspaceCorrelationTargets(ctx context.Context, workspaceID string, report *oci.ScanReport, seen map[string]struct{}) ([]oci.RunningContainerTarget, bool, bool, error) {
	if s.store == nil {
		return nil, false, false, nil
	}
	reportDigest, indexDigest, platform, ok := ociCorrelationScanCriteria(report)
	if !ok {
		return nil, false, false, nil
	}
	if seen == nil {
		seen = map[string]struct{}{}
	}
	targets := make([]oci.RunningContainerTarget, 0)
	afterHostID := ""
	hostsScanned := 0
	hostLimitHit := false
	matchLimitHit := false
	for {
		if ctx.Err() != nil {
			hostLimitHit = true
			break
		}
		if hostsScanned >= maxOCIWorkspaceHosts {
			probe, err := s.store.ListHostsPage(ctx, workspaceID, afterHostID, 1)
			if err != nil {
				if ctx.Err() != nil {
					hostLimitHit = true
					break
				}
				return nil, false, false, err
			}
			if len(probe) > 0 {
				hostLimitHit = true
			}
			break
		}
		batch, err := s.store.ListHostsPage(ctx, workspaceID, afterHostID, ociWorkspaceCorrelationBatchSize)
		if err != nil {
			if ctx.Err() != nil {
				hostLimitHit = true
				break
			}
			return nil, false, false, err
		}
		if len(batch) == 0 {
			break
		}
		if hostsScanned+len(batch) > maxOCIWorkspaceHosts {
			batch = batch[:maxOCIWorkspaceHosts-hostsScanned]
			hostLimitHit = true
		}
		hostsScanned += len(batch)
		ids := make([]string, len(batch))
		for i := range batch {
			ids[i] = batch[i].ID
		}
		snapshots, err := s.store.GetLatestSnapshots(ctx, workspaceID, ids)
		if err != nil {
			if ctx.Err() != nil {
				hostLimitHit = true
				break
			}
			return nil, false, false, err
		}
		stop := false
		for _, host := range batch {
			if ctx.Err() != nil {
				hostLimitHit = true
				stop = true
				break
			}
			snap := snapshots[host.ID]
			if snap == nil {
				continue
			}
			for _, target := range oci.TargetsFromSnapshot(*snap) {
				if !ociCorrelationTargetMatchesReport(target, reportDigest, indexDigest, platform) {
					continue
				}
				key := target.HostID + "\x00" + target.ContainerID
				if _, dup := seen[key]; dup {
					continue
				}
				if len(seen) >= oci.MaxCorrelatedContainers {
					matchLimitHit = true
					stop = true
					break
				}
				seen[key] = struct{}{}
				targets = append(targets, target)
			}
			if stop {
				break
			}
		}
		if stop {
			break
		}
		if len(batch) < ociWorkspaceCorrelationBatchSize && hostsScanned < maxOCIWorkspaceHosts {
			break
		}
		afterHostID = batch[len(batch)-1].ID
	}
	return targets, hostLimitHit, matchLimitHit, nil
}

func (s *Server) handleOCIScan(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), ociScanTimeout)
	defer cancel()
	if deadline, ok := ctx.Deadline(); ok {
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
	}
	r = r.WithContext(ctx)
	if p == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	workspaceID := strings.TrimSpace(p.WorkspaceID)
	if workspaceID == "" {
		writeError(w, http.StatusForbidden, "workspace scope required")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.ociScanSem != nil {
		select {
		case s.ociScanSem <- struct{}{}:
			defer func() { <-s.ociScanSem }()
		default:
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusTooManyRequests, "too many concurrent OCI scans")
			return
		}
	}
	if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
		return
	}
	var raw json.RawMessage
	if err := readMaybeGzipJSON(w, r, &raw, maxOCIRequestBodyCompressed, maxOCIRequestBodyDecompressed); err != nil {
		if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
			return
		}
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
		return
	}
	if err := validateK8sOCIJSONBounds(raw, maxK8sOCIJSONDepth, maxOCIJSONStringBytes, maxOCIJSONStringBytes, maxOCIJSONTotalStringBytes, false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req OCIScanRequest
	if err := decodeStrictJSONBytes(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := validateOCIScanRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	packagesMode := len(req.Packages) > 0
	imageRef := strings.TrimSpace(req.ImageRef)
	digestCacheMode := req.UseDigestCache || req.ReevaluateCached
	if s.airgapMode && imageRef != "" && (!digestCacheMode || packagesMode) {
		writeError(w, http.StatusUnprocessableEntity, "remote image pulls are disabled in airgap mode")
		return
	}
	if imageRef != "" && packagesMode {
		writeError(w, http.StatusBadRequest, "image_ref and packages cannot be combined")
		return
	}
	if digestCacheMode && packagesMode {
		if req.ReevaluateCached {
			writeError(w, http.StatusBadRequest, "reevaluate_cached and packages cannot be combined")
		} else {
			writeError(w, http.StatusBadRequest, "use_digest_cache and packages cannot be combined")
		}
		return
	}
	if req.CorrelateWorkspaceContainers && !p.HasPermission(models.PermHostsRead) {
		writeError(w, http.StatusForbidden, "forbidden: hosts:read permission required")
		return
	}

	var (
		bundleLoaded   bool
		bundleVerified bool
		bundleSHA      string
		bundleExpired  bool
		offlineBundle  *analyzer.OfflineBundle
	)
	for {
		s.bundleMu.Lock()
		bundleLoaded = s.bundleLoaded
		bundleVerified = s.bundleVerified
		bundleSHA = strings.TrimSpace(s.bundleSHA256)
		bundleExpired, _ = s.bundleExpiredLocked(s.currentTime())
		gen := s.bundleReloadGen
		s.bundleMu.Unlock()
		offlineBundle = offlineBundleLookup(s)
		s.bundleMu.Lock()
		stable := s.bundleReloadGen == gen
		if stable && !bundleExpired && bundleLoaded && offlineBundle == nil {
			bundleExpired, _ = s.bundleExpiredLocked(s.currentTime())
		}
		s.bundleMu.Unlock()
		if stable {
			break
		}
	}

	online := !s.airgapMode && !s.disableOSVNetwork
	opts := oci.ScanOptions{
		Platform: strings.TrimSpace(req.Platform),
		Limits:   oci.APIExtractLimits(),
		Offline:  !online,
		Now:      s.currentTime,
	}
	if online {
		opts.OSV = s.ociOSVQuerier
	}
	if s.airgapMode {
		opts.Offline = true
		opts.OSV = nil
	}
	bundleWarning := ""
	switch {
	case bundleExpired:
		opts.OfflineBundle = nil
		opts.IsKEV = nil
		opts.EPSS = nil
		bundleWarning = "offline advisory bundle is expired; KEV coverage is unavailable"
	case offlineBundle != nil && bundleLoaded && bundleVerified && bundleSHA != "":
		bundle := offlineBundle
		opts.OfflineBundle = bundle
		opts.IsKEV = func(cveID string) bool {
			_, ok := bundle.LookupKEV(cveID)
			return ok
		}
		opts.EPSS = bundle.LookupEPSS
	case offlineBundle != nil:
		opts.OfflineBundle = nil
		opts.IsKEV = nil
		opts.EPSS = nil
		bundleWarning = "offline advisory bundle is not signature-verified; KEV coverage is unavailable"
	case !online:
		opts.OfflineBundle = nil
		opts.IsKEV = nil
		opts.EPSS = nil
		bundleWarning = "offline mode has no verified advisory bundle; KEV coverage is unavailable"
	default:
		opts.OfflineBundle = nil
		opts.IsKEV = s.isKEV
		opts.EPSS = nil
	}

	trimmedVEX := bytes.TrimSpace(req.VEX)
	if len(trimmedVEX) > 0 && !bytes.Equal(trimmedVEX, []byte("null")) {
		doc, err := oci.ParseVEX(trimmedVEX)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid vex document")
			return
		}
		opts.VEX = doc
	}

	var (
		report oci.ScanReport
		err    error
	)
	if packagesMode {
		meta := oci.ImageMetadata{
			Reference: truncateRuntimePodField(imageRef, 512),
			Digest:    truncateRuntimePodField(strings.TrimSpace(req.ImageDigest), 256),
		}
		report, err = oci.EvaluatePackages(ctx, meta, req.Packages, nil, opts)
		if err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to evaluate packages")
			return
		}
	} else if digestCacheMode {
		if s.ociHubScanner == nil {
			writeError(w, http.StatusUnprocessableEntity, "hub digest-keyed OCI scanning is not enabled")
			return
		}
		key, repository, resolveErr := resolveOCIReferenceOrDigest(&req, workspaceID)
		if resolveErr != nil {
			writeOCIHubScannerError(w, ctx, resolveErr)
			return
		}
		if s.airgapMode {
			opts.Offline = true
			opts.OSV = nil
		}
		opts.Platform = key.Platform
		if req.ReevaluateCached {
			report, err = s.ociHubScanner.ReevaluateCached(ctx, oci.ReevaluateRequest{
				WorkspaceID: workspaceID,
				Registry:    key.Registry,
				Repository:  repository,
				Digest:      key.ManifestDigest,
				Platform:    key.Platform,
			}, opts)
		} else {
			report, err = s.ociHubScanner.ScanDigest(ctx, key, repository, opts)
		}
		if err != nil {
			writeOCIHubScannerError(w, ctx, err)
			return
		}
	} else {
		if _, err := oci.ParseReference(imageRef); err != nil {
			writeError(w, http.StatusBadRequest, "invalid image_ref")
			return
		}
		client, err := oci.NewRegistryClient(oci.ClientOptions{TLSMinVersion: s.outboundTLSMin})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "unable to initialize registry client")
			return
		}
		report, err = client.ScanImage(ctx, imageRef, opts)
		if err != nil {
			if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
				return
			}
			writeError(w, http.StatusBadGateway, "unable to pull and scan image")
			return
		}
	}
	if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
		return
	}
	if bundleWarning != "" {
		report.Complete = false
		report.Partial = true
		report.Warnings = appendUniqueString(report.Warnings, bundleWarning)
	}
	if req.CorrelateContainers != nil || req.CorrelateWorkspaceContainers {
		reportDigest, indexDigest, platform, canMatch := ociCorrelationScanCriteria(&report)
		workspaceTruncated := false
		matchLimitExceeded := false
		targets := make([]oci.RunningContainerTarget, 0)
		seen := map[string]struct{}{}
		addMatched := func(candidate oci.RunningContainerTarget) {
			if !canMatch || !ociCorrelationTargetMatchesReport(candidate, reportDigest, indexDigest, platform) {
				return
			}
			key := candidate.HostID + "\x00" + candidate.ContainerID
			if _, dup := seen[key]; dup {
				return
			}
			seen[key] = struct{}{}
			if len(targets) >= oci.MaxCorrelatedContainers {
				matchLimitExceeded = true
				return
			}
			targets = append(targets, candidate)
		}
		for _, candidate := range req.CorrelateContainers {
			addMatched(candidate)
		}
		if req.CorrelateWorkspaceContainers {
			workspaceTargets, wsHostTruncated, wsMatchLimitHit, err := s.ociWorkspaceCorrelationTargets(ctx, workspaceID, &report, seen)
			if err != nil {
				if writeK8sOCIReadCtxError(w, ctx, "scan deadline exceeded") {
					return
				}
				writeError(w, http.StatusInternalServerError, "unable to load workspace snapshots")
				return
			}
			if wsHostTruncated {
				workspaceTruncated = true
			}
			if wsMatchLimitHit {
				matchLimitExceeded = true
			}
			targets = append(targets, workspaceTargets...)
		}
		if workspaceTruncated {
			report.Complete = false
			report.Partial = true
			report.Warnings = appendUniqueString(report.Warnings, ociWorkspaceCorrelationWarning)
		}
		if matchLimitExceeded {
			report.Complete = false
			report.Partial = true
			report.Warnings = appendUniqueString(report.Warnings, ociMatchLimitCorrelationWarning)
		}
		oci.CorrelateScanReport(&report, targets)
	}

	buf, err := encodeOCIScanResponse(&report, maxK8sOCIResponseBytes)
	if err != nil {
		writeK8sOCIResultError(w, err)
		return
	}
	rec := store.OCIScanMetadata{
		WorkspaceID: workspaceID, ImageRef: imageRef, ImageDigest: req.ImageDigest,
		Registry: req.Registry, Repository: req.Repository, Platform: req.Platform,
	}
	if err := service.PersistOCIScan(ctx, s.store, rec, report, buf.buf.Bytes()); err != nil {
		writeK8sOCIResultError(w, err)
		return
	}
	auditRef := sanitizeK8sOCIAuditValue(report.Image.Reference, 256)
	auditDigest := sanitizeK8sOCIAuditValue(report.Image.Digest, 128)
	resourceID := auditDigest
	if resourceID == "" {
		resourceID = auditRef
	}
	if resourceID == "" {
		resourceID = "oci_image"
	}
	outcome := "success"
	if !report.Complete {
		outcome = "incomplete"
	}
	summaryMsg := fmt.Sprintf("reference=%s digest=%s packages=%d vulnerabilities=%d complete=%t",
		auditRef, auditDigest, report.Summary.TotalPackages, report.Summary.TotalVulns, report.Complete)
	s.recordAudit(ctx, workspaceID, p, "oci.scan", "oci_image", resourceID, outcome, summaryMsg)
	writeBoundedK8sOCIResponse(w, buf)
}
