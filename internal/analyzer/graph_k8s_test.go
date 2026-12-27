package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func graphK8sTestDigest(char string) string {
	return "sha256:" + strings.Repeat(char, 64)
}

func graphK8sPathForNode(paths []models.AttackPath, nodeID string) (models.AttackPath, bool) {
	for _, path := range paths {
		for _, node := range path.Nodes {
			if node.ID == nodeID {
				return path, true
			}
		}
	}
	return models.AttackPath{}, false
}

func graphK8sPathHasEdge(path models.AttackPath, from, to, relation string) bool {
	for _, edge := range path.Edges {
		if edge.From == from && edge.To == to && edge.Relation == relation {
			return true
		}
	}
	return false
}

func graphK8sNodeByID(path models.AttackPath, id string) (models.GraphNode, bool) {
	for _, node := range path.Nodes {
		if node.ID == id {
			return node, true
		}
	}
	return models.GraphNode{}, false
}

func TestBuildHostRiskExplanationNilK8sOCIParity(t *testing.T) {
	now := graphTestNow()
	host := graphTestHost("host_web", "web1", map[string]string{"env": "prod"})
	snap := graphTestSnapshot("snap_1", []models.ListeningSocket{
		{Protocol: "tcp", Port: 443, Process: "nginx", Public: true},
	}, models.FirewallPosture{Backend: "ufw", Active: false})
	finding := graphTestFinding("f1", RuleCVEPackage, models.CategoryCVE, models.SeverityCritical, "nginx", 443)
	finding.CVEIDs = []string{"CVE-2026-1111"}
	finding.KEV = true
	finding.Evidence["exposed"] = true
	event := models.RuntimeEvent{
		ID: "ev_1", HostID: host.ID, Timestamp: now.Add(-time.Hour),
		RuleID: RuleRuntimeReverseShell, RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
	}
	opts := GraphOptions{Now: now}
	base := GraphHostInput{Host: host, Snapshot: snap, Findings: []models.Finding{finding}, RuntimeEvents: []models.RuntimeEvent{event}}
	withEmptySlices := base
	withEmptySlices.OCIImages = []OCIGraphInput{}
	withEmptySlices.K8sCluster = nil
	nilExplanation := BuildHostRiskExplanation(base, opts)
	emptyExplanation := BuildHostRiskExplanation(withEmptySlices, opts)
	nilJSON, err := json.Marshal(nilExplanation)
	if err != nil {
		t.Fatalf("marshal nil explanation: %v", err)
	}
	emptyJSON, err := json.Marshal(emptyExplanation)
	if err != nil {
		t.Fatalf("marshal empty explanation: %v", err)
	}
	if !bytes.Equal(nilJSON, emptyJSON) {
		t.Fatalf("nil and empty k8s/oci explanations differ:\nnil=%s\nempty=%s", nilJSON, emptyJSON)
	}
	for _, node := range nilExplanation.Nodes {
		if strings.HasPrefix(node.ID, "k8s_") || strings.HasPrefix(node.ID, "oci_image:") {
			t.Fatalf("unexpected k8s/oci node in host-only graph: %s", node.ID)
		}
	}
}

func TestGraphK8sRBACEscalationChain(t *testing.T) {
	now := graphTestNow()
	digest := graphK8sTestDigest("a")
	cases := []struct {
		name         string
		grant        K8sGraphRBACGrant
		wantRBACID   string
		wantSeverity models.Severity
	}{
		{
			name: "cluster-admin",
			grant: K8sGraphRBACGrant{
				BindingName: "payments-admin", Scope: "namespace:payments", RoleKind: "Role", RoleName: "admin",
				SubjectKind: "ServiceAccount", SubjectName: "payments-sa", ClusterAdmin: true,
			},
			wantRBACID:   "k8s_rbac:prod:namespace:payments:Role:admin",
			wantSeverity: models.SeverityCritical,
		},
		{
			name: "secret-read-group",
			grant: K8sGraphRBACGrant{
				BindingName: "payments-secrets", Scope: "namespace:payments", RoleKind: "Role", RoleName: "secret-reader",
				SubjectKind: "Group", SubjectName: "system:serviceaccounts:payments", SecretRead: true,
			},
			wantRBACID:   "k8s_rbac:prod:namespace:payments:Role:secret-reader",
			wantSeverity: models.SeverityHigh,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k8sInput := &K8sGraphInput{
				ClusterName: "prod",
				Pods: []K8sGraphPod{{
					Name: "api", Namespace: "payments", ServiceAccount: "payments-sa",
					AutomountToken: true, Exposed: true, ExposedPorts: []int{443}, ExposureKind: "LoadBalancer",
					Containers: []K8sGraphContainer{{Name: "api", Image: "ghcr.io/acme/api:1.0", ImageDigest: digest}},
				}},
				RBACGrants: []K8sGraphRBACGrant{
					tc.grant,
					{
						BindingName: "other-admin", Scope: "namespace:other", RoleKind: "Role", RoleName: "other-admin",
						SubjectKind: "ServiceAccount", SubjectName: "payments-sa", ClusterAdmin: true,
					},
				},
			}
			events := []models.RuntimeEvent{{
				ID: "ev_rbac", Timestamp: now.Add(-time.Hour), RuleID: RuleRuntimeCredentialAccess,
				RuleTitle: "Credential access", Severity: models.SeverityHigh,
				PodName: "api", PodNamespace: "payments", ContainerName: "api", ImageDigest: digest,
			}}
			paths := BuildK8sOCIAttackPaths("prod", k8sInput, nil, events, GraphOptions{Now: now})
			path, ok := graphPathByKind(paths, models.AttackPathK8sRBACEscalation)
			if !ok {
				t.Fatalf("missing rbac escalation path: %+v", paths)
			}
			if path.HostID != "k8s:prod" || path.Hostname != "prod" {
				t.Fatalf("host = %s/%s", path.HostID, path.Hostname)
			}
			if path.Severity != tc.wantSeverity {
				t.Fatalf("severity = %s, want %s", path.Severity, tc.wantSeverity)
			}
			podID := "k8s_pod:prod:payments:api"
			saID := "k8s_sa:prod:payments:payments-sa"
			if !graphK8sPathHasEdge(path, podID, saID, models.GraphEdgeUsesSA) {
				t.Fatalf("missing uses_sa edge: %+v", path.Edges)
			}
			if !graphK8sPathHasEdge(path, saID, tc.wantRBACID, models.GraphEdgeGrantsRBAC) {
				t.Fatalf("missing grants_rbac edge to %s: %+v", tc.wantRBACID, path.Edges)
			}
			rbacs := 0
			for _, node := range path.Nodes {
				if node.Kind == models.GraphNodeK8sRBAC {
					rbacs++
				}
			}
			if rbacs != 1 {
				t.Fatalf("rbac nodes = %d, want 1", rbacs)
			}
			signal, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal)
			if !ok {
				t.Fatal("missing correlated runtime signal")
			}
			if signal.Metadata["pod_name"] != "api" || signal.Metadata["pod_namespace"] != "payments" {
				t.Fatalf("signal metadata = %v", signal.Metadata)
			}
			if !graphK8sPathHasEdge(path, podID, signal.ID, models.GraphEdgeTriggeredBy) {
				t.Fatalf("signal not linked from pod: %+v", path.Edges)
			}
		})
	}
}

func TestGraphK8sExposedImageChain(t *testing.T) {
	now := graphTestNow()
	digest := graphK8sTestDigest("b")
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "web", Namespace: "shop", ServiceAccount: "web-sa",
			AutomountToken: true, Exposed: true, ExposedPorts: []int{80},
			Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:1.0", ImageDigest: digest}},
		}},
	}
	images := []OCIGraphInput{{
		Reference: "ghcr.io/acme/web:1.0",
		Digest:    digest,
		Vulnerabilities: []OCIGraphVuln{
			{VulnID: "CVE-2026-1111", Severity: models.SeverityCritical, Package: "openssl", Version: "3.0.1", Ecosystem: "deb", KEV: true},
			{VulnID: "CVE-2026-2222", Severity: models.SeverityLow, Package: "zlib", Version: "1.2.13", Ecosystem: "deb"},
		},
	}}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
	path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
	if !ok {
		t.Fatalf("missing exposed image path: %+v", paths)
	}
	podID := "k8s_pod:prod:shop:web"
	imageID := "oci_image:" + digest
	if !graphK8sPathHasEdge(path, podID, imageID, models.GraphEdgeRunsImage) {
		t.Fatalf("missing runs_image edge: %+v", path.Edges)
	}
	if graphCountEdges(path, models.GraphEdgeContainsPackage) != 1 {
		t.Fatalf("contains_package edges = %d, want 1", graphCountEdges(path, models.GraphEdgeContainsPackage))
	}
	if graphCountEdges(path, models.GraphEdgeVulnerableTo) != 1 {
		t.Fatalf("vulnerable_to edges = %d, want 1", graphCountEdges(path, models.GraphEdgeVulnerableTo))
	}
	if _, ok := graphK8sNodeByID(path, "cve:CVE-2026-1111"); !ok {
		t.Fatal("missing KEV CVE node")
	}
	if _, ok := graphK8sNodeByID(path, "cve:CVE-2026-2222"); ok {
		t.Fatal("low severity CVE should not be included")
	}
	if path.Severity != models.SeverityCritical {
		t.Fatalf("severity = %s, want critical", path.Severity)
	}
}

func TestGraphK8sStrictDigestConflict(t *testing.T) {
	now := graphTestNow()
	digestA := graphK8sTestDigest("c")
	digestB := graphK8sTestDigest("d")
	newInputs := func(podDigest, imageDigest string) (*K8sGraphInput, []OCIGraphInput) {
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "web", Namespace: "shop", ServiceAccount: "web-sa",
				Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/app:1.0", ImageDigest: podDigest}},
			}},
			RBACGrants: []K8sGraphRBACGrant{{
				BindingName: "admin", Scope: "cluster", RoleKind: "ClusterRole", RoleName: "cluster-admin",
				SubjectKind: "ServiceAccount", SubjectName: "web-sa", ClusterAdmin: true,
			}},
		}
		images := []OCIGraphInput{{
			Reference: "ghcr.io/acme/app:1.0",
			Digest:    imageDigest,
			Vulnerabilities: []OCIGraphVuln{{
				VulnID: "CVE-2026-3333", Severity: models.SeverityCritical,
				Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
			}},
		}}
		return k8sInput, images
	}
	t.Run("conflicting non-empty digests never match by ref", func(t *testing.T) {
		k8sInput, images := newInputs(digestA, digestB)
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		if _, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage); ok {
			t.Fatalf("conflicting digests matched by reference: %+v", paths)
		}
	})
	t.Run("equal digests match", func(t *testing.T) {
		k8sInput, images := newInputs(digestA, digestA)
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		if _, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage); !ok {
			t.Fatalf("equal digests did not match: %+v", paths)
		}
	})
	t.Run("missing pod digest falls back to canonical ref", func(t *testing.T) {
		k8sInput, images := newInputs("", digestB)
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		if _, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage); !ok {
			t.Fatalf("canonical ref fallback did not match: %+v", paths)
		}
	})
	t.Run("missing image digest falls back to canonical ref", func(t *testing.T) {
		k8sInput, images := newInputs(digestA, "")
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		if _, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage); !ok {
			t.Fatalf("canonical ref fallback did not match: %+v", paths)
		}
	})
}

func TestGraphK8sRuntimePodCorrelation(t *testing.T) {
	now := graphTestNow()
	digest := graphK8sTestDigest("e")
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "worker", Namespace: "jobs", ServiceAccount: "jobs-sa", AutomountToken: true,
			Containers: []K8sGraphContainer{{Name: "worker", Image: "ghcr.io/acme/worker:2.0", ImageDigest: digest}},
		}},
	}
	images := []OCIGraphInput{{Reference: "ghcr.io/acme/worker:2.0", Digest: digest}}
	events := []models.RuntimeEvent{
		{
			ID: "ev_rt", Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
			PodName: "worker", PodNamespace: "jobs", ContainerName: "worker", ImageDigest: digest,
		},
		{
			ID: "ev_old", Timestamp: now.Add(-72 * time.Hour), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Stale reverse shell", Severity: models.SeverityCritical, Comm: "bash",
			PodName: "worker", PodNamespace: "jobs", ContainerName: "worker", ImageDigest: digest,
		},
	}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
	path, ok := graphPathByKind(paths, models.AttackPathK8sRuntimePod)
	if !ok {
		t.Fatalf("missing runtime pod path: %+v", paths)
	}
	podID := "k8s_pod:prod:jobs:worker"
	saID := "k8s_sa:prod:jobs:jobs-sa"
	imageID := "oci_image:" + digest
	if _, ok := graphK8sNodeByID(path, podID); !ok {
		t.Fatalf("missing pod node %s", podID)
	}
	if !graphK8sPathHasEdge(path, podID, saID, models.GraphEdgeUsesSA) {
		t.Fatalf("missing uses_sa edge: %+v", path.Edges)
	}
	if !graphK8sPathHasEdge(path, podID, imageID, models.GraphEdgeRunsImage) {
		t.Fatalf("missing runs_image edge: %+v", path.Edges)
	}
	signals := 0
	var signal models.GraphNode
	for _, node := range path.Nodes {
		if node.Kind == models.GraphNodeRuntimeSignal {
			signals++
			signal = node
		}
	}
	if signals != 1 {
		t.Fatalf("runtime signal nodes = %d, want 1", signals)
	}
	if signal.Metadata["pod_name"] != "worker" || signal.Metadata["pod_namespace"] != "jobs" ||
		signal.Metadata["container_name"] != "worker" || signal.Metadata["image_digest"] != digest {
		t.Fatalf("signal metadata = %v", signal.Metadata)
	}
	if !graphK8sPathHasEdge(path, podID, signal.ID, models.GraphEdgeTriggeredBy) {
		t.Fatalf("signal not linked from pod: %+v", path.Edges)
	}
	if path.HostID != "k8s:prod" || path.Hostname != "prod" {
		t.Fatalf("host = %s/%s", path.HostID, path.Hostname)
	}
}

func TestGraphK8sCrossNamespaceIsolation(t *testing.T) {
	now := graphTestNow()
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{
			{Name: "api", Namespace: "ns-a", ServiceAccount: "api-sa", AutomountToken: true, Exposed: true},
			{Name: "api", Namespace: "ns-b", ServiceAccount: "api-sa", AutomountToken: true, Privileged: true},
		},
		RBACGrants: []K8sGraphRBACGrant{
			{
				BindingName: "a-binding", Scope: "namespace:ns-a", RoleKind: "Role", RoleName: "secret-reader",
				SubjectKind: "ServiceAccount", SubjectName: "api-sa", SecretRead: true,
			},
			{
				BindingName: "b-binding", Scope: "namespace:ns-b", RoleKind: "Role", RoleName: "secret-reader",
				SubjectKind: "ServiceAccount", SubjectName: "api-sa", SecretRead: true,
			},
		},
	}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, nil, nil, GraphOptions{Now: now})
	if len(paths) != 2 {
		t.Fatalf("paths = %d, want 2: %+v", len(paths), paths)
	}
	pathA, okA := graphK8sPathForNode(paths, "k8s_pod:prod:ns-a:api")
	pathB, okB := graphK8sPathForNode(paths, "k8s_pod:prod:ns-b:api")
	if !okA || !okB || pathA.ID == pathB.ID {
		t.Fatalf("namespace paths not distinct: okA=%v okB=%v", okA, okB)
	}
	if _, ok := graphK8sNodeByID(pathA, "k8s_sa:prod:ns-a:api-sa"); !ok {
		t.Fatal("missing namespaced SA node in ns-a path")
	}
	if _, ok := graphK8sNodeByID(pathA, "k8s_sa:prod:ns-b:api-sa"); ok {
		t.Fatal("ns-b SA leaked into ns-a path")
	}
	if _, ok := graphK8sNodeByID(pathA, "k8s_rbac:prod:namespace:ns-a:Role:secret-reader"); !ok {
		t.Fatal("missing ns-a rbac node")
	}
	if _, ok := graphK8sNodeByID(pathA, "k8s_rbac:prod:namespace:ns-b:Role:secret-reader"); ok {
		t.Fatal("ns-b rbac leaked into ns-a path")
	}
	if _, ok := graphK8sNodeByID(pathB, "k8s_sa:prod:ns-b:api-sa"); !ok {
		t.Fatal("missing namespaced SA node in ns-b path")
	}
	if _, ok := graphK8sNodeByID(pathB, "k8s_rbac:prod:namespace:ns-b:Role:secret-reader"); !ok {
		t.Fatal("missing ns-b rbac node")
	}
	if _, ok := graphK8sNodeByID(pathB, "k8s_rbac:prod:namespace:ns-a:Role:secret-reader"); ok {
		t.Fatal("ns-a rbac leaked into ns-b path")
	}
}

func TestGraphK8sCanonicalImageRefPreservesTagCase(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "ghcr.io/Acme/App:v1.0-RC1", want: "ghcr.io/acme/app:v1.0-RC1"},
		{in: "https://GHCR.IO/Acme/App:v1.0-RC1", want: "ghcr.io/acme/app:v1.0-RC1"},
		{in: "docker.io/library/Nginx:1.2-RC1", want: "nginx:1.2-RC1"},
		{in: "nginx", want: "nginx:latest"},
		{in: "ghcr.io/acme/app@sha256:" + strings.Repeat("A", 64), want: "ghcr.io/acme/app@sha256:" + strings.Repeat("a", 64)},
	}
	for _, tc := range cases {
		if got := canonicalGraphImageRef(tc.in); got != tc.want {
			t.Fatalf("canonicalGraphImageRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestGraphK8sImageTagCaseSensitivity(t *testing.T) {
	now := graphTestNow()
	images := []OCIGraphInput{{
		Reference: "ghcr.io/acme/app:v1.0-RC1",
		Vulnerabilities: []OCIGraphVuln{{
			VulnID: "CVE-2026-5555", Severity: models.SeverityCritical,
			Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
		}},
	}}
	newInput := func(imageRef string) *K8sGraphInput {
		return &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "web", Namespace: "shop", Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{Name: "web", Image: imageRef}},
			}},
		}
	}
	if paths := BuildK8sOCIAttackPaths("prod", newInput("ghcr.io/acme/app:v1.0-rc1"), images, nil, GraphOptions{Now: now}); len(paths) != 0 {
		t.Fatalf("lowercase tag matched uppercase image tag: %+v", paths)
	}
	paths := BuildK8sOCIAttackPaths("prod", newInput("ghcr.io/acme/app:v1.0-RC1"), images, nil, GraphOptions{Now: now})
	if _, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage); !ok {
		t.Fatalf("exact tag case did not match: %+v", paths)
	}
}

func TestGraphK8sRuntimeAttributionConflicts(t *testing.T) {
	now := graphTestNow()
	digestA := graphK8sTestDigest("1")
	digestB := graphK8sTestDigest("2")
	vulns := []OCIGraphVuln{{
		VulnID: "CVE-2026-4444", Severity: models.SeverityCritical,
		Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
	}}
	newInput := func() (*K8sGraphInput, []OCIGraphInput) {
		return &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "worker", Namespace: "jobs", ServiceAccount: "jobs-sa",
				Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{Name: "worker", Image: "ghcr.io/acme/worker:1.0", ImageDigest: digestA}},
			}},
		}, []OCIGraphInput{{Reference: "ghcr.io/acme/worker:1.0", Digest: digestA, Vulnerabilities: vulns}}
	}
	t.Run("conflicting pod identity rejects digest match", func(t *testing.T) {
		k8sInput, images := newInput()
		events := []models.RuntimeEvent{{
			ID: "ev_conflict_pod", Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
			PodName: "other", PodNamespace: "jobs", ImageDigest: digestA,
		}}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal); ok {
			t.Fatalf("conflicting pod identity correlated via digest: %+v", path.Nodes)
		}
		for _, candidate := range paths {
			if candidate.Kind == models.AttackPathK8sRuntimePod {
				if _, ok := graphK8sNodeByID(candidate, "k8s_pod:prod:jobs:worker"); ok {
					t.Fatalf("digest runtime event attributed to conflicting pod: %+v", candidate)
				}
			}
		}
	})
	t.Run("conflicting digest rejects pod match", func(t *testing.T) {
		k8sInput, images := newInput()
		events := []models.RuntimeEvent{{
			ID: "ev_conflict_digest", Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
			PodName: "worker", PodNamespace: "jobs", ImageDigest: digestB,
		}}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal); ok {
			t.Fatalf("conflicting digest correlated to pod image: %+v", path.Nodes)
		}
		if _, ok := graphPathByKind(paths, models.AttackPathK8sRuntimePod); ok {
			t.Fatalf("conflicting digest produced runtime pod path: %+v", paths)
		}
	})
	t.Run("partial pod identity conflict rejects digest targeting", func(t *testing.T) {
		k8sInput, images := newInput()
		events := []models.RuntimeEvent{{
			ID: "ev_partial_conflict", Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
			PodName: "other", ImageDigest: digestA,
		}}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal); ok {
			t.Fatalf("partial conflicting pod identity correlated via digest: %+v", path.Nodes)
		}
		for _, candidate := range paths {
			if candidate.Kind != models.AttackPathK8sRuntimePod {
				continue
			}
			if _, ok := graphK8sNodeByID(candidate, "k8s_pod:prod:jobs:worker"); ok {
				t.Fatalf("partial conflicting pod identity attributed to pod: %+v", candidate)
			}
		}
	})
}

func TestGraphK8sPathExpansionCaps(t *testing.T) {
	now := graphTestNow()
	digest := graphK8sTestDigest("9")
	t.Run("vuln and signal caps", func(t *testing.T) {
		vulns := make([]OCIGraphVuln, 0, 80)
		for i := 0; i < 80; i++ {
			vulns = append(vulns, OCIGraphVuln{
				VulnID: fmt.Sprintf("CVE-2026-%04d", i+1), Severity: models.SeverityHigh,
				Package: fmt.Sprintf("pkg-%02d", i), Version: "1.0", Ecosystem: "deb", KEV: i >= 75,
			})
		}
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "web", Namespace: "shop", Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:1.0", ImageDigest: digest}},
			}},
		}
		images := []OCIGraphInput{{Reference: "ghcr.io/acme/web:1.0", Digest: digest, Vulnerabilities: vulns}}
		events := make([]models.RuntimeEvent, 0, 40)
		for i := 0; i < 40; i++ {
			events = append(events, models.RuntimeEvent{
				ID: fmt.Sprintf("ev_%02d", i), Timestamp: now.Add(-time.Duration(i+1) * time.Minute),
				RuleID: RuleRuntimeReverseShell, RuleTitle: "Reverse shell", Severity: models.SeverityHigh,
				Comm: "bash", PodName: "web", PodNamespace: "shop", ImageDigest: digest,
			})
		}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		if len(path.Nodes) > graphK8sMaxPathNodes || len(path.Edges) > graphK8sMaxPathEdges {
			t.Fatalf("path expansion exceeded caps: nodes=%d edges=%d", len(path.Nodes), len(path.Edges))
		}
		pkgNodes := 0
		signalNodes := 0
		for _, node := range path.Nodes {
			switch node.Kind {
			case models.GraphNodePackage:
				pkgNodes++
			case models.GraphNodeRuntimeSignal:
				signalNodes++
			}
		}
		if pkgNodes == 0 || pkgNodes > graphK8sMaxPathVulns {
			t.Fatalf("package nodes = %d, want 1..%d", pkgNodes, graphK8sMaxPathVulns)
		}
		if signalNodes == 0 || signalNodes > graphK8sMaxPathSignals {
			t.Fatalf("signal nodes = %d, want 1..%d", signalNodes, graphK8sMaxPathSignals)
		}
	})
	t.Run("edge and node caps", func(t *testing.T) {
		sharedCVEs := make([]string, 0, 24)
		for i := 0; i < 24; i++ {
			sharedCVEs = append(sharedCVEs, fmt.Sprintf("CVE-2026-%04d", 5000+i))
		}
		vulns := make([]OCIGraphVuln, 0, 30)
		for i := 0; i < 30; i++ {
			vulns = append(vulns, OCIGraphVuln{
				VulnID: fmt.Sprintf("CVE-2026-%04d", 7000+i), CVEIDs: sharedCVEs,
				Severity: models.SeverityCritical, Package: fmt.Sprintf("pkg-%02d", i),
				Version: "1.0", Ecosystem: "deb", KEV: true,
			})
		}
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "web", Namespace: "shop", Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:2.0", ImageDigest: digest}},
			}},
		}
		images := []OCIGraphInput{{Reference: "ghcr.io/acme/web:2.0", Digest: digest, Vulnerabilities: vulns}}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		if len(path.Nodes) > graphK8sMaxPathNodes {
			t.Fatalf("nodes = %d, want <= %d", len(path.Nodes), graphK8sMaxPathNodes)
		}
		if len(path.Edges) > graphK8sMaxPathEdges {
			t.Fatalf("edges = %d, want <= %d", len(path.Edges), graphK8sMaxPathEdges)
		}
		if len(path.Edges) != graphK8sMaxPathEdges {
			t.Fatalf("edges = %d, want capped at %d", len(path.Edges), graphK8sMaxPathEdges)
		}
	})
	t.Run("global path budget", func(t *testing.T) {
		pods := make([]K8sGraphPod, 0, 400)
		images := make([]OCIGraphInput, 0, 200)
		for i := 0; i < 400; i++ {
			digestForPod := graphK8sTestDigest("a")
			if i < 200 {
				digestForPod = fmt.Sprintf("sha256:%064x", i+1)
			}
			pods = append(pods, K8sGraphPod{
				Name: fmt.Sprintf("pod-%03d", i), Namespace: "prod", ServiceAccount: "shared-sa",
				AutomountToken: true, Exposed: true, ExposedPorts: []int{8080},
				Containers: []K8sGraphContainer{{
					Name: "app", Image: fmt.Sprintf("ghcr.io/acme/app-%03d:1.0", i), ImageDigest: digestForPod,
				}},
			})
			if i < 200 {
				images = append(images, OCIGraphInput{
					Reference: fmt.Sprintf("ghcr.io/acme/app-%03d:1.0", i),
					Digest:    digestForPod,
					Vulnerabilities: []OCIGraphVuln{{
						VulnID: fmt.Sprintf("CVE-2026-%04d", 9000+i), Severity: models.SeverityCritical,
						Package: "openssl", Version: "3.0.1", Ecosystem: "deb", KEV: true,
					}},
				})
			}
		}
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods:        pods,
			RBACGrants: []K8sGraphRBACGrant{{
				BindingName: "shared-admin", Scope: "cluster", RoleKind: "ClusterRole", RoleName: "cluster-admin",
				SubjectKind: "Group", SubjectName: "system:serviceaccounts", ClusterAdmin: true,
			}},
		}
		paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, nil, GraphOptions{Now: now})
		if len(paths) != graphK8sMaxPaths {
			t.Fatalf("paths = %d, want %d", len(paths), graphK8sMaxPaths)
		}
		for _, path := range paths {
			if len(path.Nodes) > graphK8sMaxPathNodes || len(path.Edges) > graphK8sMaxPathEdges {
				t.Fatalf("path %s exceeded caps: nodes=%d edges=%d", path.ID, len(path.Nodes), len(path.Edges))
			}
		}
	})
}

func TestGraphK8sIdentifierClamping(t *testing.T) {
	now := graphTestNow()
	huge := strings.Repeat("x", 8192)
	digest := graphK8sTestDigest("f")
	k8sInput := &K8sGraphInput{
		ClusterName: huge,
		Pods: []K8sGraphPod{{
			Name: huge, Namespace: huge, ServiceAccount: huge,
			AutomountToken: true, Exposed: true, ExposedPorts: []int{8080},
			Containers: []K8sGraphContainer{{Name: huge, Image: huge, ImageDigest: digest}},
		}},
		RBACGrants: []K8sGraphRBACGrant{{
			BindingName: huge, Scope: "cluster", RoleKind: "ClusterRole", RoleName: huge,
			SubjectKind: "ServiceAccount", SubjectName: huge, ClusterAdmin: true,
		}},
	}
	images := []OCIGraphInput{{
		Reference: huge, Digest: digest,
		Vulnerabilities: []OCIGraphVuln{{
			VulnID: huge, Severity: models.SeverityCritical, Package: huge,
			Version: huge, Ecosystem: huge, Fixed: huge, KEV: true,
		}},
	}}
	paths, truncated := BuildK8sOCIAttackPathsWithStatus(huge, k8sInput, images, nil, GraphOptions{Now: now})
	if truncated {
		t.Fatal("unexpected truncation for single-pod clamp test")
	}
	if len(paths) == 0 {
		t.Fatal("missing paths for clamped identifiers")
	}
	overflow := strings.Repeat("x", graphK8sMaxIdentifierBytes+1)
	check := func(where, value string) {
		if strings.Contains(value, overflow) {
			t.Fatalf("%s retained overlong identifier (len=%d)", where, len(value))
		}
	}
	for _, path := range paths {
		check("path.id", path.ID)
		check("path.host_id", path.HostID)
		check("path.title", path.Title)
		check("path.summary", path.Summary)
		check("path.blast_radius", path.BlastRadius)
		for _, node := range path.Nodes {
			check("node.id", node.ID)
			check("node.label", node.Label)
		}
	}
}

func TestGraphK8sMultiContainerRuntimeAttribution(t *testing.T) {
	now := graphTestNow()
	digestA := graphK8sTestDigest("a")
	digestB := graphK8sTestDigest("b")
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "web", Namespace: "shop", ServiceAccount: "web-sa",
			Exposed: true, ExposedPorts: []int{8080},
			Containers: []K8sGraphContainer{
				{Name: "app", Image: "ghcr.io/acme/app:1.0", ImageDigest: digestA},
				{Name: "sidecar", Image: "ghcr.io/acme/sidecar:1.0", ImageDigest: digestB},
			},
		}},
	}
	images := []OCIGraphInput{
		{
			Reference: "ghcr.io/acme/app:1.0", Digest: digestA,
			Vulnerabilities: []OCIGraphVuln{{
				VulnID: "CVE-2026-6101", Severity: models.SeverityCritical,
				Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
			}},
		},
		{
			Reference: "ghcr.io/acme/sidecar:1.0", Digest: digestB,
			Vulnerabilities: []OCIGraphVuln{{
				VulnID: "CVE-2026-6202", Severity: models.SeverityCritical,
				Package: "curl", Version: "8.0.0", Ecosystem: "deb",
			}},
		},
	}
	makeEvent := func(id, container, digest string) models.RuntimeEvent {
		return models.RuntimeEvent{
			ID: id, Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
			RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
			PodName: "web", PodNamespace: "shop", ContainerName: container, ImageDigest: digest,
		}
	}
	events := []models.RuntimeEvent{
		makeEvent("ev_app_good", "app", digestA),
		makeEvent("ev_app_bad", "app", digestB),
		makeEvent("ev_sidecar_good", "sidecar", digestB),
		makeEvent("ev_sidecar_bad", "sidecar", digestA),
		makeEvent("ev_ghost_bad", "ghost", digestA),
	}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, images, events, GraphOptions{Now: now})
	exposedPath := func(digest string) (models.AttackPath, bool) {
		for _, path := range paths {
			if path.Kind != models.AttackPathK8sExposedImage {
				continue
			}
			if _, ok := graphK8sNodeByID(path, "oci_image:"+digest); ok {
				return path, true
			}
		}
		return models.AttackPath{}, false
	}
	signalsFor := func(path models.AttackPath) []models.GraphNode {
		var out []models.GraphNode
		for _, node := range path.Nodes {
			if node.Kind == models.GraphNodeRuntimeSignal {
				out = append(out, node)
			}
		}
		return out
	}
	pathA, ok := exposedPath(digestA)
	if !ok {
		t.Fatalf("missing exposed path for image A: %+v", paths)
	}
	signalsA := signalsFor(pathA)
	if len(signalsA) != 1 {
		t.Fatalf("image A signals = %d, want 1: %+v", len(signalsA), signalsA)
	}
	if signalsA[0].Metadata["container_name"] != "app" || signalsA[0].Metadata["image_digest"] != digestA {
		t.Fatalf("image A signal metadata = %v", signalsA[0].Metadata)
	}
	pathB, ok := exposedPath(digestB)
	if !ok {
		t.Fatalf("missing exposed path for image B: %+v", paths)
	}
	signalsB := signalsFor(pathB)
	if len(signalsB) != 1 {
		t.Fatalf("image B signals = %d, want 1: %+v", len(signalsB), signalsB)
	}
	if signalsB[0].Metadata["container_name"] != "sidecar" || signalsB[0].Metadata["image_digest"] != digestB {
		t.Fatalf("image B signal metadata = %v", signalsB[0].Metadata)
	}
	runtimePaths := 0
	for _, path := range paths {
		if path.Kind != models.AttackPathK8sRuntimePod {
			continue
		}
		runtimePaths++
		if _, ok := graphK8sNodeByID(path, "k8s_pod:prod:shop:web"); !ok {
			t.Fatalf("runtime path missing pod node: %+v", path)
		}
		signals := signalsFor(path)
		if len(signals) != 2 {
			t.Fatalf("runtime path signals = %d, want 2: %+v", len(signals), signals)
		}
		byContainer := make(map[string]string)
		for _, signal := range signals {
			container, _ := signal.Metadata["container_name"].(string)
			digest, _ := signal.Metadata["image_digest"].(string)
			byContainer[container] = digest
			if strings.Contains(signal.ID, "bad") {
				t.Fatalf("mismatched event attributed to runtime path: %s", signal.ID)
			}
		}
		if byContainer["app"] != digestA || byContainer["sidecar"] != digestB {
			t.Fatalf("runtime signal attribution = %v", byContainer)
		}
	}
	if runtimePaths != 1 {
		t.Fatalf("runtime paths = %d, want 1", runtimePaths)
	}
}

func TestGraphK8sBuildStatusTruncation(t *testing.T) {
	now := graphTestNow()
	t.Run("within budget", func(t *testing.T) {
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods: []K8sGraphPod{{
				Name: "api", Namespace: "prod", ServiceAccount: "api-sa", AutomountToken: true, Privileged: true,
			}},
			RBACGrants: []K8sGraphRBACGrant{{
				BindingName: "api-admin", Scope: "cluster", RoleKind: "ClusterRole", RoleName: "cluster-admin",
				SubjectKind: "ServiceAccount", SubjectName: "api-sa", ClusterAdmin: true,
			}},
		}
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", k8sInput, nil, nil, GraphOptions{Now: now})
		if truncated {
			t.Fatal("reported truncation within budget")
		}
		if len(paths) != 1 {
			t.Fatalf("paths = %d, want 1", len(paths))
		}
	})
	t.Run("path cap reported", func(t *testing.T) {
		pods := make([]K8sGraphPod, 0, graphK8sMaxPaths+1)
		for i := 0; i < graphK8sMaxPaths+1; i++ {
			pods = append(pods, K8sGraphPod{
				Name: fmt.Sprintf("pod-%03d", i), Namespace: "prod", ServiceAccount: "shared-sa",
				AutomountToken: true, Exposed: true,
			})
		}
		k8sInput := &K8sGraphInput{
			ClusterName: "prod",
			Pods:        pods,
			RBACGrants: []K8sGraphRBACGrant{{
				BindingName: "shared-admin", Scope: "cluster", RoleKind: "ClusterRole", RoleName: "cluster-admin",
				SubjectKind: "ServiceAccount", SubjectName: "shared-sa", ClusterAdmin: true,
			}},
		}
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", k8sInput, nil, nil, GraphOptions{Now: now})
		if !truncated {
			t.Fatal("path budget hit but truncated=false")
		}
		if len(paths) != graphK8sMaxPaths {
			t.Fatalf("paths = %d, want %d", len(paths), graphK8sMaxPaths)
		}
	})
}

func TestGraphK8sCrossNamespaceRBACAttribution(t *testing.T) {
	now := graphTestNow()
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{
			{Name: "deployer-pod", Namespace: "ci", ServiceAccount: "deployer", AutomountToken: true, Exposed: true},
			{Name: "other-pod", Namespace: "staging", ServiceAccount: "deployer", AutomountToken: true, Exposed: true},
		},
		RBACGrants: []K8sGraphRBACGrant{{
			BindingName: "ci-deployer-secrets", Scope: "namespace:prod", RoleKind: "Role", RoleName: "secret-reader",
			SubjectKind: "ServiceAccount", SubjectName: "deployer", SubjectNS: "ci", SecretRead: true,
		}},
	}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, nil, nil, GraphOptions{Now: now})
	if len(paths) != 1 {
		t.Fatalf("paths = %d, want 1: %+v", len(paths), paths)
	}
	path, ok := graphK8sPathForNode(paths, "k8s_pod:prod:ci:deployer-pod")
	if !ok {
		t.Fatalf("missing ci deployer pod path: %+v", paths)
	}
	if _, ok := graphK8sPathForNode(paths, "k8s_pod:prod:staging:other-pod"); ok {
		t.Fatalf("cross-namespace grant leaked to staging pod: %+v", paths)
	}
	saID := "k8s_sa:prod:ci:deployer"
	rbacID := "k8s_rbac:prod:namespace:prod:Role:secret-reader"
	if !graphK8sPathHasEdge(path, "k8s_pod:prod:ci:deployer-pod", saID, models.GraphEdgeUsesSA) {
		t.Fatalf("missing uses_sa edge: %+v", path.Edges)
	}
	if !graphK8sPathHasEdge(path, saID, rbacID, models.GraphEdgeGrantsRBAC) {
		t.Fatalf("missing grants_rbac edge: %+v", path.Edges)
	}
	node, ok := graphK8sNodeByID(path, rbacID)
	if !ok {
		t.Fatalf("missing rbac node %s", rbacID)
	}
	if node.Metadata["scope"] != "namespace:prod" || node.Metadata["subject_namespace"] != "ci" {
		t.Fatalf("rbac metadata = %v", node.Metadata)
	}
}

func TestGraphK8sCapsReportTruncation(t *testing.T) {
	now := graphTestNow()
	digest := graphK8sTestDigest("c")
	basePod := K8sGraphPod{
		Name: "web", Namespace: "shop", Exposed: true, ExposedPorts: []int{8080},
		Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:1.0", ImageDigest: digest}},
	}
	baseImage := OCIGraphInput{Reference: "ghcr.io/acme/web:1.0", Digest: digest}
	baseCluster := K8sGraphInput{ClusterName: "prod", Pods: []K8sGraphPod{basePod}}

	t.Run("vulns per image cap", func(t *testing.T) {
		vulns := make([]OCIGraphVuln, 0, graphK8sMaxPathVulns+5)
		for i := 0; i < graphK8sMaxPathVulns+5; i++ {
			vulns = append(vulns, OCIGraphVuln{
				VulnID: fmt.Sprintf("CVE-2026-%04d", 1000+i), Severity: models.SeverityHigh,
				Package: fmt.Sprintf("pkg-%02d", i), Version: "1.0", Ecosystem: "deb",
			})
		}
		image := baseImage
		image.Vulnerabilities = vulns
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", &baseCluster, []OCIGraphInput{image}, nil, GraphOptions{Now: now})
		if !truncated {
			t.Fatal("vuln cap exceeded but truncated=false")
		}
		if len(paths) == 0 {
			t.Fatal("missing exposed image path")
		}
	})

	t.Run("signals per path cap", func(t *testing.T) {
		image := baseImage
		image.Vulnerabilities = []OCIGraphVuln{{
			VulnID: "CVE-2026-2001", Severity: models.SeverityHigh,
			Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
		}}
		events := make([]models.RuntimeEvent, 0, graphK8sMaxPathSignals+4)
		for i := 0; i < graphK8sMaxPathSignals+4; i++ {
			events = append(events, models.RuntimeEvent{
				ID: fmt.Sprintf("ev_sig_%02d", i), Timestamp: now.Add(-time.Minute),
				RuleID: RuleRuntimeReverseShell, RuleTitle: "Reverse shell", Severity: models.SeverityHigh,
				Comm: "bash", PodName: "web", PodNamespace: "shop", ImageDigest: digest,
			})
		}
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", &baseCluster, []OCIGraphInput{image}, events, GraphOptions{Now: now})
		if !truncated {
			t.Fatal("signal cap exceeded but truncated=false")
		}
		path, ok := graphPathByKind(paths, models.AttackPathK8sExposedImage)
		if !ok {
			t.Fatalf("missing exposed image path: %+v", paths)
		}
		signals := 0
		for _, node := range path.Nodes {
			if node.Kind == models.GraphNodeRuntimeSignal {
				signals++
			}
		}
		if signals != graphK8sMaxPathSignals {
			t.Fatalf("signal nodes = %d, want %d", signals, graphK8sMaxPathSignals)
		}
	})

	t.Run("edges per path cap", func(t *testing.T) {
		sharedCVEs := make([]string, 0, 20)
		for i := 0; i < 20; i++ {
			sharedCVEs = append(sharedCVEs, fmt.Sprintf("CVE-2026-%04d", 3000+i))
		}
		vulns := make([]OCIGraphVuln, 0, graphK8sMaxPathVulns)
		for i := 0; i < graphK8sMaxPathVulns; i++ {
			vulns = append(vulns, OCIGraphVuln{
				VulnID: fmt.Sprintf("CVE-2026-%04d", 4000+i), CVEIDs: sharedCVEs,
				Severity: models.SeverityCritical, Package: fmt.Sprintf("pkg-%02d", i),
				Version: "1.0", Ecosystem: "deb", KEV: true,
			})
		}
		image := baseImage
		image.Vulnerabilities = vulns
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", &baseCluster, []OCIGraphInput{image}, nil, GraphOptions{Now: now})
		if !truncated {
			t.Fatal("edge cap exceeded but truncated=false")
		}
		if len(paths) == 0 {
			t.Fatal("missing exposed image path")
		}
		for _, path := range paths {
			if len(path.Edges) > graphK8sMaxPathEdges {
				t.Fatalf("edges = %d, want <= %d", len(path.Edges), graphK8sMaxPathEdges)
			}
		}
	})

	t.Run("nodes per path cap", func(t *testing.T) {
		vulns := make([]OCIGraphVuln, 0, graphK8sMaxPathVulns)
		for i := 0; i < graphK8sMaxPathVulns; i++ {
			cves := make([]string, 0, 5)
			for j := 0; j < 5; j++ {
				cves = append(cves, fmt.Sprintf("CVE-2026-%04d", 5000+i*10+j))
			}
			vulns = append(vulns, OCIGraphVuln{
				VulnID: fmt.Sprintf("CVE-2027-%04d", 5000+i), CVEIDs: cves,
				Severity: models.SeverityCritical, Package: fmt.Sprintf("pkg-%02d", i),
				Version: "1.0", Ecosystem: "deb", KEV: true,
			})
		}
		image := baseImage
		image.Vulnerabilities = vulns
		paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", &baseCluster, []OCIGraphInput{image}, nil, GraphOptions{Now: now})
		if !truncated {
			t.Fatal("node cap exceeded but truncated=false")
		}
		if len(paths) == 0 {
			t.Fatal("missing exposed image path")
		}
		for _, path := range paths {
			if len(path.Nodes) > graphK8sMaxPathNodes {
				t.Fatalf("nodes = %d, want <= %d", len(path.Nodes), graphK8sMaxPathNodes)
			}
		}
	})
}

func TestGraphK8sRuntimeEventIDClamped(t *testing.T) {
	now := graphTestNow()
	huge := strings.Repeat("e", 8192)
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "web", Namespace: "shop", ServiceAccount: "web-sa",
			Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:1.0"}},
		}},
	}
	events := []models.RuntimeEvent{{
		ID: huge, Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
		RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
		PodName: "web", PodNamespace: "shop", ContainerName: "web",
	}}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, nil, events, GraphOptions{Now: now})
	if len(paths) == 0 {
		t.Fatal("missing runtime path")
	}
	foundSignal := false
	for _, path := range paths {
		for _, node := range path.Nodes {
			if strings.Contains(node.ID, huge) {
				t.Fatalf("node ID retained overlong event ID: len=%d", len(node.ID))
			}
			if node.Kind == models.GraphNodeRuntimeSignal {
				foundSignal = true
				if len(node.ID) > 4*graphK8sMaxIdentifierBytes {
					t.Fatalf("signal node ID unbounded: len=%d", len(node.ID))
				}
			}
		}
	}
	if !foundSignal {
		t.Fatal("missing runtime signal node")
	}
}

func TestGraphK8sCanceledContextAborts(t *testing.T) {
	now := graphTestNow()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	digest := graphK8sTestDigest("d")
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "web", Namespace: "shop", Exposed: true,
			Containers: []K8sGraphContainer{{Name: "web", Image: "ghcr.io/acme/web:1.0", ImageDigest: digest}},
		}},
	}
	images := []OCIGraphInput{{
		Reference: "ghcr.io/acme/web:1.0", Digest: digest,
		Vulnerabilities: []OCIGraphVuln{{
			VulnID: "CVE-2026-6001", Severity: models.SeverityCritical,
			Package: "openssl", Version: "3.0.1", Ecosystem: "deb",
		}},
	}}
	paths, truncated := BuildK8sOCIAttackPathsWithStatus("prod", k8sInput, images, nil, GraphOptions{Context: ctx, Now: now})
	if !truncated {
		t.Fatal("canceled context returned truncated=false")
	}
	if len(paths) != 0 {
		t.Fatalf("canceled context returned %d paths", len(paths))
	}
}

func TestGraphK8sNamedContainerRejectsContainerlessPod(t *testing.T) {
	now := graphTestNow()
	k8sInput := &K8sGraphInput{
		ClusterName: "prod",
		Pods: []K8sGraphPod{{
			Name: "web", Namespace: "shop", ServiceAccount: "web-sa",
			Exposed: true, ExposedPorts: []int{8080}, Containers: nil,
		}},
	}
	events := []models.RuntimeEvent{{
		ID: "ev_named", Timestamp: now.Add(-time.Minute), RuleID: RuleRuntimeReverseShell,
		RuleTitle: "Reverse shell", Severity: models.SeverityHigh, Comm: "bash",
		PodName: "web", PodNamespace: "shop", ContainerName: "app",
	}}
	paths := BuildK8sOCIAttackPaths("prod", k8sInput, nil, events, GraphOptions{Now: now})
	for _, path := range paths {
		if _, ok := graphK8sNodeByID(path, "k8s_pod:prod:shop:web"); ok {
			t.Fatalf("named container attributed to containerless pod: %+v", path)
		}
		if _, ok := graphNodeByKind(path, models.GraphNodeRuntimeSignal); ok {
			t.Fatalf("named container produced runtime signal on containerless pod: %+v", path)
		}
	}
}
