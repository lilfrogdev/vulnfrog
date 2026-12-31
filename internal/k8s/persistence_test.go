package k8s

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestNormalizeClusterSnapshot(t *testing.T) {
	in := ClusterSnapshot{
		ClusterName: "   ", CloudProvider: " EKS ",
		Pods:         []Pod{{Namespace: "z", Name: "a"}, {Namespace: "a", Name: "b"}},
		Services:     []Service{{Name: "z"}, {Name: "a"}},
		Roles:        []RBACRole{{Namespace: "b"}, {Namespace: "a"}},
		ClusterRoles: []RBACRole{{Name: "z"}, {Name: "a"}},
	}
	out := NormalizeClusterSnapshot(in)
	if out.ClusterName != "default" || out.CloudProvider != "eks" || out.Pods[0].Namespace != "a" ||
		out.Services[0].Name != "a" || out.Roles[0].Namespace != "a" || out.ClusterRoles[0].Name != "a" {
		t.Fatalf("normalization = %+v", out)
	}
	if in.Pods[0].Namespace != "z" || in.Services[0].Name != "z" || in.Roles[0].Namespace != "b" || in.ClusterRoles[0].Name != "z" {
		t.Fatal("input slices were reordered")
	}
	in.ClusterName = " " + strings.Repeat("界", 100)
	name := NormalizeClusterSnapshot(in).ClusterName
	if len(name) > 256 || !utf8.ValidString(name) || name != strings.Repeat("界", 85) {
		t.Fatalf("invalid normalized name %q", name)
	}
}

func TestComparePostureReports(t *testing.T) {
	a := PostureFinding{RuleID: "K8S-001", Kind: "Pod", Resource: "web", Severity: models.SeverityCritical, Evidence: map[string]any{"container": "a"}}
	b := a
	b.Evidence = map[string]any{"container": "b"}
	c := a
	c.Resource = "db"
	prev := &PostureReport{Findings: []PostureFinding{a, b}}
	curr := &PostureReport{Findings: []PostureFinding{c}}
	d := ComparePostureReports(prev, curr)
	if d.ScoreDelta <= 0 || d.NewFindingCount != 1 || d.ResolvedFindingCount != 2 || !slices.IsSorted(d.ResolvedFindingKeys) {
		t.Fatalf("drift = %+v", d)
	}
	if ComparePostureReports(nil, curr) != nil || ComparePostureReports(prev, nil) != nil {
		t.Fatal("missing reports must not produce drift")
	}
	for i := 0; i < 125; i++ {
		curr.Findings = append(curr.Findings, PostureFinding{RuleID: fmt.Sprint(i)})
	}
	d = ComparePostureReports(prev, curr)
	if d.NewFindingCount != 126 || len(d.NewFindingKeys) != 100 || !slices.IsSorted(d.NewFindingKeys) {
		t.Fatalf("truncated keys changed counts or order: %+v", d)
	}
}
