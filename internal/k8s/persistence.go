package k8s

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func NormalizeClusterSnapshot(snap ClusterSnapshot) ClusterSnapshot {
	snap.ClusterName = postureString(strings.TrimSpace(snap.ClusterName))
	if snap.ClusterName == "" {
		snap.ClusterName = "default"
	}
	snap.CloudProvider = postureFold(snap.CloudProvider)
	snap.Pods = slices.Clone(snap.Pods)
	slices.SortStableFunc(snap.Pods, func(a, b Pod) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	snap.Services = slices.Clone(snap.Services)
	slices.SortStableFunc(snap.Services, func(a, b Service) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	sortRoles := func(roles []RBACRole) []RBACRole {
		out := slices.Clone(roles)
		slices.SortStableFunc(out, func(a, b RBACRole) int {
			return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
		})
		return out
	}
	snap.Roles = sortRoles(snap.Roles)
	snap.ClusterRoles = sortRoles(snap.ClusterRoles)
	return snap
}

type PostureDrift struct {
	ScoreDelta           int      `json:"score_delta"`
	NewFindingCount      int      `json:"new_finding_count"`
	ResolvedFindingCount int      `json:"resolved_finding_count"`
	NewFindingKeys       []string `json:"new_finding_keys"`
	ResolvedFindingKeys  []string `json:"resolved_finding_keys"`
}

func PostureScore(report *PostureReport) int {
	if report == nil {
		return 0
	}
	findings := make([]models.Finding, len(report.Findings))
	for i, f := range report.Findings {
		findings[i] = models.Finding{Severity: f.Severity, Status: models.FindingStatusOpen}
	}
	return analyzer.ComputePostureScore(findings)
}

func postureFindingKeys(report *PostureReport) map[string]struct{} {
	keys := make(map[string]struct{}, len(report.Findings))
	for _, f := range report.Findings {
		parts := []string{f.RuleID, f.Namespace, f.Kind, f.Resource}
		for i, part := range parts {
			parts[i] = url.PathEscape(part)
		}
		for _, attr := range []string{"container_kind", "container", "volume", "binding", "role_name", "service_account"} {
			if value := evidenceString(f, attr); value != "" {
				parts = append(parts, attr+"="+url.PathEscape(value))
			}
		}
		key := strings.Join(parts, "/")
		if len(key) > 512 {
			key = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key)))
		}
		keys[key] = struct{}{}
	}
	return keys
}

func postureDifference(a, b map[string]struct{}) (int, []string) {
	keys := make([]string, 0)
	for k := range a {
		if _, exists := b[k]; !exists {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return len(keys), keys[:min(len(keys), 100)]
}

func ComparePostureReports(prev, curr *PostureReport) *PostureDrift {
	if prev == nil || curr == nil {
		return nil
	}
	before, after := postureFindingKeys(prev), postureFindingKeys(curr)
	d := &PostureDrift{ScoreDelta: PostureScore(curr) - PostureScore(prev)}
	d.NewFindingCount, d.NewFindingKeys = postureDifference(after, before)
	d.ResolvedFindingCount, d.ResolvedFindingKeys = postureDifference(before, after)
	return d
}
