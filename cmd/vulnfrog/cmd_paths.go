package main

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdPaths(args []string, g globalFlags) int {
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "explain") {
		return a.cmdPathsExplain(args[1:], g)
	}

	p := a.newParser("paths", &g)
	host := p.fs.String("host", "", "filter by hostname or id")
	severity := p.fs.String("severity", "", "filter by severity (critical, high, medium, low)")
	limit := p.fs.Int("limit", 100, "maximum attack paths to return")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("paths takes no arguments (did you mean 'paths explain <host>'?)")
	}
	if *limit < 0 {
		fmt.Fprintln(a.stderr, "--limit must be >= 0")
		return 2
	}
	sev := strings.ToLower(strings.TrimSpace(*severity))
	if sev != "" && !models.ValidAlertSeverity(models.Severity(sev)) {
		return a.usagef("invalid --severity %q (use critical, high, medium, or low)", *severity)
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.AttackPaths(context.Background(), strings.TrimSpace(*host), sev, *limit, tagFilters...)
	if err != nil {
		return a.errf("cannot list attack paths: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	if len(resp.Paths) == 0 {
		fmt.Fprintln(a.stdout, "No attack paths found.")
		return 0
	}

	color := a.useColor()
	fmt.Fprintf(a.stdout, "Attack Paths (total=%d, critical=%d, high=%d, affected_hosts=%d/%d)\n",
		resp.TotalPaths, resp.CriticalPaths, resp.HighPaths, resp.AffectedHosts, resp.TotalHosts)
	for _, path := range resp.Paths {
		hostLabel := path.Hostname
		if hostLabel == "" {
			hostLabel = path.HostID
		}
		fmt.Fprintf(a.stdout, "\n  [%s] score %d  %s  %s\n",
			colorSev(path.Severity, color), path.Score, orDash(path.Kind), orDash(hostLabel))
		fmt.Fprintf(a.stdout, "    %s\n", path.Title)
		fmt.Fprintf(a.stdout, "    Chain:        %s\n", attackPathChain(path))
		fmt.Fprintf(a.stdout, "    Blast radius: %s\n", orDash(path.BlastRadius))
		fmt.Fprintf(a.stdout, "    Remediation:  %s\n", attackPathTopRemediation(path))
	}
	return 0
}

func (a *cliApp) cmdPathsExplain(args []string, g globalFlags) int {
	p := a.newParser("paths explain", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog paths explain <host-id-or-name> [--json]")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hostID, err := c.ResolveHostID(ctx, pos[0])
	if err != nil {
		return a.errf("%v", err)
	}
	explanation, err := c.HostRiskGraph(ctx, hostID)
	if err != nil {
		return a.errf("cannot load risk graph: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, explanation); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	color := a.useColor()
	hostLabel := explanation.Hostname
	if hostLabel == "" {
		hostLabel = explanation.HostID
	}
	fmt.Fprintf(a.stdout, "Host:          %s (%s)\n", orDash(hostLabel), orDash(explanation.HostID))
	fmt.Fprintf(a.stdout, "Posture Score: %d\n", explanation.PostureScore)
	fmt.Fprintf(a.stdout, "Risk Level:    %s\n", colorSev(explanation.RiskLevel, color))
	fmt.Fprintf(a.stdout, "Summary:       %s\n", orDash(explanation.Summary))

	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "Attack Paths")
	if len(explanation.AttackPaths) == 0 {
		fmt.Fprintln(a.stdout, "  No attack paths found for this host.")
	}
	for _, path := range explanation.AttackPaths {
		fmt.Fprintf(a.stdout, "  [%s] score %d  %s\n", colorSev(path.Severity, color), path.Score, path.Title)
		fmt.Fprintf(a.stdout, "    Chain:       %s\n", attackPathChain(path))
		fmt.Fprintf(a.stdout, "    Remediation: %s\n", attackPathTopRemediation(path))
	}

	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "Top Remediation")
	if len(explanation.TopRemediation) == 0 {
		fmt.Fprintln(a.stdout, "  None")
	}
	for i, step := range explanation.TopRemediation {
		if strings.TrimSpace(step) == "" {
			continue
		}
		fmt.Fprintf(a.stdout, "  %d. %s\n", i+1, step)
	}
	return 0
}

func (a *cliApp) cmdAdvisories(args []string, g globalFlags) int {
	p := a.newParser("advisories", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog advisories refresh [--json]")
		return 2
	}
	if len(pos) != 1 || !strings.EqualFold(strings.TrimSpace(pos[0]), "refresh") {
		return usage()
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	result, err := c.RefreshAdvisories(context.Background())
	if err != nil {
		return a.errf("refresh advisories: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, result); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	fmt.Fprintln(a.stdout, "Advisory refresh complete")
	fmt.Fprintf(a.stdout, "  Workspace:        %s\n", orDash(result.WorkspaceID))
	fmt.Fprintf(a.stdout, "  Hosts evaluated:  %d\n", result.HostsEvaluated)
	fmt.Fprintf(a.stdout, "  Packages checked: %d\n", result.PackagesQueried)
	fmt.Fprintf(a.stdout, "  KEV updated:      %s\n", opsYesNo(result.KEVModified))
	fmt.Fprintf(a.stdout, "  New findings:     %d\n", result.NewFindings)
	fmt.Fprintf(a.stdout, "  KEV promotions:   %d\n", result.KEVPromotions)
	fmt.Fprintf(a.stdout, "  EPSS spikes:      %d\n", result.EPSSSpikes)
	fmt.Fprintf(a.stdout, "  Alerts triggered: %d\n", result.AlertsDispatched)
	fmt.Fprintf(a.stdout, "  Wakeups triggered: %d\n", result.WakeupsDispatched)
	if result.SkippedReason != "" {
		fmt.Fprintf(a.stdout, "  Skipped:          %s\n", result.SkippedReason)
	}
	return 0
}

func attackPathChain(path models.AttackPath) string {
	ordered := orderedAttackPathNodes(path)
	if len(ordered) == 0 {
		return "-"
	}

	cveLabels := attackPathUniqueLabels(ordered, models.GraphNodeCVE, false)
	signalLabels := attackPathUniqueLabels(ordered, models.GraphNodeRuntimeSignal, true)
	misconfigLabels := attackPathUniqueLabels(ordered, models.GraphNodeMisconfig, false)

	labels := make([]string, 0, len(ordered))
	grouped := make(map[string]bool, 3)
	for _, node := range ordered {
		switch node.Kind {
		case models.GraphNodeCVE:
			if len(cveLabels) == 0 {
				labels = appendAttackPathLabel(labels, attackPathNodeLabel(node))
				continue
			}
			if grouped[node.Kind] {
				continue
			}
			grouped[node.Kind] = true
			labels = appendAttackPathLabel(labels, attackPathCVESummary(cveLabels))
		case models.GraphNodeRuntimeSignal:
			if len(signalLabels) == 0 {
				labels = appendAttackPathLabel(labels, attackPathNodeLabel(node))
				continue
			}
			if grouped[node.Kind] {
				continue
			}
			grouped[node.Kind] = true
			labels = appendAttackPathLabel(labels, attackPathSignalSummary(signalLabels))
		case models.GraphNodeMisconfig:
			if len(misconfigLabels) == 0 {
				labels = appendAttackPathLabel(labels, attackPathNodeLabel(node))
				continue
			}
			if grouped[node.Kind] {
				continue
			}
			grouped[node.Kind] = true
			labels = appendAttackPathLabel(labels, attackPathMisconfigSummary(misconfigLabels))
		default:
			labels = appendAttackPathLabel(labels, attackPathNodeLabel(node))
		}
	}
	if len(labels) == 0 {
		return "-"
	}
	return strings.Join(labels, " -> ")
}

func attackPathNodeLabel(node models.GraphNode) string {
	if label := strings.TrimSpace(node.Label); label != "" {
		return label
	}
	return strings.TrimSpace(node.ID)
}

func attackPathKindRank(kind string) int {
	switch kind {
	case models.GraphNodeInternet:
		return 0
	case models.GraphNodePort:
		return 1
	case models.GraphNodeService:
		return 2
	case models.GraphNodeContainer:
		return 3
	case models.GraphNodeHost:
		return 4
	case models.GraphNodePackage:
		return 5
	case models.GraphNodeCVE:
		return 6
	case models.GraphNodeMisconfig:
		return 7
	case models.GraphNodeRuntimeSignal:
		return 8
	default:
		return 9
	}
}

func attackPathNodeLess(left, right models.GraphNode) bool {
	leftRank, rightRank := attackPathKindRank(left.Kind), attackPathKindRank(right.Kind)
	if leftRank != rightRank {
		return leftRank < rightRank
	}
	leftLabel, rightLabel := attackPathNodeLabel(left), attackPathNodeLabel(right)
	if leftLabel != rightLabel {
		return leftLabel < rightLabel
	}
	return left.ID < right.ID
}

// orderedAttackPathNodes returns a deterministic topological order of the path nodes.
func orderedAttackPathNodes(path models.AttackPath) []models.GraphNode {
	byID := make(map[string]models.GraphNode, len(path.Nodes))
	for _, node := range path.Nodes {
		if node.ID == "" {
			continue
		}
		byID[node.ID] = node
	}
	if len(byID) == 0 {
		return nil
	}

	adjacency := make(map[string][]string, len(byID))
	inDegree := make(map[string]int, len(byID))
	for id := range byID {
		inDegree[id] = 0
	}
	seenEdge := make(map[string]struct{}, len(path.Edges))
	for _, edge := range path.Edges {
		if edge.From == edge.To {
			continue
		}
		if _, ok := byID[edge.From]; !ok {
			continue
		}
		if _, ok := byID[edge.To]; !ok {
			continue
		}
		key := edge.From + "\x00" + edge.To
		if _, ok := seenEdge[key]; ok {
			continue
		}
		seenEdge[key] = struct{}{}
		adjacency[edge.From] = append(adjacency[edge.From], edge.To)
		inDegree[edge.To]++
	}

	visited := make(map[string]bool, len(byID))
	ordered := make([]models.GraphNode, 0, len(byID))
	for len(ordered) < len(byID) {
		nextID := ""
		for id, degree := range inDegree {
			if degree != 0 || visited[id] {
				continue
			}
			if nextID == "" || attackPathNodeLess(byID[id], byID[nextID]) {
				nextID = id
			}
		}
		if nextID == "" {
			break
		}
		visited[nextID] = true
		ordered = append(ordered, byID[nextID])
		for _, to := range adjacency[nextID] {
			if !visited[to] {
				inDegree[to]--
			}
		}
	}

	if len(ordered) < len(byID) {
		unvisited := make([]models.GraphNode, 0, len(byID)-len(ordered))
		for id, node := range byID {
			if !visited[id] {
				unvisited = append(unvisited, node)
			}
		}
		sort.SliceStable(unvisited, func(i, j int) bool { return attackPathNodeLess(unvisited[i], unvisited[j]) })
		ordered = append(ordered, unvisited...)
	}
	return ordered
}

// attackPathUniqueLabels collects first-seen labels for a node kind, optionally case-insensitive.
func attackPathUniqueLabels(nodes []models.GraphNode, kind string, caseInsensitive bool) []string {
	labels := make([]string, 0)
	seen := make(map[string]struct{})
	for _, node := range nodes {
		if node.Kind != kind {
			continue
		}
		label := strings.TrimSpace(node.Label)
		if label == "" {
			continue
		}
		key := label
		if caseInsensitive {
			key = strings.ToLower(label)
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		labels = append(labels, label)
	}
	return labels
}

func appendAttackPathLabel(labels []string, label string) []string {
	label = strings.TrimSpace(label)
	if label == "" {
		return labels
	}
	if len(labels) > 0 && labels[len(labels)-1] == label {
		return labels
	}
	return append(labels, label)
}

func attackPathCVESummary(cves []string) string {
	switch len(cves) {
	case 0:
		return ""
	case 1:
		return cves[0]
	case 2:
		return fmt.Sprintf("2 CVEs (%s, %s)", cves[0], cves[1])
	default:
		return fmt.Sprintf("%d CVEs (%s, +%d more)", len(cves), cves[0], len(cves)-1)
	}
}

func attackPathSignalSummary(signals []string) string {
	switch len(signals) {
	case 0:
		return ""
	case 1:
		return signals[0]
	case 2:
		return signals[0] + " (+1 more signal)"
	default:
		return fmt.Sprintf("%s (+%d more signals)", signals[0], len(signals)-1)
	}
}

func attackPathMisconfigSummary(misconfigs []string) string {
	switch len(misconfigs) {
	case 0:
		return ""
	case 1:
		return misconfigs[0]
	case 2:
		return fmt.Sprintf("%s, %s", misconfigs[0], misconfigs[1])
	default:
		return fmt.Sprintf("%s (+%d more)", misconfigs[0], len(misconfigs)-1)
	}
}

func attackPathTopRemediation(path models.AttackPath) string {
	for _, step := range path.Remediation {
		if v := strings.TrimSpace(step); v != "" {
			return v
		}
	}
	return "-"
}
