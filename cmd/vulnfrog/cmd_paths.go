package main

import (
	"context"
	"fmt"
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
	labels := make([]string, 0, len(path.Nodes))
	for _, node := range path.Nodes {
		label := strings.TrimSpace(node.Label)
		if label == "" {
			label = strings.TrimSpace(node.ID)
		}
		if label != "" {
			labels = append(labels, label)
		}
	}
	if len(labels) == 0 {
		return "-"
	}
	return strings.Join(labels, " -> ")
}

func attackPathTopRemediation(path models.AttackPath) string {
	for _, step := range path.Remediation {
		if v := strings.TrimSpace(step); v != "" {
			return v
		}
	}
	return "-"
}
