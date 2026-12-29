package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type BriefChecks struct {
	Packages         int  `json:"packages"`
	Ports            int  `json:"ports"`
	Processes        int  `json:"processes,omitempty"`
	Containers       int  `json:"containers,omitempty"`
	SSHChecked       bool `json:"ssh_checked"`
	FirewallCheck    bool `json:"firewall_checked"`
	CheckedItems     int  `json:"checked_items"`
	FilteredFindings int  `json:"filtered_findings"`
	TotalFindings    int  `json:"total_findings"`
	AttackPaths      int  `json:"attack_paths"`
	ReachableRisk    int  `json:"reachable_risks"`
}
type BriefRisk struct {
	Kind            string          `json:"kind"`
	Severity        models.Severity `json:"severity"`
	Title           string          `json:"title"`
	Summary         string          `json:"summary,omitempty"`
	Evidence        string          `json:"evidence,omitempty"`
	Remediation     string          `json:"remediation,omitempty"`
	RuleID          string          `json:"rule_id,omitempty"`
	FindingID       string          `json:"finding_id,omitempty"`
	Score           int             `json:"score,omitempty"`
	PriorityScore   int             `json:"priority_score,omitempty"`
	PriorityVersion string          `json:"priority_version,omitempty"`
	CVEIDs          []string        `json:"cve_ids,omitempty"`
	Port            int             `json:"port,omitempty"`
	Service         string          `json:"service,omitempty"`
}
type SecurityBrief struct {
	Hostname      string                         `json:"hostname"`
	Target        string                         `json:"target,omitempty"`
	Mode          string                         `json:"mode"`
	Offline       bool                           `json:"offline,omitempty"`
	Advisories    string                         `json:"advisories,omitempty"`
	CollectedAt   time.Time                      `json:"collected_at"`
	PostureScore  int                            `json:"posture_score"`
	RiskLevel     models.Severity                `json:"risk_level"`
	Counts        models.SeverityCounts          `json:"counts"`
	Checks        BriefChecks                    `json:"checks"`
	TopRisks      []BriefRisk                    `json:"top_risks"`
	TotalRisks    int                            `json:"total_risks"`
	Baseline      *models.ScanBaselineComparison `json:"baseline,omitempty"`
	TopImpactPlan *models.TopImpactPlan          `json:"top_impact_plan,omitempty"`
	NextStep      string                         `json:"next_step,omitempty"`
	Notes         []string                       `json:"notes,omitempty"`
}
type SecurityBriefInput struct {
	Hostname, Target, Mode, Advisories string
	SSHPort                            int
	SSHIdentity                        string
	Offline                            bool
	TopN                               int
	CollectedAt                        time.Time
	Facts                              models.SnapshotFacts
	Analysis                           analyzer.AnalysisResult
	Explanation                        models.HostRiskExplanation
	Baseline                           *models.ScanBaselineComparison
	Notes                              []string
}

func BuildSecurityBrief(in SecurityBriefInput) SecurityBrief {
	hostname, target, mode := briefFirstNonEmpty(in.Hostname, in.Facts.Host.Hostname, in.Explanation.Hostname, "localhost"), strings.TrimSpace(in.Target), "local"
	if strings.TrimSpace(in.Mode) == "ssh" || target != "" {
		mode = "ssh"
	}
	counts, posture := in.Analysis.FindingCounts, in.Analysis.PostureScore
	if counts == (models.SeverityCounts{}) && len(in.Analysis.Findings) > 0 {
		counts = analyzer.CountOpenFindings(in.Analysis.Findings)
	}
	if in.Analysis.Findings == nil && in.Explanation.PostureScore > 0 {
		posture = in.Explanation.PostureScore
	}
	sshOK := briefCollectorChecked(in.Facts.CollectorReports, "ssh", in.Facts.SSH.Present)
	fwOK := briefCollectorChecked(in.Facts.CollectorReports, "firewall", in.Facts.Firewall.Active || (in.Facts.Firewall.Backend != "" && in.Facts.Firewall.Backend != "none"))
	checks := BriefChecks{Packages: len(in.Facts.Packages), Ports: len(in.Facts.Ports), Processes: len(in.Facts.Processes), Containers: len(in.Facts.Docker.Containers), SSHChecked: sshOK, FirewallCheck: fwOK, AttackPaths: len(in.Explanation.AttackPaths), CheckedItems: len(in.Facts.Packages) + len(in.Facts.Ports) + len(in.Facts.Docker.Containers)}
	for _, ok := range []bool{sshOK, fwOK} {
		if ok {
			checks.CheckedItems++
		}
	}
	all, covered, reachable := make([]BriefRisk, 0, len(in.Explanation.AttackPaths)+len(in.Analysis.Findings)), map[string]struct{}{}, 0
	for _, p := range in.Explanation.AttackPaths {
		for _, id := range p.FindingIDs {
			covered[id] = struct{}{}
		}
		if p.Reachability == nil || p.Reachability.State == models.Reachable {
			reachable++
		}
		ev, pathCVEs := briefFirstNonEmpty(strings.Trim(briefAttackPathEvidence(p), "- "), p.BlastRadius), []string(nil)
		for _, n := range p.Nodes {
			if cve := strings.TrimSpace(n.Label); n.Kind == models.GraphNodeCVE && cve != "" {
				pathCVEs = append(pathCVEs, cve)
			}
		}
		all = append(all, BriefRisk{Kind: "attack_path", Severity: p.Severity, Title: p.Title, Summary: p.Summary, Evidence: ev, Remediation: briefFirstNonEmpty(p.Remediation...), Score: p.Score, PriorityScore: p.PriorityScore, PriorityVersion: p.PriorityVersion, CVEIDs: pathCVEs})
	}
	delete(covered, "")
	open, filtered, cands, risk, fallbackRisk := 0, 0, make([]models.Finding, 0), models.SeverityInfo, in.Explanation.RiskLevel
	for _, f := range in.Analysis.Findings {
		if f.Status != models.FindingStatusOpen {
			continue
		}
		if open++; models.SeverityRank(f.Severity) > models.SeverityRank(fallbackRisk) {
			fallbackRisk = f.Severity
		}
		if _, hit := covered[f.ID]; !hit && models.SeverityRank(f.Severity) < models.SeverityRank(models.SeverityMedium) && !(f.KEV || briefBool(f.Evidence, "kev")) {
			filtered++
		} else if !hit {
			cands = append(cands, f)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		return cmp.Or(cmp.Compare(models.SeverityRank(b.Severity), models.SeverityRank(a.Severity)), cmp.Compare(briefPriority(b), briefPriority(a)), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Title, b.Title), cmp.Compare(a.Fingerprint, b.Fingerprint)) < 0
	})
	for _, f := range cands {
		if briefReachable(f) {
			reachable++
		}
		sum, rem, cmd := strings.TrimSpace(f.Description), strings.TrimSpace(f.Remediation), strings.TrimSpace(f.RemediationCmd)
		if len(f.CVEIDs) > 0 {
			sum = briefStripFindingCVEs(sum, f.CVEIDs)
		}
		if strings.EqualFold(sum, strings.TrimSpace(f.Title)) {
			sum = ""
		}
		if rem == "" {
			rem = cmd
		} else if cmd != "" && !strings.Contains(rem, cmd) {
			rem += " (" + cmd + ")"
		}
		all = append(all, BriefRisk{Kind: "finding", Severity: f.Severity, Title: f.Title, Summary: sum, Evidence: formatFindingEvidence(f), Remediation: rem, RuleID: f.RuleID, FindingID: f.ID, CVEIDs: f.CVEIDs, Port: f.Port, Service: f.Service})
	}
	checks.TotalFindings, checks.FilteredFindings, checks.ReachableRisk = open, filtered, reachable
	for _, r := range all {
		if models.SeverityRank(r.Severity) > models.SeverityRank(risk) {
			risk = r.Severity
		}
	}
	if len(all) == 0 && models.SeverityRank(fallbackRisk) > models.SeverityRank(risk) {
		risk = fallbackRisk
	}
	limit, nextStep := len(all), "continuous monitoring + verified cases + MCP -> vulnfrog setup"
	if in.TopN > 0 {
		limit = min(limit, in.TopN)
	}
	if mode == "ssh" && target != "" {
		sshFlags := ""
		if in.SSHPort > 0 && in.SSHPort != 22 {
			sshFlags += " --ssh-port " + strconv.Itoa(in.SSHPort)
		}
		if id := strings.TrimSpace(in.SSHIdentity); id != "" {
			sshFlags += " --ssh-identity " + posixQuote(id)
		}
		nextStep = fmt.Sprintf("continuous monitoring on %s -> vulnfrog enroll ssh %s%s (for unenrolled hosts, or deploy a hub: vulnfrog setup --deploy %s --install-agent --base-url https://<domain>%s)",
			target, target, sshFlags, target, sshFlags)
	}
	return SecurityBrief{Hostname: hostname, Target: target, Mode: mode, Offline: in.Offline, Advisories: in.Advisories, CollectedAt: in.CollectedAt, PostureScore: min(max(posture, 0), 100), RiskLevel: risk, Counts: counts, Checks: checks, TopRisks: append([]BriefRisk{}, all[:limit]...), TotalRisks: len(all), Baseline: in.Baseline, TopImpactPlan: BuildTopImpactPlan(in.Explanation.AttackPaths, in.Analysis.Findings), NextStep: nextStep, Notes: in.Notes}
}
func RenderSecurityBrief(w io.Writer, brief SecurityBrief, color bool) {
	host, badge := sanitizeTerminal(briefFirstNonEmpty(brief.Hostname, "localhost")), "local"
	if strings.EqualFold(strings.TrimSpace(brief.Mode), "ssh") {
		badge = strings.TrimSuffix("ssh:"+sanitizeTerminal(strings.TrimSpace(brief.Target)), ":")
	}
	if brief.Offline {
		badge += ", offline"
	}
	if adv := strings.TrimSpace(brief.Advisories); adv == "bundle" || adv == "bundle+osv" {
		badge += ", bundle"
	}
	fmt.Fprintf(w, "Vulnfrog Security Brief: %s   Posture: %d/100   [%s]\n", host, min(max(brief.PostureScore, 0), 100), badge)
	c, parts := brief.Checks, []string{}
	for _, p := range [][2]string{{strconv.Itoa(c.Packages), fmt.Sprintf("%d packages", c.Packages)}, {strconv.Itoa(c.Ports), fmt.Sprintf("%d ports", c.Ports)}, {strconv.Itoa(c.Containers), fmt.Sprintf("%d containers", c.Containers)}, {strconv.FormatBool(c.SSHChecked), "SSH"}, {strconv.FormatBool(c.FirewallCheck), "firewall"}} {
		if p[0] != "0" && p[0] != "false" {
			parts = append(parts, p[1])
		}
	}
	if c.Packages == 0 && c.Ports == 0 && (c.SSHChecked || c.FirewallCheck) {
		parts = append([]string{"0 packages", "0 ports"}, parts...)
	} else if len(parts) == 0 {
		parts = []string{"0 items"}
	}
	line, word := "Checked "+strings.Join(parts, ", "), "risks"
	if c.FilteredFindings > 0 {
		line += fmt.Sprintf(" -> %d low-signal findings filtered", c.FilteredFindings)
	}
	if brief.TotalRisks == 1 {
		word = "risk"
	}
	if brief.TotalRisks == 0 {
		fmt.Fprintln(w, line+" -> 0 critical/high risks found")
	} else if c.ReachableRisk == brief.TotalRisks {
		fmt.Fprintf(w, "%s -> %d reachable %s\n", line, c.ReachableRisk, word)
	} else {
		fmt.Fprintf(w, "%s -> %d reachable, %d total %s\n", line, c.ReachableRisk, brief.TotalRisks, word)
	}
	for _, note := range brief.Notes {
		if text := strings.TrimSpace(sanitizeTerminal(note)); text != "" {
			fmt.Fprintf(w, "Note: %s\n", text)
		}
	}
	if brief.Baseline != nil {
		if brief.Baseline.History == models.BaselineHistoryKnown {
			c := brief.Baseline.Counts
			fmt.Fprintf(w, "Baseline: history=known, %d regressions, %d new advisories, %d new inventory, %d coverage improvements, %d unchanged, %d resolved\n",
				c.GenuineRegressions, c.NewlyPublishedAdvisories, c.NewlyObservedInventory, c.CollectorCoverageImprovements, c.Unchanged, c.Resolved)
		} else if reason := strings.TrimSpace(sanitizeTerminal(brief.Baseline.HistoryReason)); reason != "" {
			fmt.Fprintf(w, "Baseline: history=unknown (%s)\n", reason)
		} else {
			fmt.Fprintln(w, "Baseline: history=unknown")
		}
	}
	if len(brief.TopRisks) > 0 {
		hdr := "Top Risks:"
		if len(brief.TopRisks) < brief.TotalRisks {
			hdr = fmt.Sprintf("Top Risks (showing %d of %d):", len(brief.TopRisks), brief.TotalRisks)
		}
		fmt.Fprintln(w, hdr)
		for i, r := range brief.TopRisks {
			sev, title := models.Severity(sanitizeTerminal(strings.TrimSpace(string(r.Severity)))), strings.TrimSpace(r.Title)
			fmt.Fprintf(w, "  %d. [%s] %s\n", i+1, colorSev(sev, color), sanitizeTerminal(title))
			sum := strings.TrimSpace(r.Summary)
			if strings.EqualFold(sum, title) {
				sum = ""
			}
			for _, f := range [][2]string{{"", truncateText(sanitizeTerminal(sum), 200)}, {"Evidence: ", r.Evidence}, {"Fix: ", r.Remediation}} {
				if v := strings.TrimSpace(f[1]); v != "" {
					rendered := sanitizeTerminal(v)
					if f[0] == "Fix: " && r.Kind == "attack_path" {
						rendered = scrubTerminalAdvisoryIDs(rendered)
					}
					if rendered == "" {
						continue
					}
					fmt.Fprintf(w, "     %s%s\n", f[0], rendered)
				}
			}
		}
	}
	if plan := brief.TopImpactPlan; plan != nil && len(plan.Actions) > 0 && (plan.TotalAttackPaths >= 2 || brief.Baseline != nil) {
		fmt.Fprintf(w, "Top Impact Plan (%d of %d attack paths, %d%%):\n", plan.CoveredAttackPaths, plan.TotalAttackPaths, plan.CoveragePercent)
		for i, action := range plan.Actions {
			remediation := scrubTerminalAdvisoryIDs(sanitizeTerminal(strings.TrimSpace(action.Remediation)))
			fmt.Fprintf(w, "  %d. %s (paths %d, findings %d, max priority %d, max severity %s)\n",
				i+1, remediation, action.PathsCovered, action.FindingsCovered, action.MaxPriority, sanitizeTerminal(string(action.MaxSeverity)))
		}
	}
	if next := strings.TrimSpace(brief.NextStep); next != "" {
		fmt.Fprintf(w, "Next: %s\n", sanitizeTerminal(next))
	}
}
func briefCollectorChecked(reports map[string]models.CollectorReport, name string, fallback bool) bool {
	if rep, ok := reports[name]; ok {
		return rep.Status == models.CollectorStatusComplete || rep.Status == models.CollectorStatusPartial
	}
	return fallback
}
func briefReachable(f models.Finding) bool {
	if f.Reachability != nil {
		return f.Reachability.State == models.Reachable
	}
	for _, k := range [2]string{"ssh_publicly_reachable", "exposed"} {
		if v, ok := f.Evidence[k]; ok && v != nil {
			return briefBool(f.Evidence, k)
		}
	}
	if status := strings.ToLower(briefStr(f.Evidence, "firewall_status")); status != "" {
		return status == analyzer.FirewallStatusExposed
	}
	return f.Category == models.CategoryToxicCombo
}
func briefPriority(f models.Finding) int {
	rank := 1
	if briefReachable(f) {
		rank = 11
	}
	if f.Category == models.CategoryToxicCombo {
		return rank + 2
	} else if f.KEV || briefBool(f.Evidence, "kev") || f.Category == models.CategoryExposure || briefBool(f.Evidence, "exposed") {
		return rank + 1
	}
	return rank
}

type briefCVE struct {
	label    string
	kev      bool
	severity models.Severity
	epss     float64
}

func briefAttackPathEvidence(p models.AttackPath) string {
	ordered := orderedAttackPathNodes(p)
	ranked := briefRankedPathCVEs(p.Nodes)
	cveSegment := briefCVESegment(ranked)
	if len(ranked) == 1 && strings.Contains(p.Title, ranked[0].label) {
		cveSegment = ""
	}
	signalLabels := attackPathUniqueLabels(ordered, models.GraphNodeRuntimeSignal, true)
	misconfigLabels := attackPathUniqueLabels(ordered, models.GraphNodeMisconfig, false)
	labels := make([]string, 0, len(ordered)+1)
	grouped := make(map[string]bool, 3)
	cveEmitted := false
	for _, node := range ordered {
		switch node.Kind {
		case models.GraphNodeCVE:
			if cveSegment == "" || cveEmitted {
				continue
			}
			cveEmitted = true
			labels = appendAttackPathLabel(labels, cveSegment)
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
	if cveSegment != "" && !cveEmitted {
		labels = appendAttackPathLabel(labels, cveSegment)
	}
	if len(labels) == 0 {
		return "-"
	}
	return strings.Join(labels, " -> ")
}
func briefRankedPathCVEs(nodes []models.GraphNode) []briefCVE {
	byLabel := make(map[string]*briefCVE)
	order := make([]string, 0)
	for _, n := range nodes {
		if n.Kind != models.GraphNodeCVE {
			continue
		}
		label := strings.TrimSpace(n.Label)
		if label == "" {
			continue
		}
		kev, epss := briefBool(n.Metadata, "kev"), briefFloat(n.Metadata, "epss_score")
		if cur, ok := byLabel[label]; ok {
			cur.kev = cur.kev || kev
			if models.SeverityRank(n.Severity) > models.SeverityRank(cur.severity) {
				cur.severity = n.Severity
			}
			if epss > cur.epss {
				cur.epss = epss
			}
			continue
		}
		byLabel[label] = &briefCVE{label: label, kev: kev, severity: n.Severity, epss: epss}
		order = append(order, label)
	}
	ranked := make([]briefCVE, 0, len(order))
	for _, label := range order {
		ranked = append(ranked, *byLabel[label])
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.kev != b.kev {
			return a.kev
		}
		if ra, rb := models.SeverityRank(a.severity), models.SeverityRank(b.severity); ra != rb {
			return ra > rb
		}
		if a.epss != b.epss {
			return a.epss > b.epss
		}
		return a.label < b.label
	})
	return ranked
}
func briefCVESegment(ranked []briefCVE) string {
	if len(ranked) == 0 {
		return ""
	}
	limit := min(len(ranked), 3)
	ids := make([]string, 0, limit)
	for _, cve := range ranked[:limit] {
		ids = append(ids, cve.label)
	}
	if len(ranked) > limit {
		return fmt.Sprintf("cves %s (+%d more)", strings.Join(ids, ", "), len(ranked)-limit)
	}
	return "cves " + strings.Join(ids, ", ")
}
func briefStripFindingCVEs(summary string, cveIDs []string) string {
	s := strings.TrimSpace(summary)
	if s == "" {
		return s
	}
	period, body := "", s
	if strings.HasSuffix(body, ".") {
		period, body = ".", strings.TrimSuffix(body, ".")
	}
	if idx := strings.Index(body, ", including "); idx >= 0 {
		if briefCVETextMatch(strings.TrimSpace(body[idx+len(", including "):]), cveIDs) {
			body = strings.TrimSpace(body[:idx])
		}
	}
	if open := briefTrailingParenOpen(body); open >= 0 {
		if briefCVETextMatch(strings.TrimSpace(body[open+2:len(body)-1]), cveIDs) {
			body = strings.TrimSpace(body[:open])
		}
	}
	return strings.TrimSpace(body) + period
}
func briefTrailingParenOpen(body string) int {
	if !strings.HasSuffix(body, ")") {
		return -1
	}
	depth := 0
	for i := len(body) - 1; i >= 0; i-- {
		switch body[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				if i > 0 && body[i-1] == ' ' {
					return i - 1
				}
				return -1
			}
		}
	}
	return -1
}
func briefCVETextMatch(text string, cveIDs []string) bool {
	if i := strings.LastIndex(text, " (+"); i >= 0 && strings.HasSuffix(text, " more)") {
		text = strings.TrimSpace(text[:i])
	}
	if text == "" {
		return false
	}
	items := strings.Split(text, ",")
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || strings.ContainsAny(item, " \t") {
			return false
		}
	}
	upper := strings.ToUpper(text)
	for _, id := range cveIDs {
		if id = strings.TrimSpace(id); id != "" && strings.Contains(upper, strings.ToUpper(id)) {
			return true
		}
	}
	for _, item := range items {
		up := strings.ToUpper(strings.TrimSpace(item))
		if strings.Contains(up, "CVE-") || strings.HasPrefix(up, "GHSA-") || strings.HasPrefix(up, "USN-") || strings.HasPrefix(up, "DSA-") {
			return true
		}
	}
	return false
}
func formatFindingEvidence(f models.Finding) string {
	parts, pkg, ver, svc, port := []string{}, briefStr(f.Evidence, "package"), briefStr(f.Evidence, "version"), briefFirstNonEmpty(f.Service, briefStr(f.Evidence, "service")), f.Port
	if strings.EqualFold(briefStr(f.Evidence, "exposure_linkage"), "loaded_library") {
		listener := briefFirstNonEmpty(briefStr(f.Evidence, "listener"), briefStr(f.Evidence, "process"))
		if listener != "" {
			svc = listener
		} else if strings.EqualFold(svc, pkg) {
			svc = ""
		}
	}
	if port <= 0 {
		port, _ = strconv.Atoi(briefStr(f.Evidence, "port"))
	}
	if port > 0 && svc != "" {
		parts = append(parts, fmt.Sprintf("port %d (%s)", port, svc))
	} else if port > 0 {
		parts = append(parts, fmt.Sprintf("port %d", port))
	} else if svc != "" && !strings.EqualFold(svc, pkg) {
		parts = append(parts, "service "+svc)
	}
	if pkg != "" {
		parts = append(parts, strings.TrimSpace("package "+pkg+" "+ver))
	}
	if b := briefStr(f.Evidence, "backend"); b != "" {
		parts = append(parts, "backend "+b)
	}
	if len(f.CVEIDs) > 3 {
		parts = append(parts, fmt.Sprintf("cves %s (+%d more)", strings.Join(f.CVEIDs[:3], ", "), len(f.CVEIDs)-3))
	} else if len(f.CVEIDs) > 0 {
		parts = append(parts, "cves "+strings.Join(f.CVEIDs, ", "))
	}
	if f.KEV || briefBool(f.Evidence, "kev") {
		parts = append(parts, "kev")
	}
	if epss := briefFloat(f.Evidence, "epss_score"); epss > 0 {
		parts = append(parts, fmt.Sprintf("epss %.2f", epss))
	}
	if briefBool(f.Evidence, "exposed") {
		parts = append(parts, "exposed")
	}
	return strings.Join(parts, ", ")
}
func briefFirstNonEmpty(values ...string) string {
	if i := slices.IndexFunc(values, func(v string) bool { return strings.TrimSpace(v) != "" }); i >= 0 {
		return strings.TrimSpace(values[i])
	}
	return ""
}
func briefStr(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}
func briefFloat(m map[string]any, key string) float64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f
	case nil:
		return 0
	default:
		f, _ := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(v)), 64)
		return f
	}
}
func briefBool(m map[string]any, key string) bool {
	s := strings.ToLower(briefStr(m, key))
	if s == "yes" || s == "on" {
		return true
	}
	b, _ := strconv.ParseBool(s)
	return b
}
