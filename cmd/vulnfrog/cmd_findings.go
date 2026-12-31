package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func shortFindingID(id string) string {
	if len(id) <= 20 {
		return id
	}
	return id[:16]
}

func (a *cliApp) cmdFindings(args []string, g globalFlags) int {
	p := a.newParser("findings", &g)
	severity := p.fs.String("severity", "", "filter by severity")
	category := p.fs.String("category", "", "filter by category")
	host := p.fs.String("host", "", "filter by hostname or id")
	status := p.fs.String("status", "open", "filter by status (open, suppressed, resolved, all)")
	q := p.fs.String("q", "", "search query")
	limit := p.fs.Int("limit", 100, "maximum findings to return")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("findings takes no arguments")
	}
	if *limit < 1 {
		fmt.Fprintln(a.stderr, "--limit must be at least 1")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	hostID := ""
	if strings.TrimSpace(*host) != "" {
		hostID, err = c.ResolveHostID(ctx, *host)
		if err != nil {
			return a.errf("%v", err)
		}
	}
	statusFilter := strings.ToLower(strings.TrimSpace(*status))
	if statusFilter == "all" {
		statusFilter = ""
	}

	findings, err := c.ListFindings(ctx, hostID, strings.ToLower(strings.TrimSpace(*severity)),
		strings.ToLower(strings.TrimSpace(*category)), statusFilter, *q, *limit, tagFilters...)
	if err != nil {
		return a.errf("cannot list findings: %v", err)
	}

	if g.JSON {
		out := struct {
			Count    int              `json:"count"`
			Findings []models.Finding `json:"findings"`
		}{len(findings), findings}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	color := a.useColor()
	now := time.Now()
	rows := make([][]string, 0, len(findings))
	for _, f := range findings {
		hostLabel := f.Hostname
		if hostLabel == "" {
			hostLabel = f.HostID
		}
		rows = append(rows, []string{
			shortFindingID(f.ID),
			colorSev(f.Severity, color),
			hostLabel,
			string(f.Category),
			joinOrDash(f.Controls),
			formatSLA(f, now),
			truncateText(f.Title, 70),
		})
	}
	writeTable(a.stdout, []string{"ID", "SEV", "HOST", "CATEGORY", "CONTROLS", "SLA", "TITLE"}, rows)
	fmt.Fprintf(a.stdout, "\n%d findings\n", len(rows))
	return 0
}

func (a *cliApp) cmdResolve(args []string, g globalFlags) int {
	p := a.newParser("resolve", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog resolve <id-or-prefix>")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	rawRef := strings.TrimSpace(pos[0])
	if rawRef == "" {
		fmt.Fprintln(a.stderr, "finding reference must not be empty")
		return 2
	}
	if resolved, err := c.ResolveFinding(ctx, rawRef); err == nil {
		return a.outputResolvedFinding(resolved, g.JSON)
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			return a.errf("cannot resolve finding: %v", err)
		}
	}
	ref := strings.ToLower(rawRef)
	findings, err := c.ListFindings(ctx, "", "", "", "", rawRef, 2000)
	if err != nil {
		return a.errf("cannot list findings: %v", err)
	}
	exactMatches := make([]models.Finding, 0)
	prefixMatches := make([]models.Finding, 0)
	for i := range findings {
		f := &findings[i]
		if strings.EqualFold(f.ID, ref) || strings.EqualFold(f.Fingerprint, ref) {
			exactMatches = append(exactMatches, *f)
			continue
		}
		if strings.HasPrefix(strings.ToLower(f.ID), ref) || strings.HasPrefix(strings.ToLower(f.Fingerprint), ref) {
			prefixMatches = append(prefixMatches, *f)
		}
	}
	var target *models.Finding
	switch {
	case len(exactMatches) == 1:
		target = &exactMatches[0]
	case len(exactMatches) > 1:
		return a.reportAmbiguousFinding(pos[0], exactMatches)
	case len(findings) == 2000:
		return a.errf("finding prefix %q matched too many results; pass the full finding ID", pos[0])
	case len(prefixMatches) == 1:
		target = &prefixMatches[0]
	case len(prefixMatches) == 0:
		return a.errf("finding %q not found", pos[0])
	default:
		return a.reportAmbiguousFinding(pos[0], prefixMatches)
	}

	resolved, err := c.ResolveFinding(ctx, target.ID)
	if err != nil {
		return a.errf("cannot resolve finding: %v", err)
	}
	return a.outputResolvedFinding(resolved, g.JSON)
}

func (a *cliApp) reportAmbiguousFinding(ref string, matches []models.Finding) int {
	fmt.Fprintf(a.stderr, "finding %q is ambiguous:\n", ref)
	n := len(matches)
	if n > 10 {
		n = 10
	}
	for i := 0; i < n; i++ {
		fmt.Fprintf(a.stderr, "  %s  %s  %s\n", sanitizeTerminal(matches[i].ID), sanitizeTerminal(matches[i].Fingerprint), sanitizeTerminal(matches[i].Title))
	}
	return 2
}

func (a *cliApp) outputResolvedFinding(resolved *models.Finding, asJSON bool) int {
	if asJSON {
		out := struct {
			OK      bool            `json:"ok"`
			Finding *models.Finding `json:"finding"`
		}{true, resolved}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Resolved %s (%s)\n", sanitizeTerminal(resolved.ID), sanitizeTerminal(resolved.Title))
	return 0
}

func (a *cliApp) cmdFinding(args []string, g globalFlags) int {
	p := a.newParser("finding", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog finding <id-or-prefix>")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	findings, err := c.ListFindings(ctx, "", "", "", "", "", 2000)
	if err != nil {
		return a.errf("cannot list findings: %v", err)
	}

	ref := strings.ToLower(strings.TrimSpace(pos[0]))
	var exact *models.Finding
	matches := make([]models.Finding, 0)
	for i := range findings {
		f := &findings[i]
		if strings.EqualFold(f.ID, ref) || strings.EqualFold(f.Fingerprint, ref) {
			exact = f
			break
		}
		if strings.HasPrefix(strings.ToLower(f.ID), ref) || strings.HasPrefix(strings.ToLower(f.Fingerprint), ref) {
			matches = append(matches, *f)
		}
	}
	var target *models.Finding
	if exact != nil {
		target = exact
	} else if len(matches) == 1 {
		target = &matches[0]
	} else if len(matches) == 0 {
		if len(findings) == 2000 {
			return a.errf("finding %q not found in the newest 2000 findings", pos[0])
		}
		return a.errf("finding %q not found", pos[0])
	} else {
		fmt.Fprintf(a.stderr, "finding %q is ambiguous:\n", pos[0])
		n := len(matches)
		if n > 10 {
			n = 10
		}
		for i := 0; i < n; i++ {
			fmt.Fprintf(a.stderr, "  %s  %s  %s\n", sanitizeTerminal(matches[i].ID), sanitizeTerminal(matches[i].Fingerprint), sanitizeTerminal(matches[i].Title))
		}
		return 2
	}

	f := *target
	if g.JSON {
		if err := writeJSONOut(a.stdout, f); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	color := a.useColor()
	fmt.Fprintf(a.stdout, "%s\n", f.Title)
	fmt.Fprintf(a.stdout, "  ID:             %s\n", f.ID)
	fmt.Fprintf(a.stdout, "  Severity:       %s\n", colorSev(f.Severity, color))
	fmt.Fprintf(a.stdout, "  Status:         %s\n", colorStatus(string(f.Status), color))
	fmt.Fprintf(a.stdout, "  Category:       %s\n", f.Category)
	fmt.Fprintf(a.stdout, "  Host:           %s (%s)\n", joinOrDash([]string{f.Hostname}), f.HostID)
	fmt.Fprintf(a.stdout, "  Rule:           %s\n", joinOrDash([]string{f.RuleID}))
	fmt.Fprintf(a.stdout, "  Fingerprint:    %s\n", f.Fingerprint)
	if f.Port > 0 {
		fmt.Fprintf(a.stdout, "  Port:           %d %s\n", f.Port, joinOrDash([]string{f.Service}))
	} else if f.Service != "" {
		fmt.Fprintf(a.stdout, "  Service:        %s\n", f.Service)
	}
	if len(f.CVEIDs) > 0 {
		fmt.Fprintf(a.stdout, "  CVEs:           %s\n", strings.Join(f.CVEIDs, ", "))
	}
	printTime := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.Format(time.RFC3339)
	}
	fmt.Fprintf(a.stdout, "  First seen:     %s\n", printTime(f.FirstSeenAt))
	fmt.Fprintf(a.stdout, "  Last seen:      %s\n", printTime(f.LastSeenAt))
	fmt.Fprintln(a.stdout)

	fmt.Fprintln(a.stdout, "NIST 800-53 Controls & FedRAMP ConMon SLA")
	fmt.Fprintf(a.stdout, "  Controls:       %s\n", joinOrDash(f.Controls))
	due := "-"
	if f.SLADueAt != nil {
		due = f.SLADueAt.Format("2006-01-02")
	}
	fmt.Fprintf(a.stdout, "  SLA:            %d days, due %s, status %s, KEV=%t\n",
		f.SLADays, due, joinOrDash([]string{f.SLAStatus}), f.KEV)
	fmt.Fprintln(a.stdout)

	if len(f.ToxicFactors) > 0 {
		fmt.Fprintln(a.stdout, "Attack Path Chain")
		fmt.Fprintf(a.stdout, "  %s\n", strings.Join(f.ToxicFactors, " → "))
		fmt.Fprintln(a.stdout)
	}

	fmt.Fprintln(a.stdout, "Description")
	fmt.Fprintf(a.stdout, "  %s\n", f.Description)
	fmt.Fprintln(a.stdout)

	if f.Remediation != "" {
		fmt.Fprintln(a.stdout, "Remediation")
		fmt.Fprintf(a.stdout, "  %s\n", f.Remediation)
	}
	if f.RemediationCmd != "" {
		fmt.Fprintf(a.stdout, "  Command: %s\n", f.RemediationCmd)
	}
	if f.Remediation != "" || f.RemediationCmd != "" {
		fmt.Fprintln(a.stdout)
	}

	if len(f.Evidence) > 0 {
		fmt.Fprintln(a.stdout, "Evidence")
		keys := make([]string, 0, len(f.Evidence))
		for k := range f.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(a.stdout, "  %s=%v\n", k, f.Evidence[k])
		}
		fmt.Fprintln(a.stdout)
	}

	if s := f.Suppression; s != nil {
		fmt.Fprintln(a.stdout, "Suppressed")
		fmt.Fprintf(a.stdout, "  Reason:     %s\n", s.Reason)
		fmt.Fprintf(a.stdout, "  Created by: %s\n", joinOrDash([]string{s.CreatedBy}))
		if s.ExpiresAt != nil {
			fmt.Fprintf(a.stdout, "  Expires:    %s\n", s.ExpiresAt.Format(time.RFC3339))
		} else {
			fmt.Fprintln(a.stdout, "  Expires:    never")
		}
	}
	return 0
}

func (a *cliApp) cmdSuppress(args []string, g globalFlags) int {
	p := a.newParser("suppress", &g)
	fpFlag := p.fs.String("fingerprint", "", "finding fingerprint")
	reason := p.fs.String("reason", "", "suppression reason (required)")
	host := p.fs.String("host", "", "optional hostname or id")
	ttl := p.fs.String("ttl", "", "optional lifetime such as 24h or 7d")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}

	fpFlagSet, ttlSet := false, false
	p.fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "fingerprint":
			fpFlagSet = true
		case "ttl":
			ttlSet = true
		}
	})

	fp := strings.TrimSpace(*fpFlag)
	if len(pos) > 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog suppress <fingerprint> --reason <text> [--host <host>] [--ttl <dur>]")
		return 2
	}
	if len(pos) == 1 && fpFlagSet {
		fmt.Fprintln(a.stderr, "provide the fingerprint either as an argument or via --fingerprint, not both")
		return 2
	}
	if ttlSet && strings.TrimSpace(*ttl) == "" {
		fmt.Fprintln(a.stderr, "--ttl must not be empty")
		return 2
	}
	if len(pos) == 1 {
		fp = strings.TrimSpace(pos[0])
	}
	if fp == "" {
		fmt.Fprintln(a.stderr, "usage: vulnfrog suppress <fingerprint> --reason <text> [--host <host>] [--ttl <dur>]")
		return 2
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(a.stderr, "--reason is required")
		return 2
	}

	ttlHours := 0
	if strings.TrimSpace(*ttl) != "" {
		h, err := parseTTLHours(*ttl)
		if err != nil {
			return a.errf("%v", err)
		}
		ttlHours = h
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hostID := ""
	if strings.TrimSpace(*host) != "" {
		hostID, err = c.ResolveHostID(ctx, *host)
		if err != nil {
			return a.errf("%v", err)
		}
	}
	if err := c.SuppressFinding(ctx, fp, *reason, hostID, ttlHours); err != nil {
		return a.errf("cannot suppress finding: %v", err)
	}

	if g.JSON {
		out := struct {
			OK           bool   `json:"ok"`
			Fingerprint  string `json:"fingerprint"`
			Reason       string `json:"reason"`
			HostID       string `json:"host_id"`
			ExpiresHours int    `json:"expires_hours"`
		}{true, fp, *reason, hostID, ttlHours}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	if ttlHours > 0 {
		fmt.Fprintf(a.stdout, "Suppressed %s for %dh (%s)\n", fp, ttlHours, *reason)
	} else {
		fmt.Fprintf(a.stdout, "Suppressed %s indefinitely (%s)\n", fp, *reason)
	}
	return 0
}

func (a *cliApp) cmdUnsuppress(args []string, g globalFlags) int {
	p := a.newParser("unsuppress", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog unsuppress <fingerprint>")
		return 2
	}
	fp := strings.TrimSpace(pos[0])
	if fp == "" {
		fmt.Fprintln(a.stderr, "fingerprint must not be empty")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.UnsuppressFinding(context.Background(), fp); err != nil {
		return a.errf("cannot unsuppress finding: %v", err)
	}

	if g.JSON {
		out := struct {
			OK          bool   `json:"ok"`
			Fingerprint string `json:"fingerprint"`
		}{true, fp}
		if err := writeJSONOut(a.stdout, out); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Unsuppressed %s\n", fp)
	return 0
}

func triageVerdictLabel(v models.TriageVerdict) string {
	switch v {
	case models.VerdictExploitableNow:
		return "EXPLOITABLE NOW"
	case models.VerdictInternalOnly:
		return "INTERNAL ONLY"
	case models.VerdictPresentMitigated:
		return "PRESENT MITIGATED"
	case models.VerdictUnknown:
		return "UNKNOWN"
	case models.VerdictNotAffected:
		return "NOT AFFECTED"
	default:
		return strings.ToUpper(string(v))
	}
}

func triageVerdictRank(v models.TriageVerdict) int {
	switch v {
	case models.VerdictExploitableNow:
		return 0
	case models.VerdictInternalOnly:
		return 1
	case models.VerdictPresentMitigated:
		return 2
	case models.VerdictUnknown:
		return 3
	case models.VerdictNotAffected:
		return 4
	default:
		return 5
	}
}

func triageAssetLabel(asset models.TriageMatchedAsset) string {
	parts := make([]string, 0, 4)
	kind := strings.TrimSpace(asset.Kind)
	name := strings.TrimSpace(asset.Name)
	label := ""
	switch {
	case kind != "" && name != "":
		label = kind + ":" + name
	case kind != "":
		label = kind
	case name != "":
		label = name
	}
	if label != "" {
		if asset.Version != "" {
			label += "@" + asset.Version
		}
		if asset.FixedVersion != "" {
			label += "→" + asset.FixedVersion
		}
		parts = append(parts, label)
	}
	if asset.ContainerName != "" {
		parts = append(parts, "container="+asset.ContainerName)
	}
	if asset.Image != "" {
		parts = append(parts, "image="+asset.Image)
	}
	if asset.Port > 0 {
		parts = append(parts, fmt.Sprintf("port=%d", asset.Port))
	}
	if asset.BindAddress != "" {
		parts = append(parts, "bind="+asset.BindAddress)
	}
	if asset.Firewall != "" {
		parts = append(parts, "fw="+asset.Firewall)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func (a *cliApp) cmdTriage(args []string, g globalFlags) int {
	p := a.newParser("triage", &g)
	cve := p.fs.String("cve", "", "CVE identifier")
	pkg := p.fs.String("package", "", "package name")
	versionLT := p.fs.String("version-lt", "", "match versions lower than this")
	image := p.fs.String("image", "", "container image")
	service := p.fs.String("service", "", "service name")
	port := p.fs.Int("port", 0, "listening port")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}

	cveFlagSet := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "cve" {
			cveFlagSet = true
		}
	})

	req := models.TriageRequest{
		CVEID:     strings.TrimSpace(*cve),
		Package:   strings.TrimSpace(*pkg),
		VersionLT: strings.TrimSpace(*versionLT),
		Image:     strings.TrimSpace(*image),
		Service:   strings.TrimSpace(*service),
		Port:      *port,
	}
	if len(pos) > 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog triage [CVE-ID] [--cve id] [--package name] [--version-lt ver] [--image ref] [--service name] [--port n]")
		return 2
	}
	if len(pos) == 1 && cveFlagSet {
		fmt.Fprintln(a.stderr, "provide the CVE either as an argument or via --cve, not both")
		return 2
	}
	if len(pos) == 1 && req.CVEID == "" {
		req.CVEID = strings.TrimSpace(pos[0])
	}
	if req.VersionLT != "" && req.Package == "" {
		fmt.Fprintln(a.stderr, "--version-lt requires --package")
		return 2
	}
	if req.Port < 0 || req.Port > 65535 {
		fmt.Fprintln(a.stderr, "--port must be between 1 and 65535")
		return 2
	}
	if req.CVEID == "" && req.Package == "" && req.Image == "" && req.Service == "" && req.Port <= 0 {
		fmt.Fprintln(a.stderr, "at least one selector is required: CVE-ID, --cve, --package, --image, --service, or --port")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.Triage(context.Background(), req)
	if err != nil {
		return a.errf("triage failed: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}

	color := a.useColor()
	if adv := resp.Advisory; adv != nil {
		fmt.Fprintf(a.stdout, "%s  [%s]\n", adv.ID, colorSev(adv.Severity, color))
		if adv.CVSSScore > 0 || adv.CVSSVector != "" {
			fmt.Fprintf(a.stdout, "  CVSS:       %.1f %s\n", adv.CVSSScore, joinOrDash([]string{adv.CVSSVector}))
		}
		if adv.KEV {
			fmt.Fprintf(a.stdout, "  KEV:        YES (%s)\n", joinOrDash([]string{adv.KEVDateAdded}))
		} else {
			fmt.Fprintln(a.stdout, "  KEV:        no")
		}
		if adv.EPSSScore > 0 || adv.EPSSPercentile > 0 {
			fmt.Fprintf(a.stdout, "  EPSS:       %.3f (%.0f%% percentile)\n", adv.EPSSScore, adv.EPSSPercentile*100)
		}
		if len(adv.FixedVersions) > 0 {
			fmt.Fprintf(a.stdout, "  Fixed:      %s\n", strings.Join(adv.FixedVersions, ", "))
		}
		fmt.Fprintf(a.stdout, "  Summary:    %s\n", adv.Summary)
		fmt.Fprintln(a.stdout)
	}

	s := resp.Summary
	fmt.Fprintf(a.stdout, "Verdicts  %d EXPLOITABLE NOW / %d INTERNAL ONLY / %d PRESENT MITIGATED / %d UNKNOWN / %d NOT AFFECTED (%d hosts)\n",
		s.ExploitableNow, s.InternalOnly, s.PresentMitigated, s.Unknown, s.NotAffected, s.TotalHosts)
	fmt.Fprintln(a.stdout)

	for _, w := range resp.Warnings {
		fmt.Fprintf(a.stdout, "WARNING: %s\n", w)
	}
	if len(resp.Warnings) > 0 {
		fmt.Fprintln(a.stdout)
	}

	hosts := make([]models.TriageHostResult, len(resp.Hosts))
	copy(hosts, resp.Hosts)
	sort.SliceStable(hosts, func(i, j int) bool {
		ri, rj := triageVerdictRank(hosts[i].Verdict), triageVerdictRank(hosts[j].Verdict)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(hosts[i].Hostname) < strings.ToLower(hosts[j].Hostname)
	})

	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		evidence := make([]string, 0, len(h.Reasons)+len(h.MatchedAssets))
		evidence = append(evidence, h.Reasons...)
		for _, asset := range h.MatchedAssets {
			evidence = append(evidence, triageAssetLabel(asset))
		}
		hostname := h.Hostname
		if strings.TrimSpace(hostname) == "" {
			hostname = h.HostID
		}
		rows = append(rows, []string{
			hostname,
			triageVerdictLabel(h.Verdict),
			joinOrDash(h.Amplifiers),
			truncateText(joinOrDash(evidence), 60),
			truncateText(joinOrDash([]string{h.Remediation}), 50),
		})
	}
	writeTable(a.stdout, []string{"HOST", "VERDICT", "AMPLIFIERS", "EVIDENCE / ASSETS", "PATCH / ACTION"}, rows)

	urgent := make([]models.TriageHostResult, 0)
	for _, h := range hosts {
		if h.Verdict == models.VerdictExploitableNow || h.Verdict == models.VerdictInternalOnly {
			urgent = append(urgent, h)
		}
	}
	if len(urgent) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Patch / Remediation")
		for _, h := range urgent {
			fmt.Fprintf(a.stdout, "  %s [%s]: %s\n", h.Hostname, triageVerdictLabel(h.Verdict), joinOrDash([]string{h.Remediation}))
		}
	}
	return 0
}

func (a *cliApp) cmdInventory(args []string, g globalFlags) int {
	p := a.newParser("inventory", &g)
	q := p.fs.String("q", "", "search query")
	host := p.fs.String("host", "", "filter by hostname or id")
	publicOnly := p.fs.Bool("public-only", false, "only public listeners")
	limit := p.fs.Int("limit", 100, "maximum items to return")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog inventory <packages|containers|services> [--q text] [--host host] [--public-only] [--limit n]")
		return 2
	}
	if *limit < 1 {
		fmt.Fprintln(a.stderr, "--limit must be at least 1")
		return 2
	}
	kind := strings.ToLower(strings.TrimSpace(pos[0]))
	if kind != "packages" && kind != "containers" && kind != "services" {
		fmt.Fprintf(a.stderr, "unknown inventory type %q (want packages, containers, or services)\n", pos[0])
		return 2
	}
	if *publicOnly && kind == "packages" {
		fmt.Fprintln(a.stderr, "--public-only is only supported for containers and services")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hostID := ""
	if strings.TrimSpace(*host) != "" {
		hostID, err = c.ResolveHostID(ctx, *host)
		if err != nil {
			return a.errf("%v", err)
		}
	}

	switch kind {
	case "packages":
		resp, err := c.InventoryPackages(ctx, hostID, *q, *limit)
		if err != nil {
			return a.errf("cannot load inventory packages: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, resp); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, pkg := range resp.Items {
			source := pkg.Source
			if pkg.ContainerName != "" {
				source += " (" + pkg.ContainerName + ")"
			}
			rows = append(rows, []string{
				pkg.Hostname,
				joinOrDash([]string{source}),
				pkg.Name,
				pkg.Version,
				pkg.Ecosystem,
				pkg.Manager,
			})
		}
		writeTable(a.stdout, []string{"HOST", "SOURCE", "PACKAGE", "VERSION", "ECOSYSTEM", "MANAGER"}, rows)
		fmt.Fprintf(a.stdout, "\nTotal: %d packages\n", resp.Total)

	case "containers":
		resp, err := c.InventoryContainers(ctx, hostID, *q, *publicOnly, *limit)
		if err != nil {
			return a.errf("cannot load inventory containers: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, resp); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, it := range resp.Items {
			flags := make([]string, 0, 4)
			if it.Privileged {
				flags = append(flags, "privileged")
			}
			if it.RunningAsRoot {
				flags = append(flags, "root")
			}
			if it.DockerSock {
				flags = append(flags, "docker.sock")
			}
			if it.HostNetwork {
				flags = append(flags, "host-network")
			}
			rows = append(rows, []string{
				it.Hostname,
				it.Name,
				it.Image,
				it.State,
				fmt.Sprintf("%t", it.Public),
				joinOrDash(flags),
			})
		}
		writeTable(a.stdout, []string{"HOST", "CONTAINER", "IMAGE", "STATE", "PUBLIC", "RISK FLAGS"}, rows)
		fmt.Fprintf(a.stdout, "\nTotal: %d containers\n", resp.Total)

	case "services":
		resp, err := c.InventoryServices(ctx, hostID, *q, *publicOnly, *limit)
		if err != nil {
			return a.errf("cannot load inventory services: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, resp); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, it := range resp.Items {
			ports := make([]string, 0, len(it.Ports))
			for _, port := range it.Ports {
				ports = append(ports, fmt.Sprintf("%d", port))
			}
			rows = append(rows, []string{
				it.Hostname,
				it.UnitName,
				joinOrDash([]string{it.ProcessName}),
				joinOrDash([]string{it.UserName}),
				fmt.Sprintf("%t", it.Active),
				fmt.Sprintf("%t", it.Public),
				joinOrDash([]string{strings.Join(ports, ",")}),
			})
		}
		writeTable(a.stdout, []string{"HOST", "UNIT", "PROCESS", "USER", "ACTIVE", "PUBLIC", "PORTS"}, rows)
		fmt.Fprintf(a.stdout, "\nTotal: %d services\n", resp.Total)
	}
	return 0
}
