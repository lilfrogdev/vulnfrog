package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func (a *cliApp) cmdCompliance(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "frameworks":
			return a.cmdComplianceFrameworks(args[1:], g)
		case "evaluate":
			return a.cmdComplianceEvaluate(args[1:], g)
		case "evidence-pack":
			return a.cmdComplianceEvidencePack(args[1:], g)
		case "verify-pack":
			return a.cmdComplianceVerifyPack(args[1:], g)
		}
	}
	p := a.newParser("compliance", &g)
	out := p.fs.String("out", "", "write output to a file")
	includeVerified := p.fs.Bool("include-verified", false, "include verified closure rows")
	columns := p.fs.String("columns", "", "comma-separated POA&M columns")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	mode := "summary"
	if len(pos) > 0 {
		mode = strings.ToLower(strings.TrimSpace(pos[0]))
	}
	switch mode {
	case "summary", "poam", "oscal":
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path] [--tag k=v]")
		return 2
	}
	if len(pos) > 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path] [--tag k=v]")
		return 2
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if (mode != "poam" && visited["columns"]) || (mode == "summary" && visited["include-verified"]) {
		return a.usagef("--columns is only valid with poam and --include-verified is not valid with summary")
	}
	var cols []string
	if visited["columns"] {
		var err error
		if cols, err = compliance.ValidatePOAMColumns(strings.Split(*columns, ",")); err != nil {
			return a.usagef("%v", err)
		}
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch mode {
	case "summary":
		summary, err := c.ComplianceSummaryWithSLA(ctx, tagFilters...)
		if err != nil {
			return a.errf("compliance summary: %v", err)
		}
		if g.JSON {
			var buf bytes.Buffer
			if err := writeJSONOut(&buf, summary); err != nil {
				return a.errf("encode compliance summary: %v", err)
			}
			return a.opsEmitBytes("compliance summary", buf.Bytes(), *out)
		}
		var text bytes.Buffer
		opsRenderComplianceSummaryWithSLA(&text, summary, a.useColor(), time.Now().UTC())
		return a.opsEmitText(text.String(), *out)
	case "poam", "oscal":
		var data []byte
		var format string
		if mode == "poam" {
			data, err = c.CompliancePOAMCSVWithOptions(ctx, *includeVerified, cols, tagFilters...)
			format = "poam_csv"
		} else {
			data, err = c.ComplianceOSCALWithOptions(ctx, *includeVerified, tagFilters...)
			format = "oscal"
		}
		if err != nil {
			return a.errf("compliance %s: %v", mode, err)
		}
		if *out == "" {
			if _, err := a.stdout.Write(data); err != nil {
				return a.errf("write output: %v", err)
			}
			return 0
		}
		if err := os.WriteFile(*out, data, 0o600); err != nil {
			return a.errf("write %s: %v", *out, err)
		}
		if err := os.Chmod(*out, 0o600); err != nil {
			return a.errf("secure %s: %v", *out, err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{
				"ok":     true,
				"format": format,
				"out":    *out,
				"bytes":  len(data),
			}); err != nil {
				return a.errf("encode confirmation: %v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Wrote %s to %s (%s)\n", format, *out, formatBytes(int64(len(data))))
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path] [--tag k=v]")
		return 2
	}
}

func opsRenderComplianceSummary(w io.Writer, s models.ComplianceSummary, color bool, now time.Time) {
	opsRenderComplianceSummaryWithSLA(w, ComplianceSummaryResponse{ComplianceSummary: s}, color, now)
}

func opsRenderComplianceSummaryWithSLA(w io.Writer, resp ComplianceSummaryResponse, color bool, now time.Time) {
	s := resp.ComplianceSummary
	fmt.Fprintln(w, "Compliance Readiness")
	fmt.Fprintf(w, "  Baseline:           %s\n", s.Baseline)
	fmt.Fprintf(w, "  FedRAMP mode:       %s\n", opsYesNo(s.FedRAMPMode))
	fmt.Fprintf(w, "  Readiness score:    %d%%\n", s.ReadinessScore)
	fmt.Fprintf(w, "  Control pass rate:  %d%%\n", s.ControlPassRate)
	if s.AssessmentStatus != "" {
		fmt.Fprintf(w, "  Assessment status:  %s\n", s.AssessmentStatus)
	}
	fmt.Fprintf(w, "  Observed hosts:     %d/%d (%.1f%%)\n", s.ObservedHosts, s.TotalHosts, s.CoveragePercent)
	fmt.Fprintf(w, "  Unknown controls:   %d\n", s.UnknownControls)
	if s.NotApplicableControls > 0 {
		fmt.Fprintf(w, "  Not applicable:     %d\n", s.NotApplicableControls)
	}
	fmt.Fprintf(w, "  FIPS-ready hosts:   %d/%d\n", s.FleetFIPSReady, s.TotalHosts)
	fmt.Fprintf(w, "  auditd-ready hosts: %d/%d\n", s.FleetAuditdReady, s.TotalHosts)
	fmt.Fprintln(w)

	fmt.Fprintln(w, "NIST 800-53 Rev 5 Control Families")
	if len(s.ControlFamilies) == 0 {
		fmt.Fprintln(w, "  (no control family data)")
	} else {
		rows := make([][]string, 0, len(s.ControlFamilies))
		for _, f := range s.ControlFamilies {
			rows = append(rows, []string{
				f.Family,
				f.Name,
				colorStatus(f.Status, color),
				strconv.Itoa(f.OpenFindings),
				strconv.Itoa(f.Critical),
				strconv.Itoa(f.High),
				strconv.Itoa(f.Medium),
				strconv.Itoa(f.Low),
			})
		}
		writeTable(w, []string{"FAMILY", "NAME", "STATUS", "OPEN", "CRIT", "HIGH", "MED", "LOW"}, rows)
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "FedRAMP ConMon SLAs")
	if resp.CustomSLAs {
		sla := resp.SLASchedule
		fmt.Fprintf(w, "  Custom SLAs active: KEV=%dd Critical=%dd High=%dd Medium=%dd Low=%dd DueSoon=%dd\n", sla.KEV, sla.Critical, sla.High, sla.Medium, sla.Low, sla.DueSoon)
	}
	fmt.Fprintf(w, "  Total open: %d  Overdue: %d  Due soon: %d  On track: %d  KEV open: %d\n",
		s.SLA.TotalOpen, s.SLA.Overdue, s.SLA.DueSoon, s.SLA.OnTrack, s.SLA.KEVOpen)
	if len(s.SLAItems) == 0 {
		fmt.Fprintln(w, "  (no SLA items)")
	} else {
		limit := len(s.SLAItems)
		if limit > 10 {
			limit = 10
		}
		rows := make([][]string, 0, limit)
		for _, item := range s.SLAItems[:limit] {
			due := ""
			if !item.SLADueAt.IsZero() {
				due = item.SLADueAt.UTC().Format("2006-01-02")
			}
			finding := models.Finding{
				Severity:  item.Severity,
				KEV:       item.KEV,
				SLAStatus: item.SLAStatus,
			}
			if !item.SLADueAt.IsZero() {
				due := item.SLADueAt
				finding.SLADueAt = &due
			}
			rows = append(rows, []string{
				item.POAMID,
				item.Hostname,
				colorSev(item.Severity, color),
				formatSLA(finding, now),
				due,
				strings.Join(item.Controls, ", "),
				truncateText(item.Title, 48),
			})
		}
		writeTable(w, []string{"POAM ID", "HOST", "SEV", "SLA", "DUE", "CONTROLS", "TITLE"}, rows)
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "Host Compliance Matrix")
	if len(s.HostMatrix) == 0 {
		fmt.Fprintln(w, "  (no host compliance data)")
		return
	}
	rows := make([][]string, 0, len(s.HostMatrix))
	for _, row := range s.HostMatrix {
		mac := strings.TrimSpace(row.MACFramework + "/" + row.MACMode)
		if mac == "/" || mac == "" {
			mac = "-"
		}
		rows = append(rows, []string{
			row.Hostname,
			opsYesNo(row.FIPSEnabled),
			opsYesNo(row.AuditdActive),
			mac,
			opsYesNo(row.TimeSyncActive),
			opsYesNo(row.AutoUpdatesEnabled),
			fmt.Sprintf("%d/%d", row.PassCount, row.TotalChecks),
		})
	}
	writeTable(w, []string{"HOST", "FIPS", "AUDITD", "MAC", "TIME", "UPDATES", "PASS"}, rows)
}

func (a *cliApp) cmdLogs(args []string, g globalFlags) int {
	p := a.newParser("logs", &g)
	host := p.fs.String("host", "", "filter by host name or ID")
	source := p.fs.String("source", "", "filter by log source")
	category := p.fs.String("category", "", "filter by category")
	severity := p.fs.String("severity", "", "filter by severity")
	q := p.fs.String("q", "", "free-text search")
	since := p.fs.String("since", "", "time window (e.g. 24h, 7d, RFC3339)")
	cursor := p.fs.String("cursor", "", "continue from a previous page")
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog logs [--host h] [--source s] [--category c] [--severity sev] [--q text] [--since dur] [--limit n] [--cursor token]")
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
			return a.errf("resolve host: %v", err)
		}
	}
	res, err := c.QueryLogs(ctx, hostID, *source, *category, *severity, *q, *since, *limit, *cursor)
	if err != nil {
		return a.errf("query logs: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode logs: %v", err)
		}
		return 0
	}

	a.warnLogSearch("log search", res.Partial, res.Truncated, res.Warnings, res.NextCursor)
	rows := make([][]string, 0, len(res.Events))
	for _, e := range res.Events {
		actor := e.Actor
		if actor == "" {
			actor = e.SrcIP
		}
		if actor == "" {
			actor = "-"
		}
		rows = append(rows, []string{
			opsTime(e.Timestamp),
			e.Hostname,
			e.Source,
			colorSev(e.Severity, a.useColor()),
			e.Category,
			actor,
			truncateText(e.Message, 80),
		})
	}
	writeTable(a.stdout, []string{"TIME", "HOST", "SOURCE", "SEV", "CATEGORY", "ACTOR/IP", "MESSAGE"}, rows)
	driver := res.Stats.Driver
	if driver == "" {
		driver = "-"
	}
	fmt.Fprintf(a.stdout, "Archive: driver=%s  events=%d/%d  partitions=%d  disk=%s\n",
		driver, len(res.Events), res.Total, res.Stats.PartitionCount, formatBytes(res.Stats.DiskBytes))
	return 0
}

func (a *cliApp) cmdFIM(args []string, g globalFlags) int {
	p := a.newParser("fim", &g)
	host := p.fs.String("host", "", "filter by host name or ID")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog fim [--host h]")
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
			return a.errf("resolve host: %v", err)
		}
	}
	res, err := c.FIMStatus(ctx, hostID)
	if err != nil {
		return a.errf("fim status: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode fim: %v", err)
		}
		return 0
	}

	s := res.Summary
	fmt.Fprintf(a.stdout, "FIM: hosts=%d  monitored=%d  verified=%d  modified=%d  alerts=%d  recent_changes=%d\n",
		s.TotalHosts, s.MonitoredFiles, s.VerifiedFiles, s.ChangedFiles, s.AlertFiles, s.RecentChanges)
	fmt.Fprintln(a.stdout)

	if len(res.Hosts) > 0 {
		rows := make([][]string, 0, len(res.Hosts))
		for _, h := range res.Hosts {
			rows = append(rows, []string{
				h.Hostname,
				string(h.HostStatus),
				strconv.Itoa(h.MonitoredFiles),
				strconv.Itoa(h.VerifiedFiles),
				strconv.Itoa(h.ChangedFiles),
				strconv.Itoa(h.AlertFiles),
				strconv.Itoa(h.MissingFiles),
			})
		}
		writeTable(a.stdout, []string{"HOST", "STATUS", "MONITORED", "VERIFIED", "CHANGED", "ALERT", "MISSING"}, rows)
		fmt.Fprintln(a.stdout)
	}

	attention := make([][]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		if strings.EqualFold(e.Status, "verified") {
			continue
		}
		status := strings.TrimSpace(e.Status)
		if status == "" && !e.Exists {
			status = "missing"
		}
		sha := e.SHA256
		if sha == "" {
			sha = "-"
		} else {
			sha = truncateText(sha, 16)
		}
		attention = append(attention, []string{
			e.Hostname,
			status,
			e.Path,
			e.Mode,
			e.LastChange,
			sha,
		})
	}
	if len(attention) == 0 {
		if len(res.Entries) > 0 || res.Summary.MonitoredFiles == 0 {
			fmt.Fprintln(a.stdout, "All monitored files verified")
		} else {
			fmt.Fprintln(a.stdout, "No per-file FIM entries returned")
		}
	} else {
		writeTable(a.stdout, []string{"HOST", "STATUS", "PATH", "MODE", "CHANGE", "SHA256"}, attention)
	}

	if len(res.RecentChanges) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "Recent FIM Changes")
		rows := make([][]string, 0, len(res.RecentChanges))
		for _, ev := range res.RecentChanges {
			rows = append(rows, []string{
				opsTime(ev.CreatedAt),
				ev.Hostname,
				ev.Kind,
				colorSev(ev.Severity, a.useColor()),
				truncateText(ev.Title, 60),
			})
		}
		writeTable(a.stdout, []string{"TIME", "HOST", "KIND", "SEV", "TITLE"}, rows)
	}
	return 0
}

func (a *cliApp) cmdRuntime(args []string, g globalFlags) int {
	p := a.newParser("runtime", &g)
	host := p.fs.String("host", "", "filter by host name or ID")
	kind := p.fs.String("kind", "", "filter by event kind")
	severity := p.fs.String("severity", "", "filter by severity")
	rule := p.fs.String("rule", "", "filter by rule ID")
	q := p.fs.String("q", "", "free-text search")
	since := p.fs.String("since", "", "time window (e.g. 24h, 7d, RFC3339)")
	cursor := p.fs.String("cursor", "", "continue from a previous page")
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog runtime [--host h] [--kind k] [--severity sev] [--rule id] [--q text] [--since dur] [--limit n] [--cursor token]")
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
			return a.errf("resolve host: %v", err)
		}
	}
	summary, err := c.RuntimeSummary(ctx, hostID)
	if err != nil {
		return a.errf("runtime summary: %v", err)
	}
	events, err := c.RuntimeEvents(ctx, hostID, *kind, *severity, *rule, *q, *since, *limit, *cursor)
	if err != nil {
		return a.errf("runtime events: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"summary": summary, "events": events}); err != nil {
			return a.errf("encode runtime: %v", err)
		}
		return 0
	}

	a.warnLogSearch("runtime summary", summary.Partial, summary.Truncated, summary.Warnings, "")
	a.warnLogSearch("runtime events", events.Partial, events.Truncated, events.Warnings, events.NextCursor)
	m := summary.SeverityCounts
	fmt.Fprintf(a.stdout, "Active Sensors: %d/%d  Log Driver: %s  Total Events: %d  Detections: crit=%d high=%d med=%d low=%d\n",
		summary.ActiveSensors, summary.TotalHosts, summary.LogDriver, summary.TotalEvents,
		m.Critical, m.High, m.Medium, m.Low)
	fmt.Fprintln(a.stdout)

	fmt.Fprintln(a.stdout, "Fleet eBPF Sensors")
	if len(summary.Hosts) == 0 {
		fmt.Fprintln(a.stdout, "  (no hosts)")
	} else {
		rows := make([][]string, 0, len(summary.Hosts))
		for _, h := range summary.Hosts {
			rows = append(rows, []string{
				h.Hostname,
				string(h.HostStatus),
				h.Sensor.Mode,
				opsYesNo(h.Sensor.Active),
				opsYesNo(h.Sensor.BTFAvailable),
				h.Kernel,
				strconv.Itoa(h.OpenDetections),
			})
		}
		writeTable(a.stdout, []string{"HOST", "STATUS", "MODE", "ACTIVE", "BTF", "KERNEL", "OPEN DETECTIONS"}, rows)
	}
	fmt.Fprintln(a.stdout)

	if len(summary.MITREBreakdown) > 0 {
		fmt.Fprintln(a.stdout, "MITRE ATT&CK Breakdown")
		rows := make([][]string, 0, len(summary.MITREBreakdown))
		for _, c := range summary.MITREBreakdown {
			rows = append(rows, []string{
				c.Technique,
				c.RuleID,
				colorSev(c.Severity, a.useColor()),
				strconv.Itoa(c.Count),
				truncateText(c.RuleTitle, 48),
			})
		}
		writeTable(a.stdout, []string{"TECHNIQUE", "RULE", "SEV", "COUNT", "TITLE"}, rows)
		fmt.Fprintln(a.stdout)
	}

	fmt.Fprintln(a.stdout, "Runtime Event Stream")
	if len(events.Events) == 0 {
		fmt.Fprintln(a.stdout, "  (no runtime events)")
		return 0
	}
	rows := make([][]string, 0, len(events.Events))
	for _, ev := range events.Events {
		mitre := ev.MITRETechnique
		if mitre == "" {
			mitre = "-"
		}
		ruleID := ev.RuleID
		if ruleID == "" {
			ruleID = "-"
		}
		rows = append(rows, []string{
			opsTime(ev.Timestamp),
			ev.Hostname,
			ev.Kind,
			colorSev(ev.Severity, a.useColor()),
			mitre,
			ruleID,
			ev.Comm,
			truncateText(opsRuntimeDetail(ev), 64),
		})
	}
	writeTable(a.stdout, []string{"TIME", "HOST", "KIND", "SEV", "MITRE", "RULE", "PROCESS", "DETAIL"}, rows)
	fmt.Fprintf(a.stdout, "Showing %d/%d events (driver=%s)\n", len(events.Events), events.Total, events.Stats.Driver)
	return 0
}

func (a *cliApp) warnLogSearch(label string, partial, truncated bool, warnings []string, cursor string) {
	if !partial && !truncated && len(warnings) == 0 {
		return
	}
	fmt.Fprintf(a.stderr, "WARNING: %s (partial=%t, truncated=%t)\n", label, partial, truncated)
	for _, warning := range warnings {
		fmt.Fprintln(a.stderr, warning)
	}
	if cursor != "" {
		fmt.Fprintf(a.stderr, "Next cursor: %s\n", cursor)
	}
}

func opsRuntimeDetail(ev models.RuntimeEvent) string {
	parts := make([]string, 0, 4)
	if ev.Exe != "" {
		parts = append(parts, ev.Exe)
	}
	if ev.Args != "" {
		parts = append(parts, ev.Args)
	}
	if ev.FilePath != "" {
		parts = append(parts, ev.FilePath)
	}
	if ev.DestIP != "" {
		dest := ev.DestIP
		if ev.DestPort != 0 {
			dest = net.JoinHostPort(ev.DestIP, strconv.Itoa(int(ev.DestPort)))
		}
		parts = append(parts, dest)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func splitEnrollSSHSubcommand(args []string) ([]string, bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return nil, false
		}
		if len(arg) < 2 || arg[0] != '-' {
			return append(args[:i:i], args[i+1:]...), strings.EqualFold(arg, "ssh")
		}
		name, inline := flagTokenName(arg)
		if name == "json" {
			continue
		}
		if name != "url" && name != "key" && name != "workspace" && name != "client-tls-min-version" {
			return nil, false
		}
		if !inline {
			i++
		}
	}
	return nil, false
}

func (a *cliApp) cmdEnroll(args []string, g globalFlags) int {
	if subArgs, ok := splitEnrollSSHSubcommand(args); ok {
		return a.cmdEnrollSSH(subArgs, g)
	}
	p := a.newParser("enroll", &g)
	label := p.fs.String("label", "", "token label")
	ttl := p.fs.String("ttl", "15m", "token lifetime (e.g. 15m, 1h, 24h, 7d; max 168h)")
	status := p.fs.String("status", "pending", "pairing status filter (pending, approved, rejected, consumed, all)")
	enableLogs := p.fs.Bool("enable-logs", false, "enable the logs collector in the generated command")
	enableEBPF := p.fs.Bool("enable-ebpf", true, "enable the eBPF sensor in the generated command")
	disableEBPF := p.fs.Bool("disable-ebpf", false, "disable the eBPF sensor in the generated command")
	useToken := p.fs.Bool("token", false, "mint a one-time enrollment token for the generated command")
	wait := p.fs.Bool("wait", false, "with approve, wait up to 20s for the host's first snapshot and print risk brief")
	var canaryPaths, fimPaths opsPathFlags
	p.fs.Var(&canaryPaths, "canary-path", "canary path for the generated command (repeatable)")
	p.fs.Var(&fimPaths, "fim-path", "FIM path for the generated command (repeatable)")
	var commandTags cliTagFlags
	p.fs.Var(&commandTags, "tag", "host tag for the generated command (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog enroll <create|command|ssh|list|pending|approve|reject> [flags]")
		return 2
	}
	if len(pos) == 0 {
		return usage()
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	switch sub {
	case "create", "command", "list", "pending", "approve", "reject":
	default:
		return usage()
	}
	if (sub == "create" || sub == "command" || sub == "list") && len(pos) > 1 {
		return usage()
	}
	if (sub == "approve" || sub == "reject") && len(pos) != 2 {
		return usage()
	}
	if sub == "pending" && len(pos) > 1 {
		return usage()
	}

	var ttlExplicit, enableExplicit, disableExplicit bool
	p.fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ttl":
			ttlExplicit = true
		case "enable-ebpf":
			enableExplicit = true
		case "disable-ebpf":
			disableExplicit = true
		}
	})
	if disableExplicit {
		if enableExplicit && *enableEBPF == *disableEBPF {
			return a.usagef("--enable-ebpf conflicts with --disable-ebpf")
		}
		*enableEBPF = !*disableEBPF
	}
	if sub == "create" && ttlExplicit && strings.TrimSpace(*ttl) == "" {
		fmt.Fprintln(a.stderr, "--ttl requires a value such as 15m, 1h, or 7d")
		return 2
	}

	c, cfg, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch sub {
	case "create":
		ttlMinutes, err := parseTTLMinutes(*ttl)
		if err != nil {
			return a.errf("%v", err)
		}
		serverURL := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
		installCmd, err := curlInstallCmd(serverURL + "/install.sh")
		if err != nil {
			return a.errf("%v", err)
		}
		resp, err := c.CreateEnrollmentToken(ctx, *label, ttlMinutes)
		if err != nil {
			return a.errf("create enrollment token: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, resp); err != nil {
				return a.errf("encode enrollment token: %v", err)
			}
			return 0
		}
		install := strings.TrimSpace(resp.InstallCommand)
		pair := strings.TrimSpace(resp.PairCommand)
		if install == "" && strings.TrimSpace(resp.RawToken) != "" {
			install = fmt.Sprintf("export VULNFROG_ENROLL_TOKEN=%s && %s | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh",
				opsShellQuote(resp.RawToken), installCmd)
		}
		if pair == "" {
			ws := strings.TrimSpace(resp.Token.WorkspaceID)
			if ws == "" {
				ws = strings.TrimSpace(g.Workspace)
			}
			if ws == "" {
				ws = strings.TrimSpace(cfg.Workspace)
			}
			pair = fmt.Sprintf("%s | sudo sh -s -- --pair", installCmd)
			if ws != "" && validCLWorkspaceID(ws) {
				pair += " --workspace " + opsShellQuote(ws)
			}
		}
		fmt.Fprintln(a.stdout, "Enrollment token created")
		fmt.Fprintf(a.stdout, "  Token ID:  %s\n", resp.Token.ID)
		fmt.Fprintf(a.stdout, "  Label:     %s\n", resp.Token.Label)
		fmt.Fprintf(a.stdout, "  Prefix:    %s\n", resp.Token.TokenPrefix)
		fmt.Fprintf(a.stdout, "  Expires:   %s\n", opsTime(resp.Token.ExpiresAt))
		fmt.Fprintln(a.stdout)
		if install != "" {
			fmt.Fprintln(a.stdout, "Enroll with a one-time token (secure)")
			fmt.Fprintf(a.stdout, "  %s\n", install)
			fmt.Fprintln(a.stdout)
		}
		fmt.Fprintln(a.stdout, "Zero-secret pairing (approve the host in the server)")
		fmt.Fprintf(a.stdout, "  %s\n", pair)
		fmt.Fprintln(a.stdout)
		if install != "" {
			fmt.Fprintln(a.stdout, "AI Agent Enrollment Prompt")
			fmt.Fprintln(a.stdout, "  You are an AI coding agent with SSH access to the target Linux server.")
			fmt.Fprintln(a.stdout, "  Enroll it with Vulnfrog by following these steps:")
			fmt.Fprintf(a.stdout, "  1. Run: %s\n", install)
		} else {
			fmt.Fprintln(a.stdout, "Install command unavailable: the server did not return a raw token.")
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, "AI Agent Enrollment Prompt")
			fmt.Fprintln(a.stdout, "  You are an AI coding agent with SSH access to the target Linux server.")
			fmt.Fprintln(a.stdout, "  Enroll it with Vulnfrog by following these steps:")
			fmt.Fprintln(a.stdout, "  1. Obtain the one-time enrollment token from the server operator.")
		}
		fmt.Fprintln(a.stdout, "  2. Verify the agent service: systemctl status vulnfrog-agent")
		fmt.Fprintln(a.stdout, "  3. Confirm the host is registered in the VulnFrog server (vulnfrog hosts).")
		fmt.Fprintln(a.stdout, "  Do not change any other system state.")
		return 0
	case "command":
		tags, err := models.ParseTagPairs(commandTags)
		if err != nil {
			return a.usagef("%v", err)
		}
		for _, path := range append(append([]string{}, canaryPaths...), fimPaths...) {
			if strings.TrimSpace(path) == "" {
				return a.usagef("enrollment paths must not be empty")
			}
			if strings.ContainsAny(path, "\r\n") {
				return a.usagef("enrollment paths must not contain newlines")
			}
		}
		serverURL := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
		if serverURL == "" {
			return a.errf("server URL not configured: run 'vulnfrog login <server-url>' or set VULNFROG_URL")
		}
		install, err := curlInstallCmd(serverURL + "/install.sh")
		if err != nil {
			return a.errf("%v", err)
		}
		ws := strings.TrimSpace(g.Workspace)
		if ws == "" {
			ws = strings.TrimSpace(cfg.Workspace)
		}
		if !*useToken {
			if cfg.APIKey != "" || cfg.AccessToken != "" {
				me, err := c.AuthMe(ctx)
				if err != nil {
					return a.errf("resolve workspace: %v", err)
				}
				ws = strings.TrimSpace(me.Principal.WorkspaceID)
				if !validCLWorkspaceID(ws) {
					return a.errf("invalid workspace %q returned by server", ws)
				}
			} else if ws != "" && !validCLWorkspaceID(ws) {
				return a.usagef("invalid workspace %q", ws)
			}
		}
		setup := opsEnrollSetupParts(!*useToken, *enableLogs, *enableEBPF, ws, canaryPaths, fimPaths, tags)
		result := map[string]any{"mode": "pair", "server_url": serverURL, "tags": tags}
		var command string
		if *useToken {
			ttlMinutes, err := parseTTLMinutes(*ttl)
			if err != nil {
				return a.errf("%v", err)
			}
			resp, err := c.CreateEnrollmentToken(ctx, *label, ttlMinutes)
			if err != nil {
				return a.errf("create enrollment token: %v", err)
			}
			raw := strings.TrimSpace(resp.RawToken)
			if raw == "" {
				return a.errf("server did not return a raw enrollment token")
			}
			shell := "sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh"
			if len(setup) > 0 {
				shell += " -s -- " + strings.Join(setup, " ")
			}
			command = "export VULNFROG_ENROLL_TOKEN=" + opsShellQuote(raw) + " && " + install + " | " + shell
			result["mode"] = "token"
			result["token_id"] = resp.Token.ID
			result["label"] = resp.Token.Label
			result["expires_at"] = opsTime(resp.Token.ExpiresAt)
		} else {
			command = install + " | sudo sh -s -- " + strings.Join(setup, " ")
		}
		result["command"] = command
		if g.JSON {
			if err := writeJSONOut(a.stdout, result); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, command)
		return 0
	case "list":
		tokens, err := c.ListEnrollmentTokens(ctx)
		if err != nil {
			return a.errf("list enrollment tokens: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"tokens": tokens}); err != nil {
				return a.errf("encode enrollment tokens: %v", err)
			}
			return 0
		}
		now := time.Now().UTC()
		rows := make([][]string, 0, len(tokens))
		for _, t := range tokens {
			state := "active"
			switch {
			case strings.TrimSpace(t.UsedByHost) != "":
				state = "used by " + t.UsedByHost
			case t.UsedAt != nil:
				state = "used"
			case !t.ExpiresAt.IsZero() && t.ExpiresAt.Before(now):
				state = "expired"
			}
			rows = append(rows, []string{
				t.ID,
				t.Label,
				t.TokenPrefix,
				opsTime(t.ExpiresAt),
				state,
			})
		}
		writeTable(a.stdout, []string{"ID", "LABEL", "PREFIX", "EXPIRES", "STATE"}, rows)
		return 0
	case "pending":
		pairings, err := c.ListPairings(ctx, *status)
		if err != nil {
			return a.errf("list pairings: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"pairings": pairings}); err != nil {
				return a.errf("encode pairings: %v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(pairings))
		for _, pairing := range pairings {
			rows = append(rows, []string{
				pairing.PairingCode,
				pairing.ID,
				pairing.Hostname,
				opsOSDistro(pairing.OS, pairing.Distro),
				pairing.Arch,
				string(pairing.Status),
				opsTime(pairing.ExpiresAt),
			})
		}
		writeTable(a.stdout, []string{"CODE", "ID", "HOSTNAME", "OS/DISTRO", "ARCH", "STATUS", "EXPIRES"}, rows)
		return 0
	case "approve":
		pairing, err := c.ApprovePairing(ctx, pos[1], g.Workspace)
		if err != nil {
			return a.errf("approve pairing: %v", err)
		}
		var observed bool
		var snapStatus string
		var brief *hostRiskBrief
		if *wait {
			resolveApprovedHost := func(pollCtx context.Context) string {
				code := strings.TrimSpace(pairing.PairingCode)
				if pairing.ID == "" && code == "" {
					return ""
				}
				pairings, err := c.ListPairings(pollCtx, "consumed")
				if err != nil {
					return ""
				}
				for _, p := range pairings {
					if ((pairing.ID != "" && p.ID == pairing.ID) || (pairing.ID == "" && strings.EqualFold(strings.TrimSpace(p.PairingCode), code))) && strings.TrimSpace(p.HostID) != "" {
						return strings.TrimSpace(p.HostID)
					}
				}
				return ""
			}
			var resolvedHostID string
			observed, snapStatus, resolvedHostID, brief = waitForHostSnapshotAndBrief(ctx, c, pairing.HostID, resolveApprovedHost, 20*time.Second, a.sleep)
			if resolvedHostID != "" && pairing.HostID == "" {
				pairing.HostID = resolvedHostID
			}
		}
		if g.JSON {
			out := map[string]any{"pairing": pairing}
			if *wait {
				out["first_snapshot_observed"] = observed
				out["first_snapshot_status"] = snapStatus
				if brief != nil {
					out["host_brief"] = brief
				}
			}
			if err := writeJSONOut(a.stdout, out); err != nil {
				return a.errf("encode pairing: %v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, "Pairing approved")
		opsPrintPairing(a.stdout, pairing)
		if *wait {
			printHostRiskBrief(a.stdout, "  ", "Initial scan", observed, snapStatus, brief)
			return 0
		}
		fmt.Fprintln(a.stdout, "Next: run 'vulnfrog status' once the agent's initial snapshot arrives")
		return 0
	case "reject":
		pairing, err := c.RejectPairing(ctx, pos[1])
		if err != nil {
			return a.errf("reject pairing: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"pairing": pairing}); err != nil {
				return a.errf("encode pairing: %v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, "Pairing rejected")
		opsPrintPairing(a.stdout, pairing)
		return 0
	default:
		return usage()
	}
}

func opsOSDistro(osName, distro string) string {
	osName = strings.TrimSpace(osName)
	distro = strings.TrimSpace(distro)
	switch {
	case osName == "" && distro == "":
		return "-"
	case distro == "":
		return osName
	case osName == "":
		return distro
	default:
		return osName + "/" + distro
	}
}

func opsPrintPairing(w io.Writer, pairing models.HostPairing) {
	fmt.Fprintf(w, "  Code:      %s\n", pairing.PairingCode)
	fmt.Fprintf(w, "  Host:      %s (%s, %s)\n", pairing.Hostname, opsOSDistro(pairing.OS, pairing.Distro), pairing.Arch)
	fmt.Fprintf(w, "  Status:    %s\n", pairing.Status)
	if pairing.WorkspaceID != "" {
		fmt.Fprintf(w, "  Workspace: %s\n", pairing.WorkspaceID)
	}
	if pairing.HostID != "" {
		fmt.Fprintf(w, "  Host ID:   %s\n", pairing.HostID)
	}
}

// parseTTLMinutes accepts m/h/d durations; a bare integer means hours for backwards compatibility.
func parseTTLMinutes(raw string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, fmt.Errorf("invalid TTL: a duration such as 15m, 1h, or 7d is required")
	}
	var minutes int
	var err error
	switch {
	case strings.HasSuffix(s, "d"):
		var days int
		days, err = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(s, "d")))
		minutes = days * 24 * 60
	case strings.HasSuffix(s, "h"):
		var hours int
		hours, err = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(s, "h")))
		minutes = hours * 60
	case strings.HasSuffix(s, "m"):
		minutes, err = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(s, "m")))
	default:
		var hours int
		hours, err = strconv.Atoi(s)
		minutes = hours * 60
	}
	if err != nil {
		return 0, fmt.Errorf("invalid TTL %q (use 15m, 1h, 24h, or 7d)", raw)
	}
	if minutes <= 0 {
		return 0, fmt.Errorf("invalid TTL %q: duration must be positive", raw)
	}
	if minutes > 10080 {
		return 0, fmt.Errorf("invalid TTL %q: must not exceed 168h", raw)
	}
	return minutes, nil
}

func (a *cliApp) cmdMCPConfig(args []string, g globalFlags) int {
	p := a.newParser("mcp-config", &g)
	client := p.fs.String("client", "claude", "MCP client ("+opsMCPClientList+")")
	auth := p.fs.String("auth", "oauth", "authentication mode (oauth, api-key)")
	transport := p.fs.String("transport", "auto", "MCP transport (auto, http, stdio)")
	write := p.fs.Bool("write", false, "write the configuration to the client's config file")
	pathFlag := p.fs.String("path", "", "target config path (overrides the client default)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog mcp-config [--client <client>] [--auth oauth|api-key] [--transport auto|http|stdio] [--write] [--path file]\nvalid clients: " + opsMCPClientList)
	}
	name := opsNormalizeMCPClient(*client)
	switch name {
	case "claude", "codex", "opencode", "antigravity", "pi", "t3-code",
		"hermes", "openclaw", "cursor", "windsurf", "cline", "zed":
	default:
		fmt.Fprintf(a.stderr, "unknown client %q (valid: %s)\n", *client, opsMCPClientList)
		return 2
	}
	authMode := strings.ToLower(strings.TrimSpace(*auth))
	switch authMode {
	case "oauth", "api-key":
	default:
		fmt.Fprintf(a.stderr, "unknown auth mode %q (valid: oauth, api-key)\n", *auth)
		return 2
	}
	transportMode := strings.ToLower(strings.TrimSpace(*transport))
	switch transportMode {
	case "auto", "http", "stdio":
	default:
		fmt.Fprintf(a.stderr, "unknown transport %q (valid: auto, http, stdio)\n", *transport)
		return 2
	}
	effectiveTransport := transportMode
	if transportMode == "auto" {
		effectiveTransport = "http"
		if opsIsNewMCPClient(name) || (name == "t3-code" && authMode == "oauth") {
			effectiveTransport = "stdio"
		}
	}

	serverURL := "https://vulnfrog.example.com"
	apiKey := "YOUR_API_KEY"
	if cfg, err := a.resolve(g); err != nil {
		if *write {
			return a.errf("cannot write MCP config: %v", err)
		}
		fmt.Fprintf(a.stderr, "vulnfrog: warning: %v (using placeholder values)\n", err)
	} else {
		if strings.TrimSpace(cfg.ServerURL) != "" {
			serverURL = strings.TrimSpace(cfg.ServerURL)
		} else if *write {
			return a.errf("server URL not configured: run 'vulnfrog login <server-url>' or set VULNFROG_URL")
		}
		if strings.TrimSpace(cfg.APIKey) != "" {
			apiKey = strings.TrimSpace(cfg.APIKey)
		}
	}
	serverURL = strings.TrimRight(serverURL, "/")
	if msg := opsValidateMCPServerURL(serverURL, name, authMode); msg != "" {
		fmt.Fprintln(a.stderr, msg)
		return 2
	}
	mcpURL := serverURL + "/mcp"
	snippet, err := opsMCPConfigSnippet(name, serverURL, mcpURL, apiKey, authMode, effectiveTransport)
	if err != nil {
		return a.errf("encode mcp config: %v", err)
	}

	if *write {
		return a.opsWriteMCPConfig(name, authMode, strings.TrimSpace(*pathFlag), serverURL, mcpURL, apiKey, snippet, effectiveTransport, g)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{
			"client":    name,
			"auth":      authMode,
			"transport": effectiveTransport,
			"mcp_url":   mcpURL,
			"snippet":   snippet,
		}); err != nil {
			return a.errf("encode mcp config: %v", err)
		}
		return 0
	}

	fmt.Fprintf(a.stdout, "%s MCP configuration\n", opsMCPClientTitle(name))
	hint := opsMCPConfigHint(name, authMode, effectiveTransport)
	if hint != "" {
		fmt.Fprintf(a.stdout, "Config: %s\n", hint)
	}
	if authMode == "api-key" && name == "claude" {
		fmt.Fprintln(a.stdout, "# Ensure VULNFROG_API_KEY is exported in your environment")
	}
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, snippet)
	return 0
}

func opsValidateMCPServerURL(serverURL, name, authMode string) string {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "invalid server URL"
	}
	if u.User != nil {
		return "invalid server URL: embedded credentials are not allowed"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "invalid server URL: scheme must be http or https"
	}
	if u.Hostname() == "" {
		return "invalid server URL: hostname is required"
	}
	if opsIsNewMCPClient(name) && (u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(serverURL, "?#")) {
		return "invalid server URL: query strings and fragments are not allowed"
	}
	if authMode == "api-key" && scheme == "http" && !netutil.IsLoopbackHost(u.Hostname()) {
		return "refusing to generate api-key MCP config for remote plaintext HTTP URL; use https://"
	}
	return ""
}

func opsMCPClientTitle(name string) string {
	switch name {
	case "claude":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "antigravity":
		return "Antigravity"
	case "pi":
		return "Pi"
	case "t3-code":
		return "T3 Code"
	case "hermes":
		return "Hermes"
	case "openclaw":
		return "OpenClaw"
	case "cursor":
		return "Cursor"
	case "windsurf":
		return "Windsurf"
	case "cline":
		return "Cline"
	case "zed":
		return "Zed"
	default:
		return name
	}
}

func opsMCPConfigHint(name, authMode, transport string) string {
	switch name {
	case "claude":
		if transport == "stdio" {
			if authMode == "api-key" {
				return "run this command in your shell (VULNFROG_API_KEY must be exported)"
			}
			return "run 'vulnfrog login <server-url>' once, then run this command in your shell"
		}
		if authMode == "api-key" {
			return "run this command in your shell (VULNFROG_API_KEY must be exported)"
		}
		return "the client signs in with OAuth 2.1 when it connects"
	case "codex":
		return "~/.codex/config.toml"
	case "opencode":
		return "opencode.json"
	case "antigravity":
		return "~/.gemini/config/mcp_config.json or .agents/mcp_config.json (if using Antigravity inside T3 Code, use --client t3-code)"
	case "pi":
		return "pi MCP client configuration (if using Pi inside T3 Code, use --client t3-code)"
	case "t3-code":
		if transport == "stdio" {
			if authMode == "api-key" {
				return "T3 Code Settings -> MCP Servers, or call t3_mcp_server_update with ${VULNFROG_API_KEY} (do not edit settings.json directly)"
			}
			return "run 'vulnfrog login <server-url>' once, then add in T3 Code Settings -> MCP Servers or ask your T3 Code agent to call t3_mcp_server_update (native stdio bridge, zero npx, auto-refreshing OAuth)"
		}
		if authMode == "api-key" {
			return "T3 Code Settings -> MCP Servers, or call t3_mcp_server_update with ${VULNFROG_API_KEY} / secretRef (do not edit settings.json directly)"
		}
		return "T3 Code Settings -> MCP Servers, or ask your T3 Code agent to call t3_mcp_server_update (then sign in with OAuth 2.1 in Settings -> MCP Servers)"
	case "hermes":
		if transport == "stdio" {
			if authMode == "api-key" {
				return "~/.hermes/config.yaml (export VULNFROG_API_KEY in your environment)"
			}
			return "~/.hermes/config.yaml (run 'vulnfrog login <server-url>' once)"
		}
		if authMode == "api-key" {
			return "~/.hermes/config.yaml (export VULNFROG_API_KEY in your environment)"
		}
		return "~/.hermes/config.yaml"
	case "openclaw":
		if transport == "http" && authMode == "oauth" {
			return "run this command in your shell, then run 'openclaw mcp login vulnfrog' to complete OAuth (native OpenClaw MCP settings are CLI-managed)"
		}
		return "run this command in your shell (native OpenClaw MCP settings are CLI-managed)"
	case "cursor":
		if authMode == "api-key" {
			return "~/.cursor/mcp.json (export VULNFROG_API_KEY in your environment)"
		}
		return "~/.cursor/mcp.json"
	case "windsurf":
		if authMode == "api-key" {
			return "~/.codeium/windsurf/mcp_config.json (export VULNFROG_API_KEY in your environment)"
		}
		return "~/.codeium/windsurf/mcp_config.json"
	case "cline":
		const paths = "~/.cline/data/settings/cline_mcp_settings.json (shared by Cline CLI and Cline v4.1.30+ VS Code extension; legacy pre-v4 VS Code path: <VS Code user-data>/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json via --path)"
		if transport == "http" && authMode == "api-key" {
			return paths + " (Cline passes HTTP headers literally and cannot expand ${VULNFROG_API_KEY}; prefer --auth oauth or --transport stdio; --write refuses HTTP api-key configs)"
		}
		if authMode == "api-key" {
			return paths + " (export VULNFROG_API_KEY in the environment that launches Cline so 'vulnfrog mcp' inherits it)"
		}
		return paths
	case "zed":
		if transport == "http" && authMode == "api-key" {
			return "~/.config/zed/settings.json (Zed passes HTTP headers literally and cannot expand ${VULNFROG_API_KEY}; prefer --transport stdio or --auth oauth; --write refuses HTTP api-key configs)"
		}
		if authMode == "api-key" {
			return "~/.config/zed/settings.json (Zed reads env literally; export VULNFROG_API_KEY in the environment that launches Zed so 'vulnfrog mcp' inherits it)"
		}
		return "~/.config/zed/settings.json"
	default:
		return ""
	}
}

var resolveExecutable = os.Executable

// resolveVulnfrogBinaryPath returns an absolute binary path, or a bare "vulnfrog" when running under go test.
func resolveVulnfrogBinaryPath() string {
	exe, err := resolveExecutable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return "vulnfrog"
	}
	resolved := exe
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		resolved = real
	}
	base := filepath.Base(resolved)
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") ||
		strings.Contains(resolved, string(filepath.Separator)+"go-build") {
		return "vulnfrog"
	}
	return resolved
}

// opsShellQuoteIfNeeded quotes only when the value would not survive a plain shell word.
func opsShellQuoteIfNeeded(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`;&|<>()*?[]{}!#~") {
		return s
	}
	return opsShellQuote(s)
}

func opsMCPConfigSnippet(name, serverURL, mcpURL, apiKey, authMode, transport string) (string, error) {
	if opsIsNewMCPClient(name) {
		return opsNewMCPClientSnippet(name, serverURL, mcpURL, authMode, transport)
	}
	bearer := "Bearer " + apiKey
	apiKeyMode := authMode == "api-key"
	if transport == "stdio" {
		bin := resolveVulnfrogBinaryPath()
		switch name {
		case "t3-code":
			server := map[string]any{
				"enabled": true,
				"command": bin,
				"args":    []string{"mcp"},
			}
			if apiKeyMode {
				server["env"] = map[string]string{
					"VULNFROG_URL":     serverURL,
					"VULNFROG_API_KEY": "${VULNFROG_API_KEY}",
				}
			}
			return opsJSONSnippet(map[string]any{"name": "vulnfrog", "server": server})
		case "claude":
			if !apiKeyMode {
				return "claude mcp add --transport stdio vulnfrog -- " + opsShellQuoteIfNeeded(bin) + " mcp", nil
			}
			return fmt.Sprintf("claude mcp add --transport stdio vulnfrog -e VULNFROG_URL=%s -e \"VULNFROG_API_KEY=$VULNFROG_API_KEY\" -- %s mcp", opsShellQuote(serverURL), opsShellQuoteIfNeeded(bin)), nil
		case "codex":
			if !apiKeyMode {
				return fmt.Sprintf("[mcp_servers.vulnfrog]\ncommand = %q\nargs = [\"mcp\"]", bin), nil
			}
			return fmt.Sprintf("[mcp_servers.vulnfrog]\ncommand = %q\nargs = [\"mcp\"]\nenv = { VULNFROG_URL = %q }\nenv_vars = [\"VULNFROG_API_KEY\"]", bin, serverURL), nil
		case "opencode":
			server := map[string]any{"type": "local", "command": []string{bin, "mcp"}, "enabled": true}
			if apiKeyMode {
				server["environment"] = map[string]string{"VULNFROG_URL": serverURL, "VULNFROG_API_KEY": apiKey}
			}
			return opsJSONSnippet(map[string]any{
				"$schema": "https://opencode.ai/config.json",
				"mcp":     map[string]any{"vulnfrog": server},
			})
		case "antigravity", "pi":
			server := map[string]any{"command": bin, "args": []string{"mcp"}}
			if apiKeyMode {
				server["env"] = map[string]string{"VULNFROG_URL": serverURL, "VULNFROG_API_KEY": apiKey}
			}
			return opsJSONSnippet(map[string]any{"mcpServers": map[string]any{"vulnfrog": server}})
		default:
			return "", nil
		}
	}
	switch name {
	case "claude":
		if !apiKeyMode {
			return fmt.Sprintf("claude mcp add --transport http vulnfrog %s", opsShellQuote(mcpURL)), nil
		}
		return fmt.Sprintf("claude mcp add --transport http vulnfrog %s --header \"Authorization: Bearer $VULNFROG_API_KEY\"",
			opsShellQuote(mcpURL)), nil
	case "codex":
		if !apiKeyMode {
			return fmt.Sprintf("[mcp_servers.vulnfrog]\nurl = %q", mcpURL), nil
		}
		return fmt.Sprintf("[mcp_servers.vulnfrog]\nurl = %q\nbearer_token_env_var = \"VULNFROG_API_KEY\"", mcpURL), nil
	case "opencode":
		server := map[string]any{"type": "remote", "url": mcpURL, "enabled": true}
		if apiKeyMode {
			server["headers"] = map[string]string{"Authorization": bearer}
		}
		return opsJSONSnippet(map[string]any{
			"$schema": "https://opencode.ai/config.json",
			"mcp":     map[string]any{"vulnfrog": server},
		})
	case "antigravity":
		server := map[string]any{"url": mcpURL}
		if apiKeyMode {
			server["headers"] = map[string]string{"Authorization": bearer}
		}
		return opsJSONSnippet(map[string]any{"mcpServers": map[string]any{"vulnfrog": server}})
	case "pi":
		server := map[string]any{"url": mcpURL}
		if apiKeyMode {
			server["headers"] = map[string]string{"Authorization": bearer}
		}
		return opsJSONSnippet(map[string]any{"mcpServers": map[string]any{"vulnfrog": server}})
	case "t3-code":
		server := map[string]any{"enabled": true, "url": mcpURL}
		if apiKeyMode {
			server["headers"] = map[string]string{"Authorization": "Bearer ${VULNFROG_API_KEY}"}
		}
		return opsJSONSnippet(map[string]any{"name": "vulnfrog", "server": server})
	default:
		return "", nil
	}
}

type opsPathFlags []string

func (p *opsPathFlags) String() string { return strings.Join(*p, ",") }

func (p *opsPathFlags) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func opsEnrollSetupParts(pairMode, enableLogs, enableEBPF bool, workspaceID string, canaryPaths, fimPaths []string, tags map[string]string) []string {
	parts := make([]string, 0, 6+len(canaryPaths)+len(fimPaths))
	if pairMode {
		parts = append(parts, "--pair")
		if workspaceID != "" {
			parts = append(parts, "--workspace", opsShellQuote(workspaceID))
		}
	}
	if enableLogs {
		parts = append(parts, "--enable-logs")
	}
	if enableEBPF {
		parts = append(parts, "--enable-ebpf")
	} else {
		parts = append(parts, "--disable-ebpf")
	}
	for _, path := range canaryPaths {
		parts = append(parts, "--canary-path", opsShellQuote(path))
	}
	for _, path := range fimPaths {
		parts = append(parts, "--fim-path", opsShellQuote(path))
	}
	for _, tag := range hostTagPairs(tags) {
		parts = append(parts, "--tag", opsShellQuote(tag))
	}
	return parts
}

func opsShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validCLWorkspaceID(ws string) bool {
	if ws == "" || len(ws) > 128 {
		return false
	}
	for i := 0; i < len(ws); i++ {
		if ws[i] < 0x21 || ws[i] > 0x7e {
			return false
		}
	}
	return true
}

func curlInstallCmd(installURL string) (string, error) {
	if strings.ContainsFunc(installURL, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", fmt.Errorf("invalid install URL")
	}
	u, err := url.Parse(installURL)
	if err != nil {
		return "", fmt.Errorf("invalid install URL: %v", err)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" || u.User != nil {
		return "", fmt.Errorf("invalid install URL")
	}
	quoted := opsShellQuote(installURL)
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "curl -fsSL --proto '=https' --proto-redir '=https' " + quoted, nil
	case "http":
		if netutil.IsLoopbackHost(host) {
			return "curl -fsSL --proto '=http,https' --proto-redir '=https' " + quoted, nil
		}
		return "", fmt.Errorf("refusing to generate install command for plaintext HTTP server URL")
	default:
		return "", fmt.Errorf("unsupported server URL scheme")
	}
}

func opsJSONSnippet(v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func opsDefaultMCPConfigPath(client string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch client {
	case "claude":
		return filepath.Join(home, ".claude.json"), nil
	case "codex":
		return filepath.Join(home, ".codex", "config.toml"), nil
	case "opencode":
		if _, err := os.Stat("opencode.json"); err == nil {
			return "opencode.json", nil
		}
		return filepath.Join(home, ".config", "opencode", "opencode.json"), nil
	case "antigravity":
		return filepath.Join(home, ".gemini", "config", "mcp_config.json"), nil
	case "pi":
		return filepath.Join(home, ".pi", "agent", "mcp.json"), nil
	case "hermes":
		return filepath.Join(home, ".hermes", "config.yaml"), nil
	case "cursor":
		return filepath.Join(home, ".cursor", "mcp.json"), nil
	case "windsurf":
		return filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"), nil
	case "cline":
		return filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json"), nil
	case "zed":
		return filepath.Join(home, ".config", "zed", "settings.json"), nil
	default:
		return "", fmt.Errorf("unknown client %q", client)
	}
}

func opsExpandHome(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if path == "~" {
		return home, nil
	}
	return filepath.Join(home, path[2:]), nil
}

func opsMCPJSONEntry(name, serverURL, mcpURL, apiKey, authMode, transport string) map[string]any {
	entry := map[string]any{}
	apiKeyMode := authMode == "api-key"
	if transport == "stdio" {
		bin := resolveVulnfrogBinaryPath()
		switch name {
		case "claude":
			entry["type"] = "stdio"
			entry["command"] = bin
			entry["args"] = []string{"mcp"}
			if apiKeyMode {
				entry["env"] = map[string]string{"VULNFROG_URL": serverURL, "VULNFROG_API_KEY": apiKey}
			}
		case "opencode":
			entry["type"] = "local"
			entry["command"] = []string{bin, "mcp"}
			entry["enabled"] = true
			if apiKeyMode {
				entry["environment"] = map[string]string{"VULNFROG_URL": serverURL, "VULNFROG_API_KEY": apiKey}
			}
		default:
			entry["command"] = bin
			entry["args"] = []string{"mcp"}
			if apiKeyMode {
				entry["env"] = map[string]string{"VULNFROG_URL": serverURL, "VULNFROG_API_KEY": apiKey}
			}
		}
		return entry
	}
	switch name {
	case "claude":
		entry["type"] = "http"
		entry["url"] = mcpURL
	case "opencode":
		entry["type"] = "remote"
		entry["url"] = mcpURL
		entry["enabled"] = true
	case "antigravity":
		entry["url"] = mcpURL
	default:
		entry["url"] = mcpURL
	}
	if apiKeyMode {
		entry["headers"] = map[string]string{"Authorization": "Bearer " + apiKey}
	}
	return entry
}

func isCodexVulnfrogHeader(line string) bool {
	s := strings.TrimSpace(line)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	parts := strings.Split(inner, ".")
	if len(parts) < 2 {
		return false
	}
	left := strings.Trim(strings.TrimSpace(parts[0]), `"'`)
	right := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
	return left == "mcp_servers" && right == "vulnfrog"
}

func mergeCodexTOML(existing, block string) string {
	lines := strings.Split(existing, "\n")
	blockLines := strings.Split(block, "\n")
	out := make([]string, 0, len(lines)+len(blockLines))
	replaced := false
	for i := 0; i < len(lines); {
		if isCodexVulnfrogHeader(lines[i]) {
			if !replaced {
				out = append(out, blockLines...)
				replaced = true
			}
			i++
			sectionEnd := i
			for sectionEnd < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[sectionEnd]), "[") {
				sectionEnd++
			}
			// Preserve comments/blanks immediately preceding the next unrelated table.
			preserveStart := sectionEnd
			if sectionEnd < len(lines) && !isCodexVulnfrogHeader(lines[sectionEnd]) {
				for preserveStart > i {
					trimmed := strings.TrimSpace(lines[preserveStart-1])
					if trimmed == "" || strings.HasPrefix(trimmed, "#") {
						preserveStart--
						continue
					}
					break
				}
			}
			out = append(out, lines[preserveStart:sectionEnd]...)
			i = sectionEnd
			continue
		}
		out = append(out, lines[i])
		i++
	}
	if !replaced {
		trimmed := strings.TrimRight(existing, "\n")
		if trimmed == "" {
			return block + "\n"
		}
		return trimmed + "\n\n" + block + "\n"
	}
	res := strings.Join(out, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}

func opsWriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vulnfrog-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (a *cliApp) opsWriteMCPConfig(name, authMode, pathOverride, serverURL, mcpURL, apiKey, snippet, transport string, g globalFlags) int {
	return a.writeMCPConfig(name, authMode, pathOverride, serverURL, mcpURL, apiKey, snippet, transport, g)
}

func (a *cliApp) opsEmitBytes(name string, data []byte, out string) int {
	if out == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		return a.errf("write %s: %v", out, err)
	}
	if err := os.Chmod(out, 0o600); err != nil {
		return a.errf("secure %s: %v", out, err)
	}
	fmt.Fprintf(a.stdout, "Wrote %s to %s (%s)\n", name, out, formatBytes(int64(len(data))))
	return 0
}

func (a *cliApp) opsEmitText(text, out string) int {
	if out == "" {
		if _, err := io.WriteString(a.stdout, text); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := os.WriteFile(out, []byte(text), 0o600); err != nil {
		return a.errf("write %s: %v", out, err)
	}
	if err := os.Chmod(out, 0o600); err != nil {
		return a.errf("secure %s: %v", out, err)
	}
	fmt.Fprintf(a.stdout, "Wrote output to %s (%s)\n", out, formatBytes(int64(len(text))))
	return 0
}

func opsTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func opsYesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
