package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdCompliance(args []string, g globalFlags) int {
	p := a.newParser("compliance", &g)
	out := p.fs.String("out", "", "write output to a file")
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
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path]")
		return 2
	}
	if len(pos) > 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path]")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch mode {
	case "summary":
		summary, err := c.ComplianceSummary(ctx)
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
		opsRenderComplianceSummary(&text, summary, a.useColor(), time.Now().UTC())
		return a.opsEmitText(text.String(), *out)
	case "poam", "oscal":
		var data []byte
		var format string
		if mode == "poam" {
			data, err = c.CompliancePOAMCSV(ctx)
			format = "poam_csv"
		} else {
			data, err = c.ComplianceOSCAL(ctx)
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
		fmt.Fprintln(a.stderr, "usage: vulnfrog compliance [summary|poam|oscal] [--out path]")
		return 2
	}
}

func opsRenderComplianceSummary(w io.Writer, s models.ComplianceSummary, color bool, now time.Time) {
	fmt.Fprintln(w, "Compliance Readiness")
	fmt.Fprintf(w, "  Baseline:           %s\n", s.Baseline)
	fmt.Fprintf(w, "  FedRAMP mode:       %s\n", opsYesNo(s.FedRAMPMode))
	fmt.Fprintf(w, "  Readiness score:    %d%%\n", s.ReadinessScore)
	fmt.Fprintf(w, "  Control pass rate:  %d%%\n", s.ControlPassRate)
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
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog logs [--host h] [--source s] [--category c] [--severity sev] [--q text] [--since dur] [--limit n]")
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
	res, err := c.QueryLogs(ctx, hostID, *source, *category, *severity, *q, *since, *limit)
	if err != nil {
		return a.errf("query logs: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode logs: %v", err)
		}
		return 0
	}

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
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog runtime [--host h] [--kind k] [--severity sev] [--rule id] [--q text] [--since dur] [--limit n]")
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
	events, err := c.RuntimeEvents(ctx, hostID, *kind, *severity, *rule, *q, *since, *limit)
	if err != nil {
		return a.errf("runtime events: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"summary": summary, "events": events}); err != nil {
			return a.errf("encode runtime: %v", err)
		}
		return 0
	}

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

func (a *cliApp) cmdEnroll(args []string, g globalFlags) int {
	p := a.newParser("enroll", &g)
	label := p.fs.String("label", "", "token label")
	ttl := p.fs.String("ttl", "15m", "token lifetime (e.g. 15m, 1h, 24h, 7d; max 168h)")
	status := p.fs.String("status", "pending", "pairing status filter (pending, approved, rejected, consumed, all)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog enroll <create|list|pending|approve|reject> [flags]")
		return 2
	}
	if len(pos) == 0 {
		return usage()
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	switch sub {
	case "create", "list", "pending", "approve", "reject":
	default:
		return usage()
	}
	if (sub == "create" || sub == "list") && len(pos) > 1 {
		return usage()
	}
	if (sub == "approve" || sub == "reject") && len(pos) != 2 {
		return usage()
	}
	if sub == "pending" && len(pos) > 1 {
		return usage()
	}

	ttlExplicit := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "ttl" {
			ttlExplicit = true
		}
	})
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
		hubURL := strings.TrimRight(strings.TrimSpace(cfg.HubURL), "/")
		install := strings.TrimSpace(resp.InstallCommand)
		if install == "" && strings.TrimSpace(resp.RawToken) != "" {
			install = fmt.Sprintf("export VULNFROG_ENROLL_TOKEN=%s && curl -fsSL %s/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh",
				opsShellQuote(resp.RawToken), hubURL)
		}
		pair := strings.TrimSpace(resp.PairCommand)
		if pair == "" {
			pair = fmt.Sprintf("curl -fsSL %s/install.sh | sudo sh -s -- --pair", hubURL)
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
		fmt.Fprintln(a.stdout, "Zero-secret pairing (approve the host in the hub)")
		fmt.Fprintf(a.stdout, "  %s\n", pair)
		fmt.Fprintln(a.stdout)
		if install != "" {
			fmt.Fprintln(a.stdout, "AI Agent Enrollment Prompt")
			fmt.Fprintln(a.stdout, "  You are an AI coding agent with SSH access to the target Linux server.")
			fmt.Fprintln(a.stdout, "  Enroll it with Vulnfrog by following these steps:")
			fmt.Fprintf(a.stdout, "  1. Run: %s\n", install)
		} else {
			fmt.Fprintln(a.stdout, "Install command unavailable: the hub did not return a raw token.")
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, "AI Agent Enrollment Prompt")
			fmt.Fprintln(a.stdout, "  You are an AI coding agent with SSH access to the target Linux server.")
			fmt.Fprintln(a.stdout, "  Enroll it with Vulnfrog by following these steps:")
			fmt.Fprintln(a.stdout, "  1. Obtain the one-time enrollment token from the hub operator.")
		}
		fmt.Fprintln(a.stdout, "  2. Verify the agent service: systemctl status vulnfrog-agent")
		fmt.Fprintln(a.stdout, "  3. Confirm the host is registered in the Vulnfrog hub (vulnfrog hosts).")
		fmt.Fprintln(a.stdout, "  Do not change any other system state.")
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
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"pairing": pairing}); err != nil {
				return a.errf("encode pairing: %v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, "Pairing approved")
		opsPrintPairing(a.stdout, pairing)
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
	client := p.fs.String("client", "claude", "MCP client (claude, codex, opencode, antigravity, pi)")
	auth := p.fs.String("auth", "oauth", "authentication mode (oauth, api-key)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog mcp-config [--client claude|codex|opencode|antigravity|pi] [--auth oauth|api-key]")
	}
	name := strings.ToLower(strings.TrimSpace(*client))
	switch name {
	case "claude", "codex", "opencode", "antigravity", "pi":
	default:
		fmt.Fprintf(a.stderr, "unknown client %q (valid: claude, codex, opencode, antigravity, pi)\n", *client)
		return 2
	}
	authMode := strings.ToLower(strings.TrimSpace(*auth))
	switch authMode {
	case "oauth", "api-key":
	default:
		fmt.Fprintf(a.stderr, "unknown auth mode %q (valid: oauth, api-key)\n", *auth)
		return 2
	}

	hubURL := "https://vulnfrog.example.com"
	apiKey := "YOUR_API_KEY"
	if cfg, err := a.resolve(g); err != nil {
		fmt.Fprintf(a.stderr, "vulnfrog: warning: %v (using placeholder values)\n", err)
	} else {
		if strings.TrimSpace(cfg.HubURL) != "" {
			hubURL = strings.TrimSpace(cfg.HubURL)
		}
		if strings.TrimSpace(cfg.APIKey) != "" {
			apiKey = strings.TrimSpace(cfg.APIKey)
		}
	}
	mcpURL := strings.TrimRight(hubURL, "/") + "/mcp"
	snippet, err := opsMCPConfigSnippet(name, mcpURL, apiKey, authMode)
	if err != nil {
		return a.errf("encode mcp config: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{
			"client":  name,
			"auth":    authMode,
			"mcp_url": mcpURL,
			"snippet": snippet,
		}); err != nil {
			return a.errf("encode mcp config: %v", err)
		}
		return 0
	}

	fmt.Fprintf(a.stdout, "%s MCP configuration\n", opsMCPClientTitle(name))
	hint := opsMCPConfigHint(name, authMode)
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
	default:
		return name
	}
}

func opsMCPConfigHint(name, authMode string) string {
	switch name {
	case "claude":
		if authMode == "api-key" {
			return "run this command in your shell (VULNFROG_API_KEY must be exported)"
		}
		return "the client signs in with OAuth 2.1 when it connects"
	case "codex":
		return "~/.codex/config.toml"
	case "opencode":
		return "opencode.json"
	case "antigravity":
		return "~/.gemini/config/mcp_config.json or .agents/mcp_config.json"
	case "pi":
		return "pi MCP client configuration"
	default:
		return ""
	}
}

func opsMCPConfigSnippet(name, mcpURL, apiKey, authMode string) (string, error) {
	bearer := "Bearer " + apiKey
	apiKeyMode := authMode == "api-key"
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
		server := map[string]any{"serverUrl": mcpURL}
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
	default:
		return "", nil
	}
}

func opsShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func opsJSONSnippet(v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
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
