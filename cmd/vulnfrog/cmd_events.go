package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type nativeEventRow struct {
	ID         string    `json:"id"`
	Cursor     string    `json:"cursor"`
	Kind       string    `json:"kind"`
	Seq        int64     `json:"seq"`
	OccurredAt time.Time `json:"occurred_at"`
	HostID     string    `json:"host_id"`
	FindingID  string    `json:"finding_id"`
	Category   string    `json:"category"`
	Severity   string    `json:"severity"`
	RuleID     string    `json:"rule_id"`
	Change     string    `json:"change"`
}

type ocsfEventRow struct {
	Time        int64  `json:"time"`
	ClassName   string `json:"class_name"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	FindingInfo *struct {
		Title string `json:"title"`
	} `json:"finding_info"`
}

func (a *cliApp) cmdEvents(args []string, g globalFlags) int {
	p := a.newParser("events", &g)
	afterID := p.fs.String("after-id", "", "cursor from the previous page")
	limit := p.fs.Int("limit", 50, "maximum events")
	host := p.fs.String("host", "", "filter by host ID")
	hostIDFlag := p.fs.String("host-id", "", "filter by host ID")
	minSeverity := p.fs.String("min-severity", "", "minimum severity (critical, high, medium, low, info)")
	format := p.fs.String("format", "native", "event format (native or ocsf)")
	var kindFlags stringListFlag
	p.fs.Var(&kindFlags, "kind", "event kind filter (comma-separated or repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog events [--after-id id] [--limit n] [--kind k1,k2] [--host id] [--min-severity sev] [--format native|ocsf] [--json]")
	}
	if *limit <= 0 || *limit > 500 {
		return a.usagef("--limit must be between 1 and 500")
	}
	fmtName := strings.ToLower(strings.TrimSpace(*format))
	if fmtName == "" {
		fmtName = "native"
	}
	if fmtName != "native" && fmtName != "ocsf" {
		return a.usagef("invalid --format %q (valid: native, ocsf)", *format)
	}
	sev := strings.ToLower(strings.TrimSpace(*minSeverity))
	if sev != "" && models.SeverityRank(models.Severity(sev)) == 0 {
		return a.usagef("invalid --min-severity %q (valid: critical, high, medium, low, info)", *minSeverity)
	}
	kinds := []string{}
	seen := map[string]struct{}{}
	for _, raw := range kindFlags {
		for _, part := range splitCSVList(raw) {
			k := strings.ToLower(strings.TrimSpace(part))
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			kinds = append(kinds, k)
		}
	}
	hostID := strings.TrimSpace(*hostIDFlag)
	if hostID == "" {
		hostID = strings.TrimSpace(*host)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.QueryEvents(context.Background(), EventQuery{
		AfterID:     strings.TrimSpace(*afterID),
		Limit:       *limit,
		Kinds:       kinds,
		HostID:      hostID,
		MinSeverity: sev,
		Format:      fmtName,
	})
	if err != nil {
		return a.errf("events: %v", err)
	}
	if code, done := writeJSONField(a, g, res, "events"); done {
		return code
	}
	if res.Format == "ocsf" {
		rows := make([][]string, 0, len(res.Events))
		for _, raw := range res.Events {
			var ev ocsfEventRow
			if err := json.Unmarshal(raw, &ev); err != nil {
				return a.errf("decode ocsf event: %v", err)
			}
			title := ev.Message
			if ev.FindingInfo != nil && ev.FindingInfo.Title != "" {
				title = ev.FindingInfo.Title
			}
			ts := "-"
			if ev.Time > 0 {
				ts = opsTime(time.UnixMilli(ev.Time).UTC())
			}
			rows = append(rows, []string{ts, orDash(ev.ClassName), colorSev(models.Severity(strings.ToLower(ev.Severity)), a.useColor()), truncateText(title, 80)})
		}
		writeTable(a.stdout, []string{"TIME", "CLASS", "SEV", "TITLE"}, rows)
	} else {
		rows := make([][]string, 0, len(res.Events))
		for _, raw := range res.Events {
			var ev nativeEventRow
			if err := json.Unmarshal(raw, &ev); err != nil {
				return a.errf("decode event: %v", err)
			}
			rows = append(rows, []string{
				opsTime(ev.OccurredAt),
				ev.ID,
				ev.Kind,
				orDash(ev.HostID),
				colorSev(models.Severity(ev.Severity), a.useColor()),
				orDash(ev.Category),
				orDash(ev.RuleID),
				orDash(ev.Change),
			})
		}
		writeTable(a.stdout, []string{"TIME", "ID", "KIND", "HOST", "SEV", "CATEGORY", "RULE", "CHANGE"}, rows)
	}
	if res.NextAfterID != "" {
		fmt.Fprintf(a.stdout, "Next after_id: %s\n", res.NextAfterID)
	}
	return 0
}
