package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdAudit(args []string, g globalFlags) int {
	p := a.newParser("audit", &g)
	action := p.fs.String("action", "", "filter by audit action")
	actor := p.fs.String("actor", "", "filter by actor")
	q := p.fs.String("q", "", "free-text search")
	since := p.fs.String("since", "", "time window (e.g. 24h, 7d, RFC3339)")
	cursor := p.fs.String("cursor", "", "continue from a previous page")
	limit := p.fs.Int("limit", 50, "maximum events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog audit [--action a] [--actor who] [--q text] [--since dur] [--limit n] [--cursor token]")
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.QueryAuditLog(context.Background(), *action, *actor, *q, *since, *limit, *cursor)
	if err != nil {
		return a.errf("query audit log: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, res); err != nil {
			return a.errf("encode audit log: %v", err)
		}
		return 0
	}

	a.warnLogSearch("log search", res.Partial, res.Truncated, res.Warnings, res.NextCursor)
	rows := make([][]string, 0, len(res.Events))
	for _, ev := range res.Events {
		rows = append(rows, []string{
			opsTime(ev.Timestamp),
			orDash(ev.Category),
			orDash(ev.Actor),
			orDash(ev.Fields["transport"]),
			auditResource(ev),
			orDash(ev.Fields["outcome"]),
			truncateText(ev.Message, 80),
		})
	}
	writeTable(a.stdout, []string{"TIME", "ACTION", "ACTOR", "TRANSPORT", "RESOURCE", "OUTCOME", "MESSAGE"}, rows)
	fmt.Fprintf(a.stdout, "Audit events: %d (total %d)\n", len(res.Events), res.Total)
	return 0
}

func auditResource(ev models.SecurityLogEvent) string {
	resourceType := strings.TrimSpace(ev.Fields["resource_type"])
	resourceID := strings.TrimSpace(ev.Fields["resource_id"])
	switch {
	case resourceType != "" && resourceID != "":
		return resourceType + "/" + resourceID
	case resourceID != "":
		return resourceID
	case resourceType != "":
		return resourceType
	default:
		return "-"
	}
}
