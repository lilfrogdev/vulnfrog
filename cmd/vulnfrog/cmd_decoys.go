package main

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const decoysUsage = "usage: vulnfrog decoys <list|create --name NAME --host-id ID [--max-events-per-minute N]|delete ID> [--json]"

func (a *cliApp) cmdDecoys(args []string, g globalFlags) int {
	if len(args) == 0 {
		return a.usagef("%s", decoysUsage)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	p := a.newParser("decoys "+sub, &g)
	var name, hostID string
	var limit int
	switch sub {
	case "create":
		p.fs.StringVar(&name, "name", "", "integration name")
		p.fs.StringVar(&hostID, "host-id", "", "bound host ID")
		p.fs.IntVar(&limit, "max-events-per-minute", 60, "event limit per minute (1 to 1000)")
	case "list", "delete":
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, decoysUsage)
		return 0
	default:
		return a.usagef("%s", decoysUsage)
	}
	pos, code, ok := p.parse(args[1:])
	if !ok {
		return code
	}
	if sub == "delete" {
		if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
			return a.usagef("%s", decoysUsage)
		}
	} else if len(pos) != 0 || (sub == "create" && (strings.TrimSpace(name) == "" || strings.TrimSpace(hostID) == "" || limit < 1 || limit > 1000)) {
		return a.usagef("%s", decoysUsage)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	const path = "/api/v1/decoys/integrations"
	switch sub {
	case "list":
		list, err := getListParams[models.DecoyIntegration](c, ctx, path, "integrations", nil)
		if err != nil {
			return a.errf("decoys list: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"integrations": list}, "integrations"); done {
			return code
		}
		rows := make([][]string, 0, len(list))
		for _, d := range list {
			rows = append(rows, []string{d.ID, d.Name, d.HostID, opsYesNo(d.Enabled), strconv.Itoa(d.MaxEventsPerMinute)})
		}
		writeTable(a.stdout, []string{"ID", "NAME", "HOST", "ENABLED", "MAX/MIN"}, rows)
	case "create":
		req := map[string]any{"name": name, "host_id": hostID, "max_events_per_minute": limit}
		res, err := postInto[map[string]any](c, ctx, path, req)
		if err != nil {
			return a.errf("decoys create: %v", err)
		}
		if code, done := writeJSONField(a, g, res, "integration"); done {
			return code
		}
		integration, _ := res["integration"].(map[string]any)
		fmt.Fprintf(a.stdout, "Created decoy integration %s\nToken (shown once) %s\n", integration["id"], res["token"])
	case "delete":
		id := strings.TrimSpace(pos[0])
		if err := delPath(c, ctx, path+"/"+url.PathEscape(id)); err != nil {
			return a.errf("decoys delete: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
			return code
		}
		fmt.Fprintf(a.stdout, "Deleted decoy integration %s\n", id)
	}
	return 0
}
