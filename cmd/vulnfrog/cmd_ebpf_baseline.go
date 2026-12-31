package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const runtimeBaselinesUsage = "usage: vulnfrog runtime baselines <list [--host HOST] [--status STATUS] [--limit N]|show ID|promote ID|freeze ID|delete ID> [--json]"

type ebpfBaselineEnvelope struct {
	Baseline models.EBPFBaseline `json:"baseline"`
}

func ebpfBaselineOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func ebpfBaselineTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return opsTime(*t)
}

func (a *cliApp) cmdRuntimeBaselines(args []string, g globalFlags) int {
	if len(args) == 0 {
		return a.usagef("%s", runtimeBaselinesUsage)
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprintln(a.stdout, runtimeBaselinesUsage)
			return 0
		}
	}
	p := a.newParser("runtime baselines", &g)
	host := p.fs.String("host", "", "filter by host name or ID")
	status := p.fs.String("status", "", "filter by baseline status")
	limit := p.fs.Int("limit", 100, "maximum baselines to return (1 to 500)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return a.usagef("%s", runtimeBaselinesUsage)
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	switch sub {
	case "help":
		fmt.Fprintln(a.stdout, runtimeBaselinesUsage)
		return 0
	case "list":
		if len(pos) != 1 || *limit <= 0 || *limit > 500 {
			return a.usagef("%s", runtimeBaselinesUsage)
		}
	case "show", "promote", "freeze", "delete":
		if len(pos) != 2 || strings.TrimSpace(pos[1]) == "" {
			return a.usagef("%s", runtimeBaselinesUsage)
		}
	default:
		return a.usagef("%s", runtimeBaselinesUsage)
	}
	statusRaw := strings.TrimSpace(*status)
	statusVal := models.EBPFBaselineStatus(strings.ToLower(statusRaw))
	if sub == "list" && statusRaw != "" && !models.ValidEBPFBaselineStatus(statusVal) {
		return a.usagef("%s", runtimeBaselinesUsage)
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	switch sub {
	case "list":
		params := url.Values{}
		params.Set("limit", strconv.Itoa(*limit))
		if strings.TrimSpace(*host) != "" {
			hostID, err := c.ResolveHostID(ctx, *host)
			if err != nil {
				return a.errf("resolve host: %v", err)
			}
			params.Set("host_id", hostID)
		}
		if statusRaw != "" {
			params.Set("status", string(statusVal))
		}
		list, err := getListParams[models.EBPFBaseline](c, ctx, "/api/v1/ebpf/baselines", "baselines", params)
		if err != nil {
			return a.errf("runtime baselines list: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"baselines": list}, "baselines"); done {
			return code
		}
		rows := make([][]string, 0, len(list))
		for _, b := range list {
			rows = append(rows, []string{
				b.ID,
				b.HostID,
				b.WorkloadKey,
				b.ContainerScope,
				string(b.Status),
				strconv.FormatInt(b.ObservationCount, 10),
				strconv.Itoa(len(b.Processes)),
				strconv.Itoa(len(b.Egress)),
				opsYesNo(b.Poisoned),
			})
		}
		writeTable(a.stdout, []string{"ID", "HOST", "WORKLOAD", "SCOPE", "STATUS", "OBS", "PROCS", "EGRESS", "POISONED"}, rows)
	case "show":
		id := strings.TrimSpace(pos[1])
		res, err := doSDK[struct{}, ebpfBaselineEnvelope](c, ctx, http.MethodGet, "/api/v1/ebpf/baselines/"+url.PathEscape(id), nil, nil)
		if err != nil {
			return a.errf("runtime baselines show: %v", err)
		}
		b := res.Baseline
		if code, done := writeJSONField(a, g, map[string]any{"baseline": b}, "baseline"); done {
			return code
		}
		fmt.Fprintf(a.stdout, "ID: %s\n", b.ID)
		fmt.Fprintf(a.stdout, "Host: %s\n", ebpfBaselineOrDash(b.HostID))
		fmt.Fprintf(a.stdout, "Workload: %s\n", ebpfBaselineOrDash(b.WorkloadKey))
		fmt.Fprintf(a.stdout, "Scope: %s\n", ebpfBaselineOrDash(b.ContainerScope))
		fmt.Fprintf(a.stdout, "Status: %s\n", b.Status)
		fmt.Fprintf(a.stdout, "Observations: %d\n", b.ObservationCount)
		fmt.Fprintf(a.stdout, "Critical Alerts: %d\n", b.CriticalAlertCount)
		fmt.Fprintf(a.stdout, "Poisoned: %s\n", opsYesNo(b.Poisoned))
		if b.PoisonedReason != "" {
			fmt.Fprintf(a.stdout, "Poisoned Reason: %s\n", b.PoisonedReason)
		}
		if b.LastCriticalAlertAt != nil {
			fmt.Fprintf(a.stdout, "Last Critical Alert: %s\n", opsTime(*b.LastCriticalAlertAt))
		}
		fmt.Fprintf(a.stdout, "First Observed: %s\n", opsTime(b.FirstObservedAt))
		fmt.Fprintf(a.stdout, "Last Observed: %s\n", opsTime(b.LastObservedAt))
		fmt.Fprintf(a.stdout, "Promoted: %s\n", ebpfBaselineTimePtr(b.PromotedAt))
		fmt.Fprintf(a.stdout, "Promoted By: %s\n", ebpfBaselineOrDash(b.PromotedBy))
		fmt.Fprintf(a.stdout, "Frozen: %s\n", ebpfBaselineTimePtr(b.FrozenAt))
		fmt.Fprintf(a.stdout, "Frozen By: %s\n", ebpfBaselineOrDash(b.FrozenBy))
		fmt.Fprintln(a.stdout)
		if b.ProcessesTruncated {
			fmt.Fprintln(a.stdout, "Processes (truncated):")
		} else {
			fmt.Fprintln(a.stdout, "Processes:")
		}
		if len(b.Processes) == 0 {
			fmt.Fprintln(a.stdout, "  (none)")
		} else {
			rows := make([][]string, 0, len(b.Processes))
			for _, p := range b.Processes {
				rows = append(rows, []string{
					p.Comm,
					truncateText(p.ExePath, 48),
					ebpfBaselineOrDash(p.ParentComm),
					strconv.FormatUint(uint64(p.UID), 10),
					p.ContainerScope,
					strconv.FormatInt(p.Count, 10),
				})
			}
			writeTable(a.stdout, []string{"COMM", "EXE", "PARENT", "UID", "SCOPE", "COUNT"}, rows)
		}
		fmt.Fprintln(a.stdout)
		if b.EgressTruncated {
			fmt.Fprintln(a.stdout, "Egress (truncated):")
		} else {
			fmt.Fprintln(a.stdout, "Egress:")
		}
		if len(b.Egress) == 0 {
			fmt.Fprintln(a.stdout, "  (none)")
		} else {
			rows := make([][]string, 0, len(b.Egress))
			for _, e := range b.Egress {
				rows = append(rows, []string{
					e.Comm,
					e.Proto,
					strconv.Itoa(int(e.DstPort)),
					e.DstScope,
					strconv.FormatInt(e.Count, 10),
				})
			}
			writeTable(a.stdout, []string{"COMM", "PROTO", "PORT", "DST SCOPE", "COUNT"}, rows)
		}
	case "promote":
		id := strings.TrimSpace(pos[1])
		res, err := postInto[ebpfBaselineEnvelope](c, ctx, "/api/v1/ebpf/baselines/"+url.PathEscape(id)+"/promote", nil)
		if err != nil {
			return a.errf("runtime baselines promote: %v", err)
		}
		b := res.Baseline
		if code, done := writeJSONField(a, g, map[string]any{"baseline": b}, "baseline"); done {
			return code
		}
		displayID := b.ID
		if displayID == "" {
			displayID = id
		}
		fmt.Fprintf(a.stdout, "Promoted baseline %s (workload %s, status %s)\n", displayID, ebpfBaselineOrDash(b.WorkloadKey), b.Status)
	case "freeze":
		id := strings.TrimSpace(pos[1])
		res, err := postInto[ebpfBaselineEnvelope](c, ctx, "/api/v1/ebpf/baselines/"+url.PathEscape(id)+"/freeze", nil)
		if err != nil {
			return a.errf("runtime baselines freeze: %v", err)
		}
		b := res.Baseline
		if code, done := writeJSONField(a, g, map[string]any{"baseline": b}, "baseline"); done {
			return code
		}
		displayID := b.ID
		if displayID == "" {
			displayID = id
		}
		fmt.Fprintf(a.stdout, "Frozen baseline %s (workload %s, status %s)\n", displayID, ebpfBaselineOrDash(b.WorkloadKey), b.Status)
	case "delete":
		id := strings.TrimSpace(pos[1])
		if err := delPath(c, ctx, "/api/v1/ebpf/baselines/"+url.PathEscape(id)); err != nil {
			return a.errf("runtime baselines delete: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
			return code
		}
		fmt.Fprintf(a.stdout, "Deleted baseline %s\n", id)
	}
	return 0
}
