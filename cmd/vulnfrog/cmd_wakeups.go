package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdWakeup(args []string, g globalFlags) int {
	p := a.newParser("wakeup", &g)
	name := p.fs.String("name", "", "wakeup name")
	targetType := p.fs.String("type", "", "target type (openclaw, hermes, agent_webhook)")
	targetURL := p.fs.String("target-url", "", "target webhook URL")
	webhookURL := p.fs.String("webhook-url", "", "alias for --target-url")
	minSeverity := p.fs.String("min-severity", "", "minimum severity (critical, high, medium, low, info; default: workspace default)")
	eventsFlag := p.fs.String("events", "", "comma-separated trigger events such as runtime_detection, attack_path, kev_promoted, epss_spike (default: all)")
	cooldown := p.fs.Int("cooldown", 30, "cooldown in minutes per finding")
	maxPerHour := p.fs.Int("max-per-hour", 10, "maximum wakeups per hour")
	includeMCPToken := p.fs.Bool("include-mcp-token", false, "include a short-lived read-only MCP token")
	enabled := p.fs.Bool("enabled", true, "enable the wakeup")
	token := p.fs.String("token", "", "bearer token for the target")
	secret := p.fs.String("secret", "", "HMAC secret for the target")
	authHeader := p.fs.String("auth-header", "", "Authorization header for agent_webhook targets")
	agentID := p.fs.String("agent-id", "", "OpenClaw agent ID")
	wakeMode := p.fs.String("wake-mode", "", "OpenClaw wake mode (now, next-heartbeat)")
	endpointMode := p.fs.String("endpoint-mode", "", "OpenClaw endpoint mode (agent, wake)")
	deliver := p.fs.Bool("deliver", true, "OpenClaw deliver flag")
	promptTemplate := p.fs.String("prompt-template", "", "custom prompt template")
	repeatMode := p.fs.String("repeat-mode", "cooldown", "repeat mode (cooldown, once)")
	id := p.fs.String("id", "", "wakeup ID to update")
	limit := p.fs.Int("limit", 50, "maximum history events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}

	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog wakeup <list|create|delete|test|history> [flags]")
		return 2
	}
	if len(pos) == 0 {
		return usage()
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	switch sub {
	case "list", "history":
		if len(pos) > 1 {
			return usage()
		}
	case "create":
		if len(pos) > 1 {
			return usage()
		}
	case "delete", "test":
		if len(pos) != 2 {
			return usage()
		}
	default:
		return usage()
	}

	idRef := strings.TrimSpace(*id)
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	repeat := strings.ToLower(strings.TrimSpace(*repeatMode))
	switch repeat {
	case models.WakeupRepeatCooldown, models.WakeupRepeatOnce:
	default:
		fmt.Fprintf(a.stderr, "vulnfrog wakeup: invalid --repeat-mode %q (valid: cooldown, once)\n", *repeatMode)
		return 2
	}

	if sub == "create" && idRef == "" {
		if strings.TrimSpace(*name) == "" {
			fmt.Fprintln(a.stderr, "vulnfrog wakeup create: --name is required")
			return 2
		}
		if strings.TrimSpace(*targetType) == "" {
			fmt.Fprintln(a.stderr, "vulnfrog wakeup create: --type is required")
			return 2
		}
		if opsFirstNonEmpty(*targetURL, *webhookURL) == "" {
			fmt.Fprintln(a.stderr, "vulnfrog wakeup create: --target-url (or --webhook-url) is required")
			return 2
		}
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch sub {
	case "list":
		wakeups, err := c.ListWakeups(ctx)
		if err != nil {
			return a.errf("list wakeups: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"wakeups": wakeups}); err != nil {
				return a.errf("encode wakeups: %v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(wakeups))
		for _, wk := range wakeups {
			events := strings.Join(wk.Events, ", ")
			if events == "" {
				events = "all"
			}
			repeat := wk.RepeatMode
			if repeat == "" {
				repeat = models.WakeupRepeatCooldown
			}
			rows = append(rows, []string{
				wk.ID,
				wk.Name,
				string(wk.TargetType),
				opsYesNo(wk.Enabled),
				string(wk.MinSeverity),
				fmt.Sprintf("%dm", wk.CooldownMinutes),
				strconv.Itoa(wk.MaxPerHour),
				repeat,
				opsYesNo(wk.IncludeMCPToken),
				events,
			})
		}
		writeTable(a.stdout, []string{"ID", "NAME", "TYPE", "ENABLED", "MIN SEV", "COOLDOWN", "MAX/HR", "REPEAT", "MCP TOKEN", "EVENTS"}, rows)
		return 0
	case "create":
		var wakeup models.AgentWakeup
		if idRef != "" {
			req, err := opsWakeupUpdateRequest(visited, *name, *targetType, *targetURL, *webhookURL,
				*minSeverity, *eventsFlag, *cooldown, *maxPerHour, *includeMCPToken, *enabled,
				*token, *secret, *authHeader, *agentID, *wakeMode, *endpointMode, *deliver, *promptTemplate, repeat)
			if err != nil {
				fmt.Fprintf(a.stderr, "vulnfrog wakeup create: %v\n", err)
				return 2
			}
			wakeup, err = c.UpdateWakeup(ctx, idRef, req)
			if err != nil {
				return a.errf("save wakeup: %v", err)
			}
		} else {
			req, err := opsWakeupRequest(*id, *name, *targetType, *targetURL, *webhookURL,
				*minSeverity, *eventsFlag, *cooldown, *maxPerHour, *includeMCPToken, *enabled,
				*token, *secret, *authHeader, *agentID, *wakeMode, *endpointMode, *deliver, *promptTemplate, repeat)
			if err != nil {
				fmt.Fprintf(a.stderr, "vulnfrog wakeup create: %v\n", err)
				return 2
			}
			wakeup, err = c.UpsertWakeup(ctx, req)
			if err != nil {
				return a.errf("save wakeup: %v", err)
			}
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"wakeup": wakeup}); err != nil {
				return a.errf("encode wakeup: %v", err)
			}
			return 0
		}
		action := "created"
		if idRef != "" {
			action = "updated"
		}
		fmt.Fprintf(a.stdout, "Agent wakeup %s\n", action)
		opsPrintWakeup(a.stdout, wakeup)
		return 0
	case "delete":
		if err := c.DeleteWakeup(ctx, pos[1]); err != nil {
			return a.errf("delete wakeup: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "deleted": pos[1]}); err != nil {
				return a.errf("encode confirmation: %v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Deleted wakeup %s\n", pos[1])
		return 0
	case "test":
		res, err := c.TestWakeup(ctx, pos[1])
		if err != nil {
			return a.errf("test wakeup: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, res); err != nil {
				return a.errf("encode test result: %v", err)
			}
			if !res.OK {
				return 1
			}
			return 0
		}
		if !res.OK {
			msg := strings.TrimSpace(res.Error)
			if msg == "" {
				msg = "unknown error"
			}
			fmt.Fprintf(a.stderr, "vulnfrog: wakeup test failed: %s\n", msg)
			return 1
		}
		fmt.Fprintf(a.stdout, "Wakeup %s test succeeded\n", pos[1])
		if res.Event != nil {
			fmt.Fprintf(a.stdout, "  Status: %s\n", res.Event.Status)
			if res.Event.HTTPStatus != 0 {
				fmt.Fprintf(a.stdout, "  HTTP:   %d\n", res.Event.HTTPStatus)
			}
			if res.Event.ResponseID != "" {
				fmt.Fprintf(a.stdout, "  Task:   %s\n", res.Event.ResponseID)
			}
		}
		return 0
	case "history":
		events, err := c.ListWakeupEvents(ctx, *limit)
		if err != nil {
			return a.errf("list wakeup events: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"events": events}); err != nil {
				return a.errf("encode wakeup events: %v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(events))
		for _, ev := range events {
			httpStatus := "-"
			if ev.HTTPStatus != 0 {
				httpStatus = strconv.Itoa(ev.HTTPStatus)
			}
			wakeupName := ev.WakeupName
			if wakeupName == "" {
				wakeupName = ev.WakeupID
			}
			rows = append(rows, []string{
				opsTime(ev.SentAt),
				wakeupName,
				ev.TriggerEvent,
				ev.Hostname,
				colorSev(ev.Severity, a.useColor()),
				ev.Status,
				httpStatus,
				truncateText(ev.Title, 60),
			})
		}
		writeTable(a.stdout, []string{"TIME", "WAKEUP", "EVENT", "HOST", "SEV", "STATUS", "HTTP", "TITLE"}, rows)
		return 0
	default:
		return usage()
	}
}

func opsWakeupRequest(id, name, targetType, targetURL, webhookURL, minSeverity, eventsFlag string,
	cooldown, maxPerHour int, includeMCPToken, enabled bool,
	token, secret, authHeader, agentID, wakeMode, endpointMode string, deliver bool, promptTemplate, repeatMode string,
) (WakeupUpsertRequest, error) {
	t := strings.ToLower(strings.TrimSpace(targetType))
	switch t {
	case string(models.WakeupTargetOpenClaw), string(models.WakeupTargetHermes), string(models.WakeupTargetAgentWebhook):
	default:
		return WakeupUpsertRequest{}, fmt.Errorf("invalid --type %q (valid: openclaw, hermes, agent_webhook)", targetType)
	}
	target := opsFirstNonEmpty(targetURL, webhookURL)
	if target == "" {
		return WakeupUpsertRequest{}, fmt.Errorf("--target-url (or --webhook-url) is required")
	}

	cfg := map[string]string{
		"url":     target,
		"deliver": strconv.FormatBool(deliver),
	}
	set := func(key, value string) {
		if v := strings.TrimSpace(value); v != "" {
			cfg[key] = v
		}
	}
	set("token", token)
	set("secret", secret)
	set("auth_header", authHeader)
	set("agent_id", agentID)
	set("wake_mode", wakeMode)
	set("endpoint_mode", endpointMode)
	set("prompt_template", promptTemplate)

	var events []string
	for _, raw := range strings.Split(eventsFlag, ",") {
		if ev := strings.ToLower(strings.TrimSpace(raw)); ev != "" {
			events = append(events, ev)
		}
	}

	enabledCopy := enabled
	cooldownCopy := cooldown
	maxPerHourCopy := maxPerHour
	req := WakeupUpsertRequest{
		ID:              strings.TrimSpace(id),
		Name:            strings.TrimSpace(name),
		TargetType:      t,
		Enabled:         &enabledCopy,
		MinSeverity:     strings.ToLower(strings.TrimSpace(minSeverity)),
		Events:          events,
		CooldownMinutes: &cooldownCopy,
		MaxPerHour:      &maxPerHourCopy,
		IncludeMCPToken: includeMCPToken,
		RepeatMode:      repeatMode,
		Config:          cfg,
	}
	if req.MinSeverity != "" && models.SeverityRank(models.Severity(req.MinSeverity)) == 0 {
		return WakeupUpsertRequest{}, fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", minSeverity)
	}
	return req, nil
}

func opsWakeupUpdateRequest(visited map[string]bool, name, targetType, targetURL, webhookURL, minSeverity, eventsFlag string,
	cooldown, maxPerHour int, includeMCPToken, enabled bool,
	token, secret, authHeader, agentID, wakeMode, endpointMode string, deliver bool, promptTemplate, repeatMode string,
) (WakeupUpdateRequest, error) {
	var req WakeupUpdateRequest
	if visited["name"] {
		v := strings.TrimSpace(name)
		req.Name = &v
	}
	if visited["type"] {
		t := strings.ToLower(strings.TrimSpace(targetType))
		switch t {
		case string(models.WakeupTargetOpenClaw), string(models.WakeupTargetHermes), string(models.WakeupTargetAgentWebhook):
		default:
			return WakeupUpdateRequest{}, fmt.Errorf("invalid --type %q (valid: openclaw, hermes, agent_webhook)", targetType)
		}
		req.TargetType = &t
	}
	if visited["target-url"] || visited["webhook-url"] {
		target := opsFirstNonEmpty(targetURL, webhookURL)
		if target == "" {
			return WakeupUpdateRequest{}, fmt.Errorf("--target-url (or --webhook-url) must not be empty")
		}
		req.Config = map[string]string{"url": target}
	}
	cfg := func(key, value string) {
		if req.Config == nil {
			req.Config = map[string]string{}
		}
		req.Config[key] = value
	}
	if visited["token"] {
		cfg("token", strings.TrimSpace(token))
	}
	if visited["secret"] {
		cfg("secret", strings.TrimSpace(secret))
	}
	if visited["auth-header"] {
		cfg("auth_header", strings.TrimSpace(authHeader))
	}
	if visited["agent-id"] {
		cfg("agent_id", strings.TrimSpace(agentID))
	}
	if visited["wake-mode"] {
		cfg("wake_mode", strings.TrimSpace(wakeMode))
	}
	if visited["endpoint-mode"] {
		cfg("endpoint_mode", strings.TrimSpace(endpointMode))
	}
	if visited["prompt-template"] {
		cfg("prompt_template", strings.TrimSpace(promptTemplate))
	}
	if visited["deliver"] {
		cfg("deliver", strconv.FormatBool(deliver))
	}
	if visited["min-severity"] {
		v := strings.ToLower(strings.TrimSpace(minSeverity))
		if v != "" && models.SeverityRank(models.Severity(v)) == 0 {
			return WakeupUpdateRequest{}, fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", minSeverity)
		}
		req.MinSeverity = &v
	}
	if visited["events"] {
		events := make([]string, 0)
		for _, raw := range strings.Split(eventsFlag, ",") {
			if ev := strings.ToLower(strings.TrimSpace(raw)); ev != "" {
				events = append(events, ev)
			}
		}
		req.Events = &events
	}
	if visited["cooldown"] {
		v := cooldown
		req.CooldownMinutes = &v
	}
	if visited["max-per-hour"] {
		v := maxPerHour
		req.MaxPerHour = &v
	}
	if visited["include-mcp-token"] {
		v := includeMCPToken
		req.IncludeMCPToken = &v
	}
	if visited["repeat-mode"] {
		v := repeatMode
		req.RepeatMode = &v
	}
	if visited["enabled"] {
		v := enabled
		req.Enabled = &v
	}
	return req, nil
}

func opsPrintWakeup(w io.Writer, wk models.AgentWakeup) {
	fmt.Fprintf(w, "  ID:              %s\n", wk.ID)
	fmt.Fprintf(w, "  Name:            %s\n", wk.Name)
	fmt.Fprintf(w, "  Type:            %s\n", wk.TargetType)
	fmt.Fprintf(w, "  Enabled:         %s\n", opsYesNo(wk.Enabled))
	fmt.Fprintf(w, "  Min severity:    %s\n", wk.MinSeverity)
	events := strings.Join(wk.Events, ", ")
	if events == "" {
		events = "all"
	}
	fmt.Fprintf(w, "  Events:          %s\n", events)
	fmt.Fprintf(w, "  Cooldown:        %dm\n", wk.CooldownMinutes)
	fmt.Fprintf(w, "  Max per hour:    %d\n", wk.MaxPerHour)
	repeat := wk.RepeatMode
	if repeat == "" {
		repeat = models.WakeupRepeatCooldown
	}
	fmt.Fprintf(w, "  Repeat:          %s\n", repeat)
	fmt.Fprintf(w, "  Include MCP token: %s\n", opsYesNo(wk.IncludeMCPToken))
	if summary := opsConfigSummary(wk.Config); summary != "" {
		fmt.Fprintf(w, "  Config:          %s\n", summary)
	}
}
