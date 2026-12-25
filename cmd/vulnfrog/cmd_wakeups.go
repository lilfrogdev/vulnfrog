package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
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
	promptFile := p.fs.String("prompt-file", "", "read custom prompt template from file")
	var routeFlags routeFlagValues
	routeFlags.register(p.fs)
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
	sub, validSub := notificationSubcommand(pos)
	if !validSub {
		return usage()
	}

	idRef := strings.TrimSpace(*id)
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	createErr := func(v any) int {
		fmt.Fprintf(a.stderr, "vulnfrog wakeup create: %v\n", v)
		return 2
	}

	repeat := strings.ToLower(strings.TrimSpace(*repeatMode))
	switch repeat {
	case models.WakeupRepeatCooldown, models.WakeupRepeatOnce:
	default:
		fmt.Fprintf(a.stderr, "vulnfrog wakeup: invalid --repeat-mode %q (valid: cooldown, once)\n", *repeatMode)
		return 2
	}

	if sub == "create" && idRef == "" {
		if strings.TrimSpace(*name) == "" {
			return createErr("--name is required")
		}
		if strings.TrimSpace(*targetType) == "" {
			return createErr("--type is required")
		}
		if opsFirstNonEmpty(*targetURL, *webhookURL) == "" {
			return createErr("--target-url (or --webhook-url) is required")
		}
	}

	var hostTags *map[string]string
	var categories *[]models.FindingCategory
	var timeoutSec *int
	var payloadMode *string
	promptValue := *promptTemplate
	if sub == "create" {
		if visited["prompt-file"] && visited["prompt-template"] {
			return createErr("--prompt-file and --prompt-template are mutually exclusive")
		}
		if visited["prompt-file"] {
			v, err := loadPromptFile(*promptFile)
			if err != nil {
				return createErr(err)
			}
			promptValue = v
		} else if visited["prompt-template"] {
			promptValue = strings.TrimSpace(promptValue)
			if err := notification.ValidatePromptTemplate(promptValue); err != nil {
				return createErr(err)
			}
		}
		var err error
		hostTags, categories, timeoutSec, payloadMode, err = routeFlags.parse(visited)
		if err != nil {
			return createErr(err)
		}
		t := strings.ToLower(strings.TrimSpace(*targetType))
		if idRef != "" && !visited["type"] {
			t = ""
		}
		if err := validateRouteFlags(t, true, hostTags, categories, timeoutSec, payloadMode); err != nil {
			return createErr(err)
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
		if code, done := writeJSONField(a, g, map[string]any{"wakeups": wakeups}, "wakeups"); done {
			return code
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
			req, err := opsWakeupUpdateRequest(visited, *name, *targetType, *targetURL, *webhookURL, *minSeverity, *eventsFlag, *cooldown, *maxPerHour, *includeMCPToken, *enabled, *token, *secret, *authHeader, *agentID, *wakeMode, *endpointMode, *deliver, promptValue, repeat, hostTags, categories, timeoutSec, payloadMode)
			if err != nil {
				return createErr(err)
			}
			wakeup, err = c.UpdateWakeup(ctx, idRef, req)
			if err != nil {
				return a.errf("save wakeup: %v", err)
			}
		} else {
			req, err := opsWakeupRequest(*id, *name, *targetType, *targetURL, *webhookURL, *minSeverity, *eventsFlag, *cooldown, *maxPerHour, *includeMCPToken, *enabled, *token, *secret, *authHeader, *agentID, *wakeMode, *endpointMode, *deliver, promptValue, repeat, hostTags, categories, timeoutSec, payloadMode)
			if err != nil {
				return createErr(err)
			}
			wakeup, err = c.UpsertWakeup(ctx, req)
			if err != nil {
				return a.errf("save wakeup: %v", err)
			}
		}
		if code, done := writeJSONField(a, g, map[string]any{"wakeup": wakeup}, "wakeup"); done {
			return code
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
		if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": pos[1]}, "confirmation"); done {
			return code
		}
		fmt.Fprintf(a.stdout, "Deleted wakeup %s\n", pos[1])
		return 0
	case "test":
		res, err := c.TestWakeup(ctx, pos[1])
		if err != nil {
			return a.errf("test wakeup: %v", err)
		}
		if code, done := writeJSONField(a, g, res, "test result"); done {
			if code != 0 {
				return code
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
		if code, done := writeJSONField(a, g, map[string]any{"events": events}, "wakeup events"); done {
			return code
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

func validWakeupTargetType(t string) bool {
	switch t {
	case string(models.WakeupTargetOpenClaw), string(models.WakeupTargetHermes), string(models.WakeupTargetAgentWebhook):
		return true
	}
	return false
}

func notificationSubcommand(pos []string) (string, bool) {
	if len(pos) == 0 {
		return "", false
	}
	sub := strings.ToLower(strings.TrimSpace(pos[0]))
	switch sub {
	case "list", "history", "create":
		return sub, len(pos) == 1
	case "delete", "test":
		return sub, len(pos) == 2
	}
	return "", false
}

func writeJSONField(a *cliApp, g globalFlags, payload any, label string) (int, bool) {
	if !g.JSON {
		return 0, false
	}
	if err := writeJSONOut(a.stdout, payload); err != nil {
		return a.errf("encode %s: %v", label, err), true
	}
	return 0, true
}

func parseWakeupEvents(raw string) []string {
	events := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		if ev := strings.ToLower(strings.TrimSpace(part)); ev != "" {
			events = append(events, ev)
		}
	}
	return events
}

func wakeupConfig(updating bool, visited map[string]bool, target string, deliver bool,
	token, secret, authHeader, agentID, wakeMode, endpointMode, promptTemplate string,
) map[string]string {
	cfg := map[string]string{}
	set := func(key, value string, flags ...string) {
		seen := false
		for _, flag := range flags {
			seen = seen || visited[flag]
		}
		v := strings.TrimSpace(value)
		if (!updating && v != "") || (updating && seen) {
			cfg[key] = v
		}
	}
	set("url", target, "target-url", "webhook-url")
	set("deliver", strconv.FormatBool(deliver), "deliver")
	set("token", token, "token")
	set("secret", secret, "secret")
	set("auth_header", authHeader, "auth-header")
	set("agent_id", agentID, "agent-id")
	set("wake_mode", wakeMode, "wake-mode")
	set("endpoint_mode", endpointMode, "endpoint-mode")
	set("prompt_template", promptTemplate, "prompt-template", "prompt-file")
	return cfg
}

func opsWakeupRequest(id, name, targetType, targetURL, webhookURL, minSeverity, eventsFlag string,
	cooldown, maxPerHour int, includeMCPToken, enabled bool,
	token, secret, authHeader, agentID, wakeMode, endpointMode string, deliver bool, promptTemplate, repeatMode string,
	hostTags *map[string]string, categories *[]models.FindingCategory, timeoutSec *int, payloadMode *string,
) (WakeupUpsertRequest, error) {
	t := strings.ToLower(strings.TrimSpace(targetType))
	if !validWakeupTargetType(t) {
		return WakeupUpsertRequest{}, fmt.Errorf("invalid --type %q (valid: openclaw, hermes, agent_webhook)", targetType)
	}
	target := opsFirstNonEmpty(targetURL, webhookURL)
	if target == "" {
		return WakeupUpsertRequest{}, fmt.Errorf("--target-url (or --webhook-url) is required")
	}
	enabledCopy, cooldownCopy, maxPerHourCopy := enabled, cooldown, maxPerHour
	req := WakeupUpsertRequest{
		ID: strings.TrimSpace(id), Name: strings.TrimSpace(name), TargetType: t,
		Enabled: &enabledCopy, MinSeverity: strings.ToLower(strings.TrimSpace(minSeverity)),
		HostTags: hostTags, Categories: categories, TimeoutSeconds: timeoutSec, PayloadMode: payloadMode,
		Events: parseWakeupEvents(eventsFlag), CooldownMinutes: &cooldownCopy, MaxPerHour: &maxPerHourCopy,
		IncludeMCPToken: includeMCPToken, RepeatMode: repeatMode,
		Config: wakeupConfig(false, nil, target, deliver, token, secret, authHeader, agentID, wakeMode, endpointMode, promptTemplate),
	}
	if req.MinSeverity != "" && models.SeverityRank(models.Severity(req.MinSeverity)) == 0 {
		return WakeupUpsertRequest{}, fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", minSeverity)
	}
	return req, nil
}

func opsWakeupUpdateRequest(visited map[string]bool, name, targetType, targetURL, webhookURL, minSeverity, eventsFlag string,
	cooldown, maxPerHour int, includeMCPToken, enabled bool,
	token, secret, authHeader, agentID, wakeMode, endpointMode string, deliver bool, promptTemplate, repeatMode string,
	hostTags *map[string]string, categories *[]models.FindingCategory, timeoutSec *int, payloadMode *string,
) (WakeupUpdateRequest, error) {
	var req WakeupUpdateRequest
	if visited["name"] {
		v := strings.TrimSpace(name)
		req.Name = &v
	}
	if visited["type"] {
		t := strings.ToLower(strings.TrimSpace(targetType))
		if !validWakeupTargetType(t) {
			return WakeupUpdateRequest{}, fmt.Errorf("invalid --type %q (valid: openclaw, hermes, agent_webhook)", targetType)
		}
		req.TargetType = &t
	}
	target := opsFirstNonEmpty(targetURL, webhookURL)
	if (visited["target-url"] || visited["webhook-url"]) && target == "" {
		return WakeupUpdateRequest{}, fmt.Errorf("--target-url (or --webhook-url) must not be empty")
	}
	if visited["min-severity"] {
		v := strings.ToLower(strings.TrimSpace(minSeverity))
		if v != "" && models.SeverityRank(models.Severity(v)) == 0 {
			return WakeupUpdateRequest{}, fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", minSeverity)
		}
		req.MinSeverity = &v
	}
	if visited["events"] {
		v := parseWakeupEvents(eventsFlag)
		req.Events = &v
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
	req.HostTags, req.Categories, req.TimeoutSeconds, req.PayloadMode = hostTags, categories, timeoutSec, payloadMode
	req.Config = wakeupConfig(true, visited, target, deliver, token, secret, authHeader, agentID, wakeMode, endpointMode, promptTemplate)
	return req, nil
}

func opsPrintWakeup(w io.Writer, wk models.AgentWakeup) {
	fmt.Fprintf(w, "  ID:              %s\n  Name:            %s\n  Type:            %s\n  Enabled:         %s\n  Min severity:    %s\n", wk.ID, wk.Name, wk.TargetType, opsYesNo(wk.Enabled), wk.MinSeverity)
	printRouteOptions(w, 17, wk.RouteOptions)
	events := strings.Join(wk.Events, ", ")
	if events == "" {
		events = "all"
	}
	repeat := wk.RepeatMode
	if repeat == "" {
		repeat = models.WakeupRepeatCooldown
	}
	fmt.Fprintf(w, "  Events:          %s\n  Cooldown:        %dm\n  Max per hour:    %d\n  Repeat:          %s\n  Include MCP token: %s\n", events, wk.CooldownMinutes, wk.MaxPerHour, repeat, opsYesNo(wk.IncludeMCPToken))
	if summary := opsConfigSummary(wk.Config); summary != "" {
		fmt.Fprintf(w, "  Config:          %s\n", summary)
	}
}
