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
	"github.com/lilfrogdev/vulnfrog/internal/webhooks"
)

const webhooksUsage = "usage: vulnfrog webhooks <list|get|add|update|delete|test|deliveries> [flags]"

func (a *cliApp) cmdWebhooks(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, webhooksUsage)
		return 2
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "list":
		return a.cmdWebhooksList(args[1:], g)
	case "get":
		return a.cmdWebhooksGet(args[1:], g)
	case "add", "create":
		return a.cmdWebhooksAdd(args[1:], g)
	case "update":
		return a.cmdWebhooksUpdate(args[1:], g)
	case "delete":
		return a.cmdWebhooksDelete(args[1:], g)
	case "test":
		return a.cmdWebhooksTest(args[1:], g)
	case "deliveries":
		return a.cmdWebhooksDeliveries(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, webhooksUsage)
		return 0
	default:
		fmt.Fprintf(a.stderr, "vulnfrog webhooks: unknown subcommand %q\n", args[0])
		fmt.Fprintln(a.stderr, webhooksUsage)
		return 2
	}
}

type webhookFlags struct {
	name, url, format, payloadFormat, secret *string
	bearerToken                              *string
	generateSecret                           *bool
	minSeverity, repeatMode                  *string
	timeout, payloadMode                     *string
	promptTemplate, promptFile               *string
	cooldown, maxPerHour                     *int
	includeMCPToken, enabled, disabled       *bool
	clearHostTags, clearCategories           *bool
	headers, events, hostTags, categories    stringListFlag
}

func registerWebhookFlags(p *flagParser, includeEnable bool) *webhookFlags {
	f := &webhookFlags{}
	f.name = p.fs.String("name", "", "webhook name")
	f.url = new(string)
	f.format = p.fs.String("format", "", "payload format (native, compact, ocsf)")
	f.payloadFormat = p.fs.String("payload-format", "", "alias for --format")
	f.secret = p.fs.String("secret", "", "HMAC signing secret")
	f.generateSecret = p.fs.Bool("generate-secret", false, "generate or rotate the HMAC signing secret and show it once")
	f.bearerToken = p.fs.String("bearer-token", "", "set the Authorization bearer token (empty clears it)")
	f.minSeverity = p.fs.String("min-severity", "", "minimum severity (critical, high, medium, low, info)")
	f.repeatMode = p.fs.String("repeat-mode", "", "repeat mode (cooldown, once)")
	f.cooldown = p.fs.Int("cooldown", 30, "cooldown in minutes")
	f.maxPerHour = p.fs.Int("max-per-hour", 10, "maximum deliveries per hour")
	f.includeMCPToken = p.fs.Bool("include-mcp-token", false, "include a short-lived read-only MCP token")
	f.promptTemplate = p.fs.String("prompt-template", "", "custom prompt template")
	f.promptFile = p.fs.String("prompt-file", "", "read custom prompt template from file")
	f.timeout = p.fs.String("timeout", "", "delivery timeout duration (1s to 30s)")
	f.payloadMode = p.fs.String("payload-mode", "", "payload mode (standard or compact)")
	f.clearHostTags = p.fs.Bool("clear-host-tags", false, "clear host tag routing")
	f.clearCategories = p.fs.Bool("clear-categories", false, "clear category routing")
	if includeEnable {
		f.disabled = p.fs.Bool("disabled", false, "create the webhook disabled")
		f.enabled = p.fs.Bool("enabled", true, "enable or disable the webhook")
	} else {
		f.disabled = p.fs.Bool("disabled", false, "create the webhook disabled")
	}
	p.fs.Var(&f.headers, "header", "custom header key=value (repeatable)")
	p.fs.Var(&f.headers, "headers", "alias for --header")
	p.fs.Var(&f.events, "events", "comma-separated event subscriptions (repeatable)")
	p.fs.Var(&f.hostTags, "host-tag", "route by host tag KEY[=VALUE] (repeatable)")
	p.fs.Var(&f.categories, "category", "route by finding category (repeatable)")
	return f
}

func parseWebhookHeaders(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(values))
	for _, raw := range values {
		key, val, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, fmt.Errorf("invalid --header (expected key=value)")
		}
		out[key] = strings.TrimSpace(val)
	}
	return out, nil
}

func parseWebhookEvents(values []string) ([]string, error) {
	out := []string{}
	seen := map[string]struct{}{}
	for _, raw := range values {
		for _, part := range splitCSVList(raw) {
			ev := strings.ToLower(strings.TrimSpace(part))
			if !webhooks.ValidEvent(ev) {
				return nil, fmt.Errorf("invalid --events value %q", part)
			}
			if _, ok := seen[ev]; ok {
				continue
			}
			seen[ev] = struct{}{}
			out = append(out, ev)
		}
	}
	return out, nil
}

func parseWebhookFormat(raw string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(raw))
	switch models.WebhookPayloadFormat(format) {
	case models.WebhookFormatNative, models.WebhookFormatCompact, models.WebhookFormatOCSF:
		return format, nil
	default:
		return "", fmt.Errorf("invalid --format %q (valid: native, compact, ocsf)", raw)
	}
}

func parseWebhookRepeatMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if !webhooks.ValidRepeatMode(mode) {
		return "", fmt.Errorf("invalid --repeat-mode %q (valid: cooldown, once)", raw)
	}
	return mode, nil
}

func applyWebhookCommonFlags(req *WebhookRequest, f *webhookFlags, visited map[string]bool, updating bool) error {
	formatRaw := *f.format
	if strings.TrimSpace(formatRaw) == "" {
		formatRaw = *f.payloadFormat
	}
	if visited["format"] || visited["payload-format"] || (!updating && formatRaw != "") {
		format, err := parseWebhookFormat(formatRaw)
		if err != nil {
			return err
		}
		req.PayloadFormat = format
	}
	if visited["name"] {
		name := strings.TrimSpace(*f.name)
		if name == "" {
			return fmt.Errorf("--name must not be empty")
		}
		req.Name = name
	}
	if visited["url"] {
		target := strings.TrimSpace(*f.url)
		if target == "" {
			return fmt.Errorf("--url must not be empty")
		}
		req.URL = target
	}
	if visited["min-severity"] {
		sev := strings.ToLower(strings.TrimSpace(*f.minSeverity))
		if sev != "" && models.SeverityRank(models.Severity(sev)) == 0 {
			return fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", *f.minSeverity)
		}
		req.MinSeverity = sev
	}
	if visited["events"] {
		events, err := parseWebhookEvents(f.events)
		if err != nil {
			return err
		}
		req.Events = &events
	}
	req.GenerateSigningSecret = *f.generateSecret
	if visited["secret"] {
		if req.GenerateSigningSecret {
			return fmt.Errorf("--secret and --generate-secret are mutually exclusive")
		}
		secret := strings.TrimSpace(*f.secret)
		req.SigningSecret = &secret
	}
	if visited["header"] || visited["headers"] {
		headers, err := parseWebhookHeaders(f.headers)
		if err != nil {
			return err
		}
		req.Headers = headers
	}
	if visited["bearer-token"] {
		if webhooks.HasAuthorizationHeader(req.Headers) {
			return fmt.Errorf("--bearer-token and --header Authorization are mutually exclusive")
		}
		token := *f.bearerToken
		if _, err := webhooks.NormalizeBearerToken(token); err != nil {
			return fmt.Errorf("invalid --bearer-token: %w", err)
		}
		req.BearerToken = &token
	}
	if visited["cooldown"] {
		v := *f.cooldown
		if err := notification.ValidateAlertCooldown(&v); err != nil {
			return err
		}
		req.CooldownMinutes = &v
	}
	if visited["max-per-hour"] {
		if *f.maxPerHour < 0 {
			return fmt.Errorf("--max-per-hour must be >= 0")
		}
		v := *f.maxPerHour
		req.MaxPerHour = &v
	}
	if visited["repeat-mode"] {
		mode, err := parseWebhookRepeatMode(*f.repeatMode)
		if err != nil {
			return err
		}
		req.RepeatMode = mode
	}
	if visited["include-mcp-token"] {
		v := *f.includeMCPToken
		req.IncludeMCPToken = &v
	}
	if visited["enabled"] && visited["disabled"] {
		return fmt.Errorf("--enabled and --disabled are mutually exclusive")
	}
	if visited["enabled"] && updating {
		v := *f.enabled
		req.Enabled = &v
	}
	if visited["disabled"] {
		v := !*f.disabled
		req.Enabled = &v
	}
	if visited["prompt-file"] && visited["prompt-template"] {
		return fmt.Errorf("--prompt-file and --prompt-template are mutually exclusive")
	}
	if visited["prompt-file"] {
		tmpl, err := loadPromptFile(*f.promptFile)
		if err != nil {
			return err
		}
		req.PromptTemplate = &tmpl
	} else if visited["prompt-template"] {
		tmpl := strings.TrimSpace(*f.promptTemplate)
		if tmpl != "" && visited["prompt-template"] {
			if err := notification.ValidatePromptTemplate(tmpl); err != nil {
				return err
			}
		}
		req.PromptTemplate = &tmpl
	}
	if visited["host-tag"] && *f.clearHostTags || visited["category"] && *f.clearCategories {
		return fmt.Errorf("route selection and clear flags are mutually exclusive")
	}
	var hostTags *map[string]string
	var categories *[]models.FindingCategory
	var timeoutSec *int
	var payloadMode *string
	if *f.clearHostTags && updating {
		empty := map[string]string{}
		hostTags = &empty
	} else if visited["host-tag"] {
		tags, err := parseHostTagFlags(f.hostTags)
		if err != nil {
			return err
		}
		hostTags = &tags
	}
	if *f.clearCategories && updating {
		empty := []models.FindingCategory{}
		categories = &empty
	} else if visited["category"] {
		cats, err := parseCategoryFlags(f.categories)
		if err != nil {
			return err
		}
		categories = &cats
	}
	if visited["timeout"] {
		v, err := parseWholeSecondsDuration("--timeout", *f.timeout, notification.MinTimeoutSeconds, notification.MaxTimeoutSeconds)
		if err != nil {
			return err
		}
		timeoutSec = &v
	}
	if visited["payload-mode"] {
		mode := strings.ToLower(strings.TrimSpace(*f.payloadMode))
		payloadMode = &mode
	}
	routeOpts := models.RouteOptions{TimeoutSeconds: timeoutSec, PayloadMode: derefString(payloadMode)}
	if hostTags != nil {
		routeOpts.HostTags = *hostTags
	}
	if categories != nil {
		routeOpts.Categories = *categories
	}
	if hostTags != nil || categories != nil || timeoutSec != nil || payloadMode != nil {
		if err := notification.ValidateRouteOptions(&routeOpts); err != nil {
			return err
		}
	}
	req.HostTags, req.Categories, req.TimeoutSeconds, req.PayloadMode = hostTags, categories, timeoutSec, payloadMode
	return nil
}

func derefString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func (a *cliApp) cmdWebhooksList(args []string, g globalFlags) int {
	p := a.newParser("webhooks list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog webhooks list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	list, err := c.ListWebhooks(context.Background())
	if err != nil {
		return a.errf("webhooks list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"webhooks": list}, "webhooks"); done {
		return code
	}
	rows := make([][]string, 0, len(list))
	for _, wh := range list {
		rows = append(rows, []string{
			wh.ID,
			wh.Name,
			truncateText(sanitizeExportURL(wh.URL), 60),
			opsYesNo(wh.Enabled),
			string(wh.PayloadFormat),
			string(wh.MinSeverity),
			joinOrDash(wh.Events),
			fmt.Sprintf("%dm", wh.CooldownMinutes),
			strconv.Itoa(wh.MaxPerHour),
			wh.RepeatMode,
			opsYesNo(wh.IncludeMCPToken),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "URL", "ENABLED", "FORMAT", "MIN SEV", "EVENTS", "COOLDOWN", "MAX/HR", "REPEAT", "MCP TOKEN"}, rows)
	return 0
}

func (a *cliApp) cmdWebhooksGet(args []string, g globalFlags) int {
	p := a.newParser("webhooks get", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog webhooks get <webhook-id> [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	wh, err := c.GetWebhook(context.Background(), strings.TrimSpace(pos[0]))
	if err != nil {
		return a.errf("webhooks get: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"webhook": wh}, "webhook"); done {
		return code
	}
	opsPrintWebhook(a.stdout, wh)
	return 0
}

func (a *cliApp) cmdWebhooksAdd(args []string, g globalFlags) int {
	p := a.newParser("webhooks add", &g)
	f := registerWebhookFlags(p, false)
	cleanArgs, urls, err := stripURLFlags(args)
	if err != nil {
		return a.usagef("%v", err)
	}
	pos, code, ok := p.parse(cleanArgs)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog webhooks add --name <name> --url <url> [--format native|compact|ocsf] [--secret ... | --generate-secret] [--bearer-token ...] [--header k=v] [--min-severity ...] [--events ...] [--cooldown ...] [--max-per-hour ...] [--repeat-mode cooldown|once] [--include-mcp-token] [--prompt-template ...] [--disabled] [--json]")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(fl *flag.Flag) { visited[fl.Name] = true })
	resourceURL, serverURL := resolveCommandURLs(a, g, urls)
	if serverURL != "" {
		g.URL = serverURL
	}
	if resourceURL != "" {
		visited["url"] = true
		*f.url = resourceURL
	}
	if strings.TrimSpace(*f.name) == "" {
		return a.usagef("--name is required")
	}
	if strings.TrimSpace(*f.url) == "" {
		return a.usagef("--url is required")
	}
	req := WebhookRequest{Name: strings.TrimSpace(*f.name), URL: strings.TrimSpace(*f.url)}
	if !visited["format"] && !visited["payload-format"] {
		req.PayloadFormat = string(models.WebhookFormatNative)
	}
	if err := applyWebhookCommonFlags(&req, f, visited, false); err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.CreateWebhookWithResult(context.Background(), req)
	if err != nil {
		return a.errf("webhooks add: %v", err)
	}
	return a.printWebhookMutation(g, "Webhook created", res)
}

func (a *cliApp) cmdWebhooksUpdate(args []string, g globalFlags) int {
	p := a.newParser("webhooks update", &g)
	f := registerWebhookFlags(p, true)
	cleanArgs, urls, err := stripURLFlags(args)
	if err != nil {
		return a.usagef("%v", err)
	}
	pos, code, ok := p.parse(cleanArgs)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog webhooks update <webhook-id> [--name ...] [--url ...] [--format ...] [--secret ... | --generate-secret] [--bearer-token ...] [--header k=v] [--min-severity ...] [--events ...] [--cooldown ...] [--max-per-hour ...] [--repeat-mode ...] [--include-mcp-token=true|false] [--prompt-template ...] [--enabled=true|false] [--json]")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(fl *flag.Flag) { visited[fl.Name] = true })
	resourceURL, serverURL := resolveCommandURLs(a, g, urls)
	if serverURL != "" {
		g.URL = serverURL
	}
	if resourceURL != "" {
		visited["url"] = true
		*f.url = resourceURL
	}
	var req WebhookRequest
	if err := applyWebhookCommonFlags(&req, f, visited, true); err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.UpdateWebhookWithResult(context.Background(), strings.TrimSpace(pos[0]), req)
	if err != nil {
		return a.errf("webhooks update: %v", err)
	}
	return a.printWebhookMutation(g, "Webhook updated", res)
}

func (a *cliApp) printWebhookMutation(g globalFlags, message string, res WebhookMutationResult) int {
	if code, done := writeJSONField(a, g, res, "webhook"); done {
		return code
	}
	fmt.Fprintln(a.stdout, message)
	opsPrintWebhook(a.stdout, res.Webhook)
	if res.GeneratedSigningSecret != "" {
		fmt.Fprintf(a.stdout, "Signing secret (shown once): %s\n", res.GeneratedSigningSecret)
	}
	return 0
}

func (a *cliApp) cmdWebhooksDelete(args []string, g globalFlags) int {
	p := a.newParser("webhooks delete", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog webhooks delete <webhook-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.DeleteWebhook(context.Background(), id); err != nil {
		return a.errf("webhooks delete: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Deleted webhook %s\n", id)
	return 0
}

func (a *cliApp) cmdWebhooksTest(args []string, g globalFlags) int {
	p := a.newParser("webhooks test", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog webhooks test <webhook-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	res, err := c.TestWebhook(context.Background(), id)
	if err != nil {
		return a.errf("webhooks test: %v", err)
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
		fmt.Fprintf(a.stderr, "vulnfrog: webhook test failed: %s\n", msg)
		return 1
	}
	fmt.Fprintf(a.stdout, "Webhook %s test succeeded\n", id)
	if res.Delivery != nil {
		fmt.Fprintf(a.stdout, "  Status: %s\n", res.Delivery.Status)
		if res.Delivery.HTTPStatus != 0 {
			fmt.Fprintf(a.stdout, "  HTTP:   %d\n", res.Delivery.HTTPStatus)
		}
	}
	return 0
}

func (a *cliApp) cmdWebhooksDeliveries(args []string, g globalFlags) int {
	p := a.newParser("webhooks deliveries", &g)
	limit := p.fs.Int("limit", 50, "maximum deliveries")
	webhookID := p.fs.String("webhook-id", "", "filter by webhook ID")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 1 {
		return a.usagef("usage: vulnfrog webhooks deliveries [<webhook-id>] [--limit n] [--json]")
	}
	if *limit <= 0 || *limit > 500 {
		return a.usagef("--limit must be between 1 and 500")
	}
	id := strings.TrimSpace(*webhookID)
	if len(pos) == 1 && strings.TrimSpace(pos[0]) != "" {
		id = strings.TrimSpace(pos[0])
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	deliveries, err := c.ListWebhookDeliveries(context.Background(), id, *limit)
	if err != nil {
		return a.errf("webhooks deliveries: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"deliveries": deliveries}, "webhook deliveries"); done {
		return code
	}
	rows := make([][]string, 0, len(deliveries))
	for _, d := range deliveries {
		httpStatus := "-"
		if d.HTTPStatus != 0 {
			httpStatus = strconv.Itoa(d.HTTPStatus)
		}
		whName := d.WebhookName
		if whName == "" {
			whName = d.WebhookID
		}
		rows = append(rows, []string{
			opsTime(d.SentAt),
			whName,
			d.EventType,
			orDash(d.Hostname),
			colorSev(d.Severity, a.useColor()),
			d.Status,
			httpStatus,
			truncateText(d.Title, 60),
		})
	}
	writeTable(a.stdout, []string{"TIME", "WEBHOOK", "EVENT", "HOST", "SEV", "STATUS", "HTTP", "TITLE"}, rows)
	return 0
}

func opsPrintWebhook(w io.Writer, wh models.Webhook) {
	fmt.Fprintf(w, "  ID:           %s\n  Name:         %s\n  URL:          %s\n  Enabled:      %s\n  Format:       %s\n  Min severity: %s\n",
		wh.ID, wh.Name, sanitizeExportURL(wh.URL), opsYesNo(wh.Enabled), wh.PayloadFormat, wh.MinSeverity)
	fmt.Fprintf(w, "  Events:       %s\n  Cooldown:     %dm\n  Max/hour:     %d\n  Repeat:       %s\n  MCP token:    %s\n",
		joinOrDash(wh.Events), wh.CooldownMinutes, wh.MaxPerHour, wh.RepeatMode, opsYesNo(wh.IncludeMCPToken))
	if wh.SigningSecretConfigured {
		masked := wh.SigningSecretMasked
		if masked == "" {
			masked = "-"
		}
		fmt.Fprintf(w, "  Secret:       %s\n", masked)
	}
	if len(wh.Headers) > 0 {
		keys := make([]string, 0, len(wh.Headers))
		for k := range wh.Headers {
			keys = append(keys, k)
		}
		fmt.Fprintf(w, "  Headers:      %s\n", joinOrDash(keys))
	}
	if wh.PromptTemplate != "" {
		fmt.Fprintf(w, "  Prompt:       %s\n", truncateText(wh.PromptTemplate, 80))
	}
	printRouteOptions(w, 14, wh.RouteOptions)
}
