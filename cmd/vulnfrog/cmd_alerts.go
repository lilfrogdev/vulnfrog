package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

func (a *cliApp) cmdAlert(args []string, g globalFlags) int {
	p := a.newParser("alert", &g)
	name := p.fs.String("name", "", "channel name")
	channelType := p.fs.String("type", "", "channel type (discord, slack, telegram, email, pagerduty, webhook)")
	minSeverity := p.fs.String("min-severity", "", "minimum severity (critical, high, medium, low, info; default: workspace default)")
	enabled := p.fs.Bool("enabled", true, "enable the channel")
	webhookURL := p.fs.String("webhook-url", "", "webhook URL (discord, slack, webhook)")
	routingKey := p.fs.String("routing-key", "", "PagerDuty routing key")
	endpoint := p.fs.String("endpoint", "", "custom endpoint (pagerduty, webhook)")
	botToken := p.fs.String("bot-token", "", "Telegram bot token")
	chatID := p.fs.String("chat-id", "", "Telegram chat ID")
	apiBase := p.fs.String("api-base", "", "Telegram API base URL")
	smtpHost := p.fs.String("smtp-host", "", "SMTP host")
	smtpPort := p.fs.String("smtp-port", "", "SMTP port")
	from := p.fs.String("from", "", "email sender address")
	to := p.fs.String("to", "", "email recipient addresses (comma-separated)")
	username := p.fs.String("username", "", "SMTP username")
	password := p.fs.String("password", "", "SMTP password")
	secret := p.fs.String("secret", "", "webhook HMAC secret")
	authHeader := p.fs.String("auth-header", "", "webhook Authorization header")
	requireStartTLS := p.fs.Bool("require-starttls", false, "require STARTTLS for email channels")
	cooldown := p.fs.Int("cooldown", 0, "cooldown in minutes")
	inheritCooldown := p.fs.Bool("inherit-cooldown", false, "inherit the workspace alert cooldown")
	var routeFlags routeFlagValues
	routeFlags.register(p.fs)
	id := p.fs.String("id", "", "channel ID to update")
	limit := p.fs.Int("limit", 50, "maximum history events")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}

	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog alert <list|create|delete|test|history> [flags]")
		return 2
	}
	sub, validSub := notificationSubcommand(pos)
	if !validSub {
		return usage()
	}

	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	idRef := strings.TrimSpace(*id)
	createErr := func(v any) int {
		fmt.Fprintf(a.stderr, "vulnfrog alert create: %v\n", v)
		return 2
	}

	if sub == "create" && idRef == "" {
		if strings.TrimSpace(*name) == "" {
			return createErr("--name is required")
		}
		if strings.TrimSpace(*channelType) == "" {
			return createErr("--type is required")
		}
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch sub {
	case "list":
		channels, err := c.ListAlertChannels(ctx)
		if err != nil {
			return a.errf("list alert channels: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"channels": channels}, "alert channels"); done {
			return code
		}
		rows := make([][]string, 0, len(channels))
		for _, ch := range channels {
			rows = append(rows, []string{
				ch.ID,
				ch.Name,
				string(ch.Type),
				opsYesNo(ch.Enabled),
				string(ch.MinSeverity),
				opsConfigSummary(ch.Config),
			})
		}
		writeTable(a.stdout, []string{"ID", "NAME", "TYPE", "ENABLED", "MIN SEV", "CONFIG"}, rows)
		return 0
	case "create":
		if visited["cooldown"] && *inheritCooldown {
			return createErr("--cooldown and --inherit-cooldown are mutually exclusive")
		}
		hostTags, categories, timeoutSec, payloadMode, err := routeFlags.parse(visited)
		if err != nil {
			return createErr(err)
		}
		t := strings.ToLower(strings.TrimSpace(*channelType))
		typeFlags := false
		for _, name := range strings.Fields("webhook-url endpoint payload-mode require-starttls routing-key bot-token chat-id api-base smtp-host smtp-port from to username password secret auth-header") {
			typeFlags = typeFlags || visited[name]
		}
		if idRef != "" && !visited["type"] && typeFlags {
			channels, err := c.ListAlertChannels(ctx)
			if err != nil {
				return a.errf("list alert channels: %v", err)
			}
			t = ""
			for _, ch := range channels {
				if ch.ID == idRef {
					t = string(ch.Type)
					break
				}
			}
			if t == "" {
				return createErr(fmt.Sprintf("alert channel %s not found; pass --type to create or update", idRef))
			}
		}
		if err := validateRouteFlags(t, false, hostTags, categories, timeoutSec, payloadMode); err != nil {
			return createErr(err)
		}
		updating := idRef != ""
		need, valid := alertRequiredConfig[t]
		if t == "" {
			if !updating || visited["type"] {
				return createErr("--type is required")
			}
		} else if !valid {
			return createErr(fmt.Errorf("invalid --type %q (valid: discord, slack, telegram, email, pagerduty, webhook)", *channelType))
		}
		enabledVal := *enabled
		minSev := strings.ToLower(strings.TrimSpace(*minSeverity))
		req := AlertChannelUpsertRequest{
			ID: idRef, HostTags: hostTags, Categories: categories,
			TimeoutSeconds: timeoutSec, PayloadMode: payloadMode,
		}
		if !updating || visited["name"] {
			req.Name = strings.TrimSpace(*name)
			if req.Name == "" {
				if updating {
					return createErr("--name must not be empty")
				}
				return createErr("--name is required")
			}
		}
		if !updating || visited["type"] {
			req.Type = t
		}
		if !updating || visited["enabled"] {
			req.Enabled = &enabledVal
		}
		if !updating || visited["min-severity"] {
			if minSev != "" && models.SeverityRank(models.Severity(minSev)) == 0 {
				return createErr(fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", *minSeverity))
			}
			req.MinSeverity = &minSev
		}
		if visited["cooldown"] {
			v := *cooldown
			if err := notification.ValidateAlertCooldown(&v); err != nil {
				return createErr(err)
			}
			req.CooldownMinutes = optionalInt{Set: true, Value: &v}
		} else if *inheritCooldown {
			req.CooldownMinutes = optionalInt{Set: true, Value: nil}
		}
		cfg := map[string]string{}
		addCfg := func(flagName, key, val string) {
			val = strings.TrimSpace(val)
			if (!updating && val != "") || (updating && visited[flagName]) {
				cfg[key] = val
			}
		}
		switch t {
		case "discord", "slack":
			addCfg("webhook-url", "webhook_url", *webhookURL)
		case "pagerduty":
			addCfg("routing-key", "routing_key", *routingKey)
			addCfg("endpoint", "endpoint", *endpoint)
		case "telegram":
			addCfg("bot-token", "bot_token", *botToken)
			addCfg("chat-id", "chat_id", *chatID)
			addCfg("api-base", "api_base", *apiBase)
		case "email":
			addCfg("smtp-host", "smtp_host", *smtpHost)
			addCfg("smtp-port", "smtp_port", *smtpPort)
			addCfg("from", "from", *from)
			addCfg("to", "to", *to)
			addCfg("username", "username", *username)
			addCfg("password", "password", *password)
		case "webhook":
			if visited["webhook-url"] || visited["endpoint"] {
				target := opsFirstNonEmpty(*webhookURL, *endpoint)
				if updating || target != "" {
					cfg["url"] = target
				}
			}
			addCfg("secret", "secret", *secret)
			addCfg("auth-header", "auth_header", *authHeader)
		}
		if t == "email" && visited["require-starttls"] {
			cfg["require_starttls"] = strconv.FormatBool(*requireStartTLS)
		}
		if !updating {
			for _, key := range need {
				if cfg[key] == "" {
					return createErr(fmt.Errorf("--%s is required for %s", strings.ReplaceAll(key, "_", "-"), t))
				}
			}
		}
		if len(cfg) > 0 {
			req.Config = cfg
		}
		channel, err := c.UpsertAlertChannel(ctx, req)
		if err != nil {
			return a.errf("save alert channel: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"channel": channel}, "alert channel"); done {
			return code
		}
		action := "created"
		if updating {
			action = "updated"
		}
		fmt.Fprintf(a.stdout, "Alert channel %s\n", action)
		opsPrintAlertChannel(a.stdout, channel)
		return 0
	case "delete":
		if err := c.DeleteAlertChannel(ctx, pos[1]); err != nil {
			return a.errf("delete alert channel: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": pos[1]}, "confirmation"); done {
			return code
		}
		fmt.Fprintf(a.stdout, "Deleted alert channel %s\n", pos[1])
		return 0
	case "test":
		res, err := c.TestAlertChannel(ctx, pos[1])
		if err != nil {
			return a.errf("test alert channel: %v", err)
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
			fmt.Fprintf(a.stderr, "vulnfrog: alert channel test failed: %s\n", msg)
			return 1
		}
		fmt.Fprintf(a.stdout, "Alert channel %s test succeeded\n", pos[1])
		return 0
	case "history":
		events, err := c.ListAlertEvents(ctx, *limit)
		if err != nil {
			return a.errf("list alert events: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"events": events}, "alert events"); done {
			return code
		}
		rows := make([][]string, 0, len(events))
		for _, ev := range events {
			rows = append(rows, []string{
				opsTime(ev.SentAt),
				ev.ChannelName,
				ev.Hostname,
				colorSev(ev.Severity, a.useColor()),
				ev.Status,
				truncateText(ev.Title, 60),
			})
		}
		writeTable(a.stdout, []string{"TIME", "CHANNEL", "HOST", "SEV", "STATUS", "TITLE"}, rows)
		return 0
	default:
		return usage()
	}
}

var alertRequiredConfig = map[string][]string{
	"discord": {"webhook_url"}, "slack": {"webhook_url"}, "pagerduty": {"routing_key"},
	"telegram": {"bot_token", "chat_id"}, "email": {"smtp_host", "from", "to"}, "webhook": {"url"},
}

func opsPrintAlertChannel(w io.Writer, ch models.AlertChannel) {
	fmt.Fprintf(w, "  ID:           %s\n  Name:         %s\n  Type:         %s\n  Enabled:      %s\n  Min severity: %s\n", ch.ID, ch.Name, ch.Type, opsYesNo(ch.Enabled), ch.MinSeverity)
	printRouteOptions(w, 14, ch.RouteOptions)
	if ch.CooldownMinutes != nil {
		fmt.Fprintf(w, "  Cooldown:     %dm\n", *ch.CooldownMinutes)
	}
	summary := opsConfigSummary(ch.Config)
	if summary == "" {
		summary = "-"
	}
	fmt.Fprintf(w, "  Config:       %s\n", summary)
}

func opsConfigSummary(cfg map[string]string) string {
	if len(cfg) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+cfg[k])
	}
	return strings.Join(parts, ", ")
}

func opsFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
