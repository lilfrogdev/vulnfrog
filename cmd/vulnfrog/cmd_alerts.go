package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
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

	if sub == "create" {
		if strings.TrimSpace(*name) == "" {
			fmt.Fprintln(a.stderr, "vulnfrog alert create: --name is required")
			return 2
		}
		if strings.TrimSpace(*channelType) == "" {
			fmt.Fprintln(a.stderr, "vulnfrog alert create: --type is required")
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
		channels, err := c.ListAlertChannels(ctx)
		if err != nil {
			return a.errf("list alert channels: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"channels": channels}); err != nil {
				return a.errf("encode alert channels: %v", err)
			}
			return 0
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
		req, err := opsAlertChannelRequest(*id, *name, *channelType, *minSeverity, *enabled,
			*webhookURL, *routingKey, *endpoint, *botToken, *chatID, *apiBase,
			*smtpHost, *smtpPort, *from, *to, *username, *password, *secret, *authHeader)
		if err != nil {
			fmt.Fprintf(a.stderr, "vulnfrog alert create: %v\n", err)
			return 2
		}
		channel, err := c.UpsertAlertChannel(ctx, req)
		if err != nil {
			return a.errf("save alert channel: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"channel": channel}); err != nil {
				return a.errf("encode alert channel: %v", err)
			}
			return 0
		}
		action := "created"
		if strings.TrimSpace(*id) != "" {
			action = "updated"
		}
		fmt.Fprintf(a.stdout, "Alert channel %s\n", action)
		opsPrintAlertChannel(a.stdout, channel)
		return 0
	case "delete":
		if err := c.DeleteAlertChannel(ctx, pos[1]); err != nil {
			return a.errf("delete alert channel: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "deleted": pos[1]}); err != nil {
				return a.errf("encode confirmation: %v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Deleted alert channel %s\n", pos[1])
		return 0
	case "test":
		res, err := c.TestAlertChannel(ctx, pos[1])
		if err != nil {
			return a.errf("test alert channel: %v", err)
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
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"events": events}); err != nil {
				return a.errf("encode alert events: %v", err)
			}
			return 0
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

func opsAlertChannelRequest(id, name, channelType, minSeverity string, enabled bool,
	webhookURL, routingKey, endpoint, botToken, chatID, apiBase,
	smtpHost, smtpPort, from, to, username, password, secret, authHeader string,
) (AlertChannelUpsertRequest, error) {
	t := strings.ToLower(strings.TrimSpace(channelType))
	cfg := map[string]string{}
	set := func(key, value string) {
		if v := strings.TrimSpace(value); v != "" {
			cfg[key] = v
		}
	}
	switch t {
	case "discord", "slack":
		set("webhook_url", webhookURL)
	case "pagerduty":
		set("routing_key", routingKey)
		set("endpoint", endpoint)
	case "telegram":
		set("bot_token", botToken)
		set("chat_id", chatID)
		set("api_base", apiBase)
	case "email":
		set("smtp_host", smtpHost)
		set("smtp_port", smtpPort)
		set("from", from)
		set("to", to)
		set("username", username)
		set("password", password)
	case "webhook":
		set("url", opsFirstNonEmpty(webhookURL, endpoint))
		set("secret", secret)
		set("auth_header", authHeader)
	default:
		return AlertChannelUpsertRequest{}, fmt.Errorf("invalid --type %q (valid: discord, slack, telegram, email, pagerduty, webhook)", channelType)
	}

	if strings.TrimSpace(id) == "" {
		switch t {
		case "discord", "slack":
			if cfg["webhook_url"] == "" {
				return AlertChannelUpsertRequest{}, fmt.Errorf("--webhook-url is required for %s", t)
			}
		case "pagerduty":
			if cfg["routing_key"] == "" {
				return AlertChannelUpsertRequest{}, fmt.Errorf("--routing-key is required for pagerduty")
			}
		case "telegram":
			if cfg["bot_token"] == "" || cfg["chat_id"] == "" {
				return AlertChannelUpsertRequest{}, fmt.Errorf("--bot-token and --chat-id are required for telegram")
			}
		case "email":
			if cfg["smtp_host"] == "" || cfg["from"] == "" || cfg["to"] == "" {
				return AlertChannelUpsertRequest{}, fmt.Errorf("--smtp-host, --from, and --to are required for email")
			}
		case "webhook":
			if cfg["url"] == "" {
				return AlertChannelUpsertRequest{}, fmt.Errorf("--webhook-url or --endpoint is required for webhook")
			}
		}
	}

	req := AlertChannelUpsertRequest{
		ID:          strings.TrimSpace(id),
		Name:        strings.TrimSpace(name),
		Type:        t,
		Enabled:     enabled,
		MinSeverity: strings.ToLower(strings.TrimSpace(minSeverity)),
		Config:      cfg,
	}
	if req.MinSeverity != "" && models.SeverityRank(models.Severity(req.MinSeverity)) == 0 {
		return AlertChannelUpsertRequest{}, fmt.Errorf("invalid --min-severity %q (valid: critical, high, medium, low, info)", minSeverity)
	}
	return req, nil
}

func opsPrintAlertChannel(w io.Writer, ch models.AlertChannel) {
	fmt.Fprintf(w, "  ID:           %s\n", ch.ID)
	fmt.Fprintf(w, "  Name:         %s\n", ch.Name)
	fmt.Fprintf(w, "  Type:         %s\n", ch.Type)
	fmt.Fprintf(w, "  Enabled:      %s\n", opsYesNo(ch.Enabled))
	fmt.Fprintf(w, "  Min severity: %s\n", ch.MinSeverity)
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
