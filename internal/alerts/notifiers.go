package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

type notifier interface {
	Notify(ctx context.Context, payload AlertPayload) error
}

type smtpSendFunc func(host, port, username, password, from string, to []string, msg []byte) error

func (r *Router) notifierFor(ch models.AlertChannel) (notifier, error) {
	if HasUnresolvedMask(ch.Config) {
		return nil, errors.New("alert channel config contains an unresolved masked secret")
	}
	switch ch.Type {
	case models.AlertChannelDiscord:
		return newDiscordNotifier(ch.Config, r.httpClient)
	case models.AlertChannelSlack:
		return newSlackNotifier(ch.Config, r.httpClient)
	case models.AlertChannelTelegram:
		return newTelegramNotifier(ch.Config, r.httpClient)
	case models.AlertChannelEmail:
		return newEmailNotifier(ch.Config, r.smtpSend)
	case models.AlertChannelPagerDuty:
		return newPagerDutyNotifier(ch.Config, r.httpClient)
	case models.AlertChannelWebhook:
		return newWebhookNotifier(ch.Config, r.httpClient)
	default:
		return nil, fmt.Errorf("unsupported alert channel type %q", ch.Type)
	}
}

func defaultAlertTransport() http.RoundTripper {
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	transport.TLSClientConfig = netutil.ClientTLSConfig()
	return transport
}

func postJSON(ctx context.Context, client *http.Client, label, url string, payload any, headers map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%s: encode payload: %w", label, err)
	}
	return postRaw(ctx, client, label, url, body, headers)
}

func postRaw(ctx context.Context, client *http.Client, label, url string, body []byte, headers map[string]string) error {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second, Transport: defaultAlertTransport()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: build request: %w", label, redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", label, redactURLError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s: unexpected status %d", label, resp.StatusCode)
	}
	return nil
}

func redactURLError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Err != nil {
			return uerr.Err
		}
		return errors.New("request failed")
	}
	return err
}

func orNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}

func escapeSlack(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return strings.TrimSpace(string(runes[:max-3])) + "..."
}

func severityColor(s models.Severity) int {
	switch s {
	case models.SeverityCritical:
		return 0xE01E37
	case models.SeverityHigh:
		return 0xF26419
	case models.SeverityMedium:
		return 0xF6AE2D
	case models.SeverityLow:
		return 0x2D9CDB
	default:
		return 0x6C757D
	}
}

type discordNotifier struct {
	client     *http.Client
	webhookURL string
}

type discordMessage struct {
	Username string         `json:"username,omitempty"`
	Embeds   []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	URL         string         `json:"url,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Timestamp   string         `json:"timestamp,omitempty"`
	Footer      *discordFooter `json:"footer,omitempty"`
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordFooter struct {
	Text string `json:"text"`
}

func newDiscordNotifier(cfg map[string]string, client *http.Client) (notifier, error) {
	u := strings.TrimSpace(cfg["webhook_url"])
	if u == "" {
		return nil, errors.New("discord: webhook_url is required")
	}
	return &discordNotifier{client: client, webhookURL: u}, nil
}

func (n *discordNotifier) Notify(ctx context.Context, p AlertPayload) error {
	embed := discordEmbed{
		Title:       p.Title,
		Description: truncateRunes(p.Description, 3800),
		URL:         p.URL,
		Color:       severityColor(p.Severity),
		Timestamp:   p.SentAt.UTC().Format(time.RFC3339),
		Footer:      &discordFooter{Text: "Vulnfrog"},
		Fields: []discordField{
			{Name: "Host", Value: orNA(p.Hostname), Inline: true},
			{Name: "Severity", Value: strings.ToUpper(string(p.Severity)), Inline: true},
			{Name: "Category", Value: orNA(string(p.Category)), Inline: true},
		},
	}
	if p.Remediation != "" {
		embed.Fields = append(embed.Fields, discordField{Name: "Remediation", Value: p.Remediation})
	}
	if len(p.ToxicFactors) > 0 {
		embed.Fields = append(embed.Fields, discordField{Name: "Toxic factors", Value: strings.Join(p.ToxicFactors, ", ")})
	}
	msg := discordMessage{Username: "Vulnfrog", Embeds: []discordEmbed{embed}}
	return postJSON(ctx, n.client, "discord", n.webhookURL, msg, nil)
}

type slackNotifier struct {
	client     *http.Client
	webhookURL string
}

type slackMessage struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks,omitempty"`
}

type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Fields   []slackText `json:"fields,omitempty"`
	Elements []slackText `json:"elements,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func newSlackNotifier(cfg map[string]string, client *http.Client) (notifier, error) {
	u := strings.TrimSpace(cfg["webhook_url"])
	if u == "" {
		return nil, errors.New("slack: webhook_url is required")
	}
	return &slackNotifier{client: client, webhookURL: u}, nil
}

func (n *slackNotifier) Notify(ctx context.Context, p AlertPayload) error {
	title := escapeSlack(p.Title)
	hostname := escapeSlack(orNA(p.Hostname))
	description := escapeSlack(p.Description)
	msg := slackMessage{
		Text: truncateRunes(fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(string(p.Severity)), title, hostname), 2800),
		Blocks: []slackBlock{
			{Type: "header", Text: &slackText{Type: "plain_text", Text: truncateRunes(title, 150)}},
			{Type: "section", Text: &slackText{Type: "mrkdwn", Text: truncateRunes(description, 2800)}},
			{Type: "context", Elements: []slackText{{Type: "mrkdwn", Text: fmt.Sprintf(
				"*Host:* %s\n*Severity:* %s\n*Category:* %s",
				hostname, strings.ToUpper(string(p.Severity)), orNA(string(p.Category)),
			)}}},
		},
	}
	if p.Remediation != "" {
		msg.Blocks = append(msg.Blocks, slackBlock{
			Type: "section",
			Text: &slackText{Type: "mrkdwn", Text: truncateRunes("*Remediation:* "+escapeSlack(p.Remediation), 2800)},
		})
	}
	if len(p.ToxicFactors) > 0 {
		msg.Blocks = append(msg.Blocks, slackBlock{
			Type:     "context",
			Elements: []slackText{{Type: "mrkdwn", Text: truncateRunes("*Toxic factors:* "+escapeSlack(strings.Join(p.ToxicFactors, ", ")), 2800)}},
		})
	}
	if p.URL != "" {
		msg.Blocks = append(msg.Blocks, slackBlock{
			Type:     "context",
			Elements: []slackText{{Type: "mrkdwn", Text: fmt.Sprintf("<%s|View in Vulnfrog>", p.URL)}},
		})
	}
	return postJSON(ctx, n.client, "slack", n.webhookURL, msg, nil)
}

type telegramNotifier struct {
	client *http.Client
	url    string
	chatID string
}

type telegramMessage struct {
	ChatID         string `json:"chat_id"`
	Text           string `json:"text"`
	ParseMode      string `json:"parse_mode"`
	DisablePreview bool   `json:"disable_web_page_preview"`
}

func newTelegramNotifier(cfg map[string]string, client *http.Client) (notifier, error) {
	token := strings.TrimSpace(cfg["bot_token"])
	if token == "" {
		return nil, errors.New("telegram: bot_token is required")
	}
	chatID := strings.TrimSpace(cfg["chat_id"])
	if chatID == "" {
		return nil, errors.New("telegram: chat_id is required")
	}
	apiBase := strings.TrimSpace(cfg["api_base"])
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	return &telegramNotifier{
		client: client,
		url:    strings.TrimRight(apiBase, "/") + "/bot" + token + "/sendMessage",
		chatID: chatID,
	}, nil
}

func (n *telegramNotifier) Notify(ctx context.Context, p AlertPayload) error {
	msg := telegramMessage{
		ChatID:         n.chatID,
		Text:           truncateRunes(telegramText(p), 3800),
		ParseMode:      "HTML",
		DisablePreview: true,
	}
	return postJSON(ctx, n.client, "telegram", n.url, msg, nil)
}

func telegramText(p AlertPayload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<b>%s</b>", html.EscapeString(p.Title))
	if p.Description != "" {
		fmt.Fprintf(&b, "\n\n%s", html.EscapeString(p.Description))
	}
	fmt.Fprintf(&b, "\n\n<b>Host:</b> %s\n", html.EscapeString(orNA(p.Hostname)))
	fmt.Fprintf(&b, "<b>Severity:</b> %s\n", html.EscapeString(strings.ToUpper(string(p.Severity))))
	if p.Category != "" {
		fmt.Fprintf(&b, "<b>Category:</b> %s\n", html.EscapeString(string(p.Category)))
	}
	if len(p.ToxicFactors) > 0 {
		fmt.Fprintf(&b, "<b>Toxic factors:</b> %s\n", html.EscapeString(strings.Join(p.ToxicFactors, ", ")))
	}
	if p.Remediation != "" {
		fmt.Fprintf(&b, "\n<b>Remediation:</b> %s\n", html.EscapeString(p.Remediation))
	}
	if p.URL != "" {
		fmt.Fprintf(&b, "\n<a href=\"%s\">View in Vulnfrog</a>", html.EscapeString(p.URL))
	}
	return strings.TrimSpace(b.String())
}

type emailNotifier struct {
	send     smtpSendFunc
	host     string
	port     string
	username string
	password string
	from     string
	to       []string
}

func newEmailNotifier(cfg map[string]string, send smtpSendFunc) (notifier, error) {
	host := strings.TrimSpace(cfg["smtp_host"])
	if host == "" {
		return nil, errors.New("email: smtp_host is required")
	}
	port := strings.TrimSpace(cfg["smtp_port"])
	if port == "" {
		port = "587"
	}
	from := strings.TrimSpace(cfg["from"])
	if from == "" {
		return nil, errors.New("email: from is required")
	}
	var to []string
	for _, addr := range strings.Split(cfg["to"], ",") {
		if addr = strings.TrimSpace(addr); addr != "" {
			to = append(to, addr)
		}
	}
	if len(to) == 0 {
		return nil, errors.New("email: to is required")
	}
	if send == nil {
		return nil, errors.New("email: smtp sender is not configured")
	}
	return &emailNotifier{
		send:     send,
		host:     host,
		port:     port,
		username: strings.TrimSpace(cfg["username"]),
		password: cfg["password"],
		from:     from,
		to:       to,
	}, nil
}

func (n *emailNotifier) Notify(ctx context.Context, p AlertPayload) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	msg := buildEmailMessage(p, n.from, n.to)
	if err := n.send(n.host, n.port, n.username, n.password, n.from, n.to, msg); err != nil {
		return fmt.Errorf("email: %w", err)
	}
	return nil
}

func buildEmailMessage(p AlertPayload, from string, to []string) []byte {
	subject := fmt.Sprintf("[Vulnfrog][%s] %s", strings.ToUpper(string(p.Severity)), p.Title)
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", sanitizeHeader(from))
	fmt.Fprintf(&b, "To: %s\r\n", sanitizeHeader(strings.Join(to, ", ")))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", sanitizeHeader(subject)))
	fmt.Fprintf(&b, "Date: %s\r\n", p.SentAt.UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	fmt.Fprintf(&b, "%s\r\n\r\n", p.Title)
	fmt.Fprintf(&b, "Severity: %s\r\n", strings.ToUpper(string(p.Severity)))
	fmt.Fprintf(&b, "Host: %s\r\n", orNA(p.Hostname))
	if p.Category != "" {
		fmt.Fprintf(&b, "Category: %s\r\n", p.Category)
	}
	fmt.Fprintf(&b, "Fingerprint: %s\r\n", p.Fingerprint)
	if p.Description != "" {
		fmt.Fprintf(&b, "\r\n%s\r\n", p.Description)
	}
	if p.Remediation != "" {
		fmt.Fprintf(&b, "\r\nRemediation: %s\r\n", p.Remediation)
	}
	if p.URL != "" {
		fmt.Fprintf(&b, "\r\nDetails: %s\r\n", p.URL)
	}
	b.WriteString("\r\n-- \r\nVulnfrog\r\n")
	return []byte(b.String())
}

func sanitizeHeader(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

func defaultSMTPSend(host, port, username, password, from string, to []string, msg []byte) error {
	addr := net.JoinHostPort(host, port)
	var auth smtp.Auth
	if username != "" {
		auth = smtp.PlainAuth("", username, password, host)
	}
	return smtp.SendMail(addr, auth, from, to, msg)
}

type webhookNotifier struct {
	client     *http.Client
	url        string
	secret     string
	authHeader string
}

func newWebhookNotifier(cfg map[string]string, client *http.Client) (notifier, error) {
	u := strings.TrimSpace(cfg["url"])
	if u == "" {
		return nil, errors.New("webhook: url is required")
	}
	return &webhookNotifier{
		client:     client,
		url:        u,
		secret:     cfg["secret"],
		authHeader: strings.TrimSpace(cfg["auth_header"]),
	}, nil
}

func (n *webhookNotifier) Notify(ctx context.Context, p AlertPayload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("webhook: encode payload: %w", err)
	}
	headers := map[string]string{}
	if n.secret != "" {
		mac := hmac.New(sha256.New, []byte(n.secret))
		_, _ = mac.Write(body)
		headers["X-Vulnfrog-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	if n.authHeader != "" {
		headers["Authorization"] = n.authHeader
	}
	return postRaw(ctx, n.client, "webhook", n.url, body, headers)
}

// RedactedPlaceholder is shown wherever a channel secret is stored but not revealed.
const RedactedPlaceholder = "********"

var sensitiveConfigKeys = []string{"routing_key", "secret", "bot_token", "password", "auth_header", "webhook_url"}

func maskSecret(val string) string {
	runes := []rune(val)
	if len(runes) > 8 {
		return "****" + string(runes[len(runes)-4:])
	}
	return RedactedPlaceholder
}

func isMaskedSecret(val, existingVal string) bool {
	if val == RedactedPlaceholder {
		return true
	}
	return existingVal != "" && val == maskSecret(existingVal)
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	for _, sensitive := range sensitiveConfigKeys {
		if k == sensitive {
			return true
		}
	}
	return false
}

func HasUnresolvedMask(cfg map[string]string) bool {
	for k, v := range cfg {
		if isSensitiveKey(k) && v == RedactedPlaceholder {
			return true
		}
	}
	return false
}

func MaskChannelSecrets(ch models.AlertChannel) models.AlertChannel {
	ch.Config = maskConfig(ch.Config)
	return ch
}

func maskConfig(cfg map[string]string) map[string]string {
	if cfg == nil {
		return nil
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	for _, k := range sensitiveConfigKeys {
		if v := out[k]; v != "" {
			out[k] = maskSecret(v)
		}
	}
	return out
}

func MergeMaskedConfig(incoming, existing map[string]string) map[string]string {
	if incoming == nil {
		return nil
	}
	out := make(map[string]string, len(existing)+len(incoming))
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range incoming {
		if isSensitiveKey(k) && isMaskedSecret(v, existing[k]) {
			out[k] = existing[k]
			continue
		}
		out[k] = v
	}
	return out
}

const defaultPagerDutyEndpoint = "https://events.pagerduty.com/v2/enqueue"

type pagerDutyNotifier struct {
	client     *http.Client
	routingKey string
	endpoint   string
}

type pagerDutyEvent struct {
	RoutingKey  string           `json:"routing_key"`
	EventAction string           `json:"event_action"`
	DedupKey    string           `json:"dedup_key,omitempty"`
	Payload     pagerDutyPayload `json:"payload"`
	Links       []pagerDutyLink  `json:"links,omitempty"`
}

type pagerDutyPayload struct {
	Summary       string         `json:"summary"`
	Source        string         `json:"source"`
	Severity      string         `json:"severity"`
	Timestamp     string         `json:"timestamp"`
	Component     string         `json:"component,omitempty"`
	Group         string         `json:"group,omitempty"`
	Class         string         `json:"class,omitempty"`
	CustomDetails map[string]any `json:"custom_details,omitempty"`
}

type pagerDutyLink struct {
	Href string `json:"href"`
	Text string `json:"text"`
}

func newPagerDutyNotifier(cfg map[string]string, client *http.Client) (notifier, error) {
	routingKey := strings.TrimSpace(cfg["routing_key"])
	if routingKey == "" {
		return nil, errors.New("pagerduty: routing_key is required")
	}
	endpoint := strings.TrimSpace(cfg["endpoint"])
	if endpoint == "" {
		endpoint = defaultPagerDutyEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("pagerduty: invalid endpoint %q", endpoint)
	}
	return &pagerDutyNotifier{client: client, routingKey: routingKey, endpoint: u.String()}, nil
}

func (n *pagerDutyNotifier) Notify(ctx context.Context, p AlertPayload) error {
	severity := pagerDutySeverity(p.Severity)
	component := string(p.Category)
	if component == "" {
		component = "vulnfrog"
	}
	class := p.RuleID
	if class == "" {
		class = string(p.Category)
	}
	event := pagerDutyEvent{
		RoutingKey:  n.routingKey,
		EventAction: "trigger",
		DedupKey:    truncateRunes(p.Fingerprint, 255),
		Payload: pagerDutyPayload{
			Summary:   truncateRunes(fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(string(p.Severity)), p.Title, orNA(p.Hostname)), 1024),
			Source:    truncateRunes(orNA(p.Hostname), 255),
			Severity:  severity,
			Timestamp: p.SentAt.UTC().Format(time.RFC3339),
			Component: component,
			Group:     p.WorkspaceID,
			Class:     class,
			CustomDetails: map[string]any{
				"host":            p.Hostname,
				"host_id":         p.HostID,
				"workspace_id":    p.WorkspaceID,
				"rule_id":         p.RuleID,
				"category":        string(p.Category),
				"fingerprint":     p.Fingerprint,
				"description":     p.Description,
				"controls":        p.Controls,
				"remediation":     p.Remediation,
				"remediation_cmd": p.RemediationCmd,
				"toxic_factors":   p.ToxicFactors,
			},
		},
	}
	if p.URL != "" {
		event.Links = []pagerDutyLink{{Href: p.URL, Text: "View in Vulnfrog"}}
	}
	return postJSON(ctx, n.client, "pagerduty", n.endpoint, event, nil)
}

func pagerDutySeverity(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "critical"
	case models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	default:
		return "info"
	}
}
