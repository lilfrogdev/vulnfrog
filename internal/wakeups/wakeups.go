// Package wakeups dispatches structured webhooks to external agent gateways.
package wakeups

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	DefaultCooldownMinutes = 30
	DefaultMaxPerHour      = 10

	wakeupMCPTokenTTL = 15 * time.Minute

	statusSent            = "sent"
	statusFailed          = "failed"
	statusCooldownSkipped = "cooldown_skipped"
	statusOnceSkipped     = "once_skipped"
	statusRateLimited     = "rate_limited"
)

type TokenMinter interface {
	MintWakeupMCPToken(ctx context.Context, workspaceID string, wakeup models.AgentWakeup, ttl time.Duration) (string, time.Time, error)
}

type Dispatcher struct {
	st              store.Store
	minter          TokenMinter
	httpClient      *http.Client
	now             func() time.Time
	baseURLMu       sync.RWMutex
	baseURLProvider func() string
}

func NewDispatcher(st store.Store, minter TokenMinter, httpClient *http.Client) *Dispatcher {
	return NewDispatcherWithTLS(st, minter, httpClient, tls.VersionTLS12)
}

func NewDispatcherWithTLS(st store.Store, minter TokenMinter, httpClient *http.Client, tlsMinVersion uint16) *Dispatcher {
	if httpClient == nil {
		httpClient = netutil.DefaultWebhookEgressPolicy().Client(10*time.Second, netutil.ClientTLSConfigWithMinVersion(tlsMinVersion))
	}
	return &Dispatcher{
		st:         st,
		minter:     minter,
		httpClient: httpClient,
		now:        time.Now,
	}
}

func (d *Dispatcher) SetBaseURLProvider(fn func() string) {
	if d == nil {
		return
	}
	d.baseURLMu.Lock()
	d.baseURLProvider = fn
	d.baseURLMu.Unlock()
}

func normalizeWakeupBaseURL(raw string) string {
	normalized, err := netutil.ValidateBaseURL(raw)
	if err != nil {
		return ""
	}
	return normalized
}

func (d *Dispatcher) getBaseURLProvider() func() string {
	if d == nil {
		return nil
	}
	d.baseURLMu.RLock()
	provider := d.baseURLProvider
	d.baseURLMu.RUnlock()
	return provider
}

func (d *Dispatcher) resolveBaseURL(w models.AgentWakeup, fallback string) string {
	if provider := d.getBaseURLProvider(); provider != nil {
		return normalizeWakeupBaseURL(provider())
	}
	return normalizeWakeupBaseURL(fallback)
}

func ValidTargetType(t models.WakeupTargetType) bool {
	switch t {
	case models.WakeupTargetOpenClaw, models.WakeupTargetHermes, models.WakeupTargetAgentWebhook:
		return true
	default:
		return false
	}
}

func ValidTriggerEvent(ev string) bool {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case models.WakeupEventRuntimeDetection,
		models.WakeupEventAttackPath,
		models.WakeupEventFIMChange,
		models.WakeupEventKEVCVE,
		models.WakeupEventKEVPromoted,
		models.WakeupEventEPSSSpike,
		models.WakeupEventFindingOpened:
		return true
	default:
		return false
	}
}

func ValidRepeatMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case models.WakeupRepeatCooldown, models.WakeupRepeatOnce:
		return true
	default:
		return false
	}
}

// NormalizeRepeatMode lowercases/trims mode and defaults empty values to cooldown.
func NormalizeRepeatMode(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return models.WakeupRepeatCooldown
	}
	return m
}

func DefaultEvents() []string {
	return []string{
		models.WakeupEventRuntimeDetection,
		models.WakeupEventAttackPath,
		models.WakeupEventFIMChange,
		models.WakeupEventKEVCVE,
		models.WakeupEventKEVPromoted,
		models.WakeupEventEPSSSpike,
		models.WakeupEventFindingOpened,
	}
}

func validSeverity(s models.Severity) bool {
	return models.SeverityRank(s) != 0
}

func ValidateWakeup(w *models.AgentWakeup) error {
	return ValidateWakeupWithDefault(w, models.SeverityHigh)
}

func ValidateWakeupWithDefault(w *models.AgentWakeup, defaultSeverity models.Severity) error {
	if w == nil {
		return errors.New("wakeup is required")
	}
	w.Name = strings.TrimSpace(w.Name)
	if w.Name == "" {
		return errors.New("wakeup: name is required")
	}

	w.TargetType = models.WakeupTargetType(strings.ToLower(strings.TrimSpace(string(w.TargetType))))
	if !ValidTargetType(w.TargetType) {
		return fmt.Errorf("wakeup: invalid target_type %q", w.TargetType)
	}

	w.MinSeverity = models.Severity(strings.ToLower(strings.TrimSpace(string(w.MinSeverity))))
	if w.MinSeverity == "" {
		if !models.ValidAlertSeverity(defaultSeverity) {
			defaultSeverity = models.SeverityHigh
		}
		w.MinSeverity = defaultSeverity
	}
	if !validSeverity(w.MinSeverity) {
		return fmt.Errorf("wakeup: invalid min_severity %q", w.MinSeverity)
	}

	if len(w.Events) == 0 {
		w.Events = DefaultEvents()
	} else {
		seen := make(map[string]bool, len(w.Events))
		events := make([]string, 0, len(w.Events))
		for _, raw := range w.Events {
			ev := strings.ToLower(strings.TrimSpace(raw))
			if !ValidTriggerEvent(ev) {
				return fmt.Errorf("wakeup: invalid event %q", raw)
			}
			if seen[ev] {
				continue
			}
			seen[ev] = true
			events = append(events, ev)
		}
		w.Events = events
	}

	if w.CooldownMinutes < 0 {
		return errors.New("wakeup: cooldown_minutes must be >= 0")
	}
	if w.MaxPerHour < 0 {
		return errors.New("wakeup: max_per_hour must be >= 0")
	}

	w.RepeatMode = NormalizeRepeatMode(w.RepeatMode)
	if !ValidRepeatMode(w.RepeatMode) {
		return fmt.Errorf("wakeup: invalid repeat_mode %q", w.RepeatMode)
	}

	if w.Config == nil {
		w.Config = map[string]string{}
	}
	if HasUnresolvedMask(w.Config) {
		return errors.New("wakeup: config contains an unresolved masked secret")
	}
	rawURL := strings.TrimSpace(w.Config["url"])
	if rawURL == "" {
		return errors.New("wakeup: config.url is required")
	}
	parsed, err := validateTargetURL(rawURL)
	if err != nil {
		return err
	}
	w.Config["url"] = rawURL

	for _, key := range []string{"secret", "webhook_secret"} {
		if raw, ok := w.Config[key]; ok && raw != "" {
			trimmed := strings.TrimSpace(raw)
			if err := secret.ValidateHMACSecret("wakeup secret", trimmed); err != nil {
				return err
			}
			w.Config[key] = trimmed
		}
	}

	if w.TargetType == models.WakeupTargetOpenClaw {
		endpointMode := strings.ToLower(strings.TrimSpace(w.Config["endpoint_mode"]))
		switch endpointMode {
		case "", "agent", "wake":
		default:
			return fmt.Errorf("wakeup: invalid endpoint_mode %q", endpointMode)
		}
		wakeMode := strings.ToLower(strings.TrimSpace(w.Config["wake_mode"]))
		switch wakeMode {
		case "", "now", "next-heartbeat":
		default:
			return fmt.Errorf("wakeup: invalid wake_mode %q", wakeMode)
		}
		w.Config["url"] = normalizeOpenClawURL(parsed, endpointMode)
	}

	return nil
}

func validateTargetURL(raw string) (*url.URL, error) {
	u, err := netutil.DefaultWebhookEgressPolicy().ValidateURL(raw)
	if err != nil {
		return nil, fmt.Errorf("wakeup: %w", err)
	}
	return u, nil
}

func isBlockedHost(host string) bool {
	return netutil.IsBlockedMetadataHost(host)
}

func normalizeOpenClawURL(u *url.URL, endpointMode string) string {
	if u == nil {
		return ""
	}
	clone := *u
	if clone.Path == "" || clone.Path == "/" {
		if endpointMode == "wake" {
			clone.Path = "/hooks/wake"
		} else {
			clone.Path = "/hooks/agent"
		}
	}
	return clone.String()
}

func MaskWakeupSecrets(w models.AgentWakeup) models.AgentWakeup {
	out := w
	out.Config = secret.MaskMap(w.Config, isSensitiveKey, 4, true)
	if raw := out.Config["url"]; raw != "" {
		out.Config["url"] = secret.SanitizeURLSecrets(raw)
	}
	return out
}

func MergeMaskedWakeupConfig(incoming, existing map[string]string) map[string]string {
	merged := secret.MergeMasked(incoming, existing, isSensitiveKey, 4, true, false)
	if merged == nil {
		if incoming == nil {
			return map[string]string{}
		}
		return merged
	}
	if existingURL := existing["url"]; existingURL != "" && incoming["url"] == secret.SanitizeURLSecrets(existingURL) {
		merged["url"] = existingURL
	}
	return merged
}

func isSensitiveKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "token", "bearer_token", "secret", "webhook_secret", "auth_header":
		return true
	default:
		return false
	}
}

func HasUnresolvedMask(cfg map[string]string) bool {
	return secret.HasUnresolved(cfg, isSensitiveKey)
}

func findingTriggers(f models.Finding) []string {
	if f.Status != models.FindingStatusOpen {
		return nil
	}
	triggers := make([]string, 0, 4)
	switch f.Category {
	case models.CategoryRuntime:
		triggers = append(triggers, models.WakeupEventRuntimeDetection)
	case models.CategoryToxicCombo:
		triggers = append(triggers, models.WakeupEventAttackPath)
	case models.CategoryFIM:
		triggers = append(triggers, models.WakeupEventFIMChange)
	}
	if evidenceBool(f.Evidence, "kev_promoted") {
		triggers = append(triggers, models.WakeupEventKEVPromoted)
	}
	if evidenceBool(f.Evidence, "epss_spike") {
		triggers = append(triggers, models.WakeupEventEPSSSpike)
	}
	if f.KEV {
		triggers = append(triggers, models.WakeupEventKEVCVE)
	}
	triggers = append(triggers, models.WakeupEventFindingOpened)
	return triggers
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch typed := evidence[key].(type) {
	case bool:
		return typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "yes", "1":
			return true
		}
	}
	return false
}

func dedupFingerprint(findingFingerprint, trigger string) string {
	switch trigger {
	case models.WakeupEventKEVPromoted, models.WakeupEventEPSSSpike:
		return findingFingerprint + ":" + trigger
	default:
		return findingFingerprint
	}
}

func effectiveMinSeverity(w models.AgentWakeup, policy *models.Policy) models.Severity {
	if s := models.Severity(strings.ToLower(strings.TrimSpace(string(w.MinSeverity)))); s != "" {
		return s
	}
	if policy != nil && models.ValidAlertSeverity(policy.DefaultAlertSeverity) {
		return policy.DefaultAlertSeverity
	}
	return models.SeverityHigh
}

func matchTrigger(w models.AgentWakeup, f models.Finding) (string, bool) {
	triggers := findingTriggers(f)
	if len(triggers) == 0 {
		return "", false
	}
	subscribed := make(map[string]bool, len(w.Events))
	for _, raw := range w.Events {
		if ev := strings.ToLower(strings.TrimSpace(raw)); ev != "" {
			subscribed[ev] = true
		}
	}
	if len(subscribed) == 0 {
		for _, ev := range DefaultEvents() {
			subscribed[ev] = true
		}
	}
	for _, ev := range triggers {
		if subscribed[ev] {
			return ev, true
		}
	}
	return "", false
}

func (d *Dispatcher) DispatchFindings(ctx context.Context, workspaceID string, host models.Host, findings []models.Finding, baseURL string) []models.WakeupEvent {
	wakeups, err := d.st.ListAgentWakeups(ctx, workspaceID)
	if err != nil {
		return nil
	}
	policy := d.workspacePolicy(ctx, workspaceID)
	workspacePrompt := ""
	if policy != nil {
		workspacePrompt = strings.TrimSpace(policy.DefaultTriagePrompt)
	}
	now := d.now().UTC()
	var events []models.WakeupEvent
	for _, w := range wakeups {
		if !w.Enabled {
			continue
		}
		for _, f := range findings {
			trigger, ok := matchTrigger(w, f)
			if !ok {
				continue
			}
			if models.SeverityRank(f.Severity) < models.SeverityRank(effectiveMinSeverity(w, policy)) {
				continue
			}

			dedupKey := dedupFingerprint(f.Fingerprint, trigger)
			ev := newWakeupEvent(workspaceID, w, host, f, trigger, now)
			ev.Fingerprint = dedupKey

			if NormalizeRepeatMode(w.RepeatMode) == models.WakeupRepeatOnce {
				last, err := d.st.GetLastWakeupSentAt(ctx, workspaceID, w.ID, dedupKey)
				if err == nil && last != nil && (f.FirstSeenAt.IsZero() || !last.Before(f.FirstSeenAt)) {
					ev.Status = statusOnceSkipped
					_ = d.st.CreateWakeupEvent(ctx, ev)
					events = append(events, ev)
					continue
				}
			} else if w.CooldownMinutes > 0 {
				last, err := d.st.GetLastWakeupSentAt(ctx, workspaceID, w.ID, dedupKey)
				if err == nil && last != nil && now.Sub(*last) < time.Duration(w.CooldownMinutes)*time.Minute {
					ev.Status = statusCooldownSkipped
					_ = d.st.CreateWakeupEvent(ctx, ev)
					events = append(events, ev)
					continue
				}
			}

			if w.MaxPerHour > 0 {
				count, err := d.st.CountWakeupEventsSince(ctx, workspaceID, w.ID, now.Add(-time.Hour))
				if err == nil && count >= w.MaxPerHour {
					ev.Status = statusRateLimited
					_ = d.st.CreateWakeupEvent(ctx, ev)
					events = append(events, ev)
					continue
				}
			}

			if err := d.deliver(ctx, workspaceID, w, host, f, trigger, baseURL, workspacePrompt, &ev); err != nil {
				if !errors.Is(err, auth.ErrWakeupDelegationDenied) && !errors.Is(err, auth.ErrForbidden) {
					if err := d.enqueueWakeup(ctx, w, ev, host, f, baseURL, workspacePrompt); err != nil {
						log.Printf("wakeup: enqueue failed for %s", ev.ID)
					}
				}
			}
			_ = d.st.CreateWakeupEvent(ctx, ev)
			events = append(events, ev)
		}
	}
	return events
}

func (d *Dispatcher) workspacePolicy(ctx context.Context, workspaceID string) *models.Policy {
	if d.st == nil {
		return nil
	}
	policy, err := d.st.GetPolicy(ctx, workspaceID)
	if err != nil {
		return nil
	}
	return policy
}

func (d *Dispatcher) TestWakeup(ctx context.Context, workspaceID string, w models.AgentWakeup, baseURL string) (*models.WakeupEvent, error) {
	w.Config = maps.Clone(w.Config)
	if err := ValidateWakeup(&w); err != nil {
		return nil, err
	}
	now := d.now().UTC()
	host := models.Host{
		ID:          "host_test",
		WorkspaceID: workspaceID,
		Hostname:    "vulnfrog-test",
		OS:          "test",
	}
	finding := models.Finding{
		ID:          "finding_test",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		Fingerprint: "test:" + w.ID,
		RuleID:      "wakeup.test",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityInfo,
		Status:      models.FindingStatusOpen,
		Title:       "Vulnfrog wakeup test",
		Description: "This is a test wakeup from Vulnfrog. If you can read this, the wakeup target is configured correctly.",
		Remediation: "No action required.",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	ev := newWakeupEvent(workspaceID, w, host, finding, models.WakeupEventFindingOpened, now)
	workspacePrompt := ""
	if policy := d.workspacePolicy(ctx, workspaceID); policy != nil {
		workspacePrompt = strings.TrimSpace(policy.DefaultTriagePrompt)
	}
	sendErr := d.deliver(ctx, workspaceID, w, host, finding, models.WakeupEventFindingOpened, baseURL, workspacePrompt, &ev)
	_ = d.st.CreateWakeupEvent(ctx, ev)
	return &ev, sendErr
}

func newWakeupEvent(workspaceID string, w models.AgentWakeup, host models.Host, f models.Finding, trigger string, now time.Time) models.WakeupEvent {
	return models.WakeupEvent{
		ID:           id.New("wakeup"),
		WorkspaceID:  workspaceID,
		WakeupID:     w.ID,
		WakeupName:   w.Name,
		HostID:       host.ID,
		Hostname:     hostLabel(host, f),
		TriggerEvent: trigger,
		Fingerprint:  f.Fingerprint,
		Severity:     f.Severity,
		Title:        collectors.ScrubSecrets(f.Title),
		SentAt:       now,
	}
}

func hostLabel(host models.Host, f models.Finding) string {
	if f.Hostname != "" {
		return f.Hostname
	}
	if host.Hostname != "" {
		return host.Hostname
	}
	return host.ID
}

func (d *Dispatcher) deliver(ctx context.Context, workspaceID string, w models.AgentWakeup, host models.Host, f models.Finding, trigger, baseURL, workspacePrompt string, ev *models.WakeupEvent) error {
	return d.deliverWithKey(ctx, workspaceID, w, host, f, trigger, baseURL, workspacePrompt, ev.ID, ev)
}

func (d *Dispatcher) deliverWithKey(ctx context.Context, workspaceID string, w models.AgentWakeup, host models.Host, f models.Finding, trigger, baseURL, workspacePrompt, idempotencyKey string, ev *models.WakeupEvent) error {
	return d.deliverWithResolvedBaseURL(ctx, workspaceID, w, host, f, trigger, d.resolveBaseURL(w, baseURL), workspacePrompt, idempotencyKey, ev)
}

func (d *Dispatcher) deliverWithResolvedBaseURL(ctx context.Context, workspaceID string, w models.AgentWakeup, host models.Host, f models.Finding, trigger, effectiveBase, workspacePrompt, idempotencyKey string, ev *models.WakeupEvent) error {
	if idempotencyKey == "" {
		idempotencyKey = ev.ID
	}
	target, body, headers, err := d.buildDelivery(ctx, workspaceID, w, host, f, trigger, effectiveBase, workspacePrompt, idempotencyKey, ev.SentAt)
	if err != nil {
		ev.Status = statusFailed
		ev.Error = collectors.ScrubSecrets(err.Error())
		return err
	}
	status, responseID, err := d.post(ctx, target, body, headers)
	ev.HTTPStatus = status
	ev.ResponseID = responseID
	if err != nil {
		ev.Status = statusFailed
		ev.Error = collectors.ScrubSecrets(err.Error())
		return err
	}
	ev.Status = statusSent
	return nil
}

type incidentBrief struct {
	Title          string
	Severity       models.Severity
	Category       models.FindingCategory
	Event          string
	Host           string
	HostID         string
	WorkspaceID    string
	RuleID         string
	Fingerprint    string
	Description    string
	Remediation    string
	RemediationCmd string
	CVEIDs         []string
	KEV            bool
	MCPURL         string
	MCPToken       string
	MCPExpiresAt   string
}

type wakeupMCPPayload struct {
	URL            string `json:"url,omitempty"`
	Token          string `json:"token,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
}

type WakeupOutboxPayload struct {
	WakeupID        string               `json:"wakeup_id"`
	EventID         string               `json:"event_id"`
	Trigger         string               `json:"trigger"`
	BaseURL         string               `json:"base_url"`
	WorkspacePrompt string               `json:"workspace_prompt"`
	Host            wakeupHostPayload    `json:"host"`
	Finding         wakeupFindingPayload `json:"finding"`
	FirstSeenAt     time.Time            `json:"first_seen_at"`
}

func (d *Dispatcher) enqueueWakeup(ctx context.Context, w models.AgentWakeup, ev models.WakeupEvent, h models.Host, f models.Finding, baseURL, prompt string) error {
	scrub := collectors.ScrubSecrets
	p := WakeupOutboxPayload{
		WakeupID:        ev.WakeupID,
		EventID:         ev.ID,
		Trigger:         ev.TriggerEvent,
		BaseURL:         secret.SanitizeURLSecrets(baseURL),
		WorkspacePrompt: scrub(prompt),
		FirstSeenAt:     f.FirstSeenAt,
		Host:            wakeupHostPayload{ID: h.ID, Hostname: scrub(hostLabel(h, f)), OS: h.OS, Distro: h.Distro, IPs: h.IPs},
		Finding: wakeupFindingPayload{
			ID:             f.ID,
			Fingerprint:    f.Fingerprint,
			RuleID:         f.RuleID,
			Category:       string(f.Category),
			Severity:       string(f.Severity),
			Title:          scrub(f.Title),
			Description:    scrub(f.Description),
			Remediation:    scrub(f.Remediation),
			RemediationCmd: scrub(f.RemediationCmd),
			Controls:       f.Controls,
			CVEIDs:         f.CVEIDs,
			KEV:            f.KEV,
		}}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	dedupeKey := "wakeup:" + ev.WakeupID + ":" + ev.Fingerprint + ":" + ev.ID
	if NormalizeRepeatMode(w.RepeatMode) == models.WakeupRepeatOnce {
		dedupeKey = fmt.Sprintf("wakeup:once:%s:%s:%d", ev.WakeupID, ev.Fingerprint, f.FirstSeenAt.UTC().UnixNano())
	}
	_, err = d.st.EnqueueDelivery(save, models.DeliveryOutboxItem{
		WorkspaceID:   ev.WorkspaceID,
		Kind:          models.DeliveryKindWakeup,
		DedupeKey:     dedupeKey,
		PayloadJSON:   string(data),
		Attempts:      1,
		NextAttemptAt: ev.SentAt.Add(5 * time.Second),
		LastError:     ev.Error,
	})
	return err
}

func (d *Dispatcher) DeliverOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	var p WakeupOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return err
	}
	w, err := d.st.GetAgentWakeup(ctx, item.WorkspaceID, p.WakeupID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !w.Enabled {
		return nil
	}
	h := models.Host{ID: p.Host.ID, Hostname: p.Host.Hostname, OS: p.Host.OS, Distro: p.Host.Distro, IPs: p.Host.IPs}
	v := p.Finding
	f := models.Finding{
		ID:             v.ID,
		Fingerprint:    v.Fingerprint,
		RuleID:         v.RuleID,
		Category:       models.FindingCategory(v.Category),
		Severity:       models.Severity(v.Severity),
		Title:          v.Title,
		Description:    v.Description,
		Remediation:    v.Remediation,
		RemediationCmd: v.RemediationCmd,
		Controls:       v.Controls,
		CVEIDs:         v.CVEIDs,
		KEV:            v.KEV,
		FirstSeenAt:    p.FirstSeenAt,
	}
	ev := newWakeupEvent(item.WorkspaceID, *w, h, f, p.Trigger, d.now().UTC())
	ev.Fingerprint = dedupFingerprint(f.Fingerprint, p.Trigger)
	if NormalizeRepeatMode(w.RepeatMode) == models.WakeupRepeatOnce {
		last, err := d.st.GetLastWakeupSentAt(ctx, item.WorkspaceID, w.ID, ev.Fingerprint)
		if err == nil && last != nil && (f.FirstSeenAt.IsZero() || !last.Before(f.FirstSeenAt)) {
			ev.Status = statusOnceSkipped
			_ = d.st.CreateWakeupEvent(ctx, ev)
			return nil
		}
	}
	var effectiveBase string
	if provider := d.getBaseURLProvider(); provider != nil {
		effectiveBase = normalizeWakeupBaseURL(provider())
	} else if !w.IncludeMCPToken {
		effectiveBase = normalizeWakeupBaseURL(p.BaseURL)
	}
	err = d.deliverWithResolvedBaseURL(ctx, item.WorkspaceID, *w, h, f, p.Trigger, effectiveBase, p.WorkspacePrompt, p.EventID, &ev)
	_ = d.st.CreateWakeupEvent(ctx, ev)
	return err
}

type wakeupHostPayload struct {
	ID       string   `json:"id"`
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	Distro   string   `json:"distro"`
	IPs      []string `json:"ips"`
}

type wakeupFindingPayload struct {
	ID             string   `json:"id"`
	Fingerprint    string   `json:"fingerprint"`
	RuleID         string   `json:"rule_id"`
	Category       string   `json:"category"`
	Severity       string   `json:"severity"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Remediation    string   `json:"remediation"`
	RemediationCmd string   `json:"remediation_cmd"`
	Controls       []string `json:"controls"`
	CVEIDs         []string `json:"cve_ids"`
	KEV            bool     `json:"kev"`
}

type incidentPayload struct {
	EventID     string               `json:"event_id"`
	Event       string               `json:"event"`
	Severity    string               `json:"severity"`
	WorkspaceID string               `json:"workspace_id"`
	Host        wakeupHostPayload    `json:"host"`
	Finding     wakeupFindingPayload `json:"finding"`
	Prompt      string               `json:"prompt"`
	MCP         wakeupMCPPayload     `json:"mcp"`
	SentAt      string               `json:"sent_at"`
}

type openClawAgentPayload struct {
	Message  string `json:"message"`
	Name     string `json:"name"`
	AgentID  string `json:"agentId"`
	WakeMode string `json:"wakeMode"`
	Deliver  bool   `json:"deliver"`
}

type openClawWakePayload struct {
	Text string `json:"text"`
	Mode string `json:"mode"`
}

func (d *Dispatcher) buildDelivery(ctx context.Context, workspaceID string, w models.AgentWakeup, host models.Host, f models.Finding, trigger, baseURL, workspacePrompt, eventID string, sentAt time.Time) (string, []byte, map[string]string, error) {
	cfg := w.Config
	target := strings.TrimSpace(cfg["url"])
	if target == "" {
		return "", nil, nil, errors.New("wakeup: config.url is required")
	}

	mcpURL, mcpToken, mcpExpires, err := d.mcpAccess(ctx, workspaceID, w, baseURL)
	if err != nil {
		return "", nil, nil, err
	}
	brief := incidentBrief{
		Title:          collectors.ScrubSecrets(f.Title),
		Severity:       f.Severity,
		Category:       f.Category,
		Event:          trigger,
		Host:           hostLabel(host, f),
		HostID:         host.ID,
		WorkspaceID:    workspaceID,
		RuleID:         f.RuleID,
		Fingerprint:    f.Fingerprint,
		Description:    collectors.ScrubSecrets(f.Description),
		Remediation:    collectors.ScrubSecrets(f.Remediation),
		RemediationCmd: collectors.ScrubSecrets(f.RemediationCmd),
		CVEIDs:         f.CVEIDs,
		KEV:            f.KEV,
		MCPURL:         mcpURL,
		MCPToken:       mcpToken,
		MCPExpiresAt:   mcpExpires,
	}
	template := strings.TrimSpace(cfg["prompt_template"])
	if template == "" {
		template = workspacePrompt
	}
	prompt := renderPrompt(template, brief)

	headers := map[string]string{
		"Content-Type":    "application/json",
		"Idempotency-Key": eventID,
	}
	token := firstNonEmpty(cfg["bearer_token"], cfg["token"])

	targetType := models.WakeupTargetType(strings.ToLower(strings.TrimSpace(string(w.TargetType))))
	switch targetType {
	case models.WakeupTargetOpenClaw:
		endpointMode := strings.ToLower(strings.TrimSpace(cfg["endpoint_mode"]))
		wakeMode := strings.ToLower(strings.TrimSpace(cfg["wake_mode"]))
		if wakeMode == "" {
			wakeMode = "now"
		}
		if parsed, err := url.Parse(target); err == nil {
			target = normalizeOpenClawURL(parsed, endpointMode)
		}
		var body []byte
		var err error
		if endpointMode == "wake" {
			body, err = json.Marshal(openClawWakePayload{
				Text: fmt.Sprintf("[%s] %s on %s\n\n%s", strings.ToUpper(string(f.Severity)), brief.Title, brief.Host, prompt),
				Mode: wakeMode,
			})
		} else {
			deliver := true
			if raw, ok := cfg["deliver"]; ok {
				if parsed, perr := strconv.ParseBool(strings.TrimSpace(raw)); perr == nil {
					deliver = parsed
				}
			}
			body, err = json.Marshal(openClawAgentPayload{
				Message:  prompt,
				Name:     "Vulnfrog",
				AgentID:  firstNonEmpty(cfg["agent_id"], "main"),
				WakeMode: wakeMode,
				Deliver:  deliver,
			})
		}
		if err != nil {
			return "", nil, nil, fmt.Errorf("wakeup: encode openclaw payload: %w", err)
		}
		if token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		return target, body, headers, nil

	case models.WakeupTargetHermes, models.WakeupTargetAgentWebhook:
		payload := incidentPayload{
			EventID:     eventID,
			Event:       trigger,
			Severity:    string(f.Severity),
			WorkspaceID: workspaceID,
			Host: wakeupHostPayload{
				ID:       host.ID,
				Hostname: hostLabel(host, f),
				OS:       host.OS,
				Distro:   host.Distro,
				IPs:      nonNilStrings(host.IPs),
			},
			Finding: wakeupFindingPayload{
				ID:             f.ID,
				Fingerprint:    f.Fingerprint,
				RuleID:         f.RuleID,
				Category:       string(f.Category),
				Severity:       string(f.Severity),
				Title:          brief.Title,
				Description:    brief.Description,
				Remediation:    brief.Remediation,
				RemediationCmd: brief.RemediationCmd,
				Controls:       nonNilStrings(f.Controls),
				CVEIDs:         nonNilStrings(f.CVEIDs),
				KEV:            f.KEV,
			},
			Prompt: prompt,
			MCP: wakeupMCPPayload{
				URL:            mcpURL,
				Token:          mcpToken,
				TokenExpiresAt: mcpExpires,
			},
			SentAt: sentAt.UTC().Format(time.RFC3339),
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return "", nil, nil, fmt.Errorf("wakeup: encode payload: %w", err)
		}
		signingSecret := firstNonEmpty(cfg["secret"], cfg["webhook_secret"])
		if signingSecret != "" {
			sig, err := hmacSHA256(signingSecret, body)
			if err != nil {
				return "", nil, nil, fmt.Errorf("wakeup: %w", err)
			}
			if targetType == models.WakeupTargetHermes {
				headers["X-Hub-Signature-256"] = sig
			}
			headers["X-Vulnfrog-Signature"] = sig
		}
		if targetType == models.WakeupTargetAgentWebhook {
			if authHeader := strings.TrimSpace(cfg["auth_header"]); authHeader != "" {
				headers["Authorization"] = authHeader
			} else if token != "" {
				headers["Authorization"] = "Bearer " + token
			}
		} else if token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		return target, body, headers, nil

	default:
		return "", nil, nil, fmt.Errorf("wakeup: unsupported target_type %q", w.TargetType)
	}
}

func (d *Dispatcher) mcpAccess(ctx context.Context, workspaceID string, w models.AgentWakeup, baseURL string) (string, string, string, error) {
	baseURL = normalizeWakeupBaseURL(baseURL)
	mcpURL := ""
	if baseURL != "" {
		mcpURL = strings.TrimRight(baseURL, "/") + "/mcp"
	}
	if !w.IncludeMCPToken {
		return mcpURL, "", "", nil
	}
	if baseURL == "" {
		return "", "", "", fmt.Errorf("wakeup: %w: trusted server base URL is required for token-bearing wakeups", auth.ErrWakeupDelegationDenied)
	}
	if d.minter == nil {
		return mcpURL, "", "", fmt.Errorf("wakeup: %w: mcp token minter is not configured", auth.ErrWakeupDelegationDenied)
	}
	token, expiresAt, err := d.minter.MintWakeupMCPToken(ctx, workspaceID, w, wakeupMCPTokenTTL)
	if err != nil {
		log.Printf("wakeup: mcp token mint denied for wakeup %s: %v", w.ID, err)
		return mcpURL, "", "", fmt.Errorf("wakeup: %w", err)
	}
	if token == "" {
		return mcpURL, "", "", fmt.Errorf("wakeup: %w: empty token minted", auth.ErrWakeupDelegationDenied)
	}
	return mcpURL, token, expiresAt.UTC().Format(time.RFC3339), nil
}

func renderPrompt(template string, b incidentBrief) string {
	values := map[string]string{
		"{{title}}":        b.Title,
		"{{severity}}":     string(b.Severity),
		"{{host}}":         b.Host,
		"{{host_id}}":      b.HostID,
		"{{workspace_id}}": b.WorkspaceID,
		"{{event}}":        b.Event,
		"{{rule_id}}":      b.RuleID,
		"{{fingerprint}}":  b.Fingerprint,
		"{{description}}":  b.Description,
		"{{remediation}}":  b.Remediation,
		"{{mcp_url}}":      b.MCPURL,
		"{{mcp_token}}":    b.MCPToken,
	}
	if strings.TrimSpace(template) == "" {
		return defaultPrompt(b)
	}
	pairs := make([]string, 0, len(values)*2)
	for k, v := range values {
		pairs = append(pairs, k, v)
	}
	out := strings.NewReplacer(pairs...).Replace(template)
	hasMCPURL := strings.Contains(template, "{{mcp_url}}")
	switch {
	case b.MCPURL != "" && !hasMCPURL:
		out = strings.TrimRight(out, "\n") + "\n\n" + mcpInstructions(b)
	case b.MCPToken != "" && hasMCPURL && !strings.Contains(template, "{{mcp_token}}"):
		out = strings.TrimRight(out, "\n") + "\n\n" + mcpTokenNotice(b)
	}
	return out
}

func mcpTokenNotice(b incidentBrief) string {
	if b.MCPToken == "" {
		return ""
	}
	if b.MCPExpiresAt != "" {
		return fmt.Sprintf("MCP token (read-only, single workspace): Bearer %s (expires %s)", b.MCPToken, b.MCPExpiresAt)
	}
	return fmt.Sprintf("MCP token (read-only, single workspace): Bearer %s", b.MCPToken)
}

func defaultPrompt(b incidentBrief) string {
	var sb strings.Builder
	sb.WriteString("Vulnfrog incident brief\n\n")
	fmt.Fprintf(&sb, "Title: %s\n", orNA(b.Title))
	fmt.Fprintf(&sb, "Severity: %s\n", strings.ToUpper(orNA(string(b.Severity))))
	fmt.Fprintf(&sb, "Trigger: %s\n", orNA(b.Event))
	fmt.Fprintf(&sb, "Host: %s (id: %s)\n", orNA(b.Host), orNA(b.HostID))
	fmt.Fprintf(&sb, "Workspace: %s\n", orNA(b.WorkspaceID))
	fmt.Fprintf(&sb, "Rule: %s\n", orNA(b.RuleID))
	fmt.Fprintf(&sb, "Fingerprint: %s\n", orNA(b.Fingerprint))
	if b.Category != "" {
		fmt.Fprintf(&sb, "Category: %s\n", b.Category)
	}
	if len(b.CVEIDs) > 0 {
		fmt.Fprintf(&sb, "CVE IDs: %s\n", strings.Join(b.CVEIDs, ", "))
	}
	fmt.Fprintf(&sb, "Known exploited (KEV): %s\n", yesNo(b.KEV))
	if b.Description != "" {
		fmt.Fprintf(&sb, "\nDescription:\n%s\n", b.Description)
	}
	if b.Remediation != "" {
		fmt.Fprintf(&sb, "\nRecommended remediation:\n%s\n", b.Remediation)
	}
	if b.RemediationCmd != "" {
		fmt.Fprintf(&sb, "\nRemediation command:\n%s\n", b.RemediationCmd)
	}
	if mcp := mcpInstructions(b); mcp != "" {
		fmt.Fprintf(&sb, "\n%s\n", mcp)
	}
	return strings.TrimSpace(sb.String())
}

func mcpInstructions(b incidentBrief) string {
	if b.MCPURL == "" {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("MCP investigation access:\n")
	fmt.Fprintf(&sb, "- Endpoint: %s\n", b.MCPURL)
	if b.MCPToken != "" {
		fmt.Fprintf(&sb, "- Authorization: Bearer %s\n", b.MCPToken)
		if b.MCPExpiresAt != "" {
			fmt.Fprintf(&sb, "- Token expires: %s (read-only, single workspace)\n", b.MCPExpiresAt)
		}
	} else {
		sb.WriteString("- Use the credentials configured for this gateway.\n")
	}
	sb.WriteString("Use the MCP endpoint to inspect the finding, host posture, exposures, and related attack paths before recommending or applying remediation.")
	return sb.String()
}

func hmacSHA256(signingSecret string, body []byte) (string, error) {
	if err := secret.ValidateHMACSecret("wakeup secret", signingSecret); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(signingSecret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil)), nil
}

func (d *Dispatcher) post(ctx context.Context, target string, body []byte, headers map[string]string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, "", fmt.Errorf("wakeup: build request: %w", netutil.RedactURLError(err))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("wakeup: %w", netutil.RedactURLError(err))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	responseID := extractResponseID(data)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, responseID, fmt.Errorf("wakeup: unexpected status %d", resp.StatusCode)
	}
	return resp.StatusCode, responseID, nil
}

func extractResponseID(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return ""
	}
	return lookupResponseID(decoded)
}

func lookupResponseID(m map[string]any) string {
	for _, key := range []string{"id", "runId", "run_id", "job_id"} {
		if v, ok := m[key].(string); ok && v != "" {
			return v
		}
	}
	for _, key := range []string{"result", "data"} {
		if nested, ok := m[key].(map[string]any); ok {
			if v := lookupResponseID(nested); v != "" {
				return v
			}
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func orNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
