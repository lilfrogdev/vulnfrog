// Package webhooks implements the unified signed outbound webhook engine.
package webhooks

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/keylock"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const webhookMCPTokenTTL = 15 * time.Minute

var (
	ErrAirgapBlocked         = errors.New("webhook: outbound delivery blocked by airgap_mode")
	ErrInvalidWebhookPayload = errors.New("webhook: invalid outbox payload")
)

type TokenMinter interface {
	MintCaseWebhookMCPToken(ctx context.Context, workspaceID string, webhook models.Webhook, caseID string, expectedCaseVersion int64, triggerFindingID, triggerEvent, resource string, ttl time.Duration) (string, time.Time, error)
}

type DispatcherOptions struct {
	Store         store.Store
	Minter        TokenMinter
	HTTPClient    *http.Client
	TLSMinVersion uint16
	AirgapMode    bool
	EgressPolicy  *netutil.EgressPolicy
	Now           func() time.Time
}

type Dispatcher struct {
	st                store.Store
	minter            TokenMinter
	httpClient        *http.Client
	egressPolicy      netutil.EgressPolicy
	airgapMu          sync.RWMutex
	airgapMode        bool
	now               func() time.Time
	baseURLMu         sync.RWMutex
	baseURLProvider   func() string
	canonicalEndpoint string
	webhookLocks      keylock.Locker
}

func NewDispatcher(st store.Store, minter TokenMinter, httpClient *http.Client) *Dispatcher {
	return NewDispatcherWithOptions(DispatcherOptions{
		Store:      st,
		Minter:     minter,
		HTTPClient: httpClient,
	})
}

func NewDispatcherWithOptions(opts DispatcherOptions) *Dispatcher {
	tlsMin := opts.TLSMinVersion
	if tlsMin < tls.VersionTLS12 {
		tlsMin = tls.VersionTLS12
	}
	policy := netutil.DefaultWebhookEgressPolicy()
	if opts.EgressPolicy != nil {
		policy = *opts.EgressPolicy
	}
	client := opts.HTTPClient
	if client == nil {
		client = policy.Client(30*time.Second, netutil.ClientTLSConfigWithMinVersion(tlsMin))
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	clientCopy.Jar = nil
	client = &clientCopy
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Dispatcher{
		st:           opts.Store,
		minter:       opts.Minter,
		httpClient:   client,
		egressPolicy: policy,
		airgapMode:   opts.AirgapMode,
		now:          nowFn,
	}
}

func (d *Dispatcher) SetAirgapMode(enabled bool) {
	if d == nil {
		return
	}
	d.airgapMu.Lock()
	d.airgapMode = enabled
	d.airgapMu.Unlock()
}

func (d *Dispatcher) IsAirgapMode() bool {
	if d == nil {
		return false
	}
	d.airgapMu.RLock()
	enabled := d.airgapMode
	d.airgapMu.RUnlock()
	return enabled
}

func (d *Dispatcher) SetEgressPolicy(policy netutil.EgressPolicy) {
	if d == nil {
		return
	}
	d.egressPolicy = policy
}

func (d *Dispatcher) SetBaseURLProvider(fn func() string) {
	if d == nil {
		return
	}
	d.baseURLMu.Lock()
	d.baseURLProvider = fn
	if fn != nil {
		d.canonicalEndpoint = ""
	}
	d.baseURLMu.Unlock()
}

func (d *Dispatcher) SetCanonicalBaseURL(baseURL string) error {
	if d == nil {
		return nil
	}
	trimmed := strings.TrimSpace(baseURL)
	d.baseURLMu.Lock()
	defer d.baseURLMu.Unlock()
	d.baseURLProvider = nil
	if trimmed == "" {
		d.canonicalEndpoint = ""
		return nil
	}
	endpoint, err := auth.CanonicalMCPEndpoint(trimmed)
	if err != nil {
		d.canonicalEndpoint = ""
		return fmt.Errorf("webhook: invalid canonical base URL: %w", err)
	}
	d.canonicalEndpoint = endpoint
	return nil
}

func (d *Dispatcher) canonicalBaseForDelivery(requireTrusted bool, fallbackBaseURL string) (string, error) {
	d.baseURLMu.RLock()
	provider := d.baseURLProvider
	canonical := d.canonicalEndpoint
	d.baseURLMu.RUnlock()

	if provider != nil {
		raw := strings.TrimSpace(provider())
		normalized, err := netutil.ValidateBaseURL(raw)
		if err != nil {
			if requireTrusted {
				return "", fmt.Errorf("webhook: %w: canonical base URL is not configured", auth.ErrWebhookDelegationDenied)
			}
			return "", nil
		}
		endpoint, err := auth.CanonicalMCPEndpoint(normalized)
		if err != nil {
			if requireTrusted {
				return "", fmt.Errorf("webhook: %w: canonical base URL is not configured", auth.ErrWebhookDelegationDenied)
			}
			return "", nil
		}
		return endpoint, nil
	}
	if canonical != "" {
		return canonical, nil
	}
	if requireTrusted {
		return "", fmt.Errorf("webhook: %w: canonical base URL is not configured", auth.ErrWebhookDelegationDenied)
	}
	endpoint, err := auth.CanonicalMCPEndpoint(fallbackBaseURL)
	if err != nil {
		return "", nil
	}
	return endpoint, nil
}

func ActiveMaintenanceEndsAt(ctx context.Context, st store.Store, workspaceID string, host models.Host, now time.Time) (bool, time.Time, error) {
	if st == nil {
		return false, time.Time{}, nil
	}
	windows, err := st.ListActiveMaintenanceWindows(ctx, workspaceID, now)
	if err != nil {
		return false, time.Time{}, err
	}
	nowMs := now.UTC().UnixMilli()
	matched := false
	var maxEndsMs int64
	for _, win := range windows {
		if win.CancelledMs != nil || win.StartsMs > nowMs || nowMs >= win.EndsMs {
			continue
		}
		active := false
		switch win.Scope {
		case models.MaintenanceScopeWorkspace:
			active = true
		case models.MaintenanceScopeHost:
			active = win.HostID == host.ID
		case models.MaintenanceScopeTags:
			active = len(win.Selector) > 0 && models.MatchHostTags(host.Tags, win.Selector)
		}
		if !active {
			continue
		}
		matched = true
		if win.EndsMs > maxEndsMs {
			maxEndsMs = win.EndsMs
		}
	}
	if !matched {
		return false, time.Time{}, nil
	}
	return true, time.UnixMilli(maxEndsMs).UTC(), nil
}

func (d *Dispatcher) workspacePolicy(ctx context.Context, workspaceID string) (*models.Policy, error) {
	if d.st == nil {
		return nil, nil
	}
	policy, err := d.st.GetPolicy(ctx, workspaceID)
	if errors.Is(err, store.ErrNotFound) {
		fallback := models.DefaultPolicy(workspaceID)
		return &fallback, nil
	}
	if err != nil {
		return nil, err
	}
	return policy, nil
}

func effectiveMinSeverity(w models.Webhook, policy *models.Policy) models.Severity {
	workspaceDefault := models.SeverityHigh
	workspaceMin := models.Severity("")
	enforceFloor := false
	if policy != nil {
		workspaceDefault = policy.DefaultAlertSeverity
		workspaceMin = policy.MinAlertSeverity
		enforceFloor = policy.EnforceMinAlertSeverity
	}
	return notification.EffectiveThreshold(w.MinSeverity, workspaceDefault, workspaceMin, enforceFloor)
}

func webhookSubscribes(w models.Webhook, eventType string) bool {
	eventType = strings.ToLower(strings.TrimSpace(eventType))
	if len(w.Events) == 0 {
		return ValidEvent(eventType) && eventType != models.WebhookEventTest
	}
	for _, raw := range w.Events {
		if strings.ToLower(strings.TrimSpace(raw)) == eventType {
			return true
		}
	}
	return false
}

func evidenceBool(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch v := evidence[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	}
	return false
}

func findingEvents(f models.Finding) []string {
	if f.Status != models.FindingStatusOpen {
		return nil
	}
	out := make([]string, 0, 4)
	if f.KEV || evidenceBool(f.Evidence, "kev") {
		out = append(out, models.WebhookEventCVEKEV)
	}
	switch f.Category {
	case models.CategoryRuntime:
		out = append(out, models.WebhookEventRuntimeAlert)
	case models.CategoryToxicCombo:
		out = append(out, models.WebhookEventAttackPathOpened)
	case models.CategoryFIM:
		out = append(out, models.WebhookEventFIMChanged)
	}
	switch f.Severity {
	case models.SeverityCritical:
		out = append(out, models.WebhookEventFindingCritical)
	case models.SeverityHigh:
		out = append(out, models.WebhookEventFindingHigh)
	}
	return out
}

func matchFindingEvent(w models.Webhook, f models.Finding) (string, bool) {
	for _, ev := range findingEvents(f) {
		if webhookSubscribes(w, ev) {
			return ev, true
		}
	}
	return "", false
}

func isClosureEvent(eventType string) bool {
	return eventType == models.WebhookEventCaseResolved || eventType == models.WebhookEventCaseVerified
}

func caseIsResolved(c models.Case) bool {
	return c.ClosedMs != nil || c.State == models.CaseStateClosed ||
		c.State == models.CaseStateVerified || c.State == models.CaseStateAcceptedRisk
}

func caseAllowsTokenMint(eventType string, c models.Case) bool {
	return c.DetachedMs == nil && !caseIsResolved(c) && !isClosureEvent(eventType)
}

func (d *Dispatcher) deliveryMaintenance(ctx context.Context, workspaceID, eventType string, host models.Host, now time.Time) (bool, time.Time, error) {
	if isClosureEvent(eventType) {
		return false, time.Time{}, nil
	}
	return ActiveMaintenanceEndsAt(ctx, d.st, workspaceID, host, now)
}

type WebhookOutboxPayload struct {
	WebhookID       string          `json:"webhook_id"`
	DeliveryID      string          `json:"delivery_id"`
	EventType       string          `json:"event_type"`
	CaseID          string          `json:"case_id,omitempty"`
	CaseVersion     int64           `json:"case_version,omitempty"`
	HostID          string          `json:"host_id,omitempty"`
	FindingID       string          `json:"finding_id,omitempty"`
	Fingerprint     string          `json:"fingerprint,omitempty"`
	Severity        models.Severity `json:"severity,omitempty"`
	Title           string          `json:"title,omitempty"`
	BaseURL         string          `json:"base_url,omitempty"`
	WorkspacePrompt string          `json:"workspace_prompt,omitempty"`
	FirstSeenAt     time.Time       `json:"first_seen_at,omitempty"`
}

func (d *Dispatcher) DispatchFindings(ctx context.Context, workspaceID string, host models.Host, findings []models.Finding, baseURL string) []models.WebhookDelivery {
	if d == nil || d.st == nil || len(findings) == 0 {
		return nil
	}
	webhooks, err := d.st.ListWebhooks(ctx, workspaceID)
	if err != nil || len(webhooks) == 0 {
		return nil
	}
	policy, err := d.workspacePolicy(ctx, workspaceID)
	if err != nil {
		return nil
	}
	workspacePrompt := ""
	if policy != nil {
		workspacePrompt = strings.TrimSpace(policy.DefaultTriagePrompt)
	}
	now := d.now().UTC()
	var results []models.WebhookDelivery
	for _, w := range webhooks {
		if !w.Enabled {
			continue
		}
		if !notification.MatchesHostTags(w.RouteOptions.HostTags, host.Tags) {
			continue
		}
		minSev := effectiveMinSeverity(w, policy)
		for i := range findings {
			f := findings[i]
			if f.Status != models.FindingStatusOpen {
				continue
			}
			if !notification.MatchesCategory(w.RouteOptions.Categories, f.Category) {
				continue
			}
			if models.SeverityRank(f.Severity) < models.SeverityRank(minSev) {
				continue
			}
			evType, matched := matchFindingEvent(w, f)
			if !matched {
				continue
			}
			var linkedCase *models.Case
			if c, cerr := d.st.GetActiveCaseForFinding(ctx, workspaceID, f.ID); cerr == nil && c != nil {
				linkedCase = c
			}
			fp := f.Fingerprint
			if fp == "" {
				fp = f.ID + ":" + evType
			}
			deliv, _ := d.dispatchSingle(ctx, singleDispatchParams{
				workspaceID:     workspaceID,
				webhook:         w,
				eventType:       evType,
				host:            host,
				caseObj:         linkedCase,
				finding:         &f,
				findings:        []models.Finding{f},
				fingerprint:     fp,
				severity:        f.Severity,
				title:           f.Title,
				firstSeen:       f.FirstSeenAt,
				baseURL:         baseURL,
				workspacePrompt: workspacePrompt,
				policy:          policy,
				now:             now,
				mintToken:       linkedCase != nil && caseAllowsTokenMint(evType, *linkedCase),
			})
			results = append(results, deliv)
		}
	}
	return results
}

func (d *Dispatcher) DispatchCaseEvent(ctx context.Context, workspaceID string, eventType string, host models.Host, c models.Case, findings []models.Finding, proof *models.CaseProof, baseURL string) []models.WebhookDelivery {
	deliveries, _ := d.DispatchCaseEventWithError(ctx, workspaceID, eventType, host, c, findings, proof, baseURL, "")
	return deliveries
}

func caseDeliveryID(outboxID, webhookID string) string {
	if outboxID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("vulnfrog.case-delivery.v1\x00" + outboxID + "\x00" + webhookID))
	return "wdl_" + hex.EncodeToString(sum[:12])
}

func caseEventSeverity(c models.Case, findings []models.Finding) models.Severity {
	if maxF := notification.MaxSeverity(findings); models.SeverityRank(maxF) > models.SeverityRank(c.Severity) {
		return maxF
	}
	return c.Severity
}

// DispatchCaseEventWithError reports failures that leave the case event without a durable retry.
func (d *Dispatcher) DispatchCaseEventWithError(ctx context.Context, workspaceID, eventType string, host models.Host, c models.Case, findings []models.Finding, proof *models.CaseProof, baseURL, outboxID string) ([]models.WebhookDelivery, error) {
	return d.DispatchCaseEventAttempt(ctx, workspaceID, eventType, host, c, findings, proof, baseURL, outboxID, true)
}

// DispatchCaseEventAttempt dispatches a case event, counting toward storm thresholds only on firstAttempt.
func (d *Dispatcher) DispatchCaseEventAttempt(ctx context.Context, workspaceID, eventType string, host models.Host, c models.Case, findings []models.Finding, proof *models.CaseProof, baseURL, outboxID string, firstAttempt bool) ([]models.WebhookDelivery, error) {
	if d == nil || d.st == nil {
		return nil, errors.New("webhook: dispatcher not configured")
	}
	eventType = strings.ToLower(strings.TrimSpace(eventType))
	if !ValidEvent(eventType) || eventType == models.WebhookEventTest {
		return nil, ErrInvalidWebhookPayload
	}
	webhooks, err := d.st.ListWebhooks(ctx, workspaceID)
	if err != nil || len(webhooks) == 0 {
		return nil, err
	}
	policy, err := d.workspacePolicy(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	workspacePrompt := ""
	if policy != nil {
		workspacePrompt = strings.TrimSpace(policy.DefaultTriagePrompt)
	}
	now := d.now().UTC()
	var results []models.WebhookDelivery
	var dispatchErrors []error
	for _, w := range webhooks {
		if !w.Enabled || !webhookSubscribes(w, eventType) {
			continue
		}
		if !notification.MatchesHostTags(w.RouteOptions.HostTags, host.Tags) {
			continue
		}
		matchedFindings := findings
		if len(w.RouteOptions.Categories) > 0 && len(findings) > 0 {
			matchedFindings = notification.FilterFindings(w.RouteOptions, host.Tags, findings)
			if len(matchedFindings) == 0 {
				continue
			}
		}
		sev := caseEventSeverity(c, matchedFindings)
		if models.SeverityRank(sev) < models.SeverityRank(effectiveMinSeverity(w, policy)) {
			continue
		}
		var primaryFinding *models.Finding
		for i := range matchedFindings {
			if matchedFindings[i].Status == models.FindingStatusOpen {
				f := matchedFindings[i]
				primaryFinding = &f
				break
			}
		}
		if primaryFinding == nil && len(matchedFindings) > 0 {
			f := matchedFindings[0]
			primaryFinding = &f
		}
		title := fmt.Sprintf("Case %s %s", c.ID, eventType)
		if primaryFinding != nil && strings.TrimSpace(primaryFinding.Title) != "" {
			title = primaryFinding.Title
		}
		firstSeen := time.UnixMilli(c.CreatedMs).UTC()
		if primaryFinding != nil && !primaryFinding.FirstSeenAt.IsZero() {
			firstSeen = primaryFinding.FirstSeenAt
		}
		fp := fmt.Sprintf("case:%s:%s", c.ID, eventType)
		deliv, err := d.dispatchSingle(ctx, singleDispatchParams{
			workspaceID:     workspaceID,
			webhook:         w,
			eventType:       eventType,
			host:            host,
			caseObj:         &c,
			finding:         primaryFinding,
			findings:        matchedFindings,
			proof:           proof,
			fingerprint:     fp,
			severity:        sev,
			title:           title,
			firstSeen:       firstSeen,
			baseURL:         baseURL,
			workspacePrompt: workspacePrompt,
			policy:          policy,
			now:             now,
			deliveryID:      caseDeliveryID(outboxID, w.ID),
			mintToken:       caseAllowsTokenMint(eventType, c),
			isRetry:         !firstAttempt,
		})
		results = append(results, deliv)
		if err != nil {
			dispatchErrors = append(dispatchErrors, fmt.Errorf("webhook %s: %w", w.ID, err))
		}
	}
	return results, errors.Join(dispatchErrors...)
}

type singleDispatchParams struct {
	workspaceID     string
	webhook         models.Webhook
	eventType       string
	host            models.Host
	caseObj         *models.Case
	finding         *models.Finding
	findings        []models.Finding
	proof           *models.CaseProof
	fingerprint     string
	severity        models.Severity
	title           string
	firstSeen       time.Time
	baseURL         string
	workspacePrompt string
	policy          *models.Policy
	now             time.Time
	deliveryID      string
	mintToken       bool
	isRetry         bool
}

func (d *Dispatcher) dispatchSingle(ctx context.Context, p singleDispatchParams) (models.WebhookDelivery, error) {
	unlock := d.webhookLocks.Lock(p.workspaceID + "\x00" + p.webhook.ID)
	defer unlock()

	deliv := d.newDelivery(p)
	if inMaint, endsAt, err := d.deliveryMaintenance(ctx, p.workspaceID, p.eventType, p.host, p.now); err != nil {
		deliv.Status = models.WebhookDeliveryStatusFailed
		deliv.Error = secret.ScrubSecrets(err.Error())
		_ = d.st.CreateWebhookDelivery(ctx, deliv)
		return deliv, err
	} else if inMaint {
		deliv.Status = models.WebhookDeliveryStatusMaintenanceDeferred
		_ = d.st.CreateWebhookDelivery(ctx, deliv)
		return deliv, d.enqueueOutboxRetry(ctx, p, deliv, 0, endsAt, "")
	}

	if status, err := d.deliverySkipStatus(ctx, p, !p.isRetry); err != nil || status != "" {
		deliv.Status = status
		if err != nil {
			deliv.Status = models.WebhookDeliveryStatusFailed
			deliv.Error = secret.ScrubSecrets(err.Error())
		}
		_ = d.st.CreateWebhookDelivery(ctx, deliv)
		return deliv, err
	}

	sendErr := d.executeDelivery(ctx, p, &deliv)
	_ = d.st.CreateWebhookDelivery(ctx, deliv)
	if sendErr != nil && !isPermanentError(sendErr) {
		retryDelay := notification.EffectiveRetryDelay(p.policy)
		return deliv, d.enqueueOutboxRetry(ctx, p, deliv, 1, p.now.Add(retryDelay), deliv.Error)
	}
	return deliv, nil
}

func (d *Dispatcher) deliverySkipStatus(ctx context.Context, p singleDispatchParams, firstAttempt bool) (string, error) {
	w := p.webhook
	once := NormalizeRepeatMode(w.RepeatMode) == models.WebhookRepeatOnce
	cooldown := w.CooldownMinutes > 0 && (firstAttempt || !isClosureEvent(p.eventType))
	if once || cooldown {
		last, err := d.st.GetLastWebhookSentAt(ctx, p.workspaceID, w.ID, p.fingerprint)
		if err != nil {
			return "", err
		}
		if last != nil {
			if once && (p.firstSeen.IsZero() || !last.Before(p.firstSeen)) {
				return models.WebhookDeliveryStatusOnceSkipped, nil
			}
			if !once && p.now.Sub(*last) < time.Duration(w.CooldownMinutes)*time.Minute {
				return models.WebhookDeliveryStatusCooldownSkipped, nil
			}
		}
	}
	if w.MaxPerHour > 0 {
		count, err := d.st.CountWebhookDeliveriesSince(ctx, p.workspaceID, w.ID, p.now.Add(-time.Hour))
		if err != nil {
			return "", fmt.Errorf("webhook: rate limit check failed: %w", err)
		}
		if count >= w.MaxPerHour {
			return models.WebhookDeliveryStatusRateLimited, nil
		}
	}
	if !isClosureEvent(p.eventType) {
		var state models.StormState
		var err error
		if firstAttempt {
			window, threshold, pause := notification.EffectiveStormPolicy(p.policy)
			_, _, state, err = d.st.RecordWebhookStorm(ctx, p.workspaceID, w.ID, p.now, window, threshold, pause)
		} else {
			state, err = d.st.GetWebhookStorm(ctx, p.workspaceID, w.ID)
		}
		if err != nil {
			return "", err
		}
		if state.StormPausedUntilMs > p.now.UnixMilli() {
			return models.WebhookDeliveryStatusStormPaused, nil
		}
	}
	return "", nil
}

func isPermanentError(err error) bool {
	return errors.Is(err, ErrAirgapBlocked) ||
		errors.Is(err, auth.ErrWebhookDelegationDenied) ||
		errors.Is(err, auth.ErrForbidden) ||
		errors.Is(err, store.ErrStaleCaseVersion) ||
		errors.Is(err, store.ErrCaseDetached) ||
		errors.Is(err, ErrInvalidWebhookPayload)
}

func (d *Dispatcher) newDelivery(p singleDispatchParams) models.WebhookDelivery {
	caseID := ""
	if p.caseObj != nil {
		caseID = p.caseObj.ID
	}
	hostname := p.host.Hostname
	if hostname == "" && p.finding != nil {
		hostname = p.finding.Hostname
	}
	if hostname == "" {
		hostname = p.host.ID
	}
	return models.WebhookDelivery{
		ID:            id.New("wdl"),
		WorkspaceID:   p.workspaceID,
		WebhookID:     p.webhook.ID,
		WebhookName:   p.webhook.Name,
		EventType:     p.eventType,
		PayloadFormat: NormalizePayloadFormat(p.webhook.PayloadFormat),
		CaseID:        caseID,
		HostID:        p.host.ID,
		Hostname:      hostname,
		Fingerprint:   p.fingerprint,
		Severity:      p.severity,
		Title:         secret.ScrubSecrets(p.title),
		SentAt:        p.now,
	}
}

func (d *Dispatcher) executeDelivery(ctx context.Context, p singleDispatchParams, deliv *models.WebhookDelivery) error {
	if d.IsAirgapMode() {
		deliv.Status = models.WebhookDeliveryStatusFailed
		deliv.Error = ErrAirgapBlocked.Error()
		return ErrAirgapBlocked
	}
	if _, err := ValidateTargetURLWithPolicy(p.webhook.URL, p.webhook.IncludeMCPToken, d.egressPolicy); err != nil {
		deliv.Status = models.WebhookDeliveryStatusFailed
		deliv.Error = scrubOutboundError(err, p.webhook, "")
		return err
	}

	mcpToken := ""
	tokenExpires := ""
	mcpResourceURL := ""
	if p.webhook.IncludeMCPToken && p.mintToken && p.caseObj != nil {
		if d.minter == nil {
			err := fmt.Errorf("webhook: %w: mcp token minter is not configured", auth.ErrWebhookDelegationDenied)
			deliv.Status = models.WebhookDeliveryStatusFailed
			deliv.Error = err.Error()
			return err
		}
		endpoint, err := d.canonicalBaseForDelivery(true, p.baseURL)
		if err != nil {
			deliv.Status = models.WebhookDeliveryStatusFailed
			deliv.Error = err.Error()
			return err
		}
		mcpResourceURL = endpoint
		triggerFindingID := ""
		if p.finding != nil {
			triggerFindingID = p.finding.ID
		}
		minted, exp, err := d.minter.MintCaseWebhookMCPToken(ctx, p.workspaceID, p.webhook, p.caseObj.ID, p.caseObj.Version, triggerFindingID, p.eventType, endpoint, webhookMCPTokenTTL)
		if err != nil {
			deliv.Status = models.WebhookDeliveryStatusFailed
			deliv.Error = secret.ScrubSecrets(err.Error())
			return err
		}
		mcpToken = minted
		tokenExpires = exp.UTC().Format(time.RFC3339)
	} else {
		mcpResourceURL, _ = d.canonicalBaseForDelivery(false, p.baseURL)
	}

	deliveryID := cmp.Or(p.deliveryID, deliv.ID)
	body, err := BuildPayload(PayloadInput{
		EventType:       p.eventType,
		DeliveryID:      deliveryID,
		WorkspaceID:     p.workspaceID,
		SentAt:          p.now,
		Format:          p.webhook.PayloadFormat,
		BaseURL:         p.baseURL,
		MCPResourceURL:  mcpResourceURL,
		TokenExpiresAt:  tokenExpires,
		PromptTemplate:  p.webhook.PromptTemplate,
		WorkspacePrompt: p.workspacePrompt,
		IncludeMCPToken: p.webhook.IncludeMCPToken,
		Severity:        p.severity,
		Title:           p.title,
		Case:            p.caseObj,
		Host:            &p.host,
		Finding:         p.finding,
		Findings:        p.findings,
		Proof:           p.proof,
	})
	if err != nil {
		deliv.Status = models.WebhookDeliveryStatusFailed
		deliv.Error = scrubOutboundError(err, p.webhook, mcpToken)
		return err
	}

	headers := map[string]string{}
	for k, v := range p.webhook.Headers {
		if !IsReservedHeader(k) {
			headers[k] = v
		}
	}
	tsHeader := fmt.Sprintf("%d", p.now.UTC().Unix())
	if strings.TrimSpace(p.webhook.SigningSecret) != "" {
		sig, ts, err := SignPayload(p.webhook.SigningSecret, p.now, body)
		if err != nil {
			deliv.Status = models.WebhookDeliveryStatusFailed
			deliv.Error = scrubOutboundError(err, p.webhook, mcpToken)
			return err
		}
		headers[HeaderSignature] = sig
		tsHeader = ts
	}
	headers["Content-Type"] = "application/json"
	headers["Idempotency-Key"] = deliveryID
	headers[HeaderEvent] = p.eventType
	headers[HeaderDeliveryID] = deliveryID
	headers[HeaderTimestamp] = tsHeader
	if mcpToken != "" {
		headers[HeaderMCPToken] = mcpToken
	}

	timeout := notification.EffectiveTimeout(p.webhook.RouteOptions)
	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	status, err := d.post(sendCtx, p.webhook.URL, body, headers)
	deliv.HTTPStatus = status
	if err != nil {
		deliv.Status = models.WebhookDeliveryStatusFailed
		deliv.Error = scrubOutboundError(err, p.webhook, mcpToken)
		return err
	}
	deliv.Status = models.WebhookDeliveryStatusSent
	return nil
}

func (d *Dispatcher) post(ctx context.Context, targetURL string, body []byte, headers map[string]string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if msg != "" {
			return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func scrubOutboundError(err error, w models.Webhook, mcpToken string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if w.SigningSecret != "" {
		msg = strings.ReplaceAll(msg, w.SigningSecret, "[REDACTED]")
	}
	if mcpToken != "" {
		msg = strings.ReplaceAll(msg, mcpToken, "[REDACTED]")
	}
	for k, v := range w.Headers {
		if v != "" && IsSensitiveHeader(k) {
			msg = strings.ReplaceAll(msg, v, "[REDACTED]")
		}
	}
	if w.URL != "" {
		if sanitized := secret.SanitizeURLSecrets(w.URL); sanitized != "" && sanitized != w.URL {
			msg = strings.ReplaceAll(msg, w.URL, sanitized)
		}
	}
	return secret.ScrubSecrets(msg)
}

func (d *Dispatcher) enqueueOutboxRetry(ctx context.Context, p singleDispatchParams, deliv models.WebhookDelivery, attempts int, nextAttemptAt time.Time, lastError string) error {
	if d.st == nil {
		return nil
	}
	kind := models.DeliveryKindWebhook
	caseID := ""
	var caseVersion int64
	if p.caseObj != nil {
		kind = models.DeliveryKindCaseWebhook
		caseID = p.caseObj.ID
		caseVersion = p.caseObj.Version
	}
	findingID := ""
	if p.finding != nil {
		findingID = p.finding.ID
	}
	payload := WebhookOutboxPayload{
		WebhookID:       p.webhook.ID,
		DeliveryID:      cmp.Or(p.deliveryID, deliv.ID),
		EventType:       p.eventType,
		CaseID:          caseID,
		CaseVersion:     caseVersion,
		HostID:          p.host.ID,
		FindingID:       findingID,
		Fingerprint:     p.fingerprint,
		Severity:        p.severity,
		Title:           secret.ScrubSecrets(p.title),
		BaseURL:         secret.SanitizeURLSecrets(p.baseURL),
		WorkspacePrompt: secret.ScrubSecrets(p.workspacePrompt),
		FirstSeenAt:     p.firstSeen,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	dedupeKey := fmt.Sprintf("webhook:%s:%s:%s", p.webhook.ID, p.eventType, payload.DeliveryID)
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err = d.st.EnqueueDelivery(saveCtx, models.DeliveryOutboxItem{
		WorkspaceID:   p.workspaceID,
		Kind:          kind,
		DedupeKey:     dedupeKey,
		PayloadJSON:   string(raw),
		Attempts:      attempts,
		MaxAttempts:   notification.EffectiveMaxAttempts(p.policy),
		NextAttemptAt: nextAttemptAt.UTC(),
		LastError:     secret.ScrubSecrets(lastError),
	})
	return err
}

func (d *Dispatcher) cancelLeasedDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if item.ID == "" || item.Status != models.DeliveryStatusLeased || item.Attempts <= 0 {
		return false, nil
	}
	err := d.st.CancelDeliveryFenced(ctx, item.ID, item.Attempts)
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	return false, err
}

func (d *Dispatcher) DeliverOutboxItemWithOutcome(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if d == nil || d.st == nil {
		return false, errors.New("webhook: dispatcher not configured")
	}
	var payload WebhookOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidWebhookPayload, err)
	}
	payload.EventType = strings.ToLower(strings.TrimSpace(payload.EventType))
	if strings.TrimSpace(payload.WebhookID) == "" || !ValidEvent(payload.EventType) {
		return false, ErrInvalidWebhookPayload
	}
	unlock := d.webhookLocks.Lock(item.WorkspaceID + "\x00" + payload.WebhookID)
	defer unlock()

	w, err := d.st.GetWebhook(ctx, item.WorkspaceID, payload.WebhookID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (w == nil || !w.Enabled)) {
		return d.cancelLeasedDelivery(ctx, item)
	}
	if err != nil {
		return false, err
	}
	if !webhookSubscribes(*w, payload.EventType) {
		return d.cancelLeasedDelivery(ctx, item)
	}

	host := models.Host{ID: payload.HostID, WorkspaceID: item.WorkspaceID}
	if payload.HostID != "" {
		loadedHost, herr := d.st.GetHost(ctx, item.WorkspaceID, payload.HostID)
		if errors.Is(herr, store.ErrNotFound) {
			return d.cancelLeasedDelivery(ctx, item)
		}
		if herr != nil {
			return false, herr
		}
		if loadedHost != nil {
			host = *loadedHost
		}
	}
	if !notification.MatchesHostTags(w.RouteOptions.HostTags, host.Tags) {
		return d.cancelLeasedDelivery(ctx, item)
	}

	var caseObj *models.Case
	if payload.CaseID != "" {
		caseObj, err = d.st.GetCase(ctx, item.WorkspaceID, payload.CaseID)
		if errors.Is(err, store.ErrNotFound) {
			return d.cancelLeasedDelivery(ctx, item)
		}
		if err != nil {
			return false, err
		}
		opening := payload.EventType == models.WebhookEventCaseOpened || payload.EventType == models.WebhookEventCaseReopened
		if caseObj == nil || caseObj.DetachedMs != nil || (opening && caseIsResolved(*caseObj)) {
			return d.cancelLeasedDelivery(ctx, item)
		}
	}

	now := d.now().UTC()
	if inMaint, endsAt, err := d.deliveryMaintenance(ctx, item.WorkspaceID, payload.EventType, host, now); err != nil {
		return false, err
	} else if inMaint {
		if item.ID != "" && item.Status == models.DeliveryStatusLeased && item.Attempts > 0 {
			if derr := d.st.DeferDeliveryFenced(ctx, item.ID, item.Attempts, endsAt, now); derr != nil && !errors.Is(derr, store.ErrNotFound) {
				return false, derr
			}
		}
		return true, nil
	}

	policy, err := d.workspacePolicy(ctx, item.WorkspaceID)
	if err != nil {
		return false, err
	}
	minRank := models.SeverityRank(effectiveMinSeverity(*w, policy))
	if models.SeverityRank(payload.Severity) < minRank {
		return d.cancelLeasedDelivery(ctx, item)
	}

	var proof *models.CaseProof
	if payload.EventType == models.WebhookEventCaseVerified {
		if caseObj == nil {
			return d.cancelLeasedDelivery(ctx, item)
		}
		proofs, err := d.st.ListCaseProofs(ctx, item.WorkspaceID, caseObj.ID)
		if err != nil {
			return false, err
		}
		if len(proofs) == 0 {
			return d.cancelLeasedDelivery(ctx, item)
		}
		proof = &proofs[0]
	}
	var finding *models.Finding
	var findings []models.Finding
	if payload.FindingID != "" {
		finding, err = d.st.GetFinding(ctx, item.WorkspaceID, payload.FindingID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		if finding != nil {
			if !notification.MatchesCategory(w.RouteOptions.Categories, finding.Category) {
				return d.cancelLeasedDelivery(ctx, item)
			}
			findings = []models.Finding{*finding}
		} else if len(w.RouteOptions.Categories) > 0 {
			return d.cancelLeasedDelivery(ctx, item)
		}
	}
	if caseObj != nil && strings.HasPrefix(payload.EventType, "case.") {
		openRes, err := d.st.LoadOpenCaseFindings(ctx, item.WorkspaceID, caseObj.ID)
		if err != nil {
			return false, err
		}
		if len(openRes.Findings) > 0 {
			findings = notification.FilterFindings(w.RouteOptions, host.Tags, openRes.Findings)
			if len(findings) == 0 {
				return d.cancelLeasedDelivery(ctx, item)
			}
		}
		if models.SeverityRank(caseEventSeverity(*caseObj, findings)) < minRank {
			return d.cancelLeasedDelivery(ctx, item)
		}
	} else if finding != nil && models.SeverityRank(finding.Severity) < minRank {
		return d.cancelLeasedDelivery(ctx, item)
	}

	p := singleDispatchParams{
		workspaceID:     item.WorkspaceID,
		webhook:         *w,
		eventType:       payload.EventType,
		host:            host,
		caseObj:         caseObj,
		finding:         finding,
		findings:        findings,
		proof:           proof,
		fingerprint:     payload.Fingerprint,
		severity:        payload.Severity,
		title:           payload.Title,
		firstSeen:       payload.FirstSeenAt,
		baseURL:         payload.BaseURL,
		workspacePrompt: payload.WorkspacePrompt,
		policy:          policy,
		now:             now,
		deliveryID:      cmp.Or(payload.DeliveryID, item.ID),
		mintToken:       caseObj != nil && caseAllowsTokenMint(payload.EventType, *caseObj),
	}
	// Claims increment attempts; maintenance deferrals refund the attempt.
	status, err := d.deliverySkipStatus(ctx, p, item.Attempts <= 1)
	if err != nil {
		return false, err
	}
	deliv := d.newDelivery(p)
	if status != "" {
		deliv.Status = status
		_ = d.st.CreateWebhookDelivery(ctx, deliv)
		return d.cancelLeasedDelivery(ctx, item)
	}

	sendErr := d.executeDelivery(ctx, p, &deliv)
	_ = d.st.CreateWebhookDelivery(ctx, deliv)
	return false, sendErr
}

// SendTest dispatches an explicit webhook.test event and never mints an MCP token.
func (d *Dispatcher) SendTest(ctx context.Context, workspaceID string, w models.Webhook, baseURL string) (*models.WebhookDelivery, error) {
	if d == nil {
		return nil, errors.New("webhook: dispatcher not configured")
	}
	if err := ValidateWebhookWithPolicy(&w, models.SeverityHigh, d.egressPolicy); err != nil {
		return nil, err
	}
	now := d.now().UTC()
	host := models.Host{
		ID:          "host_test",
		WorkspaceID: workspaceID,
		Hostname:    "vulnfrog-test",
		OS:          "linux",
	}
	finding := models.Finding{
		ID:          "fnd_test",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		Fingerprint: "test:" + w.ID,
		RuleID:      models.WebhookEventTest,
		Category:    models.CategoryExposure,
		Severity:    models.SeverityInfo,
		Status:      models.FindingStatusOpen,
		Title:       "Vulnfrog webhook test",
		Description: "Test delivery from Vulnfrog webhook engine.",
		Remediation: "No action required.",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	p := singleDispatchParams{
		workspaceID: workspaceID,
		webhook:     w,
		eventType:   models.WebhookEventTest,
		host:        host,
		finding:     &finding,
		findings:    []models.Finding{finding},
		fingerprint: "test:" + w.ID,
		severity:    models.SeverityInfo,
		title:       finding.Title,
		firstSeen:   now,
		baseURL:     baseURL,
		now:         now,
		mintToken:   false,
	}
	deliv := d.newDelivery(p)
	sendErr := d.executeDelivery(ctx, p, &deliv)
	if d.st != nil {
		_ = d.st.CreateWebhookDelivery(ctx, deliv)
	}
	return &deliv, sendErr
}
