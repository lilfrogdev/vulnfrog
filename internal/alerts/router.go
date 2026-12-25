package alerts

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/keylock"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	CaseAlertActionTrigger     = "trigger"
	CaseAlertActionAcknowledge = "acknowledge"
	CaseAlertActionResolve     = "resolve"

	DefaultStormWindow    = 60 * time.Second
	DefaultStormThreshold = 20
	DefaultStormPause     = 15 * time.Minute
)

type AlertPayload struct {
	WorkspaceID    string                 `json:"workspace_id"`
	HostID         string                 `json:"host_id"`
	Hostname       string                 `json:"hostname"`
	Fingerprint    string                 `json:"fingerprint"`
	Title          string                 `json:"title"`
	Description    string                 `json:"description"`
	Remediation    string                 `json:"remediation,omitempty"`
	URL            string                 `json:"url,omitempty"`
	Severity       models.Severity        `json:"severity"`
	Category       models.FindingCategory `json:"category,omitempty"`
	ToxicFactors   []string               `json:"toxic_factors,omitempty"`
	RuleID         string                 `json:"rule_id,omitempty"`
	Controls       []string               `json:"controls,omitempty"`
	RemediationCmd string                 `json:"remediation_cmd,omitempty"`
	SentAt         time.Time              `json:"sent_at"`
	EventAction    string                 `json:"event_action,omitempty"`
	DedupKey       string                 `json:"dedup_key,omitempty"`
	CaseID         string                 `json:"case_id,omitempty"`
}

type CaseAlertOutboxPayload struct {
	ChannelID            string          `json:"channel_id"`
	CaseID               string          `json:"case_id"`
	HostID               string          `json:"host_id"`
	Hostname             string          `json:"hostname"`
	Episode              int             `json:"episode"`
	Action               string          `json:"action"`
	DedupKey             string          `json:"dedup_key"`
	Severity             models.Severity `json:"severity"`
	Title                string          `json:"title"`
	Description          string          `json:"description,omitempty"`
	URL                  string          `json:"url,omitempty"`
	Escalation           bool            `json:"escalation,omitempty"`
	EscalationFindingIDs []string        `json:"escalation_finding_ids,omitempty"`
}

type Router struct {
	st             store.Store
	httpClient     *http.Client
	smtpSend       smtpSendFunc
	tlsMinVersion  uint16
	now            func() time.Time
	stormWindow    time.Duration
	stormThreshold int
	stormPause     time.Duration
	incidentLocks  keylock.Locker
}

func NewRouter(st store.Store, httpClient *http.Client) *Router {
	return NewRouterWithTLS(st, httpClient, tls.VersionTLS12)
}

func NewRouterWithTLS(st store.Store, httpClient *http.Client, tlsMinVersion uint16) *Router {
	if tlsMinVersion < tls.VersionTLS12 {
		tlsMinVersion = tls.VersionTLS12
	}
	if httpClient == nil {
		httpClient = netutil.DefaultWebhookEgressPolicy().Client(30*time.Second, netutil.ClientTLSConfigWithMinVersion(tlsMinVersion))
	}
	return &Router{
		st: st, httpClient: httpClient, tlsMinVersion: tlsMinVersion, now: time.Now,
		stormWindow: DefaultStormWindow, stormThreshold: DefaultStormThreshold, stormPause: DefaultStormPause,
	}
}

func (r *Router) lockIncident(workspaceID, caseID, channelID string) func() {
	return r.incidentLocks.Lock(workspaceID + "\x00" + caseID + "\x00" + channelID)
}

func CasePagerDutyDedupKey(workspaceID, channelID, caseID string, episode int) string {
	h := sha256.New()
	_, _ = h.Write([]byte("vulnfrog.pagerduty-case.v1\x00"))
	var lenBuf [4]byte
	writeStr := func(s string) {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writeStr(workspaceID)
	writeStr(channelID)
	writeStr(caseID)
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], uint64(episode))
	_, _ = h.Write(epBuf[:])
	return hex.EncodeToString(h.Sum(nil))
}

func ActiveMaintenanceEndsAt(ctx context.Context, st store.Store, workspaceID string, host models.Host, now time.Time) (bool, time.Time, error) {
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

func IsHostInMaintenance(ctx context.Context, st store.Store, workspaceID string, host models.Host, at time.Time) (bool, error) {
	active, _, err := ActiveMaintenanceEndsAt(ctx, st, workspaceID, host, at)
	return active, err
}

func SanitizeCaseBaseURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	u.Scheme = scheme
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return strings.TrimRight(u.String(), "/")
}

func positive[T ~int | ~int64](v, def T) T {
	if v > 0 {
		return v
	}
	return def
}

func (r *Router) stormSettings() (time.Duration, int, time.Duration) {
	return positive(r.stormWindow, DefaultStormWindow), positive(r.stormThreshold, DefaultStormThreshold), positive(r.stormPause, DefaultStormPause)
}

func (r *Router) stormSettingsFor(policy models.Policy) (time.Duration, int, time.Duration) {
	if policy.Storm != nil {
		return notification.EffectiveStormPolicy(&policy)
	}
	return r.stormSettings()
}

func alertSeverityThreshold(ch models.AlertChannel, policy models.Policy) models.Severity {
	return notification.EffectiveThreshold(ch.MinSeverity, policy.DefaultAlertSeverity, policy.MinAlertSeverity, policy.EnforceMinAlertSeverity)
}

func effectiveCooldownMinutes(ch models.AlertChannel, policy models.Policy) int {
	if ch.CooldownMinutes != nil {
		return *ch.CooldownMinutes
	}
	return policy.AlertCooldownMinutes
}

func (r *Router) clientForTimeout(timeout time.Duration) *http.Client {
	if r.httpClient != nil && r.httpClient.Timeout > 0 && timeout > r.httpClient.Timeout {
		c := *r.httpClient
		c.Timeout = 0
		return &c
	}
	return r.httpClient
}

func caseAlertOutboxDedupeKey(channelID, caseID string, episode int, action string) string {
	return "case_alert:" + channelID + ":" + caseID + ":" + strconv.Itoa(episode) + ":" + action
}

func caseAlertReconciledOutboxDedupeKey(channelID, caseID string, episode int, action string) string {
	return "case_alert:reconciled:" + action + ":" + channelID + ":" + caseID + ":" + strconv.Itoa(episode)
}

func caseAlertEscalationOutboxDedupeKey(channelID, caseID string, episode int, escalationHash string) string {
	return "case_alert:escalation:" + channelID + ":" + caseID + ":" + strconv.Itoa(episode) + ":" + escalationHash
}

func escalationEvidenceFlag(evidence map[string]any, key string) bool {
	if evidence == nil {
		return false
	}
	switch v := evidence[key].(type) {
	case bool:
		return v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			return true
		}
	case float64:
		return v != 0
	case int:
		return v != 0
	}
	return false
}

func escalationEvidenceFloat(evidence map[string]any, key string) float64 {
	if evidence == nil {
		return 0
	}
	switch v := evidence[key].(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return parsed
		}
	}
	return 0
}

func escalationFingerprintHash(escalations []models.Finding) string {
	seeds := make([]string, 0, len(escalations))
	for _, f := range escalations {
		seed := strings.TrimSpace(f.Fingerprint)
		if seed == "" {
			seed = strings.TrimSpace(f.ID)
		}
		if seed == "" {
			seed = strings.TrimSpace(string(f.RuleID))
		}
		tags := make([]string, 0, 2)
		if escalationEvidenceFlag(f.Evidence, models.WakeupEventKEVPromoted) {
			tags = append(tags, models.WakeupEventKEVPromoted)
		}
		if escalationEvidenceFlag(f.Evidence, models.WakeupEventEPSSSpike) {
			tags = append(tags, models.WakeupEventEPSSSpike)
		}
		sort.Strings(tags)
		occurrence := strings.Join([]string{
			strings.TrimSpace(f.ID),
			seed,
			strconv.FormatBool(f.KEV),
			strconv.FormatFloat(escalationEvidenceFloat(f.Evidence, "epss_score"), 'f', 6, 64),
			strconv.FormatFloat(escalationEvidenceFloat(f.Evidence, "epss_percentile"), 'f', 6, 64),
			strconv.FormatInt(f.LastSeenAt.UTC().UnixMilli(), 10),
			strconv.FormatInt(f.FirstSeenAt.UTC().UnixMilli(), 10),
			strings.Join(tags, ","),
		}, "|")
		seeds = append(seeds, occurrence)
	}
	sort.Strings(seeds)
	sum := sha256.Sum256([]byte(strings.Join(seeds, "\x00")))
	return hex.EncodeToString(sum[:])
}

func caseTargetLabel(c models.Case) string {
	switch c.Kind {
	case models.CaseKindPackage, models.CaseKindContainerPackage:
		if c.Target.PackageName != "" {
			return c.Target.PackageName
		}
	case models.CaseKindPort:
		if c.Target.Port > 0 {
			return fmt.Sprintf("Port %d", c.Target.Port)
		}
	case models.CaseKindSSH:
		return "SSH exposure"
	case models.CaseKindTLS:
		return "TLS configuration"
	}
	if c.Target.Fingerprint != "" {
		return c.Target.Fingerprint
	}
	return string(c.Kind)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func caseAlertHostname(c models.Case, host models.Host) string {
	return firstNonEmpty(c.Hostname, host.Hostname, host.ID, c.HostID)
}

func caseAlertTitle(c models.Case, hostname, action string) string {
	label := caseTargetLabel(c)
	if hostname != "" {
		label += " on " + hostname
	}
	switch action {
	case CaseAlertActionAcknowledge:
		return "Case acknowledged: " + label
	case CaseAlertActionResolve:
		return "Case resolved: " + label
	default:
		return "Case opened: " + label
	}
}

func buildCaseAlertPayload(workspaceID string, host models.Host, c models.Case, channelID, action, baseURL string) CaseAlertOutboxPayload {
	return buildCaseAlertPayloadWithDedup(workspaceID, host, c, channelID, action, baseURL, c.Episode, "")
}

func buildCaseAlertPayloadWithDedup(workspaceID string, host models.Host, c models.Case, channelID, action, baseURL string, episode int, dedupKey string) CaseAlertOutboxPayload {
	hostname := caseAlertHostname(c, host)
	title := caseAlertTitle(c, hostname, action)
	description := fmt.Sprintf("Case %s (%s) is %s with severity %s.", c.ID, string(c.Kind), string(c.State), c.Severity)
	if action == CaseAlertActionResolve {
		description = fmt.Sprintf("Case %s (%s) was resolved.", c.ID, string(c.Kind))
	}
	caseURL := "/cases/" + c.ID
	if base := SanitizeCaseBaseURL(baseURL); base != "" {
		caseURL = joinURL(base, caseURL)
	}
	if dedupKey == "" {
		dedupKey = CasePagerDutyDedupKey(workspaceID, channelID, c.ID, episode)
	}
	return CaseAlertOutboxPayload{
		ChannelID: channelID, CaseID: c.ID, HostID: host.ID, Hostname: hostname, Episode: episode,
		Action: action, DedupKey: dedupKey, Severity: c.Severity, Title: title, Description: description, URL: caseURL,
	}
}

func newCaseAlertOutboxItem(workspaceID, dedupeKey string, payload CaseAlertOutboxPayload, now time.Time) (models.DeliveryOutboxItem, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return models.DeliveryOutboxItem{}, err
	}
	return models.DeliveryOutboxItem{
		WorkspaceID: workspaceID, Kind: models.DeliveryKindCaseAlert, DedupeKey: dedupeKey, PayloadJSON: string(data),
		Attempts: 0, NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (r *Router) enqueueCaseAlertDedupe(ctx context.Context, workspaceID, channelID string, c models.Case, action string, payload CaseAlertOutboxPayload, now time.Time, dedupeKey string, maxAttempts int) (bool, error) {
	item, err := newCaseAlertOutboxItem(workspaceID, dedupeKey, payload, now)
	if err != nil {
		return false, err
	}
	item.MaxAttempts = max(item.MaxAttempts, maxAttempts)
	return r.st.EnqueueDelivery(ctx, item)
}

func (r *Router) enqueueCaseAlert(ctx context.Context, workspaceID, channelID string, c models.Case, action string, payload CaseAlertOutboxPayload, now time.Time, maxAttempts int) error {
	_, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, channelID, c, action, payload, now, caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, action), maxAttempts)
	return err
}

func (r *Router) enqueueStormPauseSummary(ctx context.Context, workspaceID string, ch models.AlertChannel, host models.Host, now time.Time, storm models.StormState, baseURL string, policy models.Policy, window time.Duration, threshold int, pause time.Duration) error {
	hostname := firstNonEmpty(host.Hostname, host.ID)
	payload := AlertPayload{
		WorkspaceID: workspaceID, HostID: host.ID, Hostname: hostname, Fingerprint: "alert-storm:" + ch.ID,
		Title:       "Alert storm detected",
		Description: fmt.Sprintf("%s exceeded %d alerts in %s; further triggers are paused for %s.", ch.Name, threshold, window, pause),
		Remediation: "Investigate the source of the alert burst before the pause expires.",
		URL:         joinURL(SanitizeCaseBaseURL(baseURL), "/settings/alerts"), Severity: models.SeverityHigh,
		RuleID: "alert-storm-pause", SentAt: now,
	}
	payload = scrubAlertPayload(payload)
	data, err := json.Marshal(AlertOutboxPayload{ChannelID: ch.ID, HostID: host.ID, Payload: payload})
	if err != nil {
		return err
	}
	dedupe := "case_alert:storm:" + ch.ID + ":" + strconv.FormatInt(storm.StormBucketMs, 10)
	_, err = r.st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		WorkspaceID: workspaceID, Kind: models.DeliveryKindAlert, DedupeKey: dedupe, PayloadJSON: string(data),
		Attempts: 0, MaxAttempts: notification.EffectiveMaxAttempts(&policy),
		NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	})
	return err
}

func buildCaseActionOutboxItems(workspaceID string, host models.Host, c models.Case, action, baseURL string, now time.Time, maxAttempts int, eligible func(models.CaseChannelDeliveryState) bool) []models.DeliveryOutboxItem {
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, state := range c.DeliveryState {
		if eligible(state) {
			channelIDs = append(channelIDs, channelID)
		}
	}
	sort.Strings(channelIDs)
	items := make([]models.DeliveryOutboxItem, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		item := BuildCaseChannelOutboxItemWithMaxAttempts(workspaceID, host, c, channelID, action, baseURL, now, maxAttempts)
		if item != nil {
			items = append(items, *item)
		}
	}
	return items
}

func BuildCaseResolveOutboxItems(workspaceID string, host models.Host, c models.Case, baseURL string, now time.Time) []models.DeliveryOutboxItem {
	return BuildCaseResolveOutboxItemsWithMaxAttempts(workspaceID, host, c, baseURL, now, 0)
}

func BuildCaseResolveOutboxItemsWithMaxAttempts(workspaceID string, host models.Host, c models.Case, baseURL string, now time.Time, maxAttempts int) []models.DeliveryOutboxItem {
	return buildCaseActionOutboxItems(workspaceID, host, c, CaseAlertActionResolve, baseURL, now, maxAttempts, func(state models.CaseChannelDeliveryState) bool {
		return !state.Resolved && (state.Triggered || state.TriggerAttempted || state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge || state.DesiredAction == CaseAlertActionResolve)
	})
}

func BuildCaseChannelOutboxItem(workspaceID string, host models.Host, c models.Case, channelID, action, baseURL string, now time.Time) *models.DeliveryOutboxItem {
	return BuildCaseChannelOutboxItemWithMaxAttempts(workspaceID, host, c, channelID, action, baseURL, now, 0)
}

func BuildCaseChannelOutboxItemWithMaxAttempts(workspaceID string, host models.Host, c models.Case, channelID, action, baseURL string, now time.Time, maxAttempts int) *models.DeliveryOutboxItem {
	payload := buildCaseAlertPayload(workspaceID, host, c, channelID, action, baseURL)
	item, err := newCaseAlertOutboxItem(workspaceID, caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, action), payload, now)
	if err != nil {
		return nil
	}
	item.MaxAttempts = max(item.MaxAttempts, maxAttempts)
	return &item
}

func BuildCaseAcknowledgeOutboxItems(workspaceID string, host models.Host, c models.Case, baseURL string, now time.Time) []models.DeliveryOutboxItem {
	return buildCaseActionOutboxItems(workspaceID, host, c, CaseAlertActionAcknowledge, baseURL, now, 0, func(state models.CaseChannelDeliveryState) bool {
		return !state.Acknowledged && !state.Resolved && state.DesiredAction != CaseAlertActionResolve && (state.Triggered || state.DesiredAction == CaseAlertActionTrigger)
	})
}

func (r *Router) DispatchCaseEvent(ctx context.Context, workspaceID string, host models.Host, c models.Case, action string, policy models.Policy, baseURL string) error {
	return r.DispatchCaseEventForChannel(ctx, workspaceID, host, c, action, policy, baseURL, "")
}

func (r *Router) DispatchCaseEventForChannel(ctx context.Context, workspaceID string, host models.Host, c models.Case, action string, policy models.Policy, baseURL, channelID string) error {
	switch action {
	case CaseAlertActionTrigger, CaseAlertActionAcknowledge, CaseAlertActionResolve:
	default:
		return fmt.Errorf("unsupported case alert action %q", action)
	}
	var channels []models.AlertChannel
	if channelID != "" {
		ch, err := r.st.GetAlertChannel(ctx, workspaceID, channelID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && ch == nil) {
			return nil
		}
		if err != nil {
			return err
		}
		channels = []models.AlertChannel{*ch}
	} else {
		var err error
		channels, err = r.st.ListAlertChannels(ctx, workspaceID)
		if err != nil {
			return err
		}
	}
	if fresh, ferr := r.st.GetCase(ctx, workspaceID, c.ID); ferr == nil && fresh != nil {
		c = *fresh
	}
	now := r.now()
	var openRes store.OpenCaseFindings
	if action == CaseAlertActionTrigger {
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil {
			return nil
		}
		if inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, now); err != nil {
			return err
		} else if inMaint {
			return nil
		}
		res, err := r.st.LoadOpenCaseFindings(ctx, workspaceID, c.ID)
		if err != nil {
			return err
		}
		openRes = res
		if openRes.ActiveLinkCount > 0 && len(openRes.Findings) == 0 {
			return nil
		}
	}
	window, threshold, pause := r.stormSettingsFor(policy)
	maxAttempts := notification.EffectiveMaxAttempts(&policy)
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		state := c.DeliveryState[ch.ID]
		dedupKey := CasePagerDutyDedupKey(workspaceID, ch.ID, c.ID, c.Episode)
		switch action {
		case CaseAlertActionTrigger:
			if !notification.MatchesHostTags(ch.HostTags, host.Tags) {
				continue
			}
			targetSeverity := c.Severity
			if openRes.ActiveLinkCount > 0 || len(openRes.Findings) > 0 {
				eligible := notification.FilterFindings(ch.RouteOptions, host.Tags, openRes.Findings)
				if len(eligible) == 0 {
					continue
				}
				targetSeverity = notification.MaxSeverity(eligible)
			} else if len(ch.Categories) > 0 {
				continue
			}
			if models.SeverityRank(targetSeverity) < models.SeverityRank(alertSeverityThreshold(ch, policy)) {
				continue
			}
			unlock := r.lockIncident(workspaceID, c.ID, ch.ID)
			if err := func() error {
				defer unlock()
				fresh, ferr := r.st.GetCase(ctx, workspaceID, c.ID)
				if ferr != nil && !errors.Is(ferr, store.ErrNotFound) {
					return ferr
				}
				if ferr != nil || fresh == nil || fresh.State == models.CaseStateVerified || fresh.State == models.CaseStateClosed || fresh.State == models.CaseStateAcceptedRisk || fresh.ClosedMs != nil || fresh.DetachedMs != nil {
					return nil
				}
				st := fresh.DeliveryState[ch.ID]
				if st.Triggered || st.DesiredAction == CaseAlertActionResolve {
					return nil
				}
				outboxKey := caseAlertOutboxDedupeKey(ch.ID, c.ID, fresh.Episode, CaseAlertActionTrigger)
				if exists, herr := r.st.HasDeliveryDedupeKey(ctx, workspaceID, outboxKey); herr != nil {
					return herr
				} else if exists {
					return nil
				}
				paused, justPaused, storm, serr := r.st.RecordAlertChannelStorm(ctx, workspaceID, ch.ID, now, window, threshold, pause)
				if serr != nil {
					return serr
				}
				if paused && justPaused {
					return r.enqueueStormPauseSummary(ctx, workspaceID, ch, host, now, storm, baseURL, policy, window, threshold, pause)
				}
				if paused {
					return nil
				}
				payload := buildCaseAlertPayloadWithDedup(workspaceID, host, *fresh, ch.ID, CaseAlertActionTrigger, baseURL, fresh.Episode, dedupKey)
				payload.Severity = targetSeverity
				payload.Description = fmt.Sprintf("Case %s (%s) is %s with severity %s.", fresh.ID, string(fresh.Kind), string(fresh.State), targetSeverity)
				triggerItem, terr := newCaseAlertOutboxItem(workspaceID, outboxKey, payload, now)
				if terr != nil {
					return terr
				}
				triggerItem.MaxAttempts = maxAttempts
				_, terr = r.st.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, fresh.ID, ch.ID, CaseAlertActionTrigger, dedupKey, now.UTC().UnixMilli(), &triggerItem)
				return terr
			}(); err != nil {
				return err
			}
		case CaseAlertActionAcknowledge:
			if state.Resolved || state.Acknowledged || state.DesiredAction == CaseAlertActionResolve {
				continue
			}
			if !state.Triggered && state.DesiredAction != CaseAlertActionTrigger {
				continue
			}
			updated, err := r.st.SetCaseChannelDesiredAction(ctx, workspaceID, c.ID, ch.ID, CaseAlertActionAcknowledge, dedupKey, now.UTC().UnixMilli())
			if err != nil {
				return err
			}
			if !updated.Triggered || updated.Resolved || updated.Acknowledged {
				continue
			}
			payload := buildCaseAlertPayloadWithDedup(workspaceID, host, c, ch.ID, CaseAlertActionAcknowledge, baseURL, c.Episode, dedupKey)
			if err := r.enqueueCaseAlert(ctx, workspaceID, ch.ID, c, CaseAlertActionAcknowledge, payload, now, maxAttempts); err != nil {
				return err
			}
		case CaseAlertActionResolve:
			if state.Resolved {
				continue
			}
			if !state.Triggered && !state.TriggerAttempted && state.DesiredAction != CaseAlertActionTrigger && state.DesiredAction != CaseAlertActionAcknowledge && state.DesiredAction != CaseAlertActionResolve {
				continue
			}
			updated, err := r.st.SetCaseChannelDesiredAction(ctx, workspaceID, c.ID, ch.ID, CaseAlertActionResolve, dedupKey, now.UTC().UnixMilli())
			if err != nil {
				return err
			}
			caseClosed := c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil
			if (!updated.Triggered && !(updated.TriggerAttempted && caseClosed)) || updated.Resolved {
				continue
			}
			payload := buildCaseAlertPayloadWithDedup(workspaceID, host, c, ch.ID, CaseAlertActionResolve, baseURL, c.Episode, dedupKey)
			inserted, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, ch.ID, c, CaseAlertActionResolve, payload, now, caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve), maxAttempts)
			if err != nil {
				return err
			}
			if !inserted {
				if _, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, ch.ID, c, CaseAlertActionResolve, payload, now, caseAlertReconciledOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve), maxAttempts); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r *Router) DispatchCaseEscalation(ctx context.Context, workspaceID string, host models.Host, c models.Case, escalations []models.Finding, policy models.Policy, baseURL string) error {
	open := make([]models.Finding, 0, len(escalations))
	for _, f := range escalations {
		if f.Status == models.FindingStatusOpen {
			open = append(open, f)
		}
	}
	if len(open) == 0 || c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil {
		return nil
	}
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return err
	}
	if fresh, ferr := r.st.GetCase(ctx, workspaceID, c.ID); ferr == nil && fresh != nil {
		c = *fresh
	}
	if c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil {
		return nil
	}
	now := r.now()
	if inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, now); err != nil {
		return err
	} else if inMaint {
		return nil
	}
	maxAttempts := notification.EffectiveMaxAttempts(&policy)
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		eligible := notification.FilterFindings(ch.RouteOptions, host.Tags, open)
		if len(eligible) == 0 {
			continue
		}
		escalationSeverity := notification.MaxSeverity(eligible)
		if models.SeverityRank(escalationSeverity) < models.SeverityRank(alertSeverityThreshold(ch, policy)) {
			continue
		}
		state := c.DeliveryState[ch.ID]
		if state.Resolved {
			continue
		}
		escalationHash := escalationFingerprintHash(eligible)
		dedupKey := CasePagerDutyDedupKey(workspaceID, ch.ID, c.ID, c.Episode)
		payload := buildCaseAlertPayloadWithDedup(workspaceID, host, c, ch.ID, CaseAlertActionTrigger, baseURL, c.Episode, dedupKey)
		payload.Severity = escalationSeverity
		payload.Title = "Case escalated: " + caseTargetLabel(c)
		payload.Description = fmt.Sprintf("Case %s escalated with %d open finding(s); max severity %s.", c.ID, len(eligible), escalationSeverity)
		payload.Escalation = true
		payload.EscalationFindingIDs = make([]string, 0, len(eligible))
		for _, f := range eligible {
			payload.EscalationFindingIDs = append(payload.EscalationFindingIDs, f.ID)
		}
		item, err := newCaseAlertOutboxItem(workspaceID, caseAlertEscalationOutboxDedupeKey(ch.ID, c.ID, c.Episode, escalationHash), payload, now)
		if err != nil {
			return err
		}
		item.MaxAttempts = maxAttempts
		if _, err := r.st.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, c.ID, ch.ID, CaseAlertActionTrigger, dedupKey, now.UTC().UnixMilli(), &item); err != nil {
			return err
		}
	}
	return nil
}

func (r *Router) DispatchFindings(ctx context.Context, workspaceID string, host models.Host, findings []models.Finding, policy models.Policy, baseURL string) []models.AlertEvent {
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return nil
	}
	if inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, r.now()); err != nil {
		log.Printf("alerts: maintenance lookup failed for host %s: %v", host.ID, err)
		return nil
	} else if inMaint {
		return nil
	}
	openFindings := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == models.FindingStatusOpen {
			openFindings = append(openFindings, f)
		}
	}
	resolved := store.ResolveActiveCaseFindingGroups(ctx, r.st, workspaceID, openFindings, nil)
	for _, lookupErr := range resolved.LookupErrors {
		log.Printf("alerts: active case lookup failed for finding %s: %v", lookupErr.FindingID, lookupErr.Err)
	}
	for _, group := range resolved.Groups {
		if err := r.DispatchCaseEscalation(ctx, workspaceID, host, group.Case, group.Findings, policy, baseURL); err != nil {
			log.Printf("alerts: case escalation routing failed for case %s: %v", group.Case.ID, err)
		}
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		for _, f := range resolved.Unassociated {
			payload := findingAlert(workspaceID, host, f, baseURL, r.now())
			if ev := r.dispatch(ctx, ch, host, payload, policy, baseURL, f.ID); ev != nil {
				events = append(events, *ev)
			}
		}
	}
	return events
}

func (r *Router) DispatchHostOffline(ctx context.Context, workspaceID string, host models.Host, policy models.Policy, baseURL string) []models.AlertEvent {
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return nil
	}
	now := r.now()
	if inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, now); err != nil {
		log.Printf("alerts: maintenance lookup failed for host %s", host.ID)
		return nil
	} else if inMaint {
		return nil
	}
	hostname := firstNonEmpty(host.Hostname, host.ID)
	payload := AlertPayload{
		WorkspaceID: workspaceID, HostID: host.ID, Hostname: hostname, Fingerprint: "host-offline:" + host.ID,
		Title: "Host offline: " + hostname, Description: fmt.Sprintf("%s has stopped sending heartbeats.", hostname),
		Remediation: "Check that the host is powered on and the Vulnfrog agent is running.",
		URL:         joinURL(baseURL, "/hosts/"+host.ID), Severity: models.SeverityHigh, SentAt: now,
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if ev := r.dispatch(ctx, ch, host, payload, policy, baseURL, ""); ev != nil {
			events = append(events, *ev)
		}
	}
	return events
}

func (r *Router) TestChannel(ctx context.Context, workspaceID string, ch models.AlertChannel, baseURL string) error {
	payload := AlertPayload{
		WorkspaceID: workspaceID, Hostname: "vulnfrog-test", Fingerprint: "test:" + ch.ID,
		Title:       "Vulnfrog test notification",
		Description: "This is a test notification from Vulnfrog. If you can read this, the channel is configured correctly.",
		Remediation: "No action required.", URL: joinURL(baseURL, "/settings/alerts"), Severity: models.SeverityInfo,
		Category: models.CategoryExposure, RuleID: "test-alert", SentAt: r.now(),
	}
	payload = scrubAlertPayload(payload)
	_, err := r.sendAndRecordAlert(ctx, ch, "", payload, payload.SentAt)
	return err
}

func (r *Router) dispatch(ctx context.Context, ch models.AlertChannel, host models.Host, payload AlertPayload, policy models.Policy, baseURL, findingID string) *models.AlertEvent {
	payload = scrubAlertPayload(payload)
	if !notification.MatchesHostTags(ch.HostTags, host.Tags) {
		return nil
	}
	if !notification.MatchesCategory(ch.Categories, payload.Category) {
		return nil
	}
	if models.SeverityRank(payload.Severity) < models.SeverityRank(alertSeverityThreshold(ch, policy)) {
		return nil
	}
	now := r.now()
	cooldownMins := effectiveCooldownMinutes(ch, policy)
	if cooldownMins > 0 {
		lastSent, err := r.st.GetLastAlertSentAt(ctx, payload.WorkspaceID, ch.ID, payload.Fingerprint)
		if err == nil && lastSent != nil && now.Sub(*lastSent) < time.Duration(cooldownMins)*time.Minute {
			return nil
		}
	}
	window, threshold, pause := r.stormSettingsFor(policy)
	paused, justPaused, storm, stormErr := r.st.RecordAlertChannelStorm(ctx, payload.WorkspaceID, ch.ID, now, window, threshold, pause)
	if stormErr == nil && paused {
		if justPaused {
			_ = r.enqueueStormPauseSummary(ctx, payload.WorkspaceID, ch, host, now, storm, baseURL, policy, window, threshold, pause)
		}
		return nil
	}
	event := r.sendAlert(ctx, ch, host.ID, payload, now)
	if event.Status == "failed" {
		data, err := json.Marshal(AlertOutboxPayload{ChannelID: ch.ID, HostID: host.ID, Payload: payload, FindingID: findingID})
		if err == nil {
			window := time.Duration(max(1, cooldownMins)) * time.Minute
			key := fmt.Sprintf("alert:%s:%s:%s:%d", ch.ID, payload.Fingerprint, host.ID, now.Truncate(window).Unix())
			save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, err = r.st.EnqueueDelivery(save, models.DeliveryOutboxItem{
				WorkspaceID: payload.WorkspaceID, Kind: models.DeliveryKindAlert, DedupeKey: key, PayloadJSON: string(data),
				Attempts: 1, MaxAttempts: notification.EffectiveMaxAttempts(&policy),
				NextAttemptAt: r.now().Add(notification.EffectiveRetryDelay(&policy)), LastError: event.Error,
			})
		}
		if err != nil {
			log.Printf("alert: enqueue failed for %s", event.ID)
		}
	}
	return &event
}

type AlertOutboxPayload struct {
	ChannelID string       `json:"channel_id"`
	HostID    string       `json:"host_id"`
	Payload   AlertPayload `json:"payload"`
	FindingID string       `json:"finding_id,omitempty"`
}

func (r *Router) loadPolicy(ctx context.Context, workspaceID string) (models.Policy, error) {
	p, err := r.st.GetPolicy(ctx, workspaceID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p == nil) {
		return models.DefaultPolicy(workspaceID), nil
	}
	if err != nil {
		return models.Policy{}, err
	}
	return *p, nil
}

func (r *Router) loadDeliveryHost(ctx context.Context, workspaceID, hostID string) (models.Host, error) {
	host := models.Host{ID: hostID, WorkspaceID: workspaceID}
	if strings.TrimSpace(hostID) == "" {
		return host, nil
	}
	h, err := r.st.GetHost(ctx, workspaceID, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return host, nil
	}
	if err != nil {
		return host, err
	}
	if h != nil {
		host = *h
	}
	return host, nil
}

func caseAlertBaseURLFromItemURL(itemURL, caseID string) string {
	suffix := "/cases/" + caseID
	if itemURL == "" || !strings.HasSuffix(itemURL, suffix) {
		return ""
	}
	return strings.TrimSuffix(itemURL, suffix)
}

func (r *Router) cancelLeasedDelivery(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if item.ID == "" || item.Status != models.DeliveryStatusLeased || item.Attempts <= 0 {
		return false, nil
	}
	err := r.st.CancelDeliveryFenced(ctx, item.ID, item.Attempts)
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	return false, err
}

func (r *Router) cancelPendingCaseTrigger(ctx context.Context, item models.DeliveryOutboxItem, caseID, channelID, dedupKey string, now time.Time) (bool, error) {
	if item.ID == "" || item.Status != models.DeliveryStatusLeased || item.Attempts <= 0 {
		return false, nil
	}
	_, err := r.st.CancelPendingCaseAlertTriggerFenced(ctx, item.WorkspaceID, caseID, channelID, dedupKey, item.ID, item.Attempts, now)
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	return false, err
}

func (r *Router) DeliverOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	_, err := r.DeliverOutboxItemWithOutcome(ctx, item)
	return err
}

var ErrInvalidAlertPayload = errors.New("alert channel id is required")

func (r *Router) DeliverOutboxItemWithOutcome(ctx context.Context, item models.DeliveryOutboxItem) (bool, error) {
	if item.Kind == models.DeliveryKindCaseAlert {
		var p CaseAlertOutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
			return false, err
		}
		if strings.TrimSpace(p.ChannelID) == "" || strings.TrimSpace(p.CaseID) == "" {
			return false, ErrInvalidAlertPayload
		}
		unlock := r.lockIncident(item.WorkspaceID, p.CaseID, p.ChannelID)
		defer unlock()
		return r.deliverCaseOutboxItem(ctx, item, p)
	}
	var p AlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return false, err
	}
	if strings.TrimSpace(p.ChannelID) == "" {
		return false, ErrInvalidAlertPayload
	}
	return r.deliverAlertOutboxItem(ctx, item, p)
}

func (r *Router) deliverAlertOutboxItem(ctx context.Context, item models.DeliveryOutboxItem, p AlertOutboxPayload) (bool, error) {
	ch, err := r.st.GetAlertChannel(ctx, item.WorkspaceID, p.ChannelID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (ch == nil || !ch.Enabled)) {
		return r.cancelLeasedDelivery(ctx, item)
	}
	if err != nil {
		return false, err
	}
	now := r.now()
	if p.Payload.EventAction != CaseAlertActionResolve && p.Payload.EventAction != CaseAlertActionAcknowledge && p.Payload.RuleID != "alert-storm-pause" {
		host := models.Host{ID: p.HostID, WorkspaceID: item.WorkspaceID}
		if p.HostID != "" {
			h, herr := r.st.GetHost(ctx, item.WorkspaceID, p.HostID)
			if errors.Is(herr, store.ErrNotFound) || (herr == nil && h == nil) {
				return r.cancelLeasedDelivery(ctx, item)
			}
			if herr != nil {
				return false, herr
			}
			host = *h
		}
		if inMaint, merr := IsHostInMaintenance(ctx, r.st, item.WorkspaceID, host, now); merr != nil {
			return false, merr
		} else if inMaint {
			return r.cancelLeasedDelivery(ctx, item)
		}
		policy, perr := r.loadPolicy(ctx, item.WorkspaceID)
		if perr != nil {
			return false, perr
		}
		if strings.HasPrefix(p.Payload.Fingerprint, "host-offline:") {
			if host.Status != models.HostStatusOffline {
				return r.cancelLeasedDelivery(ctx, item)
			}
			hostname := firstNonEmpty(host.Hostname, host.ID)
			p.Payload.Hostname, p.Payload.Title, p.Payload.Description = hostname, "Host offline: "+hostname, fmt.Sprintf("%s has stopped sending heartbeats.", hostname)
		} else if p.FindingID != "" || p.Payload.Fingerprint != "" {
			var f *models.Finding
			var ferr error
			if p.FindingID != "" {
				f, ferr = r.st.GetFinding(ctx, item.WorkspaceID, p.FindingID)
			} else if f, ferr = r.st.GetFindingByFingerprint(ctx, item.WorkspaceID, p.Payload.Fingerprint); ferr == nil && (f == nil || f.WorkspaceID != item.WorkspaceID || (p.HostID != "" && f.HostID != p.HostID)) {
				f, ferr = nil, store.ErrNotFound
			}
			if errors.Is(ferr, store.ErrNotFound) || (ferr == nil && (f == nil || f.Status != models.FindingStatusOpen)) {
				return r.cancelLeasedDelivery(ctx, item)
			}
			if ferr != nil {
				return false, ferr
			}
			if activeCase, casErr := r.st.GetActiveCaseForFinding(ctx, item.WorkspaceID, f.ID); casErr != nil && !errors.Is(casErr, store.ErrNotFound) {
				return false, casErr
			} else if casErr == nil && activeCase != nil && activeCase.ClosedMs == nil && activeCase.DetachedMs == nil {
				return r.cancelLeasedDelivery(ctx, item)
			}
			live := findingAlert(item.WorkspaceID, host, *f, "", p.Payload.SentAt)
			live.Hostname, live.WorkspaceID, live.HostID, live.Fingerprint, live.URL, live.SentAt = firstNonEmpty(live.Hostname, host.ID), p.Payload.WorkspaceID, p.Payload.HostID, p.Payload.Fingerprint, p.Payload.URL, p.Payload.SentAt
			live.EventAction, live.DedupKey, live.CaseID = p.Payload.EventAction, p.Payload.DedupKey, p.Payload.CaseID
			p.Payload = live
		}
		if !notification.MatchesHostTags(ch.HostTags, host.Tags) || !notification.MatchesCategory(ch.Categories, p.Payload.Category) || models.SeverityRank(p.Payload.Severity) < models.SeverityRank(alertSeverityThreshold(*ch, policy)) {
			return r.cancelLeasedDelivery(ctx, item)
		}
	}
	p.Payload.WorkspaceID = item.WorkspaceID
	event := r.sendAlert(ctx, *ch, p.HostID, scrubAlertPayload(p.Payload), now)
	if event.Status == "failed" {
		return false, errors.New(event.Error)
	}
	return false, nil
}

func (r *Router) caseAlertCancelDedupKey(ctx context.Context, item models.DeliveryOutboxItem, p CaseAlertOutboxPayload, episode int) string {
	if p.DedupKey != "" {
		return p.DedupKey
	}
	if c, err := r.st.GetCase(ctx, item.WorkspaceID, p.CaseID); err == nil && c != nil {
		if st := c.DeliveryState[p.ChannelID]; st.DedupKey != "" {
			return st.DedupKey
		}
		if episode == 0 {
			episode = c.Episode
		}
	}
	if episode == 0 {
		episode = p.Episode
	}
	return CasePagerDutyDedupKey(item.WorkspaceID, p.ChannelID, p.CaseID, episode)
}

func (r *Router) deliverCaseOutboxItem(ctx context.Context, item models.DeliveryOutboxItem, p CaseAlertOutboxPayload) (bool, error) {
	now := r.now()
	cancelEarly := func() (bool, error) {
		if p.Action != CaseAlertActionTrigger {
			return r.cancelLeasedDelivery(ctx, item)
		}
		return r.cancelPendingCaseTrigger(ctx, item, p.CaseID, p.ChannelID, r.caseAlertCancelDedupKey(ctx, item, p, p.Episode), now)
	}
	ch, err := r.st.GetAlertChannel(ctx, item.WorkspaceID, p.ChannelID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && ch == nil) {
		return cancelEarly()
	}
	if err != nil {
		return false, err
	}
	if !ch.Enabled {
		return cancelEarly()
	}
	c, err := r.st.GetCase(ctx, item.WorkspaceID, p.CaseID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && c == nil) {
		return cancelEarly()
	}
	if err != nil {
		return false, err
	}
	state := c.DeliveryState[p.ChannelID]
	hostID := firstNonEmpty(p.HostID, c.HostID)
	episode := p.Episode
	if episode == 0 {
		episode = c.Episode
	}
	dedupKey := firstNonEmpty(p.DedupKey, state.DedupKey, CasePagerDutyDedupKey(item.WorkspaceID, ch.ID, c.ID, episode))
	var policy *models.Policy
	switch p.Action {
	case CaseAlertActionTrigger:
		if p.Escalation && len(p.EscalationFindingIDs) == 0 {
			return r.cancelPendingCaseTrigger(ctx, item, c.ID, ch.ID, dedupKey, now)
		}
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil || state.Resolved || (state.Triggered && !p.Escalation) {
			return r.cancelPendingCaseTrigger(ctx, item, c.ID, ch.ID, dedupKey, now)
		}
		host, err := r.loadDeliveryHost(ctx, item.WorkspaceID, hostID)
		if err != nil {
			return false, err
		}
		if inMaint, err := IsHostInMaintenance(ctx, r.st, item.WorkspaceID, host, now); err != nil {
			return false, err
		} else if inMaint {
			return r.cancelPendingCaseTrigger(ctx, item, c.ID, ch.ID, dedupKey, now)
		}
		openRes, err := r.st.LoadOpenCaseFindings(ctx, item.WorkspaceID, c.ID)
		if err != nil {
			return false, err
		}
		loadedPolicy, perr := r.loadPolicy(ctx, item.WorkspaceID)
		if perr != nil {
			return false, perr
		}
		policy = &loadedPolicy
		eligible := notification.FilterFindings(ch.RouteOptions, host.Tags, openRes.Findings)
		if p.Escalation && len(p.EscalationFindingIDs) > 0 {
			matched := make([]models.Finding, 0, len(eligible))
			for _, f := range eligible {
				if slices.Contains(p.EscalationFindingIDs, f.ID) {
					matched = append(matched, f)
				}
			}
			eligible = matched
		}
		if len(eligible) == 0 {
			return r.cancelPendingCaseTrigger(ctx, item, c.ID, ch.ID, dedupKey, now)
		}
		openSeverity := notification.MaxSeverity(eligible)
		if models.SeverityRank(openSeverity) < models.SeverityRank(alertSeverityThreshold(*ch, *policy)) {
			return r.cancelPendingCaseTrigger(ctx, item, c.ID, ch.ID, dedupKey, now)
		}
		p.Severity = openSeverity
		if p.Escalation {
			p.Description = fmt.Sprintf("Case %s escalated with %d open finding(s); max severity %s.", c.ID, len(eligible), openSeverity)
		} else {
			p.Description = fmt.Sprintf("Case %s (%s) is %s with severity %s.", c.ID, string(c.Kind), string(c.State), openSeverity)
		}
	case CaseAlertActionAcknowledge:
		if !state.Triggered {
			if !state.Resolved && !state.Acknowledged && state.DesiredAction != CaseAlertActionResolve && (state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge) {
				_, err := r.st.SetCaseChannelDesiredAction(ctx, item.WorkspaceID, c.ID, ch.ID, CaseAlertActionAcknowledge, dedupKey, now.UTC().UnixMilli())
				return false, err
			}
			return false, nil
		}
		if state.Resolved || state.Acknowledged {
			return false, nil
		}
	case CaseAlertActionResolve:
		if state.Resolved {
			return false, nil
		}
		caseClosed := c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.State == models.CaseStateAcceptedRisk || c.ClosedMs != nil || c.DetachedMs != nil
		if !state.Triggered && !(state.TriggerAttempted && caseClosed) {
			if state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge || state.DesiredAction == CaseAlertActionResolve {
				_, err := r.st.SetCaseChannelDesiredAction(ctx, item.WorkspaceID, c.ID, ch.ID, CaseAlertActionResolve, dedupKey, now.UTC().UnixMilli())
				return false, err
			}
			return false, nil
		}
	default:
		return false, nil
	}
	p.HostID = firstNonEmpty(p.HostID, hostID)
	p.Hostname = firstNonEmpty(p.Hostname, caseAlertHostname(*c, models.Host{}))
	dedup := dedupKey
	p.Title = firstNonEmpty(p.Title, caseAlertTitle(*c, p.Hostname, p.Action))
	p.Description = firstNonEmpty(p.Description, fmt.Sprintf("Case %s (%s) %s.", c.ID, string(c.Kind), p.Action))
	baseURL := caseAlertBaseURLFromItemURL(p.URL, c.ID)
	if !strings.HasPrefix(p.URL, "/") {
		p.URL = SanitizeCaseBaseURL(p.URL)
	}
	if p.URL == "" {
		p.URL = "/cases/" + c.ID
	}
	payload := AlertPayload{
		WorkspaceID: item.WorkspaceID, HostID: p.HostID, Hostname: p.Hostname, Fingerprint: dedup,
		Title: p.Title, Description: p.Description, URL: p.URL, Severity: p.Severity,
		RuleID: "case:" + string(c.Kind), SentAt: now, EventAction: p.Action, DedupKey: dedup, CaseID: p.CaseID,
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if p.Action == CaseAlertActionTrigger && !state.TriggerAttempted {
		attempted := state
		attempted.TriggerAttempted = true
		attempted.DedupKey = dedup
		if err := r.st.UpdateCaseDeliveryState(ctx, item.WorkspaceID, c.ID, ch.ID, attempted); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	event := r.sendAlert(ctx, *ch, p.HostID, scrubAlertPayload(payload), now)
	if event.Status == "failed" {
		return false, errors.New(event.Error)
	}
	var reconciledResolve, reconciledAck *models.DeliveryOutboxItem
	if p.Action == CaseAlertActionTrigger || p.Action == CaseAlertActionAcknowledge {
		host, herr := r.loadDeliveryHost(ctx, item.WorkspaceID, hostID)
		if herr != nil {
			return false, herr
		}
		if policy == nil {
			loaded, _ := r.loadPolicy(ctx, item.WorkspaceID)
			policy = &loaded
		}
		maxAttempts := notification.EffectiveMaxAttempts(policy)
		for _, followAction := range []string{CaseAlertActionResolve, CaseAlertActionAcknowledge} {
			followPayload := buildCaseAlertPayloadWithDedup(item.WorkspaceID, host, *c, ch.ID, followAction, baseURL, episode, dedup)
			followDedupe := caseAlertReconciledOutboxDedupeKey(ch.ID, c.ID, episode, followAction)
			if followAction == CaseAlertActionAcknowledge {
				followDedupe += ":" + item.ID
			}
			followItem, merr := newCaseAlertOutboxItem(item.WorkspaceID, followDedupe, followPayload, now)
			if merr != nil {
				return false, merr
			}
			followItem.MaxAttempts = max(followItem.MaxAttempts, maxAttempts)
			if followAction == CaseAlertActionResolve {
				reconciledResolve = &followItem
			} else {
				reconciledAck = &followItem
			}
		}
	}
	_, err = r.st.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID: item.WorkspaceID, CaseID: c.ID, ChannelID: ch.ID, Action: p.Action, DedupKey: dedup,
		NowMs: now.UTC().UnixMilli(), ReconciledAckOutbox: reconciledAck, ReconciledResolveOutbox: reconciledResolve,
	})
	if err != nil {
		return false, err
	}
	return false, nil
}

func (r *Router) sendAndRecordAlert(ctx context.Context, ch models.AlertChannel, hostID string, payload AlertPayload, now time.Time) (models.AlertEvent, error) {
	event := models.AlertEvent{
		ID: id.New("alert"), WorkspaceID: payload.WorkspaceID, ChannelID: ch.ID, ChannelName: ch.Name,
		HostID: hostID, Hostname: payload.Hostname, Fingerprint: payload.Fingerprint,
		Severity: payload.Severity, Title: payload.Title, SentAt: now,
	}
	timeout := notification.EffectiveTimeout(ch.RouteOptions)
	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	n, err := r.notifierFor(ch)
	if err == nil {
		err = n.Notify(sendCtx, payload)
	}
	if err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else {
		event.Status = "sent"
	}
	_ = r.st.CreateAlertEvent(ctx, event)
	return event, err
}

func (r *Router) sendAlert(ctx context.Context, ch models.AlertChannel, hostID string, payload AlertPayload, now time.Time) models.AlertEvent {
	event, _ := r.sendAndRecordAlert(ctx, ch, hostID, payload, now)
	return event
}

func findingAlert(workspaceID string, host models.Host, f models.Finding, baseURL string, sentAt time.Time) AlertPayload {
	hostname := firstNonEmpty(f.Hostname, host.Hostname)
	return AlertPayload{
		WorkspaceID: workspaceID, HostID: host.ID, Hostname: hostname, Fingerprint: f.Fingerprint,
		Title: f.Title, Description: f.Description, Remediation: f.Remediation,
		URL: joinURL(baseURL, "/findings/"+f.ID), Severity: f.Severity, Category: f.Category,
		ToxicFactors: f.ToxicFactors, RuleID: f.RuleID, Controls: f.Controls,
		RemediationCmd: f.RemediationCmd, SentAt: sentAt,
	}
}

func joinURL(base, path string) string {
	if base == "" {
		return ""
	}
	return strings.TrimRight(base, "/") + path
}

// scrubAlertPayload removes secret-like material from untrusted finding fields.
func scrubAlertPayload(p AlertPayload) AlertPayload {
	p.Title = collectors.ScrubSecrets(p.Title)
	p.Description = collectors.ScrubSecrets(p.Description)
	p.Remediation = collectors.ScrubSecrets(p.Remediation)
	p.RemediationCmd = collectors.ScrubSecrets(p.RemediationCmd)
	p.URL = secret.SanitizeURLSecrets(p.URL)
	if p.ToxicFactors != nil {
		factors := make([]string, len(p.ToxicFactors))
		for i, factor := range p.ToxicFactors {
			factors[i] = collectors.ScrubSecrets(factor)
		}
		p.ToxicFactors = factors
	}
	return p
}
