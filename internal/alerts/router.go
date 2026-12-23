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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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
	ChannelID   string          `json:"channel_id"`
	CaseID      string          `json:"case_id"`
	HostID      string          `json:"host_id"`
	Hostname    string          `json:"hostname"`
	Episode     int             `json:"episode"`
	Action      string          `json:"action"`
	DedupKey    string          `json:"dedup_key"`
	Severity    models.Severity `json:"severity"`
	Title       string          `json:"title"`
	Description string          `json:"description,omitempty"`
	URL         string          `json:"url,omitempty"`
	Escalation  bool            `json:"escalation,omitempty"`
}

type incidentLockEntry struct {
	mu   sync.Mutex
	refs int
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
	incidentMu     sync.Mutex
	incidentLocks  map[string]*incidentLockEntry
}

func NewRouter(st store.Store, httpClient *http.Client) *Router {
	return NewRouterWithTLS(st, httpClient, tls.VersionTLS12)
}

func NewRouterWithTLS(st store.Store, httpClient *http.Client, tlsMinVersion uint16) *Router {
	if tlsMinVersion < tls.VersionTLS12 {
		tlsMinVersion = tls.VersionTLS12
	}
	if httpClient == nil {
		httpClient = netutil.DefaultWebhookEgressPolicy().Client(10*time.Second, netutil.ClientTLSConfigWithMinVersion(tlsMinVersion))
	}
	return &Router{
		st:             st,
		httpClient:     httpClient,
		tlsMinVersion:  tlsMinVersion,
		now:            time.Now,
		stormWindow:    DefaultStormWindow,
		stormThreshold: DefaultStormThreshold,
		stormPause:     DefaultStormPause,
	}
}

func (r *Router) lockIncident(workspaceID, caseID, channelID string) func() {
	key := workspaceID + "\x00" + caseID + "\x00" + channelID
	r.incidentMu.Lock()
	if r.incidentLocks == nil {
		r.incidentLocks = map[string]*incidentLockEntry{}
	}
	entry := r.incidentLocks[key]
	if entry == nil {
		entry = &incidentLockEntry{}
		r.incidentLocks[key] = entry
	}
	entry.refs++
	r.incidentMu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		r.incidentMu.Lock()
		entry.refs--
		if entry.refs == 0 && r.incidentLocks[key] == entry {
			delete(r.incidentLocks, key)
		}
		r.incidentMu.Unlock()
	}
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

func (r *Router) stormSettings() (time.Duration, int, time.Duration) {
	window := r.stormWindow
	if window <= 0 {
		window = DefaultStormWindow
	}
	threshold := r.stormThreshold
	if threshold <= 0 {
		threshold = DefaultStormThreshold
	}
	pause := r.stormPause
	if pause <= 0 {
		pause = DefaultStormPause
	}
	return window, threshold, pause
}

func alertSeverityThreshold(ch models.AlertChannel, policy models.Policy) models.Severity {
	if ch.MinSeverity != "" {
		return ch.MinSeverity
	}
	switch {
	case models.ValidAlertSeverity(policy.DefaultAlertSeverity):
		return policy.DefaultAlertSeverity
	case policy.MinAlertSeverity != "":
		return policy.MinAlertSeverity
	default:
		return models.SeverityHigh
	}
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

func caseAlertHostname(c models.Case, host models.Host) string {
	if c.Hostname != "" {
		return c.Hostname
	}
	if host.Hostname != "" {
		return host.Hostname
	}
	if host.ID != "" {
		return host.ID
	}
	return c.HostID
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
	return CaseAlertOutboxPayload{
		ChannelID:   channelID,
		CaseID:      c.ID,
		HostID:      host.ID,
		Hostname:    hostname,
		Episode:     c.Episode,
		Action:      action,
		DedupKey:    CasePagerDutyDedupKey(workspaceID, channelID, c.ID, c.Episode),
		Severity:    c.Severity,
		Title:       title,
		Description: description,
		URL:         caseURL,
	}
}

func (r *Router) enqueueCaseAlertDedupe(ctx context.Context, workspaceID, channelID string, c models.Case, action string, payload CaseAlertOutboxPayload, now time.Time, dedupeKey string) (bool, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}
	return r.st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindCaseAlert,
		DedupeKey:     dedupeKey,
		PayloadJSON:   string(data),
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
}

func (r *Router) enqueueCaseAlert(ctx context.Context, workspaceID, channelID string, c models.Case, action string, payload CaseAlertOutboxPayload, now time.Time) error {
	_, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, channelID, c, action, payload, now, caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, action))
	return err
}

func (r *Router) enqueueStormPauseSummary(ctx context.Context, workspaceID string, ch models.AlertChannel, host models.Host, now time.Time, storm models.StormState, baseURL string, window time.Duration, threshold int, pause time.Duration) error {
	hostname := host.Hostname
	if hostname == "" {
		hostname = host.ID
	}
	payload := AlertPayload{
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    hostname,
		Fingerprint: "alert-storm:" + ch.ID,
		Title:       "Alert storm detected",
		Description: fmt.Sprintf("%s exceeded %d alerts in %s; further triggers are paused for %s.", ch.Name, threshold, window, pause),
		Remediation: "Investigate the source of the alert burst before the pause expires.",
		URL:         joinURL(SanitizeCaseBaseURL(baseURL), "/settings/alerts"),
		Severity:    models.SeverityHigh,
		RuleID:      "alert-storm-pause",
		SentAt:      now,
	}
	payload = scrubAlertPayload(payload)
	data, err := json.Marshal(AlertOutboxPayload{ChannelID: ch.ID, HostID: host.ID, Payload: payload})
	if err != nil {
		return err
	}
	dedupe := "case_alert:storm:" + ch.ID + ":" + strconv.FormatInt(storm.StormBucketMs, 10)
	_, err = r.st.EnqueueDelivery(ctx, models.DeliveryOutboxItem{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindAlert,
		DedupeKey:     dedupe,
		PayloadJSON:   string(data),
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	return err
}

func BuildCaseResolveOutboxItems(workspaceID string, host models.Host, c models.Case, baseURL string, now time.Time) []models.DeliveryOutboxItem {
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, state := range c.DeliveryState {
		if state.Resolved {
			continue
		}
		if state.Triggered || state.TriggerAttempted || state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge || state.DesiredAction == CaseAlertActionResolve {
			channelIDs = append(channelIDs, channelID)
		}
	}
	sort.Strings(channelIDs)
	items := make([]models.DeliveryOutboxItem, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		payload := buildCaseAlertPayload(workspaceID, host, c, channelID, CaseAlertActionResolve, baseURL)
		data, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		items = append(items, models.DeliveryOutboxItem{
			WorkspaceID:   workspaceID,
			Kind:          models.DeliveryKindCaseAlert,
			DedupeKey:     caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, CaseAlertActionResolve),
			PayloadJSON:   string(data),
			Attempts:      0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}
	return items
}

func BuildCaseChannelOutboxItem(workspaceID string, host models.Host, c models.Case, channelID, action, baseURL string, now time.Time) *models.DeliveryOutboxItem {
	payload := buildCaseAlertPayload(workspaceID, host, c, channelID, action, baseURL)
	data, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	return &models.DeliveryOutboxItem{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindCaseAlert,
		DedupeKey:     caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, action),
		PayloadJSON:   string(data),
		Attempts:      0,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
}

func BuildCaseAcknowledgeOutboxItems(workspaceID string, host models.Host, c models.Case, baseURL string, now time.Time) []models.DeliveryOutboxItem {
	channelIDs := make([]string, 0, len(c.DeliveryState))
	for channelID, state := range c.DeliveryState {
		if !state.Acknowledged && !state.Resolved && state.DesiredAction != CaseAlertActionResolve && (state.Triggered || state.DesiredAction == CaseAlertActionTrigger) {
			channelIDs = append(channelIDs, channelID)
		}
	}
	sort.Strings(channelIDs)
	items := make([]models.DeliveryOutboxItem, 0, len(channelIDs))
	for _, channelID := range channelIDs {
		payload := buildCaseAlertPayload(workspaceID, host, c, channelID, CaseAlertActionAcknowledge, baseURL)
		data, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		items = append(items, models.DeliveryOutboxItem{
			WorkspaceID:   workspaceID,
			Kind:          models.DeliveryKindCaseAlert,
			DedupeKey:     caseAlertOutboxDedupeKey(channelID, c.ID, c.Episode, CaseAlertActionAcknowledge),
			PayloadJSON:   string(data),
			Attempts:      0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}
	return items
}

func (r *Router) DispatchCaseEvent(ctx context.Context, workspaceID string, host models.Host, c models.Case, action string, policy models.Policy, baseURL string) error {
	switch action {
	case CaseAlertActionTrigger, CaseAlertActionAcknowledge, CaseAlertActionResolve:
	default:
		return fmt.Errorf("unsupported case alert action %q", action)
	}
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return err
	}
	if fresh, ferr := r.st.GetCase(ctx, workspaceID, c.ID); ferr == nil && fresh != nil {
		c = *fresh
	}
	now := r.now()
	effectiveSeverity := c.Severity
	if action == CaseAlertActionTrigger {
		inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, now)
		if err != nil {
			return err
		}
		if inMaint {
			return nil
		}
		caseFindings, err := r.st.ListCaseFindings(ctx, workspaceID, c.ID, true)
		if err != nil {
			return err
		}
		if len(caseFindings) > 0 {
			var openSeverity models.Severity
			openCount := 0
			for _, cf := range caseFindings {
				f, ferr := r.st.GetFinding(ctx, workspaceID, cf.FindingID)
				if errors.Is(ferr, store.ErrNotFound) {
					continue
				}
				if ferr != nil {
					return ferr
				}
				if f == nil || f.Status != models.FindingStatusOpen {
					continue
				}
				openCount++
				if models.SeverityRank(f.Severity) > models.SeverityRank(openSeverity) {
					openSeverity = f.Severity
				}
			}
			if openCount == 0 {
				return nil
			}
			effectiveSeverity = openSeverity
		}
	}
	window, threshold, pause := r.stormSettings()
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		state := c.DeliveryState[ch.ID]
		dedupKey := CasePagerDutyDedupKey(workspaceID, ch.ID, c.ID, c.Episode)
		switch action {
		case CaseAlertActionTrigger:
			if models.SeverityRank(effectiveSeverity) < models.SeverityRank(alertSeverityThreshold(ch, policy)) {
				continue
			}
			if state.Triggered || state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge || state.DesiredAction == CaseAlertActionResolve {
				continue
			}
			paused, justPaused, storm, err := r.st.RecordAlertChannelStorm(ctx, workspaceID, ch.ID, now, window, threshold, pause)
			if err != nil {
				return err
			}
			if paused {
				if justPaused {
					if err := r.enqueueStormPauseSummary(ctx, workspaceID, ch, host, now, storm, baseURL, window, threshold, pause); err != nil {
						return err
					}
				}
				continue
			}
			payload := buildCaseAlertPayload(workspaceID, host, c, ch.ID, CaseAlertActionTrigger, baseURL)
			payload.Severity = effectiveSeverity
			payload.Description = fmt.Sprintf("Case %s (%s) is %s with severity %s.", c.ID, string(c.Kind), string(c.State), effectiveSeverity)
			data, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			triggerItem := models.DeliveryOutboxItem{
				WorkspaceID:   workspaceID,
				Kind:          models.DeliveryKindCaseAlert,
				DedupeKey:     caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionTrigger),
				PayloadJSON:   string(data),
				Attempts:      0,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if _, err := r.st.SetCaseChannelDesiredActionWithOutbox(ctx, workspaceID, c.ID, ch.ID, CaseAlertActionTrigger, dedupKey, now.UTC().UnixMilli(), &triggerItem); err != nil {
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
				// Trigger is still in flight; delivery reconciliation will enqueue acknowledge.
				continue
			}
			payload := buildCaseAlertPayload(workspaceID, host, c, ch.ID, CaseAlertActionAcknowledge, baseURL)
			if err := r.enqueueCaseAlert(ctx, workspaceID, ch.ID, c, CaseAlertActionAcknowledge, payload, now); err != nil {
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
			caseClosed := c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil
			if (!updated.Triggered && !(updated.TriggerAttempted && caseClosed)) || updated.Resolved {
				// Trigger is still in flight; delivery reconciliation will enqueue resolve.
				continue
			}
			payload := buildCaseAlertPayload(workspaceID, host, c, ch.ID, CaseAlertActionResolve, baseURL)
			inserted, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, ch.ID, c, CaseAlertActionResolve, payload, now, caseAlertOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve))
			if err != nil {
				return err
			}
			if !inserted {
				if _, err := r.enqueueCaseAlertDedupe(ctx, workspaceID, ch.ID, c, CaseAlertActionResolve, payload, now, caseAlertReconciledOutboxDedupeKey(ch.ID, c.ID, c.Episode, CaseAlertActionResolve)); err != nil {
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
	if len(open) == 0 || c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil {
		return nil
	}
	channels, err := r.st.ListAlertChannels(ctx, workspaceID)
	if err != nil {
		return err
	}
	if fresh, ferr := r.st.GetCase(ctx, workspaceID, c.ID); ferr == nil && fresh != nil {
		c = *fresh
	}
	if c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil {
		return nil
	}
	now := r.now()
	inMaint, err := IsHostInMaintenance(ctx, r.st, workspaceID, host, now)
	if err != nil {
		return err
	}
	if inMaint {
		return nil
	}
	var escalationSeverity models.Severity
	for _, f := range open {
		if models.SeverityRank(f.Severity) > models.SeverityRank(escalationSeverity) {
			escalationSeverity = f.Severity
		}
	}
	escalationHash := escalationFingerprintHash(open)
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if models.SeverityRank(escalationSeverity) < models.SeverityRank(alertSeverityThreshold(ch, policy)) {
			continue
		}
		state := c.DeliveryState[ch.ID]
		if state.Resolved {
			continue
		}
		dedupKey := CasePagerDutyDedupKey(workspaceID, ch.ID, c.ID, c.Episode)
		payload := buildCaseAlertPayload(workspaceID, host, c, ch.ID, CaseAlertActionTrigger, baseURL)
		payload.Severity = escalationSeverity
		payload.Title = "Case escalated: " + caseTargetLabel(c)
		payload.Description = fmt.Sprintf("Case %s escalated with %d open finding(s); max severity %s.", c.ID, len(open), escalationSeverity)
		payload.Escalation = true
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		item := models.DeliveryOutboxItem{
			WorkspaceID:   workspaceID,
			Kind:          models.DeliveryKindCaseAlert,
			DedupeKey:     caseAlertEscalationOutboxDedupeKey(ch.ID, c.ID, c.Episode, escalationHash),
			PayloadJSON:   string(data),
			Attempts:      0,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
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
	type caseEscalationGroup struct {
		c        models.Case
		findings []models.Finding
	}
	groups := map[string]*caseEscalationGroup{}
	var groupOrder []string
	routed := map[string]bool{}
	for _, f := range findings {
		if f.Status != models.FindingStatusOpen {
			continue
		}
		c, cerr := r.st.GetActiveCaseForFinding(ctx, workspaceID, f.ID)
		if cerr == nil && c != nil {
			group := groups[c.ID]
			if group == nil {
				group = &caseEscalationGroup{c: *c}
				groups[c.ID] = group
				groupOrder = append(groupOrder, c.ID)
			}
			group.findings = append(group.findings, f)
			routed[f.ID] = true
			continue
		}
		if cerr != nil && !errors.Is(cerr, store.ErrNotFound) {
			log.Printf("alerts: active case lookup failed for finding %s: %v", f.ID, cerr)
			routed[f.ID] = true
		}
	}
	for _, caseID := range groupOrder {
		group := groups[caseID]
		if err := r.DispatchCaseEscalation(ctx, workspaceID, host, group.c, group.findings, policy, baseURL); err != nil {
			log.Printf("alerts: case escalation routing failed for case %s: %v", group.c.ID, err)
		}
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		for _, f := range findings {
			if f.Status != models.FindingStatusOpen || routed[f.ID] {
				continue
			}
			payload := findingAlert(workspaceID, host, f, baseURL, r.now())
			if ev := r.dispatch(ctx, ch, host, payload, policy); ev != nil {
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
	hostname := host.Hostname
	if hostname == "" {
		hostname = host.ID
	}
	payload := AlertPayload{
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    hostname,
		Fingerprint: "host-offline:" + host.ID,
		Title:       "Host offline: " + hostname,
		Description: fmt.Sprintf("%s has stopped sending heartbeats.", hostname),
		Remediation: "Check that the host is powered on and the Vulnfrog agent is running.",
		URL:         joinURL(baseURL, "/hosts/"+host.ID),
		Severity:    models.SeverityHigh,
		SentAt:      now,
	}
	var events []models.AlertEvent
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if ev := r.dispatch(ctx, ch, host, payload, policy); ev != nil {
			events = append(events, *ev)
		}
	}
	return events
}

func (r *Router) TestChannel(ctx context.Context, workspaceID string, ch models.AlertChannel, baseURL string) error {
	payload := AlertPayload{
		WorkspaceID: workspaceID,
		Hostname:    "vulnfrog-test",
		Fingerprint: "test:" + ch.ID,
		Title:       "Vulnfrog test notification",
		Description: "This is a test notification from Vulnfrog. If you can read this, the channel is configured correctly.",
		Remediation: "No action required.",
		URL:         joinURL(baseURL, "/settings/alerts"),
		Severity:    models.SeverityInfo,
		Category:    models.CategoryExposure,
		RuleID:      "test-alert",
		SentAt:      r.now(),
	}
	payload = scrubAlertPayload(payload)
	event := models.AlertEvent{
		ID:          id.New("alert"),
		WorkspaceID: workspaceID,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		Hostname:    payload.Hostname,
		Fingerprint: payload.Fingerprint,
		Severity:    payload.Severity,
		Title:       payload.Title,
		SentAt:      payload.SentAt,
	}
	n, err := r.notifierFor(ch)
	if err == nil {
		err = n.Notify(ctx, payload)
	}
	if err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else {
		event.Status = "sent"
	}
	_ = r.st.CreateAlertEvent(ctx, event)
	return err
}

func (r *Router) dispatch(ctx context.Context, ch models.AlertChannel, host models.Host, payload AlertPayload, policy models.Policy) *models.AlertEvent {
	payload = scrubAlertPayload(payload)
	threshold := alertSeverityThreshold(ch, policy)
	if models.SeverityRank(payload.Severity) < models.SeverityRank(threshold) {
		return nil
	}
	now := r.now()
	lastSent, err := r.st.GetLastAlertSentAt(ctx, payload.WorkspaceID, ch.ID, payload.Fingerprint)
	if err == nil && lastSent != nil && policy.AlertCooldownMinutes > 0 {
		if now.Sub(*lastSent) < time.Duration(policy.AlertCooldownMinutes)*time.Minute {
			return nil
		}
	}
	event := r.sendAlert(ctx, ch, host.ID, payload, now)
	if event.Status == "failed" {
		data, err := json.Marshal(AlertOutboxPayload{ChannelID: ch.ID, HostID: host.ID, Payload: payload})
		if err == nil {
			window := time.Duration(max(1, policy.AlertCooldownMinutes)) * time.Minute
			key := fmt.Sprintf("alert:%s:%s:%s:%d", ch.ID, payload.Fingerprint, host.ID, now.Truncate(window).Unix())
			save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, err = r.st.EnqueueDelivery(save, models.DeliveryOutboxItem{
				WorkspaceID:   payload.WorkspaceID,
				Kind:          models.DeliveryKindAlert,
				DedupeKey:     key,
				PayloadJSON:   string(data),
				Attempts:      1,
				NextAttemptAt: now.Add(5 * time.Second),
				LastError:     event.Error,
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

func (r *Router) DeliverOutboxItem(ctx context.Context, item models.DeliveryOutboxItem) error {
	if item.Kind == models.DeliveryKindCaseAlert {
		var p CaseAlertOutboxPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
			return err
		}
		unlock := r.lockIncident(item.WorkspaceID, p.CaseID, p.ChannelID)
		defer unlock()
		return r.deliverCaseOutboxItem(ctx, item, p)
	}
	var p AlertOutboxPayload
	if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
		return err
	}
	ch, err := r.st.GetAlertChannel(ctx, item.WorkspaceID, p.ChannelID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ch.Enabled {
		return nil
	}
	now := r.now()
	if p.Payload.EventAction != CaseAlertActionResolve && p.Payload.EventAction != CaseAlertActionAcknowledge {
		host, err := r.loadDeliveryHost(ctx, item.WorkspaceID, p.HostID)
		if err != nil {
			return err
		}
		inMaint, err := IsHostInMaintenance(ctx, r.st, item.WorkspaceID, host, now)
		if err != nil {
			return err
		}
		if inMaint {
			return nil
		}
	}
	p.Payload.WorkspaceID = item.WorkspaceID
	event := r.sendAlert(ctx, *ch, p.HostID, scrubAlertPayload(p.Payload), now)
	if event.Status == "failed" {
		return errors.New(event.Error)
	}
	return nil
}

func (r *Router) deliverCaseOutboxItem(ctx context.Context, item models.DeliveryOutboxItem, p CaseAlertOutboxPayload) error {
	ch, err := r.st.GetAlertChannel(ctx, item.WorkspaceID, p.ChannelID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ch.Enabled {
		return nil
	}
	c, err := r.st.GetCase(ctx, item.WorkspaceID, p.CaseID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	state := c.DeliveryState[p.ChannelID]
	now := r.now()
	hostID := p.HostID
	if hostID == "" {
		hostID = c.HostID
	}
	episode := p.Episode
	if episode == 0 {
		episode = c.Episode
	}
	currentDedup := p.DedupKey
	if currentDedup == "" {
		currentDedup = state.DedupKey
	}
	if currentDedup == "" {
		currentDedup = CasePagerDutyDedupKey(item.WorkspaceID, ch.ID, c.ID, episode)
	}
	switch p.Action {
	case CaseAlertActionTrigger:
		if c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.DetachedMs != nil {
			return nil
		}
		if state.Resolved {
			return nil
		}
		if state.Triggered && !p.Escalation {
			return nil
		}
		host, err := r.loadDeliveryHost(ctx, item.WorkspaceID, hostID)
		if err != nil {
			return err
		}
		inMaint, err := IsHostInMaintenance(ctx, r.st, item.WorkspaceID, host, now)
		if err != nil {
			return err
		}
		if inMaint {
			return nil
		}
		caseFindings, err := r.st.ListCaseFindings(ctx, item.WorkspaceID, c.ID, true)
		if err != nil {
			return err
		}
		var openSeverity models.Severity
		openCount := 0
		for _, cf := range caseFindings {
			f, ferr := r.st.GetFinding(ctx, item.WorkspaceID, cf.FindingID)
			if errors.Is(ferr, store.ErrNotFound) {
				continue
			}
			if ferr != nil {
				return ferr
			}
			if f == nil || f.Status != models.FindingStatusOpen {
				continue
			}
			openCount++
			if models.SeverityRank(f.Severity) > models.SeverityRank(openSeverity) {
				openSeverity = f.Severity
			}
		}
		if openCount == 0 {
			return nil
		}
		policy, err := r.st.GetPolicy(ctx, item.WorkspaceID)
		if err != nil {
			return err
		}
		if policy == nil {
			return errors.New("alert policy not found")
		}
		if models.SeverityRank(openSeverity) < models.SeverityRank(alertSeverityThreshold(*ch, *policy)) {
			return nil
		}
		p.Severity = openSeverity
	case CaseAlertActionAcknowledge:
		if !state.Triggered {
			if !state.Resolved && !state.Acknowledged && state.DesiredAction != CaseAlertActionResolve && (state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge) {
				_, err := r.st.SetCaseChannelDesiredAction(ctx, item.WorkspaceID, c.ID, ch.ID, CaseAlertActionAcknowledge, currentDedup, now.UTC().UnixMilli())
				return err
			}
			return nil
		}
		if state.Resolved || state.Acknowledged {
			return nil
		}
	case CaseAlertActionResolve:
		if state.Resolved {
			return nil
		}
		caseClosed := c.State == models.CaseStateVerified || c.State == models.CaseStateClosed || c.ClosedMs != nil || c.DetachedMs != nil
		if !state.Triggered && !(state.TriggerAttempted && caseClosed) {
			if state.DesiredAction == CaseAlertActionTrigger || state.DesiredAction == CaseAlertActionAcknowledge || state.DesiredAction == CaseAlertActionResolve {
				_, err := r.st.SetCaseChannelDesiredAction(ctx, item.WorkspaceID, c.ID, ch.ID, CaseAlertActionResolve, currentDedup, now.UTC().UnixMilli())
				return err
			}
			return nil
		}
	default:
		return nil
	}
	if p.HostID == "" {
		p.HostID = hostID
	}
	if p.Hostname == "" {
		p.Hostname = caseAlertHostname(*c, models.Host{})
	}
	if p.Episode == 0 {
		p.Episode = c.Episode
	}
	dedup := p.DedupKey
	if dedup == "" {
		dedup = state.DedupKey
	}
	if dedup == "" {
		dedup = CasePagerDutyDedupKey(item.WorkspaceID, ch.ID, c.ID, p.Episode)
	}
	if p.Title == "" {
		p.Title = caseAlertTitle(*c, p.Hostname, p.Action)
	}
	if p.Description == "" {
		p.Description = fmt.Sprintf("Case %s (%s) %s.", c.ID, string(c.Kind), p.Action)
	}
	baseURL := caseAlertBaseURLFromItemURL(p.URL, c.ID)
	if p.URL == "" {
		p.URL = "/cases/" + c.ID
	} else if !strings.HasPrefix(p.URL, "/") {
		if sanitized := SanitizeCaseBaseURL(p.URL); sanitized != "" {
			p.URL = sanitized
		} else {
			p.URL = "/cases/" + c.ID
		}
	}
	payload := AlertPayload{
		WorkspaceID: item.WorkspaceID,
		HostID:      p.HostID,
		Hostname:    p.Hostname,
		Fingerprint: dedup,
		Title:       p.Title,
		Description: p.Description,
		URL:         p.URL,
		Severity:    p.Severity,
		RuleID:      "case:" + string(c.Kind),
		SentAt:      now,
		EventAction: p.Action,
		DedupKey:    dedup,
		CaseID:      p.CaseID,
	}
	if p.Action == CaseAlertActionTrigger && !state.TriggerAttempted {
		attempted := state
		attempted.TriggerAttempted = true
		attempted.DedupKey = dedup
		if err := r.st.UpdateCaseDeliveryState(ctx, item.WorkspaceID, c.ID, ch.ID, attempted); err != nil {
			return err
		}
	}
	event := r.sendAlert(ctx, *ch, p.HostID, scrubAlertPayload(payload), now)
	if event.Status == "failed" {
		return errors.New(event.Error)
	}
	var reconciledResolve, reconciledAck *models.DeliveryOutboxItem
	if p.Action == CaseAlertActionTrigger || p.Action == CaseAlertActionAcknowledge {
		host, herr := r.loadDeliveryHost(ctx, item.WorkspaceID, hostID)
		if herr != nil {
			return herr
		}
		for _, followAction := range []string{CaseAlertActionResolve, CaseAlertActionAcknowledge} {
			followPayload := buildCaseAlertPayload(item.WorkspaceID, host, *c, ch.ID, followAction, baseURL)
			followPayload.Episode = p.Episode
			followData, merr := json.Marshal(followPayload)
			if merr != nil {
				return merr
			}
			followDedupe := caseAlertReconciledOutboxDedupeKey(ch.ID, c.ID, p.Episode, followAction)
			if followAction == CaseAlertActionAcknowledge {
				followDedupe += ":" + item.ID
			}
			followItem := &models.DeliveryOutboxItem{
				WorkspaceID:   item.WorkspaceID,
				Kind:          models.DeliveryKindCaseAlert,
				DedupeKey:     followDedupe,
				PayloadJSON:   string(followData),
				Attempts:      0,
				NextAttemptAt: now,
				CreatedAt:     now,
				UpdatedAt:     now,
			}
			if followAction == CaseAlertActionResolve {
				reconciledResolve = followItem
			} else {
				reconciledAck = followItem
			}
		}
	}
	_, err = r.st.CompleteCaseAlertDelivery(ctx, store.CompleteCaseAlertDeliveryParams{
		WorkspaceID:             item.WorkspaceID,
		CaseID:                  c.ID,
		ChannelID:               ch.ID,
		Action:                  p.Action,
		DedupKey:                dedup,
		NowMs:                   now.UTC().UnixMilli(),
		ReconciledAckOutbox:     reconciledAck,
		ReconciledResolveOutbox: reconciledResolve,
	})
	return err
}

func (r *Router) sendAlert(ctx context.Context, ch models.AlertChannel, hostID string, payload AlertPayload, now time.Time) models.AlertEvent {
	event := models.AlertEvent{
		ID:          id.New("alert"),
		WorkspaceID: payload.WorkspaceID,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		HostID:      hostID,
		Hostname:    payload.Hostname,
		Fingerprint: payload.Fingerprint,
		Severity:    payload.Severity,
		Title:       payload.Title,
		SentAt:      now,
	}
	n, err := r.notifierFor(ch)
	if err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else if err := n.Notify(ctx, payload); err != nil {
		event.Status = "failed"
		event.Error = collectors.ScrubSecrets(err.Error())
	} else {
		event.Status = "sent"
	}
	_ = r.st.CreateAlertEvent(ctx, event)
	return event
}

func findingAlert(workspaceID string, host models.Host, f models.Finding, baseURL string, sentAt time.Time) AlertPayload {
	hostname := f.Hostname
	if hostname == "" {
		hostname = host.Hostname
	}
	return AlertPayload{
		WorkspaceID:    workspaceID,
		HostID:         host.ID,
		Hostname:       hostname,
		Fingerprint:    f.Fingerprint,
		Title:          f.Title,
		Description:    f.Description,
		Remediation:    f.Remediation,
		URL:            joinURL(baseURL, "/findings/"+f.ID),
		Severity:       f.Severity,
		Category:       f.Category,
		ToxicFactors:   f.ToxicFactors,
		RuleID:         f.RuleID,
		Controls:       f.Controls,
		RemediationCmd: f.RemediationCmd,
		SentAt:         sentAt,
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
