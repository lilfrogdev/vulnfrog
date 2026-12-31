package webhooks

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/export/ocsf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

// Case events are committed with the transition and dispatched asynchronously.
const CaseEventPrefix = "case_event:"

type CaseEventPayload struct {
	CaseID    string `json:"case_id"`
	HostID    string `json:"host_id"`
	EventType string `json:"event_type"`
}

func CaseEventOutbox(workspaceID string, c models.Case, event string, now time.Time) []models.DeliveryOutboxItem {
	payload, _ := json.Marshal(CaseEventPayload{CaseID: c.ID, HostID: c.HostID, EventType: event})
	return []models.DeliveryOutboxItem{{
		WorkspaceID:   workspaceID,
		Kind:          models.DeliveryKindCaseWebhook,
		DedupeKey:     fmt.Sprintf("%s%s:%s:%d", CaseEventPrefix, c.ID, event, c.Version+1),
		PayloadJSON:   string(payload),
		NextAttemptAt: now,
	}}
}

type PayloadInput struct {
	EventType       string
	DeliveryID      string
	WorkspaceID     string
	SentAt          time.Time
	Format          models.WebhookPayloadFormat
	BaseURL         string
	MCPResourceURL  string
	TokenExpiresAt  string
	PromptTemplate  string
	WorkspacePrompt string
	IncludeMCPToken bool
	Severity        models.Severity
	Title           string
	Case            *models.Case
	Host            *models.Host
	Finding         *models.Finding
	Findings        []models.Finding
	Proof           *models.CaseProof
	RuntimeEvent    *models.RuntimeEvent
}

type NativeCaseSummary struct {
	ID         string           `json:"id"`
	HostID     string           `json:"host_id"`
	Hostname   string           `json:"hostname,omitempty"`
	Kind       models.CaseKind  `json:"kind"`
	State      models.CaseState `json:"state"`
	Severity   models.Severity  `json:"severity"`
	Episode    int              `json:"episode"`
	Version    int64            `json:"version"`
	Resource   string           `json:"resource_uri"`
	ActiveCnt  int              `json:"active_finding_count,omitempty"`
	Resolution string           `json:"resolution_kind,omitempty"`
}

type NativeHostSummary struct {
	ID       string            `json:"id"`
	Hostname string            `json:"hostname,omitempty"`
	OS       string            `json:"os,omitempty"`
	Distro   string            `json:"distro,omitempty"`
	Tags     map[string]string `json:"tags,omitempty"`
}

type NativeFindingSummary struct {
	ID            string                 `json:"id"`
	Fingerprint   string                 `json:"fingerprint"`
	RuleID        string                 `json:"rule_id"`
	Category      models.FindingCategory `json:"category"`
	Severity      models.Severity        `json:"severity"`
	Status        models.FindingStatus   `json:"status"`
	Title         string                 `json:"title"`
	Description   string                 `json:"description,omitempty"`
	Remediation   string                 `json:"remediation,omitempty"`
	CVEIDs        []string               `json:"cve_ids,omitempty"`
	KEV           bool                   `json:"kev,omitempty"`
	EvidenceTrust string                 `json:"evidence_trust"`
}

type NativeProofSummary struct {
	ID                string `json:"id"`
	CaseID            string `json:"case_id"`
	ChangeID          string `json:"change_id"`
	SnapshotID        string `json:"snapshot_id"`
	VerifiedMs        int64  `json:"verified_ms"`
	GovernanceEventID string `json:"governance_event_id"`
	GovernanceSeq     int64  `json:"governance_seq"`
	SigningKeyID      string `json:"signing_key_id"`
}

type NativePayload struct {
	Event          string                 `json:"event"`
	DeliveryID     string                 `json:"delivery_id"`
	Timestamp      string                 `json:"timestamp"`
	WorkspaceID    string                 `json:"workspace_id"`
	Case           *NativeCaseSummary     `json:"case,omitempty"`
	Host           *NativeHostSummary     `json:"host,omitempty"`
	Finding        *NativeFindingSummary  `json:"finding,omitempty"`
	Findings       []NativeFindingSummary `json:"findings,omitempty"`
	Proof          *NativeProofSummary    `json:"proof,omitempty"`
	Prompt         string                 `json:"prompt,omitempty"`
	MCPResourceURI string                 `json:"mcp_resource_uri,omitempty"`
	BaseURL        string                 `json:"base_url,omitempty"`
	TokenExpiresAt string                 `json:"token_expires_at,omitempty"`
}

type CompactPayload struct {
	Event        string `json:"event"`
	DeliveryID   string `json:"delivery_id"`
	Timestamp    string `json:"timestamp"`
	WorkspaceID  string `json:"workspace_id"`
	CaseID       string `json:"case_id,omitempty"`
	HostID       string `json:"host_id,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Title        string `json:"title,omitempty"`
	FindingCount int    `json:"finding_count"`
	ResourceURI  string `json:"resource_uri,omitempty"`
	Prompt       string `json:"prompt,omitempty"`
}

func CaseResourceURI(caseID string) string {
	caseID = strings.TrimSpace(caseID)
	if caseID == "" {
		return ""
	}
	return "vulnfrog://cases/" + caseID
}

func scrubText(s string) string {
	if s == "" {
		return ""
	}
	out := secret.ScrubSecrets(s)
	trimmed := strings.TrimSpace(out)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if sanitized := secret.SanitizeURLSecrets(trimmed); sanitized != "" {
			return secret.ScrubSecrets(sanitized)
		}
	}
	return out
}

func scrubHostTags(tags map[string]string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for k, v := range tags {
		out[scrubText(k)] = scrubText(v)
	}
	return out
}

func summarizeFinding(f models.Finding) NativeFindingSummary {
	var cves []string
	if len(f.CVEIDs) > 0 {
		cves = make([]string, len(f.CVEIDs))
		for i, c := range f.CVEIDs {
			cves[i] = scrubText(c)
		}
	}
	return NativeFindingSummary{
		ID:            f.ID,
		Fingerprint:   f.Fingerprint,
		RuleID:        f.RuleID,
		Category:      f.Category,
		Severity:      f.Severity,
		Status:        f.Status,
		Title:         scrubText(f.Title),
		Description:   scrubText(f.Description),
		Remediation:   scrubText(f.Remediation),
		CVEIDs:        cves,
		KEV:           f.KEV,
		EvidenceTrust: "untrusted",
	}
}

func renderDeliveryPrompt(in PayloadInput, resourceURI string) string {
	tmpl := strings.TrimSpace(in.PromptTemplate)
	if tmpl == "" && in.IncludeMCPToken {
		tmpl = strings.TrimSpace(in.WorkspacePrompt)
		if tmpl == "" {
			tmpl = SafeDefaultPromptTemplate
		}
	}
	if tmpl == "" {
		return ""
	}
	caseID := ""
	if in.Case != nil {
		caseID = in.Case.ID
	}
	sev := string(in.Severity)
	if sev == "" && in.Case != nil {
		sev = string(in.Case.Severity)
	}
	if sev == "" && in.Finding != nil {
		sev = string(in.Finding.Severity)
	}
	return RenderPrompt(tmpl, PromptFields{
		CaseID:      caseID,
		ResourceURI: resourceURI,
		Severity:    sev,
		Event:       in.EventType,
		WorkspaceID: in.WorkspaceID,
		MCPResource: in.MCPResourceURL,
	})
}

func BuildPayload(in PayloadInput) ([]byte, error) {
	sentAt := in.SentAt.UTC()
	if sentAt.IsZero() {
		sentAt = time.Now().UTC()
	}
	format := NormalizePayloadFormat(in.Format)
	resourceURI := ""
	if in.Case != nil && in.Case.ID != "" {
		resourceURI = CaseResourceURI(in.Case.ID)
	}
	prompt := renderDeliveryPrompt(in, resourceURI)

	switch format {
	case models.WebhookFormatOCSF:
		return buildOCSFPayload(in, sentAt)
	case models.WebhookFormatCompact:
		return buildCompactPayload(in, sentAt, resourceURI, prompt)
	case models.WebhookFormatNative:
		return buildNativePayload(in, sentAt, resourceURI, prompt)
	default:
		return nil, fmt.Errorf("webhook: unsupported payload_format %q", format)
	}
}

func buildNativePayload(in PayloadInput, sentAt time.Time, resourceURI, prompt string) ([]byte, error) {
	payload := NativePayload{
		Event:          in.EventType,
		DeliveryID:     in.DeliveryID,
		Timestamp:      sentAt.Format(time.RFC3339),
		WorkspaceID:    in.WorkspaceID,
		Prompt:         prompt,
		MCPResourceURI: resourceURI,
		BaseURL:        secret.SanitizeURLSecrets(strings.TrimSpace(in.BaseURL)),
		TokenExpiresAt: in.TokenExpiresAt,
	}
	if in.Case != nil {
		payload.Case = &NativeCaseSummary{
			ID:         in.Case.ID,
			HostID:     in.Case.HostID,
			Hostname:   scrubText(in.Case.Hostname),
			Kind:       in.Case.Kind,
			State:      in.Case.State,
			Severity:   in.Case.Severity,
			Episode:    in.Case.Episode,
			Version:    in.Case.Version,
			Resource:   resourceURI,
			ActiveCnt:  in.Case.ActiveFindingCount,
			Resolution: in.Case.ResolutionKind,
		}
	}
	if in.Host != nil {
		payload.Host = &NativeHostSummary{
			ID:       in.Host.ID,
			Hostname: scrubText(in.Host.Hostname),
			OS:       scrubText(in.Host.OS),
			Distro:   scrubText(in.Host.Distro),
			Tags:     scrubHostTags(in.Host.Tags),
		}
	}
	if in.Finding != nil {
		summary := summarizeFinding(*in.Finding)
		payload.Finding = &summary
	}
	if len(in.Findings) > 0 {
		items := make([]NativeFindingSummary, 0, len(in.Findings))
		for _, f := range in.Findings {
			items = append(items, summarizeFinding(f))
		}
		payload.Findings = items
	}
	if in.Proof != nil {
		payload.Proof = &NativeProofSummary{
			ID:                in.Proof.ID,
			CaseID:            in.Proof.CaseID,
			ChangeID:          in.Proof.ChangeID,
			SnapshotID:        in.Proof.SnapshotID,
			VerifiedMs:        in.Proof.VerifiedMs,
			GovernanceEventID: in.Proof.GovernanceEventID,
			GovernanceSeq:     in.Proof.GovernanceSeq,
			SigningKeyID:      in.Proof.SigningKeyID,
		}
	}
	return json.Marshal(payload)
}

func buildCompactPayload(in PayloadInput, sentAt time.Time, resourceURI, prompt string) ([]byte, error) {
	caseID, hostID, hostname := "", "", ""
	if in.Case != nil {
		caseID = in.Case.ID
		hostID = in.Case.HostID
		hostname = in.Case.Hostname
	}
	if in.Host != nil {
		if hostID == "" {
			hostID = in.Host.ID
		}
		if in.Host.Hostname != "" {
			hostname = in.Host.Hostname
		}
	}
	sev := string(in.Severity)
	title := in.Title
	findingCount := len(in.Findings)
	if in.Finding != nil {
		if sev == "" {
			sev = string(in.Finding.Severity)
		}
		if title == "" {
			title = in.Finding.Title
		}
		if findingCount == 0 {
			findingCount = 1
		}
	}
	if sev == "" && in.Case != nil {
		sev = string(in.Case.Severity)
	}
	if title == "" && in.Case != nil {
		title = fmt.Sprintf("Case %s (%s)", in.Case.ID, in.EventType)
	}
	payload := CompactPayload{
		Event:        in.EventType,
		DeliveryID:   in.DeliveryID,
		Timestamp:    sentAt.Format(time.RFC3339),
		WorkspaceID:  in.WorkspaceID,
		CaseID:       caseID,
		HostID:       hostID,
		Hostname:     scrubText(hostname),
		Severity:     sev,
		Title:        scrubText(title),
		FindingCount: findingCount,
		ResourceURI:  resourceURI,
		Prompt:       prompt,
	}
	return json.Marshal(payload)
}

func buildOCSFPayload(in PayloadInput, sentAt time.Time) ([]byte, error) {
	var ev ocsf.Event
	switch {
	case in.Case != nil:
		c := *in.Case
		if c.Severity == "" {
			c.Severity = in.Severity
		}
		if c.Severity == "" {
			c.Severity = models.SeverityInfo
		}
		if c.CreatedMs == 0 {
			c.CreatedMs = sentAt.UnixMilli()
		}
		if c.UpdatedMs == 0 {
			c.UpdatedMs = sentAt.UnixMilli()
		}
		if c.LastSeenMs == 0 {
			c.LastSeenMs = sentAt.UnixMilli()
		}
		ev = ocsf.MapCase(c, in.Proof, in.WorkspaceID)
	case in.RuntimeEvent != nil:
		ev = ocsf.MapRuntimeEvent(*in.RuntimeEvent, in.WorkspaceID)
	case in.Finding != nil:
		ev = ocsf.MapFinding(*in.Finding, in.WorkspaceID, sentAt)
	default:
		hostID, hostname := "host_unknown", "vulnfrog"
		if in.Host != nil {
			if in.Host.ID != "" {
				hostID = in.Host.ID
			}
			if in.Host.Hostname != "" {
				hostname = in.Host.Hostname
			}
		}
		sev := in.Severity
		if sev == "" {
			sev = models.SeverityInfo
		}
		title := in.Title
		if title == "" {
			title = "Vulnfrog webhook event: " + in.EventType
		}
		synth := models.Finding{
			ID:          in.DeliveryID,
			WorkspaceID: in.WorkspaceID,
			HostID:      hostID,
			Hostname:    hostname,
			Fingerprint: in.EventType + ":" + in.DeliveryID,
			RuleID:      in.EventType,
			Category:    models.CategoryExposure,
			Severity:    sev,
			Status:      models.FindingStatusOpen,
			Title:       title,
			Description: title,
			FirstSeenAt: sentAt,
			LastSeenAt:  sentAt,
		}
		ev = ocsf.MapFinding(synth, in.WorkspaceID, sentAt)
	}
	return ocsf.MarshalDeterministic(ev)
}
