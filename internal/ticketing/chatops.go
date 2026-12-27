package ticketing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const chatOpsMaxSkew = 300 * time.Second

type ChatOpsAction struct {
	Provider       models.ChatOpsProvider `json:"provider"`
	TenantID       string                 `json:"tenant_id"`
	ExternalUserID string                 `json:"external_user_id"`
	Action         string                 `json:"action"`
	CaseID         string                 `json:"case_id,omitempty"`
	Fingerprint    string                 `json:"fingerprint,omitempty"`
	Reason         string                 `json:"reason,omitempty"`
	ExpiresHours   int                    `json:"expires_hours,omitempty"`
	ReplayKey      string                 `json:"-"`
	Timestamp      time.Time              `json:"-"`
	MessageID      string                 `json:"-"`
}

type flexInt int

func (f *flexInt) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if s[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		s = strings.TrimSpace(text)
		if s == "" {
			*f = 0
			return nil
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*f = flexInt(n)
	return nil
}

func ValidateChatOpsConfig(provider models.ChatOpsProvider, tenantID, secretStr string) error {
	if strings.TrimSpace(tenantID) == "" {
		return errors.New("chatops: external_tenant_id is required")
	}
	switch provider {
	case models.ChatOpsProviderSlack:
		if err := secret.ValidateHMACSecret("slack signing secret", secretStr); err != nil {
			return err
		}
	case models.ChatOpsProviderTeams:
		trimmed := strings.TrimSpace(secretStr)
		if trimmed == "" {
			return errors.New("teams signing secret is required")
		}
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return fmt.Errorf("teams signing secret must be valid base64: %w", err)
		}
		if len(decoded) < secret.MinHMACSecretBytes {
			return fmt.Errorf("teams signing secret must decode to at least %d bytes", secret.MinHMACSecretBytes)
		}
	default:
		return fmt.Errorf("unsupported chatops provider %q", provider)
	}
	return nil
}

func normalizeChatOpsAction(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.TrimPrefix(v, "vulnfrog_")
	v = strings.TrimPrefix(v, "vulnfrog:")
	v = strings.TrimPrefix(v, "vf_")
	switch {
	case v == "acknowledge" || v == "ack" || v == "acknowledged":
		return "acknowledge", nil
	case v == "suppress" || v == "suppressed":
		return "suppress", nil
	}
	return "", fmt.Errorf("unsupported chatops action %q", raw)
}

func chatOpsReplayKey(prefix, tenantID string, parts ...[]byte) string {
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write([]byte{0})
	h.Write([]byte(tenantID))
	for _, part := range parts {
		h.Write([]byte{0})
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func withinChatOpsSkew(now, ts time.Time) bool {
	delta := now.Sub(ts)
	if delta < 0 {
		delta = -delta
	}
	return delta <= chatOpsMaxSkew
}

type chatOpsTargetFields struct {
	Action       string  `json:"action"`
	CaseID       string  `json:"case_id"`
	Fingerprint  string  `json:"fingerprint"`
	Reason       string  `json:"reason"`
	ExpiresHours flexInt `json:"expires_hours"`
	Target       struct {
		CaseID      string `json:"case_id"`
		Fingerprint string `json:"fingerprint"`
	} `json:"target"`
}

func applyTargetOverlay(action, caseID, fingerprint, reason *string, expiresHours *int, overlay chatOpsTargetFields) {
	if strings.TrimSpace(*action) == "" && strings.TrimSpace(overlay.Action) != "" {
		*action = overlay.Action
	}
	if strings.TrimSpace(*caseID) == "" {
		if strings.TrimSpace(overlay.CaseID) != "" {
			*caseID = overlay.CaseID
		} else if strings.TrimSpace(overlay.Target.CaseID) != "" {
			*caseID = overlay.Target.CaseID
		}
	}
	if strings.TrimSpace(*fingerprint) == "" {
		if strings.TrimSpace(overlay.Fingerprint) != "" {
			*fingerprint = overlay.Fingerprint
		} else if strings.TrimSpace(overlay.Target.Fingerprint) != "" {
			*fingerprint = overlay.Target.Fingerprint
		}
	}
	if strings.TrimSpace(*reason) == "" && strings.TrimSpace(overlay.Reason) != "" {
		*reason = overlay.Reason
	}
	if *expiresHours == 0 && int(overlay.ExpiresHours) != 0 {
		*expiresHours = int(overlay.ExpiresHours)
	}
}

func finalizeChatOpsAction(provider models.ChatOpsProvider, tenantID, expectedTenantID, externalUserID, action, caseID, fingerprint, reason string, expiresHours int, replayKey string, ts time.Time, messageID string) (*ChatOpsAction, error) {
	if strings.TrimSpace(tenantID) != expectedTenantID {
		return nil, fmt.Errorf("%s: tenant mismatch", provider)
	}
	if strings.TrimSpace(externalUserID) == "" {
		return nil, fmt.Errorf("%s: external user id is required", provider)
	}
	normalizedAction, err := normalizeChatOpsAction(action)
	if err != nil {
		return nil, err
	}
	caseID = strings.TrimSpace(caseID)
	fingerprint = strings.TrimSpace(fingerprint)
	if caseID == "" && fingerprint == "" {
		return nil, fmt.Errorf("%s: target case_id or fingerprint is required", provider)
	}
	if expiresHours < 0 {
		return nil, fmt.Errorf("%s: expires_hours must be non-negative", provider)
	}
	return &ChatOpsAction{
		Provider:       provider,
		TenantID:       expectedTenantID,
		ExternalUserID: strings.TrimSpace(externalUserID),
		Action:         normalizedAction,
		CaseID:         caseID,
		Fingerprint:    fingerprint,
		Reason:         strings.TrimSpace(reason),
		ExpiresHours:   expiresHours,
		ReplayKey:      replayKey,
		Timestamp:      ts.UTC(),
		MessageID:      messageID,
	}, nil
}

func VerifySlackAction(headers http.Header, rawBody []byte, signingSecret, expectedTenantID string, now time.Time) (*ChatOpsAction, error) {
	expectedTenantID = strings.TrimSpace(expectedTenantID)
	if expectedTenantID == "" {
		return nil, errors.New("slack: expected tenant id is required")
	}
	if signingSecret == "" {
		return nil, errors.New("slack: signing secret is required")
	}
	tsRaw := strings.TrimSpace(headers.Get("X-Slack-Request-Timestamp"))
	if tsRaw == "" {
		return nil, errors.New("slack: missing request timestamp")
	}
	tsSec, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return nil, errors.New("slack: invalid request timestamp")
	}
	ts := time.Unix(tsSec, 0).UTC()
	if !withinChatOpsSkew(now, ts) {
		return nil, errors.New("slack: request timestamp outside allowed skew")
	}
	sigHeader := strings.TrimSpace(headers.Get("X-Slack-Signature"))
	if !strings.HasPrefix(sigHeader, "v0=") {
		return nil, errors.New("slack: invalid signature header")
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(sigHeader, "v0="))
	if err != nil || len(provided) != sha256.Size {
		return nil, errors.New("slack: invalid signature encoding")
	}
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(tsRaw))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return nil, errors.New("slack: signature verification failed")
	}
	replayKey := chatOpsReplayKey("slack", expectedTenantID, []byte(tsRaw), rawBody)
	action, caseID, fingerprint, reason, expiresHours, teamID, userID, err := parseSlackPayload(rawBody)
	if err != nil {
		return nil, err
	}
	return finalizeChatOpsAction(models.ChatOpsProviderSlack, teamID, expectedTenantID, userID, action, caseID, fingerprint, reason, expiresHours, replayKey, ts, "")
}

type slackPayload struct {
	Team struct {
		ID string `json:"id"`
	} `json:"team"`
	TeamID string `json:"team_id"`
	User   struct {
		ID string `json:"id"`
	} `json:"user"`
	UserID       string  `json:"user_id"`
	Action       string  `json:"action"`
	CaseID       string  `json:"case_id"`
	Fingerprint  string  `json:"fingerprint"`
	Reason       string  `json:"reason"`
	ExpiresHours flexInt `json:"expires_hours"`
	Target       struct {
		CaseID      string `json:"case_id"`
		Fingerprint string `json:"fingerprint"`
	} `json:"target"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Name     string `json:"name"`
		Value    string `json:"value"`
	} `json:"actions"`
}

func parseSlackPayload(rawBody []byte) (action, caseID, fingerprint, reason string, expiresHours int, teamID, userID string, err error) {
	trimmed := strings.TrimSpace(string(rawBody))
	if trimmed == "" {
		return "", "", "", "", 0, "", "", errors.New("slack: empty payload")
	}
	if strings.HasPrefix(trimmed, "{") {
		var payload slackPayload
		if decodeErr := json.Unmarshal([]byte(trimmed), &payload); decodeErr != nil {
			return "", "", "", "", 0, "", "", errors.New("slack: invalid JSON payload")
		}
		teamID = payload.Team.ID
		if teamID == "" {
			teamID = payload.TeamID
		}
		userID = payload.User.ID
		if userID == "" {
			userID = payload.UserID
		}
		action = payload.Action
		caseID = payload.CaseID
		if caseID == "" {
			caseID = payload.Target.CaseID
		}
		fingerprint = payload.Fingerprint
		if fingerprint == "" {
			fingerprint = payload.Target.Fingerprint
		}
		reason = payload.Reason
		expiresHours = int(payload.ExpiresHours)
		for _, item := range payload.Actions {
			candidate := item.ActionID
			if candidate == "" {
				candidate = item.Name
			}
			if strings.TrimSpace(action) == "" && strings.TrimSpace(candidate) != "" {
				action = candidate
			}
			value := strings.TrimSpace(item.Value)
			if value == "" {
				continue
			}
			if strings.HasPrefix(value, "{") {
				var overlay chatOpsTargetFields
				if json.Unmarshal([]byte(value), &overlay) == nil {
					applyTargetOverlay(&action, &caseID, &fingerprint, &reason, &expiresHours, overlay)
				}
				continue
			}
			if strings.TrimSpace(action) == "" {
				if _, normErr := normalizeChatOpsAction(value); normErr == nil {
					action = value
				}
			}
		}
		return action, caseID, fingerprint, reason, expiresHours, teamID, userID, nil
	}
	form, parseErr := url.ParseQuery(string(rawBody))
	if parseErr != nil {
		return "", "", "", "", 0, "", "", errors.New("slack: invalid form payload")
	}
	teamID = strings.TrimSpace(form.Get("team_id"))
	userID = strings.TrimSpace(form.Get("user_id"))
	action = form.Get("action")
	caseID = form.Get("case_id")
	fingerprint = form.Get("fingerprint")
	reason = form.Get("reason")
	if rawExpires := strings.TrimSpace(form.Get("expires_hours")); rawExpires != "" {
		if parsed, convErr := strconv.Atoi(rawExpires); convErr == nil {
			expiresHours = parsed
		}
	}
	if rawPayload := form.Get("payload"); rawPayload != "" {
		var payload slackPayload
		if decodeErr := json.Unmarshal([]byte(rawPayload), &payload); decodeErr != nil {
			return "", "", "", "", 0, "", "", errors.New("slack: invalid form payload JSON")
		}
		if payload.Team.ID != "" {
			teamID = payload.Team.ID
		} else if payload.TeamID != "" {
			teamID = payload.TeamID
		}
		if payload.User.ID != "" {
			userID = payload.User.ID
		} else if payload.UserID != "" {
			userID = payload.UserID
		}
		action = payload.Action
		caseID = payload.CaseID
		if caseID == "" {
			caseID = payload.Target.CaseID
		}
		fingerprint = payload.Fingerprint
		if fingerprint == "" {
			fingerprint = payload.Target.Fingerprint
		}
		reason = payload.Reason
		expiresHours = int(payload.ExpiresHours)
		for _, item := range payload.Actions {
			candidate := item.ActionID
			if candidate == "" {
				candidate = item.Name
			}
			if strings.TrimSpace(action) == "" && strings.TrimSpace(candidate) != "" {
				action = candidate
			}
			value := strings.TrimSpace(item.Value)
			if value == "" {
				continue
			}
			if strings.HasPrefix(value, "{") {
				var overlay chatOpsTargetFields
				if json.Unmarshal([]byte(value), &overlay) == nil {
					applyTargetOverlay(&action, &caseID, &fingerprint, &reason, &expiresHours, overlay)
				}
				continue
			}
			if strings.TrimSpace(action) == "" {
				if _, normErr := normalizeChatOpsAction(value); normErr == nil {
					action = value
				}
			}
		}
	}
	return action, caseID, fingerprint, reason, expiresHours, teamID, userID, nil
}

type teamsPayload struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp"`
	ChannelData struct {
		Tenant struct {
			ID string `json:"id"`
		} `json:"tenant"`
	} `json:"channelData"`
	From struct {
		AADObjectID string `json:"aadObjectId"`
		ID          string `json:"id"`
	} `json:"from"`
	Action       string  `json:"action"`
	CaseID       string  `json:"case_id"`
	Fingerprint  string  `json:"fingerprint"`
	Reason       string  `json:"reason"`
	ExpiresHours flexInt `json:"expires_hours"`
	Target       struct {
		CaseID      string `json:"case_id"`
		Fingerprint string `json:"fingerprint"`
	} `json:"target"`
	Value json.RawMessage `json:"value"`
}

func VerifyTeamsAction(headers http.Header, rawBody []byte, signingSecretB64, expectedTenantID string, now time.Time) (*ChatOpsAction, error) {
	expectedTenantID = strings.TrimSpace(expectedTenantID)
	if expectedTenantID == "" {
		return nil, errors.New("teams: expected tenant id is required")
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signingSecretB64))
	if err != nil || len(key) < secret.MinHMACSecretBytes {
		return nil, errors.New("teams: invalid signing secret")
	}
	authHeader := strings.TrimSpace(headers.Get("Authorization"))
	authFields := strings.Fields(authHeader)
	if len(authFields) != 2 || !strings.EqualFold(authFields[0], "HMAC") {
		return nil, errors.New("teams: invalid authorization header")
	}
	provided, err := base64.StdEncoding.DecodeString(authFields[1])
	if err != nil || len(provided) != sha256.Size {
		return nil, errors.New("teams: invalid signature encoding")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(rawBody)
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return nil, errors.New("teams: signature verification failed")
	}
	var payload teamsPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return nil, errors.New("teams: invalid JSON payload")
	}
	messageID := strings.TrimSpace(payload.ID)
	if messageID == "" {
		return nil, errors.New("teams: message id is required")
	}
	timestampRaw := strings.TrimSpace(payload.Timestamp)
	if timestampRaw == "" {
		return nil, errors.New("teams: signed timestamp is required")
	}
	ts, err := time.Parse(time.RFC3339, timestampRaw)
	if err != nil {
		return nil, errors.New("teams: invalid signed timestamp")
	}
	ts = ts.UTC()
	if !withinChatOpsSkew(now, ts) {
		return nil, errors.New("teams: signed timestamp outside allowed skew")
	}
	tenantID := strings.TrimSpace(payload.ChannelData.Tenant.ID)
	if tenantID == "" {
		return nil, errors.New("teams: tenant id is required")
	}
	userID := strings.TrimSpace(payload.From.AADObjectID)
	if userID == "" {
		userID = strings.TrimSpace(payload.From.ID)
	}
	action := payload.Action
	caseID := payload.CaseID
	if caseID == "" {
		caseID = payload.Target.CaseID
	}
	fingerprint := payload.Fingerprint
	if fingerprint == "" {
		fingerprint = payload.Target.Fingerprint
	}
	reason := payload.Reason
	expiresHours := int(payload.ExpiresHours)
	if len(payload.Value) > 0 && string(payload.Value) != "null" {
		var overlay chatOpsTargetFields
		if json.Unmarshal(payload.Value, &overlay) == nil {
			applyTargetOverlay(&action, &caseID, &fingerprint, &reason, &expiresHours, overlay)
		}
	}
	replayKey := chatOpsReplayKey("teams", expectedTenantID, []byte(messageID), []byte(ts.Format(time.RFC3339Nano)))
	return finalizeChatOpsAction(models.ChatOpsProviderTeams, tenantID, expectedTenantID, userID, action, caseID, fingerprint, reason, expiresHours, replayKey, ts, messageID)
}
