package models

import (
	"regexp"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

const (
	LogSourceExternalDecoy = "external_decoy"
	RuleExternalDecoyAlert = "external-decoy-alert"
	DecoyTokenPrefix       = "vfd"
)

type DecoyIntegration struct {
	ID                 string     `json:"id"`
	WorkspaceID        string     `json:"workspace_id"`
	Name               string     `json:"name"`
	HostID             string     `json:"host_id"`
	Enabled            bool       `json:"enabled"`
	TokenHash          string     `json:"-"`
	TokenPrefix        string     `json:"token_prefix"`
	MaxEventsPerMinute int        `json:"max_events_per_minute"`
	LastEventAt        *time.Time `json:"last_event_at,omitempty"`
	CreatedBy          string     `json:"created_by"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

var decoyTokenPattern = regexp.MustCompile(`(?:` + DecoyTokenPrefix + `|` + DelegationTokenPrefix + `)_[A-Za-z0-9_-]{4,}`)

func ScrubDecoySecrets(text string) string {
	text = strings.ReplaceAll(text, "\x00", "")
	return secret.ScrubSecrets(decoyTokenPattern.ReplaceAllString(text, secret.RedactedValue))
}
