package models

import "time"

type CaseExternalLink struct {
	ID          string            `json:"id"`
	WorkspaceID string            `json:"workspace_id"`
	CaseID      string            `json:"case_id"`
	Provider    string            `json:"provider"`
	ExternalID  string            `json:"external_id"`
	ExternalURL string            `json:"external_url"`
	Title       string            `json:"title,omitempty"`
	Status      string            `json:"status,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedBy   string            `json:"created_by,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}
