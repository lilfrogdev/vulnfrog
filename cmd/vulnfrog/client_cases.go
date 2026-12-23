package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
)

type CaseListResponse struct {
	Cases      []models.Case `json:"cases"`
	NextCursor string        `json:"next_cursor"`
}

type CaseDetailResponse struct {
	Case        models.Case         `json:"case"`
	Findings    []models.Finding    `json:"findings"`
	Changes     []models.CaseChange `json:"changes"`
	Proofs      []models.CaseProof  `json:"proofs,omitempty"`
	ProofIDs    []string            `json:"proof_ids,omitempty"`
	AttackPaths []models.AttackPath `json:"attack_paths"`
}

type LinkCaseChangeRequest struct {
	Phase               string `json:"phase"`
	Kind                string `json:"kind"`
	RepositoryRef       string `json:"repository_ref"`
	ChangeRef           string `json:"change_ref"`
	CommitDigest        string `json:"commit_digest"`
	ArtifactDigest      string `json:"artifact_digest,omitempty"`
	ExpectedCaseVersion int64  `json:"expected_case_version"`
	IdempotencyKey      string `json:"idempotency_key,omitempty"`
}

type LinkCaseChangeResponse struct {
	ChangeID    string                 `json:"change_id"`
	CaseID      string                 `json:"case_id"`
	CaseVersion int64                  `json:"case_version"`
	Phase       models.CaseChangePhase `json:"phase"`
	Idempotent  bool                   `json:"idempotent"`
}

type CaseProofsResponse struct {
	Proofs    []models.CaseProof      `json:"proofs"`
	Envelopes []proof.OfflineEnvelope `json:"envelopes"`
}

type CreateMaintenanceWindowRequest struct {
	Scope    string            `json:"scope"`
	HostID   string            `json:"host_id,omitempty"`
	Selector map[string]string `json:"selector,omitempty"`
	StartsAt *time.Time        `json:"starts_at,omitempty"`
	EndsAt   *time.Time        `json:"ends_at,omitempty"`
	Reason   string            `json:"reason"`
}

func (c *hubClient) ListCases(ctx context.Context, hostID, state, kind, severity, cursor string, limit int) (*CaseListResponse, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "state", state)
	setQueryParam(params, "kind", kind)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "cursor", cursor)
	if limit > 0 {
		params.Set("limit", strconv.Itoa(limit))
	}
	var out CaseListResponse
	if err := c.getJSON(ctx, "/api/v1/cases", params, &out, ""); err != nil {
		return nil, err
	}
	out.Cases = nonNilSlice(out.Cases)
	return &out, nil
}

func (c *hubClient) GetCase(ctx context.Context, caseID string) (*CaseDetailResponse, error) {
	var out CaseDetailResponse
	if err := c.getJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID), nil, &out, ""); err != nil {
		return nil, err
	}
	out.Findings = nonNilSlice(out.Findings)
	out.Changes = nonNilSlice(out.Changes)
	out.AttackPaths = nonNilSlice(out.AttackPaths)
	return &out, nil
}

func (c *hubClient) AcknowledgeCase(ctx context.Context, caseID string, expectedVersion int64) (*models.Case, error) {
	body := struct {
		ExpectedCaseVersion int64 `json:"expected_case_version"`
	}{ExpectedCaseVersion: expectedVersion}
	var out struct {
		Case models.Case `json:"case"`
	}
	if err := c.postJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/acknowledge", body, &out); err != nil {
		return nil, err
	}
	return &out.Case, nil
}

func (c *hubClient) ResolveCase(ctx context.Context, caseID, resolutionKind, reason string, expectedVersion int64) (*models.Case, error) {
	body := struct {
		ResolutionKind      string `json:"resolution_kind"`
		Reason              string `json:"reason"`
		ExpectedCaseVersion int64  `json:"expected_case_version"`
	}{ResolutionKind: resolutionKind, Reason: reason, ExpectedCaseVersion: expectedVersion}
	var out struct {
		Case models.Case `json:"case"`
	}
	if err := c.postJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/resolve", body, &out); err != nil {
		return nil, err
	}
	return &out.Case, nil
}

func (c *hubClient) AcceptCaseRisk(ctx context.Context, caseID, reason string, acceptedUntil time.Time, expectedVersion int64) (*models.Case, error) {
	body := struct {
		Reason              string    `json:"reason"`
		AcceptedUntil       time.Time `json:"accepted_until"`
		ExpectedCaseVersion int64     `json:"expected_case_version"`
	}{Reason: reason, AcceptedUntil: acceptedUntil.UTC(), ExpectedCaseVersion: expectedVersion}
	var out struct {
		Case models.Case `json:"case"`
	}
	if err := c.postJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/accept-risk", body, &out); err != nil {
		return nil, err
	}
	return &out.Case, nil
}

func (c *hubClient) LinkCaseChange(ctx context.Context, caseID, idempotencyKey string, req LinkCaseChangeRequest) (*LinkCaseChangeResponse, error) {
	if req.IdempotencyKey == "" {
		req.IdempotencyKey = idempotencyKey
	}
	headers := map[string]string{}
	if idempotencyKey != "" {
		headers["Idempotency-Key"] = idempotencyKey
	}
	data, err := c.doWithHeaders(ctx, http.MethodPost, "/api/v1/cases/"+url.PathEscape(caseID)+"/changes", nil, req, "", headers)
	if err != nil {
		return nil, err
	}
	var out LinkCaseChangeResponse
	if err := decodeAPIResponse(data, &out); err != nil {
		return nil, err
	}
	if out.CaseVersion < 1 {
		if detail, derr := c.GetCase(ctx, caseID); derr == nil && detail.Case.Version > 0 {
			out.CaseVersion = detail.Case.Version
		}
	}
	return &out, nil
}

func (c *hubClient) ListCaseProofs(ctx context.Context, caseID string) (*CaseProofsResponse, error) {
	var out CaseProofsResponse
	if err := c.getJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/proofs", nil, &out, ""); err != nil {
		return nil, err
	}
	out.Proofs = nonNilSlice(out.Proofs)
	out.Envelopes = nonNilSlice(out.Envelopes)
	return &out, nil
}

func (c *hubClient) ListMaintenanceWindows(ctx context.Context, includeCancelled bool) ([]models.MaintenanceWindow, error) {
	params := url.Values{}
	if includeCancelled {
		params.Set("include_cancelled", "true")
	}
	var out struct {
		Windows []models.MaintenanceWindow `json:"maintenance_windows"`
	}
	if err := c.getJSON(ctx, "/api/v1/maintenance-windows", params, &out, ""); err != nil {
		return nil, err
	}
	return nonNilSlice(out.Windows), nil
}

func (c *hubClient) CreateMaintenanceWindow(ctx context.Context, req CreateMaintenanceWindowRequest) (*models.MaintenanceWindow, error) {
	var out struct {
		Window models.MaintenanceWindow `json:"maintenance_window"`
	}
	if err := c.postJSON(ctx, "/api/v1/maintenance-windows", req, &out); err != nil {
		return nil, err
	}
	return &out.Window, nil
}

func (c *hubClient) CancelMaintenanceWindow(ctx context.Context, windowID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/maintenance-windows/"+url.PathEscape(windowID), nil, nil, "")
	return err
}
