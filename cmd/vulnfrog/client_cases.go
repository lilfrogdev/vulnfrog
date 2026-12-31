package main

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api/apitypes"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/proof"
)

type CaseListResponse = apitypes.CaseListResponse
type CaseDetailResponse = apitypes.CaseDetailResponse
type CaseMutationResponse = apitypes.CaseMutationResponse
type LinkCaseChangeRequest = apitypes.LinkCaseChangeRequest
type LinkCaseChangeResponse = apitypes.LinkCaseChangeResponse
type CreateMaintenanceWindowRequest = apitypes.CreateMaintenanceWindowRequest
type ListMaintenanceWindowsResponse = apitypes.ListMaintenanceWindowsResponse
type CreateMaintenanceWindowResponse = apitypes.CreateMaintenanceWindowResponse

type CaseProofsResponse struct {
	Proofs    []models.CaseProof      `json:"proofs"`
	Envelopes []proof.OfflineEnvelope `json:"envelopes"`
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

func (c *hubClient) postCaseMutation(ctx context.Context, caseID, action string, body any) (*models.Case, error) {
	var out struct {
		Case models.Case `json:"case"`
	}
	if err := c.postJSON(ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/"+action, body, &out); err != nil {
		return nil, err
	}
	return &out.Case, nil
}

func (c *hubClient) AcknowledgeCase(ctx context.Context, caseID string, expectedVersion int64) (*models.Case, error) {
	body := struct {
		ExpectedCaseVersion int64 `json:"expected_case_version"`
	}{ExpectedCaseVersion: expectedVersion}
	return c.postCaseMutation(ctx, caseID, "acknowledge", body)
}

func (c *hubClient) ResolveCase(ctx context.Context, caseID, resolutionKind, reason string, expectedVersion int64) (*models.Case, error) {
	body := struct {
		ResolutionKind      string `json:"resolution_kind"`
		Reason              string `json:"reason"`
		ExpectedCaseVersion int64  `json:"expected_case_version"`
	}{ResolutionKind: resolutionKind, Reason: reason, ExpectedCaseVersion: expectedVersion}
	return c.postCaseMutation(ctx, caseID, "resolve", body)
}

func (c *hubClient) AcceptCaseRisk(ctx context.Context, caseID, reason string, acceptedUntil time.Time, expectedVersion int64) (*models.Case, error) {
	body := struct {
		Reason              string    `json:"reason"`
		AcceptedUntil       time.Time `json:"accepted_until"`
		ExpectedCaseVersion int64     `json:"expected_case_version"`
	}{Reason: reason, AcceptedUntil: acceptedUntil.UTC(), ExpectedCaseVersion: expectedVersion}
	return c.postCaseMutation(ctx, caseID, "accept-risk", body)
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

type CaseLinkCreateRequest struct {
	Provider    string `json:"provider"`
	ExternalID  string `json:"external_id"`
	ExternalURL string `json:"external_url"`
	Title       string `json:"title,omitempty"`
	Status      string `json:"status,omitempty"`
}

func (c *hubClient) ListCaseLinks(ctx context.Context, caseID string) ([]models.CaseExternalLink, error) {
	return getListParams[models.CaseExternalLink](c, ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/links", "links", nil)
}

func (c *hubClient) CreateCaseLink(ctx context.Context, caseID string, req CaseLinkCreateRequest) (models.CaseExternalLink, error) {
	return doKeyed[models.CaseExternalLink](c, ctx, http.MethodPost, "/api/v1/cases/"+url.PathEscape(caseID)+"/links", "link", req)
}

func (c *hubClient) DeleteCaseLink(ctx context.Context, caseID, linkID string) error {
	return delPath(c, ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/links/"+url.PathEscape(linkID))
}
