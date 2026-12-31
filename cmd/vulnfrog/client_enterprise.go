package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type SCIMTokenCreateRequest struct {
	Name        string `json:"name"`
	ExpiresDays int    `json:"expires_days,omitempty"`
}

type SCIMTokenCreateResponse struct {
	Token    models.SCIMToken `json:"token"`
	RawToken string           `json:"raw_token"`
}

type RiskAcceptanceCreateRequest struct {
	TargetType        models.RiskAcceptanceTargetType `json:"target_type"`
	TargetValue       string                          `json:"target_value"`
	HostID            string                          `json:"host_id,omitempty"`
	Owner             string                          `json:"owner"`
	JustificationCode string                          `json:"justification_code"`
	Justification     string                          `json:"justification"`
	VEXStatus         string                          `json:"vex_status"`
	ImpactStatement   string                          `json:"impact_statement,omitempty"`
	ExpiresAt         string                          `json:"expires_at"`
}

type OpenVEXImportRequest struct {
	Owner     string          `json:"owner"`
	ExpiresAt string          `json:"expires_at"`
	Document  json.RawMessage `json:"document"`
}

type OpenVEXImportResponse struct {
	Imported        int                     `json:"imported"`
	RiskAcceptances []models.RiskAcceptance `json:"risk_acceptances"`
}

func (c *hubClient) ExportOCSF(ctx context.Context, types, format string) ([]byte, bool, error) {
	params := url.Values{}
	setQueryParam(params, "types", types)
	setQueryParam(params, "format", format)
	accept := "application/json"
	if strings.EqualFold(strings.TrimSpace(format), "ndjson") {
		accept = "application/x-ndjson"
	}
	data, headers, err := c.doCaptureResponseHeaders(ctx, http.MethodGet, "/api/v1/export/ocsf", params, nil, accept)
	if err != nil {
		return nil, false, err
	}
	truncated := headerIsTrue(headers, "X-Vulnfrog-Truncated") || headerIsTrue(headers, "X-Vulnfrog-Partial")
	return data, truncated, nil
}

func headerIsTrue(headers http.Header, name string) bool {
	value := strings.ToLower(strings.TrimSpace(headers.Get(name)))
	return value == "true" || value == "1"
}

func (c *hubClient) ListSCIMTokens(ctx context.Context) ([]models.SCIMToken, error) {
	return getListParams[models.SCIMToken](c, ctx, "/api/v1/scim/tokens", "tokens", nil)
}

func (c *hubClient) CreateSCIMToken(ctx context.Context, req SCIMTokenCreateRequest) (SCIMTokenCreateResponse, error) {
	return postInto[SCIMTokenCreateResponse](c, ctx, "/api/v1/scim/tokens", req)
}

func (c *hubClient) RevokeSCIMToken(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/scim/tokens/"+url.PathEscape(id))
}

func (c *hubClient) ListSCIMGroupMappings(ctx context.Context) ([]models.SCIMGroup, error) {
	return getListParams[models.SCIMGroup](c, ctx, "/api/v1/scim/group-mappings", "groups", nil)
}

func (c *hubClient) SetSCIMGroupMapping(ctx context.Context, groupID, role string) (models.SCIMGroup, error) {
	return doKeyed[models.SCIMGroup](c, ctx, http.MethodPut, "/api/v1/scim/group-mappings/"+url.PathEscape(groupID), "group", map[string]string{"mapped_role": role})
}

func (c *hubClient) ListRiskAcceptances(ctx context.Context) ([]models.RiskAcceptance, error) {
	return getListParams[models.RiskAcceptance](c, ctx, "/api/v1/risk-acceptances", "risk_acceptances", nil)
}

func (c *hubClient) CreateRiskAcceptance(ctx context.Context, req RiskAcceptanceCreateRequest) (models.RiskAcceptance, error) {
	return doKeyed[models.RiskAcceptance](c, ctx, http.MethodPost, "/api/v1/risk-acceptances", "risk_acceptance", req)
}

func (c *hubClient) RevokeRiskAcceptance(ctx context.Context, id, reason string) (models.RiskAcceptance, error) {
	return doKeyed[models.RiskAcceptance](c, ctx, http.MethodPost, "/api/v1/risk-acceptances/"+url.PathEscape(id)+"/revoke", "risk_acceptance", map[string]string{"reason": reason})
}

func (c *hubClient) ExportOpenVEX(ctx context.Context) ([]byte, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/vex/openvex.json", nil, nil, "application/json")
}

func (c *hubClient) ImportOpenVEX(ctx context.Context, req OpenVEXImportRequest) (OpenVEXImportResponse, error) {
	return postInto[OpenVEXImportResponse](c, ctx, "/api/v1/vex/import", req)
}
