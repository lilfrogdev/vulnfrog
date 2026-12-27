package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type SIEMSinkCreateRequest struct {
	Name        string              `json:"name"`
	Kind        models.SIEMSinkKind `json:"kind"`
	Enabled     bool                `json:"enabled"`
	MinSeverity models.Severity     `json:"min_severity"`
	EventTypes  []string            `json:"event_types"`
	Config      map[string]string   `json:"config"`
}

type SIEMDispatchRequest struct {
	Types  []string `json:"types"`
	SinkID string   `json:"sink_id"`
}

type SIEMDispatchResponse struct {
	Enqueued  int  `json:"enqueued"`
	Events    int  `json:"events"`
	Partial   bool `json:"partial,omitempty"`
	Truncated bool `json:"truncated,omitempty"`
}

type TicketIntegrationCreateRequest struct {
	Name     string                `json:"name"`
	Provider models.TicketProvider `json:"provider"`
	Enabled  bool                  `json:"enabled"`
	Config   map[string]string     `json:"config"`
}

type TicketSyncRequest struct {
	IntegrationID string `json:"integration_id"`
	EntityType    string `json:"entity_type"`
	EntityID      string `json:"entity_id"`
	OwnerTag      string `json:"owner_tag,omitempty"`
}

type TicketSyncResponse struct {
	Ticket  models.TicketLink `json:"ticket"`
	Created bool              `json:"created"`
}

type TicketSyncProofResponse struct {
	Closed int    `json:"closed"`
	CaseID string `json:"case_id"`
}

type SAMLProviderCreateRequest struct {
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	SPEntityID    string `json:"sp_entity_id"`
	IDPEntityID   string `json:"idp_entity_id"`
	IDPSSOURL     string `json:"idp_sso_url"`
	IDPSSOBinding string `json:"idp_sso_binding"`
	IDPCertsPEM   string `json:"idp_certs_pem"`
	DefaultRole   string `json:"default_role"`
	AutoProvision bool   `json:"auto_provision"`
}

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

func (c *hubClient) ListSIEMSinks(ctx context.Context) ([]models.SIEMExportSink, error) {
	return getListParams[models.SIEMExportSink](c, ctx, "/api/v1/export/siem/sinks", "sinks", nil)
}

func (c *hubClient) CreateSIEMSink(ctx context.Context, req SIEMSinkCreateRequest) (models.SIEMExportSink, error) {
	if req.EventTypes == nil {
		req.EventTypes = []string{}
	}
	if req.Config == nil {
		req.Config = map[string]string{}
	}
	return doKeyed[models.SIEMExportSink](c, ctx, http.MethodPost, "/api/v1/export/siem/sinks", "sink", req)
}

func (c *hubClient) DeleteSIEMSink(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/export/siem/sinks/"+url.PathEscape(id))
}

func (c *hubClient) DispatchSIEM(ctx context.Context, req SIEMDispatchRequest) (SIEMDispatchResponse, error) {
	if req.Types == nil {
		req.Types = []string{}
	}
	return postInto[SIEMDispatchResponse](c, ctx, "/api/v1/export/siem/dispatch", req)
}

func (c *hubClient) ListTicketIntegrations(ctx context.Context) ([]models.TicketIntegration, error) {
	return getListParams[models.TicketIntegration](c, ctx, "/api/v1/tickets/integrations", "integrations", nil)
}

func (c *hubClient) CreateTicketIntegration(ctx context.Context, req TicketIntegrationCreateRequest) (models.TicketIntegration, error) {
	if req.Config == nil {
		req.Config = map[string]string{}
	}
	return doKeyed[models.TicketIntegration](c, ctx, http.MethodPost, "/api/v1/tickets/integrations", "integration", req)
}

func (c *hubClient) DeleteTicketIntegration(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/tickets/integrations/"+url.PathEscape(id))
}

func (c *hubClient) ListTickets(ctx context.Context, integrationID string) ([]models.TicketLink, error) {
	params := url.Values{}
	setQueryParam(params, "integration_id", integrationID)
	return getListParams[models.TicketLink](c, ctx, "/api/v1/tickets", "tickets", params)
}

func (c *hubClient) SyncTicket(ctx context.Context, req TicketSyncRequest) (TicketSyncResponse, error) {
	return postInto[TicketSyncResponse](c, ctx, "/api/v1/tickets/sync", req)
}

func (c *hubClient) PullTicket(ctx context.Context, linkID string) (models.TicketLink, error) {
	return doKeyed[models.TicketLink](c, ctx, http.MethodPost, "/api/v1/tickets/"+url.PathEscape(linkID)+"/pull", "ticket", struct{}{})
}

func (c *hubClient) SyncCaseProofTickets(ctx context.Context, caseID string) (TicketSyncProofResponse, error) {
	return postInto[TicketSyncProofResponse](c, ctx, "/api/v1/cases/"+url.PathEscape(caseID)+"/tickets/sync-proof", struct{}{})
}

func (c *hubClient) ListSAMLProviders(ctx context.Context) ([]models.SAMLProvider, error) {
	return getListParams[models.SAMLProvider](c, ctx, "/api/v1/saml/providers", "providers", nil)
}

func (c *hubClient) CreateSAMLProvider(ctx context.Context, req SAMLProviderCreateRequest) (models.SAMLProvider, error) {
	return doKeyed[models.SAMLProvider](c, ctx, http.MethodPost, "/api/v1/saml/providers", "provider", req)
}

func (c *hubClient) DeleteSAMLProvider(ctx context.Context, id string) error {
	return delPath(c, ctx, "/api/v1/saml/providers/"+url.PathEscape(id))
}

func (c *hubClient) SAMLMetadata(ctx context.Context, providerID string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, "/auth/saml/"+url.PathEscape(providerID)+"/metadata", nil, nil, "application/xml")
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
