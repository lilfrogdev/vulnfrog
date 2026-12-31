package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/api/apitypes"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (c *Client) Health(ctx context.Context) (apitypes.HealthResponse, error) {
	return Do[struct{}, apitypes.HealthResponse](ctx, c, http.MethodGet, "/api/v1/health", nil, nil)
}

func (c *Client) AuthMe(ctx context.Context) (apitypes.AuthMeResponse, error) {
	return Do[struct{}, apitypes.AuthMeResponse](ctx, c, http.MethodGet, "/api/v1/auth/me", nil, nil)
}

func (c *Client) ListHosts(ctx context.Context, tags ...string) ([]models.Host, error) {
	params := url.Values{}
	addTagParams(params, tags)
	out, err := Do[struct{}, apitypes.ListHostsResponse](ctx, c, http.MethodGet, "/api/v1/hosts", params, nil)
	if err != nil {
		return nil, err
	}
	return nonNilSlice(out.Hosts), nil
}

func (c *Client) GetHostDetail(ctx context.Context, hostID string) (apitypes.HostDetailResponse, error) {
	return Do[struct{}, apitypes.HostDetailResponse](ctx, c, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(hostID), nil, nil)
}

func (c *Client) GetHostTags(ctx context.Context, hostID string) (map[string]string, error) {
	return doHostTags[struct{}](c, ctx, http.MethodGet, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", nil)
}

func (c *Client) SetHostTags(ctx context.Context, hostID string, tags map[string]string) (map[string]string, error) {
	req := apitypes.HostTagsReplaceRequest{Tags: tags}
	return doHostTags(c, ctx, http.MethodPut, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", &req)
}

func (c *Client) UpdateHostTags(ctx context.Context, hostID string, set map[string]string, unset []string) (map[string]string, error) {
	req := apitypes.HostTagsUpdateRequest{Set: set, Unset: unset}
	return doHostTags(c, ctx, http.MethodPatch, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags", &req)
}

func (c *Client) DeleteHostTag(ctx context.Context, hostID, key string) (map[string]string, error) {
	return doHostTags[struct{}](c, ctx, http.MethodDelete, "/api/v1/hosts/"+url.PathEscape(hostID)+"/tags/"+url.PathEscape(key), nil)
}

func doHostTags[Req any](c *Client, ctx context.Context, method, path string, reqBody *Req) (map[string]string, error) {
	out, err := Do[Req, apitypes.HostTagsResponse](ctx, c, method, path, nil, reqBody)
	if err != nil {
		return nil, err
	}
	if out.Tags == nil {
		return map[string]string{}, nil
	}
	return out.Tags, nil
}

func (c *Client) ListFindings(ctx context.Context, hostID, severity, category, status, queryText string, limit int, tags ...string) ([]models.Finding, error) {
	params := url.Values{}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "severity", severity)
	setQueryParam(params, "category", category)
	setQueryParam(params, "status", status)
	setQueryParam(params, "q", queryText)
	addTagParams(params, tags)
	setPositiveInt(params, "limit", limit)
	out, err := Do[struct{}, apitypes.ListFindingsResponse](ctx, c, http.MethodGet, "/api/v1/findings", params, nil)
	if err != nil {
		return nil, err
	}
	return nonNilSlice(out.Findings), nil
}

func (c *Client) SuppressFinding(ctx context.Context, req apitypes.FindingSuppressRequest) (apitypes.FindingSuppressResponse, error) {
	return Do[apitypes.FindingSuppressRequest, apitypes.FindingSuppressResponse](ctx, c, http.MethodPost, "/api/v1/findings/suppress", nil, &req)
}

func (c *Client) UnsuppressFinding(ctx context.Context, fingerprint string) error {
	req := apitypes.FindingUnsuppressRequest{Fingerprint: fingerprint}
	return DoNoContent(ctx, c, http.MethodPost, "/api/v1/findings/unsuppress", nil, &req)
}

func (c *Client) InventoryPackages(ctx context.Context, hostID, queryText string, limit int) (apitypes.InventoryPackagesResponse, error) {
	params := url.Values{"type": {"packages"}}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", queryText)
	setPositiveInt(params, "limit", limit)
	out, err := Do[struct{}, apitypes.InventoryPackagesResponse](ctx, c, http.MethodGet, "/api/v1/inventory", params, nil)
	if err != nil {
		return out, err
	}
	out.Items = nonNilSlice(out.Items)
	return out, nil
}

func (c *Client) InventoryContainers(ctx context.Context, hostID, queryText string, publicOnly bool, limit int) (apitypes.InventoryContainersResponse, error) {
	params := url.Values{"type": {"containers"}}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", queryText)
	if publicOnly {
		params.Set("public_only", "true")
	}
	setPositiveInt(params, "limit", limit)
	out, err := Do[struct{}, apitypes.InventoryContainersResponse](ctx, c, http.MethodGet, "/api/v1/inventory", params, nil)
	if err != nil {
		return out, err
	}
	out.Items = nonNilSlice(out.Items)
	return out, nil
}

func (c *Client) InventoryServices(ctx context.Context, hostID, queryText string, publicOnly bool, limit int) (apitypes.InventoryServicesResponse, error) {
	params := url.Values{"type": {"services"}}
	setQueryParam(params, "host_id", hostID)
	setQueryParam(params, "q", queryText)
	if publicOnly {
		params.Set("public_only", "true")
	}
	setPositiveInt(params, "limit", limit)
	out, err := Do[struct{}, apitypes.InventoryServicesResponse](ctx, c, http.MethodGet, "/api/v1/inventory", params, nil)
	if err != nil {
		return out, err
	}
	out.Items = nonNilSlice(out.Items)
	return out, nil
}

func (c *Client) CreateEnrollmentToken(ctx context.Context, label string, ttlMinutes int) (apitypes.CreateEnrollmentTokenResponse, error) {
	req := apitypes.CreateEnrollmentTokenRequest{Label: label, TTLMinutes: ttlMinutes}
	return Do[apitypes.CreateEnrollmentTokenRequest, apitypes.CreateEnrollmentTokenResponse](ctx, c, http.MethodPost, "/api/v1/enrollment-tokens", nil, &req)
}

func (c *Client) ListEnrollmentTokens(ctx context.Context) ([]models.EnrollmentToken, error) {
	out, err := Do[struct{}, apitypes.ListEnrollmentTokensResponse](ctx, c, http.MethodGet, "/api/v1/enrollment-tokens", nil, nil)
	if err != nil {
		return nil, err
	}
	return nonNilSlice(out.Tokens), nil
}

func addTagParams(params url.Values, tags []string) {
	for _, t := range tags {
		if v := strings.TrimSpace(t); v != "" {
			params.Add("tag", v)
		}
	}
}

func setQueryParam(params url.Values, key, value string) {
	if v := strings.TrimSpace(value); v != "" {
		params.Set(key, v)
	}
}

func setPositiveInt(params url.Values, key string, v int) {
	if v > 0 {
		params.Set(key, strconv.Itoa(v))
	}
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
