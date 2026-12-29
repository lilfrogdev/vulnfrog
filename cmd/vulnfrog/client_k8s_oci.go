package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/detection"
)

const k8sOCIClientMinTimeout = 60 * time.Second

func (c *hubClient) k8sOCIHTTPClient() *http.Client {
	if c == nil || c.httpClient == nil {
		return &http.Client{Timeout: k8sOCIClientMinTimeout}
	}
	cloned := *c.httpClient
	if cloned.Timeout < k8sOCIClientMinTimeout {
		cloned.Timeout = k8sOCIClientMinTimeout
	}
	return &cloned
}

func (c *hubClient) postK8sOCI(ctx context.Context, path string, body any, out any) error {
	baseURL, _, _, _ := c.authSnapshot()
	if err := validateServerURL(baseURL); err != nil {
		return err
	}
	client := c.k8sOCIHTTPClient()
	if c.shouldRefresh() {
		if err := c.refreshTokens(ctx); errors.Is(err, errTokenPersist) {
			return err
		}
	}
	data, status, err := c.sendWithClient(ctx, client, http.MethodPost, path, nil, body, "", nil)
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized && c.hasRefreshToken() {
		if rerr := c.refreshTokens(ctx); errors.Is(rerr, errTokenPersist) {
			return rerr
		} else if rerr == nil {
			data, status, err = c.sendWithClient(ctx, client, http.MethodPost, path, nil, body, "", nil)
			if err != nil {
				return err
			}
		}
	}
	if status < 200 || status >= 300 {
		return newAPIError(status, data)
	}
	return decodeAPIResponse(data, out)
}

func (c *hubClient) EvaluateK8s(ctx context.Context, req api.K8sEvaluateRequest) (*api.K8sEvaluateResponse, error) {
	var out api.K8sEvaluateResponse
	if err := c.postK8sOCI(ctx, "/api/v1/k8s/evaluate", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *hubClient) ScanOCI(ctx context.Context, req api.OCIScanRequest) (*api.OCIScanResponse, error) {
	var out api.OCIScanResponse
	if err := c.postK8sOCI(ctx, "/api/v1/oci/scan", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type RulesHealthRequest struct {
	Format     string `json:"format"`
	Content    string `json:"content"`
	Since      string `json:"since"`
	HostID     string `json:"host_id"`
	Source     string `json:"source"`
	MaxEvents  int    `json:"max_events"`
	MaxSamples int    `json:"max_samples"`
}

type RulesHealthResponse struct {
	Report      detection.HealthReport `json:"report"`
	Diagnostics []detection.Diagnostic `json:"diagnostics"`
}

func (c *hubClient) RulesHealth(ctx context.Context, req RulesHealthRequest) (RulesHealthResponse, error) {
	return postInto[RulesHealthResponse](c, ctx, "/api/v1/rules/health", req)
}
