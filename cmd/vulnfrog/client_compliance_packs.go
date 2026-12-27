package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

func (c *hubClient) ComplianceFrameworks(ctx context.Context) ([]compliance.FrameworkInfo, error) {
	data, err := c.do(ctx, http.MethodGet, "/api/v1/compliance/frameworks", nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out struct {
		Frameworks []compliance.FrameworkInfo `json:"frameworks"`
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return nil, err
	}
	return nonNilSlice(out.Frameworks), nil
}

func (c *hubClient) ComplianceEvaluateFramework(ctx context.Context, frameworkID string, tags ...string) (compliance.FrameworkEvaluation, error) {
	params := url.Values{}
	addTagParams(params, tags)
	var out compliance.FrameworkEvaluation
	data, err := c.do(ctx, http.MethodGet, "/api/v1/compliance/frameworks/"+url.PathEscape(frameworkID), params, nil, "")
	if err != nil {
		return out, err
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *hubClient) ComplianceEvidencePack(ctx context.Context, frameworks []string, includeVerified bool, tags ...string) ([]byte, bool, string, error) {
	if frameworks == nil {
		frameworks = []string{}
	}
	if tags == nil {
		tags = []string{}
	}
	body := struct {
		Frameworks      []string `json:"frameworks"`
		Tags            []string `json:"tags"`
		IncludeVerified bool     `json:"include_verified"`
	}{
		Frameworks:      frameworks,
		Tags:            tags,
		IncludeVerified: includeVerified,
	}
	data, headers, err := c.doCaptureResponseHeaders(ctx, http.MethodPost, "/api/v1/compliance/evidence-pack", nil, body, "application/gzip")
	if err != nil {
		return nil, false, "", err
	}
	hubSigned := strings.EqualFold(strings.TrimSpace(headers.Get("X-Vulnfrog-Signed")), "true")
	hubKeyID := strings.TrimSpace(headers.Get("X-Vulnfrog-Signing-Key-ID"))
	if !hubSigned {
		hubKeyID = ""
	}
	return data, hubSigned, hubKeyID, nil
}

func (c *hubClient) doCaptureResponseHeaders(ctx context.Context, method, path string, params url.Values, body any, accept string) ([]byte, http.Header, error) {
	baseURL, _, _, _ := c.authSnapshot()
	if err := validateServerURL(baseURL); err != nil {
		return nil, nil, err
	}
	authenticated := strings.HasPrefix(path, "/api/v1/")
	proactiveRefreshed := false
	if authenticated && c.shouldRefresh() {
		err := c.refreshTokens(ctx)
		if errors.Is(err, errTokenPersist) {
			return nil, nil, err
		}
		proactiveRefreshed = err == nil
	}
	data, headers, status, err := c.sendCaptureResponseHeaders(ctx, method, path, params, body, accept)
	if err != nil {
		return nil, nil, err
	}
	if status == http.StatusUnauthorized && authenticated && !proactiveRefreshed && c.hasRefreshToken() {
		if rerr := c.refreshTokens(ctx); errors.Is(rerr, errTokenPersist) {
			return nil, nil, rerr
		} else if rerr == nil {
			data, headers, status, err = c.sendCaptureResponseHeaders(ctx, method, path, params, body, accept)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	if status < 200 || status >= 300 {
		return nil, nil, newAPIError(status, data)
	}
	return data, headers, nil
}

func (c *hubClient) sendCaptureResponseHeaders(ctx context.Context, method, path string, params url.Values, body any, accept string) ([]byte, http.Header, int, error) {
	baseURL, workspace, bearer, apiKey := c.authSnapshot()
	endpoint := baseURL + path
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("encode request: %w", err)
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if accept == "" {
		accept = "application/json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "vulnfrog-cli/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path != "/oauth/token" {
		if workspace != "" {
			req.Header.Set("X-Workspace-ID", workspace)
		}
		switch {
		case bearer != "":
			req.Header.Set("Authorization", "Bearer "+bearer)
		case apiKey != "":
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, nil, resp.StatusCode, fmt.Errorf("response exceeds %d byte limit", maxResponseBytes)
	}
	return data, resp.Header.Clone(), resp.StatusCode, nil
}

func (c *hubClient) CryptoGraph(ctx context.Context, tags ...string) (compliance.CryptoAssetGraph, error) {
	params := url.Values{}
	addTagParams(params, tags)
	var out compliance.CryptoAssetGraph
	data, err := c.do(ctx, http.MethodGet, "/api/v1/crypto/graph", params, nil, "")
	if err != nil {
		return out, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("decode response: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return out, fmt.Errorf("decode response: unexpected trailing JSON value")
		}
		return out, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *hubClient) CryptoPlan(ctx context.Context, policy string, tags ...string) (compliance.CryptoMigrationPlan, error) {
	params := url.Values{}
	setQueryParam(params, "policy", policy)
	addTagParams(params, tags)
	var out compliance.CryptoMigrationPlan
	data, err := c.do(ctx, http.MethodGet, "/api/v1/crypto/plan", params, nil, "")
	if err != nil {
		return out, err
	}
	if err := decodeAPIResponse(data, &out); err != nil {
		return out, err
	}
	return out, nil
}
