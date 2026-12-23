package main

import (
	"context"
	"net/http"
	"net/url"
)

func (c *hubClient) CryptoCBOM(ctx context.Context, host string, tags ...string) ([]byte, error) {
	params := url.Values{}
	setQueryParam(params, "host", host)
	addTagParams(params, tags)
	return c.do(ctx, http.MethodGet, "/api/v1/crypto/cbom", params, nil, "application/vnd.cyclonedx+json")
}
