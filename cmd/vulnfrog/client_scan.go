package main

import (
	"context"

	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
)

func (c *hubClient) EvaluateScan(ctx context.Context, req externalscan.EvaluateRequestInput) (*externalscan.EvaluateResponse, error) {
	var resp externalscan.EvaluateResponse
	if err := c.postJSON(ctx, "/api/v1/scans/evaluate", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
