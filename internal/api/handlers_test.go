package api_test

import (
	"net/http"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestPolicyFapolicydValidation(t *testing.T) {
	env := newTestEnv(t)
	env.setupAdmin()

	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"fapolicyd_policy": "sometimes",
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	for _, policy := range []string{
		models.FapolicydPolicyOff,
		models.FapolicydPolicyAuto,
		models.FapolicydPolicyRequired,
	} {
		resp = env.request(http.MethodPut, "/api/v1/policy", map[string]any{
			"fapolicyd_policy": policy,
		}, "", &policyResp)
		requireStatus(t, resp, http.StatusOK)
		if policyResp.Policy.FapolicydPolicy != policy {
			t.Fatalf("fapolicyd_policy = %q, want %q", policyResp.Policy.FapolicydPolicy, policy)
		}
	}
}
