package api_test

import (
	"net/http"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestPolicyCanaryPathsValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		resp := env.request(method, "/api/v1/policy", map[string]any{
			"canary_paths": []string{"/etc/secret", "/root/../root/trap", "/etc/secret"},
		}, "", &policyResp)
		requireStatus(t, resp, http.StatusOK)
		want := []string{"/etc/secret", "/root/trap"}
		if len(policyResp.Policy.CanaryPaths) != len(want) {
			t.Fatalf("%s persisted canary_paths = %#v, want %#v", method, policyResp.Policy.CanaryPaths, want)
		}
		for i := range want {
			if policyResp.Policy.CanaryPaths[i] != want[i] {
				t.Fatalf("%s persisted canary_paths[%d] = %q, want %q", method, i, policyResp.Policy.CanaryPaths[i], want[i])
			}
		}

		resp = env.request(method, "/api/v1/policy", map[string]any{
			"canary_paths": []string{"relative/path", "C:/Program Files/Git/etc/secret"},
		}, "", nil)
		requireStatus(t, resp, http.StatusBadRequest)

		var getResp struct {
			Policy models.Policy `json:"policy"`
		}
		resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &getResp)
		requireStatus(t, resp, http.StatusOK)
		if len(getResp.Policy.CanaryPaths) != len(want) || getResp.Policy.CanaryPaths[0] != want[0] || getResp.Policy.CanaryPaths[1] != want[1] {
			t.Fatalf("%s invalid update overwrote canary_paths: %#v", method, getResp.Policy.CanaryPaths)
		}

		resp = env.request(method, "/api/v1/policy", map[string]any{
			"canary_paths": []string{},
		}, "", &policyResp)
		requireStatus(t, resp, http.StatusOK)
		if policyResp.Policy.CanaryPaths == nil || len(policyResp.Policy.CanaryPaths) != 0 {
			t.Fatalf("%s clear canary_paths = %#v, want empty slice", method, policyResp.Policy.CanaryPaths)
		}
	}
}

func TestPolicyFapolicydValidation(t *testing.T) {
	t.Parallel()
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
