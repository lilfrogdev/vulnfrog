package mcp

import (
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestUpdatePolicyFapolicyd(t *testing.T) {
	s, _, a := newTestServer(t)
	token := createKey(t, a, "writer", auth.ScopeRead, auth.ScopeWrite)

	for _, policy := range []string{
		models.FapolicydPolicyOff,
		models.FapolicydPolicyAuto,
		models.FapolicydPolicyRequired,
	} {
		result, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
			"fapolicyd_policy": " " + strings.ToUpper(policy) + " ",
		})
		if isErr {
			t.Fatalf("update_policy %q error: %s", policy, text)
		}
		if got := asMap(t, result["policy"])["fapolicyd_policy"]; got != policy {
			t.Errorf("policy fapolicyd_policy = %v, want %q", got, policy)
		}
	}

	_, text, isErr := callTool(t, s, token, "update_policy", map[string]any{
		"fapolicyd_policy": "sometimes",
	})
	if !isErr || !strings.Contains(text, "invalid fapolicyd_policy") {
		t.Fatalf("invalid fapolicyd_policy error = %q, isErr = %v", text, isErr)
	}
}
