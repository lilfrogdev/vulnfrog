package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/extension"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/pluginhost"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
	"gopkg.in/yaml.v3"
)

type pluginTestPolicy struct {
	perm     string
	anyPerms []string
	allPerms []string
	ok       bool
}

type pluginTestCall struct {
	workspaceID string
	name        string
	args        json.RawMessage
}

type pluginTestSecretResult struct {
	Token  string `json:"token"`
	Nested struct {
		Key string `json:"key"`
	} `json:"nested"`
}

type pluginTestProvider struct {
	name             string
	tools            []extension.MCPToolSpec
	policies         map[string]pluginTestPolicy
	resourcePolicies map[string]pluginTestPolicy
	resources        []pluginhost.MCPResourceDecl
	callFn           func(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error)
	mu               sync.Mutex
	calls            []pluginTestCall
}

func (p *pluginTestProvider) Name() string       { return p.name }
func (p *pluginTestProvider) PluginName() string { return p.name }
func (p *pluginTestProvider) Tools() []extension.MCPToolSpec {
	return p.tools
}
func (p *pluginTestProvider) Resources() []pluginhost.MCPResourceDecl {
	return p.resources
}
func (p *pluginTestProvider) ToolPolicy(toolName string) (string, []string, []string, bool) {
	policy, ok := p.policies[toolName]
	if !ok || !policy.ok {
		return "", nil, nil, false
	}
	return policy.perm, policy.anyPerms, policy.allPerms, true
}
func (p *pluginTestProvider) ResourcePolicy(uri string) (string, []string, []string, bool) {
	if policy, ok := p.resourcePolicies[uri]; ok {
		return policy.perm, policy.anyPerms, policy.allPerms, policy.ok
	}
	for _, resource := range p.resources {
		if resource.URI == uri {
			return resource.Perm, nil, nil, true
		}
	}
	return "", nil, nil, false
}
func (p *pluginTestProvider) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return p.CallToolWithWorkspace(ctx, "", name, args)
}
func (p *pluginTestProvider) CallToolWithWorkspace(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error) {
	p.mu.Lock()
	p.calls = append(p.calls, pluginTestCall{workspaceID: workspaceID, name: name, args: append(json.RawMessage(nil), args...)})
	p.mu.Unlock()
	if p.callFn != nil {
		return p.callFn(ctx, workspaceID, name, args)
	}
	return map[string]any{"tool": name, "workspace": workspaceID}, nil
}
func (p *pluginTestProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}
func (p *pluginTestProvider) lastCall(t *testing.T) pluginTestCall {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls) == 0 {
		t.Fatal("plugin provider was not called")
	}
	return p.calls[len(p.calls)-1]
}

func pluginTestObjectSchema(properties map[string]any, required ...string) json.RawMessage {
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	data, err := json.Marshal(schema)
	if err != nil {
		panic(err)
	}
	return data
}

func pluginTestProviderWithTool(name, toolName, perm string) *pluginTestProvider {
	return &pluginTestProvider{
		name:  name,
		tools: []extension.MCPToolSpec{{Name: toolName, Description: "test tool", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		policies: map[string]pluginTestPolicy{
			toolName: {perm: perm, ok: true},
		},
	}
}

func pluginTestRegisterOK(t *testing.T, s *Server, provider PluginMCPProvider) {
	t.Helper()
	if err := s.RegisterPluginProvider(provider); err != nil {
		t.Fatalf("RegisterPluginProvider(%s): %v", provider.PluginName(), err)
	}
}

func TestPluginDefaultRegistryRemains48Tools(t *testing.T) {
	s, _, _ := newTestServer(t)
	defer s.Close()
	if got := len(s.toolList()); got != 48 {
		t.Fatalf("default MCP tool count = %d, want 48", got)
	}
}

func TestPluginDefaultRegistryWireCount(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	token := createKey(t, a, "reader", models.PermHostsRead)
	env := decodeEnvelope(t, rpc(t, s, token, "tools/list", nil))
	if env.Error != nil {
		t.Fatalf("tools/list error: %+v", env.Error)
	}
	var result struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(result.Tools) != 48 {
		t.Fatalf("wire MCP tool count = %d, want 48", len(result.Tools))
	}
}

func TestPluginRegistrationSecurityInvariants(t *testing.T) {
	s, _, _ := newTestServer(t)
	defer s.Close()

	reject := func(name string, provider *pluginTestProvider, want string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if err := s.RegisterPluginProvider(provider); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("RegisterPluginProvider error = %v, want containing %q", err, want)
			}
			if got := len(s.toolList()); got != 48 {
				t.Fatalf("rejected provider changed tool count to %d", got)
			}
		})
	}

	shadow := pluginTestProviderWithTool("list", "list_hosts", models.PermHostsRead)
	reject("builtin shadow with plugin prefix", shadow, "shadows a built-in tool")

	missingPrefix := pluginTestProviderWithTool("aws", "scan_account", models.PermHostsRead)
	reject("missing plugin prefix", missingPrefix, "missing required prefix")

	invalidName := pluginTestProviderWithTool("AWS", "AWS_scan", models.PermHostsRead)
	reject("invalid plugin name", invalidName, "invalid plugin MCP provider name")

	noPolicy := pluginTestProviderWithTool("demo", "demo_tool", "")
	noPolicy.policies = map[string]pluginTestPolicy{}
	reject("missing tool policy", noPolicy, "no RBAC policy")

	emptyPolicy := pluginTestProviderWithTool("demo", "demo_tool", "")
	emptyPolicy.policies["demo_tool"] = pluginTestPolicy{ok: true}
	reject("empty tool policy", emptyPolicy, "must declare an RBAC permission")

	badPerm := pluginTestProviderWithTool("demo", "demo_tool", "bogus:perm")
	reject("invalid tool permission", badPerm, "invalid permission")

	badAny := pluginTestProviderWithTool("demo", "demo_tool", "")
	badAny.policies["demo_tool"] = pluginTestPolicy{anyPerms: []string{models.PermHostsRead, "nope"}, ok: true}
	reject("invalid any permission", badAny, "invalid permission")

	badAll := pluginTestProviderWithTool("demo", "demo_tool", "")
	badAll.policies["demo_tool"] = pluginTestPolicy{allPerms: []string{"nope"}, ok: true}
	reject("invalid all permission", badAll, "invalid permission")

	duplicateTool := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	duplicateTool.tools = append(duplicateTool.tools, extension.MCPToolSpec{Name: "demo_tool", InputSchema: json.RawMessage(`{"type":"object"}`)})
	reject("duplicate tool", duplicateTool, "duplicate plugin tool")

	invalidSchema := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	invalidSchema.tools[0].InputSchema = json.RawMessage(`{"type":"array"}`)
	reject("invalid input schema", invalidSchema, "must describe an object")

	resourceOutside := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceOutside.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://hosts/x", Name: "x", Perm: models.PermHostsRead}}
	reject("resource outside plugin namespace", resourceOutside, "must stay under")

	resourceTraversal := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceTraversal.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/../secret", Name: "x", Perm: models.PermHostsRead}}
	reject("resource traversal", resourceTraversal, "invalid plugin resource URI")

	resourceControl := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceControl.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/x\x01", Name: "x", Perm: models.PermHostsRead}}
	reject("resource control character", resourceControl, "invalid plugin resource URI")

	resourceEmptyPerm := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceEmptyPerm.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/status", Name: "status"}}
	reject("resource empty permission", resourceEmptyPerm, "valid RBAC permission")

	resourceBadPerm := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceBadPerm.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/status", Name: "status", Perm: "bogus"}}
	reject("resource invalid permission", resourceBadPerm, "valid RBAC permission")

	duplicateResource := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	duplicateResource.resources = []pluginhost.MCPResourceDecl{
		{URI: "vulnfrog://plugins/demo/status", Name: "status", Perm: models.PermHostsRead},
		{URI: "vulnfrog://plugins/demo/status", Name: "status", Perm: models.PermHostsRead},
	}
	reject("duplicate resource", duplicateResource, "already exists")

	resourceNoPolicy := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceNoPolicy.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/status", Name: "status", Perm: models.PermHostsRead}}
	resourceNoPolicy.resourcePolicies = map[string]pluginTestPolicy{"vulnfrog://plugins/demo/status": {ok: false}}
	reject("resource missing policy", resourceNoPolicy, "no RBAC policy")

	resourceBadAny := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	resourceBadAny.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/demo/status", Name: "status", Perm: models.PermHostsRead}}
	resourceBadAny.resourcePolicies = map[string]pluginTestPolicy{"vulnfrog://plugins/demo/status": {perm: models.PermHostsRead, anyPerms: []string{"nope"}, ok: true}}
	reject("resource invalid any permission", resourceBadAny, "invalid RBAC permission")

	mixed := pluginTestProviderWithTool("mixed", "mixed_ok", models.PermHostsRead)
	mixed.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/other/status", Name: "status", Perm: models.PermHostsRead}}
	reject("atomic rejected provider", mixed, "must stay under")
	if _, exists := s.tools["mixed_ok"]; exists {
		t.Fatal("rejected provider registered a tool")
	}
	if s.hasPluginResources() {
		t.Fatal("rejected provider registered resources")
	}

	valid := pluginTestProviderWithTool("valid", "valid_tool", models.PermHostsRead)
	valid.resources = []pluginhost.MCPResourceDecl{{URI: "vulnfrog://plugins/valid/status", Name: "status", Description: "status resource", Perm: models.PermHostsRead}}
	pluginTestRegisterOK(t, s, valid)
	if got := len(s.toolList()); got != 49 {
		t.Fatalf("tool count after registration = %d, want 49", got)
	}
	if err := s.RegisterPluginProvider(valid); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate provider registration error = %v", err)
	}
}

func TestPluginRBACWorkspaceAndCaseToken(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()

	provider := &pluginTestProvider{
		name: "demo",
		tools: []extension.MCPToolSpec{
			{Name: "demo_perm", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "demo_any", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "demo_all", InputSchema: json.RawMessage(`{"type":"object"}`)},
		},
		policies: map[string]pluginTestPolicy{
			"demo_perm": {perm: models.PermHostsRead, ok: true},
			"demo_any":  {anyPerms: []string{models.PermFindingsRead, models.PermComplianceRead}, ok: true},
			"demo_all":  {allPerms: []string{models.PermHostsRead, models.PermFindingsRead}, ok: true},
		},
	}
	pluginTestRegisterOK(t, s, provider)

	hostsOnly := createKey(t, a, "hosts", models.PermHostsRead)
	findingsOnly := createKey(t, a, "findings", models.PermFindingsRead)
	complianceOnly := createKey(t, a, "compliance", models.PermComplianceRead)
	hostsFindings := createKey(t, a, "hosts-findings", models.PermHostsRead, models.PermFindingsRead)
	admin := createKey(t, a, "admin", auth.ScopeAdmin)

	if _, _, failed := callTool(t, s, hostsOnly, "demo_perm", map[string]any{}); failed {
		t.Fatal("demo_perm denied with hosts:read")
	}
	_, text, failed := callTool(t, s, findingsOnly, "demo_perm", map[string]any{})
	if !failed || !strings.Contains(text, "missing permission hosts:read") {
		t.Fatalf("demo_perm without hosts:read = %q", text)
	}
	for _, token := range []string{findingsOnly, complianceOnly} {
		if _, _, failed := callTool(t, s, token, "demo_any", map[string]any{}); failed {
			t.Fatalf("demo_any denied for permitted key: %s", token)
		}
	}
	_, text, failed = callTool(t, s, hostsOnly, "demo_any", map[string]any{})
	if !failed || !strings.Contains(text, "missing permission") || !strings.Contains(text, "findings:read") || !strings.Contains(text, "compliance:read") {
		t.Fatalf("demo_any hosts-only = %q", text)
	}
	_, text, failed = callTool(t, s, hostsOnly, "demo_all", map[string]any{})
	if !failed || !strings.Contains(text, "missing permission findings:read") {
		t.Fatalf("demo_all hosts-only = %q", text)
	}
	if _, _, failed := callTool(t, s, hostsFindings, "demo_all", map[string]any{}); failed {
		t.Fatal("demo_all denied with both permissions")
	}

	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "elsewhere", Name: "Elsewhere"}); err != nil {
		t.Fatal(err)
	}
	callsBefore := provider.callCount()
	_, text, failed = callTool(t, s, admin, "demo_perm", map[string]any{"workspace": "elsewhere"})
	if !failed || !strings.Contains(text, "forbidden: unauthorized workspace") {
		t.Fatalf("unauthorized workspace = %q", text)
	}
	_, text, failed = callTool(t, s, findingsOnly, "demo_perm", map[string]any{})
	if !failed || !strings.Contains(text, "missing permission hosts:read") {
		t.Fatalf("permission denial = %q", text)
	}
	if provider.callCount() != callsBefore {
		t.Fatal("denied calls reached plugin provider")
	}

	ws := models.DefaultWorkspaceID
	seedCaseResourceFixture(t, st, ws, "host-plugin", "case-plugin", "finding-plugin", models.CategoryExposure)
	bound := mintCaseTokenForTest(t, st, a, ws, "case-plugin", "whk_plugin", "", models.WebhookDelegatorDeclarative, "", "")
	casePrincipal, err := a.VerifyOAuthToken(ctx, bound)
	if err != nil || !casePrincipal.IsCaseToken() {
		t.Fatalf("case token: %v", err)
	}
	env := decodeEnvelope(t, rpc(t, s, bound, "tools/call", map[string]any{"name": "demo_perm", "arguments": map[string]any{}}))
	if env.Error == nil || env.Error.Code != errCodeForbidden {
		t.Fatalf("case token tools/call response = %+v", env)
	}

	tool := s.tools["demo_perm"]
	for _, principal := range []*auth.Principal{nil, casePrincipal, {ID: "no-workspace"}} {
		if _, err := tool.run(ctx, principal, json.RawMessage("{}")); !errors.Is(err, auth.ErrForbidden) {
			t.Fatalf("direct handler bypass for %+v: %v", principal, err)
		}
	}
	if provider.callCount() != callsBefore {
		t.Fatal("case or unauthenticated handler invoked plugin provider")
	}
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: "unused", Name: "Unused"}); err != nil {
		t.Fatal(err)
	}
}

func TestPluginDelegatedGrantDeniedWithoutConsumption(t *testing.T) {
	ctx := t.Context()
	st, path := testdb.OpenFile(t, mcpTestTemplate, "grants.db", sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	s := NewServer(Options{Store: st, Auth: a})
	defer s.Close()

	const toolName = "demo_status"
	const uri = "vulnfrog://plugins/demo/status"
	provider := pluginTestProviderWithTool("demo", toolName, models.PermHostsRead)
	provider.resources = []pluginhost.MCPResourceDecl{{URI: uri, Name: "status", Perm: models.PermHostsRead}}
	pluginTestRegisterOK(t, s, provider)
	parent := createKey(t, a, "parent", auth.ScopeAdmin)
	grant := delegatedMCPGrant(t, a, parent, []string{"list_hosts", toolName}, []string{models.PermHostsRead}, models.DelegationResourceScope{}, 1)

	list := evResultMap(t, rpc(t, s, grant.Token, "tools/list", nil))
	if tools := asSlice(t, list["tools"]); len(tools) != 1 || asMap(t, tools[0])["name"] != "list_hosts" {
		t.Fatalf("delegated tools = %v", tools)
	}
	laneReject(t, s, grant.Token, toolName, nil, delegatedError("tool not allowed"))
	checkMCPGrant(t, st, grant, 0, 1)
	read := evRequest(t, s, grant.Token, "resources/read", map[string]any{"uri": uri}, evModernHeaders("resources/read", uri))
	evExpectError(t, read, errCodeForbidden, delegatedError("plugin resource not allowed"))
	checkMCPGrant(t, st, grant, 0, 2)
	if provider.callCount() != 0 {
		t.Fatal("delegated call reached plugin")
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, action := range []string{toolName, "resources/read"} {
		receipts, err := st.ListDelegationReceipts(ctx, grant.Grant.WorkspaceID, store.DelegationReceiptFilter{
			GrantID: grant.Grant.ID, EventType: models.DelegationEventDenied, ToolName: action,
		})
		if err != nil || len(receipts) != 1 {
			t.Fatalf("%s denial receipts = %d, err = %v", action, len(receipts), err)
		}
		r := receipts[0]
		entries, err := st.ListGovernanceChainPage(ctx, r.WorkspaceID, r.GovernanceSeq-1, r.GovernanceSeq, 1)
		if err != nil || len(entries) != 1 || entries[0].EventID != r.ID {
			t.Fatalf("%s denial missing from governance chain: %v", action, err)
		}
		_, err = db.ExecContext(ctx, "UPDATE delegation_receipts SET reason = 'changed' WHERE id = ?", r.ID)
		if err == nil || !strings.Contains(err.Error(), "delegation_receipts is immutable") {
			t.Fatalf("%s denial immutability: %v", action, err)
		}
	}
}

func TestPluginShutdownCancelsCalls(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	token := createKey(t, a, "reader", models.PermHostsRead)
	provider := pluginTestProviderWithTool("demo", "demo_wait", models.PermHostsRead)
	provider.callFn = func(ctx context.Context, _, _ string, _ json.RawMessage) (any, error) {
		s.BeginShutdown()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second):
			t.Fatal("plugin call still running after shutdown")
			return nil, nil
		}
	}
	pluginTestRegisterOK(t, s, provider)
	laneReject(t, s, token, "demo_wait", nil, context.Canceled.Error())
	laneReject(t, s, token, "demo_wait", nil, context.Canceled.Error())
	if got := provider.callCount(); got != 1 {
		t.Fatalf("provider calls = %d, want 1", got)
	}
}

func TestPluginToolSchemaValidation(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()
	token := createKey(t, a, "hosts", models.PermHostsRead)
	provider := &pluginTestProvider{
		name: "schema",
		tools: []extension.MCPToolSpec{{
			Name: "schema_check",
			InputSchema: json.RawMessage(`{
				"type":"object",
				"properties":{
					"name":{"type":"string","minLength":3,"maxLength":8},
					"count":{"type":"integer","minimum":1,"maximum":10},
					"ratio":{"type":"number","minimum":0,"maximum":1.5},
					"enabled":{"type":"boolean"},
					"mode":{"type":"string","enum":["a","b"]},
					"tags":{"type":"array","items":{"type":"string"},"maxItems":2},
					"nested":{"type":"object","properties":{"flag":{"type":"boolean"}},"required":["flag"],"additionalProperties":false}
				},
				"required":["name"],
				"additionalProperties":false
			}`),
		}},
		policies: map[string]pluginTestPolicy{"schema_check": {perm: models.PermHostsRead, ok: true}},
		callFn: func(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error) {
			return map[string]any{"received": string(args)}, nil
		},
	}
	pluginTestRegisterOK(t, s, provider)

	validArgs := map[string]any{
		"workspace": models.DefaultWorkspaceID,
		"name":      "abc",
		"count":     2,
		"ratio":     1.5,
		"enabled":   true,
		"mode":      "a",
		"tags":      []any{"x", "y"},
		"nested":    map[string]any{"flag": true},
	}
	result, _, failed := callTool(t, s, token, "schema_check", validArgs)
	if failed {
		t.Fatalf("valid schema args failed: %+v", result)
	}
	call := provider.lastCall(t)
	if call.workspaceID != models.DefaultWorkspaceID {
		t.Fatalf("forwarded workspace = %q", call.workspaceID)
	}
	var forwarded map[string]any
	if err := json.Unmarshal(call.args, &forwarded); err != nil {
		t.Fatalf("forwarded args invalid: %v", err)
	}
	if _, exists := forwarded["workspace"]; exists {
		t.Fatalf("workspace leaked into plugin args: %s", call.args)
	}
	if forwarded["name"] != "abc" || forwarded["count"] != float64(2) || forwarded["enabled"] != true {
		t.Fatalf("forwarded args = %s", call.args)
	}
	if strings.Contains(string(call.args), strings.TrimSpace(token)) {
		t.Fatal("caller API token leaked to plugin")
	}

	callsBefore := provider.callCount()
	invalid := []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"count": 1}, "required"},
		{map[string]any{"name": "abc", "count": "2"}, "integer"},
		{map[string]any{"name": "abc", "count": 1.5}, "integer"},
		{map[string]any{"name": "abc", "ratio": "1"}, "number"},
		{map[string]any{"name": "abc", "enabled": "true"}, "boolean"},
		{map[string]any{"name": "abc", "tags": "x"}, "array"},
		{map[string]any{"name": "abc", "tags": []any{"x", 2}}, "string"},
		{map[string]any{"name": "abc", "nested": map[string]any{"flag": "no"}}, "boolean"},
		{map[string]any{"name": "abc", "extra": 1}, "unknown"},
		{map[string]any{"name": "abc", "mode": "c"}, "enum"},
		{map[string]any{"name": "abc", "count": 0}, ">="},
		{map[string]any{"name": "abc", "count": 11}, "<="},
		{map[string]any{"name": "ab"}, "at least"},
		{map[string]any{"name": "abcdefghi"}, "at most"},
		{map[string]any{"name": "abc", "tags": []any{"a", "b", "c"}}, "at most 2 items"},
		{map[string]any{"name": "abc", "nested": map[string]any{}}, "required"},
		{map[string]any{"name": "abc", "nested": map[string]any{"flag": true, "x": 1}}, "unknown"},
	}
	for _, tc := range invalid {
		_, text, failed := callTool(t, s, token, "schema_check", tc.args)
		if !failed || !strings.Contains(text, tc.want) {
			t.Errorf("args %+v got %q, want error containing %q", tc.args, text, tc.want)
		}
	}
	if provider.callCount() != callsBefore {
		t.Fatal("invalid schema args reached plugin provider")
	}

	_, text, failed := callTool(t, s, token, "schema_check", []any{})
	if !failed || !strings.Contains(text, "must be an object") {
		t.Fatalf("array args = %q", text)
	}
	_, text, failed = callTool(t, s, token, "schema_check", "not-an-object")
	if !failed || !strings.Contains(text, "must be an object") {
		t.Fatalf("string args = %q", text)
	}
	oversized := map[string]any{"name": "abc", "blob": strings.Repeat("a", 70<<10)}
	_, text, failed = callTool(t, s, token, "schema_check", oversized)
	if !failed || !strings.Contains(text, "64 KiB") {
		t.Fatalf("oversized args = %q", text)
	}
	direct := s.tools["schema_check"]
	principal := &auth.Principal{ID: "p", WorkspaceID: models.DefaultWorkspaceID}
	for _, raw := range []json.RawMessage{json.RawMessage(`[]`), json.RawMessage(`"x"`), json.RawMessage(`{bad`), json.RawMessage(`{"name":"abc"} trailing`), json.RawMessage(`{"name":"abc","name":"def"}`)} {
		if _, err := direct.run(ctx, principal, raw); err == nil {
			t.Fatalf("accepted malformed args %s", raw)
		}
	}

	workspaceProvider := &pluginTestProvider{
		name: "wsp",
		tools: []extension.MCPToolSpec{{
			Name:        "wsp_tool",
			InputSchema: pluginTestObjectSchema(map[string]any{"workspace": map[string]any{"type": "string"}, "x": map[string]any{"type": "string"}}, "x"),
		}},
		policies: map[string]pluginTestPolicy{"wsp_tool": {perm: models.PermHostsRead, ok: true}},
	}
	pluginTestRegisterOK(t, s, workspaceProvider)
	wstool := s.tools["wsp_tool"]
	if _, err := wstool.run(ctx, principal, json.RawMessage(`{"workspace":"custom","x":"ok"}`)); err != nil {
		t.Fatalf("declared workspace schema failed: %v", err)
	}
	if workspaceProvider.lastCall(t).workspaceID != models.DefaultWorkspaceID {
		t.Fatalf("workspace not delivered via CallToolWithWorkspace: %+v", workspaceProvider.lastCall(t))
	}
	var workspaceForwarded map[string]any
	if err := json.Unmarshal(workspaceProvider.lastCall(t).args, &workspaceForwarded); err != nil {
		t.Fatal(err)
	}
	if _, exists := workspaceForwarded["workspace"]; exists || workspaceForwarded["x"] != "ok" {
		t.Fatalf("workspace must always be stripped from forwarded args: %+v", workspaceForwarded)
	}
}

func TestPluginToolSchemaComposition(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	token := createKey(t, a, "hosts", models.PermHostsRead)
	planSchema := json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"export_file":{"type":"string","minLength":1,"maxLength":4096},
			"agents":{"type":"array","maxItems":10000,"items":{"type":"object","properties":{"id":{"type":"string"}},"additionalProperties":true}}
		},
		"oneOf":[
			{"required":["export_file"],"not":{"required":["agents"]}},
			{"required":["agents"],"not":{"required":["export_file"]}}
		]
	}`)
	ruleSchema := json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"mode":{"anyOf":[{"type":"string","enum":["a","b"]},{"type":"integer","minimum":1}]},
			"both":{"allOf":[{"type":"string","minLength":2},{"type":"string","maxLength":4}]},
			"not_bad":{"not":{"type":"string","enum":["bad"]}}
		},
		"required":["mode","both"]
	}`)
	provider := &pluginTestProvider{
		name: "wazuh",
		tools: []extension.MCPToolSpec{
			{Name: "wazuh_plan", InputSchema: planSchema},
			{Name: "wazuh_rules", InputSchema: ruleSchema},
		},
		policies: map[string]pluginTestPolicy{
			"wazuh_plan":  {perm: models.PermHostsRead, ok: true},
			"wazuh_rules": {perm: models.PermHostsRead, ok: true},
		},
	}
	pluginTestRegisterOK(t, s, provider)

	callsBefore := provider.callCount()
	for _, args := range []map[string]any{
		{},
		{"export_file": "a.json", "agents": []any{}},
	} {
		if _, _, failed := callTool(t, s, token, "wazuh_plan", args); !failed {
			t.Fatalf("plan args %+v were accepted", args)
		}
	}
	if provider.callCount() != callsBefore {
		t.Fatal("invalid oneOf args reached plugin provider")
	}
	for _, args := range []map[string]any{
		{"export_file": "a.json"},
		{"agents": []any{}},
	} {
		if _, text, failed := callTool(t, s, token, "wazuh_plan", args); failed {
			t.Fatalf("valid plan args %+v failed: %s", args, text)
		}
	}
	for _, args := range []map[string]any{
		{"mode": "a", "both": "abc"},
		{"mode": 2, "both": "abcd"},
	} {
		if _, text, failed := callTool(t, s, token, "wazuh_rules", args); failed {
			t.Fatalf("valid anyOf/allOf args %+v failed: %s", args, text)
		}
	}
	ruleCalls := provider.callCount()
	for _, args := range []map[string]any{
		{"mode": true, "both": "abc"},
		{"mode": "c", "both": "abc"},
		{"mode": "a", "both": "a"},
		{"mode": "a", "both": "abcde"},
		{"mode": "a", "both": "abc", "not_bad": "bad"},
	} {
		if _, _, failed := callTool(t, s, token, "wazuh_rules", args); !failed {
			t.Fatalf("invalid composition args %+v were accepted", args)
		}
	}
	if provider.callCount() != ruleCalls {
		t.Fatal("invalid anyOf/allOf/not args reached plugin provider")
	}
	if _, text, failed := callTool(t, s, token, "wazuh_rules", map[string]any{"mode": "b", "both": "ok", "not_bad": "fine"}); failed {
		t.Fatalf("valid not args failed: %s", text)
	}

	nestedSchema := map[string]any{"type": "object"}
	nestedValue := map[string]any{}
	curSchema := nestedSchema
	curValue := nestedValue
	for i := 0; i < 20; i++ {
		childSchema := map[string]any{"type": "object"}
		curSchema["properties"] = map[string]any{"child": childSchema}
		childValue := map[string]any{}
		curValue["child"] = childValue
		curSchema = childSchema
		curValue = childValue
	}
	if err := validatePluginValue(nestedValue, nestedSchema, ""); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("over-deep schema error = %v", err)
	}
}

func TestPluginToolResponseCapAndSecretScrubbing(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	ctx := t.Context()
	token := createKey(t, a, "hosts", models.PermHostsRead)
	provider := &pluginTestProvider{
		name: "sec",
		tools: []extension.MCPToolSpec{
			{Name: "sec_result", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "sec_struct", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "sec_error", InputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "sec_big", InputSchema: json.RawMessage(`{"type":"object"}`)},
		},
		policies: map[string]pluginTestPolicy{
			"sec_result": {perm: models.PermHostsRead, ok: true},
			"sec_struct": {perm: models.PermHostsRead, ok: true},
			"sec_error":  {perm: models.PermHostsRead, ok: true},
			"sec_big":    {perm: models.PermHostsRead, ok: true},
		},
	}
	provider.callFn = func(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error) {
		switch name {
		case "sec_result":
			return map[string]any{
				"values": []any{"vfk_abc123def456", "AKIAIOSFODNN7EXAMPLE", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"},
				"nested": map[string]any{"token": "value vfk_zzz99999999", "ok": "plain"},
			}, nil
		case "sec_struct":
			result := pluginTestSecretResult{Token: "vfk_struct123456789"}
			result.Nested.Key = "AKIAIOSFODNN7EXAMPLE"
			return result, nil
		case "sec_error":
			return nil, errors.New("provider failed Authorization: Bearer vfk_secret123456789 AKIAIOSFODNN7EXAMPLE")
		default:
			return map[string]any{"blob": strings.Repeat("x", pluginhost.MaxMCPResponseBytes+1024)}, nil
		}
	}
	pluginTestRegisterOK(t, s, provider)

	result, rawText, failed := callTool(t, s, token, "sec_result", map[string]any{})
	if failed {
		t.Fatalf("sec_result failed: %s", rawText)
	}
	for _, leaked := range []string{"vfk_abc123def456", "AKIAIOSFODNN7EXAMPLE", "BEGIN RSA PRIVATE KEY", "vfk_zzz99999999"} {
		if strings.Contains(rawText, leaked) {
			t.Fatalf("secret %q leaked in result: %s", leaked, rawText)
		}
	}
	values := asSlice(t, result["values"])
	if len(values) != 3 || values[0] != "[REDACTED]" || values[1] != "[REDACTED]" || values[2] != "[REDACTED]" {
		t.Fatalf("scrubbed values = %+v", values)
	}
	nested := asMap(t, result["nested"])
	if nested["ok"] != "plain" || strings.Contains(nested["token"].(string), "vfk_zzz99999999") {
		t.Fatalf("scrubbed nested = %+v", nested)
	}

	structResult, structText, failed := callTool(t, s, token, "sec_struct", map[string]any{})
	if failed {
		t.Fatalf("sec_struct failed: %s", structText)
	}
	for _, leaked := range []string{"vfk_struct123456789", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(structText, leaked) {
			t.Fatalf("struct secret %q leaked in result: %s", leaked, structText)
		}
	}
	if structResult["token"] != "[REDACTED]" || asMap(t, structResult["nested"])["key"] != "[REDACTED]" {
		t.Fatalf("struct result not scrubbed: %s", structText)
	}

	_, text, failed := callTool(t, s, token, "sec_error", map[string]any{})
	if !failed || !strings.Contains(text, "provider failed") {
		t.Fatalf("sec_error = %q", text)
	}
	for _, leaked := range []string{"vfk_secret123456789", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("secret %q leaked in error: %q", leaked, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("error message not redacted: %q", text)
	}

	_, text, failed = callTool(t, s, token, "sec_big", map[string]any{})
	if !failed || !strings.Contains(text, "512 KiB") {
		t.Fatalf("sec_big error = %q (failed=%t)", text, failed)
	}
	_ = ctx
}

func pluginTestAuditEvents(t *testing.T, st store.Store) []map[string]any {
	t.Helper()
	items, err := st.ClaimPendingDeliveriesByKinds(t.Context(), []string{models.DeliveryKindAudit}, time.Now().UTC().Add(2*time.Minute), time.Minute, 100)
	if err != nil {
		t.Fatalf("ClaimPendingDeliveriesByKinds: %v", err)
	}
	events := make([]map[string]any, 0, len(items))
	for _, item := range items {
		var payload struct {
			ID     string            `json:"id"`
			Fields map[string]string `json:"fields"`
		}
		if err := json.Unmarshal([]byte(item.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode audit payload: %v", err)
		}
		events = append(events, map[string]any{
			"id":      payload.ID,
			"fields":  payload.Fields,
			"item":    item,
			"payload": payload,
		})
	}
	return events
}

func TestPluginToolAuditChainSuccessAndFailure(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	token := createKey(t, a, "hosts", models.PermHostsRead)
	deniedToken := createKey(t, a, "findings", models.PermFindingsRead)
	provider := &pluginTestProvider{
		name: "audit",
		tools: []extension.MCPToolSpec{{
			Name:        "audit_ok",
			InputSchema: pluginTestObjectSchema(map[string]any{"fail": map[string]any{"type": "boolean"}}),
		}},
		policies: map[string]pluginTestPolicy{"audit_ok": {perm: models.PermHostsRead, ok: true}},
		callFn: func(ctx context.Context, workspaceID, name string, args json.RawMessage) (any, error) {
			if bytes.Contains(args, []byte(`"fail":true`)) {
				return nil, errors.New("plugin failure vfk_secret123456789")
			}
			return map[string]any{"ok": true}, nil
		},
	}
	pluginTestRegisterOK(t, s, provider)

	snap, err := st.GetGovernanceChainSnapshot(t.Context(), ws)
	if err != nil || snap.HeadSeq != 0 {
		t.Fatalf("initial chain snapshot = %+v err=%v", snap, err)
	}
	if _, _, failed := callTool(t, s, token, "audit_ok", map[string]any{}); failed {
		t.Fatal("audit_ok success call failed")
	}
	snap, err = st.GetGovernanceChainSnapshot(t.Context(), ws)
	if err != nil || snap.HeadSeq != 1 {
		t.Fatalf("chain after success = %+v err=%v", snap, err)
	}
	events := pluginTestAuditEvents(t, st)
	if len(events) != 1 {
		t.Fatalf("audit events after success = %d, want 1", len(events))
	}
	fields := events[0]["fields"].(map[string]string)
	if fields["resource_type"] != "plugin_tool" || fields["resource_id"] != "audit/audit_ok" || fields["outcome"] != "success" {
		t.Fatalf("success audit fields = %+v", fields)
	}

	_, text, failed := callTool(t, s, token, "audit_ok", map[string]any{"fail": true})
	if !failed || strings.Contains(text, "vfk_secret123456789") {
		t.Fatalf("audit_ok failure = %q", text)
	}
	snap, err = st.GetGovernanceChainSnapshot(t.Context(), ws)
	if err != nil || snap.HeadSeq != 2 {
		t.Fatalf("chain after provider failure = %+v err=%v", snap, err)
	}
	events = pluginTestAuditEvents(t, st)
	if len(events) != 1 {
		t.Fatalf("audit events after provider failure = %d, want 1", len(events))
	}
	fields = events[0]["fields"].(map[string]string)
	if fields["resource_type"] != "plugin_tool" || fields["resource_id"] != "audit/audit_ok" || fields["outcome"] != "failure" {
		t.Fatalf("failure audit fields = %+v", fields)
	}

	_, text, failed = callTool(t, s, deniedToken, "audit_ok", map[string]any{})
	if !failed || !strings.Contains(text, "missing permission hosts:read") {
		t.Fatalf("denied call = %q", text)
	}
	snap, err = st.GetGovernanceChainSnapshot(t.Context(), ws)
	if err != nil || snap.HeadSeq != 3 {
		t.Fatalf("chain after RBAC denial = %+v err=%v", snap, err)
	}
	events = pluginTestAuditEvents(t, st)
	if len(events) != 1 {
		t.Fatalf("audit events after RBAC denial = %d, want 1", len(events))
	}
	fields = events[0]["fields"].(map[string]string)
	if fields["resource_type"] != "plugin_tool" || fields["resource_id"] != "audit/audit_ok" || fields["outcome"] != "failure" {
		t.Fatalf("RBAC denial audit fields = %+v", fields)
	}

	entries, err := st.ListGovernanceChainPage(t.Context(), ws, 0, snap.HeadSeq, 100)
	if err != nil || int64(len(entries)) != snap.HeadSeq {
		t.Fatalf("chain entries = %d err=%v", len(entries), err)
	}
	prev := store.GovernanceGenesisPrevHash
	for i, entry := range entries {
		if entry.Seq != int64(i+1) {
			t.Fatalf("entry %d seq = %d", i, entry.Seq)
		}
		var payloadHash [32]byte
		copy(payloadHash[:], entry.PayloadHash)
		want := store.ComputeGovernanceEntryHash(entry.WorkspaceID, entry.Seq, prev, entry.EventID, entry.EventTimeMs, payloadHash)
		if !bytes.Equal(want[:], entry.EntryHash) {
			t.Fatalf("entry %d hash chain mismatch", entry.Seq)
		}
		var entryPrev [32]byte
		copy(entryPrev[:], entry.PrevHash)
		if i == 0 && entryPrev != store.GovernanceGenesisPrevHash {
			t.Fatal("first entry prev hash is not genesis")
		}
		prev = want
	}
}

type pluginTestFailingAuditStore struct {
	store.Store
	err error
}

func (s *pluginTestFailingAuditStore) AppendGovernanceAudit(ctx context.Context, params store.GovernanceAuditAppendParams) (*store.GovernanceAuditAppendResult, error) {
	return nil, s.err
}

func TestPluginToolAuditLogStoreFieldsAndFailClosed(t *testing.T) {
	t.Run("records full fields to logstore", func(t *testing.T) {
		raw, err := logstore.NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewParquetStore: %v", err)
		}
		defer raw.Close()
		s, _, a := newTestServerWithLogStore(t, raw)
		defer s.Close()
		token := createKey(t, a, "hosts", models.PermHostsRead)
		provider := pluginTestProviderWithTool("auditlog", "auditlog_ok", models.PermHostsRead)
		pluginTestRegisterOK(t, s, provider)
		if _, text, failed := callTool(t, s, token, "auditlog_ok", map[string]any{}); failed {
			t.Fatalf("auditlog_ok failed: %s", text)
		}
		res, err := raw.Query(t.Context(), models.DefaultWorkspaceID, models.LogQuery{Limit: 10})
		if err != nil {
			t.Fatalf("logstore query: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("logstore events = %d, want 1", len(res.Events))
		}
		fields := res.Events[0].Fields
		if fields["plugin"] != "auditlog" || fields["tool"] != "auditlog_ok" ||
			fields["resource_type"] != "plugin_tool" || fields["resource_id"] != "auditlog/auditlog_ok" ||
			fields["outcome"] != "success" {
			t.Fatalf("logstore audit fields = %+v", fields)
		}
	})

	t.Run("fails closed when store append fails with logstore configured", func(t *testing.T) {
		raw, err := logstore.NewParquetStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewParquetStore: %v", err)
		}
		defer raw.Close()
		s, st, a := newTestServerWithLogStore(t, raw)
		defer s.Close()
		s.store = &pluginTestFailingAuditStore{Store: st, err: errors.New("audit append offline")}
		token := createKey(t, a, "hosts", models.PermHostsRead)
		provider := pluginTestProviderWithTool("auditfail", "auditfail_ok", models.PermHostsRead)
		pluginTestRegisterOK(t, s, provider)
		_, text, failed := callTool(t, s, token, "auditfail_ok", map[string]any{})
		if !failed || !strings.Contains(text, "audit recording failed") {
			t.Fatalf("failed audit append result = %q (failed=%t)", text, failed)
		}
		res, err := raw.Query(t.Context(), models.DefaultWorkspaceID, models.LogQuery{Limit: 10})
		if err != nil {
			t.Fatalf("logstore query: %v", err)
		}
		if len(res.Events) != 0 {
			t.Fatalf("failed audit append bypassed to logstore: %d events", len(res.Events))
		}
		snap, err := st.GetGovernanceChainSnapshot(t.Context(), models.DefaultWorkspaceID)
		if err != nil || snap.HeadSeq != 0 {
			t.Fatalf("governance chain after failed audit = %+v err=%v", snap, err)
		}
	})
}

func pluginTestBuildEnv(goos, goarch string) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if key == "GOOS" || key == "GOARCH" || key == "CGO_ENABLED" || key == "GODEBUG" || key == "GOFIPS140" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
}

func pluginTestManifestForHost(data []byte) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if artifacts, ok := doc["artifacts"].(map[string]any); ok {
		for platform := range artifacts {
			if platform != pluginhost.CurrentPlatform() {
				delete(artifacts, platform)
			}
		}
	}
	return yaml.Marshal(doc)
}

func pluginTestBuildCloudAWS(t *testing.T) (*pluginhost.LoadedPlugin, *pluginhost.InstallResult, *pluginhost.Keyring, string, string) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	sourceDir := filepath.Join(root, "plugins", "cloud-aws")
	manifestData, err := os.ReadFile(filepath.Join(sourceDir, "plugin.yaml"))
	if err != nil {
		t.Fatalf("read cloud-aws manifest: %v", err)
	}
	manifestData, err = pluginTestManifestForHost(manifestData)
	if err != nil {
		t.Fatalf("normalize cloud-aws manifest for pluginhost: %v", err)
	}
	manifest, err := pluginhost.ParseManifest(manifestData)
	if err != nil {
		t.Fatalf("parse cloud-aws manifest: %v", err)
	}
	packDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(packDir, "plugin.yaml"), manifestData, 0o644); err != nil {
		t.Fatal(err)
	}
	for platform, artifact := range manifest.Artifacts {
		goos, goarch, ok := strings.Cut(platform, "/")
		if !ok {
			t.Fatalf("invalid platform %q", platform)
		}
		cmd := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(packDir, artifact.Bin), ".")
		cmd.Dir = sourceDir
		cmd.Env = pluginTestBuildEnv(goos, goarch)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build cloud-aws for %s: %v\n%s", platform, err, output)
		}
	}
	privPEM, pubPEM, _, err := keymaterial.GenerateP256KeyPair("plugin")
	if err != nil {
		t.Fatalf("GenerateP256KeyPair: %v", err)
	}
	privKey, err := keymaterial.ParsePrivateKeyPEM(privPEM, "plugin", 16<<10)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	ring, err := pluginhost.ParseKeyringPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseKeyringPEM: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "cloud-aws.tar.gz")
	if _, err := pluginhost.PackBundle(pluginhost.PackOptions{SourceDir: packDir, OutputPath: bundlePath, SignKey: privKey}); err != nil {
		t.Fatalf("PackBundle: %v", err)
	}
	pluginDir := filepath.Join(t.TempDir(), "plugins")
	install, err := pluginhost.InstallOfflineBundle(pluginhost.InstallOptions{
		BundlePath:             bundlePath,
		PluginDir:              pluginDir,
		Platform:               pluginhost.CurrentPlatform(),
		CurrentVulnfrogVersion: version.Version,
		Keyring:                ring,
		AirgapMode:             true,
	})
	if err != nil {
		t.Fatalf("InstallOfflineBundle: %v", err)
	}
	verified, err := pluginhost.VerifyAllInstalled(pluginDir, pluginhost.VerifyOptions{Keyring: ring, CurrentVulnfrogVersion: version.Version})
	if err != nil {
		t.Fatalf("VerifyAllInstalled: %v", err)
	}
	if len(verified) != 1 || verified[0].Name != "aws" || verified[0].SHA256 != install.Entry.SHA256 {
		t.Fatalf("verified plugins = %+v", verified)
	}
	host, err := pluginhost.NewHostForTest(t, pluginhost.HostOptions{
		Mode:      pluginhost.ModeHub,
		PluginDir: pluginDir,
		Keyring:   ring,
		HubPins: map[string]pluginhost.HubPluginPin{
			"aws": {Name: "aws", Version: manifest.Version, SHA256: install.Entry.SHA256},
		},
		TrustOpts:              &releaseverify.FileTrustOptions{},
		AirgapMode:             true,
		CurrentVulnfrogVersion: version.Version,
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	loaded, err := host.Load(t.Context(), "aws")
	if err != nil {
		t.Fatalf("Host.Load: %v", err)
	}
	if loaded.LockEntry() != install.Entry {
		t.Fatalf("loaded lock entry differs from installed entry: %+v vs %+v", loaded.LockEntry(), install.Entry)
	}
	return loaded, install, ring, pluginDir, bundlePath
}

func TestPluginCloudAWSEndToEnd(t *testing.T) {
	loaded, _, _, _, _ := pluginTestBuildCloudAWS(t)
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	ctx := t.Context()

	provider := loaded.MCPProvider()
	if err := s.RegisterPluginProvider(provider); err != nil {
		t.Fatalf("RegisterPluginProvider(aws): %v", err)
	}
	if got := len(s.toolList()); got != 49 {
		t.Fatalf("tool count with aws plugin = %d, want 49", got)
	}

	fixture := map[string]any{
		"account_id":   "123456789012",
		"region":       "us-east-1",
		"collected_at": "2026-01-15T00:00:00Z",
		"iam": map[string]any{
			"account_summary": map[string]any{
				"account_id":               "123456789012",
				"root_access_keys_present": true,
				"root_mfa_enabled":         false,
			},
			"users":    []any{},
			"policies": []any{},
		},
		"s3": map[string]any{
			"buckets": []any{
				map[string]any{"name": "public-bucket", "public_acl": true, "https_only": false, "access_logging": false},
			},
		},
		"ec2_sg":   map[string]any{"security_groups": []any{}},
		"kms":      map[string]any{"keys": []any{}},
		"imds_eks": map[string]any{"instances": []any{}, "eks_clusters": []any{}},
	}
	fixtureJSON, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}

	readerToken := createKey(t, a, "findings-reader", models.PermFindingsRead)
	_, text, failed := callTool(t, s, readerToken, "aws_scan_account", map[string]any{"snapshot": fixture})
	if !failed || !strings.Contains(text, "missing permission compliance:read") {
		t.Fatalf("aws_scan_account without compliance:read = %q", text)
	}

	complianceToken := createKey(t, a, "compliance-reader", models.PermComplianceRead)
	result, rawText, failed := callTool(t, s, complianceToken, "aws_scan_account", map[string]any{
		"snapshot":  fixture,
		"workspace": ws,
	})
	if failed {
		t.Fatalf("aws_scan_account failed: %s", rawText)
	}
	findings := asSlice(t, result["findings"])
	if len(findings) == 0 {
		t.Fatalf("aws_scan_account returned no findings: %s", rawText)
	}
	for _, item := range findings {
		finding := asMap(t, item)
		if finding["schema_version"] != pluginhost.FindingSchemaVersion || finding["schema"] != pluginhost.FindingSchemaVersion {
			t.Fatalf("finding schema not canonical: %+v", finding)
		}
		if finding["rule_id"] == "" || finding["title"] == "" || finding["fingerprint"] == "" {
			t.Fatalf("finding missing canonical fields: %+v", finding)
		}
	}
	report := asMap(t, result["collector_report"])
	if report["authoritative"] != true || report["status"] != "complete" {
		t.Fatalf("collector report = %+v", report)
	}

	seedCaseResourceFixture(t, st, ws, "host-aws", "case-aws", "finding-aws", models.CategoryExposure)
	bound := mintCaseTokenForTest(t, st, a, ws, "case-aws", "whk_aws", "", models.WebhookDelegatorDeclarative, "", "")
	casePrincipal, err := a.VerifyOAuthToken(ctx, bound)
	if err != nil || !casePrincipal.IsCaseToken() {
		t.Fatalf("case token: %v", err)
	}
	env := decodeEnvelope(t, rpc(t, s, bound, "tools/call", map[string]any{"name": "aws_scan_account", "arguments": map[string]any{"snapshot": fixture}}))
	if env.Error == nil || env.Error.Code != errCodeForbidden || env.Error.Message != caseTokenForbiddenMessage {
		t.Fatalf("case token aws_scan_account response = %+v", env)
	}
	tool := s.tools["aws_scan_account"]
	if _, err := tool.run(ctx, casePrincipal, fixtureJSON); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("direct aws_scan_account case token bypass: %v", err)
	}

	snap, err := st.GetGovernanceChainSnapshot(ctx, ws)
	if err != nil || snap.HeadSeq < 2 {
		t.Fatalf("chain snapshot after aws calls = %+v err=%v", snap, err)
	}
	auditEvents := pluginTestAuditEvents(t, st)
	outcomes := map[string]bool{}
	for _, event := range auditEvents {
		fields := event["fields"].(map[string]string)
		if fields["resource_type"] == "plugin_tool" && fields["resource_id"] == "aws/aws_scan_account" {
			outcomes[fields["outcome"]] = true
		}
	}
	if !outcomes["success"] || !outcomes["failure"] {
		t.Fatalf("aws plugin audit outcomes = %+v events=%d", outcomes, len(auditEvents))
	}

	collectors := loaded.Collectors()
	if len(collectors) != 1 || collectors[0].Name() != "aws-cspm" {
		t.Fatalf("collectors = %+v", collectors)
	}
	collected, err := collectors[0].Collect(ctx, extension.CollectorTarget{
		TargetID: "123456789012",
		Options:  map[string]string{"snapshot_json": string(fixtureJSON)},
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if collected.Report.Status != models.CollectorStatusComplete || !collected.Report.Authoritative {
		t.Fatalf("collector report = %+v", collected.Report)
	}
	var scanPayload struct {
		SchemaVersion string `json:"schema_version"`
		Findings      []struct {
			SchemaVersion string `json:"schema_version"`
			RuleID        string `json:"rule_id"`
			Fingerprint   string `json:"fingerprint"`
		} `json:"findings"`
		CollectorReport struct {
			Status        string `json:"status"`
			Authoritative bool   `json:"authoritative"`
			Observation   *struct {
				State string `json:"state"`
			} `json:"observation"`
		} `json:"collector_report"`
	}
	if err := json.Unmarshal(collected.Payload, &scanPayload); err != nil {
		t.Fatalf("decode collector payload: %v", err)
	}
	if scanPayload.SchemaVersion != pluginhost.FindingSchemaVersion || len(scanPayload.Findings) == 0 {
		t.Fatalf("collector payload schema=%q findings=%d", scanPayload.SchemaVersion, len(scanPayload.Findings))
	}
	for _, finding := range scanPayload.Findings {
		if finding.SchemaVersion != pluginhost.FindingSchemaVersion || finding.RuleID == "" || finding.Fingerprint == "" {
			t.Fatalf("collector finding not canonical: %+v", finding)
		}
	}
	if !scanPayload.CollectorReport.Authoritative || scanPayload.CollectorReport.Status != "complete" {
		t.Fatalf("collector payload report = %+v", scanPayload.CollectorReport)
	}
	if scanPayload.CollectorReport.Observation == nil || scanPayload.CollectorReport.Observation.State != models.ObservationStatePresent {
		t.Fatalf("collector observation not present: %+v", scanPayload.CollectorReport.Observation)
	}
}

func TestPluginHubPinResourcePermissions(t *testing.T) {
	loaded, install, ring, pluginDir, _ := pluginTestBuildCloudAWS(t)
	pin := pluginhost.HubPluginPin{
		Name:     "aws",
		Version:  loaded.LockEntry().Version,
		SHA256:   install.Entry.SHA256,
		Perm:     models.PermComplianceRead,
		AnyPerms: []string{models.PermFindingsRead, models.PermHostsRead},
		AllPerms: []string{models.PermLogsRead},
	}
	host, err := pluginhost.NewHostForTest(t, pluginhost.HostOptions{
		Mode:                   pluginhost.ModeHub,
		PluginDir:              pluginDir,
		Keyring:                ring,
		HubPins:                map[string]pluginhost.HubPluginPin{"aws": pin},
		TrustOpts:              &releaseverify.FileTrustOptions{},
		AirgapMode:             true,
		CurrentVulnfrogVersion: version.Version,
	})
	if err != nil {
		t.Fatalf("NewHostForTest: %v", err)
	}
	pinned, err := host.Load(t.Context(), "aws")
	if err != nil {
		t.Fatalf("Host.Load: %v", err)
	}
	provider := pinned.MCPProvider()
	uri := "vulnfrog://plugins/aws/posture"
	perm, anyPerms, allPerms, ok := provider.ResourcePolicy(uri)
	if !ok || perm != models.PermComplianceRead ||
		!slices.Contains(anyPerms, models.PermFindingsRead) || !slices.Contains(anyPerms, models.PermHostsRead) ||
		!slices.Contains(allPerms, models.PermLogsRead) {
		t.Fatalf("pinned resource policy = perm=%q any=%v all=%v ok=%t", perm, anyPerms, allPerms, ok)
	}
	s, _, a := newTestServer(t)
	defer s.Close()
	if err := s.RegisterPluginProvider(provider); err != nil {
		t.Fatalf("RegisterPluginProvider: %v", err)
	}
	allowed := createKey(t, a, "allowed", models.PermComplianceRead, models.PermFindingsRead, models.PermLogsRead)
	missingPerm := createKey(t, a, "missing-perm", models.PermFindingsRead, models.PermLogsRead)
	missingAny := createKey(t, a, "missing-any", models.PermComplianceRead, models.PermLogsRead)
	missingAll := createKey(t, a, "missing-all", models.PermComplianceRead, models.PermFindingsRead)
	cases := []struct {
		name  string
		token string
		want  string
	}{
		{name: "allowed", token: allowed},
		{name: "missing perm", token: missingPerm, want: "missing permission " + models.PermComplianceRead},
		{name: "missing any", token: missingAny, want: "missing permission " + models.PermFindingsRead + " or " + models.PermHostsRead},
		{name: "missing all", token: missingAll, want: "missing permission " + models.PermLogsRead},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listEnv := decodeEnvelope(t, rpc(t, s, tc.token, "resources/list", nil))
			if listEnv.Error != nil {
				t.Fatalf("resources/list error: %+v", listEnv.Error)
			}
			listed := strings.Contains(string(listEnv.Result), uri)
			readEnv := decodeEnvelope(t, rpc(t, s, tc.token, "resources/read", map[string]any{"uri": uri}))
			if tc.want == "" {
				if !listed || readEnv.Error != nil {
					t.Fatalf("allowed principal list=%t readErr=%+v", listed, readEnv.Error)
				}
				return
			}
			if listed {
				t.Fatalf("unauthorized principal listed resource")
			}
			if readEnv.Error == nil || readEnv.Error.Code != errCodeForbidden || !strings.Contains(readEnv.Error.Message, tc.want) {
				t.Fatalf("resource read error = %+v, want substring %q", readEnv.Error, tc.want)
			}
		})
	}
}

func TestPluginResourcesPaginationAndCursorBinding(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	provider := pluginTestProviderWithTool("page", "page_tool", models.PermFindingsRead)
	provider.resources = []pluginhost.MCPResourceDecl{
		{URI: "vulnfrog://plugins/page/one", Name: "One", Perm: models.PermFindingsRead},
		{URI: "vulnfrog://plugins/page/two", Name: "Two", Perm: models.PermFindingsRead},
		{URI: "vulnfrog://plugins/page/three", Name: "Three", Perm: models.PermFindingsRead},
	}
	pluginTestRegisterOK(t, s, provider)
	seedCasesWithFindings(t, st, ws, "host-plugin-page", []string{"case-page-a", "case-page-b"}, map[string][]models.Finding{
		"case-page-a": {{ID: "finding-page-a", Category: models.CategoryExposure}},
		"case-page-b": {{ID: "finding-page-b", Category: models.CategoryExposure}},
	})
	tokenA := createKey(t, a, "page-a", models.PermFindingsRead)
	tokenB := createKey(t, a, "page-b", models.PermFindingsRead)
	type listPage struct {
		Resources  []struct{ URI string } `json:"resources"`
		NextCursor string                 `json:"nextCursor"`
	}
	fetch := func(token string, params map[string]any) listPage {
		t.Helper()
		env := decodeEnvelope(t, rpc(t, s, token, "resources/list", params))
		if env.Error != nil {
			t.Fatalf("resources/list error: %+v", env.Error)
		}
		var page listPage
		if err := json.Unmarshal(env.Result, &page); err != nil {
			t.Fatalf("decode resources/list: %v", err)
		}
		return page
	}
	expectInvalid := func(token, cursor string) {
		t.Helper()
		env := decodeEnvelope(t, rpc(t, s, token, "resources/list", map[string]any{"limit": 2, "cursor": cursor}))
		if env.Error == nil || env.Error.Code != -32602 || env.Error.Message != "Invalid params: invalid cursor" {
			t.Fatalf("cursor error = %+v, want -32602 invalid cursor", env.Error)
		}
	}
	seen := map[string]bool{}
	cursor := ""
	pluginCursor := ""
	pages := 0
	for {
		params := map[string]any{"limit": 2}
		if cursor != "" {
			params["cursor"] = cursor
		}
		page := fetch(tokenA, params)
		if len(page.Resources) > 2 {
			t.Fatalf("page %d returned %d resources", pages+1, len(page.Resources))
		}
		for _, item := range page.Resources {
			if seen[item.URI] {
				t.Fatalf("duplicate resource %q across pages", item.URI)
			}
			seen[item.URI] = true
		}
		pages++
		if page.NextCursor == "" {
			break
		}
		if strings.HasPrefix(page.NextCursor, pluginResourceCursorPrefix) {
			pluginCursor = page.NextCursor
		}
		cursor = page.NextCursor
		if pages > 20 {
			t.Fatalf("pagination did not terminate, saw %d resources", len(seen))
		}
	}
	if len(seen) != 8 {
		t.Fatalf("paginated resources = %d, want 8: %v", len(seen), seen)
	}
	for _, uri := range []string{
		"vulnfrog://cases/case-page-a",
		"vulnfrog://cases/case-page-a/evidence",
		"vulnfrog://cases/case-page-b",
		"vulnfrog://cases/case-page-b/evidence",
		"vulnfrog://lessons",
		"vulnfrog://plugins/page/one",
		"vulnfrog://plugins/page/two",
		"vulnfrog://plugins/page/three",
	} {
		if !seen[uri] {
			t.Fatalf("missing resource %q across pages", uri)
		}
	}
	if pluginCursor == "" {
		t.Fatal("no vfplg cursor issued")
	}
	tampered := pluginCursor[:len(pluginCursor)-1] + "A"
	if strings.HasSuffix(pluginCursor, "A") {
		tampered = pluginCursor[:len(pluginCursor)-1] + "B"
	}
	expectInvalid(tokenA, tampered)
	expectInvalid(tokenB, pluginCursor)
	expectInvalid(tokenA, pluginResourceCursorPrefix+"tampered.cursor")
}

func TestPluginResourcesListReadAndCaseTokenBlock(t *testing.T) {
	s, st, a := newTestServer(t)
	defer s.Close()
	ws := models.DefaultWorkspaceID
	provider := pluginTestProviderWithTool("demo", "demo_tool", models.PermHostsRead)
	provider.resources = []pluginhost.MCPResourceDecl{{
		URI:         "vulnfrog://plugins/demo/status",
		Name:        "Demo Status",
		Description: "Read only demo status",
		MimeType:    "application/json",
		Perm:        models.PermHostsRead,
	}}
	pluginTestRegisterOK(t, s, provider)

	hostsToken := createKey(t, a, "hosts", models.PermHostsRead)
	findingsToken := createKey(t, a, "findings", models.PermFindingsRead)

	listRec := rpc(t, s, hostsToken, "resources/list", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("resources/list status = %d: %s", listRec.Code, listRec.Body.String())
	}
	listBody := listRec.Body.String()
	if !strings.Contains(listBody, "vulnfrog://plugins/demo/status") {
		t.Fatalf("resources/list missing plugin resource: %s", listBody)
	}
	listRec = rpc(t, s, findingsToken, "resources/list", nil)
	if strings.Contains(listRec.Body.String(), "vulnfrog://plugins/demo/status") {
		t.Fatalf("resources/list leaked plugin resource without permission: %s", listRec.Body.String())
	}

	readRec := rpc(t, s, hostsToken, "resources/read", map[string]any{"uri": "vulnfrog://plugins/demo/status"})
	env := decodeEnvelope(t, readRec)
	if env.Error != nil {
		t.Fatalf("resources/read plugin resource error: %+v", env.Error)
	}
	var readResult struct {
		Contents []struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(env.Result, &readResult); err != nil {
		t.Fatalf("decode plugin resource result: %v", err)
	}
	if len(readResult.Contents) != 1 || readResult.Contents[0].URI != "vulnfrog://plugins/demo/status" || readResult.Contents[0].MimeType != "application/json" {
		t.Fatalf("plugin resource contents = %+v", readResult.Contents)
	}
	if !strings.Contains(readResult.Contents[0].Text, "vulnfrog://plugins/demo/status") {
		t.Fatalf("plugin resource text = %q", readResult.Contents[0].Text)
	}

	readRec = rpc(t, s, findingsToken, "resources/read", map[string]any{"uri": "vulnfrog://plugins/demo/status"})
	env = decodeEnvelope(t, readRec)
	if env.Error == nil || env.Error.Code != errCodeForbidden {
		t.Fatalf("plugin resource read without permission = %+v", env)
	}

	seedCaseResourceFixture(t, st, ws, "host-res", "case-res", "finding-res", models.CategoryExposure)
	bound := mintCaseTokenForTest(t, st, a, ws, "case-res", "whk_res", "", models.WebhookDelegatorDeclarative, "", "")
	caseList := rpc(t, s, bound, "resources/list", nil)
	if strings.Contains(caseList.Body.String(), "vulnfrog://plugins/") {
		t.Fatalf("case token saw plugin resource: %s", caseList.Body.String())
	}
	caseRead := decodeEnvelope(t, rpc(t, s, bound, "resources/read", map[string]any{"uri": "vulnfrog://plugins/demo/status"}))
	if caseRead.Error == nil || caseRead.Error.Code != errCodeForbidden || caseRead.Error.Message != caseTokenForbiddenMessage {
		t.Fatalf("case token plugin resource read = %+v", caseRead)
	}
}

func TestPluginAuditRequiresGovernanceStoreEvenWithLogStore(t *testing.T) {
	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewParquetStore: %v", err)
	}
	defer ls.Close()
	s := NewServer(Options{LogStore: ls})
	defer s.Close()
	provider := &pluginTestProvider{
		name: "demo",
		tools: []extension.MCPToolSpec{{
			Name:        "demo_ping",
			Description: "Ping tool",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false}`),
			ReadOnly:    true,
		}},
		policies: map[string]pluginTestPolicy{"demo_ping": {perm: models.PermHostsRead, ok: true}},
		resources: []pluginhost.MCPResourceDecl{{
			URI: "vulnfrog://plugins/demo/status", Name: "status", MimeType: "application/json", Perm: models.PermHostsRead,
		}},
		resourcePolicies: map[string]pluginTestPolicy{"vulnfrog://plugins/demo/status": {perm: models.PermHostsRead, ok: true}},
		callFn: func(context.Context, string, string, json.RawMessage) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	}
	if err := s.RegisterPluginProvider(provider); err != nil {
		t.Fatalf("RegisterPluginProvider: %v", err)
	}
	p := &auth.Principal{ID: "u1", Kind: auth.PrincipalAPIKey, WorkspaceID: models.DefaultWorkspaceID, Permissions: []string{models.PermHostsRead}}
	tool := s.tools["demo_ping"]
	if _, err := tool.run(t.Context(), p, json.RawMessage(`{}`)); err == nil {
		t.Fatal("plugin tool succeeded without governance store")
	}
	if _, rpcErr := s.readPluginResource(t.Context(), p, json.RawMessage(`{"uri":"vulnfrog://plugins/demo/status"}`), protocolVersion, json.RawMessage("1")); rpcErr == nil {
		t.Fatal("plugin resource read succeeded without governance store")
	}
}

func TestPluginSchemaExactIntegerPrecisionAndDepthInComposition(t *testing.T) {
	s, _, a := newTestServer(t)
	defer s.Close()
	admin := createKey(t, a, "schema-edge", auth.ScopeAdmin)
	called := 0
	deep := map[string]any{"type": "string"}
	for range maxPluginSchemaDepth {
		deep = map[string]any{"allOf": []any{deep}}
	}
	notDeepSchema, err := json.Marshal(map[string]any{
		"type":       "object",
		"properties": map[string]any{"x": map[string]any{"not": deep}},
	})
	if err != nil {
		t.Fatal(err)
	}
	oneOfDeepSchema, err := json.Marshal(map[string]any{
		"type":       "object",
		"properties": map[string]any{"x": map[string]any{"oneOf": []any{map[string]any{"type": "integer"}, deep}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := &pluginTestProvider{
		name: "edge",
		tools: []extension.MCPToolSpec{
			{
				Name:        "edge_big",
				Description: "Exact int64 max check",
				InputSchema: json.RawMessage(`{"type":"object","properties":{"n":{"type":"integer","maximum":9007199254740992}},"additionalProperties":false}`),
				ReadOnly:    true,
			},
			{
				Name:        "edge_not_depth",
				Description: "Not composition depth check",
				InputSchema: notDeepSchema,
				ReadOnly:    true,
			},
			{
				Name:        "edge_oneof_depth",
				Description: "OneOf composition depth check",
				InputSchema: oneOfDeepSchema,
				ReadOnly:    true,
			},
		},
		policies: map[string]pluginTestPolicy{
			"edge_big":         {perm: models.PermHostsRead, ok: true},
			"edge_not_depth":   {perm: models.PermHostsRead, ok: true},
			"edge_oneof_depth": {perm: models.PermHostsRead, ok: true},
		},
		callFn: func(context.Context, string, string, json.RawMessage) (any, error) {
			called++
			return map[string]any{"ok": true}, nil
		},
	}
	if err := s.RegisterPluginProvider(provider); err != nil {
		t.Fatalf("RegisterPluginProvider: %v", err)
	}
	if _, text, failed := callTool(t, s, admin, "edge_big", map[string]any{"n": json.Number("9007199254740993")}); !failed || !strings.Contains(text, "<=") {
		t.Fatalf("9007199254740993 bypassed maximum 9007199254740992: failed=%v text=%q", failed, text)
	}
	if _, text, failed := callTool(t, s, admin, "edge_not_depth", map[string]any{"x": "hello"}); !failed || !strings.Contains(text, "depth") {
		t.Fatalf("deep not schema did not fail on depth: failed=%v text=%q", failed, text)
	}
	if _, text, failed := callTool(t, s, admin, "edge_oneof_depth", map[string]any{"x": 1}); !failed || !strings.Contains(text, "depth") {
		t.Fatalf("deep oneOf schema did not fail on depth: failed=%v text=%q", failed, text)
	}
	if called != 0 {
		t.Fatalf("provider called %d times on rejected schemas, want 0", called)
	}
	if _, text, failed := callTool(t, s, admin, "edge_big", map[string]any{"n": json.Number("9007199254740992")}); failed {
		t.Fatalf("exact boundary 9007199254740992 rejected: %s", text)
	}
	if called != 1 {
		t.Fatalf("provider called %d times, want 1", called)
	}
}
