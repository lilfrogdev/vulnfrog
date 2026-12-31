package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type grantsListFlag []string

func (f *grantsListFlag) String() string { return strings.Join(*f, ",") }

func (f *grantsListFlag) Set(v string) error {
	*f = append(*f, splitCSVList(v)...)
	return nil
}

type DelegatedGrantCreateRequest struct {
	ChildSubject  string                         `json:"child_subject"`
	AllowedTools  []string                       `json:"allowed_tools"`
	AllowedPerms  []string                       `json:"allowed_perms"`
	ResourceScope models.DelegationResourceScope `json:"resource_scope"`
	TTL           string                         `json:"ttl,omitempty"`
	ExpiresAt     string                         `json:"expires_at,omitempty"`
	SingleUse     *bool                          `json:"single_use,omitempty"`
	MaxUses       int                            `json:"max_uses,omitempty"`
}

type DelegatedGrantCreateResponse struct {
	Grant   models.DelegatedGrant    `json:"grant"`
	Token   string                   `json:"token"`
	Receipt models.DelegationReceipt `json:"receipt"`
}

type DelegatedGrantRevokeResponse struct {
	OK              bool                       `json:"ok"`
	RevokedCount    int                        `json:"revoked_count"`
	RevokedGrantIDs []string                   `json:"revoked_grant_ids"`
	Receipts        []models.DelegationReceipt `json:"receipts"`
}

func (c *hubClient) CreateDelegatedGrant(ctx context.Context, req DelegatedGrantCreateRequest) (DelegatedGrantCreateResponse, error) {
	return postInto[DelegatedGrantCreateResponse](c, ctx, "/api/v1/delegation/grants", req)
}

func (c *hubClient) ListDelegatedGrants(ctx context.Context, params url.Values) ([]models.DelegatedGrant, error) {
	return getListParams[models.DelegatedGrant](c, ctx, "/api/v1/delegation/grants", "grants", params)
}

func (c *hubClient) RevokeDelegatedGrant(ctx context.Context, id, reason string) (DelegatedGrantRevokeResponse, error) {
	params := url.Values{}
	setQueryParam(params, "reason", reason)
	data, err := c.do(ctx, http.MethodDelete, "/api/v1/delegation/grants/"+url.PathEscape(id), params, nil, "")
	if err != nil {
		return DelegatedGrantRevokeResponse{}, err
	}
	var out DelegatedGrantRevokeResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return out, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *hubClient) ListDelegationReceipts(ctx context.Context, params url.Values) ([]models.DelegationReceipt, error) {
	return getListParams[models.DelegationReceipt](c, ctx, "/api/v1/delegation/receipts", "receipts", params)
}

const grantsUsage = "usage: vulnfrog grants <create|list|revoke|receipts> [flags]"

func (a *cliApp) cmdGrants(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, grantsUsage)
		return 2
	}
	switch args[0] {
	case "create":
		return a.cmdGrantsCreate(args[1:], g)
	case "list":
		return a.cmdGrantsList(args[1:], g)
	case "revoke":
		return a.cmdGrantsRevoke(args[1:], g)
	case "receipts":
		return a.cmdGrantsReceipts(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, grantsUsage)
		return 0
	default:
		fmt.Fprintln(a.stderr, grantsUsage)
		return 2
	}
}

func (a *cliApp) cmdGrantsCreate(args []string, g globalFlags) int {
	p := a.newParser("grants create", &g)
	subject := p.fs.String("subject", "", "child subagent identity")
	var tools, perms, hosts, cases grantsListFlag
	p.fs.Var(&tools, "tool", "allowed MCP tool name (repeatable or comma-separated)")
	p.fs.Var(&perms, "perm", "allowed RBAC permission (repeatable or comma-separated)")
	p.fs.Var(&hosts, "host", "host ID for resource_scope.host_ids (repeatable or comma-separated)")
	p.fs.Var(&cases, "case", "case ID for resource_scope.case_ids (repeatable or comma-separated)")
	ttl := p.fs.String("ttl", "", "grant lifetime (Go duration, e.g. 5m)")
	expiresAt := p.fs.String("expires-at", "", "expiry timestamp (RFC3339)")
	singleUse := p.fs.Bool("single-use", true, "grant may only be used once")
	maxUses := p.fs.Int("max-uses", 0, "maximum number of grant uses")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog grants create --subject <identity> [--tool name] [--perm perm] [--host id] [--case id] [--ttl 5m] [--expires-at rfc3339] [--single-use] [--max-uses n] [--json]")
	}
	subjectVal := strings.TrimSpace(*subject)
	if subjectVal == "" {
		return a.usagef("--subject is required")
	}
	ttlVal := strings.TrimSpace(*ttl)
	if ttlVal != "" {
		if _, err := time.ParseDuration(ttlVal); err != nil {
			return a.usagef("invalid --ttl %q: %v", *ttl, err)
		}
	}
	expiresVal := strings.TrimSpace(*expiresAt)
	if expiresVal != "" {
		if _, err := time.Parse(time.RFC3339, expiresVal); err != nil {
			return a.usagef("invalid --expires-at %q: must be RFC3339", *expiresAt)
		}
	}
	if *maxUses < 0 {
		return a.usagef("--max-uses must be non-negative")
	}
	singleUseSet := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "single-use" {
			singleUseSet = true
		}
	})
	singleUseVal := *singleUse
	if singleUseSet && !singleUseVal && *maxUses == 0 {
		return a.usagef("--max-uses is required when --single-use=false")
	}
	if *maxUses > 1 {
		if singleUseSet && singleUseVal {
			return a.usagef("--single-use=true cannot be combined with --max-uses greater than 1")
		}
		singleUseVal = false
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.CreateDelegatedGrant(context.Background(), DelegatedGrantCreateRequest{
		ChildSubject: subjectVal,
		AllowedTools: nonNilSlice([]string(tools)),
		AllowedPerms: nonNilSlice([]string(perms)),
		ResourceScope: models.DelegationResourceScope{
			HostIDs: []string(hosts),
			CaseIDs: []string(cases),
		},
		TTL:       ttlVal,
		ExpiresAt: expiresVal,
		SingleUse: &singleUseVal,
		MaxUses:   *maxUses,
	})
	if err != nil {
		return a.errf("grants create: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "delegated grant"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "Delegated grant created")
	fmt.Fprintf(a.stdout, "  Grant ID: %s\n  Subject: %s\n  Depth: %d\n  Tools: %s\n  Perms: %s\n  Expires: %s\n  Receipt ID: %s\n",
		resp.Grant.ID, resp.Grant.ChildSubject, resp.Grant.Depth,
		joinOrDash(resp.Grant.AllowedTools), joinOrDash(resp.Grant.AllowedPerms),
		opsTime(resp.Grant.ExpiresAt), resp.Receipt.ID)
	if resp.Token != "" {
		fmt.Fprintf(a.stdout, "  Token: %s\n", resp.Token)
		fmt.Fprintln(a.stdout, "  Save this token now; it will not be shown again.")
	}
	return 0
}

func (a *cliApp) cmdGrantsList(args []string, g globalFlags) int {
	p := a.newParser("grants list", &g)
	root := p.fs.String("root", "", "filter by root grant ID")
	parent := p.fs.String("parent", "", "filter by parent grant ID")
	subject := p.fs.String("subject", "", "filter by child subject")
	activeOnly := p.fs.Bool("active-only", false, "only include active grants")
	limit := p.fs.Int("limit", 50, "maximum grants to return")
	offset := p.fs.Int("offset", 0, "result offset")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog grants list [--root id] [--parent id] [--subject identity] [--active-only] [--limit n] [--offset n] [--json]")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if visited["limit"] && (*limit <= 0 || *limit > 500) {
		return a.usagef("--limit must be between 1 and 500")
	}
	if *offset < 0 {
		return a.usagef("--offset must be non-negative")
	}
	params := url.Values{}
	setQueryParam(params, "root_grant_id", *root)
	setQueryParam(params, "parent_grant_id", *parent)
	setQueryParam(params, "child_subject", *subject)
	if *activeOnly {
		params.Set("active_only", "true")
	}
	if visited["limit"] {
		params.Set("limit", strconv.Itoa(*limit))
	}
	if visited["offset"] {
		params.Set("offset", strconv.Itoa(*offset))
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	grants, err := c.ListDelegatedGrants(context.Background(), params)
	if err != nil {
		return a.errf("grants list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"grants": grants}, "delegated grants"); done {
		return code
	}
	rows := make([][]string, 0, len(grants))
	for _, grant := range grants {
		rows = append(rows, []string{
			grant.ID,
			grant.ChildSubject,
			strconv.Itoa(grant.Depth),
			joinOrDash(grant.AllowedTools),
			fmt.Sprintf("%d/%d", grant.UseCount, grant.MaxUses),
			opsTime(grant.ExpiresAt),
			entOptionalTime(grant.RevokedAt),
		})
	}
	writeTable(a.stdout, []string{"ID", "SUBJECT", "DEPTH", "TOOLS", "USES", "EXPIRES", "REVOKED"}, rows)
	return 0
}

func (a *cliApp) cmdGrantsRevoke(args []string, g globalFlags) int {
	p := a.newParser("grants revoke", &g)
	reason := p.fs.String("reason", "", "revocation reason")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog grants revoke <grant-id> [--reason <text>] [--json]")
	}
	id := strings.TrimSpace(pos[0])
	reasonVal := strings.TrimSpace(*reason)
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.RevokeDelegatedGrant(context.Background(), id, reasonVal)
	if err != nil {
		return a.errf("grants revoke: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "delegated grant revocation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Revoked %d grant(s)\n", resp.RevokedCount)
	if len(resp.RevokedGrantIDs) > 0 {
		fmt.Fprintf(a.stdout, "Revoked grant IDs: %s\n", joinOrDash(resp.RevokedGrantIDs))
	}
	return 0
}

func (a *cliApp) cmdGrantsReceipts(args []string, g globalFlags) int {
	p := a.newParser("grants receipts", &g)
	grant := p.fs.String("grant", "", "filter by grant ID")
	root := p.fs.String("root", "", "filter by root grant ID")
	child := p.fs.String("child", "", "filter by child identity")
	event := p.fs.String("event", "", "filter by event type")
	tool := p.fs.String("tool", "", "filter by tool name")
	outcome := p.fs.String("outcome", "", "filter by outcome")
	limit := p.fs.Int("limit", 50, "maximum receipts to return")
	offset := p.fs.Int("offset", 0, "result offset")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog grants receipts [--grant id] [--root id] [--child identity] [--event type] [--tool name] [--outcome outcome] [--limit n] [--offset n] [--json]")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if visited["limit"] && (*limit <= 0 || *limit > 500) {
		return a.usagef("--limit must be between 1 and 500")
	}
	if *offset < 0 {
		return a.usagef("--offset must be non-negative")
	}
	params := url.Values{}
	setQueryParam(params, "grant_id", *grant)
	setQueryParam(params, "root_grant_id", *root)
	setQueryParam(params, "child_identity", *child)
	setQueryParam(params, "event_type", *event)
	setQueryParam(params, "tool_name", *tool)
	setQueryParam(params, "outcome", *outcome)
	if visited["limit"] {
		params.Set("limit", strconv.Itoa(*limit))
	}
	if visited["offset"] {
		params.Set("offset", strconv.Itoa(*offset))
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	receipts, err := c.ListDelegationReceipts(context.Background(), params)
	if err != nil {
		return a.errf("grants receipts: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"receipts": receipts}, "delegation receipts"); done {
		return code
	}
	rows := make([][]string, 0, len(receipts))
	for _, r := range receipts {
		rows = append(rows, []string{
			r.ID,
			r.EventType,
			r.GrantID,
			orDash(r.ParentGrantID),
			orDash(r.ChildIdentity),
			orDash(r.ToolName),
			orDash(r.Outcome),
			strconv.FormatInt(r.GovernanceSeq, 10),
			opsTime(r.CreatedAt),
		})
	}
	writeTable(a.stdout, []string{"ID", "EVENT", "GRANT", "PARENT", "CHILD", "TOOL", "OUTCOME", "SEQ", "CREATED"}, rows)
	return 0
}
