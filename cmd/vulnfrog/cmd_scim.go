package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"
)

func entOptionalTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return opsTime(*t)
}

func (a *cliApp) cmdSCIM(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "tokens":
			return a.cmdSCIMTokens(args[1:], g)
		case "mappings":
			return a.cmdSCIMMappings(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, "usage: vulnfrog scim <tokens|mappings> [flags]")
			return 0
		}
	}
	fmt.Fprintln(a.stderr, "usage: vulnfrog scim <tokens|mappings> [flags]")
	return 2
}

func (a *cliApp) cmdSCIMTokens(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog scim tokens <list|create|revoke> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return a.cmdSCIMTokensList(args[1:], g)
	case "create":
		return a.cmdSCIMTokensCreate(args[1:], g)
	case "revoke":
		return a.cmdSCIMTokensRevoke(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog scim tokens <list|create|revoke> [flags]")
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog scim tokens <list|create|revoke> [flags]")
		return 2
	}
}

func (a *cliApp) cmdSCIMTokensList(args []string, g globalFlags) int {
	p := a.newParser("scim tokens list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog scim tokens list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	tokens, err := c.ListSCIMTokens(context.Background())
	if err != nil {
		return a.errf("scim tokens list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"tokens": tokens}, "SCIM tokens"); done {
		return code
	}
	rows := make([][]string, 0, len(tokens))
	for _, token := range tokens {
		rows = append(rows, []string{
			token.ID,
			token.Name,
			token.TokenPrefix,
			token.CreatedBy,
			entOptionalTime(token.ExpiresAt),
			entOptionalTime(token.RevokedAt),
			entOptionalTime(token.LastUsedAt),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "PREFIX", "CREATED BY", "EXPIRES", "REVOKED", "LAST USED"}, rows)
	return 0
}

func (a *cliApp) cmdSCIMTokensCreate(args []string, g globalFlags) int {
	p := a.newParser("scim tokens create", &g)
	name := p.fs.String("name", "", "SCIM token name")
	expiresDays := p.fs.Int("expires-days", 0, "token expiry in days")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog scim tokens create --name <name> [--expires-days <n>] [--json]")
	}
	nameVal := strings.TrimSpace(*name)
	if nameVal == "" {
		return a.usagef("--name is required")
	}
	if *expiresDays < 0 {
		return a.usagef("--expires-days must be non-negative")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.CreateSCIMToken(context.Background(), SCIMTokenCreateRequest{
		Name:        nameVal,
		ExpiresDays: *expiresDays,
	})
	if err != nil {
		return a.errf("scim tokens create: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "SCIM token"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "SCIM token created")
	fmt.Fprintf(a.stdout, "  ID: %s\n  Name: %s\n  Prefix: %s\n", resp.Token.ID, resp.Token.Name, resp.Token.TokenPrefix)
	if resp.RawToken != "" {
		fmt.Fprintf(a.stdout, "  Token: %s\n", resp.RawToken)
		fmt.Fprintln(a.stdout, "  Save this token now; it will not be shown again.")
	}
	return 0
}

func (a *cliApp) cmdSCIMTokensRevoke(args []string, g globalFlags) int {
	p := a.newParser("scim tokens revoke", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog scim tokens revoke <token-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.RevokeSCIMToken(context.Background(), id); err != nil {
		return a.errf("scim tokens revoke: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"ok": true, "revoked": id}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Revoked SCIM token %s\n", id)
	return 0
}

func (a *cliApp) cmdSCIMMappings(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog scim mappings <list|set> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return a.cmdSCIMMappingsList(args[1:], g)
	case "set":
		return a.cmdSCIMMappingsSet(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog scim mappings <list|set> [flags]")
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog scim mappings <list|set> [flags]")
		return 2
	}
}

func (a *cliApp) cmdSCIMMappingsList(args []string, g globalFlags) int {
	p := a.newParser("scim mappings list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog scim mappings list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	groups, err := c.ListSCIMGroupMappings(context.Background())
	if err != nil {
		return a.errf("scim mappings list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"groups": groups}, "SCIM group mappings"); done {
		return code
	}
	rows := make([][]string, 0, len(groups))
	for _, group := range groups {
		role := group.MappedRole
		if role == "" {
			role = "-"
		}
		rows = append(rows, []string{
			group.ID,
			group.DisplayName,
			role,
			joinOrDash(group.MemberIDs),
		})
	}
	writeTable(a.stdout, []string{"ID", "DISPLAY NAME", "MAPPED ROLE", "MEMBERS"}, rows)
	return 0
}

func (a *cliApp) cmdSCIMMappingsSet(args []string, g globalFlags) int {
	p := a.newParser("scim mappings set", &g)
	role := p.fs.String("role", "", "mapped role (admin, member, viewer, or empty to clear)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog scim mappings set <group-id> --role <admin|member|viewer|> [--json]")
	}
	roleSet := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "role" {
			roleSet = true
		}
	})
	if !roleSet {
		return a.usagef("--role is required")
	}
	roleVal := strings.ToLower(strings.TrimSpace(*role))
	switch roleVal {
	case "", "admin", "member", "viewer":
	default:
		return a.usagef("invalid --role %q (valid: admin, member, viewer, or empty)", *role)
	}
	groupID := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	group, err := c.SetSCIMGroupMapping(context.Background(), groupID, roleVal)
	if err != nil {
		return a.errf("scim mappings set: %v", err)
	}
	if code, done := writeJSONField(a, g, group, "SCIM group mapping"); done {
		return code
	}
	shownRole := group.MappedRole
	if shownRole == "" {
		shownRole = "none"
	}
	fmt.Fprintf(a.stdout, "Set SCIM group %s role to %s\n", group.ID, shownRole)
	return 0
}
