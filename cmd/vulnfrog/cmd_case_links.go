package main

import (
	"context"
	"fmt"
	"strings"
)

func (a *cliApp) cmdCaseLinks(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog cases links <list|add|delete> [flags]")
		return 2
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "list":
		return a.cmdCaseLinksList(args[1:], g)
	case "add":
		return a.cmdCaseLinksAdd(args[1:], g)
	case "delete", "remove":
		return a.cmdCaseLinksDelete(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog cases links <list|add|delete> [flags]")
		return 0
	default:
		fmt.Fprintf(a.stderr, "vulnfrog cases links: unknown subcommand %q\n", args[0])
		fmt.Fprintln(a.stderr, "usage: vulnfrog cases links <list|add|delete> [flags]")
		return 2
	}
}

func (a *cliApp) cmdCaseLinksList(args []string, g globalFlags) int {
	p := a.newParser("cases links list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog cases links list <case-id> [--json]")
	}
	caseID := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	links, err := c.ListCaseLinks(context.Background(), caseID)
	if err != nil {
		return a.errf("cases links list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"links": links}, "case links"); done {
		return code
	}
	rows := make([][]string, 0, len(links))
	for _, link := range links {
		rows = append(rows, []string{
			link.ID,
			link.Provider,
			link.ExternalID,
			link.ExternalURL,
			orDash(link.Title),
			orDash(link.Status),
			opsTime(link.CreatedAt),
		})
	}
	writeTable(a.stdout, []string{"ID", "PROVIDER", "EXTERNAL ID", "URL", "TITLE", "STATUS", "CREATED"}, rows)
	return 0
}

func (a *cliApp) cmdCaseLinksAdd(args []string, g globalFlags) int {
	p := a.newParser("cases links add", &g)
	provider := p.fs.String("provider", "", "external provider (e.g. jira, github, linear)")
	externalID := p.fs.String("external-id", "", "external link identifier")
	externalURLAlias := p.fs.String("external-url", "", "alias for --url")
	title := p.fs.String("title", "", "external link title")
	status := p.fs.String("status", "", "external link status")
	cleanArgs, urls, err := stripURLFlags(args)
	if err != nil {
		return a.usagef("%v", err)
	}
	pos, code, ok := p.parse(cleanArgs)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog cases links add <case-id> --provider <p> --external-id <id> --url <url> [--title ...] [--status ...] [--json]")
	}
	resourceURL, serverURL := resolveCommandURLs(a, g, urls)
	if serverURL != "" {
		g.URL = serverURL
	}
	caseID := strings.TrimSpace(pos[0])
	providerVal := strings.TrimSpace(*provider)
	if providerVal == "" {
		return a.usagef("--provider is required")
	}
	externalIDVal := strings.TrimSpace(*externalID)
	if externalIDVal == "" {
		return a.usagef("--external-id is required")
	}
	urlVal := strings.TrimSpace(resourceURL)
	if urlVal == "" {
		urlVal = strings.TrimSpace(*externalURLAlias)
	}
	if urlVal == "" {
		return a.usagef("--url is required")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	link, err := c.CreateCaseLink(context.Background(), caseID, CaseLinkCreateRequest{
		Provider:    providerVal,
		ExternalID:  externalIDVal,
		ExternalURL: urlVal,
		Title:       strings.TrimSpace(*title),
		Status:      strings.TrimSpace(*status),
	})
	if err != nil {
		return a.errf("cases links add: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"link": link}, "case link"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Linked %s %s to case %s (link %s)\n", link.Provider, link.ExternalID, caseID, link.ID)
	return 0
}

func (a *cliApp) cmdCaseLinksDelete(args []string, g globalFlags) int {
	p := a.newParser("cases links delete", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 2 || strings.TrimSpace(pos[0]) == "" || strings.TrimSpace(pos[1]) == "" {
		return a.usagef("usage: vulnfrog cases links delete <case-id> <link-id> [--json]")
	}
	caseID, linkID := strings.TrimSpace(pos[0]), strings.TrimSpace(pos[1])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.DeleteCaseLink(context.Background(), caseID, linkID); err != nil {
		return a.errf("cases links delete: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"deleted": true, "id": linkID}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Deleted case link %s\n", linkID)
	return 0
}
