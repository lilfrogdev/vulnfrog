package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func entParseTicketProvider(raw string) (models.TicketProvider, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(models.TicketProviderJira):
		return models.TicketProviderJira, nil
	case string(models.TicketProviderGitHub):
		return models.TicketProviderGitHub, nil
	case string(models.TicketProviderGitLab):
		return models.TicketProviderGitLab, nil
	case string(models.TicketProviderLinear):
		return models.TicketProviderLinear, nil
	case string(models.TicketProviderServiceNow):
		return models.TicketProviderServiceNow, nil
	default:
		return "", fmt.Errorf("invalid --provider %q (valid: jira, github, gitlab, linear, servicenow)", raw)
	}
}

func (a *cliApp) cmdTickets(args []string, g globalFlags) int {
	if len(args) > 0 {
		switch args[0] {
		case "integrations":
			return a.cmdTicketsIntegrations(args[1:], g)
		case "list":
			return a.cmdTicketsList(args[1:], g)
		case "sync":
			return a.cmdTicketsSync(args[1:], g)
		case "pull":
			return a.cmdTicketsPull(args[1:], g)
		case "sync-proof":
			return a.cmdTicketsSyncProof(args[1:], g)
		case "-h", "--help", "help":
			fmt.Fprintln(a.stdout, "usage: vulnfrog tickets <integrations|list|sync|pull|sync-proof> [flags]")
			return 0
		}
	}
	fmt.Fprintln(a.stderr, "usage: vulnfrog tickets <integrations|list|sync|pull|sync-proof> [flags]")
	return 2
}

func (a *cliApp) cmdTicketsIntegrations(args []string, g globalFlags) int {
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog tickets integrations <list|add|delete> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return a.cmdTicketsIntegrationsList(args[1:], g)
	case "add":
		return a.cmdTicketsIntegrationsAdd(args[1:], g)
	case "delete":
		return a.cmdTicketsIntegrationsDelete(args[1:], g)
	case "-h", "--help", "help":
		fmt.Fprintln(a.stdout, "usage: vulnfrog tickets integrations <list|add|delete> [flags]")
		return 0
	default:
		fmt.Fprintln(a.stderr, "usage: vulnfrog tickets integrations <list|add|delete> [flags]")
		return 2
	}
}

func (a *cliApp) cmdTicketsIntegrationsList(args []string, g globalFlags) int {
	p := a.newParser("tickets integrations list", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog tickets integrations list [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	integrations, err := c.ListTicketIntegrations(context.Background())
	if err != nil {
		return a.errf("tickets integrations list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"integrations": integrations}, "ticket integrations"); done {
		return code
	}
	rows := make([][]string, 0, len(integrations))
	for _, integ := range integrations {
		rows = append(rows, []string{
			integ.ID,
			integ.Name,
			string(integ.Provider),
			opsYesNo(integ.Enabled),
			entConfigSummary(integ.Config),
		})
	}
	writeTable(a.stdout, []string{"ID", "NAME", "PROVIDER", "ENABLED", "CONFIG"}, rows)
	return 0
}

func (a *cliApp) cmdTicketsIntegrationsAdd(args []string, g globalFlags) int {
	p := a.newParser("tickets integrations add", &g)
	name := p.fs.String("name", "", "integration name")
	provider := p.fs.String("provider", "", "ticket provider (jira, github, gitlab, linear, servicenow)")
	var configFlags stringListFlag
	p.fs.Var(&configFlags, "config", "integration config entry key=value (repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog tickets integrations add --name <name> --provider <provider> [--config key=value] [--json]")
	}
	nameVal := strings.TrimSpace(*name)
	if nameVal == "" {
		return a.usagef("--name is required")
	}
	providerVal, err := entParseTicketProvider(*provider)
	if err != nil {
		return a.usagef("%v", err)
	}
	cfg, err := entParseConfig(configFlags)
	if err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	integ, err := c.CreateTicketIntegration(context.Background(), TicketIntegrationCreateRequest{
		Name:     nameVal,
		Provider: providerVal,
		Enabled:  true,
		Config:   cfg,
	})
	if err != nil {
		return a.errf("tickets integrations add: %v", err)
	}
	if code, done := writeJSONField(a, g, integ, "ticket integration"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "Ticket integration created")
	fmt.Fprintf(a.stdout, "  ID: %s\n  Name: %s\n  Provider: %s\n  Enabled: %s\n",
		integ.ID, integ.Name, integ.Provider, opsYesNo(integ.Enabled))
	return 0
}

func (a *cliApp) cmdTicketsIntegrationsDelete(args []string, g globalFlags) int {
	p := a.newParser("tickets integrations delete", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog tickets integrations delete <integration-id> [--json]")
	}
	id := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	if err := c.DeleteTicketIntegration(context.Background(), id); err != nil {
		return a.errf("tickets integrations delete: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"ok": true, "deleted": id}, "confirmation"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Deleted ticket integration %s\n", id)
	return 0
}

func (a *cliApp) cmdTicketsList(args []string, g globalFlags) int {
	p := a.newParser("tickets list", &g)
	integrationID := p.fs.String("integration-id", "", "filter by ticket integration ID")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog tickets list [--integration-id <id>] [--json]")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	tickets, err := c.ListTickets(context.Background(), strings.TrimSpace(*integrationID))
	if err != nil {
		return a.errf("tickets list: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"tickets": tickets}, "tickets"); done {
		return code
	}
	rows := make([][]string, 0, len(tickets))
	for _, link := range tickets {
		external := link.ExternalID
		if link.ExternalURL != "" {
			external = link.ExternalURL
		}
		rows = append(rows, []string{
			link.ID,
			link.IntegrationID,
			link.EntityType,
			link.EntityID,
			link.Status,
			link.SyncState,
			link.OwnerTag,
			joinOrDash([]string{external}),
		})
	}
	writeTable(a.stdout, []string{"ID", "INTEGRATION", "ENTITY TYPE", "ENTITY ID", "STATUS", "SYNC STATE", "OWNER", "EXTERNAL"}, rows)
	return 0
}

func (a *cliApp) cmdTicketsSync(args []string, g globalFlags) int {
	p := a.newParser("tickets sync", &g)
	integrationID := p.fs.String("integration-id", "", "ticket integration ID")
	entityType := p.fs.String("entity-type", "", "entity type (case or finding)")
	entityID := p.fs.String("entity-id", "", "entity ID")
	owner := p.fs.String("owner", "", "owner tag")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog tickets sync --integration-id <id> --entity-type <case|finding> --entity-id <id> [--owner <tag>] [--json]")
	}
	integ := strings.TrimSpace(*integrationID)
	if integ == "" {
		return a.usagef("--integration-id is required")
	}
	et := strings.ToLower(strings.TrimSpace(*entityType))
	if et != "case" && et != "finding" {
		return a.usagef("invalid --entity-type %q (valid: case, finding)", *entityType)
	}
	eid := strings.TrimSpace(*entityID)
	if eid == "" {
		return a.usagef("--entity-id is required")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.SyncTicket(context.Background(), TicketSyncRequest{
		IntegrationID: integ,
		EntityType:    et,
		EntityID:      eid,
		OwnerTag:      strings.TrimSpace(*owner),
	})
	if err != nil {
		return a.errf("tickets sync: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "ticket sync result"); done {
		return code
	}
	action := "updated"
	if resp.Created {
		action = "created"
	}
	fmt.Fprintf(a.stdout, "Ticket link %s %s (status=%s, sync_state=%s)\n", resp.Ticket.ID, action, resp.Ticket.Status, resp.Ticket.SyncState)
	if resp.Ticket.ExternalURL != "" {
		fmt.Fprintf(a.stdout, "  URL: %s\n", resp.Ticket.ExternalURL)
	}
	return 0
}

func (a *cliApp) cmdTicketsPull(args []string, g globalFlags) int {
	p := a.newParser("tickets pull", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog tickets pull <link-id> [--json]")
	}
	linkID := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	link, err := c.PullTicket(context.Background(), linkID)
	if err != nil {
		return a.errf("tickets pull: %v", err)
	}
	if code, done := writeJSONField(a, g, link, "ticket link"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Ticket link %s: status=%s sync_state=%s\n", link.ID, link.Status, link.SyncState)
	if link.ExternalURL != "" {
		fmt.Fprintf(a.stdout, "  URL: %s\n", link.ExternalURL)
	}
	return 0
}

func (a *cliApp) cmdTicketsSyncProof(args []string, g globalFlags) int {
	p := a.newParser("tickets sync-proof", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return a.usagef("usage: vulnfrog tickets sync-proof <case-id> [--json]")
	}
	caseID := strings.TrimSpace(pos[0])
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	resp, err := c.SyncCaseProofTickets(context.Background(), caseID)
	if err != nil {
		return a.errf("tickets sync-proof: %v", err)
	}
	if code, done := writeJSONField(a, g, resp, "ticket proof sync result"); done {
		return code
	}
	fmt.Fprintf(a.stdout, "Closed %d ticket(s) for case %s\n", resp.Closed, resp.CaseID)
	return 0
}
