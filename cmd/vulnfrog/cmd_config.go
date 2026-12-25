package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/config"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
	"slices"
	"sort"
	"strings"
	"time"
)

func sortScoped[T any](items []T, scope func(T) (string, string)) {
	sort.SliceStable(items, func(i, j int) bool {
		wsA, nameA := scope(items[i])
		wsB, nameB := scope(items[j])
		return wsA < wsB || (wsA == wsB && strings.ToLower(nameA) < strings.ToLower(nameB))
	})
}
func exportOne[T any](ctx context.Context, ok *bool, op, ws string, load func(context.Context) (T, error), emit func(T)) error {
	v, err := load(ctx)
	if err == nil {
		*ok = true
		emit(v)
	} else if !isForbidden(err) {
		return fmt.Errorf("%s %s: %w", op, ws, err)
	}
	return nil
}
func (a *cliApp) cmdConfig(args []string, g globalFlags) int {
	cmds := map[string]func([]string, globalFlags) int{"export": a.cmdConfigExport, "validate": a.cmdConfigValidate, "apply": a.cmdConfigApply}
	if len(args) > 0 && cmds[args[0]] != nil {
		return cmds[args[0]](args[1:], g)
	}
	return a.usagef("usage: vulnfrog config <export|validate|apply> [flags]")
}
func (a *cliApp) cmdConfigExport(args []string, g globalFlags) int {
	p := a.newParser("config export", &g)
	out := p.fs.String("out", "", "write exported config to a file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("usage: vulnfrog config export [--out path]")
	}
	c, cfg, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	list, err := c.ListWorkspaces(ctx)
	if err != nil {
		wsID := briefFirstNonEmpty(g.Workspace, cfg.Workspace)
		if !isForbidden(err) || wsID == "" {
			return a.errf("list workspaces: %v", err)
		}
		list = []models.WorkspaceSummary{{ID: wsID, Name: wsID}}
	}
	targets := slices.DeleteFunc(list, func(ws models.WorkspaceSummary) bool {
		return g.Workspace != "" && ws.ID != g.Workspace && !strings.EqualFold(ws.Name, g.Workspace)
	})
	if len(targets) == 0 && g.Workspace != "" {
		return a.errf("workspace %q not found", g.Workspace)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	decl := config.DeclarativeConfig{Workspaces: []config.DeclarativeWorkspace{}, Roles: []config.DeclarativeRole{}, AlertChannels: []config.DeclarativeAlertChannel{}, Wakeups: []config.DeclarativeWakeup{}}
	anyOK := false
	for _, ws := range targets {
		wc, item := c.withWorkspace(ws.ID), config.DeclarativeWorkspace{ID: ws.ID, Name: ws.Name}
		if err := exportOne(ctx, &anyOK, "get policy", ws.ID, wc.GetPolicy, func(pol models.Policy) { item.Policy = declPolicyFromModel(pol) }); err != nil {
			return a.errf("%v", err)
		}
		if err := exportOne(ctx, &anyOK, "list roles", ws.ID, wc.ListRoles, func(list []models.WorkspaceRole) {
			decl.Roles = append(decl.Roles, declRolesFromModels(ws.ID, list)...)
		}); err != nil {
			return a.errf("%v", err)
		}
		if err := exportOne(ctx, &anyOK, "list alert channels", ws.ID, wc.ListAlertChannels, func(list []models.AlertChannel) {
			decl.AlertChannels = append(decl.AlertChannels, mapSlice(list, declChannelFromModel)...)
		}); err != nil {
			return a.errf("%v", err)
		}
		if err := exportOne(ctx, &anyOK, "list wakeups", ws.ID, wc.ListWakeups, func(list []models.AgentWakeup) {
			decl.Wakeups = append(decl.Wakeups, mapSlice(list, declWakeupFromModel)...)
		}); err != nil {
			return a.errf("%v", err)
		}
		decl.Workspaces = append(decl.Workspaces, item)
	}
	if !anyOK {
		return a.errf("no accessible workspace resources")
	}
	sortScoped(decl.Roles, func(v config.DeclarativeRole) (string, string) { return v.Workspace, v.Name })
	sortScoped(decl.AlertChannels, func(v config.DeclarativeAlertChannel) (string, string) { return v.Workspace, v.Name })
	sortScoped(decl.Wakeups, func(v config.DeclarativeWakeup) (string, string) { return v.Workspace, v.Name })
	data, err := yaml.Marshal(decl)
	if g.JSON {
		data, err = json.MarshalIndent(decl, "", "  ")
		data = append(data, '\n')
	}
	if err != nil {
		return a.errf("encode config: %v", err)
	}
	if *out == "" {
		if _, err := a.stdout.Write(data); err != nil {
			return a.errf("write output: %v", err)
		}
		return 0
	}
	if err := writeSetupFile(*out, string(data), 0o600); err != nil {
		return a.errf("write %s: %v", *out, err)
	}
	return 0
}
func loadDeclarativeFile(path string) (*config.DeclarativeConfig, error) {
	raw, err := readBoundedRegularFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	var decl config.DeclarativeConfig
	if err := decodeStrictYAML(raw, &decl); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	config.ExpandDeclarative(&decl)
	return &decl, nil
}
func (a *cliApp) cmdConfigValidate(args []string, g globalFlags) int {
	p := a.newParser("config validate", &g)
	file := p.fs.String("file", "", "declarative config file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog config validate --file path")
	}
	decl, err := loadDeclarativeFile(*file)
	if err == nil {
		err = config.ValidateDeclarativeConfig(*decl, time.Now().UTC())
	}
	if err != nil {
		if g.JSON {
			_ = writeJSONOut(a.stdout, map[string]any{"valid": false, "error": err.Error()})
		}
		return a.usagef("config validate: %v", err)
	}
	if g.JSON {
		return a.emitJSON(map[string]any{"valid": true, "workspaces": len(decl.Workspaces), "roles": len(decl.Roles), "alert_channels": len(decl.AlertChannels), "wakeups": len(decl.Wakeups)}, "encode config validation")
	}
	fmt.Fprintf(a.stdout, "valid: %d workspaces, %d roles, %d alert channels, %d wakeups\n", len(decl.Workspaces), len(decl.Roles), len(decl.AlertChannels), len(decl.Wakeups))
	return 0
}
func (a *cliApp) cmdConfigApply(args []string, g globalFlags) int {
	p := a.newParser("config apply", &g)
	file, dryRun := p.fs.String("file", "", "declarative config file"), p.fs.Bool("dry-run", false, "plan without writing")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 || strings.TrimSpace(*file) == "" {
		return a.usagef("usage: vulnfrog config apply --file path [--dry-run]")
	}
	decl, err := loadDeclarativeFile(*file)
	if err != nil {
		return a.usagef("%v", err)
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	st, ctx := newHTTPDeclarativeStore(c, *dryRun), context.Background()
	st.prepare(ctx, decl)
	if st.prepareErr != nil {
		return a.usagef("config apply: %v", st.prepareErr)
	}
	if _, err := config.ReconcileDeclarative(ctx, st, *decl); err != nil {
		if errors.As(err, new(configRuntimeError)) {
			return a.errf("%v", err)
		}
		return a.usagef("config apply: %v", err)
	}
	return a.finishConfigApply(g, st.items, *dryRun)
}
func (a *cliApp) finishConfigApply(g globalFlags, items []configPlanItem, dryRun bool) int {
	counts := map[string]any{"dry_run": dryRun, "created": 0, "updated": 0, "unchanged": 0, "failed": 0}
	var entries []map[string]string
	for _, it := range items {
		action := it.Action
		if it.Err != nil {
			action = "failed"
		}
		switch action {
		case "created", "updated", "failed":
			counts[action] = counts[action].(int) + 1
		default:
			action = "unchanged"
			counts["unchanged"] = counts["unchanged"].(int) + 1
		}
		if !g.JSON {
			if it.Err != nil {
				fmt.Fprintf(a.stderr, "failed %s %s/%s: %v\n", it.Kind, it.Workspace, it.Name, it.Err)
			}
			continue
		}
		entry := map[string]string{"kind": it.Kind, "action": action, "workspace": it.Workspace, "name": it.Name}
		if it.Err != nil {
			entry["error"] = it.Err.Error()
		}
		entries = append(entries, entry)
	}
	if g.JSON {
		if len(entries) > 0 {
			counts["items"] = entries
		}
		if err := writeJSONOut(a.stdout, counts); err != nil {
			return a.errf("encode config apply result: %v", err)
		}
	} else {
		fmt.Fprintf(a.stdout, "created: %d\nupdated: %d\nunchanged: %d\nfailed: %d\ndry_run: %t\n", counts["created"], counts["updated"], counts["unchanged"], counts["failed"], counts["dry_run"])
		if counts["failed"].(int) > 0 {
			fmt.Fprintf(a.stderr, "partial failure: %d item(s) failed; completed items were not rolled back\n", counts["failed"])
		}
	}
	return map[bool]int{true: 1, false: 0}[counts["failed"].(int) > 0]
}
