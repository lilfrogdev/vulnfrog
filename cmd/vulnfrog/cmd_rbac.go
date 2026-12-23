package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func (a *cliApp) cmdLogout(args []string, g globalFlags) int {
	p := a.newParser("logout", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("logout takes no arguments")
	}

	path, err := a.effectiveConfigPath()
	if err != nil {
		return a.errf("%v", err)
	}
	saved, err := loadConfigFile(path)
	if err != nil {
		return a.errf("%v", err)
	}

	serverURL := strings.TrimSpace(g.URL)
	if serverURL == "" {
		serverURL = strings.TrimSpace(os.Getenv("VULNFROG_URL"))
	}
	if serverURL == "" {
		serverURL = saved.ServerURL
	}
	serverURL = normalizeServerURL(serverURL)

	resolved, err := resolveConfigWithTLS(serverURL, "", "", g.ClientTLSMinVersion, g.ClientTLSMinVersionSet, path)
	if err != nil {
		return a.errf("%v", err)
	}
	serverURL = resolved.ServerURL
	tlsMinVer, err := netutil.ParseTLSMinVersion(resolved.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}

	if serverURL != "" {
		ctx := context.Background()
		c := newHubClient(serverURL, "", a.httpClient, tlsMinVer)
		if saved.RefreshToken != "" {
			_ = c.RevokeOAuthToken(ctx, saved.RefreshToken)
		}
		if saved.AccessToken != "" {
			_ = c.RevokeOAuthToken(ctx, saved.AccessToken)
		}
	}

	saved.APIKey = ""
	saved.AccessToken = ""
	saved.RefreshToken = ""
	saved.TokenExpiresAt = ""
	if err := saveConfigFile(path, saved); err != nil {
		return a.errf("cannot save config: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{
			"ok":          true,
			"server_url":  serverURL,
			"config_path": path,
		}); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Logged out. Cleared saved credentials in %s\n", path)
	return 0
}

func (a *cliApp) cmdJoin(args []string, g globalFlags) int {
	p := a.newParser("join", &g)
	password := p.fs.String("password", "", "invite password (prompted if omitted)")
	doLogin := p.fs.Bool("login", false, "sign in with the device flow after joining")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(a.stderr, "usage: vulnfrog join <invite-url-or-token> [--password pw] [--login]")
		return 2
	}

	serverURL, token, err := joinRefParts(strings.TrimSpace(pos[0]))
	if err != nil {
		return a.errf("%v", err)
	}
	if serverURL == "" {
		serverURL = strings.TrimSpace(g.URL)
	}
	if serverURL == "" {
		serverURL = strings.TrimSpace(os.Getenv("VULNFROG_URL"))
	}
	path, err := a.effectiveConfigPath()
	if err != nil {
		return a.errf("%v", err)
	}
	resolved, err := resolveConfigWithTLS(serverURL, "", "", g.ClientTLSMinVersion, g.ClientTLSMinVersionSet, path)
	if err != nil {
		return a.errf("%v", err)
	}
	serverURL = resolved.ServerURL
	if strings.TrimSpace(token) == "" {
		return a.errf("invite token is missing")
	}
	if serverURL == "" {
		return a.errf("server URL not configured: pass a full invite URL or set VULNFROG_URL")
	}
	serverURL = normalizeServerURL(serverURL)
	if err := validateServerURL(serverURL); err != nil {
		return a.errf("%v", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(resolved.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}

	pw := strings.TrimSpace(*password)
	if pw == "" {
		pw, err = a.promptPassword("Password: ")
		if err != nil {
			return a.errf("read password: %v", err)
		}
		pw = strings.TrimSpace(pw)
	}

	ctx := context.Background()
	c := newHubClient(serverURL, "", a.httpClient, tlsMinVer)
	resp, err := c.AcceptInvite(ctx, token, pw)
	if err != nil {
		return a.errf("accept invite: %v", err)
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{
			"ok":         true,
			"server_url": serverURL,
			"membership": resp,
		}); err != nil {
			return a.errf("%v", err)
		}
	} else {
		workspace := resp.Workspace.Name
		if workspace == "" {
			workspace = resp.Workspace.ID
		}
		fmt.Fprintf(a.stdout, "Joined workspace %s as %s\n", workspace, resp.Role)
		if resp.Email != "" {
			fmt.Fprintf(a.stdout, "Signed in as %s\n", resp.Email)
		}
		fmt.Fprintf(a.stdout, "Next: %s\n", joinLoginHint(serverURL, resp.LoginCommand))
	}

	if *doLogin {
		return a.loginWithDeviceFlow(serverURL, resp.Workspace.ID, path, g)
	}
	return 0
}

func joinLoginHint(serverURL, loginCommand string) string {
	if cmd := strings.TrimSpace(loginCommand); cmd != "" {
		return cmd
	}
	return "vulnfrog login " + serverURL
}

func joinRefParts(ref string) (serverURL, token string, err error) {
	if !strings.HasPrefix(ref, "http://") && !strings.HasPrefix(ref, "https://") {
		return "", ref, nil
	}
	u, parseErr := url.Parse(ref)
	if parseErr != nil {
		return "", "", fmt.Errorf("invalid invite URL: %w", parseErr)
	}
	base := u.Scheme + "://" + u.Host
	trimmed := strings.TrimRight(u.Path, "/")
	if !strings.Contains(trimmed, "/invite/") && !strings.HasSuffix(trimmed, "/invite") {
		return "", ref, nil
	}
	if strings.HasSuffix(trimmed, "/invite") {
		return base, "", errors.New("invite URL is missing a token")
	}
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 || strings.TrimSpace(trimmed[idx+1:]) == "" {
		return base, "", errors.New("invite URL is missing a token")
	}
	return base, trimmed[idx+1:], nil
}

func (a *cliApp) promptPassword(prompt string) (string, error) {
	return readPasswordPrompt(a.stdin, a.stderr, prompt)
}

func mustConfigPath(a *cliApp) string {
	path, err := a.effectiveConfigPath()
	if err != nil {
		return ""
	}
	return path
}

func (a *cliApp) cmdWorkspace(args []string, g globalFlags) int {
	p := a.newParser("workspace", &g)
	slug := p.fs.String("slug", "", "workspace slug")
	name := p.fs.String("name", "", "workspace name")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return a.workspaceUsage()
	}

	c, cfg, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(pos[0])) {
	case "list":
		workspaces, err := c.ListWorkspaces(ctx)
		if err != nil {
			return a.errf("list workspaces: %v", err)
		}
		active := strings.TrimSpace(cfg.Workspace)
		// A workspace-pinned key returns a single workspace; surface it as active.
		if len(workspaces) == 1 && active != workspaces[0].ID {
			active = workspaces[0].ID
		}
		if active == "" {
			active = models.DefaultWorkspaceID
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"active": active, "workspaces": workspaces}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(workspaces))
		for _, ws := range workspaces {
			mark := ""
			if ws.ID == active {
				mark = "*"
			}
			rows = append(rows, []string{ws.ID, ws.Name, ws.RoleName, fmt.Sprintf("%d", ws.HostCount), mark})
		}
		writeTable(a.stdout, []string{"ID", "NAME", "ROLE", "HOSTS", "ACTIVE"}, rows)
		return 0

	case "create":
		wsName := strings.TrimSpace(*name)
		if wsName == "" && len(pos) > 1 {
			wsName = strings.TrimSpace(pos[1])
		}
		if wsName == "" {
			return a.workspaceUsage()
		}
		wsSlug := strings.TrimSpace(*slug)
		if wsSlug == "" {
			wsSlug = slugify(wsName)
		}
		ws, err := c.CreateWorkspace(ctx, wsName, wsSlug)
		if err != nil {
			return a.errf("create workspace: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, ws); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Created workspace %s (%s)\n", ws.Name, ws.ID)
		return 0

	case "use":
		if len(pos) != 2 {
			return a.workspaceUsage()
		}
		workspaces, err := c.ListWorkspaces(ctx)
		if err != nil {
			return a.errf("list workspaces: %v", err)
		}
		ws, err := resolveWorkspaceRef(workspaces, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		path, err := a.effectiveConfigPath()
		if err != nil {
			return a.errf("%v", err)
		}
		latest, err := loadConfigFile(path)
		if err != nil {
			return a.errf("%v", err)
		}
		if latest.ServerURL == "" {
			latest.ServerURL = cfg.ServerURL
		}
		latest.Workspace = ws.ID
		if err := saveConfigFile(path, latest); err != nil {
			return a.errf("cannot save config: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, ws); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Active workspace set to %s (%s)\n", ws.Name, ws.ID)
		return 0

	case "delete":
		if len(pos) != 2 {
			return a.workspaceUsage()
		}
		workspaces, err := c.ListWorkspaces(ctx)
		if err != nil {
			return a.errf("list workspaces: %v", err)
		}
		ws, err := resolveWorkspaceRef(workspaces, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		if err := c.DeleteWorkspace(ctx, ws.ID); err != nil {
			return a.errf("delete workspace: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "deleted": ws.ID}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Deleted workspace %s (%s)\n", ws.Name, ws.ID)
		return 0

	default:
		return a.workspaceUsage()
	}
}

func (a *cliApp) workspaceUsage() int {
	fmt.Fprintln(a.stderr, "usage: vulnfrog workspace <list|create|use|delete> [args]")
	return 2
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		default:
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func resolveWorkspaceRef(list []models.WorkspaceSummary, ref string) (models.WorkspaceSummary, error) {
	ref = strings.TrimSpace(ref)
	for _, ws := range list {
		if ws.ID == ref {
			return ws, nil
		}
	}
	exact := make([]models.WorkspaceSummary, 0)
	for _, ws := range list {
		if strings.EqualFold(strings.TrimSpace(ws.Name), ref) {
			exact = append(exact, ws)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
	default:
		return models.WorkspaceSummary{}, fmt.Errorf("workspace %q is ambiguous: %d matches", ref, len(exact))
	}
	lower := strings.ToLower(ref)
	matches := make([]models.WorkspaceSummary, 0)
	for _, ws := range list {
		if strings.HasPrefix(ws.ID, ref) || strings.HasPrefix(strings.ToLower(ws.Name), lower) {
			matches = append(matches, ws)
		}
	}
	switch len(matches) {
	case 0:
		return models.WorkspaceSummary{}, fmt.Errorf("workspace %q not found", ref)
	case 1:
		return matches[0], nil
	default:
		return models.WorkspaceSummary{}, fmt.Errorf("workspace %q is ambiguous: %d matches", ref, len(matches))
	}
}

func (a *cliApp) cmdRole(args []string, g globalFlags) int {
	p := a.newParser("role", &g)
	name := p.fs.String("name", "", "role name")
	permissions := p.fs.String("permissions", "", "comma-separated permission list")
	description := p.fs.String("description", "", "role description")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return a.roleUsage()
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(pos[0])) {
	case "list":
		roles, err := c.ListRoles(ctx)
		if err != nil {
			return a.errf("list roles: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"roles": roles}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(roles))
		for _, r := range roles {
			kind := "custom"
			if r.IsSystem {
				kind = "system"
			}
			rows = append(rows, []string{r.ID, r.Name, kind, strings.Join(r.Permissions, ","), r.Description})
		}
		writeTable(a.stdout, []string{"ID", "NAME", "TYPE", "PERMISSIONS", "DESCRIPTION"}, rows)
		return 0

	case "create":
		roleName := strings.TrimSpace(*name)
		if roleName == "" && len(pos) > 1 {
			roleName = strings.TrimSpace(pos[1])
		}
		if roleName == "" {
			return a.roleUsage()
		}
		perms, err := parsePermissionCSV(*permissions)
		if err != nil {
			return a.errf("%v", err)
		}
		role, err := c.CreateRole(ctx, roleName, strings.TrimSpace(*description), perms)
		if err != nil {
			return a.errf("create role: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, role); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Created role %s (%s) with %d permissions\n", role.Name, role.ID, len(role.Permissions))
		return 0

	case "update":
		if len(pos) != 2 {
			return a.roleUsage()
		}
		roles, err := c.ListRoles(ctx)
		if err != nil {
			return a.errf("list roles: %v", err)
		}
		target, err := resolveRoleRef(roles, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		var namePtr *string
		var descPtr *string
		var permsPtr *[]string
		nameSet, descSet, permsSet := false, false, false
		p.fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "name":
				nameSet = true
			case "description":
				descSet = true
			case "permissions":
				permsSet = true
			}
		})
		if nameSet {
			v := *name
			namePtr = &v
		}
		if descSet {
			v := *description
			descPtr = &v
		}
		if permsSet {
			parsed, perr := parsePermissionCSV(*permissions)
			if perr != nil {
				return a.errf("%v", perr)
			}
			permsPtr = &parsed
		}
		if namePtr == nil && descPtr == nil && permsPtr == nil {
			return a.errf("nothing to update: pass --name, --description, or --permissions")
		}
		role, err := c.UpdateRole(ctx, target.ID, namePtr, descPtr, permsPtr)
		if err != nil {
			return a.errf("update role: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, role); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Updated role %s (%s)\n", role.Name, role.ID)
		return 0

	case "delete":
		if len(pos) != 2 {
			return a.roleUsage()
		}
		roles, err := c.ListRoles(ctx)
		if err != nil {
			return a.errf("list roles: %v", err)
		}
		target, err := resolveRoleRef(roles, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		if err := c.DeleteRole(ctx, target.ID); err != nil {
			return a.errf("delete role: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "deleted": target.ID}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Deleted role %s (%s)\n", target.Name, target.ID)
		return 0

	default:
		return a.roleUsage()
	}
}

func (a *cliApp) roleUsage() int {
	fmt.Fprintln(a.stderr, "usage: vulnfrog role <list|create|update|delete> [args]")
	return 2
}

func parsePermissionCSV(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		if v := strings.TrimSpace(part); v != "" {
			cleaned = append(cleaned, v)
		}
	}
	return models.NormalizePermissions(cleaned)
}

func resolveRoleRef(list []models.WorkspaceRole, ref string) (models.WorkspaceRole, error) {
	ref = strings.TrimSpace(ref)
	for _, role := range list {
		if role.ID == ref {
			return role, nil
		}
	}
	exact := make([]models.WorkspaceRole, 0)
	for _, role := range list {
		if strings.EqualFold(strings.TrimSpace(role.Name), ref) {
			exact = append(exact, role)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
	default:
		return models.WorkspaceRole{}, fmt.Errorf("role %q is ambiguous: %d matches", ref, len(exact))
	}
	lower := strings.ToLower(ref)
	matches := make([]models.WorkspaceRole, 0)
	for _, role := range list {
		if strings.HasPrefix(role.ID, ref) || strings.HasPrefix(strings.ToLower(role.Name), lower) {
			matches = append(matches, role)
		}
	}
	switch len(matches) {
	case 0:
		return models.WorkspaceRole{}, fmt.Errorf("role %q not found", ref)
	case 1:
		return matches[0], nil
	default:
		return models.WorkspaceRole{}, fmt.Errorf("role %q is ambiguous: %d matches", ref, len(matches))
	}
}

func (a *cliApp) cmdMember(args []string, g globalFlags) int {
	p := a.newParser("member", &g)
	role := p.fs.String("role", "", "role name or ID")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return a.memberUsage()
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(pos[0])) {
	case "list":
		members, err := c.ListMembers(ctx)
		if err != nil {
			return a.errf("list members: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"members": members}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		rows := make([][]string, 0, len(members))
		for _, m := range members {
			rows = append(rows, []string{m.UserID, m.Email, m.RoleName, strings.Join(m.Permissions, ",")})
		}
		writeTable(a.stdout, []string{"USER ID", "EMAIL", "ROLE", "PERMISSIONS"}, rows)
		return 0

	case "set-role":
		if len(pos) < 2 {
			return a.memberUsage()
		}
		roleRef := strings.TrimSpace(*role)
		if len(pos) >= 3 {
			roleRef = strings.TrimSpace(pos[2])
		}
		if roleRef == "" {
			return a.memberUsage()
		}
		members, err := c.ListMembers(ctx)
		if err != nil {
			return a.errf("list members: %v", err)
		}
		member, err := resolveMemberRef(members, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		updated, err := c.SetMemberRole(ctx, member.UserID, roleRef)
		if err != nil {
			return a.errf("set member role: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, updated); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Set %s to role %s\n", member.Email, updated.RoleName)
		return 0

	case "remove":
		if len(pos) != 2 {
			return a.memberUsage()
		}
		members, err := c.ListMembers(ctx)
		if err != nil {
			return a.errf("list members: %v", err)
		}
		member, err := resolveMemberRef(members, pos[1])
		if err != nil {
			return a.errf("%v", err)
		}
		if err := c.RemoveMember(ctx, member.UserID); err != nil {
			return a.errf("remove member: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "removed": member.UserID}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Removed member %s\n", member.Email)
		return 0

	default:
		return a.memberUsage()
	}
}

func (a *cliApp) memberUsage() int {
	fmt.Fprintln(a.stderr, "usage: vulnfrog member <list|set-role|remove> [args]")
	return 2
}

func resolveMemberRef(list []models.WorkspaceMember, ref string) (models.WorkspaceMember, error) {
	ref = strings.TrimSpace(ref)
	for _, m := range list {
		if m.UserID == ref {
			return m, nil
		}
	}
	exact := make([]models.WorkspaceMember, 0)
	for _, m := range list {
		if strings.EqualFold(strings.TrimSpace(m.Email), ref) {
			exact = append(exact, m)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
	default:
		return models.WorkspaceMember{}, fmt.Errorf("member %q is ambiguous: %d matches", ref, len(exact))
	}
	lower := strings.ToLower(ref)
	matches := make([]models.WorkspaceMember, 0)
	for _, m := range list {
		if strings.HasPrefix(m.UserID, ref) || strings.HasPrefix(strings.ToLower(m.Email), lower) {
			matches = append(matches, m)
		}
	}
	switch len(matches) {
	case 0:
		return models.WorkspaceMember{}, fmt.Errorf("member %q not found", ref)
	case 1:
		return matches[0], nil
	default:
		return models.WorkspaceMember{}, fmt.Errorf("member %q is ambiguous: %d matches", ref, len(matches))
	}
}

func (a *cliApp) cmdInvite(args []string, g globalFlags) int {
	p := a.newParser("invite", &g)
	email := p.fs.String("email", "", "invitee email")
	role := p.fs.String("role", "member", "role name or ID")
	ttl := p.fs.String("ttl", "72h", "invite lifetime (e.g. 72h, 7d)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return a.inviteUsage()
	}

	c, cfg, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	switch strings.ToLower(strings.TrimSpace(pos[0])) {
	case "create":
		addr := strings.TrimSpace(*email)
		if addr == "" && len(pos) > 1 {
			addr = strings.TrimSpace(pos[1])
		}
		if addr == "" {
			return a.inviteUsage()
		}
		hours, err := parseTTLHours(*ttl)
		if err != nil {
			return a.errf("%v", err)
		}
		resp, err := c.CreateInvite(ctx, addr, strings.TrimSpace(*role), hours)
		if err != nil {
			return a.errf("create invite: %v", err)
		}
		inviteURL := strings.TrimSpace(resp.InviteURL)
		if inviteURL == "" && resp.RawToken != "" {
			inviteURL = strings.TrimRight(cfg.ServerURL, "/") + "/invite/" + resp.RawToken
		}
		resp.InviteURL = inviteURL
		if g.JSON {
			if err := writeJSONOut(a.stdout, resp); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Invite created for %s\n", resp.Invite.Email)
		fmt.Fprintf(a.stdout, "  ID:    %s\n", resp.Invite.ID)
		fmt.Fprintf(a.stdout, "  Role:  %s\n", resp.Invite.RoleName)
		if inviteURL != "" {
			fmt.Fprintf(a.stdout, "  URL:   %s\n", inviteURL)
			fmt.Fprintln(a.stdout)
			fmt.Fprintf(a.stdout, "Send them: vulnfrog join %s\n", inviteURL)
		}
		if resp.RawToken != "" {
			fmt.Fprintf(a.stdout, "  Token: %s\n", resp.RawToken)
		}
		return 0

	case "list":
		invites, err := c.ListInvites(ctx)
		if err != nil {
			return a.errf("list invites: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"invites": invites}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		now := time.Now().UTC()
		rows := make([][]string, 0, len(invites))
		for _, inv := range invites {
			rows = append(rows, []string{
				inv.ID, inv.Email, inv.RoleName, inv.TokenPrefix, opsTime(inv.ExpiresAt), inviteStatus(inv, now),
			})
		}
		writeTable(a.stdout, []string{"ID", "EMAIL", "ROLE", "PREFIX", "EXPIRES", "STATUS"}, rows)
		return 0

	case "revoke":
		if len(pos) != 2 {
			return a.inviteUsage()
		}
		if err := c.RevokeInvite(ctx, pos[1]); err != nil {
			return a.errf("revoke invite: %v", err)
		}
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"ok": true, "revoked": pos[1]}); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		fmt.Fprintf(a.stdout, "Revoked invite %s\n", pos[1])
		return 0

	default:
		return a.inviteUsage()
	}
}

func (a *cliApp) inviteUsage() int {
	fmt.Fprintln(a.stderr, "usage: vulnfrog invite <create|list|revoke> [args]")
	return 2
}

func inviteStatus(inv models.WorkspaceInvite, now time.Time) string {
	switch {
	case inv.AcceptedAt != nil:
		return "accepted"
	case !inv.ExpiresAt.IsZero() && inv.ExpiresAt.Before(now):
		return "expired"
	default:
		return "pending"
	}
}

func (a *cliApp) cmdHostMove(args []string, g globalFlags) int {
	p := a.newParser("host move", &g)
	to := p.fs.String("to", "", "target workspace ID or name")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" || strings.TrimSpace(*to) == "" {
		fmt.Fprintln(a.stderr, "usage: vulnfrog host move <host> --to <workspace>")
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hostID, err := c.ResolveHostID(ctx, pos[0])
	if err != nil {
		return a.errf("%v", err)
	}
	if hostID == "" {
		return a.errf("host %q not found", pos[0])
	}

	target := strings.TrimSpace(*to)
	if workspaces, lerr := c.ListWorkspaces(ctx); lerr == nil {
		if ws, rerr := resolveWorkspaceRef(workspaces, target); rerr == nil {
			target = ws.ID
		}
	}

	resp, err := c.MoveHost(ctx, hostID, target)
	if err != nil {
		return a.errf("move host: %v", err)
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.errf("%v", err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Moved host %s to workspace %s\n", hostID, target)
	return 0
}
