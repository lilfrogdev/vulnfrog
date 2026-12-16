package api

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	tplOAuthLogin   = "oauth_login"
	tplOAuthConsent = "oauth_consent"
	tplOAuthDevice  = "oauth_device"
	tplOAuthInvite  = "oauth_invite"
	tplOAuthMessage = "oauth_message"
)

const oauthStrictCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"

type oauthLoginView struct {
	Title                string
	ClientName           string
	Email                string
	Error                string
	HiddenFields         []oauthHiddenField
	CSRFToken            string
	OIDCEnabled          bool
	OIDCDisplayName      string
	OIDCLoginURL         string
	DisablePasswordLogin bool
}

type oauthPermissionOption struct {
	Value   string
	Label   string
	Checked bool
}

type oauthPermissionGroup struct {
	Title       string
	Permissions []oauthPermissionOption
}

type oauthConsentView struct {
	Title             string
	ClientName        string
	Email             string
	Scopes            string
	Error             string
	Workspaces        []oauthWorkspaceOption
	HiddenFields      []oauthHiddenField
	CSRFToken         string
	PermissionGroups  []oauthPermissionGroup
	ShowReadOnly      bool
	ShowOperator      bool
	SelectedPermCount int
	SelectedWorkspace string
}

type oauthDeviceView struct {
	Title                string
	UserCode             string
	Email                string
	Error                string
	Scope                string
	LoggedIn             bool
	Workspaces           []oauthWorkspaceOption
	CSRFToken            string
	OIDCEnabled          bool
	OIDCDisplayName      string
	OIDCLoginURL         string
	DisablePasswordLogin bool
	PermissionGroups     []oauthPermissionGroup
	ShowReadOnly         bool
	ShowOperator         bool
	SelectedPermCount    int
	SelectedWorkspace    string
}

type oauthInviteView struct {
	Title         string
	WorkspaceName string
	Email         string
	Role          string
	Error         string
	CSRFToken     string
}

type oauthMessageView struct {
	Title   string
	Heading string
	Message string
	Detail  string
}

func oauthFormActionCSP(redirectURI string) string {
	if redirectURI == "" || strings.IndexFunc(redirectURI, unicode.IsSpace) >= 0 {
		return oauthStrictCSP
	}
	for _, r := range redirectURI {
		if r < 0x20 || r == 0x7f || r == ';' {
			return oauthStrictCSP
		}
	}
	if !validOAuthRedirectURI(redirectURI) {
		return oauthStrictCSP
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme == "" || u.Fragment != "" || u.User != nil {
		return oauthStrictCSP
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "http" || scheme == "https" {
		if u.Host == "" {
			return oauthStrictCSP
		}
		return oauthStrictCSP + " " + scheme + "://" + u.Host
	}
	return oauthStrictCSP + " " + scheme + ":"
}

type oauthPermissionGroupSpec struct {
	Title       string
	Permissions []oauthPermissionOption
}

var oauthPermissionGroupSpecs = []oauthPermissionGroupSpec{
	{
		Title: "Read & Inventory",
		Permissions: []oauthPermissionOption{
			{Value: models.PermHostsRead, Label: "View hosts & inventory"},
			{Value: models.PermFindingsRead, Label: "View findings & attack paths"},
			{Value: models.PermComplianceRead, Label: "View compliance & crypto posture"},
			{Value: models.PermLogsRead, Label: "Query archived security logs"},
			{Value: models.PermFIMRead, Label: "View file integrity status"},
			{Value: models.PermRuntimeRead, Label: "View runtime sensor events"},
			{Value: models.PermAlertsRead, Label: "View alert & wakeup channels"},
			{Value: models.PermMembersRead, Label: "View workspaces, roles & members"},
		},
	},
	{
		Title: "Operations & Triage",
		Permissions: []oauthPermissionOption{
			{Value: models.PermHostsEnroll, Label: "Create enrollment tokens & approve pairings"},
			{Value: models.PermFindingsSuppress, Label: "Suppress or unsuppress findings"},
			{Value: models.PermAlertsWrite, Label: "Manage alert channels & wakeups"},
			{Value: models.PermComplianceExport, Label: "Export compliance reports (POA&M / OSCAL)"},
			{Value: models.PermCompliancePolicy, Label: "Update workspace policy & allowlists"},
		},
	},
	{
		Title: "Admin & Destructive",
		Permissions: []oauthPermissionOption{
			{Value: models.PermHostsDelete, Label: "Delete hosts"},
			{Value: models.PermHostsMove, Label: "Move hosts between workspaces"},
			{Value: models.PermKeysManage, Label: "Create & revoke API keys"},
			{Value: models.PermMembersManage, Label: "Invite & manage workspace members"},
			{Value: models.PermRolesManage, Label: "Create & edit RBAC roles"},
			{Value: models.PermWorkspaceManage, Label: "Manage & delete workspaces"},
		},
	},
}

func oauthBuildPermissionGroups(perms []string) []oauthPermissionGroup {
	allowed := make(map[string]struct{}, len(perms))
	for _, p := range perms {
		allowed[p] = struct{}{}
	}
	buckets := make([][]oauthPermissionOption, len(oauthPermissionGroupSpecs))
	for i, spec := range oauthPermissionGroupSpecs {
		for _, opt := range spec.Permissions {
			if _, ok := allowed[opt.Value]; !ok {
				continue
			}
			buckets[i] = append(buckets[i], opt)
			delete(allowed, opt.Value)
		}
	}
	for _, p := range perms {
		if _, ok := allowed[p]; !ok {
			continue
		}
		group := 1
		if strings.HasSuffix(p, ":read") {
			group = 0
		}
		buckets[group] = append(buckets[group], oauthPermissionOption{Value: p, Label: p})
		delete(allowed, p)
	}
	out := make([]oauthPermissionGroup, 0, len(buckets))
	for i, spec := range oauthPermissionGroupSpecs {
		if len(buckets[i]) == 0 {
			continue
		}
		out = append(out, oauthPermissionGroup{Title: spec.Title, Permissions: buckets[i]})
	}
	return out
}

func renderOAuthTemplate(w http.ResponseWriter, status int, name string, data any) {
	renderOAuthTemplateWithCSP(w, status, name, data, oauthStrictCSP)
}

func renderOAuthTemplateWithCSP(w http.ResponseWriter, status int, name string, data any, csp string) {
	var buf bytes.Buffer
	if err := oauthTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render page")
		return
	}
	setOAuthHTMLHeadersWithCSP(w, csp)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func setOAuthHTMLHeadersWithCSP(w http.ResponseWriter, csp string) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", csp)
	header.Set("X-Frame-Options", "DENY")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
}

const oauthTemplateCSS = `<style>
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#ffffff;--fg:#111827;--muted:#6b7280;--border:#e2e5ea;--accent:#2563eb;--accent-fg:#ffffff;--danger:#b91c1c;--danger-bg:#fef2f2;--chip:#eef2ff}
@media (prefers-color-scheme:dark){:root{--bg:#0b0d12;--card:#151922;--fg:#e5e7eb;--muted:#9ca3af;--border:#2a2f3a;--accent:#3b82f6;--accent-fg:#ffffff;--danger:#f87171;--danger-bg:#2a1416;--chip:#1e2538}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:480px;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:28px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
h1{font-size:20px;line-height:1.3;margin:0 0 8px}
p{margin:0 0 16px}
.muted{color:var(--muted);font-size:14px}
.banner{padding:10px 12px;margin-bottom:16px;border-radius:8px;background:var(--danger-bg);color:var(--danger);font-size:14px;border:1px solid rgba(185,28,28,.18)}
label{display:block;margin-bottom:14px;font-size:14px;font-weight:500}
label span{font-weight:400}
input[type=email],input[type=password],input[name=user_code],select{width:100%;margin-top:6px;padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:transparent;color:inherit;font:inherit}
input:focus,select:focus{outline:2px solid color-mix(in srgb,var(--accent) 40%,transparent);outline-offset:1px;border-color:var(--accent)}
fieldset{border:0;padding:0;margin:0 0 18px}
legend{font-size:13px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:8px}
.choice{display:flex;align-items:center;gap:10px;font-weight:400;margin-bottom:8px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;cursor:pointer}
.choice input{accent-color:var(--accent)}
.chip{display:inline-block;padding:3px 9px;border-radius:999px;background:var(--chip);color:var(--accent);font-size:13px;font-weight:600;word-break:break-word}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:20px}
.actions button{flex:1 1 140px;min-width:0}
.preset-actions{display:flex;flex-wrap:wrap;gap:10px;margin:4px 0 18px}
.preset-actions button{flex:1 1 180px;min-width:0}
.preset-guide{margin:0 0 16px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:var(--bg);color:var(--muted);font-size:13px;line-height:1.5}
.preset-guide p{margin:0 0 6px}
.preset-guide p:last-child{margin-bottom:0}
.preset-guide strong{color:var(--fg)}
.perm-details{margin:0 0 18px;padding:0 14px;border:1px solid var(--border);border-radius:10px}
.perm-details summary{cursor:pointer;padding:12px 0;font-size:14px;font-weight:600;color:var(--muted)}
.perm-details summary:hover{color:var(--fg)}
.perm-details[open] summary{margin-bottom:14px;border-bottom:1px solid var(--border)}
.perm-details .perm-group{margin:0 0 16px}
button{flex:1;padding:11px 14px;border-radius:9px;border:1px solid transparent;font:inherit;font-weight:600;cursor:pointer}
button.primary{background:var(--accent);color:var(--accent-fg)}
button.secondary{background:transparent;border-color:var(--accent);color:var(--accent)}
button.ghost{background:transparent;border-color:var(--border);color:inherit}
button:hover{opacity:.92}
.perm-group{margin:0 0 16px}
.perm-list{display:flex;flex-direction:column;gap:6px}
.perm-item{display:flex;align-items:flex-start;gap:8px;margin:0;padding:8px 10px;border:1px solid var(--border);border-radius:8px;font-weight:400;cursor:pointer}
.perm-item input{margin-top:2px;accent-color:var(--accent)}
.scope-token{display:inline-block;margin-left:6px;padding:1px 6px;border-radius:6px;background:var(--bg);color:var(--muted);font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-word}
.btn-sso{display:block;width:100%;padding:11px 14px;border-radius:9px;border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);font:inherit;font-weight:600;text-align:center;text-decoration:none;cursor:pointer}
.btn-sso:hover{opacity:.92}
.divider{margin:18px 0;border:0;border-top:1px solid var(--border)}
pre.detail{margin:18px 0 0;padding:12px 14px;border-radius:9px;border:1px solid var(--border);background:var(--bg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.hint{color:var(--muted);font-size:13px;margin-top:-4px}
</style>`

var oauthTemplates = template.Must(template.New("oauth").Parse(`{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.Title}}</title>
` + oauthTemplateCSS + `
</head>
<body>
{{end}}

{{define "oauth_login"}}{{template "head" .}}
<main class="card">
  <h1>Sign in to Vulnfrog</h1>
  <p class="muted"><strong>{{.ClientName}}</strong> wants to access your Vulnfrog account.</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  {{if .OIDCEnabled}}<a class="btn-sso" href="{{.OIDCLoginURL}}">Continue with {{.OIDCDisplayName}}</a>{{end}}
  {{if not .DisablePasswordLogin}}
  {{if .OIDCEnabled}}<hr class="divider">{{end}}
  <form method="post">
    {{range .HiddenFields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
    {{end}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="login">
    <label>Email<input type="email" name="email" value="{{.Email}}" required autocomplete="username" autofocus></label>
    <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
    <div class="actions"><button class="primary" type="submit">Continue</button></div>
  </form>
  {{end}}
</main>
</body>
</html>
{{end}}

{{define "oauth_consent"}}{{template "head" .}}
<main class="card">
  <h1>Authorize {{.ClientName}}</h1>
  <p class="muted">Signed in as {{.Email}}</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  <p>Requested access: <span class="chip">{{.Scopes}}</span></p>
  <form method="post">
    {{range .HiddenFields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
    {{end}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <fieldset>
      <legend>Workspace</legend>
      <label class="choice"><input type="radio" name="workspace_id" value=""{{if eq .SelectedWorkspace ""}} checked{{end}}> All my workspaces</label>
      {{range .Workspaces}}<label class="choice"><input type="radio" name="workspace_id" value="{{.ID}}"{{if eq .ID $.SelectedWorkspace}} checked{{end}}> {{.Name}} <span class="muted">({{.Role}})</span></label>
      {{end}}
    </fieldset>
    {{if .PermissionGroups}}
    <div class="preset-actions">
      {{if .ShowReadOnly}}<button class="primary" type="submit" name="decision" value="approve_readonly">Read-only Triage (Recommended)</button>{{end}}
      {{if .ShowOperator}}<button class="secondary" type="submit" name="decision" value="approve_operator">Fleet Operator</button>{{end}}
      <button class="{{if .ShowReadOnly}}secondary{{else}}primary{{end}}" type="submit" name="decision" value="approve">Authorize selected</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
    <div class="preset-guide">
      {{if .ShowReadOnly}}<p><strong>Read-only Triage:</strong> read-only access across hosts, inventory, findings, compliance, crypto, and logs (no writes).</p>{{end}}
      {{if .ShowOperator}}<p><strong>Fleet Operator:</strong> daily fleet operations (enroll hosts, tag, suppress findings, manage alerts/wakeups/policy, export compliance) — <strong>excludes</strong> API keys (<code class="scope-token">keys:manage</code>), managing users/roles/workspaces, and host deletion/moves.</p>{{end}}
      <p><strong>Authorize selected:</strong> grants all checked permissions below (includes admin scopes such as API keys, roles, workspaces, and destructive actions when allowed by your workspace role).</p>
    </div>
    <details class="perm-details">
      <summary>Customize individual permissions ({{.SelectedPermCount}} selected)</summary>
      <input type="hidden" name="perm_picker" value="1">
      {{range .PermissionGroups}}
      <fieldset class="perm-group">
        <legend>{{.Title}}</legend>
        <div class="perm-list">
          {{range .Permissions}}<label class="perm-item"><input type="checkbox" name="perm" value="{{.Value}}"{{if .Checked}} checked{{end}}><span>{{.Label}} <code class="scope-token">{{.Value}}</code></span></label>
          {{end}}
        </div>
      </fieldset>
      {{end}}
    </details>
    {{else}}
    <div class="actions">
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
    {{end}}
  </form>
</main>
</body>
</html>
{{end}}

{{define "oauth_device"}}{{template "head" .}}
<main class="card">
  <h1>Device login</h1>
  <p class="muted">Enter the code shown in your terminal to connect this device.</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  <p>Requested access: <span class="chip">{{.Scope}}</span></p>
  {{if not .LoggedIn}}{{if .OIDCEnabled}}<a class="btn-sso" href="{{.OIDCLoginURL}}">Continue with {{.OIDCDisplayName}}</a>{{end}}{{end}}
  {{if or .LoggedIn (not .DisablePasswordLogin)}}
  {{if and .OIDCEnabled (not .LoggedIn)}}<hr class="divider">{{end}}
  <form method="post" action="/oauth/device/approve">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <label>Code<input name="user_code" value="{{.UserCode}}" placeholder="XXXX-XXXX" required autocapitalize="characters" spellcheck="false" autofocus></label>
    {{if .LoggedIn}}
    <p class="muted">Signed in as {{.Email}}</p>
    {{if .Workspaces}}<label>Workspace<select name="workspace_id"><option value="">All my workspaces</option>{{range .Workspaces}}<option value="{{.ID}}"{{if eq .ID $.SelectedWorkspace}} selected{{end}}>{{.Name}} ({{.Role}})</option>{{end}}</select></label>
    {{end}}
    {{if .PermissionGroups}}
    <div class="preset-actions">
      {{if .ShowReadOnly}}<button class="primary" type="submit" name="decision" value="approve_readonly">Read-only Triage (Recommended)</button>{{end}}
      {{if .ShowOperator}}<button class="secondary" type="submit" name="decision" value="approve_operator">Fleet Operator</button>{{end}}
      <button class="{{if .ShowReadOnly}}secondary{{else}}primary{{end}}" type="submit" name="decision" value="approve">Authorize selected</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
    <div class="preset-guide">
      {{if .ShowReadOnly}}<p><strong>Read-only Triage:</strong> read-only access across hosts, inventory, findings, compliance, crypto, and logs (no writes).</p>{{end}}
      {{if .ShowOperator}}<p><strong>Fleet Operator:</strong> daily fleet operations (enroll hosts, tag, suppress findings, manage alerts/wakeups/policy, export compliance) — <strong>excludes</strong> API keys (<code class="scope-token">keys:manage</code>), managing users/roles/workspaces, and host deletion/moves.</p>{{end}}
      <p><strong>Authorize selected:</strong> grants all checked permissions below (includes admin scopes such as API keys, roles, workspaces, and destructive actions when allowed by your workspace role).</p>
    </div>
    <details class="perm-details">
      <summary>Customize individual permissions ({{.SelectedPermCount}} selected)</summary>
      <input type="hidden" name="perm_picker" value="1">
      {{range .PermissionGroups}}
      <fieldset class="perm-group">
        <legend>{{.Title}}</legend>
        <div class="perm-list">
          {{range .Permissions}}<label class="perm-item"><input type="checkbox" name="perm" value="{{.Value}}"{{if .Checked}} checked{{end}}><span>{{.Label}} <code class="scope-token">{{.Value}}</code></span></label>
          {{end}}
        </div>
      </fieldset>
      {{end}}
    </details>
    {{else}}
    <div class="actions">
      <button class="primary" type="submit" name="decision" value="approve">Approve</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
    {{end}}
    {{else}}
    <input type="hidden" name="action" value="login">
    <label>Email<input type="email" name="email" value="{{.Email}}" required autocomplete="username"></label>
    <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
    <div class="actions">
      <button class="primary" type="submit">Continue</button>
    </div>
    {{end}}
  </form>
  {{end}}
</main>
</body>
</html>
{{end}}

{{define "oauth_invite"}}{{template "head" .}}
<main class="card">
  <h1>Join {{.WorkspaceName}}</h1>
  <p class="muted">You have been invited as <strong>{{.Role}}</strong> to <strong>{{.WorkspaceName}}</strong> for {{.Email}}.</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <label>Password<input type="password" name="password" required minlength="8" autocomplete="current-password" autofocus></label>
    <p class="hint">Choose a password, or enter your existing password if you already have an account.</p>
    <div class="actions"><button class="primary" type="submit">Accept invitation</button></div>
  </form>
</main>
</body>
</html>
{{end}}

{{define "oauth_message"}}{{template "head" .}}
<main class="card">
  <h1>{{.Heading}}</h1>
  {{if .Message}}<p class="muted">{{.Message}}</p>{{end}}
  {{if .Detail}}<pre class="detail">{{.Detail}}</pre>{{end}}
</main>
</body>
</html>
{{end}}
`))
