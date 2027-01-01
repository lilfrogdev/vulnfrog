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

const (
	oauthConsentCSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
	oauthStrictCSP  = oauthConsentCSP + "; form-action 'self'"
)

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

type oauthPermissionView struct {
	PermissionGroups  []oauthPermissionGroup
	ShowReadOnly      bool
	ShowOperator      bool
	SelectedPreset    string
	SelectedPermCount int
	SelectedWorkspace string
	WorkspaceLocked   bool
}

type oauthConsentView struct {
	oauthPermissionView
	Title        string
	ClientName   string
	Email        string
	ScopeSummary string
	Error        string
	Workspaces   []oauthWorkspaceOption
	HiddenFields []oauthHiddenField
	CSRFToken    string
}

type oauthDeviceView struct {
	oauthPermissionView
	Title                string
	UserCode             string
	Email                string
	Error                string
	ScopeSummary         string
	LoggedIn             bool
	Workspaces           []oauthWorkspaceOption
	CSRFToken            string
	OIDCEnabled          bool
	OIDCDisplayName      string
	OIDCLoginURL         string
	DisablePasswordLogin bool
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
	Failed  bool
}

func oauthFormActionCSP(redirectURI string) string {
	if redirectURI == "" || strings.IndexFunc(redirectURI, unicode.IsSpace) >= 0 {
		return oauthStrictCSP
	}
	for _, r := range redirectURI {
		if unicode.IsControl(r) || r == ';' {
			return oauthStrictCSP
		}
	}
	if !validOAuthRedirectURI(redirectURI) {
		return oauthStrictCSP
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme == "" || strings.Contains(redirectURI, "#") || u.User != nil {
		return oauthStrictCSP
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" || scheme == "http" || u.Host != "") && u.Hostname() == "" {
		return oauthStrictCSP
	}
	// Omit form-action so Chromium allows multi-hop redirects to downstream app schemes.
	return oauthConsentCSP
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
			{Value: models.PermAlertsRead, Label: "View webhooks and deliveries"},
			{Value: models.PermMembersRead, Label: "View workspaces, roles & members"},
		},
	},
	{
		Title: "Operations & Triage",
		Permissions: []oauthPermissionOption{
			{Value: models.PermHostsEnroll, Label: "Create enrollment tokens & approve pairings"},
			{Value: models.PermFindingsSuppress, Label: "Suppress or unsuppress findings"},
			{Value: models.PermAlertsWrite, Label: "Manage webhooks"},
			{Value: models.PermComplianceExport, Label: "Export compliance reports (POA&M / OSCAL)"},
			{Value: models.PermCompliancePolicy, Label: "Update workspace policy & allowlists"},
			{Value: models.PermCasesLinkChange, Label: "Link remediation changes to cases"},
			{Value: models.PermScansEvaluate, Label: "Trigger on-demand scans & evaluations"},
		},
	},
	{
		Title: "Admin & Destructive",
		Permissions: []oauthPermissionOption{
			{Value: models.PermHostsDelete, Label: "Delete hosts"},
			{Value: models.PermHostsMove, Label: "Move hosts between workspaces"},
			{Value: models.PermHostsRotateToken, Label: "Rotate & revoke host agent tokens"},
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
	if msg, ok := data.(oauthMessageView); ok {
		// Denying a device request completes the flow with HTTP 200.
		msg.Failed = status >= http.StatusBadRequest || msg.Heading == "Device login denied"
		data = msg
	}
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
:root{
  color-scheme:light;
  --bg:#fafafa;--card:#fff;--fg:#171717;--muted:#666;--border:#e5e5e5;--input:#d4d4d4;
  --brand:#3d9a3a;--lime:#9bd35a;--green:#276f26;--tint:rgba(61,154,58,.08);
  --primary:#2f852d;--on-primary:#fff;--hover:#276f26;
  --danger:#dc2626;--danger-text:#b91c1c;--danger-bg:#fef2f2;
  --line:rgba(61,154,58,.10);--glow:rgba(61,154,58,.07);
  --shadow:0 2px 4px rgba(0,0,0,.03),0 14px 44px rgba(20,45,20,.07);
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
@media (prefers-color-scheme: dark){
  :root{
    color-scheme:dark;
    --bg:#0a0a0a;--card:#141414;--fg:#fafafa;--muted:#a3a3a3;--border:rgba(255,255,255,.10);--input:#414141;
    --green:#5cc959;--tint:rgba(61,154,58,.13);--primary:#5cc959;--on-primary:#0a0a0a;--hover:#73d571;
    --danger:#f87171;--danger-text:#fca5a5;--danger-bg:#301818;
    --line:rgba(61,154,58,.14);--glow:rgba(61,154,58,.11);--shadow:0 14px 48px rgba(0,0,0,.36);
  }
}
*,*::before,*::after{box-sizing:border-box}
body{
  margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;grid-template-columns:minmax(0,1fr);
  padding:clamp(16px,4vw,44px) 14px;background:var(--bg);color:var(--fg);
  font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased;
}
body::before{
  content:"";position:fixed;inset:0;z-index:-1;
  background:radial-gradient(circle 620px at 50% 160px,var(--glow),transparent 70%),
    linear-gradient(to right,var(--line) 1px,transparent 1px) center top/44px 44px,
    linear-gradient(to bottom,var(--line) 1px,transparent 1px) center top/44px 44px;
  mask-image:radial-gradient(ellipse at 50% 35%,#000 25%,transparent 80%);
}
.card{
  position:relative;width:100%;max-width:456px;padding:clamp(20px,5vw,32px);overflow-wrap:anywhere;
  background:var(--card);border:1px solid var(--border);border-radius:18px;box-shadow:var(--shadow);
}
.wide{max-width:592px}
.card::before{
  content:"";position:absolute;top:-1px;left:14%;width:72%;height:2px;
  background:linear-gradient(90deg,transparent,var(--brand),var(--lime),var(--brand),transparent);
}
.brand{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:24px;font-size:20px;font-weight:750;letter-spacing:-.045em}
.chip,.scope-token,.role{
  display:inline-block;max-width:100%;border-radius:999px;padding:3px 9px;
  border:1px solid var(--border);background:var(--bg);color:var(--muted);font:500 12px/1.45 var(--mono);letter-spacing:0;
}
.role{margin-left:auto}
.chip{border-radius:1em;background:var(--tint);border-color:rgba(61,154,58,.2);color:var(--green);font-weight:600}
.scope-token,.role{font-size:11.5px;padding:1px 7px;background:var(--card)}
.role{flex:none;max-width:45%;border-radius:10px}
h1,p{margin:0}
h1{font-size:clamp(23px,5vw,28px);line-height:1.25;letter-spacing:-.035em;text-wrap:balance}
h1 .chip{font-size:.73em;vertical-align:middle;padding:3px 12px;letter-spacing:-.035em}
.intro,.meta,.hint{color:var(--muted);margin-top:7px}
.intro strong,.meta strong,.preset strong{font-weight:600;color:var(--fg)}
.meta{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:6px 12px;font-size:13px}
.meta .chip,.preset .chip{font-family:inherit}
.hint{font-size:13px}
.banner{padding:10px 12px;margin-top:16px;border-radius:10px;background:var(--danger-bg);color:var(--danger-text);border:1px solid rgba(220,38,38,.25)}
form,.btn-sso,.actions,.presets{margin-top:22px}
.field,legend{display:block;padding:0;font-weight:600}
.field~.field{margin-top:16px}
.field input,select{
  display:block;width:100%;min-height:44px;margin-top:6px;padding:10px 12px;background:var(--card);color:inherit;
  border:1px solid var(--input);border-radius:10px;font:inherit;font-weight:400;box-shadow:0 1px 2px rgba(0,0,0,.04);
}
.select-wrap{position:relative;display:block;margin-top:6px}
.select-wrap select{margin-top:0;padding-right:36px;appearance:none;-webkit-appearance:none;cursor:pointer}
.select-wrap::after{
  content:"";position:absolute;top:50%;right:14px;width:7px;height:7px;margin-top:-5px;
  border:solid var(--muted);border-width:0 1.5px 1.5px 0;transform:rotate(45deg);pointer-events:none;
}
.field input[name=user_code]{
  background:var(--bg);padding:14px 10px;font:600 clamp(21px,5vw,25px)/1.3 var(--mono);
  letter-spacing:.18em;text-indent:.18em;text-align:center;text-transform:uppercase;
}
input::placeholder{color:var(--muted);opacity:1}
:focus-visible{outline:2px solid var(--brand);outline-offset:3px}
.field input:focus,select:focus{outline:2px solid transparent;border-color:var(--brand);box-shadow:0 0 0 3px rgba(61,154,58,.19)}
fieldset{min-width:0;margin:0;padding:0;border:0}
legend{margin-bottom:8px}
.workspaces,.perm-list{display:grid;gap:8px}
.workspaces{grid-template-columns:repeat(auto-fit,minmax(min(100%,218px),1fr))}
.choice:first-child:nth-last-child(odd){grid-column:1/-1}
.choice,.perm-item{
  display:flex;align-items:center;gap:10px;min-height:44px;padding:9px 12px;
  border:1px solid var(--border);border-radius:10px;cursor:pointer;
}
.choice{font-weight:500}
.choice input,.perm-item input{flex:none;width:16px;height:16px;margin:0;accent-color:var(--primary);cursor:pointer}
.choice:has(:checked),.perm-item:has(:checked){background:var(--tint);border-color:rgba(61,154,58,.4)}
.choice:has(:checked),.choice:hover,.perm-item:hover{border-color:var(--brand)}
.actions{display:flex;flex-wrap:wrap;gap:10px}
button,.btn-sso{
  flex:1 1 auto;display:flex;align-items:center;justify-content:center;gap:8px;min-width:0;min-height:44px;
  padding:10px 16px;border-radius:10px;border:1px solid var(--input);background:var(--card);color:inherit;
  font:inherit;font-weight:600;letter-spacing:-.01em;text-align:center;text-decoration:none;cursor:pointer;
  box-shadow:0 1px 2px rgba(0,0,0,.05);
}
.primary{background:var(--primary);border-color:transparent;color:var(--on-primary)}
.primary:hover{background:var(--hover)}
.btn-sso:not(.primary):hover{border-color:var(--brand);background:var(--tint)}
.ghost:not(:only-child){flex-grow:.25}
.ghost:hover{color:var(--danger-text);border-color:var(--danger);background:var(--danger-bg)}
.divider{display:flex;align-items:center;gap:12px;margin:18px 0;color:var(--muted);font-size:13px}
.divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--border)}
.divider+form{margin-top:0}
.preset{align-items:flex-start;padding:12px}
.preset+.preset{margin-top:8px}
.preset input{margin-top:3px}
.preset .chip{margin-left:4px;padding:1px 7px;font-size:11px;vertical-align:middle}
.preset small{display:block;margin-top:3px;color:var(--muted);font-size:13px;font-weight:400}
.preset .scope-token{display:inline;white-space:nowrap}
.perm-details{margin-top:12px;border:1px solid var(--border);border-radius:12px}
.perm-details .hint{margin:12px}
.presets:has([value=custom]:checked)+.perm-details .hint,
.presets:has([value=custom]:not(:checked))+.perm-details summary span{display:none}
summary{display:flex;align-items:center;gap:10px;cursor:pointer;padding:13px 14px;border-radius:inherit;font-weight:600;list-style:none}
summary::-webkit-details-marker{display:none}
summary::after{content:"";flex:none;width:8px;height:8px;margin:0 4px 3px auto;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:rotate(45deg)}
summary:hover{color:var(--green)}
summary span{color:var(--muted);font-size:12px;font-weight:500;white-space:nowrap}
.perm-details:has(input[checked]:not(:checked),input:checked:not([checked])) summary span{visibility:hidden}
.perm-details[open] summary{border-radius:12px 12px 0 0;border-bottom:1px solid var(--border)}
.perm-details[open] summary::after{transform:rotate(225deg);margin-bottom:-3px}
.perm-group{margin:16px 12px}
.perm-group legend{font-size:13px;color:var(--muted)}
.perm-item{font-size:13px}
.perm-item span{flex:1;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:4px 8px}
.status{text-align:center;padding:8px 0}
.status svg{display:block;margin:0 auto 18px;padding:12px;color:var(--green);background:var(--tint);border-radius:50%}
.status .alert{color:var(--danger);background:var(--danger-bg)}
.detail{margin:20px 0 0;padding:12px 14px;border-radius:10px;border:1px solid var(--border);background:var(--bg);font:13px/1.55 var(--mono);white-space:pre-wrap}
@media (max-width:520px){
  .field input,select{font-size:16px}
  .brand{margin-bottom:20px;font-size:18px}
  .perm-item span{flex-direction:column;align-items:flex-start}
  summary{font-size:13px;padding:12px 10px}
}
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

{{define "brand"}}
<header class="brand">
  <svg width="34" height="30" viewBox="0 0 64 56" fill="none" aria-hidden="true">
    <path d="M18 3C11.4 3 6.2 8.2 6.2 14.8c0 1.8.4 3.5 1.1 5.1C4.5 22.3 3 25.5 3 29.1c0 10.6 13.4 20.6 26.6 24.4a8.7 8.7 0 0 0 4.8 0C47.6 49.7 61 39.7 61 29.1c0-3.6-1.5-6.8-4.3-9.2.7-1.6 1.1-3.3 1.1-5.1C57.8 8.2 52.6 3 46 3c-4.7 0-8.8 2.7-10.7 6.7a18.2 18.2 0 0 0-6.6 0C26.8 5.7 22.7 3 18 3Z" fill="#4D7C0F"/>
    <path d="M18 3.2C11.8 3.2 6.9 8.1 6.9 14.3c0 1.8.4 3.5 1.2 5.1-2.2 2.2-3.3 4.8-3.3 7.7 0 9.6 12.6 18.9 25 22.5a8 8 0 0 0 2.2.3V9.1a18.4 18.4 0 0 0-3.3.4C26.8 5.7 22.7 3.2 18 3.2Z" fill="#84C21E"/>
    <path d="M46 3.2c-4.7 0-8.8 2.5-10.7 6.3a18.4 18.4 0 0 0-3.3-.4v40.8a8 8 0 0 0 2.2-.3c12.4-3.6 25-12.9 25-22.5 0-2.9-1.1-5.5-3.3-7.7.8-1.6 1.2-3.3 1.2-5.1 0-6.2-4.9-11.1-11.1-11.1Z" fill="#77B118"/>
    <circle cx="17.5" cy="15.2" r="7.4" fill="#1F2320"/>
    <circle cx="46.5" cy="15.2" r="7.4" fill="#1F2320"/>
    <circle cx="19.6" cy="12.5" r="2.9" fill="#FFFFFF"/>
    <circle cx="48.6" cy="12.5" r="2.9" fill="#FFFFFF"/>
    <ellipse cx="27.6" cy="24.2" rx="2.1" ry="1.35" transform="rotate(20 27.6 24.2)" fill="#222623"/>
    <ellipse cx="36.4" cy="24.2" rx="2.1" ry="1.35" transform="rotate(-20 36.4 24.2)" fill="#222623"/>
    <path d="M13.5 31.8C19 37.8 45 37.8 50.5 31.8" stroke="#1F2320" stroke-width="3.2" stroke-linecap="round"/>
    <path d="M11.6 33.4c.7-1.6 1.9-2.8 3.6-3.3M52.4 33.4c-.7-1.6-1.9-2.8-3.6-3.3" stroke="#1F2320" stroke-width="2.4" stroke-linecap="round"/>
  </svg>
  Vulnfrog
</header>
{{end}}

{{define "sso"}}
  <a class="btn-sso{{if .DisablePasswordLogin}} primary{{end}}" href="{{.OIDCLoginURL}}">
    <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
      <rect x="4" y="10" width="16" height="11" rx="3"/><path d="M7 10V7a5 5 0 0 1 10 0v3m-5 4v3"/>
    </svg>
    Continue with {{.OIDCDisplayName}}
  </a>
  {{if not .DisablePasswordLogin}}<div class="divider">or</div>{{end}}
{{end}}

{{define "permissions"}}
  <fieldset class="presets">
    <legend>Permission level</legend>
    {{if .ShowReadOnly}}
    <label class="choice preset">
      <input type="radio" name="preset" value="readonly"{{if eq .SelectedPreset "readonly"}} checked{{end}}>
      <span><strong>Read-only Triage</strong> <span class="chip">Recommended</span>
        <small>View hosts, inventory, findings, compliance, crypto posture, and logs. No write or destructive actions.</small>
      </span>
    </label>
    {{end}}
    {{if .ShowOperator}}
    <label class="choice preset">
      <input type="radio" name="preset" value="operator"{{if eq .SelectedPreset "operator"}} checked{{end}}>
      <span><strong>Fleet Operator</strong>
        <small>Enroll and tag hosts, suppress findings, manage webhooks and policy, and export compliance reports. <strong>Excludes</strong> API keys (<code class="scope-token">keys:manage</code>), managing users/roles/workspaces, and host deletion/moves.</small>
      </span>
    </label>
    {{end}}
    <label class="choice preset">
      <input type="radio" name="preset" value="custom"{{if eq .SelectedPreset "custom"}} checked{{end}}>
      <span><strong>Custom permissions</strong>
        <small>Use the exact checkboxes selected below, including admin or destructive scopes if enabled.</small>
      </span>
    </label>
  </fieldset>
  <details class="perm-details">
    <summary>Customize individual permissions <span>{{.SelectedPermCount}} selected</span></summary>
    <p class="hint">Select <strong>Custom permissions</strong> above to apply these checkboxes.</p>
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
  <div class="actions">
    <button class="primary" type="submit" name="decision" value="approve">Authorize</button>
    <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
  </div>
{{end}}

{{define "oauth_login"}}{{template "head" .}}
<main class="card">
  {{template "brand" "Sign in"}}
  <h1>Sign in to Vulnfrog</h1>
  <p class="intro"><bdi class="chip">{{.ClientName}}</bdi> wants to access your Vulnfrog account.</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  {{if .OIDCEnabled}}{{template "sso" .}}{{end}}
  {{if not .DisablePasswordLogin}}
  <form method="post">
    {{range .HiddenFields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
    {{end}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <input type="hidden" name="action" value="login">
    <label class="field">Email<input type="email" name="email" value="{{.Email}}" required autocomplete="username" autofocus></label>
    <label class="field">Password<input type="password" name="password" required autocomplete="current-password"></label>
    <div class="actions"><button class="primary" type="submit">Continue</button></div>
  </form>
  {{end}}
</main>
</body>
</html>
{{end}}

{{define "oauth_consent"}}{{template "head" .}}
<main class="card wide">
  {{template "brand" "MCP & OAuth"}}
  <h1>Authorize <bdi class="chip">{{.ClientName}}</bdi></h1>
  <div class="meta">
    <p>Signed in as <strong>{{.Email}}</strong></p>
    <p class="chip">{{.ScopeSummary}}</p>
  </div>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  <form method="post">
    {{range .HiddenFields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
    {{end}}<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <fieldset>
      <legend>Workspace</legend>
      <div class="workspaces">
        {{if not .WorkspaceLocked}}<label class="choice"><input type="radio" name="workspace_id" value=""{{if eq .SelectedWorkspace ""}} checked{{end}}> All my workspaces</label>{{end}}
        {{range .Workspaces}}<label class="choice"><input type="radio" name="workspace_id" value="{{.ID}}"{{if eq .ID $.SelectedWorkspace}} checked{{end}}> <bdi>{{.Name}}</bdi> <span class="role">{{.Role}}</span></label>
        {{end}}
      </div>
    </fieldset>
    {{if .PermissionGroups}}
    {{template "permissions" .}}
    {{else}}
    {{if not .Error}}<div class="banner" role="alert">Your account does not have any of the requested permissions. Click Deny to cancel.</div>{{end}}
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
<main class="card{{if .LoggedIn}} wide{{end}}">
  {{template "brand" "CLI Login"}}
  <h1>Device login</h1>
  <p class="intro">Enter the code shown in your terminal to connect this device.</p>
  <div class="meta">
    {{if .LoggedIn}}<p>Signed in as <strong>{{.Email}}</strong></p>{{end}}
    {{if .ScopeSummary}}<p class="chip">{{.ScopeSummary}}</p>{{end}}
  </div>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  {{if and .OIDCEnabled (not .LoggedIn)}}{{template "sso" .}}{{end}}
  {{if or .LoggedIn (not .DisablePasswordLogin)}}
  <form method="post" action="/oauth/device/approve">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <label class="field">Code<input name="user_code" value="{{.UserCode}}" placeholder="XXXX-XXXX" required autocapitalize="characters" spellcheck="false" autofocus></label>
    {{if .LoggedIn}}
    {{if .Workspaces}}<label class="field">Workspace<span class="select-wrap"><select name="workspace_id">{{if not .WorkspaceLocked}}<option value="">All my workspaces</option>{{end}}{{range .Workspaces}}<option value="{{.ID}}"{{if eq .ID $.SelectedWorkspace}} selected{{end}}>{{.Name}} ({{.Role}})</option>{{end}}</select></span></label>
    {{end}}
    {{if .PermissionGroups}}
    {{template "permissions" .}}
    {{else}}
    <div class="actions">
      <button class="primary" type="submit" name="decision" value="approve">Authorize</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
    {{end}}
    {{else}}
    <input type="hidden" name="action" value="login">
    <label class="field">Email<input type="email" name="email" value="{{.Email}}" required autocomplete="username"></label>
    <label class="field">Password<input type="password" name="password" required autocomplete="current-password"></label>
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
  {{template "brand" "Workspace Invite"}}
  <h1>Join {{.WorkspaceName}}</h1>
  <p class="intro">You have been invited to join as <span class="chip">{{.Role}}</span> with <strong>{{.Email}}</strong>.</p>
  {{if .Error}}<div class="banner" role="alert">{{.Error}}</div>{{end}}
  <form method="post">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <label class="field">Password<input type="password" name="password" required minlength="8" autocomplete="current-password" aria-describedby="password-hint" autofocus></label>
    <p class="hint" id="password-hint">Choose a password of at least 8 characters, or enter your existing password if you already have an account.</p>
    <div class="actions"><button class="primary" type="submit">Accept invitation</button></div>
  </form>
</main>
</body>
</html>
{{end}}

{{define "oauth_message"}}{{template "head" .}}
<main class="card">
  {{template "brand" "Access status"}}
  <div class="status">
    <svg class="{{if .Failed}}alert{{else}}success{{end}}" width="60" height="60" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="10"/>
      {{if .Failed}}<path d="M12 7v6m0 4v-.2"/>{{else}}<path d="m7.5 12 3 3 6-6"/>{{end}}
    </svg>
    <h1>{{.Heading}}</h1>
    {{if .Message}}<p class="intro">{{.Message}}</p>{{end}}
  </div>
  {{if .Detail}}<pre class="detail">{{.Detail}}</pre>{{end}}
</main>
</body>
</html>
{{end}}
`))
