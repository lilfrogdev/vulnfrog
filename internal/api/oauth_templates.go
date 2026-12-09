package api

import (
	"bytes"
	"html/template"
	"net/http"
)

const (
	tplOAuthLogin   = "oauth_login"
	tplOAuthConsent = "oauth_consent"
	tplOAuthDevice  = "oauth_device"
	tplOAuthInvite  = "oauth_invite"
	tplOAuthMessage = "oauth_message"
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

type oauthConsentView struct {
	Title        string
	ClientName   string
	Email        string
	Scopes       string
	Error        string
	Workspaces   []oauthWorkspaceOption
	HiddenFields []oauthHiddenField
	CSRFToken    string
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

func renderOAuthTemplate(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := oauthTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to render page")
		return
	}
	setOAuthHTMLHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func setOAuthHTMLHeaders(w http.ResponseWriter) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	header.Set("X-Frame-Options", "DENY")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Cache-Control", "no-store")
}

const oauthTemplateCSS = `<style>
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#ffffff;--fg:#111827;--muted:#6b7280;--border:#e2e5ea;--accent:#2563eb;--accent-fg:#ffffff;--danger:#b91c1c;--danger-bg:#fef2f2;--chip:#eef2ff}
@media (prefers-color-scheme:dark){:root{--bg:#0b0d12;--card:#151922;--fg:#e5e7eb;--muted:#9ca3af;--border:#2a2f3a;--accent:#3b82f6;--accent-fg:#ffffff;--danger:#f87171;--danger-bg:#2a1416;--chip:#1e2538}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:420px;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:28px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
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
.actions{display:flex;gap:10px;margin-top:20px}
button{flex:1;padding:11px 14px;border-radius:9px;border:1px solid transparent;font:inherit;font-weight:600;cursor:pointer}
button.primary{background:var(--accent);color:var(--accent-fg)}
button.ghost{background:transparent;border-color:var(--border);color:inherit}
button:hover{opacity:.92}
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
      <label class="choice"><input type="radio" name="workspace_id" value="" checked> All my workspaces</label>
      {{range .Workspaces}}<label class="choice"><input type="radio" name="workspace_id" value="{{.ID}}"> {{.Name}} <span class="muted">({{.Role}})</span></label>
      {{end}}
    </fieldset>
    <div class="actions">
      <button class="primary" type="submit" name="decision" value="approve">Approve</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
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
    {{else}}
    <label>Email<input type="email" name="email" value="{{.Email}}" required autocomplete="username"></label>
    <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
    {{end}}
    {{if .Workspaces}}<label>Workspace<select name="workspace_id"><option value="">All my workspaces</option>{{range .Workspaces}}<option value="{{.ID}}">{{.Name}} ({{.Role}})</option>{{end}}</select></label>
    {{end}}
    <div class="actions">
      <button class="primary" type="submit" name="decision" value="approve">Approve</button>
      <button class="ghost" type="submit" name="decision" value="deny">Deny</button>
    </div>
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
