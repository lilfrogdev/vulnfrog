package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

var urlCredsPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@"']+[@]`)

func redactURLCredentials(s string) string {
	return urlCredsPattern.ReplaceAllString(s, `${1}<redacted>@`)
}

const doctorBundleNotice = "Zero telemetry: this report was generated locally and never uploaded. Review before pasting into a GitHub Issue."

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

type doctorConfigInfo struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	FileMode   string `json:"file_mode,omitempty"`
	ConfigMode string `json:"config_mode"`
	ServerURL  string `json:"server_url,omitempty"`
	Workspace  string `json:"workspace,omitempty"`
	AuthMode   string `json:"auth_mode"`
	APIKey     string `json:"api_key,omitempty"`
}

type doctorEnvInfo struct {
	ServerURLSet bool `json:"server_url_set"`
	APIKeySet    bool `json:"api_key_set"`
	WorkspaceSet bool `json:"workspace_set"`
}

type doctorTLSInfo struct {
	Version string `json:"version"`
	Curve   string `json:"curve"`
	PQC     bool   `json:"pqc"`
}

type doctorRateLimitInfo struct {
	Limit     string `json:"limit,omitempty"`
	Remaining string `json:"remaining,omitempty"`
	Reset     string `json:"reset,omitempty"`
}

type doctorServerInfo struct {
	Ready             *bool                `json:"ready,omitempty"`
	ReadinessReasons  []string             `json:"readiness_reasons,omitempty"`
	EvidenceLevel     string               `json:"evidence_level,omitempty"`
	AnalysisPending   int                  `json:"analysis_pending,omitempty"`
	AnalysisFailed    int                  `json:"analysis_failed,omitempty"`
	AdvisoryStatus    string               `json:"advisory_status,omitempty"`
	OutboxPending     int                  `json:"outbox_pending,omitempty"`
	OutboxDeadLetter  int                  `json:"outbox_dead_letter,omitempty"`
	LogUploadPending  int                  `json:"log_upload_pending,omitempty"`
	LogUploadFailed   int                  `json:"log_upload_failed,omitempty"`
	URL               string               `json:"url"`
	Version           string               `json:"version,omitempty"`
	Mode              string               `json:"mode,omitempty"`
	LogDriver         string               `json:"log_driver,omitempty"`
	LogRetentionDays  *int                 `json:"log_retention_days,omitempty"`
	FIPSBuild         bool                 `json:"fips_build"`
	FIPSEnabled       *bool                `json:"fips_enabled,omitempty"`
	FIPSEnforced      *bool                `json:"fips_enforced,omitempty"`
	FIPSModuleVersion string               `json:"fips_module_version,omitempty"`
	AirgapMode        bool                 `json:"airgap_mode"`
	OIDCEnabled       bool                 `json:"oidc_enabled,omitempty"`
	OIDCDisplayName   string               `json:"oidc_display_name,omitempty"`
	TLSMode           string               `json:"tls_mode,omitempty"`
	TLS               *doctorTLSInfo       `json:"tls,omitempty"`
	RateLimit         *doctorRateLimitInfo `json:"rate_limit,omitempty"`
}

type doctorAuthInfo struct {
	Kind          string `json:"kind"`
	ID            string `json:"id,omitempty"`
	UserID        string `json:"user_id,omitempty"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
	WorkspaceID   string `json:"workspace_id,omitempty"`
	Role          string `json:"role,omitempty"`
	Permissions   int    `json:"permissions"`
	AllWorkspaces bool   `json:"all_workspaces"`
}

type doctorFleetInfo struct {
	EvidenceLevel   string   `json:"evidence_level,omitempty"`
	ObservedHosts   int      `json:"observed_hosts,omitempty"`
	StaleHosts      int      `json:"stale_hosts,omitempty"`
	CollectorGaps   int      `json:"collector_gaps,omitempty"`
	AnalysisPending int      `json:"analysis_pending,omitempty"`
	AnalysisFailed  int      `json:"analysis_failed,omitempty"`
	EvidenceReasons []string `json:"evidence_reasons,omitempty"`
	Hosts           int      `json:"hosts"`
	Online          int      `json:"online"`
	Offline         int      `json:"offline"`
	Drifted         int      `json:"drifted"`
	Outdated        int      `json:"outdated,omitempty"`
	ActiveSensors   int      `json:"active_sensors"`
	DriftHosts      []string `json:"drift_hosts,omitempty"`
	OutdatedHosts   []string `json:"outdated_hosts,omitempty"`
}

type doctorMCPInfo struct {
	URL             string `json:"url"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	ServerName      string `json:"server_name,omitempty"`
	ServerVersion   string `json:"server_version,omitempty"`
	Ready           bool   `json:"ready"`
}

type doctorReport struct {
	Checks []doctorCheck
	Config doctorConfigInfo
	Env    doctorEnvInfo
	Server *doctorServerInfo
	Auth   *doctorAuthInfo
	Fleet  *doctorFleetInfo
	MCP    *doctorMCPInfo
}

type doctorCLIInfo struct {
	Version           string `json:"version"`
	Commit            string `json:"commit"`
	BuildDate         string `json:"build_date"`
	FIPS              bool   `json:"fips"`
	FIPSEnabled       bool   `json:"fips_enabled"`
	FIPSEnforced      bool   `json:"fips_enforced"`
	FIPSModuleVersion string `json:"fips_module_version"`
}

type doctorRuntimeInfo struct {
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

type doctorBundle struct {
	Notice      string            `json:"notice"`
	CLI         doctorCLIInfo     `json:"cli"`
	Runtime     doctorRuntimeInfo `json:"runtime"`
	Config      doctorConfigInfo  `json:"config"`
	Environment doctorEnvInfo     `json:"environment"`
	Server      *doctorServerInfo `json:"server,omitempty"`
	Auth        *doctorAuthInfo   `json:"auth,omitempty"`
	Fleet       *doctorFleetInfo  `json:"fleet,omitempty"`
	MCP         *doctorMCPInfo    `json:"mcp,omitempty"`
	Checks      []doctorCheck     `json:"checks"`
}

func (a *cliApp) cmdDoctor(args []string, g globalFlags) int {
	p := a.newParser("doctor", &g)
	bundle := p.fs.Bool("bundle", false, "print a redacted diagnostic report safe to paste into a GitHub Issue")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("doctor takes no arguments")
	}

	report := &doctorReport{
		Config: doctorConfigInfo{ConfigMode: "environment", AuthMode: "none"},
		Env: doctorEnvInfo{
			ServerURLSet: strings.TrimSpace(os.Getenv("VULNFROG_URL")) != "",
			APIKeySet:    strings.TrimSpace(os.Getenv("VULNFROG_API_KEY")) != "",
			WorkspaceSet: strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE")) != "",
		},
	}
	cfg := a.doctorConfigCheck(g, report)
	reachable, health := a.doctorHealthCheck(cfg, report)
	authOK, client := a.doctorAuthCheck(g, reachable, report)
	if authOK {
		a.doctorFleetCheck(client, health, report)
		a.doctorMCPCheck(client, report)
	}

	if *bundle {
		if g.JSON {
			if err := writeJSONOut(a.stdout, report.bundle()); err != nil {
				return a.errf("%v", err)
			}
			return 0
		}
		writeDoctorBundle(a.stdout, report)
		return 0
	}

	if g.JSON {
		if err := writeJSONOut(a.stdout, report.bundle()); err != nil {
			return a.errf("%v", err)
		}
	} else {
		writeDoctorText(a.stdout, report, a.useColor())
	}
	for _, check := range report.Checks {
		if check.Status == "fail" {
			return 1
		}
	}
	return 0
}

func (a *cliApp) doctorConfigCheck(g globalFlags, r *doctorReport) CLIConfig {
	check := doctorCheck{Name: "CLI Config & Permissions", Status: "pass"}
	path, err := a.effectiveConfigPath()
	if err != nil {
		check.Status = "fail"
		check.Summary = "cannot resolve config path"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "set XDG_CONFIG_HOME or HOME so Vulnfrog can locate its config"
		r.Checks = append(r.Checks, check)
		return CLIConfig{}
	}
	r.Config.Path = path

	var perms os.FileMode
	if info, statErr := os.Stat(path); statErr == nil {
		r.Config.Exists = true
		r.Config.ConfigMode = "file"
		perms = info.Mode().Perm()
		r.Config.FileMode = fmt.Sprintf("%04o", perms)
		if perms&0o077 != 0 {
			check.Status = "warn"
			check.Summary = "config file is accessible to other users"
			check.Detail = fmt.Sprintf("%s has mode %04o", path, perms)
			check.Hint = fmt.Sprintf("chmod 600 %s", path)
		}
	}

	cfg, resolveErr := a.resolve(g)
	if resolveErr != nil {
		check.Status = "fail"
		check.Summary = "cannot load CLI config"
		check.Detail = redactURLCredentials(resolveErr.Error())
		check.Hint = fmt.Sprintf("fix or remove %s", path)
		r.Checks = append(r.Checks, check)
		return CLIConfig{}
	}

	r.Config.ServerURL = redactServerURL(cfg.ServerURL)
	r.Config.Workspace = cfg.Workspace
	switch {
	case strings.TrimSpace(cfg.APIKey) != "":
		r.Config.AuthMode = "api_key"
		r.Config.APIKey = "<redacted>"
	case strings.TrimSpace(cfg.AccessToken) != "" || strings.TrimSpace(cfg.RefreshToken) != "":
		r.Config.AuthMode = "oauth"
	default:
		r.Config.AuthMode = "none"
	}

	if strings.TrimSpace(cfg.ServerURL) == "" {
		check.Status = "fail"
		check.Summary = "no server URL configured"
		check.Hint = "run 'vulnfrog login <server-url>' or set VULNFROG_URL"
		r.Checks = append(r.Checks, check)
		return cfg
	}

	if check.Status == "pass" {
		check.Summary = fmt.Sprintf("config ok for %s", redactServerURL(cfg.ServerURL))
		check.Detail = fmt.Sprintf("path: %s", path)
		if r.Config.Exists {
			check.Detail = fmt.Sprintf("path: %s (mode %s)", path, r.Config.FileMode)
		}
	}
	if check.Detail == "" {
		check.Detail = fmt.Sprintf("path: %s", path)
	}
	r.Checks = append(r.Checks, check)
	return cfg
}

func (a *cliApp) doctorHealthCheck(cfg CLIConfig, r *doctorReport) (bool, HealthResponse) {
	check := doctorCheck{Name: "Server Health, TLS/PQC & Rate Limiting", Status: "skip", Summary: "no server URL configured"}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}
	if err := validateServerURL(cfg.ServerURL); err != nil {
		check.Status = "fail"
		check.Summary = "invalid server URL"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "run 'vulnfrog login <server-url>' with an http:// or https:// URL"
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}

	info := &doctorServerInfo{URL: redactServerURL(cfg.ServerURL)}
	r.Server = info
	healthURL := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/health"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		check.Status = "fail"
		check.Summary = "cannot build health request"
		check.Detail = redactURLCredentials(err.Error())
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}
	req.Header.Set("Accept", "application/json")

	tlsMinVer, err := netutil.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		check.Status = "fail"
		check.Summary = "invalid client TLS min version"
		check.Detail = redactURLCredentials(err.Error())
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}

	resp, err := a.doctorHTTPClient(tlsMinVer).Do(req)
	if err != nil {
		check.Status = "fail"
		check.Summary = "server is not reachable"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "check that 'vulnfrog serve' is running and the server URL is correct"
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if readErr != nil {
		check.Status = "fail"
		check.Summary = "cannot read health response"
		check.Detail = readErr.Error()
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		check.Status = "fail"
		check.Summary = fmt.Sprintf("server returned HTTP %d", resp.StatusCode)
		check.Detail = strings.TrimSpace(string(body))
		check.Hint = "verify the reverse proxy or server is healthy"
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}

	var health HealthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		check.Status = "fail"
		check.Summary = "server returned an invalid health payload"
		check.Detail = redactURLCredentials(err.Error())
		r.Checks = append(r.Checks, check)
		return false, HealthResponse{}
	}

	info.Version = health.Version
	info.OutboxPending = health.OutboxPending
	info.OutboxDeadLetter = health.OutboxDeadLetter
	info.LogUploadPending = health.LogUploadPending
	info.LogUploadFailed = health.LogUploadFailed
	info.Ready = health.Ready
	info.ReadinessReasons = health.ReadinessReasons
	info.EvidenceLevel = health.EvidenceLevel
	info.AnalysisPending = health.AnalysisPending
	info.AnalysisFailed = health.AnalysisFailed
	info.AdvisoryStatus = health.AdvisoryStatus
	info.Mode = health.Mode
	info.LogDriver = health.LogDriver
	info.LogRetentionDays = health.LogRetentionDays
	info.FIPSBuild = health.FIPSBuild
	info.FIPSEnabled = health.FIPSEnabled
	info.FIPSEnforced = health.FIPSEnforced
	info.FIPSModuleVersion = health.FIPSModuleVersion
	info.AirgapMode = health.AirgapMode
	info.OIDCEnabled = health.OIDCEnabled
	info.OIDCDisplayName = health.OIDCDisplayName
	info.TLSMode = health.TLSMode
	info.RateLimit = &doctorRateLimitInfo{
		Limit:     strings.TrimSpace(resp.Header.Get("X-RateLimit-Limit")),
		Remaining: strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")),
		Reset:     strings.TrimSpace(resp.Header.Get("X-RateLimit-Reset")),
	}
	if resp.TLS != nil {
		info.TLS = &doctorTLSInfo{
			Version: netutil.TLSVersionName(resp.TLS.Version),
			Curve:   netutil.CurveName(resp.TLS.CurveID),
			PQC:     netutil.IsPQCCurve(resp.TLS.CurveID),
		}
	}

	check.Status = "pass"
	switch {
	case info.TLS != nil:
		check.Summary = fmt.Sprintf("server %s over %s (%s, PQC=%t)", health.Version, info.TLS.Version, info.TLS.Curve, info.TLS.PQC)
	case isLoopbackServer(cfg.ServerURL):
		check.Summary = fmt.Sprintf("server %s reachable over loopback HTTP", health.Version)
	default:
		check.Status = "warn"
		check.Summary = fmt.Sprintf("server %s reachable over plaintext HTTP", health.Version)
		check.Hint = "put HTTPS in front of the server (reverse proxy or TLS listener)"
	}

	details := []string{fmt.Sprintf("mode: %s", valueOrDash(health.Mode)), fmt.Sprintf("log driver: %s", valueOrDash(health.LogDriver))}
	if health.OutboxPending > 0 {
		details = append(details, fmt.Sprintf("outbox_pending: %d", health.OutboxPending))
	}
	if health.OutboxDeadLetter > 0 {
		details = append(details, fmt.Sprintf("outbox_dead_letter: %d", health.OutboxDeadLetter))
	}
	if health.LogUploadPending > 0 {
		details = append(details, fmt.Sprintf("log_upload_pending: %d", health.LogUploadPending))
	}
	if health.LogUploadFailed > 0 {
		details = append(details, fmt.Sprintf("log_upload_failed: %d", health.LogUploadFailed))
	}
	if health.OutboxDeadLetter > 0 || health.LogUploadFailed > 0 {
		check.Status = "warn"
		check.Summary += "; delivery failures detected"
	}
	if health.AdvisoryStatus != "" {
		details = append(details, "advisory_status: "+health.AdvisoryStatus)
	}
	if health.EvidenceLevel != "" {
		details = append(details, "evidence_level: "+health.EvidenceLevel)
	}
	if health.AnalysisPending > 0 {
		details = append(details, fmt.Sprintf("analysis_pending: %d", health.AnalysisPending))
	}
	if health.AnalysisFailed > 0 {
		details = append(details, fmt.Sprintf("analysis_failed: %d", health.AnalysisFailed))
		check.Status = "warn"
		check.Summary += "; analysis failures detected"
	}
	if health.Ready != nil && !*health.Ready {
		check.Status = "warn"
		check.Summary += "; server not ready"
		details = append(details, health.ReadinessReasons...)
	}
	if health.LogRetentionDays != nil {
		details = append(details, fmt.Sprintf("retention: %s", formatRetentionDays(health.LogRetentionDays)))
	}
	details = append(details, fmt.Sprintf("fips_build: %t", health.FIPSBuild))
	if health.FIPSEnabled != nil {
		details = append(details, fmt.Sprintf("fips_enabled: %t", *health.FIPSEnabled))
	}
	if health.FIPSEnforced != nil {
		details = append(details, fmt.Sprintf("fips_enforced: %t", *health.FIPSEnforced))
	}
	if health.FIPSModuleVersion != "" {
		details = append(details, fmt.Sprintf("fips_module_version: %s", health.FIPSModuleVersion))
	}
	if health.AirgapMode {
		details = append(details, "airgap_mode: true")
	}
	if health.OIDCEnabled {
		details = append(details, fmt.Sprintf("sso: %s", valueOrDash(health.OIDCDisplayName)))
	}
	if health.TLSMode != "" {
		details = append(details, fmt.Sprintf("tls_mode: %s", health.TLSMode))
	}
	if rl := info.RateLimit; rl != nil && (rl.Limit != "" || rl.Remaining != "" || rl.Reset != "") {
		rlText := fmt.Sprintf("rate limit: %s/%s remaining", valueOrDash(rl.Remaining), valueOrDash(rl.Limit))
		if rl.Reset != "" {
			rlText += fmt.Sprintf(", reset %s", rl.Reset)
		}
		details = append(details, rlText)
	}
	check.Detail = strings.Join(details, ", ")
	r.Checks = append(r.Checks, check)
	return true, health
}

func (a *cliApp) doctorAuthCheck(g globalFlags, reachable bool, r *doctorReport) (bool, *hubClient) {
	check := doctorCheck{Name: "Authentication (/api/v1/auth/me)", Status: "skip", Summary: "server is not reachable"}
	if !reachable {
		r.Checks = append(r.Checks, check)
		return false, nil
	}

	client, _, err := a.client(g)
	if err != nil {
		check.Status = "fail"
		check.Summary = "cannot create an authenticated client"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "run 'vulnfrog login <server-url>' or set VULNFROG_API_KEY"
		r.Checks = append(r.Checks, check)
		return false, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	me, err := client.AuthMe(ctx)
	if err != nil {
		check.Status = "fail"
		check.Summary = "not authenticated"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "run 'vulnfrog login <server-url>' or set VULNFROG_API_KEY"
		r.Checks = append(r.Checks, check)
		return false, nil
	}

	p := me.Principal
	r.Auth = &doctorAuthInfo{
		Kind:          p.Kind,
		ID:            p.ID,
		UserID:        p.UserID,
		Email:         p.Email,
		Name:          p.Name,
		WorkspaceID:   p.WorkspaceID,
		Role:          p.Role,
		Permissions:   len(p.Permissions),
		AllWorkspaces: p.AllWorkspaces,
	}

	who := strings.TrimSpace(p.Kind)
	for _, label := range []string{p.Email, p.Name, p.ID} {
		if strings.TrimSpace(label) != "" {
			who += " " + strings.TrimSpace(label)
			break
		}
	}
	if strings.TrimSpace(who) == "" {
		who = "principal"
	}
	check.Status = "pass"
	check.Summary = "authenticated as " + who

	details := []string{fmt.Sprintf("workspace: %s", valueOrDash(p.WorkspaceID))}
	if p.Role != "" {
		details = append(details, fmt.Sprintf("role: %s", p.Role))
	}
	details = append(details, fmt.Sprintf("permissions: %d", len(p.Permissions)))
	if p.AllWorkspaces {
		details = append(details, "all workspaces: true")
	}
	check.Detail = strings.Join(details, ", ")
	r.Checks = append(r.Checks, check)
	return true, client
}

func (a *cliApp) doctorFleetCheck(client *hubClient, health HealthResponse, r *doctorReport) {
	check := doctorCheck{Name: "Fleet Status (Online, Version Drift & eBPF)", Status: "skip", Summary: "authentication did not pass"}
	if client == nil {
		r.Checks = append(r.Checks, check)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	overview, err := client.Overview(ctx)
	if err != nil {
		check.Status = "warn"
		check.Summary = "cannot load the fleet overview"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "ensure the credential has host read permission"
		r.Checks = append(r.Checks, check)
		return
	}

	fleet := &doctorFleetInfo{
		Hosts:   overview.HostCount,
		Online:  overview.OnlineHosts,
		Offline: overview.OfflineHosts,
	}
	if fleet.Hosts == 0 {
		fleet.Hosts = len(overview.Hosts)
	}
	drifted := collectVersionDrift(overview.Hosts, health.Version)
	fleet.Drifted = len(drifted)
	for _, host := range drifted {
		fleet.DriftHosts = append(fleet.DriftHosts, fmt.Sprintf("%s=%s", host.Hostname, host.AgentVersion))
		if host.Outdated {
			fleet.Outdated++
			fleet.OutdatedHosts = append(fleet.OutdatedHosts, fmt.Sprintf("%s=%s", host.Hostname, host.AgentVersion))
		}
	}
	if rt, rtErr := client.RuntimeSummary(ctx, ""); rtErr == nil {
		fleet.ActiveSensors = rt.ActiveSensors
	}
	r.Fleet = fleet

	check.Status = "pass"
	check.Summary = fmt.Sprintf("%d online / %d offline / %d total, %d drifted, %d eBPF sensors",
		fleet.Online, fleet.Offline, fleet.Hosts, fleet.Drifted, fleet.ActiveSensors)
	if fleet.Offline > 0 {
		check.Status = "warn"
		check.Detail = fmt.Sprintf("%d host(s) offline", fleet.Offline)
	}
	if fleet.Drifted > 0 {
		check.Status = "warn"
		if check.Detail != "" {
			check.Detail += "; "
		}
		if fleet.Outdated > 0 {
			check.Detail += fmt.Sprintf("%d host(s) differ from server %s (%d outdated)", fleet.Drifted, normalizeVersion(health.Version), fleet.Outdated)
			check.Hint = "run 'vulnfrog-agent upgrade --from-server --restart' on outdated hosts (or enable vulnfrog-agent-upgrade.timer)"
		} else {
			check.Detail += fmt.Sprintf("%d host(s) differ from server %s", fleet.Drifted, normalizeVersion(health.Version))
		}
	}
	if e := overview.EvidenceConfidence; e != nil {
		fleet.EvidenceLevel = e.Level
		fleet.ObservedHosts = e.ObservedHosts
		fleet.StaleHosts = e.StaleHosts
		fleet.CollectorGaps = e.CollectorGaps
		fleet.AnalysisPending = e.AnalysisPending
		fleet.AnalysisFailed = e.AnalysisFailed
		fleet.EvidenceReasons = e.Reasons
		check.Summary += ", evidence " + e.Level
		if e.Level == "degraded" || e.Level == "low" || (e.Level == "insufficient" && e.TotalHosts > 0) {
			check.Status = "warn"
			if check.Detail != "" && len(e.Reasons) > 0 {
				check.Detail += "; "
			}
			check.Detail += strings.Join(e.Reasons, "; ")
		}
	}
	r.Checks = append(r.Checks, check)
}

func (a *cliApp) doctorMCPCheck(client *hubClient, r *doctorReport) {
	check := doctorCheck{Name: "MCP Endpoint (/mcp)", Status: "skip", Summary: "authentication did not pass"}
	if client == nil {
		r.Checks = append(r.Checks, check)
		return
	}

	baseURL, _, _, _ := client.authSnapshot()
	info := &doctorMCPInfo{URL: redactServerURL(baseURL) + "/mcp"}
	r.MCP = info

	payload := []byte(fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"vulnfrog-doctor","version":%q}}}`,
		version.Version,
	))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	status, body, contentType, _, err := client.mcpPost(ctx, "", payload)
	if err != nil {
		check.Status = "fail"
		check.Summary = "MCP endpoint is not reachable"
		check.Detail = redactURLCredentials(err.Error())
		check.Hint = "verify the server URL and that /mcp is proxied by your reverse proxy"
		r.Checks = append(r.Checks, check)
		return
	}
	if status != http.StatusOK {
		check.Status = "fail"
		check.Summary = fmt.Sprintf("MCP endpoint returned HTTP %d", status)
		check.Detail = redactURLCredentials(strings.TrimSpace(string(body)))
		check.Hint = "ensure the credential can access MCP and the proxy forwards Authorization headers"
		r.Checks = append(r.Checks, check)
		return
	}

	init, parseErr := parseMCPInitialize(body, contentType)
	if parseErr != nil {
		check.Status = "fail"
		check.Summary = "MCP endpoint returned an invalid initialize response"
		check.Detail = redactURLCredentials(parseErr.Error())
		check.Hint = "verify the server version supports Streamable HTTP MCP at /mcp"
		r.Checks = append(r.Checks, check)
		return
	}
	if init.Error != nil {
		check.Status = "fail"
		check.Summary = "MCP endpoint returned a JSON-RPC error"
		check.Detail = redactURLCredentials(fmt.Sprintf("code %d: %s", init.Error.Code, init.Error.Message))
		check.Hint = "check server logs and that the MCP route is enabled"
		r.Checks = append(r.Checks, check)
		return
	}
	if strings.TrimSpace(init.Result.ServerInfo.Name) == "" || strings.TrimSpace(init.Result.ProtocolVersion) == "" {
		check.Status = "fail"
		check.Summary = "MCP initialize response is missing serverInfo or protocolVersion"
		check.Detail = redactURLCredentials(strings.TrimSpace(string(body)))
		check.Hint = "verify the server is a Vulnfrog release that serves /mcp"
		r.Checks = append(r.Checks, check)
		return
	}

	info.ProtocolVersion = init.Result.ProtocolVersion
	info.ServerName = init.Result.ServerInfo.Name
	info.ServerVersion = init.Result.ServerInfo.Version
	info.Ready = true
	check.Status = "pass"
	check.Summary = fmt.Sprintf("ready (%s %s, protocol %s)", info.ServerName, valueOrDash(info.ServerVersion), info.ProtocolVersion)
	check.Detail = fmt.Sprintf("url: %s", info.URL)
	r.Checks = append(r.Checks, check)
}

type mcpInitializeResponse struct {
	Result struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseMCPInitialize(body []byte, contentType string) (*mcpInitializeResponse, error) {
	candidates := make([][]byte, 0, 2)
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			if data := strings.TrimSpace(strings.TrimPrefix(line, "data:")); data != "" {
				candidates = append(candidates, []byte(data))
			}
		}
	}
	candidates = append(candidates, body)
	var lastErr error
	var fallback *mcpInitializeResponse
	for _, candidate := range candidates {
		if len(candidate) == 0 {
			continue
		}
		var resp mcpInitializeResponse
		if err := json.Unmarshal(candidate, &resp); err != nil {
			lastErr = err
			continue
		}
		if resp.Error != nil || strings.TrimSpace(resp.Result.ServerInfo.Name) != "" || strings.TrimSpace(resp.Result.ProtocolVersion) != "" {
			return &resp, nil
		}
		if fallback == nil {
			copyResp := resp
			fallback = &copyResp
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	if lastErr == nil {
		lastErr = errors.New("empty response body")
	}
	return nil, lastErr
}

func (a *cliApp) doctorHTTPClient(tlsMinVersion ...uint16) *http.Client {
	if a.httpClient != nil {
		return a.httpClient
	}
	minVer := uint16(tls.VersionTLS12)
	if len(tlsMinVersion) > 0 {
		minVer = tlsMinVersion[0]
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: netutil.ClientTLSConfigWithMinVersion(minVer)},
	}
}

func (r *doctorReport) bundle() doctorBundle {
	checks := make([]doctorCheck, len(r.Checks))
	for i, c := range r.Checks {
		c.Summary = redactURLCredentials(c.Summary)
		c.Detail = redactURLCredentials(c.Detail)
		checks[i] = c
	}
	return doctorBundle{
		Notice: doctorBundleNotice,
		CLI: doctorCLIInfo{
			Version:           version.Version,
			Commit:            version.Commit,
			BuildDate:         version.BuildDate,
			FIPS:              version.IsFIPS(),
			FIPSEnabled:       version.FIPSEnabled(),
			FIPSEnforced:      version.FIPSEnforced(),
			FIPSModuleVersion: version.FIPSModuleVersion(),
		},
		Runtime: doctorRuntimeInfo{
			GoVersion: runtime.Version(),
			OS:        runtime.GOOS,
			Arch:      runtime.GOARCH,
		},
		Config:      r.Config,
		Environment: r.Env,
		Server:      r.Server,
		Auth:        r.Auth,
		Fleet:       r.Fleet,
		MCP:         r.MCP,
		Checks:      checks,
	}
}

func writeDoctorText(w io.Writer, report *doctorReport, color bool) {
	fmt.Fprintln(w, "Vulnfrog doctor")
	fmt.Fprintln(w)
	counts := map[string]int{}
	for _, check := range report.Checks {
		counts[check.Status]++
		label := "[" + strings.ToUpper(check.Status) + "]"
		if color {
			label = colorDoctorStatus(check.Status) + label + "\x1b[0m"
		}
		fmt.Fprintf(w, "%s %s\n", label, check.Name)
		if check.Summary != "" {
			fmt.Fprintf(w, "  %s\n", check.Summary)
		}
		for _, line := range splitDetailLines(check.Detail) {
			fmt.Fprintf(w, "  %s\n", line)
		}
		if check.Hint != "" {
			fmt.Fprintf(w, "  hint: %s\n", check.Hint)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%d passed, %d warnings, %d failed, %d skipped\n",
		counts["pass"], counts["warn"], counts["fail"], counts["skip"])
}

func writeDoctorBundle(w io.Writer, report *doctorReport) {
	fmt.Fprintln(w, "# Vulnfrog diagnostic bundle")
	fmt.Fprintln(w)
	fmt.Fprintln(w, doctorBundleNotice)
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## CLI")
	fmt.Fprintf(w, "- version: %s\n", version.Version)
	fmt.Fprintf(w, "- commit: %s\n", version.Commit)
	fmt.Fprintf(w, "- build date: %s\n", version.BuildDate)
	fmt.Fprintf(w, "- fips: %t\n", version.IsFIPS())
	fmt.Fprintf(w, "- fips_enabled: %t\n", version.FIPSEnabled())
	fmt.Fprintf(w, "- fips_enforced: %t\n", version.FIPSEnforced())
	fmt.Fprintf(w, "- fips_module_version: %s\n", version.FIPSModuleVersion())
	fmt.Fprintf(w, "- go: %s\n", runtime.Version())
	fmt.Fprintf(w, "- platform: %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## Config")
	fmt.Fprintf(w, "- path: %s\n", valueOrDash(report.Config.Path))
	fmt.Fprintf(w, "- config_mode: %s\n", report.Config.ConfigMode)
	fmt.Fprintf(w, "- server_url: %s\n", valueOrDash(report.Config.ServerURL))
	fmt.Fprintf(w, "- workspace: %s\n", valueOrDash(report.Config.Workspace))
	fmt.Fprintf(w, "- auth_mode: %s\n", report.Config.AuthMode)
	if report.Config.APIKey != "" {
		fmt.Fprintf(w, "- api_key: %s\n", report.Config.APIKey)
	} else {
		fmt.Fprintln(w, "- api_key: not set")
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## Environment")
	fmt.Fprintf(w, "- VULNFROG_URL: %s\n", setLabel(report.Env.ServerURLSet))
	fmt.Fprintf(w, "- VULNFROG_API_KEY: %s\n", setLabel(report.Env.APIKeySet))
	fmt.Fprintf(w, "- VULNFROG_WORKSPACE: %s\n", setLabel(report.Env.WorkspaceSet))
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## Server")
	if report.Server == nil {
		fmt.Fprintln(w, "- not checked")
	} else {
		fmt.Fprintf(w, "- url: %s\n", valueOrDash(report.Server.URL))
		fmt.Fprintf(w, "- version: %s\n", valueOrDash(report.Server.Version))
		fmt.Fprintf(w, "- mode: %s\n", valueOrDash(report.Server.Mode))
		s := report.Server
		if s.Ready != nil {
			fmt.Fprintf(w, "- ready: %t\n", *s.Ready)
		}
		if s.EvidenceLevel != "" {
			fmt.Fprintf(w, "- evidence_level: %s\n", s.EvidenceLevel)
		}
		if s.AdvisoryStatus != "" {
			fmt.Fprintf(w, "- advisory_status: %s\n", s.AdvisoryStatus)
		}
		if s.Ready != nil || s.EvidenceLevel != "" || s.AnalysisPending > 0 || s.AnalysisFailed > 0 {
			fmt.Fprintf(w, "- analysis_pending: %d\n- analysis_failed: %d\n", s.AnalysisPending, s.AnalysisFailed)
		}
		if report.Server.TLSMode != "" {
			fmt.Fprintf(w, "- tls_mode: %s\n", report.Server.TLSMode)
		}
		fmt.Fprintf(w, "- log_driver: %s\n", valueOrDash(report.Server.LogDriver))
		if report.Server.LogRetentionDays != nil {
			fmt.Fprintf(w, "- log_retention: %s\n", formatRetentionDays(report.Server.LogRetentionDays))
		}
		fmt.Fprintf(w, "- fips_build: %t\n", report.Server.FIPSBuild)
		if report.Server.FIPSEnabled != nil {
			fmt.Fprintf(w, "- fips_enabled: %t\n", *report.Server.FIPSEnabled)
		}
		if report.Server.FIPSEnforced != nil {
			fmt.Fprintf(w, "- fips_enforced: %t\n", *report.Server.FIPSEnforced)
		}
		if report.Server.FIPSModuleVersion != "" {
			fmt.Fprintf(w, "- fips_module_version: %s\n", report.Server.FIPSModuleVersion)
		}
		fmt.Fprintf(w, "- airgap_mode: %t\n", report.Server.AirgapMode)
		if report.Server.OIDCEnabled {
			fmt.Fprintf(w, "- sso: enabled (%s)\n", valueOrDash(report.Server.OIDCDisplayName))
		} else {
			fmt.Fprintln(w, "- sso: disabled")
		}
		if tlsInfo := report.Server.TLS; tlsInfo != nil {
			fmt.Fprintf(w, "- tls: %s (%s, PQC=%t)\n", tlsInfo.Version, tlsInfo.Curve, tlsInfo.PQC)
		} else {
			fmt.Fprintln(w, "- tls: none (plaintext HTTP)")
		}
		if rl := report.Server.RateLimit; rl != nil && (rl.Limit != "" || rl.Remaining != "" || rl.Reset != "") {
			if rl.Reset != "" {
				fmt.Fprintf(w, "- rate_limit: limit=%s remaining=%s reset=%s\n",
					valueOrDash(rl.Limit), valueOrDash(rl.Remaining), rl.Reset)
			} else {
				fmt.Fprintf(w, "- rate_limit: limit=%s remaining=%s\n",
					valueOrDash(rl.Limit), valueOrDash(rl.Remaining))
			}
		}
	}
	fmt.Fprintln(w)

	if report.Auth != nil {
		fmt.Fprintln(w, "## Authentication")
		fmt.Fprintf(w, "- kind: %s\n", valueOrDash(report.Auth.Kind))
		fmt.Fprintf(w, "- workspace: %s\n", valueOrDash(report.Auth.WorkspaceID))
		fmt.Fprintf(w, "- role: %s\n", valueOrDash(report.Auth.Role))
		fmt.Fprintf(w, "- permissions: %d\n", report.Auth.Permissions)
		fmt.Fprintf(w, "- all_workspaces: %t\n", report.Auth.AllWorkspaces)
		fmt.Fprintln(w)
	}

	if report.Fleet != nil {
		fmt.Fprintln(w, "## Fleet")
		if f := report.Fleet; f.EvidenceLevel != "" {
			fmt.Fprintf(w, "- evidence_level: %s (%d observed, %d stale, %d collector gaps)\n", f.EvidenceLevel, f.ObservedHosts, f.StaleHosts, f.CollectorGaps)
		}
		fmt.Fprintf(w, "- hosts: %d (online %d, offline %d)\n", report.Fleet.Hosts, report.Fleet.Online, report.Fleet.Offline)
		fmt.Fprintf(w, "- version drifted: %d\n", report.Fleet.Drifted)
		if report.Fleet.Outdated > 0 {
			fmt.Fprintf(w, "- version outdated: %d\n", report.Fleet.Outdated)
		}
		fmt.Fprintf(w, "- active eBPF sensors: %d\n", report.Fleet.ActiveSensors)
		if len(report.Fleet.DriftHosts) > 0 {
			fmt.Fprintf(w, "- drifted hosts: %s\n", strings.Join(report.Fleet.DriftHosts, ", "))
		}
		if len(report.Fleet.OutdatedHosts) > 0 {
			fmt.Fprintf(w, "- outdated hosts: %s\n", strings.Join(report.Fleet.OutdatedHosts, ", "))
		}
		fmt.Fprintln(w)
	}

	if report.MCP != nil {
		fmt.Fprintln(w, "## MCP")
		fmt.Fprintf(w, "- url: %s\n", valueOrDash(report.MCP.URL))
		fmt.Fprintf(w, "- protocol: %s\n", valueOrDash(report.MCP.ProtocolVersion))
		fmt.Fprintf(w, "- server: %s %s\n", valueOrDash(report.MCP.ServerName), valueOrDash(report.MCP.ServerVersion))
		fmt.Fprintf(w, "- ready: %t\n", report.MCP.Ready)
		fmt.Fprintln(w)
	}

	fmt.Fprintln(w, "## Checks")
	for _, check := range report.Checks {
		fmt.Fprintf(w, "### [%s] %s\n", strings.ToUpper(check.Status), check.Name)
		fmt.Fprintf(w, "- summary: %s\n", valueOrDash(check.Summary))
		if check.Detail != "" {
			fmt.Fprintf(w, "- detail: %s\n", strings.Join(splitDetailLines(check.Detail), "; "))
		}
		if check.Hint != "" {
			fmt.Fprintf(w, "- hint: %s\n", check.Hint)
		}
		fmt.Fprintln(w)
	}
}

func colorDoctorStatus(status string) string {
	switch status {
	case "pass":
		return "\x1b[32m"
	case "warn":
		return "\x1b[33m"
	case "fail":
		return "\x1b[31m"
	default:
		return "\x1b[2m"
	}
}

func splitDetailLines(detail string) []string {
	if strings.TrimSpace(detail) == "" {
		return nil
	}
	parts := strings.Split(detail, "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func formatRetentionDays(days *int) string {
	if days == nil {
		return ""
	}
	if *days <= 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%dd", *days)
}

func setLabel(set bool) string {
	if set {
		return "set"
	}
	return "unset"
}

func valueOrDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func redactServerURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func isLoopbackServer(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
