package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

// cliTagFlags collects repeatable --tag values validated as host tag pairs.
type cliTagFlags []string

func (t *cliTagFlags) String() string { return strings.Join(*t, ",") }

func (t *cliTagFlags) Set(v string) error {
	if _, err := models.ParseTagPairs([]string{v}); err != nil {
		return err
	}
	*t = append(*t, v)
	return nil
}

func hostTagPairs(tags map[string]string) []string {
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		if strings.TrimSpace(tags[k]) == "" {
			pairs = append(pairs, k)
			continue
		}
		pairs = append(pairs, k+"="+tags[k])
	}
	return pairs
}

func formatHostTags(tags map[string]string) string {
	if len(tags) == 0 {
		return "-"
	}
	return strings.Join(hostTagPairs(tags), ", ")
}

func formatHostTagsShort(tags map[string]string, max int) string {
	if len(tags) == 0 {
		return "-"
	}
	return truncateText(strings.Join(hostTagPairs(tags), ", "), max)
}

func formatVersionLine(binary string) string {
	return fmt.Sprintf("%s %s (commit %s, built %s, fips=%t, fips_enabled=%t, fips_enforced=%t, fips_module_version=%s)",
		binary, version.Version, version.Commit, version.BuildDate,
		version.IsFIPS(), version.FIPSEnabled(), version.FIPSEnforced(), version.FIPSModuleVersion())
}

func (a *cliApp) cmdVersion(args []string, g globalFlags) int {
	p := a.newParser("version", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("version takes no arguments")
	}
	out := struct {
		Version           string `json:"version"`
		Commit            string `json:"commit"`
		BuildDate         string `json:"build_date"`
		FIPSBuild         bool   `json:"fips_build"`
		FIPSEnabled       bool   `json:"fips_enabled"`
		FIPSEnforced      bool   `json:"fips_enforced"`
		FIPSModuleVersion string `json:"fips_module_version"`
	}{
		Version:           version.Version,
		Commit:            version.Commit,
		BuildDate:         version.BuildDate,
		FIPSBuild:         version.IsFIPS(),
		FIPSEnabled:       version.FIPSEnabled(),
		FIPSEnforced:      version.FIPSEnforced(),
		FIPSModuleVersion: version.FIPSModuleVersion(),
	}
	if g.JSON {
		return a.emitJSON(out, "")
	}
	fmt.Fprintln(a.stdout, formatVersionLine("vulnfrog"))
	return 0
}

const (
	loginClientID = "vulnfrog-cli"
	loginScope    = "read write admin"
)

func (a *cliApp) cmdLogin(args []string, g globalFlags) int {
	p := a.newParser("login", &g)
	scopeFlag := p.fs.String("scope", loginScope, "OAuth scopes to request (default: read write admin)")
	readOnly := p.fs.Bool("read-only", false, "request read-only access (shorthand for --scope read)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 1 {
		return a.usagef("login takes at most one server URL")
	}
	scopeExplicit := false
	p.fs.Visit(func(f *flag.Flag) {
		if f.Name == "scope" {
			scopeExplicit = true
		}
	})
	if *readOnly && scopeExplicit && strings.TrimSpace(*scopeFlag) != "read" {
		return a.usagef("cannot combine --read-only with --scope %q", *scopeFlag)
	}
	effectiveScope := strings.TrimSpace(*scopeFlag)
	if *readOnly {
		effectiveScope = "read"
	}
	if effectiveScope == "" {
		return a.usagef("--scope must not be empty")
	}

	path, err := a.effectiveConfigPath()
	if err != nil {
		return a.errf("%v", err)
	}
	saved, err := loadConfigFile(path)
	if err != nil {
		return a.errf("%v", err)
	}

	url := ""
	if len(pos) > 0 {
		url = strings.TrimSpace(pos[0])
	}
	if url == "" {
		url = strings.TrimSpace(g.URL)
	}
	if url == "" {
		url = strings.TrimSpace(os.Getenv("VULNFROG_URL"))
	}
	if url == "" {
		url = saved.ServerURL
	}
	if url == "" {
		fmt.Fprintln(a.stderr, "usage: vulnfrog login <server-url>")
		fmt.Fprintln(a.stderr, "       vulnfrog login --url <server-url> --key <api-key>")
		fmt.Fprintln(a.stderr, "       (or set VULNFROG_URL and VULNFROG_API_KEY)")
		return 2
	}
	url = normalizeServerURL(url)
	if err := validateServerURL(url); err != nil {
		return a.errf("%v", err)
	}

	key := strings.TrimSpace(g.Key)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("VULNFROG_API_KEY"))
	}

	workspace := strings.TrimSpace(g.Workspace)
	if workspace == "" {
		workspace = strings.TrimSpace(os.Getenv("VULNFROG_WORKSPACE"))
	}
	if workspace == "" {
		workspace = saved.Workspace
	}

	resolved, err := resolveConfigFromSaved(saved, url, key, workspace, g.ClientTLSMinVersion, g.ClientTLSMinVersionSet)
	if err != nil {
		return a.errf("%v", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(resolved.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}
	if key != "" {
		if *readOnly || scopeExplicit {
			fmt.Fprintln(a.stderr, "vulnfrog: warning: --scope/--read-only only applies to OAuth device login and is ignored when using --key")
		}
		return a.loginWithAPIKey(resolved, saved.TLSMinVersion, tlsMinVer, path, g)
	}
	return a.loginWithDeviceFlowScope(resolved, saved.TLSMinVersion, tlsMinVer, effectiveScope, path, g)
}

func (a *cliApp) loginWithAPIKey(resolved CLIConfig, savedTLSMinVersion string, tlsMinVer uint16, path string, g globalFlags) int {
	url, key, workspace := resolved.ServerURL, resolved.APIKey, resolved.Workspace
	ctx := context.Background()
	c := newHubClient(url, key, a.httpClient, tlsMinVer)
	health, err := c.Health(ctx)
	if err != nil {
		return a.errf("cannot reach server at %s: %v", url, err)
	}
	overview, err := c.Overview(ctx)
	if err != nil {
		return a.errf("server reachable but API key was rejected: %v", err)
	}

	cfg := CLIConfig{ServerURL: url, APIKey: key, Workspace: workspace, TLSMinVersion: savedTLSMinVersion}
	if latest, exists, loadErr := loadConfigFileIfExists(path); loadErr == nil && exists {
		cfg.TLSMinVersion = latest.TLSMinVersion
	}
	if err := saveConfigFile(path, cfg); err != nil {
		return a.errf("cannot save config: %v", err)
	}

	if g.JSON {
		out := struct {
			OK         bool           `json:"ok"`
			ServerURL  string         `json:"server_url"`
			ConfigPath string         `json:"config_path"`
			Health     HealthResponse `json:"health"`
			Hosts      int            `json:"hosts"`
		}{true, url, path, health, overview.HostCount}
		return a.emitJSON(out, "")
	}

	fmt.Fprintf(a.stdout, "Saved credentials to %s\n", path)
	fmt.Fprintf(a.stdout, "Server: %s\n", url)
	fmt.Fprintf(a.stdout, "Server version: %s (mode %s, FIPS 140-3 %s)\n", health.Version, health.Mode, health.fipsStatusLabel())
	fmt.Fprintf(a.stdout, "Fleet: %d servers\n", overview.HostCount)
	a.printLoginNextSteps()
	return 0
}

func (a *cliApp) printLoginNextSteps() {
	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "Next steps:")
	fmt.Fprintln(a.stdout, "  vulnfrog status")
	fmt.Fprintln(a.stdout, "  vulnfrog doctor")
	fmt.Fprintln(a.stdout, "  vulnfrog mcp-config --write")
	fmt.Fprintln(a.stdout, "  vulnfrog enroll command")
}

func (a *cliApp) loginWithDeviceFlow(url, workspace, path string, g globalFlags) int {
	saved, err := loadConfigFile(path)
	if err != nil {
		return a.errf("%v", err)
	}
	resolved, err := resolveConfigFromSaved(saved, url, "", workspace, g.ClientTLSMinVersion, g.ClientTLSMinVersionSet)
	if err != nil {
		return a.errf("%v", err)
	}
	tlsMinVer, err := netutil.ParseTLSMinVersion(resolved.TLSMinVersion)
	if err != nil {
		return a.errf("%v", err)
	}
	return a.loginWithDeviceFlowScope(resolved, saved.TLSMinVersion, tlsMinVer, loginScope, path, g)
}

func (a *cliApp) loginWithDeviceFlowScope(resolved CLIConfig, savedTLSMinVersion string, tlsMinVer uint16, scope, path string, g globalFlags) int {
	url := resolved.ServerURL
	workspace := resolved.Workspace
	ctx := context.Background()
	c := newHubClient(url, "", a.httpClient, tlsMinVer)
	if _, err := c.Health(ctx); err != nil {
		return a.errf("cannot reach server at %s: %v", url, err)
	}

	dev, err := c.StartDeviceAuth(ctx, loginClientID, scope)
	if err != nil {
		return a.errf("start device authorization: %v", err)
	}
	prompt := a.stdout
	if g.JSON {
		prompt = a.stderr
	}
	if strings.TrimSpace(dev.VerificationURIComplete) != "" {
		fmt.Fprintf(prompt, "Open %s (or %s and enter code %s)\n", dev.VerificationURIComplete, dev.VerificationURI, dev.UserCode)
	} else {
		fmt.Fprintf(prompt, "Open %s and enter code %s\n", dev.VerificationURI, dev.UserCode)
	}
	fmt.Fprintf(prompt, "Or approve headlessly on the server: vulnfrog server auth approve %s\n", dev.UserCode)
	fmt.Fprintln(prompt)

	interval := dev.Interval
	if interval <= 0 {
		interval = 5
	}
	expiresIn := dev.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 600
	}
	deadline := time.Now().Add(time.Duration(expiresIn) * time.Second)

	for {
		a.snooze(time.Duration(interval) * time.Second)
		tok, oauthErr, err := c.PollDeviceToken(ctx, dev.DeviceCode, loginClientID)
		switch oauthErr {
		case "":
			if err != nil {
				return a.errf("authorization failed: %v", err)
			}
			if strings.TrimSpace(tok.AccessToken) == "" {
				return a.errf("authorization failed: server returned an empty access token")
			}
			return a.saveDeviceLogin(ctx, c, url, workspace, path, savedTLSMinVersion, tok, g)
		case "authorization_pending":
			// keep polling
		case "slow_down":
			interval += 5
		case "access_denied":
			return a.errf("authorization denied by the user")
		case "expired_token":
			return a.errf("device code expired: run 'vulnfrog login' again")
		default:
			return a.errf("authorization failed: %v", err)
		}
		if time.Now().After(deadline) {
			return a.errf("timed out waiting for authorization: run 'vulnfrog login' again")
		}
	}
}

func (a *cliApp) saveDeviceLogin(ctx context.Context, c *hubClient, url, workspace, path, tlsMinVersion string, tok OAuthTokenResponse, g globalFlags) int {
	cfg := CLIConfig{
		ServerURL:     url,
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		Workspace:     workspace,
		TLSMinVersion: tlsMinVersion,
	}
	if tok.ExpiresIn > 0 {
		cfg.TokenExpiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second).Format(time.RFC3339)
	}
	if latest, exists, loadErr := loadConfigFileIfExists(path); loadErr == nil && exists {
		cfg.TLSMinVersion = latest.TLSMinVersion
	}
	if err := saveConfigFile(path, cfg); err != nil {
		return a.errf("cannot save config: %v (%s)", err, revokeIssuedTokens(ctx, c, tok))
	}

	if g.JSON {
		out := struct {
			OK             bool   `json:"ok"`
			ServerURL      string `json:"server_url"`
			ConfigPath     string `json:"config_path"`
			TokenExpiresAt string `json:"token_expires_at,omitempty"`
			Workspace      string `json:"workspace,omitempty"`
		}{true, url, path, cfg.TokenExpiresAt, cfg.Workspace}
		return a.emitJSON(out, "")
	}

	fmt.Fprintf(a.stdout, "Saved credentials to %s\n", path)
	fmt.Fprintf(a.stdout, "Server: %s\n", url)
	if cfg.TokenExpiresAt != "" {
		fmt.Fprintf(a.stdout, "Signed in with OAuth device flow (token expires %s)\n", cfg.TokenExpiresAt)
	} else {
		fmt.Fprintln(a.stdout, "Signed in with OAuth device flow")
	}
	if cfg.Workspace != "" {
		fmt.Fprintf(a.stdout, "Workspace: %s\n", cfg.Workspace)
	}
	a.printLoginNextSteps()
	return 0
}

func revokeIssuedTokens(ctx context.Context, c *hubClient, tok OAuthTokenResponse) string {
	if c == nil {
		return "issued OAuth tokens were not revoked: no client"
	}
	revokeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	attempted := 0
	var failures []string
	revoke := func(label, token string) {
		if strings.TrimSpace(token) == "" {
			return
		}
		attempted++
		if err := c.RevokeOAuthToken(revokeCtx, token); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", label, err))
		}
	}
	revoke("refresh token", tok.RefreshToken)
	if tok.AccessToken != tok.RefreshToken {
		revoke("access token", tok.AccessToken)
	}
	if attempted == 0 {
		return "issued OAuth tokens were not revoked: no tokens"
	}
	if len(failures) > 0 {
		return "also failed to revoke issued OAuth tokens: " + strings.Join(failures, "; ")
	}
	return "revoked issued OAuth tokens"
}

type versionDriftHost struct {
	HostID       string `json:"host_id"`
	Hostname     string `json:"hostname"`
	AgentVersion string `json:"agent_version"`
	Outdated     bool   `json:"outdated,omitempty"`
}

type versionDriftSummary struct {
	ServerVersion string             `json:"server_version"`
	DriftedCount  int                `json:"drifted_count"`
	OutdatedCount int                `json:"outdated_count"`
	Hosts         []versionDriftHost `json:"hosts"`
}

func normalizeVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func hasVersionDrift(agentVersion, serverVersion string) bool {
	agent, srv := normalizeVersion(agentVersion), normalizeVersion(serverVersion)
	return agent != "" && srv != "" && agent != srv
}

func isAgentOlderThanServer(agentVersion, serverVersion string) bool {
	cmp, err := version.CompareVersionStrings(agentVersion, serverVersion)
	return err == nil && cmp < 0
}

func collectVersionDrift(hosts []models.Host, serverVersion string) []versionDriftHost {
	drifted := make([]versionDriftHost, 0)
	for _, h := range hosts {
		if !hasVersionDrift(h.AgentVersion, serverVersion) {
			continue
		}
		name := strings.TrimSpace(h.Hostname)
		if name == "" {
			name = h.ID
		}
		drifted = append(drifted, versionDriftHost{
			HostID:       h.ID,
			Hostname:     name,
			AgentVersion: normalizeVersion(h.AgentVersion),
			Outdated:     isAgentOlderThanServer(h.AgentVersion, serverVersion),
		})
	}
	return drifted
}

func formatVersionDriftHosts(hosts []versionDriftHost, max int) string {
	limit := len(hosts)
	if limit > max {
		limit = max
	}
	parts := make([]string, 0, limit+1)
	for _, h := range hosts[:limit] {
		parts = append(parts, h.Hostname+":"+h.AgentVersion)
	}
	if len(hosts) > max {
		parts = append(parts, fmt.Sprintf("+%d more", len(hosts)-max))
	}
	return strings.Join(parts, ", ")
}

func sanitizePlainTerminal(s string) string {
	return stripANSI(sanitizeTerminal(s))
}

func (a *cliApp) cmdStatus(args []string, g globalFlags) int {
	p := a.newParser("status", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("status takes no arguments")
	}
	c, cfg, err := a.client(g)
	if err != nil {
		return a.errf("%s", sanitizePlainTerminal(err.Error()))
	}
	ctx := context.Background()
	health, err := c.Health(ctx)
	if err != nil {
		return a.errf("cannot reach server: %s", sanitizePlainTerminal(err.Error()))
	}
	overview, err := c.Overview(ctx)
	if err != nil {
		return a.errf("cannot load fleet overview: %s", sanitizePlainTerminal(err.Error()))
	}

	var compPtr *models.ComplianceSummary
	if comp, err := c.ComplianceSummary(ctx); err == nil {
		compPtr = &comp
	}
	var rtPtr *models.RuntimeSummaryResponse
	if rt, err := c.RuntimeSummary(ctx, ""); err == nil {
		rtPtr = &rt
	}

	drifted := collectVersionDrift(overview.Hosts, health.Version)
	outdatedCount := 0
	for _, h := range drifted {
		if h.Outdated {
			outdatedCount++
		}
	}
	var driftPtr *versionDriftSummary
	if len(drifted) > 0 {
		driftPtr = &versionDriftSummary{
			ServerVersion: normalizeVersion(health.Version),
			DriftedCount:  len(drifted),
			OutdatedCount: outdatedCount,
			Hosts:         drifted,
		}
	}

	if g.JSON {
		out := struct {
			Health       HealthResponse                 `json:"health"`
			Overview     models.FleetOverview           `json:"overview"`
			Compliance   *models.ComplianceSummary      `json:"compliance"`
			Runtime      *models.RuntimeSummaryResponse `json:"runtime"`
			VersionDrift *versionDriftSummary           `json:"version_drift,omitempty"`
		}{health, overview, compPtr, rtPtr, driftPtr}
		return a.emitJSON(out, "")
	}

	color := a.useColor()
	fmt.Fprintf(a.stdout, "Vulnfrog Fleet Security Overview   Posture: %d/100\n", overview.PostureScore)
	if overview.AwaitingFirstSnapshot > 0 {
		fmt.Fprintf(a.stdout, "Servers            %d online / %d offline / %d awaiting first snapshot / %d total\n",
			overview.OnlineHosts, overview.OfflineHosts, overview.AwaitingFirstSnapshot, overview.HostCount)
	} else {
		fmt.Fprintf(a.stdout, "Servers            %d online / %d offline / %d total\n", overview.OnlineHosts, overview.OfflineHosts, overview.HostCount)
	}
	if e := overview.EvidenceConfidence; e != nil {
		reasons := make([]string, 0, len(e.Reasons))
		for _, r := range e.Reasons {
			reasons = append(reasons, sanitizePlainTerminal(r))
		}
		line := fmt.Sprintf("Evidence Confidence %s (%d/%d hosts observed, advisories %s)",
			sanitizePlainTerminal(e.Level), e.ObservedHosts, e.TotalHosts, sanitizePlainTerminal(e.AdvisoryStatus))
		if len(reasons) > 0 {
			line += " - " + strings.Join(reasons, "; ")
		}
		fmt.Fprintln(a.stdout, line)
	}
	if len(drifted) > 0 {
		driftLine := fmt.Sprintf("Version Drift      %d/%d hosts differ from server %s (%s)",
			len(drifted), len(overview.Hosts), sanitizePlainTerminal(normalizeVersion(health.Version)), sanitizePlainTerminal(formatVersionDriftHosts(drifted, 3)))
		if outdatedCount > 0 {
			driftLine += " - run 'vulnfrog-agent upgrade'"
		}
		fmt.Fprintln(a.stdout, driftLine)
	}
	fmt.Fprintln(a.stdout)

	if overview.HostCount == 0 {
		fmt.Fprintln(a.stdout, "No servers enrolled yet:")
		if _, err := validateEnrollSSHServerURL(cfg.ServerURL); err != nil {
			fmt.Fprintln(a.stdout, "  Push over SSH:       vulnfrog enroll ssh user@host (requires a reachable https:// server URL)")
		} else {
			fmt.Fprintln(a.stdout, "  Push over SSH:       vulnfrog enroll ssh user@host")
		}
		fmt.Fprintln(a.stdout, "  Pull / zero-secret:  vulnfrog enroll command")
	} else {
		fmt.Fprintf(a.stdout, "Attack Paths       %d\n", overview.ToxicComboCount)
		fmt.Fprintf(a.stdout, "Exposed Ports      %d\n", overview.ExposedPortCount)
		fc := overview.FindingCounts
		lowSignal := fc.Low + fc.Info
		lowNote := ""
		if lowSignal > 0 {
			lowNote = fmt.Sprintf(" (%d low-signal)", lowSignal)
		}
		fmt.Fprintf(a.stdout, "Open Findings      %s %d   %s %d   %s %d   %s %d   %s %d%s\n",
			colorSev(models.SeverityCritical, color), fc.Critical,
			colorSev(models.SeverityHigh, color), fc.High,
			colorSev(models.SeverityMedium, color), fc.Medium,
			colorSev(models.SeverityLow, color), fc.Low,
			colorSev(models.SeverityInfo, color), fc.Info,
			lowNote,
		)
		if len(overview.TopToxicFindings) > 0 {
			fmt.Fprintln(a.stdout)
			fmt.Fprintln(a.stdout, "Top Priority Findings / Attack Paths")
			n := len(overview.TopToxicFindings)
			if n > 5 {
				n = 5
			}
			for i := 0; i < n; i++ {
				f := overview.TopToxicFindings[i]
				host := f.Hostname
				if host == "" {
					host = f.HostID
				}
				sev := models.Severity(sanitizePlainTerminal(string(f.Severity)))
				fmt.Fprintf(a.stdout, "  %d. %s  %s - %s\n", i+1, colorSev(sev, color), sanitizePlainTerminal(host), sanitizePlainTerminal(f.Title))
			}
		}
	}

	if compPtr != nil || rtPtr != nil {
		fmt.Fprintln(a.stdout)
	}
	if compPtr != nil {
		baseline := compPtr.Baseline
		if baseline == "" {
			baseline = models.BaselineStandard
		}
		baseline = sanitizePlainTerminal(baseline)
		assessmentStatus := sanitizePlainTerminal(compPtr.AssessmentStatus)
		if compPtr.AssessmentStatus == models.AssessmentStatusInsufficientEvidence {
			fmt.Fprintf(a.stdout, "Compliance         %s: %d/%d hosts observed, insufficient evidence (readiness %d%%, controls %d%%, overdue %d, due soon %d, KEV open %d)\n",
				baseline, compPtr.ObservedHosts, compPtr.TotalHosts, compPtr.ReadinessScore, compPtr.ControlPassRate,
				compPtr.SLA.Overdue, compPtr.SLA.DueSoon, compPtr.SLA.KEVOpen)
		} else {
			statusPart := ""
			if compPtr.AssessmentStatus != "" {
				statusPart = fmt.Sprintf(", status %s", assessmentStatus)
			}
			fmt.Fprintf(a.stdout, "Compliance         %s: readiness %d%%, controls %d%%, observed %d/%d hosts, unknown controls %d%s, overdue %d, due soon %d, KEV open %d\n",
				baseline, compPtr.ReadinessScore, compPtr.ControlPassRate, compPtr.ObservedHosts, compPtr.TotalHosts,
				compPtr.UnknownControls, statusPart,
				compPtr.SLA.Overdue, compPtr.SLA.DueSoon, compPtr.SLA.KEVOpen)
		}
	}
	if rtPtr != nil {
		fmt.Fprintf(a.stdout, "Runtime            %d/%d eBPF sensors active, %d events, %d MITRE techniques\n",
			rtPtr.ActiveSensors, rtPtr.TotalHosts, rtPtr.TotalEvents, len(rtPtr.MITREBreakdown))
	}

	fmt.Fprintln(a.stdout)
	airgapTag := ""
	if health.AirgapMode {
		airgapTag = " | airgap"
	}
	fmt.Fprintf(a.stdout, "Server: %s | %s (%s) | FIPS 140-3: %s | logs: %s%s  (run 'vulnfrog doctor' for diagnostics)\n",
		sanitizePlainTerminal(cfg.ServerURL),
		sanitizePlainTerminal(health.Version),
		sanitizePlainTerminal(health.Mode),
		sanitizePlainTerminal(health.fipsStatusLabel()),
		sanitizePlainTerminal(health.LogDriver),
		airgapTag,
	)
	return 0
}

type fleetHostRow struct {
	Host            models.Host `json:"host"`
	Addresses       string      `json:"addresses"`
	ExposedPorts    []int       `json:"exposed_ports"`
	HasAttackPath   bool        `json:"has_attack_path"`
	EBPFMode        string      `json:"ebpf_mode"`
	AgentVersion    string      `json:"agent_version"`
	VersionDrift    bool        `json:"version_drift"`
	VersionOutdated bool        `json:"version_outdated,omitempty"`

	exposure  string
	hasPublic bool
	isAtRisk  bool
}

type fleetHostsReport struct {
	Filter        string         `json:"filter"`
	Count         int            `json:"count"`
	ServerVersion string         `json:"server_version,omitempty"`
	DriftedCount  int            `json:"drifted_count,omitempty"`
	OutdatedCount int            `json:"outdated_count,omitempty"`
	Hosts         []fleetHostRow `json:"hosts"`
}

func fleetHasPublicIP(ips []string) bool {
	for _, ip := range ips {
		classified := classifyIP(ip)
		if classified.Zone == ZonePublic && classified.IP != "" {
			return true
		}
	}
	return false
}

func hostDisplayName(h models.Host) string {
	if name := strings.TrimSpace(h.Hostname); name != "" {
		return name
	}
	return h.ID
}

func topoHostLess(a, b topoHostView) bool {
	la, lb := strings.ToLower(a.Hostname), strings.ToLower(b.Hostname)
	if la != lb {
		return la < lb
	}
	return a.HostID < b.HostID
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	return strings.Join(parts, ",")
}

func (a *cliApp) cmdHosts(args []string, g globalFlags) int {
	if idx, sub := findSubcommandIndex(args, []string{"filter", "tag", "grace", "token-out", "if-generation"}, isHostsSubcommand); idx >= 0 {
		rest := make([]string, 0, len(args)-1)
		rest = append(rest, args[:idx]...)
		rest = append(rest, args[idx+1:]...)
		switch sub {
		case "token-status":
			return a.cmdHostsTokenStatus(rest, g)
		case "rotate-token":
			return a.cmdHostsRotateToken(rest, g)
		case "revoke-token":
			return a.cmdHostsRevokeToken(rest, g)
		}
	}
	p := a.newParser("hosts", &g)
	filter := p.fs.String("filter", "all", "host filter: all|public|internal|at_risk|offline|drift (at_risk: crit/high, attack path, or posture <70)")
	var tagFilters cliTagFlags
	p.fs.Var(&tagFilters, "tag", "filter by host tag (k=v or k; repeatable)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("hosts takes no arguments")
	}
	switch *filter {
	case "all", "public", "internal", "at_risk", "offline", "drift":
	default:
		fmt.Fprintf(a.stderr, "unknown filter %q (want all, public, internal, at_risk, offline, or drift)\n", *filter)
		return 2
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hosts, err := c.ListHosts(ctx, tagFilters...)
	if err != nil {
		return a.errf("cannot list hosts: %v", err)
	}
	surface, err := c.AttackSurface(ctx, "", "", "")
	if err != nil {
		return a.errf("cannot load attack surface: %v", err)
	}
	ebpfModes := map[string]string{}
	if rt, err := c.RuntimeSummary(ctx, ""); err == nil {
		for _, h := range rt.Hosts {
			ebpfModes[h.HostID] = h.Sensor.Mode
		}
	}

	serverVersion := version.Version
	hasServerVersion := false
	if health, err := c.Health(ctx); err == nil {
		if hv := normalizeVersion(health.Version); hv != "" {
			serverVersion = health.Version
			hasServerVersion = true
		}
	}
	serverVersion = normalizeVersion(serverVersion)
	compareOutdated := hasServerVersion
	if compareOutdated {
		if _, err := version.ParseSemver(serverVersion); err != nil {
			compareOutdated = false
		}
	}

	out := buildFleetHostRows(hosts, surface, ebpfModes, serverVersion, *filter, compareOutdated)
	if g.JSON {
		driftedCount, outdatedCount := fleetVersionCounts(out)
		report := fleetHostsReport{Filter: *filter, Count: len(out), ServerVersion: serverVersion, DriftedCount: driftedCount, OutdatedCount: outdatedCount, Hosts: out}
		return a.emitJSON(report, "")
	}
	a.printFleetHosts(out, *filter, serverVersion)
	return 0
}

func buildFleetHostRows(hosts []models.Host, surface []models.AttackSurfaceEntry, ebpfModes map[string]string, serverVersion, filter string, compareOutdated bool) []fleetHostRow {
	byHost := map[string][]models.AttackSurfaceEntry{}
	for _, e := range surface {
		byHost[e.HostID] = append(byHost[e.HostID], e)
	}

	out := make([]fleetHostRow, 0, len(hosts))
	for _, h := range hosts {
		entries := byHost[h.ID]
		publicIP := fleetHasPublicIP(h.IPs)
		publicEntry := false
		toxic := false
		portSet := map[int]bool{}
		blockedPorts := map[int]bool{}
		for _, e := range entries {
			if e.Public {
				publicEntry = true
			}
			if e.Toxic {
				toxic = true
			}
			if e.Public {
				if e.FirewallStatus == "blocked" {
					blockedPorts[e.Port] = true
				} else {
					portSet[e.Port] = true
				}
			}
		}
		ports := make([]int, 0, len(portSet))
		for port := range portSet {
			ports = append(ports, port)
		}
		sort.Ints(ports)
		blocked := make([]int, 0, len(blockedPorts))
		for port := range blockedPorts {
			blocked = append(blocked, port)
		}
		sort.Ints(blocked)

		exposure := "internal"
		switch {
		case len(ports) > 0:
			exposure = joinPorts(ports)
		case len(blocked) > 0:
			exposure = "firewalled (" + joinPorts(blocked) + ")"
		case publicIP:
			exposure = "no listeners"
		}
		if toxic {
			exposure += " [ATTACK PATH]"
		}

		unscanned := h.Status == models.HostStatusAwaitingFirstSnapshot || (h.AwaitingFirstSnapshot() && h.PostureScore == 0)
		row := fleetHostRow{
			Host:            h,
			Addresses:       formatHostIPs(h.IPs),
			ExposedPorts:    ports,
			HasAttackPath:   toxic,
			EBPFMode:        ebpfModes[h.ID],
			AgentVersion:    normalizeVersion(h.AgentVersion),
			VersionDrift:    hasVersionDrift(h.AgentVersion, serverVersion),
			VersionOutdated: compareOutdated && isAgentOlderThanServer(h.AgentVersion, serverVersion),
			exposure:        exposure,
			hasPublic:       publicIP || publicEntry,
			isAtRisk: h.FindingCounts.Critical > 0 || h.FindingCounts.High > 0 || toxic ||
				(!unscanned && h.PostureScore < 70),
		}
		if row.EBPFMode == "" {
			row.EBPFMode = "-"
		}
		if row.Addresses == "" {
			row.Addresses = "-"
		}

		switch filter {
		case "public":
			if !row.hasPublic {
				continue
			}
		case "internal":
			if row.hasPublic {
				continue
			}
		case "at_risk":
			if !row.isAtRisk {
				continue
			}
		case "offline":
			if h.Status != models.HostStatusOffline {
				continue
			}
		case "drift":
			if !row.VersionDrift {
				continue
			}
		}
		out = append(out, row)
	}

	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(hostDisplayName(out[i].Host)) < strings.ToLower(hostDisplayName(out[j].Host))
	})
	return out
}

func fleetVersionCounts(out []fleetHostRow) (drifted, outdated int) {
	for _, r := range out {
		if r.VersionDrift {
			drifted++
		}
		if r.VersionOutdated {
			outdated++
		}
	}
	return drifted, outdated
}

func (a *cliApp) printFleetHosts(out []fleetHostRow, filter, serverVersion string) {
	color := a.useColor()
	rows := make([][]string, 0, len(out))
	for _, r := range out {
		agent := r.AgentVersion
		if agent == "" {
			agent = "-"
		}
		if r.VersionDrift {
			agent += " [DRIFT]"
		}
		posture := fmt.Sprintf("%d/100", r.Host.PostureScore)
		if r.Host.Status == models.HostStatusAwaitingFirstSnapshot || (r.Host.AwaitingFirstSnapshot() && r.Host.PostureScore == 0) {
			posture = "pending"
		}
		rows = append(rows, []string{
			hostDisplayName(r.Host),
			posture,
			colorStatus(string(r.Host.Status), color),
			agent,
			r.Addresses,
			r.exposure,
			r.EBPFMode,
			formatHostTagsShort(r.Host.Tags, 40),
			fmt.Sprintf("%d/%d", r.Host.FindingCounts.Critical, r.Host.FindingCounts.High),
		})
	}
	writeTable(a.stdout, []string{"HOSTNAME", "POSTURE", "STATUS", "AGENT", "ADDRESSES", "EXPOSURE", "EBPF", "TAGS", "CRIT/HIGH"}, rows)
	fmt.Fprintf(a.stdout, "\n%d hosts (%s)\n", len(rows), filter)
	_, outdatedCount := fleetVersionCounts(out)
	if outdatedCount > 0 {
		fmt.Fprintf(a.stdout, "Version drift: %d host(s) older than server %s - run 'vulnfrog-agent upgrade --from-server --restart' or enable opt-in auto-upgrade\n", outdatedCount, serverVersion)
	}
}

func findSubcommandIndex(args []string, extraValueFlags []string, isSubcommand func(string) bool) (int, string) {
	valueFlags := map[string]bool{
		"url": true, "key": true, "workspace": true, "client-tls-min-version": true,
	}
	for _, name := range extraValueFlags {
		valueFlags[name] = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) && isSubcommand(args[i+1]) {
				return i + 1, args[i+1]
			}
			return -1, ""
		}
		if len(arg) > 1 && arg[0] == '-' {
			name, inline := flagTokenName(arg)
			if !inline && valueFlags[name] {
				i++
			}
			continue
		}
		if isSubcommand(arg) {
			return i, arg
		}
		return -1, ""
	}
	return -1, ""
}

func isHostsSubcommand(arg string) bool {
	switch arg {
	case "token-status", "rotate-token", "revoke-token":
		return true
	default:
		return false
	}
}

func (a *cliApp) cmdHostsTokenStatus(args []string, g globalFlags) int {
	p := a.newParser("hosts token-status", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog hosts token-status <host-id>")
		return 2
	}
	hostID := strings.TrimSpace(pos[0])
	if hostID == "" {
		return a.usagef("host-id must not be empty")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	status, err := c.GetHostTokenStatus(ctx, hostID)
	if err != nil {
		return a.errf("cannot get host token status: %v", err)
	}
	if g.JSON {
		return a.emitJSON(status, "")
	}
	fmt.Fprintf(a.stdout, "Host ID:              %s\n", status.HostID)
	fmt.Fprintf(a.stdout, "Workspace:            %s\n", status.WorkspaceID)
	fmt.Fprintf(a.stdout, "Generation:           %d\n", status.Generation)
	fmt.Fprintf(a.stdout, "Active:               %t\n", status.Active)
	fmt.Fprintf(a.stdout, "Overlap active:       %t\n", status.OverlapActive)
	if status.PreviousValidUntil != "" {
		fmt.Fprintf(a.stdout, "Previous valid until: %s\n", status.PreviousValidUntil)
	}
	return 0
}

type rotateTokenOptions struct {
	mode            string
	graceSeconds    *int64
	ifGenerationSet bool
	ifGeneration    int64
	tokenOutPath    string
	toStdout        bool
}

func (a *cliApp) parseRotateTokenOptions(p *flagParser, tokenOutRaw, grace string, toStdout, immediate, replacePending bool, ifGeneration int64) (rotateTokenOptions, int, bool) {
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	tokenOutRaw = strings.TrimSpace(tokenOutRaw)
	if tokenOutRaw != "" && toStdout {
		return rotateTokenOptions{}, a.usagef("--token-out and --stdout cannot be combined"), false
	}
	if tokenOutRaw == "" && !toStdout {
		return rotateTokenOptions{}, a.usagef("refusing to print agent token implicitly; pass --token-out FILE or --stdout"), false
	}
	if tokenOutRaw == "-" {
		return rotateTokenOptions{}, a.usagef("use --stdout instead of --token-out -"), false
	}
	if immediate && replacePending {
		return rotateTokenOptions{}, a.usagef("--immediate and --replace-pending cannot be combined"), false
	}
	mode := "overlap"
	if immediate {
		mode = "immediate"
	}
	if replacePending {
		mode = "replace_pending"
	}
	var graceSeconds *int64
	if mode != "overlap" {
		if visited["grace"] {
			return rotateTokenOptions{}, a.usagef("--grace cannot be used with --immediate or --replace-pending"), false
		}
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(grace))
		if err != nil {
			return rotateTokenOptions{}, a.usagef("invalid --grace %q: %v", grace, err), false
		}
		if d%time.Second != 0 || d < 60*time.Second || d > 3600*time.Second {
			return rotateTokenOptions{}, a.usagef("--grace must be a whole number of seconds between 60s and 3600s"), false
		}
		seconds := int64(d / time.Second)
		graceSeconds = &seconds
	}
	ifGenerationSet := visited["if-generation"]
	if ifGenerationSet && ifGeneration < 0 {
		return rotateTokenOptions{}, a.usagef("--if-generation must be >= 0"), false
	}
	tokenOutPath := ""
	if tokenOutRaw != "" {
		tokenOutPath = filepath.Clean(tokenOutRaw)
	}
	return rotateTokenOptions{
		mode:            mode,
		graceSeconds:    graceSeconds,
		ifGenerationSet: ifGenerationSet,
		ifGeneration:    ifGeneration,
		tokenOutPath:    tokenOutPath,
		toStdout:        toStdout,
	}, 0, true
}

func (a *cliApp) validateTokenOutPath(tokenOutPath string) (int, bool) {
	if tokenOutPath == "" {
		return 0, true
	}
	parent := filepath.Dir(tokenOutPath)
	info, err := os.Stat(parent)
	if err != nil {
		return a.errf("--token-out parent directory %s is not accessible: %v", parent, err), false
	}
	if !info.IsDir() {
		return a.errf("--token-out parent %s is not a directory", parent), false
	}
	if _, err := os.Lstat(tokenOutPath); err == nil {
		return a.errf("refusing to overwrite existing --token-out path %s", tokenOutPath), false
	} else if !errors.Is(err, os.ErrNotExist) {
		return a.errf("cannot check --token-out path %s: %v", tokenOutPath, err), false
	}
	return 0, true
}

func reserveTokenOutFile(tokenOutPath string) (*os.File, error) {
	if tokenOutPath == "" {
		return nil, nil
	}
	return os.OpenFile(tokenOutPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func resolveExpectedHostGeneration(ctx context.Context, c *hubClient, hostID string, explicit bool, value int64) (int64, error) {
	if explicit {
		return value, nil
	}
	status, err := c.GetHostTokenStatus(ctx, hostID)
	if err != nil {
		return 0, err
	}
	return status.Generation, nil
}

func (a *cliApp) cmdHostsRotateToken(args []string, g globalFlags) int {
	p := a.newParser("hosts rotate-token", &g)
	grace := p.fs.String("grace", "15m", "overlap grace window (60s to 3600s)")
	tokenOut := p.fs.String("token-out", "", "write the new agent token to a file (mode 0600)")
	toStdout := p.fs.Bool("stdout", false, "print the new agent token to stdout")
	immediate := p.fs.Bool("immediate", false, "rotate with no overlap window")
	replacePending := p.fs.Bool("replace-pending", false, "replace a pending token rotation")
	ifGeneration := p.fs.Int64("if-generation", -1, "require the current token generation to match")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog hosts rotate-token <host-id> [--grace 15m] [--token-out FILE | --stdout] [--immediate] [--replace-pending] [--if-generation N]")
		return 2
	}
	hostID := strings.TrimSpace(pos[0])
	if hostID == "" {
		return a.usagef("host-id must not be empty")
	}
	opts, code, ok := a.parseRotateTokenOptions(p, *tokenOut, *grace, *toStdout, *immediate, *replacePending, *ifGeneration)
	if !ok {
		return code
	}
	if code, ok := a.validateTokenOutPath(opts.tokenOutPath); !ok {
		return code
	}

	tokenOutFile, err := reserveTokenOutFile(opts.tokenOutPath)
	if err != nil {
		return a.errf("cannot reserve --token-out %s: %v", opts.tokenOutPath, err)
	}
	discardTokenOut := func() {
		if tokenOutFile == nil {
			return
		}
		_ = tokenOutFile.Close()
		_ = os.Remove(opts.tokenOutPath)
		tokenOutFile = nil
	}

	c, _, err := a.client(g)
	if err != nil {
		discardTokenOut()
		return a.errf("%v", err)
	}
	ctx := context.Background()
	expected, err := resolveExpectedHostGeneration(ctx, c, hostID, opts.ifGenerationSet, opts.ifGeneration)
	if err != nil {
		discardTokenOut()
		return a.errf("cannot fetch host token status: %v", err)
	}
	req := RotateHostTokenRequest{
		Mode:               opts.mode,
		GraceSeconds:       opts.graceSeconds,
		ExpectedGeneration: expected,
	}
	resp, err := c.RotateHostToken(ctx, hostID, req)
	if err != nil {
		discardTokenOut()
		return a.errf("rotate host token: %v", err)
	}
	return a.deliverRotatedToken(resp, hostID, opts, tokenOutFile, g)
}

func (a *cliApp) deliverRotatedToken(resp RotateHostTokenResponse, hostID string, opts rotateTokenOptions, tokenOutFile *os.File, g globalFlags) int {
	if opts.toStdout {
		restoreSIGPIPE := ignoreSIGPIPE()
		defer restoreSIGPIPE()
	}
	if opts.tokenOutPath != "" {
		if err := writeReservedTokenFile(tokenOutFile, resp.AgentToken+"\n"); err != nil {
			closeTokenFile(tokenOutFile)
			_ = os.Remove(opts.tokenOutPath)
			return a.errf("server already rotated the agent credential to generation %d but writing --token-out %s failed: %s; recover with: %s",
				resp.Generation, opts.tokenOutPath, sanitizeTokenWriteError(err, resp.AgentToken), rotateTokenRecoveryHint(hostID, opts.mode, resp.Generation, opts.tokenOutPath))
		}
		respHostID := strings.TrimSpace(resp.HostID)
		if respHostID == "" {
			respHostID = hostID
		}
		if g.JSON {
			out := struct {
				HostID             string `json:"host_id"`
				WorkspaceID        string `json:"workspace_id"`
				Generation         int64  `json:"generation"`
				PreviousValidUntil string `json:"previous_valid_until,omitempty"`
				TokenOut           string `json:"token_out"`
			}{
				HostID:             respHostID,
				WorkspaceID:        resp.WorkspaceID,
				Generation:         resp.Generation,
				PreviousValidUntil: resp.PreviousValidUntil,
				TokenOut:           opts.tokenOutPath,
			}
			return a.emitJSON(out, "")
		}
		fmt.Fprintf(a.stdout, "Rotated agent token for host %s (workspace %s) to generation %d\n", respHostID, resp.WorkspaceID, resp.Generation)
		if resp.PreviousValidUntil != "" {
			fmt.Fprintf(a.stdout, "Previous token valid until: %s\n", resp.PreviousValidUntil)
		}
		fmt.Fprintf(a.stdout, "New agent token written to %s (not shown)\n", opts.tokenOutPath)
		return 0
	}
	if g.JSON {
		if err := writeJSONOut(a.stdout, resp); err != nil {
			return a.errf("server already rotated the agent credential to generation %d but writing the token response to stdout failed: %s; recover with: %s",
				resp.Generation, sanitizeTokenWriteError(err, resp.AgentToken), rotateTokenRecoveryHint(hostID, opts.mode, resp.Generation, ""))
		}
		return 0
	}
	if _, err := fmt.Fprintln(a.stdout, resp.AgentToken); err != nil {
		return a.errf("server already rotated the agent credential to generation %d but writing the agent token to stdout failed: %s; recover with: %s",
			resp.Generation, sanitizeTokenWriteError(err, resp.AgentToken), rotateTokenRecoveryHint(hostID, opts.mode, resp.Generation, ""))
	}
	return 0
}

func writeReservedTokenFile(f *os.File, content string) error {
	if _, err := f.WriteString(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

func closeTokenFile(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}

func sanitizeTokenWriteError(err error, secret string) string {
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
	}
	return msg
}

func rotateTokenRecoveryHint(hostID, mode string, generation int64, tokenOutPath string) string {
	flag := "--replace-pending"
	if mode == "immediate" {
		flag = "--immediate"
	}
	out := tokenOutPath
	if out == "" {
		out = "FILE"
	}
	return fmt.Sprintf("vulnfrog hosts rotate-token %s %s --if-generation %d --token-out %s", hostID, flag, generation, out)
}

func (a *cliApp) cmdHostsRevokeToken(args []string, g globalFlags) int {
	p := a.newParser("hosts revoke-token", &g)
	previous := p.fs.Bool("previous", false, "revoke the previous agent token")
	all := p.fs.Bool("all", false, "revoke all agent tokens (requires --yes)")
	yes := p.fs.Bool("yes", false, "confirm revoking all agent tokens")
	ifGeneration := p.fs.Int64("if-generation", -1, "require the current token generation to match")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog hosts revoke-token <host-id> (--previous | --all --yes) [--if-generation N]")
		return 2
	}
	hostID := strings.TrimSpace(pos[0])
	if hostID == "" {
		return a.usagef("host-id must not be empty")
	}
	if *previous == *all {
		return a.usagef("pass exactly one of --previous or --all")
	}
	target := "previous"
	if *all {
		target = "all"
	}
	if *all && !*yes {
		return a.usagef("revoking all credentials disconnects the host immediately; pass --yes to confirm")
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	ifGenerationSet := visited["if-generation"]
	if ifGenerationSet && *ifGeneration < 0 {
		return a.usagef("--if-generation must be >= 0")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	expected, err := resolveExpectedHostGeneration(ctx, c, hostID, ifGenerationSet, *ifGeneration)
	if err != nil {
		return a.errf("cannot fetch host token status: %v", err)
	}
	resp, err := c.RevokeHostToken(ctx, hostID, RevokeHostTokenRequest{ExpectedGeneration: expected, Target: target})
	if err != nil {
		return a.errf("revoke host token: %v", err)
	}
	if g.JSON {
		out := struct {
			OK         bool   `json:"ok"`
			Generation int64  `json:"generation"`
			HostID     string `json:"host_id"`
			Target     string `json:"target"`
		}{OK: resp.OK, Generation: resp.Generation, HostID: hostID, Target: target}
		return a.emitJSON(out, "")
	}
	fmt.Fprintf(a.stdout, "Revoked %s agent token for host %s; current generation %d\n", target, hostID, resp.Generation)
	return 0
}

func (a *cliApp) cmdHost(args []string, g globalFlags) int {
	if idx, sub := findSubcommandIndex(args, nil, isHostSubcommand); idx >= 0 {
		rest := make([]string, 0, len(args)-1)
		rest = append(rest, args[:idx]...)
		rest = append(rest, args[idx+1:]...)
		switch sub {
		case "move":
			return a.cmdHostMove(rest, g)
		case "tag":
			return a.cmdHostTag(rest, g)
		case "untag":
			return a.cmdHostUntag(rest, g)
		}
	}
	p := a.newParser("host", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog host <hostname-or-id>")
		return 2
	}
	if strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(a.stderr, "host reference must not be empty")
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
	detail, err := c.HostDetail(ctx, hostID)
	if err != nil {
		return a.errf("cannot load host %s: %v", pos[0], err)
	}
	if g.JSON {
		return a.emitJSON(detail, "")
	}

	color := a.useColor()
	now := time.Now()
	a.printHostIdentity(detail.Host, now, color)
	a.printHostAttackSurface(detail.AttackSurface, color)
	a.printHostPosture(detail.LatestSnapshot)
	a.printHostFindings(detail.Findings, now, color)
	a.printHostDrift(detail.Drift, now, color)
	return 0
}

func (a *cliApp) printHostIdentity(h models.Host, now time.Time, color bool) {
	fmt.Fprintf(a.stdout, "%s\n", hostDisplayName(h))
	fmt.Fprintf(a.stdout, "  ID:             %s\n", h.ID)
	fmt.Fprintf(a.stdout, "  Status:         %s\n", colorStatus(string(h.Status), color))
	fmt.Fprintf(a.stdout, "  Posture:        %d/100\n", h.PostureScore)
	osLine := strings.TrimSpace(strings.Join([]string{h.OS, h.Distro, h.DistroVersion}, " "))
	if osLine != "" {
		fmt.Fprintf(a.stdout, "  OS:             %s\n", osLine)
	}
	if h.Kernel != "" || h.Arch != "" {
		fmt.Fprintf(a.stdout, "  Kernel/Arch:    %s / %s\n", joinOrDash([]string{h.Kernel}), joinOrDash([]string{h.Arch}))
	}
	fmt.Fprintf(a.stdout, "  Agent:          %s\n", joinOrDash([]string{h.AgentVersion}))
	if h.LastHeartbeatAt.IsZero() {
		fmt.Fprintf(a.stdout, "  Last heartbeat: -\n")
	} else {
		fmt.Fprintf(a.stdout, "  Last heartbeat: %s (%s)\n", h.LastHeartbeatAt.Format(time.RFC3339), formatAgo(h.LastHeartbeatAt, now))
	}
	if len(h.Tags) > 0 {
		fmt.Fprintf(a.stdout, "  Tags:           %s\n", formatHostTags(h.Tags))
	}
	fmt.Fprintln(a.stdout)

	publicIPs, meshIPs, lanIPs := make([]string, 0), make([]string, 0), make([]string, 0)
	for _, ip := range h.IPs {
		ci := classifyIP(ip)
		switch ci.Zone {
		case ZonePublic:
			publicIPs = append(publicIPs, ci.IP)
		case ZoneMesh:
			meshIPs = append(meshIPs, ci.IP)
		case ZoneLAN:
			lanIPs = append(lanIPs, ci.IP)
		}
	}
	fmt.Fprintln(a.stdout, "Network Trust Zones")
	fmt.Fprintf(a.stdout, "  Public: %s\n", joinOrDash(publicIPs))
	fmt.Fprintf(a.stdout, "  Mesh:   %s\n", joinOrDash(meshIPs))
	fmt.Fprintf(a.stdout, "  LAN:    %s\n", joinOrDash(lanIPs))
	fmt.Fprintln(a.stdout)
}

func (a *cliApp) printHostAttackSurface(entries []models.AttackSurfaceEntry, color bool) {
	if len(entries) == 0 {
		return
	}
	fmt.Fprintln(a.stdout, "Open Listeners / Attack Surface")
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		notes := e.Summary
		if e.Toxic {
			notes = strings.TrimSpace(notes + " [ATTACK PATH]")
		}
		rows = append(rows, []string{
			e.Protocol,
			e.BindAddress,
			fmt.Sprintf("%d", e.Port),
			joinOrDash([]string{e.Process}),
			joinOrDash([]string{e.FirewallStatus}),
			colorSev(e.ExposureRisk, color),
			joinOrDash([]string{notes}),
		})
	}
	writeTable(a.stdout, []string{"PROTO", "BIND", "PORT", "PROCESS", "FIREWALL", "RISK", "NOTES"}, rows)
	fmt.Fprintln(a.stdout)
}

func (a *cliApp) printHostPosture(snap *models.Snapshot) {
	if snap == nil {
		return
	}
	facts := snap.Facts
	fmt.Fprintln(a.stdout, "Posture Summary")
	fmt.Fprintf(a.stdout, "  SSH:        port %d, root_login=%s, password_auth=%s, pubkey_auth=%s\n",
		facts.SSH.Port,
		joinOrDash([]string{facts.SSH.PermitRootLogin}),
		joinOrDash([]string{facts.SSH.PasswordAuthentication}),
		joinOrDash([]string{facts.SSH.PubkeyAuthentication}))

	privileged, asRoot, dockerSock := 0, 0, 0
	for _, c := range facts.Docker.Containers {
		if c.Privileged {
			privileged++
		}
		if c.RunningAsRoot {
			asRoot++
		}
		if c.DockerSock {
			dockerSock++
		}
	}
	fmt.Fprintf(a.stdout, "  Firewall:   backend=%s, active=%t, default_inbound=%s, rules=%d\n",
		joinOrDash([]string{facts.Firewall.Backend}), facts.Firewall.Active,
		joinOrDash([]string{facts.Firewall.DefaultInbound}), len(facts.Firewall.Rules))
	fmt.Fprintf(a.stdout, "  Docker:     available=%t, containers=%d, privileged=%d, root=%d, docker.sock=%d\n",
		facts.Docker.Available, len(facts.Docker.Containers), privileged, asRoot, dockerSock)
	if comp := facts.Compliance; comp != nil {
		fmt.Fprintf(a.stdout, "  Compliance: fips=%t, auditd=%t, mac=%s/%s, time_sync=%t, auto_updates=%t\n",
			comp.FIPSEnabled, comp.AuditdActive,
			joinOrDash([]string{comp.MACFramework}), joinOrDash([]string{comp.MACMode}),
			comp.TimeSyncActive, comp.AutoUpdatesEnabled)
	}
	if rt := facts.RuntimeSensor; rt != nil {
		fmt.Fprintf(a.stdout, "  eBPF:       mode=%s, active=%t, btf_available=%t\n",
			joinOrDash([]string{rt.Mode}), rt.Active, rt.BTFAvailable)
	}
	fmt.Fprintln(a.stdout)
}

func (a *cliApp) printHostFindings(findings []models.Finding, now time.Time, color bool) {
	open := make([]models.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == models.FindingStatusOpen {
			open = append(open, f)
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		return models.SeverityRank(open[i].Severity) > models.SeverityRank(open[j].Severity)
	})
	if len(open) == 0 {
		return
	}
	fmt.Fprintln(a.stdout, "Open Findings")
	rows := make([][]string, 0, len(open))
	for _, f := range open {
		rows = append(rows, []string{
			colorSev(f.Severity, color),
			string(f.Category),
			formatSLA(f, now),
			truncateText(f.Title, 70),
			f.Fingerprint,
		})
	}
	writeTable(a.stdout, []string{"SEV", "CATEGORY", "SLA", "TITLE", "FINGERPRINT"}, rows)
	fmt.Fprintln(a.stdout)
}

func (a *cliApp) printHostDrift(drift []models.DriftEvent, now time.Time, color bool) {
	if len(drift) == 0 {
		return
	}
	fmt.Fprintln(a.stdout, "Recent Drift")
	n := len(drift)
	if n > 5 {
		n = 5
	}
	for i := 0; i < n; i++ {
		d := drift[i]
		fmt.Fprintf(a.stdout, "  %s  %s  %s (%s)\n",
			colorSev(d.Severity, color), d.Kind, d.Title, formatAgo(d.CreatedAt, now))
	}
}

func isHostSubcommand(arg string) bool {
	switch arg {
	case "move", "tag", "untag":
		return true
	default:
		return false
	}
}

func (a *cliApp) cmdHostTag(args []string, g globalFlags) int {
	p := a.newParser("host tag", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) < 2 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog host tag <host> k=v [k2=v2 ...]")
		return 2
	}
	tags, err := models.ParseTagPairs(pos[1:])
	if err != nil {
		return a.usagef("%v", err)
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
	updated, err := c.UpdateHostTags(ctx, hostID, tags, nil)
	if err != nil {
		return a.errf("update host tags: %v", err)
	}
	if g.JSON {
		return a.emitJSON(map[string]any{"host_id": hostID, "tags": updated}, "")
	}
	fmt.Fprintf(a.stdout, "Tags updated for %s: %s\n", pos[0], formatHostTags(updated))
	return 0
}

func (a *cliApp) cmdHostUntag(args []string, g globalFlags) int {
	p := a.newParser("host untag", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) < 2 {
		fmt.Fprintln(a.stderr, "usage: vulnfrog host untag <host> <key> [<key2> ...]")
		return 2
	}
	keys := pos[1:]
	for _, key := range keys {
		if err := models.ValidateHostTagKey(key); err != nil {
			return a.usagef("%v", err)
		}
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
	updated, err := c.UpdateHostTags(ctx, hostID, nil, keys)
	if err != nil {
		return a.errf("update host tags: %v", err)
	}
	if g.JSON {
		return a.emitJSON(map[string]any{"host_id": hostID, "unset": keys, "tags": updated}, "")
	}
	fmt.Fprintf(a.stdout, "Removed tags from %s: %s\n", pos[0], strings.Join(keys, ", "))
	fmt.Fprintf(a.stdout, "  Remaining: %s\n", formatHostTags(updated))
	return 0
}

type topoPortView struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Process  string `json:"process"`
	Blocked  bool   `json:"blocked"`
	Toxic    bool   `json:"toxic"`
}

type topoHostView struct {
	HostID       string            `json:"host_id"`
	Hostname     string            `json:"hostname"`
	Status       models.HostStatus `json:"status"`
	PostureScore int               `json:"posture_score"`
	PublicIPs    []string          `json:"public_ips"`
	ExposedPorts []topoPortView    `json:"exposed_ports"`
	AttackPath   bool              `json:"attack_path"`
}

type topoBoundaryView struct {
	Name  string   `json:"name"`
	CIDR  string   `json:"cidr"`
	Hosts []string `json:"hosts"`
	IPs   []string `json:"ips"`

	members map[string][]string
	labels  map[string]string
}

type topoBoundaryAccum struct {
	name    string
	cidr    string
	members map[string][]string
	labels  map[string]string
}

func newTopoBoundary(name, cidr string) *topoBoundaryAccum {
	return &topoBoundaryAccum{
		name:    name,
		cidr:    cidr,
		members: map[string][]string{},
		labels:  map[string]string{},
	}
}

func (b *topoBoundaryAccum) add(host models.Host, ip string) {
	key := host.ID
	if key == "" {
		key = hostDisplayName(host)
	}
	b.members[key] = append(b.members[key], ip)
	b.labels[key] = hostDisplayName(host)
}

type topologyReport struct {
	InternetExposedHosts []topoHostView     `json:"internet_exposed_hosts"`
	TotalExposedPorts    int                `json:"total_exposed_ports"`
	AttackPathHosts      int                `json:"attack_path_hosts"`
	Hosts                []topoHostView     `json:"hosts"`
	Boundaries           []topoBoundaryView `json:"boundaries"`
}

func buildTopologyReport(hosts []models.Host, surface []models.AttackSurfaceEntry) topologyReport {
	byHost := map[string][]models.AttackSurfaceEntry{}
	for _, e := range surface {
		if e.Public {
			byHost[e.HostID] = append(byHost[e.HostID], e)
		}
	}

	mesh := newTopoBoundary("Overlay / Mesh VPN", "100.64.0.0/10")
	lan := map[string]*topoBoundaryAccum{}

	report := topologyReport{
		InternetExposedHosts: []topoHostView{},
		Hosts:                []topoHostView{},
		Boundaries:           []topoBoundaryView{},
	}

	for _, h := range hosts {
		publicIPs := make([]string, 0)
		for _, ip := range h.IPs {
			ci := classifyIP(ip)
			switch ci.Zone {
			case ZonePublic:
				publicIPs = append(publicIPs, ci.IP)
			case ZoneMesh:
				mesh.add(h, ci.IP)
			case ZoneLAN:
				cidr := ci.CIDR
				if cidr == "" {
					cidr = "private"
				}
				b, exists := lan[cidr]
				if !exists {
					b = newTopoBoundary("Private LAN", cidr)
					lan[cidr] = b
				}
				b.add(h, ci.IP)
			}
		}

		entries := byHost[h.ID]
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Port < entries[j].Port })
		ports := make([]topoPortView, 0, len(entries))
		attackPath := false
		exposed := 0
		for _, e := range entries {
			blocked := e.FirewallStatus == "blocked"
			if e.Toxic {
				attackPath = true
			}
			if !blocked {
				exposed++
			}
			ports = append(ports, topoPortView{
				Protocol: e.Protocol,
				Port:     e.Port,
				Process:  e.Process,
				Blocked:  blocked,
				Toxic:    e.Toxic,
			})
		}
		hostView := topoHostView{
			HostID:       h.ID,
			Hostname:     hostDisplayName(h),
			Status:       h.Status,
			PostureScore: h.PostureScore,
			PublicIPs:    publicIPs,
			ExposedPorts: ports,
			AttackPath:   attackPath,
		}
		report.Hosts = append(report.Hosts, hostView)
		report.TotalExposedPorts += exposed
		if len(publicIPs) > 0 || exposed > 0 {
			report.InternetExposedHosts = append(report.InternetExposedHosts, hostView)
		}
		if attackPath {
			report.AttackPathHosts++
		}
	}

	sort.SliceStable(report.Hosts, func(i, j int) bool {
		return topoHostLess(report.Hosts[i], report.Hosts[j])
	})
	sort.SliceStable(report.InternetExposedHosts, func(i, j int) bool {
		return topoHostLess(report.InternetExposedHosts[i], report.InternetExposedHosts[j])
	})

	boundaries := make([]topoBoundaryView, 0, 1+len(lan))
	if len(mesh.members) > 0 {
		boundaries = append(boundaries, topoBoundaryToView(mesh))
	}
	lanCIDRs := make([]string, 0, len(lan))
	for cidr := range lan {
		lanCIDRs = append(lanCIDRs, cidr)
	}
	sort.Strings(lanCIDRs)
	for _, cidr := range lanCIDRs {
		boundaries = append(boundaries, topoBoundaryToView(lan[cidr]))
	}
	report.Boundaries = boundaries
	return report
}

func (a *cliApp) printTopology(hostCount int, report topologyReport) {
	color := a.useColor()
	fmt.Fprintln(a.stdout, "Trust Boundary Topology")
	fmt.Fprintf(a.stdout, "  Hosts:             %d\n", hostCount)
	fmt.Fprintf(a.stdout, "  Public-facing:     %d\n", len(report.InternetExposedHosts))
	fmt.Fprintf(a.stdout, "  Exposed ports:     %d\n", report.TotalExposedPorts)
	fmt.Fprintf(a.stdout, "  Attack paths:      %d\n", report.AttackPathHosts)
	fmt.Fprintf(a.stdout, "  Shared boundaries: %d\n", len(report.Boundaries))

	publicIDs := map[string]bool{}
	for _, hv := range report.InternetExposedHosts {
		publicIDs[hv.HostID] = true
	}

	fmt.Fprintln(a.stdout)
	fmt.Fprintln(a.stdout, "[ PUBLIC INTERNET INGRESS ]")
	if len(report.InternetExposedHosts) == 0 {
		fmt.Fprintln(a.stdout, "  (none)")
	}
	for i, hv := range report.InternetExposedHosts {
		branch := "├─"
		if i == len(report.InternetExposedHosts)-1 {
			branch = "└─"
		}
		fmt.Fprintf(a.stdout, "  %s %s  [posture %d/100, %s]\n", branch, hv.Hostname, hv.PostureScore, colorStatus(string(hv.Status), color))
		indent := "  │  "
		if i == len(report.InternetExposedHosts)-1 {
			indent = "     "
		}
		if len(hv.PublicIPs) > 0 {
			fmt.Fprintf(a.stdout, "%s  %s\n", indent, strings.Join(hv.PublicIPs, ", "))
		}
		if len(hv.ExposedPorts) > 0 {
			parts := make([]string, 0, len(hv.ExposedPorts))
			for _, pv := range hv.ExposedPorts {
				label := fmt.Sprintf("%d/%s", pv.Port, pv.Protocol)
				if pv.Process != "" {
					label += " " + pv.Process
				}
				if pv.Toxic {
					label += " [ATTACK PATH]"
				}
				if pv.Blocked {
					label += " [BLOCKED]"
				}
				parts = append(parts, label)
			}
			fmt.Fprintf(a.stdout, "%s  %s\n", indent, strings.Join(parts, ", "))
		}
	}

	internal := make([]topoHostView, 0)
	for _, hv := range report.Hosts {
		if !publicIDs[hv.HostID] {
			internal = append(internal, hv)
		}
	}
	sort.SliceStable(internal, func(i, j int) bool { return topoHostLess(internal[i], internal[j]) })
	if len(internal) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "[ INTERNAL-ONLY HOSTS ]")
		for i, hv := range internal {
			branch := "├─"
			if i == len(internal)-1 {
				branch = "└─"
			}
			fmt.Fprintf(a.stdout, "  %s %s  [posture %d/100, %s]\n", branch, hv.Hostname, hv.PostureScore, colorStatus(string(hv.Status), color))
		}
	}

	if len(report.Boundaries) > 0 {
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, "[ SHARED TRUST BOUNDARIES ]")
		for _, b := range report.Boundaries {
			fmt.Fprintf(a.stdout, "  %s (%s)\n", b.Name, b.CIDR)
			for _, hn := range b.Hosts {
				label := b.labels[hn]
				if label == "" {
					label = hn
				}
				fmt.Fprintf(a.stdout, "    %s (%s)\n", label, strings.Join(b.members[hn], ", "))
			}
			if len(b.Hosts) >= 2 {
				fmt.Fprintln(a.stdout, "    note: 2+ hosts share direct L3/mesh reachability")
			}
		}
	}
}

func (a *cliApp) cmdTopology(args []string, g globalFlags) int {
	p := a.newParser("topology", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("topology takes no arguments")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	hosts, err := c.ListHosts(ctx)
	if err != nil {
		return a.errf("cannot list hosts: %v", err)
	}
	surface, err := c.AttackSurface(ctx, "", "", "")
	if err != nil {
		return a.errf("cannot load attack surface: %v", err)
	}
	report := buildTopologyReport(hosts, surface)
	if g.JSON {
		return a.emitJSON(report, "")
	}
	a.printTopology(len(hosts), report)
	return 0
}

func topoBoundaryToView(b *topoBoundaryAccum) topoBoundaryView {
	names := make([]string, 0, len(b.members))
	allIPs := make([]string, 0)
	for hn, ips := range b.members {
		names = append(names, hn)
		allIPs = append(allIPs, ips...)
	}
	sort.Strings(names)
	sort.Strings(allIPs)
	return topoBoundaryView{
		Name:    b.name,
		CIDR:    b.cidr,
		Hosts:   names,
		IPs:     allIPs,
		members: b.members,
		labels:  b.labels,
	}
}
