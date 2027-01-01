package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}
func addr[T any](v T) *T { return &v }
func visitedPtr[T any](visited map[string]bool, name string, v *T) *T {
	return map[bool]*T{true: v}[visited[name]]
}
func mapPtr[T any](visited map[string]bool, name string, v *string, fn func(string) T) *T {
	if !visited[name] {
		return nil
	}
	return addr(fn(*v))
}
func setIntFlag(visited map[string]bool, name string, src *int, validate func(*int) error, dst **int) error {
	if visited[name] {
		v := *src
		*dst = &v
		return validate(&v)
	}
	return nil
}
func promptFlag(visited map[string]bool, file, defaultPrompt *string) (*string, error) {
	if visited["prompt-file"] {
		prompt, err := loadPromptFile(*file)
		return &prompt, err
	}
	if !visited["default-triage-prompt"] {
		return nil, nil
	}
	v := strings.TrimSpace(*defaultPrompt)
	return &v, notification.ValidatePromptTemplate(v)
}
func (a *cliApp) cmdPolicy(args []string, g globalFlags) int {
	p := a.newParser("policy", &g)
	defaultTriagePrompt, canaryPaths := p.fs.String("default-triage-prompt", "", "default triage prompt"), p.fs.String("canary-paths", "", "comma-separated canary paths (empty clears)")
	runtimeAllowlist, minAlertSeverity := p.fs.String("runtime-allowlist", "", "comma-separated runtime allowlist"), p.fs.String("min-alert-severity", "", "minimum alert severity")
	alertSeverity := p.fs.String("alert-severity", "", "default alert severity for new webhooks (critical|high|medium|low)")
	complianceBaseline, fapolicydPolicy := p.fs.String("compliance-baseline", "", "compliance baseline"), p.fs.String("fapolicyd-policy", "", "fapolicyd enforcement policy (off|auto|required)")
	stormWindow, stormPause := p.fs.String("storm-window", "", "storm window duration"), p.fs.String("storm-pause", "", "storm pause duration")
	promptFile, scanFailOn := p.fs.String("prompt-file", "", "read the default triage prompt from a file"), p.fs.String("scan-fail-on", "", "scan gate failure severity")
	scanExceptionsFile, alertCooldown := p.fs.String("scan-exceptions-file", "", "scan gate exceptions YAML/JSON file"), p.fs.Int("alert-cooldown", 0, "alert cooldown in minutes")
	certWarnDays, certHighDays := p.fs.Int("cert-warn-days", 0, "certificate warning threshold in days"), p.fs.Int("cert-high-days", 0, "certificate high severity threshold in days")
	heartbeatOffline, stormThreshold := p.fs.Int("heartbeat-offline", 0, "heartbeat offline threshold in minutes"), p.fs.Int("storm-threshold", 0, "storm threshold (2..1000)")
	notificationMaxAttempts := p.fs.Int("notification-max-attempts", 0, "max notification attempts (1..10)")
	notificationRetrySeconds := p.fs.Int("notification-retry-seconds", 0, "notification retry seconds (1..300)")
	verificationFreshnessMinutes, slaKEVDays := p.fs.Int("verification-freshness-minutes", 0, "verification freshness minutes (1..15)"), p.fs.Int("sla-kev-days", 0, "SLA days for KEV")
	slaCriticalDays, slaHighDays := p.fs.Int("sla-critical-days", 0, "SLA days for critical"), p.fs.Int("sla-high-days", 0, "SLA days for high")
	slaMediumDays, slaLowDays := p.fs.Int("sla-medium-days", 0, "SLA days for medium"), p.fs.Int("sla-low-days", 0, "SLA days for low")
	slaDueSoonDays, sshFailedThreshold := p.fs.Int("sla-due-soon-days", 0, "SLA due soon days"), p.fs.Int("ssh-failed-threshold", 0, "failed SSH login threshold")
	sshQuietHours, maxSuppressionHours := p.fs.Int("ssh-quiet-hours", 0, "SSH brute-force quiet hours"), p.fs.Int("max-suppression-hours", 0, "maximum suppression hours")
	enableOSV, fedRAMPMode := p.fs.Bool("enable-osv", false, "enable OSV vulnerability lookups"), p.fs.Bool("fedramp-mode", false, "enable FedRAMP mode")
	enforceMinAlertSeverity, scanFailOnKEV := p.fs.Bool("enforce-min-alert-severity", false, "enforce the minimum alert severity floor"), p.fs.Bool("scan-fail-on-kev", false, "scan gate fail on KEV")
	scanFailOnUnknown, requireSuppressionReason := p.fs.Bool("scan-fail-on-unknown", true, "scan gate fail when incomplete"), p.fs.Bool("require-suppression-reason", false, "require suppression reason")
	allowKnownProviderAgents := p.fs.Bool("allow-known-provider-agents", true, "allow verified cloud-provider hypervisor agents")
	runtimeExceptionsFile := p.fs.String("runtime-exceptions-file", "", "provenance-anchored runtime exceptions YAML/JSON file")
	var canaryPathList, additionalPorts stringListFlag
	p.fs.Var(&canaryPathList, "canary-path", "canary path (repeatable; replaces existing list)")
	p.fs.Var(&additionalPorts, "additional-sensitive-port", "additional sensitive port (repeatable; empty clears)")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	sub := "get"
	if len(pos) > 0 {
		sub = strings.ToLower(strings.TrimSpace(pos[0]))
	}
	if len(pos) > 1 || (sub != "get" && sub != "set") {
		fmt.Fprintln(a.stderr, "usage: vulnfrog policy [get|set] [flags]")
		return 2
	}
	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if sub == "get" && hasPolicyFlagVisited(visited) {
		return a.usagef("policy update flags require 'vulnfrog policy set'")
	}
	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()
	if sub == "get" {
		policy, err := c.GetPolicy(ctx)
		if err != nil {
			return a.errf("get policy: %v", err)
		}
		if code, done := writeJSONField(a, g, map[string]any{"policy": policy}, "policy"); done {
			return code
		}
		fmt.Fprintln(a.stdout, "Policy")
		opsPrintPolicy(a.stdout, policy)
		return 0
	}
	req := PolicyUpdateRequest{
		MinAlertSeverity:         mapPtr(visited, "min-alert-severity", minAlertSeverity, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }),
		AlertCooldownMinutes:     visitedPtr(visited, "alert-cooldown", alertCooldown),
		CertWarnDays:             visitedPtr(visited, "cert-warn-days", certWarnDays),
		CertHighDays:             visitedPtr(visited, "cert-high-days", certHighDays),
		HeartbeatOfflineMins:     visitedPtr(visited, "heartbeat-offline", heartbeatOffline),
		EnableOSV:                visitedPtr(visited, "enable-osv", enableOSV),
		FedRAMPMode:              visitedPtr(visited, "fedramp-mode", fedRAMPMode),
		ComplianceBaseline:       mapPtr(visited, "compliance-baseline", complianceBaseline, strings.TrimSpace),
		FapolicydPolicy:          mapPtr(visited, "fapolicyd-policy", fapolicydPolicy, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }),
		RuntimeAllowlist:         mapPtr(visited, "runtime-allowlist", runtimeAllowlist, func(s string) []string { return splitCSVList(s) }),
		EnforceMinAlertSeverity:  visitedPtr(visited, "enforce-min-alert-severity", enforceMinAlertSeverity),
		RequireSuppressionReason: visitedPtr(visited, "require-suppression-reason", requireSuppressionReason),
		AllowKnownProviderAgents: visitedPtr(visited, "allow-known-provider-agents", allowKnownProviderAgents),
	}
	if visited["alert-severity"] {
		v := strings.ToLower(strings.TrimSpace(*alertSeverity))
		if !models.ValidAlertSeverity(models.Severity(v)) {
			return a.usagef("invalid --alert-severity %q (use critical, high, medium, or low)", *alertSeverity)
		}
		req.DefaultAlertSeverity = &v
	}
	if visited["default-triage-prompt"] && visited["prompt-file"] {
		return a.usagef("--default-triage-prompt and --prompt-file are mutually exclusive")
	}
	if req.DefaultTriagePrompt, err = promptFlag(visited, promptFile, defaultTriagePrompt); err != nil {
		return a.usagef("%v", err)
	}
	if visited["canary-paths"] || visited["canary-path"] {
		validated, err := ebpf.ValidateCanaryPaths(splitCSVList(strings.Join(append([]string{*canaryPaths}, canaryPathList...), ",")))
		if err != nil {
			return a.usagef("%v", err)
		}
		req.CanaryPaths = &validated
	}
	if visited["storm-window"] || visited["storm-threshold"] || visited["storm-pause"] {
		patch := &StormPolicyPatch{}
		window, threshold, pause := notification.DefaultStormWindowSeconds, notification.DefaultStormThreshold, notification.DefaultStormPauseSeconds
		if visited["storm-window"] {
			v, err := parseWholeSecondsDuration("--storm-window", *stormWindow, notification.MinStormWindowSeconds, notification.MaxStormWindowSeconds)
			if err != nil {
				return a.usagef("%v", err)
			}
			window, patch.WindowSeconds = v, &v
		}
		if visited["storm-threshold"] {
			threshold, patch.Threshold = *stormThreshold, stormThreshold
		}
		if visited["storm-pause"] {
			v, err := parseWholeSecondsDuration("--storm-pause", *stormPause, notification.MinStormPauseSeconds, notification.MaxStormPauseSeconds)
			if err != nil {
				return a.usagef("%v", err)
			}
			pause, patch.PauseSeconds = v, &v
		}
		if err := notification.ValidateStormPolicy(&models.StormPolicy{WindowSeconds: window, Threshold: threshold, PauseSeconds: pause}); err != nil {
			return a.usagef("%v", err)
		}
		req.Storm = patch
	}
	for _, f := range []struct {
		name string
		src  *int
		val  func(*int) error
		dst  **int
	}{
		{"notification-max-attempts", notificationMaxAttempts, notification.ValidateNotificationMaxAttempts, &req.NotificationMaxAttempts},
		{"notification-retry-seconds", notificationRetrySeconds, notification.ValidateNotificationRetrySeconds, &req.NotificationRetrySeconds},
		{"verification-freshness-minutes", verificationFreshnessMinutes, notification.ValidateVerificationFreshnessMinutes, &req.VerificationFreshnessMinutes},
		{"ssh-failed-threshold", sshFailedThreshold, notification.ValidateSSHFailedThreshold, &req.SSHFailedThreshold},
		{"ssh-quiet-hours", sshQuietHours, notification.ValidateSSHQuietHours, &req.SSHQuietHours},
		{"max-suppression-hours", maxSuppressionHours, notification.ValidateMaxSuppressionHours, &req.MaxSuppressionHours},
	} {
		if err := setIntFlag(visited, f.name, f.src, f.val, f.dst); err != nil {
			return a.usagef("%v", err)
		}
	}
	if visited["runtime-exceptions-file"] {
		exceptions, err := loadRuntimeExceptions(*runtimeExceptionsFile, req.MaxSuppressionHours)
		if err != nil {
			return a.usagef("%v", err)
		}
		req.RuntimeExceptions = &exceptions
	}
	if visited["scan-fail-on"] || visited["scan-fail-on-kev"] || visited["scan-fail-on-unknown"] || visited["scan-exceptions-file"] {
		patch := &ScanGatePolicyPatch{FailOn: mapPtr(visited, "scan-fail-on", scanFailOn, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }), FailOnKEV: visitedPtr(visited, "scan-fail-on-kev", scanFailOnKEV), FailOnUnknown: visitedPtr(visited, "scan-fail-on-unknown", scanFailOnUnknown)}
		if patch.FailOn != nil && !models.ValidAlertSeverity(models.Severity(*patch.FailOn)) {
			return a.usagef("invalid --scan-fail-on %q (use critical, high, medium, or low)", *scanFailOn)
		}
		if visited["scan-exceptions-file"] {
			exceptions, err := loadScanExceptions(*scanExceptionsFile)
			if err != nil {
				return a.usagef("%v", err)
			}
			patch.Exceptions = &exceptions
		}
		req.ScanGate = patch
	}
	if visited["sla-kev-days"] || visited["sla-critical-days"] || visited["sla-high-days"] || visited["sla-medium-days"] || visited["sla-low-days"] || visited["sla-due-soon-days"] {
		patch, sla := &SLAPolicyPatch{}, notification.DefaultSLAPolicy()
		for _, f := range []struct {
			name  string
			flag  *int
			dst   *int
			patch **int
		}{
			{"sla-kev-days", slaKEVDays, &sla.KEV, &patch.KEV},
			{"sla-critical-days", slaCriticalDays, &sla.Critical, &patch.Critical},
			{"sla-high-days", slaHighDays, &sla.High, &patch.High},
			{"sla-medium-days", slaMediumDays, &sla.Medium, &patch.Medium},
			{"sla-low-days", slaLowDays, &sla.Low, &patch.Low},
			{"sla-due-soon-days", slaDueSoonDays, &sla.DueSoon, &patch.DueSoon},
		} {
			if !visited[f.name] {
				continue
			}
			*f.dst, *f.patch = *f.flag, f.flag
		}
		if err := notification.ValidateSLAPolicy(&sla); err != nil {
			return a.usagef("%v", err)
		}
		req.SLADays = patch
	}
	if visited["additional-sensitive-port"] {
		var ports []int
		for _, part := range splitCSVList(strings.Join(additionalPorts, ",")) {
			n, err := strconv.Atoi(part)
			if err != nil {
				return a.usagef("invalid --additional-sensitive-port %q", part)
			}
			ports = append(ports, n)
		}
		validated, err := notification.ValidateAdditionalSensitivePorts(ports)
		if err != nil {
			return a.usagef("%v", err)
		}
		req.AdditionalSensitivePorts = &validated
	}
	if req == (PolicyUpdateRequest{}) {
		fmt.Fprintln(a.stderr, "vulnfrog policy set: at least one policy flag is required")
		return 2
	}
	policy, err := c.UpdatePolicy(ctx, req)
	if err != nil {
		return a.errf("update policy: %v", err)
	}
	if code, done := writeJSONField(a, g, map[string]any{"policy": policy}, "policy"); done {
		return code
	}
	fmt.Fprintln(a.stdout, "Policy updated")
	opsPrintPolicy(a.stdout, policy)
	return 0
}
func isForbidden(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.StatusCode == 403 || strings.EqualFold(e.Code, "forbidden") || strings.Contains(strings.ToLower(e.Message), "forbidden"))
}

var policySetFlags = []string{
	"min-alert-severity", "alert-severity", "alert-cooldown", "cert-warn-days", "cert-high-days", "heartbeat-offline",
	"enable-osv", "fedramp-mode", "compliance-baseline", "fapolicyd-policy", "runtime-allowlist", "default-triage-prompt",
	"canary-paths", "canary-path", "enforce-min-alert-severity", "storm-window", "storm-threshold", "storm-pause",
	"notification-max-attempts", "notification-retry-seconds", "verification-freshness-minutes", "prompt-file",
	"scan-fail-on", "scan-fail-on-kev", "scan-fail-on-unknown", "scan-exceptions-file",
	"sla-kev-days", "sla-critical-days", "sla-high-days", "sla-medium-days", "sla-low-days", "sla-due-soon-days",
	"additional-sensitive-port", "ssh-failed-threshold", "ssh-quiet-hours", "require-suppression-reason", "max-suppression-hours",
	"allow-known-provider-agents", "runtime-exceptions-file",
}

func hasPolicyFlagVisited(visited map[string]bool) bool {
	return slices.ContainsFunc(policySetFlags, func(name string) bool { return visited[name] })
}
func opsPrintPolicy(w io.Writer, policy models.Policy) {
	fmt.Fprintf(w, "  Workspace:            %s\n  Min alert severity:   %s\n  Default alert severity: %s\n  Alert cooldown:       %dm\n  Cert warn days:       %d\n  Cert high days:       %d\n  Heartbeat offline:    %dm\n  Enable OSV:           %s\n  FedRAMP mode:         %s\n  Compliance baseline:  %s\n", orDash(policy.WorkspaceID), orDash(string(policy.MinAlertSeverity)), orDash(string(policy.EffectiveDefaultAlertSeverity())), policy.AlertCooldownMinutes, policy.CertWarnDays, policy.CertHighDays, policy.HeartbeatOfflineMins, opsYesNo(policy.EnableOSV), opsYesNo(policy.FedRAMPMode), orDash(policy.ComplianceBaseline))
	fapolicydPolicy := briefFirstNonEmpty(policy.FapolicydPolicy, models.FapolicydPolicyAuto)
	fmt.Fprintf(w, "  Fapolicyd policy:     %s\n  Runtime allowlist:    %s\n  Default triage prompt: %s\n  Canary paths:         %s\n", fapolicydPolicy, joinOrDash(policy.RuntimeAllowlist), orDash(policy.DefaultTriagePrompt), joinOrDash(policy.CanaryPaths))
	stormWindow, stormThreshold, stormPause := notification.EffectiveStormPolicy(&policy)
	fmt.Fprintf(w, "  Enforce min alert severity: %s\n  Storm:                window=%ds threshold=%d pause=%ds\n", opsYesNo(policy.EnforceMinAlertSeverity), int(stormWindow.Seconds()), stormThreshold, int(stormPause.Seconds()))
	fmt.Fprintf(w, "  Notification max attempts: %d\n  Notification retry:   %ds\n  Verification freshness: %ds\n", notification.EffectiveMaxAttempts(&policy), int(notification.EffectiveRetryDelay(&policy).Seconds()), int(notification.EffectiveVerificationFreshness(&policy).Seconds()))
	sg := models.ScanGatePolicy{FailOn: models.SeverityHigh, FailOnUnknown: true}
	if policy.ScanGate != nil {
		sg = *policy.ScanGate
	}
	fmt.Fprintf(w, "  Scan gate:            fail_on=%s fail_on_kev=%s fail_on_unknown=%s exceptions=%d\n", orDash(string(sg.FailOn)), opsYesNo(sg.FailOnKEV), opsYesNo(sg.FailOnUnknown), len(sg.Exceptions))
	ports := map[bool]string{true: "none", false: fmt.Sprint(policy.AdditionalSensitivePorts)}[len(policy.AdditionalSensitivePorts) == 0]
	sla := notification.EffectiveSLAPolicy(&policy)
	fmt.Fprintf(w, "  SLA days:             kev=%d critical=%d high=%d medium=%d low=%d due_soon=%d\n  Additional sensitive ports: %s\n  SSH failed threshold: %d  SSH quiet hours: %dh\n  Require suppression reason: %s  Max suppression hours: %d\n", sla.KEV, sla.Critical, sla.High, sla.Medium, sla.Low, sla.DueSoon, ports, notification.EffectiveSSHFailedThreshold(&policy), notification.EffectiveSSHQuietHours(&policy), opsYesNo(policy.RequireSuppressionReason), notification.EffectiveMaxSuppressionHours(&policy))
	fmt.Fprintf(w, "  Allow known provider agents: %s\n  Runtime exceptions:   %d\n", opsYesNo(policy.AllowKnownProviderAgentsEnabled()), len(policy.RuntimeExceptions))
}

const maxScanExceptionsFileBytes = 64 << 10

func loadScanExceptions(path string) ([]models.ScanException, error) {
	raw, err := readBoundedRegularFile(path, maxScanExceptionsFileBytes)
	if err != nil {
		return nil, err
	}
	var list []models.ScanException
	if err := decodeStrictYAML(raw, &list); err != nil {
		var wrapped struct {
			Exceptions []models.ScanException `yaml:"exceptions"`
		}
		if err2 := decodeStrictYAML(raw, &wrapped); err2 != nil {
			return nil, fmt.Errorf("invalid scan exceptions file %q: %w", path, err)
		}
		list = wrapped.Exceptions
	}
	now, out := time.Now().UTC(), make([]models.ScanException, 0, len(list))
	for _, ex := range list {
		validated, err := notification.ValidateScanException(ex, now)
		if err != nil {
			return nil, err
		}
		out = append(out, validated)
	}
	return out, nil
}

const maxRuntimeExceptionsFileBytes = 256 << 10

func loadRuntimeExceptions(path string, maxHours *int) ([]models.RuntimeException, error) {
	raw, err := readBoundedRegularFile(path, maxRuntimeExceptionsFileBytes)
	if err != nil {
		return nil, err
	}
	var list []models.RuntimeException
	if err := decodeStrictYAML(raw, &list); err != nil {
		var wrapped struct {
			RuntimeExceptions []models.RuntimeException `yaml:"runtime_exceptions"`
		}
		if err2 := decodeStrictYAML(raw, &wrapped); err2 != nil {
			return nil, fmt.Errorf("invalid runtime exceptions file %q: %w", path, err)
		}
		list = wrapped.RuntimeExceptions
	}
	return ebpf.ValidateRuntimeExceptions(list, maxHours, time.Now().UTC())
}

func splitCSVList(raw string) []string {
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return slices.DeleteFunc(parts, func(s string) bool { return s == "" })
}
func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	if fi, err := os.Stat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, limit)
	}
	return raw, nil
}
func decodeStrictYAML(raw []byte, out any) error {
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err == nil {
		return errors.New("multiple YAML documents are not supported")
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
func ignoreFirst[T any](v T, err error) error { return err }
