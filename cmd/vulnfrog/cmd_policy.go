package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func addr[T any](v T) *T { return &v }

func (a *cliApp) cmdPolicy(args []string, g globalFlags) int {
	p := a.newParser("policy", &g)
	defaultTriagePrompt := p.fs.String("default-triage-prompt", "", "default triage prompt")
	canaryPaths := p.fs.String("canary-paths", "", "comma-separated canary paths (empty clears)")
	var canaryPathList stringListFlag
	p.fs.Var(&canaryPathList, "canary-path", "canary path (repeatable; replaces existing list)")
	runtimeAllowlist := p.fs.String("runtime-allowlist", "", "comma-separated runtime allowlist")
	minAlertSeverity := p.fs.String("min-alert-severity", "", "minimum alert severity")
	alertSeverity := p.fs.String("alert-severity", "", "default alert severity for new alert channels and wakeups (critical|high|medium|low)")
	alertCooldown := p.fs.Int("alert-cooldown", 0, "alert cooldown in minutes")
	certWarnDays := p.fs.Int("cert-warn-days", 0, "certificate warning threshold in days")
	certHighDays := p.fs.Int("cert-high-days", 0, "certificate high severity threshold in days")
	heartbeatOffline := p.fs.Int("heartbeat-offline", 0, "heartbeat offline threshold in minutes")
	enableOSV := p.fs.Bool("enable-osv", false, "enable OSV vulnerability lookups")
	fedRAMPMode := p.fs.Bool("fedramp-mode", false, "enable FedRAMP mode")
	complianceBaseline := p.fs.String("compliance-baseline", "", "compliance baseline")
	fapolicydPolicy := p.fs.String("fapolicyd-policy", "", "fapolicyd enforcement policy (off|auto|required)")
	enforceMinAlertSeverity := p.fs.Bool("enforce-min-alert-severity", false, "enforce the minimum alert severity floor")
	stormWindow := p.fs.String("storm-window", "", "storm window duration")
	stormThreshold := p.fs.Int("storm-threshold", 0, "storm threshold (2..1000)")
	stormPause := p.fs.String("storm-pause", "", "storm pause duration")
	notificationMaxAttempts := p.fs.Int("notification-max-attempts", 0, "max notification attempts (1..10)")
	notificationRetrySeconds := p.fs.Int("notification-retry-seconds", 0, "notification retry seconds (1..300)")
	verificationFreshnessMinutes := p.fs.Int("verification-freshness-minutes", 0, "verification freshness minutes (1..15)")
	promptFile := p.fs.String("prompt-file", "", "read the default triage prompt from a file")

	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}

	usage := func() int {
		fmt.Fprintln(a.stderr, "usage: vulnfrog policy [get|set] [flags]")
		return 2
	}
	sub := "get"
	if len(pos) > 0 {
		sub = strings.ToLower(strings.TrimSpace(pos[0]))
	}
	if len(pos) > 1 || (sub != "get" && sub != "set") {
		return usage()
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

	req := PolicyUpdateRequest{}
	if visited["min-alert-severity"] {
		req.MinAlertSeverity = addr(strings.ToLower(strings.TrimSpace(*minAlertSeverity)))
	}
	if visited["alert-severity"] {
		v := strings.ToLower(strings.TrimSpace(*alertSeverity))
		if !models.ValidAlertSeverity(models.Severity(v)) {
			return a.usagef("invalid --alert-severity %q (use critical, high, medium, or low)", *alertSeverity)
		}
		req.DefaultAlertSeverity = &v
	}
	if visited["alert-cooldown"] {
		req.AlertCooldownMinutes = addr(*alertCooldown)
	}
	if visited["cert-warn-days"] {
		req.CertWarnDays = addr(*certWarnDays)
	}
	if visited["cert-high-days"] {
		req.CertHighDays = addr(*certHighDays)
	}
	if visited["heartbeat-offline"] {
		req.HeartbeatOfflineMins = addr(*heartbeatOffline)
	}
	if visited["enable-osv"] {
		req.EnableOSV = addr(*enableOSV)
	}
	if visited["fedramp-mode"] {
		req.FedRAMPMode = addr(*fedRAMPMode)
	}
	if visited["compliance-baseline"] {
		req.ComplianceBaseline = addr(strings.TrimSpace(*complianceBaseline))
	}
	if visited["fapolicyd-policy"] {
		req.FapolicydPolicy = addr(strings.ToLower(strings.TrimSpace(*fapolicydPolicy)))
	}
	if visited["runtime-allowlist"] {
		req.RuntimeAllowlist = addr(splitCSVList(*runtimeAllowlist))
	}
	if visited["default-triage-prompt"] && visited["prompt-file"] {
		return a.usagef("--default-triage-prompt and --prompt-file are mutually exclusive")
	}
	if visited["enforce-min-alert-severity"] {
		req.EnforceMinAlertSeverity = addr(*enforceMinAlertSeverity)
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
			threshold = *stormThreshold
			patch.Threshold = &threshold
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
	if visited["notification-max-attempts"] {
		v := *notificationMaxAttempts
		if err := notification.ValidateNotificationMaxAttempts(&v); err != nil {
			return a.usagef("%v", err)
		}
		req.NotificationMaxAttempts = &v
	}
	if visited["notification-retry-seconds"] {
		v := *notificationRetrySeconds
		if err := notification.ValidateNotificationRetrySeconds(&v); err != nil {
			return a.usagef("%v", err)
		}
		req.NotificationRetrySeconds = &v
	}
	if visited["verification-freshness-minutes"] {
		v := *verificationFreshnessMinutes
		if err := notification.ValidateVerificationFreshnessMinutes(&v); err != nil {
			return a.usagef("%v", err)
		}
		req.VerificationFreshnessMinutes = &v
	}
	if visited["prompt-file"] {
		prompt, err := loadPromptFile(*promptFile)
		if err != nil {
			return a.usagef("%v", err)
		}
		req.DefaultTriagePrompt = &prompt
	} else if visited["default-triage-prompt"] {
		v := strings.TrimSpace(*defaultTriagePrompt)
		if err := notification.ValidatePromptTemplate(v); err != nil {
			return a.usagef("%v", err)
		}
		req.DefaultTriagePrompt = &v
	}
	if visited["canary-paths"] || visited["canary-path"] {
		paths := splitCSVList(*canaryPaths)
		for _, raw := range canaryPathList {
			paths = append(paths, splitCSVList(raw)...)
		}
		validated, err := ebpf.ValidateCanaryPaths(paths)
		if err != nil {
			return a.usagef("%v", err)
		}
		req.CanaryPaths = &validated
	}

	if !hasPolicyUpdates(req) {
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

func hasPolicyFlagVisited(visited map[string]bool) bool {
	for _, name := range strings.Fields("min-alert-severity alert-severity alert-cooldown cert-warn-days cert-high-days heartbeat-offline enable-osv fedramp-mode compliance-baseline fapolicyd-policy runtime-allowlist default-triage-prompt canary-paths canary-path enforce-min-alert-severity storm-window storm-threshold storm-pause notification-max-attempts notification-retry-seconds verification-freshness-minutes prompt-file") {
		if visited[name] {
			return true
		}
	}
	return false
}

func hasPolicyUpdates(req PolicyUpdateRequest) bool {
	return req != (PolicyUpdateRequest{})
}

func opsPrintPolicy(w io.Writer, policy models.Policy) {
	fmt.Fprintf(w, "  Workspace:            %s\n  Min alert severity:   %s\n  Default alert severity: %s\n  Alert cooldown:       %dm\n  Cert warn days:       %d\n  Cert high days:       %d\n  Heartbeat offline:    %dm\n  Enable OSV:           %s\n  FedRAMP mode:         %s\n  Compliance baseline:  %s\n", orDash(policy.WorkspaceID), orDash(string(policy.MinAlertSeverity)), orDash(string(policy.EffectiveDefaultAlertSeverity())), policy.AlertCooldownMinutes, policy.CertWarnDays, policy.CertHighDays, policy.HeartbeatOfflineMins, opsYesNo(policy.EnableOSV), opsYesNo(policy.FedRAMPMode), orDash(policy.ComplianceBaseline))
	fapolicydPolicy := policy.FapolicydPolicy
	if fapolicydPolicy == "" {
		fapolicydPolicy = models.FapolicydPolicyAuto
	}
	fmt.Fprintf(w, "  Fapolicyd policy:     %s\n  Runtime allowlist:    %s\n  Default triage prompt: %s\n  Canary paths:         %s\n", fapolicydPolicy, joinOrDash(policy.RuntimeAllowlist), orDash(policy.DefaultTriagePrompt), joinOrDash(policy.CanaryPaths))
	stormWindow, stormThreshold, stormPause := notification.EffectiveStormPolicy(&policy)
	fmt.Fprintf(w, "  Enforce min alert severity: %s\n  Storm:                window=%ds threshold=%d pause=%ds\n", opsYesNo(policy.EnforceMinAlertSeverity), int(stormWindow.Seconds()), stormThreshold, int(stormPause.Seconds()))
	fmt.Fprintf(w, "  Notification max attempts: %d\n  Notification retry:   %ds\n  Verification freshness: %ds\n", notification.EffectiveMaxAttempts(&policy), int(notification.EffectiveRetryDelay(&policy).Seconds()), int(notification.EffectiveVerificationFreshness(&policy).Seconds()))
}

func splitCSVList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}
