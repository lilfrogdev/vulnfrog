package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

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
		if g.JSON {
			if err := writeJSONOut(a.stdout, map[string]any{"policy": policy}); err != nil {
				return a.errf("encode policy: %v", err)
			}
			return 0
		}
		fmt.Fprintln(a.stdout, "Policy")
		opsPrintPolicy(a.stdout, policy)
		return 0
	}

	req := PolicyUpdateRequest{}
	if visited["min-alert-severity"] {
		v := strings.ToLower(strings.TrimSpace(*minAlertSeverity))
		req.MinAlertSeverity = &v
	}
	if visited["alert-severity"] {
		v := strings.ToLower(strings.TrimSpace(*alertSeverity))
		if !models.ValidAlertSeverity(models.Severity(v)) {
			return a.usagef("invalid --alert-severity %q (use critical, high, medium, or low)", *alertSeverity)
		}
		req.DefaultAlertSeverity = &v
	}
	if visited["alert-cooldown"] {
		v := *alertCooldown
		req.AlertCooldownMinutes = &v
	}
	if visited["cert-warn-days"] {
		v := *certWarnDays
		req.CertWarnDays = &v
	}
	if visited["cert-high-days"] {
		v := *certHighDays
		req.CertHighDays = &v
	}
	if visited["heartbeat-offline"] {
		v := *heartbeatOffline
		req.HeartbeatOfflineMins = &v
	}
	if visited["enable-osv"] {
		v := *enableOSV
		req.EnableOSV = &v
	}
	if visited["fedramp-mode"] {
		v := *fedRAMPMode
		req.FedRAMPMode = &v
	}
	if visited["compliance-baseline"] {
		v := strings.TrimSpace(*complianceBaseline)
		req.ComplianceBaseline = &v
	}
	if visited["fapolicyd-policy"] {
		v := strings.ToLower(strings.TrimSpace(*fapolicydPolicy))
		req.FapolicydPolicy = &v
	}
	if visited["runtime-allowlist"] {
		v := splitCSVList(*runtimeAllowlist)
		req.RuntimeAllowlist = &v
	}
	if visited["default-triage-prompt"] {
		v := *defaultTriagePrompt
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
	if g.JSON {
		if err := writeJSONOut(a.stdout, map[string]any{"policy": policy}); err != nil {
			return a.errf("encode policy: %v", err)
		}
		return 0
	}
	fmt.Fprintln(a.stdout, "Policy updated")
	opsPrintPolicy(a.stdout, policy)
	return 0
}

func hasPolicyFlagVisited(visited map[string]bool) bool {
	for _, name := range []string{
		"min-alert-severity", "alert-severity", "alert-cooldown",
		"cert-warn-days", "cert-high-days", "heartbeat-offline",
		"enable-osv", "fedramp-mode", "compliance-baseline",
		"fapolicyd-policy", "runtime-allowlist", "default-triage-prompt",
		"canary-paths", "canary-path",
	} {
		if visited[name] {
			return true
		}
	}
	return false
}

func hasPolicyUpdates(req PolicyUpdateRequest) bool {
	return req.MinAlertSeverity != nil ||
		req.DefaultAlertSeverity != nil ||
		req.AlertCooldownMinutes != nil ||
		req.CertWarnDays != nil ||
		req.CertHighDays != nil ||
		req.HeartbeatOfflineMins != nil ||
		req.EnableOSV != nil ||
		req.FedRAMPMode != nil ||
		req.ComplianceBaseline != nil ||
		req.FapolicydPolicy != nil ||
		req.RuntimeAllowlist != nil ||
		req.DefaultTriagePrompt != nil ||
		req.CanaryPaths != nil
}

func opsPrintPolicy(w io.Writer, policy models.Policy) {
	fmt.Fprintf(w, "  Workspace:            %s\n", orDash(policy.WorkspaceID))
	fmt.Fprintf(w, "  Min alert severity:   %s\n", orDash(string(policy.MinAlertSeverity)))
	fmt.Fprintf(w, "  Default alert severity: %s\n", orDash(string(policy.EffectiveDefaultAlertSeverity())))
	fmt.Fprintf(w, "  Alert cooldown:       %dm\n", policy.AlertCooldownMinutes)
	fmt.Fprintf(w, "  Cert warn days:       %d\n", policy.CertWarnDays)
	fmt.Fprintf(w, "  Cert high days:       %d\n", policy.CertHighDays)
	fmt.Fprintf(w, "  Heartbeat offline:    %dm\n", policy.HeartbeatOfflineMins)
	fmt.Fprintf(w, "  Enable OSV:           %s\n", opsYesNo(policy.EnableOSV))
	fmt.Fprintf(w, "  FedRAMP mode:         %s\n", opsYesNo(policy.FedRAMPMode))
	fmt.Fprintf(w, "  Compliance baseline:  %s\n", orDash(policy.ComplianceBaseline))
	fapolicydPolicy := policy.FapolicydPolicy
	if fapolicydPolicy == "" {
		fapolicydPolicy = models.FapolicydPolicyAuto
	}
	fmt.Fprintf(w, "  Fapolicyd policy:     %s\n", fapolicydPolicy)
	fmt.Fprintf(w, "  Runtime allowlist:    %s\n", joinOrDash(policy.RuntimeAllowlist))
	fmt.Fprintf(w, "  Default triage prompt: %s\n", orDash(policy.DefaultTriagePrompt))
	fmt.Fprintf(w, "  Canary paths:         %s\n", joinOrDash(policy.CanaryPaths))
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
