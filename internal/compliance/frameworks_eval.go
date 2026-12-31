package compliance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/kernelposture"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type fwCheckFunc func(fwHostContext) fwHostOutcome

type fwHostOutcome struct {
	Status  string
	Summary string
	Fields  map[string]string
}

type fwHostContext struct {
	Host     models.Host
	Snapshot *models.Snapshot
	Findings []models.Finding
	Opts     FrameworkEvalOptions
	Now      time.Time
	MaxAge   time.Duration
	MaxSkew  time.Duration
}

type fwHostEntry struct {
	Host     models.Host
	Snapshot *models.Snapshot
	Distro   string
	Eligible bool
}

func fwStrictCollectorAuthoritative(snap *models.Snapshot, name string, now time.Time, maxAge, maxSkew time.Duration) bool {
	if snap == nil {
		return false
	}
	rep, ok := snap.Facts.RawCollectorReport(name)
	if !ok {
		return false
	}
	if rep.Status != models.CollectorStatusComplete || !rep.Authoritative || rep.Truncated || rep.Observation.IsCarriedInventory() {
		return false
	}
	if rep.CollectedAt.IsZero() {
		return false
	}
	if now.Sub(rep.CollectedAt) > maxAge {
		return false
	}
	if rep.CollectedAt.After(now.Add(maxSkew)) {
		return false
	}
	if !rep.StartedAt.IsZero() && rep.CollectedAt.Before(rep.StartedAt) {
		return false
	}
	if rep.Observation != nil {
		if rep.Observation.State != models.ObservationStatePresent {
			return false
		}
		if rep.Observation.ObservedAt != nil && !rep.Observation.ObservedAt.IsZero() {
			if now.Sub(*rep.Observation.ObservedAt) > maxAge || rep.Observation.ObservedAt.After(now.Add(maxSkew)) {
				return false
			}
		}
	}
	return true
}

func fwNormalizeEvalOptions(opts FrameworkEvalOptions) FrameworkEvalOptions {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	} else {
		opts.Now = opts.Now.UTC()
	}
	if opts.MaxFreshnessAge <= 0 {
		opts.MaxFreshnessAge = DefaultFrameworkMaxFreshnessAge
	}
	if opts.MaxClockSkew <= 0 {
		opts.MaxClockSkew = models.DefaultMaxClockSkew
	}
	return opts
}

func fwEvaluateFramework(frameworkID string, hosts []models.Host, snapshots map[string]*models.Snapshot, findings []models.Finding, opts FrameworkEvalOptions) (FrameworkEvaluation, error) {
	def, ok := fwFrameworkByID(frameworkID)
	if !ok {
		return FrameworkEvaluation{}, fmt.Errorf("unknown framework %q", frameworkID)
	}
	opts = fwNormalizeEvalOptions(opts)
	now := opts.Now

	sortedHosts := append([]models.Host(nil), hosts...)
	sort.SliceStable(sortedHosts, func(i, j int) bool {
		if sortedHosts[i].ID != sortedHosts[j].ID {
			return sortedHosts[i].ID < sortedHosts[j].ID
		}
		return sortedHosts[i].Hostname < sortedHosts[j].Hostname
	})

	findingsByHost := make(map[string][]models.Finding, len(sortedHosts))
	for _, finding := range findings {
		findingsByHost[finding.HostID] = append(findingsByHost[finding.HostID], finding)
	}

	entries := make([]fwHostEntry, 0, len(sortedHosts))
	eligibleCount, observedCount, excludedCount := 0, 0, 0
	for _, host := range sortedHosts {
		snap := snapshots[host.ID]
		distro := fwHostDistro(host, snap)
		eligible := true
		if len(def.Info.TargetDistros) > 0 {
			eligible = fwDistroMatches(distro, def.Info.TargetDistros)
		}
		if !eligible {
			excludedCount++
		} else {
			eligibleCount++
			if snap != nil {
				observedCount++
			}
		}
		entries = append(entries, fwHostEntry{Host: host, Snapshot: snap, Distro: distro, Eligible: eligible})
	}

	info := def.Info
	info.TargetDistros = append([]string(nil), def.Info.TargetDistros...)
	eval := FrameworkEvaluation{
		Framework:     info,
		EvaluatedAt:   now,
		TotalHosts:    len(sortedHosts),
		EligibleHosts: eligibleCount,
		ExcludedHosts: excludedCount,
		ObservedHosts: observedCount,
		Controls:      make([]FrameworkControlResult, 0, len(def.Controls)),
	}

	automatedTotal, automatedPassed := 0, 0
	for _, ctl := range def.Controls {
		result := fwEvaluateControl(ctl, entries, findingsByHost, opts, now, eligibleCount, observedCount)
		switch result.Status {
		case FrameworkStatusPass:
			eval.PassedControls++
		case FrameworkStatusFail:
			eval.FailedControls++
		case FrameworkStatusManualReview:
			eval.ManualReviewControls++
		default:
			eval.UnknownControls++
		}
		if ctl.EvidenceMode == EvidenceModeAutomated {
			automatedTotal++
			if result.Status == FrameworkStatusPass {
				automatedPassed++
			}
		}
		eval.Controls = append(eval.Controls, result)
	}

	if eligibleCount > 0 && observedCount > 0 && automatedTotal > 0 {
		rate := math.Round(float64(automatedPassed)*10000.0/float64(automatedTotal)) / 100.0
		eval.AutomatedPassRate = &rate
	}
	return eval, nil
}

func fwEvaluateControl(ctl fwControlDef, entries []fwHostEntry, findingsByHost map[string][]models.Finding, opts FrameworkEvalOptions, now time.Time, eligibleCount, observedCount int) FrameworkControlResult {
	result := FrameworkControlResult{
		ControlID:      ctl.ControlID,
		Section:        ctl.Section,
		Title:          ctl.Title,
		Description:    ctl.Description,
		EvidenceMode:   ctl.EvidenceMode,
		ManualGuidance: ctl.ManualGuidance,
		Remediation:    ctl.Remediation,
	}

	if ctl.EvidenceMode == EvidenceModeManual {
		result.Status = FrameworkStatusManualReview
		for _, entry := range entries {
			if !entry.Eligible {
				continue
			}
			result.HostEvidence = append(result.HostEvidence, HostControlEvidence{
				HostID:   entry.Host.ID,
				Hostname: fwHostDisplayName(entry),
				Distro:   entry.Distro,
				Status:   FrameworkStatusManualReview,
				Summary:  "manual verification required",
			})
			result.ManualHosts++
		}
		return result
	}

	if eligibleCount == 0 || observedCount == 0 {
		result.Status = FrameworkStatusUnknown
		if ctl.EvidenceMode == EvidenceModePartial {
			result.AutomatedSubstatus = FrameworkStatusUnknown
		}
		for _, entry := range entries {
			if !entry.Eligible {
				continue
			}
			result.HostEvidence = append(result.HostEvidence, HostControlEvidence{
				HostID:   entry.Host.ID,
				Hostname: fwHostDisplayName(entry),
				Distro:   entry.Distro,
				Status:   FrameworkStatusUnknown,
				Summary:  "no eligible observed snapshot available",
			})
			result.UnknownHosts++
		}
		return result
	}

	evidenceFields := map[string]struct{}{}
	automatedFailed, automatedUnknown := false, false
	anyHostFailed, anyHostUnknown := false, false
	for _, entry := range entries {
		if !entry.Eligible {
			continue
		}
		ctx := fwHostContext{
			Host:     entry.Host,
			Snapshot: entry.Snapshot,
			Findings: findingsByHost[entry.Host.ID],
			Opts:     opts,
			Now:      now,
			MaxAge:   opts.MaxFreshnessAge,
			MaxSkew:  opts.MaxClockSkew,
		}
		outcome := fwCheckUnknown(fwHostOutcome{Status: FrameworkStatusUnknown, Summary: "no check defined"}, nil)
		if ctl.Check != nil {
			outcome = ctl.Check(ctx)
		}
		if outcome.Status != FrameworkStatusPass && outcome.Status != FrameworkStatusFail && outcome.Status != FrameworkStatusUnknown {
			outcome.Status = FrameworkStatusUnknown
		}
		for key := range outcome.Fields {
			evidenceFields[key] = struct{}{}
		}
		hostStatus := outcome.Status
		hostSummary := outcome.Summary
		if ctl.EvidenceMode == EvidenceModePartial {
			switch outcome.Status {
			case FrameworkStatusFail:
				automatedFailed = true
			case FrameworkStatusPass:
				hostStatus = FrameworkStatusManualReview
				hostSummary = fwJoinSummary(outcome.Summary, "manual verification required")
			default:
				automatedUnknown = true
			}
		}
		switch hostStatus {
		case FrameworkStatusPass:
			result.PassedHosts++
		case FrameworkStatusFail:
			result.FailedHosts++
			anyHostFailed = true
		case FrameworkStatusManualReview:
			result.ManualHosts++
		default:
			result.UnknownHosts++
			anyHostUnknown = true
		}
		var observed map[string]string
		if len(outcome.Fields) > 0 {
			observed = make(map[string]string, len(outcome.Fields))
			for key, value := range outcome.Fields {
				observed[key] = value
			}
		}
		result.HostEvidence = append(result.HostEvidence, HostControlEvidence{
			HostID:         entry.Host.ID,
			Hostname:       fwHostDisplayName(entry),
			Distro:         entry.Distro,
			Status:         hostStatus,
			Summary:        hostSummary,
			ObservedFields: observed,
		})
	}

	if len(evidenceFields) > 0 {
		result.EvidenceFields = make([]string, 0, len(evidenceFields))
		for key := range evidenceFields {
			result.EvidenceFields = append(result.EvidenceFields, key)
		}
		sort.Strings(result.EvidenceFields)
	}

	if ctl.EvidenceMode == EvidenceModePartial {
		switch {
		case automatedFailed:
			result.AutomatedSubstatus = FrameworkStatusFail
		case automatedUnknown:
			result.AutomatedSubstatus = FrameworkStatusUnknown
		default:
			result.AutomatedSubstatus = FrameworkStatusPass
		}
		switch result.AutomatedSubstatus {
		case FrameworkStatusFail:
			result.Status = FrameworkStatusFail
		case FrameworkStatusPass:
			result.Status = FrameworkStatusManualReview
		default:
			result.Status = FrameworkStatusUnknown
		}
		return result
	}

	switch {
	case anyHostFailed:
		result.Status = FrameworkStatusFail
	case anyHostUnknown:
		result.Status = FrameworkStatusUnknown
	default:
		result.Status = FrameworkStatusPass
	}
	return result
}

func fwHostDistro(host models.Host, snap *models.Snapshot) string {
	distro := strings.ToLower(strings.TrimSpace(host.Distro))
	if distro == "" && snap != nil {
		distro = strings.ToLower(strings.TrimSpace(snap.Facts.Host.Distro))
	}
	return distro
}

func fwHostDisplayName(entry fwHostEntry) string {
	name := strings.TrimSpace(entry.Host.Hostname)
	if name == "" && entry.Snapshot != nil {
		name = strings.TrimSpace(entry.Snapshot.Facts.Host.Hostname)
	}
	if name == "" {
		name = entry.Host.ID
	}
	return name
}

func fwDistroMatches(distro string, targets []string) bool {
	if distro == "" {
		return false
	}
	for _, target := range targets {
		if distro == strings.ToLower(strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func fwJoinSummary(parts ...string) string {
	filtered := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			filtered = append(filtered, trimmed)
		}
	}
	return strings.Join(filtered, "; ")
}

func fwCheckUnknown(outcome fwHostOutcome, fields map[string]string) fwHostOutcome {
	if fields != nil {
		if outcome.Fields == nil {
			outcome.Fields = make(map[string]string, len(fields))
		}
		for key, value := range fields {
			outcome.Fields[key] = value
		}
	}
	if outcome.Summary == "" {
		outcome.Summary = "insufficient evidence"
	}
	return outcome
}

func fwGetCompliance(ctx fwHostContext) (*models.CompliancePosture, map[string]string, string) {
	fields := map[string]string{}
	if ctx.Snapshot == nil {
		fields["facts.snapshot"] = "missing"
		return nil, fields, "no snapshot observed for host"
	}
	if !fwStrictCollectorAuthoritative(ctx.Snapshot, "compliance", ctx.Now, ctx.MaxAge, ctx.MaxSkew) {
		fields["facts.collector_reports.compliance"] = "not_authoritative_fresh_complete"
		return nil, fields, "compliance collector evidence missing, stale, future, truncated, or non-authoritative"
	}
	posture := ctx.Snapshot.Facts.Compliance
	if posture == nil {
		fields["facts.compliance"] = "missing"
		return nil, fields, "compliance posture not observed"
	}
	return posture, fields, ""
}

func fwRequireCollector(ctx fwHostContext, name string, fields map[string]string) string {
	if ctx.Snapshot == nil {
		fields["facts.snapshot"] = "missing"
		return "no snapshot observed for host"
	}
	if !fwStrictCollectorAuthoritative(ctx.Snapshot, name, ctx.Now, ctx.MaxAge, ctx.MaxSkew) {
		fields["facts.collector_reports."+name] = "not_authoritative_fresh_complete"
		return name + " collector evidence missing, stale, future, truncated, or non-authoritative"
	}
	return ""
}

func fwOutcome(status, summary string, fields map[string]string) fwHostOutcome {
	return fwHostOutcome{Status: status, Summary: summary, Fields: fields}
}

func fwBool(value bool) string {
	return strconv.FormatBool(value)
}

func fwInt(value int) string {
	return strconv.Itoa(value)
}

func fwCombine(summary string, outcomes ...fwHostOutcome) fwHostOutcome {
	fields := map[string]string{}
	failed, unknown := false, false
	reasons := make([]string, 0, len(outcomes))
	for _, outcome := range outcomes {
		for key, value := range outcome.Fields {
			fields[key] = value
		}
		switch outcome.Status {
		case FrameworkStatusFail:
			failed = true
		case FrameworkStatusPass:
		default:
			unknown = true
		}
		if outcome.Status != FrameworkStatusPass && strings.TrimSpace(outcome.Summary) != "" {
			reasons = append(reasons, outcome.Summary)
		}
	}
	if len(fields) == 0 {
		fields = nil
	}
	if failed {
		if len(reasons) == 0 {
			reasons = append(reasons, summary)
		}
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(reasons...), fields)
	}
	if unknown {
		if len(reasons) == 0 {
			reasons = append(reasons, "technical evidence incomplete")
		}
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(reasons...), fields)
	}
	return fwOutcome(FrameworkStatusPass, summary, fields)
}

func fwCheckSSHHardening(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	if reason := fwRequireCollector(ctx, "ssh", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	ssh := ctx.Snapshot.Facts.SSH
	fields["facts.ssh.present"] = fwBool(ssh.Present)
	fields["facts.ssh.permit_root_login"] = ssh.PermitRootLogin
	fields["facts.ssh.password_authentication"] = ssh.PasswordAuthentication
	fields["facts.ssh.permit_empty_passwords"] = ssh.PermitEmptyPasswords
	fields["facts.ssh.max_auth_tries"] = fwInt(ssh.MaxAuthTries)
	fields["facts.ssh.x11_forwarding"] = ssh.X11Forwarding

	hasConfig := ssh.Present || strings.TrimSpace(ssh.PermitRootLogin) != "" ||
		strings.TrimSpace(ssh.PasswordAuthentication) != "" || strings.TrimSpace(ssh.PermitEmptyPasswords) != "" ||
		ssh.MaxAuthTries > 0 || strings.TrimSpace(ssh.X11Forwarding) != ""
	if !hasConfig {
		return fwOutcome(FrameworkStatusPass, "ssh server not configured on host", fields)
	}

	failed := false
	unknown := false
	issues := make([]string, 0, 5)
	root := strings.ToLower(strings.TrimSpace(ssh.PermitRootLogin))
	switch root {
	case "no", "prohibit-password", "without-password":
	case "":
		unknown = true
		issues = append(issues, "ssh permit_root_login unobserved")
	default:
		failed = true
		issues = append(issues, "ssh root login is enabled")
	}
	password := strings.ToLower(strings.TrimSpace(ssh.PasswordAuthentication))
	switch password {
	case "no":
	case "":
		unknown = true
		issues = append(issues, "ssh password_authentication unobserved")
	default:
		failed = true
		issues = append(issues, "ssh password authentication is enabled")
	}
	empty := strings.ToLower(strings.TrimSpace(ssh.PermitEmptyPasswords))
	switch empty {
	case "no":
	case "":
		unknown = true
		issues = append(issues, "ssh permit_empty_passwords unobserved")
	default:
		failed = true
		issues = append(issues, "ssh empty passwords are permitted")
	}
	switch {
	case ssh.MaxAuthTries <= 0:
		unknown = true
		issues = append(issues, "ssh max_auth_tries unobserved")
	case ssh.MaxAuthTries > 4:
		failed = true
		issues = append(issues, "ssh max_auth_tries exceeds 4")
	}
	x11 := strings.ToLower(strings.TrimSpace(ssh.X11Forwarding))
	switch x11 {
	case "no":
	case "":
		unknown = true
		issues = append(issues, "ssh x11_forwarding unobserved")
	default:
		failed = true
		issues = append(issues, "ssh x11 forwarding is enabled")
	}

	if failed {
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(issues...), fields)
	}
	if unknown {
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(issues...), fields)
	}
	return fwOutcome(FrameworkStatusPass, "ssh server hardening directives satisfied", fields)
}

func fwCheckFirewall(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	if reason := fwRequireCollector(ctx, "firewall", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fw := ctx.Snapshot.Facts.Firewall
	fields["facts.firewall.active"] = fwBool(fw.Active)
	fields["facts.firewall.default_inbound"] = fw.DefaultInbound
	fields["facts.firewall.backend"] = fw.Backend
	if !fw.Active {
		return fwOutcome(FrameworkStatusFail, "firewall is not active", fields)
	}
	inbound := strings.ToLower(strings.TrimSpace(fw.DefaultInbound))
	switch inbound {
	case "deny", "drop":
		return fwOutcome(FrameworkStatusPass, "firewall active with default inbound deny", fields)
	case "":
		return fwOutcome(FrameworkStatusUnknown, "firewall default inbound policy unobserved", fields)
	default:
		return fwOutcome(FrameworkStatusFail, "firewall default inbound policy is not deny", fields)
	}
}

func fwCheckAuditLogging(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.auditd_active"] = fwBool(c.AuditdActive)
	fields["facts.compliance.audit_rules_observed"] = fwBool(c.AuditRulesObserved)
	fields["facts.compliance.audit_rule_count"] = fwInt(c.AuditRuleCount)
	fields["facts.compliance.auditd_conf_observed"] = fwBool(c.AuditdConfObserved)
	fields["facts.compliance.audit_max_log_action"] = c.AuditMaxLogAction
	fields["facts.compliance.audit_space_left_action"] = c.AuditSpaceLeftAction

	if !c.AuditdActive {
		return fwOutcome(FrameworkStatusFail, "auditd is not active", fields)
	}
	if !c.AuditRulesObserved {
		return fwOutcome(FrameworkStatusUnknown, "audit rule observation status is unavailable", fields)
	}
	if c.AuditRuleCount <= 0 {
		return fwOutcome(FrameworkStatusFail, "auditd has no loaded rules", fields)
	}
	if !c.AuditdConfObserved {
		return fwOutcome(FrameworkStatusUnknown, "auditd configuration observation status is unavailable", fields)
	}
	maxAction := strings.ToLower(strings.TrimSpace(c.AuditMaxLogAction))
	spaceAction := strings.ToLower(strings.TrimSpace(c.AuditSpaceLeftAction))
	if maxAction == "" || spaceAction == "" {
		return fwOutcome(FrameworkStatusUnknown, "auditd log actions are not observed", fields)
	}
	if maxAction == "ignore" || spaceAction == "ignore" {
		return fwOutcome(FrameworkStatusFail, "auditd log actions include ignore", fields)
	}
	return fwOutcome(FrameworkStatusPass, "auditd active with loaded rules and log actions", fields)
}

func fwCheckSysctls(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	s := c.Sysctls
	failed := false
	unknown := false
	issues := make([]string, 0, 8)
	if s.ASLR == nil {
		fields["facts.compliance.sysctls.aslr"] = "unobserved"
		unknown = true
		issues = append(issues, "kernel aslr sysctl unobserved")
	} else {
		fields["facts.compliance.sysctls.aslr"] = fwInt(*s.ASLR)
		if *s.ASLR != 2 {
			failed = true
			issues = append(issues, "kernel aslr sysctl is not 2")
		}
	}
	checkInt := func(name string, value *int, ok func(int) bool, violation string) {
		key := "facts.compliance.sysctls." + name
		if value == nil {
			fields[key] = "unobserved"
			unknown = true
			issues = append(issues, "kernel "+name+" sysctl unobserved")
			return
		}
		fields[key] = fwInt(*value)
		if !ok(*value) {
			failed = true
			issues = append(issues, violation)
		}
	}
	checkInt("ip_forward", s.IPForward, func(v int) bool { return v == 0 }, "ip forwarding is enabled")
	checkInt("rp_filter", s.RPFilter, func(v int) bool { return v >= 1 }, "reverse path filtering is disabled")
	checkInt("accept_redirects", s.AcceptRedirects, func(v int) bool { return v == 0 }, "icmp redirects are accepted")
	checkInt("tcp_syncookies", s.TCPSyncookies, func(v int) bool { return v == 1 }, "tcp syncookies are disabled")
	checkInt("suid_dumpable", s.SUIDDumpable, func(v int) bool { return v == 0 }, "suid core dumps are enabled")
	checkInt("dmesg_restrict", s.DmesgRestrict, func(v int) bool { return v >= 1 }, "dmesg is not restricted")

	if failed {
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(issues...), fields)
	}
	if unknown {
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(issues...), fields)
	}
	return fwOutcome(FrameworkStatusPass, "kernel sysctl hardening values satisfied", fields)
}

func fwCheckPasswordAccountPolicy(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.shadow_observed"] = fwBool(c.ShadowObserved)
	fields["facts.compliance.empty_password_accounts"] = fwInt(c.EmptyPasswordAccounts)
	fields["facts.compliance.passwd_observed"] = fwBool(c.PasswdObserved)
	fields["facts.compliance.extra_uid0_accounts"] = fwInt(len(c.ExtraUID0Accounts))
	fields["facts.compliance.login_defs_observed"] = fwBool(c.LoginDefsObserved)
	fields["facts.compliance.pass_max_days"] = fwInt(c.PassMaxDays)
	fields["facts.compliance.pass_min_len"] = fwInt(c.PassMinLen)

	failed := false
	unknown := false
	issues := make([]string, 0, 3)
	if c.EmptyPasswordAccounts > 0 {
		failed = true
		issues = append(issues, "accounts with empty passwords observed")
	} else if !c.ShadowObserved {
		unknown = true
		issues = append(issues, "shadow password observation unavailable")
	}
	if len(c.ExtraUID0Accounts) > 0 {
		failed = true
		issues = append(issues, "extra uid 0 accounts observed")
	} else if !c.PasswdObserved {
		unknown = true
		issues = append(issues, "passwd account observation unavailable")
	}
	if !c.LoginDefsObserved {
		unknown = true
		issues = append(issues, "login.defs password policy observation unavailable")
	} else {
		if c.PassMaxDays <= 0 {
			unknown = true
			issues = append(issues, "password maximum age unobserved")
		} else if c.PassMaxDays > 365 {
			failed = true
			issues = append(issues, "password maximum age exceeds 365 days")
		}
		if c.PassMinLen <= 0 {
			unknown = true
			issues = append(issues, "password minimum length unobserved")
		} else if c.PassMinLen < 12 {
			failed = true
			issues = append(issues, "password minimum length is below 12")
		}
	}
	if failed {
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(issues...), fields)
	}
	if unknown {
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(issues...), fields)
	}
	return fwOutcome(FrameworkStatusPass, "password and account policy satisfied", fields)
}

func fwCheckTimeSync(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.time_sync_active"] = fwBool(c.TimeSyncActive)
	fields["facts.compliance.time_sync_service"] = c.TimeSyncService
	if !c.TimeSyncActive {
		return fwOutcome(FrameworkStatusFail, "time synchronization is not active", fields)
	}
	return fwOutcome(FrameworkStatusPass, "time synchronization is active", fields)
}

func fwCheckAutoUpdates(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.auto_updates_enabled"] = fwBool(c.AutoUpdatesEnabled)
	fields["facts.compliance.auto_updates_service"] = c.AutoUpdatesService
	if !c.AutoUpdatesEnabled {
		return fwOutcome(FrameworkStatusFail, "automatic security updates are not enabled", fields)
	}
	return fwOutcome(FrameworkStatusPass, "automatic security updates are enabled", fields)
}

func fwCheckSSHCrypto(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.ssh_crypto_observed"] = fwBool(c.SSHCryptoObserved)
	fields["facts.compliance.weak_ssh_crypto"] = fwInt(len(c.WeakSSHCrypto))
	if len(c.WeakSSHCrypto) > 0 {
		return fwOutcome(FrameworkStatusFail, "weak ssh cryptographic algorithms are enabled", fields)
	}
	if !c.SSHCryptoObserved {
		return fwOutcome(FrameworkStatusUnknown, "ssh cryptographic algorithm observation unavailable", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no weak ssh cryptographic algorithms observed", fields)
}

func fwCheckSELinuxEnforcing(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	framework := strings.ToLower(strings.TrimSpace(c.MACFramework))
	mode := strings.ToLower(strings.TrimSpace(c.MACMode))
	fields["facts.compliance.mac_framework"] = c.MACFramework
	fields["facts.compliance.mac_mode"] = c.MACMode
	if framework == "selinux" {
		switch mode {
		case "enforcing":
			return fwOutcome(FrameworkStatusPass, "selinux is enforcing", fields)
		case "":
			return fwOutcome(FrameworkStatusUnknown, "selinux mode unobserved", fields)
		default:
			return fwOutcome(FrameworkStatusFail, "selinux is not enforcing", fields)
		}
	}
	if framework == "apparmor" {
		return fwOutcome(FrameworkStatusUnknown, "apparmor module enabled; selinux enforcement unobserved", fields)
	}
	if framework == "" {
		return fwOutcome(FrameworkStatusUnknown, "mac framework unobserved", fields)
	}
	return fwOutcome(FrameworkStatusFail, "selinux is not enabled", fields)
}

func fwCheckAppArmorProfiles(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	framework := strings.ToLower(strings.TrimSpace(c.MACFramework))
	fields["facts.compliance.mac_framework"] = c.MACFramework
	fields["facts.compliance.mac_mode"] = c.MACMode
	fields["facts.compliance.apparmor_profile_enforcement"] = "uncollected"
	if framework == "apparmor" {
		return fwOutcome(FrameworkStatusUnknown, "apparmor module enabled; profile enforcement status uncollected", fields)
	}
	if framework == "" {
		return fwOutcome(FrameworkStatusUnknown, "mac framework unobserved", fields)
	}
	return fwOutcome(FrameworkStatusFail, "apparmor is not enabled", fields)
}

func fwCheckMACEnforcement(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	framework := strings.ToLower(strings.TrimSpace(c.MACFramework))
	mode := strings.ToLower(strings.TrimSpace(c.MACMode))
	fields["facts.compliance.mac_framework"] = c.MACFramework
	fields["facts.compliance.mac_mode"] = c.MACMode
	switch framework {
	case "selinux":
		if mode == "enforcing" {
			return fwOutcome(FrameworkStatusPass, "selinux is enforcing", fields)
		}
		if mode == "" {
			return fwOutcome(FrameworkStatusUnknown, "mac mode unobserved", fields)
		}
		return fwOutcome(FrameworkStatusFail, "mac framework is not enforcing", fields)
	case "apparmor":
		return fwOutcome(FrameworkStatusUnknown, "apparmor module enabled; profile enforcement status uncollected", fields)
	case "":
		return fwOutcome(FrameworkStatusUnknown, "mac framework unobserved", fields)
	default:
		return fwOutcome(FrameworkStatusFail, "no enforcing mac framework observed", fields)
	}
}

func fwCheckFapolicyd(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	mode := strings.ToLower(strings.TrimSpace(c.FapolicydMode))
	fields["facts.compliance.fapolicyd_mode"] = c.FapolicydMode
	fields["facts.compliance.fapolicyd_integrity"] = c.FapolicydIntegrity
	switch mode {
	case "enforcing":
		return fwOutcome(FrameworkStatusPass, "fapolicyd is enforcing", fields)
	case "":
		return fwOutcome(FrameworkStatusUnknown, "fapolicyd mode unobserved", fields)
	default:
		return fwOutcome(FrameworkStatusFail, "fapolicyd is not enforcing", fields)
	}
}

func fwCheckCryptoPolicy(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	policy := strings.ToUpper(strings.TrimSpace(c.CryptoPolicy))
	fields["facts.compliance.fips_enabled"] = fwBool(c.FIPSEnabled)
	fields["facts.compliance.crypto_policy"] = c.CryptoPolicy
	if policy != "" {
		parts := strings.Split(policy, ":")
		base := strings.TrimSpace(parts[0])
		if base == "" {
			return fwOutcome(FrameworkStatusUnknown, "system crypto policy base is unobserved", fields)
		}
		if base == "LEGACY" {
			return fwOutcome(FrameworkStatusFail, "system crypto policy is legacy or weak", fields)
		}
		for _, raw := range parts[1:] {
			switch strings.TrimSpace(raw) {
			case "NO-FIPS", "SHA1", "AD-SUPPORT", "AD-SUPPORT-LEGACY", "LEGACY":
				return fwOutcome(FrameworkStatusFail, "system crypto policy is legacy or weak", fields)
			}
		}
		return fwOutcome(FrameworkStatusPass, "system crypto policy is non-legacy", fields)
	}
	if c.FIPSEnabled {
		return fwOutcome(FrameworkStatusPass, "fips mode enabled with system crypto policy", fields)
	}
	return fwOutcome(FrameworkStatusUnknown, "system crypto policy unobserved", fields)
}

func fwCheckFIPS(ctx fwHostContext) fwHostOutcome {
	c, fields, reason := fwGetCompliance(ctx)
	if reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	fields["facts.compliance.fips_enabled"] = fwBool(c.FIPSEnabled)
	if !c.FIPSEnabled {
		return fwOutcome(FrameworkStatusFail, "fips mode is not enabled", fields)
	}
	return fwOutcome(FrameworkStatusPass, "fips mode is enabled", fields)
}

func fwOpenFindingPresent(findings []models.Finding, category models.FindingCategory) (bool, int) {
	count := 0
	for _, finding := range findings {
		if finding.Status != models.FindingStatusOpen || finding.Category != category {
			continue
		}
		if finding.Severity != models.SeverityCritical && finding.Severity != models.SeverityHigh {
			continue
		}
		count++
	}
	return count > 0, count
}

func fwCheckNoCVEFindings(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	present, count := fwOpenFindingPresent(ctx.Findings, models.CategoryCVE)
	fields["findings.visible"] = fwBool(ctx.Opts.FindingsVisible)
	fields["findings.open.critical_high.cve"] = fwInt(count)
	if present {
		return fwOutcome(FrameworkStatusFail, "open critical or high cve finding present on host", fields)
	}
	if reason := fwRequireCollector(ctx, "packages", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	if !ctx.Opts.FindingsVisible {
		return fwOutcome(FrameworkStatusUnknown, "findings visibility is required to prove cve absence", fields)
	}
	ev, ok := ctx.Opts.AnalysisByHost[ctx.Host.ID]
	fields["analysis.present"] = fwBool(ok)
	fields["analysis.snapshot_matches"] = fwBool(ok && ev.SnapshotID != "" && ev.SnapshotID == ctx.Snapshot.ID)
	fields["analysis.completed"] = fwBool(ok && ev.AnalysisCompleted)
	fields["analysis.osv_outcome_recorded"] = fwBool(ok && ev.OSVOutcomeRecorded)
	fields["analysis.osv_failed"] = fwBool(ok && ev.OSVFailed)
	if !ok || ev.SnapshotID == "" || ev.SnapshotID != ctx.Snapshot.ID || !ev.AnalysisCompleted {
		return fwOutcome(FrameworkStatusUnknown, "matching completed analysis evidence for latest snapshot unavailable", fields)
	}
	if !ev.OSVOutcomeRecorded || ev.OSVFailed {
		return fwOutcome(FrameworkStatusUnknown, "osv vulnerability outcome unavailable or failed", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no open critical or high cve findings with authoritative package evidence", fields)
}

func fwCheckNoExposureFindings(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	present, count := fwOpenFindingPresent(ctx.Findings, models.CategoryExposure)
	fields["findings.visible"] = fwBool(ctx.Opts.FindingsVisible)
	fields["findings.open.critical_high.exposure"] = fwInt(count)
	if present {
		return fwOutcome(FrameworkStatusFail, "open critical or high exposure finding present on host", fields)
	}
	if reason := fwRequireCollector(ctx, "ports", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	if portsRep, ok := ctx.Snapshot.Facts.RawCollectorReport("ports"); ok {
		incomplete := (portsRep.PortsCompleteFamilies != nil && !*portsRep.PortsCompleteFamilies) ||
			(portsRep.PortsCompleteFamilies == nil && (ctx.Snapshot.Facts.EvidenceSchemaVersion >= models.CurrentEvidenceSchemaVersion || portsRep.SchemaVersion >= models.CurrentEvidenceSchemaVersion || portsRep.Observation != nil))
		if incomplete {
			fields["facts.collector_reports.ports.complete_families"] = "false"
			return fwOutcome(FrameworkStatusUnknown, "ports collector did not observe complete address families", fields)
		}
		fields["facts.collector_reports.ports.complete_families"] = "true"
	}
	if reason := fwRequireCollector(ctx, "firewall", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	if !ctx.Opts.FindingsVisible {
		return fwOutcome(FrameworkStatusUnknown, "findings visibility is required to prove exposure absence", fields)
	}
	ev, ok := ctx.Opts.AnalysisByHost[ctx.Host.ID]
	fields["analysis.present"] = fwBool(ok)
	fields["analysis.snapshot_matches"] = fwBool(ok && ev.SnapshotID != "" && ev.SnapshotID == ctx.Snapshot.ID)
	fields["analysis.completed"] = fwBool(ok && ev.AnalysisCompleted)
	if !ok || ev.SnapshotID == "" || ev.SnapshotID != ctx.Snapshot.ID || !ev.AnalysisCompleted {
		return fwOutcome(FrameworkStatusUnknown, "matching completed analysis evidence for latest snapshot unavailable", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no open critical or high exposure findings with authoritative port and firewall evidence", fields)
}

func fwOpenKernelRebootFindingPresent(findings []models.Finding) bool {
	for _, finding := range findings {
		if finding.Status == models.FindingStatusOpen && finding.RuleID == "kernel-reboot-required" {
			return true
		}
	}
	return false
}

func fwCheckKernelRebootPosture(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	openReboot := fwOpenKernelRebootFindingPresent(ctx.Findings)
	fields["findings.visible"] = fwBool(ctx.Opts.FindingsVisible)
	fields["findings.open.kernel_reboot_required"] = fwBool(openReboot)
	if openReboot {
		return fwOutcome(FrameworkStatusFail, "open kernel-reboot-required finding present on host", fields)
	}
	if reason := fwRequireCollector(ctx, "host", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	if reason := fwRequireCollector(ctx, "packages", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	obsState, obsReason := models.EvaluateResourceObservation(ctx.Snapshot.Facts.Host.KernelObservation, ctx.Now, ctx.MaxAge, ctx.MaxSkew, true)
	if obsState != models.ObservationStatePresent {
		fields["facts.host.kernel_observation"] = obsState
		if obsReason != "" {
			fields["facts.host.kernel_observation_reason"] = obsReason
		}
		return fwOutcome(FrameworkStatusUnknown, "kernel observation missing, stale, future, or non-authoritative", fields)
	}
	// Align already-validated framework timestamps to ctx.Now so kernelposture's 15m default does not reject snapshots inside ctx.MaxAge.
	evalFacts := ctx.Snapshot.Facts
	reports := make(map[string]models.CollectorReport, len(evalFacts.CollectorReports))
	obsAt := ctx.Now
	for name, rep := range evalFacts.CollectorReports {
		if name == "host" || name == "packages" {
			rep.StartedAt = ctx.Now
			rep.CollectedAt = ctx.Now
			if rep.Observation != nil {
				repObs := *rep.Observation
				repObs.ObservedAt = &obsAt
				rep.Observation = &repObs
			}
		}
		reports[name] = rep
	}
	evalFacts.CollectorReports = reports
	obsCopy := *evalFacts.Host.KernelObservation
	obsCopy.ObservedAt = &obsAt
	evalFacts.Host.KernelObservation = &obsCopy
	assessment := kernelposture.Evaluate(ctx.Host, evalFacts, ctx.Now, nil)
	fields["running_release"] = assessment.RunningRelease
	fields["installed_latest"] = ""
	if assessment.InstalledLatest != nil {
		fields["installed_latest"] = assessment.InstalledLatest.Version
		fields["installed_latest_package"] = assessment.InstalledLatest.Name
	}
	fields["livepatched"] = fwBool(assessment.Livepatched)
	fields["reboot_required"] = fwBool(assessment.RebootRequired)
	fields["reboot_observation_state"] = assessment.RebootObservation.State
	fields["reboot_observation_reason"] = assessment.RebootObservation.Reason
	if assessment.RebootRequired && !assessment.Livepatched {
		return fwOutcome(FrameworkStatusFail, "running kernel does not match latest installed security kernel", fields)
	}
	if !ctx.Opts.FindingsVisible {
		return fwOutcome(FrameworkStatusUnknown, "findings visibility is required to verify absence of open kernel reboot findings", fields)
	}
	if assessment.RunningRelease == "" {
		return fwOutcome(FrameworkStatusUnknown, "running kernel release unobserved", fields)
	}
	if assessment.Livepatched {
		return fwOutcome(FrameworkStatusPass, "kernel is covered by active livepatch", fields)
	}
	if assessment.RebootObservation.State == models.ObservationStateUnknown {
		return fwOutcome(FrameworkStatusUnknown, "kernel reboot posture observation is unknown", fields)
	}
	return fwOutcome(FrameworkStatusPass, "running kernel matches latest installed security kernel", fields)
}

func fwParseFIMOctalMode(mode string) (uint32, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(mode))
	trimmed = strings.TrimPrefix(trimmed, "0o")
	if trimmed == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil {
		return 0, false
	}
	return uint32(value), true
}

func fwFindFIMEntry(entries []models.FIMEntry, target string) (models.FIMEntry, bool) {
	for _, entry := range entries {
		p := strings.TrimSpace(entry.Path)
		if p == target || path.Clean(p) == target {
			return entry, true
		}
	}
	return models.FIMEntry{}, false
}

func fwFIMEntryObservationFresh(entry models.FIMEntry, now time.Time, maxAge, maxSkew time.Duration) bool {
	if entry.Observation == nil || entry.Observation.ObservedAt == nil || entry.Observation.ObservedAt.IsZero() {
		return true
	}
	obsAt := *entry.Observation.ObservedAt
	return now.Sub(obsAt) <= maxAge && !obsAt.After(now.Add(maxSkew))
}

func fwCheckHostFIMIntegrity(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	if reason := fwRequireCollector(ctx, "fim", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	entries := ctx.Snapshot.Facts.FIM
	fields["facts.fim.entries"] = fwInt(len(entries))
	if len(entries) == 0 {
		return fwOutcome(FrameworkStatusUnknown, "fim evidence is empty or unavailable", fields)
	}
	preload, ok := fwFindFIMEntry(entries, "/etc/ld.so.preload")
	if !ok {
		fields["facts.fim.ld_so_preload"] = "unobserved"
		return fwOutcome(FrameworkStatusUnknown, "/etc/ld.so.preload observation is missing", fields)
	}
	switch {
	case preload.Exists:
		fields["facts.fim.ld_so_preload"] = "present"
		return fwOutcome(FrameworkStatusFail, "/etc/ld.so.preload is present on host", fields)
	case preload.Observation != nil && preload.Observation.State == models.ObservationStateUnknown:
		fields["facts.fim.ld_so_preload"] = "unknown"
		return fwOutcome(FrameworkStatusUnknown, "/etc/ld.so.preload observation is unknown", fields)
	case !fwFIMEntryObservationFresh(preload, ctx.Now, ctx.MaxAge, ctx.MaxSkew):
		fields["facts.fim.ld_so_preload"] = "stale"
		return fwOutcome(FrameworkStatusUnknown, "/etc/ld.so.preload observation is stale or future", fields)
	case !preload.Exists && preload.MissingReason != "not_found" && (preload.Observation == nil || preload.Observation.State != models.ObservationStateAbsent):
		fields["facts.fim.ld_so_preload"] = "unknown"
		return fwOutcome(FrameworkStatusUnknown, "/etc/ld.so.preload absence is unverified", fields)
	default:
		fields["facts.fim.ld_so_preload"] = "absent"
	}

	critical := []string{"/etc/passwd", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/audit/auditd.conf"}
	failed := false
	unknown := false
	issues := make([]string, 0, len(critical)+1)
	for _, target := range critical {
		entry, found := fwFindFIMEntry(entries, target)
		key := "facts.fim." + strings.TrimPrefix(target, "/etc/")
		key = strings.ReplaceAll(key, "/", "_")
		if !found {
			fields[key] = "unobserved"
			unknown = true
			issues = append(issues, target+" observation is missing")
			continue
		}
		if entry.Observation != nil && entry.Observation.State == models.ObservationStateUnknown {
			fields[key] = "unknown"
			unknown = true
			issues = append(issues, target+" observation is unknown")
			continue
		}
		if !entry.Exists {
			if target == "/etc/passwd" {
				fields[key] = "unknown"
				unknown = true
				issues = append(issues, target+" presence is unverified")
				continue
			}
			if !fwFIMEntryObservationFresh(entry, ctx.Now, ctx.MaxAge, ctx.MaxSkew) {
				fields[key] = "stale"
				unknown = true
				issues = append(issues, target+" observation is stale or future")
				continue
			}
			if entry.MissingReason == "not_found" && (entry.Observation == nil || entry.Observation.State == models.ObservationStateAbsent) {
				fields[key] = "absent"
				continue
			}
			fields[key] = "unknown"
			unknown = true
			issues = append(issues, target+" absence is unverified")
			continue
		}
		fields[key+".uid"] = fwInt(entry.UID)
		fields[key+".mode"] = entry.Mode
		if entry.UID != 0 {
			failed = true
			issues = append(issues, target+" is not owned by root")
		}
		mode, ok := fwParseFIMOctalMode(entry.Mode)
		if !ok {
			unknown = true
			issues = append(issues, target+" permission mode is unobserved")
			continue
		}
		switch target {
		case "/etc/passwd":
			if mode&0o7133 != 0 {
				failed = true
				issues = append(issues, target+" permissions are too permissive")
			}
		case "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/audit/auditd.conf":
			if mode&0o7137 != 0 {
				failed = true
				issues = append(issues, target+" permissions are too permissive")
			}
		}
		if !fwFIMEntryObservationFresh(entry, ctx.Now, ctx.MaxAge, ctx.MaxSkew) {
			fields[key] = "stale"
			unknown = true
			issues = append(issues, target+" observation is stale or future")
		}
	}
	if failed {
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(issues...), fields)
	}
	if unknown {
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(issues...), fields)
	}
	return fwOutcome(FrameworkStatusPass, "/etc/ld.so.preload is absent and critical system file permissions are hardened", fields)
}

func fwCheckStaleLibraries(ctx fwHostContext) fwHostOutcome {
	fields := map[string]string{}
	if reason := fwRequireCollector(ctx, "stale_libraries", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	stale := ctx.Snapshot.Facts.StaleLibraries
	fields["facts.stale_libraries.count"] = fwInt(len(stale))
	if len(stale) > 0 {
		return fwOutcome(FrameworkStatusFail, "running processes hold deleted shared libraries", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no running processes hold deleted shared libraries", fields)
}

func fwLegacyTLSVersion(version string) bool {
	normalized := strings.ToLower(strings.TrimSpace(version))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.ReplaceAll(normalized, " ", "")
	switch normalized {
	case "ssl3", "ssl30", "sslv3", "tls10", "tls1.0", "tlsv1.0", "tlsv10", "tls1.1", "tlsv1.1", "tls11", "1.0", "1.1":
		return true
	}
	return false
}

func fwSupportedTLSVersion(version string) bool {
	normalized := strings.ToLower(strings.TrimSpace(version))
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.ReplaceAll(normalized, " ", "")
	switch normalized {
	case "tls12", "tls1.2", "tlsv1.2", "tlsv12", "1.2",
		"tls13", "tls1.3", "tlsv1.3", "tlsv13", "1.3":
		return true
	}
	return false
}

func fwSSHCryptoAuthoritative(ctx fwHostContext) bool {
	c, _, reason := fwGetCompliance(ctx)
	if reason != "" {
		return false
	}
	return c.SSHCryptoObserved && len(c.WeakSSHCrypto) == 0
}

func fwCheckTLSCertificates(ctx fwHostContext) fwHostOutcome {
	return fwCheckTLSCertificatesWithSSHProof(ctx, false)
}

func fwCheckTLSCertificatesWithSSHProof(ctx fwHostContext, allowSSHProof bool) fwHostOutcome {
	fields := map[string]string{}
	if reason := fwRequireCollector(ctx, "tls", fields); reason != "" {
		return fwOutcome(FrameworkStatusUnknown, reason, fields)
	}
	certs := ctx.Snapshot.Facts.TLSCerts
	fields["facts.tls_certs.count"] = fwInt(len(certs))
	sshProof := allowSSHProof && fwSSHCryptoAuthoritative(ctx)
	if len(certs) == 0 {
		if sshProof {
			return fwOutcome(FrameworkStatusPass, "no live tls endpoints observed with authoritative ssh crypto posture", fields)
		}
		return fwOutcome(FrameworkStatusUnknown, "no tls certificates observed on host", fields)
	}
	failed := false
	unknown := false
	issues := make([]string, 0, 5)
	hasSupportedLiveTLS := false
	for i, cert := range certs {
		prefix := fmt.Sprintf("facts.tls_certs[%d]", i)
		fields[prefix+".target"] = cert.Target
		fields[prefix+".tls_version"] = cert.TLSVersion
		if cert.Error != "" {
			fields[prefix+".error"] = cert.Error
			unknown = true
			issues = append(issues, "tls certificate observation error present")
			continue
		}
		if !cert.NotAfter.IsZero() {
			remaining := cert.NotAfter.Sub(ctx.Now)
			days := int(math.Floor(remaining.Hours() / 24.0))
			fields[prefix+".not_after"] = cert.NotAfter.UTC().Format(time.RFC3339)
			fields[prefix+".days_remaining"] = fwInt(days)
			if !cert.NotAfter.After(ctx.Now) {
				failed = true
				issues = append(issues, "tls certificate is expired")
			}
		} else {
			fields[prefix+".not_after"] = "unobserved"
			if cert.Expired {
				failed = true
				issues = append(issues, "tls certificate is expired")
			} else {
				unknown = true
				issues = append(issues, "tls certificate expiry unobserved")
			}
		}
		if !cert.NotBefore.IsZero() {
			fields[prefix+".not_before"] = cert.NotBefore.UTC().Format(time.RFC3339)
			if ctx.Now.Before(cert.NotBefore) {
				failed = true
				issues = append(issues, "tls certificate is not yet valid")
			}
		} else {
			fields[prefix+".not_before"] = "unobserved"
		}
		if fwLegacyTLSVersion(cert.TLSVersion) {
			failed = true
			issues = append(issues, "tls certificate uses a legacy protocol version")
		} else if isLiveTLSEndpoint(cert) {
			if fwSupportedTLSVersion(cert.TLSVersion) {
				hasSupportedLiveTLS = true
			} else {
				unknown = true
				issues = append(issues, "tls protocol version is unrecognized or unobserved on live endpoint")
			}
		}
	}
	if failed {
		return fwOutcome(FrameworkStatusFail, fwJoinSummary(issues...), fields)
	}
	if !hasSupportedLiveTLS && !sshProof {
		unknown = true
		issues = append(issues, "tls protocol version not observed on a supported live endpoint")
	}
	if unknown {
		return fwOutcome(FrameworkStatusUnknown, fwJoinSummary(issues...), fields)
	}
	return fwOutcome(FrameworkStatusPass, "observed tls certificates are valid at evaluation time", fields)
}

func fwCheckSSHAndPasswordPolicy(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"ssh and password account policy satisfied",
		fwCheckSSHHardening(ctx),
		fwCheckPasswordAccountPolicy(ctx),
	)
}

func fwCheckFirewallAndExposures(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"firewall boundary controls and exposure absence satisfied",
		fwCheckFirewall(ctx),
		fwCheckNoExposureFindings(ctx),
	)
}

func fwCheckTransportEncryption(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"tls and ssh transport encryption controls satisfied",
		fwCheckTLSCertificatesWithSSHProof(ctx, true),
		fwCheckSSHCrypto(ctx),
	)
}

func fwCheckCryptoPolicyAndTransport(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"tls, ssh, and system crypto policy controls satisfied",
		fwCheckTLSCertificatesWithSSHProof(ctx, true),
		fwCheckSSHCrypto(ctx),
		fwCheckCryptoPolicy(ctx),
	)
}

func fwCheckAuditAndTimeSync(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"audit logging and time synchronization controls satisfied",
		fwCheckAuditLogging(ctx),
		fwCheckTimeSync(ctx),
	)
}

func fwCheckSystemHardening(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"ssh, firewall, and kernel sysctl hardening satisfied",
		fwCheckSSHHardening(ctx),
		fwCheckFirewall(ctx),
		fwCheckSysctls(ctx),
	)
}

func fwCheckAccessControl(ctx fwHostContext) fwHostOutcome {
	return fwCombine(
		"access control, authentication, and mac controls satisfied",
		fwCheckSSHHardening(ctx),
		fwCheckPasswordAccountPolicy(ctx),
		fwCheckMACEnforcement(ctx),
	)
}

type fwK8sClusterEntry struct {
	Snap               store.K8sPostureSnapshot
	Posture            k8s.PostureReport
	PostureValid       bool
	PostureIntegrityOK bool
	PostureReason      string
	Audit              k8s.AuditReport
	AuditPresent       bool
	AuditValid         bool
	AuditIntegrityOK   bool
	AuditReason        string
	Fresh              bool
}

func fwK8sTimestampFresh(ts, now time.Time, maxAge, maxSkew time.Duration) bool {
	if ts.IsZero() {
		return false
	}
	if now.Sub(ts) > maxAge {
		return false
	}
	if ts.After(now.Add(maxSkew)) {
		return false
	}
	return true
}

func fwK8sSnapshotFresh(snap store.K8sPostureSnapshot, now time.Time, maxAge, maxSkew time.Duration) bool {
	return fwK8sTimestampFresh(snap.EvaluatedAt, now, maxAge, maxSkew)
}

func fwK8sParseClusterEntry(snap store.K8sPostureSnapshot, now time.Time, maxAge, maxSkew time.Duration) fwK8sClusterEntry {
	entry := fwK8sClusterEntry{Snap: snap}
	entry.Fresh = fwK8sSnapshotFresh(snap, now, maxAge, maxSkew)
	postureRaw := bytes.TrimSpace(snap.PostureJSON)
	switch {
	case len(postureRaw) == 0 || postureRaw[0] != '{':
		entry.PostureReason = "kubernetes posture report missing or malformed"
	case json.Unmarshal(postureRaw, &entry.Posture) != nil:
		entry.PostureReason = "kubernetes posture report malformed"
	default:
		entry.PostureValid = true
		entry.PostureIntegrityOK = entry.Posture.Findings != nil &&
			len(entry.Posture.Findings) == snap.PostureFindingsCount &&
			(entry.Posture.Summary.TotalFindings == 0 || entry.Posture.Summary.TotalFindings == len(entry.Posture.Findings)) &&
			fwK8sTimestampFresh(entry.Posture.EvaluatedAt, now, maxAge, maxSkew)
		if entry.PostureIntegrityOK {
			for _, f := range entry.Posture.Findings {
				if strings.TrimSpace(f.RuleID) == "" {
					entry.PostureIntegrityOK = false
					break
				}
			}
		}
		if !entry.PostureIntegrityOK {
			entry.PostureReason = "kubernetes posture report incomplete, inconsistent, or stale"
		}
	}
	auditRaw := bytes.TrimSpace(snap.AuditJSON)
	if len(auditRaw) > 0 {
		entry.AuditPresent = true
		switch {
		case auditRaw[0] != '{':
			entry.AuditReason = "kubernetes audit report malformed"
		case json.Unmarshal(auditRaw, &entry.Audit) != nil:
			entry.AuditReason = "kubernetes audit report malformed"
		default:
			entry.AuditValid = true
			entry.AuditIntegrityOK = entry.Audit.Findings != nil &&
				len(entry.Audit.Findings) == snap.AuditFindingsCount
			if entry.AuditIntegrityOK {
				for _, f := range entry.Audit.Findings {
					if strings.TrimSpace(f.RuleID) == "" {
						entry.AuditIntegrityOK = false
						break
					}
				}
			}
			if !entry.AuditIntegrityOK {
				entry.AuditReason = "kubernetes audit report incomplete or inconsistent"
			}
		}
	}
	return entry
}

func fwK8sRuleSet(rules []string) map[string]struct{} {
	set := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule != "" {
			set[rule] = struct{}{}
		}
	}
	return set
}

func fwK8sMatchedPostureFindings(report k8s.PostureReport, rules []string) (int, []string) {
	set := fwK8sRuleSet(rules)
	count := 0
	matched := map[string]struct{}{}
	for _, finding := range report.Findings {
		if _, ok := set[finding.RuleID]; !ok {
			continue
		}
		count++
		matched[finding.RuleID] = struct{}{}
	}
	return count, fwK8sSortedKeys(matched)
}

func fwK8sMatchedAuditFindings(report k8s.AuditReport, rules []string) (int, []string) {
	set := fwK8sRuleSet(rules)
	count := 0
	matched := map[string]struct{}{}
	for _, finding := range report.Findings {
		if _, ok := set[finding.RuleID]; !ok {
			continue
		}
		count++
		matched[finding.RuleID] = struct{}{}
	}
	return count, fwK8sSortedKeys(matched)
}

func fwK8sSortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func fwK8sEvaluatedAtField(snap store.K8sPostureSnapshot) string {
	if snap.EvaluatedAt.IsZero() {
		return "unobserved"
	}
	return snap.EvaluatedAt.UTC().Format(time.RFC3339)
}

func fwK8sCheckPosture(entry fwK8sClusterEntry, rules []string) fwHostOutcome {
	fields := map[string]string{
		"cluster.evaluated_at":      fwK8sEvaluatedAtField(entry.Snap),
		"cluster.snapshot_complete": fwBool(entry.Snap.Complete),
		"cluster.snapshot_fresh":    fwBool(entry.Fresh),
	}
	if !entry.PostureValid {
		fields["posture.valid"] = "false"
		return fwOutcome(FrameworkStatusUnknown, entry.PostureReason, fields)
	}
	fields["posture.valid"] = "true"
	fields["posture.complete"] = fwBool(entry.Posture.Complete)
	fields["posture.truncated"] = fwBool(entry.Posture.Truncated)
	count, matchedRules := fwK8sMatchedPostureFindings(entry.Posture, rules)
	fields["posture.matching_findings"] = fwInt(count)
	if count > 0 {
		fields["posture.failed_rules"] = strings.Join(matchedRules, ",")
		return fwOutcome(FrameworkStatusFail, "kubernetes posture finding present: "+strings.Join(matchedRules, ", "), fields)
	}
	if !entry.Snap.Complete || !entry.Posture.Complete || entry.Posture.Truncated || !entry.Fresh || !entry.PostureIntegrityOK {
		return fwOutcome(FrameworkStatusUnknown, "kubernetes posture evidence is incomplete, inconsistent, truncated, stale, or future", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no matching kubernetes posture findings with complete fresh evidence", fields)
}

func fwK8sCheckAudit(entry fwK8sClusterEntry, rules []string) fwHostOutcome {
	fields := map[string]string{
		"cluster.evaluated_at":      fwK8sEvaluatedAtField(entry.Snap),
		"cluster.snapshot_complete": fwBool(entry.Snap.Complete),
		"cluster.snapshot_fresh":    fwBool(entry.Fresh),
		"audit.present":             "false",
	}
	if !entry.AuditPresent {
		return fwOutcome(FrameworkStatusUnknown, "kubernetes audit log evidence is absent", fields)
	}
	fields["audit.present"] = "true"
	if !entry.AuditValid {
		fields["audit.valid"] = "false"
		return fwOutcome(FrameworkStatusUnknown, entry.AuditReason, fields)
	}
	fields["audit.valid"] = "true"
	fields["audit.lines_scanned"] = fwInt(entry.Audit.LinesScanned)
	fields["audit.malformed_lines"] = fwInt(entry.Audit.MalformedLines)
	fields["audit.truncated"] = fwBool(entry.Audit.Truncated)
	count, matchedRules := fwK8sMatchedAuditFindings(entry.Audit, rules)
	fields["audit.matching_findings"] = fwInt(count)
	if count > 0 {
		fields["audit.failed_rules"] = strings.Join(matchedRules, ",")
		return fwOutcome(FrameworkStatusFail, "kubernetes audit finding present: "+strings.Join(matchedRules, ", "), fields)
	}
	if !entry.Snap.Complete || !entry.AuditIntegrityOK || entry.Audit.LinesScanned <= 0 || entry.Audit.Truncated || entry.Audit.MalformedLines != 0 || !entry.Fresh {
		return fwOutcome(FrameworkStatusUnknown, "kubernetes audit log evidence is incomplete, inconsistent, malformed, stale, or future", fields)
	}
	return fwOutcome(FrameworkStatusPass, "no matching kubernetes audit findings with complete fresh evidence", fields)
}

func fwEvaluateKubernetesFramework(snapshots []store.K8sPostureSnapshot, opts FrameworkEvalOptions) (FrameworkEvaluation, error) {
	def, ok := fwKubernetesFrameworkByID(FrameworkCISKubernetes)
	if !ok {
		return FrameworkEvaluation{}, fmt.Errorf("unknown framework %q", FrameworkCISKubernetes)
	}
	opts = fwNormalizeEvalOptions(opts)
	now := opts.Now

	latestByCluster := make(map[string]store.K8sPostureSnapshot, len(snapshots))
	for _, snap := range snapshots {
		cur, exists := latestByCluster[snap.ClusterName]
		if !exists || snap.EvaluatedAt.After(cur.EvaluatedAt) || (snap.EvaluatedAt.Equal(cur.EvaluatedAt) && snap.ID > cur.ID) {
			latestByCluster[snap.ClusterName] = snap
		}
	}
	sorted := make([]store.K8sPostureSnapshot, 0, len(latestByCluster))
	for _, snap := range latestByCluster {
		sorted = append(sorted, snap)
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].ClusterName < sorted[j].ClusterName
	})
	entries := make([]fwK8sClusterEntry, 0, len(sorted))
	for _, snap := range sorted {
		entries = append(entries, fwK8sParseClusterEntry(snap, now, opts.MaxFreshnessAge, opts.MaxClockSkew))
	}

	info := def.Info
	info.TargetDistros = append([]string(nil), def.Info.TargetDistros...)
	eval := FrameworkEvaluation{
		Framework:     info,
		EvaluatedAt:   now,
		TotalHosts:    len(entries),
		EligibleHosts: len(entries),
		ExcludedHosts: 0,
		ObservedHosts: len(entries),
		Controls:      make([]FrameworkControlResult, 0, len(def.Controls)),
	}
	automatedTotal, automatedPassed := 0, 0
	for _, ctl := range def.Controls {
		result := fwEvaluateK8sControl(ctl, entries, opts.K8sSnapshotsTruncated)
		switch result.Status {
		case FrameworkStatusPass:
			eval.PassedControls++
		case FrameworkStatusFail:
			eval.FailedControls++
		case FrameworkStatusManualReview:
			eval.ManualReviewControls++
		default:
			eval.UnknownControls++
		}
		if ctl.EvidenceMode == EvidenceModeAutomated {
			automatedTotal++
			if result.Status == FrameworkStatusPass {
				automatedPassed++
			}
		}
		eval.Controls = append(eval.Controls, result)
	}
	if len(entries) > 0 && automatedTotal > 0 {
		rate := math.Round(float64(automatedPassed)*10000.0/float64(automatedTotal)) / 100.0
		eval.AutomatedPassRate = &rate
	}
	return eval, nil
}

func fwEvaluateK8sControl(ctl fwK8sControlDef, entries []fwK8sClusterEntry, truncated bool) FrameworkControlResult {
	result := FrameworkControlResult{
		ControlID:      ctl.ControlID,
		Section:        ctl.Section,
		Title:          ctl.Title,
		Description:    ctl.Description,
		EvidenceMode:   ctl.EvidenceMode,
		ManualGuidance: ctl.ManualGuidance,
		Remediation:    ctl.Remediation,
	}
	if ctl.EvidenceMode == EvidenceModeManual {
		result.Status = FrameworkStatusManualReview
		for _, entry := range entries {
			result.HostEvidence = append(result.HostEvidence, HostControlEvidence{
				HostID:   entry.Snap.ClusterName,
				Hostname: entry.Snap.ClusterName,
				Distro:   entry.Snap.CloudProvider,
				Status:   FrameworkStatusManualReview,
				Summary:  "manual verification required",
			})
			result.ManualHosts++
		}
		return result
	}
	if len(entries) == 0 {
		result.Status = FrameworkStatusUnknown
		if ctl.EvidenceMode == EvidenceModePartial {
			result.AutomatedSubstatus = FrameworkStatusUnknown
		}
		return result
	}

	evidenceFields := map[string]struct{}{}
	automatedFailed, automatedUnknown := false, false
	anyHostFailed, anyHostUnknown := false, false
	for _, entry := range entries {
		var outcome fwHostOutcome
		switch {
		case len(ctl.PostureRules) > 0:
			outcome = fwK8sCheckPosture(entry, ctl.PostureRules)
		case len(ctl.AuditRules) > 0:
			outcome = fwK8sCheckAudit(entry, ctl.AuditRules)
		default:
			outcome = fwOutcome(FrameworkStatusUnknown, "no check defined", nil)
		}
		if outcome.Status != FrameworkStatusPass && outcome.Status != FrameworkStatusFail && outcome.Status != FrameworkStatusUnknown {
			outcome.Status = FrameworkStatusUnknown
		}
		for key := range outcome.Fields {
			evidenceFields[key] = struct{}{}
		}
		hostStatus := outcome.Status
		hostSummary := outcome.Summary
		if ctl.EvidenceMode == EvidenceModePartial {
			switch outcome.Status {
			case FrameworkStatusFail:
				automatedFailed = true
			case FrameworkStatusPass:
				hostStatus = FrameworkStatusManualReview
				hostSummary = fwJoinSummary(outcome.Summary, "manual verification required")
			default:
				automatedUnknown = true
			}
		}
		switch hostStatus {
		case FrameworkStatusPass:
			result.PassedHosts++
		case FrameworkStatusFail:
			result.FailedHosts++
			anyHostFailed = true
		case FrameworkStatusManualReview:
			result.ManualHosts++
		default:
			result.UnknownHosts++
			anyHostUnknown = true
		}
		var observed map[string]string
		if len(outcome.Fields) > 0 {
			observed = make(map[string]string, len(outcome.Fields))
			for key, value := range outcome.Fields {
				observed[key] = value
			}
		}
		result.HostEvidence = append(result.HostEvidence, HostControlEvidence{
			HostID:         entry.Snap.ClusterName,
			Hostname:       entry.Snap.ClusterName,
			Distro:         entry.Snap.CloudProvider,
			Status:         hostStatus,
			Summary:        hostSummary,
			ObservedFields: observed,
		})
	}
	if truncated {
		evidenceFields["workspace.k8s_clusters_truncated"] = struct{}{}
	}
	if len(evidenceFields) > 0 {
		result.EvidenceFields = make([]string, 0, len(evidenceFields))
		for key := range evidenceFields {
			result.EvidenceFields = append(result.EvidenceFields, key)
		}
		sort.Strings(result.EvidenceFields)
	}

	if ctl.EvidenceMode == EvidenceModePartial {
		switch {
		case automatedFailed:
			result.AutomatedSubstatus = FrameworkStatusFail
		case automatedUnknown || truncated:
			result.AutomatedSubstatus = FrameworkStatusUnknown
		default:
			result.AutomatedSubstatus = FrameworkStatusPass
		}
		switch result.AutomatedSubstatus {
		case FrameworkStatusFail:
			result.Status = FrameworkStatusFail
		case FrameworkStatusPass:
			result.Status = FrameworkStatusManualReview
		default:
			result.Status = FrameworkStatusUnknown
		}
		return result
	}

	switch {
	case anyHostFailed:
		result.Status = FrameworkStatusFail
	case anyHostUnknown || truncated:
		result.Status = FrameworkStatusUnknown
	default:
		result.Status = FrameworkStatusPass
	}
	return result
}
