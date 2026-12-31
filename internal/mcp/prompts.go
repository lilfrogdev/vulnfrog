package mcp

import (
	"encoding/json"
	"strings"
)

type promptArgument struct {
	name        string
	description string
	required    bool
}

type promptDefinition struct {
	name        string
	description string
	arguments   []promptArgument
	build       func(args map[string]string) string
}

var promptDefinitions = []promptDefinition{
	{
		name:        "onboard_workspace",
		description: "Deliver an answer-first Vulnfrog workspace onboarding: report current fleet state immediately, batch setup preferences into compact turns, and stay read-only safe.",
		arguments: []promptArgument{
			{name: "workspace", description: "Optional workspace ID or name to configure."},
		},
		build: buildOnboardWorkspacePrompt,
	},
	{
		name:        "add_server",
		description: "Guide enrollment of one remote Linux host with tailored /install.sh flags, host tags, and zero-secret pairing approval.",
		arguments: []promptArgument{
			{name: "hostname", description: "Hostname of the remote Linux host to enroll."},
			{name: "tags", description: "Baseline host tags such as env=prod,role=api."},
			{name: "enable_ebpf", description: "Enable the Linux CO-RE eBPF runtime sensor."},
			{name: "enable_logs", description: "Enable security log shipping."},
		},
		build: buildAddServerPrompt,
	},
	{
		name:        "setup_webhooks",
		description: "Configure signed webhooks for notifications and case triage, then verify delivery.",
		arguments: []promptArgument{
			{name: "workspace", description: "Optional workspace ID or name to configure."},
		},
		build: buildSetupWebhooksPrompt,
	},
	{
		name:        "triage_fleet",
		description: "Run a structured fleet security triage across posture, findings, exposure, CVEs, compliance, crypto, and runtime telemetry.",
		arguments: []promptArgument{
			{name: "tags", description: "Optional host tag filter such as env=prod,tier=web."},
			{name: "cve_id", description: "Optional CVE or GHSA identifier to assess."},
		},
		build: buildTriageFleetPrompt,
	},
}

func (s *Server) promptList() []map[string]any {
	out := make([]map[string]any, 0, len(promptDefinitions))
	for _, prompt := range promptDefinitions {
		arguments := make([]map[string]any, 0, len(prompt.arguments))
		for _, argument := range prompt.arguments {
			arguments = append(arguments, map[string]any{
				"name":        argument.name,
				"description": argument.description,
				"required":    argument.required,
			})
		}
		out = append(out, map[string]any{
			"name":        prompt.name,
			"description": prompt.description,
			"arguments":   arguments,
		})
	}
	return out
}

func (s *Server) getPrompt(raw json.RawMessage) (any, *rpcError) {
	var params struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if err := decodeArgs(raw, &params); err != nil {
		return nil, &rpcError{Code: -32602, Message: "Invalid params"}
	}
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return nil, &rpcError{Code: -32602, Message: "prompt name is required"}
	}
	for _, prompt := range promptDefinitions {
		if prompt.name != name {
			continue
		}
		return map[string]any{
			"description": prompt.description,
			"messages": []map[string]any{{
				"role":    "user",
				"content": map[string]any{"type": "text", "text": prompt.build(params.Arguments)},
			}},
		}, nil
	}
	return nil, &rpcError{Code: -32602, Message: "Unknown prompt: " + name}
}

func buildOnboardWorkspacePrompt(args map[string]string) string {
	var b strings.Builder
	b.WriteString(workspacePreamble(args))
	b.WriteString(`You are guiding an operator through Vulnfrog workspace onboarding. Keep the three-tier topology distinct in every step:

1. Operator Workstation (laptop): the admin browser or CLI where the operator approves pairings, configures policy, and reads dashboards. Never enroll it as a host.
2. Server Host: the Linux machine that runs the Vulnfrog server, REST API, web UI, MCP endpoint, and database.
3. Remote Linux Hosts: the fleet of Linux agents you enroll, scan, and monitor.

Deliver immediate value first: before asking any questions, call get_fleet_overview and list_hosts and report the current fleet state: host count, posture score, online and offline hosts, open risks, and any hosts awaiting their first snapshot. If the fleet is empty, say so plainly, then continue.

Then batch setup preferences into one or two compact turns. Group the choices below and apply the answers together instead of forcing a long one-at-a-time interview:
- Topology: confirm the three tiers above and never enroll the Operator Workstation (laptop).
- Compliance baseline: standard, fedramp_moderate, fedramp_high, or stig. Apply with update_policy {compliance_baseline}.
- Application allowlisting: fapolicyd_policy off, auto, or required. Apply with update_policy {fapolicyd_policy}.
- Telemetry and runtime sensors: --enable-logs, --enable-ebpf, and any --canary-path values. Apply canary paths with update_policy {canary_paths}; pass the install flags to get_agent_install_command.
- Host tagging taxonomy: confirm the AWS-style keys env, role, region, owner, tier. These tags drive set_host_tags, list_hosts, list_findings, get_fleet_overview, and get_crypto_posture.
- Default alert severity: critical, high, medium, or low. Persist with update_policy {default_alert_severity} so new webhooks inherit it. Review list_webhooks, then configure approved destinations with upsert_webhook. Use repeat_mode "once" for one delivery per fingerprint.
- Host enrollment and verification: build each remote Linux host command with get_agent_install_command, approve the printed PAIR-XXXX code with approve_pairing (list_pending_pairings finds pending codes), then verify with list_hosts, get_fleet_overview, get_compliance_summary, and get_crypto_posture.

Optional server-host configuration note: log and history retention (log_store.retention_days, VULNFROG_LOG_RETENTION_DAYS, or vulnfrog setup --log-retention-days) is a server-host setting, not a blocking MCP step. Mention it as an optional note and never gate onboarding on it.

Read-only safety: if the token lacks write permissions, or a write call returns forbidden or a permission error, do not fail or block. Skip that write mutation and print the exact Vulnfrog CLI command the operator can run instead (for example vulnfrog policy set ... or vulnfrog enroll command ...). Keep reporting and planning with the read tools. Permissions note: the OAuth Fleet Operator preset excludes admin scopes, including API key management (keys:manage), member/role/workspace administration, and host deletion/moves. To create or manage API keys or workspaces via CLI/MCP, the operator should re-authorize with Authorize selected (with the needed admin permissions checked in the consent picker, subject to their workspace role) or run vulnfrog server key create on the server host.

After applying the answers, summarize the chosen baseline, allowlisting posture, telemetry, tag taxonomy, alerting, enrollment status, and the optional retention note, then list the next fleet actions.`)
	return b.String()
}

func buildAddServerPrompt(args map[string]string) string {
	hostname := strings.TrimSpace(args["hostname"])
	if hostname == "" {
		hostname = "(ask the operator for the remote Linux hostname)"
	}
	tags := strings.TrimSpace(args["tags"])
	if tags == "" {
		tags = "(choose env, role, region, owner, and tier with the operator)"
	}
	ebpf := enabledWord(args["enable_ebpf"])
	logs := enabledWord(args["enable_logs"])

	return `You are guiding enrollment of one Remote Linux Host into Vulnfrog. Keep the three tiers distinct: the Operator Workstation (laptop) approves pairing, the Server Host runs Vulnfrog, and only the Remote Linux Host below is enrolled. Never enroll the laptop or the server host.

Target hostname: ` + hostname + `
Baseline tags: ` + tags + `
Enable eBPF sensor: ` + ebpf + `
Enable security logs: ` + logs + `

Steps:
1. Call get_agent_install_command with enable_ebpf, enable_logs, and tags. It emits tailored /install.sh flags: --enable-ebpf, --enable-logs, one --tag k=v per tag, and any --canary-path or --fim-path values.
2. Use the default zero-secret pair mode (curl -fsSL <server>/install.sh | sudo sh -s -- --pair ...) and run the command on the remote Linux host.
3. On the operator workstation, call list_pending_pairings to read the printed PAIR-XXXX code, then call approve_pairing {code: "PAIR-XXXX"}.
4. Verify enrollment with list_hosts (status and tags), then inspect findings for the host with list_findings (host_id) and run get_fleet_overview and get_compliance_summary filtered by the host's tags.
5. If pairing is unavailable, call get_agent_install_command with use_enroll_token true and run the exported VULNFROG_ENROLL_TOKEN command before the token expires.`
}

func buildSetupWebhooksPrompt(args map[string]string) string {
	var b strings.Builder
	b.WriteString(workspacePreamble(args))
	b.WriteString(`You are configuring Vulnfrog webhooks for notifications and case triage.

1. Review masked destinations with list_webhooks. Confirm the default severity (critical, high, medium, or low) with the operator and save changes with update_policy {default_alert_severity}. New webhooks inherit it unless min_severity is set.
2. Call upsert_webhook with name and url, adding id for updates. Confirm the HTTPS destination, signing_secret, payload_format (native, compact, or ocsf), events (such as case.opened, runtime.alert, or cve.kev), and route_options. Never echo secrets. Changing the URL clears previous headers.
3. Set repeat_mode "once" for one delivery per fingerprint, or "cooldown" with cooldown_minutes. Choose max_per_hour. Enable include_mcp_token only with operator approval for a trusted HTTPS receiver that needs a 15-minute, read-only token scoped to the active case.
4. Call test_webhook {id} and confirm receipt. Tests never send an MCP token. Review list_webhook_deliveries {webhook_id} for delivery status and summarize any gaps.`)
	return b.String()
}

func buildTriageFleetPrompt(args map[string]string) string {
	tags := strings.TrimSpace(args["tags"])
	if tags == "" {
		tags = "(all hosts)"
	}
	cve := strings.TrimSpace(args["cve_id"])
	if cve == "" {
		cve = "(none specified)"
	}

	return `You are leading a structured fleet security triage. Work top-down, scope every call with the same filters, and cite the tool output behind each conclusion.

Host tag filter: ` + tags + `
CVE to assess: ` + cve + `

1. Fleet baseline: call get_fleet_overview with the tag filter for posture score, online/offline hosts, severity counts, exposed ports, and toxic combos.
2. Findings: call list_findings with the tag filter and status open; add cve_id when it is a real identifier.
3. Exposure: call get_attack_surface and prioritize public listeners that are not firewall-blocked.
4. Vulnerability: call assess_cve for the CVE and the affected package, image, service, or port.
5. Compliance and cryptography: call get_compliance_summary and get_crypto_posture with the tag filter.
6. Runtime: call get_runtime_summary to surface eBPF detections and MITRE ATT&CK techniques.
7. Deliver a prioritized action list: exploitable_now first, then critical and high toxic combos, then compliance SLA breaches, each with the concrete host remediation or patch command from the tool output.`
}

func workspacePreamble(args map[string]string) string {
	workspace := strings.TrimSpace(args["workspace"])
	if workspace == "" {
		return ""
	}
	return "Workspace: " + workspace + `. Pass workspace "` + workspace + "\" on every MCP call.\n\n"
}

func enabledWord(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "yes", "on", "1", "enabled":
		return "yes"
	case "", "false", "no", "off", "0", "disabled":
		return "no"
	default:
		return strings.TrimSpace(raw)
	}
}
