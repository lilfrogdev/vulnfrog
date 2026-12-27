package main

import (
	"fmt"
	"sort"
	"strings"
)

type completionItem struct {
	Name string
	Desc string
}

var completionCommands = []completionItem{
	{"serve", "Run the Vulnfrog server"},
	{"server", "Server administration (serve, init, key, workspace, auth, version)"},
	{"setup", "Generate a local, remote, or Docker deployment"},
	{"doctor", "Diagnose the CLI, server, auth, and fleet"},
	{"completion", "Print shell completion for bash, zsh, or fish"},
	{"upgrade", "Upgrade the vulnfrog binary from verified releases"},
	{"version", "Print CLI version and build info"},
	{"login", "Sign in with OAuth device flow or an API key"},
	{"logout", "Revoke tokens and clear saved credentials"},
	{"join", "Accept a workspace invite"},
	{"workspace", "List, create, use, or delete workspaces"},
	{"role", "List, create, update, or delete roles"},
	{"member", "List, set-role, or remove workspace members"},
	{"invite", "Create, list, or revoke invites"},
	{"status", "Show server health and fleet overview"},
	{"hosts", "List hosts or manage host agent tokens"},
	{"host", "Show host detail, findings, and attack surface"},
	{"topology", "Show attack surface across the fleet"},
	{"paths", "Show correlated attack paths"},
	{"advisories", "Refresh advisory intelligence"},
	{"findings", "List findings"},
	{"finding", "Show a finding"},
	{"suppress", "Suppress a finding"},
	{"unsuppress", "Remove a suppression"},
	{"triage", "Triage a CVE, package, image, service, or port"},
	{"inventory", "Query packages, containers, or services"},
	{"compliance", "Show compliance summary or export POA&M/OSCAL"},
	{"crypto", "Show post-quantum and TLS/SSH crypto posture or export CBOM"},
	{"audit", "Query or verify the audit log"},
	{"policy", "Show or update workspace policy"},
	{"config", "Export, validate, or apply declarative config"},
	{"logs", "Query security logs"},
	{"fim", "Show file integrity status"},
	{"runtime", "Show runtime sensor summary or events"},
	{"enroll", "Create enrollment tokens, approve pairings, or enroll over SSH"},
	{"alert", "Manage alert channels and view alert history"},
	{"wakeup", "Manage agent wakeups and view wakeup history"},
	{"mcp", "Run stdio MCP bridge for local MCP clients"},
	{"mcp-config", "Print MCP client configuration"},
	{"report", "Generate a fleet report"},
	{"bundle", "Generate keys, sign, and verify offline advisory bundles"},
	{"cases", "List, inspect, acknowledge, and resolve remediation cases"},
	{"maintenance", "Manage maintenance windows"},
	{"scan", "Run a zero-setup read-only Linux or remote SSH security scan"},
	{"scan-gate", "Evaluate Trivy SARIF or CycloneDX SBOM against policy"},
}

var completionSubcommands = map[string][]completionItem{
	"server": {
		{"serve", "Run the server"},
		{"init", "Bootstrap an admin user and API key"},
		{"workspace", "Create or list workspaces"},
		{"key", "Create API keys"},
		{"auth", "Approve a device-flow login"},
		{"version", "Print server build info"},
	},
	"host": {
		{"move", "Move a host to another workspace"},
		{"tag", "Add a tag to a host"},
		{"untag", "Remove a tag from a host"},
	},
	"hosts": {
		{"token-status", "Show host agent token rotation status"},
		{"rotate-token", "Rotate a host agent token"},
		{"revoke-token", "Revoke a host previous or all agent tokens"},
	},
	"paths": {
		{"explain", "Explain a host's risk graph"},
	},
	"advisories": {
		{"refresh", "Refresh advisory intelligence"},
	},
	"enroll": {
		{"create", "Create an enrollment token"},
		{"list", "List enrollment tokens"},
		{"pending", "List pending pairings"},
		{"approve", "Approve a pairing"},
		{"reject", "Reject a pairing"},
		{"command", "Print an enrollment command"},
		{"ssh", "Install and enroll Linux hosts over SSH"},
	},
	"compliance": {
		{"summary", "Show the compliance summary"},
		{"poam", "Export a POA&M"},
		{"oscal", "Export OSCAL"},
	},
	"crypto": {
		{"cbom", "Export a CycloneDX 1.6 Cryptographic Bill of Materials"},
	},
	"inventory": {
		{"packages", "Query packages"},
		{"containers", "Query containers"},
		{"services", "Query services"},
	},
	"audit": {
		{"verify", "Verify audit log hash chain integrity"},
	},
	"policy": {
		{"get", "Show the workspace policy"},
		{"set", "Update the workspace policy"},
	},
	"config": {
		{"export", "Export declarative config"},
		{"validate", "Validate a declarative config file"},
		{"apply", "Apply a declarative config file"},
	},
	"workspace": {
		{"list", "List workspaces"},
		{"create", "Create a workspace"},
		{"use", "Select the active workspace"},
		{"delete", "Delete a workspace"},
	},
	"role": {
		{"list", "List roles"},
		{"create", "Create a role"},
		{"update", "Update a role"},
		{"delete", "Delete a role"},
	},
	"member": {
		{"list", "List members"},
		{"set-role", "Change a member role"},
		{"remove", "Remove a member"},
	},
	"invite": {
		{"list", "List invites"},
		{"create", "Create an invite"},
		{"revoke", "Revoke an invite"},
	},
	"alert": {
		{"list", "List alert channels"},
		{"create", "Create or update an alert channel"},
		{"delete", "Delete an alert channel"},
		{"test", "Send a test alert"},
		{"history", "Show alert history"},
	},
	"wakeup": {
		{"list", "List wakeups"},
		{"create", "Create or update a wakeup"},
		{"delete", "Delete a wakeup"},
		{"test", "Send a test wakeup"},
		{"history", "Show wakeup history"},
	},
	"bundle": {
		{"keygen", "Generate a P-256 signing key pair"},
		{"sign", "Sign an offline advisory bundle"},
		{"verify", "Verify a signed offline advisory bundle"},
	},
	"cases": {
		{"list", "List remediation cases"},
		{"show", "Show case detail"},
		{"ack", "Acknowledge a case"},
		{"acknowledge", "Acknowledge a case"},
		{"resolve", "Manually resolve a case"},
		{"accept-risk", "Accept case risk"},
		{"link-change", "Link a change to a case"},
		{"proofs", "List case proofs"},
		{"verify-proof", "Verify a proof envelope offline"},
	},
	"maintenance": {
		{"list", "List maintenance windows"},
		{"create", "Create a maintenance window"},
		{"cancel", "Cancel a maintenance window"},
		{"delete", "Cancel a maintenance window"},
	},
	"completion": {
		{"bash", "Print bash completion"},
		{"zsh", "Print zsh completion"},
		{"fish", "Print fish completion"},
	},
}

var completionGlobalFlags = []string{"--url", "--key", "--workspace", "--client-tls-min-version", "--json", "--help"}

var completionCommandFlags = map[string][]string{
	"alert":      {"--name", "--type", "--min-severity", "--enabled", "--webhook-url", "--routing-key", "--endpoint", "--bot-token", "--chat-id", "--api-base", "--smtp-host", "--smtp-port", "--from", "--to", "--username", "--password", "--secret", "--auth-header", "--host-tag", "--category", "--clear-host-tags", "--clear-categories", "--cooldown", "--inherit-cooldown", "--require-starttls", "--timeout", "--payload-mode", "--id", "--limit"},
	"wakeup":     {"--name", "--type", "--target-url", "--webhook-url", "--min-severity", "--events", "--cooldown", "--max-per-hour", "--include-mcp-token", "--enabled", "--token", "--secret", "--auth-header", "--agent-id", "--wake-mode", "--endpoint-mode", "--deliver", "--prompt-template", "--prompt-file", "--host-tag", "--category", "--clear-host-tags", "--clear-categories", "--repeat-mode", "--timeout", "--payload-mode", "--id", "--limit"},
	"policy":     {"--default-triage-prompt", "--prompt-file", "--canary-paths", "--canary-path", "--runtime-allowlist", "--min-alert-severity", "--alert-severity", "--alert-cooldown", "--cert-warn-days", "--cert-high-days", "--heartbeat-offline", "--enable-osv", "--fedramp-mode", "--compliance-baseline", "--fapolicyd-policy", "--enforce-min-alert-severity", "--storm-window", "--storm-threshold", "--storm-pause", "--notification-max-attempts", "--notification-retry-seconds", "--verification-freshness-minutes", "--scan-fail-on", "--scan-fail-on-kev", "--scan-fail-on-unknown", "--scan-exceptions-file", "--sla-kev-days", "--sla-critical-days", "--sla-high-days", "--sla-medium-days", "--sla-low-days", "--sla-due-soon-days", "--additional-sensitive-port", "--ssh-failed-threshold", "--ssh-quiet-hours", "--require-suppression-reason", "--max-suppression-hours"},
	"compliance": {"--out", "--include-verified", "--columns"},
	"scan":       {"--policy-file", "--offline", "--bundle", "--top", "--ssh-port", "--ssh-identity", "--sudo", "--timeout"},
	"config":     {"--out", "--file", "--dry-run"},
	"upgrade":    {"--version", "--download-url", "--checksums-url", "--sha256", "--target", "--dry-run", "--insecure", "--verify-signature", "--restart", "--mirror-agents", "--agent-mirror-dir", "--release-pubkey"},
	"setup":      {"--mode", "--deploy", "--profile", "--tls", "--dry-run", "--agent-enable-auto-upgrade", "--agent-upgrade-wave", "--agent-upgrade-pubkey"},
	"enroll ssh": {"--ssh-port", "--ssh-identity", "--agent-tls-min-version", "--upgrade", "--replace-agent-config", "--no-wait", "--dry-run", "--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"},
}

func (a *cliApp) cmdCompletion(args []string, g globalFlags) int {
	p := a.newParser("completion", &g)
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usagef("usage: vulnfrog completion <bash|zsh|fish>")
	}
	var script string
	switch strings.ToLower(strings.TrimSpace(pos[0])) {
	case "bash":
		script = bashCompletionScript()
	case "zsh":
		script = zshCompletionScript()
	case "fish":
		script = fishCompletionScript()
	default:
		return a.usagef("unsupported shell %q (use bash, zsh, or fish)", pos[0])
	}
	fmt.Fprint(a.stdout, script)
	return 0
}

func completionCommandNames() string {
	names := make([]string, 0, len(completionCommands))
	for _, cmd := range completionCommands {
		names = append(names, cmd.Name)
	}
	return strings.Join(names, " ")
}

func sortedCompletionKeys(nested bool) []string {
	seen := map[string]bool{}
	for k := range completionSubcommands {
		if strings.Contains(k, " ") == nested {
			seen[k] = true
		}
	}
	for k := range completionCommandFlags {
		if strings.Contains(k, " ") == nested {
			seen[k] = true
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func completionFlagsFor(command string) []string {
	return append([]string(nil), completionCommandFlags[command]...)
}

func completionCasePattern(command string) string {
	if strings.ContainsAny(command, " \t") {
		return "'" + strings.ReplaceAll(command, "'", "") + "'"
	}
	return command
}

func completionSubcommandNames(command string) string {
	items := completionSubcommands[command]
	flags := completionFlagsFor(command)
	names := make([]string, 0, len(items)+len(completionGlobalFlags)+len(flags))
	for _, item := range items {
		names = append(names, item.Name)
	}
	names = append(names, flags...)
	names = append(names, completionGlobalFlags...)
	return strings.Join(names, " ")
}

func bashCompletionScript() string {
	var b strings.Builder
	b.WriteString("# bash completion for vulnfrog\n")
	b.WriteString("_vulnfrog() {\n")
	b.WriteString("    local cur prev cmd subcmd word skip\n")
	b.WriteString("    COMPREPLY=()\n")
	b.WriteString("    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	b.WriteString("    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n")
	b.WriteString("    case \"$prev\" in\n")
	b.WriteString("        --url|--key|--workspace|--client-tls-min-version) return 0 ;;\n")
	b.WriteString("    esac\n")
	b.WriteString("    cmd=\"\"\n    subcmd=\"\"\n    skip=0\n")
	b.WriteString("    for word in \"${COMP_WORDS[@]:1}\"; do\n")
	b.WriteString("        if [[ $skip -eq 1 ]]; then skip=0; continue; fi\n")
	b.WriteString("        case \"$word\" in\n")
	b.WriteString("            --url|--key|--workspace|--client-tls-min-version) skip=1 ;;\n")
	b.WriteString("            -*) ;;\n")
	b.WriteString("            *) if [[ -z \"$cmd\" ]]; then cmd=\"$word\"; elif [[ -z \"$subcmd\" ]]; then subcmd=\"$word\"; fi ;;\n")
	b.WriteString("        esac\n")
	b.WriteString("        if [[ -n \"$cmd\" && -n \"$subcmd\" ]]; then break; fi\n")
	b.WriteString("    done\n")
	b.WriteString("    if [[ -z \"$cmd\" ]]; then\n")
	fmt.Fprintf(&b, "        COMPREPLY=( $(compgen -W \"%s %s\" -- \"$cur\") )\n", completionCommandNames(), strings.Join(completionGlobalFlags, " "))
	b.WriteString("        return 0\n")
	b.WriteString("    fi\n")
	b.WriteString("    case \"$cmd $subcmd\" in\n")
	for _, command := range sortedCompletionKeys(true) {
		fmt.Fprintf(&b, "        %s) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ); return 0 ;;\n", completionCasePattern(command), completionSubcommandNames(command))
	}
	b.WriteString("    esac\n")
	b.WriteString("    case \"$cmd\" in\n")
	for _, command := range sortedCompletionKeys(false) {
		fmt.Fprintf(&b, "        %s) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ) ;;\n", completionCasePattern(command), completionSubcommandNames(command))
	}
	fmt.Fprintf(&b, "        *) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ) ;;\n", strings.Join(completionGlobalFlags, " "))
	b.WriteString("    esac\n")
	b.WriteString("    return 0\n")
	b.WriteString("}\n")
	b.WriteString("complete -F _vulnfrog vulnfrog\n")
	return b.String()
}

func zshCompletionScript() string {
	var b strings.Builder
	b.WriteString("#compdef vulnfrog\n\n")
	b.WriteString("_vulnfrog() {\n")
	b.WriteString("  local -a commands\n")
	b.WriteString("  commands=(\n")
	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "    '%s:%s'\n", cmd.Name, strings.ReplaceAll(cmd.Desc, "'", ""))
	}
	b.WriteString("  )\n")
	b.WriteString("  case ${words[CURRENT-1]} in\n")
	b.WriteString("    --url|--key|--workspace|--client-tls-min-version) return 0 ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("  local cmd subcmd word skip=0\n")
	b.WriteString("  for word in ${words[2,-1]}; do\n")
	b.WriteString("    if (( skip )); then skip=0; continue; fi\n")
	b.WriteString("    case $word in\n")
	b.WriteString("      --url|--key|--workspace|--client-tls-min-version) skip=1 ;;\n")
	b.WriteString("      -*) ;;\n")
	b.WriteString("      *) if [[ -z $cmd ]]; then cmd=$word; elif [[ -z $subcmd ]]; then subcmd=$word; fi ;;\n")
	b.WriteString("    esac\n")
	b.WriteString("  done\n")
	b.WriteString("  if [[ -z $cmd ]]; then\n")
	b.WriteString("    _describe 'command' commands\n")
	b.WriteString("    return\n")
	b.WriteString("  fi\n")
	b.WriteString("  case \"$cmd $subcmd\" in\n")
	for _, command := range sortedCompletionKeys(true) {
		flags := completionFlagsFor(command)
		names := make([]string, 0, len(completionSubcommands[command])+len(flags))
		for _, item := range completionSubcommands[command] {
			names = append(names, item.Name)
		}
		names = append(names, flags...)
		fmt.Fprintf(&b, "    %s) _values '%s command' %s ; return ;;\n", completionCasePattern(command), command, strings.Join(names, " "))
	}
	b.WriteString("  esac\n")
	b.WriteString("  case $cmd in\n")
	for _, command := range sortedCompletionKeys(false) {
		flags := completionFlagsFor(command)
		names := make([]string, 0, len(completionSubcommands[command])+len(flags))
		for _, item := range completionSubcommands[command] {
			names = append(names, item.Name)
		}
		names = append(names, flags...)
		fmt.Fprintf(&b, "    %s) _values '%s command' %s ;;\n", completionCasePattern(command), command, strings.Join(names, " "))
	}
	b.WriteString("    *) _arguments '--url[Server URL]:URL:_urls' '--key[API key]:KEY:' '--workspace[Workspace ID]:WORKSPACE:' '--json[Emit JSON output]' '--help[Show help]' ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("}\n\n")
	b.WriteString("if [ \"$funcstack[1]\" = \"_vulnfrog\" ]; then\n")
	b.WriteString("  _vulnfrog \"$@\"\n")
	b.WriteString("else\n")
	b.WriteString("  compdef _vulnfrog vulnfrog\n")
	b.WriteString("fi\n")
	return b.String()
}

func fishSubcommandPredicate(command string) string {
	parts := strings.Fields(command)
	if len(parts) > 1 {
		return "__vulnfrog_subcmd_is " + strings.Join(parts, " ")
	}
	conditions := make([]string, len(parts))
	for i, part := range parts {
		conditions[i] = "__fish_seen_subcommand_from " + part
	}
	return strings.Join(conditions, "; and ")
}

func fishCompletionScript() string {
	var b strings.Builder
	b.WriteString("# fish completion for vulnfrog\n")
	b.WriteString("function __vulnfrog_subcmd_is\n")
	b.WriteString("    set -l words (commandline -opc)\n")
	b.WriteString("    set -l positional\n")
	b.WriteString("    set -l skip 0\n")
	b.WriteString("    for word in $words[2..-1]\n")
	b.WriteString("        if test $skip -eq 1\n")
	b.WriteString("            set skip 0\n")
	b.WriteString("            continue\n")
	b.WriteString("        end\n")
	b.WriteString("        switch $word\n")
	b.WriteString("            case '--url' '--key' '--workspace' '--client-tls-min-version'\n")
	b.WriteString("                set skip 1\n")
	b.WriteString("            case '--json' '-*'\n")
	b.WriteString("                true\n")
	b.WriteString("            case '*'\n")
	b.WriteString("                set positional $positional $word\n")
	b.WriteString("        end\n")
	b.WriteString("    end\n")
	b.WriteString("    if test (count $positional) -lt (count $argv)\n")
	b.WriteString("        return 1\n")
	b.WriteString("    end\n")
	b.WriteString("    set -l i 1\n")
	b.WriteString("    for arg in $argv\n")
	b.WriteString("        if test \"$positional[$i]\" != \"$arg\"\n")
	b.WriteString("            return 1\n")
	b.WriteString("        end\n")
	b.WriteString("        set i (math $i + 1)\n")
	b.WriteString("    end\n")
	b.WriteString("    return 0\n")
	b.WriteString("end\n")
	b.WriteString("complete -c vulnfrog -f\n")
	for _, cmd := range completionCommands {
		fmt.Fprintf(&b, "complete -c vulnfrog -n '__fish_use_subcommand' -a '%s' -d '%s'\n", cmd.Name, escapeFishDesc(cmd.Desc))
	}
	b.WriteString("complete -c vulnfrog -l url -r -d 'Server URL'\n")
	b.WriteString("complete -c vulnfrog -l key -r -d 'API key'\n")
	b.WriteString("complete -c vulnfrog -l workspace -r -d 'Workspace ID'\n")
	b.WriteString("complete -c vulnfrog -l client-tls-min-version -r -d 'Minimum TLS version for client connections'\n")
	b.WriteString("complete -c vulnfrog -l json -d 'Emit JSON instead of a table'\n")
	b.WriteString("complete -c vulnfrog -s h -l help -d 'Show help'\n")
	for _, nested := range []bool{false, true} {
		for _, command := range sortedCompletionKeys(nested) {
			predicate := fishSubcommandPredicate(command)
			items := completionSubcommands[command]
			names := make([]string, 0, len(items))
			for _, item := range items {
				names = append(names, item.Name)
			}
			if len(names) > 0 {
				fmt.Fprintf(&b, "complete -c vulnfrog -n '%s' -a '%s'\n", predicate, strings.Join(names, " "))
			}
			if flags := completionFlagsFor(command); len(flags) > 0 {
				fmt.Fprintf(&b, "complete -c vulnfrog -n '%s' -a '%s'\n", predicate, strings.Join(flags, " "))
			}
		}
	}
	return b.String()
}

func escapeFishDesc(desc string) string {
	return strings.ReplaceAll(desc, "'", "")
}
