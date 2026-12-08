package collectors

import (
	"context"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type ufwPort struct {
	port     string
	protocol string
}

var ufwProfiles = map[string][]ufwPort{
	"openssh":       {{"22", "tcp"}},
	"nginx http":    {{"80", "tcp"}},
	"nginx https":   {{"443", "tcp"}},
	"nginx full":    {{"80", "tcp"}, {"443", "tcp"}},
	"apache":        {{"80", "tcp"}},
	"apache secure": {{"443", "tcp"}},
	"apache full":   {{"80", "tcp"}, {"443", "tcp"}},
	"cups":          {{"631", "tcp"}},
}

var ufwActions = []string{
	"ALLOW IN", "DENY IN", "REJECT IN", "LIMIT IN",
	"ALLOW OUT", "DENY OUT", "REJECT OUT", "LIMIT OUT",
	"ALLOW FWD", "DENY FWD", "REJECT FWD",
	"ALLOW", "DENY", "REJECT", "LIMIT",
}

func ParseUFWStatus(output string) models.FirewallPosture {
	firewall := models.FirewallPosture{
		Backend:        "ufw",
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "Status:") {
			firewall.Active = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(line, "Status:")), "active")
			continue
		}

		if strings.HasPrefix(line, "Default:") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "Default:"))
			for _, part := range strings.Split(rest, ",") {
				part = strings.TrimSpace(part)
				fields := strings.Fields(part)
				if len(fields) == 0 {
					continue
				}
				switch {
				case strings.Contains(part, "(incoming)"):
					firewall.DefaultInbound = fields[0]
				case strings.Contains(part, "(outgoing)"):
					firewall.DefaultOutbound = fields[0]
				}
			}
			continue
		}

		action, index := findUFWAction(line)
		if action == "" || index == 0 {
			continue
		}

		toPart := strings.TrimSpace(line[:index])
		fromPart := strings.TrimSpace(line[index+len(action):])
		if toPart == "" || strings.HasPrefix(toPart, "To") || strings.HasPrefix(toPart, "--") {
			continue
		}
		if fields := strings.Fields(toPart); len(fields) == 0 {
			continue
		}
		toField := strings.Fields(toPart)[0]
		if strings.HasPrefix(toField, "(") {
			continue
		}

		port := toField
		protocol := "any"
		if toField == "Anywhere" {
			port = "any"
		} else if slash := strings.LastIndex(toField, "/"); slash >= 0 {
			port = toField[:slash]
			protocol = strings.ToLower(toField[slash+1:])
		}

		from := strings.TrimSuffix(fromPart, " (v6)")
		from = strings.TrimSpace(from)
		if from == "" {
			from = "Anywhere"
		}
		if iface := extractUFWPrivateInterface(toPart); iface != "" && strings.EqualFold(from, "Anywhere") {
			from = "on " + iface
		}

		direction := "in"
		switch {
		case strings.Contains(action, "OUT"):
			direction = "out"
		case strings.Contains(action, "FWD"):
			direction = "forward"
		}

		profile := strings.ToLower(strings.TrimSpace(stripUFWTargetQualifiers(toPart)))
		if ports, ok := ufwProfiles[profile]; ok {
			for _, entry := range ports {
				firewall.Rules = append(firewall.Rules, models.FirewallRule{
					Action:    ufwActionName(action),
					Direction: direction,
					Protocol:  entry.protocol,
					Port:      entry.port,
					From:      from,
					Raw:       line,
				})
			}
			continue
		}

		firewall.Rules = append(firewall.Rules, models.FirewallRule{
			Action:    ufwActionName(action),
			Direction: direction,
			Protocol:  protocol,
			Port:      port,
			From:      from,
			Raw:       line,
		})
	}

	return firewall
}

func ParseNftRuleset(output string) models.FirewallPosture {
	firewall := models.FirewallPosture{
		Backend:        "nftables",
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}

	inInput := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "chain ") {
			name := strings.TrimPrefix(line, "chain ")
			name = strings.TrimSpace(strings.TrimSuffix(name, "{"))
			inInput = strings.EqualFold(name, "input")
			if inInput {
				firewall.Active = true
			}
			continue
		}

		if !inInput {
			continue
		}

		if line == "}" {
			inInput = false
			continue
		}

		if strings.Contains(line, "policy ") {
			if policy := nftPolicy(line); policy != "" {
				firewall.DefaultInbound = policy
			}
		}

		firewall.Rules = append(firewall.Rules, parseNftRule(line)...)
	}

	return firewall
}

func ParseIPTablesSave(output string) models.FirewallPosture {
	firewall := models.FirewallPosture{
		Backend:        "iptables",
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		case "-P":
			if len(fields) < 3 {
				continue
			}
			firewall.Active = true
			policy := iptablesPolicy(fields[2])
			switch fields[1] {
			case "INPUT":
				firewall.DefaultInbound = policy
			case "OUTPUT":
				firewall.DefaultOutbound = policy
			}
		case "-A":
			if fields[1] != "INPUT" {
				continue
			}
			firewall.Active = true
			firewall.Rules = append(firewall.Rules, parseIPTablesRule(fields)...)
		}
	}

	return firewall
}

const maxFirewallRulesetBytes = 4 << 20

func CollectFirewall(ctx context.Context) (models.FirewallPosture, error) {
	if out, err := runCommandCapped(ctx, maxFirewallRulesetBytes, "ufw", "status", "verbose"); err == nil {
		posture := ParseUFWStatus(string(out))
		if posture.Active {
			return posture, nil
		}
		if fallback, ok := collectFallbackFirewall(ctx); ok {
			return fallback, nil
		}
		return posture, nil
	}
	if fallback, ok := collectFallbackFirewall(ctx); ok {
		return fallback, nil
	}

	return models.FirewallPosture{
		Backend:        "none",
		Active:         false,
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}, nil
}

func collectFallbackFirewall(ctx context.Context) (models.FirewallPosture, bool) {
	if out, err := runCommandCapped(ctx, maxFirewallRulesetBytes, "nft", "list", "ruleset"); err == nil {
		if posture := ParseNftRuleset(string(out)); posture.Active {
			return posture, true
		}
	}
	if out, err := runCommandCapped(ctx, maxFirewallRulesetBytes, "iptables", "-S"); err == nil {
		if posture := ParseIPTablesSave(string(out)); posture.Active {
			return posture, true
		}
	}
	return models.FirewallPosture{}, false
}

func findUFWAction(line string) (string, int) {
	for _, action := range ufwActions {
		if idx := strings.Index(line, action); idx >= 0 {
			return action, idx
		}
	}
	return "", -1
}

func ufwActionName(action string) string {
	if strings.HasPrefix(action, "ALLOW") {
		return "ALLOW"
	}
	if strings.HasPrefix(action, "DENY") {
		return "DENY"
	}
	if strings.HasPrefix(action, "REJECT") {
		return "REJECT"
	}
	if strings.HasPrefix(action, "LIMIT") {
		return "LIMIT"
	}
	return action
}

func nftPolicy(line string) string {
	fields := strings.Fields(line)
	for i, field := range fields {
		if field != "policy" || i+1 >= len(fields) {
			continue
		}
		switch strings.ToLower(strings.Trim(fields[i+1], ";,")) {
		case "drop":
			return "deny"
		case "accept":
			return "allow"
		case "reject":
			return "reject"
		}
	}
	return ""
}

func parseNftRule(line string) []models.FirewallRule {
	fields := strings.Fields(line)
	dport := -1
	for i, field := range fields {
		if field == "dport" || field == "dports" {
			dport = i
			break
		}
	}
	if dport < 0 || dport+1 >= len(fields) {
		return nil
	}

	protocol := "any"
	for _, field := range fields[:dport] {
		switch field {
		case "tcp", "udp", "sctp":
			protocol = field
		}
	}

	action := ""
	for _, field := range fields[dport+1:] {
		value := strings.Trim(field, "{},;")
		switch strings.ToUpper(value) {
		case "ACCEPT":
			action = "ACCEPT"
		case "DROP":
			action = "DROP"
		case "REJECT":
			action = "REJECT"
		}
		if action != "" {
			break
		}
	}
	if action == "" {
		return nil
	}

	from := "Anywhere"
	for i, field := range fields {
		if field == "saddr" && i+1 < len(fields) {
			from = strings.Trim(fields[i+1], "{},;")
			break
		}
	}

	ports := nftPorts(fields[dport+1:])
	rules := make([]models.FirewallRule, 0, len(ports))
	for _, port := range ports {
		rules = append(rules, models.FirewallRule{
			Action:    action,
			Direction: "in",
			Protocol:  protocol,
			Port:      port,
			From:      from,
			Raw:       line,
		})
	}
	return rules
}

func nftPorts(fields []string) []string {
	ports := []string{}
	inSet := false
	for _, field := range fields {
		switch {
		case strings.HasPrefix(field, "{"):
			inSet = true
			field = strings.TrimPrefix(field, "{")
		}

		if !inSet {
			value := strings.Trim(field, "{},;")
			if value == "accept" || value == "drop" || value == "reject" {
				return ports
			}
			if value != "" && value != "!" && value != "=" && value != "!=" && value != "counter" {
				ports = append(ports, value)
				return ports
			}
			continue
		}

		for _, part := range strings.Split(field, ",") {
			part = strings.Trim(part, "{} ")
			if strings.HasSuffix(part, "}") {
				part = strings.TrimSuffix(part, "}")
				inSet = false
			}
			part = strings.Trim(part, "{},;")
			if part == "" || part == "accept" || part == "drop" || part == "reject" {
				if part == "accept" || part == "drop" || part == "reject" {
					return ports
				}
				continue
			}
			ports = append(ports, part)
		}
	}
	return ports
}

func iptablesPolicy(value string) string {
	switch strings.ToUpper(value) {
	case "DROP":
		return "deny"
	case "ACCEPT":
		return "allow"
	case "REJECT":
		return "reject"
	default:
		return strings.ToLower(value)
	}
}

func parseIPTablesRule(fields []string) []models.FirewallRule {
	protocol := "any"
	from := "Anywhere"
	action := ""
	ports := []string{}

	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "-p":
			if i+1 < len(fields) {
				protocol = fields[i+1]
				i++
			}
		case "-s":
			if i+1 < len(fields) {
				from = fields[i+1]
				i++
			}
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			if i+1 < len(fields) {
				ports = append(ports, strings.Split(fields[i+1], ",")...)
				i++
			}
		case "-j":
			if i+1 < len(fields) {
				action = strings.ToUpper(fields[i+1])
				i++
			}
		}
	}

	if action != "ACCEPT" && action != "DROP" && action != "REJECT" {
		return nil
	}

	raw := strings.Join(fields, " ")
	rules := make([]models.FirewallRule, 0, len(ports))
	for _, port := range ports {
		port = strings.TrimSpace(port)
		if port == "" {
			continue
		}
		rules = append(rules, models.FirewallRule{
			Action:    action,
			Direction: "in",
			Protocol:  strings.ToLower(protocol),
			Port:      port,
			From:      from,
			Raw:       raw,
		})
	}
	return rules
}

func extractUFWPrivateInterface(toPart string) string {
	fields := strings.Fields(toPart)
	for i := 0; i < len(fields)-1; i++ {
		if strings.EqualFold(fields[i], "on") {
			iface := strings.ToLower(strings.TrimSpace(fields[i+1]))
			if isPrivateInterface(iface) {
				return iface
			}
		}
	}
	return ""
}

func isPrivateInterface(iface string) bool {
	if iface == "lo" {
		return true
	}
	for _, prefix := range []string{"tailscale", "wg", "zt", "nebula", "docker", "br-"} {
		if strings.HasPrefix(iface, prefix) {
			return true
		}
	}
	return false
}

func stripUFWTargetQualifiers(toPart string) string {
	clean := strings.TrimSpace(toPart)
	if idx := strings.Index(strings.ToLower(clean), " on "); idx >= 0 {
		clean = strings.TrimSpace(clean[:idx])
	}
	return strings.TrimSpace(strings.TrimSuffix(clean, "(v6)"))
}
