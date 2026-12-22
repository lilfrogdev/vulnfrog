package collectors

import (
	"context"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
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

		parseLine := line
		if idx := strings.Index(parseLine, "#"); idx >= 0 {
			parseLine = strings.TrimSpace(parseLine[:idx])
		}
		action, index := findUFWAction(parseLine)
		if action == "" || index == 0 {
			continue
		}

		toPart := strings.TrimSpace(parseLine[:index])
		fromPart := strings.TrimSpace(parseLine[index+len(action):])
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

		isV6 := strings.Contains(toPart, "(v6)") || strings.HasSuffix(fromPart, "(v6)")
		from := strings.TrimSpace(strings.TrimSuffix(fromPart, "(v6)"))
		family := addressFamily(from)
		if isV6 {
			family = "v6"
		}
		if isWildcardAddress(from) {
			from = "Anywhere"
		}
		if iface := extractUFWInterface(toPart); iface != "" && from == "Anywhere" {
			act := ufwActionName(action)
			if act == "ALLOW" || act == "LIMIT" {
				if isPrivateInterface(iface) {
					from = "on " + iface
				}
			} else {
				from = "on " + iface
			}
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
					Family:    family,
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
			Family:    family,
		})
	}

	return firewall
}

func nftBraceDelta(line string) int {
	delta := 0
	inQuote := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' && (i == 0 || line[i-1] != '\\') {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch line[i] {
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func nftTableFamily(line string) string {
	fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), "{"))
	if len(fields) < 2 || !strings.EqualFold(fields[0], "table") {
		return ""
	}
	if len(fields) == 2 {
		// In nftables syntax, `table <name>` without a family defaults to `ip`.
		return "v4"
	}
	switch strings.ToLower(fields[1]) {
	case "ip":
		return "v4"
	case "ip6":
		return "v6"
	default:
		return ""
	}
}

func ParseNftRuleset(output string) models.FirewallPosture {
	firewall := models.FirewallPosture{
		Backend:        "nftables",
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}

	braceDepth := 0
	tableFamily := ""
	inChain := false
	chainDepth := 0
	inInput := false
	skipChain := false
	chainPolicy := ""
	hasAllowPolicy := false
	hasDenyPolicy := false
	var denyPolicyFamilies []string

	closeChain := func() {
		if inInput && chainPolicy == "deny" && tableFamily != "" {
			denyPolicyFamilies = append(denyPolicyFamilies, tableFamily)
		}
		inChain = false
		chainDepth = 0
		inInput = false
		skipChain = false
		chainPolicy = ""
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		depthBefore := braceDepth
		braceDepth += nftBraceDelta(line)
		if braceDepth < 0 {
			braceDepth = 0
		}

		if depthBefore == 0 && strings.HasPrefix(line, "table ") {
			tableFamily = nftTableFamily(line)
			continue
		}

		if !inChain && strings.HasPrefix(line, "chain ") {
			name := strings.TrimPrefix(line, "chain ")
			name = strings.TrimSpace(strings.TrimSuffix(name, "{"))
			inChain = true
			chainDepth = depthBefore + 1
			inInput = strings.EqualFold(name, "input")
			skipChain = false
			chainPolicy = ""
			if braceDepth < chainDepth {
				closeChain()
			}
			continue
		}

		if line == "}" {
			if inChain && braceDepth < chainDepth {
				closeChain()
			}
			if braceDepth == 0 {
				tableFamily = ""
			}
			continue
		}

		if !inChain {
			if braceDepth == 0 {
				tableFamily = ""
			}
			continue
		}

		if strings.HasPrefix(line, "type ") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "type filter") && strings.Contains(lower, "hook input") {
				inInput = true
				skipChain = false
				firewall.Active = true
				if policy := nftPolicy(line); policy != "" {
					chainPolicy = policy
					if policy == "allow" {
						hasAllowPolicy = true
					} else if policy == "deny" {
						hasDenyPolicy = true
					}
					firewall.DefaultInbound = policy
				}
			} else {
				inInput = false
				skipChain = true
			}
			if braceDepth < chainDepth {
				closeChain()
			}
			continue
		}

		if skipChain || !inInput {
			if braceDepth < chainDepth {
				closeChain()
			}
			continue
		}

		if strings.Contains(line, "policy ") {
			if policy := nftPolicy(line); policy != "" {
				chainPolicy = policy
				if policy == "allow" {
					hasAllowPolicy = true
				} else if policy == "deny" {
					hasDenyPolicy = true
				}
				firewall.DefaultInbound = policy
			}
			if braceDepth < chainDepth {
				closeChain()
			}
			continue
		}

		firewall.Active = true
		parsed := parseNftRule(line)
		if tableFamily != "" {
			for i := range parsed {
				if parsed[i].Family == "" {
					parsed[i].Family = tableFamily
				}
			}
		}
		firewall.Rules = append(firewall.Rules, parsed...)
		if braceDepth < chainDepth {
			closeChain()
		}
	}

	if hasAllowPolicy && hasDenyPolicy {
		firewall.DefaultInbound = "allow"
		for _, fam := range denyPolicyFamilies {
			firewall.Rules = append(firewall.Rules, models.FirewallRule{
				Action:    "DROP",
				Direction: "in",
				Protocol:  "any",
				Port:      "any",
				From:      "Anywhere",
				Family:    fam,
			})
		}
	}

	return firewall
}

func ParseIPTablesSave(output string) models.FirewallPosture {
	firewall := models.FirewallPosture{
		Backend:        "iptables",
		DefaultInbound: "unknown",
		Rules:          []models.FirewallRule{},
	}

	seenTable := false
	currentTable := "filter"
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "*") {
			seenTable = true
			currentTable = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "*")))
			continue
		}

		if seenTable && currentTable != "filter" {
			continue
		}

		fields := splitShellFields(line)
		if len(fields) < 2 {
			continue
		}

		if strings.HasPrefix(fields[0], ":") {
			switch strings.ToUpper(strings.TrimPrefix(fields[0], ":")) {
			case "INPUT":
				firewall.Active = true
				firewall.DefaultInbound = iptablesPolicy(fields[1])
			case "OUTPUT":
				firewall.Active = true
				firewall.DefaultOutbound = iptablesPolicy(fields[1])
			}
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

func nftVerdict(fields []string) (int, string) {
	skipNext := false
	for i, field := range fields {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(field, "\"") || strings.HasPrefix(field, "'") {
			continue
		}
		tok := nftCleanToken(field)
		if tok == "comment" || tok == "prefix" {
			skipNext = true
			continue
		}
		switch tok {
		case "accept":
			return i, "ACCEPT"
		case "drop":
			return i, "DROP"
		case "reject":
			return i, "REJECT"
		}
	}
	return -1, ""
}

func parseNftStates(fields []string, start int) ([]string, int) {
	states := []string{}
	j := start
	if j >= len(fields) {
		return states, j
	}
	if strings.HasPrefix(fields[j], "{") {
		for j < len(fields) {
			cleaned := strings.Trim(fields[j], "{};,\"'")
			for _, part := range strings.Split(cleaned, ",") {
				if part != "" {
					states = append(states, strings.ToLower(part))
				}
			}
			last := strings.HasSuffix(fields[j], "}")
			j++
			if last {
				break
			}
		}
		return states, j
	}
	cleaned := strings.Trim(fields[j], "{};,\"'")
	for _, part := range strings.Split(cleaned, ",") {
		if part != "" {
			states = append(states, strings.ToLower(part))
		}
	}
	return states, j + 1
}

func nftStateAllows(action string, states []string) bool {
	if action != "ACCEPT" {
		return false
	}
	foundNew := false
	for _, state := range states {
		switch state {
		case "new":
			foundNew = true
		case "invalid", "related":
			return false
		}
	}
	return foundNew
}

func parseNftRule(line string) []models.FirewallRule {
	fields := nftTokens(line)
	dport := -1
	skipNext := false
	for i, field := range fields {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(field, "\"") || strings.HasPrefix(field, "'") {
			continue
		}
		tok := nftCleanToken(field)
		if tok == "comment" || tok == "prefix" {
			skipNext = true
			continue
		}
		if tok == "dport" || tok == "dports" {
			dport = i
			break
		}
	}
	if dport < 0 {
		return parseNftPortlessRule(line, fields)
	}
	if dport+1 >= len(fields) {
		return nil
	}
	if fields[dport+1] == "!=" || fields[dport+1] == "!" || (dport > 0 && (fields[dport-1] == "!=" || fields[dport-1] == "!")) {
		return nil
	}

	verdictIdx, action := nftVerdict(fields)
	if action == "" || verdictIdx <= dport {
		return nil
	}

	protocol := "any"
	source := "Anywhere"
	family := ""
	inIface := ""
	conditional := false
	for i := 0; i < verdictIdx; i++ {
		field := fields[i]
		if strings.HasPrefix(field, "\"") || strings.HasPrefix(field, "'") {
			continue
		}
		tok := nftCleanToken(field)
		switch tok {
		case "dport", "dports":
			j := i + 1
			if j < verdictIdx {
				if strings.HasPrefix(fields[j], "{") {
					for j < verdictIdx {
						last := strings.HasSuffix(fields[j], "}")
						j++
						if last {
							break
						}
					}
				} else {
					j++
				}
			}
			i = j - 1
		case "sport", "sports", "limit", "meter":
			return nil
		case "icmp", "icmpv6", "ipv6-icmp":
			return nil
		case "tcp", "udp", "sctp":
			protocol = tok
		case "ip", "ip6", "meta", "counter", "log":
		case "saddr":
			if i+1 < verdictIdx && (nftCleanToken(fields[i+1]) == "!=" || fields[i+1] == "!") {
				return nil
			}
			if i > 0 && (fields[i-1] == "!=" || fields[i-1] == "!") {
				return nil
			}
			if i+1 < verdictIdx {
				value := strings.Trim(fields[i+1], "{},;\"'")
				if fam := addressFamily(value); fam != "" && family == "" {
					family = fam
				}
				if i > 0 && family == "" {
					switch nftCleanToken(fields[i-1]) {
					case "ip":
						family = "v4"
					case "ip6":
						family = "v6"
					}
				}
				if isWildcardAddress(value) {
					source = "Anywhere"
				} else {
					source = value
				}
				i++
			}
		case "daddr":
			if i+1 < verdictIdx && (nftCleanToken(fields[i+1]) == "!=" || fields[i+1] == "!") {
				return nil
			}
			if i > 0 && (fields[i-1] == "!=" || fields[i-1] == "!") {
				return nil
			}
			if i+1 < verdictIdx {
				value := strings.Trim(fields[i+1], "{},;\"'")
				if fam := addressFamily(value); fam != "" && family == "" {
					family = fam
				}
				if i > 0 && family == "" {
					switch nftCleanToken(fields[i-1]) {
					case "ip":
						family = "v4"
					case "ip6":
						family = "v6"
					}
				}
				if !isWildcardCIDR(value) {
					return nil
				}
				i++
			}
		case "iif", "iifname":
			negated := i > 0 && (fields[i-1] == "!=" || fields[i-1] == "!")
			scope, skip, cond, end := nftInterfaceScope(fields, i, verdictIdx, negated, action)
			i = end
			if skip {
				return nil
			}
			if cond {
				conditional = true
				continue
			}
			inIface = scope
		case "ct":
			if i+1 < verdictIdx && nftCleanToken(fields[i+1]) == "state" {
				states, next := parseNftStates(fields, i+2)
				if !nftStateAllows(action, states) {
					return nil
				}
				i = next - 1
			} else {
				conditional = true
			}
		case "l4proto":
			if i+1 < verdictIdx && (nftCleanToken(fields[i+1]) == "!=" || fields[i+1] == "!") {
				return nil
			}
			if i > 0 && (fields[i-1] == "!=" || fields[i-1] == "!") {
				return nil
			}
			if i+1 < verdictIdx {
				value := nftCleanToken(fields[i+1])
				if proto := nftProtocol(value); proto != "" {
					protocol = proto
				} else {
					conditional = true
				}
				i++
			}
		case "comment", "prefix", "packets", "bytes", "level", "group", "snaplen", "queue-threshold":
			if i+1 < verdictIdx {
				i++
			}
		case "", "!=":
			conditional = true
		default:
			if isNftNumber(tok) {
				continue
			}
			conditional = true
		}
	}
	if conditional {
		return nil
	}

	from := source
	if from == "Anywhere" && inIface != "" && (action != "ACCEPT" || isPrivateInterface(inIface)) {
		from = "on " + inIface
	}
	ports := nftPorts(fields[dport+1 : verdictIdx])
	rules := make([]models.FirewallRule, 0, len(ports))
	for _, port := range ports {
		rules = append(rules, models.FirewallRule{
			Action:    action,
			Direction: "in",
			Protocol:  protocol,
			Port:      port,
			From:      from,
			Raw:       line,
			Family:    family,
		})
	}
	return rules
}

func nftTokens(line string) []string {
	tokens := []string{}
	var current strings.Builder
	inQuote := false
	for _, r := range line {
		if r == '"' {
			inQuote = !inQuote
			current.WriteRune(r)
			continue
		}
		if !inQuote && (r == ' ' || r == '\t') {
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteRune(r)
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens
}

func nftCleanToken(token string) string {
	return strings.ToLower(strings.Trim(token, "{},;\"'"))
}

func isNftNumber(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func nftProtocol(value string) string {
	switch value {
	case "tcp", "udp", "sctp":
		return value
	}
	return ""
}

func parseNftPortlessRule(line string, fields []string) []models.FirewallRule {
	verdictIdx, action := nftVerdict(fields)
	if verdictIdx < 0 {
		return nil
	}

	pre := fields[:verdictIdx]
	protocol := "any"
	source := "Anywhere"
	family := ""
	inIface := ""
	conditional := false

	for i := 0; i < len(pre); i++ {
		if strings.HasPrefix(pre[i], "\"") || strings.HasPrefix(pre[i], "'") {
			continue
		}
		tok := nftCleanToken(pre[i])
		switch tok {
		case "ct":
			if i+1 < len(pre) && nftCleanToken(pre[i+1]) == "state" {
				return nil
			}
			conditional = true
		case "iif", "iifname":
			negated := i > 0 && (pre[i-1] == "!=" || pre[i-1] == "!")
			scope, skip, cond, end := nftInterfaceScope(pre, i, len(pre), negated, action)
			i = end
			if skip {
				return nil
			}
			if cond {
				conditional = true
				continue
			}
			inIface = scope
		case "ip", "ip6", "meta":
		case "saddr":
			if i+1 < len(pre) && (nftCleanToken(pre[i+1]) == "!=" || pre[i+1] == "!") {
				return nil
			}
			if i > 0 && (nftCleanToken(pre[i-1]) == "!=" || pre[i-1] == "!") {
				return nil
			}
			if i+1 < len(pre) {
				value := strings.Trim(pre[i+1], "{},;\"'")
				if fam := addressFamily(value); fam != "" && family == "" {
					family = fam
				}
				if i > 0 && family == "" {
					switch nftCleanToken(pre[i-1]) {
					case "ip":
						family = "v4"
					case "ip6":
						family = "v6"
					}
				}
				if isWildcardAddress(value) {
					source = "Anywhere"
				} else {
					source = value
				}
				i++
			}
		case "l4proto":
			if i+1 < len(pre) && (nftCleanToken(pre[i+1]) == "!=" || pre[i+1] == "!") {
				return nil
			}
			if i > 0 && nftCleanToken(pre[i-1]) == "!=" {
				return nil
			}
			if i+1 < len(pre) {
				value := nftCleanToken(pre[i+1])
				if proto := nftProtocol(value); proto != "" {
					protocol = proto
				} else {
					conditional = true
				}
				i++
			}
		case "tcp", "udp", "sctp":
			protocol = tok
		case "daddr":
			if i+1 < len(pre) && (nftCleanToken(pre[i+1]) == "!=" || pre[i+1] == "!") {
				return nil
			}
			if i > 0 && (pre[i-1] == "!=" || pre[i-1] == "!") {
				return nil
			}
			if i+1 < len(pre) {
				value := strings.Trim(pre[i+1], "{},;\"'")
				if fam := addressFamily(value); fam != "" && family == "" {
					family = fam
				}
				if i > 0 && family == "" {
					switch nftCleanToken(pre[i-1]) {
					case "ip":
						family = "v4"
					case "ip6":
						family = "v6"
					}
				}
				if !isWildcardCIDR(value) {
					return nil
				}
				i++
			}
		case "icmp", "icmpv6", "ipv6-icmp":
			return nil
		case "limit", "meter", "sport":
			return nil
		case "counter", "log":
		case "packets", "bytes", "prefix", "comment", "level", "group", "snaplen", "queue-threshold":
			if i+1 < len(pre) {
				i++
			}
		case "", "!=":
			conditional = true
		default:
			if isNftNumber(tok) {
				continue
			}
			conditional = true
		}
	}
	if conditional {
		return nil
	}

	from := source
	if from == "Anywhere" && inIface != "" && (action != "ACCEPT" || isPrivateInterface(inIface)) {
		from = "on " + inIface
	}

	return []models.FirewallRule{{
		Action:    action,
		Direction: "in",
		Protocol:  protocol,
		Port:      "any",
		From:      from,
		Raw:       line,
		Family:    family,
	}}
}

func nftPorts(fields []string) []string {
	if len(fields) == 0 {
		return nil
	}
	if strings.HasPrefix(fields[0], "{") {
		ports := []string{}
		for _, field := range fields {
			part := strings.TrimPrefix(field, "{")
			closed := strings.Contains(part, "}")
			if idx := strings.Index(part, "}"); idx >= 0 {
				part = part[:idx]
			}
			for _, entry := range strings.Split(part, ",") {
				entry = strings.Trim(entry, "{};,\"' ")
				if entry != "" {
					ports = append(ports, entry)
				}
			}
			if closed {
				break
			}
		}
		return ports
	}
	for _, field := range fields {
		value := strings.Trim(field, "{},;\"'")
		if value == "" || value == "!" || value == "=" || value == "!=" {
			continue
		}
		if value == "accept" || value == "drop" || value == "reject" {
			return nil
		}
		return []string{value}
	}
	return nil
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

func addressFamily(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, ":") {
		return "v6"
	}
	if strings.Contains(value, ".") {
		return "v4"
	}
	return ""
}

func parseNftInterfaces(fields []string, start, limit int) ([]string, int, bool) {
	if start >= limit {
		return nil, start, false
	}
	if strings.HasPrefix(fields[start], "{") {
		ifaces := []string{}
		closed := false
		last := start
		for j := start; j < limit; j++ {
			last = j
			token := strings.Trim(fields[j], "{};,\"'")
			for _, part := range strings.Split(token, ",") {
				part = strings.Trim(part, "{};,\"'")
				if part != "" {
					ifaces = append(ifaces, part)
				}
			}
			if strings.Contains(fields[j], "}") {
				closed = true
				break
			}
		}
		if !closed || len(ifaces) == 0 {
			return nil, limit, false
		}
		return ifaces, last, true
	}
	iface := strings.Trim(fields[start], "\"';,")
	if iface == "" {
		return nil, start, false
	}
	return []string{iface}, start, true
}

func nftInterfaceScope(fields []string, i, limit int, negated bool, action string) (string, bool, bool, int) {
	j := i + 1
	if j < limit && (fields[j] == "!=" || fields[j] == "!") {
		negated = true
		j++
	}
	ifaces, end, ok := parseNftInterfaces(fields, j, limit)
	if !ok {
		return "", false, true, end
	}
	inIface := ""
	if !negated {
		nonLo := []string{}
		for _, iface := range ifaces {
			if !strings.EqualFold(iface, "lo") {
				nonLo = append(nonLo, iface)
			}
		}
		if len(nonLo) == 0 {
			return "", true, false, end
		}
		allPrivate := true
		for _, iface := range nonLo {
			if !isPrivateInterface(iface) {
				allPrivate = false
				break
			}
		}
		if action == "ACCEPT" {
			if allPrivate {
				inIface = nonLo[0]
			}
		} else {
			inIface = nonLo[0]
		}
	} else if action != "ACCEPT" {
		if len(ifaces) != 1 || !strings.EqualFold(ifaces[0], "lo") {
			return "", true, false, end
		}
	}
	return inIface, false, false, end
}

func isWildcardCIDR(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "0.0.0.0/0", "::/0":
		return true
	}
	return false
}

func isWildcardAddress(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0.0.0.0", "0.0.0.0/0", "::", "::/0", "anywhere", "any", "all":
		return true
	}
	return false
}

func splitShellFields(line string) []string {
	fields := []string{}
	var current strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	flush := func() {
		if current.Len() > 0 {
			fields = append(fields, current.String())
			current.Reset()
		}
	}
	for _, r := range line {
		if escaped {
			current.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && (r == ' ' || r == '\t' || r == '\r') {
			flush()
			continue
		}
		current.WriteRune(r)
	}
	flush()
	return fields
}

func parseIPTablesRule(fields []string) []models.FirewallRule {
	start := 0
	if len(fields) >= 2 && fields[0] == "-A" {
		start = 2
	}
	raw := strings.Join(fields, " ")
	protocol := "any"
	source := "Anywhere"
	family := ""
	action := ""
	ports := []string{}
	inIface := ""
	inNeg := false
	sNeg := false
	pNeg := false
	dportNeg := false
	conditional := false
	stateModule := false
	states := []string{}
	stateNeg := false
	destConditional := false
	negated := false

	for i := start; i < len(fields); i++ {
		field := fields[i]
		if field == "!" {
			negated = true
			continue
		}
		switch field {
		case "-j", "--jump":
			if i+1 < len(fields) {
				action = strings.ToUpper(fields[i+1])
			}
			i = len(fields)
		case "-p", "--protocol":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			if j < len(fields) {
				protocol = strings.ToLower(fields[j])
				pNeg = valNeg
				i = j
			}
		case "-s", "--source":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			if j < len(fields) {
				if fam := addressFamily(fields[j]); fam != "" && family == "" {
					family = fam
				}
				if isWildcardAddress(fields[j]) {
					source = "Anywhere"
				} else {
					source = fields[j]
				}
				sNeg = valNeg
				i = j
			}
		case "-d", "--destination":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			if j < len(fields) {
				if fam := addressFamily(fields[j]); fam != "" && family == "" {
					family = fam
				}
				if valNeg || !isWildcardAddress(fields[j]) {
					destConditional = true
				}
				i = j
			}
		case "--dport", "--dports", "--destination-port", "--destination-ports":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			if j < len(fields) {
				ports = append(ports, strings.Split(fields[j], ",")...)
				dportNeg = dportNeg || valNeg
				i = j
			}
		case "-i", "--in-interface":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			if j < len(fields) {
				inIface = fields[j]
				inNeg = valNeg
				i = j
			}
		case "--sport", "--sports", "--source-port", "--source-ports":
			conditional = true
			if i+2 < len(fields) && fields[i+1] == "!" {
				i += 2
			} else if i+1 < len(fields) {
				i++
			}
		case "-m", "--match":
			if i+1 < len(fields) {
				switch strings.ToLower(fields[i+1]) {
				case "state", "conntrack":
					stateModule = true
				case "tcp", "udp", "sctp", "udplite", "multiport", "comment", "icmp", "icmp6":
				default:
					conditional = true
				}
				i++
			}
		case "--state", "--ctstate":
			j := i + 1
			valNeg := negated
			if j < len(fields) && fields[j] == "!" {
				valNeg = true
				j++
			}
			stateModule = true
			if valNeg {
				stateNeg = true
			}
			if j < len(fields) {
				for _, part := range strings.Split(fields[j], ",") {
					part = strings.ToLower(strings.TrimSpace(part))
					if part != "" {
						states = append(states, part)
					}
				}
				i = j
			}
		case "--limit", "--limit-burst", "--hashlimit", "--rcheck", "--update", "--remove", "--set", "--match-set", "--dst-range", "--src-range", "--mac-source", "--icmp-type", "--icmpv6-type", "--tcp-flags", "--ctdir":
			conditional = true
			i++
		case "--syn":
			conditional = true
		case "--comment":
			if i+1 < len(fields) {
				i++
			}
		case "-f", "--fragment":
			conditional = true
		}
		negated = false
	}

	if action != "ACCEPT" && action != "DROP" && action != "REJECT" {
		return nil
	}
	if strings.EqualFold(inIface, "lo") && !inNeg {
		return nil
	}
	stateful := stateModule || len(states) > 0
	from := source
	if from == "Anywhere" && inIface != "" && !inNeg && (action != "ACCEPT" || isPrivateInterface(inIface)) {
		from = "on " + inIface
	}

	if len(ports) > 0 {
		if dportNeg || pNeg || sNeg || inNeg || destConditional || conditional {
			return nil
		}
		if stateful && (stateNeg || !nftStateAllows(action, states)) {
			return nil
		}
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
				Family:    family,
			})
		}
		return rules
	}

	switch protocol {
	case "icmp", "icmpv6", "ipv6-icmp":
		return nil
	}
	if inNeg && !strings.EqualFold(inIface, "lo") && action != "ACCEPT" {
		return nil
	}
	if stateful || conditional || sNeg || pNeg || dportNeg || destConditional {
		return nil
	}
	return []models.FirewallRule{{
		Action:    action,
		Direction: "in",
		Protocol:  protocol,
		Port:      "any",
		From:      from,
		Raw:       raw,
		Family:    family,
	}}
}

func extractUFWInterface(toPart string) string {
	fields := strings.Fields(toPart)
	for i := 0; i < len(fields)-1; i++ {
		if strings.EqualFold(fields[i], "on") {
			iface := strings.ToLower(strings.TrimSpace(fields[i+1]))
			if iface != "" {
				return iface
			}
		}
	}
	return ""
}

func isPrivateInterface(iface string) bool {
	return netutil.IsPrivateInterface(iface)
}

func stripUFWTargetQualifiers(toPart string) string {
	clean := strings.TrimSpace(toPart)
	if idx := strings.Index(strings.ToLower(clean), " on "); idx >= 0 {
		clean = strings.TrimSpace(clean[:idx])
	}
	return strings.TrimSpace(strings.TrimSuffix(clean, "(v6)"))
}
