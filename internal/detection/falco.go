package detection

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
)

type FalcoImportResult struct {
	Rules       []Rule       `json:"rules"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	MacrosCount int          `json:"macros_count"`
	ListsCount  int          `json:"lists_count"`
	Imported    int          `json:"imported"`
	Skipped     int          `json:"skipped"`
}

type ShadowReplayOptions struct {
	Since             time.Time
	Until             time.Time
	HostID            string
	MaxEvents         int
	MaxPages          int
	MaxMalformedBytes int64
	MaxSamplesPerRule int
	MaxDuration       time.Duration
	StageResolver     func(ruleID string) (string, bool)
}

type HostHitBrief struct {
	HostID          string   `json:"host_id"`
	Hostname        string   `json:"hostname,omitempty"`
	FalcoHits       int      `json:"falco_hits"`
	BuiltinHits     int      `json:"builtin_hits"`
	Containers      []string `json:"containers,omitempty"`
	MITRETechniques []string `json:"mitre_techniques,omitempty"`
}

type ShadowAttackGraphSummary struct {
	DistinctHosts         int            `json:"distinct_hosts"`
	DistinctContainers    int            `json:"distinct_containers"`
	MITRETechniques       []string       `json:"mitre_techniques"`
	BuiltinMITRECovered   []string       `json:"builtin_mitre_covered"`
	FalcoOnlyMITRE        []string       `json:"falco_only_mitre"`
	StageBreakdown        map[string]int `json:"stage_breakdown"`
	EnrichedHostSummaries []HostHitBrief `json:"enriched_host_summaries,omitempty"`
	CoverageNotes         []string       `json:"coverage_notes,omitempty"`
}

type ShadowReplayReport struct {
	EventsScanned        int                      `json:"events_scanned"`
	NonRuntimeSkipped    int                      `json:"non_runtime_skipped"`
	SyntheticSkipped     int                      `json:"synthetic_skipped"`
	ParseErrors          int                      `json:"parse_errors"`
	Truncated            bool                     `json:"truncated"`
	TruncatedReason      string                   `json:"truncated_reason,omitempty"`
	Partial              bool                     `json:"partial,omitempty"`
	Warnings             []string                 `json:"warnings,omitempty"`
	DurationMS           int64                    `json:"duration_ms"`
	FalcoRulesEvaluated  int                      `json:"falco_rules_evaluated"`
	FalcoMatchedEvents   int                      `json:"falco_matched_events"`
	BuiltinMatchedEvents int                      `json:"builtin_matched_events"`
	OverlapEvents        int                      `json:"overlap_events"`
	FalcoOnlyEvents      int                      `json:"falco_only_events"`
	BuiltinOnlyEvents    int                      `json:"builtin_only_events"`
	FalcoTotalHits       int                      `json:"falco_total_hits"`
	VulnfrogBuiltinHits  int                      `json:"vulnfrog_builtin_hits"`
	NoiseDelta           int                      `json:"noise_delta"`
	PerFalcoRule         []RuleBacktestSummary    `json:"per_falco_rule"`
	PerBuiltinRule       []RuleBacktestSummary    `json:"per_builtin_rule"`
	AttackGraphContext   ShadowAttackGraphSummary `json:"attack_graph_context"`
}

type falcoItem struct {
	List                   string    `yaml:"list"`
	Items                  []string  `yaml:"items"`
	Macro                  string    `yaml:"macro"`
	Condition              string    `yaml:"condition"`
	Rule                   string    `yaml:"rule"`
	Desc                   string    `yaml:"desc"`
	Output                 string    `yaml:"output"`
	Priority               string    `yaml:"priority"`
	Tags                   []string  `yaml:"tags"`
	Enabled                *bool     `yaml:"enabled"`
	Source                 string    `yaml:"source"`
	Append                 bool      `yaml:"append"`
	Override               yaml.Node `yaml:"override"`
	Exceptions             yaml.Node `yaml:"exceptions"`
	SkipIfUnknownFilter    yaml.Node `yaml:"skip-if-unknown-filter"`
	RequiredEngineVersion  yaml.Node `yaml:"required_engine_version"`
	RequiredPluginVersions yaml.Node `yaml:"required_plugin_versions"`
	WarnEvttypes           yaml.Node `yaml:"warn_evttypes"`
}

func decodeFalcoItems(docs []validatedYAMLDoc) ([]falcoItem, error) {
	var items []falcoItem
	for _, doc := range docs {
		switch doc.root.Kind {
		case yaml.SequenceNode:
			for _, node := range doc.root.Content {
				if node == nil || node.Kind != yaml.MappingNode {
					return nil, errors.New("detection: falco list item must be a mapping")
				}
				raw, err := yaml.Marshal(node)
				if err != nil {
					return nil, fmt.Errorf("detection: encode falco item: %w", err)
				}
				var item falcoItem
				if err := decodeStrictYAML(raw, &item); err != nil {
					return nil, fmt.Errorf("detection: decode falco item: %w", err)
				}
				items = append(items, item)
			}
		case yaml.MappingNode:
			var item falcoItem
			if err := decodeStrictDoc(doc, &item); err != nil {
				return nil, fmt.Errorf("detection: decode falco item: %w", err)
			}
			items = append(items, item)
		default:
			return nil, errors.New("detection: falco document must be a mapping or list of mappings")
		}
	}
	return items, nil
}

func falcoPrioritySeverity(priority string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "emergency", "alert", "critical":
		return models.SeverityCritical
	case "error":
		return models.SeverityHigh
	case "warning":
		return models.SeverityMedium
	case "notice", "informational", "info", "debug":
		return models.SeverityInfo
	default:
		return models.SeverityMedium
	}
}

func falcoMITRETechniques(tags []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		lower := strings.ToLower(tag)
		var tech string
		switch {
		case strings.HasPrefix(lower, "mitre_"):
			suffix := tag[len("mitre_"):]
			suffix = strings.ReplaceAll(suffix, "_", ".")
			tech = strings.ToUpper(suffix)
		case strings.HasPrefix(lower, "mitre."):
			suffix := tag[len("mitre."):]
			suffix = strings.ReplaceAll(suffix, "_", ".")
			tech = strings.ToUpper(suffix)
		case len(tag) >= 2 && (tag[0] == 'T' || tag[0] == 't') && tag[1] >= '0' && tag[1] <= '9':
			tech = strings.ToUpper(tag)
		default:
			continue
		}
		if len(tech) < 2 || tech[0] != 'T' || tech[1] < '0' || tech[1] > '9' {
			continue
		}
		if _, dup := seen[tech]; dup {
			continue
		}
		seen[tech] = struct{}{}
		out = append(out, tech)
	}
	return out
}

func falcoRuleBaseID(ruleName string) string {
	slug := sanitizeRuleID(ruleName, "")
	if slug == "" {
		return "falco-rule"
	}
	return "falco-" + slug
}

func isFalcoOverridePresent(node yaml.Node) bool {
	return node.Kind != 0
}

func falcoFieldName(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "proc.name":
		return "comm", nil
	case "proc.exepath":
		return "exe", nil
	case "proc.pname":
		return "fields.parent_comm", nil
	case "proc.cmdline":
		return "args", nil
	case "proc.args":
		return "proc_args", nil
	case "fd.name":
		return "file_path", nil
	case "fd.sip", "fd.rip", "fd.dip":
		return "dest_ip", nil
	case "fd.sport", "fd.rport", "fd.dport":
		return "dest_port", nil
	case "user.name":
		return "actor", nil
	case "user.uid":
		return "uid", nil
	case "container.id":
		return "container_id", nil
	case "evt.type":
		return "kind", nil
	default:
		return "", newCodedError("unsupported_field", "unsupported falco field %q", raw)
	}
}

func falcoSyscallKind(name string) (string, bool, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "execve", "execveat":
		return "exec", true, true
	case "open", "openat", "openat2":
		return "file_open", true, true
	case "connect":
		return "net_connect", false, true
	case "bind":
		return "net_bind", false, true
	case "setuid", "setresuid", "setreuid":
		return "priv_esc", true, true
	default:
		return "", false, false
	}
}

type falcoTokKind uint8

const (
	falcoTokBare falcoTokKind = iota
	falcoTokString
	falcoTokOp
	falcoTokLParen
	falcoTokRParen
	falcoTokComma
)

type falcoTok struct {
	kind falcoTokKind
	text string
}

func tokenizeFalco(expr string) ([]falcoTok, error) {
	if len(expr) > MaxScalarLen {
		return nil, newCodedError("condition_too_long", "falco condition exceeds %d bytes", MaxScalarLen)
	}
	var toks []falcoTok
	for i := 0; i < len(expr); {
		r, size := utf8.DecodeRuneInString(expr[i:])
		if unicode.IsSpace(r) {
			i += size
			continue
		}
		switch r {
		case '(':
			toks = append(toks, falcoTok{kind: falcoTokLParen, text: "("})
			i += size
			continue
		case ')':
			toks = append(toks, falcoTok{kind: falcoTokRParen, text: ")"})
			i += size
			continue
		case ',':
			toks = append(toks, falcoTok{kind: falcoTokComma, text: ","})
			i += size
			continue
		case '=':
			if i+1 < len(expr) && expr[i+1] == '=' {
				toks = append(toks, falcoTok{kind: falcoTokOp, text: "=="})
				i += 2
				continue
			}
			toks = append(toks, falcoTok{kind: falcoTokOp, text: "="})
			i++
			continue
		case '!':
			if i+1 < len(expr) && expr[i+1] == '=' {
				toks = append(toks, falcoTok{kind: falcoTokOp, text: "!="})
				i += 2
				continue
			}
			return nil, newCodedError("invalid_expression", "invalid falco operator '!'")
		case '>':
			if i+1 < len(expr) && expr[i+1] == '=' {
				toks = append(toks, falcoTok{kind: falcoTokOp, text: ">="})
				i += 2
				continue
			}
			toks = append(toks, falcoTok{kind: falcoTokOp, text: ">"})
			i++
			continue
		case '<':
			if i+1 < len(expr) && expr[i+1] == '=' {
				toks = append(toks, falcoTok{kind: falcoTokOp, text: "<="})
				i += 2
				continue
			}
			toks = append(toks, falcoTok{kind: falcoTokOp, text: "<"})
			i++
			continue
		case '"', '\'':
			quote := byte(r)
			j := i + size
			var b strings.Builder
			closed := false
			for j < len(expr) {
				c := expr[j]
				if c == '\\' && j+1 < len(expr) {
					j++
					switch expr[j] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					default:
						b.WriteByte(expr[j])
					}
					j++
					continue
				}
				if c == quote {
					j++
					closed = true
					break
				}
				b.WriteByte(c)
				j++
			}
			if !closed {
				return nil, newCodedError("invalid_expression", "unterminated string in falco condition")
			}
			toks = append(toks, falcoTok{kind: falcoTokString, text: b.String()})
			i = j
			continue
		}
		start := i
		for i < len(expr) {
			c := expr[i]
			if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '(' || c == ')' ||
				c == ',' || c == '=' || c == '!' || c == '>' || c == '<' || c == '"' || c == '\'' {
				break
			}
			if c < 0x20 || c == 0x7f {
				return nil, newCodedError("invalid_expression", "falco condition contains control characters")
			}
			i++
		}
		if i == start {
			return nil, newCodedError("invalid_expression", "invalid falco condition syntax")
		}
		toks = append(toks, falcoTok{kind: falcoTokBare, text: expr[start:i]})
	}
	return toks, nil
}

type falcoParseCtx struct {
	macros          map[string]string
	lists           map[string][]string
	macroTokenCache map[string][]falcoTok
	macroTokenErr   map[string]error
	steps           int
	tokens          int
	bytes           int
	clauses         int
	expDepth        int
	visitingMacros  map[string]bool
	visitingLists   map[string]bool
	warnings        []Diagnostic
	broadenWarned   bool
}

func newFalcoParseCtx(macros map[string]string, lists map[string][]string) *falcoParseCtx {
	return &falcoParseCtx{
		macros:          macros,
		lists:           lists,
		macroTokenCache: make(map[string][]falcoTok),
		macroTokenErr:   make(map[string]error),
		visitingMacros:  make(map[string]bool),
		visitingLists:   make(map[string]bool),
	}
}

func (c *falcoParseCtx) step() error {
	c.steps++
	if c.steps > MaxFalcoWorkSteps {
		return newCodedError("work_limit_exceeded", "falco condition exceeds %d work steps", MaxFalcoWorkSteps)
	}
	return nil
}

func (c *falcoParseCtx) chargeTokens(n int) error {
	c.tokens += n
	if c.tokens > MaxFalcoExpandedTokens {
		return newCodedError("expanded_token_limit", "falco expansion exceeds %d tokens", MaxFalcoExpandedTokens)
	}
	return nil
}

func (c *falcoParseCtx) chargeBytes(n int) error {
	c.bytes += n
	if c.bytes > MaxFalcoExpandedBytes {
		return newCodedError("expanded_byte_limit", "falco expansion exceeds %d bytes", MaxFalcoExpandedBytes)
	}
	return nil
}

func (c *falcoParseCtx) chargeClauses(n int) error {
	c.clauses += n
	if c.clauses > MaxClausesPerRule {
		return newCodedError("clause_limit", "falco rule exceeds %d clauses", MaxClausesPerRule)
	}
	return nil
}

func (c *falcoParseCtx) macroTokens(name, raw string) ([]falcoTok, error) {
	if toks, ok := c.macroTokenCache[name]; ok {
		return toks, nil
	}
	if err, ok := c.macroTokenErr[name]; ok {
		return nil, err
	}
	toks, err := tokenizeFalco(raw)
	if err != nil {
		c.macroTokenErr[name] = err
		return nil, err
	}
	if len(toks) == 0 {
		err = newCodedError("empty_expansion", "falco macro %q has an empty condition", name)
		c.macroTokenErr[name] = err
		return nil, err
	}
	c.macroTokenCache[name] = toks
	return toks, nil
}

type falcoParser struct {
	ctx      *falcoParseCtx
	toks     []falcoTok
	pos      int
	ruleID   string
	ruleName string
}

func (p *falcoParser) peek() (falcoTok, bool) {
	if p.pos >= len(p.toks) {
		return falcoTok{}, false
	}
	return p.toks[p.pos], true
}

func (p *falcoParser) peekAt(offset int) (falcoTok, bool) {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.toks) {
		return falcoTok{}, false
	}
	return p.toks[idx], true
}

func (p *falcoParser) isKeyword(word string) bool {
	tok, ok := p.peek()
	return ok && tok.kind == falcoTokBare && strings.EqualFold(tok.text, word)
}

func (p *falcoParser) take() (falcoTok, error) {
	tok, ok := p.peek()
	if !ok {
		return falcoTok{}, newCodedError("invalid_expression", "unexpected end of falco condition")
	}
	p.pos++
	if err := p.ctx.step(); err != nil {
		return falcoTok{}, err
	}
	return tok, nil
}

func (p *falcoParser) parse() (Condition, error) {
	cond, err := p.parseOr()
	if err != nil {
		return Condition{}, err
	}
	if p.pos != len(p.toks) {
		return Condition{}, newCodedError("trailing_tokens", "falco condition has unexpected trailing tokens")
	}
	return cond, nil
}

func combineFalcoConditions(op string, parts ...Condition) Condition {
	var flat []Condition
	for _, c := range parts {
		if op == "all" && len(c.All) > 0 && c.Any == nil && c.Not == nil && c.Field == "" && c.Op == "" {
			flat = append(flat, c.All...)
			continue
		}
		if op == "any" && len(c.Any) > 0 && c.All == nil && c.Not == nil && c.Field == "" && c.Op == "" {
			flat = append(flat, c.Any...)
			continue
		}
		flat = append(flat, c)
	}
	if op == "all" {
		return Condition{All: flat}
	}
	return Condition{Any: flat}
}

func (p *falcoParser) parseOr() (Condition, error) {
	left, err := p.parseAnd()
	if err != nil {
		return Condition{}, err
	}
	for p.isKeyword("or") {
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
		right, err := p.parseAnd()
		if err != nil {
			return Condition{}, err
		}
		left = combineFalcoConditions("any", left, right)
	}
	return left, nil
}

func (p *falcoParser) parseAnd() (Condition, error) {
	left, err := p.parseNot()
	if err != nil {
		return Condition{}, err
	}
	for p.isKeyword("and") {
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
		right, err := p.parseNot()
		if err != nil {
			return Condition{}, err
		}
		left = combineFalcoConditions("all", left, right)
	}
	return left, nil
}

func (p *falcoParser) parseNot() (Condition, error) {
	if p.isKeyword("not") {
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
		inner, err := p.parseNot()
		if err != nil {
			return Condition{}, err
		}
		return Condition{Not: &inner}, nil
	}
	return p.parsePrimary()
}

func (p *falcoParser) parsePrimary() (Condition, error) {
	tok, ok := p.peek()
	if !ok {
		return Condition{}, newCodedError("invalid_expression", "unexpected end of falco condition")
	}
	if tok.kind == falcoTokLParen {
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
		inner, err := p.parseOr()
		if err != nil {
			return Condition{}, err
		}
		closing, ok := p.peek()
		if !ok || closing.kind != falcoTokRParen {
			return Condition{}, newCodedError("invalid_expression", "missing closing parenthesis in falco condition")
		}
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
		return inner, nil
	}
	if tok.kind != falcoTokBare {
		return Condition{}, newCodedError("invalid_expression", "unexpected token in falco condition")
	}
	if !strings.Contains(tok.text, ".") {
		return p.expandMacro(tok.text)
	}
	if _, err := p.take(); err != nil {
		return Condition{}, err
	}
	return p.parseComparison(tok.text)
}

func (p *falcoParser) expandMacro(name string) (Condition, error) {
	if _, err := p.take(); err != nil {
		return Condition{}, err
	}
	if p.ctx.visitingMacros[name] {
		return Condition{}, newCodedError("macro_cycle", "falco macro cycle detected at %q", name)
	}
	raw, ok := p.ctx.macros[name]
	if !ok {
		return Condition{}, newCodedError("unresolved_macro", "falco macro %q is not defined", name)
	}
	if strings.TrimSpace(raw) == "" {
		return Condition{}, newCodedError("empty_expansion", "falco macro %q is empty", name)
	}
	if p.ctx.expDepth+1 > MaxFalcoExpansionDepth {
		return Condition{}, newCodedError("expansion_depth_exceeded", "falco macro expansion exceeds depth %d", MaxFalcoExpansionDepth)
	}
	if err := p.ctx.chargeBytes(len(raw) + 1); err != nil {
		return Condition{}, err
	}
	toks, err := p.ctx.macroTokens(name, raw)
	if err != nil {
		return Condition{}, err
	}
	if err := p.ctx.chargeTokens(len(toks)); err != nil {
		return Condition{}, err
	}
	p.ctx.expDepth++
	p.ctx.visitingMacros[name] = true
	defer func() {
		delete(p.ctx.visitingMacros, name)
		p.ctx.expDepth--
	}()
	sub := &falcoParser{ctx: p.ctx, toks: toks, pos: 0, ruleID: p.ruleID, ruleName: p.ruleName}
	return sub.parse()
}

func (p *falcoParser) parseComparison(field string) (Condition, error) {
	tok, ok := p.peek()
	if !ok {
		return Condition{}, newCodedError("invalid_expression", "expected operator after falco field %q", field)
	}
	opName := ""
	listExpected := false
	negate := false
	if tok.kind == falcoTokOp {
		switch tok.text {
		case "=", "==":
			opName = "eq"
		case "!=":
			opName = "ne"
		case ">":
			opName = "gt"
		case ">=":
			opName = "gte"
		case "<":
			opName = "lt"
		case "<=":
			opName = "lte"
		default:
			return Condition{}, newCodedError("unsupported_operator", "unsupported falco operator %q", tok.text)
		}
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
	} else if tok.kind == falcoTokBare {
		lower := strings.ToLower(tok.text)
		switch lower {
		case "contains":
			opName = "contains"
		case "icontains":
			opName = "icontains"
		case "startswith":
			opName = "startswith"
		case "endswith":
			opName = "endswith"
		case "in":
			opName = "in"
			listExpected = true
		case "pmatch":
			opName = "pmatch"
			listExpected = true
		case "glob":
			opName = "glob"
		case "bglob":
			opName = "bglob"
		case "exists":
			opName = "exists"
		case "not":
			next, ok := p.peekAt(1)
			if !ok || next.kind != falcoTokBare {
				return Condition{}, newCodedError("unsupported_operator", "unsupported falco operator %q", tok.text)
			}
			nextLower := strings.ToLower(next.text)
			if nextLower == "in" {
				opName = "in"
				listExpected = true
			} else if nextLower == "pmatch" {
				opName = "pmatch"
				listExpected = true
			} else {
				return Condition{}, newCodedError("unsupported_operator", "unsupported falco operator %q", tok.text)
			}
			negate = true
			if _, err := p.take(); err != nil {
				return Condition{}, err
			}
		default:
			return Condition{}, newCodedError("unsupported_operator", "unsupported falco operator %q", tok.text)
		}
		if _, err := p.take(); err != nil {
			return Condition{}, err
		}
	} else {
		return Condition{}, newCodedError("invalid_expression", "expected operator after falco field %q", field)
	}
	if opName == "exists" {
		leaf, err := p.buildExists(field)
		if err != nil {
			return Condition{}, err
		}
		return leaf, nil
	}
	if listExpected {
		values, err := p.parseListValues()
		if err != nil {
			return Condition{}, err
		}
		cond, err := p.buildListComparison(field, opName, values)
		if err != nil {
			return Condition{}, err
		}
		if negate {
			return Condition{Not: &cond}, nil
		}
		return cond, nil
	}
	value, err := p.parseScalarValue()
	if err != nil {
		return Condition{}, err
	}
	return p.buildScalarComparison(field, opName, value)
}

func (p *falcoParser) parseScalarValue() (string, error) {
	tok, ok := p.peek()
	if !ok {
		return "", newCodedError("invalid_expression", "missing value in falco condition")
	}
	if tok.kind != falcoTokBare && tok.kind != falcoTokString {
		return "", newCodedError("invalid_expression", "invalid value in falco condition")
	}
	if _, err := p.take(); err != nil {
		return "", err
	}
	return tok.text, nil
}

func (p *falcoParser) parseListValues() ([]string, error) {
	tok, ok := p.peek()
	if !ok || tok.kind != falcoTokLParen {
		return nil, newCodedError("invalid_expression", "expected '(' before falco list")
	}
	if _, err := p.take(); err != nil {
		return nil, err
	}
	var values []string
	for {
		next, ok := p.peek()
		if !ok {
			return nil, newCodedError("invalid_expression", "missing ')' in falco list")
		}
		if next.kind == falcoTokRParen {
			if len(values) == 0 {
				return nil, newCodedError("empty_expansion", "falco list is empty")
			}
			if _, err := p.take(); err != nil {
				return nil, err
			}
			break
		}
		if next.kind == falcoTokComma {
			return nil, newCodedError("invalid_expression", "unexpected comma in falco list")
		}
		items, err := p.parseListElement()
		if err != nil {
			return nil, err
		}
		values = append(values, items...)
		if len(values) > MaxInValues {
			return nil, newCodedError("in_values_limit", "falco list exceeds %d values", MaxInValues)
		}
		sep, ok := p.peek()
		if !ok {
			return nil, newCodedError("invalid_expression", "missing ')' in falco list")
		}
		if sep.kind == falcoTokComma {
			if _, err := p.take(); err != nil {
				return nil, err
			}
			continue
		}
		if sep.kind == falcoTokRParen {
			if _, err := p.take(); err != nil {
				return nil, err
			}
			break
		}
		return nil, newCodedError("invalid_expression", "expected ',' or ')' in falco list")
	}
	if len(values) == 0 {
		return nil, newCodedError("empty_expansion", "falco list is empty")
	}
	return values, nil
}

func looksLikeFalcoListRef(token string) bool {
	if !strings.Contains(token, "_") {
		return false
	}
	for _, r := range token {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func (p *falcoParser) parseListElement() ([]string, error) {
	tok, ok := p.peek()
	if !ok {
		return nil, newCodedError("invalid_expression", "unexpected end of falco list")
	}
	if tok.kind == falcoTokString {
		if _, err := p.take(); err != nil {
			return nil, err
		}
		return []string{tok.text}, nil
	}
	if tok.kind == falcoTokBare {
		if _, err := p.take(); err != nil {
			return nil, err
		}
		if _, defined := p.ctx.lists[tok.text]; defined {
			return p.expandListValues(tok.text)
		}
		if looksLikeFalcoListRef(tok.text) {
			return nil, newCodedError("unresolved_list", "falco list %q is not defined", tok.text)
		}
		return []string{tok.text}, nil
	}
	return nil, newCodedError("invalid_expression", "invalid falco list element")
}

func (p *falcoParser) expandListValues(name string) ([]string, error) {
	if p.ctx.visitingLists[name] {
		return nil, newCodedError("list_cycle", "falco list cycle detected at %q", name)
	}
	items, ok := p.ctx.lists[name]
	if !ok {
		return nil, newCodedError("unresolved_list", "falco list %q is not defined", name)
	}
	if len(items) == 0 {
		return nil, newCodedError("empty_expansion", "falco list %q is empty", name)
	}
	if p.ctx.expDepth+1 > MaxFalcoExpansionDepth {
		return nil, newCodedError("expansion_depth_exceeded", "falco list expansion exceeds depth %d", MaxFalcoExpansionDepth)
	}
	p.ctx.expDepth++
	p.ctx.visitingLists[name] = true
	defer func() {
		delete(p.ctx.visitingLists, name)
		p.ctx.expDepth--
	}()
	var out []string
	for _, item := range items {
		if err := p.ctx.step(); err != nil {
			return nil, err
		}
		if err := p.ctx.chargeBytes(len(item) + 1); err != nil {
			return nil, err
		}
		if err := p.ctx.chargeTokens(1); err != nil {
			return nil, err
		}
		if _, nested := p.ctx.lists[item]; nested {
			nestedVals, err := p.expandListValues(item)
			if err != nil {
				return nil, err
			}
			out = append(out, nestedVals...)
		} else {
			out = append(out, item)
		}
		if len(out) > MaxInValues {
			return nil, newCodedError("in_values_limit", "falco list %q exceeds %d values", name, MaxInValues)
		}
	}
	if len(out) == 0 {
		return nil, newCodedError("empty_expansion", "falco list %q is empty", name)
	}
	return out, nil
}

func (p *falcoParser) warnBroadening() {
	if p.ctx.broadenWarned {
		return
	}
	p.ctx.broadenWarned = true
	p.ctx.warnings = append(p.ctx.warnings, Diagnostic{
		RuleID:   p.ruleID,
		RuleName: p.ruleName,
		Severity: "warning",
		Code:     "syscall_kind_broadening",
		Field:    "evt.type",
		Detail:   "falco syscall predicate was broadened to a runtime event kind",
	})
}

func (p *falcoParser) buildExists(field string) (Condition, error) {
	mapped, err := falcoFieldName(field)
	if err != nil {
		return Condition{}, err
	}
	if err := p.ctx.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{Field: mapped, Op: OpExists, Value: true}, nil
}

func falcoOperatorFor(opName string) (Operator, bool, bool) {
	switch opName {
	case "eq":
		return OpEq, false, true
	case "ne":
		return OpNe, false, true
	case "contains":
		return OpContains, false, true
	case "icontains":
		return OpContains, true, true
	case "startswith":
		return OpStartsWith, false, true
	case "endswith":
		return OpEndsWith, false, true
	case "glob":
		return OpPathGlob, false, true
	case "bglob":
		return OpGlob, false, true
	case "gt":
		return OpGt, false, true
	case "gte":
		return OpGte, false, true
	case "lt":
		return OpLt, false, true
	case "lte":
		return OpLte, false, true
	default:
		return "", false, false
	}
}

func (p *falcoParser) buildScalarComparison(field, opName, value string) (Condition, error) {
	lowerField := strings.ToLower(strings.TrimSpace(field))
	if lowerField == "evt.type" {
		if opName != "eq" && opName != "ne" {
			return Condition{}, newCodedError("unsupported_operator", "unsupported operator %q for evt.type", opName)
		}
		kind, broaden, ok := falcoSyscallKind(value)
		if !ok {
			return Condition{}, newCodedError("unsupported_syscall", "unsupported falco syscall %q", value)
		}
		if broaden {
			p.warnBroadening()
		}
		if err := p.ctx.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		op := OpEq
		if opName == "ne" {
			op = OpNe
		}
		return Condition{Field: "kind", Op: op, Value: kind}, nil
	}
	if lowerField == "container.id" {
		if opName == "eq" && strings.EqualFold(strings.TrimSpace(value), "host") {
			if err := p.ctx.chargeClauses(1); err != nil {
				return Condition{}, err
			}
			return Condition{Field: "in_container", Op: OpEq, Value: "false"}, nil
		}
		if opName == "ne" && strings.EqualFold(strings.TrimSpace(value), "host") {
			if err := p.ctx.chargeClauses(1); err != nil {
				return Condition{}, err
			}
			return Condition{Field: "in_container", Op: OpEq, Value: "true"}, nil
		}
	}
	mapped, err := falcoFieldName(field)
	if err != nil {
		return Condition{}, err
	}
	op, ci, ok := falcoOperatorFor(opName)
	if !ok {
		return Condition{}, newCodedError("unsupported_operator", "unsupported falco operator %q", opName)
	}
	if op == OpGlob || op == OpPathGlob {
		if err := validateGlobPattern(value); err != nil {
			return Condition{}, newCodedError("glob_limit_exceeded", "%v", err)
		}
	}
	if len(value) > MaxFieldValueLen {
		return Condition{}, newCodedError("value_too_long", "falco value exceeds %d bytes", MaxFieldValueLen)
	}
	if err := p.ctx.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{Field: mapped, Op: op, Value: value, CaseInsensitive: ci}, nil
}

func (p *falcoParser) buildListComparison(field, opName string, values []string) (Condition, error) {
	if len(values) == 0 {
		return Condition{}, newCodedError("empty_expansion", "falco list is empty")
	}
	if len(values) > MaxInValues {
		return Condition{}, newCodedError("in_values_limit", "falco list exceeds %d values", MaxInValues)
	}
	lowerField := strings.ToLower(strings.TrimSpace(field))
	if lowerField == "evt.type" {
		if opName != "in" {
			return Condition{}, newCodedError("unsupported_operator", "unsupported operator %q for evt.type", opName)
		}
		seen := make(map[string]struct{})
		var kinds []string
		for _, value := range values {
			kind, broaden, ok := falcoSyscallKind(value)
			if !ok {
				return Condition{}, newCodedError("unsupported_syscall", "unsupported falco syscall %q", value)
			}
			if broaden {
				p.warnBroadening()
			}
			if _, dup := seen[kind]; dup {
				continue
			}
			seen[kind] = struct{}{}
			kinds = append(kinds, kind)
		}
		if err := p.ctx.chargeClauses(len(kinds)); err != nil {
			return Condition{}, err
		}
		if len(kinds) == 1 {
			return Condition{Field: "kind", Op: OpEq, Value: kinds[0]}, nil
		}
		children := make([]Condition, 0, len(kinds))
		for _, kind := range kinds {
			children = append(children, Condition{Field: "kind", Op: OpEq, Value: kind})
		}
		return Condition{Any: children}, nil
	}
	mapped, err := falcoFieldName(field)
	if err != nil {
		return Condition{}, err
	}
	switch opName {
	case "in":
		if err := p.ctx.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		return Condition{Field: mapped, Op: OpIn, Values: append([]string(nil), values...)}, nil
	case "pmatch":
		if err := p.ctx.chargeClauses(2 * len(values)); err != nil {
			return Condition{}, err
		}
		pairs := make([]Condition, 0, len(values))
		for _, pattern := range values {
			if err := p.ctx.step(); err != nil {
				return Condition{}, err
			}
			if len(pattern) > MaxFieldValueLen {
				return Condition{}, newCodedError("value_too_long", "falco pmatch value exceeds %d bytes", MaxFieldValueLen)
			}
			prefix := pattern
			if !strings.HasSuffix(prefix, "/") {
				prefix += "/"
			}
			eq := Condition{Field: mapped, Op: OpEq, Value: pattern}
			prefixCond := Condition{Field: mapped, Op: OpStartsWith, Value: prefix}
			pairs = append(pairs, Condition{Any: []Condition{eq, prefixCond}})
		}
		if len(pairs) == 1 {
			return pairs[0], nil
		}
		return Condition{Any: pairs}, nil
	default:
		return Condition{}, newCodedError("unsupported_operator", "unsupported falco list operator %q", opName)
	}
}

type falcoPendingRule struct {
	item    falcoItem
	invalid bool
}

func splitFalcoAppendConnector(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) > 3 && strings.EqualFold(s[:2], "or") && unicode.IsSpace(rune(s[2])) {
		rest := strings.TrimSpace(s[2:])
		if rest != "" {
			return "or", rest, true
		}
	}
	if len(s) > 4 && strings.EqualFold(s[:3], "and") && unicode.IsSpace(rune(s[3])) {
		rest := strings.TrimSpace(s[3:])
		if rest != "" {
			return "and", rest, true
		}
	}
	return "", "", false
}

func composeFalcoAppendCondition(existing, rest, connector string) (string, error) {
	if len(existing)+len(connector)+len(rest)+6 > MaxFalcoExpandedBytes {
		return "", newCodedError("expanded_byte_limit", "falco expanded condition exceeds %d bytes", MaxFalcoExpandedBytes)
	}
	return "(" + existing + ") " + connector + " (" + rest + ")", nil
}

func falcoRuleAppendHasMetadata(item falcoItem) bool {
	return item.Enabled != nil || item.Priority != "" || item.Desc != "" || item.Output != "" ||
		len(item.Tags) > 0 || item.Source != "" || isFalcoOverridePresent(item.Override) ||
		isFalcoOverridePresent(item.Exceptions) || isFalcoOverridePresent(item.SkipIfUnknownFilter) ||
		isFalcoOverridePresent(item.RequiredEngineVersion) || isFalcoOverridePresent(item.RequiredPluginVersions) ||
		isFalcoOverridePresent(item.WarnEvttypes)
}

func processFalcoItems(items []falcoItem) (FalcoImportResult, error) {
	var result FalcoImportResult
	diags := &diagnosticCollector{}
	lists := make(map[string][]string)
	macros := make(map[string]string)
	invalidMacros := make(map[string]struct{})
	var pending []falcoPendingRule
	pendingByName := make(map[string]int)
	ruleItemCount := 0
	for _, item := range items {
		if item.Rule != "" && item.Macro == "" && item.List == "" && item.Append && falcoRuleAppendHasMetadata(item) {
			name := item.Rule
			if idx, ok := pendingByName[name]; ok {
				if pending[idx].invalid {
					continue
				}
				pending[idx].invalid = true
			} else {
				result.Skipped++
			}
			diags.add(Diagnostic{RuleID: falcoRuleBaseID(name), RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "rule", Detail: fmt.Sprintf("falco rule %q append must not specify metadata", name)})
			continue
		}
		if strings.TrimSpace(item.Source) != "" && !strings.EqualFold(strings.TrimSpace(item.Source), "syscall") {
			if item.Rule != "" {
				result.Skipped++
			}
			diags.add(Diagnostic{RuleName: firstNonEmpty(item.Rule, item.Macro, item.List), Severity: "error", Code: "unsupported_source", Field: "source", Detail: "only syscall falco sources are supported"})
			continue
		}
		if isFalcoOverridePresent(item.Override) || isFalcoOverridePresent(item.Exceptions) {
			code := "override_unsupported"
			field := "override"
			if isFalcoOverridePresent(item.Exceptions) {
				code = "exceptions_unsupported"
				field = "exceptions"
			}
			if item.Rule != "" {
				result.Skipped++
			}
			diags.add(Diagnostic{RuleName: firstNonEmpty(item.Rule, item.Macro, item.List), Severity: "error", Code: code, Field: field, Detail: "falco override and exceptions are not supported"})
			continue
		}
		defs := 0
		if item.List != "" {
			defs++
		}
		if item.Macro != "" {
			defs++
		}
		if item.Rule != "" {
			defs++
		}
		if defs == 0 {
			if item.RequiredEngineVersion.Kind != 0 || item.RequiredPluginVersions.Kind != 0 ||
				item.WarnEvttypes.Kind != 0 || item.SkipIfUnknownFilter.Kind != 0 {
				continue
			}
			diags.add(Diagnostic{Severity: "error", Code: "invalid_item", Detail: "falco item has no rule, macro, or list"})
			continue
		}
		if defs > 1 {
			if item.Rule != "" {
				result.Skipped++
			}
			diags.add(Diagnostic{RuleName: firstNonEmpty(item.Rule, item.Macro, item.List), Severity: "error", Code: "invalid_item", Detail: "falco item cannot define more than one of rule, macro, or list"})
			continue
		}
		switch {
		case item.List != "":
			name := item.List
			if existing, ok := lists[name]; ok {
				if !item.Append {
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "duplicate_definition", Field: "list", Detail: fmt.Sprintf("duplicate falco list %q", name)})
					continue
				}
				lists[name] = append(existing, item.Items...)
			} else {
				if item.Append {
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "list", Detail: fmt.Sprintf("cannot append to undefined falco list %q", name)})
					continue
				}
				lists[name] = append([]string(nil), item.Items...)
			}
		case item.Macro != "":
			name := item.Macro
			if _, invalid := invalidMacros[name]; invalid {
				continue
			}
			if strings.TrimSpace(item.Condition) == "" {
				diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "empty_expansion", Field: "macro", Detail: fmt.Sprintf("falco macro %q has an empty condition", name)})
				continue
			}
			if existing, ok := macros[name]; ok {
				if !item.Append {
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "duplicate_definition", Field: "macro", Detail: fmt.Sprintf("duplicate falco macro %q", name)})
					continue
				}
				connector, rest, okConn := splitFalcoAppendConnector(item.Condition)
				if !okConn {
					delete(macros, name)
					invalidMacros[name] = struct{}{}
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "condition", Detail: fmt.Sprintf("falco macro %q append must start with 'or' or 'and'", name)})
					continue
				}
				composed, appendErr := composeFalcoAppendCondition(existing, rest, connector)
				if appendErr != nil {
					delete(macros, name)
					invalidMacros[name] = struct{}{}
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: errorCode(appendErr), Field: "condition", Detail: appendErr.Error()})
					continue
				}
				macros[name] = composed
			} else {
				if item.Append {
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "macro", Detail: fmt.Sprintf("cannot append to undefined falco macro %q", name)})
					continue
				}
				macros[name] = item.Condition
			}
		case item.Rule != "":
			name := item.Rule
			if idx, ok := pendingByName[name]; ok {
				if !item.Append {
					result.Skipped++
					diags.add(Diagnostic{RuleName: name, Severity: "error", Code: "duplicate_definition", Field: "rule", Detail: fmt.Sprintf("duplicate falco rule %q", name)})
					continue
				}
				if pending[idx].invalid {
					continue
				}
				existing := &pending[idx].item
				connector, rest, okConn := splitFalcoAppendConnector(item.Condition)
				if !okConn {
					pending[idx].invalid = true
					diags.add(Diagnostic{RuleID: falcoRuleBaseID(name), RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "condition", Detail: fmt.Sprintf("falco rule %q append must start with 'or' or 'and'", name)})
					continue
				}
				composed, appendErr := composeFalcoAppendCondition(existing.Condition, rest, connector)
				if appendErr != nil {
					pending[idx].invalid = true
					diags.add(Diagnostic{RuleID: falcoRuleBaseID(name), RuleName: name, Severity: "error", Code: errorCode(appendErr), Field: "condition", Detail: appendErr.Error()})
					continue
				}
				existing.Condition = composed
				continue
			}
			if item.Append {
				result.Skipped++
				diags.add(Diagnostic{RuleID: falcoRuleBaseID(name), RuleName: name, Severity: "error", Code: "unsupported_falco_append", Field: "rule", Detail: fmt.Sprintf("cannot append to undefined falco rule %q", name)})
				continue
			}
			ruleItemCount++
			if ruleItemCount > MaxRulesPerSet {
				return FalcoImportResult{}, fmt.Errorf("detection: falco input exceeds %d rules", MaxRulesPerSet)
			}
			pendingByName[name] = len(pending)
			pending = append(pending, falcoPendingRule{item: item})
		}
	}
	result.MacrosCount = len(macros)
	result.ListsCount = len(lists)
	usedIDs := make(map[string]struct{})
	for _, pr := range pending {
		item := pr.item
		if pr.invalid {
			result.Skipped++
			continue
		}
		if strings.TrimSpace(item.Condition) == "" {
			result.Skipped++
			diags.add(Diagnostic{RuleName: item.Rule, Severity: "error", Code: "invalid_rule", Detail: "falco rule condition is missing"})
			continue
		}
		baseID := falcoRuleBaseID(item.Rule)
		toks, err := tokenizeFalco(item.Condition)
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: item.Rule, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		if len(toks) == 0 {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: item.Rule, Severity: "error", Code: "empty_condition", Detail: "falco rule condition is empty"})
			continue
		}
		ctx := newFalcoParseCtx(macros, lists)
		if err := ctx.chargeTokens(len(toks)); err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: item.Rule, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		parser := &falcoParser{ctx: ctx, toks: toks, ruleID: baseID, ruleName: item.Rule}
		cond, err := parser.parse()
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: item.Rule, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		var enabled *bool
		if item.Enabled != nil {
			v := *item.Enabled
			enabled = &v
		}
		rule := Rule{
			ID:          baseID,
			Title:       item.Rule,
			Description: item.Desc,
			Severity:    falcoPrioritySeverity(item.Priority),
			Category:    "falco",
			Source:      SourceRuntime,
			Enabled:     enabled,
			MITREAttack: falcoMITRETechniques(item.Tags),
			Condition:   cond,
		}
		if err := ValidateRule(rule); err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: item.Rule, Severity: "error", Code: "invalid_rule", Detail: err.Error()})
			continue
		}
		uniqueID, collided := nextUniqueRuleID(baseID, usedIDs)
		rule.ID = uniqueID
		for _, w := range ctx.warnings {
			w.RuleID = uniqueID
			diags.add(w)
		}
		if collided {
			diags.add(Diagnostic{RuleID: uniqueID, RuleName: item.Rule, Severity: "warning", Code: "duplicate_rule_id", Detail: "falco rule id collided; suffixed for uniqueness"})
		}
		result.Rules = append(result.Rules, rule)
		result.Imported++
	}
	result.Diagnostics = diags.items
	return result, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func ImportFalcoYAML(raw []byte) (FalcoImportResult, error) {
	docs, err := preflightYAMLStream(raw)
	if err != nil {
		return FalcoImportResult{}, err
	}
	if len(docs) == 0 {
		return FalcoImportResult{}, errors.New("detection: no falco documents found")
	}
	items, err := decodeFalcoItems(docs)
	if err != nil {
		return FalcoImportResult{}, err
	}
	if len(items) == 0 {
		return FalcoImportResult{}, errors.New("detection: no falco items found")
	}
	return processFalcoItems(items)
}

func defaultStageResolver(ruleID string) (string, bool) {
	switch ruleID {
	case ebpf.RuleOffensiveTooling:
		return ebpf.StageOffensiveTool, true
	case ebpf.RuleCredentialAccess:
		return ebpf.StageCredentialAccess, true
	case ebpf.RuleCanaryAccess:
		return ebpf.StageCanaryAccess, true
	case ebpf.RuleSuspiciousOutbound:
		return ebpf.StageOutboundC2, true
	case ebpf.RuleReverseShell:
		return ebpf.StageReverseShell, true
	case ebpf.RuleContainerEscape:
		return ebpf.StageContainerEscape, true
	case ebpf.RuleUnexpectedPrivEsc:
		return ebpf.StagePrivEsc, true
	case ebpf.RuleAgenticReconBurst:
		return ebpf.StageReconBurst, true
	case ebpf.RuleAgenticExploitLoop:
		return ebpf.StageExploitLoop, true
	case "runtime-suspicious-dns":
		return ebpf.StageOutboundC2, true
	case "runtime-unexpected-bind":
		return ebpf.StageReverseShell, true
	}
	return "", false
}

func isSyntheticBehavioralRule(ruleID string) bool {
	switch ruleID {
	case ebpf.RuleAgenticReconBurst, ebpf.RuleAgenticExploitLoop, ebpf.RuleAgenticAttackChain:
		return true
	}
	return false
}

type shadowHostAgg struct {
	hostID      string
	hostname    string
	falcoHits   int
	builtinHits int
	containers  map[string]struct{}
	mitre       map[string]struct{}
}

type shadowState struct {
	opts           ShadowReplayOptions
	resolver       func(string) (string, bool)
	report         ShadowReplayReport
	start          time.Time
	falcoTracker   *summaryTracker
	builtinTracker *summaryTracker
	warnings       *warningCollector
	hosts          map[string]*shadowHostAgg
	containers     map[string]struct{}
	falcoMITRE     map[string]struct{}
	builtinMITRE   map[string]struct{}
	allMITRE       map[string]struct{}
	stages         map[string]int
	truncated      bool
	malformedBytes int64
}

func newShadowState(engine *Engine, opts ShadowReplayOptions) *shadowState {
	normalized := normalizeShadowOptions(opts)
	resolver := normalized.StageResolver
	if resolver == nil {
		resolver = defaultStageResolver
	}
	s := &shadowState{
		opts:           normalized,
		resolver:       resolver,
		start:          time.Now(),
		falcoTracker:   newSummaryTracker(normalized.MaxSamplesPerRule),
		builtinTracker: newSummaryTracker(normalized.MaxSamplesPerRule),
		warnings:       &warningCollector{max: maxReplayWarnings},
		hosts:          make(map[string]*shadowHostAgg),
		containers:     make(map[string]struct{}),
		falcoMITRE:     make(map[string]struct{}),
		builtinMITRE:   make(map[string]struct{}),
		allMITRE:       make(map[string]struct{}),
		stages:         make(map[string]int),
	}
	evalCount := 0
	for _, r := range engine.Rules() {
		if !r.IsEnabled() || r.Source != SourceRuntime {
			continue
		}
		evalCount++
		s.falcoTracker.ensure(r.ID, r.Title, r.Severity)
	}
	s.report.FalcoRulesEvaluated = evalCount
	return s
}

func (s *shadowState) setTruncated(reason string) {
	if s.truncated {
		return
	}
	s.truncated = true
	s.report.Truncated = true
	s.report.TruncatedReason = reason
}

type shadowEventMeta struct {
	eventID     string
	hostID      string
	hostname    string
	timestamp   time.Time
	containerID string
	summary     string
}

func (s *shadowState) hostFor(hostID, hostname string) *shadowHostAgg {
	if hostID == "" {
		return nil
	}
	h, ok := s.hosts[hostID]
	if ok {
		if h.hostname == "" && hostname != "" {
			h.hostname = hostname
		}
		return h
	}
	if len(s.hosts) >= maxTrackedSummaryHosts {
		return nil
	}
	h = &shadowHostAgg{
		hostID:     hostID,
		hostname:   hostname,
		containers: make(map[string]struct{}),
		mitre:      make(map[string]struct{}),
	}
	s.hosts[hostID] = h
	return h
}

func (s *shadowState) recordContainer(h *shadowHostAgg, containerID string) {
	containerID = strings.TrimSpace(containerID)
	if containerID == "" || strings.EqualFold(containerID, "host") {
		return
	}
	if _, tracked := s.containers[containerID]; !tracked {
		if len(s.containers) >= maxTrackedContainers {
			return
		}
		s.containers[containerID] = struct{}{}
	}
	if h != nil && len(h.containers) < maxTrackedContainers {
		h.containers[containerID] = struct{}{}
	}
}

func (s *shadowState) recordStage(ruleID string) {
	if s.resolver == nil {
		return
	}
	if stage, ok := s.resolver(ruleID); ok && stage != "" {
		s.stages[stage]++
	}
}

func (s *shadowState) processEvent(matches []RuleMatch, builtinMatch ebpf.DetectionMatch, builtinMatched bool, meta shadowEventMeta) {
	s.report.EventsScanned++
	sample := SampleMatch{
		EventID:   meta.eventID,
		HostID:    meta.hostID,
		Hostname:  meta.hostname,
		Timestamp: meta.timestamp,
		Source:    "ebpf",
		Summary:   truncateUTF8Bytes(strings.TrimSpace(meta.summary), maxSampleSummaryBytes),
	}
	hasFalco := len(matches) > 0
	if hasFalco {
		s.report.FalcoMatchedEvents++
	}
	s.report.FalcoTotalHits += len(matches)
	if builtinMatched {
		s.report.BuiltinMatchedEvents++
		s.report.VulnfrogBuiltinHits++
	}
	switch {
	case hasFalco && builtinMatched:
		s.report.OverlapEvents++
	case hasFalco:
		s.report.FalcoOnlyEvents++
	case builtinMatched:
		s.report.BuiltinOnlyEvents++
	}
	if !hasFalco && !builtinMatched {
		return
	}
	h := s.hostFor(meta.hostID, meta.hostname)
	s.recordContainer(h, meta.containerID)
	for _, m := range matches {
		s.falcoTracker.record(m.RuleID, m.Title, m.Severity, sample)
		if h != nil {
			h.falcoHits++
			for _, tech := range m.MITREAttack {
				if tech == "" {
					continue
				}
				h.mitre[tech] = struct{}{}
				s.falcoMITRE[tech] = struct{}{}
				s.allMITRE[tech] = struct{}{}
			}
		} else {
			for _, tech := range m.MITREAttack {
				if tech == "" {
					continue
				}
				s.falcoMITRE[tech] = struct{}{}
				s.allMITRE[tech] = struct{}{}
			}
		}
		s.recordStage(m.RuleID)
	}
	if builtinMatched {
		s.builtinTracker.record(builtinMatch.RuleID, builtinMatch.Title, builtinMatch.Severity, sample)
		if h != nil {
			h.builtinHits++
			if builtinMatch.MITRETechnique != "" {
				h.mitre[builtinMatch.MITRETechnique] = struct{}{}
				s.builtinMITRE[builtinMatch.MITRETechnique] = struct{}{}
				s.allMITRE[builtinMatch.MITRETechnique] = struct{}{}
			}
		} else if builtinMatch.MITRETechnique != "" {
			s.builtinMITRE[builtinMatch.MITRETechnique] = struct{}{}
			s.allMITRE[builtinMatch.MITRETechnique] = struct{}{}
		}
		s.recordStage(builtinMatch.RuleID)
	}
}

func fieldsHostContext(fields map[string]string) bool {
	if fields == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(fields["host_context"]), "true") ||
		strings.EqualFold(strings.TrimSpace(fields["container_id"]), "host")
}

func normalizeBuiltinRuntimeEvent(ev *models.RuntimeEvent, fields map[string]string) {
	if ev == nil {
		return
	}
	if fieldsHostContext(fields) || strings.EqualFold(strings.TrimSpace(ev.ContainerID), "host") {
		ev.ContainerID = ""
	}
}

func parseLogEventUID(fields map[string]string) (uint32, bool) {
	if fields == nil {
		return 0, false
	}
	raw, ok := fields["uid"]
	if !ok {
		return 0, false
	}
	v, ok := parseStrictUnsigned(raw, 32)
	if !ok {
		return 0, false
	}
	return uint32(v), true
}

func logEventUIDKnown(fields map[string]string) bool {
	_, ok := parseLogEventUID(fields)
	return ok
}

func (s *shadowState) processRuntimeEvent(engine *Engine, ev models.RuntimeEvent, uidKnown bool) {
	evCopy := ev
	matches := engine.EvaluateRuntimeWithFields(evCopy, nil, uidKnown)
	builtinCopy := evCopy
	normalizeBuiltinRuntimeEvent(&builtinCopy, nil)
	if !uidKnown && builtinCopy.UID == 0 {
		builtinCopy.UID = math.MaxUint32
	}
	builtinMatch, builtinMatched := ebpf.EvaluateEvent(&builtinCopy)
	s.processEvent(matches, builtinMatch, builtinMatched, shadowEventMeta{
		eventID:     ev.ID,
		hostID:      ev.HostID,
		hostname:    ev.Hostname,
		timestamp:   ev.Timestamp,
		containerID: ev.ContainerID,
		summary:     summarizeRuntimeEvent(ev),
	})
}

func (s *shadowState) processLogEvent(engine *Engine, ev models.SecurityLogEvent) {
	evCopy := ev
	evCopy.Source = "ebpf"
	matches := engine.EvaluateLog(evCopy)
	rtCopy := ebpf.LogEventToRuntimeEvent(evCopy)
	uid, uidKnown := parseLogEventUID(ev.Fields)
	if uidKnown {
		rtCopy.UID = uid
	} else {
		rtCopy.UID = math.MaxUint32
	}
	normalizeBuiltinRuntimeEvent(&rtCopy, ev.Fields)
	builtinMatch, builtinMatched := ebpf.EvaluateEvent(&rtCopy)
	containerID := ""
	if ev.Fields != nil && !fieldsHostContext(ev.Fields) {
		containerID = ev.Fields["container_id"]
	}
	s.processEvent(matches, builtinMatch, builtinMatched, shadowEventMeta{
		eventID:     ev.ID,
		hostID:      ev.HostID,
		hostname:    ev.Hostname,
		timestamp:   ev.Timestamp,
		containerID: containerID,
		summary:     summarizeLogEvent(ev),
	})
}

func sortedStringSet(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *shadowState) finalize() ShadowReplayReport {
	report := s.report
	report.PerFalcoRule = s.falcoTracker.finalize()
	report.PerBuiltinRule = s.builtinTracker.finalize()
	report.Warnings = s.warnings.items
	report.DurationMS = time.Since(s.start).Milliseconds()
	report.NoiseDelta = report.FalcoTotalHits - report.VulnfrogBuiltinHits
	ag := ShadowAttackGraphSummary{
		DistinctHosts:       len(s.hosts),
		DistinctContainers:  len(s.containers),
		MITRETechniques:     sortedStringSet(s.allMITRE),
		BuiltinMITRECovered: sortedStringSet(s.builtinMITRE),
		StageBreakdown:      make(map[string]int, len(s.stages)),
	}
	for k, v := range s.stages {
		ag.StageBreakdown[k] = v
	}
	for tech := range s.falcoMITRE {
		if _, ok := s.builtinMITRE[tech]; !ok {
			ag.FalcoOnlyMITRE = append(ag.FalcoOnlyMITRE, tech)
		}
	}
	sort.Strings(ag.FalcoOnlyMITRE)
	hostIDs := make([]string, 0, len(s.hosts))
	for id := range s.hosts {
		hostIDs = append(hostIDs, id)
	}
	sort.Strings(hostIDs)
	for _, id := range hostIDs {
		if len(ag.EnrichedHostSummaries) >= 50 {
			break
		}
		h := s.hosts[id]
		brief := HostHitBrief{
			HostID:          h.hostID,
			Hostname:        h.hostname,
			FalcoHits:       h.falcoHits,
			BuiltinHits:     h.builtinHits,
			Containers:      sortedStringSet(h.containers),
			MITRETechniques: sortedStringSet(h.mitre),
		}
		ag.EnrichedHostSummaries = append(ag.EnrichedHostSummaries, brief)
	}
	if len(ag.FalcoOnlyMITRE) > 0 {
		ag.CoverageNotes = append(ag.CoverageNotes, "falco-only MITRE techniques: "+strings.Join(ag.FalcoOnlyMITRE, ", "))
	}
	report.AttackGraphContext = ag
	return report
}

func isRuntimeLogSource(raw string) bool {
	return canonicalEventSource(raw) == "ebpf"
}

func ShadowReplayJSONL(ctx context.Context, falcoRules []Rule, r io.Reader, opts ShadowReplayOptions) (ShadowReplayReport, error) {
	var empty ShadowReplayReport
	engine, err := CompileRules(falcoRules)
	if err != nil {
		return empty, err
	}
	if r == nil {
		return empty, errors.New("detection: nil reader")
	}
	s := newShadowState(engine, opts)
	br := bufio.NewReaderSize(r, 64<<10)
scan:
	for {
		if err := ctx.Err(); err != nil {
			s.report.Partial = true
			return s.finalize(), err
		}
		if time.Since(s.start) >= s.opts.MaxDuration {
			s.setTruncated("max_duration")
			break
		}
		line, rawLen, tooLong, readErr := readBoundedJSONLLine(br)
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return s.finalize(), readErr
		}
		if tooLong {
			s.report.ParseErrors++
			s.malformedBytes += rawLen
			s.setTruncated("malformed_input_limit")
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		if len(trimmed) > MaxLineBytes {
			s.report.ParseErrors++
			s.malformedBytes += int64(len(trimmed))
			s.setTruncated("malformed_input_limit")
			break
		}
		decoded, decodeErr := decodeJSONLEventLine(trimmed)
		if decodeErr != nil {
			s.report.ParseErrors++
			s.malformedBytes += rawLen
			if s.report.ParseErrors > maxShadowParseErrors || s.malformedBytes > s.opts.MaxMalformedBytes {
				s.setTruncated("malformed_input_limit")
				break
			}
			continue
		}
		if decoded.isRuntime {
			if !jsonlEventMatchesFilters(decoded.rtEv.HostID, decoded.rtEv.Timestamp, s.opts.Since, s.opts.Until, s.opts.HostID) {
				continue
			}
			if isSyntheticBehavioralRule(decoded.rtEv.RuleID) {
				s.report.SyntheticSkipped++
				continue
			}
			if s.report.EventsScanned >= s.opts.MaxEvents {
				s.setTruncated("max_events")
				break scan
			}
			s.processRuntimeEvent(engine, decoded.rtEv, decoded.uidKnown)
			continue
		}
		ev := decoded.logEv
		if !jsonlEventMatchesFilters(ev.HostID, ev.Timestamp, s.opts.Since, s.opts.Until, s.opts.HostID) {
			continue
		}
		if !isRuntimeLogSource(ev.Source) {
			s.report.NonRuntimeSkipped++
			continue
		}
		if ev.Fields != nil && isSyntheticBehavioralRule(ev.Fields["rule_id"]) {
			s.report.SyntheticSkipped++
			continue
		}
		if s.report.EventsScanned >= s.opts.MaxEvents {
			s.setTruncated("max_events")
			break scan
		}
		s.processLogEvent(engine, ev)
	}
	return s.finalize(), nil
}

func ShadowReplayLogStore(ctx context.Context, falcoRules []Rule, ls logstore.LogStore, workspaceID string, opts ShadowReplayOptions) (ShadowReplayReport, error) {
	var empty ShadowReplayReport
	if ls == nil {
		return empty, errors.New("detection: nil log store")
	}
	engine, err := CompileRules(falcoRules)
	if err != nil {
		return empty, err
	}
	s := newShadowState(engine, opts)
	cursor := ""
	seenCursors := make(map[string]struct{})
	deadline := s.start.Add(s.opts.MaxDuration)
	scanCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
scan:
	for page := 0; page < s.opts.MaxPages; page++ {
		if err := ctx.Err(); err != nil {
			s.report.Partial = true
			return s.finalize(), err
		}
		if scanCtx.Err() == context.DeadlineExceeded {
			s.setTruncated("duration_limit")
			break
		}
		res, err := ls.Query(scanCtx, workspaceID, models.LogQuery{
			HostID: s.opts.HostID,
			Since:  s.opts.Since,
			Until:  s.opts.Until,
			Source: "ebpf",
			Limit:  queryPageLimit,
			Cursor: cursor,
		})
		deadlineHit := scanCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
		if err != nil {
			if deadlineHit {
				s.setTruncated("duration_limit")
				break
			}
			return s.finalize(), err
		}
		if deadlineHit {
			s.setTruncated("duration_limit")
			break
		}
		if res.Partial {
			s.report.Partial = true
		}
		for _, w := range res.Warnings {
			s.warnings.add(w)
		}
		for i := range res.Events {
			if err := ctx.Err(); err != nil {
				s.report.Partial = true
				return s.finalize(), err
			}
			if scanCtx.Err() == context.DeadlineExceeded {
				s.setTruncated("duration_limit")
				break scan
			}
			ev := res.Events[i]
			if !isRuntimeLogSource(ev.Source) {
				s.report.NonRuntimeSkipped++
				continue
			}
			if ev.Fields != nil && isSyntheticBehavioralRule(ev.Fields["rule_id"]) {
				s.report.SyntheticSkipped++
				continue
			}
			if s.report.EventsScanned >= s.opts.MaxEvents {
				s.setTruncated("max_events")
				break scan
			}
			s.processLogEvent(engine, ev)
		}
		next := res.NextCursor
		if next == "" {
			break
		}
		if next == cursor {
			s.setTruncated("repeated_cursor")
			break
		}
		if _, seen := seenCursors[next]; seen {
			s.setTruncated("repeated_cursor")
			break
		}
		if page == s.opts.MaxPages-1 {
			s.setTruncated("max_pages")
			break
		}
		seenCursors[next] = struct{}{}
		cursor = next
	}
	return s.finalize(), nil
}
