package detection

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
)

type SigmaImportResult struct {
	Rules       []Rule       `json:"rules"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	Imported    int          `json:"imported"`
	Skipped     int          `json:"skipped"`
}

type codedError struct {
	code   string
	detail string
}

func (e *codedError) Error() string {
	return e.detail
}

func newCodedError(code, format string, args ...any) error {
	return &codedError{code: code, detail: fmt.Sprintf(format, args...)}
}

func errorCode(err error) string {
	var ce *codedError
	if errors.As(err, &ce) {
		return ce.code
	}
	return ""
}

type diagnosticCollector struct {
	items []Diagnostic
}

func (c *diagnosticCollector) add(d Diagnostic) {
	if len(c.items) >= MaxDiagnostics {
		return
	}
	if d.Severity != "warning" && d.Severity != "error" {
		d.Severity = "error"
	}
	if len(d.Detail) > 512 {
		d.Detail = truncateUTF8Bytes(d.Detail, 512)
	}
	c.items = append(c.items, d)
}

type sigmaLogSource struct {
	Category   string `yaml:"category"`
	Product    string `yaml:"product"`
	Service    string `yaml:"service"`
	Definition string `yaml:"definition"`
}

type sigmaHeader struct {
	Title          string               `yaml:"title"`
	ID             string               `yaml:"id"`
	Description    string               `yaml:"description"`
	Level          string               `yaml:"level"`
	Status         string               `yaml:"status"`
	Tags           []string             `yaml:"tags"`
	LogSource      sigmaLogSource       `yaml:"logsource"`
	Detection      map[string]yaml.Node `yaml:"detection"`
	Author         string               `yaml:"author"`
	Date           string               `yaml:"date"`
	Modified       string               `yaml:"modified"`
	References     []string             `yaml:"references"`
	FalsePositives []string             `yaml:"falsepositives"`
	Fields         []string             `yaml:"fields"`
	License        string               `yaml:"license"`
	Related        []yaml.Node          `yaml:"related"`
}

var sigmaTopLevelKeys = map[string]struct{}{
	"title": {}, "id": {}, "description": {}, "level": {}, "status": {},
	"tags": {}, "logsource": {}, "detection": {}, "author": {}, "date": {},
	"modified": {}, "references": {}, "falsepositives": {}, "fields": {},
	"license": {}, "related": {},
}

func mappingNodeValue(root *yaml.Node, key string) *yaml.Node {
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			return root.Content[i+1]
		}
	}
	return nil
}

func filterSigmaDocument(doc validatedYAMLDoc, diags *diagnosticCollector) (validatedYAMLDoc, error) {
	if doc.root.Kind != yaml.MappingNode {
		return validatedYAMLDoc{}, newCodedError("sigma_document_invalid", "sigma document must be a mapping")
	}
	title := ""
	if t := mappingNodeValue(doc.root, "title"); t != nil && t.Kind == yaml.ScalarNode {
		title = t.Value
	}
	keep := make([]*yaml.Node, 0, len(doc.root.Content))
	for i := 0; i+1 < len(doc.root.Content); i += 2 {
		k := doc.root.Content[i]
		v := doc.root.Content[i+1]
		if _, ok := sigmaTopLevelKeys[k.Value]; !ok {
			diags.add(Diagnostic{
				RuleName: title,
				Severity: "warning",
				Code:     "unknown_top_level_field",
				Field:    k.Value,
				Detail:   fmt.Sprintf("unknown Sigma top-level field %q", k.Value),
			})
			continue
		}
		keep = append(keep, k, v)
	}
	if len(keep) == 0 {
		return validatedYAMLDoc{}, newCodedError("sigma_document_invalid", "sigma document has no known fields")
	}
	if len(keep) == len(doc.root.Content) {
		return doc, nil
	}
	filtered := &yaml.Node{Kind: yaml.MappingNode, Tag: doc.root.Tag, Content: keep}
	raw, err := yaml.Marshal(filtered)
	if err != nil {
		return validatedYAMLDoc{}, newCodedError("sigma_document_invalid", "failed to encode sigma document: %v", err)
	}
	return validatedYAMLDoc{root: filtered, raw: raw}, nil
}

func sigmaSeverity(level string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical":
		return models.SeverityCritical
	case "high":
		return models.SeverityHigh
	case "medium":
		return models.SeverityMedium
	case "low":
		return models.SeverityLow
	case "informational", "info":
		return models.SeverityInfo
	default:
		return models.SeverityMedium
	}
}

func sanitizeRuleID(raw string, fallbackPrefix string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case unicodeIsAllowedIDRune(r):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return ""
	}
	if len(out) > 128 {
		out = strings.Trim(out[:128], "-")
	}
	if out == "" && fallbackPrefix != "" {
		return fallbackPrefix
	}
	return out
}

func unicodeIsAllowedIDRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == ':' || r == '-'
}

func sigmaRuleBaseID(h sigmaHeader) string {
	if id := sanitizeRuleID(h.ID, ""); id != "" {
		return id
	}
	slug := sanitizeRuleID(h.Title, "")
	if slug == "" {
		return ""
	}
	return "sigma-" + slug
}

func nextUniqueRuleID(base string, used map[string]struct{}) (string, bool) {
	candidate := base
	suffix := 2
	collided := false
	for {
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate, collided
		}
		collided = true
		candidate = fmt.Sprintf("%s-%d", base, suffix)
		suffix++
	}
}

func sigmaMITRETechniques(tags []string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		lower := strings.ToLower(tag)
		if !strings.HasPrefix(lower, "attack.") {
			continue
		}
		suffix := tag[len("attack."):]
		if len(suffix) < 2 || (suffix[0] != 't' && suffix[0] != 'T') {
			continue
		}
		if suffix[1] < '0' || suffix[1] > '9' {
			continue
		}
		tech := strings.ToUpper(suffix)
		if _, dup := seen[tech]; dup {
			continue
		}
		seen[tech] = struct{}{}
		if len(out) >= MaxMITRETags {
			return nil, newCodedError("mitre_tag_limit", "sigma rule exceeds %d mitre attack tags", MaxMITRETags)
		}
		out = append(out, tech)
	}
	return out, nil
}

func sigmaLogSourceMapping(ls sigmaLogSource) (RuleSource, string, string) {
	cat := strings.TrimSpace(ls.Category)
	switch strings.ToLower(cat) {
	case "process_creation":
		return SourceRuntime, "exec", cat
	case "file_event", "file_access", "file_change":
		return SourceRuntime, "file_open", cat
	case "network_connection":
		return SourceRuntime, "net_connect", cat
	}
	category := cat
	if category == "" {
		category = strings.TrimSpace(ls.Product)
	}
	if category == "" {
		category = strings.TrimSpace(ls.Service)
	}
	if category == "" {
		category = "sigma"
	}
	return SourceLogs, "", category
}

func sigmaFieldName(raw string) string {
	key := strings.ToLower(strings.TrimSpace(raw))
	switch key {
	case "image":
		return "exe"
	case "commandline", "command_line":
		return "args"
	case "parentimage", "parent_image":
		return "fields.parent_exe"
	case "parentcommandline", "parent_command_line":
		return "fields.parent_args"
	case "parentprocessname", "parent_process_name":
		return "fields.parent_comm"
	case "targetusername", "target_user_name":
		return "actor"
	case "processid", "process_id":
		return "pid"
	case "parentprocessid", "parent_process_id":
		return "ppid"
	case "user", "username":
		return "actor"
	case "targetfilename", "target_filename":
		return "file_path"
	case "destinationip", "destination_ip":
		return "dest_ip"
	case "destinationport", "destination_port":
		return "dest_port"
	case "sourceip", "source_ip":
		return "src_ip"
	case "sourceport", "source_port":
		return "fields.src_port"
	case "protocol":
		return "fields.protocol"
	case "initiated":
		return "fields.initiated"
	case "currentdirectory", "current_directory":
		return "fields.cwd"
	case "originalfilename", "original_file_name":
		return "fields.original_filename"
	case "processname", "process_name":
		return "comm"
	case "category":
		return "category"
	case "message":
		return "message"
	case "actor":
		return "actor"
	case "process":
		return "process"
	case "hostname":
		return "hostname"
	case "hostid", "host_id":
		return "host_id"
	case "uid":
		return "uid"
	case "pid":
		return "pid"
	case "comm":
		return "comm"
	case "file_path", "filepath":
		return "file_path"
	case "args":
		return "args"
	case "exe":
		return "exe"
	case "dest_ip":
		return "dest_ip"
	case "dest_port":
		return "dest_port"
	default:
		return "fields." + key
	}
}

type sigmaMods struct {
	position string
	all      bool
	cased    bool
}

func parseSigmaFieldKey(raw string) (string, sigmaMods, error) {
	parts := strings.Split(raw, "|")
	fieldName := strings.TrimSpace(parts[0])
	if fieldName == "" {
		return "", sigmaMods{}, newCodedError("invalid_field", "sigma selection field is empty")
	}
	var mods sigmaMods
	for _, rawMod := range parts[1:] {
		mod := strings.ToLower(strings.TrimSpace(rawMod))
		switch mod {
		case "contains", "startswith", "endswith":
			if mods.position != "" && mods.position != mod {
				return "", sigmaMods{}, newCodedError("unsupported_modifier", "incompatible sigma modifiers %q and %q", mods.position, mod)
			}
			mods.position = mod
		case "all":
			mods.all = true
		case "cased":
			mods.cased = true
		case "cidr":
			return "", sigmaMods{}, newCodedError("unsupported_modifier_cidr", "sigma modifier cidr is not supported")
		case "re", "base64", "base64offset", "windash", "expand":
			return "", sigmaMods{}, newCodedError("unsupported_modifier", "sigma modifier %q is not supported", mod)
		default:
			if strings.HasPrefix(mod, "base64") || strings.HasPrefix(mod, "utf16") {
				return "", sigmaMods{}, newCodedError("unsupported_modifier", "sigma modifier %q is not supported", mod)
			}
			return "", sigmaMods{}, newCodedError("unsupported_modifier", "unknown sigma modifier %q", mod)
		}
	}
	return fieldName, mods, nil
}

func unescapeSigmaValue(raw string) (literal, pattern string, hasWild, hasEscapedWild bool) {
	var lit strings.Builder
	var pat strings.Builder
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == '\\' && i+size < len(raw) {
			next, nextSize := utf8.DecodeRuneInString(raw[i+size:])
			if next == '*' || next == '?' {
				lit.WriteRune(next)
				pat.WriteRune(next)
				hasEscapedWild = true
				i += size + nextSize
				continue
			}
			if next == '\\' {
				lit.WriteRune('\\')
				pat.WriteRune('\\')
				i += size + nextSize
				continue
			}
			lit.WriteRune(r)
			pat.WriteRune(r)
			i += size
			continue
		}
		if r == '*' || r == '?' {
			hasWild = true
		}
		lit.WriteRune(r)
		pat.WriteRune(r)
		i += size
	}
	return lit.String(), pat.String(), hasWild, hasEscapedWild
}

func buildSigmaValueLeaf(field string, raw string, mods sigmaMods, budget *sigmaBudget) (Condition, error) {
	literal, wildPattern, hasWild, hasEscapedWild := unescapeSigmaValue(raw)
	ci := !mods.cased
	if hasWild {
		if hasEscapedWild {
			return Condition{}, newCodedError("unsupported_wildcard_escape", "sigma value mixes escaped and unescaped wildcards")
		}
		globPattern := wildPattern
		switch mods.position {
		case "contains":
			globPattern = "*" + globPattern + "*"
		case "startswith":
			globPattern = globPattern + "*"
		case "endswith":
			globPattern = "*" + globPattern
		}
		if err := validateGlobPattern(globPattern); err != nil {
			return Condition{}, newCodedError("glob_limit_exceeded", "%v", err)
		}
		if err := budget.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		return Condition{Field: field, Op: OpGlob, Value: globPattern, CaseInsensitive: ci}, nil
	}
	op := OpEq
	switch mods.position {
	case "contains":
		op = OpContains
	case "startswith":
		op = OpStartsWith
	case "endswith":
		op = OpEndsWith
	}
	if len(literal) > MaxFieldValueLen {
		return Condition{}, newCodedError("value_too_long", "sigma value exceeds %d bytes", MaxFieldValueLen)
	}
	if err := budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{Field: field, Op: op, Value: literal, CaseInsensitive: ci}, nil
}

func sigmaScalarValues(node *yaml.Node, budget *sigmaBudget) ([]string, error) {
	if node == nil {
		return nil, newCodedError("invalid_selection", "sigma selection value is missing")
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return []string{""}, nil
		}
		return []string{node.Value}, nil
	case yaml.SequenceNode:
		if len(node.Content) == 0 {
			return nil, newCodedError("empty_selection", "sigma selection value list is empty")
		}
		var out []string
		for _, item := range node.Content {
			if err := budget.chargeStep(); err != nil {
				return nil, err
			}
			if item == nil || item.Kind != yaml.ScalarNode {
				return nil, newCodedError("invalid_selection", "sigma selection value list must contain scalars")
			}
			if item.Tag == "!!null" {
				out = append(out, "")
				continue
			}
			out = append(out, item.Value)
		}
		return out, nil
	default:
		return nil, newCodedError("invalid_selection", "sigma selection value must be a scalar or list")
	}
}

func buildSigmaFieldCondition(rawKey string, valueNode *yaml.Node, budget *sigmaBudget) (Condition, error) {
	fieldRaw, mods, err := parseSigmaFieldKey(rawKey)
	if err != nil {
		return Condition{}, err
	}
	values, err := sigmaScalarValues(valueNode, budget)
	if err != nil {
		return Condition{}, err
	}
	field := sigmaFieldName(fieldRaw)
	if len(values) > MaxSequenceItems {
		return Condition{}, newCodedError("value_limit", "sigma value list is too large")
	}
	var leaves []Condition
	for _, raw := range values {
		leaf, err := buildSigmaValueLeaf(field, raw, mods, budget)
		if err != nil {
			return Condition{}, err
		}
		leaves = append(leaves, leaf)
	}
	if len(leaves) == 1 {
		return leaves[0], nil
	}
	if err := budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	if mods.all {
		return Condition{All: leaves}, nil
	}
	return Condition{Any: leaves}, nil
}

func buildSigmaMappingSelection(node *yaml.Node, budget *sigmaBudget) (Condition, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return Condition{}, newCodedError("invalid_selection", "sigma selection must be a mapping")
	}
	if len(node.Content) == 0 {
		return Condition{}, newCodedError("empty_selection", "sigma selection is empty")
	}
	var clauses []Condition
	for i := 0; i+1 < len(node.Content); i += 2 {
		if err := budget.chargeStep(); err != nil {
			return Condition{}, err
		}
		key := node.Content[i]
		val := node.Content[i+1]
		if key == nil || key.Kind != yaml.ScalarNode {
			return Condition{}, newCodedError("invalid_selection", "sigma selection key must be a string")
		}
		cond, err := buildSigmaFieldCondition(key.Value, val, budget)
		if err != nil {
			return Condition{}, err
		}
		clauses = append(clauses, cond)
	}
	if len(clauses) == 1 {
		return clauses[0], nil
	}
	if err := budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{All: clauses}, nil
}

func buildSigmaKeywordLeaf(raw string, budget *sigmaBudget) (Condition, error) {
	literal, wildPattern, hasWild, hasEscapedWild := unescapeSigmaValue(raw)
	if hasWild {
		if hasEscapedWild {
			return Condition{}, newCodedError("unsupported_wildcard_escape", "sigma keyword mixes escaped and unescaped wildcards")
		}
		pattern := "*" + wildPattern + "*"
		if err := validateGlobPattern(pattern); err != nil {
			return Condition{}, newCodedError("glob_limit_exceeded", "%v", err)
		}
		if err := budget.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		return Condition{Field: "message", Op: OpGlob, Value: pattern, CaseInsensitive: true}, nil
	}
	if len(literal) > MaxFieldValueLen {
		return Condition{}, newCodedError("value_too_long", "sigma value exceeds %d bytes", MaxFieldValueLen)
	}
	if err := budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{Field: "message", Op: OpContains, Value: literal, CaseInsensitive: true}, nil
}

func buildSigmaSelection(node *yaml.Node, budget *sigmaBudget) (Condition, error) {
	if node == nil {
		return Condition{}, newCodedError("invalid_selection", "sigma selection is missing")
	}
	switch node.Kind {
	case yaml.MappingNode:
		return buildSigmaMappingSelection(node, budget)
	case yaml.SequenceNode:
		if len(node.Content) == 0 {
			return Condition{}, newCodedError("empty_selection", "sigma selection list is empty")
		}
		var clauses []Condition
		for _, item := range node.Content {
			if err := budget.chargeStep(); err != nil {
				return Condition{}, err
			}
			if item == nil {
				return Condition{}, newCodedError("invalid_selection", "sigma selection contains a null item")
			}
			switch item.Kind {
			case yaml.ScalarNode:
				leaf, err := buildSigmaKeywordLeaf(item.Value, budget)
				if err != nil {
					return Condition{}, err
				}
				clauses = append(clauses, leaf)
			case yaml.MappingNode:
				cond, err := buildSigmaMappingSelection(item, budget)
				if err != nil {
					return Condition{}, err
				}
				clauses = append(clauses, cond)
			default:
				return Condition{}, newCodedError("invalid_selection", "sigma selection list item has invalid type")
			}
		}
		if len(clauses) == 1 {
			return clauses[0], nil
		}
		if err := budget.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		return Condition{Any: clauses}, nil
	default:
		return Condition{}, newCodedError("invalid_selection", "sigma selection must be a mapping or list")
	}
}

type sigmaToken struct {
	kind byte
	text string
}

func tokenizeSigmaCondition(cond string) ([]sigmaToken, error) {
	if len(cond) > MaxScalarLen {
		return nil, newCodedError("condition_too_long", "sigma condition exceeds %d bytes", MaxScalarLen)
	}
	var toks []sigmaToken
	for i := 0; i < len(cond); {
		c := cond[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '(' || c == ')' {
			toks = append(toks, sigmaToken{kind: c})
			if len(toks) > 256 {
				return nil, newCodedError("token_limit", "sigma condition exceeds 256 tokens")
			}
			i++
			continue
		}
		if c == '|' {
			return nil, newCodedError("unsupported_aggregation", "sigma aggregations and pipes are not supported")
		}
		if c == '"' || c == '\'' {
			return nil, newCodedError("invalid_condition", "quoted literals are not supported in sigma conditions")
		}
		start := i
		for i < len(cond) {
			ch := cond[i]
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '(' || ch == ')' || ch == '|' {
				break
			}
			if ch < 0x20 || ch == 0x7f {
				return nil, newCodedError("invalid_condition", "sigma condition contains control characters")
			}
			i++
		}
		if i == start {
			return nil, newCodedError("invalid_condition", "invalid sigma condition syntax")
		}
		toks = append(toks, sigmaToken{kind: 'i', text: cond[start:i]})
		if len(toks) > 256 {
			return nil, newCodedError("token_limit", "sigma condition exceeds 256 tokens")
		}
		if i < len(cond) && cond[i] == '|' {
			return nil, newCodedError("unsupported_aggregation", "sigma aggregations and pipes are not supported")
		}
	}
	if len(toks) == 0 {
		return nil, newCodedError("empty_condition", "sigma condition is empty")
	}
	for _, t := range toks {
		if t.kind == 'i' && strings.EqualFold(t.text, "near") {
			return nil, newCodedError("unsupported_aggregation", "sigma near aggregation is not supported")
		}
	}
	return toks, nil
}

type sigmaBudget struct {
	steps   int
	clauses int
}

func (b *sigmaBudget) chargeSteps(n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	b.steps += n
	if b.steps > MaxSigmaWorkSteps {
		return newCodedError("work_limit_exceeded", "sigma rule exceeds %d work steps", MaxSigmaWorkSteps)
	}
	return nil
}

func (b *sigmaBudget) chargeStep() error {
	return b.chargeSteps(1)
}

func (b *sigmaBudget) chargeClauses(n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	b.clauses += n
	if b.clauses > MaxClausesPerRule {
		return newCodedError("clause_limit", "sigma rule exceeds %d clauses", MaxClausesPerRule)
	}
	return nil
}

type sigmaParser struct {
	toks       []sigmaToken
	pos        int
	selections map[string]Condition
	names      []string
	budget     *sigmaBudget
	depth      int
}

func (p *sigmaParser) step() error {
	return p.budget.chargeStep()
}

func (p *sigmaParser) peek() (sigmaToken, bool) {
	if p.pos >= len(p.toks) {
		return sigmaToken{}, false
	}
	return p.toks[p.pos], true
}

func (p *sigmaParser) keyword(word string) bool {
	tok, ok := p.peek()
	return ok && tok.kind == 'i' && strings.EqualFold(tok.text, word)
}

func (p *sigmaParser) parse() (Condition, error) {
	cond, err := p.parseOr()
	if err != nil {
		return Condition{}, err
	}
	if p.pos != len(p.toks) {
		return Condition{}, newCodedError("trailing_tokens", "sigma condition has unexpected trailing tokens")
	}
	return cond, nil
}

func (p *sigmaParser) parseOr() (Condition, error) {
	first, err := p.parseAnd()
	if err != nil {
		return Condition{}, err
	}
	parts := []Condition{first}
	for p.keyword("or") {
		if err := p.step(); err != nil {
			return Condition{}, err
		}
		p.pos++
		next, err := p.parseAnd()
		if err != nil {
			return Condition{}, err
		}
		parts = append(parts, next)
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	if err := p.budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{Any: parts}, nil
}

func (p *sigmaParser) parseAnd() (Condition, error) {
	first, err := p.parseNot()
	if err != nil {
		return Condition{}, err
	}
	parts := []Condition{first}
	for p.keyword("and") {
		if err := p.step(); err != nil {
			return Condition{}, err
		}
		p.pos++
		next, err := p.parseNot()
		if err != nil {
			return Condition{}, err
		}
		parts = append(parts, next)
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	if err := p.budget.chargeClauses(1); err != nil {
		return Condition{}, err
	}
	return Condition{All: parts}, nil
}

func (p *sigmaParser) parseNot() (Condition, error) {
	if p.keyword("not") {
		if err := p.step(); err != nil {
			return Condition{}, err
		}
		p.pos++
		p.depth++
		if p.depth > MaxConditionDepth {
			return Condition{}, newCodedError("condition_depth", "sigma condition exceeds maximum depth %d", MaxConditionDepth)
		}
		inner, err := p.parseNot()
		p.depth--
		if err != nil {
			return Condition{}, err
		}
		if err := p.budget.chargeClauses(1); err != nil {
			return Condition{}, err
		}
		return Condition{Not: &inner}, nil
	}
	return p.parsePrimary()
}

func conditionNodeCount(c Condition) int {
	switch {
	case c.All != nil:
		total := 1
		for _, child := range c.All {
			total += conditionNodeCount(child)
		}
		return total
	case c.Any != nil:
		total := 1
		for _, child := range c.Any {
			total += conditionNodeCount(child)
		}
		return total
	case c.Not != nil:
		return 1 + conditionNodeCount(*c.Not)
	case c.Field != "" || c.Op != "":
		return 1
	default:
		return 0
	}
}

func matchSigmaSelectionPattern(pattern, name string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == name
	}
	return matchGlobRunes([]rune(pattern), []rune(name), false)
}

func (p *sigmaParser) parsePrimary() (Condition, error) {
	tok, ok := p.peek()
	if !ok {
		return Condition{}, newCodedError("invalid_condition", "unexpected end of sigma condition")
	}
	if tok.kind == '(' {
		if err := p.step(); err != nil {
			return Condition{}, err
		}
		p.pos++
		p.depth++
		if p.depth > MaxConditionDepth {
			return Condition{}, newCodedError("condition_depth", "sigma condition exceeds maximum depth %d", MaxConditionDepth)
		}
		inner, err := p.parseOr()
		p.depth--
		if err != nil {
			return Condition{}, err
		}
		closing, ok := p.peek()
		if !ok || closing.kind != ')' {
			return Condition{}, newCodedError("invalid_condition", "missing closing parenthesis in sigma condition")
		}
		p.pos++
		return inner, nil
	}
	if tok.kind != 'i' {
		return Condition{}, newCodedError("invalid_condition", "unexpected token in sigma condition")
	}
	lower := strings.ToLower(tok.text)
	if lower == "near" {
		return Condition{}, newCodedError("unsupported_aggregation", "sigma near aggregation is not supported")
	}
	if (lower == "1" || lower == "all") && p.pos+1 < len(p.toks) {
		next := p.toks[p.pos+1]
		if next.kind == 'i' && strings.EqualFold(next.text, "of") {
			return p.parseAggregation(lower)
		}
	}
	switch lower {
	case "and", "or", "not", "of", "them":
		return Condition{}, newCodedError("invalid_condition", "unexpected keyword %q in sigma condition", tok.text)
	}
	if err := p.step(); err != nil {
		return Condition{}, err
	}
	p.pos++
	sel, ok := p.selections[tok.text]
	if !ok {
		return Condition{}, newCodedError("unresolved_selection", "sigma condition references unknown selection %q", tok.text)
	}
	nodes := conditionNodeCount(sel)
	if nodes <= 0 {
		return Condition{}, newCodedError("empty_selection", "sigma selection %q is empty", tok.text)
	}
	if err := p.budget.chargeClauses(nodes); err != nil {
		return Condition{}, err
	}
	return cloneCondition(sel), nil
}

func (p *sigmaParser) parseAggregation(quantifier string) (Condition, error) {
	if err := p.step(); err != nil {
		return Condition{}, err
	}
	p.pos++
	if !p.keyword("of") {
		return Condition{}, newCodedError("invalid_condition", "expected 'of' in sigma aggregation")
	}
	if err := p.step(); err != nil {
		return Condition{}, err
	}
	p.pos++
	targetTok, ok := p.peek()
	if !ok || targetTok.kind != 'i' {
		return Condition{}, newCodedError("invalid_condition", "expected selection pattern after 'of'")
	}
	if err := p.step(); err != nil {
		return Condition{}, err
	}
	p.pos++
	var targets []string
	if strings.EqualFold(targetTok.text, "them") {
		targets = append(targets, p.names...)
	} else if _, exact := p.selections[targetTok.text]; exact {
		targets = append(targets, targetTok.text)
	} else {
		for _, name := range p.names {
			if err := p.step(); err != nil {
				return Condition{}, err
			}
			if matchSigmaSelectionPattern(targetTok.text, name) {
				targets = append(targets, name)
			}
		}
	}
	if len(targets) == 0 {
		return Condition{}, newCodedError("unresolved_selection", "sigma aggregation %q matches no selections", targetTok.text)
	}
	var nonEmpty []string
	totalNodes := 0
	for _, name := range targets {
		if err := p.step(); err != nil {
			return Condition{}, err
		}
		nodes := conditionNodeCount(p.selections[name])
		if nodes <= 0 {
			continue
		}
		totalNodes += nodes
		nonEmpty = append(nonEmpty, name)
	}
	if totalNodes == 0 {
		return Condition{}, newCodedError("empty_selection", "sigma aggregation matches only empty selections")
	}
	totalClauses := totalNodes
	if len(nonEmpty) > 1 {
		totalClauses++
	}
	if err := p.budget.chargeClauses(totalClauses); err != nil {
		return Condition{}, err
	}
	children := make([]Condition, 0, len(nonEmpty))
	for _, name := range nonEmpty {
		children = append(children, cloneCondition(p.selections[name]))
	}
	if len(children) == 1 {
		return children[0], nil
	}
	if quantifier == "all" {
		return Condition{All: children}, nil
	}
	return Condition{Any: children}, nil
}

func parseSigmaCondition(cond string, selections map[string]Condition, budget *sigmaBudget) (Condition, error) {
	toks, err := tokenizeSigmaCondition(cond)
	if err != nil {
		return Condition{}, err
	}
	names := make([]string, 0, len(selections))
	for name := range selections {
		names = append(names, name)
	}
	sort.Strings(names)
	if budget == nil {
		budget = &sigmaBudget{}
	}
	if err := budget.chargeSteps(len(toks)); err != nil {
		return Condition{}, err
	}
	p := &sigmaParser{toks: toks, selections: selections, names: names, budget: budget}
	return p.parse()
}

func wrapSigmaCondition(base Condition, source RuleSource, kind, category string, budget *sigmaBudget) (Condition, error) {
	if source == SourceRuntime {
		if kind == "" {
			return base, nil
		}
		if err := budget.chargeClauses(2); err != nil {
			return Condition{}, err
		}
		return Condition{All: []Condition{{Field: "kind", Op: OpEq, Value: kind}, base}}, nil
	}
	if category == "" {
		return base, nil
	}
	if err := budget.chargeClauses(2); err != nil {
		return Condition{}, err
	}
	return Condition{All: []Condition{{Field: "category", Op: OpEq, Value: category}, base}}, nil
}

func ImportSigmaYAML(raw []byte) (SigmaImportResult, error) {
	docs, err := preflightYAMLStream(raw)
	if err != nil {
		return SigmaImportResult{}, err
	}
	if len(docs) == 0 {
		return SigmaImportResult{}, errors.New("detection: no sigma documents found")
	}
	if len(docs) > MaxRulesPerSet {
		return SigmaImportResult{}, fmt.Errorf("detection: sigma input exceeds %d documents", MaxRulesPerSet)
	}
	var result SigmaImportResult
	diags := &diagnosticCollector{}
	usedIDs := make(map[string]struct{})
	for _, rawDoc := range docs {
		doc, err := filterSigmaDocument(rawDoc, diags)
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		var header sigmaHeader
		if err := decodeStrictDoc(doc, &header); err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleName: header.Title, Severity: "error", Code: "sigma_decode_error", Detail: err.Error()})
			continue
		}
		if strings.TrimSpace(header.Title) == "" {
			result.Skipped++
			diags.add(Diagnostic{RuleID: header.ID, Severity: "error", Code: "sigma_title_required", Detail: "sigma rule title is required"})
			continue
		}
		baseID := sigmaRuleBaseID(header)
		if baseID == "" {
			result.Skipped++
			diags.add(Diagnostic{RuleName: header.Title, Severity: "error", Code: "sigma_id_invalid", Detail: "unable to derive sigma rule id"})
			continue
		}
		if len(header.Detection) == 0 {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: "sigma_detection_missing", Detail: "sigma rule detection is missing"})
			continue
		}
		budget := &sigmaBudget{}
		selections := make(map[string]Condition)
		var buildErr error
		for key, node := range header.Detection {
			if key == "condition" || key == "timeframe" {
				continue
			}
			if err := budget.chargeStep(); err != nil {
				buildErr = err
				break
			}
			cond, err := buildSigmaSelection(&node, budget)
			if err != nil {
				buildErr = err
				break
			}
			selections[key] = cond
		}
		if buildErr != nil {
			result.Skipped++
			severity := "error"
			if errorCode(buildErr) == "unsupported_modifier_cidr" {
				severity = "warning"
			}
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: severity, Code: errorCode(buildErr), Detail: buildErr.Error()})
			continue
		}
		condNode, ok := header.Detection["condition"]
		if !ok || condNode.Kind != yaml.ScalarNode || strings.TrimSpace(condNode.Value) == "" {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: "sigma_condition_missing", Detail: "sigma rule condition is missing"})
			continue
		}
		cond, err := parseSigmaCondition(condNode.Value, selections, budget)
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		tags, err := sigmaMITRETechniques(header.Tags)
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		source, kind, category := sigmaLogSourceMapping(header.LogSource)
		finalCond, err := wrapSigmaCondition(cond, source, kind, category, budget)
		if err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: errorCode(err), Detail: err.Error()})
			continue
		}
		rule := Rule{
			ID:          baseID,
			Title:       header.Title,
			Description: header.Description,
			Severity:    sigmaSeverity(header.Level),
			Category:    category,
			Source:      source,
			MITREAttack: tags,
			Condition:   finalCond,
		}
		if err := ValidateRule(rule); err != nil {
			result.Skipped++
			diags.add(Diagnostic{RuleID: baseID, RuleName: header.Title, Severity: "error", Code: "invalid_rule", Detail: err.Error()})
			continue
		}
		uniqueID, collided := nextUniqueRuleID(baseID, usedIDs)
		rule.ID = uniqueID
		if collided {
			diags.add(Diagnostic{RuleID: uniqueID, RuleName: header.Title, Severity: "warning", Code: "duplicate_rule_id", Detail: "sigma rule id collided; suffixed for uniqueness"})
		}
		result.Rules = append(result.Rules, rule)
		result.Imported++
	}
	result.Diagnostics = diags.items
	return result, nil
}
