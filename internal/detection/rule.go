package detection

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
)

const (
	MaxRuleYAMLBytes       = 1 << 20
	MaxYAMLDocs            = 256
	MaxYAMLNodes           = 16384
	MaxYAMLDepth           = 32
	MaxMappingKeys         = 64
	MaxSequenceItems       = 512
	MaxRulesPerSet         = 256
	MaxConditionDepth      = 8
	MaxClausesPerRule      = 128
	MaxInValues            = 256
	MaxGlobPatternLen      = 256
	MaxGlobWildcards       = 8
	MaxGlobWorkSteps       = 8192
	MaxFieldNameLen        = 128
	MaxFieldValueLen       = 4096
	MaxScalarLen           = 4096
	MaxTitleLen            = 256
	MaxDescriptionLen      = 2048
	MaxMITRETags           = 16
	MaxDiagnostics         = 500
	MaxSigmaWorkSteps      = 4096
	MaxFalcoExpansionDepth = 16
	MaxFalcoWorkSteps      = 4096
	MaxFalcoExpandedTokens = 512
	MaxFalcoExpandedBytes  = 32768
	MaxLineBytes           = 256 << 10
)

type RuleSource string

const (
	SourceRuntime RuleSource = "runtime"
	SourceLogs    RuleSource = "logs"
)

type Operator string

const (
	OpEq         Operator = "eq"
	OpNe         Operator = "ne"
	OpContains   Operator = "contains"
	OpStartsWith Operator = "startswith"
	OpEndsWith   Operator = "endswith"
	OpIn         Operator = "in"
	OpGlob       Operator = "glob"
	OpPathGlob   Operator = "path_glob"
	OpExists     Operator = "exists"
	OpGt         Operator = "gt"
	OpGte        Operator = "gte"
	OpLt         Operator = "lt"
	OpLte        Operator = "lte"
)

type Condition struct {
	All             []Condition `yaml:"all,omitempty" json:"all,omitempty"`
	Any             []Condition `yaml:"any,omitempty" json:"any,omitempty"`
	Not             *Condition  `yaml:"not,omitempty" json:"not,omitempty"`
	Field           string      `yaml:"field,omitempty" json:"field,omitempty"`
	Op              Operator    `yaml:"op,omitempty" json:"op,omitempty"`
	Value           any         `yaml:"value,omitempty" json:"value,omitempty"`
	Values          []string    `yaml:"values,omitempty" json:"values,omitempty"`
	CaseInsensitive bool        `yaml:"case_insensitive,omitempty" json:"case_insensitive,omitempty"`
}

type Rule struct {
	ID          string          `yaml:"id" json:"id"`
	Title       string          `yaml:"title" json:"title"`
	Description string          `yaml:"description,omitempty" json:"description,omitempty"`
	Severity    models.Severity `yaml:"severity" json:"severity"`
	Category    string          `yaml:"category,omitempty" json:"category,omitempty"`
	Source      RuleSource      `yaml:"source" json:"source"`
	Enabled     *bool           `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	MITREAttack []string        `yaml:"mitre_attack,omitempty" json:"mitre_attack,omitempty"`
	Condition   Condition       `yaml:"condition" json:"condition"`
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

type RuleMatch struct {
	RuleID      string          `json:"rule_id"`
	Title       string          `json:"title"`
	Severity    models.Severity `json:"severity"`
	Category    string          `json:"category"`
	Source      RuleSource      `json:"source"`
	MITREAttack []string        `json:"mitre_attack,omitempty"`
}

type Diagnostic struct {
	RuleID   string `json:"rule_id,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Field    string `json:"field,omitempty"`
	Detail   string `json:"detail"`
}

type Engine struct {
	rules []compiledRule
}

type compiledRule struct {
	rule    Rule
	enabled bool
	cond    compiledCondition
}

type condKind uint8

const (
	condLeaf condKind = iota
	condAll
	condAny
	condNot
)

type compiledCondition struct {
	kind     condKind
	children []compiledCondition
	leaf     compiledLeaf
}

type compiledLeaf struct {
	field           string
	op              Operator
	value           string
	lowerValue      string
	num             float64
	existsWant      bool
	values          []string
	lowerValues     []string
	caseInsensitive bool
	globPattern     []rune
	globLower       []rune
}

type ruleSetWrapper struct {
	Rules []Rule `yaml:"rules"`
}

type validatedYAMLDoc struct {
	root *yaml.Node
	raw  []byte
}

type yamlPreflightState struct {
	nodes int
	docs  int
}

func isAllowedYAMLTag(tag string) bool {
	switch tag {
	case "", "!!str", "!!int", "!!float", "!!bool", "!!null", "!!seq", "!!map":
		return true
	default:
		return false
	}
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (s *yamlPreflightState) walk(n *yaml.Node, depth int) error {
	if n == nil {
		return errors.New("detection: nil yaml node")
	}
	s.nodes++
	if s.nodes > MaxYAMLNodes {
		return fmt.Errorf("detection: yaml exceeds maximum node count %d", MaxYAMLNodes)
	}
	if depth > MaxYAMLDepth {
		return fmt.Errorf("detection: yaml exceeds maximum depth %d", MaxYAMLDepth)
	}
	switch n.Kind {
	case yaml.AliasNode:
		return errors.New("detection: yaml aliases are not allowed")
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return errors.New("detection: invalid yaml document")
		}
		return s.walk(n.Content[0], depth+1)
	case yaml.MappingNode:
		if !isAllowedYAMLTag(n.Tag) {
			return fmt.Errorf("detection: unsupported yaml tag %q", n.Tag)
		}
		if len(n.Content)%2 != 0 {
			return errors.New("detection: invalid yaml mapping")
		}
		keyCount := len(n.Content) / 2
		if keyCount > MaxMappingKeys {
			return fmt.Errorf("detection: yaml mapping exceeds maximum key count %d", MaxMappingKeys)
		}
		seen := make(map[string]struct{}, keyCount)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			if k == nil || v == nil {
				return errors.New("detection: invalid yaml mapping entry")
			}
			if k.Kind != yaml.ScalarNode {
				return errors.New("detection: yaml mapping keys must be strings")
			}
			if k.Tag == "!!merge" || k.Value == "<<" {
				return errors.New("detection: yaml merge keys are not allowed")
			}
			if k.Tag != "" && k.Tag != "!!str" {
				return errors.New("detection: yaml mapping keys must be strings")
			}
			if hasControlRune(k.Value) {
				return errors.New("detection: yaml mapping key contains control characters")
			}
			if len(k.Value) > MaxScalarLen {
				return fmt.Errorf("detection: yaml scalar exceeds maximum length %d", MaxScalarLen)
			}
			if _, dup := seen[k.Value]; dup {
				return fmt.Errorf("detection: duplicate yaml mapping key %q", k.Value)
			}
			seen[k.Value] = struct{}{}
			if err := s.walk(k, depth+1); err != nil {
				return err
			}
			if err := s.walk(v, depth+1); err != nil {
				return err
			}
		}
		return nil
	case yaml.SequenceNode:
		if !isAllowedYAMLTag(n.Tag) {
			return fmt.Errorf("detection: unsupported yaml tag %q", n.Tag)
		}
		if len(n.Content) > MaxSequenceItems {
			return fmt.Errorf("detection: yaml sequence exceeds maximum item count %d", MaxSequenceItems)
		}
		for _, c := range n.Content {
			if err := s.walk(c, depth+1); err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		if n.Tag == "!!merge" {
			return errors.New("detection: yaml merge keys are not allowed")
		}
		if !isAllowedYAMLTag(n.Tag) {
			return fmt.Errorf("detection: unsupported yaml tag %q", n.Tag)
		}
		if len(n.Value) > MaxScalarLen {
			return fmt.Errorf("detection: yaml scalar exceeds maximum length %d", MaxScalarLen)
		}
		return nil
	default:
		return fmt.Errorf("detection: unsupported yaml node kind %d", n.Kind)
	}
}

func preflightYAMLStream(raw []byte) ([]validatedYAMLDoc, error) {
	if len(raw) > MaxRuleYAMLBytes {
		return nil, fmt.Errorf("detection: yaml input exceeds %d bytes", MaxRuleYAMLBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	st := &yamlPreflightState{}
	var docs []validatedYAMLDoc
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("detection: invalid yaml: %w", err)
		}
		st.docs++
		if st.docs > MaxYAMLDocs {
			return nil, fmt.Errorf("detection: yaml stream exceeds %d documents", MaxYAMLDocs)
		}
		if node.Kind != yaml.DocumentNode || len(node.Content) != 1 {
			return nil, errors.New("detection: invalid yaml document")
		}
		if err := st.walk(&node, 0); err != nil {
			return nil, err
		}
		root := node.Content[0]
		if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
			return nil, errors.New("detection: empty yaml document")
		}
		b, err := yaml.Marshal(root)
		if err != nil {
			return nil, fmt.Errorf("detection: encode yaml document: %w", err)
		}
		docs = append(docs, validatedYAMLDoc{root: root, raw: b})
	}
	return docs, nil
}

func decodeStrictYAML(raw []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

func decodeStrictDoc(doc validatedYAMLDoc, out any) error {
	return decodeStrictYAML(doc.raw, out)
}

func ParseRulesYAML(raw []byte) ([]Rule, error) {
	docs, err := preflightYAMLStream(raw)
	if err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return nil, errors.New("detection: no rules found")
	}
	rules := make([]Rule, 0)
	for _, doc := range docs {
		if doc.root.Kind != yaml.MappingNode {
			return nil, errors.New("detection: rule document must be a mapping")
		}
		hasWrapper := false
		for i := 0; i < len(doc.root.Content); i += 2 {
			if doc.root.Content[i].Value == "rules" {
				hasWrapper = true
				break
			}
		}
		if hasWrapper {
			if len(doc.root.Content) != 2 {
				return nil, errors.New("detection: rules wrapper cannot be combined with rule fields")
			}
			var wrapper ruleSetWrapper
			if err := decodeStrictDoc(doc, &wrapper); err != nil {
				return nil, fmt.Errorf("detection: decode rules wrapper: %w", err)
			}
			if len(wrapper.Rules) == 0 {
				return nil, errors.New("detection: empty ruleset")
			}
			rules = append(rules, wrapper.Rules...)
		} else {
			var r Rule
			if err := decodeStrictDoc(doc, &r); err != nil {
				return nil, fmt.Errorf("detection: decode rule: %w", err)
			}
			rules = append(rules, r)
		}
		if len(rules) > MaxRulesPerSet {
			return nil, fmt.Errorf("detection: ruleset exceeds %d rules", MaxRulesPerSet)
		}
	}
	if len(rules) == 0 {
		return nil, errors.New("detection: no rules found")
	}
	return rules, nil
}

func ValidateRule(r Rule) error {
	if strings.TrimSpace(r.ID) == "" {
		return errors.New("rule id is required")
	}
	if r.ID != strings.TrimSpace(r.ID) || hasControlRune(r.ID) || strings.ContainsAny(r.ID, " \t\r\n") {
		return errors.New("rule id must not contain whitespace or control characters")
	}
	if len(r.ID) > 256 {
		return errors.New("rule id is too long")
	}
	if strings.TrimSpace(r.Title) == "" {
		return errors.New("rule title is required")
	}
	if len(r.Title) > MaxTitleLen {
		return fmt.Errorf("rule title exceeds %d bytes", MaxTitleLen)
	}
	if len(r.Description) > MaxDescriptionLen {
		return fmt.Errorf("rule description exceeds %d bytes", MaxDescriptionLen)
	}
	switch r.Severity {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo:
	default:
		return fmt.Errorf("invalid rule severity %q", r.Severity)
	}
	if r.Source != SourceRuntime && r.Source != SourceLogs {
		return fmt.Errorf("invalid rule source %q", r.Source)
	}
	if len(r.Category) > 128 {
		return errors.New("rule category is too long")
	}
	if len(r.MITREAttack) > MaxMITRETags {
		return fmt.Errorf("rule exceeds %d mitre attack tags", MaxMITRETags)
	}
	for _, tag := range r.MITREAttack {
		if strings.TrimSpace(tag) == "" || len(tag) > 64 || hasControlRune(tag) {
			return errors.New("invalid mitre attack tag")
		}
	}
	clauses := 0
	if err := validateCondition(r.Condition, 1, &clauses); err != nil {
		return err
	}
	if clauses == 0 {
		return errors.New("rule condition has no clauses")
	}
	return nil
}

func validateCondition(c Condition, depth int, clauses *int) error {
	if depth > MaxConditionDepth {
		return fmt.Errorf("condition exceeds maximum depth %d", MaxConditionDepth)
	}
	hasAll := c.All != nil
	hasAny := c.Any != nil
	hasNot := c.Not != nil
	hasLeaf := c.Field != "" || c.Op != "" || c.Value != nil || c.Values != nil || c.CaseInsensitive
	composites := 0
	if hasAll {
		composites++
	}
	if hasAny {
		composites++
	}
	if hasNot {
		composites++
	}
	if composites > 1 || (composites > 0 && hasLeaf) {
		return errors.New("condition node cannot mix all, any, not, and field clauses")
	}
	switch {
	case hasAll:
		if len(c.All) == 0 {
			return errors.New("condition all list must not be empty")
		}
		for _, child := range c.All {
			if err := validateCondition(child, depth+1, clauses); err != nil {
				return err
			}
		}
		return nil
	case hasAny:
		if len(c.Any) == 0 {
			return errors.New("condition any list must not be empty")
		}
		for _, child := range c.Any {
			if err := validateCondition(child, depth+1, clauses); err != nil {
				return err
			}
		}
		return nil
	case hasNot:
		return validateCondition(*c.Not, depth+1, clauses)
	case hasLeaf:
		return validateLeaf(c, clauses)
	default:
		return errors.New("condition node is empty")
	}
}

func validateLeaf(c Condition, clauses *int) error {
	if strings.TrimSpace(c.Field) == "" {
		return errors.New("condition field is required")
	}
	if len(c.Field) > MaxFieldNameLen {
		return fmt.Errorf("condition field exceeds %d bytes", MaxFieldNameLen)
	}
	if hasControlRune(c.Field) || strings.ContainsAny(c.Field, " \t\r\n") {
		return errors.New("condition field contains invalid characters")
	}
	*clauses++
	if *clauses > MaxClausesPerRule {
		return fmt.Errorf("rule exceeds maximum clause count %d", MaxClausesPerRule)
	}
	switch c.Op {
	case OpEq, OpNe, OpContains, OpStartsWith, OpEndsWith, OpGlob, OpPathGlob:
		if len(c.Values) != 0 {
			return fmt.Errorf("operator %q does not accept values", c.Op)
		}
		s, ok := scalarToString(c.Value)
		if !ok {
			return fmt.Errorf("operator %q requires a scalar value", c.Op)
		}
		if len(s) > MaxFieldValueLen {
			return fmt.Errorf("condition value exceeds %d bytes", MaxFieldValueLen)
		}
		if c.Op == OpGlob || c.Op == OpPathGlob {
			if err := validateGlobPattern(s); err != nil {
				return err
			}
		}
		return nil
	case OpIn:
		if c.Value != nil {
			return errors.New("operator in requires values, not value")
		}
		if len(c.Values) == 0 || len(c.Values) > MaxInValues {
			return fmt.Errorf("operator in requires between 1 and %d values", MaxInValues)
		}
		for _, v := range c.Values {
			if len(v) > MaxFieldValueLen {
				return fmt.Errorf("condition value exceeds %d bytes", MaxFieldValueLen)
			}
		}
		return nil
	case OpExists:
		if len(c.Values) != 0 {
			return errors.New("operator exists does not accept values")
		}
		if c.Value == nil {
			return nil
		}
		if _, ok := existsValue(c.Value); !ok {
			return errors.New("operator exists requires a boolean value")
		}
		return nil
	case OpGt, OpGte, OpLt, OpLte:
		if len(c.Values) != 0 {
			return fmt.Errorf("operator %q does not accept values", c.Op)
		}
		if _, ok := numericValue(c.Value); !ok {
			return fmt.Errorf("operator %q requires a numeric value", c.Op)
		}
		return nil
	default:
		return fmt.Errorf("invalid condition operator %q", c.Op)
	}
}

func validateGlobPattern(pattern string) error {
	if len(pattern) > MaxGlobPatternLen {
		return fmt.Errorf("glob pattern exceeds %d bytes", MaxGlobPatternLen)
	}
	wildcards := 0
	for _, r := range pattern {
		if r == '*' || r == '?' {
			wildcards++
		}
	}
	if wildcards > MaxGlobWildcards {
		return fmt.Errorf("glob pattern exceeds %d wildcards", MaxGlobWildcards)
	}
	return nil
}

func scalarToString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case int:
		return strconv.Itoa(x), true
	case int8:
		return strconv.FormatInt(int64(x), 10), true
	case int16:
		return strconv.FormatInt(int64(x), 10), true
	case int32:
		return strconv.FormatInt(int64(x), 10), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint:
		return strconv.FormatUint(uint64(x), 10), true
	case uint8:
		return strconv.FormatUint(uint64(x), 10), true
	case uint16:
		return strconv.FormatUint(uint64(x), 10), true
	case uint32:
		return strconv.FormatUint(uint64(x), 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", false
		}
		return strconv.FormatFloat(f, 'g', -1, 64), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return "", false
		}
		return strconv.FormatFloat(x, 'g', -1, 64), true
	default:
		return "", false
	}
}

func numericValue(v any) (float64, bool) {
	switch x := v.(type) {
	case string:
		return parseFiniteFloat(x)
	case bool:
		return 0, false
	default:
		s, ok := scalarToString(v)
		if !ok {
			return 0, false
		}
		return parseFiniteFloat(s)
	}
}

func parseFiniteFloat(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func existsValue(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func cloneCondition(c Condition) Condition {
	out := c
	if c.All != nil {
		out.All = make([]Condition, len(c.All))
		for i := range c.All {
			out.All[i] = cloneCondition(c.All[i])
		}
	}
	if c.Any != nil {
		out.Any = make([]Condition, len(c.Any))
		for i := range c.Any {
			out.Any[i] = cloneCondition(c.Any[i])
		}
	}
	if c.Not != nil {
		n := cloneCondition(*c.Not)
		out.Not = &n
	}
	if c.Values != nil {
		out.Values = append([]string(nil), c.Values...)
	}
	return out
}

func cloneRule(r Rule) Rule {
	out := r
	if r.Enabled != nil {
		v := *r.Enabled
		out.Enabled = &v
	}
	if r.MITREAttack != nil {
		out.MITREAttack = append([]string(nil), r.MITREAttack...)
	}
	out.Condition = cloneCondition(r.Condition)
	return out
}

func CompileRules(rules []Rule) (*Engine, error) {
	if len(rules) > MaxRulesPerSet {
		return nil, fmt.Errorf("detection: ruleset exceeds %d rules", MaxRulesPerSet)
	}
	seen := make(map[string]struct{}, len(rules))
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if err := ValidateRule(r); err != nil {
			return nil, fmt.Errorf("detection: rule %q: %w", r.ID, err)
		}
		if _, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("detection: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = struct{}{}
		cloned := cloneRule(r)
		cond, err := compileCondition(cloned.Condition)
		if err != nil {
			return nil, fmt.Errorf("detection: rule %q: %w", cloned.ID, err)
		}
		compiled = append(compiled, compiledRule{rule: cloned, enabled: cloned.IsEnabled(), cond: cond})
	}
	return &Engine{rules: compiled}, nil
}

func compileCondition(c Condition) (compiledCondition, error) {
	switch {
	case c.All != nil:
		children, err := compileConditions(c.All)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{kind: condAll, children: children}, nil
	case c.Any != nil:
		children, err := compileConditions(c.Any)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{kind: condAny, children: children}, nil
	case c.Not != nil:
		child, err := compileCondition(*c.Not)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{kind: condNot, children: []compiledCondition{child}}, nil
	default:
		leaf, err := compileLeaf(c)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{kind: condLeaf, leaf: leaf}, nil
	}
}

func compileConditions(list []Condition) ([]compiledCondition, error) {
	out := make([]compiledCondition, len(list))
	for i := range list {
		child, err := compileCondition(list[i])
		if err != nil {
			return nil, err
		}
		out[i] = child
	}
	return out, nil
}

func compileLeaf(c Condition) (compiledLeaf, error) {
	leaf := compiledLeaf{field: c.Field, op: c.Op, caseInsensitive: c.CaseInsensitive}
	switch c.Op {
	case OpEq, OpNe, OpContains, OpStartsWith, OpEndsWith:
		s, _ := scalarToString(c.Value)
		leaf.value = s
		if c.CaseInsensitive {
			leaf.lowerValue = strings.ToLower(s)
		}
	case OpIn:
		leaf.values = append([]string(nil), c.Values...)
		if c.CaseInsensitive {
			leaf.lowerValues = make([]string, len(c.Values))
			for i, v := range c.Values {
				leaf.lowerValues[i] = strings.ToLower(v)
			}
		}
	case OpGlob, OpPathGlob:
		s, _ := scalarToString(c.Value)
		leaf.value = s
		if c.CaseInsensitive {
			lower := strings.ToLower(s)
			leaf.globPattern = []rune(s)
			leaf.globLower = []rune(lower)
		} else {
			leaf.globPattern = []rune(s)
		}
	case OpExists:
		want := true
		if c.Value != nil {
			want, _ = existsValue(c.Value)
		}
		leaf.existsWant = want
	case OpGt, OpGte, OpLt, OpLte:
		n, _ := numericValue(c.Value)
		leaf.num = n
	}
	return leaf, nil
}

func (e *Engine) Rules() []Rule {
	if e == nil {
		return nil
	}
	out := make([]Rule, len(e.rules))
	for i := range e.rules {
		out[i] = cloneRule(e.rules[i].rule)
	}
	return out
}

func truncateUTF8Bytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
