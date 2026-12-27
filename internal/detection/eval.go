package detection

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type fieldVal struct {
	Raw     string
	Present bool
	Numeric bool
	Num     float64
}

type eventView struct {
	logEv        *models.SecurityLogEvent
	rtEv         *models.RuntimeEvent
	fields       map[string]string
	isRuntime    bool
	uidKnown     bool
	hasFieldsMap bool
}

func stringField(raw string) fieldVal {
	if raw == "" {
		return fieldVal{}
	}
	fv := fieldVal{Raw: raw, Present: true}
	if n, ok := parseFiniteFloat(raw); ok {
		fv.Numeric = true
		fv.Num = n
	}
	return fv
}

func mapField(raw string, present bool) fieldVal {
	if !present {
		return fieldVal{}
	}
	fv := fieldVal{Raw: raw, Present: true}
	if n, ok := parseFiniteFloat(raw); ok {
		fv.Numeric = true
		fv.Num = n
	}
	return fv
}

func numericFieldPresent(n float64, raw string) fieldVal {
	return fieldVal{Raw: raw, Present: true, Numeric: true, Num: n}
}

func parseStrictUnsigned(raw string, bits int) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseRuntimeUnsignedField(name, raw string) (uint64, bool) {
	switch name {
	case "dest_port":
		return parseStrictUnsigned(raw, 16)
	case "pid", "ppid", "uid":
		return parseStrictUnsigned(raw, 32)
	default:
		return 0, false
	}
}

func deriveProcArgs(args string) string {
	s := strings.TrimSpace(args)
	if s == "" {
		return ""
	}
	idx := strings.IndexFunc(s, unicode.IsSpace)
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(s[idx:])
}

func computeInContainer(rtContainerID string, fields map[string]string) fieldVal {
	fieldContainer := ""
	hostContext := false
	if fields != nil {
		fieldContainer = fields["container_id"]
		if strings.EqualFold(strings.TrimSpace(fields["host_context"]), "true") {
			hostContext = true
		}
	}
	if strings.EqualFold(strings.TrimSpace(rtContainerID), "host") ||
		strings.EqualFold(strings.TrimSpace(fieldContainer), "host") ||
		hostContext {
		return fieldVal{Raw: "false", Present: true}
	}
	if strings.TrimSpace(rtContainerID) != "" || strings.TrimSpace(fieldContainer) != "" {
		return fieldVal{Raw: "true", Present: true}
	}
	return fieldVal{}
}

func (v *eventView) lookup(name string) fieldVal {
	if name == "" {
		return fieldVal{}
	}
	if strings.HasPrefix(name, "fields.") {
		key := name[len("fields."):]
		if v.fields != nil {
			if raw, ok := v.fields[key]; ok {
				return mapField(raw, true)
			}
		}
		return fieldVal{}
	}
	if v.rtEv != nil {
		return v.lookupRuntime(name)
	}
	if v.logEv != nil {
		if fv, ok := lookupLogTopLevel(v.logEv, name); ok {
			return fv
		}
		if v.isRuntime {
			return v.lookupRuntimeFromLog(name)
		}
	}
	return fieldVal{}
}

func lookupLogTopLevel(ev *models.SecurityLogEvent, name string) (fieldVal, bool) {
	switch name {
	case "id":
		return stringField(ev.ID), true
	case "workspace_id":
		return stringField(ev.WorkspaceID), true
	case "host_id":
		return stringField(ev.HostID), true
	case "hostname":
		return stringField(ev.Hostname), true
	case "source":
		return stringField(ev.Source), true
	case "category":
		return stringField(ev.Category), true
	case "severity":
		return stringField(string(ev.Severity)), true
	case "actor":
		return stringField(ev.Actor), true
	case "src_ip":
		return stringField(ev.SrcIP), true
	case "process":
		return stringField(ev.Process), true
	case "message":
		return stringField(ev.Message), true
	}
	return fieldVal{}, false
}

func (v *eventView) runtimeString(key, fallback string, hasFallback bool) fieldVal {
	if v.fields != nil {
		if raw, ok := v.fields[key]; ok {
			return stringField(raw)
		}
	}
	if hasFallback {
		return stringField(fallback)
	}
	return fieldVal{}
}

func (v *eventView) lookupRuntime(name string) fieldVal {
	rt := v.rtEv
	switch name {
	case "comm":
		return v.runtimeString("comm", rt.Comm, true)
	case "exe":
		return v.runtimeString("exe", rt.Exe, true)
	case "args":
		return v.runtimeString("args", rt.Args, true)
	case "proc_args":
		args := v.runtimeString("args", rt.Args, true)
		if !args.Present {
			return fieldVal{}
		}
		return stringField(deriveProcArgs(args.Raw))
	case "kind":
		return v.runtimeString("kind", rt.Kind, true)
	case "file_path":
		return v.runtimeString("file_path", rt.FilePath, true)
	case "dest_ip":
		return v.runtimeString("dest_ip", rt.DestIP, true)
	case "container_id":
		return v.runtimeString("container_id", rt.ContainerID, true)
	case "sensor_mode":
		return v.runtimeString("sensor_mode", rt.SensorMode, true)
	case "host_id":
		return v.runtimeString("host_id", rt.HostID, true)
	case "hostname":
		return v.runtimeString("hostname", rt.Hostname, true)
	case "in_container":
		return computeInContainer(rt.ContainerID, v.fields)
	case "host_context":
		if v.fields != nil {
			if raw, ok := v.fields["host_context"]; ok {
				return mapField(raw, true)
			}
		}
		return fieldVal{}
	case "actor":
		return v.runtimeString("actor", "", false)
	case "pid", "ppid", "uid", "dest_port":
		return v.lookupRuntimeNumeric(name)
	}
	return fieldVal{}
}

func (v *eventView) lookupRuntimeNumeric(name string) fieldVal {
	rt := v.rtEv
	if v.hasFieldsMap {
		if v.fields == nil {
			return fieldVal{}
		}
		raw, ok := v.fields[name]
		if !ok {
			return fieldVal{}
		}
		n, ok := parseRuntimeUnsignedField(name, raw)
		if !ok {
			return fieldVal{Raw: raw, Present: false, Numeric: false}
		}
		return numericFieldPresent(float64(n), strings.TrimSpace(raw))
	}
	switch name {
	case "pid":
		if rt.PID == 0 {
			return fieldVal{}
		}
		return numericFieldPresent(float64(rt.PID), strconv.FormatUint(uint64(rt.PID), 10))
	case "ppid":
		if rt.PPID == 0 {
			return fieldVal{}
		}
		return numericFieldPresent(float64(rt.PPID), strconv.FormatUint(uint64(rt.PPID), 10))
	case "dest_port":
		if rt.DestPort == 0 {
			return fieldVal{}
		}
		return numericFieldPresent(float64(rt.DestPort), strconv.FormatUint(uint64(rt.DestPort), 10))
	case "uid":
		if !v.uidKnown {
			return fieldVal{}
		}
		return numericFieldPresent(float64(rt.UID), strconv.FormatUint(uint64(rt.UID), 10))
	}
	return fieldVal{}
}

func (v *eventView) lookupRuntimeFromLog(name string) fieldVal {
	logEv := v.logEv
	switch name {
	case "comm":
		return v.runtimeString("comm", logEv.Process, true)
	case "exe":
		return v.runtimeString("exe", "", false)
	case "args":
		return v.runtimeString("args", "", false)
	case "proc_args":
		args := v.runtimeString("args", "", false)
		if !args.Present {
			return fieldVal{}
		}
		return stringField(deriveProcArgs(args.Raw))
	case "kind":
		return v.runtimeString("kind", logEv.Category, true)
	case "file_path":
		return v.runtimeString("file_path", "", false)
	case "dest_ip":
		return v.runtimeString("dest_ip", logEv.SrcIP, true)
	case "container_id":
		return v.runtimeString("container_id", "", false)
	case "sensor_mode":
		return v.runtimeString("sensor_mode", "", false)
	case "rule_id":
		return v.runtimeString("rule_id", "", false)
	case "rule_title":
		return v.runtimeString("rule_title", "", false)
	case "mitre_technique":
		return v.runtimeString("mitre_technique", "", false)
	case "parent_comm":
		return v.runtimeString("parent_comm", "", false)
	case "in_container":
		containerID := ""
		if v.fields != nil {
			containerID = v.fields["container_id"]
		}
		return computeInContainer(containerID, v.fields)
	case "host_context":
		if v.fields != nil {
			if raw, ok := v.fields["host_context"]; ok {
				return mapField(raw, true)
			}
		}
		return fieldVal{}
	case "pid", "ppid", "uid", "dest_port":
		if v.fields == nil {
			return fieldVal{}
		}
		raw, ok := v.fields[name]
		if !ok {
			return fieldVal{}
		}
		n, ok := parseRuntimeUnsignedField(name, raw)
		if !ok {
			return fieldVal{Raw: raw, Present: false, Numeric: false}
		}
		return numericFieldPresent(float64(n), strings.TrimSpace(raw))
	}
	return fieldVal{}
}

func (c *compiledCondition) eval(v *eventView) bool {
	switch c.kind {
	case condAll:
		for i := range c.children {
			if !c.children[i].eval(v) {
				return false
			}
		}
		return true
	case condAny:
		for i := range c.children {
			if c.children[i].eval(v) {
				return true
			}
		}
		return false
	case condNot:
		if len(c.children) == 0 {
			return false
		}
		return !c.children[0].eval(v)
	case condLeaf:
		return c.leaf.eval(v.lookup(c.leaf.field))
	default:
		return false
	}
}

func (l *compiledLeaf) eval(v fieldVal) bool {
	if l.op == OpExists {
		exists := v.Present && (v.Raw != "" || v.Numeric)
		if l.existsWant {
			return exists
		}
		return !v.Present || (v.Raw == "" && !v.Numeric)
	}
	if !v.Present {
		return false
	}
	switch l.op {
	case OpEq:
		return l.equal(v.Raw)
	case OpNe:
		return !l.equal(v.Raw)
	case OpContains:
		raw := l.caseValue(v.Raw)
		val := l.targetValue()
		return strings.Contains(raw, val)
	case OpStartsWith:
		raw := l.caseValue(v.Raw)
		val := l.targetValue()
		return strings.HasPrefix(raw, val)
	case OpEndsWith:
		raw := l.caseValue(v.Raw)
		val := l.targetValue()
		return strings.HasSuffix(raw, val)
	case OpIn:
		raw := l.caseValue(v.Raw)
		if l.caseInsensitive {
			for _, candidate := range l.lowerValues {
				if raw == candidate {
					return true
				}
			}
			return false
		}
		for _, candidate := range l.values {
			if raw == candidate {
				return true
			}
		}
		return false
	case OpGlob, OpPathGlob:
		if len(v.Raw) > MaxFieldValueLen {
			return false
		}
		pathMode := l.op == OpPathGlob
		if l.caseInsensitive {
			valRunes := []rune(strings.ToLower(v.Raw))
			if len(valRunes) > MaxFieldValueLen {
				return false
			}
			return matchGlobRunes(l.globLower, valRunes, pathMode)
		}
		valRunes := []rune(v.Raw)
		if len(valRunes) > MaxFieldValueLen {
			return false
		}
		return matchGlobRunes(l.globPattern, valRunes, pathMode)
	case OpGt:
		return v.Numeric && v.Num > l.num
	case OpGte:
		return v.Numeric && v.Num >= l.num
	case OpLt:
		return v.Numeric && v.Num < l.num
	case OpLte:
		return v.Numeric && v.Num <= l.num
	default:
		return false
	}
}

func (l *compiledLeaf) caseValue(raw string) string {
	if l.caseInsensitive {
		return strings.ToLower(raw)
	}
	return raw
}

func (l *compiledLeaf) targetValue() string {
	if l.caseInsensitive {
		return l.lowerValue
	}
	return l.value
}

func (l *compiledLeaf) equal(raw string) bool {
	if l.caseInsensitive {
		return strings.ToLower(raw) == l.lowerValue
	}
	return raw == l.value
}

func matchGlobRunes(pattern, value []rune, pathMode bool) bool {
	if len(pattern) > MaxGlobPatternLen || len(value) > MaxFieldValueLen {
		return false
	}
	pi, vi := 0, 0
	star := -1
	starVi := -1
	steps := 0
	for vi < len(value) {
		steps++
		if steps > MaxGlobWorkSteps {
			return false
		}
		if pi < len(pattern) && pattern[pi] == '?' {
			pi++
			vi++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			starVi = vi
			pi++
			continue
		}
		if pi < len(pattern) && pattern[pi] == value[vi] {
			pi++
			vi++
			continue
		}
		if star >= 0 {
			if pathMode && value[starVi] == '/' {
				return false
			}
			starVi++
			vi = starVi
			pi = star + 1
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		steps++
		if steps > MaxGlobWorkSteps {
			return false
		}
		pi++
	}
	return pi == len(pattern)
}

func matchGlob(pattern, value string, caseInsensitive, pathMode bool) bool {
	if len(pattern) > MaxGlobPatternLen || len(value) > MaxFieldValueLen {
		return false
	}
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		value = strings.ToLower(value)
	}
	pat := []rune(pattern)
	val := []rune(value)
	if len(val) > MaxFieldValueLen {
		return false
	}
	return matchGlobRunes(pat, val, pathMode)
}

func canonicalEventSource(raw string) string {
	return CanonicalizeSource(raw)
}

func (e *Engine) evaluateWith(filter func(compiledRule) bool, view *eventView) []RuleMatch {
	if e == nil {
		return nil
	}
	var matches []RuleMatch
	for i := range e.rules {
		cr := &e.rules[i]
		if !filter(*cr) {
			continue
		}
		if !cr.cond.eval(view) {
			continue
		}
		match := RuleMatch{
			RuleID:   cr.rule.ID,
			Title:    cr.rule.Title,
			Severity: cr.rule.Severity,
			Category: cr.rule.Category,
			Source:   cr.rule.Source,
		}
		if len(cr.rule.MITREAttack) > 0 {
			match.MITREAttack = append([]string(nil), cr.rule.MITREAttack...)
		}
		matches = append(matches, match)
	}
	return matches
}

func (e *Engine) EvaluateLog(ev models.SecurityLogEvent) []RuleMatch {
	if e == nil {
		return nil
	}
	runtimeEvent := canonicalEventSource(ev.Source) == "ebpf"
	view := &eventView{
		logEv:     &ev,
		fields:    ev.Fields,
		isRuntime: runtimeEvent,
	}
	return e.evaluateWith(func(cr compiledRule) bool {
		if !cr.enabled {
			return false
		}
		if runtimeEvent {
			return cr.rule.Source == SourceRuntime
		}
		return cr.rule.Source == SourceLogs
	}, view)
}

func (e *Engine) EvaluateRuntime(ev models.RuntimeEvent) []RuleMatch {
	uidKnown := ev.Kind != "" || ev.Comm != "" || ev.PID != 0 || ev.UID != 0
	return e.EvaluateRuntimeWithFields(ev, nil, uidKnown)
}

func (e *Engine) EvaluateRuntimeWithFields(ev models.RuntimeEvent, fields map[string]string, uidKnown bool) []RuleMatch {
	if e == nil {
		return nil
	}
	view := &eventView{
		rtEv:         &ev,
		fields:       fields,
		isRuntime:    true,
		uidKnown:     uidKnown,
		hasFieldsMap: fields != nil,
	}
	return e.evaluateWith(func(cr compiledRule) bool {
		return cr.enabled && cr.rule.Source == SourceRuntime
	}, view)
}
