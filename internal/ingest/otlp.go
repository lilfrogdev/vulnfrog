package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	maxOTLPValueNodes = 256
	maxOTLPValueBytes = 8192
)

var errOTLPStop = errors.New("otlp: stop")

type kvPair struct {
	key   string
	value string
}

type otlpResourceInfo struct {
	host    string
	hostID  string
	service string
	fields  []kvPair
}

type otlpScope struct {
	name    string
	version string
}

type otlpAttribute struct {
	key string
	val string
	ok  bool
}

type otlpPendingRecord struct {
	rec   otlpParsedRecord
	scope *otlpScope
}

type otlpParsedRecord struct {
	timeUnixNano          any
	timeUnixNanoSnake     any
	observedTimeUnixNano  any
	observedTimeUnixNano2 any
	severityNumber        any
	severityNumberSnake   any
	severityText          string
	severityTextSnake     string
	body                  string
	bodyOK                bool
	attributes            []otlpAttribute
	traceID               string
	traceID2              string
	spanID                string
	spanID2               string
	eventName             string
	flags                 otlpValueFlags
}

type otlpValueFlags struct {
	depthExceeded  bool
	budgetExceeded bool
}

func (f *otlpValueFlags) merge(other otlpValueFlags) {
	if other.depthExceeded {
		f.depthExceeded = true
	}
	if other.budgetExceeded {
		f.budgetExceeded = true
	}
}

type otlpDecodeBudget struct {
	nodes int
	bytes int
}

func (b *otlpDecodeBudget) reserve(nodes, bytes int) bool {
	if nodes < 0 || bytes < 0 || b.nodes+nodes > maxOTLPValueNodes || b.bytes+bytes > maxOTLPValueBytes {
		return false
	}
	b.nodes += nodes
	b.bytes += bytes
	return true
}

func parseOTLPData(ctx *parseContext, data []byte) error {
	trimmed := skipJSONSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	err := parseOTLPTop(ctx, dec)
	if err == nil || errors.Is(err, errOTLPStop) {
		return nil
	}
	if errors.Is(err, ErrReservedSource) {
		return err
	}
	ctx.parseError("otlp: malformed payload")
	return nil
}

func parseOTLPTop(ctx *parseContext, dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("otlp: malformed payload")
	}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return err
		}
		switch key {
		case "resourceLogs", "resource_logs":
			if err := parseOTLPResourceLogs(ctx, dec); err != nil {
				return err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	return expectJSONClose(dec, '}')
}

func otlpReadKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, ok := tok.(string)
	if !ok {
		return "", errors.New("otlp: malformed payload")
	}
	return key, nil
}

func beginJSONContainer(dec *json.Decoder, want json.Delim) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != want {
		return false, errors.New("otlp: malformed payload")
	}
	return true, nil
}

func expectJSONClose(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok || d != want {
		return errors.New("otlp: malformed payload")
	}
	return nil
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}
	return skipJSONRemainder(dec)
}

func skipJSONRemainder(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if dd, ok := tok.(json.Delim); ok {
			switch dd {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

func readJSONScalarToken(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); ok {
		if d == '{' || d == '[' {
			if err := skipJSONRemainder(dec); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	return tok, nil
}

func readJSONStringToken(dec *json.Decoder) (string, error) {
	tok, err := readJSONScalarToken(dec)
	if err != nil {
		return "", err
	}
	if tok == nil {
		return "", nil
	}
	if s, ok := tok.(string); ok {
		return s, nil
	}
	return otlpValueString(tok), nil
}

func parseOTLPResourceLogs(ctx *parseContext, dec *json.Decoder) error {
	ok, err := beginJSONContainer(dec, '[')
	if err != nil || !ok {
		return err
	}
	for dec.More() {
		if err := parseOTLPResourceLogsEntry(ctx, dec); err != nil {
			return err
		}
		if ctx.result.Truncated {
			return errOTLPStop
		}
	}
	return expectJSONClose(dec, ']')
}

func parseOTLPResourceLogsEntry(ctx *parseContext, dec *json.Decoder) error {
	ok, err := beginJSONContainer(dec, '{')
	if err != nil || !ok {
		return err
	}
	var res otlpResourceInfo
	var pending []otlpPendingRecord
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return err
		}
		switch key {
		case "resource":
			parsed, err := parseOTLPResource(ctx, dec)
			if err != nil {
				return err
			}
			res = parsed
		case "scopeLogs", "scope_logs":
			if err := parseOTLPScopeLogs(ctx, dec, &pending); err != nil {
				if errors.Is(err, errOTLPStop) {
					if ferr := flushOTLPPending(ctx, &res, pending); ferr != nil {
						return ferr
					}
					return err
				}
				return err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return err
	}
	return flushOTLPPending(ctx, &res, pending)
}

func parseOTLPResource(ctx *parseContext, dec *json.Decoder) (otlpResourceInfo, error) {
	info := otlpResourceInfo{}
	tok, err := dec.Token()
	if err != nil {
		return info, err
	}
	if tok == nil {
		return info, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return info, errors.New("otlp: malformed payload")
	}
	var attrs []otlpAttribute
	var specialSeen map[string]struct{}
	flags := &otlpValueFlags{}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return info, err
		}
		switch key {
		case "attributes":
			parsed, err := parseOTLPKeyValueArray(dec, MaxFieldValueBytes, flags)
			if err != nil {
				return info, err
			}
			attrs = appendOTLPAttributesBounded(attrs, &specialSeen, parsed)
		default:
			if err := skipJSONValue(dec); err != nil {
				return info, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return info, err
	}
	info = normalizeOTLPResource(attrs)
	if flags.depthExceeded {
		ctx.warn("otlp: value nesting depth exceeded")
	}
	if flags.budgetExceeded {
		ctx.warn("otlp: value budget exceeded")
	}
	return info, nil
}

func normalizeOTLPResource(attrs []otlpAttribute) otlpResourceInfo {
	info := otlpResourceInfo{}
	if len(attrs) == 0 {
		return info
	}
	hostSet := false
	hostIDSet := false
	serviceSet := false
	seen := map[string]struct{}{}
	for _, kv := range attrs {
		lowerKey := strings.ToLower(strings.TrimSpace(kv.key))
		val := kv.val
		switch lowerKey {
		case "host.id", "host_id", "hostid":
			if !hostIDSet {
				info.hostID = val
				hostIDSet = true
			}
			continue
		case "host.name", "hostname":
			if !hostSet {
				info.host = val
				hostSet = true
			}
		case "service.name":
			if !serviceSet {
				info.service = val
				serviceSet = true
			}
		}
		sk := sanitizeFieldKey(kv.key)
		if sk == "" {
			continue
		}
		if _, dup := seen[sk]; dup {
			continue
		}
		seen[sk] = struct{}{}
		info.fields = addSortedKVPair(info.fields, sk, sanitizeFieldValue(val))
	}
	return info
}

func addSortedKVPair(fields []kvPair, key, value string) []kvPair {
	idx := sort.Search(len(fields), func(i int) bool { return fields[i].key >= key })
	if idx < len(fields) && fields[idx].key == key {
		return fields
	}
	if isProvenanceKey(key) {
		fields = append(fields, kvPair{})
		copy(fields[idx+1:], fields[idx:])
		fields[idx] = kvPair{key: key, value: value}
		return fields
	}
	nonProv := 0
	lastNonProv := -1
	for i, kv := range fields {
		if !isProvenanceKey(kv.key) {
			nonProv++
			lastNonProv = i
		}
	}
	if nonProv >= MaxFieldsPerEvent {
		if lastNonProv < 0 || key >= fields[lastNonProv].key {
			return fields
		}
		copy(fields[lastNonProv:], fields[lastNonProv+1:])
		fields = fields[:len(fields)-1]
		if idx > lastNonProv {
			idx--
		}
	}
	fields = append(fields, kvPair{})
	copy(fields[idx+1:], fields[idx:])
	fields[idx] = kvPair{key: key, value: value}
	return fields
}

func parseOTLPScopeLogs(ctx *parseContext, dec *json.Decoder, pending *[]otlpPendingRecord) error {
	ok, err := beginJSONContainer(dec, '[')
	if err != nil || !ok {
		return err
	}
	for dec.More() {
		if ctx.result.Truncated {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
			continue
		}
		if err := parseOTLPScopeLogsEntry(ctx, dec, pending); err != nil {
			return err
		}
	}
	return expectJSONClose(dec, ']')
}

func parseOTLPScopeLogsEntry(ctx *parseContext, dec *json.Decoder, pending *[]otlpPendingRecord) error {
	ok, err := beginJSONContainer(dec, '{')
	if err != nil || !ok {
		return err
	}
	start := len(*pending)
	var scope *otlpScope
	var loopErr error
loop:
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			loopErr = err
			break loop
		}
		switch key {
		case "scope":
			parsed, err := parseOTLPScope(dec)
			if err != nil {
				loopErr = err
				break loop
			}
			scope = parsed
		case "logRecords", "log_records":
			if err := parseOTLPLogRecords(ctx, dec, pending); err != nil {
				loopErr = err
				break loop
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				loopErr = err
				break loop
			}
		}
	}
	if loopErr != nil {
		applyOTLPScope(*pending, start, scope)
		return loopErr
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return err
	}
	applyOTLPScope(*pending, start, scope)
	return nil
}

func applyOTLPScope(pending []otlpPendingRecord, start int, scope *otlpScope) {
	if scope == nil {
		return
	}
	for i := start; i < len(pending); i++ {
		pending[i].scope = scope
	}
}

func parseOTLPScope(dec *json.Decoder) (*otlpScope, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, errors.New("otlp: malformed payload")
	}
	sc := &otlpScope{}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return nil, err
		}
		switch key {
		case "name":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return nil, err
			}
			sc.name = cleanText(s, MaxFieldValueBytes)
		case "version":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return nil, err
			}
			sc.version = cleanText(s, MaxFieldValueBytes)
		default:
			if err := skipJSONValue(dec); err != nil {
				return nil, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return nil, err
	}
	return sc, nil
}

func parseOTLPLogRecords(ctx *parseContext, dec *json.Decoder, pending *[]otlpPendingRecord) error {
	ok, err := beginJSONContainer(dec, '[')
	if err != nil || !ok {
		return err
	}
	limited := ctx.result.Truncated
	for dec.More() {
		if !limited && (ctx.full() || len(ctx.result.Events)+len(*pending) >= ctx.maxEvents) {
			ctx.truncate("max_events")
			limited = true
		}
		if limited {
			if err := skipJSONValue(dec); err != nil {
				return err
			}
			continue
		}
		rec, isNull, err := parseOTLPLogRecord(dec)
		if err != nil {
			return err
		}
		if isNull {
			ctx.parseError("otlp: null log record")
			continue
		}
		if rec.flags.depthExceeded {
			ctx.warn("otlp: value nesting depth exceeded")
		}
		if rec.flags.budgetExceeded {
			ctx.warn("otlp: value budget exceeded")
		}
		*pending = append(*pending, otlpPendingRecord{rec: rec})
	}
	return expectJSONClose(dec, ']')
}

func parseOTLPLogRecord(dec *json.Decoder) (otlpParsedRecord, bool, error) {
	var rec otlpParsedRecord
	tok, err := dec.Token()
	if err != nil {
		return rec, false, err
	}
	if tok == nil {
		return rec, true, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return rec, false, errors.New("otlp: malformed payload")
	}
	flags := &otlpValueFlags{}
	var recSpecialSeen map[string]struct{}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return rec, false, err
		}
		switch key {
		case "timeUnixNano":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.timeUnixNano = v
		case "time_unix_nano":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.timeUnixNanoSnake = v
		case "observedTimeUnixNano":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.observedTimeUnixNano = v
		case "observed_time_unix_nano":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.observedTimeUnixNano2 = v
		case "severityNumber":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.severityNumber = v
		case "severity_number":
			v, err := readJSONScalarToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.severityNumberSnake = v
		case "severityText":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.severityText = s
		case "severity_text":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.severityTextSnake = s
		case "body":
			raw, ok, vf, err := parseOTLPAnyValueTop(dec, MaxMessageBytes)
			if err != nil {
				return rec, false, err
			}
			flags.merge(vf)
			if ok {
				rec.body = convertOTLPValueToString(raw, MaxMessageBytes)
				rec.bodyOK = true
			}
		case "attributes":
			attrs, err := parseOTLPKeyValueArray(dec, MaxFieldValueBytes, flags)
			if err != nil {
				return rec, false, err
			}
			rec.attributes = appendOTLPAttributesBounded(rec.attributes, &recSpecialSeen, attrs)
		case "traceId":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.traceID = s
		case "trace_id":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.traceID2 = s
		case "spanId":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.spanID = s
		case "span_id":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.spanID2 = s
		case "eventName":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return rec, false, err
			}
			rec.eventName = s
		default:
			if err := skipJSONValue(dec); err != nil {
				return rec, false, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return rec, false, err
	}
	rec.flags = *flags
	return rec, false, nil
}

func parseOTLPKeyValueArray(dec *json.Decoder, limit int, flags *otlpValueFlags) ([]otlpAttribute, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '[' {
		return nil, errors.New("otlp: malformed payload")
	}
	var attrs []otlpAttribute
	var specialSeen map[string]struct{}
	for dec.More() {
		attr, err := parseOTLPKeyValue(dec, limit, flags)
		if err != nil {
			return nil, err
		}
		if attr.key == "" {
			continue
		}
		specialKey := otlpSpecialAttributeKey(attr.key)
		if specialKey != "" {
			if specialSeen == nil {
				specialSeen = make(map[string]struct{})
			}
			if _, dup := specialSeen[specialKey]; dup {
				continue
			}
			specialSeen[specialKey] = struct{}{}
		} else if len(attrs) >= MaxFieldsPerEvent+16 {
			continue
		}
		attrs = append(attrs, attr)
	}
	if err := expectJSONClose(dec, ']'); err != nil {
		return nil, err
	}
	return attrs, nil
}

func appendOTLPAttributesBounded(dst []otlpAttribute, specialSeen *map[string]struct{}, parsed []otlpAttribute) []otlpAttribute {
	for _, a := range parsed {
		if !a.ok || a.key == "" {
			continue
		}
		if sk := otlpSpecialAttributeKey(a.key); sk != "" {
			if *specialSeen == nil {
				*specialSeen = make(map[string]struct{})
			}
			if _, dup := (*specialSeen)[sk]; dup {
				continue
			}
			(*specialSeen)[sk] = struct{}{}
			dst = append(dst, a)
			continue
		}
		if len(dst) >= MaxFieldsPerEvent+16 {
			continue
		}
		dst = append(dst, a)
	}
	return dst
}

func otlpSpecialAttributeKey(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "host.name", "hostname":
		return "host.name"
	case "host.id", "host_id", "hostid":
		return "host.id"
	case "external_host_id":
		return "external_host_id"
	case "original_timestamp":
		return "original_timestamp"
	case "service.name":
		return "service.name"
	case "user.name":
		return "user.name"
	case "client.address":
		return "client.address"
	case "process.executable.name":
		return "process.executable.name"
	case "event.category":
		return "event.category"
	case "source":
		return "source"
	case "log.source":
		return "log.source"
	}
	return ""
}

func parseOTLPKeyValue(dec *json.Decoder, limit int, flags *otlpValueFlags) (otlpAttribute, error) {
	var attr otlpAttribute
	tok, err := dec.Token()
	if err != nil {
		return attr, err
	}
	if tok == nil {
		return attr, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return attr, errors.New("otlp: malformed payload")
	}
	var key string
	var valRaw any
	hasVal := false
	var valFlags otlpValueFlags
	for dec.More() {
		k, err := otlpReadKey(dec)
		if err != nil {
			return attr, err
		}
		switch k {
		case "key":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return attr, err
			}
			key = s
		case "value":
			raw, ok, vf, err := parseOTLPAnyValueTop(dec, limit)
			if err != nil {
				return attr, err
			}
			if ok {
				valRaw = raw
				hasVal = true
			}
			valFlags.merge(vf)
		default:
			if err := skipJSONValue(dec); err != nil {
				return attr, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return attr, err
	}
	flags.merge(valFlags)
	attr.key = key
	if hasVal {
		attr.val = convertOTLPValueToString(valRaw, limit)
		attr.ok = true
	}
	return attr, nil
}

func parseOTLPAnyValueTop(dec *json.Decoder, limit int) (any, bool, otlpValueFlags, error) {
	var flags otlpValueFlags
	budget := &otlpDecodeBudget{}
	val, ok, err := parseOTLPAnyValue(dec, 0, limit, budget, &flags)
	return val, ok, flags, err
}

func parseOTLPAnyValue(dec *json.Decoder, depth int, limit int, budget *otlpDecodeBudget, flags *otlpValueFlags) (any, bool, error) {
	if depth > MaxOTLPNestDepth {
		flags.depthExceeded = true
		if err := skipJSONValue(dec); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if tok == nil {
		return nil, false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, false, errors.New("otlp: malformed payload")
	}
	var out any
	have := false
	exhausted := false
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return nil, false, err
		}
		if exhausted {
			if err := skipJSONValue(dec); err != nil {
				return nil, false, err
			}
			continue
		}
		switch key {
		case "stringValue":
			tok, err := readJSONScalarToken(dec)
			if err != nil {
				return nil, false, err
			}
			s, ok := tok.(string)
			if !ok {
				continue
			}
			s, ok = reserveOTLPStringScalar(s, limit, budget)
			if !ok {
				flags.budgetExceeded = true
				exhausted = true
				continue
			}
			out = s
			have = true
		case "boolValue":
			tok, err := readJSONScalarToken(dec)
			if err != nil {
				return nil, false, err
			}
			b, ok := tok.(bool)
			if !ok {
				continue
			}
			if !budget.reserve(1, 5) {
				flags.budgetExceeded = true
				exhausted = true
				continue
			}
			out = b
			have = true
		case "intValue":
			tok, err := readJSONScalarToken(dec)
			if err != nil {
				return nil, false, err
			}
			if tok == nil {
				continue
			}
			if iv, ok := otlpInt64Value(tok); ok {
				s := strconv.FormatInt(iv, 10)
				if !budget.reserve(1, len(s)) {
					flags.budgetExceeded = true
					exhausted = true
					continue
				}
				out = iv
				have = true
			} else {
				s, ok := reserveOTLPStringScalar(otlpValueString(tok), limit, budget)
				if !ok {
					flags.budgetExceeded = true
					exhausted = true
					continue
				}
				out = s
				have = true
			}
		case "doubleValue":
			tok, err := readJSONScalarToken(dec)
			if err != nil {
				return nil, false, err
			}
			if tok == nil {
				continue
			}
			if fv, ok := otlpFloat64Value(tok); ok {
				s := strconv.FormatFloat(fv, 'g', -1, 64)
				if !budget.reserve(1, len(s)) {
					flags.budgetExceeded = true
					exhausted = true
					continue
				}
				out = fv
				have = true
			} else {
				s, ok := reserveOTLPStringScalar(otlpValueString(tok), limit, budget)
				if !ok {
					flags.budgetExceeded = true
					exhausted = true
					continue
				}
				out = s
				have = true
			}
		case "bytesValue":
			tok, err := readJSONScalarToken(dec)
			if err != nil {
				return nil, false, err
			}
			s, ok := tok.(string)
			if !ok {
				continue
			}
			s, ok = reserveOTLPStringScalar(s, limit, budget)
			if !ok {
				flags.budgetExceeded = true
				exhausted = true
				continue
			}
			out = s
			have = true
		case "kvlistValue":
			val, ok, err := parseOTLPKvlist(dec, depth, limit, budget, flags)
			if err != nil {
				return nil, false, err
			}
			if ok {
				out = val
				have = true
			}
			if flags.budgetExceeded {
				exhausted = true
			}
		case "arrayValue":
			val, ok, err := parseOTLPArray(dec, depth, limit, budget, flags)
			if err != nil {
				return nil, false, err
			}
			if ok {
				out = val
				have = true
			}
			if flags.budgetExceeded {
				exhausted = true
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return nil, false, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return nil, false, err
	}
	if !have {
		return nil, false, nil
	}
	return out, true, nil
}

func parseOTLPArray(dec *json.Decoder, depth int, limit int, budget *otlpDecodeBudget, flags *otlpValueFlags) ([]any, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if tok == nil {
		return nil, false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, false, errors.New("otlp: malformed payload")
	}
	if !budget.reserve(1, 2) {
		flags.budgetExceeded = true
		if err := skipJSONRemainder(dec); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	arr := []any{}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return nil, false, err
		}
		if key != "values" || flags.budgetExceeded {
			if err := skipJSONValue(dec); err != nil {
				return nil, false, err
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		if tok == nil {
			continue
		}
		d, ok := tok.(json.Delim)
		if !ok || d != '[' {
			if ok && d == '{' {
				if err := skipJSONRemainder(dec); err != nil {
					return nil, false, err
				}
			}
			continue
		}
		for dec.More() {
			if flags.budgetExceeded {
				if err := skipJSONValue(dec); err != nil {
					return nil, false, err
				}
				continue
			}
			child, ok, err := parseOTLPAnyValue(dec, depth+1, limit, budget, flags)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				continue
			}
			arr = append(arr, child)
		}
		if err := expectJSONClose(dec, ']'); err != nil {
			return nil, false, err
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return nil, false, err
	}
	return arr, true, nil
}

func parseOTLPKvlist(dec *json.Decoder, depth int, limit int, budget *otlpDecodeBudget, flags *otlpValueFlags) (map[string]any, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false, err
	}
	if tok == nil {
		return nil, false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, false, errors.New("otlp: malformed payload")
	}
	if !budget.reserve(1, 2) {
		flags.budgetExceeded = true
		if err := skipJSONRemainder(dec); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	obj := map[string]any{}
	for dec.More() {
		key, err := otlpReadKey(dec)
		if err != nil {
			return nil, false, err
		}
		if key != "values" || flags.budgetExceeded {
			if err := skipJSONValue(dec); err != nil {
				return nil, false, err
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return nil, false, err
		}
		if tok == nil {
			continue
		}
		d, ok := tok.(json.Delim)
		if !ok || d != '[' {
			if ok && d == '{' {
				if err := skipJSONRemainder(dec); err != nil {
					return nil, false, err
				}
			}
			continue
		}
		for dec.More() {
			if flags.budgetExceeded {
				if err := skipJSONValue(dec); err != nil {
					return nil, false, err
				}
				continue
			}
			kvKey, kvVal, have, err := parseOTLPKvlistEntry(dec, depth+1, limit, budget, flags)
			if err != nil {
				return nil, false, err
			}
			if !have {
				continue
			}
			if !budget.reserve(1, len(kvKey)) {
				flags.budgetExceeded = true
				continue
			}
			obj[kvKey] = kvVal
		}
		if err := expectJSONClose(dec, ']'); err != nil {
			return nil, false, err
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return nil, false, err
	}
	return obj, true, nil
}

func parseOTLPKvlistEntry(dec *json.Decoder, depth int, limit int, budget *otlpDecodeBudget, flags *otlpValueFlags) (string, any, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", nil, false, err
	}
	if tok == nil {
		return "", nil, false, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return "", nil, false, errors.New("otlp: malformed payload")
	}
	var key string
	var val any
	haveKey := false
	haveVal := false
	for dec.More() {
		k, err := otlpReadKey(dec)
		if err != nil {
			return "", nil, false, err
		}
		if flags.budgetExceeded {
			if err := skipJSONValue(dec); err != nil {
				return "", nil, false, err
			}
			continue
		}
		switch k {
		case "key":
			s, err := readJSONStringToken(dec)
			if err != nil {
				return "", nil, false, err
			}
			key = s
			haveKey = true
		case "value":
			child, ok, err := parseOTLPAnyValue(dec, depth, limit, budget, flags)
			if err != nil {
				return "", nil, false, err
			}
			if ok {
				val = child
				haveVal = true
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return "", nil, false, err
			}
		}
	}
	if err := expectJSONClose(dec, '}'); err != nil {
		return "", nil, false, err
	}
	if !haveKey || !haveVal {
		return "", nil, false, nil
	}
	return key, val, true, nil
}

func reserveOTLPStringScalar(s string, limit int, budget *otlpDecodeBudget) (string, bool) {
	if !budget.reserve(1, len(s)) {
		return "", false
	}
	if limit > 0 && len(s) > limit {
		s = truncateUTF8(s, limit)
	}
	return s, true
}

func convertOTLPValueToString(val any, limit int) string {
	switch x := val.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		s := string(b)
		if limit > 0 && len(s) > limit {
			s = truncateUTF8(s, limit)
		}
		return s
	}
}

func flushOTLPPending(ctx *parseContext, res *otlpResourceInfo, pending []otlpPendingRecord) error {
	for i := range pending {
		ev := buildOTLPEvent(ctx, res, pending[i].scope, pending[i].rec)
		if err := ctx.addEvent(ev); err != nil {
			return err
		}
	}
	return nil
}

func buildOTLPEvent(ctx *parseContext, res *otlpResourceInfo, scope *otlpScope, rec otlpParsedRecord) models.SecurityLogEvent {
	fields := map[string]string{}
	hostname := ""
	if res != nil {
		hostname = res.host
		if res.hostID != "" {
			addField(fields, "external_host_id", res.hostID)
		}
		for _, kv := range res.fields {
			if _, exists := fields[kv.key]; exists {
				continue
			}
			if len(fields) >= MaxFieldsPerEvent && !isProvenanceKey(kv.key) {
				continue
			}
			fields[kv.key] = kv.value
		}
	}
	if scope != nil {
		if scope.name != "" {
			addField(fields, "scope_name", scope.name)
		}
		if scope.version != "" {
			addField(fields, "scope_version", scope.version)
		}
	}
	for _, kv := range rec.attributes {
		if !kv.ok {
			continue
		}
		lowerKey := strings.ToLower(strings.TrimSpace(kv.key))
		switch lowerKey {
		case "host.id", "host_id", "hostid":
			addField(fields, "external_host_id", kv.val)
			continue
		case "host.name", "hostname":
			if hostname == "" {
				hostname = kv.val
			}
		}
		addFieldPrefer(fields, kv.key, kv.val)
	}

	ts := time.Time{}
	if t, ok := parseUnixNanosValue(rec.timeUnixNano); ok {
		ts = t
	} else if t, ok := parseUnixNanosValue(rec.timeUnixNanoSnake); ok {
		ts = t
	} else if t, ok := parseUnixNanosValue(rec.observedTimeUnixNano); ok {
		ts = t
	} else if t, ok := parseUnixNanosValue(rec.observedTimeUnixNano2); ok {
		ts = t
	} else {
		if rec.timeUnixNano != nil || rec.timeUnixNanoSnake != nil {
			ctx.warn("otlp: invalid timeUnixNano")
		}
		ts = ctx.now
	}

	sevNum := otlpIntValue(rec.severityNumber)
	if rec.severityNumber == nil {
		sevNum = otlpIntValue(rec.severityNumberSnake)
	}
	sevText := rec.severityText
	if sevText == "" {
		sevText = rec.severityTextSnake
	}
	if rec.severityNumber != nil || rec.severityNumberSnake != nil {
		addField(fields, "severity_number", strconv.Itoa(sevNum))
	}

	msg := ""
	if rec.bodyOK {
		msg = rec.body
	}
	traceID := rec.traceID
	if traceID == "" {
		traceID = rec.traceID2
	}
	if traceID != "" {
		addField(fields, "trace_id", traceID)
	}
	spanID := rec.spanID
	if spanID == "" {
		spanID = rec.spanID2
	}
	if spanID != "" {
		addField(fields, "span_id", spanID)
	}
	if rec.eventName != "" {
		addField(fields, "event_name", rec.eventName)
	}

	ev := models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  otlpSeverity(sevNum, sevText),
		Message:   msg,
		Fields:    fields,
	}
	if ev.Severity == "" {
		ev.Severity = models.SeverityInfo
	}
	return ev
}

func otlpInt64Value(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x < math.MinInt64 || x >= math.Ldexp(1, 63) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, true
		}
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

func otlpFloat64Value(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		if f, err := x.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func otlpValueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func otlpIntValue(v any) int {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	}
	return 0
}
