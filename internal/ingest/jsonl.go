package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseJSONData(ctx *parseContext, data []byte) error {
	trimmed := skipJSONSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		return parseJSONArray(ctx, trimmed)
	}
	return parseJSONLines(ctx, trimmed)
}

func skipJSONSpace(b []byte) []byte {
	if bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		b = b[3:]
	}
	i := 0
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return b[i:]
		}
	}
	return nil
}

func parseJSONLines(ctx *parseContext, data []byte) error {
	pos := 0
	for pos < len(data) {
		if ctx.full() {
			ctx.truncate("max_events")
			break
		}
		end := bytes.IndexByte(data[pos:], '\n')
		var line []byte
		if end < 0 {
			line = data[pos:]
			pos = len(data)
		} else {
			line = data[pos : pos+end]
			pos += end + 1
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if len(line) > MaxLineBytes {
			ctx.parseError("json: line exceeds maximum length")
			continue
		}
		ev, err := decodeJSONRecord(line, ctx.now, ctx.defaultSource(), ctx.defaultCategory())
		if err != nil {
			ctx.parseError(err.Error())
			continue
		}
		if err := ctx.addEvent(ev); err != nil {
			return err
		}
	}
	return nil
}

func parseJSONArray(ctx *parseContext, data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		ctx.parseError("json: malformed array")
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		ctx.parseError("json: expected array")
		return nil
	}
	for dec.More() {
		if ctx.full() {
			ctx.truncate("max_events")
			return nil
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			ctx.parseError("json: malformed array element")
			return nil
		}
		if len(raw) > MaxLineBytes {
			ctx.parseError("json: array element exceeds maximum length")
			continue
		}
		ev, err := decodeJSONRecord(raw, ctx.now, ctx.defaultSource(), ctx.defaultCategory())
		if err != nil {
			ctx.parseError(err.Error())
			continue
		}
		if err := ctx.addEvent(ev); err != nil {
			return err
		}
	}
	if !ctx.full() {
		if _, err := dec.Token(); err != nil {
			ctx.parseError("json: malformed array trailer")
		}
	}
	return nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("json: malformed record")
	}
	if obj == nil {
		return nil, errors.New("json: record is not an object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("json: trailing data after object")
	}
	return obj, nil
}

var jsonTimestampKeys = []string{
	"timestamp", "time", "@timestamp", "ts", "event_time", "eventTime",
	"date", "created_at", "createdAt", "date_happened", "dateHappened",
	"datetime", "occurred_at", "t",
}

var jsonSeverityKeys = []string{
	"severity", "level", "sev", "priority", "status", "severity_text",
}

var jsonHostKeys = []string{
	"hostname", "host_name", "hostName", "host", "computer", "dhost", "shost",
}

var jsonHostIDKeys = []string{
	"host_id", "hostId", "host.id", "hostid",
}

var jsonSourceKeys = []string{
	"source", "log_source", "logSource", "source_type", "sourceType", "ddsource", "dd.source",
}

var jsonCategoryKeys = []string{
	"category", "event_category", "eventCategory", "event.category",
}

var jsonActorKeys = []string{
	"actor", "user", "username", "user_name", "userName", "suser", "duser",
	"account", "principal", "user.name",
}

var jsonSrcIPKeys = []string{
	"src_ip", "srcIp", "srcip", "src", "source_ip", "sourceIp", "client_ip",
	"clientIp", "ip", "network.client.ip",
}

var jsonProcessKeys = []string{
	"process", "process_name", "processName", "proc", "comm", "exe",
	"program", "command", "sproc", "dproc",
}

var jsonMessageKeys = []string{
	"message", "msg", "log", "raw", "text", "body", "description",
	"event.original", "eventOriginal",
}

func decodeJSONRecord(raw []byte, now time.Time, defaultSource, defaultCategory string) (models.SecurityLogEvent, error) {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return models.SecurityLogEvent{}, err
	}
	return buildJSONEvent(obj, now, defaultSource, defaultCategory), nil
}

func lookupJSONValue(obj map[string]any, path string) (any, bool) {
	if v, ok := obj[path]; ok {
		return v, true
	}
	parts := strings.Split(path, ".")
	cur := obj
	for i, part := range parts {
		var next any
		found := false
		if v, ok := cur[part]; ok {
			next = v
			found = true
		} else {
			for k, v := range cur {
				if strings.EqualFold(k, part) {
					next = v
					found = true
					break
				}
			}
		}
		if !found {
			return nil, false
		}
		if i == len(parts)-1 {
			return next, true
		}
		m, ok := next.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = m
	}
	return nil, false
}

func lookupFirstJSON(obj map[string]any, keys []string) (any, bool) {
	for _, key := range keys {
		if v, ok := lookupJSONValue(obj, key); ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

func jsonStringValue(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case nil:
		return ""
	default:
		return ""
	}
}

func jsonNamedValue(v any) string {
	if m, ok := v.(map[string]any); ok {
		for _, key := range []string{"name", "id", "type", "value", "hostname"} {
			if val, ok := lookupJSONValue(m, key); ok {
				if s := jsonStringValue(val); s != "" {
					return s
				}
			}
		}
		return ""
	}
	return jsonStringValue(v)
}

func buildJSONEvent(obj map[string]any, now time.Time, defaultSource, defaultCategory string) models.SecurityLogEvent {
	ev := models.SecurityLogEvent{}
	if v, ok := lookupFirstJSON(obj, jsonTimestampKeys); ok {
		if ts, ok := parseTimestampValue(v, now); ok {
			ev.Timestamp = ts
		}
	}
	if v, ok := lookupFirstJSON(obj, jsonSeverityKeys); ok {
		ev.Severity = normalizeSeverity(jsonNamedValue(v))
	}
	if v, ok := lookupFirstJSON(obj, jsonHostKeys); ok {
		if m, ok := v.(map[string]any); ok {
			if nameVal, ok := lookupFirstJSON(m, []string{"name", "hostname"}); ok {
				ev.Hostname = jsonStringValue(nameVal)
			}
			if idVal, ok := lookupFirstJSON(m, []string{"id", "host_id"}); ok {
				ev.Fields = ensureFields(ev.Fields)
				addField(ev.Fields, "external_host_id", jsonStringValue(idVal))
			}
		} else {
			ev.Hostname = jsonNamedValue(v)
		}
	}
	if v, ok := lookupFirstJSON(obj, jsonHostIDKeys); ok {
		ev.Fields = ensureFields(ev.Fields)
		addField(ev.Fields, "external_host_id", jsonNamedValue(v))
	}
	if v, ok := lookupFirstJSON(obj, jsonSourceKeys); ok {
		ev.Source = jsonNamedValue(v)
	}
	if v, ok := lookupFirstJSON(obj, jsonCategoryKeys); ok {
		ev.Category = jsonNamedValue(v)
	}
	if v, ok := lookupFirstJSON(obj, jsonActorKeys); ok {
		ev.Actor = jsonNamedValue(v)
	}
	if v, ok := lookupFirstJSON(obj, jsonSrcIPKeys); ok {
		ev.SrcIP = jsonNamedValue(v)
	}
	if v, ok := lookupFirstJSON(obj, jsonProcessKeys); ok {
		if m, ok := v.(map[string]any); ok {
			if nameVal, ok := lookupFirstJSON(m, []string{"name", "executable", "exe"}); ok {
				ev.Process = jsonStringValue(nameVal)
			}
		} else {
			ev.Process = jsonNamedValue(v)
		}
	}
	if v, ok := lookupFirstJSON(obj, jsonMessageKeys); ok {
		ev.Message = jsonNamedValue(v)
	}
	if ev.Message == "" {
		if b, err := json.Marshal(obj); err == nil {
			ev.Message = string(b)
		}
	}
	if ev.Source == "" {
		ev.Source = defaultSource
	}
	if ev.Category == "" {
		ev.Category = defaultCategory
	}

	ev.Fields = ensureFields(ev.Fields)
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if isJSONHostIDKey(k) {
			addField(ev.Fields, "external_host_id", jsonNamedValue(obj[k]))
			continue
		}
		if isJSONConsumedKey(k) {
			continue
		}
		flattenJSONField(ev.Fields, k, obj[k], 0)
	}
	return ev
}

func ensureFields(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func isJSONHostIDKey(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "host_id", "hostid", "host.id":
		return true
	}
	return false
}

func isJSONConsumedKey(key string) bool {
	lower := strings.ToLower(key)
	if isJSONHostIDKey(lower) {
		return true
	}
	check := func(keys []string) bool {
		for _, c := range keys {
			if strings.ToLower(c) == lower {
				return true
			}
		}
		return false
	}
	return check(jsonTimestampKeys) || check(jsonSeverityKeys) || check(jsonHostKeys) ||
		check(jsonSourceKeys) || check(jsonCategoryKeys) || check(jsonActorKeys) ||
		check(jsonSrcIPKeys) || check(jsonProcessKeys) || check(jsonMessageKeys)
}

func flattenJSONField(fields map[string]string, key string, val any, depth int) {
	if len(fields) >= MaxFieldsPerEvent && !isProvenanceKey(sanitizeFieldKey(key)) {
		if _, isMap := val.(map[string]any); !isMap {
			return
		}
	}
	switch x := val.(type) {
	case nil:
		return
	case map[string]any:
		if depth >= 4 {
			return
		}
		nested := make([]string, 0, len(x))
		for k := range x {
			nested = append(nested, k)
		}
		sort.Strings(nested)
		for _, k := range nested {
			if isJSONHostIDKey(k) {
				addField(fields, "external_host_id", jsonNamedValue(x[k]))
				continue
			}
			parent := truncateUTF8(key, MaxFieldKeyBytes)
			child := truncateUTF8(k, MaxFieldKeyBytes)
			nextKey := child
			if parent != "" {
				nextKey = truncateUTF8(parent+"."+child, MaxFieldKeyBytes)
			}
			if len(fields) >= MaxFieldsPerEvent && !isProvenanceKey(sanitizeFieldKey(nextKey)) {
				if _, isSubMap := x[k].(map[string]any); !isSubMap {
					continue
				}
			}
			flattenJSONField(fields, nextKey, x[k], depth+1)
		}
	case []any:
		b, err := json.Marshal(x)
		if err == nil {
			addField(fields, key, string(b))
		}
	default:
		addField(fields, key, jsonStringValue(x))
	}
}

func parseCanonicalData(ctx *parseContext, data []byte) error {
	trimmed := skipJSONSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		tok, err := dec.Token()
		if err != nil {
			ctx.parseError("canonical: malformed array")
			return nil
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '[' {
			ctx.parseError("canonical: expected array")
			return nil
		}
		for dec.More() {
			if ctx.full() {
				ctx.truncate("max_events")
				return nil
			}
			var evPtr *models.SecurityLogEvent
			if err := dec.Decode(&evPtr); err != nil {
				ctx.parseError("canonical: malformed array element")
				return nil
			}
			if evPtr == nil {
				ctx.parseError("canonical: null record")
				continue
			}
			if err := ctx.addEvent(*evPtr); err != nil {
				return err
			}
		}
		if !ctx.full() {
			if _, err := dec.Token(); err != nil {
				ctx.parseError("canonical: malformed array trailer")
			}
		}
		return nil
	}
	pos := 0
	for pos < len(trimmed) {
		if ctx.full() {
			ctx.truncate("max_events")
			break
		}
		end := bytes.IndexByte(trimmed[pos:], '\n')
		var line []byte
		if end < 0 {
			line = trimmed[pos:]
			pos = len(trimmed)
		} else {
			line = trimmed[pos : pos+end]
			pos += end + 1
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(line) > MaxLineBytes {
			ctx.parseError("canonical: line exceeds maximum length")
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var evPtr *models.SecurityLogEvent
		if err := dec.Decode(&evPtr); err != nil {
			ctx.parseError("canonical: malformed record")
			continue
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			ctx.parseError("canonical: trailing data after record")
			continue
		}
		if evPtr == nil {
			ctx.parseError("canonical: null record")
			continue
		}
		if err := ctx.addEvent(*evPtr); err != nil {
			return err
		}
	}
	return nil
}
