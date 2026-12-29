package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseSuricataData(ctx *parseContext, data []byte) error {
	pos := 0
	for pos < len(data) {
		if ctx.full() {
			ctx.truncate("max_events")
			break
		}
		end := bytes.IndexByte(data[pos:], '\n')
		var raw []byte
		if end < 0 {
			raw = data[pos:]
			pos = len(data)
		} else {
			raw = data[pos : pos+end]
			pos += end + 1
		}
		raw = bytes.TrimSuffix(raw, []byte("\r"))
		if len(raw) > MaxLineBytes {
			ctx.parseError("suricata: line exceeds maximum length")
			continue
		}
		line := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
		if len(line) == 0 {
			continue
		}
		if err := parseSuricataLine(ctx, line); err != nil {
			ctx.parseError(err.Error())
		}
	}
	return nil
}

func parseSuricataLine(ctx *parseContext, line []byte) error {
	obj, err := decodeSuricataObject(line)
	if err != nil {
		return errors.New("suricata: malformed JSON")
	}
	rawType, ok := lookupJSONValue(obj, "event_type")
	if !ok {
		return errors.New("suricata: missing event_type")
	}
	eventType := strings.ToLower(strings.TrimSpace(jsonStringValue(rawType)))
	if eventType == "" {
		return errors.New("suricata: missing event_type")
	}
	switch eventType {
	case "alert", "dns", "tls", "http", "flow":
	default:
		token := cleanText(eventType, 64)
		if token == "" {
			token = "unknown"
		}
		ctx.warn("suricata: skipped unsupported event_type " + token)
		return nil
	}
	return buildSuricataEvent(ctx, obj, eventType)
}

func decodeSuricataObject(line []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("not object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return obj, nil
}

func buildSuricataEvent(ctx *parseContext, obj map[string]any, eventType string) error {
	fields := make(map[string]string, 24)
	for _, key := range []string{"event_type", "flow_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto", "in_iface", "vlan", "host", "tx_id"} {
		addCuratedPath(ctx, fields, obj, key, key)
	}
	fields["event_type"] = eventType

	ts := ctx.now
	if v, ok := lookupJSONValue(obj, "timestamp"); ok {
		if parsed, ok := parseSuricataTimestamp(v, ctx.now); ok {
			ts = parsed
		}
	}
	hostname, _ := lookupJSONString(obj, "host")
	srcIP, _ := lookupJSONString(obj, "src_ip")
	severity := models.SeverityInfo
	message := "Suricata " + eventType + " event"

	switch eventType {
	case "alert":
		severity = suricataAlertSeverity(obj)
		for _, key := range []string{"alert.action", "alert.gid", "alert.signature_id", "alert.rev", "alert.signature", "alert.category", "alert.severity"} {
			addCuratedPath(ctx, fields, obj, key, key)
		}
		sig, _ := lookupJSONString(obj, "alert.signature")
		sigID, _ := lookupJSONString(obj, "alert.signature_id")
		switch {
		case sig != "":
			message = sig
		case sigID != "":
			message = "Suricata alert " + sigID
		default:
			message = "Suricata alert"
		}
	case "dns":
		for _, key := range []string{"dns.type", "dns.id", "dns.rrname", "dns.rrtype", "dns.rcode", "dns.rdata", "dns.ttl", "dns.flags", "dns.qr"} {
			addCuratedPath(ctx, fields, obj, key, key)
		}
		if v, ok := lookupJSONValue(obj, "dns.answers"); ok {
			if arr, ok := v.([]any); ok {
				addCuratedField(ctx, fields, "dns.answers_count", strconv.Itoa(len(arr)))
			}
		}
		rrname, _ := lookupJSONString(obj, "dns.rrname")
		truncated := false
		if v, ok := lookupJSONValue(obj, "dns.rrname_truncated"); ok {
			truncated = parseLooseBool(v)
		}
		if truncated {
			addCuratedField(ctx, fields, "dns_rrname_truncated", "true")
			ctx.warn("suricata: skipped DNS features for truncated rrname")
		} else if rrname != "" {
			if feats, err := ComputeDNSFeatures(rrname); err == nil {
				feats.addToFields(ctx, fields)
			} else {
				ctx.warn("suricata: invalid dns rrname: " + err.Error())
			}
		}
		dnsType, _ := lookupJSONString(obj, "dns.type")
		rrType, _ := lookupJSONString(obj, "dns.rrtype")
		parts := []string{"DNS"}
		if dnsType != "" {
			parts = append(parts, dnsType)
		}
		if rrType != "" {
			parts = append(parts, rrType)
		}
		if rrname != "" {
			parts = append(parts, rrname)
		}
		message = strings.Join(parts, " ")
	case "tls":
		for _, key := range []string{"tls.sni", "tls.version", "tls.subject", "tls.issuerdn", "tls.serial", "tls.fingerprint", "tls.notbefore", "tls.notafter", "tls.session_resumed"} {
			addCuratedPath(ctx, fields, obj, key, key)
		}
		addSuricataTLSHash(ctx, fields, obj, "tls.ja3")
		addSuricataTLSHash(ctx, fields, obj, "tls.ja3s")
		sni, _ := lookupJSONString(obj, "tls.sni")
		if sni != "" {
			message = "TLS " + sni
		} else {
			message = "TLS session"
		}
	case "http":
		for _, key := range []string{
			"http.hostname", "http.url", "http.http_user_agent", "http.user_agent",
			"http.http_content_type", "http.content_type", "http.http_method", "http.method",
			"http.protocol", "http.status", "http.length", "http.refer", "http.cookie", "http.redirect",
		} {
			addCuratedPath(ctx, fields, obj, key, key)
		}
		method, _ := lookupJSONString(obj, "http.http_method", "http.method")
		httpHost, _ := lookupJSONString(obj, "http.hostname")
		httpURL, _ := lookupJSONString(obj, "http.url")
		parts := []string{"HTTP"}
		if method != "" {
			parts = append(parts, method)
		}
		if httpHost != "" && httpURL != "" {
			parts = append(parts, httpHost+httpURL)
		} else if httpHost != "" {
			parts = append(parts, httpHost)
		} else if httpURL != "" {
			parts = append(parts, httpURL)
		}
		message = strings.Join(parts, " ")
	case "flow":
		for _, key := range []string{"pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient", "start", "end", "age", "state", "reason", "alerted", "tcp.tcp_flags", "tcp.state"} {
			addCuratedPath(ctx, fields, obj, key, "flow."+key)
			if _, exists := fields[key]; !exists {
				addCuratedPath(ctx, fields, obj, key, key)
			}
		}
		appProto, _ := lookupJSONString(obj, "app_proto")
		state, _ := lookupJSONString(obj, "flow.state", "state")
		switch {
		case appProto != "":
			message = "Flow " + appProto
		case state != "":
			message = "Flow " + state
		default:
			message = "Flow event"
		}
	}
	return ctx.addEvent(models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Category:  "suricata_" + eventType,
		Severity:  severity,
		SrcIP:     srcIP,
		Message:   message,
		Fields:    fields,
	})
}

func addCuratedPath(ctx *parseContext, fields map[string]string, obj map[string]any, fieldKey, path string) {
	v, ok := lookupJSONValue(obj, path)
	if !ok {
		return
	}
	s := suricataValueString(v)
	if strings.TrimSpace(s) == "" {
		return
	}
	addCuratedField(ctx, fields, fieldKey, s)
}

func suricataValueString(v any) string {
	switch x := v.(type) {
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			if s := suricataValueString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case map[string]any:
		raw, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		return string(raw)
	default:
		return jsonStringValue(v)
	}
}

func addSuricataTLSHash(ctx *parseContext, fields map[string]string, obj map[string]any, key string) {
	v, ok := lookupJSONValue(obj, key)
	if !ok {
		return
	}
	if m, ok := v.(map[string]any); ok {
		for _, sub := range []string{"hash", "string"} {
			if inner, ok := lookupJSONValue(m, sub); ok {
				if s := strings.TrimSpace(jsonStringValue(inner)); s != "" {
					addCuratedField(ctx, fields, key, s)
					return
				}
			}
		}
		return
	}
	if s := strings.TrimSpace(suricataValueString(v)); s != "" {
		addCuratedField(ctx, fields, key, s)
	}
}

func parseSuricataTimestamp(v any, now time.Time) (time.Time, bool) {
	if s, ok := v.(string); ok {
		raw := strings.TrimSpace(strings.ReplaceAll(s, "\x00", ""))
		for _, layout := range []string{
			"2006-01-02T15:04:05.999999999-0700",
			"2006-01-02T15:04:05-0700",
		} {
			if parsed, err := time.Parse(layout, raw); err == nil && validParsedTime(parsed) {
				return parsed.UTC(), true
			}
		}
	}
	return parseTimestampValue(v, now)
}

func suricataAlertSeverity(obj map[string]any) models.Severity {
	v, ok := lookupJSONValue(obj, "alert.severity")
	if !ok {
		return models.SeverityInfo
	}
	raw := strings.TrimSpace(jsonStringValue(v))
	if raw == "" {
		return models.SeverityInfo
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return models.SeverityInfo
	}
	switch {
	case n == 1:
		return models.SeverityCritical
	case n == 2:
		return models.SeverityHigh
	case n == 3:
		return models.SeverityMedium
	case n >= 4:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}
