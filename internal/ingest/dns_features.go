package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var (
	errEmptyDNSQName   = errors.New("dns: empty qname")
	errDNSQNameTooLong = errors.New("dns: qname exceeds 253 bytes")
	errDNSLabelTooLong = errors.New("dns: label exceeds 63 bytes")
	errDNSEmptyLabel   = errors.New("dns: empty label")
)

type DNSFeatures struct {
	QName             string `json:"dns_qname"`
	TLD               string `json:"dns_tld"`
	LabelCount        int    `json:"dns_label_count"`
	MaxLabelLen       int    `json:"dns_max_label_len"`
	TotalLen          int    `json:"dns_total_len"`
	DigitRatioPct     int    `json:"dns_digit_ratio_pct"`
	ConsonantRatioPct int    `json:"dns_consonant_ratio_pct"`
	LooksBase32OrHex  bool   `json:"dns_looks_base32_or_hex"`
}

func ComputeDNSFeatures(rawQName string) (DNSFeatures, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, rawQName)
	cleaned = strings.TrimSpace(cleaned)
	var b strings.Builder
	b.Grow(len(cleaned))
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	qname := strings.TrimRight(b.String(), ".")
	if qname == "" {
		return DNSFeatures{}, errEmptyDNSQName
	}
	if len(qname) > 253 {
		return DNSFeatures{}, errDNSQNameTooLong
	}
	labels := strings.Split(qname, ".")
	maxLabelLen := 0
	for _, label := range labels {
		if label == "" {
			return DNSFeatures{}, errDNSEmptyLabel
		}
		if len(label) > 63 {
			return DNSFeatures{}, errDNSLabelTooLong
		}
		if len(label) > maxLabelLen {
			maxLabelLen = len(label)
		}
	}
	digits := 0
	consonants := 0
	for i := 0; i < len(qname); i++ {
		c := qname[i]
		if c >= '0' && c <= '9' {
			digits++
			continue
		}
		if c >= 'a' && c <= 'z' {
			switch c {
			case 'a', 'e', 'i', 'o', 'u':
			default:
				consonants++
			}
		}
	}
	looks := false
	checkLabels := labels
	if len(checkLabels) > 1 {
		checkLabels = checkLabels[:len(checkLabels)-1]
	}
	for _, label := range checkLabels {
		if labelLooksBase32OrHex(label) {
			looks = true
			break
		}
	}
	return DNSFeatures{
		QName:             qname,
		TLD:               labels[len(labels)-1],
		LabelCount:        len(labels),
		MaxLabelLen:       maxLabelLen,
		TotalLen:          len(qname),
		DigitRatioPct:     percentRounded(digits, len(qname)),
		ConsonantRatioPct: percentRounded(consonants, len(qname)),
		LooksBase32OrHex:  looks,
	}, nil
}

func percentRounded(part, total int) int {
	if total <= 0 || part <= 0 {
		return 0
	}
	pct := (part*100 + total/2) / total
	if pct > 100 {
		pct = 100
	}
	return pct
}

func labelLooksBase32OrHex(label string) bool {
	if len(label) >= 12 {
		hexLike := true
		hasDigit := false
		hasHexLetter := false
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
				continue
			}
			if c >= 'a' && c <= 'f' {
				hasHexLetter = true
				continue
			}
			hexLike = false
			break
		}
		if hexLike && hasDigit && hasHexLetter {
			return true
		}
	}
	if len(label) >= 16 {
		base32Like := true
		has27 := false
		hasLetter := false
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= '2' && c <= '7' {
				has27 = true
				continue
			}
			if c >= 'a' && c <= 'z' {
				hasLetter = true
				continue
			}
			base32Like = false
			break
		}
		if base32Like && has27 && hasLetter {
			return true
		}
	}
	return false
}

func (f DNSFeatures) addToFields(ctx *parseContext, fields map[string]string) {
	addCuratedField(ctx, fields, "dns_qname", f.QName)
	addCuratedField(ctx, fields, "dns_tld", f.TLD)
	addCuratedField(ctx, fields, "dns_label_count", strconv.Itoa(f.LabelCount))
	addCuratedField(ctx, fields, "dns_max_label_len", strconv.Itoa(f.MaxLabelLen))
	addCuratedField(ctx, fields, "dns_total_len", strconv.Itoa(f.TotalLen))
	addCuratedField(ctx, fields, "dns_digit_ratio_pct", strconv.Itoa(f.DigitRatioPct))
	addCuratedField(ctx, fields, "dns_consonant_ratio_pct", strconv.Itoa(f.ConsonantRatioPct))
	addCuratedField(ctx, fields, "dns_looks_base32_or_hex", strconv.FormatBool(f.LooksBase32OrHex))
}

func addCuratedField(ctx *parseContext, fields map[string]string, key, value string) {
	if value == "" || len(fields) >= MaxFieldsPerEvent-2 {
		return
	}
	if len(value) > MaxFieldValueBytes {
		ctx.warn(string(ctx.format) + ": field value exceeds maximum length")
	}
	addField(fields, key, value)
}

func parseDNSData(ctx *parseContext, data []byte) error {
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
			ctx.parseError("dns: line exceeds maximum length")
			continue
		}
		line := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
		if line == "" {
			continue
		}
		if err := parseDNSLine(ctx, line); err != nil {
			ctx.parseError(err.Error())
		}
	}
	return nil
}

func parseDNSLine(ctx *parseContext, line string) error {
	jsonPart := stripCoreDNSPrefix(line)
	if !strings.HasPrefix(jsonPart, "{") {
		return errors.New("dns: malformed record")
	}
	obj, err := decodeJSONObject([]byte(jsonPart))
	if err != nil {
		return errors.New("dns: malformed record")
	}
	if isSystemdResolvedRecord(obj) {
		return parseSystemdResolvedRecord(ctx, obj)
	}
	if _, ok := lookupJSONValue(obj, "QH"); ok {
		return parseAdGuardRecord(ctx, obj)
	}
	if msg, ok := lookupJSONString(obj, "MESSAGE", "message", "log"); ok {
		inner := stripCoreDNSPrefix(strings.TrimSpace(msg))
		if strings.HasPrefix(inner, "{") {
			if parsed, err := decodeJSONObject([]byte(inner)); err == nil {
				if _, hasQH := lookupJSONValue(parsed, "QH"); !hasQH {
					return parseCoreDNSRecord(ctx, parsed, obj)
				}
			}
		}
	}
	if isCoreDNSRecord(obj) {
		return parseCoreDNSRecord(ctx, obj, nil)
	}
	return errors.New("dns: unsupported record")
}

func stripCoreDNSPrefix(line string) string {
	s := strings.TrimSpace(line)
	if strings.HasPrefix(s, "[") {
		if idx := strings.IndexByte(s, ']'); idx > 0 {
			rest := strings.TrimSpace(s[idx+1:])
			if strings.HasPrefix(rest, "{") {
				return rest
			}
		}
	}
	return s
}

func isSystemdResolvedRecord(obj map[string]any) bool {
	ident := strings.ToLower(jsonStringValue(obj["SYSLOG_IDENTIFIER"])) + " " +
		strings.ToLower(jsonStringValue(obj["_SYSTEMD_UNIT"]))
	if strings.Contains(ident, "systemd-resolved") {
		return true
	}
	msg := strings.TrimSpace(jsonStringValue(obj["MESSAGE"]))
	return strings.HasPrefix(msg, "Regular transaction ") || strings.HasPrefix(msg, "Looking up RR for ")
}

func isCoreDNSRecord(obj map[string]any) bool {
	for _, key := range []string{"name", "qname", "question", "remote", "client_ip", "src_ip", "rcode", "qtype"} {
		if _, ok := lookupJSONValue(obj, key); ok {
			return true
		}
	}
	return false
}

func lookupJSONString(obj map[string]any, keys ...string) (string, bool) {
	for _, key := range keys {
		if v, ok := lookupJSONValue(obj, key); ok {
			s := strings.TrimSpace(jsonStringValue(v))
			if s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func parseAdGuardRecord(ctx *parseContext, obj map[string]any) error {
	qnameRaw, ok := lookupJSONString(obj, "QH")
	if !ok {
		return errors.New("dns: adguard record missing QH")
	}
	feats, err := ComputeDNSFeatures(qnameRaw)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	fields := make(map[string]string, 16)
	feats.addToFields(ctx, fields)
	if v, ok := lookupJSONString(obj, "QT"); ok {
		addCuratedField(ctx, fields, "dns_qtype", v)
	}
	if v, ok := lookupJSONString(obj, "QC"); ok {
		addCuratedField(ctx, fields, "dns_qclass", v)
	}
	if v, ok := lookupJSONString(obj, "CP"); ok {
		addCuratedField(ctx, fields, "dns_client_proto", v)
	}
	srcIP := ""
	if v, ok := lookupJSONString(obj, "IP"); ok {
		srcIP = v
		addCuratedField(ctx, fields, "dns_client_ip", v)
	}
	if v, ok := lookupJSONString(obj, "Upstream"); ok {
		addCuratedField(ctx, fields, "dns_upstream", v)
	}
	if v, ok := lookupJSONString(obj, "CID"); ok {
		addCuratedField(ctx, fields, "dns_client_id", v)
	}
	if v, ok := lookupJSONValue(obj, "Elapsed"); ok {
		raw := strings.TrimSpace(jsonStringValue(v))
		if raw != "" {
			addCuratedField(ctx, fields, "dns_elapsed_ns", raw)
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
				addCuratedField(ctx, fields, "dns_elapsed_ms", strconv.FormatFloat(float64(n)/1e6, 'f', -1, 64))
			}
		}
	}
	if v, ok := lookupJSONValue(obj, "Cached"); ok {
		addCuratedField(ctx, fields, "dns_cached", strconv.FormatBool(parseLooseBool(v)))
	}
	filtered := false
	if v, ok := lookupJSONValue(obj, "Result"); ok {
		if result, isMap := v.(map[string]any); isMap {
			if fv, hasFiltered := lookupJSONValue(result, "IsFiltered"); hasFiltered {
				filtered = parseLooseBool(fv)
			}
			addCuratedField(ctx, fields, "dns_filtered", strconv.FormatBool(filtered))
			if rv, hasReason := lookupJSONValue(result, "Reason"); hasReason {
				addCuratedField(ctx, fields, "dns_filter_reason", strings.TrimSpace(jsonStringValue(rv)))
			}
		}
	}
	if v, ok := lookupJSONString(obj, "Status"); ok {
		addCuratedField(ctx, fields, "dns_rcode", v)
	}
	ts := ctx.now
	if v, ok := lookupJSONValue(obj, "T"); ok {
		if parsed, ok := parseTimestampValue(v, ctx.now); ok {
			ts = parsed
		}
	}
	msg := "DNS query " + feats.QName
	if qtype, ok := fields["dns_qtype"]; ok && qtype != "" {
		msg += " " + qtype
	}
	if filtered {
		msg += " filtered"
	}
	return ctx.addEvent(models.SecurityLogEvent{
		Timestamp: ts,
		Severity:  models.SeverityInfo,
		SrcIP:     srcIP,
		Message:   msg,
		Fields:    fields,
	})
}

func parseLooseBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(x))
		return err == nil && b
	case json.Number:
		f, err := x.Float64()
		return err == nil && f != 0
	}
	return false
}

func parseSystemdResolvedRecord(ctx *parseContext, obj map[string]any) error {
	msg, ok := lookupJSONString(obj, "MESSAGE")
	if !ok {
		return nil
	}
	qname, qclass, qtype, txID, txState, recognized := parseSystemdMessage(msg)
	if !recognized {
		return nil
	}
	feats, err := ComputeDNSFeatures(qname)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	fields := make(map[string]string, 16)
	feats.addToFields(ctx, fields)
	if qclass != "" {
		addCuratedField(ctx, fields, "dns_qclass", qclass)
	}
	if qtype != "" {
		addCuratedField(ctx, fields, "dns_qtype", qtype)
	}
	if txID != "" {
		addCuratedField(ctx, fields, "dns_transaction_id", txID)
	}
	if txState != "" {
		addCuratedField(ctx, fields, "dns_transaction_state", txState)
	}
	if v, ok := lookupJSONString(obj, "_PID"); ok {
		addCuratedField(ctx, fields, "proc_id", v)
	}
	if v, ok := lookupJSONString(obj, "SYSLOG_IDENTIFIER"); ok {
		addCuratedField(ctx, fields, "syslog_identifier", v)
	}
	if v, ok := lookupJSONString(obj, "_SYSTEMD_UNIT"); ok {
		addCuratedField(ctx, fields, "systemd_unit", v)
	}
	ts := ctx.now
	if v, ok := lookupJSONValue(obj, "__REALTIME_TIMESTAMP"); ok {
		if parsed, ok := parseTimestampValue(v, ctx.now); ok {
			ts = parsed
		}
	} else if v, ok := lookupJSONValue(obj, "_SOURCE_REALTIME_TIMESTAMP"); ok {
		if parsed, ok := parseTimestampValue(v, ctx.now); ok {
			ts = parsed
		}
	}
	hostname, _ := lookupJSONString(obj, "_HOSTNAME")
	process, _ := lookupJSONString(obj, "SYSLOG_IDENTIFIER")
	if process == "" {
		process, _ = lookupJSONString(obj, "_SYSTEMD_UNIT")
	}
	return ctx.addEvent(models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  models.SeverityInfo,
		Process:   process,
		Message:   msg,
		Fields:    fields,
	})
}

func parseSystemdMessage(msg string) (qname, qclass, qtype, txID, txState string, ok bool) {
	if strings.HasPrefix(msg, "Regular transaction ") {
		rest := msg[len("Regular transaction "):]
		sp := strings.IndexByte(rest, ' ')
		if sp <= 0 {
			return "", "", "", "", "", false
		}
		txID = strings.TrimSpace(rest[:sp])
		rest = rest[sp+1:]
		const marker = "for <"
		fi := strings.Index(rest, marker)
		if fi < 0 {
			return "", "", "", "", "", false
		}
		after := rest[fi+len(marker):]
		gt := strings.IndexByte(after, '>')
		if gt < 0 {
			return "", "", "", "", "", false
		}
		tokens := strings.Fields(strings.TrimSpace(after[:gt]))
		if len(tokens) < 3 {
			return "", "", "", "", "", false
		}
		qname = trimDNSMessageToken(tokens[0])
		qclass = trimDNSMessageToken(tokens[1])
		qtype = trimDNSMessageToken(tokens[2])
		if qname == "" {
			return "", "", "", "", "", false
		}
		if state, found := extractTransactionState(after[gt+1:]); found {
			txState = state
		}
		return qname, qclass, qtype, txID, txState, true
	}
	const lookupPrefix = "Looking up RR for "
	if strings.HasPrefix(msg, lookupPrefix) {
		tokens := strings.Fields(strings.TrimSpace(msg[len(lookupPrefix):]))
		if len(tokens) < 3 {
			return "", "", "", "", "", false
		}
		qname = trimDNSMessageToken(tokens[0])
		qclass = trimDNSMessageToken(tokens[1])
		qtype = trimDNSMessageToken(tokens[2])
		if qname == "" {
			return "", "", "", "", "", false
		}
		return qname, qclass, qtype, "", "", true
	}
	return "", "", "", "", "", false
}

func extractTransactionState(tail string) (string, bool) {
	const marker = "complete with <"
	idx := strings.Index(tail, marker)
	if idx < 0 {
		return "", false
	}
	rest := tail[idx+len(marker):]
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		end = strings.IndexAny(rest, " \t")
		if end < 0 {
			end = len(rest)
		}
	}
	state := trimDNSMessageToken(rest[:end])
	if state == "" {
		return "", false
	}
	return state, true
}

func trimDNSMessageToken(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), ".,;>)")
}

func parseCoreDNSRecord(ctx *parseContext, obj map[string]any, wrapper map[string]any) error {
	qname, qclass, qtype := "", "", ""
	if v, ok := lookupJSONString(obj, "name"); ok {
		qname = v
	}
	if qname == "" {
		if v, ok := lookupJSONString(obj, "qname"); ok {
			qname = v
		}
	}
	if qname == "" {
		if v, ok := lookupJSONValue(obj, "question"); ok {
			qname, qclass, qtype = parseCoreDNSQuestion(v)
		}
	}
	if qname == "" {
		return errors.New("dns: coredns record missing qname")
	}
	if v, ok := lookupJSONString(obj, "class"); ok {
		qclass = v
	}
	if v, ok := lookupJSONString(obj, "type", "qtype"); ok {
		qtype = v
	}
	rcode, _ := lookupJSONString(obj, "rcode")
	proto, _ := lookupJSONString(obj, "proto")
	remote, ok := lookupJSONString(obj, "remote", "client_ip", "src_ip")
	if !ok && wrapper != nil {
		remote, _ = lookupJSONString(wrapper, "remote", "client_ip", "src_ip")
	}
	remote = stripHostPort(remote)
	feats, err := ComputeDNSFeatures(qname)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	fields := make(map[string]string, 18)
	feats.addToFields(ctx, fields)
	if qtype != "" {
		addCuratedField(ctx, fields, "dns_qtype", qtype)
	}
	if qclass != "" {
		addCuratedField(ctx, fields, "dns_qclass", qclass)
	}
	if rcode != "" {
		addCuratedField(ctx, fields, "dns_rcode", rcode)
	}
	if proto != "" {
		addCuratedField(ctx, fields, "dns_client_proto", proto)
	}
	if remote != "" {
		addCuratedField(ctx, fields, "dns_client_ip", remote)
	}
	if v, ok := lookupJSONString(obj, "size"); ok {
		addCuratedField(ctx, fields, "dns_request_size", v)
	}
	if v, ok := lookupJSONString(obj, "rsize"); ok {
		addCuratedField(ctx, fields, "dns_response_size", v)
	}
	if v, ok := lookupJSONString(obj, "duration"); ok {
		addCuratedField(ctx, fields, "dns_duration", v)
	}
	ts := time.Time{}
	for _, key := range []string{"time", "ts", "@timestamp", "__REALTIME_TIMESTAMP", "timestamp"} {
		if v, ok := lookupJSONValue(obj, key); ok {
			if parsed, ok := parseTimestampValue(v, ctx.now); ok {
				ts = parsed
				break
			}
		}
	}
	if ts.IsZero() && wrapper != nil {
		for _, key := range []string{"time", "ts", "@timestamp", "__REALTIME_TIMESTAMP", "timestamp"} {
			if v, ok := lookupJSONValue(wrapper, key); ok {
				if parsed, ok := parseTimestampValue(v, ctx.now); ok {
					ts = parsed
					break
				}
			}
		}
	}
	if ts.IsZero() {
		ts = ctx.now
	}
	hostname, _ := lookupJSONString(obj, "_HOSTNAME", "host", "hostname")
	if hostname == "" && wrapper != nil {
		hostname, _ = lookupJSONString(wrapper, "_HOSTNAME", "host", "hostname")
	}
	process, _ := lookupJSONString(obj, "SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT")
	if process == "" && wrapper != nil {
		process, _ = lookupJSONString(wrapper, "SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT")
	}
	msg := "DNS query " + feats.QName
	if qtype != "" {
		msg += " " + qtype
	}
	return ctx.addEvent(models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  models.SeverityInfo,
		SrcIP:     remote,
		Process:   process,
		Message:   msg,
		Fields:    fields,
	})
}

func parseCoreDNSQuestion(v any) (qname, qclass, qtype string) {
	switch x := v.(type) {
	case string:
		tokens := strings.Fields(strings.TrimSpace(x))
		if len(tokens) == 0 {
			return "", "", ""
		}
		qname = trimDNSMessageToken(tokens[0])
		if len(tokens) >= 3 {
			qclass = trimDNSMessageToken(tokens[1])
			qtype = trimDNSMessageToken(tokens[2])
		} else if len(tokens) == 2 {
			qtype = trimDNSMessageToken(tokens[1])
		}
	case map[string]any:
		qname, _ = lookupJSONString(x, "name", "qname")
		qclass, _ = lookupJSONString(x, "class")
		qtype, _ = lookupJSONString(x, "type", "qtype")
	}
	return qname, qclass, qtype
}

func stripHostPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) > 2 {
		return s[1 : len(s)-1]
	}
	return s
}
