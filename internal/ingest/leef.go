package ingest

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseLEEFData(ctx *parseContext, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	pos := 0
	for pos < len(data) {
		if ctx.full() {
			ctx.truncate("max_events")
			break
		}
		end := pos
		for end < len(data) && data[end] != '\n' {
			end++
		}
		raw := data[pos:end]
		if end < len(data) {
			pos = end + 1
		} else {
			pos = end
		}
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			raw = raw[:len(raw)-1]
		}
		if len(raw) > MaxLineBytes {
			ctx.parseError("leef: line exceeds maximum length")
			continue
		}
		line := string(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := parseLEEFLine(ctx, line); err != nil {
			ctx.parseError(err.Error())
		}
	}
	return nil
}

func parseLEEFLine(ctx *parseContext, line string) error {
	line = strings.TrimPrefix(line, "\uFEFF")
	idx := strings.Index(line, "LEEF:")
	if idx < 0 {
		return errors.New("leef: missing LEEF header")
	}
	var prefixTS time.Time
	prefixHost := ""
	prefixProcess := ""
	var prefixSeverity models.Severity
	if prefix := strings.TrimSpace(line[:idx]); prefix != "" {
		prefixTS, prefixHost, prefixProcess = parseSyslogPrefix(prefix, ctx.now)
		if pri, _, _, err := parsePRI(prefix); err == nil {
			prefixSeverity = syslogSeverity(pri)
		}
	}
	rest := line[idx+5:]
	parts := strings.SplitN(rest, "|", 6)
	if len(parts) < 5 {
		return errors.New("leef: malformed header fields")
	}
	version := parts[0]
	vendor := parts[1]
	product := parts[2]
	prodVersion := parts[3]
	eventID := parts[4]
	attrBody := ""
	if len(parts) == 6 {
		attrBody = parts[5]
	}

	delimiter := byte('\t')
	switch version {
	case "1.0":
	case "2.0":
		d, body, err := parseLEEF2Delimiter(attrBody)
		if err != nil {
			return err
		}
		delimiter = d
		attrBody = body
	default:
		return fmt.Errorf("leef: unsupported version %q", version)
	}

	fieldMap := map[string]string{}
	addField(fieldMap, "leef_version", version)
	addField(fieldMap, "vendor", vendor)
	addField(fieldMap, "product", product)
	addField(fieldMap, "product_version", prodVersion)
	addField(fieldMap, "event_id", eventID)

	attrs := map[string]string{}
	for _, token := range strings.Split(attrBody, string(delimiter)) {
		if token == "" {
			continue
		}
		eq := strings.IndexByte(token, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(token[:eq])
		val := strings.TrimSpace(token[eq+1:])
		if key == "" {
			continue
		}
		lowerKey := strings.ToLower(key)
		switch lowerKey {
		case "host_id", "hostid", "host.id":
			addField(fieldMap, "external_host_id", val)
			continue
		}
		if _, exists := attrs[lowerKey]; !exists {
			attrs[lowerKey] = val
		}
		addField(fieldMap, key, val)
	}

	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(attrs[k]); v != "" {
				return v
			}
		}
		return ""
	}

	ts := time.Time{}
	if v := pick("devtime", "rt", "timestamp", "end", "time"); v != "" {
		if parsed, ok := parseTimestampString(v, ctx.now); ok {
			ts = parsed
		}
	}
	if ts.IsZero() {
		ts = prefixTS
	}
	if ts.IsZero() {
		ts = ctx.now
	}
	sev := normalizeSeverity(pick("severity"))
	if pick("severity") == "" && prefixSeverity != "" {
		sev = prefixSeverity
	}
	hostname := pick("hostname", "shost", "dhost", "host")
	if hostname == "" {
		hostname = prefixHost
	}
	process := pick("process", "proc", "sproc", "dproc")
	if process == "" {
		process = prefixProcess
	}
	msg := pick("msg", "message")
	if msg == "" {
		msg = eventID
	}
	ev := models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  sev,
		Actor:     pick("user", "username", "suser", "usrname", "duser"),
		SrcIP:     pick("src", "src_ip", "sourceip"),
		Process:   process,
		Message:   msg,
		Fields:    fieldMap,
	}
	return ctx.addEvent(ev)
}

func parseLEEF2Delimiter(attrBody string) (byte, string, error) {
	if attrBody == "" {
		return '\t', "", nil
	}
	lower := strings.ToLower(attrBody)
	if strings.HasPrefix(lower, "0x") || strings.HasPrefix(lower, "x") {
		pipe := strings.IndexByte(attrBody, '|')
		if pipe > 0 {
			token := attrBody[:pipe]
			hexPart := token
			if strings.HasPrefix(lower, "0x") {
				hexPart = token[2:]
			} else {
				hexPart = token[1:]
			}
			if len(hexPart) > 0 {
				if v, err := strconv.ParseUint(hexPart, 16, 8); err == nil {
					return byte(v), attrBody[pipe+1:], nil
				}
			}
		}
	}
	if len(attrBody) >= 2 && attrBody[1] == '|' {
		return attrBody[0], attrBody[2:], nil
	}
	if attrBody[0] == '|' {
		return '\t', attrBody[1:], nil
	}
	return '\t', attrBody, nil
}
