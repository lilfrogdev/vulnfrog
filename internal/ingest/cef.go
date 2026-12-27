package ingest

import (
	"errors"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseCEFData(ctx *parseContext, data []byte) error {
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
			ctx.parseError("cef: line exceeds maximum length")
			continue
		}
		line := string(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := parseCEFLine(ctx, line); err != nil {
			ctx.parseError(err.Error())
		}
	}
	return nil
}

func parseCEFLine(ctx *parseContext, line string) error {
	line = strings.TrimPrefix(line, "\uFEFF")
	idx := strings.Index(line, "CEF:")
	if idx < 0 {
		return errors.New("cef: missing CEF header")
	}
	var prefixTS time.Time
	prefixHost := ""
	prefixProcess := ""
	if prefix := strings.TrimSpace(line[:idx]); prefix != "" {
		prefixTS, prefixHost, prefixProcess = parseSyslogPrefix(prefix, ctx.now)
	}
	rest := line[idx+4:]
	fields, extension, err := splitCEFHeader(rest)
	if err != nil {
		return err
	}
	pairs, err := parseCEFExtension(extension)
	if err != nil {
		return err
	}

	version := fields[0]
	vendor := fields[1]
	product := fields[2]
	prodVersion := fields[3]
	signatureID := fields[4]
	name := fields[5]
	sevRaw := fields[6]

	ext := map[string]string{}
	extOrder := make([]string, 0, len(pairs))
	fieldMap := map[string]string{}
	addField(fieldMap, "cef_version", version)
	addField(fieldMap, "device_vendor", vendor)
	addField(fieldMap, "device_product", product)
	addField(fieldMap, "device_version", prodVersion)
	addField(fieldMap, "signature_id", signatureID)
	if name != "" {
		addField(fieldMap, "name", name)
	}
	if sevRaw != "" {
		addField(fieldMap, "cef_severity", sevRaw)
	}

	for _, p := range pairs {
		lowerKey := strings.ToLower(strings.TrimSpace(p[0]))
		switch lowerKey {
		case "host_id", "hostid", "host.id":
			addField(fieldMap, "external_host_id", p[1])
			continue
		}
		if _, ok := ext[lowerKey]; !ok {
			ext[lowerKey] = p[1]
			extOrder = append(extOrder, lowerKey)
		}
		addField(fieldMap, p[0], p[1])
	}
	_ = extOrder

	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(ext[k]); v != "" {
				return v
			}
		}
		return ""
	}

	ts := time.Time{}
	if rt := pick("rt", "devicereceipttime", "end"); rt != "" {
		if parsed, ok := parseTimestampString(rt, ctx.now); ok {
			ts = parsed
		}
	}
	if ts.IsZero() {
		ts = prefixTS
	}
	if ts.IsZero() {
		ts = ctx.now
	}

	hostname := pick("shost", "dhost", "dvchost")
	if hostname == "" {
		hostname = prefixHost
	}
	actor := pick("suser", "duser")
	process := pick("sproc", "dproc")
	if process == "" {
		process = prefixProcess
	}
	msg := ext["msg"]
	if msg == "" {
		msg = name
	}
	ev := models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  normalizeSeverity(sevRaw),
		Actor:     actor,
		SrcIP:     pick("src"),
		Process:   process,
		Message:   msg,
		Fields:    fieldMap,
	}
	return ctx.addEvent(ev)
}

func splitCEFHeader(rest string) ([]string, string, error) {
	const wantPipes = 7
	fields := make([]string, 0, 7)
	var cur strings.Builder
	pipes := 0
	i := 0
	for i < len(rest) {
		c := rest[i]
		if c == '\\' && i+1 < len(rest) {
			next := rest[i+1]
			switch next {
			case '|', '\\':
				cur.WriteByte(next)
				i += 2
				continue
			default:
				cur.WriteByte(c)
				cur.WriteByte(next)
				i += 2
				continue
			}
		}
		if c == '|' {
			pipes++
			if pipes == wantPipes {
				fields = append(fields, cur.String())
				return fields, rest[i+1:], nil
			}
			fields = append(fields, cur.String())
			cur.Reset()
			i++
			continue
		}
		cur.WriteByte(c)
		i++
	}
	if pipes != wantPipes-1 {
		return nil, "", errors.New("cef: malformed header fields")
	}
	fields = append(fields, cur.String())
	return fields, "", nil
}

func parseCEFExtension(ext string) ([][2]string, error) {
	var pairs [][2]string
	i := 0
	n := len(ext)
	for i < n {
		for i < n && (ext[i] == ' ' || ext[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		keyStart := i
		for i < n && ext[i] != '=' && ext[i] != ' ' && ext[i] != '\t' {
			i++
		}
		if i >= n || ext[i] != '=' || i == keyStart {
			return nil, errors.New("cef: malformed extension pair")
		}
		key := ext[keyStart:i]
		i++
		var vb strings.Builder
		for i < n {
			c := ext[i]
			if c == '\\' {
				if i+1 < n {
					next := ext[i+1]
					switch next {
					case '=':
						vb.WriteByte('=')
					case 'n':
						vb.WriteByte('\n')
					case 'r':
						vb.WriteByte('\r')
					case '\\':
						vb.WriteByte('\\')
					case '|':
						vb.WriteByte('|')
					case ' ':
						vb.WriteByte(' ')
					default:
						vb.WriteByte('\\')
						vb.WriteByte(next)
					}
					i += 2
					continue
				}
				vb.WriteByte('\\')
				i++
				continue
			}
			if c == ' ' || c == '\t' {
				j := i
				for j < n && (ext[j] == ' ' || ext[j] == '\t') {
					j++
				}
				if isCEFKeyStart(ext, j) {
					break
				}
				vb.WriteString(ext[i:j])
				i = j
				continue
			}
			vb.WriteByte(c)
			i++
		}
		pairs = append(pairs, [2]string{key, strings.TrimRight(vb.String(), " \t")})
		for i < n && (ext[i] == ' ' || ext[i] == '\t') {
			i++
		}
		if i < n && !isCEFKeyStart(ext, i) {
			return nil, errors.New("cef: malformed extension trailer")
		}
	}
	return pairs, nil
}

func isCEFKeyStart(s string, start int) bool {
	if start >= len(s) {
		return false
	}
	i := start
	for i < len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' {
			i++
			continue
		}
		break
	}
	return i > start && i < len(s) && s[i] == '='
}
