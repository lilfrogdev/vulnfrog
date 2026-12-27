package ingest

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func parseSyslogData(ctx *parseContext, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	pos := 0
	for pos < len(data) {
		if ctx.full() {
			ctx.truncate("max_events")
			break
		}
		for pos < len(data) && (data[pos] == '\n' || data[pos] == '\r') {
			pos++
		}
		if pos >= len(data) {
			break
		}
		if isOctetStart(data[pos:]) {
			n, adv, ok := parseOctetHeader(data[pos:])
			if !ok {
				ctx.parseError("syslog: invalid octet count")
				break
			}
			pos += adv
			if n > MaxLineBytes {
				ctx.parseError("syslog: octet frame exceeds maximum length")
				if n > len(data)-pos {
					break
				}
				pos += n
				continue
			}
			if n > len(data)-pos {
				ctx.parseError("syslog: octet count exceeds available bytes")
				break
			}
			frame := string(data[pos : pos+n])
			pos += n
			frame = strings.TrimSuffix(frame, "\n")
			frame = strings.TrimSuffix(frame, "\r")
			if err := parseSyslogLine(ctx, frame); err != nil {
				ctx.parseError(err.Error())
			}
			continue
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
			ctx.parseError("syslog: line exceeds maximum length")
			continue
		}
		line := string(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := parseSyslogLine(ctx, line); err != nil {
			ctx.parseError(err.Error())
		}
	}
	return nil
}

func isOctetStart(b []byte) bool {
	if len(b) == 0 || b[0] < '0' || b[0] > '9' {
		return false
	}
	for i := 1; i < len(b); i++ {
		if b[i] >= '0' && b[i] <= '9' {
			continue
		}
		return b[i] == ' '
	}
	return false
}

func parseOctetHeader(b []byte) (int, int, bool) {
	i := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(b) || b[i] != ' ' {
		return 0, 0, false
	}
	n, err := strconv.ParseInt(string(b[:i]), 10, 64)
	if err != nil || n <= 0 || n > math.MaxInt32 {
		return 0, 0, false
	}
	return int(n), i + 1, true
}

func parsePRI(s string) (int, int, string, error) {
	if !strings.HasPrefix(s, "<") {
		return 0, 0, "", errors.New("syslog: missing PRI")
	}
	end := strings.IndexByte(s, '>')
	if end <= 1 || end > 4 {
		return 0, 0, "", errors.New("syslog: malformed PRI")
	}
	for i := 1; i < end; i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, 0, "", errors.New("syslog: malformed PRI")
		}
	}
	pri, err := strconv.Atoi(s[1:end])
	if err != nil || pri < 0 || pri > 191 {
		return 0, 0, "", errors.New("syslog: PRI out of range")
	}
	return pri, end + 1, s[end+1:], nil
}

func parseSyslogLine(ctx *parseContext, raw string) error {
	raw = strings.TrimPrefix(raw, "\uFEFF")
	if raw == "" {
		return errors.New("syslog: empty message")
	}
	pri, _, rest, err := parsePRI(raw)
	if err != nil {
		return err
	}
	if rest == "" {
		return errors.New("syslog: missing header")
	}
	if rest[0] >= '0' && rest[0] <= '9' {
		verEnd := strings.IndexByte(rest, ' ')
		if verEnd <= 0 {
			return errors.New("syslog: malformed version")
		}
		version := rest[:verEnd]
		if version != "1" {
			return fmt.Errorf("syslog: unsupported version %q", version)
		}
		return parseRFC5424(ctx, pri, rest[verEnd+1:])
	}
	return parseRFC3164(ctx, pri, rest)
}

func nextSPToken(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], s[idx+1:], true
}

func parseRFC5424(ctx *parseContext, pri int, rest string) error {
	tsTok, rem, ok := nextSPToken(rest)
	if !ok {
		return errors.New("syslog: truncated RFC5424 timestamp")
	}
	hostTok, rem, ok := nextSPToken(rem)
	if !ok {
		return errors.New("syslog: truncated RFC5424 hostname")
	}
	appTok, rem, ok := nextSPToken(rem)
	if !ok {
		return errors.New("syslog: truncated RFC5424 app name")
	}
	procTok, rem, ok := nextSPToken(rem)
	if !ok {
		return errors.New("syslog: truncated RFC5424 procid")
	}
	msgIDTok, rem, ok := nextSPToken(rem)
	if !ok {
		return errors.New("syslog: truncated RFC5424 msgid")
	}
	if rem == "" {
		return errors.New("syslog: missing structured data")
	}

	var ts time.Time
	if tsTok != "-" {
		parsed, ok := parseTimestampString(tsTok, ctx.now)
		if !ok {
			return errors.New("syslog: invalid RFC5424 timestamp")
		}
		ts = parsed
	} else {
		ts = ctx.now
	}

	fields := map[string]string{}
	addField(fields, "facility", strconv.Itoa(pri/8))
	addField(fields, "priority", strconv.Itoa(pri%8))
	if appTok != "-" && appTok != "" {
		addField(fields, "app_name", appTok)
	}
	if procTok != "-" && procTok != "" {
		addField(fields, "proc_id", procTok)
	}
	if msgIDTok != "-" && msgIDTok != "" {
		addField(fields, "msg_id", msgIDTok)
	}

	msg := ""
	if strings.HasPrefix(rem, "-") {
		after := rem[1:]
		if after == "" {
			rem = ""
		} else if after[0] == ' ' {
			msg = after[1:]
		} else {
			return errors.New("syslog: malformed nil structured data")
		}
	} else if strings.HasPrefix(rem, "[") {
		for strings.HasPrefix(rem, "[") {
			next, err := parseSDElement(rem, fields)
			if err != nil {
				return err
			}
			rem = next
		}
		if rem != "" {
			if rem[0] != ' ' {
				return errors.New("syslog: malformed structured data trailer")
			}
			msg = rem[1:]
		}
	} else {
		return errors.New("syslog: invalid structured data")
	}
	msg = strings.TrimPrefix(msg, "\uFEFF")

	hostname := ""
	if hostTok != "-" {
		hostname = hostTok
	}
	proc := ""
	if appTok != "-" {
		proc = appTok
	}
	ev := models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  syslogSeverity(pri),
		Process:   proc,
		Message:   msg,
		Fields:    fields,
	}
	return ctx.addEvent(ev)
}

func parseSDElement(s string, fields map[string]string) (string, error) {
	if len(s) < 2 || s[0] != '[' {
		return "", errors.New("syslog: malformed SD element")
	}
	i := 1
	start := i
	for i < len(s) && s[i] != ' ' && s[i] != ']' {
		if s[i] == '=' || s[i] == '"' {
			return "", errors.New("syslog: invalid SD-ID")
		}
		i++
	}
	if i == start {
		return "", errors.New("syslog: empty SD-ID")
	}
	boundedID := truncateUTF8(s[start:i], MaxFieldKeyBytes)
	for {
		if i >= len(s) {
			return "", errors.New("syslog: unterminated SD element")
		}
		if s[i] == ']' {
			return s[i+1:], nil
		}
		if s[i] != ' ' {
			return "", errors.New("syslog: malformed SD separator")
		}
		i++
		pStart := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != ']' {
			if s[i] == '"' {
				return "", errors.New("syslog: invalid SD param name")
			}
			i++
		}
		if i == pStart || i >= len(s) || s[i] != '=' {
			return "", errors.New("syslog: malformed SD param name")
		}
		collect := fields != nil && len(fields) < MaxFieldsPerEvent
		boundedName := ""
		if collect {
			boundedName = truncateUTF8(s[pStart:i], MaxFieldKeyBytes)
		}
		i++
		if i >= len(s) || s[i] != '"' {
			return "", errors.New("syslog: missing SD param quote")
		}
		i++
		var val strings.Builder
		closed := false
		for i < len(s) {
			c := s[i]
			if c == '\\' {
				if i+1 >= len(s) {
					return "", errors.New("syslog: dangling SD escape")
				}
				if collect {
					next := s[i+1]
					switch next {
					case '"', '\\', ']':
						val.WriteByte(next)
					default:
						val.WriteByte('\\')
						val.WriteByte(next)
					}
				}
				i += 2
				continue
			}
			if c == '"' {
				i++
				closed = true
				break
			}
			if collect {
				val.WriteByte(c)
			}
			i++
		}
		if !closed {
			return "", errors.New("syslog: unterminated SD param value")
		}
		if collect {
			addField(fields, "sd."+boundedID+"."+boundedName, val.String())
		}
		if i >= len(s) || (s[i] != ' ' && s[i] != ']') {
			return "", errors.New("syslog: malformed SD param trailer")
		}
	}
}

var syslogMonths = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March,
	"Apr": time.April, "May": time.May, "Jun": time.June,
	"Jul": time.July, "Aug": time.August, "Sep": time.September,
	"Oct": time.October, "Nov": time.November, "Dec": time.December,
}

func parseRFC3164Timestamp(s string, now time.Time) (time.Time, int, bool) {
	if len(s) < 15 {
		return time.Time{}, 0, false
	}
	mon, ok := syslogMonths[s[0:3]]
	if !ok || s[3] != ' ' || s[6] != ' ' {
		return time.Time{}, 0, false
	}
	dayStr := strings.TrimSpace(s[4:6])
	day, err := strconv.Atoi(dayStr)
	if err != nil || day < 1 || day > 31 {
		return time.Time{}, 0, false
	}
	clock, err := time.Parse("15:04:05", s[7:15])
	if err != nil {
		return time.Time{}, 0, false
	}
	return inferRFC3164Year(mon, day, clock.Hour(), clock.Minute(), clock.Second(), now), 15, true
}

func parseRFC3164(ctx *parseContext, pri int, rest string) error {
	ts, used, ok := parseRFC3164Timestamp(rest, ctx.now)
	if !ok {
		return errors.New("syslog: invalid RFC3164 timestamp")
	}
	rem := rest[used:]
	if rem == "" || rem[0] != ' ' {
		return errors.New("syslog: missing RFC3164 hostname")
	}
	rem = rem[1:]
	space := strings.IndexByte(rem, ' ')
	if space <= 0 {
		return errors.New("syslog: malformed RFC3164 body")
	}
	hostname := rem[:space]
	rem = rem[space+1:]

	tag := ""
	procID := ""
	msg := rem
	if colon := strings.IndexByte(rem, ':'); colon >= 0 {
		firstSpace := strings.IndexAny(rem, " \t")
		if firstSpace == -1 || colon < firstSpace {
			rawTag := rem[:colon]
			msg = strings.TrimLeft(rem[colon+1:], " ")
			if b := strings.IndexByte(rawTag, '['); b > 0 && strings.HasSuffix(rawTag, "]") {
				tag = rawTag[:b]
				procID = rawTag[b+1 : len(rawTag)-1]
			} else {
				tag = rawTag
			}
		}
	}
	if hostname == "-" {
		hostname = ""
	}
	fields := map[string]string{}
	addField(fields, "facility", strconv.Itoa(pri/8))
	addField(fields, "priority", strconv.Itoa(pri%8))
	if tag != "" {
		addField(fields, "app_name", tag)
	}
	if procID != "" {
		addField(fields, "proc_id", procID)
	}
	ev := models.SecurityLogEvent{
		Hostname:  hostname,
		Timestamp: ts,
		Severity:  syslogSeverity(pri),
		Process:   tag,
		Message:   msg,
		Fields:    fields,
	}
	return ctx.addEvent(ev)
}

func parseSyslogPrefix(prefix string, now time.Time) (time.Time, string, string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return time.Time{}, "", ""
	}
	priIdx := strings.IndexByte(prefix, '>')
	if priIdx < 0 || !strings.HasPrefix(prefix, "<") {
		return time.Time{}, "", ""
	}
	rest := strings.TrimLeft(prefix[priIdx+1:], " ")
	if rest == "" {
		return time.Time{}, "", ""
	}
	if rest[0] >= '0' && rest[0] <= '9' {
		parts := strings.SplitN(rest, " ", 8)
		if len(parts) >= 3 {
			var ts time.Time
			if parts[1] != "-" {
				if parsed, ok := parseTimestampString(parts[1], now); ok {
					ts = parsed
				}
			}
			host := parts[2]
			if host == "-" {
				host = ""
			}
			app := ""
			if len(parts) >= 4 && parts[3] != "-" {
				app = parts[3]
			}
			return ts, host, app
		}
		return time.Time{}, "", ""
	}
	if t, used, ok := parseRFC3164Timestamp(rest, now); ok {
		rem := rest[used:]
		if strings.HasPrefix(rem, " ") {
			rem = rem[1:]
			if sp := strings.IndexByte(rem, ' '); sp > 0 {
				host := rem[:sp]
				body := rem[sp+1:]
				tag := ""
				if colon := strings.IndexByte(body, ':'); colon > 0 {
					rawTag := body[:colon]
					if b := strings.IndexByte(rawTag, '['); b > 0 && strings.HasSuffix(rawTag, "]") {
						rawTag = rawTag[:b]
					}
					if !strings.ContainsAny(rawTag, " \t") {
						tag = rawTag
					}
				}
				if host == "-" {
					host = ""
				}
				return t, host, tag
			}
		}
	}
	return time.Time{}, "", ""
}
