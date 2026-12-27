package ingest

import (
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	minUnixSec int64 = -62135596800
	maxUnixSec int64 = 253402300799
	oneSecond  int64 = 1_000_000_000
)

func SanitizeEvent(ev *models.SecurityLogEvent, opts ParseOptions) error {
	return sanitizeEvent(ev, opts, canonicalSource(opts.DefaultSource), normalizeDefaultHost(opts.DefaultHost))
}

func sanitizeEvent(ev *models.SecurityLogEvent, opts ParseOptions, defaultSource, defaultHost string) error {
	if ev == nil {
		return errors.New("ingest: nil event")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if incoming := strings.TrimSpace(strings.ReplaceAll(ev.HostID, "\x00", "")); incoming != "" && incoming != opts.DefaultHostID {
		if ev.Fields == nil {
			ev.Fields = map[string]string{}
		}
		if _, exists := ev.Fields["external_host_id"]; !exists {
			addField(ev.Fields, "external_host_id", incoming)
		}
	}
	ev.HostID = opts.DefaultHostID

	if strings.TrimSpace(opts.WorkspaceID) != "" {
		ev.WorkspaceID = cleanText(opts.WorkspaceID, 128)
	} else if strings.TrimSpace(ev.WorkspaceID) == "" {
		ev.WorkspaceID = models.DefaultWorkspaceID
	} else {
		ev.WorkspaceID = cleanText(ev.WorkspaceID, 128)
	}

	ev.Hostname = cleanText(ev.Hostname, 255)
	if ev.Hostname == "" {
		ev.Hostname = defaultHost
	}

	src := canonicalSource(ev.Source)
	if src == "" {
		src = defaultSource
	}
	if src == "" {
		src = "external"
	}
	if IsReservedSource(src) {
		if !opts.RemapReservedSources {
			return ErrReservedSource
		}
		switch src {
		case "audit":
			src = "external_audit"
		case "ebpf":
			src = "external_ebpf"
		default:
			src = "external_runtime"
		}
	}
	ev.Source = truncateUTF8(src, MaxSourceBytes)

	cat := canonicalSource(ev.Category)
	if cat == "" {
		cat = "log"
	}
	ev.Category = cleanText(cat, 128)
	ev.Severity = normalizeSeverity(string(ev.Severity))

	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}

	ev.Actor = cleanText(ev.Actor, 256)
	ev.SrcIP = cleanText(ev.SrcIP, 64)
	ev.Process = cleanText(ev.Process, 256)
	ev.Message = cleanText(ev.Message, MaxMessageBytes)
	ev.Fields = sanitizeFields(ev.Fields)
	return nil
}

func canonicalSource(raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ToLower(s)
	if len(s) > MaxSourceBytes {
		s = truncateUTF8(s, MaxSourceBytes)
	}
	return s
}

func cleanText(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.TrimSpace(s)
	if maxBytes > 0 && len(s) > maxBytes {
		s = truncateUTF8(s, maxBytes)
	}
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 {
		r, size := utf8.DecodeLastRune(b)
		if r == utf8.RuneError && size == 1 {
			b = b[:len(b)-1]
			continue
		}
		break
	}
	return string(b)
}

func sanitizeFieldKey(raw string) string {
	s := strings.ReplaceAll(raw, "\x00", "")
	s = strings.ToValidUTF8(s, "_")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '_' || r == '.' || r == '-' || r == ':' || r == '/' || r == '@':
			b.WriteRune(r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	key := b.String()
	if key == "" {
		return ""
	}
	return truncateUTF8(key, MaxFieldKeyBytes)
}

func sanitizeFieldValue(raw string) string {
	return cleanText(raw, MaxFieldValueBytes)
}

func isProvenanceKey(key string) bool {
	return key == "external_host_id" || key == "original_timestamp"
}

func normalizeDefaultHost(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) <= 255 && strings.IndexByte(raw, 0) < 0 && utf8.ValidString(raw) && strings.TrimSpace(raw) == raw {
		hasCtrl := false
		for _, r := range raw {
			if unicode.IsControl(r) {
				hasCtrl = true
				break
			}
		}
		if !hasCtrl {
			return raw
		}
	}
	return cleanText(raw, 255)
}

func addField(fields map[string]string, key, value string) {
	if fields == nil {
		return
	}
	sk := sanitizeFieldKey(key)
	if sk == "" {
		return
	}
	if _, exists := fields[sk]; exists {
		return
	}
	if len(fields) >= MaxFieldsPerEvent && !isProvenanceKey(sk) {
		return
	}
	fields[sk] = sanitizeFieldValue(value)
}

func addFieldPrefer(fields map[string]string, key, value string) {
	if fields == nil {
		return
	}
	sk := sanitizeFieldKey(key)
	if sk == "" {
		return
	}
	if _, exists := fields[sk]; exists {
		return
	}
	if len(fields) >= MaxFieldsPerEvent && !isProvenanceKey(sk) {
		return
	}
	fields[sk] = sanitizeFieldValue(value)
}

func sanitizeFields(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string, min(len(in), MaxFieldsPerEvent))
	for _, k := range keys {
		if len(out) >= MaxFieldsPerEvent {
			break
		}
		sk := sanitizeFieldKey(k)
		if sk == "" {
			continue
		}
		if isJSONHostIDKey(k) {
			sk = "external_host_id"
		}
		if !isProvenanceKey(sk) {
			continue
		}
		if _, exists := out[sk]; exists {
			continue
		}
		out[sk] = sanitizeFieldValue(in[k])
	}
	for _, k := range keys {
		if len(out) >= MaxFieldsPerEvent {
			break
		}
		sk := sanitizeFieldKey(k)
		if sk == "" {
			continue
		}
		if isJSONHostIDKey(k) {
			sk = "external_host_id"
		}
		if isProvenanceKey(sk) {
			continue
		}
		if _, exists := out[sk]; exists {
			continue
		}
		out[sk] = sanitizeFieldValue(in[k])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeSeverity(raw string) models.Severity {
	s := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, "\x00", "")))
	if s == "" {
		return models.SeverityInfo
	}
	if f, ok := looseFloat(s); ok {
		return severityFromScore(f)
	}
	if sev, ok := severityFromText(s); ok {
		return sev
	}
	return models.SeverityInfo
}

func severityFromText(s string) (models.Severity, bool) {
	switch s {
	case "critical", "crit", "fatal", "emerg", "emergency", "alert", "panic", "severe":
		return models.SeverityCritical, true
	case "high", "error", "err":
		return models.SeverityHigh, true
	case "medium", "warning", "warn":
		return models.SeverityMedium, true
	case "low", "notice":
		return models.SeverityLow, true
	case "info", "informational", "information", "debug", "trace", "verbose", "unknown", "none":
		return models.SeverityInfo, true
	}
	return models.SeverityInfo, false
}

func severityFromScore(score float64) models.Severity {
	if math.IsNaN(score) || score <= 3 {
		return models.SeverityLow
	}
	switch {
	case score <= 6:
		return models.SeverityMedium
	case score <= 8:
		return models.SeverityHigh
	default:
		return models.SeverityCritical
	}
}

func syslogSeverity(pri int) models.Severity {
	switch pri % 8 {
	case 0, 1, 2:
		return models.SeverityCritical
	case 3:
		return models.SeverityHigh
	case 4:
		return models.SeverityMedium
	case 5:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}

func otlpSeverity(number int, text string) models.Severity {
	if s := strings.ToLower(strings.TrimSpace(text)); s != "" {
		if sev, ok := severityFromText(s); ok {
			return sev
		}
	}
	switch {
	case number >= 21:
		return models.SeverityCritical
	case number >= 17:
		return models.SeverityHigh
	case number >= 13:
		return models.SeverityMedium
	default:
		return models.SeverityInfo
	}
}

func looseFloat(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c == '.' || c == '+' || c == '-' || c == 'e' || c == 'E' {
			continue
		}
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func timestampFromParts(sec, nsec int64) (time.Time, bool) {
	if sec < minUnixSec || sec > maxUnixSec {
		return time.Time{}, false
	}
	if nsec < 0 || nsec >= oneSecond {
		return time.Time{}, false
	}
	return time.Unix(sec, nsec).UTC(), true
}

func fromUnixNanosInt(ns int64) (time.Time, bool) {
	sec := ns / oneSecond
	rem := ns % oneSecond
	if rem < 0 {
		sec--
		rem += oneSecond
	}
	return timestampFromParts(sec, rem)
}

func fromUnixMicrosInt(us int64) (time.Time, bool) {
	sec := us / 1_000_000
	rem := us % 1_000_000
	if rem < 0 {
		sec--
		rem += 1_000_000
	}
	if sec < minUnixSec || sec > maxUnixSec {
		return time.Time{}, false
	}
	return timestampFromParts(sec, rem*1000)
}

func fromUnixMillisInt(ms int64) (time.Time, bool) {
	sec := ms / 1_000
	rem := ms % 1_000
	if rem < 0 {
		sec--
		rem += 1_000
	}
	if sec < minUnixSec || sec > maxUnixSec {
		return time.Time{}, false
	}
	return timestampFromParts(sec, rem*1_000_000)
}

func timestampFromAutoInt(v int64) (time.Time, bool) {
	a := v
	if a < 0 {
		if a == math.MinInt64 {
			return time.Time{}, false
		}
		a = -a
	}
	switch {
	case a >= 100_000_000_000_000_000:
		return fromUnixNanosInt(v)
	case a >= 100_000_000_000_000:
		return fromUnixMicrosInt(v)
	case a >= 100_000_000_000:
		return fromUnixMillisInt(v)
	default:
		return timestampFromParts(v, 0)
	}
}

func timestampFromAutoFloat(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return time.Time{}, false
	}
	a := math.Abs(v)
	scale := 1.0
	switch {
	case a >= 1e17:
		scale = 1e9
	case a >= 1e14:
		scale = 1e6
	case a >= 1e11:
		scale = 1e3
	}
	secF := v / scale
	if math.IsNaN(secF) || math.IsInf(secF, 0) {
		return time.Time{}, false
	}
	if secF < float64(minUnixSec) || secF >= float64(maxUnixSec)+1 {
		return time.Time{}, false
	}
	sec := math.Floor(secF)
	frac := secF - sec
	nsec := int64(math.Round(frac * 1e9))
	if nsec >= oneSecond {
		sec++
		nsec -= oneSecond
	}
	if nsec < 0 {
		nsec = 0
	}
	return timestampFromParts(int64(sec), nsec)
}

func validParsedTime(t time.Time) bool {
	y := t.Year()
	return y >= 1 && y <= 9999
}

func parseTimestampString(raw string, now time.Time) (time.Time, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if s == "" {
		return time.Time{}, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return timestampFromAutoInt(n)
	}
	if f, ok := looseFloat(s); ok {
		return timestampFromAutoFloat(f)
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"2006/01/02 15:04:05",
		"2006/01/02",
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		time.RFC850,
		time.ANSIC,
		"Jan 2 2006 15:04:05",
		"Jan _2 2006 15:04:05",
		"Jan 2 2006 15:04:05 MST",
		"Jan 02 2006 15:04:05 MST",
		"Jan 02 2006 15:04:05.000 MST",
		"Jan 2 2006 15:04:05.000 MST",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil && validParsedTime(t) {
			return t.UTC(), true
		}
	}
	if t, err := time.Parse("Jan _2 15:04:05", s); err == nil {
		inferred := inferRFC3164Year(t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), now)
		return inferred, true
	}
	return time.Time{}, false
}

func parseTimestampValue(v any, now time.Time) (time.Time, bool) {
	switch x := v.(type) {
	case nil:
		return time.Time{}, false
	case string:
		return parseTimestampString(x, now)
	case json.Number:
		return parseTimestampString(x.String(), now)
	case int:
		return timestampFromAutoInt(int64(x))
	case int64:
		return timestampFromAutoInt(x)
	case uint64:
		if x > math.MaxInt64 {
			return time.Time{}, false
		}
		return timestampFromAutoInt(int64(x))
	case float64:
		return timestampFromAutoFloat(x)
	default:
		return time.Time{}, false
	}
}

func fromUnixNanosFloat(ns float64) (time.Time, bool) {
	if math.IsNaN(ns) || math.IsInf(ns, 0) || ns < 0 || ns >= math.Ldexp(1, 63) {
		return time.Time{}, false
	}
	secF := math.Floor(ns / 1e9)
	if secF < 0 || secF > float64(math.MaxInt64/oneSecond) {
		return time.Time{}, false
	}
	sec := int64(secF)
	nsec := int64(math.Round(ns - secF*1e9))
	if nsec >= oneSecond {
		sec++
		nsec -= oneSecond
	}
	if nsec < 0 {
		nsec = 0
	}
	return timestampFromParts(sec, nsec)
}

func parseUnixNanosString(raw string) (time.Time, bool) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if s == "" {
		return time.Time{}, false
	}
	if strings.ContainsAny(s, ".eE") {
		f, ok := looseFloat(s)
		if !ok || f < 0 || f > float64(math.MaxInt64) {
			return time.Time{}, false
		}
		return fromUnixNanosFloat(f)
	}
	u, err := strconv.ParseUint(s, 10, 64)
	if err != nil || u > uint64(math.MaxInt64) {
		return time.Time{}, false
	}
	return fromUnixNanosInt(int64(u))
}

func parseUnixNanosValue(v any) (time.Time, bool) {
	switch x := v.(type) {
	case string:
		return parseUnixNanosString(x)
	case json.Number:
		return parseUnixNanosString(x.String())
	case float64:
		if x < 0 {
			return time.Time{}, false
		}
		return fromUnixNanosFloat(x)
	case int64:
		if x < 0 {
			return time.Time{}, false
		}
		return fromUnixNanosInt(x)
	case int:
		if x < 0 {
			return time.Time{}, false
		}
		return fromUnixNanosInt(int64(x))
	case uint64:
		if x > uint64(math.MaxInt64) {
			return time.Time{}, false
		}
		return fromUnixNanosInt(int64(x))
	default:
		return time.Time{}, false
	}
}

func inferRFC3164Year(mon time.Month, day, hour, minute, sec int, now time.Time) time.Time {
	loc := now.Location()
	t := time.Date(now.Year(), mon, day, hour, minute, sec, 0, loc)
	if t.After(now.Add(48 * time.Hour)) {
		t = time.Date(now.Year()-1, mon, day, hour, minute, sec, 0, loc)
	}
	return t.UTC()
}
