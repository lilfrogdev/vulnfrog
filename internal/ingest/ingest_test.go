package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func testNow() time.Time {
	return time.Date(2025, time.January, 2, 12, 0, 0, 0, time.UTC)
}

func defaultOpts() ParseOptions {
	return ParseOptions{
		Now:           testNow(),
		WorkspaceID:   "ws_test",
		DefaultHostID: "host_internal",
		DefaultHost:   "default-host",
		MaxEvents:     100,
	}
}

func TestParseFormatAndReservedSources(t *testing.T) {
	cases := map[string]Format{
		"syslog": FormatSyslog, " CEF ": FormatCEF, "leef": FormatLEEF,
		"json": FormatJSON, "jsonl": FormatJSON, "ndjson": FormatJSON,
		"otlp": FormatOTLP, "datadog-s3": FormatDatadogS3,
		"canonical": FormatCanonical,
	}
	for raw, want := range cases {
		got, err := ParseFormat(raw)
		if err != nil || got != want {
			t.Fatalf("ParseFormat(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := ParseFormat("xml"); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("ParseFormat(xml) err = %v, want ErrUnsupportedFormat", err)
	}
	for _, s := range []string{
		"audit", "AUDIT", " audit\x00", "ebpf", "EBPF", "\x00ebpf ",
		"runtime", "Runtime", " runtime\x00", "\x00RUNTIME",
	} {
		if !IsReservedSource(s) {
			t.Fatalf("IsReservedSource(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"external_audit", "audit_log", "syslog", "runtime_log", "external_runtime", ""} {
		if IsReservedSource(s) {
			t.Fatalf("IsReservedSource(%q) = true, want false", s)
		}
	}

	for _, src := range []string{"audit", "EBPF", " runtime "} {
		input := fmt.Sprintf(`{"message":"m","source":%q}`+"\n", src)
		res, err := Parse(FormatJSON, strings.NewReader(input), defaultOpts())
		if !errors.Is(err, ErrReservedSource) {
			t.Fatalf("source %q: err = %v, want ErrReservedSource", src, err)
		}
		if len(res.Events) != 0 {
			t.Fatalf("source %q: emitted %d events on rejection", src, len(res.Events))
		}
	}

	opts := defaultOpts()
	opts.RemapReservedSources = true
	input := `{"message":"a","source":"audit"}` + "\n" +
		`{"message":"b","source":"ebpf"}` + "\n" +
		`{"message":"c","source":"runtime"}` + "\n"
	res, err := Parse(FormatJSON, strings.NewReader(input), opts)
	if err != nil {
		t.Fatalf("remap parse err = %v", err)
	}
	if len(res.Events) != 3 ||
		res.Events[0].Source != "external_audit" ||
		res.Events[1].Source != "external_ebpf" ||
		res.Events[2].Source != "external_runtime" {
		t.Fatalf("remapped events = %+v", res.Events)
	}

	badDefault := defaultOpts()
	badDefault.DefaultSource = "audit"
	if _, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`), badDefault); !errors.Is(err, ErrReservedSource) {
		t.Fatalf("reserved default source err = %v, want ErrReservedSource", err)
	}
	badRuntime := defaultOpts()
	badRuntime.DefaultSource = " \x00Runtime "
	if _, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`), badRuntime); !errors.Is(err, ErrReservedSource) {
		t.Fatalf("reserved runtime default source err = %v, want ErrReservedSource", err)
	}
}

func TestSanitizeEventAttributionBoundsAndCollisions(t *testing.T) {
	if err := SanitizeEvent(nil, defaultOpts()); err == nil {
		t.Fatal("SanitizeEvent(nil) should error")
	}

	ev := models.SecurityLogEvent{
		WorkspaceID: "ws_other",
		HostID:      "attacker-host-id",
		Hostname:    "h1",
		Timestamp:   time.Time{},
		Source:      "  JSON\x00 ",
		Severity:    "ERROR",
		Message:     strings.Repeat("\u00e9", 3000),
		Fields:      map[string]string{},
	}
	opts := defaultOpts()
	if err := SanitizeEvent(&ev, opts); err != nil {
		t.Fatalf("SanitizeEvent err = %v", err)
	}
	if ev.HostID != opts.DefaultHostID {
		t.Fatalf("HostID = %q, want %q", ev.HostID, opts.DefaultHostID)
	}
	if ev.Fields["external_host_id"] != "attacker-host-id" {
		t.Fatalf("external_host_id = %q", ev.Fields["external_host_id"])
	}
	if ev.Source != "json" || ev.WorkspaceID != "ws_test" || ev.Severity != models.SeverityHigh {
		t.Fatalf("normalized event source=%q ws=%q severity=%q", ev.Source, ev.WorkspaceID, ev.Severity)
	}
	if !ev.Timestamp.Equal(testNow()) {
		t.Fatalf("Timestamp = %v, want captured now", ev.Timestamp)
	}
	if len(ev.Message) > MaxMessageBytes || !utf8.ValidString(ev.Message) {
		t.Fatalf("message len=%d valid=%v", len(ev.Message), utf8.ValidString(ev.Message))
	}

	fields := map[string]string{}
	for i := 0; i < MaxFieldsPerEvent+10; i++ {
		fields[fmt.Sprintf("key_%02d", i)] = strings.Repeat("v", 600)
	}
	fields["a b"] = "space"
	fields["a_b"] = "underscore"
	ev2 := models.SecurityLogEvent{Source: "json", Fields: fields, Message: "m"}
	if err := SanitizeEvent(&ev2, defaultOpts()); err != nil {
		t.Fatalf("SanitizeEvent fields err = %v", err)
	}
	if len(ev2.Fields) > MaxFieldsPerEvent {
		t.Fatalf("fields len = %d, max %d", len(ev2.Fields), MaxFieldsPerEvent)
	}
	for k, v := range ev2.Fields {
		if len(k) > MaxFieldKeyBytes || len(v) > MaxFieldValueBytes || !utf8.ValidString(k) || !utf8.ValidString(v) {
			t.Fatalf("unbounded field %q=%q", k, v)
		}
	}

	collision := models.SecurityLogEvent{
		Source:  "json",
		Message: "m",
		Fields: map[string]string{
			"a b": "first-space",
			"a_b": "second-underscore",
			"a<b": "third-angle",
		},
	}
	if err := SanitizeEvent(&collision, defaultOpts()); err != nil {
		t.Fatalf("collision sanitize err = %v", err)
	}
	firstVal := collision.Fields["a_b"]
	if firstVal == "" {
		t.Fatalf("collision field missing: %+v", collision.Fields)
	}
	for i := 0; i < 20; i++ {
		again := models.SecurityLogEvent{Source: "json", Fields: collision.Fields, Message: "m"}
		if err := SanitizeEvent(&again, defaultOpts()); err != nil {
			t.Fatalf("repeat sanitize err = %v", err)
		}
		if again.Fields["a_b"] != firstVal {
			t.Fatalf("nondeterministic collision: got %q want %q", again.Fields["a_b"], firstVal)
		}
	}
}

func TestRFC5424NilValueAndAdjacentStructuredData(t *testing.T) {
	line := `<163>1 2024-03-04T05:06:07.123Z host1 app1 1234 ID47 [meta@1 k="v \"q\" \\ \]"][meta2@2 a="b"] hello world` + "\n"
	res, err := Parse(FormatSyslog, strings.NewReader(line), defaultOpts())
	if err != nil {
		t.Fatalf("parse err = %v", err)
	}
	if len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("res = %+v", res)
	}
	ev := res.Events[0]
	if ev.Hostname != "host1" || ev.Process != "app1" || ev.Message != "hello world" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Severity != models.SeverityHigh {
		t.Fatalf("severity = %q, want high", ev.Severity)
	}
	if ev.Fields["sd.meta@1.k"] != `v "q" \ ]` {
		t.Fatalf("sd value = %q", ev.Fields["sd.meta@1.k"])
	}
	if ev.Fields["sd.meta2@2.a"] != "b" {
		t.Fatalf("second sd missing: %+v", ev.Fields)
	}
	wantTS := time.Date(2024, 3, 4, 5, 6, 7, 123000000, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Fatalf("timestamp = %v, want %v", ev.Timestamp, wantTS)
	}

	nilLine := `<34>1 2024-03-04T05:06:07Z - - - - -` + "\n"
	res, err = Parse(FormatSyslog, strings.NewReader(nilLine), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("nilvalue parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Hostname != "default-host" || res.Events[0].Message != "" {
		t.Fatalf("nilvalue event = %+v", res.Events[0])
	}
}

func TestRFC3164YearRollover(t *testing.T) {
	input := "<13>Dec 31 23:59:59 webhost sshd[4321]: Accepted publickey for alice\n" +
		"<13>Jan  1 00:00:01 webhost sshd[4321]: second\n"
	opts := defaultOpts()
	opts.Now = time.Date(2025, time.January, 1, 0, 0, 10, 0, time.UTC)
	res, err := Parse(FormatSyslog, strings.NewReader(input), opts)
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	wantFirst := time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC)
	if !res.Events[0].Timestamp.Equal(wantFirst) {
		t.Fatalf("rollover timestamp = %v, want %v", res.Events[0].Timestamp, wantFirst)
	}
	if res.Events[0].Process != "sshd" || res.Events[0].Fields["proc_id"] != "4321" || res.Events[0].Hostname != "webhost" {
		t.Fatalf("first event = %+v", res.Events[0])
	}
	if res.Events[0].Message != "Accepted publickey for alice" || res.Events[0].Severity != models.SeverityLow {
		t.Fatalf("first message/severity = %q/%q", res.Events[0].Message, res.Events[0].Severity)
	}
	wantSecond := time.Date(2025, 1, 1, 0, 0, 1, 0, time.UTC)
	if !res.Events[1].Timestamp.Equal(wantSecond) {
		t.Fatalf("jan timestamp = %v, want %v", res.Events[1].Timestamp, wantSecond)
	}
}

func TestRFC6587OctetCounting(t *testing.T) {
	frame := `<34>1 2024-01-02T03:04:05Z host app 1 ID - octet message`
	valid := fmt.Sprintf("%d %s\n%d %s\n", len(frame), frame, len(frame), frame)
	res, err := Parse(FormatSyslog, strings.NewReader(valid), defaultOpts())
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 {
		t.Fatalf("valid octet res=%+v err=%v", res, err)
	}
	if res.Events[0].Message != "octet message" {
		t.Fatalf("octet message = %q", res.Events[0].Message)
	}

	invalid := fmt.Sprintf("%d %s", len(frame)+100, frame)
	res, err = Parse(FormatSyslog, strings.NewReader(invalid), defaultOpts())
	if err != nil {
		t.Fatalf("invalid octet returned err=%v", err)
	}
	if res.ParseErrors == 0 || len(res.Events) != 0 {
		t.Fatalf("invalid octet res=%+v", res)
	}
}

func TestCEFParsingAndEscapes(t *testing.T) {
	prefix := `<134>Aug 14 2024 10:00:00 fw01`
	line := prefix + ` CEF:0|Vendor\|One|Prod\\duct|1.0|SIG-1|Alert Name|8|src=10.1.2.3 shost=web01 suser=alice sproc=sshd rt=1700000000123 msg=hello\=world\nline2 extra=value with spaces`
	res, err := Parse(FormatCEF, strings.NewReader(line+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("cef res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if ev.Hostname != "web01" || ev.SrcIP != "10.1.2.3" || ev.Actor != "alice" || ev.Process != "sshd" {
		t.Fatalf("cef event = %+v", ev)
	}
	if ev.Severity != models.SeverityHigh {
		t.Fatalf("cef severity = %q, want high", ev.Severity)
	}
	if ev.Message != "hello=world\nline2" {
		t.Fatalf("cef message = %q", ev.Message)
	}
	if ev.Fields["device_vendor"] != "Vendor|One" || ev.Fields["device_product"] != `Prod\duct` {
		t.Fatalf("cef header fields = %+v", ev.Fields)
	}
	if ev.Fields["extra"] != "value with spaces" {
		t.Fatalf("cef extension extra = %q", ev.Fields["extra"])
	}
	wantTS := time.UnixMilli(1700000000123).UTC()
	if !ev.Timestamp.Equal(wantTS) {
		t.Fatalf("cef timestamp = %v, want %v", ev.Timestamp, wantTS)
	}

	hostLine := `CEF:0|V|P|1|S|N|3|host_id=external-99 msg=only-ext`
	res, err = Parse(FormatCEF, strings.NewReader(hostLine), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("host cef res=%+v err=%v", res, err)
	}
	if res.Events[0].HostID != "host_internal" || res.Events[0].Fields["external_host_id"] != "external-99" {
		t.Fatalf("cef host isolation failed: %+v", res.Events[0])
	}
	if _, exists := res.Events[0].Fields["host_id"]; exists {
		t.Fatalf("cef leaked host_id field: %+v", res.Events[0].Fields)
	}
}

func TestLEEFDelimiters(t *testing.T) {
	cases := []struct {
		name  string
		line  string
		msg   string
		src   string
		count int
	}{
		{"1.0-tab", "LEEF:1.0|Vendor|Prod|1.0|E1|src=1.1.1.1\tmsg=tab msg\tuser=bob", "tab msg", "1.1.1.1", 3},
		{"2.0-caret", "LEEF:2.0|Vendor|Prod|2.0|E2|^|src=2.2.2.2^msg=caret msg^severity=9", "caret msg", "2.2.2.2", 3},
		{"2.0-literal-pipe", "LEEF:2.0|Vendor|Prod|2.0|E3|||src=3.3.3.3|msg=pipe msg", "pipe msg", "3.3.3.3", 2},
		{"2.0-hex-tab", "LEEF:2.0|Vendor|Prod|2.0|E4|0x09|src=4.4.4.4\tmsg=hex tab", "hex tab", "4.4.4.4", 2},
		{"2.0-hex-pipe", "LEEF:2.0|Vendor|Prod|2.0|E5|0x7c|src=5.5.5.5|msg=hex pipe", "hex pipe", "5.5.5.5", 2},
		{"2.0-x09", "LEEF:2.0|Vendor|Prod|2.0|E6|x09|src=6.6.6.6\tmsg=x09", "x09", "6.6.6.6", 2},
		{"2.0-omitted", "LEEF:2.0|Vendor|Prod|2.0|E7|src=7.7.7.7\tmsg=omitted", "omitted", "7.7.7.7", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Parse(FormatLEEF, strings.NewReader(tc.line+"\n"), defaultOpts())
			if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			ev := res.Events[0]
			if ev.Message != tc.msg || ev.SrcIP != tc.src {
				t.Fatalf("event message=%q src=%q fields=%+v", ev.Message, ev.SrcIP, ev.Fields)
			}
		})
	}
	sevLine := "LEEF:2.0|V|P|2.0|E|^|severity=9^msg=sev"
	res, err := Parse(FormatLEEF, strings.NewReader(sevLine), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.Events[0].Severity != models.SeverityCritical {
		t.Fatalf("leef severity res=%+v err=%v", res, err)
	}
}

func TestJSONLAndArrayNormalization(t *testing.T) {
	big := "18446744073709551615"
	line1 := fmt.Sprintf(`{"timestamp":"2024-05-06T07:08:09Z","severity":"warn","host":"web-1","source":"app","actor":"alice","src_ip":"10.0.0.5","process":"bash","message":"m1","event_id":%s,"host_id":"ext-1"}`, big)
	line2 := `{"time":1700000000123,"level":9,"host":{"name":"web-2","id":"ext-2"},"source":"app","msg":"m2","user":{"name":"bob"}}`
	res, err := Parse(FormatJSON, strings.NewReader(line1+"\n"+line2+"\n"), defaultOpts())
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 {
		t.Fatalf("json res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if ev.Timestamp.UTC().Format(time.RFC3339) != "2024-05-06T07:08:09Z" || ev.Severity != models.SeverityMedium {
		t.Fatalf("json ev1 = %+v", ev)
	}
	if ev.Hostname != "web-1" || ev.Actor != "alice" || ev.SrcIP != "10.0.0.5" || ev.Process != "bash" || ev.Message != "m1" {
		t.Fatalf("json ev1 normalized = %+v", ev)
	}
	if ev.HostID != "host_internal" || ev.Fields["external_host_id"] != "ext-1" {
		t.Fatalf("json ev1 host isolation = %+v", ev)
	}
	if ev.Fields["event_id"] != big {
		t.Fatalf("64-bit precision lost: %q want %q", ev.Fields["event_id"], big)
	}
	ev2 := res.Events[1]
	if ev2.Hostname != "web-2" || ev2.Fields["external_host_id"] != "ext-2" || ev2.Actor != "bob" || ev2.Message != "m2" {
		t.Fatalf("json ev2 = %+v", ev2)
	}
	if ev2.Severity != models.SeverityCritical {
		t.Fatalf("json ev2 severity = %q", ev2.Severity)
	}
	if !ev2.Timestamp.Equal(time.UnixMilli(1700000000123).UTC()) {
		t.Fatalf("json ev2 timestamp = %v", ev2.Timestamp)
	}

	array := "[\n" + line1 + ",\n" + line2 + "\n]\n"
	res, err = Parse(FormatJSON, strings.NewReader(array), defaultOpts())
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 {
		t.Fatalf("json array res=%+v err=%v", res, err)
	}

	mixed := line1 + "\nnot-json\n" + line2 + "\n"
	opts := defaultOpts()
	opts.MaxEvents = 5
	res, err = Parse(FormatJSON, strings.NewReader(mixed), opts)
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 1 {
		t.Fatalf("json malformed res=%+v err=%v", res, err)
	}

	opts = defaultOpts()
	opts.MaxEvents = 1
	res, err = Parse(FormatJSON, strings.NewReader(line1+"\n"+line2+"\n"), opts)
	if err != nil || len(res.Events) != 1 || !res.Truncated {
		t.Fatalf("json max events res=%+v err=%v", res, err)
	}

	canonical := `{"host_id":"ext-canon","timestamp":"2024-01-01T00:00:00Z","source":"app","severity":"low","message":"canon","fields":{"k":"v"}}`
	res, err = Parse(FormatCanonical, strings.NewReader(canonical), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("canonical res=%+v err=%v", res, err)
	}
	if res.Events[0].HostID != "host_internal" || res.Events[0].Fields["external_host_id"] != "ext-canon" {
		t.Fatalf("canonical host isolation = %+v", res.Events[0])
	}
}

func TestJSONL64BitTimestampAndLineBounds(t *testing.T) {
	tooLong := `{"message":"` + strings.Repeat("x", MaxLineBytes+10) + `"}` + "\n"
	okLine := `{"message":"ok"}` + "\n"
	res, err := Parse(FormatJSON, strings.NewReader(tooLong+okLine), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 1 {
		t.Fatalf("line bounds res parsed=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
}

func TestOTLPUnpackingIsolationDepthAndTimestamps(t *testing.T) {
	payload := `{
	  "resourceLogs": [{
	    "resource": {"attributes": [
	      {"key":"host.id","value":{"stringValue":"external-host-7"}},
	      {"key":"host.name","value":{"stringValue":"otlp-host"}},
	      {"key":"service.name","value":{"stringValue":"svc"}}
	    ]},
	    "scopeLogs": [{
	      "scope": {"name":"lib","version":"1.0"},
	      "logRecords": [{
	        "timeUnixNano": "1700000000123456789",
	        "severityNumber": 17,
	        "severityText": "ERROR",
	        "body": {"stringValue": "otlp body"},
	        "attributes": [
	          {"key":"int","value":{"intValue":"9007199254740993"}},
	          {"key":"dbl","value":{"doubleValue":1.5}},
	          {"key":"bool","value":{"boolValue":true}},
	          {"key":"kv","value":{"kvlistValue":{"values":[{"key":"a","value":{"stringValue":"b"}}]}}},
	          {"key":"arr","value":{"arrayValue":{"values":[{"stringValue":"x"},{"intValue":2}]}}}
	        ],
	        "traceId": "abc",
	        "spanId": "def"
	      }]
	    }]
	  }]
	}`
	res, err := Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("otlp res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if ev.Hostname != "otlp-host" || ev.Message != "otlp body" || ev.Severity != models.SeverityHigh || ev.HostID != "host_internal" {
		t.Fatalf("otlp event = %+v", ev)
	}
	if ev.Fields["external_host_id"] != "external-host-7" {
		t.Fatalf("otlp external host = %q", ev.Fields["external_host_id"])
	}
	if _, exists := ev.Fields["host.id"]; exists {
		t.Fatalf("otlp leaked host.id field: %+v", ev.Fields)
	}
	if ev.Fields["int"] != "9007199254740993" || ev.Fields["dbl"] != "1.5" || ev.Fields["bool"] != "true" {
		t.Fatalf("otlp scalar fields = %+v", ev.Fields)
	}
	if ev.Fields["kv"] != `{"a":"b"}` || ev.Fields["arr"] != `["x",2]` {
		t.Fatalf("otlp composite fields kv=%q arr=%q", ev.Fields["kv"], ev.Fields["arr"])
	}
	wantNanos := time.Unix(1700000000, 123456789).UTC()
	if !ev.Timestamp.Equal(wantNanos) {
		t.Fatalf("otlp timestamp = %v want %v", ev.Timestamp, wantNanos)
	}

	overflow := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[
	  {"timeUnixNano":"999999999999999999999999999","severityNumber":9,"body":{"stringValue":"o1"}},
	  {"timeUnixNano":1e30,"observedTimeUnixNano":"1700000000000000000","severityNumber":9,"body":{"stringValue":"o2"}},
	  {"timeUnixNano":"18446744073709551616","severityNumber":9,"body":{"stringValue":"o3"}}
	]}]}]}`
	res, err = Parse(FormatOTLP, strings.NewReader(overflow), defaultOpts())
	if err != nil || len(res.Events) != 3 {
		t.Fatalf("overflow otlp res=%+v err=%v", res, err)
	}
	if !res.Events[0].Timestamp.Equal(testNow()) || !res.Events[2].Timestamp.Equal(testNow()) {
		t.Fatalf("overflow timestamps not fallback: %v %v", res.Events[0].Timestamp, res.Events[2].Timestamp)
	}
	if !res.Events[1].Timestamp.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Fatalf("observed fallback timestamp = %v", res.Events[1].Timestamp)
	}

	inner := `{"stringValue":"leaf"}`
	for i := 0; i < MaxOTLPNestDepth+8; i++ {
		inner = `{"kvlistValue":{"values":[{"key":"n","value":` + inner + `}]}}`
	}
	deepPayload := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityNumber":9,"body":` + inner + `}]}]}]}`
	res, err = Parse(FormatOTLP, strings.NewReader(deepPayload), defaultOpts())
	if err != nil {
		t.Fatalf("deep otlp err = %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("deep otlp events = %d", len(res.Events))
	}
	if len(res.Events[0].Message) > MaxMessageBytes {
		t.Fatalf("deep body message too long: %d", len(res.Events[0].Message))
	}

	malformed := `{"resourceLogs":[`
	res, err = Parse(FormatOTLP, strings.NewReader(malformed), defaultOpts())
	if err != nil || res.ParseErrors == 0 {
		t.Fatalf("malformed otlp res=%+v err=%v", res, err)
	}
}

func gzipBytes(t *testing.T, members ...[]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, member := range members {
		zw := gzip.NewWriter(&out)
		if _, err := zw.Write(member); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
	}
	return out.Bytes()
}

func writeTestFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func datadogLine(id, msg string) string {
	return fmt.Sprintf(`{"id":%q,"timestamp":"2024-01-02T03:04:05Z","host":"h1","source":"app","severity":"info","message":%q}`+"\n", id, msg)
}

func TestDatadogImportLocalDirGzipConcatenatedAndDedupe(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "a.jsonl", []byte(datadogLine("1", "one")+datadogLine("2", "two")))
	gz := gzipBytes(t, []byte(datadogLine("2", "two")), []byte(datadogLine("3", "three")))
	writeTestFile(t, dir, "b.json.gz", gz)

	var batches [][]models.SecurityLogEvent
	opts := DatadogImportOptions{ParseOptions: defaultOpts(), BatchSize: 2}
	stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error {
		cp := append([]models.SecurityLogEvent(nil), batch...)
		batches = append(batches, cp)
		return nil
	})
	if err != nil {
		t.Fatalf("import err = %v", err)
	}
	if stats.FilesScanned != 2 || stats.FilesFailed != 0 || stats.EventsParsed != 4 || stats.EventsEmitted != 3 || stats.DuplicatesSkipped != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.CompressedBytes <= 0 || stats.DecompressedBytes <= 0 || stats.LinesRead != 4 {
		t.Fatalf("byte stats = %+v", stats)
	}
	if len(batches) != 2 || len(batches[0]) != 2 || len(batches[1]) != 1 {
		t.Fatalf("batches sizes = %d", len(batches))
	}
	for _, batch := range batches {
		for _, ev := range batch {
			if ev.HostID != "host_internal" || ev.Source != "app" || ev.Category != "datadog" {
				t.Fatalf("imported event = %+v", ev)
			}
		}
	}
}

func TestDatadogImportDryRunAndDedupeCap(t *testing.T) {
	dir := t.TempDir()
	content := datadogLine("a", "A") + datadogLine("b", "B") + datadogLine("a", "A") + datadogLine("b", "B") + datadogLine("a", "A")
	writeTestFile(t, dir, "events.jsonl", []byte(content))

	called := 0
	opts := DatadogImportOptions{ParseOptions: defaultOpts(), DryRun: true}
	stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error {
		called++
		return errors.New("emit should not be called in dry run")
	})
	if err != nil {
		t.Fatalf("dry run err = %v", err)
	}
	if called != 0 || !stats.DryRun || stats.EventsEmitted != 0 || stats.EventsParsed != 5 || stats.DuplicatesSkipped != 3 {
		t.Fatalf("dry run stats=%+v called=%d", stats, called)
	}

	opts = DatadogImportOptions{ParseOptions: defaultOpts(), MaxDedupeEntries: 1, BatchSize: 10}
	stats, err = ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
	if err != nil {
		t.Fatalf("dedupe cap err = %v", err)
	}
	if !stats.DedupeCapped || stats.DuplicatesSkipped != 2 || stats.EventsEmitted != 3 || stats.EventsParsed != 5 {
		t.Fatalf("dedupe cap stats = %+v", stats)
	}
}

func TestDatadogImportUnsupportedCompression(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "events.jsonl.zst", []byte("not really zstd"))
	stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
	if !errors.Is(err, ErrUnsupportedCompression) {
		t.Fatalf("zst err = %v, want ErrUnsupportedCompression", err)
	}
	if stats.FilesFailed != 1 || stats.FilesScanned != 1 {
		t.Fatalf("zst stats = %+v", stats)
	}
	zdir := t.TempDir()
	writeTestFile(t, zdir, "events.zstd", []byte("x"))
	_, err = ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: zdir}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
	if !errors.Is(err, ErrUnsupportedCompression) {
		t.Fatalf("zstd err = %v", err)
	}
}

func TestDatadogImportGzipBombsAndLimits(t *testing.T) {
	t.Run("decompression-limit", func(t *testing.T) {
		dir := t.TempDir()
		big := bytes.Repeat([]byte("A"), 512<<10)
		writeTestFile(t, dir, "bomb.json.gz", gzipBytes(t, big))
		opts := DatadogImportOptions{
			ParseOptions:             defaultOpts(),
			MaxDecompressedFileBytes: 64 << 10,
		}
		stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
		if !errors.Is(err, ErrDecompressionLimitExceeded) {
			t.Fatalf("decompression err = %v stats=%+v", err, stats)
		}
		if stats.FilesFailed != 1 {
			t.Fatalf("decompression files failed = %d", stats.FilesFailed)
		}
	})

	t.Run("compression-ratio", func(t *testing.T) {
		dir := t.TempDir()
		big := bytes.Repeat([]byte("A"), 3<<20)
		writeTestFile(t, dir, "ratio.json.gz", gzipBytes(t, big))
		opts := DatadogImportOptions{
			ParseOptions:        defaultOpts(),
			MaxCompressionRatio: 10,
		}
		stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
		if !errors.Is(err, ErrCompressionRatioExceeded) {
			t.Fatalf("ratio err = %v stats=%+v", err, stats)
		}
		if stats.FilesFailed != 1 {
			t.Fatalf("ratio files failed = %d", stats.FilesFailed)
		}
	})

	t.Run("aggregate-compressed-limit", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, dir, "one.jsonl", []byte(datadogLine("1", "one")))
		writeTestFile(t, dir, "two.jsonl", []byte(datadogLine("2", "two")))
		opts := DatadogImportOptions{
			ParseOptions:            defaultOpts(),
			MaxTotalCompressedBytes: 1,
		}
		_, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
		if !errors.Is(err, ErrCompressedLimitExceeded) {
			t.Fatalf("aggregate compressed err = %v", err)
		}
	})
}

func TestDatadogImportPartialEmissionOnLateCorruption(t *testing.T) {
	dir := t.TempDir()
	data := append([]byte(nil), gzipBytes(t, []byte(datadogLine("1", "one")+datadogLine("2", "two")+datadogLine("3", "three")))...)
	if len(data) < 8 {
		t.Fatal("gzip too short")
	}
	data[len(data)-5] ^= 0xff
	writeTestFile(t, dir, "corrupt.json.gz", data)

	var emitted int
	opts := DatadogImportOptions{ParseOptions: defaultOpts(), BatchSize: 1}
	stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error {
		emitted += len(batch)
		return nil
	})
	if err == nil {
		t.Fatal("expected corruption error")
	}
	if stats.FilesFailed != 1 {
		t.Fatalf("FilesFailed = %d, want 1", stats.FilesFailed)
	}
	if stats.EventsEmitted == 0 || emitted != stats.EventsEmitted {
		t.Fatalf("partial emission stats=%+v emitted=%d", stats, emitted)
	}
}

func TestDatadogImportMaxFilesAndParseErrors(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		writeTestFile(t, dir, fmt.Sprintf("f%d.jsonl", i), []byte(datadogLine(fmt.Sprint(i), "m")))
	}
	opts := DatadogImportOptions{ParseOptions: defaultOpts(), MaxFiles: 2}
	stats, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
	if err != nil {
		t.Fatalf("max files err = %v", err)
	}
	if !stats.Truncated || stats.TruncatedReason != "max_files" || stats.FilesScanned != 2 || stats.EventsEmitted != 2 {
		t.Fatalf("max files stats = %+v", stats)
	}

	edir := t.TempDir()
	bad := "not json\n{\"message\":\"ok\"}\nstill bad\nworse\n"
	writeTestFile(t, edir, "bad.jsonl", []byte(bad))
	opts = DatadogImportOptions{ParseOptions: defaultOpts(), MaxTotalParseErrors: 1}
	stats, err = ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: edir}, opts, func(batch []models.SecurityLogEvent) error { return nil })
	if err != nil {
		t.Fatalf("parse error limit err = %v", err)
	}
	if !stats.Truncated || stats.TruncatedReason != "parse_error_limit" || stats.ParseErrors != 2 || stats.EventsParsed != 1 || stats.EventsEmitted != 1 {
		t.Fatalf("parse error limit stats = %+v", stats)
	}
}

func TestDatadogArchiveDirSymlinkRejected(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, realDir, "events.jsonl", []byte(datadogLine("1", "one")))
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	_, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: link}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink dir err = %v", err)
	}
}

func TestDatadogLocalFileSourceAndFIFO(t *testing.T) {
	dir := t.TempDir()
	path := writeTestFile(t, dir, "single.json.gz", gzipBytes(t, []byte(datadogLine("1", "one"))))
	stats, err := ImportDatadogArchive(context.Background(), LocalFileArchiveSource{Path: path}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
	if err != nil || stats.EventsEmitted != 1 || stats.FilesScanned != 1 {
		t.Fatalf("local file stats=%+v err=%v", stats, err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("mkfifo not available")
	}
	fifoDir := t.TempDir()
	fifoPath := filepath.Join(fifoDir, "evil.jsonl")
	if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo failed: %v %s", err, out)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: fifoDir}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO archive file should be rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO open blocked")
	}

	doneOpen := make(chan error, 1)
	go func() {
		rc, err := (LocalFileArchiveSource{Path: fifoPath}).Open(context.Background(), fifoPath)
		if rc != nil {
			_ = rc.Close()
		}
		doneOpen <- err
	}()
	select {
	case err := <-doneOpen:
		if err == nil {
			t.Fatal("FIFO direct open should be rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO direct open blocked")
	}
}

func TestDatadogCustomArchiveSourceAndWarnings(t *testing.T) {
	data := []byte(datadogLine("a", "same") + datadogLine("a", "same") + "\n")
	src := &memoryArchiveSource{objects: map[string][]byte{"mem.jsonl": data}}
	stats, err := ImportDatadogArchive(context.Background(), src, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error { return nil })
	if err != nil {
		t.Fatalf("memory source err = %v", err)
	}
	if stats.FilesScanned != 1 || stats.EventsParsed != 2 || stats.EventsEmitted != 1 || stats.DuplicatesSkipped != 1 {
		t.Fatalf("memory source stats = %+v", stats)
	}
}

type memoryArchiveSource struct {
	objects map[string][]byte
}

func (m *memoryArchiveSource) Walk(ctx context.Context, maxFiles int, fn func(ArchiveObject) error) error {
	n := 0
	for key, data := range m.objects {
		if maxFiles > 0 && n >= maxFiles+1 {
			break
		}
		n++
		if err := fn(ArchiveObject{Key: key, Size: int64(len(data))}); err != nil {
			return err
		}
	}
	return nil
}

func (m *memoryArchiveSource) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	data, ok := m.objects[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func TestOTLPStructuredValuesResourceReuseAndBudget(t *testing.T) {
	payload := `{
	  "resourceLogs": [{
	    "resource": {"attributes": [
	      {"key":"host.id","value":{"stringValue":"res-host-id"}},
	      {"key":"host.name","value":{"stringValue":"res-host"}},
	      {"key":"service.name","value":{"stringValue":"svc-a"}},
	      {"key":"env","value":{"stringValue":"prod"}}
	    ]},
	    "scopeLogs": [{
	      "scope": {"name":"lib1","version":"1"},
	      "logRecords": [
	        {"timeUnixNano":"1700000000000000000","body":{"stringValue":"one"},"attributes":[
	          {"key":"nested","value":{"kvlistValue":{"values":[{"key":"inner","value":{"arrayValue":{"values":[{"intValue":1},{"stringValue":"z"}]}}}]}}}
	        ]},
	        {"timeUnixNano":"1700000000000000001","body":{"stringValue":"two"}}
	      ]
	    }, {
	      "scope": {"name":"lib2"},
	      "logRecords": [
	        {"timeUnixNano":"1700000000000000002","body":{"stringValue":"three"}}
	      ]
	    }]
	  }]
	}`
	res, err := Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 3 || res.ParseErrors != 0 {
		t.Fatalf("otlp reuse res=%+v err=%v", res, err)
	}
	for i, ev := range res.Events {
		if ev.Hostname != "res-host" || ev.HostID != "host_internal" {
			t.Fatalf("event %d host isolation = %+v", i, ev)
		}
		if ev.Fields["external_host_id"] != "res-host-id" ||
			ev.Fields["service.name"] != "svc-a" ||
			ev.Fields["env"] != "prod" {
			t.Fatalf("event %d resource fields = %+v", i, ev.Fields)
		}
		if _, exists := ev.Fields["host.id"]; exists {
			t.Fatalf("event %d leaked host.id: %+v", i, ev.Fields)
		}
	}
	if got := res.Events[0].Fields["nested"]; got != `{"inner":[1,"z"]}` {
		t.Fatalf("nested composite field = %q", got)
	}

	items := strings.TrimSuffix(strings.Repeat(`{"intValue":1},`, 1000), ",")
	budgetPayload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{
	  "timeUnixNano":"1700000000000000000",
	  "body":{"arrayValue":{"values":[%s]}},
	  "attributes":[{"key":"arr","value":{"arrayValue":{"values":[%s]}}}]
	}]}]}]}`, items, items)
	res, err = Parse(FormatOTLP, strings.NewReader(budgetPayload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("otlp budget res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if len(ev.Message) > MaxMessageBytes {
		t.Fatalf("otlp budget message len=%d", len(ev.Message))
	}
	if got, ok := ev.Fields["arr"]; !ok || len(got) > MaxFieldValueBytes {
		t.Fatalf("otlp budget field len=%d ok=%v", len(got), ok)
	}
	if strings.Count(ev.Message, "1") > maxOTLPValueNodes {
		t.Fatalf("otlp budget nodes not bounded: %q", ev.Message)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "value budget exceeded") {
		t.Fatalf("otlp budget warnings = %v", res.Warnings)
	}
}

func TestCEFWhitespaceScanAndLineBounds(t *testing.T) {
	pad := strings.Repeat(" ", 100000)
	line := "CEF:0|Vendor|Product|1.0|SIG|Name|5|msg=" + pad + "tail key=val\n"
	res, err := Parse(FormatCEF, strings.NewReader(line), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("cef whitespace res=%+v err=%v", res, err)
	}
	if res.Events[0].Message != "tail" || res.Events[0].Fields["key"] != "val" {
		t.Fatalf("cef whitespace event = %+v", res.Events[0])
	}

	bigCEF := "CEF:0|Vendor|Product|1.0|SIG|Name|5|msg=" + strings.Repeat("a", MaxLineBytes) + "\n"
	res, err = Parse(FormatCEF, strings.NewReader(bigCEF), defaultOpts())
	if err != nil || len(res.Events) != 0 || res.ParseErrors != 1 {
		t.Fatalf("cef oversize res=%+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "maximum length") {
		t.Fatalf("cef oversize warnings = %v", res.Warnings)
	}

	bigLEEF := "LEEF:1.0|Vendor|Product|1.0|E1|msg=" + strings.Repeat("a", MaxLineBytes) + "\n"
	res, err = Parse(FormatLEEF, strings.NewReader(bigLEEF), defaultOpts())
	if err != nil || len(res.Events) != 0 || res.ParseErrors != 1 {
		t.Fatalf("leef oversize res=%+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "maximum length") {
		t.Fatalf("leef oversize warnings = %v", res.Warnings)
	}

	bigSyslog := `<34>1 2024-01-02T03:04:05Z host app 1 ID - ` + strings.Repeat("a", MaxLineBytes) + "\n"
	res, err = Parse(FormatSyslog, strings.NewReader(bigSyslog), defaultOpts())
	if err != nil || len(res.Events) != 0 || res.ParseErrors != 1 {
		t.Fatalf("syslog oversize res=%+v err=%v", res, err)
	}

	validFrame := `<34>1 2024-01-02T03:04:05Z host app 1 ID - octet message`
	bigFrame := strings.Repeat("A", MaxLineBytes+1)
	octetInput := fmt.Sprintf("%d %s%d %s\n", len(bigFrame), bigFrame, len(validFrame), validFrame)
	res, err = Parse(FormatSyslog, strings.NewReader(octetInput), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 1 {
		t.Fatalf("syslog oversized octet res=%+v err=%v", res, err)
	}
	if res.Events[0].Message != "octet message" {
		t.Fatalf("syslog oversized octet follow-up message = %q", res.Events[0].Message)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "maximum length") {
		t.Fatalf("syslog oversized octet warnings = %v", res.Warnings)
	}
}

func TestOTLPIncrementalMaxEventsAndDefaultSource(t *testing.T) {
	opts := defaultOpts()
	opts.MaxEvents = 2
	payload := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[
	  {"timeUnixNano":"1700000000000000000","body":{"stringValue":"one"}},
	  {"timeUnixNano":"1700000000000000001","body":{"stringValue":"two"}},
	  {"attributes":"not-an-array","body":{"stringValue":"bad"}}
	]}]}]}`
	res, err := Parse(FormatOTLP, strings.NewReader(payload), opts)
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 || !res.Truncated {
		t.Fatalf("otlp incremental res=%+v err=%v", res, err)
	}
	if res.Events[0].Message != "one" || res.Events[1].Message != "two" {
		t.Fatalf("otlp incremental events = %+v", res.Events)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "truncated: max_events") {
		t.Fatalf("otlp incremental warnings = %v", res.Warnings)
	}

	exact := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[
	  {"body":{"stringValue":"one"}},
	  {"body":{"stringValue":"two"}}
	]}]}]}`
	res, err = Parse(FormatOTLP, strings.NewReader(exact), opts)
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 || res.Truncated {
		t.Fatalf("otlp exact max res=%+v err=%v", res, err)
	}

	rawDefault := " \x00APP\x07Source " + strings.Repeat("Z", 100)
	wantDefault := "appsource " + strings.Repeat("z", 54)
	sourceOpts := defaultOpts()
	sourceOpts.DefaultSource = rawDefault
	res, err = Parse(FormatJSON, strings.NewReader(`{"message":"x"}`+"\n"), sourceOpts)
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("default source parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Source != wantDefault || len(res.Events[0].Source) > MaxSourceBytes {
		t.Fatalf("normalized default source = %q len=%d want %q", res.Events[0].Source, len(res.Events[0].Source), wantDefault)
	}

	ev := models.SecurityLogEvent{
		Source:  " \x00Ev\x1fENT" + strings.Repeat("A", 100),
		Message: "m",
	}
	if err := SanitizeEvent(&ev, sourceOpts); err != nil {
		t.Fatalf("source cap sanitize err = %v", err)
	}
	wantSource := "event" + strings.Repeat("a", 59)
	if ev.Source != wantSource || len(ev.Source) > MaxSourceBytes {
		t.Fatalf("capped source = %q len=%d want %q", ev.Source, len(ev.Source), wantSource)
	}

	ctrlReserved := defaultOpts()
	ctrlReserved.DefaultSource = "au\x01dit"
	if _, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`), ctrlReserved); !errors.Is(err, ErrReservedSource) {
		t.Fatalf("control-char reserved default err = %v", err)
	}
}

func TestDatadogSymlinkComponentsRejected(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	writeTestFile(t, realDir, "events.jsonl", []byte(datadogLine("1", "one")))
	writeTestFile(t, realDir, filepath.Join("sub", "events.jsonl"), []byte(datadogLine("2", "two")))
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	sep := string(os.PathSeparator)
	dirs := []string{
		link + sep,
		link + sep + ".",
		link + sep + "sub",
		link + sep + "." + sep + "sub",
	}
	for _, dir := range dirs {
		_, err := ImportDatadogArchive(context.Background(), LocalDirArchiveSource{Dir: dir}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error {
			return nil
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("symlink component dir %q err = %v, want symlink rejection", dir, err)
		}
	}
	filePath := filepath.Join(link, "events.jsonl")
	_, err := ImportDatadogArchive(context.Background(), LocalFileArchiveSource{Path: filePath}, DatadogImportOptions{ParseOptions: defaultOpts()}, func(batch []models.SecurityLogEvent) error {
		return nil
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("symlink component file %q err = %v, want symlink rejection", filePath, err)
	}
}

func TestOTLPUnixNanosOverflowRejected(t *testing.T) {
	payload := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[
	  {"timeUnixNano":"1e20","body":{"stringValue":"sci-string"}},
	  {"timeUnixNano":1e20,"body":{"stringValue":"sci-number"}},
	  {"timeUnixNano":"9223372036854775808","body":{"stringValue":"int-overflow"}},
	  {"timeUnixNano":"18446744073709551616","body":{"stringValue":"uint-overflow"}},
	  {"timeUnixNano":"1700000000123456789","body":{"stringValue":"valid"}}
	]}]}]}`
	res, err := Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 5 || res.ParseErrors != 0 {
		t.Fatalf("otlp nanos overflow res=%+v err=%v", res, err)
	}
	for i := 0; i < 4; i++ {
		if !res.Events[i].Timestamp.Equal(testNow()) {
			t.Fatalf("overflow event %d timestamp = %v, want fallback %v", i, res.Events[i].Timestamp, testNow())
		}
	}
	want := time.Unix(1700000000, 123456789).UTC()
	if !res.Events[4].Timestamp.Equal(want) {
		t.Fatalf("valid nanos timestamp = %v, want %v", res.Events[4].Timestamp, want)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "otlp: invalid timeUnixNano") {
		t.Fatalf("nanos warnings = %v", res.Warnings)
	}
	if _, ok := parseUnixNanosString("1e20"); ok {
		t.Fatal("parseUnixNanosString(1e20) accepted")
	}
	if _, ok := parseUnixNanosString("9.3e18"); ok {
		t.Fatal("parseUnixNanosString(9.3e18) accepted")
	}
	if _, ok := parseUnixNanosString("9223372036854775808"); ok {
		t.Fatal("parseUnixNanosString(int64 overflow) accepted")
	}
	if _, ok := parseUnixNanosValue(float64(1e20)); ok {
		t.Fatal("parseUnixNanosValue(1e20) accepted")
	}
	got, ok := parseUnixNanosString("1e18")
	if !ok || !got.Equal(time.Unix(1000000000, 0).UTC()) {
		t.Fatalf("parseUnixNanosString(1e18) = %v, %v", got, ok)
	}
}

func TestOTLPExhaustedAttributeIsolation(t *testing.T) {
	items := strings.TrimSuffix(strings.Repeat(`{"intValue":1},`, 1000), ",")
	payload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{
	  "attributes":[
	    {"key":"huge","value":{"arrayValue":{"values":[%s]}}},
	    {"key":"after","value":{"stringValue":"real-value"}}
	  ],
	  "body":{"arrayValue":{"values":[{"stringValue":"body-real"}]}}
	}]}]}]}`, items)
	res, err := Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("otlp isolation res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if ev.Fields["after"] != "real-value" {
		t.Fatalf("valid attribute after exhausted attribute = %q, fields=%+v", ev.Fields["after"], ev.Fields)
	}
	if ev.Message != `["body-real"]` {
		t.Fatalf("body after exhausted attribute = %q", ev.Message)
	}
	if got, ok := ev.Fields["huge"]; ok && len(got) > MaxFieldValueBytes {
		t.Fatalf("exhausted attribute not bounded: len=%d", len(got))
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "value budget exceeded") {
		t.Fatalf("budget warnings = %v", res.Warnings)
	}
}

func TestOTLPPropertyOrderAndDeterministicFields(t *testing.T) {
	ordered := `{"resourceLogs":[{
	  "scopeLogs":[
	    {"logRecords":[{"body":{"stringValue":"first"}}],"scope":{"name":"lib","version":"2.0"}},
	    {"logRecords":[{"body":{"stringValue":"second"}}]}
	  ],
	  "resource":{"attributes":[
	    {"key":"host.name","value":{"stringValue":"ordered-host"}},
	    {"key":"host.id","value":{"stringValue":"ordered-id"}},
	    {"key":"service.name","value":{"stringValue":"svc"}}
	  ]}
	}]}`
	res, err := Parse(FormatOTLP, strings.NewReader(ordered), defaultOpts())
	if err != nil || len(res.Events) != 2 || res.ParseErrors != 0 {
		t.Fatalf("ordered otlp res=%+v err=%v", res, err)
	}
	for i, ev := range res.Events {
		if ev.Hostname != "ordered-host" || ev.Fields["external_host_id"] != "ordered-id" || ev.Fields["service.name"] != "svc" {
			t.Fatalf("event %d resource metadata = %+v", i, ev)
		}
	}
	if res.Events[0].Fields["scope_name"] != "lib" || res.Events[0].Fields["scope_version"] != "2.0" {
		t.Fatalf("event 0 scope metadata missing: %+v", res.Events[0].Fields)
	}
	if _, ok := res.Events[1].Fields["scope_name"]; ok {
		t.Fatalf("event 1 inherited unrelated scope: %+v", res.Events[1].Fields)
	}

	var attrs []string
	attrs = append(attrs, `{"key":"host.id","value":{"stringValue":"det-id"}}`)
	for i := 0; i < 80; i++ {
		attrs = append(attrs, fmt.Sprintf(`{"key":"res_attr_%03d","value":{"stringValue":"v%03d"}}`, i, i))
	}
	var records strings.Builder
	for i := 0; i < 100; i++ {
		if i > 0 {
			records.WriteByte(',')
		}
		records.WriteString(`{"timeUnixNano":"1700000000000000000","body":{"stringValue":"same"}}`)
	}
	detPayload := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[%s]},"scopeLogs":[{"logRecords":[%s]}]}]}`,
		strings.Join(attrs, ","), records.String())
	opts := defaultOpts()
	opts.MaxEvents = 200
	detRes, err := Parse(FormatOTLP, strings.NewReader(detPayload), opts)
	if err != nil || len(detRes.Events) != 100 || detRes.ParseErrors != 0 {
		t.Fatalf("deterministic otlp count=%d errors=%d err=%v", len(detRes.Events), detRes.ParseErrors, err)
	}
	first := detRes.Events[0].Fields
	if len(first) != MaxFieldsPerEvent {
		t.Fatalf("deterministic field count = %d, want %d", len(first), MaxFieldsPerEvent)
	}
	if first["external_host_id"] != "det-id" || first["res_attr_000"] != "v000" {
		t.Fatalf("deterministic first fields = %+v", first)
	}
	for i := 1; i < len(detRes.Events); i++ {
		got := detRes.Events[i].Fields
		if len(got) != len(first) {
			t.Fatalf("event %d field count = %d", i, len(got))
		}
		for k, v := range first {
			if got[k] != v {
				t.Fatalf("event %d field %q = %q, want %q", i, k, got[k], v)
			}
		}
	}
	detRes2, err := Parse(FormatOTLP, strings.NewReader(detPayload), opts)
	if err != nil || len(detRes2.Events) != 100 {
		t.Fatalf("second deterministic parse err=%v", err)
	}
	for k, v := range first {
		if detRes2.Events[0].Fields[k] != v {
			t.Fatalf("nondeterministic field %q = %q, want %q", k, detRes2.Events[0].Fields[k], v)
		}
	}
}

func TestJSONAndSyslogQuadraticFieldKeyBounds(t *testing.T) {
	var jsonBuf strings.Builder
	jsonBuf.WriteString(`{"message":"m","`)
	jsonBuf.WriteString(strings.Repeat("a", 10000))
	jsonBuf.WriteString(`":{`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			jsonBuf.WriteByte(',')
		}
		fmt.Fprintf(&jsonBuf, `"k%04d":1`, i)
	}
	jsonBuf.WriteString("}}\n")
	jsonPayload := jsonBuf.String()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, err := Parse(FormatJSON, strings.NewReader(jsonPayload), defaultOpts())
	runtime.ReadMemStats(&after)
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("nested json res=%+v err=%v", res, err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Fatalf("nested json allocated %d bytes", alloc)
	}
	for k := range res.Events[0].Fields {
		if len(k) > MaxFieldKeyBytes {
			t.Fatalf("json field key exceeds bound: len=%d", len(k))
		}
	}

	var sysBuf strings.Builder
	sysBuf.WriteString("<34>1 2024-01-02T03:04:05Z host app 1 ID [")
	sysBuf.WriteString(strings.Repeat("s", 10000))
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sysBuf, ` p%04d="v"`, i)
	}
	sysBuf.WriteString("] msg\n")
	sysLine := sysBuf.String()

	runtime.GC()
	runtime.ReadMemStats(&before)
	res, err = Parse(FormatSyslog, strings.NewReader(sysLine), defaultOpts())
	runtime.ReadMemStats(&after)
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("nested syslog res=%+v err=%v", res, err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Fatalf("nested syslog allocated %d bytes", alloc)
	}
	ev := res.Events[0]
	if ev.Message != "msg" || len(ev.Fields) > MaxFieldsPerEvent {
		t.Fatalf("nested syslog event fields=%d message=%q", len(ev.Fields), ev.Message)
	}
	for k := range ev.Fields {
		if len(k) > MaxFieldKeyBytes {
			t.Fatalf("syslog field key exceeds bound: len=%d", len(k))
		}
	}
}

func TestDatadogInRootSymlinkRejected(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "archive")
	writeTestFile(t, dir, "real.jsonl", []byte(datadogLine("1", "real")))
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink("real.jsonl", link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	err := LocalDirArchiveSource{Dir: dir}.Walk(context.Background(), 0, func(ArchiveObject) error { return nil })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("in-root symlink walk err = %v, want symlink rejection", err)
	}
	rc, err := LocalDirArchiveSource{Dir: dir}.Open(context.Background(), "link.jsonl")
	if rc != nil {
		_ = rc.Close()
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("in-root symlink open err = %v, want symlink rejection", err)
	}
	rc, err = LocalFileArchiveSource{Path: link}.Open(context.Background(), link)
	if rc != nil {
		_ = rc.Close()
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("symlink file open err = %v, want symlink rejection", err)
	}
	rc, err = LocalFileArchiveSource{Path: link + string(os.PathSeparator)}.Open(context.Background(), link)
	if rc != nil {
		_ = rc.Close()
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("trailing-slash symlink file open err = %v, want symlink rejection", err)
	}
	dirLink := filepath.Join(base, "dirlink")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	err = LocalDirArchiveSource{Dir: dirLink + string(os.PathSeparator)}.Walk(context.Background(), 0, func(ArchiveObject) error { return nil })
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("trailing-slash symlink dir walk err = %v, want symlink rejection", err)
	}
}

func TestSanitizeEventProvenanceSlotReservation(t *testing.T) {
	fields := map[string]string{
		"external_host_id":   "ext-1",
		"original_timestamp": "2024-01-01T00:00:00Z",
	}
	for i := 0; i < 65; i++ {
		fields[fmt.Sprintf("aaa_%03d", i)] = fmt.Sprintf("v%d", i)
	}
	ev := models.SecurityLogEvent{Message: "m", Fields: fields}
	if err := SanitizeEvent(&ev, defaultOpts()); err != nil {
		t.Fatalf("sanitize err = %v", err)
	}
	if len(ev.Fields) != MaxFieldsPerEvent {
		t.Fatalf("field count = %d, want %d", len(ev.Fields), MaxFieldsPerEvent)
	}
	if ev.Fields["external_host_id"] != "ext-1" || ev.Fields["original_timestamp"] != "2024-01-01T00:00:00Z" {
		t.Fatalf("provenance fields dropped: %+v", ev.Fields)
	}
	if ev.Fields["aaa_000"] != "v0" {
		t.Fatalf("earliest non-provenance field missing: %+v", ev.Fields)
	}
	if _, ok := ev.Fields["aaa_062"]; ok {
		t.Fatalf("overflow field kept: %+v", ev.Fields)
	}
}

func TestNullRecordsRejected(t *testing.T) {
	res, err := Parse(FormatJSON, strings.NewReader("null\n"), defaultOpts())
	if err != nil || res.ParseErrors != 1 || len(res.Events) != 0 {
		t.Fatalf("jsonl null res=%+v err=%v", res, err)
	}
	res, err = Parse(FormatJSON, strings.NewReader(`[null,{"message":"ok"}]`), defaultOpts())
	if err != nil || res.ParseErrors != 1 || len(res.Events) != 1 || res.Events[0].Message != "ok" {
		t.Fatalf("json array null res=%+v err=%v", res, err)
	}
	res, err = Parse(FormatCanonical, strings.NewReader("null\n"), defaultOpts())
	if err != nil || res.ParseErrors != 1 || len(res.Events) != 0 {
		t.Fatalf("canonical line null res=%+v err=%v", res, err)
	}
	res, err = Parse(FormatCanonical, strings.NewReader(`[null,{"message":"ok"}]`), defaultOpts())
	if err != nil || res.ParseErrors != 1 || len(res.Events) != 1 || res.Events[0].Message != "ok" {
		t.Fatalf("canonical array null res=%+v err=%v", res, err)
	}
	otlpPayload := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[null,{"body":{"stringValue":"ok"}}]}]}]}`
	res, err = Parse(FormatOTLP, strings.NewReader(otlpPayload), defaultOpts())
	if err != nil || res.ParseErrors != 1 || len(res.Events) != 1 || res.Events[0].Message != "ok" {
		t.Fatalf("otlp null record res=%+v err=%v", res, err)
	}
}

func TestScientificNotationNanosTimestamp(t *testing.T) {
	payload := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"timeUnixNano":"1.25e18","body":{"stringValue":"sci"}}]}]}]}`
	res, err := Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("sci otlp res=%+v err=%v", res, err)
	}
	want := time.Unix(1250000000, 0).UTC()
	if !res.Events[0].Timestamp.Equal(want) {
		t.Fatalf("sci timestamp = %v, want %v", res.Events[0].Timestamp, want)
	}
	got, ok := parseUnixNanosString("1.25e18")
	if !ok || !got.Equal(want) {
		t.Fatalf("parseUnixNanosString(1.25e18) = %v, %v", got, ok)
	}
}

func TestOTLPScalarBudgetAndAttributeBounds(t *testing.T) {
	huge := strings.Repeat("a", maxOTLPValueBytes+1)
	scalarPayload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{
	  "body":{"stringValue":%q},
	  "attributes":[{"key":"big","value":{"stringValue":%q}}]
	}]}]}]}`, huge, huge)
	res, err := Parse(FormatOTLP, strings.NewReader(scalarPayload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("scalar budget res=%+v err=%v", res, err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "value budget exceeded") {
		t.Fatalf("scalar budget warnings = %v", res.Warnings)
	}

	attrs := []string{`{"key":"","value":{"stringValue":"empty"}}`}
	for i := 0; i < 2000; i++ {
		attrs = append(attrs, fmt.Sprintf(`{"key":"k_%04d","value":{"stringValue":"v%04d"}}`, i, i))
	}
	attrs = append(attrs, `{"key":"host.id","value":{"stringValue":"host-late"}}`)
	for i := 0; i < 100; i++ {
		attrs = append(attrs, `{"key":"host.id","value":{"stringValue":"dup"}}`)
	}
	attrs = append(attrs, `{"key":"","value":{"stringValue":"empty2"}}`)
	arrayJSON := "[" + strings.Join(attrs, ",") + "]"
	dec := json.NewDecoder(strings.NewReader(arrayJSON))
	flags := &otlpValueFlags{}
	parsed, err := parseOTLPKeyValueArray(dec, MaxFieldValueBytes, flags)
	if err != nil {
		t.Fatalf("parse attr array err = %v", err)
	}
	if len(parsed) > MaxFieldsPerEvent+17 {
		t.Fatalf("parsed attr count = %d, want bounded", len(parsed))
	}
	payload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{
	  "body":{"stringValue":"attrs"},
	  "attributes":%s
	}]}]}]}`, arrayJSON)
	res, err = Parse(FormatOTLP, strings.NewReader(payload), defaultOpts())
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 {
		t.Fatalf("attr bounds res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if len(ev.Fields) > MaxFieldsPerEvent {
		t.Fatalf("field count = %d, max %d", len(ev.Fields), MaxFieldsPerEvent)
	}
	if ev.Fields["external_host_id"] != "host-late" {
		t.Fatalf("special host.id dropped: %+v", ev.Fields)
	}
	if _, exists := ev.Fields[""]; exists {
		t.Fatalf("empty attribute key kept: %+v", ev.Fields)
	}
}

func TestOTLPSharedScopeAndDefaultHostNormalizedOnce(t *testing.T) {
	huge := strings.Repeat("s\x00", 32<<10)
	quotedRaw, err := json.Marshal(huge)
	if err != nil {
		t.Fatalf("marshal scope: %v", err)
	}
	quoted := string(quotedRaw)
	var records strings.Builder
	for i := 0; i < 500; i++ {
		if i > 0 {
			records.WriteByte(',')
		}
		records.WriteString(`{"timeUnixNano":"1700000000000000000","body":{"stringValue":"scope"}}`)
	}
	payload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{
	  "scope":{"name":%s,"version":%s},
	  "logRecords":[%s]
	}]}]}`, quoted, quoted, records.String())
	opts := defaultOpts()
	opts.MaxEvents = 500
	opts.DefaultHost = strings.Repeat("h\x00", 32<<10)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, err := Parse(FormatOTLP, strings.NewReader(payload), opts)
	runtime.ReadMemStats(&after)
	if err != nil || len(res.Events) != 500 || res.ParseErrors != 0 {
		t.Fatalf("scope parse count=%d errors=%d err=%v", len(res.Events), res.ParseErrors, err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Fatalf("otlp scope parse allocated %d bytes", alloc)
	}
	for i, ev := range res.Events {
		if len(ev.Fields["scope_name"]) > MaxFieldValueBytes || strings.IndexByte(ev.Fields["scope_name"], 0) >= 0 {
			t.Fatalf("event %d scope_name invalid len=%d", i, len(ev.Fields["scope_name"]))
		}
		if len(ev.Hostname) > 255 || strings.IndexByte(ev.Hostname, 0) >= 0 || ev.Hostname == "" {
			t.Fatalf("event %d hostname invalid len=%d", i, len(ev.Hostname))
		}
	}

	jsonInput := strings.Repeat(`{"message":"json"}`+"\n", 500)
	opts = defaultOpts()
	opts.MaxEvents = 500
	opts.DefaultHost = strings.Repeat("d\x00", 32<<10)
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, err = Parse(FormatJSON, strings.NewReader(jsonInput), opts)
	runtime.ReadMemStats(&after)
	if err != nil || len(res.Events) != 500 {
		t.Fatalf("json default host res=%d err=%v", len(res.Events), err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8<<20 {
		t.Fatalf("json default host parse allocated %d bytes", alloc)
	}
	if len(res.Events[0].Hostname) > 255 || strings.IndexByte(res.Events[0].Hostname, 0) >= 0 || res.Events[0].Hostname == "" {
		t.Fatalf("json hostname invalid len=%d", len(res.Events[0].Hostname))
	}
}

func TestOTLPMaxEventsRetainsTrailingScopeAndResource(t *testing.T) {
	payload := `{"resourceLogs":[{
	  "scopeLogs":[{
	    "logRecords":[
	      {"body":{"stringValue":"first"}},
	      {"body":{"stringValue":"second"}},
	      {"body":{"stringValue":"third"}}
	    ],
	    "scope":{"name":"late-scope","version":"2.0"}
	  }],
	  "resource":{"attributes":[
	    {"key":"host.id","value":{"stringValue":"late-host-id"}},
	    {"key":"host.name","value":{"stringValue":"late-host"}}
	  ]}
	},{
	  "resource":{"attributes":[{"key":"host.id","value":{"stringValue":"other-host-id"}}]},
	  "scopeLogs":[{"logRecords":[{"body":{"stringValue":"other"}}]}]
	}]}`
	opts := defaultOpts()
	opts.MaxEvents = 1
	res, err := Parse(FormatOTLP, strings.NewReader(payload), opts)
	if err != nil || len(res.Events) != 1 || res.ParseErrors != 0 || !res.Truncated {
		t.Fatalf("otlp early stop res=%+v err=%v", res, err)
	}
	ev := res.Events[0]
	if ev.Message != "first" {
		t.Fatalf("retained message = %q", ev.Message)
	}
	if ev.Fields["external_host_id"] != "late-host-id" || ev.Hostname != "late-host" {
		t.Fatalf("trailing resource lost: host=%q fields=%+v", ev.Hostname, ev.Fields)
	}
	if ev.Fields["scope_name"] != "late-scope" || ev.Fields["scope_version"] != "2.0" {
		t.Fatalf("trailing scope lost: %+v", ev.Fields)
	}
	if !strings.Contains(strings.Join(res.Warnings, "|"), "truncated: max_events") {
		t.Fatalf("truncation warnings = %v", res.Warnings)
	}
}

func TestProvenancePreservedAfterSixtyFiveOrdinaryFields(t *testing.T) {
	ordinary := map[string]string{}
	for i := 0; i < 65; i++ {
		ordinary[fmt.Sprintf("aaa_%03d", i)] = fmt.Sprintf("v%d", i)
	}
	ev := models.SecurityLogEvent{HostID: "late-sanitize", Message: "m", Fields: ordinary}
	if err := SanitizeEvent(&ev, defaultOpts()); err != nil {
		t.Fatalf("sanitize err = %v", err)
	}
	if ev.Fields["external_host_id"] != "late-sanitize" || len(ev.Fields) != MaxFieldsPerEvent {
		t.Fatalf("sanitize provenance lost: len=%d fields=%+v", len(ev.Fields), ev.Fields)
	}

	var otlpAttrs []string
	for i := 0; i < 65; i++ {
		otlpAttrs = append(otlpAttrs, fmt.Sprintf(`{"key":"aaa_%03d","value":{"stringValue":"v%03d"}}`, i, i))
	}
	otlpAttrs = append(otlpAttrs, `{"key":"host.id","value":{"stringValue":"late-otlp"}}`)
	otlpPayload := fmt.Sprintf(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{
	  "body":{"stringValue":"m"},
	  "attributes":[%s]
	}]}]}]}`, strings.Join(otlpAttrs, ","))
	res, err := Parse(FormatOTLP, strings.NewReader(otlpPayload), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("otlp parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Fields["external_host_id"] != "late-otlp" || len(res.Events[0].Fields) > MaxFieldsPerEvent {
		t.Fatalf("otlp provenance lost: len=%d fields=%+v", len(res.Events[0].Fields), res.Events[0].Fields)
	}

	var cefParts []string
	for i := 0; i < 65; i++ {
		cefParts = append(cefParts, fmt.Sprintf("aaa_%03d=v%03d", i, i))
	}
	cefParts = append(cefParts, "host_id=late-cef")
	cefLine := "CEF:0|V|P|1|S|N|3|" + strings.Join(cefParts, " ") + "\n"
	res, err = Parse(FormatCEF, strings.NewReader(cefLine), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("cef parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Fields["external_host_id"] != "late-cef" || len(res.Events[0].Fields) > MaxFieldsPerEvent {
		t.Fatalf("cef provenance lost: len=%d fields=%+v", len(res.Events[0].Fields), res.Events[0].Fields)
	}

	leefParts := append([]string(nil), cefParts[:len(cefParts)-1]...)
	leefParts = append(leefParts, "host_id=late-leef")
	leefLine := "LEEF:1.0|V|P|1.0|E1|" + strings.Join(leefParts, "\t") + "\n"
	res, err = Parse(FormatLEEF, strings.NewReader(leefLine), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("leef parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Fields["external_host_id"] != "late-leef" || len(res.Events[0].Fields) > MaxFieldsPerEvent {
		t.Fatalf("leef provenance lost: len=%d fields=%+v", len(res.Events[0].Fields), res.Events[0].Fields)
	}

	var jsonParts []string
	for i := 0; i < 65; i++ {
		jsonParts = append(jsonParts, fmt.Sprintf(`"aaa_%03d":"v%03d"`, i, i))
	}
	jsonParts = append(jsonParts, `"host_id":"late-json"`)
	jsonLine := `{"message":"m",` + strings.Join(jsonParts, ",") + "}\n"
	res, err = Parse(FormatJSON, strings.NewReader(jsonLine), defaultOpts())
	if err != nil || len(res.Events) != 1 {
		t.Fatalf("json parse res=%+v err=%v", res, err)
	}
	if res.Events[0].Fields["external_host_id"] != "late-json" || len(res.Events[0].Fields) > MaxFieldsPerEvent {
		t.Fatalf("json provenance lost: len=%d fields=%+v", len(res.Events[0].Fields), res.Events[0].Fields)
	}
}

func countProcessFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func exerciseArchiveSource(t *testing.T, src ArchiveSource, ctx context.Context) {
	t.Helper()
	err := src.Walk(ctx, 0, func(obj ArchiveObject) error {
		rc, err := src.Open(ctx, obj.Key)
		if err != nil {
			return err
		}
		_, rerr := io.Copy(io.Discard, rc)
		cerr := rc.Close()
		if rerr != nil {
			return rerr
		}
		return cerr
	})
	if err != nil {
		t.Fatalf("archive walk/open err = %v", err)
	}
}

func TestArchiveSourcesNoFDLeak(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc/self/fd is linux-only")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "a.jsonl", []byte(datadogLine("1", "a")))
	writeTestFile(t, dir, "sub/b.jsonl", []byte(datadogLine("2", "b")))
	ctx := context.Background()
	dirSrc := LocalDirArchiveSource{Dir: dir}
	fileSrc := LocalFileArchiveSource{Path: filepath.Join(dir, "a.jsonl")}

	before := countProcessFDs(t)
	for i := 0; i < 3; i++ {
		exerciseArchiveSource(t, dirSrc, ctx)
	}
	after := countProcessFDs(t)
	if after > before {
		t.Fatalf("LocalDirArchiveSource leaked FDs: before=%d after=%d", before, after)
	}

	before = after
	for i := 0; i < 3; i++ {
		exerciseArchiveSource(t, fileSrc, ctx)
	}
	after = countProcessFDs(t)
	if after > before {
		t.Fatalf("LocalFileArchiveSource leaked FDs: before=%d after=%d", before, after)
	}

	before = after
	opts := DatadogImportOptions{ParseOptions: defaultOpts()}
	for i := 0; i < 3; i++ {
		if _, err := ImportDatadogArchive(ctx, dirSrc, opts, func([]models.SecurityLogEvent) error { return nil }); err != nil {
			t.Fatalf("datadog import err = %v", err)
		}
	}
	after = countProcessFDs(t)
	if after > before {
		t.Fatalf("ImportDatadogArchive leaked FDs: before=%d after=%d", before, after)
	}
}

func TestFinalDiffFixesOTLPProvenancePanicJSONLReservedAndDefaultHost(t *testing.T) {
	// 1. OTLP resource with 64 ordinary attrs + original_timestamp + additional ordinary attrs (no panic, provenance preserved)
	var attrParts []string
	for i := 0; i < 64; i++ {
		attrParts = append(attrParts, fmt.Sprintf(`{"key":"a_%02d","value":{"stringValue":"v"}}`, i))
	}
	attrParts = append(attrParts, `{"key":"original_timestamp","value":{"stringValue":"2024-01-01T00:00:00Z"}}`)
	attrParts = append(attrParts, `{"key":"a_00_early","value":{"stringValue":"v"}}`)
	attrParts = append(attrParts, `{"key":"z_99_late","value":{"stringValue":"v"}}`)
	for i := 0; i < 20; i++ {
		attrParts = append(attrParts, fmt.Sprintf(`{"key":"b_%02d","value":{"stringValue":"v"}}`, i))
	}
	attrParts = append(attrParts, `{"key":"external_host_id","value":{"stringValue":"ext-otlp-85"}}`)

	payload := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[%s],"attributes":[{"key":"dup_extra","value":{"stringValue":"x"}}]},"scopeLogs":[{"logRecords":[{"body":{"stringValue":"hello"}}]}]}]}`, strings.Join(attrParts, ","))
	res, err := Parse(FormatOTLP, strings.NewReader(payload), ParseOptions{Now: time.Now().UTC()})
	if err != nil {
		t.Fatalf("Parse OTLP: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Fields["original_timestamp"] != "2024-01-01T00:00:00Z" || ev.Fields["external_host_id"] != "ext-otlp-85" {
		t.Fatalf("OTLP provenance lost: orig=%q ext=%q len=%d", ev.Fields["original_timestamp"], ev.Fields["external_host_id"], len(ev.Fields))
	}
	if len(ev.Fields) > MaxFieldsPerEvent {
		t.Fatalf("OTLP fields len = %d, want <= %d", len(ev.Fields), MaxFieldsPerEvent)
	}

	// 2. JSONL with 65 ordinary keys + explicit external_host_id & original_timestamp (not via host_id alias)
	obj := map[string]any{"message": "jsonl-prov"}
	for i := 0; i < 65; i++ {
		obj[fmt.Sprintf("a_%02d", i)] = "v"
	}
	obj["external_host_id"] = "ext-jsonl-direct"
	obj["original_timestamp"] = "2024-02-02T00:00:00Z"
	rawJSON, _ := json.Marshal(obj)
	jres, err := Parse(FormatJSON, bytes.NewReader(rawJSON), ParseOptions{Now: time.Now().UTC(), DefaultHost: strings.Repeat("h", 64*1024) + "\x00end"})
	if err != nil {
		t.Fatalf("Parse JSON: %v", err)
	}
	if len(jres.Events) != 1 {
		t.Fatalf("json events = %d, want 1", len(jres.Events))
	}
	jev := jres.Events[0]
	if jev.Fields["external_host_id"] != "ext-jsonl-direct" || jev.Fields["original_timestamp"] != "2024-02-02T00:00:00Z" {
		t.Fatalf("JSONL direct provenance lost: ext=%q orig=%q", jev.Fields["external_host_id"], jev.Fields["original_timestamp"])
	}
	if len(jev.Hostname) != 255 || strings.Contains(jev.Hostname, "\x00") {
		t.Fatalf("normalized DefaultHost len=%d", len(jev.Hostname))
	}
}
