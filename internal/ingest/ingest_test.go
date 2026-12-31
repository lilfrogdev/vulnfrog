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
		"syslog": FormatSyslog, "rfc5424": FormatSyslog,
		"json": FormatJSON, "jsonl": FormatJSON, "ndjson": FormatJSON,
		"datadog-s3": FormatDatadogS3, "canonical": FormatCanonical,
		"dns": FormatDNS, "suricata": FormatSuricata,
	}
	for raw, want := range cases {
		got, err := ParseFormat(raw)
		if err != nil || got != want {
			t.Fatalf("ParseFormat(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"xml", "otlp", "otlp-json", "otlp_logs", "cef", "CEF", "leef", "LEEF"} {
		if _, err := ParseFormat(raw); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("ParseFormat(%q) err = %v, want ErrUnsupportedFormat", raw, err)
		}
	}
	for _, s := range []string{
		"audit", "AUDIT", " audit\x00", "ebpf", "EBPF", "\x00ebpf ",
		"runtime", "Runtime", " runtime\x00", "\x00RUNTIME",
		" ext\u0081ERnal_\x1fDECOY\x00 ", "external_decoy", "EXTERNAL_DECOY", " external_decoy\x00", "\x00EXTERNAL_DECOY ",
	} {
		if !IsReservedSource(s) {
			t.Fatalf("IsReservedSource(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"external_audit", "audit_log", "syslog", "runtime_log", "external_runtime", "external_decoy_log", "decoy", ""} {
		if IsReservedSource(s) {
			t.Fatalf("IsReservedSource(%q) = true, want false", s)
		}
	}

	for _, src := range []string{"audit", "EBPF", " runtime ", "external_decoy", " EXTERNAL_DECOY ", "Exte\trnal_\nDeCoy "} {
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
		`{"message":"c","source":"runtime"}` + "\n" +
		`{"message":"d","source":"external_decoy"}` + "\n"
	res, err := Parse(FormatJSON, strings.NewReader(input), opts)
	if err != nil {
		t.Fatalf("remap parse err = %v", err)
	}
	if len(res.Events) != 4 ||
		res.Events[0].Source != "external_audit" ||
		res.Events[1].Source != "external_ebpf" ||
		res.Events[2].Source != "external_runtime" ||
		res.Events[3].Source != "external_runtime" {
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
	badDecoy := defaultOpts()
	badDecoy.DefaultSource = " EXTERNAL_DECOY\x00 "
	if _, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`), badDecoy); !errors.Is(err, ErrReservedSource) {
		t.Fatalf("reserved external_decoy default source err = %v, want ErrReservedSource", err)
	}
	remapDecoy := defaultOpts()
	remapDecoy.RemapReservedSources = true
	remapDecoy.DefaultSource = "external_decoy"
	remapped, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`+"\n"), remapDecoy)
	if err != nil || len(remapped.Events) != 1 || remapped.Events[0].Source != "external_runtime" {
		t.Fatalf("remap external_decoy res=%+v err=%v", remapped, err)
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

func TestJSONDefaultSourceNormalization(t *testing.T) {
	rawDefault := " \x00APP\x07Source " + strings.Repeat("Z", 100)
	wantDefault := "appsource " + strings.Repeat("z", 54)
	sourceOpts := defaultOpts()
	sourceOpts.DefaultSource = rawDefault
	res, err := Parse(FormatJSON, strings.NewReader(`{"message":"x"}`+"\n"), sourceOpts)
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
}

func TestJSONDefaultHostNormalizedOnce(t *testing.T) {
	var before, after runtime.MemStats
	jsonInput := strings.Repeat(`{"message":"json"}`+"\n", 500)
	opts := defaultOpts()
	opts.MaxEvents = 500
	opts.DefaultHost = strings.Repeat("d\x00", 32<<10)
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, err := Parse(FormatJSON, strings.NewReader(jsonInput), opts)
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

	var jsonParts []string
	for i := 0; i < 65; i++ {
		jsonParts = append(jsonParts, fmt.Sprintf(`"aaa_%03d":"v%03d"`, i, i))
	}
	jsonParts = append(jsonParts, `"host_id":"late-json"`)
	jsonLine := `{"message":"m",` + strings.Join(jsonParts, ",") + "}\n"
	res, err := Parse(FormatJSON, strings.NewReader(jsonLine), defaultOpts())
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

func TestJSONLProvenancePreservedAndDefaultHost(t *testing.T) {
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
