package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var testNow = time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)

func TestParseAuthLineSSHFailures(t *testing.T) {
	cases := []struct {
		line  string
		actor string
		ip    string
	}{
		{"Dec  7 01:02:03 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 44221 ssh2", "root", "203.0.113.5"},
		{"Dec  7 01:02:03 web01 sshd[1234]: Failed password for invalid user admin from 198.51.100.9 port 50022 ssh2", "admin", "198.51.100.9"},
		{"Dec  7 01:02:03 web01 sshd[1234]: Invalid user bob from 192.0.2.44 port 40000", "bob", "192.0.2.44"},
	}
	for _, tc := range cases {
		event, ok := ParseAuthLine(tc.line, testNow)
		if !ok {
			t.Fatalf("not parsed: %s", tc.line)
		}
		if event.Source != "auth" || event.Category != "ssh_failed" || event.Severity != models.SeverityMedium {
			t.Errorf("unexpected event: %+v", event)
		}
		if event.Actor != tc.actor || event.SrcIP != tc.ip {
			t.Errorf("actor/ip = %q/%q, want %q/%q", event.Actor, event.SrcIP, tc.actor, tc.ip)
		}
		if event.Process != "sshd" {
			t.Errorf("process = %q, want sshd", event.Process)
		}
		if event.Message == "" {
			t.Error("message should be populated")
		}
		want := time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC)
		if !event.Timestamp.Equal(want) {
			t.Errorf("timestamp = %v, want %v", event.Timestamp, want)
		}
	}
}

func TestParseAuthLineSSHAccepted(t *testing.T) {
	event, ok := ParseAuthLine("Dec  7 01:02:03 web01 sshd[1234]: Accepted publickey for deploy from 10.0.0.5 port 51234 ssh2: RSA SHA256:abc", testNow)
	if !ok {
		t.Fatal("publickey accepted line not parsed")
	}
	if event.Category != "ssh_accepted" || event.Severity != models.SeverityInfo {
		t.Errorf("unexpected event: %+v", event)
	}
	if event.Actor != "deploy" || event.SrcIP != "10.0.0.5" || event.Fields["auth_method"] != "publickey" {
		t.Errorf("unexpected accepted metadata: %+v", event)
	}

	root, ok := ParseAuthLine("2026-12-07T01:02:03Z web01 sshd[1234]: Accepted password for root from 10.0.0.6 port 40000 ssh2", testNow)
	if !ok {
		t.Fatal("ISO timestamp accepted line not parsed")
	}
	if root.Severity != models.SeverityLow {
		t.Errorf("root login severity = %q, want low", root.Severity)
	}
	if root.Fields["auth_method"] != "password" {
		t.Errorf("auth method = %q, want password", root.Fields["auth_method"])
	}
	if want := time.Date(2026, 12, 7, 1, 2, 3, 0, time.UTC); !root.Timestamp.Equal(want) {
		t.Errorf("ISO timestamp = %v, want %v", root.Timestamp, want)
	}
}

func TestParseAuthLineSudo(t *testing.T) {
	event, ok := ParseAuthLine("Dec  7 01:02:04 web01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt-get update", testNow)
	if !ok {
		t.Fatal("sudo line not parsed")
	}
	if event.Category != "sudo" || event.Severity != models.SeverityLow {
		t.Errorf("unexpected event: %+v", event)
	}
	if event.Actor != "deploy" {
		t.Errorf("actor = %q, want deploy", event.Actor)
	}
	if event.Fields["target_user"] != "root" || event.Fields["command"] != "/usr/bin/apt-get update" {
		t.Errorf("unexpected fields: %+v", event.Fields)
	}

	sensitive, ok := ParseAuthLine("Dec  7 01:02:05 web01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/chmod 777 /etc/shadow", testNow)
	if !ok {
		t.Fatal("sensitive sudo line not parsed")
	}
	if sensitive.Severity != models.SeverityMedium {
		t.Errorf("sensitive sudo severity = %q, want medium", sensitive.Severity)
	}

	if _, ok := ParseAuthLine("Dec  7 01:02:06 web01 sudo: pam_unix(sudo:session): session opened for user root by deploy(uid=1000)", testNow); ok {
		t.Error("session line without USER=/COMMAND= should not become a sudo event")
	}
}

func TestParseAuthLineUserChanges(t *testing.T) {
	cases := []struct {
		line  string
		actor string
	}{
		{"Dec  7 01:02:05 web01 useradd[2345]: new user: name=alice, UID=1001, GID=1001, home=/home/alice, shell=/bin/bash", "alice"},
		{"Dec  7 01:02:06 web01 usermod[2346]: change user 'bob' shell from '/bin/sh' to '/bin/bash'", ""},
		{"Dec  7 01:02:07 web01 passwd[2347]: password changed for carol", "carol"},
		{"Dec  7 01:02:08 web01 userdel[2348]: delete user 'dave'", ""},
	}
	for _, tc := range cases {
		event, ok := ParseAuthLine(tc.line, testNow)
		if !ok {
			t.Fatalf("not parsed: %s", tc.line)
		}
		if event.Category != "user_change" || event.Severity != models.SeverityMedium {
			t.Errorf("unexpected event: %+v", event)
		}
		if event.Actor != tc.actor {
			t.Errorf("actor = %q, want %q", event.Actor, tc.actor)
		}
	}

	if _, ok := ParseAuthLine("Dec  7 01:02:09 web01 systemd[1]: Started daily apt upgrade.", testNow); ok {
		t.Error("unrelated line should not parse as auth event")
	}
}

func TestParseAuditLine(t *testing.T) {
	success := `type=USER_AUTH msg=audit(1733530000.123:456): pid=1234 uid=0 auid=1000 ses=3 subj=unconfined msg='op=PAM:authentication grantors=pam_unix acct="deploy" exe="/usr/sbin/sshd" hostname=10.0.0.1 addr=203.0.113.5 terminal=ssh res=success'`
	event, ok := ParseAuditLine(success, testNow)
	if !ok {
		t.Fatal("USER_AUTH not parsed")
	}
	if event.Source != "auditd" || event.Category != "audit_event" || event.Severity != models.SeverityInfo {
		t.Errorf("unexpected event: %+v", event)
	}
	if event.Actor != "deploy" || event.SrcIP != "203.0.113.5" || event.Process != "sshd" {
		t.Errorf("unexpected metadata: %+v", event)
	}
	if event.Fields["type"] != "USER_AUTH" || event.Fields["auid"] != "1000" || event.Fields["res"] != "success" {
		t.Errorf("unexpected fields: %+v", event.Fields)
	}
	if want := time.Unix(1733530000, 123*int64(time.Millisecond)).UTC(); !event.Timestamp.Equal(want) {
		t.Errorf("timestamp = %v, want %v", event.Timestamp, want)
	}

	failed := `type=USER_ACCT msg=audit(1733530001.250:457): pid=1234 uid=0 auid=1000 msg='op=PAM:accounting acct="deploy" exe="/usr/sbin/sshd" addr=203.0.113.5 res=failed'`
	event, ok = ParseAuditLine(failed, testNow)
	if !ok {
		t.Fatal("failed USER_ACCT not parsed")
	}
	if event.Severity != models.SeverityMedium {
		t.Errorf("failed severity = %q, want medium", event.Severity)
	}

	execve := `type=EXECVE msg=audit(1733530100.500:458): argc=2 a0="cat" a1="/etc/shadow"`
	event, ok = ParseAuditLine(execve, testNow)
	if !ok {
		t.Fatal("EXECVE not parsed")
	}
	if event.Category != "audit_event" || event.Process != "cat" || event.Fields["a0"] != "cat" {
		t.Errorf("unexpected EXECVE event: %+v", event)
	}

	addUser := `type=ADD_USER msg=audit(1733530200.250:459): pid=2000 uid=0 auid=1000 ses=2 msg='op=add-user acct="bob" exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`
	event, ok = ParseAuditLine(addUser, testNow)
	if !ok {
		t.Fatal("ADD_USER not parsed")
	}
	if event.Category != "user_change" || event.Severity != models.SeverityMedium || event.Actor != "bob" {
		t.Errorf("unexpected ADD_USER event: %+v", event)
	}

	mac := `type=MAC_STATUS msg=audit(1733530300.750:460): enforcing=1 old_enforcing=0 auid=1000 ses=2`
	event, ok = ParseAuditLine(mac, testNow)
	if !ok {
		t.Fatal("MAC_STATUS not parsed")
	}
	if event.Severity != models.SeverityHigh {
		t.Errorf("MAC_STATUS severity = %q, want high", event.Severity)
	}

	if _, ok := ParseAuditLine("Dec  7 01:02:03 web01 sshd[1]: unrelated", testNow); ok {
		t.Error("non-audit line should not parse")
	}
}

func TestParseFirewallLine(t *testing.T) {
	cases := []struct {
		line string
		ip   string
		port string
	}{
		{"Dec  7 01:02:08 web01 kernel: [45678.123456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=54 ID=12345 DF PROTO=TCP SPT=44321 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0", "203.0.113.5", "22"},
		{"Dec  7 01:02:09 web01 kernel: [45679.1] NFT_DROP IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.5 PROTO=TCP SPT=5555 DPT=443", "198.51.100.7", "443"},
		{"Dec  7 01:02:10 web01 kernel: [45680.2] IPTABLES IN=eth0 OUT= SRC=192.0.2.10 DST=10.0.0.5 PROTO=UDP SPT=1234 DPT=53", "192.0.2.10", "53"},
		{"Dec  7 01:02:11 web01 kernel: [45681.3] IN=eth0 OUT= SRC=192.0.2.11 DST=10.0.0.5 PROTO=TCP SPT=1111 DPT=8080 DROP", "192.0.2.11", "8080"},
	}
	for _, tc := range cases {
		event, ok := ParseFirewallLine(tc.line, testNow)
		if !ok {
			t.Fatalf("not parsed: %s", tc.line)
		}
		if event.Source != "firewall" || event.Category != "firewall_block" ||
			event.Severity != models.SeverityLow || event.Process != "kernel" {
			t.Errorf("unexpected event: %+v", event)
		}
		if event.SrcIP != tc.ip || event.Fields["dpt"] != tc.port {
			t.Errorf("src/dpt = %q/%q, want %q/%q", event.SrcIP, event.Fields["dpt"], tc.ip, tc.port)
		}
		if event.Fields["in"] != "eth0" || event.Fields["dst"] != "10.0.0.5" {
			t.Errorf("missing IN/DST fields: %+v", event.Fields)
		}
	}

	if _, ok := ParseFirewallLine("Dec  7 01:02:12 web01 kernel: [45682.4] EXT4-fs (sda1): mounted filesystem", testNow); ok {
		t.Error("unrelated kernel line should not parse")
	}
}

func TestParseJournaldJSON(t *testing.T) {
	line := journalJSONLine(t, map[string]string{
		"__REALTIME_TIMESTAMP": "1796605323000000",
		"__CURSOR":             "s=abc;b=1",
		"_COMM":                "sshd",
		"SYSLOG_IDENTIFIER":    "sshd",
		"MESSAGE":              "Failed password for invalid user admin from 203.0.113.5 port 40000 ssh2",
	})
	event, ok := ParseJournaldJSON(line, testNow)
	if !ok {
		t.Fatal("journald ssh line not parsed")
	}
	if event.Source != "auth" || event.Category != "ssh_failed" || event.Actor != "admin" || event.SrcIP != "203.0.113.5" {
		t.Errorf("unexpected event: %+v", event)
	}
	if want := time.UnixMicro(1796605323000000).UTC(); !event.Timestamp.Equal(want) {
		t.Errorf("timestamp = %v, want %v", event.Timestamp, want)
	}

	docker := journalJSONLine(t, map[string]string{
		"__REALTIME_TIMESTAMP": "1796605323000000",
		"_COMM":                "dockerd",
		"SYSLOG_IDENTIFIER":    "dockerd",
		"MESSAGE":              `level=warning msg="failed to start container"`,
	})
	event, ok = ParseJournaldJSON(docker, testNow)
	if !ok {
		t.Fatal("dockerd line not parsed")
	}
	if event.Source != "journald" || event.Category != "docker_event" || event.Process != "dockerd" {
		t.Errorf("unexpected docker event: %+v", event)
	}

	sshd := journalJSONLine(t, map[string]string{
		"__REALTIME_TIMESTAMP": "1796605323000000",
		"_COMM":                "sshd",
		"MESSAGE":              "Connection closed by authenticating user deploy 10.0.0.5 port 51234 [preauth]",
	})
	event, ok = ParseJournaldJSON(sshd, testNow)
	if !ok {
		t.Fatal("generic sshd line not parsed")
	}
	if event.Source != "journald" || event.Category != "audit_event" {
		t.Errorf("unexpected sshd event: %+v", event)
	}

	if _, ok := ParseJournaldJSON("not json", testNow); ok {
		t.Error("invalid JSON should not parse")
	}
	cron := journalJSONLine(t, map[string]string{"_COMM": "cron", "MESSAGE": "job finished"})
	if _, ok := ParseJournaldJSON(cron, testNow); ok {
		t.Error("non-security journald line should not parse")
	}
}

func TestCollectLogsCursorPersistence(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	writeLogFile(t, auth, sshFailLine("alice"), sshFailLine("bob"))
	opts := logTestOptions(dir, auth)

	first, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("first tick: %v", err)
	}
	if len(first.Events) != 2 {
		t.Fatalf("first tick events = %d, want 2", len(first.Events))
	}
	if got := eventActors(first.Events); got != "alice,bob" {
		t.Errorf("first tick actors = %q, want alice,bob", got)
	}
	info, err := os.Stat(auth)
	if err != nil {
		t.Fatalf("stat auth: %v", err)
	}
	cursor, ok := first.Cursor.Files[auth]
	if !ok || cursor.Offset != info.Size() {
		t.Fatalf("cursor = %+v (ok=%v), want offset %d", cursor, ok, info.Size())
	}
	if _, err := os.Stat(opts.CursorPath); !os.IsNotExist(err) {
		t.Error("CollectLogs must not persist the cursor itself")
	}
	saveCursor(t, opts, first)

	second, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("second tick: %v", err)
	}
	if len(second.Events) != 0 {
		t.Fatalf("second tick re-read %d events", len(second.Events))
	}

	appendLogFile(t, auth, sshFailLine("carol"))
	third := collectAndSave(t, opts)
	if got := eventActors(third.Events); got != "carol" {
		t.Errorf("third tick actors = %q, want carol", got)
	}
}

func TestCollectLogsRotationResetsOffset(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	writeLogFile(t, auth, sshFailLine("before"))
	opts := logTestOptions(dir, auth)

	first := collectAndSave(t, opts)
	if len(first.Events) != 1 {
		t.Fatalf("first tick events = %d, want 1", len(first.Events))
	}

	rotated := filepath.Join(dir, "auth.log.new")
	writeLogFile(t, rotated, sshFailLine("after-one"), sshFailLine("after-two"))
	if err := os.Rename(rotated, auth); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	second := collectAndSave(t, opts)
	if got := eventActors(second.Events); got != "after-one,after-two" {
		t.Errorf("rotated tick actors = %q, want after-one,after-two", got)
	}
}

func TestCollectLogsTruncationResetsOffset(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	writeLogFile(t, auth, sshFailLine("first"), sshFailLine("second"))
	opts := logTestOptions(dir, auth)

	first := collectAndSave(t, opts)
	if len(first.Events) != 2 {
		t.Fatalf("first tick events = %d, want 2", len(first.Events))
	}

	writeLogFile(t, auth, sshFailLine("replacement"))
	second := collectAndSave(t, opts)
	if got := eventActors(second.Events); got != "replacement" {
		t.Errorf("truncated tick actors = %q, want replacement", got)
	}
}

func TestCollectLogsMaxEventsBound(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	actors := []string{"u1", "u2", "u3", "u4", "u5"}
	lines := make([]string, 0, len(actors))
	for _, actor := range actors {
		lines = append(lines, sshFailLine(actor))
	}
	writeLogFile(t, auth, lines...)

	opts := logTestOptions(dir, auth)
	opts.MaxEvents = 2

	var got []string
	for i := 0; i < 3; i++ {
		result := collectAndSave(t, opts)
		if len(result.Events) > 2 {
			t.Fatalf("tick %d events = %d, want <= 2", i, len(result.Events))
		}
		got = append(got, strings.Split(eventActors(result.Events), ",")...)
	}
	if joined := strings.Join(got, ","); joined != "u1,u2,u3,u4,u5" {
		t.Errorf("actors across ticks = %q, want u1,u2,u3,u4,u5", joined)
	}

	empty := collectAndSave(t, opts)
	if len(empty.Events) != 0 {
		t.Errorf("final tick events = %d, want 0", len(empty.Events))
	}
}

func TestCollectLogsMaxBytesBound(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	lines := []string{sshFailLine("u1"), sshFailLine("u2"), sshFailLine("u3")}
	writeLogFile(t, auth, lines...)

	lineBytes := int64(len(lines[0]) + 1)
	opts := logTestOptions(dir, auth)
	opts.MaxBytes = lineBytes * 2

	result, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if got := eventActors(result.Events); got != "u2,u3" {
		t.Errorf("actors = %q, want tail u2,u3", got)
	}
	info, err := os.Stat(auth)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if cursor := result.Cursor.Files[auth]; cursor.Offset != info.Size() {
		t.Errorf("cursor offset = %d, want %d", cursor.Offset, info.Size())
	}
}

func TestSaveLoadLogCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cursor.json")
	state := LogCursorState{
		Files: map[string]FileCursor{
			"/var/log/auth.log": {Inode: 42, Offset: 1234},
		},
		JournalCursor: "s=abc;b=1",
		UpdatedAt:     testNow,
	}
	if err := SaveLogCursor(path, state); err != nil {
		t.Fatalf("save cursor: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cursor: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("cursor perm = %04o, want 0600", perm)
	}

	loaded, err := LoadLogCursor(path)
	if err != nil {
		t.Fatalf("load cursor: %v", err)
	}
	if loaded.Files["/var/log/auth.log"] != state.Files["/var/log/auth.log"] {
		t.Errorf("files = %+v, want %+v", loaded.Files, state.Files)
	}
	if loaded.JournalCursor != state.JournalCursor {
		t.Errorf("journal cursor = %q, want %q", loaded.JournalCursor, state.JournalCursor)
	}
	if !loaded.UpdatedAt.Equal(state.UpdatedAt) {
		t.Errorf("updated_at = %v, want %v", loaded.UpdatedAt, state.UpdatedAt)
	}

	missing, err := LoadLogCursor(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("load missing cursor: %v", err)
	}
	if missing.Files == nil || len(missing.Files) != 0 {
		t.Errorf("missing cursor files = %+v, want empty non-nil map", missing.Files)
	}
}

func TestParseAuditLineWithoutExeOrCommEmitsEmptyProcess(t *testing.T) {
	line := `type=USER_AUTH msg=audit(1733530000.123:456): pid=1234 uid=0 auid=1000 acct="deploy" res=success`
	event, ok := ParseAuditLine(line, testNow)
	if !ok {
		t.Fatal("audit record without exe/comm not parsed")
	}
	if event.Process != "" {
		t.Errorf("process = %q, want empty", event.Process)
	}
}

func TestParseSyslogTimestampYearRollover(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	ts, _, ok := parseSyslogTimestamp("Dec 31 23:59:59 web01 sshd[1]: msg", now)
	if !ok {
		t.Fatal("RFC3164 timestamp not parsed")
	}
	want := time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC)
	if !ts.Equal(want) {
		t.Errorf("timestamp = %v, want %v", ts, want)
	}
}

func TestCollectLogsOversizedLineAdvances(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	opts := logTestOptions(dir, auth)
	opts.MaxBytes = 128
	big := strings.Repeat("X", int(opts.MaxBytes)+10)
	writeLogFile(t, auth, big, sshFailLine("late"))

	info, err := os.Stat(auth)
	if err != nil {
		t.Fatalf("stat auth: %v", err)
	}
	if err := SaveLogCursor(opts.CursorPath, LogCursorState{
		Files: map[string]FileCursor{auth: {Inode: fileInode(info), Offset: 0}},
	}); err != nil {
		t.Fatalf("seed cursor: %v", err)
	}

	first := collectAndSave(t, opts)
	if len(first.Events) != 0 {
		t.Fatalf("first tick events = %d, want 0", len(first.Events))
	}
	if cur := first.Cursor.Files[auth]; cur.Offset < opts.MaxBytes {
		t.Fatalf("oversized line stalled cursor at %d, want >= %d", cur.Offset, opts.MaxBytes)
	}

	var got []string
	for i := 0; i < 4 && len(got) == 0; i++ {
		res := collectAndSave(t, opts)
		if len(res.Events) > 0 {
			got = append(got, strings.Split(eventActors(res.Events), ",")...)
		}
	}
	if strings.Join(got, ",") != "late" {
		t.Errorf("events after oversized line = %q, want late", strings.Join(got, ","))
	}
}

func TestCollectLogsPartialLineHoldsCursor(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	opts := logTestOptions(dir, auth)
	first := sshFailLine("alice")
	partial := "Dec  7 01:02:09 web01 sshd[9]: Failed password for bob from 203.0.113.5 port 44221 ssh2"
	if err := os.WriteFile(auth, []byte(first+"\n"+partial), 0o644); err != nil {
		t.Fatalf("write log: %v", err)
	}

	res := collectAndSave(t, opts)
	if got := eventActors(res.Events); got != "alice" {
		t.Fatalf("first tick actors = %q, want alice", got)
	}
	wantOffset := int64(len(first) + 1)
	if cur := res.Cursor.Files[auth]; cur.Offset != wantOffset {
		t.Fatalf("cursor offset = %d, want %d (partial line must hold)", cur.Offset, wantOffset)
	}

	file, err := os.OpenFile(auth, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	if _, err := file.WriteString("\n"); err != nil {
		file.Close()
		t.Fatalf("complete partial line: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close append: %v", err)
	}

	next := collectAndSave(t, opts)
	if got := eventActors(next.Events); got != "bob" {
		t.Errorf("second tick actors = %q, want bob", got)
	}
}

func TestCollectLogsIdleCursorUnchangedAndTruncatedJournaldSkipped(t *testing.T) {
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	writeLogFile(t, auth, sshFailLine("alice"))
	opts := logTestOptions(dir, auth)

	first := collectAndSave(t, opts)
	if !first.CursorChanged {
		t.Fatal("first tick should mark CursorChanged=true")
	}
	second, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("second CollectLogs: %v", err)
	}
	if second.CursorChanged || len(second.Events) != 0 {
		t.Fatalf("idle tick = changed=%v events=%d, want false/0", second.CursorChanged, len(second.Events))
	}

	good := journalJSONLine(t, map[string]string{"__CURSOR": "cur-1", "MESSAGE": sshFailLine("root")})
	truncated := `{"__CURSOR":"cur-2","MESSAGE":"unterminated`
	events, cursor := parseJournaldStream([]byte(good+"\n"+truncated+"\n"), "cur-0", 10, func() time.Time { return testNow })
	if len(events) != 1 || cursor != "cur-1" {
		t.Fatalf("journald events=%d cursor=%q, want 1 / cur-1", len(events), cursor)
	}
}

func logTestOptions(dir, authPath string) LogCollectorOptions {
	return LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		AuthLogPaths:     []string{authPath},
		AuditLogPaths:    []string{filepath.Join(dir, "audit.log")},
		FirewallPaths:    []string{filepath.Join(dir, "firewall.log")},
		JournaldFallback: false,
		Now:              func() time.Time { return testNow },
	}
}

func writeLogFile(t *testing.T, path string, lines ...string) {
	t.Helper()
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write log: %v", err)
	}
}

func appendLogFile(t *testing.T, path, line string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open log for append: %v", err)
	}
	defer file.Close()
	if _, err := file.WriteString(line + "\n"); err != nil {
		t.Fatalf("append log: %v", err)
	}
}

func saveCursor(t *testing.T, opts LogCollectorOptions, result LogCollectResult) {
	t.Helper()
	if err := SaveLogCursor(opts.CursorPath, result.Cursor); err != nil {
		t.Fatalf("save cursor: %v", err)
	}
}

func collectAndSave(t *testing.T, opts LogCollectorOptions) LogCollectResult {
	t.Helper()
	result, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect logs: %v", err)
	}
	saveCursor(t, opts, result)
	return result
}

func sshFailLine(actor string) string {
	return fmt.Sprintf("Dec  7 01:02:03 web01 sshd[1234]: Failed password for %s from 203.0.113.5 port 44221 ssh2", actor)
}

func eventActors(events []models.SecurityLogEvent) string {
	actors := make([]string, 0, len(events))
	for _, event := range events {
		actors = append(actors, event.Actor)
	}
	return strings.Join(actors, ",")
}

func journalJSONLine(t *testing.T, fields map[string]string) string {
	t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal journal line: %v", err)
	}
	return string(data)
}
