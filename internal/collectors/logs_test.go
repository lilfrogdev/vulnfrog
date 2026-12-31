package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var testNow = time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)

func TestParseAuthLineSSHFailures(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestCollectLogsCustomTypedPathsAndDeduplication(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth-custom.log")
	auditPath := filepath.Join(dir, "audit-custom.log")
	firewallPath := filepath.Join(dir, "firewall-custom.log")
	writeLogFile(t, authPath, sshFailLine("typedauth"))
	auditLine := `type=USER_AUTH msg=audit(1733530000.123:456): pid=1234 uid=0 auid=1000 ses=3 subj=unconfined msg='op=PAM:authentication grantors=pam_unix acct="deploy" exe="/usr/sbin/sshd" hostname=10.0.0.1 addr=203.0.113.5 terminal=ssh res=success'`
	writeLogFile(t, auditPath, auditLine)
	firewallLine := "Dec  7 01:02:08 web01 kernel: [45678.123456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=22"
	writeLogFile(t, firewallPath, firewallLine)

	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		AuthLogPaths:     []string{authPath, authPath},
		AuditLogPaths:    []string{auditPath, authPath},
		FirewallPaths:    []string{firewallPath, auditPath},
		JournaldFallback: false,
		Now:              func() time.Time { return testNow },
	}
	res, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("events = %+v, want 3 deduplicated events", res.Events)
	}
	want := []struct {
		source   string
		category string
		actor    string
	}{
		{"auth", "ssh_failed", "typedauth"},
		{"auditd", "audit_event", "deploy"},
		{"firewall", "firewall_block", ""},
	}
	for i, w := range want {
		event := res.Events[i]
		if event.Source != w.source || event.Category != w.category || event.Actor != w.actor {
			t.Errorf("event[%d] = source=%q category=%q actor=%q, want source=%q category=%q actor=%q",
				i, event.Source, event.Category, event.Actor, w.source, w.category, w.actor)
		}
	}
	if res.Events[2].SrcIP != "203.0.113.5" {
		t.Errorf("firewall event src ip = %q, want 203.0.113.5", res.Events[2].SrcIP)
	}
}

func TestCollectLogsJournaldFallbackFalseSkipsJournalctl(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	marker := filepath.Join(dir, "journalctl-called")
	script := "#!/bin/sh\necho called > " + marker + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake journalctl: %v", err)
	}
	originalBins := safeBinDirs
	safeBinDirs = []string{binDir}
	defer func() { safeBinDirs = originalBins }()

	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		AuthLogPaths:     []string{filepath.Join(dir, "missing-auth.log")},
		AuditLogPaths:    []string{filepath.Join(dir, "missing-audit.log")},
		FirewallPaths:    []string{filepath.Join(dir, "missing-firewall.log")},
		JournaldFallback: false,
		Now:              func() time.Time { return testNow },
	}
	res, err := CollectLogs(context.Background(), opts)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events = %+v, want none", res.Events)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("journalctl invoked with JournaldFallback false")
	}
}

func TestCollectLogsClampsMaxBytesAndMaxEventsToUpperLimits(t *testing.T) {
	t.Parallel()
	t.Run("max bytes", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		lines := make([]string, 0, 1202)
		lines = append(lines, sshFailLine("first"))
		filler := strings.Repeat("x", 1023)
		for range 1200 {
			lines = append(lines, filler)
		}
		lines = append(lines, sshFailLine("last"))
		writeLogFile(t, auth, lines...)
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if info.Size() <= MaxLogBytesLimit {
			t.Fatalf("test file size %d must exceed MaxLogBytesLimit %d", info.Size(), MaxLogBytesLimit)
		}
		opts := logTestOptions(dir, auth)
		opts.MaxBytes = 4 * MaxLogBytesLimit
		res := collectAndSave(t, opts)
		if got := eventActors(res.Events); got != "last" {
			t.Fatalf("actors = %q, want last (MaxBytes must clamp to %d)", got, MaxLogBytesLimit)
		}
	})

	t.Run("max events", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		lines := make([]string, 0, MaxLogEventsLimit+100)
		for i := range MaxLogEventsLimit + 100 {
			lines = append(lines, sshFailLine(fmt.Sprintf("u%d", i)))
		}
		writeLogFile(t, auth, lines...)
		opts := logTestOptions(dir, auth)
		opts.MaxEvents = MaxLogEventsLimit + 100
		first := collectAndSave(t, opts)
		if len(first.Events) != MaxLogEventsLimit {
			t.Fatalf("first tick events = %d, want clamped %d", len(first.Events), MaxLogEventsLimit)
		}
		second := collectAndSave(t, opts)
		if len(second.Events) != 100 {
			t.Fatalf("second tick events = %d, want remaining 100", len(second.Events))
		}
	})
}

func TestSaveLoadLogCursor(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestReadLogFileStreamsBoundedChunksAndResumes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	const total = 3000
	lines := make([]string, 0, total)
	want := make([]string, 0, total)
	for i := 0; i < total; i++ {
		actor := fmt.Sprintf("user%04d", i)
		lines = append(lines, sshFailLine(actor))
		want = append(want, actor)
	}
	writeLogFile(t, auth, lines...)
	info, err := os.Stat(auth)
	if err != nil {
		t.Fatalf("stat auth: %v", err)
	}
	if info.Size() <= logStreamChunkSize*2 {
		t.Fatalf("test log size = %d, want > %d", info.Size(), logStreamChunkSize*2)
	}

	first := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, 100, testNow)
	if len(first.events) != 100 {
		t.Fatalf("direct read events = %d, want 100", len(first.events))
	}
	if first.bytesRead > logStreamChunkSize*2 {
		t.Fatalf("direct read bytes = %d, want <= %d", first.bytesRead, logStreamChunkSize*2)
	}
	if got := eventActors(first.events); got != strings.Join(want[:100], ",") {
		t.Errorf("first 100 actors mismatch")
	}
	if !first.hasCursor || !first.readable {
		t.Fatalf("direct read cursor=%v hasCursor=%v readable=%v", first.cursor, first.hasCursor, first.readable)
	}
	var firstSize int64
	for _, line := range lines[:100] {
		firstSize += int64(len(line) + 1)
	}
	if first.cursor.Offset != firstSize {
		t.Fatalf("direct read cursor offset = %d, want %d", first.cursor.Offset, firstSize)
	}

	opts := logTestOptions(dir, auth)
	opts.MaxEvents = 100
	var got []string
	ticks := 0
	for ; ticks < 60; ticks++ {
		res := collectAndSave(t, opts)
		if len(res.Events) == 0 {
			break
		}
		if len(res.Events) > 100 {
			t.Fatalf("tick %d events = %d, want <= 100", ticks, len(res.Events))
		}
		for _, event := range res.Events {
			got = append(got, event.Actor)
		}
	}
	if ticks < 2 {
		t.Fatalf("ticks = %d, want multiple ticks", ticks)
	}
	if len(got) != len(want) {
		t.Fatalf("resumed events = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("resumed event %d actor = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestReadLogFileChunkBoundaryAndOversizedLine(t *testing.T) {
	t.Parallel()
	t.Run("chunk boundary", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		filler := strings.Repeat("x", logStreamChunkSize-10)
		writeLogFile(t, auth, filler, sshFailLine("boundary"), sshFailLine("after"))
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat auth: %v", err)
		}
		res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if !res.readable || !res.hasCursor {
			t.Fatalf("readable=%v hasCursor=%v, want both true", res.readable, res.hasCursor)
		}
		if got := eventActors(res.events); got != "boundary,after" {
			t.Errorf("actors = %q, want boundary,after", got)
		}
		if res.cursor.Offset != info.Size() {
			t.Errorf("cursor offset = %d, want %d", res.cursor.Offset, info.Size())
		}
		if res.bytesRead != info.Size() {
			t.Errorf("bytesRead = %d, want %d", res.bytesRead, info.Size())
		}
	})

	t.Run("oversized line", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		big := sshFailLine("huge") + " " + strings.Repeat("z", maxLogLineBytes)
		writeLogFile(t, auth, big, sshFailLine("after-big"))
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat auth: %v", err)
		}
		res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if !res.readable || !res.hasCursor {
			t.Fatalf("readable=%v hasCursor=%v, want both true", res.readable, res.hasCursor)
		}
		if got := eventActors(res.events); got != "after-big" {
			t.Errorf("actors = %q, want after-big", got)
		}
		if res.cursor.Offset != info.Size() {
			t.Errorf("cursor offset = %d, want %d", res.cursor.Offset, info.Size())
		}
	})
}

func TestReadLogFileRejectsSymlinkEscape(t *testing.T) {
	t.Parallel()
	outside := t.TempDir()
	target := filepath.Join(outside, "secret.log")
	writeLogFile(t, target, sshFailLine("escaped"))
	dir := t.TempDir()
	link := filepath.Join(dir, "auth.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	res := readLogFile(context.Background(), link, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
	if res.readable || res.hasCursor || len(res.events) != 0 || res.bytesRead != 0 {
		t.Fatalf("symlink escape read result = %+v, want rejected", res)
	}
}

func TestCollectLogsSmallRemainderDoesNotDropNextFileLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	authA := filepath.Join(dir, "auth-a.log")
	authB := filepath.Join(dir, "auth-b.log")
	const maxBytes = int64(128)
	filler := strings.Repeat("a", int(maxBytes)-9)
	writeLogFile(t, authA, filler)
	prefix := "prefix-line"
	writeLogFile(t, authB, prefix, sshFailLine("bob"))
	infoA, err := os.Stat(authA)
	if err != nil {
		t.Fatalf("stat auth a: %v", err)
	}
	infoB, err := os.Stat(authB)
	if err != nil {
		t.Fatalf("stat auth b: %v", err)
	}
	opts := logTestOptions(dir, authA)
	opts.AuthLogPaths = []string{authA, authB}
	opts.MaxBytes = maxBytes
	seedOffset := int64(len(prefix) + 1)
	if err := SaveLogCursor(opts.CursorPath, LogCursorState{
		Files: map[string]FileCursor{
			authA: {Inode: fileInode(infoA), Offset: 0},
			authB: {Inode: fileInode(infoB), Offset: seedOffset},
		},
	}); err != nil {
		t.Fatalf("seed cursor: %v", err)
	}

	first := collectAndSave(t, opts)
	if len(first.Events) != 0 {
		t.Fatalf("first tick events = %d, want 0", len(first.Events))
	}
	if cur := first.Cursor.Files[authB]; cur.Offset != seedOffset {
		t.Fatalf("first tick file B offset = %d, want %d", cur.Offset, seedOffset)
	}

	second := collectAndSave(t, opts)
	if got := eventActors(second.Events); got != "bob" {
		t.Errorf("second tick actors = %q, want bob", got)
	}
}

func TestReadLogFileMaxLogLineBoundary(t *testing.T) {
	t.Parallel()
	base := sshFailLine("boundary-user")
	exact := base + " " + strings.Repeat("x", maxLogLineBytes-len(base)-1)
	if len(exact) != maxLogLineBytes {
		t.Fatalf("exact line length = %d, want %d", len(exact), maxLogLineBytes)
	}

	for _, tc := range []struct {
		name   string
		ending string
	}{
		{"lf", "\n"},
		{"crlf", "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := filepath.Join(dir, "auth.log")
			if err := os.WriteFile(auth, []byte(exact+tc.ending), 0o644); err != nil {
				t.Fatalf("write log: %v", err)
			}
			info, err := os.Stat(auth)
			if err != nil {
				t.Fatalf("stat log: %v", err)
			}
			res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
			if got := eventActors(res.events); got != "boundary-user" {
				t.Errorf("actors = %q, want boundary-user", got)
			}
			if res.cursor.Offset != info.Size() || res.bytesRead != info.Size() {
				t.Errorf("cursor offset / bytesRead = %d / %d, want %d", res.cursor.Offset, res.bytesRead, info.Size())
			}
		})
	}

	t.Run("over limit", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		body := exact + "x\n" + sshFailLine("after") + "\n"
		if err := os.WriteFile(auth, []byte(body), 0o644); err != nil {
			t.Fatalf("write log: %v", err)
		}
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat log: %v", err)
		}
		res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if got := eventActors(res.events); got != "after" {
			t.Errorf("actors = %q, want after", got)
		}
		if res.cursor.Offset != info.Size() {
			t.Errorf("cursor offset = %d, want %d", res.cursor.Offset, info.Size())
		}
	})
}

func TestReadLogFileAccountsProbeInBytesRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.log")
	firstLine := sshFailLine("first")
	writeLogFile(t, auth, firstLine, sshFailLine("second"))
	info, err := os.Stat(auth)
	if err != nil {
		t.Fatalf("stat log: %v", err)
	}
	prior := FileCursor{Inode: fileInode(info), Offset: int64(len(firstLine) + 1)}
	const budget = int64(32)
	res := readLogFile(context.Background(), auth, ParseAuthLine, prior, true, budget, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
	if res.bytesRead > budget {
		t.Fatalf("bytesRead = %d, want <= %d", res.bytesRead, budget)
	}
	if res.bytesRead != budget {
		t.Errorf("bytesRead = %d, want %d (includes probe byte)", res.bytesRead, budget)
	}
	if res.cursor.Offset != prior.Offset {
		t.Errorf("cursor offset = %d, want %d", res.cursor.Offset, prior.Offset)
	}
	if !res.cursor.AtLineStart || res.cursor.InPartialLine {
		t.Errorf("cursor boundary = (%v,%v), want (true,false)", res.cursor.AtLineStart, res.cursor.InPartialLine)
	}
}

func TestCollectLogsLaterLargeFileNotStarvedByActiveFirstFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first := filepath.Join(dir, "auth1.log")
	second := filepath.Join(dir, "auth2.log")
	// Pad first-file lines to 120 bytes so MaxBytes=128 leaves only 8 bytes for second file every tick.
	paddedLine := func(actor string) string {
		base := sshFailLine(actor)
		pad := 119 - len(base)
		return base + strings.Repeat(" ", pad)
	}
	writeLogFile(t, first, paddedLine("active0"))
	writeLogFile(t, second, sshFailLine("older"), sshFailLine("second0"))

	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		MaxBytes:         128,
		AuthLogPaths:     []string{first, second},
		AuditLogPaths:    []string{filepath.Join(dir, "audit.log")},
		FirewallPaths:    []string{filepath.Join(dir, "firewall.log")},
		JournaldFallback: false,
		Now:              func() time.Time { return testNow },
	}

	res1 := collectAndSave(t, opts)
	if res1.Cursor.ResumePath != second {
		t.Fatalf("tick 1 ResumePath = %q, want %q", res1.Cursor.ResumePath, second)
	}

	// Continuously append a 120-byte line to first file on every tick; second file must still advance and emit.
	var secondActors []string
	var firstActors []string
	for i := 1; i <= 4; i++ {
		appendLogFile(t, first, paddedLine(fmt.Sprintf("active%d", i)))
		if i == 2 {
			appendLogFile(t, second, sshFailLine("fresh"))
		}
		res := collectAndSave(t, opts)
		for _, ev := range res.Events {
			if strings.HasPrefix(ev.Actor, "active") {
				firstActors = append(firstActors, ev.Actor)
			} else {
				secondActors = append(secondActors, ev.Actor)
			}
		}
	}
	if !strings.Contains(strings.Join(secondActors, ","), "second0") || !strings.Contains(strings.Join(secondActors, ","), "fresh") {
		t.Fatalf("second file starved under continuously active first file: second=%v first=%v", secondActors, firstActors)
	}
	if len(firstActors) == 0 {
		t.Fatalf("first file stopped making progress: first=%v second=%v", firstActors, secondActors)
	}
}

func TestReadLogFileInitialTailAlignedAndMisaligned(t *testing.T) {
	t.Parallel()
	t.Run("aligned tail keeps full tail records", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		l1, l2, l3 := sshFailLine("u1"), sshFailLine("u2"), sshFailLine("u3")
		writeLogFile(t, auth, l1, l2, l3)
		budget := int64(len(l2)+1) + int64(len(l3)+1)
		res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, budget, budget, DefaultMaxLogEvents, testNow)
		if got := eventActors(res.events); got != "u2,u3" {
			t.Fatalf("aligned tail actors = %q, want u2,u3", got)
		}
	})

	t.Run("misaligned tail discards partial first record", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		prefix := "Dec  7 01:02:03 web01 sshd[1234]: "
		suffix := "Failed password for bisected from 203.0.113.5 port 44221 ssh2"
		fullFirst := prefix + suffix
		second := sshFailLine("clean")
		writeLogFile(t, auth, fullFirst, second)
		// Start inside fullFirst right before "Failed password..." so without boundary probe it would parse as a partial record.
		budget := int64(len(suffix)+1) + int64(len(second)+1)
		res := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, budget, budget, DefaultMaxLogEvents, testNow)
		if got := eventActors(res.events); got != "clean" {
			t.Fatalf("misaligned tail actors = %q, want clean (partial first record must be discarded)", got)
		}
	})
}

func TestReadLogFileExactBudgetAndOneByteBudget(t *testing.T) {
	t.Parallel()
	t.Run("resumed exact-budget record is never dropped", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		first := sshFailLine("first")
		second := sshFailLine("exact")
		writeLogFile(t, auth, first, second)
		opts := logTestOptions(dir, auth)
		opts.MaxBytes = int64(len(second) + 1)
		opts.MaxEvents = 1

		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		// Seed a legacy cursor (without boundary flags) right after first line.
		if err := SaveLogCursor(opts.CursorPath, LogCursorState{
			Files: map[string]FileCursor{auth: {Inode: fileInode(info), Offset: int64(len(first) + 1)}},
		}); err != nil {
			t.Fatalf("seed cursor: %v", err)
		}
		var actors []string
		for range 2 {
			res := collectAndSave(t, opts)
			if got := eventActors(res.Events); got != "" {
				actors = append(actors, got)
			}
		}
		if strings.Join(actors, ",") != "exact" {
			t.Fatalf("exact-budget resumed actors = %q, want exact", strings.Join(actors, ","))
		}

		// Known-boundary cursor parses an exact-budget record on the very first tick.
		third := sshFailLine("known")
		appendLogFile(t, auth, third)
		opts.MaxBytes = int64(len(third) + 1)
		res := collectAndSave(t, opts)
		if got := eventActors(res.Events); got != "known" {
			t.Fatalf("known-boundary exact-budget actors = %q, want known", got)
		}
	})

	t.Run("one-byte budget after positive offset makes progress", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		writeLogFile(t, auth, "abc", "def")
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		cur := FileCursor{Inode: fileInode(info), Offset: 4}
		for range 6 {
			res := readLogFile(context.Background(), auth, ParseAuthLine, cur, true, 1, 1, DefaultMaxLogEvents, testNow)
			cur = res.cursor
		}
		if cur.Offset <= 4 {
			t.Fatalf("1-byte budget stalled at offset %d, want > 4", cur.Offset)
		}
	})
}

func TestCollectLogsJournaldFallbackSkippedWithoutRemainingBytes(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	marker := filepath.Join(dir, "journalctl-called")
	journalLine := journalJSONLine(t, map[string]string{
		"__CURSOR": "jcur-1",
		"MESSAGE":  sshFailLine("fromjournal"),
	})
	script := "#!/bin/sh\necho called > " + marker + "\nprintf '%s\\n' '" + journalLine + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake journalctl: %v", err)
	}
	originalBins := safeBinDirs
	safeBinDirs = []string{binDir}
	defer func() { safeBinDirs = originalBins }()

	firewall := filepath.Join(dir, "firewall.log")
	firewallLine := "Dec  7 01:02:08 web01 kernel: [45678.123456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=22"
	writeLogFile(t, firewall, firewallLine)
	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		MaxBytes:         int64(len(firewallLine) + 1),
		AuthLogPaths:     []string{filepath.Join(dir, "missing-auth.log")},
		AuditLogPaths:    []string{filepath.Join(dir, "missing-audit.log")},
		FirewallPaths:    []string{firewall},
		JournaldFallback: true,
		Now:              func() time.Time { return testNow },
	}
	res := collectAndSave(t, opts)
	if len(res.Events) != 1 || res.Events[0].Source != "firewall" {
		t.Fatalf("events = %+v, want single firewall event", res.Events)
	}
	if res.Cursor.JournalCursor != "" {
		t.Errorf("journal cursor = %q, want empty", res.Cursor.JournalCursor)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("journalctl was invoked with no remaining byte budget")
	}
	if res.Cursor.ResumePath != journaldResumeToken {
		t.Fatalf("ResumePath = %q, want %q", res.Cursor.ResumePath, journaldResumeToken)
	}

	// Next tick with busy firewall still gives journald a fair turn first.
	appendLogFile(t, firewall, firewallLine)
	opts.MaxBytes = int64(len(journalLine) + 1)
	res2 := collectAndSave(t, opts)
	if got := eventActors(res2.Events); got != "fromjournal" {
		t.Fatalf("tick 2 actors = %q, want fromjournal", got)
	}
	if res2.Cursor.JournalCursor != "jcur-1" {
		t.Errorf("tick 2 journal cursor = %q, want jcur-1", res2.Cursor.JournalCursor)
	}
	if res2.Cursor.ResumePath != firewall {
		t.Errorf("tick 2 ResumePath = %q, want %q", res2.Cursor.ResumePath, firewall)
	}
}

func TestCollectLogsJournaldFairTurnWithMultipleBusyFirewallFilesAndTinyRemainder(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	journalLine := journalJSONLine(t, map[string]string{
		"__CURSOR": "jcur-fair",
		"MESSAGE":  sshFailLine("fairjournal"),
	})
	script := "#!/bin/sh\nprintf '%s\\n' '" + journalLine + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake journalctl: %v", err)
	}
	originalBins := safeBinDirs
	safeBinDirs = []string{binDir}
	defer func() { safeBinDirs = originalBins }()

	fw1 := filepath.Join(dir, "fw1.log")
	fw2 := filepath.Join(dir, "fw2.log")
	fwLine := "Dec  7 01:02:08 web01 kernel: [45678.123456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=22"
	writeLogFile(t, fw1, fwLine)
	writeLogFile(t, fw2, fwLine)

	// Two busy firewall files: budget fits one firewall line per tick, so round-robin must reach journald by tick 3.
	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor-two.json"),
		MaxBytes:         int64(max(len(fwLine)+1, len(journalLine)+1)),
		AuthLogPaths:     []string{filepath.Join(dir, "missing-auth.log")},
		AuditLogPaths:    []string{filepath.Join(dir, "missing-audit.log")},
		FirewallPaths:    []string{fw1, fw2},
		JournaldFallback: true,
		Now:              func() time.Time { return testNow },
	}
	sawJournal := false
	for i := range 3 {
		if i > 0 {
			appendLogFile(t, fw1, fwLine)
			appendLogFile(t, fw2, fwLine)
		}
		res := collectAndSave(t, opts)
		if strings.Contains(eventActors(res.Events), "fairjournal") {
			sawJournal = true
			break
		}
	}
	if !sawJournal {
		t.Fatal("journald starved behind two continuously busy firewall files")
	}

	// Single busy firewall file leaving too few bytes (8B) for one journald JSON line must defer journald to next tick.
	fw3 := filepath.Join(dir, "fw3.log")
	writeLogFile(t, fw3, fwLine)
	optsTiny := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor-tiny.json"),
		MaxBytes:         int64(len(fwLine) + 1 + 8),
		AuthLogPaths:     []string{filepath.Join(dir, "missing-auth.log")},
		AuditLogPaths:    []string{filepath.Join(dir, "missing-audit.log")},
		FirewallPaths:    []string{fw3},
		JournaldFallback: true,
		Now:              func() time.Time { return testNow },
	}
	r1 := collectAndSave(t, optsTiny)
	if r1.Cursor.ResumePath != journaldResumeToken {
		t.Fatalf("tiny-remainder tick 1 ResumePath = %q, want %q", r1.Cursor.ResumePath, journaldResumeToken)
	}
	appendLogFile(t, fw3, fwLine)
	optsTiny.MaxBytes = int64(len(journalLine) + 1)
	r2 := collectAndSave(t, optsTiny)
	if !strings.Contains(eventActors(r2.Events), "fairjournal") || r2.Cursor.JournalCursor != "jcur-fair" {
		t.Fatalf("tiny-remainder tick 2 did not advance journald: events=%q cursor=%q", eventActors(r2.Events), r2.Cursor.JournalCursor)
	}
}

func TestReadLogFileCopytruncateReprobesBoundary(t *testing.T) {
	t.Parallel()
	overwriteSameInode := func(t *testing.T, path, content string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatalf("truncate %s: %v", path, err)
		}
		if _, err := f.WriteString(content); err != nil {
			_ = f.Close()
			t.Fatalf("write %s: %v", path, err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close %s: %v", path, err)
		}
	}

	t.Run("prior AtLineStart true regrows mid-line", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		initial := sshFailLine("initial")
		writeLogFile(t, auth, initial)
		first := readLogFile(context.Background(), auth, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if !first.cursor.AtLineStart || first.cursor.InPartialLine {
			t.Fatalf("initial cursor = %+v, want AtLineStart=true InPartialLine=false", first.cursor)
		}

		// Same inode truncated and regrown past prior.Offset with a non-newline at prior.Offset-1.
		offset := int(first.cursor.Offset)
		prefix := strings.Repeat("a", offset)
		suffix := "Failed password for bisected from 203.0.113.5 port 44221 ssh2"
		overwriteSameInode(t, auth, prefix+suffix+"\n"+sshFailLine("after-mid")+"\n")
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if fileInode(info) != first.cursor.Inode {
			t.Fatalf("inode changed across copytruncate: %d vs %d", fileInode(info), first.cursor.Inode)
		}

		second := readLogFile(context.Background(), auth, ParseAuthLine, first.cursor, true, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if got := eventActors(second.events); got != "after-mid" {
			t.Fatalf("copytruncate mid-line actors = %q, want after-mid", got)
		}
	})

	t.Run("prior InPartialLine true regrows at line start", func(t *testing.T) {
		dir := t.TempDir()
		auth := filepath.Join(dir, "auth.log")
		writeLogFile(t, auth, strings.Repeat("x", 120))
		info, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		prior := FileCursor{
			Inode:         fileInode(info),
			Offset:        40,
			AtLineStart:   false,
			InPartialLine: true,
		}

		// Same inode truncated and regrown past prior.Offset with '\n' at prior.Offset-1.
		filler := strings.Repeat("b", int(prior.Offset)-1) + "\n"
		overwriteSameInode(t, auth, filler+sshFailLine("complete-new")+"\n")
		info2, err := os.Stat(auth)
		if err != nil {
			t.Fatalf("stat: %v", err)
		}
		if fileInode(info2) != prior.Inode {
			t.Fatalf("inode changed across copytruncate: %d vs %d", fileInode(info2), prior.Inode)
		}

		res := readLogFile(context.Background(), auth, ParseAuthLine, prior, true, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
		if got := eventActors(res.events); got != "complete-new" {
			t.Fatalf("copytruncate line-start actors = %q, want complete-new", got)
		}
	})
}

func TestReadLogFileSearchOnlyParentDirAndSymlink(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix permissions")
	}
	root := t.TempDir()
	searchDir := filepath.Join(root, "search-only")
	if err := os.Mkdir(searchDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	auth := filepath.Join(searchDir, "auth.log")
	writeLogFile(t, auth, sshFailLine("searchonly"))

	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.log")
	writeLogFile(t, secret, sshFailLine("escaped"))
	link := filepath.Join(searchDir, "link.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	t.Cleanup(func() { _ = os.Chmod(searchDir, 0o755) })
	if err := os.Chmod(searchDir, 0o111); err != nil {
		t.Fatalf("chmod 0111: %v", err)
	}
	if _, err := os.ReadDir(searchDir); err == nil {
		t.Skip("filesystem does not enforce 0111 directory permissions")
	}

	opts := logTestOptions(root, auth)
	res := collectAndSave(t, opts)
	if got := eventActors(res.Events); got != "searchonly" {
		t.Fatalf("search-only parent dir actors = %q, want searchonly", got)
	}

	linkRes := readLogFile(context.Background(), link, ParseAuthLine, FileCursor{}, false, DefaultMaxLogBytes, DefaultMaxLogBytes, DefaultMaxLogEvents, testNow)
	if linkRes.readable || linkRes.hasCursor || len(linkRes.events) != 0 {
		t.Fatalf("symlink inside search-only dir = %+v, want rejected", linkRes)
	}
}

func TestCollectLogsJournaldNotStarvedWhenReducedBudgetEmitsOneRecord(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	j1 := journalJSONLine(t, map[string]string{"__CURSOR": "jcur-1", "MESSAGE": sshFailLine("j1")})
	j2 := journalJSONLine(t, map[string]string{"__CURSOR": "jcur-2", "MESSAGE": sshFailLine("j2")})
	j3 := journalJSONLine(t, map[string]string{"__CURSOR": "jcur-3", "MESSAGE": sshFailLine("j3")})
	script := "#!/bin/sh\n" +
		"after=\"\"\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--after-cursor\" ]; then after=\"$2\"; shift 2; else shift; fi\n" +
		"done\n" +
		"case \"$after\" in\n" +
		"  \"\") printf '%s\\n%s\\n%s\\n' '" + j1 + "' '" + j2 + "' '" + j3 + "' ;;\n" +
		"  \"jcur-1\") printf '%s\\n%s\\n' '" + j2 + "' '" + j3 + "' ;;\n" +
		"  \"jcur-2\") printf '%s\\n' '" + j3 + "' ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake journalctl: %v", err)
	}
	originalBins := safeBinDirs
	safeBinDirs = []string{binDir}
	defer func() { safeBinDirs = originalBins }()

	fw := filepath.Join(dir, "firewall.log")
	fwLine := "Dec  7 01:02:08 web01 kernel: [45678.123456] [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.5 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=22 " + strings.Repeat("p", 80)
	writeLogFile(t, fw, fwLine)

	// Budget fits fwLine + j1 + partial j2, so journald emits 1 record under a reduced budget and truncates.
	budget := int64(len(fwLine)+1) + int64(len(j1)+1) + 16
	if budget < int64(len(j2)+1+len(j3)+1) {
		t.Fatalf("test budget %d too small to fit j2+j3 (%d)", budget, len(j2)+1+len(j3)+1)
	}
	opts := LogCollectorOptions{
		CursorPath:       filepath.Join(dir, "cursor.json"),
		MaxBytes:         budget,
		AuthLogPaths:     []string{filepath.Join(dir, "missing-auth.log")},
		AuditLogPaths:    []string{filepath.Join(dir, "missing-audit.log")},
		FirewallPaths:    []string{fw},
		JournaldFallback: true,
		Now:              func() time.Time { return testNow },
	}

	r1 := collectAndSave(t, opts)
	if r1.Cursor.JournalCursor != "jcur-1" {
		t.Fatalf("tick 1 JournalCursor = %q, want jcur-1", r1.Cursor.JournalCursor)
	}
	if r1.Cursor.ResumePath != journaldResumeToken {
		t.Fatalf("tick 1 ResumePath = %q, want %q", r1.Cursor.ResumePath, journaldResumeToken)
	}

	// Keep firewall busy; next tick must start with journald and drain j2 and j3 with the full budget.
	appendLogFile(t, fw, fwLine)
	r2 := collectAndSave(t, opts)
	if got := eventActors(r2.Events); !strings.Contains(got, "j2,j3") {
		t.Fatalf("tick 2 actors = %q, want j2,j3 drained first", got)
	}
	if r2.Cursor.JournalCursor != "jcur-3" {
		t.Fatalf("tick 2 JournalCursor = %q, want jcur-3", r2.Cursor.JournalCursor)
	}
}

func TestLoadLogCursorRejectsOversizedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := `{"files":{"/var/log/auth.log":{"inode":7,"offset":9}}}`
	atLimit := filepath.Join(dir, "at-limit.json")
	if err := os.WriteFile(atLimit, []byte(valid+strings.Repeat(" ", maxLogCursorBytes-len(valid))), 0o600); err != nil {
		t.Fatalf("write at-limit cursor: %v", err)
	}
	loaded, err := LoadLogCursor(atLimit)
	if err != nil {
		t.Fatalf("load at-limit cursor: %v", err)
	}
	if loaded.Files["/var/log/auth.log"] != (FileCursor{Inode: 7, Offset: 9}) {
		t.Errorf("at-limit cursor files = %+v, want auth entry", loaded.Files)
	}

	over := filepath.Join(dir, "over.json")
	if err := os.WriteFile(over, []byte(valid+strings.Repeat(" ", maxLogCursorBytes-len(valid)+1)), 0o600); err != nil {
		t.Fatalf("write oversized cursor: %v", err)
	}
	loaded, err = LoadLogCursor(over)
	if err != nil {
		t.Fatalf("load oversized cursor: %v", err)
	}
	if loaded.Files == nil || len(loaded.Files) != 0 {
		t.Errorf("oversized cursor files = %+v, want empty non-nil map", loaded.Files)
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
