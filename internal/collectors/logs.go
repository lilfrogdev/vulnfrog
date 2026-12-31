package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	DefaultMaxLogBytes  = 512 << 10
	DefaultMaxLogEvents = 200
	MinLogBytes         = 4 << 10
	MaxLogBytesLimit    = 1 << 20
	MinLogEvents        = 1
	MaxLogEventsLimit   = 500
	logStreamChunkSize  = 32 << 10
	maxLogLineBytes     = 64 << 10
	maxLogCursorBytes   = 1 << 20
	journaldResumeToken = "journald"
)

var (
	defaultAuthLogPaths = []string{
		"/var/log/auth.log",
		"/var/log/secure",
	}
	defaultAuditLogPaths = []string{
		"/var/log/audit/audit.log",
	}
	defaultFirewallLogPaths = []string{
		"/var/log/ufw.log",
		"/var/log/kern.log",
		"/var/log/syslog",
		"/var/log/messages",
	}
)

type LogCollectorOptions struct {
	CursorPath       string
	MaxBytes         int64
	MaxEvents        int
	AuthLogPaths     []string
	AuditLogPaths    []string
	FirewallPaths    []string
	JournaldFallback bool
	Now              func() time.Time
}

type LogCursorState struct {
	Files         map[string]FileCursor `json:"files"`
	JournalCursor string                `json:"journal_cursor,omitempty"`
	ResumePath    string                `json:"resume_path,omitempty"`
	UpdatedAt     time.Time             `json:"updated_at"`
}

type FileCursor struct {
	Inode         uint64 `json:"inode"`
	Offset        int64  `json:"offset"`
	AtLineStart   bool   `json:"at_line_start,omitempty"`
	InPartialLine bool   `json:"in_partial_line,omitempty"`
}

type LogCollectResult struct {
	Events        []models.SecurityLogEvent
	Cursor        LogCursorState
	CursorChanged bool
}

type logLineParser func(line string, now time.Time) (models.SecurityLogEvent, bool)

func LoadLogCursor(path string) (LogCursorState, error) {
	empty := LogCursorState{Files: map[string]FileCursor{}}
	if path == "" {
		return empty, nil
	}
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxLogCursorBytes+1))
	if err != nil {
		return empty, err
	}
	if len(data) > maxLogCursorBytes {
		return empty, nil // corrupt cursor: restart from tail rather than stall
	}
	state := LogCursorState{}
	if err := json.Unmarshal(data, &state); err != nil {
		return empty, nil // corrupt cursor: restart from tail rather than stall
	}
	if state.Files == nil {
		state.Files = map[string]FileCursor{}
	}
	return state, nil
}

func SaveLogCursor(path string, state LogCursorState) error {
	if path == "" {
		return nil
	}
	if state.Files == nil {
		state.Files = map[string]FileCursor{}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".log-cursor-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// CollectLogs reads new log lines since the persisted cursor; the caller saves the cursor after upload.
func CollectLogs(ctx context.Context, opts LogCollectorOptions) (LogCollectResult, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxLogBytes
	}
	if maxBytes > MaxLogBytesLimit {
		maxBytes = MaxLogBytesLimit
	}
	maxEvents := opts.MaxEvents
	if maxEvents <= 0 {
		maxEvents = DefaultMaxLogEvents
	}
	if maxEvents > MaxLogEventsLimit {
		maxEvents = MaxLogEventsLimit
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	cursor, err := LoadLogCursor(opts.CursorPath)
	if err != nil {
		return LogCollectResult{}, err
	}
	if cursor.Files == nil {
		cursor.Files = map[string]FileCursor{}
	}

	authPaths := opts.AuthLogPaths
	if len(authPaths) == 0 {
		authPaths = defaultAuthLogPaths
	}
	auditPaths := opts.AuditLogPaths
	if len(auditPaths) == 0 {
		auditPaths = defaultAuditLogPaths
	}
	firewallPaths := opts.FirewallPaths
	if len(firewallPaths) == 0 {
		firewallPaths = defaultFirewallLogPaths
	}

	result := LogCollectResult{
		Events: []models.SecurityLogEvent{},
		Cursor: cursor,
	}
	type logSource struct {
		path     string
		parse    logLineParser
		journald bool
	}
	seen := map[string]bool{}
	collectUnique := func(paths []string, parse logLineParser) []logSource {
		out := make([]logSource, 0, len(paths))
		for _, path := range paths {
			if path == "" || seen[path] {
				continue
			}
			seen[path] = true
			out = append(out, logSource{path: path, parse: parse})
		}
		return out
	}
	authSources := collectUnique(authPaths, ParseAuthLine)
	auditSources := collectUnique(auditPaths, ParseAuditLine)
	firewallSources := collectUnique(firewallPaths, ParseFirewallLine)

	hasReadableAuthAudit := false
	for _, src := range authSources {
		if isReadableRegularLog(src.path) {
			hasReadableAuthAudit = true
			break
		}
	}
	if !hasReadableAuthAudit {
		for _, src := range auditSources {
			if isReadableRegularLog(src.path) {
				hasReadableAuthAudit = true
				break
			}
		}
	}

	sources := make([]logSource, 0, len(authSources)+len(auditSources)+len(firewallSources)+1)
	sources = append(sources, authSources...)
	sources = append(sources, auditSources...)
	sources = append(sources, firewallSources...)
	if opts.JournaldFallback && !hasReadableAuthAudit {
		sources = append(sources, logSource{path: journaldResumeToken, journald: true})
	}

	startIdx := 0
	if cursor.ResumePath != "" {
		for i, src := range sources {
			if src.path == cursor.ResumePath {
				startIdx = i
				break
			}
		}
	}

	remainingBytes := maxBytes
	nextResume := ""
	for i := range len(sources) {
		src := sources[(startIdx+i)%len(sources)]
		if ctx.Err() != nil {
			break
		}
		if src.journald {
			if remainingBytes <= 0 || len(result.Events) >= maxEvents {
				if nextResume == "" {
					nextResume = journaldResumeToken
				}
				continue
			}
			budgetBefore := remainingBytes
			eventBudgetBefore := maxEvents - len(result.Events)
			events, next, readBytes, truncated := collectJournaldEvents(ctx, cursor.JournalCursor, remainingBytes, eventBudgetBefore, nowFn)
			remainingBytes = max(0, remainingBytes-readBytes)
			result.Events = append(result.Events, events...)
			if next != "" && next != cursor.JournalCursor {
				result.CursorChanged = true
				result.Cursor.JournalCursor = next
			}
			hitReducedBudget := (truncated && budgetBefore < maxBytes) || (len(events) >= eventBudgetBefore && eventBudgetBefore < maxEvents)
			if hitReducedBudget && nextResume == "" {
				nextResume = journaldResumeToken
			}
			continue
		}
		if remainingBytes <= 0 || len(result.Events) >= maxEvents {
			if nextResume == "" && isReadableRegularLog(src.path) {
				nextResume = src.path
			}
			continue
		}
		prior, hasPrior := cursor.Files[src.path]
		res := readLogFile(ctx, src.path, src.parse, prior, hasPrior, remainingBytes, maxBytes, maxEvents-len(result.Events), nowFn())
		remainingBytes = max(0, remainingBytes-res.bytesRead)
		if res.hasCursor && (!hasPrior || prior != res.cursor) {
			result.CursorChanged = true
			result.Cursor.Files[src.path] = res.cursor
		}
		if res.deferred && nextResume == "" {
			nextResume = src.path
		}
		result.Events = append(result.Events, res.events...)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return result, ctxErr
	}

	if nextResume != cursor.ResumePath {
		result.CursorChanged = true
		result.Cursor.ResumePath = nextResume
	}

	if result.CursorChanged {
		result.Cursor.UpdatedAt = nowFn().UTC()
	}
	return result, nil
}

type logFileResult struct {
	events    []models.SecurityLogEvent
	cursor    FileCursor
	hasCursor bool
	bytesRead int64
	readable  bool
	deferred  bool
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func openRegularLog(path string) (*os.File, os.FileInfo, error) {
	cleanPath := filepath.Clean(path)
	if cleanPath == "" || cleanPath == "." || cleanPath == string(filepath.Separator) {
		return nil, nil, fs.ErrInvalid
	}
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) || strings.HasSuffix(path, string(filepath.Separator)) {
		return nil, nil, fs.ErrInvalid
	}
	return openRegularFileNoFollow(cleanPath)
}

func isReadableRegularLog(path string) bool {
	file, _, err := openRegularLog(path)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

// readLogFile consumes at most byteBudget bytes and only advances over complete lines.
func readLogFile(ctx context.Context, path string, parse logLineParser, prior FileCursor, hasPrior bool, byteBudget, fullBudget int64, eventBudget int, now time.Time) logFileResult {
	var res logFileResult
	if byteBudget <= 0 || eventBudget <= 0 || ctx.Err() != nil {
		return res
	}
	if fullBudget <= 0 || fullBudget < byteBudget {
		fullBudget = byteBudget
	}
	file, info, err := openRegularLog(path)
	if err != nil {
		return res
	}
	defer file.Close()
	res.readable = true

	inode := fileInode(info)
	size := info.Size()
	offset := int64(0)
	switch {
	case hasPrior && (prior.Inode != inode || size < prior.Offset):
		offset = 0 // rotated or truncated
	case hasPrior:
		offset = prior.Offset
	case size > fullBudget:
		offset = size - fullBudget
	}
	if offset >= size {
		atStart, inPartial := offset == 0, false
		if hasPrior && prior.Inode == inode && prior.Offset == size {
			atStart, inPartial = prior.AtLineStart, prior.InPartialLine
		}
		return logFileResult{
			cursor:    FileCursor{Inode: inode, Offset: size, AtLineStart: atStart, InPartialLine: inPartial},
			hasCursor: true,
			readable:  true,
		}
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return res
	}
	atLineStart := offset == 0
	inPartialLine := false
	skipPartialFirst := false
	probeBytes := int64(0)
	if offset > 0 {
		// Always probe offset-1 so same-inode copytruncate regrowth cannot reuse stale boundary flags.
		var prev [1]byte
		nPrev, err := file.ReadAt(prev[:], offset-1)
		probeBytes = int64(nPrev)
		if err != nil {
			return logFileResult{readable: true, bytesRead: probeBytes}
		}
		atLineStart = prev[0] == '\n'
		inPartialLine = !atLineStart
		skipPartialFirst = inPartialLine
	}
	streamBudget := byteBudget - probeBytes
	if byteBudget == fullBudget {
		// Full-budget reads allow 1 lookbehind probe byte so exact-budget and 1-byte reads never stall.
		streamBudget = byteBudget
	}
	maxRead := min(size-offset, streamBudget)
	if maxRead <= 0 {
		return logFileResult{
			bytesRead: probeBytes,
			cursor:    FileCursor{Inode: inode, Offset: offset, AtLineStart: atLineStart, InPartialLine: inPartialLine},
			hasCursor: true,
			readable:  true,
			deferred:  offset < size && byteBudget < fullBudget,
		}
	}

	cr := &countingReader{r: io.LimitReader(file, maxRead)}
	br := bufio.NewReaderSize(cr, int(min(maxRead, logStreamChunkSize)))
	consumed := int64(0)
	lineBytes := int64(0)
	oversized := false
	var lineBuf []byte
	skipFirst := skipPartialFirst

	for {
		if ctx.Err() != nil {
			break
		}
		frag, err := br.ReadSlice('\n')
		switch err {
		case nil:
			lineBytes += int64(len(frag))
			consumed += lineBytes
			lineBytes = 0
			if skipFirst {
				skipFirst = false
				lineBuf = lineBuf[:0]
				oversized = false
				continue
			}
			fragNoNL := frag[:len(frag)-1]
			if !oversized && len(lineBuf)+len(fragNoNL) <= maxLogLineBytes+1 {
				var content []byte
				if len(lineBuf) == 0 {
					content = fragNoNL
				} else {
					lineBuf = append(lineBuf, fragNoNL...)
					content = lineBuf
				}
				content = bytes.TrimSuffix(content, []byte("\r"))
				if len(content) <= maxLogLineBytes {
					if event, ok := parse(string(content), now); ok {
						res.events = append(res.events, event)
					}
				}
			}
			lineBuf = lineBuf[:0]
			oversized = false
			if len(res.events) >= eventBudget {
				goto done
			}
		case bufio.ErrBufferFull:
			lineBytes += int64(len(frag))
			if skipFirst {
				continue
			}
			if !oversized {
				if len(lineBuf)+len(frag) <= maxLogLineBytes+1 {
					lineBuf = append(lineBuf, frag...)
				} else {
					oversized = true
					lineBuf = lineBuf[:0]
				}
			}
		case io.EOF:
			goto done
		default:
			return logFileResult{readable: true, bytesRead: probeBytes + cr.n}
		}
	}

done:
	nextAtStart, nextInPartial := atLineStart, inPartialLine
	deferred := false
	if consumed > 0 {
		nextAtStart, nextInPartial = true, false
	} else if cr.n >= fullBudget {
		consumed = cr.n
		nextAtStart, nextInPartial = false, true
	} else if offset < size && byteBudget < fullBudget && cr.n >= maxRead {
		deferred = true
	}
	res.bytesRead = probeBytes + cr.n
	res.cursor = FileCursor{
		Inode:         inode,
		Offset:        offset + consumed,
		AtLineStart:   nextAtStart,
		InPartialLine: nextInPartial,
	}
	res.hasCursor = true
	res.deferred = deferred
	return res
}

func collectJournaldEvents(ctx context.Context, afterCursor string, maxBytes int64, limit int, now func() time.Time) ([]models.SecurityLogEvent, string, int64, bool) {
	if limit <= 0 || maxBytes <= 0 {
		return nil, afterCursor, 0, false
	}
	if maxInt := int64(^uint(0)>>1) - 1; maxBytes > maxInt {
		maxBytes = maxInt
	}
	args := []string{"-o", "json", "--no-pager", "-n", strconv.Itoa(limit * 4)}
	if afterCursor != "" {
		args = append(args, "--after-cursor", afterCursor)
	}
	jctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := commandContext(jctx, "journalctl", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, afterCursor, 0, false
	}
	if err := cmd.Start(); err != nil {
		return nil, afterCursor, 0, false
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	truncated := int64(len(data)) > maxBytes
	if truncated {
		data = data[:maxBytes]
		cancel()
	}
	_ = stdout.Close()
	waitErr := cmd.Wait()
	if readErr != nil || (waitErr != nil && !truncated) {
		return nil, afterCursor, int64(len(data)), truncated
	}

	events, cursor := parseJournaldStream(data, afterCursor, limit, now)
	return events, cursor, int64(len(data)), truncated
}

func parseJournaldStream(data []byte, afterCursor string, limit int, now func() time.Time) ([]models.SecurityLogEvent, string) {
	events := []models.SecurityLogEvent{}
	cursor := afterCursor
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(events) >= limit {
			break
		}
		var entry journalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		if entry.Cursor != "" {
			cursor = entry.Cursor
		}
		if event, ok := entry.event(now()); ok {
			events = append(events, event)
		}
	}
	return events, cursor
}

type syslogFields struct {
	timestamp time.Time
	host      string
	process   string
	pid       string
	message   string
}

func parseSyslogLine(line string, now time.Time) syslogFields {
	line = strings.TrimRight(line, "\r")
	fields := syslogFields{timestamp: now, message: line}

	rest := strings.TrimLeft(line, " ")
	if ts, consumed, ok := parseSyslogTimestamp(rest, now); ok {
		fields.timestamp = ts
		rest = strings.TrimLeft(rest[consumed:], " ")
		if host, tail, ok := cutToken(rest); ok {
			fields.host = host
			rest = tail
		}
	}
	if process, pid, message, ok := splitSyslogProcess(rest); ok {
		fields.process, fields.pid, fields.message = process, pid, message
	} else {
		fields.message = rest
	}
	return fields
}

func parseSyslogTimestamp(line string, now time.Time) (time.Time, int, bool) {
	if len(line) >= 20 && line[4] == '-' && line[10] == 'T' {
		if idx := strings.IndexByte(line, ' '); idx > 0 {
			if ts, err := time.Parse(time.RFC3339Nano, line[:idx]); err == nil {
				return ts.UTC(), idx, true
			}
		}
	}
	if len(line) > 15 {
		if ts, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.UTC); err == nil {
			ts = ts.AddDate(now.Year(), 0, 0)
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			return ts.UTC(), 15, true
		}
	}
	return now, 0, false
}

func cutToken(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return "", "", false
	}
	return s[:idx], strings.TrimLeft(s[idx+1:], " "), true
}

func splitSyslogProcess(s string) (string, string, string, bool) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return "", "", "", false
	}
	head := s[:colon]
	if strings.ContainsAny(head, " \t") {
		return "", "", "", false
	}
	process := head
	pid := ""
	if open := strings.IndexByte(head, '['); open > 0 && strings.HasSuffix(head, "]") {
		process = head[:open]
		pid = head[open+1 : len(head)-1]
	}
	if process == "" {
		return "", "", "", false
	}
	return process, pid, strings.TrimSpace(s[colon+1:]), true
}

var (
	authFailedRe   = regexp.MustCompile(`(?i)failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	authInvalidRe  = regexp.MustCompile(`(?i)invalid user (\S+) from (\S+)`)
	authAcceptedRe = regexp.MustCompile(`(?i)accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sudoUserRe     = regexp.MustCompile(`(?:^|[;\s])USER=([^;\s]+)`)
	sudoCommandRe  = regexp.MustCompile(`(?:^|[;\s])COMMAND=(.+)$`)
	userNameRe     = regexp.MustCompile(`name=([^,\s]+)`)
	passwdActorRe  = regexp.MustCompile(`(?i)password changed for (\S+)`)
	auditTimestamp = regexp.MustCompile(`audit\((\d+)\.(\d+):(\d+)\)`)
	auditTypeRe    = regexp.MustCompile(`\btype=([A-Z_]+)`)
	firewallKVRe   = regexp.MustCompile(`\b(IN|OUT|MAC|SRC|DST|PROTO|SPT|DPT)=([^\s]*)`)
)

// ParseAuthLine turns sshd/sudo/account syslog lines into security events.
func ParseAuthLine(line string, now time.Time) (models.SecurityLogEvent, bool) {
	if !containsAnyToken(strings.ToLower(line), []string{"failed password for", "invalid user", "accepted ", "sudo", "user", "groupadd", "groupdel", "passwd", "password changed for"}) {
		return models.SecurityLogEvent{}, false
	}
	fields := parseSyslogLine(line, now)
	msg := fields.message
	lower := strings.ToLower(msg)
	process := strings.ToLower(fields.process)

	event := models.SecurityLogEvent{
		Timestamp: fields.timestamp,
		Source:    "auth",
		Process:   fields.process,
		Message:   logMessage(msg),
	}

	switch {
	case strings.Contains(lower, "failed password for"):
		match := authFailedRe.FindStringSubmatch(msg)
		if match == nil {
			return models.SecurityLogEvent{}, false
		}
		event.Category = "ssh_failed"
		event.Severity = models.SeverityMedium
		event.Actor = match[1]
		event.SrcIP = match[2]
		event.Process = firstNonEmpty(fields.process, "sshd")

	case strings.Contains(lower, "invalid user"):
		match := authInvalidRe.FindStringSubmatch(msg)
		if match == nil {
			return models.SecurityLogEvent{}, false
		}
		event.Category = "ssh_failed"
		event.Severity = models.SeverityMedium
		event.Actor = match[1]
		event.SrcIP = match[2]
		event.Process = firstNonEmpty(fields.process, "sshd")

	case strings.Contains(lower, "accepted "):
		match := authAcceptedRe.FindStringSubmatch(msg)
		if match == nil {
			return models.SecurityLogEvent{}, false
		}
		event.Category = "ssh_accepted"
		event.Severity = models.SeverityInfo
		event.Actor = match[2]
		event.SrcIP = match[3]
		event.Process = firstNonEmpty(fields.process, "sshd")
		event.Fields = map[string]string{"auth_method": strings.ToLower(match[1])}
		if event.Actor == "root" {
			event.Severity = models.SeverityLow
		}

	case process == "sudo" || process == "sudoedit" || strings.Contains(lower, "sudo:"):
		target := sudoValue(sudoUserRe, msg)
		command := sudoValue(sudoCommandRe, msg)
		if target == "" || command == "" {
			return models.SecurityLogEvent{}, false
		}
		actor := strings.TrimSpace(strings.SplitN(msg, ":", 2)[0])
		severity := models.SeverityLow
		if target == "root" && touchesSensitivePath(command) {
			severity = models.SeverityMedium
		}
		event.Category = "sudo"
		event.Severity = severity
		event.Actor = actor
		event.Process = "sudo"
		event.Fields = map[string]string{
			"target_user": target,
			"command":     truncateRunes(command, 512),
		}

	case isUserChange(process, lower):
		event.Category = "user_change"
		event.Severity = models.SeverityMedium
		event.Actor = userChangeActor(msg)
		event.Process = firstNonEmpty(fields.process, "account")

	default:
		return models.SecurityLogEvent{}, false
	}
	return event, true
}

func sudoValue(re *regexp.Regexp, msg string) string {
	match := re.FindStringSubmatch(msg)
	if match == nil {
		return ""
	}
	return strings.Trim(strings.TrimSpace(match[1]), `"'`)
}

func touchesSensitivePath(command string) bool {
	lower := strings.ToLower(command)
	for _, marker := range []string{"/etc/shadow", "sudoers", "sshd_config", "chmod", "useradd"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isUserChange(process, lower string) bool {
	switch process {
	case "useradd", "usermod", "userdel", "groupadd", "groupdel", "passwd", "chpasswd":
		return true
	}
	for _, marker := range []string{"new user:", "delete user", "password changed for", "usermod", "userdel"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func userChangeActor(msg string) string {
	if match := userNameRe.FindStringSubmatch(msg); match != nil {
		return match[1]
	}
	if match := passwdActorRe.FindStringSubmatch(msg); match != nil {
		return match[1]
	}
	return ""
}

// ParseAuditLine parses Linux auditd records into security events.
func ParseAuditLine(line string, now time.Time) (models.SecurityLogEvent, bool) {
	if !strings.Contains(line, "audit(") {
		return models.SecurityLogEvent{}, false
	}
	match := auditTypeRe.FindStringSubmatch(line)
	if match == nil {
		return models.SecurityLogEvent{}, false
	}
	auditType := match[1]
	switch auditType {
	case "USER_AUTH", "USER_ACCT", "EXECVE", "ADD_USER", "DEL_USER", "MAC_STATUS":
	default:
		return models.SecurityLogEvent{}, false
	}

	event := models.SecurityLogEvent{
		Timestamp: now,
		Source:    "auditd",
		Category:  "audit_event",
		Severity:  models.SeverityInfo,
		Message:   logMessage(line),
		Fields:    map[string]string{"type": auditType},
	}

	if ts := auditTimestamp.FindStringSubmatch(line); ts != nil {
		sec, _ := strconv.ParseInt(ts[1], 10, 64)
		msec, _ := strconv.ParseInt(ts[2], 10, 64)
		event.Timestamp = time.Unix(sec, msec*int64(time.Millisecond)).UTC()
		event.Fields["serial"] = ts[3]
	}
	for _, key := range []string{"auid", "uid", "res"} {
		if value := auditValue(line, key); value != "" {
			event.Fields[key] = value
		}
	}
	if res := event.Fields["res"]; res == "failed" {
		event.Severity = models.SeverityMedium
	}
	event.Actor = auditValue(line, "acct")
	if addr := auditValue(line, "addr"); addr != "" && addr != "?" {
		event.SrcIP = addr
	}
	if exe := firstNonEmpty(auditValue(line, "exe"), auditValue(line, "comm")); exe != "" {
		event.Process = filepath.Base(exe)
	}
	if auditType == "EXECVE" {
		if argv0 := auditValue(line, "a0"); argv0 != "" {
			event.Process = filepath.Base(argv0)
			event.Fields["a0"] = argv0
		}
	}
	if auditType == "ADD_USER" || auditType == "DEL_USER" {
		event.Category = "user_change"
		event.Severity = models.SeverityMedium
	}
	if auditType == "MAC_STATUS" {
		event.Severity = models.SeverityHigh
	}
	return event, true
}

func auditValue(line, key string) string {
	needle := key + "="
	for start := 0; start < len(line); {
		idx := strings.Index(line[start:], needle)
		if idx < 0 {
			return ""
		}
		idx += start
		if idx > 0 {
			switch line[idx-1] {
			case ' ', '\t', '\'', '"':
			default:
				start = idx + len(needle)
				continue
			}
		}
		value := line[idx+len(needle):]
		if value == "" {
			return ""
		}
		if value[0] == '"' || value[0] == '\'' {
			if end := strings.IndexByte(value[1:], value[0]); end >= 0 {
				return value[1 : end+1]
			}
			return ""
		}
		if end := strings.IndexAny(value, " \t"); end >= 0 {
			return strings.Trim(value[:end], `'"`)
		}
		return strings.Trim(value, `'"`)
	}
	return ""
}

// ParseFirewallLine parses UFW/nftables/iptables drop records.
func ParseFirewallLine(line string, now time.Time) (models.SecurityLogEvent, bool) {
	if !containsAnyToken(strings.ToUpper(line), []string{"[UFW BLOCK]", "NFT_DROP", "IPTABLES", "SRC="}) {
		return models.SecurityLogEvent{}, false
	}
	fields := parseSyslogLine(line, now)
	msg := fields.message
	upper := strings.ToUpper(msg)

	blocked := strings.Contains(upper, "[UFW BLOCK]") ||
		strings.Contains(upper, "NFT_DROP") ||
		strings.Contains(upper, "IPTABLES") ||
		(strings.Contains(upper, "SRC=") && strings.Contains(upper, "PROTO=") &&
			(strings.Contains(upper, "IN=") || strings.Contains(upper, "DROP")))
	if !blocked {
		return models.SecurityLogEvent{}, false
	}

	event := models.SecurityLogEvent{
		Timestamp: fields.timestamp,
		Source:    "firewall",
		Category:  "firewall_block",
		Severity:  models.SeverityLow,
		Process:   "kernel",
		Message:   logMessage(msg),
	}
	values := map[string]string{}
	for _, match := range firewallKVRe.FindAllStringSubmatch(msg, -1) {
		key := strings.ToLower(match[1])
		value := match[2]
		if value == "" {
			continue
		}
		if key == "src" {
			event.SrcIP = value
		}
		values[key] = value
	}
	if len(values) > 0 {
		event.Fields = values
	}
	return event, true
}

type journalEntry struct {
	Realtime   string `json:"__REALTIME_TIMESTAMP"`
	Cursor     string `json:"__CURSOR"`
	Comm       string `json:"_COMM"`
	Identifier string `json:"SYSLOG_IDENTIFIER"`
	Message    any    `json:"MESSAGE"`
}

// ParseJournaldJSON parses `journalctl -o json` output and routes MESSAGE through the file parsers.
func ParseJournaldJSON(line string, now time.Time) (models.SecurityLogEvent, bool) {
	var raw journalEntry
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return models.SecurityLogEvent{}, false
	}
	return raw.event(now)
}

func (raw journalEntry) event(now time.Time) (models.SecurityLogEvent, bool) {
	msg := journalMessage(raw.Message)
	if msg == "" {
		return models.SecurityLogEvent{}, false
	}

	timestamp := now
	if micros, err := strconv.ParseInt(raw.Realtime, 10, 64); err == nil && micros > 0 {
		timestamp = time.UnixMicro(micros).UTC()
	}

	if event, ok := ParseAuthLine(msg, timestamp); ok {
		event.Timestamp = timestamp
		return event, true
	}
	if event, ok := ParseFirewallLine(msg, timestamp); ok {
		event.Timestamp = timestamp
		return event, true
	}
	if event, ok := ParseAuditLine(msg, timestamp); ok {
		event.Timestamp = timestamp
		return event, true
	}

	comm := strings.ToLower(raw.Comm)
	ident := strings.ToLower(raw.Identifier)
	target := comm + " " + ident
	security := false
	for _, name := range []string{"sshd", "sudo", "dockerd", "docker", "containerd", "auditd"} {
		if strings.Contains(target, name) {
			security = true
			break
		}
	}
	if !security {
		return models.SecurityLogEvent{}, false
	}

	category := "audit_event"
	severity := models.SeverityInfo
	switch {
	case strings.Contains(target, "docker") || strings.Contains(target, "containerd"):
		category = "docker_event"
	case strings.Contains(target, "sudo"):
		category = "sudo"
		severity = models.SeverityLow
	}
	event := models.SecurityLogEvent{
		Timestamp: timestamp,
		Source:    "journald",
		Category:  category,
		Severity:  severity,
		Process:   firstNonEmpty(raw.Identifier, raw.Comm),
		Message:   logMessage(msg),
	}
	if raw.Cursor != "" {
		event.Fields = map[string]string{"cursor": raw.Cursor}
	}
	return event, true
}

func journalMessage(raw any) string {
	switch value := raw.(type) {
	case string:
		return value
	case []any:
		buf := make([]byte, len(value))
		for i, v := range value {
			n, ok := v.(float64)
			if !ok || n < 0 || n > 255 || float64(byte(n)) != n {
				return ""
			}
			buf[i] = byte(n)
		}
		return string(buf)
	}
	return ""
}

func logMessage(msg string) string {
	return truncateRunes(strings.TrimSpace(msg), 1024)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func containsAnyToken(value string, tokens []string) bool {
	for _, token := range tokens {
		if strings.Contains(value, token) {
			return true
		}
	}
	return false
}
