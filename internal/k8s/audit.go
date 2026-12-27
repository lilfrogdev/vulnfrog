package k8s

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type rawAuditEvent struct {
	AuditID                  string          `json:"auditID"`
	Stage                    string          `json:"stage"`
	Verb                     string          `json:"verb"`
	RequestURI               string          `json:"requestURI"`
	User                     rawAuditUser    `json:"user"`
	ObjectRef                rawAuditObject  `json:"objectRef"`
	ResponseStatus           rawAuditStatus  `json:"responseStatus"`
	RequestReceivedTimestamp string          `json:"requestReceivedTimestamp"`
	StageTimestamp           string          `json:"stageTimestamp"`
	RequestObject            json.RawMessage `json:"requestObject"`
}

type rawAuditUser struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

type rawAuditObject struct {
	Resource    string `json:"resource"`
	Subresource string `json:"subresource"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	APIGroup    string `json:"apiGroup"`
	APIVersion  string `json:"apiVersion"`
}

type rawAuditStatus struct {
	Code   int    `json:"code"`
	Status string `json:"status"`
}

var errMalformedAuditRequestObject = errors.New("malformed audit pod requestObject")

type parsedAuditEvent struct {
	AuditID        string
	Stage          string
	Timestamp      time.Time
	Verb           string
	Username       string
	Groups         []string
	Namespace      string
	Resource       string
	Subresource    string
	ResourceName   string
	StatusCode     int
	RequestURI     string
	PodPrivileged  bool
	PodHostPID     bool
	PodHostNetwork bool
	PodHostIPC     bool
	PodHostPaths   []string
}

type auditLimitReader struct {
	r        io.Reader
	max      int64
	read     int64
	exceeded bool
}

func (l *auditLimitReader) Read(p []byte) (int, error) {
	if l.read > l.max {
		l.exceeded = true
		return 0, io.EOF
	}
	allowed := l.max + 1 - l.read
	if int64(len(p)) > allowed {
		p = p[:allowed]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.max {
		l.exceeded = true
	}
	return n, err
}

func readAuditLine(br *bufio.Reader, maxLine int, ctx context.Context) ([]byte, bool, int, bool, error) {
	var buf []byte
	overlong := false
	total := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, total, false, err
		}
		chunk, readErr := br.ReadSlice('\n')
		total += len(chunk)
		if len(chunk) > 0 && !overlong {
			if len(buf)+len(chunk) > maxLine {
				overlong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if readErr == nil {
			return buf, overlong, total, false, nil
		}
		if readErr == bufio.ErrBufferFull {
			continue
		}
		if readErr == io.EOF {
			if total == 0 {
				return nil, false, 0, true, nil
			}
			return buf, overlong, total, false, nil
		}
		return nil, false, total, false, readErr
	}
}

func ParseAuditLog(r io.Reader, opts AuditParseOptions) (AuditReport, error) {
	return ParseAuditLogContext(context.Background(), r, opts)
}

func ParseAuditLogContext(ctx context.Context, r io.Reader, opts AuditParseOptions) (AuditReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultAuditMaxBytes
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultAuditMaxLine
	}
	if opts.MaxLines <= 0 {
		opts.MaxLines = DefaultAuditMaxLines
	}
	if opts.MaxEvents <= 0 {
		opts.MaxEvents = DefaultAuditMaxEvents
	}
	report := AuditReport{Findings: make([]AuditFinding, 0)}
	if r == nil {
		return report, errors.New("audit log reader is required")
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	limitReader := &auditLimitReader{r: r, max: opts.MaxBytes}
	br := bufio.NewReaderSize(limitReader, 32*1024)
	events := make([]parsedAuditEvent, 0)
	indexByID := make(map[string]int)

	addWarning := func(msg string) {
		for _, existing := range report.Warnings {
			if existing == msg {
				return
			}
		}
		report.Warnings = append(report.Warnings, msg)
	}
	markTruncated := func(msg string) {
		report.Truncated = true
		addWarning(msg)
	}

	lines := 0
	var consumed int64
readLoop:
	for {
		if err := ctx.Err(); err != nil {
			report.LinesScanned = lines
			return report, err
		}
		if lines >= opts.MaxLines {
			if _, err := br.Peek(1); err == nil {
				markTruncated("audit log exceeds maximum line count")
			} else if err != io.EOF {
				if ctx.Err() != nil {
					report.LinesScanned = lines
					return report, ctx.Err()
				}
				report.LinesScanned = lines
				return report, fmt.Errorf("read audit log: %w", err)
			}
			break
		}
		line, overlong, n, eof, err := readAuditLine(br, opts.MaxLineBytes, ctx)
		if err != nil {
			report.LinesScanned = lines
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			return report, fmt.Errorf("read audit log: %w", err)
		}
		if eof {
			break
		}
		if consumed+int64(n) > opts.MaxBytes {
			markTruncated("audit log exceeds maximum byte limit")
			break
		}
		consumed += int64(n)
		lines++
		if overlong {
			report.MalformedLines++
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimRight(line, "\r\n"))
		if len(payload) == 0 {
			continue
		}
		event, err := parseAuditEvent(payload)
		if err != nil {
			report.MalformedLines++
			if errors.Is(err, errMalformedAuditRequestObject) {
				addWarning("audit log contains a pods create event with a malformed requestObject")
			}
			continue
		}
		if event.AuditID != "" {
			if idx, exists := indexByID[event.AuditID]; exists {
				if auditStageRank(event.Stage) > auditStageRank(events[idx].Stage) {
					events[idx] = event
				}
				continue
			}
			if len(events) >= opts.MaxEvents {
				markTruncated("audit log exceeds maximum event count")
				break readLoop
			}
			indexByID[event.AuditID] = len(events)
			events = append(events, event)
			continue
		}
		if len(events) >= opts.MaxEvents {
			markTruncated("audit log exceeds maximum event count")
			break readLoop
		}
		events = append(events, event)
	}

	report.LinesScanned = lines
	if limitReader.exceeded && !report.Truncated {
		markTruncated("audit log exceeds maximum byte limit")
	}

	for _, ev := range events {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		report.Findings = append(report.Findings, auditFindingsForEvent(ev, opts)...)
	}
	sortAuditFindings(report.Findings)
	return report, nil
}

func auditStageRank(stage string) int {
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "requestreceived":
		return 0
	case "responsestarted":
		return 1
	case "responsecomplete", "panic":
		return 2
	default:
		return 0
	}
}

func parseAuditTimestamp(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func stripAuditQuery(uri string) string {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return ""
	}
	if idx := strings.IndexAny(uri, "?#"); idx >= 0 {
		uri = uri[:idx]
	}
	return uri
}

func parseAuditEvent(data []byte) (parsedAuditEvent, error) {
	if len(data) == 0 || data[0] != '{' {
		return parsedAuditEvent{}, errors.New("audit event must be a JSON object")
	}
	var raw rawAuditEvent
	if err := json.Unmarshal(data, &raw); err != nil {
		return parsedAuditEvent{}, err
	}
	if strings.TrimSpace(raw.Verb) == "" && strings.TrimSpace(raw.RequestURI) == "" &&
		raw.ObjectRef == (rawAuditObject{}) {
		return parsedAuditEvent{}, errors.New("audit log line is not a JSON audit event")
	}
	uri := stripAuditQuery(raw.RequestURI)
	ev := parsedAuditEvent{
		AuditID:      strings.TrimSpace(raw.AuditID),
		Stage:        strings.TrimSpace(raw.Stage),
		Verb:         strings.TrimSpace(raw.Verb),
		Username:     strings.TrimSpace(raw.User.Username),
		Groups:       append([]string(nil), raw.User.Groups...),
		Namespace:    strings.TrimSpace(raw.ObjectRef.Namespace),
		Resource:     strings.ToLower(strings.TrimSpace(raw.ObjectRef.Resource)),
		Subresource:  strings.ToLower(strings.TrimSpace(raw.ObjectRef.Subresource)),
		ResourceName: strings.TrimSpace(raw.ObjectRef.Name),
		StatusCode:   raw.ResponseStatus.Code,
		RequestURI:   uri,
	}
	timestamp := raw.StageTimestamp
	if strings.TrimSpace(timestamp) == "" {
		timestamp = raw.RequestReceivedTimestamp
	}
	ev.Timestamp = parseAuditTimestamp(timestamp)

	if uriRes, uriNS, uriName, uriSub := parseAuditRequestURI(uri); uriRes != "" || uriNS != "" || uriName != "" || uriSub != "" {
		if ev.Resource == "" {
			ev.Resource = uriRes
		}
		if ev.Namespace == "" {
			ev.Namespace = uriNS
		}
		if ev.ResourceName == "" {
			ev.ResourceName = uriName
		}
		if ev.Subresource == "" {
			ev.Subresource = uriSub
		}
	}
	if ev.Subresource == "" {
		if idx := strings.IndexByte(ev.Resource, '/'); idx > 0 {
			ev.Subresource = ev.Resource[idx+1:]
			ev.Resource = ev.Resource[:idx]
		}
	}
	if strings.EqualFold(ev.Verb, "create") && ev.Resource == "pods" && ev.Subresource == "" {
		requestObject := bytes.TrimSpace(raw.RequestObject)
		if len(requestObject) > 0 && !bytes.Equal(requestObject, []byte("null")) {
			flags, err := parseAuditPodRequest(requestObject)
			if err != nil {
				return parsedAuditEvent{}, fmt.Errorf("%w: %v", errMalformedAuditRequestObject, err)
			}
			ev.PodPrivileged = flags.PodPrivileged
			ev.PodHostPID = flags.PodHostPID
			ev.PodHostNetwork = flags.PodHostNetwork
			ev.PodHostIPC = flags.PodHostIPC
			ev.PodHostPaths = flags.PodHostPaths
		}
	}
	return ev, nil
}

func parseAuditRequestURI(uri string) (resource, namespace, name, subresource string) {
	clean := uri
	if idx := strings.IndexAny(clean, "?#"); idx >= 0 {
		clean = clean[:idx]
	}
	segments := strings.Split(strings.Trim(clean, "/"), "/")
	idx := 0
	switch {
	case len(segments) >= 2 && segments[0] == "api":
		idx = 2
	case len(segments) >= 3 && segments[0] == "apis":
		idx = 3
	default:
		return "", "", "", ""
	}
	if idx >= len(segments) {
		return "", "", "", ""
	}
	rest := segments[idx:]
	if rest[0] == "namespaces" {
		switch len(rest) {
		case 1:
			return "namespaces", "", "", ""
		case 2:
			return "namespaces", "", rest[1], ""
		default:
			namespace = rest[1]
			resource = strings.ToLower(rest[2])
			if len(rest) >= 4 {
				name = rest[3]
			}
			if len(rest) >= 5 {
				subresource = strings.ToLower(rest[4])
			}
			return resource, namespace, name, subresource
		}
	}
	resource = strings.ToLower(rest[0])
	if len(rest) >= 2 {
		name = rest[1]
	}
	if len(rest) >= 3 {
		subresource = strings.ToLower(rest[2])
	}
	return resource, namespace, name, subresource
}

type auditPodPosture struct {
	PodPrivileged  bool
	PodHostPID     bool
	PodHostNetwork bool
	PodHostIPC     bool
	PodHostPaths   []string
}

func parseAuditPodRequest(raw json.RawMessage) (auditPodPosture, error) {
	var envelope struct {
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return auditPodPosture{}, err
	}
	specRaw := bytes.TrimSpace(envelope.Spec)
	if len(specRaw) == 0 || specRaw[0] != '{' {
		return auditPodPosture{}, errors.New("requestObject spec must be a JSON object")
	}
	var spec struct {
		HostPID             bool                `json:"hostPID"`
		HostNetwork         bool                `json:"hostNetwork"`
		HostIPC             bool                `json:"hostIPC"`
		Containers          []auditPodContainer `json:"containers"`
		InitContainers      []auditPodContainer `json:"initContainers"`
		EphemeralContainers []auditPodContainer `json:"ephemeralContainers"`
		Volumes             []struct {
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
		} `json:"volumes"`
	}
	if err := json.Unmarshal(specRaw, &spec); err != nil {
		return auditPodPosture{}, err
	}
	out := auditPodPosture{
		PodHostPID:     spec.HostPID,
		PodHostNetwork: spec.HostNetwork,
		PodHostIPC:     spec.HostIPC,
	}
	for _, group := range [][]auditPodContainer{spec.Containers, spec.InitContainers, spec.EphemeralContainers} {
		for _, c := range group {
			if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				out.PodPrivileged = true
			}
		}
	}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			hp := strings.TrimSpace(v.HostPath.Path)
			if hp != "" && !containsFold(out.PodHostPaths, hp) {
				out.PodHostPaths = append(out.PodHostPaths, hp)
			}
		}
	}
	sort.Strings(out.PodHostPaths)
	return out, nil
}

type auditPodContainer struct {
	SecurityContext struct {
		Privileged *bool `json:"privileged"`
	} `json:"securityContext"`
}

func isSystemAuditActor(username string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" || u == "system:anonymous" {
		return false
	}
	if strings.HasPrefix(u, "system:serviceaccount:") {
		return false
	}
	return strings.HasPrefix(u, "system:")
}

func isAuditAnonymous(ev parsedAuditEvent) bool {
	u := strings.ToLower(strings.TrimSpace(ev.Username))
	if u == "" || u == "system:anonymous" {
		return true
	}
	for _, g := range ev.Groups {
		if strings.EqualFold(strings.TrimSpace(g), "system:unauthenticated") {
			return true
		}
	}
	return false
}

func isHealthOrVersionPath(uri string) bool {
	clean := stripAuditQuery(uri)
	if i := strings.IndexAny(clean, "?#"); i >= 0 {
		clean = clean[:i]
	}
	clean = strings.TrimRight(clean, "/")
	if clean == "" {
		return false
	}
	for _, p := range []string{"/healthz", "/livez", "/readyz", "/version"} {
		if clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}

func makeAuditFinding(ev parsedAuditEvent, ruleID string, severity models.Severity, title string, evidence map[string]any) AuditFinding {
	finding := AuditFinding{
		AuditID:      ev.AuditID,
		Timestamp:    ev.Timestamp,
		RuleID:       ruleID,
		Severity:     severity,
		Title:        title,
		Verb:         ev.Verb,
		User:         ev.Username,
		Namespace:    ev.Namespace,
		Resource:     ev.Resource,
		Subresource:  ev.Subresource,
		ResourceName: ev.ResourceName,
		StatusCode:   ev.StatusCode,
		Evidence:     evidence,
	}
	if len(ev.Groups) > 0 {
		finding.Groups = append([]string(nil), ev.Groups...)
	}
	return finding
}

func auditFindingsForEvent(ev parsedAuditEvent, opts AuditParseOptions) []AuditFinding {
	if !opts.IncludeSystemActors && isSystemAuditActor(ev.Username) {
		return nil
	}
	var findings []AuditFinding
	verb := strings.ToLower(strings.TrimSpace(ev.Verb))
	resource := strings.ToLower(strings.TrimSpace(ev.Resource))
	subresource := strings.ToLower(strings.TrimSpace(ev.Subresource))

	baseEvidence := func() map[string]any {
		return map[string]any{
			"verb":        ev.Verb,
			"request_uri": ev.RequestURI,
			"resource":    ev.Resource,
			"subresource": ev.Subresource,
			"status_code": ev.StatusCode,
		}
	}

	if resource == "pods" && (subresource == "exec" || subresource == "attach" || subresource == "portforward") {
		evMap := baseEvidence()
		evMap["subresource"] = subresource
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-001", models.SeverityHigh, "Interactive pod access", evMap))
	}

	if resource == "secrets" && (verb == "get" || verb == "list" || verb == "watch") {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-002", models.SeverityHigh, "Secret read access", evMap))
	}

	if (resource == "roles" || resource == "clusterroles" || resource == "rolebindings" || resource == "clusterrolebindings") &&
		(verb == "create" || verb == "update" || verb == "patch" || verb == "delete" || verb == "deletecollection" || verb == "bind" || verb == "escalate") {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-003", models.SeverityHigh, "RBAC mutation or escalation", evMap))
	} else if verb == "impersonate" && (resource == "users" || resource == "groups" || resource == "serviceaccounts" || resource == "userextras") {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-003", models.SeverityHigh, "RBAC impersonation", evMap))
	}

	if isAuditAnonymous(ev) && !isHealthOrVersionPath(ev.RequestURI) {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-004", models.SeverityMedium, "Anonymous API access", evMap))
	}

	if verb == "create" && resource == "pods" && subresource == "" &&
		(ev.PodPrivileged || ev.PodHostPID || ev.PodHostNetwork || ev.PodHostIPC || len(ev.PodHostPaths) > 0) {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		evMap["privileged"] = ev.PodPrivileged
		evMap["host_pid"] = ev.PodHostPID
		evMap["host_network"] = ev.PodHostNetwork
		evMap["host_ipc"] = ev.PodHostIPC
		if len(ev.PodHostPaths) > 0 {
			evMap["host_paths"] = append([]string(nil), ev.PodHostPaths...)
		}
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-005", models.SeverityHigh, "Privileged or host-namespace pod creation", evMap))
	}

	if verb == "create" && ((resource == "serviceaccounts" && subresource == "token") || resource == "serviceaccounts/token") {
		evMap := baseEvidence()
		evMap["resource_name"] = ev.ResourceName
		findings = append(findings, makeAuditFinding(ev, "K8S-AUDIT-006", models.SeverityHigh, "ServiceAccount token creation", evMap))
	}

	return findings
}

func sortAuditFindings(findings []AuditFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.Before(b.Timestamp)
		}
		if a.AuditID != b.AuditID {
			return a.AuditID < b.AuditID
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.User != b.User {
			return a.User < b.User
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		if a.Subresource != b.Subresource {
			return a.Subresource < b.Subresource
		}
		if a.ResourceName != b.ResourceName {
			return a.ResourceName < b.ResourceName
		}
		if a.Verb != b.Verb {
			return a.Verb < b.Verb
		}
		return a.StatusCode < b.StatusCode
	})
}
