package mcp

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	eventNextPollMs          = 5000
	defaultEventPollSize     = 50
	maxEventPollSize         = 100
	maxEventOccurrenceBytes  = 1024
	maxSignalIdentifierBytes = 128
	minSeveritySchemaURI     = "https://json-schema.org/draft/2020-12/schema"
)

type eventDefinition struct {
	name        string
	description string
	perms       []string
}

var eventRegistry = []eventDefinition{
	{
		name:        store.SignalKindRuntimeDetected,
		description: "Runtime threat detection recorded by the host eBPF sensor.",
		perms:       []string{models.PermFindingsRead, models.PermRuntimeRead},
	},
	{
		name:        store.SignalKindFIMChanged,
		description: "Monitored file integrity change detected on a host.",
		perms:       []string{models.PermFindingsRead, models.PermFIMRead},
	},
	{
		name:        store.SignalKindAttackPathOpened,
		description: "Newly opened multi-layer attack path across the fleet.",
		perms:       []string{models.PermFindingsRead},
	},
	{
		name:        store.SignalKindCVEKEV,
		description: "CVE associated with a finding was added to the KEV catalog.",
		perms:       []string{models.PermFindingsRead},
	},
	{
		name:        store.SignalKindFindingCritical,
		description: "Critical severity finding opened or escalated.",
		perms:       []string{models.PermFindingsRead},
	},
}

func lookupEvent(name string) (eventDefinition, bool) {
	for _, def := range eventRegistry {
		if def.name == name {
			return def, true
		}
	}
	return eventDefinition{}, false
}

func (def eventDefinition) allowed(p *auth.Principal) bool {
	if p == nil {
		return false
	}
	for _, perm := range def.perms {
		if !p.HasPermission(perm) {
			return false
		}
	}
	return true
}

func (def eventDefinition) descriptor() map[string]any {
	stringProperty := func(description string) map[string]any {
		return map[string]any{"type": "string", "description": description}
	}
	return map[string]any{
		"name":        def.name,
		"description": def.description,
		"delivery":    []string{"poll", "push"},
		"inputSchema": map[string]any{
			"$schema":              minSeveritySchemaURI,
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"workspace": stringProperty("Optional workspace ID or name (requires multi-workspace access)."),
				"host_id":   stringProperty("Only include events for this host ID."),
				"min_severity": map[string]any{
					"type":        "string",
					"enum":        []string{"critical", "high", "medium", "low", "info"},
					"description": "Only include events at or above this severity.",
				},
			},
		},
		"payloadSchema": map[string]any{
			"$schema":              minSeveritySchemaURI,
			"type":                 "object",
			"additionalProperties": false,
			"required":             []string{"host_id", "finding_id", "category", "severity", "rule_id", "change"},
			"properties": map[string]any{
				"host_id":    map[string]any{"type": "string"},
				"finding_id": map[string]any{"type": "string"},
				"category":   map[string]any{"type": "string"},
				"severity":   map[string]any{"type": "string"},
				"rule_id":    map[string]any{"type": "string"},
				"change":     map[string]any{"type": "string"},
			},
		},
	}
}

func forbiddenWorkspaceError() *rpcError {
	return &rpcError{Code: errCodeForbidden, Message: "Forbidden: unauthorized workspace"}
}

func forbiddenPermissionError(perm string) *rpcError {
	return &rpcError{Code: errCodeForbidden, Message: "Forbidden: missing permission " + perm}
}

func unsupportedDeliveryModeError() *rpcError {
	return &rpcError{
		Code:    errCodeUnsupportedFeature,
		Message: "Unsupported feature: delivery mode not supported",
		Data:    map[string]any{"feature": "deliveryMode"},
	}
}

func invalidParamsError() *rpcError {
	return &rpcError{Code: -32602, Message: "Invalid params"}
}

func (s *Server) listEvents(ctx context.Context, principal *auth.Principal, raw json.RawMessage) (any, *rpcError) {
	var params struct {
		Meta      json.RawMessage `json:"_meta"`
		Cursor    *string         `json:"cursor"`
		Workspace string          `json:"workspace"`
	}
	if err := decodeStrict(raw, &params); err != nil {
		return nil, invalidParamsError()
	}
	if s.auth == nil {
		return nil, forbiddenWorkspaceError()
	}
	effPrincipal, err := s.auth.ResolvePrincipalWorkspace(ctx, principal, params.Workspace)
	if err != nil {
		return nil, forbiddenWorkspaceError()
	}
	events := make([]map[string]any, 0, len(eventRegistry))
	for _, def := range eventRegistry {
		if def.allowed(effPrincipal) {
			events = append(events, def.descriptor())
		}
	}
	return map[string]any{
		"events":     events,
		"resultType": "complete",
		"ttlMs":      0,
		"cacheScope": "private",
	}, nil
}

type eventPollParams struct {
	Meta      json.RawMessage `json:"_meta"`
	Name      json.RawMessage `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
	Cursor    json.RawMessage `json:"cursor"`
	MaxEvents json.RawMessage `json:"maxEvents"`
	MaxAgeMs  json.RawMessage `json:"maxAgeMs"`
}

type eventPollArgs struct {
	Workspace      string
	HostID         string
	MinSeverity    string
	HasMinSeverity bool
}

func decodeStrictJSONInt(raw json.RawMessage) (int64, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, false
	}
	digits := trimmed
	if digits[0] == '-' {
		digits = digits[1:]
	}
	if digits == "" {
		return 0, false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func decodeEventPollArgs(raw json.RawMessage) (eventPollArgs, *rpcError) {
	var args eventPollArgs
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return args, nil
	}
	if trimmed[0] != '{' {
		return args, invalidParamsError()
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil || fields == nil {
		return args, invalidParamsError()
	}
	for key, value := range fields {
		var target *string
		switch key {
		case "workspace":
			target = &args.Workspace
		case "host_id":
			target = &args.HostID
		case "min_severity":
			target = &args.MinSeverity
			args.HasMinSeverity = true
		default:
			return args, invalidParamsError()
		}
		v := strings.TrimSpace(string(value))
		if v == "" || v[0] != '"' || json.Unmarshal([]byte(v), target) != nil {
			return args, invalidParamsError()
		}
	}
	return args, nil
}

func (s *Server) pollEvents(ctx context.Context, principal *auth.Principal, raw json.RawMessage) (any, *rpcError) {
	var params eventPollParams
	if err := decodeStrict(raw, &params); err != nil {
		return nil, invalidParamsError()
	}

	rawName := strings.TrimSpace(string(params.Name))
	if rawName == "" || rawName == "null" || rawName[0] != '"' {
		return nil, invalidParamsError()
	}
	var eventName string
	if err := json.Unmarshal([]byte(rawName), &eventName); err != nil || eventName == "" {
		return nil, invalidParamsError()
	}
	def, ok := lookupEvent(eventName)
	if !ok {
		return nil, &rpcError{Code: errCodeUnknownEvent, Message: "Unknown event"}
	}

	rawCursor := strings.TrimSpace(string(params.Cursor))
	cursor := ""
	hasCursorParam := false
	if rawCursor != "" && rawCursor != "null" {
		if rawCursor[0] != '"' || json.Unmarshal([]byte(rawCursor), &cursor) != nil || cursor == "" {
			return nil, &rpcError{Code: -32602, Message: "Invalid cursor"}
		}
		hasCursorParam = true
	}

	args, rpcErr := decodeEventPollArgs(params.Arguments)
	if rpcErr != nil {
		return nil, rpcErr
	}
	args.Workspace = strings.TrimSpace(args.Workspace)
	args.HostID = strings.TrimSpace(args.HostID)
	if args.HasMinSeverity && args.MinSeverity == "" {
		return nil, invalidParamsError()
	}
	minSeverityRank, ok := severityRank(args.MinSeverity)
	if !ok {
		return nil, invalidParamsError()
	}

	limit := defaultEventPollSize
	if rawMaxEvents := strings.TrimSpace(string(params.MaxEvents)); rawMaxEvents != "" {
		value, valid := decodeStrictJSONInt(params.MaxEvents)
		if !valid || value <= 0 {
			return nil, invalidParamsError()
		}
		if value > maxEventPollSize {
			limit = maxEventPollSize
		} else {
			limit = int(value)
		}
	}
	var maxAge time.Duration
	hasMaxAge := false
	if rawMaxAge := strings.TrimSpace(string(params.MaxAgeMs)); rawMaxAge != "" {
		value, valid := decodeStrictJSONInt(params.MaxAgeMs)
		if !valid || value < 0 {
			return nil, invalidParamsError()
		}
		hasMaxAge = true
		maxAgeMsLimit := int64(math.MaxInt64) / int64(time.Millisecond)
		if value > maxAgeMsLimit {
			maxAge = time.Duration(math.MaxInt64)
		} else {
			maxAge = time.Duration(value) * time.Millisecond
		}
	}

	if s.auth == nil {
		return nil, forbiddenWorkspaceError()
	}
	effPrincipal, err := s.auth.ResolvePrincipalWorkspace(ctx, principal, args.Workspace)
	if err != nil {
		return nil, forbiddenWorkspaceError()
	}
	for _, perm := range def.perms {
		if !effPrincipal.HasPermission(perm) {
			return nil, forbiddenPermissionError(perm)
		}
	}

	subject := canonicalCursorSubject(effPrincipal)
	argsHash := canonicalEventArgsHash(args.HostID, args.MinSeverity)
	var afterSeq int64
	hasCursor := false
	if hasCursorParam {
		seq, err := s.openEventCursor(cursor, effPrincipal.WorkspaceID, subject, def.name, argsHash)
		if err != nil {
			return nil, &rpcError{Code: -32602, Message: "Invalid cursor"}
		}
		afterSeq = seq
		hasCursor = true
	}

	if s.store == nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	page, err := s.store.PollSignals(ctx, store.SignalQuery{
		WorkspaceID:     effPrincipal.WorkspaceID,
		Kind:            def.name,
		AfterSeq:        afterSeq,
		HasCursor:       hasCursor,
		HostID:          args.HostID,
		MinSeverityRank: minSeverityRank,
		MaxAge:          maxAge,
		HasMaxAge:       hasMaxAge,
		Now:             time.Now().UTC(),
		Limit:           limit,
	})
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}

	nextCursor, err := s.sealEventCursor(effPrincipal.WorkspaceID, subject, def.name, argsHash, page.NextSeq)
	if err != nil {
		return nil, &rpcError{Code: -32603, Message: "Internal error"}
	}
	truncated := page.Truncated
	events := make([]map[string]any, 0, len(page.Records))
	for _, record := range page.Records {
		if payload, ok := eventPayload(record); ok {
			events = append(events, payload)
		} else {
			truncated = true
		}
	}
	return map[string]any{
		"resultType": "complete",
		"events":     events,
		"cursor":     nextCursor,
		"hasMore":    page.HasMore,
		"truncated":  truncated,
		"nextPollMs": eventNextPollMs,
	}, nil
}

func severityRank(minSeverity string) (int, bool) {
	switch minSeverity {
	case "":
		return 0, true
	case "critical":
		return 5, true
	case "high":
		return 4, true
	case "medium":
		return 3, true
	case "low":
		return 2, true
	case "info":
		return 1, true
	default:
		return 0, false
	}
}

func validSignalCategory(category models.FindingCategory) bool {
	switch category {
	case models.CategoryExposure,
		models.CategoryToxicCombo,
		models.CategorySSH,
		models.CategoryFirewall,
		models.CategoryDocker,
		models.CategoryCVE,
		models.CategoryTLS,
		models.CategoryCompliance,
		models.CategoryFIM,
		models.CategoryLogs,
		models.CategoryRuntime:
		return true
	}
	return false
}

func validSignalChange(change string) bool {
	switch change {
	case store.SignalChangeOpened,
		store.SignalChangeReopened,
		store.SignalChangeEscalated,
		store.SignalChangeChanged,
		store.SignalChangeRecurring,
		store.SignalChangeKEVPromoted:
		return true
	}
	return false
}

func validSignalIdentifier(value string) bool {
	if value == "" || strings.TrimSpace(value) == "" || len(value) > maxSignalIdentifierBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validateSignalPayload(record store.SignalRecord) (map[string]any, bool) {
	if !validSignalCategory(record.Category) || !validSignalChange(record.ChangeKind) {
		return nil, false
	}
	severity := store.SeverityFromRank(record.SeverityRank)
	if severity == "" {
		return nil, false
	}
	if !validSignalIdentifier(record.EventID) || !validSignalIdentifier(record.HostID) || !validSignalIdentifier(record.FindingID) {
		return nil, false
	}
	ruleID := record.RuleID
	if ruleID != "" && !store.IsBuiltinSignalRuleID(ruleID) {
		ruleID = ""
	}
	return map[string]any{
		"eventId":   record.EventID,
		"name":      record.Kind,
		"timestamp": record.OccurredAt.UTC().Format(time.RFC3339Nano),
		"data": map[string]any{
			"host_id":    record.HostID,
			"finding_id": record.FindingID,
			"category":   string(record.Category),
			"severity":   string(severity),
			"rule_id":    ruleID,
			"change":     record.ChangeKind,
		},
	}, true
}

func eventPayload(record store.SignalRecord) (map[string]any, bool) {
	payload, ok := validateSignalPayload(record)
	if !ok {
		return nil, false
	}
	raw, err := json.Marshal(payload)
	if err != nil || len(raw) > maxEventOccurrenceBytes {
		return nil, false
	}
	return payload, true
}
