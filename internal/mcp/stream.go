package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type eventStreamParams struct {
	Meta        json.RawMessage `json:"_meta"`
	Name        json.RawMessage `json:"name"`
	Arguments   json.RawMessage `json:"arguments"`
	Cursor      json.RawMessage `json:"cursor"`
	MaxAgeMs    json.RawMessage `json:"maxAgeMs"`
	HeartbeatMs json.RawMessage `json:"heartbeatMs"`
}

func setWriteDeadline(rc *http.ResponseController, t time.Time) error {
	err := rc.SetWriteDeadline(t)
	if err != nil && errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}

func clearWriteDeadline(rc *http.ResponseController) {
	_ = setWriteDeadline(rc, time.Time{})
}

func writeSSEJSON(w http.ResponseWriter, rc *http.ResponseController, timeout time.Duration, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	frame := make([]byte, 0, len(raw)+8)
	frame = append(frame, "data: "...)
	frame = append(frame, raw...)
	frame = append(frame, "\n\n"...)
	if err := setWriteDeadline(rc, time.Now().Add(timeout)); err != nil {
		return err
	}
	defer clearWriteDeadline(rc)
	if _, err := w.Write(frame); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func principalExpired(p *auth.Principal) bool {
	return p != nil && p.ExpiresAt != nil && !time.Now().UTC().Before(*p.ExpiresAt)
}

func clampActiveSeq(afterSeq int64, page store.SignalPage) int64 {
	seq := afterSeq
	if seq < page.FloorSeq {
		seq = page.FloorSeq
	}
	if seq > page.HeadSeq {
		seq = page.HeadSeq
	}
	if len(page.Records) > 0 && seq >= page.Records[0].Seq {
		seq = page.Records[0].Seq - 1
		if seq < afterSeq {
			seq = afterSeq
		}
	}
	return seq
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func streamMeta(subID json.RawMessage) map[string]any {
	return map[string]any{"io.modelcontextprotocol/subscriptionId": subID}
}

func completeStreamResult(subID json.RawMessage) map[string]any {
	return map[string]any{
		"resultType": "complete",
		"_meta":      streamMeta(subID),
	}
}

func activeStreamFrame(subID json.RawMessage, cursor string, truncated bool, heartbeatMs int64) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/events/active",
		"params": map[string]any{
			"_meta":       streamMeta(subID),
			"cursor":      cursor,
			"truncated":   truncated,
			"heartbeatMs": heartbeatMs,
		},
	}
}

func eventStreamFrame(subID json.RawMessage, cursor string, payload map[string]any) map[string]any {
	params := map[string]any{
		"_meta":  streamMeta(subID),
		"cursor": cursor,
	}
	for k, v := range payload {
		params[k] = v
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/events/event",
		"params":  params,
	}
}

func heartbeatStreamFrame(subID json.RawMessage, cursor string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/events/heartbeat",
		"params": map[string]any{
			"_meta":  streamMeta(subID),
			"cursor": cursor,
		},
	}
}

func terminatedStreamFrame(subID json.RawMessage) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/events/terminated",
		"params": map[string]any{
			"_meta":  streamMeta(subID),
			"reason": "unauthorized",
			"error": map[string]any{
				"code":    errCodeForbidden,
				"message": "Forbidden: stream authorization revoked or expired",
			},
		},
	}
}

func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request, principal *auth.Principal, req rpcRequest) {
	if !isValidModernRPCID(req.ID) {
		writeRPC(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{Code: -32600, Message: "Invalid Request"})
		return
	}
	invalid := func(rpcErr *rpcError) {
		writeRPC(w, http.StatusOK, req.ID, nil, rpcErr)
	}
	var params eventStreamParams
	if err := decodeStrict(req.Params, &params); err != nil {
		invalid(invalidParamsError())
		return
	}

	rawName := strings.TrimSpace(string(params.Name))
	if rawName == "" || rawName == "null" || rawName[0] != '"' {
		invalid(invalidParamsError())
		return
	}
	var eventName string
	if err := json.Unmarshal([]byte(rawName), &eventName); err != nil || eventName == "" {
		invalid(invalidParamsError())
		return
	}
	def, ok := lookupEvent(eventName)
	if !ok {
		invalid(&rpcError{Code: errCodeUnknownEvent, Message: "Unknown event"})
		return
	}

	rawCursor := strings.TrimSpace(string(params.Cursor))
	cursor := ""
	hasCursorParam := false
	if rawCursor != "" && rawCursor != "null" {
		if rawCursor[0] != '"' || json.Unmarshal([]byte(rawCursor), &cursor) != nil || cursor == "" {
			invalid(&rpcError{Code: -32602, Message: "Invalid cursor"})
			return
		}
		hasCursorParam = true
	}

	args, rpcErr := decodeEventPollArgs(params.Arguments)
	if rpcErr != nil {
		invalid(rpcErr)
		return
	}
	args.Workspace = strings.TrimSpace(args.Workspace)
	args.HostID = strings.TrimSpace(args.HostID)
	if args.HasMinSeverity && args.MinSeverity == "" {
		invalid(invalidParamsError())
		return
	}
	minSeverityRank, ok := severityRank(args.MinSeverity)
	if !ok {
		invalid(invalidParamsError())
		return
	}

	var maxAge time.Duration
	hasMaxAge := false
	if rawMaxAge := strings.TrimSpace(string(params.MaxAgeMs)); rawMaxAge != "" {
		value, valid := decodeStrictJSONInt(params.MaxAgeMs)
		if !valid || value < 0 {
			invalid(invalidParamsError())
			return
		}
		hasMaxAge = true
		maxAgeMsLimit := int64(math.MaxInt64) / int64(time.Millisecond)
		if value > maxAgeMsLimit {
			maxAge = time.Duration(math.MaxInt64)
		} else {
			maxAge = time.Duration(value) * time.Millisecond
		}
	}

	heartbeat := s.streamHeartbeatDefault
	if rawHeartbeat := strings.TrimSpace(string(params.HeartbeatMs)); rawHeartbeat != "" && rawHeartbeat != "null" {
		value, valid := decodeStrictJSONInt(params.HeartbeatMs)
		if !valid || value <= 0 {
			invalid(invalidParamsError())
			return
		}
		maxMs := int64(math.MaxInt64) / int64(time.Millisecond)
		if value > maxMs {
			value = maxMs
		}
		d := time.Duration(value) * time.Millisecond
		if d < s.streamHeartbeatMin {
			d = s.streamHeartbeatMin
		}
		if d > s.streamHeartbeatMax {
			d = s.streamHeartbeatMax
		}
		heartbeat = d
	}

	if s.auth == nil {
		invalid(forbiddenWorkspaceError())
		return
	}
	effPrincipal, err := s.auth.ResolvePrincipalWorkspace(r.Context(), principal, args.Workspace)
	if err != nil {
		invalid(forbiddenWorkspaceError())
		return
	}
	for _, perm := range def.perms {
		if !effPrincipal.HasPermission(perm) {
			invalid(forbiddenPermissionError(perm))
			return
		}
	}

	streamWorkspaceID := effPrincipal.WorkspaceID
	streamSubject := canonicalCursorSubject(effPrincipal)
	argsHash := canonicalEventArgsHash(args.HostID, args.MinSeverity)
	var afterSeq int64
	hasCursor := false
	if hasCursorParam {
		seq, err := s.openEventCursor(cursor, streamWorkspaceID, streamSubject, def.name, argsHash)
		if err != nil {
			invalid(&rpcError{Code: -32602, Message: "Invalid cursor"})
			return
		}
		afterSeq = seq
		hasCursor = true
	}

	if s.store == nil {
		invalid(&rpcError{Code: -32603, Message: "Internal error"})
		return
	}
	subID := json.RawMessage(append([]byte(nil), bytes.TrimSpace(req.ID)...))
	if s.isShuttingDown() {
		writeRPC(w, http.StatusOK, req.ID, completeStreamResult(subID), nil)
		return
	}

	sub, limitErr := s.broker.Subscribe(streamWorkspaceID, def.name, streamSubject)
	if limitErr != nil {
		invalid(&rpcError{
			Code:    errCodeLimitExceeded,
			Message: "Stream limit exceeded",
			Data:    map[string]any{"limit": limitErr.Limit, "max": limitErr.Max},
		})
		return
	}
	defer sub.Release()

	replayNow := time.Now().UTC()
	var lastSeq int64
	initialTruncated := false
	var initialPage store.SignalPage
	if !hasCursor {
		head, err := s.store.GetSignalHead(r.Context(), streamWorkspaceID, def.name)
		if err != nil {
			invalid(&rpcError{Code: -32603, Message: "Internal error"})
			return
		}
		lastSeq = head.HeadSeq
	} else {
		page, err := s.store.PollSignals(r.Context(), store.SignalQuery{
			WorkspaceID:     streamWorkspaceID,
			Kind:            def.name,
			AfterSeq:        afterSeq,
			HasCursor:       true,
			HostID:          args.HostID,
			MinSeverityRank: minSeverityRank,
			MaxAge:          maxAge,
			HasMaxAge:       hasMaxAge,
			Now:             replayNow,
			Limit:           defaultEventPollSize,
		})
		if err != nil {
			invalid(&rpcError{Code: -32603, Message: "Internal error"})
			return
		}
		lastSeq = clampActiveSeq(afterSeq, page)
		initialTruncated = page.Truncated
		initialPage = page
	}

	sealCursor := func(seq int64) (string, bool) {
		cur, err := s.sealEventCursor(streamWorkspaceID, streamSubject, def.name, argsHash, seq)
		if err != nil {
			return "", false
		}
		return cur, true
	}
	initialCursor, err := s.sealEventCursor(streamWorkspaceID, streamSubject, def.name, argsHash, lastSeq)
	if err != nil {
		invalid(&rpcError{Code: -32603, Message: "Internal error"})
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	clearWriteDeadline(rc)
	send := func(payload any) bool {
		return writeSSEJSON(w, rc, s.streamWriteTimeout, payload) == nil
	}

	_ = setWriteDeadline(rc, time.Now().Add(s.streamWriteTimeout))
	w.WriteHeader(http.StatusOK)
	clearWriteDeadline(rc)
	if !send(activeStreamFrame(subID, initialCursor, initialTruncated, heartbeat.Milliseconds())) {
		return
	}

	sendComplete := func() {
		_ = send(map[string]any{
			"jsonrpc": "2.0",
			"id":      subID,
			"result":  completeStreamResult(subID),
		})
	}

	checkAuth := func() (*auth.Principal, bool) {
		refreshed, err := s.reauthenticate(r.Context(), r, streamWorkspaceID)
		if err != nil || refreshed == nil || refreshed.WorkspaceID != streamWorkspaceID ||
			canonicalCursorSubject(refreshed) != streamSubject || !def.allowed(refreshed) {
			if send(terminatedStreamFrame(subID)) {
				sendComplete()
			}
			return nil, false
		}
		return refreshed, true
	}

	deliverPage := func(page store.SignalPage, emitGapActive bool) (bool, bool) {
		delivered := false
		if r.Context().Err() != nil {
			return delivered, false
		}
		if s.isShuttingDown() {
			sendComplete()
			return delivered, false
		}
		if emitGapActive && page.Truncated {
			gapSeq := clampActiveSeq(lastSeq, page)
			lastSeq = gapSeq
			cur, ok := sealCursor(lastSeq)
			if !ok {
				return delivered, false
			}
			if !send(activeStreamFrame(subID, cur, true, heartbeat.Milliseconds())) {
				return delivered, false
			}
			delivered = true
		}
		for _, rec := range page.Records {
			if r.Context().Err() != nil {
				return delivered, false
			}
			if s.isShuttingDown() {
				sendComplete()
				return delivered, false
			}
			if principalExpired(effPrincipal) {
				refreshed, ok := checkAuth()
				if !ok {
					return delivered, false
				}
				effPrincipal = refreshed
			}
			occ, valid := eventPayload(rec)
			lastSeq = rec.Seq
			cur, ok := sealCursor(rec.Seq)
			if !ok {
				return delivered, false
			}
			if !valid {
				if !send(activeStreamFrame(subID, cur, true, heartbeat.Milliseconds())) {
					return delivered, false
				}
				delivered = true
				continue
			}
			if !send(eventStreamFrame(subID, cur, occ)) {
				return delivered, false
			}
			delivered = true
		}
		if !page.HasMore && page.NextSeq > lastSeq {
			lastSeq = page.NextSeq
		}
		return delivered, true
	}

	drainPending := func(emitGapActive, skipFirstAuth bool) (bool, bool) {
		deliveredAny := false
		first := true
		for {
			if r.Context().Err() != nil {
				return deliveredAny, false
			}
			if s.isShuttingDown() {
				sendComplete()
				return deliveredAny, false
			}
			if !first || !skipFirstAuth {
				refreshed, ok := checkAuth()
				if !ok {
					return deliveredAny, false
				}
				effPrincipal = refreshed
			}
			first = false
			page, err := s.store.PollSignals(r.Context(), store.SignalQuery{
				WorkspaceID:     streamWorkspaceID,
				Kind:            def.name,
				AfterSeq:        lastSeq,
				HasCursor:       true,
				HostID:          args.HostID,
				MinSeverityRank: minSeverityRank,
				MaxAge:          0,
				HasMaxAge:       false,
				Now:             time.Now().UTC(),
				Limit:           defaultEventPollSize,
			})
			if err != nil {
				return deliveredAny, false
			}
			if r.Context().Err() != nil {
				return deliveredAny, false
			}
			delivered, ok := deliverPage(page, emitGapActive)
			if !ok {
				return deliveredAny, false
			}
			if delivered {
				deliveredAny = true
			}
			if !page.HasMore {
				return deliveredAny, true
			}
			emitGapActive = true
		}
	}

	if hasCursor {
		if r.Context().Err() != nil {
			return
		}
		if s.isShuttingDown() {
			sendComplete()
			return
		}
		refreshed, ok := checkAuth()
		if !ok {
			return
		}
		effPrincipal = refreshed
		if _, ok := deliverPage(initialPage, false); !ok {
			return
		}
		replayHeadSeq := initialPage.HeadSeq
		for initialPage.HasMore && lastSeq < replayHeadSeq {
			if r.Context().Err() != nil {
				return
			}
			if s.isShuttingDown() {
				sendComplete()
				return
			}
			refreshed, ok := checkAuth()
			if !ok {
				return
			}
			effPrincipal = refreshed
			page, err := s.store.PollSignals(r.Context(), store.SignalQuery{
				WorkspaceID:     streamWorkspaceID,
				Kind:            def.name,
				AfterSeq:        lastSeq,
				MaxSeq:          replayHeadSeq,
				HasCursor:       true,
				HostID:          args.HostID,
				MinSeverityRank: minSeverityRank,
				MaxAge:          maxAge,
				HasMaxAge:       hasMaxAge,
				Now:             replayNow,
				Limit:           defaultEventPollSize,
			})
			if err != nil {
				return
			}
			if page.HeadSeq > replayHeadSeq {
				page.HeadSeq = replayHeadSeq
			}
			if !page.HasMore && page.NextSeq > replayHeadSeq {
				page.NextSeq = replayHeadSeq
			}
			if _, ok := deliverPage(page, true); !ok {
				return
			}
			initialPage = page
		}
		// Drain live commits appended beyond replayHeadSeq without age filtering.
		if _, ok := drainPending(true, false); !ok {
			return
		}
	}

	var (
		expiryTimer *time.Timer
		expiryC     <-chan time.Time
	)
	stopExpiry := func() {
		if expiryTimer != nil {
			if !expiryTimer.Stop() {
				select {
				case <-expiryTimer.C:
				default:
				}
			}
		}
	}
	defer stopExpiry()
	armExpiry := func(p *auth.Principal) {
		if expiryTimer != nil && !expiryTimer.Stop() {
			select {
			case <-expiryTimer.C:
			default:
			}
		}
		expiryC = nil
		if p == nil || p.ExpiresAt == nil {
			return
		}
		d := time.Until(*p.ExpiresAt) + time.Millisecond
		if d <= 0 || !time.Now().UTC().Before(*p.ExpiresAt) {
			d = 10 * time.Millisecond
		}
		if expiryTimer == nil {
			expiryTimer = time.NewTimer(d)
		} else {
			expiryTimer.Reset(d)
		}
		expiryC = expiryTimer.C
	}
	armExpiry(effPrincipal)

	heartbeatTimer := time.NewTimer(heartbeat)
	defer heartbeatTimer.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdownCtx.Done():
			sendComplete()
			return
		case <-expiryC:
			refreshed, ok := checkAuth()
			if !ok {
				return
			}
			effPrincipal = refreshed
			armExpiry(effPrincipal)
		case <-sub.C():
			delivered, ok := drainPending(true, false)
			if !ok {
				return
			}
			if delivered {
				resetTimer(heartbeatTimer, heartbeat)
				armExpiry(effPrincipal)
			}
		case <-heartbeatTimer.C:
			refreshed, ok := checkAuth()
			if !ok {
				return
			}
			effPrincipal = refreshed
			armExpiry(effPrincipal)
			delivered, ok := drainPending(true, true)
			if !ok {
				return
			}
			if delivered {
				armExpiry(effPrincipal)
				resetTimer(heartbeatTimer, heartbeat)
				continue
			}
			cur, ok := sealCursor(lastSeq)
			if !ok {
				return
			}
			if !send(heartbeatStreamFrame(subID, cur)) {
				return
			}
			resetTimer(heartbeatTimer, heartbeat)
		}
	}
}
