package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const defaultMaxMCPSSEFrameBytes = 1 << 20

var (
	maxMCPSSEFrameBytes      = defaultMaxMCPSSEFrameBytes
	mcpStdoutShutdownTimeout = 250 * time.Millisecond
	maxMCPOrdinaryQueueItems = 256
	maxMCPOrdinaryQueueBytes = 32 << 20
	maxMCPOutputQueueItems   = 256
	maxMCPOutputQueueBytes   = 32 << 20
	maxMCPActiveStreams      = 64
)

type activeMCPStream struct {
	cancel context.CancelFunc
}

type ordinaryMCPJob struct {
	env      mcpRPCEnvelope
	hasID    bool
	line     []byte
	id       uint64
	key      string
	canceled bool
}

type mcpStdioBridge struct {
	app          *cliApp
	client       *hubClient
	streamClient *hubClient
	explicitKey  bool
	rootCtx      context.Context
	cancelAll    context.CancelFunc
	streamHTTP   *http.Client

	errMu   sync.Mutex
	stateMu sync.Mutex

	sessionID       string
	protocolVersion string

	streamMu sync.Mutex
	streams  map[string]*activeMCPStream

	outQueueMu       sync.Mutex
	outQueue         []string
	outBytes         int
	outClosed        bool
	outNotify        chan struct{}
	outSpace         chan struct{}
	outDone          chan struct{}
	outBroken        chan struct{}
	shuttingDown     chan struct{}
	shuttingDownOnce sync.Once
	outOnce          sync.Once
	outErrMu         sync.Mutex
	outErrVal        error

	ordMu           sync.Mutex
	ordCond         *sync.Cond
	ordQueue        []*ordinaryMCPJob
	ordBytes        int
	ordClosed       bool
	ordSeq          uint64
	ordActiveID     uint64
	ordActiveKey    string
	ordActiveCancel context.CancelFunc

	wg sync.WaitGroup
}

func (b *mcpStdioBridge) start() {
	b.outNotify = make(chan struct{}, 1)
	b.outSpace = make(chan struct{}, 1)
	b.outDone = make(chan struct{})
	b.outBroken = make(chan struct{})
	b.shuttingDown = make(chan struct{})
	if b.rootCtx == nil {
		b.rootCtx = context.Background()
	}
	b.ordCond = sync.NewCond(&b.ordMu)
	b.wg.Add(1)
	go b.runOutputWriter()
	go b.runOrdinaryWorker()
}

func signalOutputChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (b *mcpStdioBridge) runOutputWriter() {
	defer close(b.outDone)
	for {
		b.outQueueMu.Lock()
		for len(b.outQueue) == 0 && !b.outClosed {
			b.outQueueMu.Unlock()
			<-b.outNotify
			b.outQueueMu.Lock()
		}
		if len(b.outQueue) == 0 {
			b.outQueueMu.Unlock()
			return
		}
		payload := b.outQueue[0]
		b.outQueue[0] = ""
		b.outQueue = b.outQueue[1:]
		b.outBytes -= len(payload)
		if b.outBytes < 0 {
			b.outBytes = 0
		}
		b.outQueueMu.Unlock()
		signalOutputChan(b.outSpace)
		if _, err := fmt.Fprintln(b.app.stdout, payload); err != nil {
			b.failStdout(err)
			return
		}
		if f, ok := b.app.stdout.(interface{ Flush() error }); ok {
			if err := f.Flush(); err != nil {
				b.failStdout(err)
				return
			}
		}
	}
}

func (b *mcpStdioBridge) failStdout(err error) {
	b.outOnce.Do(func() {
		b.outErrMu.Lock()
		b.outErrVal = err
		b.outErrMu.Unlock()
		close(b.outBroken)
		b.writeStderr("vulnfrog mcp: write stdout: %v\n", err)
		if b.cancelAll != nil {
			b.cancelAll()
		}
	})
}

func (b *mcpStdioBridge) isOutBroken() bool {
	if b.outBroken == nil {
		return false
	}
	select {
	case <-b.outBroken:
		return true
	default:
		return false
	}
}

func (b *mcpStdioBridge) outErr() error {
	b.outErrMu.Lock()
	defer b.outErrMu.Unlock()
	return b.outErrVal
}

func (b *mcpStdioBridge) tryEnqueueOutput(payload string) (ok bool, full bool) {
	if b.outNotify == nil {
		return false, false
	}
	if len(payload) > maxMCPOutputQueueBytes {
		return false, false
	}
	b.outQueueMu.Lock()
	defer b.outQueueMu.Unlock()
	if b.outClosed {
		return false, false
	}
	if len(b.outQueue) < maxMCPOutputQueueItems && b.outBytes+len(payload) <= maxMCPOutputQueueBytes {
		b.outQueue = append(b.outQueue, payload)
		b.outBytes += len(payload)
		signalOutputChan(b.outNotify)
		return true, false
	}
	return false, true
}

func (b *mcpStdioBridge) writeStdout(ctx context.Context, payload string, bounded bool) bool {
	if ctx == nil {
		ctx = b.rootCtx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if b.isOutBroken() {
		return false
	}
	ok, full := b.tryEnqueueOutput(payload)
	if ok {
		return true
	}
	if !full {
		return false
	}
	if bounded {
		timer := time.NewTimer(mcpStdoutShutdownTimeout)
		defer timer.Stop()
		for {
			select {
			case <-b.outBroken:
				return false
			case <-ctx.Done():
				return false
			case <-timer.C:
				b.failStdout(fmt.Errorf("stdout writer blocked"))
				return false
			case <-b.outSpace:
				ok, full = b.tryEnqueueOutput(payload)
				if ok {
					return true
				}
				if !full {
					return false
				}
			}
		}
	}
	for {
		select {
		case <-b.outBroken:
			return false
		case <-ctx.Done():
			return false
		case <-b.outSpace:
			ok, full = b.tryEnqueueOutput(payload)
			if ok {
				return true
			}
			if !full {
				return false
			}
		case <-b.shuttingDown:
			timer := time.NewTimer(mcpStdoutShutdownTimeout)
			defer timer.Stop()
			for {
				select {
				case <-b.outBroken:
					return false
				case <-ctx.Done():
					return false
				case <-timer.C:
					b.failStdout(fmt.Errorf("stdout writer blocked during shutdown"))
					return false
				case <-b.outSpace:
					ok, full = b.tryEnqueueOutput(payload)
					if ok {
						return true
					}
					if !full {
						return false
					}
				}
			}
		}
	}
}

func (b *mcpStdioBridge) writeStdoutRaw(ctx context.Context, payload string) bool {
	return b.writeStdout(ctx, payload, false)
}

func (b *mcpStdioBridge) writeStdoutBounded(ctx context.Context, payload string) bool {
	return b.writeStdout(ctx, payload, true)
}

func (b *mcpStdioBridge) writeStderr(format string, args ...any) {
	b.errMu.Lock()
	defer b.errMu.Unlock()
	fmt.Fprintf(b.app.stderr, format, args...)
}

func (b *mcpStdioBridge) emitMCPJSON(ctx context.Context, data []byte) bool {
	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		b.writeStderr("vulnfrog mcp: drop invalid JSON response: %v\n", err)
		return false
	}
	if buf.Len() > maxMCPOutputQueueBytes {
		b.writeStderr("vulnfrog mcp: drop oversized JSON response (%d bytes)\n", buf.Len())
		return false
	}
	return b.writeStdoutRaw(ctx, buf.String())
}

func (b *mcpStdioBridge) writeMCPErrorMode(ctx context.Context, id json.RawMessage, code int, message string, bounded bool) {
	payload := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id}
	payload.Error.Code = code
	payload.Error.Message = message
	data, err := json.Marshal(payload)
	if err != nil {
		data = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}`)
	}
	if bounded {
		b.writeStdoutBounded(ctx, string(data))
		return
	}
	b.writeStdoutRaw(ctx, string(data))
}

func (b *mcpStdioBridge) writeMCPError(ctx context.Context, id json.RawMessage, code int, message string) {
	b.writeMCPErrorMode(ctx, id, code, message, false)
}

func (b *mcpStdioBridge) writeMCPErrorBounded(ctx context.Context, id json.RawMessage, code int, message string) {
	b.writeMCPErrorMode(ctx, id, code, message, true)
}

func (b *mcpStdioBridge) emitMCPResponse(ctx context.Context, hasID bool, id json.RawMessage, status int, body []byte, contentType string) {
	switch {
	case status == http.StatusAccepted || status == http.StatusNoContent:
		return
	case status < 200 || status >= 300:
		if !hasID {
			b.writeStderr("vulnfrog mcp: notification rejected: HTTP %d (%s)\n", status, http.StatusText(status))
			return
		}
		if mcpErrorPayload(body) && len(body) <= maxMCPOutputQueueBytes && b.emitMCPJSON(ctx, body) {
			return
		}
		httpMsg := http.StatusText(status)
		if len(body) <= maxMCPOutputQueueBytes {
			httpMsg = mcpHTTPMessage(status, body)
		}
		message := fmt.Sprintf("HTTP %d: %s", status, httpMsg)
		code := -32000
		if status == http.StatusForbidden {
			code = -32003
		}
		b.writeMCPError(ctx, id, code, message)
		return
	}
	if !hasID {
		return
	}
	if isSSEContentType(contentType) {
		b.emitMCPSSE(ctx, id, body)
		return
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && string(trimmed) != "null" {
		var buf bytes.Buffer
		if err := json.Compact(&buf, trimmed); err != nil {
			b.writeStderr("vulnfrog mcp: drop invalid JSON response: %v\n", err)
			b.writeMCPError(ctx, id, -32000, "invalid JSON-RPC response from server")
			return
		}
		if buf.Len() > maxMCPOutputQueueBytes {
			b.writeStderr("vulnfrog mcp: drop oversized JSON response (%d bytes)\n", buf.Len())
			b.writeMCPError(ctx, id, -32000, fmt.Sprintf("response exceeds %d byte output limit", maxMCPOutputQueueBytes))
			return
		}
		b.writeStdoutRaw(ctx, buf.String())
	}
}

func parseStrictSSEPayloads(body []byte) [][]byte {
	var payloads [][]byte
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		if strings.TrimSpace(payload) != "" {
			payloads = append(payloads, []byte(payload))
		}
	}
	rem := body
	for len(rem) > 0 {
		idx := bytes.IndexByte(rem, '\n')
		if idx < 0 {
			break
		}
		raw := rem[:idx]
		rem = rem[idx+1:]
		line := string(bytes.TrimSuffix(raw, []byte("\r")))
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimPrefix(line[len("data:"):], " "))
		}
	}
	return payloads
}

func (b *mcpStdioBridge) emitMCPSSE(ctx context.Context, id json.RawMessage, body []byte) {
	for _, payload := range parseStrictSSEPayloads(body) {
		var buf bytes.Buffer
		if err := json.Compact(&buf, payload); err != nil {
			b.writeStderr("vulnfrog mcp: drop invalid JSON response: %v\n", err)
			continue
		}
		if buf.Len() > maxMCPOutputQueueBytes {
			b.writeStderr("vulnfrog mcp: drop oversized JSON response (%d bytes)\n", buf.Len())
			b.writeMCPError(ctx, id, -32000, fmt.Sprintf("response exceeds %d byte output limit", maxMCPOutputQueueBytes))
			return
		}
		if !b.writeStdoutRaw(ctx, buf.String()) {
			return
		}
	}
}

func (b *mcpStdioBridge) mcpAuthRequired(ctx context.Context, hasID bool, id json.RawMessage, serverURL string) {
	if hasID {
		b.writeMCPError(ctx, id, -32001, mcpAuthRequiredMessage(serverURL))
		return
	}
	b.writeStderr("vulnfrog mcp: %s\n", mcpAuthRequiredMessage(serverURL))
}

func (b *mcpStdioBridge) mcpTransportError(ctx context.Context, hasID bool, id json.RawMessage, err error) {
	if hasID {
		if errors.Is(err, errTokenPersist) {
			b.writeStderr("vulnfrog mcp: %v\n", err)
		}
		b.writeMCPError(ctx, id, -32000, err.Error())
		return
	}
	b.writeStderr("vulnfrog mcp: %v\n", err)
}

func (b *mcpStdioBridge) updateSessionID(sessionID string) {
	if sessionID == "" {
		return
	}
	b.stateMu.Lock()
	b.sessionID = sessionID
	b.stateMu.Unlock()
}

func (b *mcpStdioBridge) enableModernProtocol() {
	b.stateMu.Lock()
	b.protocolVersion = mcpModernProtocolVersion
	b.stateMu.Unlock()
}

func (b *mcpStdioBridge) cancelStreams() {
	b.streamMu.Lock()
	for _, entry := range b.streams {
		entry.cancel()
	}
	b.streamMu.Unlock()
}

func (b *mcpStdioBridge) cancelStream(key string) bool {
	b.streamMu.Lock()
	entry := b.streams[key]
	if entry != nil {
		entry.cancel()
	}
	b.streamMu.Unlock()
	return entry != nil
}

func (b *mcpStdioBridge) closeOrdinaryQueue() {
	b.ordMu.Lock()
	b.ordClosed = true
	if b.ordCond != nil {
		b.ordCond.Broadcast()
	}
	b.ordMu.Unlock()
}

func (b *mcpStdioBridge) closeAndWait() error {
	b.shuttingDownOnce.Do(func() {
		if b.shuttingDown != nil {
			close(b.shuttingDown)
		}
	})
	b.cancelStreams()
	b.closeOrdinaryQueue()
	b.wg.Wait()
	if b.outNotify != nil {
		b.outQueueMu.Lock()
		b.outClosed = true
		b.outQueueMu.Unlock()
		signalOutputChan(b.outNotify)
		grace := mcpStdoutShutdownTimeout
		timer := time.NewTimer(grace)
		select {
		case <-b.outDone:
			timer.Stop()
		case <-timer.C:
			if b.cancelAll != nil {
				b.cancelAll()
			}
			return fmt.Errorf("stdout writer did not finish within %s", grace)
		}
	}
	if err := b.outErr(); err != nil {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func (b *mcpStdioBridge) enqueueOrdinary(ctx context.Context, job ordinaryMCPJob) {
	b.ordMu.Lock()
	if b.ordClosed {
		b.ordMu.Unlock()
		return
	}
	if len(b.ordQueue) >= maxMCPOrdinaryQueueItems || b.ordBytes+len(job.line) > maxMCPOrdinaryQueueBytes {
		b.ordMu.Unlock()
		if job.hasID {
			b.writeMCPErrorBounded(ctx, job.env.ID, -32000, "Bridge overloaded: too many pending requests")
		} else {
			b.writeStderr("vulnfrog mcp: dropped notification: pending request queue full\n")
		}
		return
	}
	b.ordSeq++
	job.id = b.ordSeq
	j := &job
	b.ordQueue = append(b.ordQueue, j)
	b.ordBytes += len(j.line)
	if b.ordCond != nil {
		b.ordCond.Signal()
	}
	b.ordMu.Unlock()
}

func (b *mcpStdioBridge) drainOrdinaryQueueLocked() {
	b.ordQueue = nil
	b.ordBytes = 0
}

func (b *mcpStdioBridge) runOrdinaryWorker() {
	defer b.wg.Done()
	for {
		b.ordMu.Lock()
		for len(b.ordQueue) == 0 && !b.ordClosed {
			b.ordCond.Wait()
		}
		if b.isOutBroken() {
			b.drainOrdinaryQueueLocked()
			b.ordMu.Unlock()
			return
		}
		if len(b.ordQueue) == 0 {
			b.ordMu.Unlock()
			return
		}
		job := b.ordQueue[0]
		b.ordQueue[0] = nil
		b.ordQueue = b.ordQueue[1:]
		b.ordBytes -= len(job.line)
		if b.ordBytes < 0 {
			b.ordBytes = 0
		}
		if job.canceled {
			b.ordMu.Unlock()
			continue
		}
		rootCtx := b.rootCtx
		if rootCtx == nil {
			rootCtx = context.Background()
		}
		jobCtx, jobCancel := context.WithCancel(rootCtx)
		b.ordActiveID = job.id
		b.ordActiveKey = job.key
		b.ordActiveCancel = jobCancel
		b.ordMu.Unlock()
		b.executeOrdinaryRPC(jobCtx, jobCancel, *job)
	}
}

func (b *mcpStdioBridge) executeOrdinaryRPC(ctx context.Context, cancel context.CancelFunc, job ordinaryMCPJob) {
	defer cancel()
	defer func() {
		b.ordMu.Lock()
		if b.ordActiveID == job.id {
			b.ordActiveID = 0
			b.ordActiveKey = ""
			b.ordActiveCancel = nil
		}
		b.ordMu.Unlock()
	}()
	b.handleOrdinaryRPC(ctx, job.env, job.hasID, job.line)
}

func (b *mcpStdioBridge) cancelOrdinaryRPC(key string) bool {
	b.ordMu.Lock()
	found := false
	if len(b.ordQueue) > 0 {
		kept := b.ordQueue[:0]
		for _, job := range b.ordQueue {
			if job != nil && job.key == key {
				job.canceled = true
				b.ordBytes -= len(job.line)
				found = true
				continue
			}
			kept = append(kept, job)
		}
		for i := len(kept); i < len(b.ordQueue); i++ {
			b.ordQueue[i] = nil
		}
		b.ordQueue = kept
		if b.ordBytes < 0 {
			b.ordBytes = 0
		}
	}
	var cancel context.CancelFunc
	if b.ordActiveKey == key && b.ordActiveCancel != nil {
		cancel = b.ordActiveCancel
		found = true
	}
	b.ordMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return found
}

func (b *mcpStdioBridge) handleLine(line []byte) {
	ctx := b.rootCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var env mcpRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		b.writeStdoutBounded(ctx, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: invalid JSON"}}`)
		return
	}
	hasID := len(bytes.TrimSpace(env.ID)) > 0

	if env.Method == "notifications/cancelled" && !hasID {
		var params struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(env.Params, &params) == nil {
			if key, ok := canonicalRPCIDKey(params.RequestID); ok {
				if !b.cancelStream(key) {
					b.cancelOrdinaryRPC(key)
				}
			}
		}
		return
	}

	if env.Method == "events/stream" && hasID {
		key, ok := canonicalRPCIDKey(env.ID)
		if !ok {
			b.writeMCPErrorBounded(ctx, env.ID, -32600, "Invalid Request")
			return
		}
		b.stateMu.Lock()
		fwd := mcpForwardHeadersFor(env, &b.protocolVersion)
		sessionID := b.sessionID
		b.stateMu.Unlock()

		b.streamMu.Lock()
		if b.streams == nil {
			b.streams = make(map[string]*activeMCPStream)
		}
		if _, exists := b.streams[key]; exists {
			b.streamMu.Unlock()
			b.writeMCPErrorBounded(ctx, env.ID, -32600, "Invalid request: duplicate active stream id")
			return
		}
		if len(b.streams) >= maxMCPActiveStreams {
			b.streamMu.Unlock()
			b.writeMCPErrorBounded(ctx, env.ID, -32025, "Stream limit exceeded: too many active streams")
			return
		}
		streamCtx, cancel := context.WithCancel(ctx)
		entry := &activeMCPStream{cancel: cancel}
		b.streams[key] = entry
		b.wg.Add(1)
		b.streamMu.Unlock()

		go b.runStream(streamCtx, key, entry, env.ID, sessionID, fwd, append([]byte(nil), line...))
		return
	}

	key, _ := canonicalRPCIDKey(env.ID)
	b.enqueueOrdinary(ctx, ordinaryMCPJob{
		env:   env,
		hasID: hasID,
		line:  append([]byte(nil), line...),
		key:   key,
	})
}

func (b *mcpStdioBridge) handleOrdinaryRPC(ctx context.Context, env mcpRPCEnvelope, hasID bool, line []byte) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	client := b.client
	b.stateMu.Lock()
	fwd := mcpForwardHeadersFor(env, &b.protocolVersion)
	sessionID := b.sessionID
	b.stateMu.Unlock()

	baseURL, _, _, _ := client.authSnapshot()
	if baseURL == "" || client.activeAuthToken() == "" {
		client.reloadFromConfig(b.explicitKey)
		baseURL, _, _, _ = client.authSnapshot()
	}
	if baseURL == "" || client.activeAuthToken() == "" {
		b.mcpAuthRequired(ctx, hasID, env.ID, baseURL)
		return
	}

	post := func() (int, []byte, string, string, string, error) {
		status, body, contentType, respSession, respProtocol, usedToken, err := client.mcpPostWithHeaders(ctx, sessionID, line, fwd)
		if respSession != "" {
			sessionID = respSession
			b.updateSessionID(respSession)
		}
		return status, body, contentType, respProtocol, usedToken, err
	}

	proactiveAttempted, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second)
	if errors.Is(rerr, errTokenPersist) {
		b.mcpTransportError(ctx, hasID, env.ID, rerr)
		return
	}
	if ctx.Err() != nil {
		return
	}
	proactiveRefreshed := proactiveAttempted && rerr == nil

	status, body, contentType, respProtocol, usedToken, err := post()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		b.mcpTransportError(ctx, hasID, env.ID, err)
		return
	}

	if status == http.StatusUnauthorized {
		retried := false
		if !proactiveRefreshed && client.hasRefreshToken() {
			rerr := client.refreshTokensIfMatching(ctx, usedToken)
			if errors.Is(rerr, errTokenPersist) {
				b.mcpTransportError(ctx, hasID, env.ID, rerr)
				return
			}
			if ctx.Err() != nil {
				return
			}
			if rerr == nil {
				retried = true
				status, body, contentType, respProtocol, usedToken, err = post()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					b.mcpTransportError(ctx, hasID, env.ID, err)
					return
				}
			}
		}
		if status == http.StatusUnauthorized && client.reloadFromConfig(b.explicitKey) {
			_, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second)
			if errors.Is(rerr, errTokenPersist) {
				b.mcpTransportError(ctx, hasID, env.ID, rerr)
				return
			}
			if ctx.Err() != nil {
				return
			}
			retried = true
			status, body, contentType, respProtocol, usedToken, err = post()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				b.mcpTransportError(ctx, hasID, env.ID, err)
				return
			}
		}
		if !retried || status == http.StatusUnauthorized {
			b.mcpAuthRequired(ctx, hasID, env.ID, baseURL)
			return
		}
	}

	if hasID && status >= 200 && status < 300 && mcpResponseSucceeded(env.ID, contentType, body) {
		if env.Method == "server/discover" || (fwd.ProtocolVersion == mcpModernProtocolVersion && respProtocol == mcpModernProtocolVersion) {
			b.enableModernProtocol()
		}
	}

	b.emitMCPResponse(ctx, hasID, env.ID, status, body, contentType)
}

func canonicalRPCIDKey(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", false
		}
		return "s:" + s, true
	}
	digits := trimmed
	if digits[0] == '-' {
		digits = digits[1:]
		if len(digits) == 0 {
			return "", false
		}
	}
	if digits[0] == '0' && len(digits) > 1 {
		return "", false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	if bytes.Equal(trimmed, []byte("-0")) {
		return "i:0", true
	}
	return "i:" + string(trimmed), true
}

func isSSEContentType(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream")
}

func mcpSSESubscriptionMeta(paramsRaw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(paramsRaw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var params struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(trimmed, &params) != nil || params.Meta == nil {
		return nil, false
	}
	subRaw, ok := params.Meta["io.modelcontextprotocol/subscriptionId"]
	return subRaw, ok
}

func classifyMCPSSEFrame(reqID json.RawMessage, payload []byte) (matched bool, enablesModern bool, isFinalResponse bool, isTerminated bool) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(payload), &env); err != nil || env == nil {
		return false, false, false, false
	}
	var version string
	if json.Unmarshal(env["jsonrpc"], &version) != nil || version != "2.0" {
		return false, false, false, false
	}
	_, hasResult := env["result"]
	_, hasError := env["error"]
	if methodRaw, hasMethod := env["method"]; hasMethod {
		if hasResult || hasError {
			return false, false, false, false
		}
		var method string
		if json.Unmarshal(methodRaw, &method) != nil {
			return false, false, false, false
		}
		subRaw, hasSub := mcpSSESubscriptionMeta(env["params"])
		isEvents := strings.HasPrefix(method, "notifications/events/")
		if isEvents || hasSub {
			if !hasSub || !mcpJSONIDEqual(reqID, subRaw) {
				return false, false, false, false
			}
			if method == "notifications/events/active" {
				enablesModern = true
			}
			if method == "notifications/events/terminated" {
				isTerminated = true
			}
		}
		return true, enablesModern, false, isTerminated
	}
	if !hasResult && !hasError {
		return false, false, false, false
	}
	idRaw, hasID := env["id"]
	if !hasID || !mcpJSONIDEqual(reqID, idRaw) {
		return false, false, false, false
	}
	if hasResult {
		if subRaw, hasSub := mcpSSESubscriptionMeta(env["result"]); hasSub && !mcpJSONIDEqual(reqID, subRaw) {
			return false, false, false, false
		}
	}
	isFinalResponse = true
	if !hasError {
		ok, hasRes := mcpJSONRPCResultOK(reqID, payload)
		enablesModern = ok && hasRes
	}
	return true, enablesModern, isFinalResponse, false
}

func (b *mcpStdioBridge) runStream(ctx context.Context, key string, entry *activeMCPStream, reqID json.RawMessage, sessionID string, fwd mcpForwardHeaders, line []byte) {
	defer func() {
		b.streamMu.Lock()
		if b.streams[key] == entry {
			delete(b.streams, key)
		}
		b.streamMu.Unlock()
		entry.cancel()
		b.wg.Done()
	}()

	client := b.streamClient
	if client == nil {
		client = b.client
	}
	maxFrameBytes := maxMCPSSEFrameBytes

	baseURL, _, _, _ := client.authSnapshot()
	if baseURL == "" || client.activeAuthToken() == "" {
		client.reloadFromConfig(b.explicitKey)
		baseURL, _, _, _ = client.authSnapshot()
	}
	if baseURL == "" || client.activeAuthToken() == "" {
		b.mcpAuthRequired(ctx, true, reqID, baseURL)
		return
	}

	proactiveAttempted, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second)
	if errors.Is(rerr, errTokenPersist) {
		b.mcpTransportError(ctx, true, reqID, rerr)
		return
	}
	if ctx.Err() != nil {
		return
	}
	proactiveRefreshed := proactiveAttempted && rerr == nil

	post := func() (*http.Response, string, error) {
		return client.mcpPostStream(ctx, b.streamHTTP, sessionID, line, fwd)
	}
	resp, usedToken, err := post()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		b.mcpTransportError(ctx, true, reqID, err)
		return
	}

	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		resp = nil
		if !proactiveRefreshed && client.hasRefreshToken() {
			rerr := client.refreshTokensIfMatching(ctx, usedToken)
			if errors.Is(rerr, errTokenPersist) {
				b.mcpTransportError(ctx, true, reqID, rerr)
				return
			}
			if ctx.Err() != nil {
				return
			}
			if rerr == nil {
				resp, usedToken, err = post()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					b.mcpTransportError(ctx, true, reqID, err)
					return
				}
				if resp.StatusCode == http.StatusUnauthorized {
					resp.Body.Close()
					resp = nil
				}
			}
		}
		if resp == nil && client.reloadFromConfig(b.explicitKey) {
			_, rerr := client.proactiveRefreshTokens(ctx, 60*time.Second)
			if errors.Is(rerr, errTokenPersist) {
				b.mcpTransportError(ctx, true, reqID, rerr)
				return
			}
			if ctx.Err() != nil {
				return
			}
			resp, usedToken, err = post()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				b.mcpTransportError(ctx, true, reqID, err)
				return
			}
			if resp.StatusCode == http.StatusUnauthorized {
				resp.Body.Close()
				resp = nil
			}
		}
		if resp == nil {
			b.mcpAuthRequired(ctx, true, reqID, baseURL)
			return
		}
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		b.updateSessionID(sid)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !isSSEContentType(resp.Header.Get("Content-Type")) {
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if readErr != nil {
			if ctx.Err() != nil {
				return
			}
			b.mcpTransportError(ctx, true, reqID, fmt.Errorf("read response: %w", readErr))
			return
		}
		if len(data) > maxResponseBytes {
			b.mcpTransportError(ctx, true, reqID, fmt.Errorf("response exceeds %d byte limit", maxResponseBytes))
			return
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			matched, enablesModern, isFinalResponse, _ := classifyMCPSSEFrame(reqID, data)
			if !matched || !isFinalResponse {
				b.writeMCPError(ctx, reqID, -32000, "invalid JSON-RPC response from server")
				return
			}
			if enablesModern && resp.Header.Get("MCP-Protocol-Version") == mcpModernProtocolVersion {
				b.enableModernProtocol()
			}
			var buf bytes.Buffer
			if err := json.Compact(&buf, data); err != nil {
				b.writeMCPError(ctx, reqID, -32000, "invalid JSON-RPC response from server")
				return
			}
			if buf.Len() > maxMCPOutputQueueBytes {
				b.writeStderr("vulnfrog mcp: drop oversized JSON response (%d bytes)\n", buf.Len())
				b.writeMCPError(ctx, reqID, -32000, fmt.Sprintf("response exceeds %d byte output limit", maxMCPOutputQueueBytes))
				return
			}
			b.writeStdoutRaw(ctx, buf.String())
			return
		}
		if mcpErrorPayload(data) {
			if matched, _, isFinalResponse, _ := classifyMCPSSEFrame(reqID, data); matched && isFinalResponse {
				var buf bytes.Buffer
				if err := json.Compact(&buf, data); err == nil && buf.Len() <= maxMCPOutputQueueBytes {
					b.writeStdoutRaw(ctx, buf.String())
					return
				}
				b.writeMCPError(ctx, reqID, -32000, fmt.Sprintf("response exceeds %d byte output limit", maxMCPOutputQueueBytes))
				return
			}
		}
		httpMsg := http.StatusText(resp.StatusCode)
		if len(data) <= maxMCPOutputQueueBytes {
			httpMsg = mcpHTTPMessage(resp.StatusCode, data)
		}
		message := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, httpMsg)
		code := -32000
		if resp.StatusCode == http.StatusForbidden {
			code = -32003
		}
		b.writeMCPError(ctx, reqID, code, message)
		return
	}

	reader := bufio.NewReaderSize(resp.Body, 32*1024)
	var dataBuf bytes.Buffer
	hasData := false
	sawTerminated := false
	sawFinalResponse := false
	emitFrameTooLarge := func() {
		if ctx.Err() == nil {
			b.writeMCPError(ctx, reqID, -32000, fmt.Sprintf("SSE frame exceeds %d byte limit", maxFrameBytes))
		}
	}
	flushData := func() bool {
		if !hasData {
			return false
		}
		payload := append([]byte(nil), dataBuf.Bytes()...)
		dataBuf.Reset()
		hasData = false
		if len(bytes.TrimSpace(payload)) == 0 {
			return false
		}
		matched, enablesModern, isFinalResponse, isTerminated := classifyMCPSSEFrame(reqID, payload)
		if !matched {
			return false
		}
		if enablesModern && ctx.Err() == nil {
			b.enableModernProtocol()
		}
		_ = b.emitMCPJSON(ctx, payload)
		if isTerminated {
			sawTerminated = true
		}
		if isFinalResponse {
			sawFinalResponse = true
			return true
		}
		return false
	}

	for {
		line, tooLong, readErr := readLineWithLimit(reader, maxFrameBytes)
		if tooLong {
			emitFrameTooLarge()
			return
		}
		if len(line) == 0 {
			if readErr == nil && hasData {
				if flushData() {
					return
				}
			}
		} else if bytes.HasPrefix(line, []byte("data:")) {
			val := line[len("data:"):]
			if len(val) > 0 && val[0] == ' ' {
				val = val[1:]
			}
			added := len(val)
			if hasData {
				added++
			}
			if dataBuf.Len()+added > maxFrameBytes {
				emitFrameTooLarge()
				return
			}
			if hasData {
				dataBuf.WriteByte('\n')
			}
			dataBuf.Write(val)
			hasData = true
		}
		if readErr != nil {
			if sawFinalResponse || sawTerminated {
				return
			}
			if ctx.Err() != nil {
				return
			}
			if errors.Is(readErr, io.EOF) {
				b.writeMCPError(ctx, reqID, -32000, "SSE stream closed unexpectedly before terminal frame")
				return
			}
			b.mcpTransportError(ctx, true, reqID, readErr)
			return
		}
	}
}
