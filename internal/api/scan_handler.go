package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type offlineBundleGetter interface {
	OfflineBundle() *analyzer.OfflineBundle
}

var offlineBundleLookup = func(s *Server) *analyzer.OfflineBundle {
	if s == nil || s.triage == nil {
		return nil
	}
	if getter, ok := any(s.triage).(offlineBundleGetter); ok {
		return getter.OfflineBundle()
	}
	return nil
}

var errScanResponseTooLarge = errors.New("evaluation response exceeds size limit")

type boundedResponseBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedResponseBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		return 0, errScanResponseTooLarge
	}
	return b.buf.Write(p)
}

// encodeEvaluateResponse streams JSON into a bounded buffer without materializing an unbounded encoder state.
func encodeEvaluateResponse(resp *externalscan.EvaluateResponse, limit int) (*boundedResponseBuffer, error) {
	buf := &boundedResponseBuffer{limit: limit}
	write := func(p []byte) error {
		_, err := buf.Write(p)
		return err
	}
	if err := write([]byte("{")); err != nil {
		return nil, err
	}
	first := true
	field := func(name string) error {
		if !first {
			if err := write([]byte(",")); err != nil {
				return err
			}
		}
		first = false
		return write([]byte(`"` + name + `":`))
	}
	writeRaw := func(name string, raw []byte) error {
		if err := field(name); err != nil {
			return err
		}
		return write(raw)
	}
	writeStringField := func(name, value string) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return writeRaw(name, raw)
	}
	if err := writeRaw("schema_version", strconv.AppendInt(nil, int64(resp.SchemaVersion), 10)); err != nil {
		return nil, err
	}
	if err := writeStringField("decision", resp.Decision); err != nil {
		return nil, err
	}
	if err := writeRaw("complete", strconv.AppendBool(nil, resp.Complete)); err != nil {
		return nil, err
	}
	summary, err := json.Marshal(resp.Summary)
	if err != nil {
		return nil, err
	}
	if err := writeRaw("summary", summary); err != nil {
		return nil, err
	}
	if err := writeRaw("components_assessed", strconv.AppendInt(nil, int64(resp.ComponentsAssessed), 10)); err != nil {
		return nil, err
	}
	writeElems := func(name string, count int, marshal func(int) ([]byte, error)) error {
		if err := field(name); err != nil {
			return err
		}
		if err := write([]byte("[")); err != nil {
			return err
		}
		for i := 0; i < count; i++ {
			if i > 0 {
				if err := write([]byte(",")); err != nil {
					return err
				}
			}
			raw, err := marshal(i)
			if err != nil {
				return err
			}
			if err := write(raw); err != nil {
				return err
			}
		}
		return write([]byte("]"))
	}
	if err := writeElems("matches", len(resp.Matches), func(i int) ([]byte, error) { return json.Marshal(resp.Matches[i]) }); err != nil {
		return nil, err
	}
	if err := writeElems("violations", len(resp.Violations), func(i int) ([]byte, error) { return json.Marshal(resp.Violations[i]) }); err != nil {
		return nil, err
	}
	if resp.AdvisorySource != nil {
		raw, err := json.Marshal(resp.AdvisorySource)
		if err != nil {
			return nil, err
		}
		if err := writeRaw("advisory_source", raw); err != nil {
			return nil, err
		}
	}
	if resp.Overlay != nil {
		raw, err := json.Marshal(resp.Overlay)
		if err != nil {
			return nil, err
		}
		if err := writeRaw("overlay", raw); err != nil {
			return nil, err
		}
	}
	if resp.EffectivePolicy != nil {
		raw, err := json.Marshal(resp.EffectivePolicy)
		if err != nil {
			return nil, err
		}
		if err := writeRaw("effective_policy", raw); err != nil {
			return nil, err
		}
	}
	if len(resp.ExceptionsApplied) > 0 {
		if err := writeElems("exceptions_applied", len(resp.ExceptionsApplied), func(i int) ([]byte, error) { return json.Marshal(resp.ExceptionsApplied[i]) }); err != nil {
			return nil, err
		}
	}
	if len(resp.Warnings) > 0 {
		if err := writeElems("warnings", len(resp.Warnings), func(i int) ([]byte, error) { return json.Marshal(resp.Warnings[i]) }); err != nil {
			return nil, err
		}
	}
	if resp.ReportDigest != "" {
		if err := writeStringField("report_digest", resp.ReportDigest); err != nil {
			return nil, err
		}
	}
	if err := write([]byte("}")); err != nil {
		return nil, err
	}
	return buf, nil
}

func (s *Server) handleEvaluateScan(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	outcome := "error"
	defer func() {
		if s.metrics != nil {
			s.metrics.IncExternalScan(outcome)
		}
	}()
	ctx, cancel := context.WithTimeout(r.Context(), externalscan.DefaultEvalTimeout)
	defer cancel()
	if deadline, ok := ctx.Deadline(); ok {
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
	}
	r = r.WithContext(ctx)

	if p == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	workspaceID := strings.TrimSpace(p.WorkspaceID)
	if workspaceID == "" {
		writeError(w, http.StatusForbidden, "workspace scope required")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	writeReadCtxError := func() bool {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				writeError(w, http.StatusGatewayTimeout, "evaluation deadline exceeded")
			} else {
				writeError(w, http.StatusRequestTimeout, "request canceled")
			}
			return true
		}
		return false
	}
	if writeReadCtxError() {
		return
	}
	var raw json.RawMessage
	if err := readMaybeGzipJSON(w, r, &raw, externalscan.MaxPayloadBytes, externalscan.MaxPayloadBytes); err != nil {
		if writeReadCtxError() {
			return
		}
		if errors.Is(err, ErrBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "scan report too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if writeReadCtxError() {
		return
	}
	if err := externalscan.ValidateJSONBounds(raw, externalscan.MaxJSONDepth, externalscan.MaxStringBytes); err != nil {
		writeError(w, externalscan.MapErrorStatus(err), err.Error())
		return
	}
	var req externalscan.EvaluateRequestInput
	if err := json.Unmarshal(raw, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	wsPolicy, err := s.loadWorkspacePolicy(ctx, workspaceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to load policy")
		return
	}

	var liveInputs []externalscan.LiveHostInput
	if req.CorrelateLive {
		if !p.HasPermission(models.PermHostsRead) || !p.HasPermission(models.PermFindingsRead) {
			writeError(w, http.StatusForbidden, "forbidden: correlate_live requires hosts:read and findings:read")
			return
		}
		hosts, err := s.store.ListHosts(ctx, workspaceID)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				writeError(w, http.StatusGatewayTimeout, "evaluation deadline exceeded")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to list hosts")
			return
		}
		snapshots, err := s.latestSnapshots(ctx, workspaceID, hosts)
		if err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				writeError(w, http.StatusGatewayTimeout, "evaluation deadline exceeded")
				return
			}
			writeError(w, http.StatusInternalServerError, "unable to load snapshots")
			return
		}
		projection := auth.HostDetailProjectionFor(p)
		liveInputs = make([]externalscan.LiveHostInput, 0, len(hosts))
		for _, host := range hosts {
			var snap *models.Snapshot
			if raw := snapshots[host.ID]; raw != nil {
				snap = auth.ProjectSnapshot(raw, projection)
			}
			liveInputs = append(liveInputs, externalscan.LiveHostInput{Host: host, Snapshot: snap})
		}
	}

	var (
		bundleLoaded   bool
		bundleVerified bool
		bundleSHA      string
		bundleExpired  bool
		offlineBundle  *analyzer.OfflineBundle
	)
	for {
		s.bundleMu.Lock()
		bundleLoaded = s.bundleLoaded
		bundleVerified = s.bundleVerified
		bundleSHA = strings.TrimSpace(s.bundleSHA256)
		bundleExpired, _ = s.bundleExpiredLocked(s.currentTime())
		gen := s.bundleReloadGen
		s.bundleMu.Unlock()
		offlineBundle = offlineBundleLookup(s)
		s.bundleMu.Lock()
		stable := s.bundleReloadGen == gen
		if stable && !bundleExpired && bundleLoaded && offlineBundle == nil {
			bundleExpired, _ = s.bundleExpiredLocked(s.currentTime())
		}
		s.bundleMu.Unlock()
		if stable {
			break
		}
	}

	opts := externalscan.EvaluateOptions{Live: liveInputs, Now: s.currentTime}
	if wsPolicy != nil {
		opts.WorkspaceScanGate = wsPolicy.ScanGate
	}
	var isKEV func(string) bool
	switch {
	case bundleExpired:
		opts.OfflineBundle = nil
		opts.BundleDigest = ""
		opts.BundleVerified = false
		opts.AdvisorySource = nil
		opts.KEVUnavailableReason = "offline advisory bundle is expired; KEV coverage cannot be verified"
		isKEV = nil
	case offlineBundle != nil:
		if bundleLoaded && bundleVerified && bundleSHA != "" {
			bundle := offlineBundle
			isKEV = func(cveID string) bool {
				_, ok := bundle.LookupKEV(cveID)
				return ok
			}
			opts.OfflineBundle = offlineBundle
			opts.BundleDigest = bundleSHA
			opts.BundleVerified = true
			opts.AdvisorySource = &externalscan.AdvisorySourceInfo{Kind: "signed_bundle", Digest: bundleSHA}
		} else {
			opts.OfflineBundle = offlineBundle
			opts.BundleDigest = ""
			opts.BundleVerified = false
			opts.AdvisorySource = &externalscan.AdvisorySourceInfo{Kind: "offline_bundle"}
			opts.KEVUnavailableReason = "offline advisory bundle is not signature-verified; KEV coverage cannot be verified"
			isKEV = nil
		}
	case s.airgapMode:
		opts.OfflineBundle = nil
		opts.BundleDigest = ""
		opts.BundleVerified = false
		opts.AdvisorySource = nil
		opts.KEVUnavailableReason = "airgap mode has no verified offline advisory bundle; KEV coverage cannot be verified"
		isKEV = nil
	default:
		isKEV = s.isKEV
	}
	opts.IsKEV = isKEV

	resp, err := externalscan.EvaluateInput(ctx, req, opts)
	if err != nil {
		status := externalscan.MapErrorStatus(err)
		writeError(w, status, err.Error())
		return
	}
	out, err := encodeEvaluateResponse(resp, externalscan.MaxResponseBytes)
	if err != nil {
		if errors.Is(err, errScanResponseTooLarge) {
			writeError(w, http.StatusInternalServerError, "evaluation response exceeds size limit")
			return
		}
		writeError(w, http.StatusInternalServerError, "unable to encode evaluation response")
		return
	}

	failOn := models.SeverityHigh
	failOnKEV := false
	failOnUnknown := true
	if resp.EffectivePolicy != nil {
		failOn = resp.EffectivePolicy.FailOn
		failOnKEV = resp.EffectivePolicy.FailOnKEV
		failOnUnknown = resp.EffectivePolicy.FailOnUnknown
	}
	summaryMsg := fmt.Sprintf("decision=%s complete=%t critical=%d high=%d medium=%d low=%d unknown=%d violations=%d matches=%d fail_on=%s fail_on_kev=%t fail_on_unknown=%t exceptions_applied=%d correlate_live=%t report_digest=%s",
		resp.Decision, resp.Complete, resp.Summary.Critical, resp.Summary.High, resp.Summary.Medium,
		resp.Summary.Low, resp.Summary.Unknown, len(resp.Violations), len(resp.Matches),
		failOn, failOnKEV, failOnUnknown, len(resp.ExceptionsApplied), req.CorrelateLive, resp.ReportDigest)
	s.recordAudit(ctx, workspaceID, p, "scans.evaluate", "external_scan", resp.ReportDigest, resp.Decision, summaryMsg)

	if resp != nil {
		outcome = resp.Decision
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.buf.Bytes())
}
