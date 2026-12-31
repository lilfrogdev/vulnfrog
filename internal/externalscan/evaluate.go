package externalscan

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

// Evaluate parses and evaluates an untrusted scan report without network or artifact dereference.
func Evaluate(ctx context.Context, req EvaluateRequest, opts EvaluateOptions) (*EvaluateResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultEvalTimeout
	}
	deadline := deadlineOf(ctx)
	if deadline.IsZero() || deadline.After(nowPlus(timeout)) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format != FormatTrivySARIF && format != FormatCycloneDXJSON {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedFormat, req.Format)
	}
	if len(req.Report) == 0 {
		return nil, fmt.Errorf("%w: report is required", ErrInvalidInput)
	}
	if len(req.Report) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: report exceeds %d bytes", ErrLimitExceeded, MaxPayloadBytes)
	}
	if err := ValidateJSONBounds(req.Report, MaxJSONDepth, MaxStringBytes); err != nil {
		return nil, err
	}
	effPolicy, exceptions, err := resolveEvaluatePolicy(req.Policy, opts)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}

	resp := &EvaluateResponse{SchemaVersion: 1, Matches: []LiveMatch{}, Violations: []Violation{}, EffectivePolicy: &effPolicy}
	sum := sha256.Sum256(req.Report)
	resp.ReportDigest = "sha256:" + hex.EncodeToString(sum[:])

	var findings []finding
	var warnings []string
	var components int
	var complete, usedOffline bool
	if format == FormatTrivySARIF {
		parsed, err := parseTrivySARIF(ctx, req.Report)
		if err != nil {
			return nil, err
		}
		findings, components, complete, warnings = parsed.Findings, parsed.ComponentsAssessed, parsed.Complete, parsed.Warnings
		resp.AdvisorySource = &AdvisorySourceInfo{Kind: "supplied"}
	} else {
		parsed, err := parseCycloneDX(ctx, req.Report, opts)
		if err != nil {
			return nil, err
		}
		findings, components, complete, warnings, usedOffline = parsed.Findings, parsed.ComponentsAssessed, parsed.Complete, parsed.Warnings, parsed.UsedOfflineBundle
		if usedOffline {
			src := &AdvisorySourceInfo{Kind: "offline_bundle", Digest: opts.BundleDigest}
			if a := opts.AdvisorySource; a != nil {
				cp := *a
				cp.Kind, cp.Digest = cmp.Or(cp.Kind, "offline_bundle"), cmp.Or(cp.Digest, opts.BundleDigest)
				src = &cp
			}
			resp.AdvisorySource = src
		} else if len(findings) > 0 || parsed.Complete {
			resp.AdvisorySource = &AdvisorySourceInfo{Kind: "supplied"}
		} else {
			resp.AdvisorySource = &AdvisorySourceInfo{Kind: "none"}
		}
	}
	resp.ComponentsAssessed, resp.Complete = components, complete
	resp.Warnings = append(resp.Warnings, warnings...)
	if usedOffline && resp.AdvisorySource.Kind != "signed_bundle" {
		resp.Complete, resp.Warnings = false, append(resp.Warnings, "advisory bundle provenance is not signature-verified")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(findings) > MaxVulnerabilities {
		return nil, fmt.Errorf("%w: findings exceed %d", ErrLimitExceeded, MaxVulnerabilities)
	}

	violationFindingIdx := make([]int, 0, len(findings))
	for i := range findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := &findings[i]
		f.KEV = f.KEV || isKEVID(opts, f.ID)
		countSeverity(&resp.Summary, f.Severity)
		kevBlocked := f.KEV && effPolicy.FailOnKEV
		violates := violatesEffectivePolicy(*f, effPolicy)
		if violates && !kevBlocked && f.ReliablePkg {
			if ex, ok := matchActiveException(*f, exceptions, now); ok {
				resp.ExceptionsApplied = append(resp.ExceptionsApplied, AppliedException{
					ExceptionID: ex.ID, FindingID: f.ID, RuleID: f.RuleID, PackageName: f.PackageName,
					Ecosystem: f.Ecosystem, Reason: ex.Reason, ExpiresAt: ex.ExpiresAt.UTC(),
				})
				continue
			}
		}
		if violates || kevBlocked {
			violationFindingIdx = append(violationFindingIdx, i)
			resp.Violations = append(resp.Violations, Violation{
				ID: f.ID, RuleID: f.RuleID, Severity: f.Severity, KEV: f.KEV,
				PackageName: f.PackageName, Version: f.Version, FixedVersion: f.FixedVersion,
				Ecosystem: f.Ecosystem, Reason: f.Reason,
			})
		}
	}

	if req.CorrelateLive && len(resp.Violations) > 0 && len(opts.Live) > 0 {
		matches, overlay, matchedFindings, err := correlateLive(ctx, req.Subject, findings, violationFindingIdx, opts.Live, now)
		if err != nil {
			return nil, err
		}
		resp.Matches = matches
		resp.Overlay = overlay
		for j, findingIdx := range violationFindingIdx {
			if matchedFindings[findingIdx] {
				resp.Violations[j].LiveMatched = true
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if effPolicy.FailOnKEV && strings.TrimSpace(opts.KEVUnavailableReason) != "" {
		resp.Complete = false
		resp.Warnings = append(resp.Warnings, strings.TrimSpace(opts.KEVUnavailableReason))
	}
	switch {
	case len(resp.Violations) > 0:
		resp.Decision = DecisionFail
	case !resp.Complete:
		if effPolicy.FailOnUnknown {
			resp.Decision = DecisionFail
		} else {
			resp.Decision = DecisionUnknown
		}
	default:
		resp.Decision = DecisionPass
	}
	return resp, nil
}

func normalizePolicy(p Policy) (Policy, error) {
	if p.FailOn == "" {
		p.FailOn = models.SeverityHigh
	}
	if p.FailOn != models.SeverityCritical && p.FailOn != models.SeverityHigh && p.FailOn != models.SeverityMedium && p.FailOn != models.SeverityLow {
		return Policy{}, fmt.Errorf("%w: fail_on must be critical, high, medium, or low", ErrInvalidInput)
	}
	return p, nil
}

func resolveEvaluatePolicy(p Policy, opts EvaluateOptions) (EffectivePolicy, []models.ScanException, error) {
	if opts.PolicyInput != nil {
		return ResolvePolicy(opts.PolicyInput, opts.WorkspaceScanGate)
	}
	if opts.WorkspaceScanGate != nil {
		in := &PolicyInput{FailOnUnknown: p.FailOnUnknown}
		if p.FailOn != "" {
			in.FailOn = &p.FailOn
		}
		if p.FailOnKEV {
			in.FailOnKEV = &p.FailOnKEV
		}
		return ResolvePolicy(in, opts.WorkspaceScanGate)
	}
	normalized, err := normalizePolicy(p)
	if err != nil {
		return EffectivePolicy{}, nil, err
	}
	eff := EffectivePolicy{FailOn: normalized.FailOn, FailOnKEV: normalized.FailOnKEV, FailOnUnknown: true}
	if normalized.FailOnUnknown != nil {
		eff.FailOnUnknown = *normalized.FailOnUnknown
	}
	return eff, nil, nil
}

func violatesEffectivePolicy(f finding, policy EffectivePolicy) bool {
	if f.KEV && policy.FailOnKEV {
		return true
	}
	switch f.Severity {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow:
		return models.SeverityRank(f.Severity) >= models.SeverityRank(policy.FailOn)
	case models.SeverityInfo:
		return models.SeverityRank(models.SeverityLow) >= models.SeverityRank(policy.FailOn)
	default:
		return policy.FailOnUnknown
	}
}

func countSeverity(sum *Summary, sev models.Severity) {
	switch sev {
	case models.SeverityCritical:
		sum.Critical++
	case models.SeverityHigh:
		sum.High++
	case models.SeverityMedium:
		sum.Medium++
	case models.SeverityLow, models.SeverityInfo:
		sum.Low++
	default:
		sum.Unknown++
	}
}

func DetectFormat(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("%w: empty report", ErrInvalidInput)
	}
	if len(raw) > MaxPayloadBytes {
		return "", fmt.Errorf("%w: report exceeds %d bytes", ErrLimitExceeded, MaxPayloadBytes)
	}
	if err := ValidateJSONBounds(raw, MaxJSONDepth, MaxStringBytes); err != nil {
		return "", err
	}
	var cdxProbe struct {
		BOMFormat string `json:"bomFormat"`
	}
	if err := json.Unmarshal(raw, &cdxProbe); err != nil {
		return "", fmt.Errorf("%w: malformed JSON: %v", ErrInvalidInput, err)
	}
	if cdxProbe.BOMFormat == "CycloneDX" {
		return FormatCycloneDXJSON, nil
	}
	var sarifProbe struct {
		Version string            `json:"version"`
		Runs    []json.RawMessage `json:"runs"`
	}
	if err := json.Unmarshal(raw, &sarifProbe); err != nil {
		return "", fmt.Errorf("%w: malformed JSON: %v", ErrInvalidInput, err)
	}
	if sarifProbe.Version == "2.1.0" && len(sarifProbe.Runs) > 0 {
		return FormatTrivySARIF, nil
	}
	return "", fmt.Errorf("%w: unable to detect report format", ErrUnsupportedFormat)
}

func MapErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrUnsupportedFormat):
		return 422
	case errors.Is(err, ErrLimitExceeded), errors.Is(err, ErrInvalidInput):
		return 400
	case errors.Is(err, context.Canceled):
		return 408
	case errors.Is(err, context.DeadlineExceeded):
		return 504
	default:
		return 500
	}
}
