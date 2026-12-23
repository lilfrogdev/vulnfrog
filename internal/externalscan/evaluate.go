package externalscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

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
	policy, err := normalizePolicy(req.Policy)
	if err != nil {
		return nil, err
	}

	resp := &EvaluateResponse{
		SchemaVersion: 1,
		Matches:       []LiveMatch{},
		Violations:    []Violation{},
	}
	sum := sha256.Sum256(req.Report)
	resp.ReportDigest = "sha256:" + hex.EncodeToString(sum[:])

	var findings []finding
	switch format {
	case FormatTrivySARIF:
		parsed, err := parseTrivySARIF(ctx, req.Report)
		if err != nil {
			return nil, err
		}
		findings = parsed.Findings
		resp.ComponentsAssessed = parsed.ComponentsAssessed
		resp.Complete = parsed.Complete
		resp.Warnings = append(resp.Warnings, parsed.Warnings...)
		resp.AdvisorySource = &AdvisorySourceInfo{Kind: "supplied"}
	case FormatCycloneDXJSON:
		parsed, err := parseCycloneDX(ctx, req.Report, opts)
		if err != nil {
			return nil, err
		}
		findings = parsed.Findings
		resp.ComponentsAssessed = parsed.ComponentsAssessed
		resp.Complete = parsed.Complete
		resp.Warnings = append(resp.Warnings, parsed.Warnings...)
		if parsed.UsedOfflineBundle {
			src := &AdvisorySourceInfo{Kind: "offline_bundle", Digest: opts.BundleDigest}
			if opts.AdvisorySource != nil {
				cp := *opts.AdvisorySource
				if cp.Kind == "" {
					cp.Kind = "offline_bundle"
				}
				if cp.Digest == "" {
					cp.Digest = opts.BundleDigest
				}
				src = &cp
			}
			resp.AdvisorySource = src
			if src.Kind != "signed_bundle" {
				resp.Complete = false
				resp.Warnings = append(resp.Warnings, "advisory bundle provenance is not signature-verified")
			}
		} else if len(findings) > 0 || parsed.Complete {
			resp.AdvisorySource = &AdvisorySourceInfo{Kind: "supplied"}
		} else {
			resp.AdvisorySource = &AdvisorySourceInfo{Kind: "none"}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(findings) > MaxVulnerabilities {
		return nil, fmt.Errorf("%w: findings exceed %d", ErrLimitExceeded, MaxVulnerabilities)
	}

	failOnUnknown := true
	if policy.FailOnUnknown != nil {
		failOnUnknown = *policy.FailOnUnknown
	}
	violationFindingIdx := make([]int, 0, len(findings))
	for i := range findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		findings[i].KEV = findings[i].KEV || isKEVID(opts, findings[i].ID)
		countSeverity(&resp.Summary, findings[i].Severity)
		if violatesPolicy(findings[i], policy, failOnUnknown) {
			violationFindingIdx = append(violationFindingIdx, i)
			resp.Violations = append(resp.Violations, Violation{
				ID:           findings[i].ID,
				RuleID:       findings[i].RuleID,
				Severity:     findings[i].Severity,
				KEV:          findings[i].KEV,
				PackageName:  findings[i].PackageName,
				Version:      findings[i].Version,
				FixedVersion: findings[i].FixedVersion,
				Ecosystem:    findings[i].Ecosystem,
				Reason:       findings[i].Reason,
			})
		}
	}

	if req.CorrelateLive && len(resp.Violations) > 0 && len(opts.Live) > 0 {
		matches, overlay, matchedFindings, err := correlateLive(ctx, req.Subject, findings, policy, failOnUnknown, opts.Live)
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

	if policy.FailOnKEV && strings.TrimSpace(opts.KEVUnavailableReason) != "" {
		resp.Complete = false
		resp.Warnings = append(resp.Warnings, strings.TrimSpace(opts.KEVUnavailableReason))
	}
	switch {
	case len(resp.Violations) > 0:
		resp.Decision = DecisionFail
	case !resp.Complete:
		if failOnUnknown {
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
	switch p.FailOn {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow:
	default:
		return Policy{}, fmt.Errorf("%w: fail_on must be critical, high, medium, or low", ErrInvalidInput)
	}
	return p, nil
}

func violatesPolicy(f finding, policy Policy, failOnUnknown bool) bool {
	if f.KEV && policy.FailOnKEV {
		return true
	}
	switch f.Severity {
	case models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow:
		return models.SeverityRank(f.Severity) >= models.SeverityRank(policy.FailOn)
	case models.SeverityInfo:
		return models.SeverityRank(models.SeverityLow) >= models.SeverityRank(policy.FailOn)
	default:
		return failOnUnknown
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
