package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/externalscan"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdScanGate(args []string, g globalFlags) int {
	p := a.newParser("scan-gate", &g)
	input := p.fs.String("input", "", "scan report file path, or - for stdin")
	format := p.fs.String("format", "auto", "report format: auto|trivy-sarif|cyclonedx-json")
	failOn := p.fs.String("fail-on", "high", "minimum severity to fail: critical|high|medium|low")
	failOnKEV := p.fs.Bool("fail-on-kev", false, "fail on known exploited vulnerabilities")
	failOnUnknown := p.fs.Bool("fail-on-unknown", true, "fail when evaluation is incomplete")
	correlateLive := p.fs.Bool("correlate-live", false, "correlate findings against live fleet inventory")
	subjectDigest := p.fs.String("subject-digest", "", "immutable subject digest (sha256:...)")
	output := p.fs.String("output", "", "output format: text|json|sarif")

	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.usagef("scan-gate accepts no positional arguments")
	}
	if strings.TrimSpace(*input) == "" {
		return a.usagef("--input is required (use - for stdin)")
	}

	raw, err := a.readScanGateInput(strings.TrimSpace(*input))
	if err != nil {
		return a.usagef("%v", err)
	}
	if len(raw) > externalscan.MaxPayloadBytes {
		return a.usagef("input exceeds %d byte limit", externalscan.MaxPayloadBytes)
	}
	if err := externalscan.ValidateJSONBounds(raw, externalscan.MaxJSONDepth, externalscan.MaxStringBytes); err != nil {
		return a.usagef("invalid input: %v", err)
	}

	formatVal := strings.ToLower(strings.TrimSpace(*format))
	if formatVal == "" {
		formatVal = "auto"
	}
	switch formatVal {
	case "auto":
		detected, err := externalscan.DetectFormat(raw)
		if err != nil {
			if errors.Is(err, externalscan.ErrUnsupportedFormat) {
				fmt.Fprintf(a.stderr, "vulnfrog: %v\n", err)
				return 4
			}
			return a.usagef("unable to detect report format: %v", err)
		}
		formatVal = detected
	case externalscan.FormatTrivySARIF, externalscan.FormatCycloneDXJSON:
	default:
		return a.usagef("invalid --format %q (use auto, trivy-sarif, or cyclonedx-json)", *format)
	}

	visited := map[string]bool{}
	p.fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	var policyInput *externalscan.PolicyInput
	if visited["fail-on"] || visited["fail-on-kev"] || visited["fail-on-unknown"] {
		policyInput = &externalscan.PolicyInput{}
		if visited["fail-on"] {
			failOnVal := models.Severity(strings.ToLower(strings.TrimSpace(*failOn)))
			if !models.ValidAlertSeverity(failOnVal) {
				return a.usagef("invalid --fail-on %q (use critical, high, medium, or low)", *failOn)
			}
			policyInput.FailOn = &failOnVal
		}
		if visited["fail-on-kev"] {
			policyInput.FailOnKEV = failOnKEV
		}
		if visited["fail-on-unknown"] {
			policyInput.FailOnUnknown = failOnUnknown
		}
	}

	outputVal := strings.ToLower(strings.TrimSpace(*output))
	if outputVal == "" {
		if g.JSON {
			outputVal = "json"
		} else {
			outputVal = "text"
		}
	}
	switch outputVal {
	case "text", "json", "sarif":
	default:
		return a.usagef("invalid --output %q (use text, json, or sarif)", *output)
	}

	req := externalscan.EvaluateRequestInput{
		Format:        formatVal,
		Policy:        policyInput,
		CorrelateLive: *correlateLive,
		Report:        json.RawMessage(raw),
	}
	if digest := strings.TrimSpace(*subjectDigest); digest != "" {
		req.Subject = &externalscan.Subject{Kind: "oci-manifest", Digest: digest}
	}

	c, _, err := a.client(g)
	if err != nil {
		fmt.Fprintf(a.stderr, "vulnfrog: %v\n", err)
		return 3
	}
	resp, err := c.EvaluateScan(context.Background(), req)
	if err != nil {
		fmt.Fprintf(a.stderr, "vulnfrog: scan evaluation failed: %v\n", err)
		return scanGateClientExitCode(err)
	}
	if resp == nil {
		fmt.Fprintln(a.stderr, "vulnfrog: scan evaluation returned an empty response")
		return 3
	}

	switch outputVal {
	case "sarif":
		data, err := externalscan.BuildSARIF(*resp)
		if err != nil {
			fmt.Fprintf(a.stderr, "vulnfrog: encode SARIF: %v\n", err)
			return 3
		}
		if _, err := a.stdout.Write(data); err != nil {
			fmt.Fprintf(a.stderr, "vulnfrog: write SARIF output: %v\n", err)
			return 3
		}
	case "json":
		if err := writeJSONOut(a.stdout, resp); err != nil {
			fmt.Fprintf(a.stderr, "vulnfrog: encode output: %v\n", err)
			return 3
		}
	default:
		a.printScanGateText(resp)
	}
	return scanGateExitCode(resp)
}

func (a *cliApp) readScanGateInput(path string) ([]byte, error) {
	var reader io.Reader
	if path == "-" {
		if a.stdin == nil {
			return nil, errors.New("stdin is unavailable")
		}
		reader = a.stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open input: %w", err)
		}
		defer f.Close()
		reader = f
	}
	raw, err := io.ReadAll(io.LimitReader(reader, externalscan.MaxPayloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	return raw, nil
}

func scanGateClientExitCode(err error) int {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusUnprocessableEntity, http.StatusUnsupportedMediaType:
			return 4
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			return 2
		default:
			return 3
		}
	}
	return 3
}

func scanGateExitCode(resp *externalscan.EvaluateResponse) int {
	if resp == nil {
		return 3
	}
	if len(resp.Violations) > 0 {
		return 1
	}
	if resp.Decision == externalscan.DecisionFail && resp.Complete {
		return 1
	}
	if !resp.Complete {
		return 4
	}
	if resp.Decision == externalscan.DecisionPass && resp.Complete {
		return 0
	}
	return 4
}

func (a *cliApp) printScanGateText(resp *externalscan.EvaluateResponse) {
	fmt.Fprintf(a.stdout, "Decision: %s (complete=%t)\n", sanitizeTerminal(resp.Decision), resp.Complete)
	s := resp.Summary
	fmt.Fprintf(a.stdout, "Summary: critical=%d high=%d medium=%d low=%d unknown=%d\n", s.Critical, s.High, s.Medium, s.Low, s.Unknown)
	fmt.Fprintf(a.stdout, "Components assessed: %d  Violations: %d  Live matches: %d\n", resp.ComponentsAssessed, len(resp.Violations), len(resp.Matches))
	for _, w := range resp.Warnings {
		fmt.Fprintf(a.stdout, "WARNING: %s\n", sanitizeTerminal(w))
	}
	for _, v := range resp.Violations {
		line := fmt.Sprintf("- [%s] %s", sanitizeTerminal(string(v.Severity)), sanitizeTerminal(v.ID))
		if v.PackageName != "" {
			line += " package=" + sanitizeTerminal(v.PackageName)
			if v.Version != "" {
				line += "@" + sanitizeTerminal(v.Version)
			}
		}
		if v.KEV {
			line += " KEV"
		}
		if v.LiveMatched {
			line += " live_matched"
		}
		fmt.Fprintln(a.stdout, line)
	}
	for _, m := range resp.Matches {
		fmt.Fprintf(a.stdout, "  match: host=%s confidence=%s basis=%s\n",
			sanitizeTerminal(m.Hostname), sanitizeTerminal(m.Confidence), sanitizeTerminal(m.MatchBasis))
	}
	if len(resp.ExceptionsApplied) > 0 {
		fmt.Fprintf(a.stdout, "Exceptions applied: %d\n", len(resp.ExceptionsApplied))
		for _, ex := range resp.ExceptionsApplied {
			fmt.Fprintf(a.stdout, "- exception=%s finding=%s rule=%s package=%s ecosystem=%s reason=%s expires=%s\n",
				sanitizeTerminal(ex.ExceptionID), sanitizeTerminal(ex.FindingID), sanitizeTerminal(ex.RuleID), sanitizeTerminal(ex.PackageName),
				sanitizeTerminal(ex.Ecosystem), sanitizeTerminal(ex.Reason), ex.ExpiresAt.UTC().Format(time.RFC3339))
		}
	}
}
