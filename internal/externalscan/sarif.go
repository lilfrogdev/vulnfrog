package externalscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var cvePattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

type sarifReport struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     json.RawMessage   `json:"results"`
}

type sarifInvocation struct {
	ExecutionSuccessful *bool `json:"executionSuccessful"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                     `json:"id"`
	Name                 string                     `json:"name"`
	ShortDescription     *sarifMessage              `json:"shortDescription"`
	DefaultConfiguration *sarifConfiguration        `json:"defaultConfiguration"`
	Properties           map[string]json.RawMessage `json:"properties"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID     string                     `json:"ruleId"`
	RuleIndex  *int                       `json:"ruleIndex"`
	Level      string                     `json:"level"`
	Message    *sarifMessage              `json:"message"`
	Properties map[string]json.RawMessage `json:"properties"`
	Locations  []sarifLocation            `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *struct {
		ArtifactLocation *struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

type sarifParseResult struct {
	Findings           []finding
	ComponentsAssessed int
	Complete           bool
	Warnings           []string
}

// sarifRuleMeta caches decoded rule metadata once per rule per run.
type sarifRuleMeta struct {
	ID              string
	Level           string
	Score           float64
	ScorePresent    bool
	ScoreSeverity   models.Severity
	TagSeverity     models.Severity
	UnknownSeverity bool
	CVEProp         string
	TagCVE          string
	Pkg             sarifPackageFields
}

func parseTrivySARIF(ctx context.Context, raw []byte) (*sarifParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var report sarifReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("%w: malformed SARIF: %v", ErrInvalidInput, err)
	}
	if report.Version != "2.1.0" {
		return nil, fmt.Errorf("%w: SARIF version must be 2.1.0", ErrUnsupportedFormat)
	}
	if len(report.Runs) == 0 {
		return nil, fmt.Errorf("%w: SARIF must contain at least one run", ErrInvalidInput)
	}
	if len(report.Runs) > MaxSARIFRuns {
		return nil, fmt.Errorf("%w: SARIF runs exceed %d", ErrLimitExceeded, MaxSARIFRuns)
	}
	out := &sarifParseResult{Complete: true}
	totalResults := 0
	unknownSeverityWarned := false
	invalidIdentityWarned := false
	for _, run := range report.Runs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		toolName := strings.TrimSpace(run.Tool.Driver.Name)
		if !strings.EqualFold(toolName, "trivy") {
			return nil, fmt.Errorf("%w: unsupported SARIF tool %q", ErrUnsupportedFormat, toolName)
		}
		missingExec := false
		failedExec := false
		for _, inv := range run.Invocations {
			if inv.ExecutionSuccessful == nil {
				missingExec = true
			} else if !*inv.ExecutionSuccessful {
				failedExec = true
			}
		}
		if missingExec {
			out.Complete = false
			out.Warnings = append(out.Warnings, "SARIF invocation missing executionSuccessful")
		}
		if failedExec {
			out.Complete = false
			out.Warnings = append(out.Warnings, "SARIF invocation reported executionSuccessful=false")
		}
		rawResults := bytes.TrimSpace(run.Results)
		if len(rawResults) == 0 || bytes.Equal(rawResults, []byte("null")) {
			return nil, fmt.Errorf("%w: SARIF run missing results array", ErrInvalidInput)
		}
		if rawResults[0] != '[' {
			return nil, fmt.Errorf("%w: SARIF run results must be an array", ErrInvalidInput)
		}
		var results []sarifResult
		if err := json.Unmarshal(rawResults, &results); err != nil {
			return nil, fmt.Errorf("%w: malformed SARIF results: %v", ErrInvalidInput, err)
		}
		rules := run.Tool.Driver.Rules
		if len(rules) > MaxVulnerabilities {
			return nil, fmt.Errorf("%w: SARIF rules exceed %d", ErrLimitExceeded, MaxVulnerabilities)
		}
		if len(results) > MaxVulnerabilities {
			return nil, fmt.Errorf("%w: SARIF results exceed %d", ErrLimitExceeded, MaxVulnerabilities)
		}
		metas := make([]sarifRuleMeta, len(rules))
		ruleByID := make(map[string]int, len(rules))
		for i := range rules {
			metas[i] = newSarifRuleMeta(&rules[i])
			if rules[i].ID != "" {
				ruleByID[rules[i].ID] = i
			}
		}
		for _, result := range results {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			totalResults++
			if totalResults > MaxVulnerabilities {
				return nil, fmt.Errorf("%w: SARIF results exceed %d", ErrLimitExceeded, MaxVulnerabilities)
			}
			var meta *sarifRuleMeta
			ruleIdx := -1
			if result.RuleIndex != nil {
				idx := *result.RuleIndex
				if idx < 0 || idx >= len(rules) {
					return nil, fmt.Errorf("%w: SARIF ruleIndex %d out of range", ErrInvalidInput, idx)
				}
				ruleIdx = idx
				meta = &metas[idx]
				if result.RuleID != "" && rules[idx].ID != "" && result.RuleID != rules[idx].ID {
					return nil, fmt.Errorf("%w: SARIF ruleIndex %d does not match ruleId", ErrInvalidInput, idx)
				}
			}
			if result.RuleID != "" {
				if matchedIdx, ok := ruleByID[result.RuleID]; ok {
					if ruleIdx >= 0 && matchedIdx != ruleIdx {
						return nil, fmt.Errorf("%w: SARIF ruleIndex and ruleId disagree", ErrInvalidInput)
					}
					meta = &metas[matchedIdx]
				}
			}
			ruleID := result.RuleID
			if ruleID == "" && meta != nil {
				ruleID = meta.ID
			}
			level := result.Level
			if level == "" && meta != nil {
				level = meta.Level
			}
			resultTags := decodeSarifTags(result.Properties)
			severity := resultSarifSeverity(meta, result.Properties, resultTags, level)
			if severity == "" {
				out.Complete = false
				if !unknownSeverityWarned {
					unknownSeverityWarned = true
					out.Warnings = append(out.Warnings, "SARIF finding has unknown severity")
				}
			}
			id := resultSarifFindingID(ruleID, meta, result.Properties, resultTags)
			if id == "" {
				id = "sarif-unknown"
			}
			if ruleID == "" {
				ruleID = id
			}
			pkg := resultSarifPackage(meta, result.Properties, result.Message)
			if pkg.Invalid {
				out.Complete = false
				if !invalidIdentityWarned {
					out.Warnings = append(out.Warnings, "SARIF finding has invalid or conflicting package identity")
					invalidIdentityWarned = true
				}
			}
			out.Findings = append(out.Findings, finding{
				ID:             id,
				RuleID:         ruleID,
				Severity:       severity,
				PackageName:    pkg.Name,
				Version:        pkg.Version,
				FixedVersion:   pkg.Fixed,
				Ecosystem:      pkg.Ecosystem,
				CorrelationEco: pkg.CorrelationEco,
				Arch:           pkg.Arch,
				ReliablePkg:    pkg.Reliable,
				Reason:         policyReason(severity, false),
			})
		}
	}
	out.ComponentsAssessed = totalResults
	return out, nil
}

func newSarifRuleMeta(rule *sarifRule) sarifRuleMeta {
	m := sarifRuleMeta{ID: rule.ID}
	if rule.DefaultConfiguration != nil {
		m.Level = rule.DefaultConfiguration.Level
	}
	if score, ok := scoreFromProps(rule.Properties); ok {
		m.Score = score
		m.ScorePresent = true
		m.ScoreSeverity = severityFromScore(score)
	}
	tags := decodeSarifTags(rule.Properties)
	m.TagSeverity = tags.Severity
	m.UnknownSeverity = tags.UnknownSeverity ||
		strings.EqualFold(strings.TrimSpace(propString(rule.Properties, "severity")), "unknown") ||
		strings.EqualFold(strings.TrimSpace(m.Level), "unknown")
	m.CVEProp = propCVE(rule.Properties)
	m.TagCVE = tags.CVE
	m.Pkg = parseSarifProps(rule.Properties)
	return m
}

type sarifPkg struct {
	Name, Version, Fixed, Ecosystem, CorrelationEco, Arch string
	Reliable, Invalid                                     bool
}

type sarifPackageFields struct {
	purl                 *PURL
	name, version, fixed string
	properties           []cdxProperty
	invalid              bool
}

func (f *sarifPackageFields) add(key, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	set := func(dst *string) {
		if *dst != "" && *dst != value {
			f.invalid = true
		}
		*dst = value
	}
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "purl", "package_url", "packageurl":
		p, err := ParsePURL(value)
		if err != nil || (f.purl != nil && f.purl.Raw != p.Raw) {
			f.invalid = true
			return
		}
		f.purl = &p
	case "package", "package_name", "packagename":
		set(&f.name)
	case "installed version", "installed_version", "installedversion", "package_version", "packageversion", "version":
		set(&f.version)
	case "fixed version", "fixed_version", "fixedversion":
		if f.fixed == "" {
			f.fixed = value
		}
	case "arch", "architecture", "ecosystem", "vulnfrog:ecosystem", "epoch":
		f.properties = append(f.properties, cdxProperty{Name: key, Value: value})
	}
}

func parseSarifProps(props map[string]json.RawMessage) sarifPackageFields {
	var f sarifPackageFields
	for _, key := range []string{"purl", "package_url", "packageUrl", "package", "package_name", "packageName",
		"installed_version", "installedVersion", "package_version", "packageVersion", "version", "fixed_version", "fixedVersion",
		"arch", "architecture", "ecosystem", "vulnfrog:ecosystem", "epoch"} {
		raw, ok := props[key]
		if !ok {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			if key != "epoch" {
				f.invalid = true
				continue
			}
			value = string(raw)
		}
		f.add(key, value)
	}
	return f
}

func resultSarifPackage(meta *sarifRuleMeta, resultProps map[string]json.RawMessage, msg *sarifMessage) sarifPkg {
	fields := parseSarifProps(resultProps)
	if meta != nil {
		rule := meta.Pkg
		if rule.invalid || (fields.purl != nil && rule.purl != nil && fields.purl.Raw != rule.purl.Raw) {
			fields.invalid = true
		}
		if fields.purl == nil {
			fields.purl = rule.purl
		}
		fields.add("package", rule.name)
		fields.add("version", rule.version)
		fields.add("fixed_version", rule.fixed)
		fields.properties = append(fields.properties, rule.properties...)
	}
	if msg != nil && msg.Text != "" {
		lines := strings.Split(msg.Text, "\n")
		if len(lines) > 64 {
			lines = lines[:64]
		}
		for _, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields.add(key, value)
		}
	}
	identity := resolvePackageIdentity(fields.purl, fields.name, fields.version, fields.properties)
	invalid := fields.invalid || identity.PURLInvalid || identity.AmbiguousRPM || identity.ConflictingIdentity
	return sarifPkg{
		Name: sanitizeField(identity.Name, 256), Version: sanitizeField(identity.Version, 256),
		Fixed: sanitizeField(fields.fixed, 256), Arch: sanitizeField(identity.Arch, 64),
		Ecosystem: identity.Ecosystem, CorrelationEco: componentFullEcosystem(identity),
		Reliable: !invalid && identity.Reliable, Invalid: invalid,
	}
}

func propCVE(props map[string]json.RawMessage) string {
	id := propString(props, "cve", "cve_id", "cveId")
	if id == "" {
		return ""
	}
	if m := cvePattern.FindString(id); m != "" {
		return strings.ToUpper(m)
	}
	return sanitizeField(id, 128)
}

type sarifTagInfo struct {
	CVE             string
	Severity        models.Severity
	UnknownSeverity bool
}

func decodeSarifTags(props map[string]json.RawMessage) sarifTagInfo {
	var info sarifTagInfo
	for _, tag := range propStrings(props, "tags") {
		if info.CVE == "" {
			if m := cvePattern.FindString(tag); m != "" {
				info.CVE = strings.ToUpper(m)
			}
		}
		low := strings.ToLower(strings.TrimSpace(tag))
		for _, part := range strings.FieldsFunc(low, func(r rune) bool { return r == ':' || r == '/' || r == ' ' }) {
			if part == "unknown" {
				info.UnknownSeverity = true
			}
			if info.Severity == "" {
				if sev := parseSeverityToken(part); sev != "" {
					info.Severity = sev
				}
			}
		}
	}
	return info
}

func resultSarifFindingID(ruleID string, meta *sarifRuleMeta, resultProps map[string]json.RawMessage, resultTags sarifTagInfo) string {
	if ruleID != "" && cvePattern.MatchString(ruleID) {
		return strings.ToUpper(cvePattern.FindString(ruleID))
	}
	if id := propCVE(resultProps); id != "" {
		return id
	}
	if meta != nil && meta.CVEProp != "" {
		return meta.CVEProp
	}
	if resultTags.CVE != "" {
		return resultTags.CVE
	}
	if meta != nil && meta.TagCVE != "" {
		return meta.TagCVE
	}
	if m := cvePattern.FindString(ruleID); m != "" {
		return strings.ToUpper(m)
	}
	if ruleID != "" {
		return sanitizeField(ruleID, 128)
	}
	return ""
}

func scoreFromProps(props map[string]json.RawMessage) (float64, bool) {
	if props == nil {
		return 0, false
	}
	raw, ok := props["security-severity"]
	if !ok {
		return 0, false
	}
	return parseJSONNumber(raw)
}

func resultSarifSeverity(meta *sarifRuleMeta, resultProps map[string]json.RawMessage, resultTags sarifTagInfo, level string) models.Severity {
	if resultTags.UnknownSeverity ||
		strings.EqualFold(strings.TrimSpace(propString(resultProps, "severity")), "unknown") ||
		strings.EqualFold(strings.TrimSpace(level), "unknown") {
		return ""
	}
	if meta != nil && (meta.UnknownSeverity || (meta.ScorePresent && meta.Score <= 0)) {
		return ""
	}
	if score, ok := scoreFromProps(resultProps); ok {
		if score <= 0 {
			return ""
		}
		if sev := severityFromScore(score); sev != "" {
			return sev
		}
	}
	if resultTags.Severity != "" {
		return resultTags.Severity
	}
	if meta != nil {
		if meta.ScorePresent {
			if meta.Score <= 0 {
				return ""
			}
			if meta.ScoreSeverity != "" {
				return meta.ScoreSeverity
			}
		}
		if meta.TagSeverity != "" {
			return meta.TagSeverity
		}
	}
	return severityFromLevel(level)
}

func severityFromLevel(level string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return models.SeverityHigh
	case "warning":
		return models.SeverityMedium
	case "note":
		return ""
	case "none", "":
		return ""
	default:
		return parseSeverityToken(strings.ToLower(strings.TrimSpace(level)))
	}
}

func parseJSONNumber(raw json.RawMessage) (float64, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return 0, false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return 0, false
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func severityFromScore(score float64) models.Severity {
	switch {
	case score >= 9.0:
		return models.SeverityCritical
	case score >= 7.0:
		return models.SeverityHigh
	case score >= 4.0:
		return models.SeverityMedium
	case score > 0:
		return models.SeverityLow
	default:
		return ""
	}
}

func parseSeverityToken(token string) models.Severity {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "critical":
		return models.SeverityCritical
	case "high", "error":
		return models.SeverityHigh
	case "medium", "moderate", "warning":
		return models.SeverityMedium
	case "low", "note", "info", "informational":
		return models.SeverityLow
	default:
		return ""
	}
}

func propString(props map[string]json.RawMessage, keys ...string) string {
	if props == nil {
		return ""
	}
	for _, key := range keys {
		raw, ok := props[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func propStrings(props map[string]json.RawMessage, key string) []string {
	if props == nil {
		return nil
	}
	raw, ok := props[key]
	if !ok {
		return nil
	}
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 {
		return nil
	}
	switch trimmed[0] {
	case '[':
		var out []string
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return nil
		}
		if len(out) > 64 {
			out = out[:64]
		}
		return out
	case '"':
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil || single == "" {
			return nil
		}
		return []string{single}
	default:
		return nil
	}
}

func policyReason(sev models.Severity, kev bool) string {
	if kev {
		return "known exploited vulnerability (KEV) matches policy"
	}
	if sev == "" {
		return "finding severity unknown"
	}
	return fmt.Sprintf("%s severity finding matches policy", sev)
}

func sanitizeField(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
