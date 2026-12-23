package externalscan

import (
	"encoding/json"
	"fmt"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type outSARIF struct {
	Schema  string        `json:"$schema"`
	Version string        `json:"version"`
	Runs    []outSARIFRun `json:"runs"`
}

type outSARIFRun struct {
	Tool    outSARIFTool     `json:"tool"`
	Results []outSARIFResult `json:"results"`
}

type outSARIFTool struct {
	Driver outSARIFDriver `json:"driver"`
}

type outSARIFDriver struct {
	Name           string         `json:"name"`
	InformationURI string         `json:"informationUri"`
	Rules          []outSARIFRule `json:"rules"`
}

type outSARIFRule struct {
	ID                   string          `json:"id"`
	ShortDescription     outSARIFMessage `json:"shortDescription"`
	DefaultConfiguration outSARIFConfig  `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties"`
}

type outSARIFConfig struct {
	Level string `json:"level"`
}

type outSARIFResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    outSARIFMessage `json:"message"`
	Properties map[string]any  `json:"properties"`
}

type outSARIFMessage struct {
	Text string `json:"text"`
}

// BuildSARIF constructs a fresh SARIF 2.1.0 document from sanitized violations only.
func BuildSARIF(resp EvaluateResponse) ([]byte, error) {
	run := outSARIFRun{
		Tool: outSARIFTool{Driver: outSARIFDriver{
			Name:           "vulnfrog",
			InformationURI: "https://github.com/lilfrogdev/vulnfrog",
			Rules:          []outSARIFRule{},
		}},
		Results: []outSARIFResult{},
	}
	ruleSeen := map[string]struct{}{}
	for _, v := range resp.Violations {
		ruleID := sanitizeField(v.RuleID, 128)
		if ruleID == "" {
			ruleID = sanitizeField(v.ID, 128)
		}
		if ruleID == "" {
			ruleID = "vulnfrog-external-finding"
		}
		level := sarifLevel(v.Severity)
		if _, ok := ruleSeen[ruleID]; !ok {
			ruleSeen[ruleID] = struct{}{}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, outSARIFRule{
				ID:                   ruleID,
				ShortDescription:     outSARIFMessage{Text: "External scan policy violation"},
				DefaultConfiguration: outSARIFConfig{Level: level},
				Properties: map[string]any{
					"tags":     []string{"security", "external-scan"},
					"severity": string(v.Severity),
				},
			})
		}
		label := sanitizeField(v.ID, 128)
		if label == "" {
			label = ruleID
		}
		msg := fmt.Sprintf("%s: %s finding", sanitizeField(string(v.Severity), 32), label)
		if pkg := sanitizeField(v.PackageName, 256); pkg != "" {
			ver := sanitizeField(v.Version, 256)
			if ver != "" {
				msg += fmt.Sprintf(" in package %s %s", pkg, ver)
			} else {
				msg += fmt.Sprintf(" in package %s", pkg)
			}
		}
		if v.KEV {
			msg += " (KEV)"
		}
		props := map[string]any{
			"severity":     string(v.Severity),
			"kev":          v.KEV,
			"live_matched": v.LiveMatched,
		}
		if v.PackageName != "" {
			props["package"] = sanitizeField(v.PackageName, 256)
		}
		if v.Version != "" {
			props["version"] = sanitizeField(v.Version, 256)
		}
		if v.FixedVersion != "" {
			props["fixed_version"] = sanitizeField(v.FixedVersion, 256)
		}
		if v.Ecosystem != "" {
			props["ecosystem"] = sanitizeField(v.Ecosystem, 64)
		}
		run.Results = append(run.Results, outSARIFResult{
			RuleID:     ruleID,
			Level:      level,
			Message:    outSARIFMessage{Text: msg},
			Properties: props,
		})
	}
	doc := outSARIF{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []outSARIFRun{run},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func sarifLevel(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical, models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	case models.SeverityLow:
		return "note"
	default:
		return "warning"
	}
}
