package main

import "net/url"

func sarifResult(f Finding, index int) object {
	uri := (&url.URL{Path: f.Evidence["file"].(string)}).String()
	return object{
		"ruleId": f.RuleID, "ruleIndex": index, "level": "error",
		"message": object{"text": f.Description},
		"locations": []object{{"physicalLocation": object{
			"artifactLocation": object{"uri": uri}, "region": object{"startLine": f.Evidence["line"]},
		}}},
		"partialFingerprints": object{"vulnfrog/v1": f.Fingerprint},
		"properties":          object{"severity": f.Severity, "resource": f.Resource, "evidence": f.Evidence},
	}
}

func (out *ScanResult) sarif() object {
	index := map[string]int{}
	rules, results := []object{}, []object{}
	for _, f := range out.Findings {
		if _, ok := index[f.RuleID]; !ok {
			index[f.RuleID] = len(rules)
			score := "7.0"
			if f.Severity == "critical" {
				score = "9.0"
			}
			rules = append(rules, object{
				"id": f.RuleID, "shortDescription": object{"text": f.Title},
				"defaultConfiguration": object{"level": "error"},
				"properties":           object{"severity": f.Severity, "tags": []string{"security", "iac", f.Severity}, "security-severity": score},
			})
		}
		results = append(results, sarifResult(f, index[f.RuleID]))
	}
	return object{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []object{{
			"tool": object{"driver": object{
				"name": "vulnfrog-iac", "version": version, "informationUri": "https://github.com/lilfrogdev/vulnfrog", "rules": rules,
			}},
			"invocations": []object{{"executionSuccessful": out.Report.Authoritative}},
			"results":     results, "properties": object{"collector_report": out.Report, "summary": out.Summary},
		}},
	}
}
