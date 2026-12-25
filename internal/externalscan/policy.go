package externalscan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func ResolvePolicy(input *PolicyInput, workspace *models.ScanGatePolicy) (EffectivePolicy, []models.ScanException, error) {
	eff := EffectivePolicy{FailOn: models.SeverityHigh, FailOnUnknown: true}
	var exceptions []models.ScanException
	if workspace != nil {
		if v := normalizeSeverity(workspace.FailOn); v != "" {
			eff.FailOn = v
		}
		eff.FailOnKEV, eff.FailOnUnknown = workspace.FailOnKEV, workspace.FailOnUnknown
		exceptions = append(exceptions, workspace.Exceptions...)
	}
	if input != nil {
		if input.FailOn != nil {
			if v := normalizeSeverity(*input.FailOn); v != "" {
				eff.FailOn = v
			}
		}
		if input.FailOnKEV != nil {
			eff.FailOnKEV = *input.FailOnKEV
		}
		if input.FailOnUnknown != nil {
			eff.FailOnUnknown = *input.FailOnUnknown
		}
	}
	if eff.FailOn != models.SeverityCritical && eff.FailOn != models.SeverityHigh && eff.FailOn != models.SeverityMedium && eff.FailOn != models.SeverityLow {
		return EffectivePolicy{}, nil, fmt.Errorf("%w: fail_on must be critical, high, medium, or low", ErrInvalidInput)
	}
	return eff, exceptions, nil
}

func normalizeSeverity(s models.Severity) models.Severity {
	return models.Severity(strings.ToLower(strings.TrimSpace(string(s))))
}

func matchActiveException(f finding, exceptions []models.ScanException, now time.Time) (models.ScanException, bool) {
	rule, pkg, eco := strings.TrimSpace(f.RuleID), strings.TrimSpace(f.PackageName), strings.TrimSpace(f.Ecosystem)
	if rule == "" || pkg == "" || eco == "" {
		return models.ScanException{}, false
	}
	for _, ex := range exceptions {
		id, ruleID, pkgName, ecoName, reason := strings.TrimSpace(ex.ID), strings.TrimSpace(ex.RuleID), strings.TrimSpace(ex.PackageName), strings.TrimSpace(ex.Ecosystem), strings.TrimSpace(ex.Reason)
		empty := id == "" || ruleID == "" || pkgName == "" || ecoName == "" || reason == ""
		pattern := hasPatternChars(ruleID) || hasPatternChars(pkgName) || hasPatternChars(ecoName)
		if ex.ExpiresAt.IsZero() || !ex.ExpiresAt.After(now) || empty || pattern {
			continue
		}
		if strings.EqualFold(ruleID, rule) && strings.EqualFold(pkgName, pkg) && strings.EqualFold(ecoName, eco) {
			return ex, true
		}
	}
	return models.ScanException{}, false
}

func hasPatternChars(s string) bool {
	return strings.ContainsAny(s, `*?[](){}^$+|\`)
}

func EvaluateInput(ctx context.Context, req EvaluateRequestInput, opts EvaluateOptions) (*EvaluateResponse, error) {
	opts.PolicyInput = req.Policy
	return Evaluate(ctx, EvaluateRequest{Format: req.Format, Subject: req.Subject, CorrelateLive: req.CorrelateLive, Report: req.Report}, opts)
}
