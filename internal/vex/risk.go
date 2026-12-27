package vex

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/notification"
)

const MaxRiskAcceptanceDuration = 365 * 24 * time.Hour

const (
	JustificationComponentNotPresent                         = "component_not_present"
	JustificationVulnerableCodeNotPresent                    = "vulnerable_code_not_present"
	JustificationVulnerableCodeNotInExecutePath              = "vulnerable_code_not_in_execute_path"
	JustificationVulnerableCodeCannotBeControlledByAdversary = "vulnerable_code_cannot_be_controlled_by_adversary"
	JustificationInlineMitigationsAlreadyExist               = "inline_mitigations_already_exist"
	JustificationAcceptedBusinessRisk                        = "accepted_business_risk"
)

const (
	VEXStatusNotAffected        = "not_affected"
	VEXStatusAffected           = "affected"
	VEXStatusFixed              = "fixed"
	VEXStatusUnderInvestigation = "under_investigation"
)

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func EffectiveMaxDuration(policy *models.Policy) time.Duration {
	hours := notification.EffectiveMaxSuppressionHours(policy)
	if hours > 0 {
		d := time.Duration(hours) * time.Hour
		if d < MaxRiskAcceptanceDuration {
			return d
		}
	}
	return MaxRiskAcceptanceDuration
}

func isOfficialNotAffectedJustification(code string) bool {
	switch code {
	case JustificationComponentNotPresent,
		JustificationVulnerableCodeNotPresent,
		JustificationVulnerableCodeNotInExecutePath,
		JustificationVulnerableCodeCannotBeControlledByAdversary,
		JustificationInlineMitigationsAlreadyExist:
		return true
	default:
		return false
	}
}

func isValidJustificationCode(code string) bool {
	return code == JustificationAcceptedBusinessRisk || isOfficialNotAffectedJustification(code)
}

func isValidVEXStatus(status string) bool {
	switch status {
	case VEXStatusNotAffected, VEXStatusAffected, VEXStatusFixed, VEXStatusUnderInvestigation:
		return true
	default:
		return false
	}
}

func validateExpiry(expiresAt time.Time, policy *models.Policy, now time.Time) error {
	if expiresAt.IsZero() {
		return errors.New("vex: expires_at is required")
	}
	if !expiresAt.After(now) {
		return errors.New("vex: expires_at must be in the future")
	}
	max := EffectiveMaxDuration(policy)
	if expiresAt.Sub(now) > max {
		return fmt.Errorf("vex: expires_at exceeds maximum duration %s", max)
	}
	return nil
}

func ValidateRiskAcceptance(ra models.RiskAcceptance, policy *models.Policy, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	switch ra.TargetType {
	case models.RiskAcceptanceTargetFinding, models.RiskAcceptanceTargetCVE, models.RiskAcceptanceTargetFingerprint:
	default:
		return fmt.Errorf("vex: invalid target_type %q", ra.TargetType)
	}
	targetValue := strings.TrimSpace(ra.TargetValue)
	if targetValue == "" {
		return errors.New("vex: target_value is required")
	}
	if ra.TargetType == models.RiskAcceptanceTargetCVE && !cveIDPattern.MatchString(targetValue) {
		return fmt.Errorf("vex: target_value %q is not a valid CVE ID", targetValue)
	}
	if strings.TrimSpace(ra.Owner) == "" {
		return errors.New("vex: owner is required")
	}
	if strings.TrimSpace(ra.ApproverID) == "" {
		return errors.New("vex: approver_id is required")
	}
	justLen := utf8.RuneCountInString(strings.TrimSpace(ra.Justification))
	if justLen < 8 || justLen > 2048 {
		return errors.New("vex: justification must be between 8 and 2048 characters")
	}
	if err := validateExpiry(ra.ExpiresAt, policy, now); err != nil {
		return err
	}
	status := strings.TrimSpace(ra.VEXStatus)
	if !isValidVEXStatus(status) {
		return fmt.Errorf("vex: invalid vex_status %q", ra.VEXStatus)
	}
	if status == VEXStatusFixed {
		return errors.New("vex: fixed status requires a verified remediation proof")
	}
	code := strings.TrimSpace(ra.JustificationCode)
	if code != "" && !isValidJustificationCode(code) {
		return fmt.Errorf("vex: invalid justification_code %q", ra.JustificationCode)
	}
	impact := strings.TrimSpace(ra.ImpactStatement)
	switch status {
	case VEXStatusNotAffected:
		if code == JustificationAcceptedBusinessRisk {
			return errors.New("vex: accepted_business_risk requires affected vex_status")
		}
		if code == "" {
			if impact == "" {
				return errors.New("vex: not_affected requires justification_code or impact_statement")
			}
		} else if !isOfficialNotAffectedJustification(code) {
			return fmt.Errorf("vex: justification_code %q is not valid for not_affected", code)
		}
	case VEXStatusAffected:
		if code != "" && code != JustificationAcceptedBusinessRisk {
			return fmt.Errorf("vex: justification_code %q is not valid for affected", code)
		}
	default:
		if code == JustificationAcceptedBusinessRisk {
			return errors.New("vex: accepted_business_risk requires affected vex_status")
		}
		if code != "" {
			return fmt.Errorf("vex: justification_code %q is not valid for %s", code, status)
		}
	}
	return nil
}

func EffectiveStatus(ra models.RiskAcceptance, now time.Time) models.RiskAcceptanceStatus {
	if ra.Status == models.RiskAcceptanceStatusActive && !now.Before(ra.ExpiresAt) {
		return models.RiskAcceptanceStatusExpired
	}
	return ra.Status
}

func IsActiveAt(ra models.RiskAcceptance, now time.Time) bool {
	return EffectiveStatus(ra, now) == models.RiskAcceptanceStatusActive
}

func findingHasCVE(f models.Finding, cveID string) bool {
	target := strings.TrimSpace(cveID)
	if target == "" {
		return false
	}
	for _, id := range models.ExtractFindingCVEs(f) {
		if strings.EqualFold(strings.TrimSpace(id), target) {
			return true
		}
	}
	return false
}

func BuildCoveragesForFindings(workspaceID, acceptanceID string, ra models.RiskAcceptance, findings []models.Finding) []models.RiskAcceptanceCoverage {
	target := strings.TrimSpace(ra.TargetValue)
	hostFilter := strings.TrimSpace(ra.HostID)
	out := make([]models.RiskAcceptanceCoverage, 0)
	if target == "" {
		return out
	}
	seen := make(map[string]struct{})
	for _, f := range findings {
		hostID := strings.TrimSpace(f.HostID)
		if hostFilter != "" && hostID != hostFilter {
			continue
		}
		cves := models.ExtractFindingCVEs(f)
		switch ra.TargetType {
		case models.RiskAcceptanceTargetCVE:
			if !findingHasCVE(f, target) {
				continue
			}
			cves = []string{target}
		case models.RiskAcceptanceTargetFinding:
			if strings.TrimSpace(f.ID) != target {
				continue
			}
		case models.RiskAcceptanceTargetFingerprint:
			if strings.TrimSpace(f.Fingerprint) != target {
				continue
			}
		default:
			continue
		}
		d := make([]string, 0, len(cves))
		dseen := make(map[string]struct{}, len(cves))
		for _, id := range cves {
			trimmed := strings.TrimSpace(id)
			if trimmed == "" {
				continue
			}
			key := strings.ToUpper(trimmed)
			if _, ok := dseen[key]; ok {
				continue
			}
			dseen[key] = struct{}{}
			d = append(d, trimmed)
		}
		if len(d) == 0 {
			if ra.TargetType == models.RiskAcceptanceTargetCVE {
				continue
			}
			d = []string{""}
		}
		name, version, ecosystem, productID := models.ExtractFindingProductIdentity(f)
		for _, cveID := range d {
			cov := models.RiskAcceptanceCoverage{
				WorkspaceID:    workspaceID,
				AcceptanceID:   acceptanceID,
				Fingerprint:    strings.TrimSpace(f.Fingerprint),
				HostID:         hostID,
				CVEID:          cveID,
				PackageName:    name,
				PackageVersion: version,
				Ecosystem:      ecosystem,
				ProductID:      productID,
			}
			key := strings.Join([]string{cov.Fingerprint, cov.HostID, cov.CVEID, cov.PackageName, cov.PackageVersion, cov.Ecosystem, cov.ProductID}, "\x00")
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, cov)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		if a.HostID != b.HostID {
			return a.HostID < b.HostID
		}
		if a.CVEID != b.CVEID {
			return a.CVEID < b.CVEID
		}
		if a.PackageName != b.PackageName {
			return a.PackageName < b.PackageName
		}
		if a.PackageVersion != b.PackageVersion {
			return a.PackageVersion < b.PackageVersion
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		return a.ProductID < b.ProductID
	})
	return out
}
