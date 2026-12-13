package auth

import "github.com/lilfrogdev/vulnfrog/internal/models"

// HostDetailProjection captures which host detail capabilities a principal may read.
type HostDetailProjection struct {
	CanReadHost          bool
	CanReadFindings      bool
	CanReadAttackSurface bool
	CanReadDrift         bool
	CanReadSnapshot      bool
	CanReadCompliance    bool
	CanReadFIM           bool
	CanReadRuntime       bool
	CanReadLogs          bool
}

func HostDetailProjectionFor(p *Principal) HostDetailProjection {
	if p == nil {
		return HostDetailProjection{}
	}
	canReadHost := p.HasPermission(models.PermHostsRead)
	canReadFindings := p.HasPermission(models.PermFindingsRead)
	return HostDetailProjection{
		CanReadHost:          canReadHost,
		CanReadFindings:      canReadFindings,
		CanReadAttackSurface: canReadFindings,
		CanReadDrift:         canReadFindings,
		CanReadSnapshot:      canReadHost && canReadFindings,
		CanReadCompliance:    p.HasPermission(models.PermComplianceRead),
		CanReadFIM:           p.HasPermission(models.PermFIMRead),
		CanReadRuntime:       p.HasPermission(models.PermRuntimeRead),
		CanReadLogs:          p.HasPermission(models.PermLogsRead),
	}
}

// ProjectSnapshot returns a copy with fields outside the projection scrubbed.
func ProjectSnapshot(snap *models.Snapshot, proj HostDetailProjection) *models.Snapshot {
	if snap == nil || !proj.CanReadSnapshot {
		return nil
	}
	cp := *snap
	if !proj.CanReadCompliance {
		cp.Facts.Compliance = nil
	}
	if !proj.CanReadFIM {
		cp.Facts.FIM = nil
	}
	if !proj.CanReadRuntime {
		cp.Facts.RuntimeSensor = nil
	}
	return &cp
}

func FilterFindings(findings []models.Finding, proj HostDetailProjection) []models.Finding {
	if !proj.CanReadFindings {
		return nil
	}
	out := make([]models.Finding, 0, len(findings))
	for _, finding := range findings {
		if !findingCategoryVisible(finding.Category, proj) {
			continue
		}
		out = append(out, finding)
	}
	return out
}

func FilterDrift(drift []models.DriftEvent, proj HostDetailProjection) []models.DriftEvent {
	if !proj.CanReadDrift {
		return nil
	}
	out := make([]models.DriftEvent, 0, len(drift))
	return append(out, drift...)
}

func VisibleFindingCategories(proj HostDetailProjection) []models.FindingCategory {
	if !proj.CanReadFindings {
		return nil
	}
	var visible []models.FindingCategory
	for _, cat := range []models.FindingCategory{models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH, models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS, models.CategoryCompliance, models.CategoryFIM, models.CategoryLogs, models.CategoryRuntime} {
		if findingCategoryVisible(cat, proj) {
			visible = append(visible, cat)
		}
	}
	return visible
}

func findingCategoryVisible(category models.FindingCategory, proj HostDetailProjection) bool {
	switch category {
	case models.CategoryExposure, models.CategoryToxicCombo, models.CategorySSH,
		models.CategoryFirewall, models.CategoryDocker, models.CategoryCVE, models.CategoryTLS:
		return proj.CanReadFindings
	case models.CategoryCompliance:
		return proj.CanReadCompliance
	case models.CategoryFIM:
		return proj.CanReadFIM
	case models.CategoryRuntime:
		return proj.CanReadRuntime
	case models.CategoryLogs:
		return proj.CanReadLogs
	default:
		return false
	}
}
