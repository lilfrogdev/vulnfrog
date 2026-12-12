package auth

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func principalWithPermissions(perms ...string) *Principal {
	return &Principal{Kind: PrincipalUser, Permissions: perms}
}

func fullSnapshot() *models.Snapshot {
	return &models.Snapshot{
		ID: "snap_1",
		Facts: models.SnapshotFacts{
			Compliance:    &models.CompliancePosture{FIPSEnabled: true},
			FIM:           []models.FIMEntry{{Path: "/etc/passwd"}},
			RuntimeSensor: &models.RuntimeSensorStatus{Enabled: true},
		},
	}
}

func TestHostDetailProjectionHostsReadOnly(t *testing.T) {
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead))
	if !proj.CanReadHost {
		t.Error("hosts:read must grant host read")
	}
	if proj.CanReadFindings || proj.CanReadAttackSurface || proj.CanReadDrift || proj.CanReadSnapshot ||
		proj.CanReadCompliance || proj.CanReadFIM || proj.CanReadRuntime || proj.CanReadLogs {
		t.Fatalf("unexpected extra capabilities: %+v", proj)
	}
	if HostDetailProjectionFor(nil) != (HostDetailProjection{}) {
		t.Error("nil principal must project to zero capabilities")
	}
	if got := ProjectSnapshot(fullSnapshot(), proj); got != nil {
		t.Errorf("snapshot = %+v, want nil", got)
	}
	if got := FilterFindings([]models.Finding{{Category: models.CategoryCVE}}, proj); got != nil {
		t.Errorf("findings = %+v, want nil", got)
	}
	if got := FilterDrift([]models.DriftEvent{{Kind: "port_opened"}}, proj); got != nil {
		t.Errorf("drift = %+v, want nil", got)
	}
}

func TestHostDetailProjectionHostsAndFindings(t *testing.T) {
	proj := HostDetailProjectionFor(principalWithPermissions(models.PermHostsRead, models.PermFindingsRead))
	if !proj.CanReadSnapshot || !proj.CanReadAttackSurface || !proj.CanReadDrift {
		t.Fatalf("derived capabilities missing: %+v", proj)
	}
	if proj.CanReadCompliance || proj.CanReadFIM || proj.CanReadRuntime || proj.CanReadLogs {
		t.Fatalf("unexpected detail capabilities: %+v", proj)
	}

	source := fullSnapshot()
	snap := ProjectSnapshot(source, proj)
	if snap == nil || snap.ID != "snap_1" {
		t.Fatalf("snapshot = %+v, want retained copy", snap)
	}
	if snap.Facts.Compliance != nil || snap.Facts.FIM != nil || snap.Facts.RuntimeSensor != nil {
		t.Fatalf("snapshot details not scrubbed: %+v", snap.Facts)
	}
	if source.Facts.Compliance == nil || len(source.Facts.FIM) != 1 || source.Facts.RuntimeSensor == nil {
		t.Fatal("ProjectSnapshot mutated the source snapshot")
	}

	findings := []models.Finding{
		{ID: "general", Category: models.CategoryCVE},
		{ID: "compliance", Category: models.CategoryCompliance},
		{ID: "fim", Category: models.CategoryFIM},
		{ID: "runtime", Category: models.CategoryRuntime},
		{ID: "logs", Category: models.CategoryLogs},
		{ID: "unknown", Category: models.FindingCategory("future_secret_category")},
	}
	filtered := FilterFindings(findings, proj)
	if len(filtered) != 1 || filtered[0].ID != "general" {
		t.Fatalf("filtered findings = %+v, want only general", filtered)
	}

	drift := []models.DriftEvent{{ID: "d1"}, {ID: "d2"}}
	if got := FilterDrift(drift, proj); len(got) != 2 {
		t.Fatalf("drift = %+v, want both events", got)
	}
}

func TestHostDetailProjectionViewerKeepsEverything(t *testing.T) {
	perms, ok := models.SystemRolePermissions(models.SystemRoleViewer)
	if !ok {
		t.Fatal("viewer system role missing")
	}
	proj := HostDetailProjectionFor(principalWithPermissions(perms...))
	if !proj.CanReadHost || !proj.CanReadFindings || !proj.CanReadSnapshot || !proj.CanReadCompliance ||
		!proj.CanReadFIM || !proj.CanReadRuntime || !proj.CanReadLogs || !proj.CanReadAttackSurface || !proj.CanReadDrift {
		t.Fatalf("viewer projection incomplete: %+v", proj)
	}

	snap := ProjectSnapshot(fullSnapshot(), proj)
	if snap == nil || snap.Facts.Compliance == nil || len(snap.Facts.FIM) != 1 || snap.Facts.RuntimeSensor == nil {
		t.Fatalf("viewer snapshot scrubbed: %+v", snap)
	}

	findings := []models.Finding{
		{ID: "general", Category: models.CategoryCVE},
		{ID: "compliance", Category: models.CategoryCompliance},
		{ID: "fim", Category: models.CategoryFIM},
		{ID: "runtime", Category: models.CategoryRuntime},
		{ID: "logs", Category: models.CategoryLogs},
	}
	if got := FilterFindings(findings, proj); len(got) != len(findings) {
		t.Fatalf("viewer findings = %+v, want all", got)
	}
	if got := FilterDrift([]models.DriftEvent{}, proj); got == nil || len(got) != 0 {
		t.Fatalf("empty drift = %#v, want non-nil empty slice", got)
	}
}
