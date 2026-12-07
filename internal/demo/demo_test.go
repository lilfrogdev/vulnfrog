package demo

import (
	"context"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
)

func newTestSeed(t *testing.T) (store.Store, *auth.LocalAdminAuth) {
	t.Helper()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, auth.NewLocalAdminAuth(st, "demo-test-secret", false)
}

func findingsFor(t *testing.T, st store.Store, hostID string) []models.Finding {
	t.Helper()
	findings, err := st.ListFindings(context.Background(), models.DefaultWorkspaceID, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings for %s: %v", hostID, err)
	}
	return findings
}

func hasRule(findings []models.Finding, ruleID string) bool {
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			return true
		}
	}
	return false
}

func countCategory(findings []models.Finding, category models.FindingCategory) int {
	count := 0
	for _, finding := range findings {
		if finding.Category == category {
			count++
		}
	}
	return count
}

func hasCVE(findings []models.Finding, cve string) bool {
	for _, finding := range findings {
		for _, id := range finding.CVEIDs {
			if id == cve {
				return true
			}
		}
	}
	return false
}

func driftEventsFor(t *testing.T, st store.Store, hostID string) []models.DriftEvent {
	t.Helper()
	events, err := st.ListDriftEvents(context.Background(), models.DefaultWorkspaceID, hostID, 0)
	if err != nil {
		t.Fatalf("list drift for %s: %v", hostID, err)
	}
	return events
}

func hasDrift(events []models.DriftEvent, kind, detailSubstring string) bool {
	for _, event := range events {
		if event.Kind != kind {
			continue
		}
		if detailSubstring == "" || strings.Contains(event.Title, detailSubstring) || strings.Contains(event.Detail, detailSubstring) {
			return true
		}
	}
	return false
}

func hostByName(t *testing.T, hosts []models.Host, name string) models.Host {
	t.Helper()
	for _, host := range hosts {
		if host.Hostname == name {
			return host
		}
	}
	t.Fatalf("host %q not found", name)
	return models.Host{}
}

func TestSeedCreatesRichDemoEnvironment(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)

	result, err := Seed(ctx, st, authenticator)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if !result.Seeded {
		t.Fatal("expected Seeded=true on first run")
	}
	if result.HostsCreated != 2 {
		t.Fatalf("HostsCreated = %d, want 2", result.HostsCreated)
	}
	if result.AdminEmail != DemoAdminEmail || result.AdminPass != DemoAdminPassword {
		t.Fatalf("unexpected admin credentials: %s / %s", result.AdminEmail, result.AdminPass)
	}
	if !strings.HasPrefix(result.DemoAPIKey, "vfk_") {
		t.Fatalf("DemoAPIKey = %q, want vfk_ prefix", result.DemoAPIKey)
	}

	hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d, want 2", len(hosts))
	}
	apiHost := hostByName(t, hosts, "prod-api-1")
	dbHost := hostByName(t, hosts, "prod-db-edge-2")

	for _, host := range []models.Host{apiHost, dbHost} {
		if host.Status != models.HostStatusOnline {
			t.Fatalf("%s status = %s, want online", host.Hostname, host.Status)
		}
		if host.LatestSnapshotID == "" || host.LastSnapshotAt == nil {
			t.Fatalf("%s missing latest snapshot metadata", host.Hostname)
		}
		if host.PostureScore >= 100 {
			t.Fatalf("%s posture = %d, want a non-perfect score", host.Hostname, host.PostureScore)
		}
		if host.FindingCounts.Critical == 0 {
			t.Fatalf("%s expected critical findings, got %+v", host.Hostname, host.FindingCounts)
		}
		snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host.ID, 10)
		if err != nil {
			t.Fatalf("list snapshots for %s: %v", host.Hostname, err)
		}
		if len(snaps) != 2 {
			t.Fatalf("%s snapshots = %d, want 2", host.Hostname, len(snaps))
		}
	}

	apiFindings := findingsFor(t, st, apiHost.ID)
	if countCategory(apiFindings, models.CategoryToxicCombo) < 2 {
		t.Fatalf("prod-api-1 toxic combos = %d, want at least 2", countCategory(apiFindings, models.CategoryToxicCombo))
	}
	if !hasCVE(apiFindings, "CVE-2024-6387") {
		t.Fatal("prod-api-1 missing CVE-2024-6387")
	}
	if !hasRule(apiFindings, analyzer.RuleTLSExpiringSoon) {
		t.Fatal("prod-api-1 missing expiring TLS finding")
	}
	if !hasRule(apiFindings, analyzer.RuleDockerSockMount) {
		t.Fatal("prod-api-1 missing docker socket finding")
	}
	if !hasRule(apiFindings, analyzer.RuleExposureSensitive) {
		t.Fatal("prod-api-1 missing exposed Redis sensitive-port finding")
	}

	apiDrift := driftEventsFor(t, st, apiHost.ID)
	for _, want := range []struct{ kind, detail string }{
		{"port_added", "6379"},
		{"port_added", "9001"},
		{"docker_container", "portainer-agent"},
	} {
		if !hasDrift(apiDrift, want.kind, want.detail) {
			t.Fatalf("prod-api-1 missing drift %s/%s: %+v", want.kind, want.detail, apiDrift)
		}
	}

	dbFindings := findingsFor(t, st, dbHost.ID)
	if !hasRule(dbFindings, analyzer.RuleFirewallInactive) {
		t.Fatal("prod-db-edge-2 missing inactive firewall finding")
	}
	if !hasRule(dbFindings, analyzer.RuleDockerPrivileged) {
		t.Fatal("prod-db-edge-2 missing privileged container finding")
	}
	if !hasRule(dbFindings, analyzer.RuleTLSSelfSigned) || !hasRule(dbFindings, analyzer.RuleTLSExpiringSoon) {
		t.Fatal("prod-db-edge-2 missing self-signed or expiring TLS finding")
	}
	if !hasCVE(dbFindings, "CVE-2024-7348") {
		t.Fatal("prod-db-edge-2 missing CVE-2024-7348")
	}
	if countCategory(dbFindings, models.CategoryToxicCombo) == 0 {
		t.Fatal("prod-db-edge-2 missing toxic combos")
	}

	dbDrift := driftEventsFor(t, st, dbHost.ID)
	for _, want := range []struct{ kind, detail string }{
		{"firewall_status", "disabled"},
		{"port_exposure", "5432"},
		{"port_added", "9187"},
		{"docker_container", "pg-exporter"},
	} {
		if !hasDrift(dbDrift, want.kind, want.detail) {
			t.Fatalf("prod-db-edge-2 missing drift %s/%s: %+v", want.kind, want.detail, dbDrift)
		}
	}

	channels, err := st.ListAlertChannels(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list alert channels: %v", err)
	}
	if len(channels) != 1 || channels[0].Name != "Security Ops Slack" || channels[0].Enabled {
		t.Fatalf("unexpected demo channel: %+v", channels)
	}
	alerts, err := st.ListAlertEvents(ctx, models.DefaultWorkspaceID, 0)
	if err != nil {
		t.Fatalf("list alert events: %v", err)
	}
	if len(alerts) != 2 {
		t.Fatalf("alert events = %d, want 2", len(alerts))
	}
	for _, alert := range alerts {
		if alert.Status != "sent" || alert.Severity != models.SeverityCritical || alert.HostID != apiHost.ID {
			t.Fatalf("unexpected alert event: %+v", alert)
		}
	}

	user, token, err := authenticator.Login(ctx, models.DefaultWorkspaceID, DemoAdminEmail, DemoAdminPassword)
	if err != nil {
		t.Fatalf("demo login: %v", err)
	}
	if user.Email != DemoAdminEmail || token == "" {
		t.Fatalf("unexpected login result: %+v / %q", user, token)
	}

	principal, err := authenticator.VerifyAPIKey(ctx, result.DemoAPIKey)
	if err != nil {
		t.Fatalf("verify demo api key: %v", err)
	}
	if principal.WorkspaceID != models.DefaultWorkspaceID || !principal.HasScope(auth.ScopeRead) || !principal.HasScope(auth.ScopeWrite) {
		t.Fatalf("unexpected api key principal: %+v", principal)
	}
}

func TestSeedIsIdempotent(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)

	first, err := Seed(ctx, st, authenticator)
	if err != nil {
		t.Fatalf("first seed: %v", err)
	}
	if !first.Seeded {
		t.Fatal("expected first seed to seed")
	}

	hostsBefore, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	findingsBefore, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	keysBefore, err := st.ListAPIKeys(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list api keys: %v", err)
	}
	var driftBefore int
	for _, host := range hostsBefore {
		driftBefore += len(driftEventsFor(t, st, host.ID))
	}

	second, err := Seed(ctx, st, authenticator)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}
	if second.Seeded {
		t.Fatal("expected second seed to be skipped")
	}
	if second.DemoAPIKey != "" {
		t.Fatalf("second seed DemoAPIKey = %q, want empty", second.DemoAPIKey)
	}
	if second.AdminEmail != DemoAdminEmail || second.AdminPass != DemoAdminPassword {
		t.Fatalf("unexpected second-run credentials: %+v", second)
	}

	hostsAfter, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts after second seed: %v", err)
	}
	findingsAfter, err := st.ListFindings(ctx, models.DefaultWorkspaceID, store.FindingFilter{})
	if err != nil {
		t.Fatalf("list findings after second seed: %v", err)
	}
	keysAfter, err := st.ListAPIKeys(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list api keys after second seed: %v", err)
	}
	var driftAfter int
	for _, host := range hostsAfter {
		driftAfter += len(driftEventsFor(t, st, host.ID))
	}

	if len(hostsAfter) != len(hostsBefore) || len(hostsAfter) != 2 {
		t.Fatalf("hosts after = %d, want %d", len(hostsAfter), len(hostsBefore))
	}
	if len(findingsAfter) != len(findingsBefore) {
		t.Fatalf("findings after = %d, want %d", len(findingsAfter), len(findingsBefore))
	}
	if len(keysAfter) != len(keysBefore) || len(keysAfter) != 1 {
		t.Fatalf("api keys after = %d, want %d", len(keysAfter), len(keysBefore))
	}
	if driftAfter != driftBefore {
		t.Fatalf("drift after = %d, want %d", driftAfter, driftBefore)
	}
}
