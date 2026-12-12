package demo

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type blockingTransport struct {
	calls atomic.Int32
}

func (b *blockingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	b.calls.Add(1)
	return nil, errors.New("unexpected network call")
}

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

func hasOpenCategoryRule(findings []models.Finding, category models.FindingCategory, ruleID string) bool {
	for _, finding := range findings {
		if finding.Category == category && finding.RuleID == ruleID && finding.Status == models.FindingStatusOpen {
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
	if result.HostsCreated != 4 {
		t.Fatalf("HostsCreated = %d, want 4", result.HostsCreated)
	}
	if result.AdminEmail != DemoAdminEmail || len(result.AdminPass) < 16 {
		t.Fatalf("unexpected admin credentials: %s / %s", result.AdminEmail, result.AdminPass)
	}
	if result.AdminPass == "vulnfrog-demo" {
		t.Fatal("demo admin password must not be the static default")
	}
	if !strings.HasPrefix(result.DemoAPIKey, "vfk_") {
		t.Fatalf("DemoAPIKey = %q, want vfk_ prefix", result.DemoAPIKey)
	}

	hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	if len(hosts) != 4 {
		t.Fatalf("hosts = %d, want 4", len(hosts))
	}
	apiHost := hostByName(t, hosts, "prod-api-1")
	dbHost := hostByName(t, hosts, "prod-db-edge-2")
	db01Host := hostByName(t, hosts, "db-01")
	workerHost := hostByName(t, hosts, "worker-edge-3")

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
	if !hasRule(dbFindings, analyzer.RuleTLSLegacyProtocol) {
		t.Fatal("prod-db-edge-2 missing legacy TLS protocol finding")
	}
	if !hasRule(dbFindings, analyzer.RuleTLSWeakKey) {
		t.Fatal("prod-db-edge-2 missing weak TLS key finding")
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

	for _, rule := range []string{
		analyzer.RuleComplianceAuditdInactive,
		analyzer.RuleComplianceSSHWeakCrypto,
		analyzer.RuleComplianceFIPSDisabled,
	} {
		if !hasRule(apiFindings, rule) {
			t.Fatalf("prod-api-1 missing compliance finding %s", rule)
		}
	}

	var runcFirstSeen time.Time
	for _, finding := range apiFindings {
		for _, cve := range finding.CVEIDs {
			if cve == "CVE-2024-21626" {
				runcFirstSeen = finding.FirstSeenAt
			}
		}
	}
	if runcFirstSeen.IsZero() || runcFirstSeen.After(time.Now().Add(-30*24*time.Hour)) {
		t.Fatalf("prod-api-1 runc first seen = %v, want more than 30 days ago", runcFirstSeen)
	}

	if db01Host.PostureScore != 100 {
		t.Fatalf("db-01 posture = %d, want 100", db01Host.PostureScore)
	}
	if db01Host.Status != models.HostStatusOnline || db01Host.LatestSnapshotID == "" {
		t.Fatalf("db-01 not online with snapshot metadata: %+v", db01Host)
	}
	db01Snap, err := st.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, db01Host.ID)
	if err != nil {
		t.Fatalf("db-01 latest snapshot: %v", err)
	}
	if db01Snap.Facts.Compliance == nil {
		t.Fatal("db-01 missing compliance posture")
	}
	if !db01Snap.Facts.Compliance.FIPSEnabled || !db01Snap.Facts.Compliance.AuditdActive {
		t.Fatalf("db-01 compliance = %+v, want FIPS and auditd enabled", db01Snap.Facts.Compliance)
	}
	if db01Snap.Facts.Compliance.MACMode != "enforcing" {
		t.Fatalf("db-01 MAC mode = %q, want enforcing", db01Snap.Facts.Compliance.MACMode)
	}
	if db01Snap.Facts.Compliance.FapolicydMode != "enforcing" || db01Snap.Facts.Compliance.FapolicydIntegrity != "sha256" {
		t.Fatalf("db-01 fapolicyd = %q/%q, want enforcing/sha256", db01Snap.Facts.Compliance.FapolicydMode, db01Snap.Facts.Compliance.FapolicydIntegrity)
	}
	if !db01Snap.Facts.Compliance.SSHPQCKex || len(db01Snap.Facts.Compliance.SSHKexAlgorithms) == 0 {
		t.Fatalf("db-01 SSH KEX = %+v, want PQC hybrid algorithms", db01Snap.Facts.Compliance)
	}
	var db01PQCTLS bool
	for _, cert := range db01Snap.Facts.TLSCerts {
		if cert.TLSVersion == "TLS 1.3" && cert.PQCKeyExchange && cert.KeyExchange == "SecP256r1MLKEM768" {
			db01PQCTLS = cert.PublicKeyAlgo == "ECDSA" && cert.PublicKeyBits == 256 && cert.SignatureAlgo == "ECDSA-SHA256"
		}
	}
	if !db01PQCTLS {
		t.Fatalf("db-01 TLS certs = %+v, want PQC TLS 1.3 ECDSA-256", db01Snap.Facts.TLSCerts)
	}
	if findings := findingsFor(t, st, db01Host.ID); len(findings) != 0 {
		t.Fatalf("db-01 findings = %d, want 0", len(findings))
	}

	policy, err := st.GetPolicy(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	if strings.TrimSpace(policy.DefaultTriagePrompt) == "" {
		t.Fatal("workspace policy missing default triage prompt")
	}
	if len(policy.CanaryPaths) == 0 {
		t.Fatal("workspace policy missing canary paths")
	}

	workerFindings := findingsFor(t, st, workerHost.ID)
	if !hasCVE(workerFindings, "CVE-2024-21626") {
		t.Fatal("worker-edge-3 missing CVE-2024-21626")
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

	user, token, err := authenticator.Login(ctx, models.DefaultWorkspaceID, DemoAdminEmail, result.AdminPass)
	if err != nil {
		t.Fatalf("demo login: %v", err)
	}
	if user.Email != DemoAdminEmail || token == "" {
		t.Fatalf("unexpected login result: %+v / %q", user, token)
	}
	if _, _, err := authenticator.Login(ctx, models.DefaultWorkspaceID, DemoAdminEmail, "vulnfrog-demo"); err == nil {
		t.Fatal("static demo password should not authenticate")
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
	if second.AdminEmail != DemoAdminEmail || second.AdminPass != "" {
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

	if len(hostsAfter) != len(hostsBefore) || len(hostsAfter) != 4 {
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

func TestSeedGeneratesDistinctEphemeralPasswords(t *testing.T) {
	ctx := context.Background()

	st1, auth1 := newTestSeed(t)
	first, err := Seed(ctx, st1, auth1)
	if err != nil {
		t.Fatalf("first seed: %v", err)
	}

	st2, auth2 := newTestSeed(t)
	second, err := Seed(ctx, st2, auth2)
	if err != nil {
		t.Fatalf("second seed: %v", err)
	}

	if len(first.AdminPass) < 16 || len(second.AdminPass) < 16 {
		t.Fatalf("ephemeral passwords too short: %q / %q", first.AdminPass, second.AdminPass)
	}
	if first.AdminPass == second.AdminPass {
		t.Fatal("two fresh seeds generated the same password")
	}
	if first.AdminPass == "vulnfrog-demo" || second.AdminPass == "vulnfrog-demo" {
		t.Fatal("seed used the static demo password")
	}
}

func TestSeedPopulatesFIMAndExternalLogStore(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)
	logs, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet log store: %v", err)
	}
	t.Cleanup(func() { _ = logs.Close() })

	result, err := Seed(ctx, st, authenticator, logs)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if !result.Seeded {
		t.Fatal("expected Seeded=true on first run")
	}

	hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	apiHost := hostByName(t, hosts, "prod-api-1")
	db01 := hostByName(t, hosts, "db-01")
	dbHost := hostByName(t, hosts, "prod-db-edge-2")
	workerHost := hostByName(t, hosts, "worker-edge-3")

	for _, tc := range []struct {
		host   models.Host
		kernel string
	}{
		{apiHost, "6.8.0-45-generic"},
		{dbHost, "6.8.0-45-generic"},
		{workerHost, "6.8.12-amd64"},
	} {
		snap, err := st.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, tc.host.ID)
		if err != nil {
			t.Fatalf("latest snapshot for %s: %v", tc.host.Hostname, err)
		}
		sensor := snap.Facts.RuntimeSensor
		if sensor == nil {
			t.Fatalf("%s missing runtime sensor", tc.host.Hostname)
		}
		if !sensor.Enabled || !sensor.Active || sensor.Mode != models.RuntimeModeCoreEBPF {
			t.Fatalf("%s runtime sensor = %+v, want active core_ebpf", tc.host.Hostname, sensor)
		}
		if sensor.KernelVersion != tc.kernel || !sensor.BTFAvailable || len(sensor.ProbesAttached) != 3 {
			t.Fatalf("%s runtime sensor kernel/btf/probes = %+v", tc.host.Hostname, sensor)
		}
		if tc.host.Kernel != tc.kernel {
			t.Fatalf("%s kernel = %q, want %q", tc.host.Hostname, tc.host.Kernel, tc.kernel)
		}
	}

	db01Snap, err := st.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, db01.ID)
	if err != nil {
		t.Fatalf("latest snapshot for db-01: %v", err)
	}
	if sensor := db01Snap.Facts.RuntimeSensor; sensor == nil {
		t.Fatal("db-01 missing runtime sensor")
	} else if sensor.Enabled || sensor.Active || sensor.Mode != models.RuntimeModeDisabled {
		t.Fatalf("db-01 runtime sensor = %+v, want disabled", sensor)
	}

	apiFindings := findingsFor(t, st, apiHost.ID)
	var ldFinding, sshFinding bool
	for _, finding := range apiFindings {
		switch {
		case finding.RuleID == analyzer.RuleFIMLdSoPreloadPresent:
			ldFinding = finding.Severity == models.SeverityCritical
		case finding.RuleID == analyzer.RuleFIMCriticalFileChanged && finding.Evidence["path"] == "/etc/ssh/sshd_config":
			sshFinding = true
		}
	}
	if !ldFinding {
		t.Fatalf("prod-api-1 missing critical %s finding: %+v", analyzer.RuleFIMLdSoPreloadPresent, apiFindings)
	}
	if !sshFinding {
		t.Fatalf("prod-api-1 missing %s for /etc/ssh/sshd_config: %+v", analyzer.RuleFIMCriticalFileChanged, apiFindings)
	}
	if !hasRule(apiFindings, analyzer.RuleLogsSSHBruteforce) {
		t.Fatalf("prod-api-1 missing %s finding: %+v", analyzer.RuleLogsSSHBruteforce, apiFindings)
	}

	apiDrift := driftEventsFor(t, st, apiHost.ID)
	if !hasDrift(apiDrift, "fim_modified", "/etc/ssh/sshd_config") {
		t.Fatalf("prod-api-1 missing fim_modified drift: %+v", apiDrift)
	}
	if !hasDrift(apiDrift, "fim_added", "/etc/ld.so.preload") {
		t.Fatalf("prod-api-1 missing fim_added drift: %+v", apiDrift)
	}

	if db01.PostureScore != 100 {
		t.Fatalf("db-01 posture = %d, want 100", db01.PostureScore)
	}
	if findings := findingsFor(t, st, db01.ID); len(findings) != 0 {
		t.Fatalf("db-01 findings = %d, want 0", len(findings))
	}
	if !hasOpenCategoryRule(apiFindings, models.CategoryRuntime, ebpf.RuleReverseShell) {
		t.Fatalf("prod-api-1 missing open %s runtime finding: %+v", ebpf.RuleReverseShell, apiFindings)
	}
	if !hasOpenCategoryRule(apiFindings, models.CategoryRuntime, ebpf.RuleCredentialAccess) {
		t.Fatalf("prod-api-1 missing open %s runtime finding: %+v", ebpf.RuleCredentialAccess, apiFindings)
	}
	dbFindings := findingsFor(t, st, dbHost.ID)
	if !hasOpenCategoryRule(dbFindings, models.CategoryRuntime, ebpf.RuleSuspiciousOutbound) {
		t.Fatalf("prod-db-edge-2 missing open %s runtime finding: %+v", ebpf.RuleSuspiciousOutbound, dbFindings)
	}
	if findings := findingsFor(t, st, workerHost.ID); countCategory(findings, models.CategoryRuntime) != 0 {
		t.Fatalf("worker-edge-3 runtime findings = %d, want 0", countCategory(findings, models.CategoryRuntime))
	}

	var apiRuntime *models.Finding
	for i := range apiFindings {
		if apiFindings[i].RuleID == ebpf.RuleReverseShell {
			apiRuntime = &apiFindings[i]
		}
	}
	if apiRuntime == nil {
		t.Fatalf("prod-api-1 missing %s runtime finding", ebpf.RuleReverseShell)
	}
	if want := analyzer.Fingerprint(apiHost.ID, ebpf.RuleReverseShell, "bash"); apiRuntime.Fingerprint != want {
		t.Fatalf("prod-api-1 runtime fingerprint = %q, want %q", apiRuntime.Fingerprint, want)
	}
	if apiRuntime.Service != "bash" || apiRuntime.SnapshotID != apiHost.LatestSnapshotID {
		t.Fatalf("prod-api-1 runtime finding service/snapshot = %+v", apiRuntime)
	}
	if !hasOpenCategoryRule(apiFindings, models.CategoryRuntime, ebpf.RuleCanaryAccess) {
		t.Fatalf("prod-api-1 missing open %s runtime finding: %+v", ebpf.RuleCanaryAccess, apiFindings)
	}
	if !hasOpenCategoryRule(apiFindings, models.CategoryRuntime, ebpf.RuleAgenticReconBurst) {
		t.Fatalf("prod-api-1 missing open %s runtime finding: %+v", ebpf.RuleAgenticReconBurst, apiFindings)
	}

	var dbRuntime *models.Finding
	for i := range dbFindings {
		if dbFindings[i].RuleID == ebpf.RuleSuspiciousOutbound {
			dbRuntime = &dbFindings[i]
		}
	}
	if dbRuntime == nil {
		t.Fatalf("prod-db-edge-2 missing %s runtime finding", ebpf.RuleSuspiciousOutbound)
	}
	if want := analyzer.Fingerprint(dbHost.ID, ebpf.RuleSuspiciousOutbound, "185.220.101.47:8443"); dbRuntime.Fingerprint != want {
		t.Fatalf("prod-db-edge-2 runtime fingerprint = %q, want %q", dbRuntime.Fingerprint, want)
	}
	if dbRuntime.Service != "postgres" || dbRuntime.Port != 8443 || dbRuntime.SnapshotID != dbHost.LatestSnapshotID {
		t.Fatalf("prod-db-edge-2 runtime finding service/port/snapshot = %+v", dbRuntime)
	}

	for _, host := range []models.Host{apiHost, dbHost, workerHost} {
		snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host.ID, 10)
		if err != nil {
			t.Fatalf("list %s snapshots: %v", host.Hostname, err)
		}
		if len(snaps) != 2 || snaps[0].Facts.RuntimeSensor == nil || snaps[1].Facts.RuntimeSensor == nil {
			t.Fatalf("%s runtime snapshots = %+v", host.Hostname, snaps)
		}
		curr, prev := snaps[0].Facts.RuntimeSensor, snaps[1].Facts.RuntimeSensor
		if !curr.UpdatedAt.After(prev.UpdatedAt) || curr.EventsCaptured <= prev.EventsCaptured {
			t.Fatalf("%s sensor did not advance: prev=%+v curr=%+v", host.Hostname, prev, curr)
		}
	}

	snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, db01.ID, 10)
	if err != nil {
		t.Fatalf("list db-01 snapshots: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("db-01 snapshots = %d, want 2", len(snaps))
	}
	if len(snaps[0].Facts.FIM) == 0 || len(snaps[1].Facts.FIM) == 0 {
		t.Fatalf("db-01 FIM not populated: prev=%d curr=%d", len(snaps[1].Facts.FIM), len(snaps[0].Facts.FIM))
	}
	if !reflect.DeepEqual(snaps[0].Facts.FIM, snaps[1].Facts.FIM) {
		t.Fatal("db-01 prev and curr FIM must be identical")
	}
	var ldClean bool
	for _, entry := range snaps[0].Facts.FIM {
		if entry.Path == "/etc/ld.so.preload" {
			ldClean = !entry.Exists && entry.MissingReason == "not_found"
		}
	}
	if !ldClean {
		t.Fatal("db-01 /etc/ld.so.preload must be absent with missing_reason=not_found")
	}

	query, err := logs.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Limit: 500})
	if err != nil {
		t.Fatalf("query log store: %v", err)
	}
	if query.Stats.TotalEvents <= 15 {
		t.Fatalf("log store total events = %d, want > 15", query.Stats.TotalEvents)
	}
	sources := map[string]bool{}
	for _, event := range query.Events {
		sources[event.Source] = true
	}
	for _, want := range []string{"auth", "firewall", "auditd", "fim", "ebpf", "audit"} {
		if !sources[want] {
			t.Fatalf("log store missing %q events, sources = %v", want, sources)
		}
	}

	auditQuery, err := logs.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "audit", Limit: 100})
	if err != nil {
		t.Fatalf("query audit events: %v", err)
	}
	if auditQuery.Total < 3 {
		t.Fatalf("audit log events = %d, want at least 3", auditQuery.Total)
	}
	for _, event := range auditQuery.Events {
		for _, field := range []string{"actor_type", "actor_id", "transport", "resource_type", "resource_id", "outcome"} {
			if event.Fields[field] == "" {
				t.Fatalf("audit event %s missing field %q: %+v", event.ID, field, event.Fields)
			}
		}
	}

	runtimeQuery, err := logs.Query(ctx, models.DefaultWorkspaceID, models.LogQuery{Source: "ebpf", Limit: 500})
	if err != nil {
		t.Fatalf("query runtime events: %v", err)
	}
	if runtimeQuery.Total < 4 {
		t.Fatalf("runtime log events = %d, want at least 4", runtimeQuery.Total)
	}
	runtimeRules := map[string]bool{}
	for _, event := range runtimeQuery.Events {
		if event.Source != "ebpf" {
			t.Fatalf("runtime event source = %q, want ebpf", event.Source)
		}
		runtimeRules[event.Fields["rule_id"]] = true
	}
	for _, want := range []string{ebpf.RuleReverseShell, ebpf.RuleCredentialAccess, ebpf.RuleSuspiciousOutbound} {
		if !runtimeRules[want] {
			t.Fatalf("runtime log store missing rule %q, rules = %v", want, runtimeRules)
		}
	}
	for _, want := range []string{"T1059.004", "T1003.008", "T1071"} {
		found := false
		for _, event := range runtimeQuery.Events {
			if event.Fields["mitre_technique"] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("runtime log store missing MITRE technique %q", want)
		}
	}
}

func TestSeedMaterializesInventoryPostureAndTriage(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)
	if _, err := Seed(ctx, st, authenticator); err != nil {
		t.Fatalf("seed: %v", err)
	}
	wid := models.DefaultWorkspaceID

	packages, err := st.SearchInventoryPackages(ctx, wid, store.InventoryFilter{})
	if err != nil {
		t.Fatalf("search inventory packages: %v", err)
	}
	sources := map[string]int{}
	for _, pkg := range packages {
		sources[pkg.Source]++
	}
	if sources["host"] == 0 || sources["container"] == 0 {
		t.Fatalf("inventory package sources = %+v, want host and container", sources)
	}

	containers, err := st.SearchInventoryContainers(ctx, wid, store.InventoryFilter{})
	if err != nil {
		t.Fatalf("search inventory containers: %v", err)
	}
	containerNames := map[string]bool{}
	for _, container := range containers {
		containerNames[container.Name] = true
	}
	for _, want := range []string{"api-gateway", "portainer-agent", "pg-exporter"} {
		if !containerNames[want] {
			t.Fatalf("inventory containers missing %q: %+v", want, containers)
		}
	}

	services, err := st.SearchInventoryServices(ctx, wid, store.InventoryFilter{})
	if err != nil {
		t.Fatalf("search inventory services: %v", err)
	}
	serviceUnits := map[string]bool{}
	for _, service := range services {
		serviceUnits[service.UnitName] = true
	}
	for _, want := range []string{"ssh.service", "nginx.service", "docker.service", "postgresql.service"} {
		if !serviceUnits[want] {
			t.Fatalf("inventory services missing %q: %+v", want, services)
		}
	}

	points, err := st.ListPostureHistory(ctx, wid, time.Time{}, 0)
	if err != nil {
		t.Fatalf("list posture history: %v", err)
	}
	if len(points) != 14 {
		t.Fatalf("posture history points = %d, want 14", len(points))
	}
	for i := 1; i < len(points); i++ {
		if !points[i].RecordedAt.After(points[i-1].RecordedAt) {
			t.Fatalf("posture history not chronological at %d: %v then %v", i, points[i-1].RecordedAt, points[i].RecordedAt)
		}
	}

	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	openFindings, err := st.ListFindings(ctx, wid, store.FindingFilter{Status: models.FindingStatusOpen})
	if err != nil {
		t.Fatalf("list open findings: %v", err)
	}
	counts := analyzer.CountOpenFindings(openFindings)
	online, scoreTotal, toxic := 0, 0, 0
	for _, host := range hosts {
		scoreTotal += host.PostureScore
		if host.Status == models.HostStatusOnline {
			online++
		}
	}
	for _, finding := range openFindings {
		if finding.Category == models.CategoryToxicCombo {
			toxic++
		}
	}
	latest := points[len(points)-1]
	if latest.PostureScore != scoreTotal/len(hosts) {
		t.Fatalf("latest posture = %d, want fleet average %d", latest.PostureScore, scoreTotal/len(hosts))
	}
	if latest.CriticalCount != counts.Critical || latest.HighCount != counts.High || latest.MediumCount != counts.Medium || latest.LowCount != counts.Low {
		t.Fatalf("latest finding counts = %+v, want %+v", latest, counts)
	}
	if latest.HostsOnline != online || latest.HostsTotal != len(hosts) || latest.ToxicCount != toxic {
		t.Fatalf("latest fleet counts = %+v, want online=%d total=%d toxic=%d", latest, online, len(hosts), toxic)
	}

	inputs := make([]analyzer.TriageHostInput, 0, len(hosts))
	for _, host := range hosts {
		snap, err := st.GetLatestSnapshot(ctx, wid, host.ID)
		if err != nil {
			t.Fatalf("latest snapshot for %s: %v", host.Hostname, err)
		}
		inputs = append(inputs, analyzer.TriageHostInput{Host: host, Snapshot: snap})
	}

	transport := &blockingTransport{}
	engine := analyzer.NewTriageEngine(analyzer.TriageOptions{
		DemoFixtures: analyzer.DefaultDemoAdvisories(),
		OfflineOnly:  true,
		HTTPClient:   &http.Client{Transport: transport},
	})

	cases := []struct {
		cve      string
		hostname string
		verdict  models.TriageVerdict
	}{
		{"CVE-2024-6387", "prod-api-1", models.VerdictExploitableNow},
		{"CVE-2024-6387", "prod-db-edge-2", models.VerdictNotAffected},
		{"CVE-2024-3094", "prod-api-1", models.VerdictNotAffected},
		{"CVE-2024-3094", "prod-db-edge-2", models.VerdictPresentMitigated},
		{"CVE-2024-21626", "prod-api-1", models.VerdictInternalOnly},
		{"CVE-2024-21626", "prod-db-edge-2", models.VerdictNotAffected},
	}
	for _, tc := range cases {
		resp, err := engine.Evaluate(ctx, models.TriageRequest{CVEID: tc.cve}, inputs)
		if err != nil {
			t.Fatalf("triage %s: %v", tc.cve, err)
		}
		var result *models.TriageHostResult
		for i := range resp.Hosts {
			if resp.Hosts[i].Hostname == tc.hostname {
				result = &resp.Hosts[i]
				break
			}
		}
		if result == nil {
			t.Fatalf("triage %s missing host %s", tc.cve, tc.hostname)
		}
		if result.Verdict != tc.verdict {
			t.Fatalf("triage %s on %s = %s, want %s (%v)", tc.cve, tc.hostname, result.Verdict, tc.verdict, result.Reasons)
		}
		if tc.cve == "CVE-2024-21626" && tc.hostname == "prod-api-1" {
			amplifiers := map[string]bool{}
			for _, amplifier := range result.Amplifiers {
				amplifiers[amplifier] = true
			}
			for _, want := range []string{"kev", "high_epss"} {
				if !amplifiers[want] {
					t.Fatalf("triage CVE-2024-21626 amplifiers = %v, want %s", result.Amplifiers, want)
				}
			}
		}
	}
	if transport.calls.Load() != 0 {
		t.Fatalf("triage made %d network calls in offline demo mode", transport.calls.Load())
	}
}

func TestDemoDriftedAgentVersionMatchesPreviousRelease(t *testing.T) {
	original := version.Version
	t.Cleanup(func() { version.Version = original })

	version.Version = "0.13.0"
	if got := demoDriftedAgentVersion(); got != "0.12.1" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.12.1", got)
	}

	version.Version = "0.12.1"
	if got := demoDriftedAgentVersion(); got != "0.12.0" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.12.0", got)
	}

	version.Version = "0.12.0"
	if got := demoDriftedAgentVersion(); got != "0.11.3" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.11.3", got)
	}

	version.Version = "0.11.3"
	if got := demoDriftedAgentVersion(); got != "0.11.2" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.11.2", got)
	}

	version.Version = "0.11.2"
	if got := demoDriftedAgentVersion(); got != "0.11.1" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.11.1", got)
	}

	version.Version = "0.11.1"
	if got := demoDriftedAgentVersion(); got != "0.11.0" {
		t.Fatalf("demoDriftedAgentVersion() = %q, want 0.11.0", got)
	}

	version.Version = "9.9.9"
	if got := demoDriftedAgentVersion(); got != "0.12.1" {
		t.Fatalf("demoDriftedAgentVersion() default = %q, want 0.12.1", got)
	}
}

func TestSeedEmitsStaleLibraryFindingAndAttackPaths(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)
	if _, err := Seed(ctx, st, authenticator); err != nil {
		t.Fatalf("seed: %v", err)
	}
	wid := models.DefaultWorkspaceID

	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	apiHost := hostByName(t, hosts, "prod-api-1")
	db01Host := hostByName(t, hosts, "db-01")

	apiFindings := findingsFor(t, st, apiHost.ID)
	var stale *models.Finding
	for i := range apiFindings {
		if apiFindings[i].RuleID == analyzer.RuleServiceNeedsRestart && apiFindings[i].Status == models.FindingStatusOpen {
			stale = &apiFindings[i]
		}
	}
	if stale == nil {
		t.Fatalf("prod-api-1 missing open %s finding: %+v", analyzer.RuleServiceNeedsRestart, apiFindings)
	}
	if stale.Severity != models.SeverityHigh || stale.Category != models.CategoryExposure {
		t.Fatalf("stale finding severity/category = %s/%s, want high/exposure", stale.Severity, stale.Category)
	}
	if stale.Service != "nginx" || stale.Port != 80 {
		t.Fatalf("stale finding service/port = %q/%d, want nginx/80", stale.Service, stale.Port)
	}
	if exposed, _ := stale.Evidence["public_exposed"].(bool); !exposed {
		t.Fatalf("stale finding public_exposed = %v, want true", stale.Evidence["public_exposed"])
	}
	libs, _ := stale.Evidence["deleted_libs"].([]any)
	if len(libs) != 2 {
		t.Fatalf("stale finding deleted_libs = %v, want 2", stale.Evidence["deleted_libs"])
	}

	apiSnap, err := st.GetLatestSnapshot(ctx, wid, apiHost.ID)
	if err != nil {
		t.Fatalf("prod-api-1 latest snapshot: %v", err)
	}
	paths := analyzer.BuildAttackPaths(wid, []analyzer.GraphHostInput{{
		Host: apiHost, Snapshot: apiSnap, Findings: apiFindings,
	}}, analyzer.AttackPathFilter{}, analyzer.GraphOptions{})
	kinds := map[string]bool{}
	for _, path := range paths.Paths {
		kinds[path.Kind] = true
	}
	for _, want := range []string{models.AttackPathStaleLibrary, models.AttackPathInternetCVE, models.AttackPathActiveIntrusion} {
		if !kinds[want] {
			t.Fatalf("prod-api-1 attack paths missing %s: %+v", want, paths.Paths)
		}
	}
	if paths.TotalPaths < 3 {
		t.Fatalf("prod-api-1 total attack paths = %d, want at least 3", paths.TotalPaths)
	}

	if db01Host.PostureScore != 100 {
		t.Fatalf("db-01 posture = %d, want 100", db01Host.PostureScore)
	}
	if db01Findings := findingsFor(t, st, db01Host.ID); len(db01Findings) != 0 {
		t.Fatalf("db-01 findings = %d, want 0", len(db01Findings))
	}
	db01Snap, err := st.GetLatestSnapshot(ctx, wid, db01Host.ID)
	if err != nil {
		t.Fatalf("db-01 latest snapshot: %v", err)
	}
	db01Paths := analyzer.BuildAttackPaths(wid, []analyzer.GraphHostInput{{
		Host: db01Host, Snapshot: db01Snap,
	}}, analyzer.AttackPathFilter{}, analyzer.GraphOptions{})
	if db01Paths.TotalPaths != 0 {
		t.Fatalf("db-01 attack paths = %d, want 0: %+v", db01Paths.TotalPaths, db01Paths.Paths)
	}
}

func TestSeedSnapshotsCarryCompleteCollectorReports(t *testing.T) {
	ctx := context.Background()
	st, authenticator := newTestSeed(t)
	if _, err := Seed(ctx, st, authenticator); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if len(demoCollectorNames) != 13 {
		t.Fatalf("demo collector names = %d, want 13", len(demoCollectorNames))
	}

	hosts, err := st.ListHosts(ctx, models.DefaultWorkspaceID)
	if err != nil {
		t.Fatalf("list hosts: %v", err)
	}
	for _, host := range hosts {
		snaps, err := st.ListHostSnapshots(ctx, models.DefaultWorkspaceID, host.ID, 10)
		if err != nil {
			t.Fatalf("list snapshots for %s: %v", host.Hostname, err)
		}
		if len(snaps) != 2 {
			t.Fatalf("%s snapshots = %d, want 2", host.Hostname, len(snaps))
		}
		for _, snap := range snaps {
			if len(snap.Facts.CollectorReports) != len(demoCollectorNames) {
				t.Fatalf("%s collector reports = %d, want %d", host.Hostname, len(snap.Facts.CollectorReports), len(demoCollectorNames))
			}
			for _, name := range demoCollectorNames {
				report, ok := snap.Facts.CollectorReports[name]
				if !ok {
					t.Fatalf("%s collector report %q missing", host.Hostname, name)
				}
				if report.Status != models.CollectorStatusComplete || !report.Authoritative {
					t.Fatalf("%s collector report %q = %+v, want complete/authoritative", host.Hostname, name, report)
				}
				if report.CollectedAt.IsZero() {
					t.Fatalf("%s collector report %q missing collected_at", host.Hostname, name)
				}
			}
		}
	}

	db01 := hostByName(t, hosts, "db-01")
	if db01.PostureScore != 100 {
		t.Fatalf("db-01 posture = %d, want 100", db01.PostureScore)
	}
	if findings := findingsFor(t, st, db01.ID); len(findings) != 0 {
		t.Fatalf("db-01 findings = %d, want 0", len(findings))
	}
	snap, err := st.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, db01.ID)
	if err != nil {
		t.Fatalf("db-01 latest snapshot: %v", err)
	}
	paths := analyzer.BuildAttackPaths(models.DefaultWorkspaceID, []analyzer.GraphHostInput{{
		Host: db01, Snapshot: snap,
	}}, analyzer.AttackPathFilter{}, analyzer.GraphOptions{})
	if paths.TotalPaths != 0 {
		t.Fatalf("db-01 attack paths = %d, want 0", paths.TotalPaths)
	}
}
