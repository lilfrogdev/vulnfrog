package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/mcp"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/service"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

var serviceTestDBTemplate = testdb.NewTemplate(func(path string) (io.Closer, error) { return sqlite.Open(path) })

func testCollectorReports(at time.Time) map[string]models.CollectorReport {
	names := []string{
		"host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
		"compliance", "packages", "tls", "container_packages", "stale_libraries", "loaded_libraries",
	}
	reports := make(map[string]models.CollectorReport, len(names))
	for _, name := range names {
		reports[name] = models.CollectorReport{Status: models.CollectorStatusComplete, CollectedAt: at, Authoritative: true}
	}
	return reports
}

func seedServiceTestFleet(ctx context.Context, st store.Store, authenticator *auth.LocalAdminAuth, _ logstore.LogStore) (string, error) {
	const wid = models.DefaultWorkspaceID
	_, rawKey, err := authenticator.CreateAPIKey(ctx, wid, "service-test-admin", []string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}, nil)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	prevAt := now.Add(-6 * time.Hour)

	metaA := models.HostMetadata{
		Hostname: "prod-api-1", OS: "linux", Distro: "Ubuntu", DistroVersion: "24.04.1 LTS",
		Kernel: "6.8.0-45-generic", Arch: "amd64", UptimeSeconds: 1382400,
		IPs: []string{"203.0.113.41", "10.0.1.10"}, AgentVersion: "0.14.0",
	}
	port22A := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 912, Process: "sshd", User: "root", Public: true}
	port443A := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 1205, Process: "nginx", User: "www-data", Public: true}
	rule22A := models.FirewallRule{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "0.0.0.0/0"}
	rule443A := models.FirewallRule{Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", From: "0.0.0.0/0"}
	factsA := models.SnapshotFacts{
		Host:  metaA,
		Ports: []models.ListeningSocket{port22A, port443A},
		Firewall: models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow",
			Rules: []models.FirewallRule{rule22A, rule443A},
		},
		SSH: models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", MaxAuthTries: 6,
			X11Forwarding: "no", ConfigFiles: []string{"/etc/ssh/sshd_config"},
		},
		Docker: models.DockerPosture{Available: true, Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{
			{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.2", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "openssl", Version: "3.0.13-0ubuntu3.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		TLSCerts: []models.TLSCertInfo{{
			Source: "probe", Target: "api.acme-prod.dev:443", Subject: "CN=api.acme-prod.dev",
			Issuer: "Let's Encrypt R3", NotBefore: now.Add(-85 * 24 * time.Hour), NotAfter: now.Add(5 * 24 * time.Hour),
			DaysRemaining: 5, TLSVersion: "TLS 1.3",
		}},
		Processes: []models.ProcessInfo{
			{PID: 912, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
			{PID: 1205, PPID: 1, User: "www-data", Comm: "nginx", Args: "nginx: master process"},
		},
		Services: []models.ServiceInfo{
			{Unit: "ssh.service", ActiveState: "active", SubState: "running", Description: "OpenBSD Secure Shell server", PID: 912, Process: "sshd", User: "root"},
			{Unit: "nginx.service", ActiveState: "active", SubState: "running", Description: "A high performance web server", PID: 1205, Process: "nginx", User: "www-data"},
		},
		Compliance: &models.CompliancePosture{
			FIPSEnabled: false, CryptoPolicy: "DEFAULT", AuditdActive: false, MACFramework: "apparmor",
			MACMode: "enforcing", PassMaxDays: 99999, PassMinLen: 8, TimeSyncActive: true,
			AutoUpdatesEnabled: false, FapolicydMode: "absent",
		},
		FIM: []models.FIMEntry{{
			Path: "/etc/ssh/sshd_config", SHA256: "a7c9c6f20a11bc5855b4704e409fa35defe2f38b503cfdea1b344b693b7bb0c0",
			Size: 3142, Mode: "0600", UID: 0, GID: 0, ModTime: now.Add(-21 * 24 * time.Hour), Exists: true,
		}},
		RuntimeSensor: &models.RuntimeSensorStatus{
			Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, KernelVersion: metaA.Kernel,
			BTFAvailable: true, ProbesAttached: []string{"sched/sched_process_exec"}, EventsCaptured: 48210,
			UpdatedAt: now.Add(-4 * time.Minute),
		},
		SnapshotMode:     models.SnapshotModeFull,
		CollectorReports: testCollectorReports(now),
	}
	prevFactsA := factsA
	prevFactsA.Ports = []models.ListeningSocket{port22A}
	prevFactsA.Firewall.Rules = []models.FirewallRule{rule22A}
	prevFactsA.CollectorReports = testCollectorReports(prevAt)

	metaB := models.HostMetadata{
		Hostname: "prod-db-2", OS: "linux", Distro: "Ubuntu", DistroVersion: "22.04.5 LTS",
		Kernel: "6.8.0-45-generic", Arch: "amd64", UptimeSeconds: 2419200,
		IPs: []string{"198.51.100.22", "10.0.1.24"}, AgentVersion: "0.14.0",
	}
	port22B := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 733, Process: "sshd", User: "root", Public: true}
	port5432B := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 1811, Process: "postgres", User: "postgres", Public: true}
	rule22B := models.FirewallRule{Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", From: "0.0.0.0/0"}
	rule5432B := models.FirewallRule{Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", From: "0.0.0.0/0"}
	factsB := models.SnapshotFacts{
		Host:  metaB,
		Ports: []models.ListeningSocket{port22B, port5432B},
		Firewall: models.FirewallPosture{
			Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow",
			Rules: []models.FirewallRule{rule22B, rule5432B},
		},
		SSH: models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", MaxAuthTries: 3,
			X11Forwarding: "no", ConfigFiles: []string{"/etc/ssh/sshd_config"},
		},
		Docker: models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages: []models.PackageInfo{
			{Name: "postgresql-15", Version: "15.6-0ubuntu0.22.04.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
			{Name: "openssl", Version: "3.0.13-0ubuntu3.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"},
		},
		TLSCerts: []models.TLSCertInfo{{
			Source: "probe", Target: "prod-db-2:5432", Subject: "CN=prod-db-2",
			Issuer: "CN=Vulnfrog Internal CA", NotBefore: now.Add(-275 * 24 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
			DaysRemaining: 90, TLSVersion: "TLS 1.3",
		}},
		Processes: []models.ProcessInfo{
			{PID: 733, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
			{PID: 1811, PPID: 1, User: "postgres", Comm: "postgres", Args: "/usr/lib/postgresql/15/bin/postgres"},
		},
		Services: []models.ServiceInfo{
			{Unit: "ssh.service", ActiveState: "active", SubState: "running", Description: "OpenBSD Secure Shell server", PID: 733, Process: "sshd", User: "root"},
			{Unit: "postgresql.service", ActiveState: "active", SubState: "running", Description: "PostgreSQL RDBMS", PID: 1811, Process: "postgres", User: "postgres"},
		},
		Compliance: &models.CompliancePosture{
			FIPSEnabled: false, CryptoPolicy: "DEFAULT", AuditdActive: true, AuditRuleCount: 18,
			MACFramework: "apparmor", MACMode: "enforcing", PassMaxDays: 90, PassMinLen: 14,
			TimeSyncActive: false, AutoUpdatesEnabled: true, FapolicydMode: "absent",
		},
		FIM: []models.FIMEntry{{
			Path: "/etc/passwd", SHA256: "0d6be69b264717f2dd33652e212b173104b4a647b7c11ae72e9885f11cd312fb",
			Size: 2841, Mode: "0644", UID: 0, GID: 0, ModTime: now.Add(-58 * 24 * time.Hour), Exists: true,
		}},
		RuntimeSensor: &models.RuntimeSensorStatus{
			Enabled: true, Active: true, Mode: models.RuntimeModeCoreEBPF, KernelVersion: metaB.Kernel,
			BTFAvailable: true, ProbesAttached: []string{"sched/sched_process_exec"}, EventsCaptured: 31450,
			UpdatedAt: now.Add(-3 * time.Minute),
		},
		SnapshotMode:     models.SnapshotModeFull,
		CollectorReports: testCollectorReports(now),
	}
	prevFactsB := factsB
	prevFactsB.Ports = []models.ListeningSocket{port22B, {Protocol: "tcp", BindAddress: "127.0.0.1", Port: 5432, PID: 1811, Process: "postgres", User: "postgres", Public: false}}
	prevFactsB.Firewall.Rules = []models.FirewallRule{rule22B}
	prevFactsB.CollectorReports = testCollectorReports(prevAt)

	hostA := models.Host{
		ID: "hst_test_prod_api_1", WorkspaceID: wid, Hostname: metaA.Hostname, OS: metaA.OS,
		Distro: metaA.Distro, DistroVersion: metaA.DistroVersion, Kernel: metaA.Kernel, Arch: metaA.Arch,
		UptimeSeconds: metaA.UptimeSeconds, IPs: metaA.IPs, AgentVersion: metaA.AgentVersion,
		Tags: map[string]string{"env": "prod", "role": "api"}, Status: models.HostStatusOnline,
		CreatedAt: now.Add(-45 * 24 * time.Hour), LastHeartbeatAt: now, LastSnapshotAt: &now,
	}
	hostB := models.Host{
		ID: "hst_test_prod_db_2", WorkspaceID: wid, Hostname: metaB.Hostname, OS: metaB.OS,
		Distro: metaB.Distro, DistroVersion: metaB.DistroVersion, Kernel: metaB.Kernel, Arch: metaB.Arch,
		UptimeSeconds: metaB.UptimeSeconds, IPs: metaB.IPs, AgentVersion: metaB.AgentVersion,
		Tags: map[string]string{"env": "prod", "role": "database"}, Status: models.HostStatusOnline,
		CreatedAt: now.Add(-63 * 24 * time.Hour), LastHeartbeatAt: now, LastSnapshotAt: &now,
	}

	finding := func(id, fingerprint, ruleID, title string, category models.FindingCategory, severity models.Severity, port int, service string) models.Finding {
		return models.Finding{
			ID: id, WorkspaceID: wid, Fingerprint: fingerprint, RuleID: ruleID,
			Category: category, Severity: severity, Status: models.FindingStatusOpen,
			Title: title, Description: title, Remediation: "Apply the documented remediation.",
			Port: port, Service: service,
		}
	}
	findingsA := []models.Finding{
		finding("fnd_test_cve_6387", "fp_test_cve_6387", "cve.critical", "OpenSSH regreSSHion remote code execution", models.CategoryCVE, models.SeverityCritical, 22, "sshd"),
		finding("fnd_test_cve_5535", "fp_test_cve_5535", "cve.high", "OpenSSL SSL_select_next_proto buffer overread", models.CategoryCVE, models.SeverityHigh, 443, "nginx"),
		finding("fnd_test_exp_ssh", "fp_test_exp_ssh", "exposure.ssh", "Public SSH exposed to the internet", models.CategoryExposure, models.SeverityHigh, 22, "sshd"),
		finding("fnd_test_ssh_root", "fp_test_ssh_root", "ssh.root_login", "SSH root password login enabled", models.CategorySSH, models.SeverityHigh, 22, "sshd"),
		finding("fnd_test_toxic_ssh", "fp_test_toxic_ssh", "toxic.ssh_root_public", "Public SSH with root password login", models.CategoryToxicCombo, models.SeverityCritical, 22, "sshd"),
		finding("fnd_test_comp_auditd", "fp_test_comp_auditd", "compliance.auditd", "Audit daemon is not active", models.CategoryCompliance, models.SeverityHigh, 0, ""),
		finding("fnd_test_fim_sshd", "fp_test_fim_sshd", "fim.sshd_config", "sshd_config checksum changed", models.CategoryFIM, models.SeverityMedium, 0, ""),
		finding("fnd_test_runtime_exec", "fp_test_runtime_exec", "runtime.suspicious_exec", "Suspicious shell exec with network tooling", models.CategoryRuntime, models.SeverityHigh, 0, "bash"),
		finding("fnd_test_logs_brute", "fp_test_logs_brute", "logs.ssh_bruteforce", "Repeated SSH authentication failures detected", models.CategoryLogs, models.SeverityHigh, 22, "sshd"),
	}
	findingsB := []models.Finding{
		finding("fnd_test_cve_7348", "fp_test_cve_7348", "cve.high", "PostgreSQL pg_dump TOCTOU race condition", models.CategoryCVE, models.SeverityHigh, 5432, "postgres"),
		finding("fnd_test_exp_pg", "fp_test_exp_pg", "exposure.database", "PostgreSQL exposed publicly on port 5432", models.CategoryExposure, models.SeverityHigh, 5432, "postgres"),
		finding("fnd_test_ssh_b", "fp_test_ssh_b", "ssh.hardening", "SSH hardening drift on database host", models.CategorySSH, models.SeverityMedium, 22, "sshd"),
		finding("fnd_test_comp_timesync", "fp_test_comp_timesync", "compliance.timesync", "Time synchronization is inactive", models.CategoryCompliance, models.SeverityMedium, 0, ""),
		finding("fnd_test_fim_passwd", "fp_test_fim_passwd", "fim.passwd", "Passwd file modified", models.CategoryFIM, models.SeverityMedium, 0, ""),
		finding("fnd_test_runtime_shell", "fp_test_runtime_shell", "runtime.reverse_shell", "Reverse shell behavior detected", models.CategoryRuntime, models.SeverityCritical, 0, "bash"),
	}

	seeds := []struct {
		host      models.Host
		prevAt    time.Time
		prevFacts models.SnapshotFacts
		facts     models.SnapshotFacts
		findings  []models.Finding
	}{
		{host: hostA, prevAt: prevAt, prevFacts: prevFactsA, facts: factsA, findings: findingsA},
		{host: hostB, prevAt: prevAt, prevFacts: prevFactsB, facts: factsB, findings: findingsB},
	}
	for _, seed := range seeds {
		seed.host.LatestSnapshotID = seed.host.ID + "_snap_curr"
		if err := st.UpsertHost(ctx, seed.host); err != nil {
			return "", err
		}
		if err := st.CreateSnapshot(ctx, models.Snapshot{
			ID: seed.host.ID + "_snap_prev", WorkspaceID: wid, HostID: seed.host.ID,
			CollectedAt: seed.prevAt, CreatedAt: seed.prevAt, Facts: seed.prevFacts,
		}); err != nil {
			return "", err
		}
		if err := st.CreateSnapshot(ctx, models.Snapshot{
			ID: seed.host.ID + "_snap_curr", WorkspaceID: wid, HostID: seed.host.ID,
			CollectedAt: now, CreatedAt: now, Facts: seed.facts,
		}); err != nil {
			return "", err
		}
		for i := range seed.findings {
			seed.findings[i].HostID = seed.host.ID
			seed.findings[i].Hostname = seed.host.Hostname
			seed.findings[i].SnapshotID = seed.host.LatestSnapshotID
		}
		if _, err := st.ReplaceHostFindings(ctx, wid, seed.host.ID, seed.findings, now); err != nil {
			return "", err
		}
		seed.host.PostureScore = analyzer.ComputePostureScore(seed.findings)
		seed.host.FindingCounts = analyzer.CountOpenFindings(seed.findings)
		if err := st.UpsertHost(ctx, seed.host); err != nil {
			return "", err
		}
	}
	drift := []models.DriftEvent{
		{
			ID: "drift_test_api_port_443", WorkspaceID: wid, HostID: hostA.ID, Hostname: hostA.Hostname,
			PrevSnapshotID: hostA.ID + "_snap_prev", CurrSnapshotID: hostA.ID + "_snap_curr",
			Kind: "port_opened", Severity: models.SeverityHigh, Title: "Public port 443 opened",
			Detail:    "nginx began listening on 0.0.0.0:443 and the firewall allows inbound access.",
			CreatedAt: now.Add(-4 * time.Minute),
		},
		{
			ID: "drift_test_db_port_5432", WorkspaceID: wid, HostID: hostB.ID, Hostname: hostB.Hostname,
			PrevSnapshotID: hostB.ID + "_snap_prev", CurrSnapshotID: hostB.ID + "_snap_curr",
			Kind: "port_exposed", Severity: models.SeverityHigh, Title: "PostgreSQL exposed publicly",
			Detail:    "postgres moved from loopback to 0.0.0.0 and the firewall allows inbound access.",
			CreatedAt: now.Add(-3 * time.Minute),
		},
	}
	if err := st.CreateDriftEvents(ctx, drift); err != nil {
		return "", err
	}
	return rawKey, nil
}

func BenchmarkFleetServiceGetOverview(b *testing.B) {
	ctx := context.Background()
	st, err := sqlite.Open("file:" + b.TempDir() + "/fleet.db")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })
	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	if _, err := seedServiceTestFleet(ctx, st, authenticator, nil); err != nil {
		b.Fatal(err)
	}
	fleet := service.New(service.Options{Store: st, DisableOSVNetwork: true}).Fleet
	principal := &auth.Principal{WorkspaceID: models.DefaultWorkspaceID, Permissions: []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermRuntimeRead, models.PermFIMRead}}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := fleet.GetOverview(ctx, principal.WorkspaceID, principal, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func callMCPToolJSON(t *testing.T, handler http.Handler, token, name string, args map[string]any) []byte {
	t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatalf("marshal mcp request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mcp %s HTTP %d: %s", name, rec.Code, rec.Body.String())
	}
	var rpc struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpc); err != nil {
		t.Fatalf("decode mcp rpc %s: %v", name, err)
	}
	if rpc.Error != nil {
		t.Fatalf("mcp %s rpc error %d: %s", name, rpc.Error.Code, rpc.Error.Message)
	}
	if rpc.Result.IsError || len(rpc.Result.Content) == 0 {
		t.Fatalf("mcp %s tool error: %+v", name, rpc.Result)
	}
	return []byte(rpc.Result.Content[0].Text)
}

func getRESTJSON(t *testing.T, handler http.Handler, token, path string) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s HTTP %d: %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func TestRESTAndMCPParityOverviewSurfaceHostDetailAndRBAC(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)

	ls, err := logstore.NewParquetStore(t.TempDir())
	if err != nil {
		t.Fatalf("open parquet: %v", err)
	}
	t.Cleanup(func() { _ = ls.Close() })

	authenticator := auth.NewLocalAdminAuth(st, "0123456789abcdef0123456789abcdef", false)
	rawKey, err := seedServiceTestFleet(ctx, st, authenticator, ls)
	if err != nil {
		t.Fatalf("seed test fleet: %v", err)
	}
	triage := analyzer.NewTriageEngine(analyzer.TriageOptions{
		StaticAdvisories: map[string]models.TriageAdvisory{
			"CVE-2024-6387": {ID: "CVE-2024-6387", Severity: models.SeverityCritical, Source: "static"},
		},
		OfflineOnly: true,
	})

	var apiSrv *api.Server
	mcpSrv := mcp.NewServer(mcp.Options{
		Store:             st,
		LogStore:          ls,
		Auth:              authenticator,
		Triage:            triage,
		BaseURL:           "http://127.0.0.1:8080",
		DisableOSVNetwork: true,
		AdvisoryHealth: func() service.AdvisoryHealth {
			return apiSrv.AdvisoryHealth()
		},
	})
	apiSrv = api.NewServer(api.Options{
		Store:             st,
		LogStore:          ls,
		Auth:              authenticator,
		Analyzer:          analyzer.New(nil),
		Triage:            triage,
		BaseURL:           "http://127.0.0.1:8080",
		DisableOSVNetwork: true,
		MCPHandler:        mcpSrv,
		DisableRateLimit:  true,
	})
	handler := apiSrv.Handler()

	// Overview parity including evidence_confidence.
	var restOverview, mcpOverview models.FleetOverview
	if err := json.Unmarshal(getRESTJSON(t, handler, rawKey, "/api/v1/overview"), &restOverview); err != nil {
		t.Fatalf("decode rest overview: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, rawKey, "get_fleet_overview", nil), &mcpOverview); err != nil {
		t.Fatalf("decode mcp overview: %v", err)
	}
	if restOverview.EvidenceConfidence == nil || mcpOverview.EvidenceConfidence == nil {
		t.Fatalf("evidence_confidence missing: rest=%v mcp=%v", restOverview.EvidenceConfidence, mcpOverview.EvidenceConfidence)
	}
	if restOverview.EvidenceConfidence.Level != models.EvidenceLevelHigh {
		t.Fatalf("evidence confidence level = %q, want high (%+v)", restOverview.EvidenceConfidence.Level, restOverview.EvidenceConfidence)
	}
	if !reflect.DeepEqual(restOverview, mcpOverview) {
		t.Fatalf("REST vs MCP overview mismatch:\nREST=%+v\nMCP=%+v", restOverview, mcpOverview)
	}

	// Attack surface parity (entries & ordering).
	var restSurf, mcpSurf struct {
		Entries []models.AttackSurfaceEntry `json:"entries"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, rawKey, "/api/v1/attack-surface"), &restSurf); err != nil {
		t.Fatalf("decode rest surface: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, rawKey, "get_attack_surface", nil), &mcpSurf); err != nil {
		t.Fatalf("decode mcp surface: %v", err)
	}
	if len(restSurf.Entries) == 0 || !reflect.DeepEqual(restSurf.Entries, mcpSurf.Entries) {
		t.Fatalf("REST vs MCP attack surface mismatch: rest=%d mcp=%d", len(restSurf.Entries), len(mcpSurf.Entries))
	}

	// Host detail & drift parity.
	hostID := restOverview.Hosts[0].ID
	var restDetail, mcpDetail api.HostDetailResponse
	if err := json.Unmarshal(getRESTJSON(t, handler, rawKey, "/api/v1/hosts/"+hostID), &restDetail); err != nil {
		t.Fatalf("decode rest host detail: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, rawKey, "get_host_detail", map[string]any{"host_id": hostID}), &mcpDetail); err != nil {
		t.Fatalf("decode mcp host detail: %v", err)
	}
	if !reflect.DeepEqual(restDetail, mcpDetail) {
		t.Fatalf("REST vs MCP host detail mismatch for %s", hostID)
	}

	// Findings parity with narrow RBAC (hosts:read + findings:read, without compliance/fim/runtime/logs).
	var adminFindings struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, rawKey, "/api/v1/findings?limit=100"), &adminFindings); err != nil {
		t.Fatalf("decode admin findings: %v", err)
	}
	hiddenCategories := map[models.FindingCategory]bool{
		models.CategoryCompliance: false,
		models.CategoryFIM:        false,
		models.CategoryRuntime:    false,
		models.CategoryLogs:       false,
	}
	wantRestricted := 0
	for _, f := range adminFindings.Findings {
		if _, hidden := hiddenCategories[f.Category]; hidden {
			hiddenCategories[f.Category] = true
		} else {
			wantRestricted++
		}
	}
	for cat, seen := range hiddenCategories {
		if !seen {
			t.Fatalf("unrestricted baseline missing category %q", cat)
		}
	}

	_, restrictedKey, err := authenticator.CreateAPIKey(ctx, models.DefaultWorkspaceID, "narrow-findings", []string{models.PermHostsRead, models.PermFindingsRead}, nil)
	if err != nil {
		t.Fatalf("create scoped key: %v", err)
	}
	var restAllRestricted, mcpAllRestricted struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, restrictedKey, "/api/v1/findings?limit=100"), &restAllRestricted); err != nil {
		t.Fatalf("decode full restricted rest findings: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, restrictedKey, "list_findings", map[string]any{"limit": 100}), &mcpAllRestricted); err != nil {
		t.Fatalf("decode full restricted mcp findings: %v", err)
	}
	if len(restAllRestricted.Findings) != wantRestricted || !reflect.DeepEqual(restAllRestricted.Findings, mcpAllRestricted.Findings) {
		t.Fatalf("full restricted findings mismatch: rest=%d mcp=%d want=%d", len(restAllRestricted.Findings), len(mcpAllRestricted.Findings), wantRestricted)
	}
	for _, f := range restAllRestricted.Findings {
		if _, hidden := hiddenCategories[f.Category]; hidden {
			t.Fatalf("restricted findings leaked category %q", f.Category)
		}
	}

	var restFindings, mcpFindings struct {
		Findings []models.Finding `json:"findings"`
	}
	if err := json.Unmarshal(getRESTJSON(t, handler, restrictedKey, "/api/v1/findings?limit=5"), &restFindings); err != nil {
		t.Fatalf("decode rest findings: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, restrictedKey, "list_findings", map[string]any{"limit": 5}), &mcpFindings); err != nil {
		t.Fatalf("decode mcp findings: %v", err)
	}
	if len(restFindings.Findings) != 5 || !reflect.DeepEqual(restFindings.Findings, mcpFindings.Findings) {
		t.Fatalf("REST vs MCP restricted findings mismatch: rest=%d mcp=%d", len(restFindings.Findings), len(mcpFindings.Findings))
	}
	for _, f := range restFindings.Findings {
		if _, hidden := hiddenCategories[f.Category]; hidden {
			t.Fatalf("restricted paginated findings leaked category %q", f.Category)
		}
	}

	// Hosts-only RBAC parity on overview & host detail.
	_, hostsOnlyKey, err := authenticator.CreateAPIKey(ctx, models.DefaultWorkspaceID, "hosts-only", []string{models.PermHostsRead}, nil)
	if err != nil {
		t.Fatalf("create hosts-only key: %v", err)
	}
	var restHostOnlyOv, mcpHostOnlyOv models.FleetOverview
	if err := json.Unmarshal(getRESTJSON(t, handler, hostsOnlyKey, "/api/v1/overview"), &restHostOnlyOv); err != nil {
		t.Fatalf("decode rest hosts-only overview: %v", err)
	}
	if err := json.Unmarshal(callMCPToolJSON(t, handler, hostsOnlyKey, "get_fleet_overview", nil), &mcpHostOnlyOv); err != nil {
		t.Fatalf("decode mcp hosts-only overview: %v", err)
	}
	if !reflect.DeepEqual(restHostOnlyOv, mcpHostOnlyOv) {
		t.Fatalf("REST vs MCP hosts-only overview mismatch:\nREST=%+v\nMCP=%+v", restHostOnlyOv, mcpHostOnlyOv)
	}
	if restHostOnlyOv.ExposedPortCount != 0 || len(restHostOnlyOv.TopToxicFindings) != 0 || len(restHostOnlyOv.RecentDrift) != 0 {
		t.Fatalf("hosts-only overview leaked protected sections: %+v", restHostOnlyOv)
	}
	if restHostOnlyOv.EvidenceConfidence != nil || mcpHostOnlyOv.EvidenceConfidence != nil {
		t.Fatalf("hosts-only overview must omit snapshot-dependent evidence_confidence: rest=%+v mcp=%+v", restHostOnlyOv.EvidenceConfidence, mcpHostOnlyOv.EvidenceConfidence)
	}
}

func TestComputeEvidenceConfidenceLevelsAndSignals(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-5 * time.Minute)
	stale := now.Add(-2 * time.Hour)

	empty := service.ComputeEvidenceConfidence(service.EvidenceInput{Now: now})
	if empty.Level != models.EvidenceLevelInsufficient || len(empty.Reasons) == 0 {
		t.Fatalf("empty fleet confidence = %+v, want insufficient", empty)
	}

	awaiting := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:   now,
		Hosts: []models.Host{{ID: "h1", Status: models.HostStatusAwaitingFirstSnapshot}},
	})
	if awaiting.Level != models.EvidenceLevelInsufficient || awaiting.AwaitingFirstSnapshot != 1 || awaiting.ObservedHosts != 0 {
		t.Fatalf("awaiting fleet confidence = %+v", awaiting)
	}

	healthy := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:   now,
		Hosts: []models.Host{{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent}},
		Snapshots: map[string]*models.Snapshot{"h1": {
			ID: "s1", CollectedAt: recent,
			Facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					"docker":   {Status: models.CollectorStatusUnsupported, Authoritative: false},
				},
			},
		}},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusAirgap},
	})
	if healthy.Level != models.EvidenceLevelHigh || len(healthy.Reasons) != 0 {
		t.Fatalf("healthy airgap confidence = %+v, want high", healthy)
	}

	degraded := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now: now,
		Hosts: []models.Host{
			{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent},
			{ID: "h2", LatestSnapshotID: "s2", LastSnapshotAt: &recent},
		},
		Snapshots: map[string]*models.Snapshot{
			"h1": {ID: "s1", CollectedAt: recent, Facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusUnavailable},
				},
				RuntimeSensor: &models.RuntimeSensorStatus{EventsDropped: 3, DeliveryDropped: 2},
			}},
			"h2": {ID: "s2", CollectedAt: recent},
		},
		JobStats: models.AnalysisJobStats{Pending: 2, OldestPendingSeconds: 45},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusFresh},
	})
	if degraded.CollectorGaps != 1 || degraded.RuntimeCaptureDropped != 3 || degraded.RuntimeDeliveryDropped != 2 || degraded.AnalysisPending != 2 {
		t.Fatalf("degraded signals = %+v", degraded)
	}
	if degraded.Level != models.EvidenceLevelLow {
		t.Fatalf("3 degraded signals level = %q, want low (%+v)", degraded.Level, degraded.Reasons)
	}

	singleGap := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now: now,
		Hosts: []models.Host{
			{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &stale},
			{ID: "h2", LatestSnapshotID: "s2", LastSnapshotAt: &recent},
		},
		Advisory: service.AdvisoryHealth{Status: models.AdvisoryStatusFresh},
	})
	if singleGap.Level != models.EvidenceLevelDegraded || singleGap.StaleHosts != 1 {
		t.Fatalf("single stale host confidence = %+v, want degraded", singleGap)
	}

	failedJob := service.ComputeEvidenceConfidence(service.EvidenceInput{
		Now:      now,
		Hosts:    []models.Host{{ID: "h1", LatestSnapshotID: "s1", LastSnapshotAt: &recent}},
		JobStats: models.AnalysisJobStats{Failed: 1},
	})
	if failedJob.Level != models.EvidenceLevelLow {
		t.Fatalf("failed job confidence = %+v, want low", failedJob)
	}

	if got := service.ComputePipelineEvidenceLevel(false, models.AnalysisJobStats{}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelLow {
		t.Fatalf("unready pipeline level = %q, want low", got)
	}
	if got := service.ComputePipelineEvidenceLevel(true, models.AnalysisJobStats{Pending: 1}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelDegraded {
		t.Fatalf("pending pipeline level = %q, want degraded", got)
	}
	if got := service.ComputePipelineEvidenceLevel(true, models.AnalysisJobStats{}, models.AdvisoryStatusFresh, 0, 0); got != models.EvidenceLevelHigh {
		t.Fatalf("healthy pipeline level = %q, want high", got)
	}
}

func TestFindingServiceGetFindingEnforcesCategoryRBAC(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)

	now := time.Now().UTC()
	if err := st.UpsertHost(ctx, models.Host{ID: "h1", WorkspaceID: models.DefaultWorkspaceID, Hostname: "srv-1", Status: models.HostStatusOnline, CreatedAt: now}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, models.DefaultWorkspaceID, "h1", []models.Finding{
		{ID: "f_fim", Fingerprint: "fp_fim", Category: models.CategoryFIM, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "FIM change"},
		{ID: "f_cve", Fingerprint: "fp_cve", Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "CVE"},
	}, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}

	svcs := service.New(service.Options{Store: st})
	narrow := &auth.Principal{WorkspaceID: models.DefaultWorkspaceID, Permissions: []string{models.PermFindingsRead}}
	if _, err := svcs.Finding.GetFinding(ctx, models.DefaultWorkspaceID, "f_fim", narrow); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("GetFinding FIM with findings:read only = %v, want ErrForbidden", err)
	}
	got, err := svcs.Finding.GetFinding(ctx, models.DefaultWorkspaceID, "f_cve", narrow)
	if err != nil || got.ID != "f_cve" {
		t.Fatalf("GetFinding CVE = %+v, %v", got, err)
	}
}

type snapshotCountingStore struct {
	store.Store
	latestSnapshotCalls int
}

func (c *snapshotCountingStore) GetLatestSnapshots(ctx context.Context, workspaceID string, hostIDs []string) (map[string]*models.Snapshot, error) {
	c.latestSnapshotCalls++
	return c.Store.GetLatestSnapshots(ctx, workspaceID, hostIDs)
}

func TestFindingServiceSQLRBACLimitPushdownAndSummaryFastPath(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)

	now := time.Now().UTC()
	const ws = models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{ID: "h1", WorkspaceID: ws, Hostname: "web-1", Status: models.HostStatusOnline, LatestSnapshotID: "snap1", LastSnapshotAt: &now, CreatedAt: now}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID:          "snap1",
		WorkspaceID: ws,
		HostID:      "h1",
		CollectedAt: now,
		CreatedAt:   now,
		Facts: models.SnapshotFacts{
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true, Process: "nginx"}},
		},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, ws, "h1", []models.Finding{
		{ID: "f_fim_crit", Fingerprint: "fp_fim", Category: models.CategoryFIM, Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Title: "FIM critical"},
		{ID: "f_cve_med", Fingerprint: "fp_cve", Category: models.CategoryCVE, Severity: models.SeverityMedium, Status: models.FindingStatusOpen, Title: "CVE medium"},
	}, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}

	wrapped := &snapshotCountingStore{Store: st}
	svcs := service.New(service.Options{Store: wrapped, Now: func() time.Time { return now }})

	// Narrow principal with Limit=1 must still receive the allowed CVE even though FIM has higher severity.
	narrow := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermFindingsRead}}
	items, err := svcs.Finding.ListFindings(ctx, ws, narrow, store.FindingFilter{Status: models.FindingStatusOpen, Limit: 1})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(items) != 1 || items[0].ID != "f_cve_med" {
		t.Fatalf("SQL RBAC pushdown with Limit=1 returned %+v, want [f_cve_med]", items)
	}

	// Overview and AttackSurface must serve from compact host summaries without reading snapshots.facts_json.
	admin := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead, models.PermComplianceRead, models.PermRuntimeRead, models.PermFIMRead}}
	ov, err := svcs.Fleet.GetOverview(ctx, ws, admin, nil)
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if ov.ExposedPortCount != 1 || wrapped.latestSnapshotCalls != 0 {
		t.Fatalf("GetOverview exposed=%d latestSnapshotCalls=%d, want 1 and 0", ov.ExposedPortCount, wrapped.latestSnapshotCalls)
	}
	surface, err := svcs.Fleet.GetAttackSurface(ctx, ws, admin, service.AttackSurfaceFilter{})
	if err != nil {
		t.Fatalf("GetAttackSurface: %v", err)
	}
	if len(surface) != 1 || surface[0].Port != 443 || wrapped.latestSnapshotCalls != 0 {
		t.Fatalf("GetAttackSurface len=%d latestSnapshotCalls=%d, want 1 and 0", len(surface), wrapped.latestSnapshotCalls)
	}
}

func TestOtherWorkspacesVisibilityHintsAndTokenIntersection(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC()

	for _, ws := range []models.Workspace{
		{ID: "ws_other", Name: "Other", CreatedAt: now},
		{ID: "ws_locked", Name: "Locked", CreatedAt: now},
		{ID: "ws_secret", Name: "Secret", CreatedAt: now},
	} {
		if err := st.EnsureWorkspace(ctx, ws); err != nil {
			t.Fatalf("ensure workspace %s: %v", ws.ID, err)
		}
	}
	for i := range 2 {
		if err := st.UpsertHost(ctx, models.Host{
			ID: "hst_other_" + string(rune('a'+i)), WorkspaceID: "ws_other", Hostname: "other-" + string(rune('a'+i)), Status: models.HostStatusOnline, CreatedAt: now,
		}); err != nil {
			t.Fatalf("seed other host: %v", err)
		}
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_secret", WorkspaceID: "ws_secret", Hostname: "secret-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed secret host: %v", err)
	}

	if err := st.CreateUser(ctx, models.User{
		ID: "usr_hint", WorkspaceID: models.DefaultWorkspaceID, Email: "hint@example.com", Role: models.SystemRoleMember,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	memberRole, err := st.GetWorkspaceRoleByName(ctx, models.DefaultWorkspaceID, models.SystemRoleMember)
	if err != nil {
		t.Fatalf("get member role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, models.DefaultWorkspaceID, "usr_hint", memberRole.ID); err != nil {
		t.Fatalf("add default member: %v", err)
	}
	viewerRole, err := st.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleViewer)
	if err != nil {
		t.Fatalf("get viewer role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_other", "usr_hint", viewerRole.ID); err != nil {
		t.Fatalf("add other viewer: %v", err)
	}
	if err := st.CreateWorkspaceRole(ctx, models.WorkspaceRole{
		ID: "rol_findings_only", WorkspaceID: "ws_locked", Name: "findings-only", Permissions: []string{models.PermFindingsRead},
	}); err != nil {
		t.Fatalf("create restricted role: %v", err)
	}
	if err := st.UpsertWorkspaceMember(ctx, "ws_locked", "usr_hint", "rol_findings_only"); err != nil {
		t.Fatalf("add locked member: %v", err)
	}

	p := &auth.Principal{
		UserID:        "usr_hint",
		WorkspaceID:   models.DefaultWorkspaceID,
		AllWorkspaces: true,
		Permissions:   models.AllPermissions(),
	}
	p.IndexPermissions()
	hints, err := service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, p)
	if err != nil {
		t.Fatalf("OtherWorkspaces: %v", err)
	}
	if len(hints) != 1 || hints[0].ID != "ws_other" || hints[0].Name != "Other" || hints[0].HostCount != 2 {
		t.Fatalf("hints = %+v, want only ws_other with 2 hosts", hints)
	}

	// Token downscope to hosts:read still excludes the role without hosts:read.
	pHostsOnly := *p
	pHostsOnly.TokenPermissions = []string{models.PermHostsRead}
	hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, &pHostsOnly)
	if err != nil || len(hints) != 1 || hints[0].ID != "ws_other" {
		t.Fatalf("hosts:read downscoped hints = %+v, %v", hints, err)
	}

	// Token permissions without hosts:read intersect every workspace role to empty.
	pFindingsOnly := *p
	pFindingsOnly.TokenPermissions = []string{models.PermFindingsRead}
	hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, &pFindingsOnly)
	if err != nil || hints != nil {
		t.Fatalf("findings-only downscoped hints = %+v, %v, want nil", hints, err)
	}

	// Non-multi-workspace principals and missing user IDs never enumerate workspaces.
	apiKey := *p
	apiKey.AllWorkspaces = false
	for _, principal := range []*auth.Principal{&apiKey, nil, {WorkspaceID: models.DefaultWorkspaceID, AllWorkspaces: true, Permissions: models.AllPermissions()}} {
		hints, err = service.OtherWorkspaces(ctx, st, models.DefaultWorkspaceID, principal)
		if err != nil || hints != nil {
			t.Fatalf("principal %+v hints = %+v, %v, want nil", principal, hints, err)
		}
	}
}

func TestGetOverviewWithOptionsTaggedDriftNotDropped(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	for _, host := range []models.Host{
		{ID: "hst_tagged", WorkspaceID: ws, Hostname: "tagged-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, Tags: map[string]string{"env": "prod"}, LastHeartbeatAt: now, CreatedAt: now},
		{ID: "hst_untagged", WorkspaceID: ws, Hostname: "untagged-1", OS: "linux", Distro: "Ubuntu", Status: models.HostStatusOnline, LastHeartbeatAt: now, CreatedAt: now},
	} {
		if err := st.UpsertHost(ctx, host); err != nil {
			t.Fatalf("seed host %s: %v", host.ID, err)
		}
	}
	events := make([]models.DriftEvent, 0, 72)
	for i := range 70 {
		events = append(events, models.DriftEvent{
			ID: "drift_untagged_" + string(rune('a'+i%26)) + string(rune('0'+i/26)), WorkspaceID: ws,
			HostID: "hst_untagged", Hostname: "untagged-1", Kind: "package_changed", Severity: models.SeverityLow,
			Title: "Package changed", Detail: "detail", CreatedAt: now.Add(-time.Duration(i) * time.Second),
		})
	}
	for i := range 2 {
		events = append(events, models.DriftEvent{
			ID: "drift_tagged_" + string(rune('a'+i)), WorkspaceID: ws,
			HostID: "hst_tagged", Hostname: "tagged-1", Kind: "package_changed", Severity: models.SeverityHigh,
			Title: "Tagged drift", Detail: "detail", CreatedAt: now.Add(-time.Duration(i+2) * time.Hour),
		})
	}
	if err := st.CreateDriftEvents(ctx, events); err != nil {
		t.Fatalf("seed drift: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	limit := 5
	ov, err := svcs.Fleet.GetOverviewWithOptions(ctx, ws, p, service.OverviewOptions{
		Tags:       map[string]string{"env": "prod"},
		DriftLimit: &limit,
	})
	if err != nil {
		t.Fatalf("GetOverviewWithOptions: %v", err)
	}
	if len(ov.RecentDrift) != 2 {
		t.Fatalf("tagged recent_drift = %d, want 2", len(ov.RecentDrift))
	}
	for _, d := range ov.RecentDrift {
		if d.HostID != "hst_tagged" {
			t.Errorf("tagged recent_drift host = %s, want hst_tagged", d.HostID)
		}
	}
}

func TestGetHostDetailWithOptionsExcludesResolvedAndBoundsFindings(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_opts", WorkspaceID: ws, Hostname: "opts-1", Status: models.HostStatusOnline,
		LatestSnapshotID: "snap_opts", LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_opts", WorkspaceID: ws, HostID: "hst_opts", CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "opts-1", OS: "linux", Distro: "Ubuntu"},
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}},
		},
	}); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	findings := []models.Finding{
		{ID: "fnd_opts_resolved", Fingerprint: "fp-opts-resolved", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityCritical, Status: models.FindingStatusOpen, Port: 443, Title: "Resolved"},
		{ID: "fnd_opts_high", Fingerprint: "fp-opts-high", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Port: 443, Title: "High"},
		{ID: "fnd_opts_low", Fingerprint: "fp-opts-low", RuleID: "exposure.test", Category: models.CategoryExposure, Severity: models.SeverityLow, Status: models.FindingStatusOpen, Port: 443, Title: "Low"},
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, "hst_opts", findings, now); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if _, _, err := st.ResolveFinding(ctx, ws, "fnd_opts_resolved", now.Add(time.Minute)); err != nil {
		t.Fatalf("resolve finding: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	detail, err := svcs.Host.GetHostDetailWithOptions(ctx, ws, "hst_opts", p, service.HostDetailOptions{
		ExcludeResolvedFindings: true,
		FindingLimit:            1,
	})
	if err != nil {
		t.Fatalf("GetHostDetailWithOptions: %v", err)
	}
	if len(detail.Findings) != 1 || detail.Findings[0].ID != "fnd_opts_high" {
		t.Fatalf("findings = %+v, want only fnd_opts_high", detail.Findings)
	}
	if len(detail.AttackSurface) != 1 {
		t.Fatalf("attack surface = %+v, want 1 entry", detail.AttackSurface)
	}
	ids := detail.AttackSurface[0].FindingIDs
	if len(ids) != 1 || ids[0] != "fnd_opts_high" {
		t.Errorf("attack surface finding_ids = %v, want [fnd_opts_high]", ids)
	}
}

func TestGetOverviewWithOptionsDriftLimits(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_drift", WorkspaceID: ws, Hostname: "drift-1", Status: models.HostStatusOnline,
		LatestSnapshotID: "snap_drift", LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed host: %v", err)
	}
	events := make([]models.DriftEvent, 0, 12)
	for i := range 12 {
		events = append(events, models.DriftEvent{
			ID: "drift_" + string(rune('a'+i)), WorkspaceID: ws, HostID: "hst_drift", Hostname: "drift-1",
			Kind: "package_changed", Severity: models.SeverityLow, Title: "Package changed", Detail: "detail", CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		})
	}
	if err := st.CreateDriftEvents(ctx, events); err != nil {
		t.Fatalf("seed drift: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})

	zero, three, negative := 0, 3, -2
	for _, tc := range []struct {
		name string
		opts service.OverviewOptions
		want int
	}{
		{"explicit zero", service.OverviewOptions{DriftLimit: &zero}, 0},
		{"negative treated as zero", service.OverviewOptions{DriftLimit: &negative}, 0},
		{"capped compact limit", service.OverviewOptions{DriftLimit: &three}, 3},
		{"default limit", service.OverviewOptions{}, 12},
	} {
		ov, err := svcs.Fleet.GetOverviewWithOptions(ctx, ws, p, tc.opts)
		if err != nil {
			t.Fatalf("%s: GetOverviewWithOptions: %v", tc.name, err)
		}
		if len(ov.RecentDrift) != tc.want {
			t.Errorf("%s: recent_drift len = %d, want %d", tc.name, len(ov.RecentDrift), tc.want)
		}
	}
}

func TestServiceFindingHostAndOverviewReflectWorkspaceSLAPolicy(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID

	policy := models.DefaultPolicy(ws)
	policy.SLADays = &models.SLAPolicy{KEV: 3, Critical: 10, High: 5, Medium: 20, Low: 30, DueSoon: 2}
	if err := st.UpsertPolicy(ctx, policy); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_sla", WorkspaceID: ws, Hostname: "sla-1", Status: models.HostStatusOnline,
		LatestSnapshotID: "snap_sla", LastHeartbeatAt: now, LastSnapshotAt: &now, CreatedAt: now,
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if err := st.CreateSnapshot(ctx, models.Snapshot{
		ID: "snap_sla", WorkspaceID: ws, HostID: "hst_sla", CollectedAt: now, CreatedAt: now,
		Facts: models.SnapshotFacts{
			Host:  models.HostMetadata{Hostname: "sla-1", OS: "linux", Distro: "Ubuntu"},
			Ports: []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true}},
		},
	}); err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	firstSeen := now.Add(-10 * 24 * time.Hour)
	if _, err := st.UpsertFindings(ctx, ws, "hst_sla", []models.Finding{{
		ID: "fnd_sla", Fingerprint: "fp-sla", RuleID: "exposure.test", Category: models.CategoryExposure,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Custom SLA finding",
		Controls: []string{"SC-7"}, FirstSeenAt: firstSeen, LastSeenAt: firstSeen,
	}}, firstSeen); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}

	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	svcs := service.New(service.Options{Store: st, Now: func() time.Time { return now }})
	wantDue := firstSeen.Add(5 * 24 * time.Hour)

	checkFinding := func(label string, finding models.Finding) {
		t.Helper()
		if finding.SLADays != 5 {
			t.Fatalf("%s SLADays = %d, want 5", label, finding.SLADays)
		}
		if finding.SLADueAt == nil || !finding.SLADueAt.Equal(wantDue) {
			t.Fatalf("%s SLADueAt = %v, want %v", label, finding.SLADueAt, wantDue)
		}
		if finding.SLAStatus != models.SLAStatusOverdue {
			t.Fatalf("%s SLAStatus = %q, want %q", label, finding.SLAStatus, models.SLAStatusOverdue)
		}
	}

	listed, err := svcs.Finding.ListFindings(ctx, ws, p, store.FindingFilter{HostID: "hst_sla"})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("ListFindings returned %d findings, want 1", len(listed))
	}
	checkFinding("ListFindings", listed[0])

	got, err := svcs.Finding.GetFinding(ctx, ws, "fnd_sla", p)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	checkFinding("GetFinding", *got)

	detail, err := svcs.Host.GetHostDetail(ctx, ws, "hst_sla", p)
	if err != nil {
		t.Fatalf("GetHostDetail: %v", err)
	}
	if len(detail.Findings) != 1 {
		t.Fatalf("GetHostDetail findings = %d, want 1", len(detail.Findings))
	}
	checkFinding("GetHostDetail", detail.Findings[0])

	overview, err := svcs.Fleet.GetOverview(ctx, ws, p, nil)
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if len(overview.TopToxicFindings) != 1 {
		t.Fatalf("TopToxicFindings = %d, want 1", len(overview.TopToxicFindings))
	}
	checkFinding("GetOverview", overview.TopToxicFindings[0])
}

type policyErrorStore struct {
	store.Store
	err error
}

func (s policyErrorStore) GetPolicy(context.Context, string) (*models.Policy, error) {
	return nil, s.err
}

func TestReconcileCompliancePolicyReconcilesCompliancePreservingOtherFindings(t *testing.T) {
	ctx := context.Background()
	ws := models.DefaultWorkspaceID
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	later := now.Add(2 * time.Hour)
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	const hostID = "hst_compliance"
	seedPolicyHost(t, ctx, st, hostID, policyHostCompliance, nil, now)
	mk := func(id, fp, ruleID string, category models.FindingCategory, severity models.Severity) models.Finding {
		return models.Finding{
			ID: id, Fingerprint: fp, RuleID: ruleID, Category: category, Severity: severity,
			Status: models.FindingStatusOpen, Title: id, Description: id, FirstSeenAt: now, LastSeenAt: now,
		}
	}
	findings := []models.Finding{
		mk("fnd_cve", "fp-cve", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh),
		mk("fnd_fim", "fp-fim", "fim.checksum", models.CategoryFIM, models.SeverityMedium),
		mk("fnd_logs", "fp-logs", analyzer.RuleLogsSSHBruteforce, models.CategoryLogs, models.SeverityHigh),
		mk("fnd_runtime", "fp-runtime", "runtime.suspicious_exec", models.CategoryRuntime, models.SeverityHigh),
		mk("fnd_fim_resolved", "fp-fim-resolved", "fim.checksum", models.CategoryFIM, models.SeverityMedium),
		mk("fnd_stale_compliance", "fp-stale-compliance", "compliance.auditd", models.CategoryCompliance, models.SeverityHigh),
	}
	for i := range findings {
		findings[i].WorkspaceID = ws
		findings[i].HostID = hostID
		findings[i].Hostname = hostID
		findings[i].SnapshotID = hostID + "_snap"
	}
	if _, err := st.ReplaceHostFindings(ctx, ws, hostID, findings, now); err != nil {
		t.Fatalf("replace findings: %v", err)
	}
	if _, _, err := st.ResolveFinding(ctx, ws, "fnd_fim_resolved", now.Add(time.Minute)); err != nil {
		t.Fatalf("resolve seed finding: %v", err)
	}
	next := models.DefaultPolicy(ws)
	next.ComplianceBaseline = models.BaselineFedRAMPHigh
	res, err := service.ReconcileCompliancePolicy(ctx, st, ws, next, service.PolicyReconcileOptions{
		Now: func() time.Time { return later },
	})
	if err != nil {
		t.Fatalf("reconcile compliance: %v", err)
	}
	if res.HostsScanned != 1 || res.HostsReconciled != 1 || len(res.Errors) != 0 {
		t.Fatalf("reconcile result = %+v", res)
	}
	rows, err := st.ListFindings(ctx, ws, store.FindingFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	byFP := make(map[string]models.Finding, len(rows))
	for _, row := range rows {
		byFP[row.Fingerprint] = row
	}
	for fp, want := range map[string]models.FindingStatus{
		"fp-cve":          models.FindingStatusOpen,
		"fp-fim":          models.FindingStatusOpen,
		"fp-logs":         models.FindingStatusOpen,
		"fp-runtime":      models.FindingStatusOpen,
		"fp-fim-resolved": models.FindingStatusResolved,
	} {
		got, ok := byFP[fp]
		if !ok || got.Status != want {
			t.Fatalf("preserved finding %s = %+v, want status %s", fp, got, want)
		}
		if !got.LastSeenAt.Equal(now) {
			t.Fatalf("preserved finding %s last_seen_at = %s, want original %s", fp, got.LastSeenAt, now)
		}
	}
	stale, ok := byFP["fp-stale-compliance"]
	if !ok || stale.Status != models.FindingStatusResolved {
		t.Fatalf("stale compliance finding = %+v, want resolved", stale)
	}
	fresh := false
	for _, row := range rows {
		if row.Category == models.CategoryCompliance && row.Status == models.FindingStatusOpen && row.Fingerprint != "fp-stale-compliance" {
			if !row.LastSeenAt.Equal(later) {
				t.Fatalf("fresh compliance finding last_seen_at = %s, want %s", row.LastSeenAt, later)
			}
			fresh = true
			break
		}
	}
	if !fresh {
		t.Fatal("expected freshly evaluated compliance findings")
	}
}

func TestServicePropagatesPolicyLoadErrors(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	now := time.Now().UTC().Truncate(time.Second)
	ws := models.DefaultWorkspaceID
	if err := st.UpsertHost(ctx, models.Host{
		ID: "hst_err", WorkspaceID: ws, Hostname: "err-1", Status: models.HostStatusOnline, CreatedAt: now,
	}); err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if _, err := st.UpsertFindings(ctx, ws, "hst_err", []models.Finding{{
		ID: "fnd_err", Fingerprint: "fp-err", RuleID: "exposure.test", Category: models.CategoryExposure,
		Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Title: "Policy error finding",
		Controls: []string{"SC-7"}, FirstSeenAt: now, LastSeenAt: now,
	}}, now); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}
	p := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead}}
	p.IndexPermissions()
	policyErr := errors.New("policy backend unavailable")
	svcs := service.New(service.Options{Store: policyErrorStore{Store: st, err: policyErr}, Now: func() time.Time { return now }})

	if _, err := svcs.Finding.ListFindings(ctx, ws, p, store.FindingFilter{}); !errors.Is(err, policyErr) {
		t.Fatalf("ListFindings error = %v, want policy error", err)
	}
	if _, err := svcs.Finding.GetFinding(ctx, ws, "fnd_err", p); !errors.Is(err, policyErr) {
		t.Fatalf("GetFinding error = %v, want policy error", err)
	}
	if _, err := svcs.Fleet.GetOverview(ctx, ws, p, nil); !errors.Is(err, policyErr) {
		t.Fatalf("GetOverview error = %v, want policy error", err)
	}
}

func TestR103FleetSurfaceMatchesHostEvidence(t *testing.T) {
	ctx := context.Background()
	st := testdb.OpenMemory(t, serviceTestDBTemplate, sqlite.Open)
	const ws = models.DefaultWorkspaceID
	admin := &auth.Principal{WorkspaceID: ws, Permissions: []string{models.PermHostsRead, models.PermFindingsRead, models.PermRuntimeRead}}
	wrapped := &snapshotCountingStore{Store: st}
	svcs := service.New(service.Options{Store: wrapped})
	now := time.Now().UTC()
	ingest := now.Add(-7 * time.Minute)
	for _, mode := range []string{"current", "missing pid", "ports", "firewall", "stale_libraries", "container pid", "future at ingest", "other service"} {
		t.Run(mode, func(t *testing.T) {
			host := models.Host{ID: "h-" + mode, WorkspaceID: ws, Hostname: "web", Status: models.HostStatusOnline, LatestSnapshotID: "s-" + mode, LastSnapshotAt: &ingest, CreatedAt: ingest}
			if err := st.UpsertHost(ctx, host); err != nil {
				t.Fatal(err)
			}
			facts := models.SnapshotFacts{
				EvidenceSchemaVersion: models.CurrentEvidenceSchemaVersion, CollectorReports: make(map[string]models.CollectorReport),
				Host:           models.HostMetadata{IPs: []string{"8.8.8.8"}},
				Ports:          []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Public: true, Process: "nginx", PID: 100}},
				Firewall:       models.FirewallPosture{Active: true, Backend: "ufw", DefaultInbound: "allow"},
				StaleLibraries: []models.StaleLibraryProcess{{PID: 100, Comm: "nginx", Service: "nginx.service", DeletedLibs: []string{"libssl.so.3"}}},
			}
			for _, col := range []string{"ports", "firewall", "stale_libraries", "host"} {
				at := ingest
				if mode == col {
					at = now.Add(-16 * time.Minute)
				}
				if mode == "future at ingest" && col == "stale_libraries" {
					at = now
				}
				facts.CollectorReports[col] = models.CollectorReport{Status: models.CollectorStatusComplete, Authoritative: true, CollectedAt: at, CoverageVersion: models.CurrentCoverageVersion}
			}
			switch mode {
			case "missing pid":
				facts.Ports[0].PID = 0
			case "container pid":
				facts.Processes = []models.ProcessInfo{{PID: 100, InContainerNS: true, NamespaceObserved: true}}
			case "other service":
				facts.StaleLibraries[0].PID, facts.StaleLibraries[0].Service = 200, "other.service"
			}
			snap := models.Snapshot{ID: host.LatestSnapshotID, WorkspaceID: ws, HostID: host.ID, CreatedAt: ingest, CollectedAt: ingest, Facts: facts}
			if err := st.CreateSnapshot(ctx, snap); err != nil {
				t.Fatal(err)
			}
			previous := models.Finding{ID: "f-" + mode, SnapshotID: "old", Fingerprint: "fp-" + mode, Service: "nginx", Port: 443, RuleID: analyzer.RuleServiceNeedsRestart, Category: models.CategoryExposure, Severity: models.SeverityHigh, Status: models.FindingStatusOpen, Evidence: map[string]any{"pids": []int{100}, "public_exposed": true, "comm": "nginx"}}
			if _, err := st.UpsertFindings(ctx, ws, host.ID, []models.Finding{previous}, ingest); err != nil {
				t.Fatal(err)
			}
			detail, err := svcs.Host.GetHostDetail(ctx, ws, host.ID, admin)
			if err != nil {
				t.Fatal(err)
			}
			fleet, err := svcs.Fleet.GetAttackSurface(ctx, ws, admin, service.AttackSurfaceFilter{HostID: host.ID})
			if err != nil || len(fleet) != 1 || !reflect.DeepEqual(detail.AttackSurface, fleet) || (fleet[0].FindingCount == 1) != (mode == "current") || wrapped.latestSnapshotCalls != 0 {
				t.Fatalf("host=%+v fleet=%+v calls=%d err=%v", detail.AttackSurface, fleet, wrapped.latestSnapshotCalls, err)
			}
		})
	}
}
