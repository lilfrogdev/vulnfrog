package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func v09RuntimeFindings(t *testing.T, env *testEnv) map[string]models.Finding {
	t.Helper()
	var out struct {
		Findings []models.Finding `json:"findings"`
	}
	resp := env.request(http.MethodGet, "/api/v1/findings?category=runtime&status=open", nil, "", &out)
	requireStatus(t, resp, http.StatusOK)
	byRule := make(map[string]models.Finding, len(out.Findings))
	for _, finding := range out.Findings {
		byRule[finding.RuleID] = finding
	}
	return byRule
}

func v09CreateScopedKey(t *testing.T, env *testEnv, name string, scopes []string) string {
	t.Helper()
	var out struct {
		RawKey string `json:"raw_key"`
	}
	resp := env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   name,
		"scopes": scopes,
	}, "", &out)
	requireStatus(t, resp, http.StatusCreated)
	if out.RawKey == "" {
		t.Fatalf("api key response missing raw_key: %+v", out)
	}
	return out.RawKey
}

func v09RuntimeBody(t *testing.T, events []models.RuntimeEvent) map[string]any {
	t.Helper()
	return map[string]any{"events": events}
}

func v09ReconEvents(uid uint32) []models.RuntimeEvent {
	commands := []string{"whoami", "id", "uname", "ip", "ifconfig", "ss"}
	events := make([]models.RuntimeEvent, 0, len(commands))
	for _, command := range commands {
		events = append(events, models.RuntimeEvent{
			Kind: models.RuntimeKindExec,
			UID:  uid,
			PID:  2000,
			Comm: command,
		})
	}
	return events
}

func TestCryptoPostureEndpoint(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	facts := testSnapshotFacts()
	facts.Compliance = &models.CompliancePosture{
		FIPSEnabled:      true,
		CryptoPolicy:     "FIPS",
		SSHKexAlgorithms: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
		SSHPQCKex:        true,
	}
	facts.TLSCerts = []models.TLSCertInfo{
		{
			Source:         "probe",
			Target:         "10.0.0.5:443",
			TLSVersion:     "TLS 1.3",
			CipherSuite:    "TLS_AES_128_GCM_SHA256",
			KeyExchange:    "X25519MLKEM768",
			PQCKeyExchange: true,
			PublicKeyAlgo:  "ECDSA",
			PublicKeyBits:  256,
			SignatureAlgo:  "SHA256",
		},
		{
			Source:        "probe",
			Target:        "10.0.0.5:8443",
			TLSVersion:    "TLS 1.1",
			CipherSuite:   "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
			KeyExchange:   "ECDHE",
			PublicKeyAlgo: "RSA",
			PublicKeyBits: 1024,
			SignatureAlgo: "SHA1",
		},
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         facts,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var posture models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto", nil, "", &posture)
	requireStatus(t, resp, http.StatusOK)
	if posture.TLSEndpointsTotal != 2 || posture.TLSPQCEnabled != 1 || posture.TLSLegacyCount != 1 || posture.WeakCertCount != 1 {
		t.Fatalf("unexpected TLS crypto posture: %+v", posture)
	}
	if posture.SSHTotalHosts != 1 || posture.SSHPQCHosts != 1 {
		t.Fatalf("unexpected SSH crypto posture: %+v", posture)
	}
	if posture.PQCReadinessPct != 66.7 {
		t.Fatalf("pqc readiness = %v, want 66.7", posture.PQCReadinessPct)
	}
	if posture.KEXReady.Ready != 0 || posture.KEXReady.Assessed != 1 || posture.KEXReady.Unknown != 0 || posture.KEXReady.Pct == nil || *posture.KEXReady.Pct != 0.0 {
		t.Fatalf("kex_ready = %+v, want 0/1/0 pct 0", posture.KEXReady)
	}
	if posture.SignatureReady.Ready != 0 || posture.SignatureReady.Assessed != 0 || posture.SignatureReady.Unknown != 1 || posture.SignatureReady.Pct != nil {
		t.Fatalf("signature_ready = %+v, want 0/0/1 null pct", posture.SignatureReady)
	}
	if len(posture.Hosts) != 1 || posture.Hosts[0].Hostname != "prod-1" {
		t.Fatalf("unexpected crypto hosts: %+v", posture.Hosts)
	}
	if !posture.Hosts[0].FIPSEnabled || len(posture.Hosts[0].SSHKexAlgorithms) != 2 || !posture.Hosts[0].SSHPQCKex {
		t.Fatalf("unexpected host crypto summary: %+v", posture.Hosts[0])
	}
	if posture.Hosts[0].KEXReady == nil || *posture.Hosts[0].KEXReady {
		t.Fatalf("host kex_ready = %v, want false", posture.Hosts[0].KEXReady)
	}

	var filtered models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto?host=prod-1", nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	if len(filtered.Hosts) != 1 || len(filtered.Endpoints) != 2 {
		t.Fatalf("hostname filter mismatch: %+v", filtered)
	}
	resp = env.request(http.MethodGet, "/api/v1/crypto?host=missing-host", nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	if len(filtered.Hosts) != 0 || len(filtered.Endpoints) != 0 {
		t.Fatalf("unknown host filter matched: %+v", filtered)
	}

	hostsKey := v09CreateScopedKey(t, env.testEnv, "crypto-hosts", []string{models.PermHostsRead})
	resp = env.request(http.MethodGet, "/api/v1/crypto", nil, hostsKey, &posture)
	requireStatus(t, resp, http.StatusOK)
	complianceKey := v09CreateScopedKey(t, env.testEnv, "crypto-compliance", []string{models.PermComplianceRead})
	resp = env.request(http.MethodGet, "/api/v1/crypto", nil, complianceKey, &posture)
	requireStatus(t, resp, http.StatusOK)
	otherKey := v09CreateScopedKey(t, env.testEnv, "crypto-other", []string{models.PermFindingsRead})
	resp = env.request(http.MethodGet, "/api/v1/crypto", nil, otherKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestCryptoPostureSplitDimensionsJSON(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()

	enroll := func(hostname string) string {
		t.Helper()
		var tokenResp struct {
			RawToken string `json:"raw_token"`
		}
		resp := env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{"label": hostname}, "", &tokenResp)
		requireStatus(t, resp, http.StatusCreated)
		var enrollResp struct {
			AgentToken string `json:"agent_token"`
		}
		resp = env.request(http.MethodPost, "/api/v1/ingest/enroll", map[string]any{
			"enrollment_token": tokenResp.RawToken,
			"hostname":         hostname,
			"os":               "linux",
			"arch":             "amd64",
			"agent_version":    "0.1.0",
		}, "", &enrollResp)
		requireStatus(t, resp, http.StatusOK)
		return enrollResp.AgentToken
	}

	sshOnlyToken := enroll("ssh-only")
	sshOnly := testSnapshotFacts()
	sshOnly.Host.Hostname = "ssh-only"
	sshOnly.Packages = nil
	sshOnly.TLSCerts = nil
	sshOnly.CollectorReports = map[string]models.CollectorReport{
		"packages": {Status: models.CollectorStatusSkipped},
	}
	sshOnly.Compliance = &models.CompliancePosture{
		SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
		SSHPQCKex:        true,
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         sshOnly,
		"snapshot_mode": models.SnapshotModeFull,
	}, sshOnlyToken, nil)
	requireStatus(t, resp, http.StatusOK)

	pqcToken := enroll("pqc-ready")
	pqcReady := testSnapshotFacts()
	pqcReady.Host.Hostname = "pqc-ready"
	pqcReady.Packages = []models.PackageInfo{
		{Name: "openssl", Version: "3.5.0", Ecosystem: "Ubuntu", Manager: "apt"},
	}
	pqcReady.TLSCerts = []models.TLSCertInfo{{
		Source:         "probe",
		Target:         "pqc-ready:443",
		TLSVersion:     "TLS 1.3",
		CipherSuite:    "TLS_AES_256_GCM_SHA384",
		KeyExchange:    "X25519MLKEM768",
		PQCKeyExchange: true,
		PublicKeyAlgo:  "ML-DSA-65",
		SignatureAlgo:  "ML-DSA-65",
	}}
	pqcReady.Compliance = &models.CompliancePosture{
		SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
		SSHPQCKex:        true,
	}
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         pqcReady,
		"snapshot_mode": models.SnapshotModeFull,
	}, pqcToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var fleet models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto", nil, "", &fleet)
	requireStatus(t, resp, http.StatusOK)
	if fleet.KEXReady.Ready != 2 || fleet.KEXReady.Assessed != 2 || fleet.KEXReady.Unknown != 0 || fleet.KEXReady.Pct == nil || *fleet.KEXReady.Pct != 100 {
		t.Fatalf("fleet kex_ready = %+v, want 2/2/0 pct 100", fleet.KEXReady)
	}
	if fleet.SignatureReady.Ready != 1 || fleet.SignatureReady.Assessed != 1 || fleet.SignatureReady.Unknown != 1 || fleet.SignatureReady.Pct == nil || *fleet.SignatureReady.Pct != 100 {
		t.Fatalf("fleet signature_ready = %+v, want 1/1/1 pct 100", fleet.SignatureReady)
	}
	if fleet.LibraryReady.Ready != 1 || fleet.LibraryReady.Assessed != 1 || fleet.LibraryReady.Unknown != 1 || fleet.LibraryReady.Pct == nil || *fleet.LibraryReady.Pct != 100 {
		t.Fatalf("fleet library_ready = %+v, want 1/1/1 pct 100", fleet.LibraryReady)
	}
	byName := make(map[string]models.HostCryptoSummary, len(fleet.Hosts))
	for _, host := range fleet.Hosts {
		byName[host.Hostname] = host
	}
	sshHost, ok := byName["ssh-only"]
	if !ok {
		t.Fatalf("missing ssh-only host: %+v", fleet.Hosts)
	}
	if sshHost.KEXReady == nil || !*sshHost.KEXReady || sshHost.SignatureReady != nil || sshHost.LibraryReady != nil {
		t.Fatalf("ssh-only host readiness = kex %v sig %v lib %v", sshHost.KEXReady, sshHost.SignatureReady, sshHost.LibraryReady)
	}
	pqcHost, ok := byName["pqc-ready"]
	if !ok {
		t.Fatalf("missing pqc-ready host: %+v", fleet.Hosts)
	}
	if pqcHost.KEXReady == nil || !*pqcHost.KEXReady || pqcHost.SignatureReady == nil || !*pqcHost.SignatureReady || pqcHost.LibraryReady == nil || !*pqcHost.LibraryReady {
		t.Fatalf("pqc-ready host readiness = kex %v sig %v lib %v", pqcHost.KEXReady, pqcHost.SignatureReady, pqcHost.LibraryReady)
	}

	var filtered models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto?host=ssh-only", nil, "", &filtered)
	requireStatus(t, resp, http.StatusOK)
	if filtered.KEXReady.Ready != 1 || filtered.KEXReady.Assessed != 1 || filtered.KEXReady.Unknown != 0 || filtered.KEXReady.Pct == nil || *filtered.KEXReady.Pct != 100 {
		t.Fatalf("ssh-only filtered kex_ready = %+v, want 1/1/0 pct 100", filtered.KEXReady)
	}
	for name, metric := range map[string]models.PQCMetric{
		"signature_ready": filtered.SignatureReady,
		"library_ready":   filtered.LibraryReady,
	} {
		if metric.Ready != 0 || metric.Assessed != 0 || metric.Unknown != 1 || metric.Pct != nil {
			t.Fatalf("ssh-only filtered %s = %+v, want 0/0/1 null pct", name, metric)
		}
	}
	if len(filtered.Hosts) != 1 || filtered.Hosts[0].Hostname != "ssh-only" {
		t.Fatalf("ssh-only filtered hosts = %+v", filtered.Hosts)
	}

	var raw map[string]any
	resp = env.request(http.MethodGet, "/api/v1/crypto?host=ssh-only", nil, "", &raw)
	requireStatus(t, resp, http.StatusOK)
	for _, dim := range []string{"signature_ready", "library_ready"} {
		metric, ok := raw[dim].(map[string]any)
		if !ok {
			t.Fatalf("%s raw = %#v", dim, raw[dim])
		}
		if pct, present := metric["pct"]; !present || pct != nil {
			t.Fatalf("%s raw pct = %v (present %v), want null", dim, pct, present)
		}
	}
	rawHosts, ok := raw["hosts"].([]any)
	if !ok || len(rawHosts) != 1 {
		t.Fatalf("raw hosts = %#v", raw["hosts"])
	}
	rawHost, ok := rawHosts[0].(map[string]any)
	if !ok || rawHost["hostname"] != "ssh-only" {
		t.Fatalf("raw ssh-only host = %#v", rawHosts[0])
	}
	for _, field := range []string{"signature_ready", "library_ready"} {
		if v, present := rawHost[field]; !present || v != nil {
			t.Fatalf("ssh-only raw %s = %v (present %v), want null", field, v, present)
		}
	}
	if v, ok := rawHost["kex_ready"].(bool); !ok || !v {
		t.Fatalf("ssh-only raw kex_ready = %v, want true", rawHost["kex_ready"])
	}
	if basis, ok := rawHost["kex_basis"].(string); !ok || !strings.Contains(basis, "ssh:configured(mlkem)") {
		t.Fatalf("ssh-only raw kex_basis = %v, want SSH configured ML-KEM", rawHost["kex_basis"])
	}

	var filteredPQC models.CryptoPostureResponse
	resp = env.request(http.MethodGet, "/api/v1/crypto?host=pqc-ready", nil, "", &filteredPQC)
	requireStatus(t, resp, http.StatusOK)
	for name, metric := range map[string]models.PQCMetric{
		"kex_ready":       filteredPQC.KEXReady,
		"signature_ready": filteredPQC.SignatureReady,
		"library_ready":   filteredPQC.LibraryReady,
	} {
		if metric.Ready != 1 || metric.Assessed != 1 || metric.Unknown != 0 || metric.Pct == nil || *metric.Pct != 100 {
			t.Fatalf("%s = %+v, want 1/1/0 pct 100", name, metric)
		}
	}
}

func TestPolicyTriagePromptCanaryRoundTripAndAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()

	var policyResp struct {
		Policy models.Policy `json:"policy"`
	}
	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"default_triage_prompt": "  investigate canary hits first  ",
		"canary_paths":          []string{" /opt/traps ", "/opt/traps", "/etc/vulnfrog/canary"},
	}, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.DefaultTriagePrompt != "investigate canary hits first" {
		t.Fatalf("triage prompt = %q", policyResp.Policy.DefaultTriagePrompt)
	}
	if len(policyResp.Policy.CanaryPaths) != 2 || policyResp.Policy.CanaryPaths[0] != "/opt/traps" || policyResp.Policy.CanaryPaths[1] != "/etc/vulnfrog/canary" {
		t.Fatalf("canary paths = %v", policyResp.Policy.CanaryPaths)
	}

	resp = env.request(http.MethodGet, "/api/v1/policy", nil, "", &policyResp)
	requireStatus(t, resp, http.StatusOK)
	if policyResp.Policy.DefaultTriagePrompt != "investigate canary hits first" || policyResp.Policy.CanaryPaths == nil || len(policyResp.Policy.CanaryPaths) != 2 {
		t.Fatalf("policy round trip failed: %+v", policyResp.Policy)
	}

	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=policy.update", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total != 1 || len(audit.Events) != 1 {
		t.Fatalf("policy audit events = %+v", audit)
	}
	event := audit.Events[0]
	if event.Source != "audit" || event.Category != "policy.update" || event.Actor != "admin@example.com" {
		t.Fatalf("unexpected policy audit event: %+v", event)
	}
	if event.Fields["resource_type"] != "policy" || event.Fields["resource_id"] != models.DefaultWorkspaceID {
		t.Fatalf("unexpected policy audit fields: %+v", event.Fields)
	}
}

func TestWakeupRepeatModeAndAudit(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()

	var created struct {
		Wakeup models.AgentWakeup `json:"wakeup"`
	}
	resp := env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":             "audit hook",
		"target_type":      "agent_webhook",
		"min_severity":     "high",
		"repeat_mode":      "once",
		"config":           map[string]string{"url": "http://127.0.0.1:9/hook"},
		"max_per_hour":     3,
		"cooldown_minutes": 5,
	}, "", &created)
	requireStatus(t, resp, http.StatusCreated)
	if created.Wakeup.RepeatMode != models.WakeupRepeatOnce {
		t.Fatalf("created repeat_mode = %q", created.Wakeup.RepeatMode)
	}
	if created.Wakeup.ID == "" {
		t.Fatal("created wakeup has no id")
	}

	var updated struct {
		Wakeup models.AgentWakeup `json:"wakeup"`
	}
	resp = env.request(http.MethodPut, "/api/v1/wakeups/"+created.Wakeup.ID, map[string]any{
		"repeat_mode": "cooldown",
	}, "", &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.Wakeup.RepeatMode != models.WakeupRepeatCooldown {
		t.Fatalf("updated repeat_mode = %q", updated.Wakeup.RepeatMode)
	}

	resp = env.request(http.MethodPost, "/api/v1/wakeups", map[string]any{
		"name":         "bad hook",
		"target_type":  "agent_webhook",
		"repeat_mode":  "forever",
		"config":       map[string]string{"url": "http://127.0.0.1:9/hook"},
		"max_per_hour": 1,
	}, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=wakeup.upsert", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total != 2 || len(audit.Events) != 2 {
		t.Fatalf("wakeup audit events = %+v", audit)
	}
	for _, event := range audit.Events {
		if event.Category != "wakeup.upsert" || event.Fields["resource_type"] != "wakeup" {
			t.Fatalf("unexpected wakeup audit event: %+v", event)
		}
	}
}

func TestRuntimeReconBurstAndCanaryChain(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	resp := env.request(http.MethodPut, "/api/v1/policy", map[string]any{
		"canary_paths": []string{"/etc/vulnfrog/canary"},
	}, "", nil)
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", v09RuntimeBody(t, v09ReconEvents(1000)), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	byRule := v09RuntimeFindings(t, env.testEnv)
	recon, ok := byRule[ebpf.RuleAgenticReconBurst]
	if !ok || recon.Severity != models.SeverityHigh {
		t.Fatalf("recon burst finding missing: %+v", byRule)
	}

	canaryEvent := models.RuntimeEvent{
		Kind:     models.RuntimeKindFileOpen,
		UID:      1000,
		PID:      2001,
		Comm:     "cat",
		Exe:      "/usr/bin/cat",
		FilePath: "/etc/vulnfrog/canary",
	}
	resp = env.request(http.MethodPost, "/api/v1/agent/runtime", v09RuntimeBody(t, []models.RuntimeEvent{canaryEvent}), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	byRule = v09RuntimeFindings(t, env.testEnv)
	canary, ok := byRule[ebpf.RuleCanaryAccess]
	if !ok || canary.Severity != models.SeverityCritical {
		t.Fatalf("canary finding missing: %+v", byRule)
	}
	if canary.Evidence["canary_path"] != "/etc/vulnfrog/canary" {
		t.Fatalf("canary evidence = %+v", canary.Evidence)
	}
	chain, ok := byRule[ebpf.RuleAgenticAttackChain]
	if !ok || chain.Severity != models.SeverityCritical {
		t.Fatalf("attack chain finding missing: %+v", byRule)
	}
	if chain.Fingerprint == "" {
		t.Fatal("attack chain finding has no fingerprint")
	}
}

func TestCrossSignalSSHBruteforceAndRuntimeRecon(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	hostID, agentToken := env.enrollHost()

	resp := env.request(http.MethodPost, "/api/v1/agent/runtime", v09RuntimeBody(t, v09ReconEvents(42)), agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	if _, ok := v09RuntimeFindings(t, env.testEnv)[ebpf.RuleAgenticReconBurst]; !ok {
		t.Fatal("recon burst finding missing before auth burst")
	}

	resp = env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{
		"events": sshFailureEvents("prod-1", "198.51.100.7", 12),
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	var findings struct {
		Findings []models.Finding `json:"findings"`
	}
	resp = env.request(http.MethodGet, "/api/v1/findings?category=logs&status=open", nil, "", &findings)
	requireStatus(t, resp, http.StatusOK)
	foundBrute := false
	for _, finding := range findings.Findings {
		if finding.RuleID == "logs-ssh-bruteforce" && finding.HostID == hostID {
			foundBrute = true
		}
	}
	if !foundBrute {
		t.Fatalf("ssh brute-force finding missing: %+v", findings.Findings)
	}

	byRule := v09RuntimeFindings(t, env.testEnv)
	chain, ok := byRule[ebpf.RuleAgenticAttackChain]
	if !ok || chain.Severity != models.SeverityCritical {
		t.Fatalf("cross-signal attack chain missing: %+v", byRule)
	}
}

func TestAuditQueryFiltersAndSecretRedaction(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()

	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	resp := env.request(http.MethodPost, "/api/v1/api-keys", map[string]any{
		"name":   "audit-secret-key",
		"scopes": []string{"admin"},
	}, "", &keyResp)
	requireStatus(t, resp, http.StatusCreated)
	if keyResp.RawKey == "" {
		t.Fatal("api key response missing raw_key")
	}

	var tokenResp struct {
		RawToken string `json:"raw_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/enrollment-tokens", map[string]any{
		"label": "audit-secret-token",
	}, "", &tokenResp)
	requireStatus(t, resp, http.StatusCreated)
	if tokenResp.RawToken == "" {
		t.Fatal("enrollment token response missing raw_token")
	}

	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total < 2 || len(audit.Events) == 0 || audit.Stats.Driver != "parquet" {
		t.Fatalf("unexpected audit query result: %+v", audit)
	}
	for _, event := range audit.Events {
		if event.Source != "audit" || event.Process != "rest" || event.Hostname != "server" {
			t.Fatalf("unexpected audit event shape: %+v", event)
		}
	}
	rawAudit, err := json.Marshal(audit.Events)
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	if strings.Contains(string(rawAudit), keyResp.RawKey) {
		t.Fatal("raw API key leaked into audit log")
	}
	if strings.Contains(string(rawAudit), tokenResp.RawToken) {
		t.Fatal("raw enrollment token leaked into audit log")
	}

	resp = env.request(http.MethodGet, "/api/v1/audit?action=key.create", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total != 1 || len(audit.Events) != 1 {
		t.Fatalf("action filter result: %+v", audit)
	}
	if audit.Events[0].Actor != "admin@example.com" || audit.Events[0].Fields["resource_type"] != "api_key" {
		t.Fatalf("unexpected key.create audit event: %+v", audit.Events[0])
	}

	resp = env.request(http.MethodGet, "/api/v1/audit?actor=admin@example.com", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total < 2 {
		t.Fatalf("actor filter matched %d events", audit.Total)
	}

	resp = env.request(http.MethodGet, "/api/v1/audit?q=api_key", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total < 1 {
		t.Fatal("q filter did not match audit fields")
	}

	resp = env.request(http.MethodGet, "/api/v1/audit?limit=1", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if len(audit.Events) != 1 || audit.Total < 2 {
		t.Fatalf("limit filter result: total=%d events=%d", audit.Total, len(audit.Events))
	}

	resp = env.request(http.MethodGet, "/api/v1/audit?limit=0", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/audit?since=nope", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)

	logsKey := v09CreateScopedKey(t, env.testEnv, "audit-reader", []string{models.PermLogsRead})
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, logsKey, &audit)
	requireStatus(t, resp, http.StatusOK)
	otherKey := v09CreateScopedKey(t, env.testEnv, "audit-other", []string{models.PermFindingsRead})
	resp = env.request(http.MethodGet, "/api/v1/audit", nil, otherKey, nil)
	requireStatus(t, resp, http.StatusForbidden)
}

func TestInstallScriptIncludesCanaryPaths(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	resp, raw := env.rawRequest(http.MethodGet, "/install.sh", nil, "")
	requireStatus(t, resp, http.StatusOK)
	script := string(raw)
	if !strings.Contains(script, "--canary-path") {
		t.Fatal("install script missing --canary-path flag")
	}
	if !strings.Contains(script, "canary_paths:") {
		t.Fatal("install script missing canary_paths config block")
	}
}

func TestAuditEndpointWithoutLogStore(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	var audit models.LogQueryResult
	resp := env.request(http.MethodGet, "/api/v1/audit", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Events == nil || len(audit.Events) != 0 || audit.Stats.Driver != "none" {
		t.Fatalf("unexpected empty audit result: %+v", audit)
	}
}

func TestAgentCannotForgeAuditSource(t *testing.T) {
	t.Parallel()
	env := newLogTestEnv(t)
	env.setupAdmin()
	_, agentToken := env.enrollHost()

	forged := []models.SecurityLogEvent{{
		Source:   "audit",
		Category: "policy.update",
		Actor:    "admin@example.com",
		Message:  "forged governance event",
	}}
	resp := env.request(http.MethodPost, "/api/v1/agent/logs", map[string]any{"events": forged}, agentToken, nil)
	requireStatus(t, resp, http.StatusBadRequest)

	var audit models.LogQueryResult
	resp = env.request(http.MethodGet, "/api/v1/audit?action=policy.update", nil, "", &audit)
	requireStatus(t, resp, http.StatusOK)
	if audit.Total != 0 {
		t.Fatalf("forged audit event leaked into audit log: %+v", audit.Events)
	}
}
