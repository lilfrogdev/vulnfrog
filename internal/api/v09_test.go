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
	if len(posture.Hosts) != 1 || posture.Hosts[0].Hostname != "prod-1" {
		t.Fatalf("unexpected crypto hosts: %+v", posture.Hosts)
	}
	if !posture.Hosts[0].FIPSEnabled || len(posture.Hosts[0].SSHKexAlgorithms) != 2 || !posture.Hosts[0].SSHPQCKex {
		t.Fatalf("unexpected host crypto summary: %+v", posture.Hosts[0])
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

func TestPolicyTriagePromptCanaryRoundTripAndAudit(t *testing.T) {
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
