package api_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/k8s"
	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

type packsTestEnv struct {
	*testEnv
	srv *api.Server
}

func newPacksTestEnv(t *testing.T, configure ...func(*api.Options)) *packsTestEnv {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	a := auth.NewLocalAdminAuth(st, "test-session-secret", false)
	opts := api.Options{
		Store:              st,
		Auth:               a,
		Analyzer:           analyzer.New(nil),
		BaseURL:            "http://hub.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	}
	for _, fn := range configure {
		fn(&opts)
	}
	server := api.NewServer(opts)
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	env := &testEnv{
		t:           t,
		server:      ts,
		client:      &http.Client{Jar: jar},
		store:       st,
		auth:        a,
		serverStore: st,
		apiServer:   server,
	}
	env.setupAdmin()
	return &packsTestEnv{testEnv: env, srv: server}
}

func packsReports(at time.Time) map[string]models.CollectorReport {
	reports := make(map[string]models.CollectorReport, 8)
	for _, name := range []string{"host", "packages", "ports", "firewall", "ssh", "tls", "compliance", "crypto_assets"} {
		reports[name] = models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			CoverageVersion: models.CurrentCoverageVersion,
			StartedAt:       at.Add(-time.Second),
			CollectedAt:     at,
		}
	}
	return reports
}

func intPtr(v int) *int { return &v }

func packsCleanFacts(hostname string, at time.Time) models.SnapshotFacts {
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname:      hostname,
			OS:            "linux",
			Distro:        "ubuntu",
			DistroVersion: "24.04",
			Kernel:        "6.8",
			Arch:          "amd64",
			UptimeSeconds: 3600,
			IPs:           []string{"10.0.0.5"},
			AgentVersion:  "0.1.0",
		},
		Ports: []models.ListeningSocket{},
		Firewall: models.FirewallPosture{
			Backend:        "nftables",
			Active:         true,
			DefaultInbound: "deny",
			Rules:          []models.FirewallRule{},
		},
		SSH: models.SSHConfig{
			Present:                true,
			Port:                   22,
			PermitRootLogin:        "no",
			PasswordAuthentication: "no",
			PubkeyAuthentication:   "yes",
			PermitEmptyPasswords:   "no",
			MaxAuthTries:           4,
			X11Forwarding:          "no",
		},
		Packages: []models.PackageInfo{
			{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"},
		},
		TLSCerts: []models.TLSCertInfo{{
			Source:         "probe",
			Target:         hostname + ":443",
			Subject:        "CN=" + hostname,
			Issuer:         "CN=Test CA",
			NotBefore:      at.Add(-24 * time.Hour),
			NotAfter:       at.Add(365 * 24 * time.Hour),
			DaysRemaining:  365,
			TLSVersion:     "TLS 1.3",
			CipherSuite:    "TLS_AES_256_GCM_SHA384",
			KeyExchange:    "X25519MLKEM768",
			PQCKeyExchange: true,
			PublicKeyAlgo:  "ECDSA",
			PublicKeyBits:  256,
			SignatureAlgo:  "ECDSA-SHA256",
		}},
		Compliance: &models.CompliancePosture{
			FIPSEnabled:          true,
			CryptoPolicy:         "FIPS",
			AuditdActive:         true,
			AuditRuleCount:       12,
			AuditMaxLogAction:    "keep_logs",
			AuditSpaceLeftAction: "email",
			MACFramework:         "selinux",
			MACMode:              "enforcing",
			FapolicydMode:        "enforcing",
			Sysctls: models.SysctlHardening{
				ASLR:            intPtr(2),
				IPForward:       intPtr(0),
				RPFilter:        intPtr(1),
				AcceptRedirects: intPtr(0),
				TCPSyncookies:   intPtr(1),
				SUIDDumpable:    intPtr(0),
				DmesgRestrict:   intPtr(1),
			},
			EmptyPasswordAccounts: 0,
			PassMaxDays:           90,
			PassMinLen:            12,
			TimeSyncActive:        true,
			AutoUpdatesEnabled:    true,
			SSHKexAlgorithms:      []string{"mlkem1024-sha384"},
			SSHPQCKex:             true,
			WeakSSHCrypto:         []string{},
			PasswdObserved:        true,
			ShadowObserved:        true,
			LoginDefsObserved:     true,
			AuditdConfObserved:    true,
			AuditRulesObserved:    true,
			SSHCryptoObserved:     true,
		},
		CryptoAssets: &models.CryptoAssetEvidence{
			LoadedLibs: []models.LoadedCryptoLibrary{{
				Library:      "libcrypto",
				Path:         "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1",
				Device:       "8:1",
				Inode:        4242,
				NamespaceID:  "ns1",
				Version:      "3.5.1",
				Provenance:   "dpkg_owner",
				ProcessCount: 2,
				SamplePIDs:   []int{101, 102},
				SampleComms:  []string{"nginx", "sshd"},
			}},
			TrustAnchors: []models.CATrustAnchor{{
				SourcePath:    "/etc/ssl/certs/ca-certificates.crt",
				Subject:       "CN=Test Root CA",
				Issuer:        "CN=Test Root CA",
				SHA256:        strings.Repeat("a", 64),
				NotBefore:     at.Add(-365 * 24 * time.Hour),
				NotAfter:      at.Add(365 * 24 * time.Hour),
				DaysRemaining: 365,
				PublicKeyAlgo: "RSA",
				PublicKeyBits: 4096,
				SignatureAlgo: "SHA256-RSA",
				IsCA:          true,
			}},
			TrustAnchorTotal: 1,
		},
		CollectorReports: packsReports(at),
	}
}

func packsOtherFacts(at time.Time) models.SnapshotFacts {
	facts := packsCleanFacts("other-host", at)
	facts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.2", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "apt"}}
	facts.TLSCerts[0].Subject = "CN=other-leak"
	facts.TLSCerts[0].Target = "other-leak.example:443"
	facts.CryptoAssets.LoadedLibs[0].Path = "/opt/other-leak/libcrypto.so.3"
	facts.CryptoAssets.TrustAnchors[0].SourcePath = "/etc/ssl/certs/other-leak-ca.crt"
	facts.CryptoAssets.TrustAnchors[0].Subject = "CN=other-ca-leak"
	facts.CryptoAssets.TrustAnchors[0].Issuer = "CN=other-ca-leak"
	facts.CryptoAssets.TrustAnchors[0].SHA256 = strings.Repeat("b", 64)
	return facts
}

func seedPacksOtherWorkspace(t *testing.T, st *sqlite.SQLiteStore) {
	t.Helper()
	ctx := context.Background()
	const workspaceID = "ws_other"
	if err := st.EnsureWorkspace(ctx, models.Workspace{ID: workspaceID, Name: "Other"}); err != nil {
		t.Fatalf("ensure other workspace: %v", err)
	}
	now := time.Now().UTC()
	host := models.Host{
		ID:               "hst_other",
		WorkspaceID:      workspaceID,
		Hostname:         "other-host",
		OS:               "linux",
		Distro:           "ubuntu",
		Status:           models.HostStatusOnline,
		PostureScore:     35,
		LastHeartbeatAt:  now,
		CreatedAt:        now,
		Tags:             map[string]string{"env": "prod"},
		LatestSnapshotID: "snp_other",
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert other host: %v", err)
	}
	snap := models.Snapshot{
		ID:          "snp_other",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		CollectedAt: now,
		CreatedAt:   now,
		Facts:       packsOtherFacts(now),
	}
	if err := st.CreateSnapshot(ctx, snap); err != nil {
		t.Fatalf("create other snapshot: %v", err)
	}
	finding := models.Finding{
		ID:          "fnd_other",
		WorkspaceID: workspaceID,
		HostID:      host.ID,
		Hostname:    host.Hostname,
		SnapshotID:  snap.ID,
		Fingerprint: "fp-other-leak",
		RuleID:      "other-rule",
		Category:    models.CategoryExposure,
		Severity:    models.SeverityCritical,
		Status:      models.FindingStatusOpen,
		Title:       "Other workspace exposure leak",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := st.ReplaceHostFindings(ctx, workspaceID, host.ID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("seed other findings: %v", err)
	}
}

func (e *packsTestEnv) ingestPacksHost(t *testing.T, hostname string, facts models.SnapshotFacts, tags map[string]string) (string, string) {
	t.Helper()
	hostID, agentToken := e.enrollNamedHost(hostname)
	resp := e.postSnapshot(t, agentToken, facts, tags, "full")
	requireStatus(t, resp, http.StatusOK)
	return hostID, agentToken
}

func (e *packsTestEnv) postSnapshot(t *testing.T, agentToken string, facts models.SnapshotFacts, tags map[string]string, mode string) *http.Response {
	t.Helper()
	body := map[string]any{
		"collected_at":  time.Now().UTC(),
		"facts":         facts,
		"snapshot_mode": mode,
	}
	if tags != nil {
		body["tags"] = tags
	}
	return e.request(http.MethodPost, "/api/v1/ingest/snapshot", body, agentToken, nil)
}

func seedPacksFinding(t *testing.T, st *sqlite.SQLiteStore, workspaceID, hostID, hostname, fingerprint, title string, category models.FindingCategory, severity models.Severity) {
	t.Helper()
	now := time.Now().UTC()
	finding := models.Finding{
		ID:          "fnd_" + fingerprint,
		WorkspaceID: workspaceID,
		HostID:      hostID,
		Hostname:    hostname,
		Fingerprint: fingerprint,
		RuleID:      "packs-test-rule",
		Category:    category,
		Severity:    severity,
		Status:      models.FindingStatusOpen,
		Title:       title,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if _, err := st.ReplaceHostFindings(context.Background(), workspaceID, hostID, []models.Finding{finding}, now); err != nil {
		t.Fatalf("seed finding %s: %v", fingerprint, err)
	}
}

func packsFindControl(t *testing.T, eval compliance.FrameworkEvaluation, controlID string) compliance.FrameworkControlResult {
	t.Helper()
	for _, ctl := range eval.Controls {
		if ctl.ControlID == controlID {
			return ctl
		}
	}
	t.Fatalf("control %s not found in %s", controlID, eval.Framework.ID)
	return compliance.FrameworkControlResult{}
}

func packsHostEvidenceFor(ctl compliance.FrameworkControlResult, hostID string) (compliance.HostControlEvidence, bool) {
	for _, ev := range ctl.HostEvidence {
		if ev.HostID == hostID {
			return ev, true
		}
	}
	return compliance.HostControlEvidence{}, false
}

func readEvidencePackEntries(t *testing.T, archive []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("open evidence pack gzip: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	entries := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read evidence pack tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read evidence pack entry %s: %v", hdr.Name, err)
		}
		entries[hdr.Name] = data
	}
	return entries
}

func evidencePackEntriesContain(entries map[string][]byte, needles ...string) string {
	for name, data := range entries {
		for _, needle := range needles {
			if strings.Contains(string(data), needle) {
				return name + ":" + needle
			}
		}
	}
	return ""
}

type packsRecordingStore struct {
	store.Store
	mu      sync.Mutex
	filters []store.FindingFilter
}

func (s *packsRecordingStore) ListFindings(ctx context.Context, workspaceID string, filter store.FindingFilter) ([]models.Finding, error) {
	s.mu.Lock()
	s.filters = append(s.filters, filter)
	s.mu.Unlock()
	return s.Store.ListFindings(ctx, workspaceID, filter)
}

func (s *packsRecordingStore) resetFilters() {
	s.mu.Lock()
	s.filters = nil
	s.mu.Unlock()
}

func (s *packsRecordingStore) recordedFilters() []store.FindingFilter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.FindingFilter(nil), s.filters...)
}

func TestCompliancePackFrameworksAndEvaluateEndpoints(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	now := time.Now().UTC()
	hostID, _ := env.ingestPacksHost(t, "packs-main", packsCleanFacts("packs-main", now), map[string]string{"env": "prod"})
	seedPacksOtherWorkspace(t, env.store)

	var listing struct {
		Frameworks []compliance.FrameworkInfo `json:"frameworks"`
	}
	resp := env.request(http.MethodGet, "/api/v1/compliance/frameworks", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	if len(listing.Frameworks) != 3 {
		t.Fatalf("frameworks count = %d, want 3", len(listing.Frameworks))
	}
	seen := map[string]bool{}
	for _, fw := range listing.Frameworks {
		seen[fw.ID] = true
		if fw.ControlCount != fw.AutomatedCount+fw.PartialCount+fw.ManualCount {
			t.Fatalf("framework %s control counts inconsistent: %+v", fw.ID, fw)
		}
	}
	for _, id := range []string{"cis_ubuntu", "cis_rhel", "cis_debian"} {
		if !seen[id] {
			t.Fatalf("framework %s missing from list", id)
		}
	}
	for _, removed := range []string{"soc2", "iso27001", "pci_dss_v4", "hipaa"} {
		if seen[removed] {
			t.Fatalf("removed framework %s still listed", removed)
		}
		resp, raw := env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/"+removed, nil, "")
		requireStatus(t, resp, http.StatusNotFound)
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil || body["error"] != "unknown compliance framework" {
			t.Fatalf("removed framework %s error = %s", removed, string(raw))
		}
	}

	var eval compliance.FrameworkEvaluation
	resp = env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, "", &eval)
	requireStatus(t, resp, http.StatusOK)
	if eval.Framework.ID != "cis_ubuntu" || eval.TotalHosts != 1 || eval.EligibleHosts != 1 || eval.ObservedHosts != 1 || eval.ExcludedHosts != 0 {
		t.Fatalf("unexpected framework evaluation header: %+v", eval)
	}
	if len(eval.Controls) != eval.Framework.ControlCount {
		t.Fatalf("controls = %d, want %d", len(eval.Controls), eval.Framework.ControlCount)
	}
	for _, ctl := range eval.Controls {
		for _, ev := range ctl.HostEvidence {
			if ev.HostID != hostID {
				t.Fatalf("unexpected host evidence in %s: %+v", ctl.ControlID, ev)
			}
		}
	}
	_, raw := env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, "")
	for _, marker := range []string{"hst_other", "other-host", "other-leak", "fp-other-leak"} {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("other workspace marker %q leaked into framework evaluation", marker)
		}
	}

	resp, raw = env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/does_not_exist", nil, "")
	requireStatus(t, resp, http.StatusNotFound)
	var errBody map[string]string
	if err := json.Unmarshal(raw, &errBody); err != nil || errBody["error"] != "unknown compliance framework" {
		t.Fatalf("unknown framework error = %s", string(raw))
	}

	resp = env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag=env=prod", nil, "", &eval)
	requireStatus(t, resp, http.StatusOK)
	if eval.TotalHosts != 1 {
		t.Fatalf("tagged framework eval total_hosts = %d, want 1", eval.TotalHosts)
	}

	resp, raw = env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag=env=nonexistent", nil, "")
	requireStatus(t, resp, http.StatusOK)
	eval = compliance.FrameworkEvaluation{}
	if err := json.Unmarshal(raw, &eval); err != nil {
		t.Fatalf("decode empty tag evaluation: %v", err)
	}
	if eval.TotalHosts != 0 || eval.EligibleHosts != 0 || eval.ObservedHosts != 0 || len(eval.Controls) == 0 {
		t.Fatalf("empty tag evaluation = %+v", eval)
	}
	for _, ctl := range eval.Controls {
		if ctl.Status != compliance.FrameworkStatusUnknown && ctl.Status != compliance.FrameworkStatusManualReview {
			t.Fatalf("control %s status = %s with no hosts", ctl.ControlID, ctl.Status)
		}
		if len(ctl.HostEvidence) != 0 {
			t.Fatalf("control %s leaked host evidence with no matching hosts", ctl.ControlID)
		}
	}
	if strings.Contains(string(raw), "other-leak") {
		t.Fatal("empty tag evaluation leaked other workspace data")
	}

	resp = env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag==bad", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

type packsCaseStateStore struct {
	store.Store
	mu     sync.Mutex
	active bool
	calls  map[string]int
	mutate func(call int, st *models.HostCaseState) *models.HostCaseState
}

func (s *packsCaseStateStore) configure(mutate func(call int, st *models.HostCaseState) *models.HostCaseState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mutate = mutate
	s.active = true
}

func (s *packsCaseStateStore) GetHostCaseState(ctx context.Context, workspaceID, hostID string) (*models.HostCaseState, error) {
	st, err := s.Store.GetHostCaseState(ctx, workspaceID, hostID)
	if err != nil || st == nil {
		return st, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.mutate == nil {
		return st, nil
	}
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[hostID]++
	return s.mutate(s.calls[hostID], st), nil
}

func TestCompliancePackFindingAbsenceControlsRequireCommittedCaseState(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(call int, st *models.HostCaseState) *models.HostCaseState
	}{
		{
			name: "case pending",
			mutate: func(_ int, st *models.HostCaseState) *models.HostCaseState {
				cp := *st
				cp.CasePending = true
				return &cp
			},
		},
		{
			name: "generation changes between checks",
			mutate: func(call int, st *models.HostCaseState) *models.HostCaseState {
				if call%2 == 1 {
					return st
				}
				cp := *st
				cp.CaseGeneration++
				cp.VerificationCaseGen++
				return &cp
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wrapper := &packsCaseStateStore{}
			env := newPacksTestEnv(t, func(o *api.Options) {
				wrapper.Store = o.Store
				o.Store = wrapper
			})
			now := time.Now().UTC()
			hostID, _ := env.ingestPacksHost(t, "packs-absence", packsCleanFacts("packs-absence", now), map[string]string{"env": "prod"})
			wrapper.configure(tc.mutate)

			var eval compliance.FrameworkEvaluation
			resp := env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, "", &eval)
			requireStatus(t, resp, http.StatusOK)
			for _, controlID := range []string{"1.9.1"} {
				ctl := packsFindControl(t, eval, controlID)
				if ctl.Status != compliance.FrameworkStatusUnknown {
					t.Fatalf("%s: %s status = %q, want unknown", tc.name, controlID, ctl.Status)
				}
				ev, ok := packsHostEvidenceFor(ctl, hostID)
				if !ok || ev.ObservedFields["analysis.completed"] != "false" {
					t.Fatalf("%s: %s analysis evidence = %+v (ok=%t), want analysis.completed=false", tc.name, controlID, ev, ok)
				}
			}
		})
	}
}

func TestCompliancePackFrameworkRBACHostEvidenceAndAnalysisEvidence(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t, func(o *api.Options) {
		o.OSVQuerier = staticOSV{}
	})
	now := time.Now().UTC()
	hostID, _ := env.ingestPacksHost(t, "packs-hidden-host", packsCleanFacts("packs-hidden-host", now), map[string]string{"env": "prod"})

	evalAdmin := func(t *testing.T, path string) compliance.FrameworkEvaluation {
		t.Helper()
		var eval compliance.FrameworkEvaluation
		resp := env.request(http.MethodGet, path, nil, "", &eval)
		requireStatus(t, resp, http.StatusOK)
		return eval
	}

	snap, err := env.store.GetLatestSnapshot(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load latest snapshot: %v", err)
	}
	state, err := env.store.GetHostCaseState(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host case state: %v", err)
	}
	if state.CasePending || state.LatestSnapshotID != snap.ID || state.VerificationSnapshotID != snap.ID ||
		state.CaseGeneration <= 0 || state.VerificationCaseGen != state.CaseGeneration {
		t.Fatalf("host case state not committed: %+v", state)
	}

	eval := evalAdmin(t, "/api/v1/compliance/frameworks/cis_ubuntu")
	ctl := packsFindControl(t, eval, "1.9.1")
	if ctl.Status != compliance.FrameworkStatusPass {
		t.Fatalf("1.9.1 with committed analysis = %q, want pass", ctl.Status)
	}

	complianceOnlyKey := env.createScopedKey(t, "packs-compliance-only", []string{models.PermComplianceRead})
	resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, complianceOnlyKey)
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(raw), "host_evidence") || strings.Contains(string(raw), "packs-hidden-host") {
		t.Fatalf("framework evaluation leaked host evidence without hosts:read: %s", string(raw))
	}
	var evalNoHosts compliance.FrameworkEvaluation
	if err := json.Unmarshal(raw, &evalNoHosts); err != nil {
		t.Fatalf("decode no-host evaluation: %v", err)
	}
	if packsFindControl(t, evalNoHosts, "1.9.1").Status != compliance.FrameworkStatusUnknown {
		t.Fatal("1.9.1 should be unknown without findings:read")
	}

	hostsComplianceKey := env.createScopedKey(t, "packs-hosts-compliance", []string{models.PermComplianceRead, models.PermHostsRead})
	resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, hostsComplianceKey)
	requireStatus(t, resp, http.StatusOK)
	var evalNoFindings compliance.FrameworkEvaluation
	if err := json.Unmarshal(raw, &evalNoFindings); err != nil {
		t.Fatalf("decode no-findings evaluation: %v", err)
	}
	ctlNoFindings := packsFindControl(t, evalNoFindings, "1.9.1")
	if ctlNoFindings.Status != compliance.FrameworkStatusUnknown {
		t.Fatalf("1.9.1 without findings:read = %q, want unknown", ctlNoFindings.Status)
	}
	evNoFindings, ok := packsHostEvidenceFor(ctlNoFindings, hostID)
	if !ok || evNoFindings.ObservedFields["findings.visible"] != "false" {
		t.Fatalf("expected findings.visible=false observation, got %+v (ok=%t)", evNoFindings, ok)
	}

	findingsComplianceKey := env.createScopedKey(t, "packs-findings-compliance", []string{models.PermComplianceRead, models.PermFindingsRead})
	resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, findingsComplianceKey)
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(raw), "host_evidence") || strings.Contains(string(raw), "packs-hidden-host") {
		t.Fatalf("framework evaluation leaked host evidence without hosts:read: %s", string(raw))
	}
	var evalFindingsNoHosts compliance.FrameworkEvaluation
	if err := json.Unmarshal(raw, &evalFindingsNoHosts); err != nil {
		t.Fatalf("decode findings-no-hosts evaluation: %v", err)
	}
	if packsFindControl(t, evalFindingsNoHosts, "1.9.1").Status != compliance.FrameworkStatusPass {
		t.Fatal("1.9.1 should pass with findings:read and committed analysis evidence")
	}

	resp, archive := env.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?frameworks=cis_ubuntu", nil, "")
	requireStatus(t, resp, http.StatusOK)
	entries := readEvidencePackEntries(t, archive)
	var packEval compliance.FrameworkEvaluation
	if err := json.Unmarshal(entries["frameworks/cis_ubuntu.json"], &packEval); err != nil {
		t.Fatalf("decode evidence pack framework evaluation: %v", err)
	}
	if packsFindControl(t, packEval, "1.9.1").Status != compliance.FrameworkStatusPass {
		t.Fatal("evidence pack 1.9.1 should pass after committed analysis evidence")
	}

	now2 := time.Now().UTC()
	host, err := env.store.GetHost(context.Background(), models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load host: %v", err)
	}
	uncommitted := models.Snapshot{
		ID:          "snp_uncommitted",
		WorkspaceID: models.DefaultWorkspaceID,
		HostID:      hostID,
		CollectedAt: now2,
		CreatedAt:   now2,
		Facts:       packsCleanFacts("packs-hidden-host", now2),
	}
	meta := &models.SnapshotEvidenceMeta{
		WorkspaceID:        models.DefaultWorkspaceID,
		SnapshotID:         uncommitted.ID,
		HostID:             hostID,
		CollectorsJSON:     "{}",
		CollectedAtPresent: true,
		CreatedMs:          now2.UnixMilli(),
	}
	if _, _, err := env.store.AcceptSnapshotWithEvidenceAtomic(context.Background(), models.DefaultWorkspaceID, *host, uncommitted, nil, nil, meta, false, "", 0); err != nil {
		t.Fatalf("accept uncommitted snapshot: %v", err)
	}

	eval = evalAdmin(t, "/api/v1/compliance/frameworks/cis_ubuntu")
	uncommittedCtl := packsFindControl(t, eval, "1.9.1")
	if uncommittedCtl.Status != compliance.FrameworkStatusUnknown {
		t.Fatalf("1.9.1 with uncommitted snapshot = %q, want unknown", uncommittedCtl.Status)
	}
	ev, ok := packsHostEvidenceFor(uncommittedCtl, hostID)
	if !ok || ev.ObservedFields["analysis.completed"] != "false" {
		t.Fatalf("expected uncommitted analysis evidence for 1.9.1, got %+v (ok=%t)", ev, ok)
	}
	resp, archive = env.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?frameworks=cis_ubuntu", nil, "")
	requireStatus(t, resp, http.StatusOK)
	entries = readEvidencePackEntries(t, archive)
	packEval = compliance.FrameworkEvaluation{}
	if err := json.Unmarshal(entries["frameworks/cis_ubuntu.json"], &packEval); err != nil {
		t.Fatalf("decode uncommitted evidence pack evaluation: %v", err)
	}
	if got := packsFindControl(t, packEval, "1.9.1").Status; got != compliance.FrameworkStatusUnknown {
		t.Fatalf("evidence pack 1.9.1 with uncommitted snapshot = %q, want unknown", got)
	}
}

func TestCryptoGraphEndpointRBACRuntimeScrubAndIsolation(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	now := time.Now().UTC()
	hostID, _ := env.ingestPacksHost(t, "packs-crypto", packsCleanFacts("packs-crypto", now), map[string]string{"env": "prod"})
	seedPacksOtherWorkspace(t, env.store)

	complianceOnly := env.createScopedKey(t, "graph-compliance-only", []string{models.PermComplianceRead})
	hostsOnly := env.createScopedKey(t, "graph-hosts-only", []string{models.PermHostsRead})
	both := env.createScopedKey(t, "graph-both", []string{models.PermComplianceRead, models.PermHostsRead})
	bothRuntime := env.createScopedKey(t, "graph-runtime", []string{models.PermComplianceRead, models.PermHostsRead, models.PermRuntimeRead})

	for _, path := range []string{"/api/v1/crypto/graph", "/api/v1/crypto/plan"} {
		resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodGet, path, nil, complianceOnly)
		requireStatus(t, resp, http.StatusForbidden)
		resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, path, nil, hostsOnly)
		requireStatus(t, resp, http.StatusForbidden)
	}

	var graph compliance.CryptoAssetGraph
	resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/crypto/graph", nil, both)
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &graph); err != nil {
		t.Fatalf("decode graph: %v", err)
	}
	if graph.TotalHosts != 1 || graph.ObservedHosts != 1 || len(graph.Hosts) != 1 || graph.Hosts[0].HostID != hostID {
		t.Fatalf("unexpected graph host summary: %+v", graph)
	}
	if graph.Hosts[0].LoadedLibCount != 0 {
		t.Fatalf("graph leaked loaded libs without runtime:read: %d", graph.Hosts[0].LoadedLibCount)
	}
	if graph.Hosts[0].TrustAnchorCount != 1 {
		t.Fatalf("graph trust anchors = %d, want 1", graph.Hosts[0].TrustAnchorCount)
	}
	for _, node := range graph.Nodes {
		if node.Metadata["kind"] == "runtime" || node.Label == "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1" {
			t.Fatalf("graph leaked runtime crypto library without runtime:read: %+v", node)
		}
	}
	for _, marker := range []string{"hst_other", "other-host", "other-leak", "fp-other-leak"} {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("other workspace marker %q leaked into crypto graph", marker)
		}
	}

	graph = compliance.CryptoAssetGraph{}
	resp, raw = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/crypto/graph", nil, bothRuntime)
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &graph); err != nil {
		t.Fatalf("decode runtime graph: %v", err)
	}
	if graph.Hosts[0].LoadedLibCount != 1 || graph.Hosts[0].TrustAnchorCount != 1 {
		t.Fatalf("runtime graph readiness = %+v", graph.Hosts[0])
	}
	foundRuntimeLib := false
	for _, node := range graph.Nodes {
		if node.Metadata["kind"] == "runtime" && node.Label == "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1" {
			foundRuntimeLib = true
		}
	}
	if !foundRuntimeLib {
		t.Fatal("runtime crypto library node missing with runtime:read")
	}

	var taggedGraph compliance.CryptoAssetGraph
	resp = env.request(http.MethodGet, "/api/v1/crypto/graph?tag=env=nonexistent", nil, "", &taggedGraph)
	requireStatus(t, resp, http.StatusOK)
	if taggedGraph.TotalHosts != 0 || taggedGraph.ObservedHosts != 0 || len(taggedGraph.Hosts) != 0 || len(taggedGraph.Nodes) != 0 {
		t.Fatalf("empty tag graph = %+v", taggedGraph)
	}
	resp = env.request(http.MethodGet, "/api/v1/crypto/graph?tag=env=prod", nil, "", &taggedGraph)
	requireStatus(t, resp, http.StatusOK)
	if taggedGraph.TotalHosts != 1 || len(taggedGraph.Hosts) != 1 || taggedGraph.Hosts[0].HostID != hostID {
		t.Fatalf("prod tag graph = %+v", taggedGraph)
	}
	resp = env.request(http.MethodGet, "/api/v1/crypto/graph?tag==bad", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestCryptoPlanEndpointRBACRuntimeScrubAndPolicies(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	now := time.Now().UTC()
	hostID, _ := env.ingestPacksHost(t, "packs-plan", packsCleanFacts("packs-plan", now), map[string]string{"env": "prod"})
	seedPacksOtherWorkspace(t, env.store)

	complianceOnly := env.createScopedKey(t, "plan-compliance-only", []string{models.PermComplianceRead})
	hostsOnly := env.createScopedKey(t, "plan-hosts-only", []string{models.PermHostsRead})
	both := env.createScopedKey(t, "plan-both", []string{models.PermComplianceRead, models.PermHostsRead})
	for _, key := range []string{complianceOnly, hostsOnly} {
		resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/crypto/plan", nil, key)
		requireStatus(t, resp, http.StatusForbidden)
	}

	var plan compliance.CryptoMigrationPlan
	resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/crypto/plan", nil, both)
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatalf("decode plan: %v", err)
	}
	if plan.Policy.ID != compliance.CryptoPolicyCNSA20 || plan.TotalHosts != 1 || len(plan.Hosts) != 1 || plan.Hosts[0].HostID != hostID {
		t.Fatalf("unexpected default crypto plan: %+v", plan)
	}
	for _, marker := range []string{"hst_other", "other-host", "other-leak", "fp-other-leak", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1"} {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("plan leaked marker %q without runtime:read / from other workspace", marker)
		}
	}

	for _, policyID := range []string{compliance.CryptoPolicyNISTIR8547, compliance.CryptoPolicyEUDORA} {
		var policyPlan compliance.CryptoMigrationPlan
		resp = env.request(http.MethodGet, "/api/v1/crypto/plan?policy="+policyID, nil, "", &policyPlan)
		requireStatus(t, resp, http.StatusOK)
		if policyPlan.Policy.ID != policyID || policyPlan.TotalHosts != 1 {
			t.Fatalf("policy plan %s = %+v", policyID, policyPlan)
		}
	}
	resp = env.request(http.MethodGet, "/api/v1/crypto/plan?policy=unknown_policy", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
	resp = env.request(http.MethodGet, "/api/v1/crypto/plan?tag=env=nonexistent", nil, "", &plan)
	requireStatus(t, resp, http.StatusOK)
	if plan.TotalHosts != 0 || len(plan.Hosts) != 0 {
		t.Fatalf("empty tag plan = %+v", plan)
	}
	resp = env.request(http.MethodGet, "/api/v1/crypto/plan?tag==bad", nil, "", nil)
	requireStatus(t, resp, http.StatusBadRequest)
}

func TestEvidencePackRBACMatrix(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	now := time.Now().UTC()
	env.ingestPacksHost(t, "packs-rbac", packsCleanFacts("packs-rbac", now), map[string]string{"env": "prod"})

	required := []string{
		models.PermComplianceExport,
		models.PermFindingsRead,
		models.PermHostsRead,
		models.PermComplianceRead,
	}
	for i, missing := range required {
		scopes := make([]string, 0, len(required)-1)
		for j, perm := range required {
			if j != i {
				scopes = append(scopes, perm)
			}
		}
		key := env.createScopedKey(t, "pack-missing-"+missing, scopes)
		resp, raw := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/compliance/evidence-pack", nil, key)
		requireStatus(t, resp, http.StatusForbidden)
		var errBody map[string]string
		if err := json.Unmarshal(raw, &errBody); err != nil || errBody["error"] == "" {
			t.Fatalf("missing %s error body = %s", missing, string(raw))
		}
	}

	fullKey := env.createScopedKey(t, "pack-all-four", required)
	resp, _ := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/compliance/evidence-pack", nil, fullKey)
	requireStatus(t, resp, http.StatusOK)

	hostsOnly := env.createScopedKey(t, "packs-hosts-only", []string{models.PermHostsRead})
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks", nil, hostsOnly)
	requireStatus(t, resp, http.StatusForbidden)
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, hostsOnly)
	requireStatus(t, resp, http.StatusForbidden)
	complianceOnly := env.createScopedKey(t, "packs-compliance-only-fw", []string{models.PermComplianceRead})
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks", nil, complianceOnly)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu", nil, complianceOnly)
	requireStatus(t, resp, http.StatusOK)
}

func TestEvidencePackSignedAndUnsigned(t *testing.T) {
	t.Parallel()
	key, err := testProofKey()
	if err != nil {
		t.Fatalf("load proof key: %v", err)
	}
	_, wrongPubPEM, _, err := keymaterial.GenerateP256KeyPair("packs-wrong")
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	wrongPub, err := keymaterial.ParsePublicKeyPEM(wrongPubPEM, "packs-wrong", 4096)
	if err != nil {
		t.Fatalf("parse wrong public key: %v", err)
	}

	fullScopes := []string{
		models.PermComplianceExport,
		models.PermFindingsRead,
		models.PermHostsRead,
		models.PermComplianceRead,
	}

	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		env := newPacksTestEnv(t, func(o *api.Options) {
			o.ProofSigningKey = key.priv
		})
		now := time.Now().UTC()
		hostID, _ := env.ingestPacksHost(t, "packs-signed", packsCleanFacts("packs-signed", now), map[string]string{"env": "prod"})
		seedPacksOtherWorkspace(t, env.store)
		seedPacksFinding(t, env.store, models.DefaultWorkspaceID, hostID, "packs-signed", "fp-primary-secret", "Primary private finding marker", models.CategoryExposure, models.SeverityHigh)
		packKey := env.createScopedKey(t, "signed-pack", fullScopes)

		resp, archive := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/compliance/evidence-pack", nil, packKey)
		requireStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("Content-Type"); got != "application/gzip" {
			t.Fatalf("content type = %q", got)
		}
		if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="vulnfrog-evidence-pack.tar.gz"` {
			t.Fatalf("content disposition = %q", got)
		}
		if got := resp.Header.Get("X-Vulnfrog-Signed"); got != "true" {
			t.Fatalf("X-Vulnfrog-Signed = %q, want true", got)
		}
		if got := resp.Header.Get("X-Vulnfrog-Signing-Key-ID"); got != key.keyID {
			t.Fatalf("X-Vulnfrog-Signing-Key-ID = %q, want %q", got, key.keyID)
		}

		verify, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{PubKey: key.pub})
		if err != nil {
			t.Fatalf("verify signed archive: %v (errors=%v)", err, verify.Errors)
		}
		if !verify.Valid || !verify.Signed || !verify.SignatureVerified || verify.VerificationMode != compliance.VerifyModeSignedAndVerified {
			t.Fatalf("unexpected signed verification: %+v", verify)
		}
		if verify.SigningKeyID != key.keyID || verify.Manifest == nil {
			t.Fatalf("signed verification metadata mismatch: %+v", verify)
		}
		manifest := verify.Manifest
		if manifest.Schema != compliance.EvidencePackSchema || manifest.ToolVersion != version.Version ||
			manifest.WorkspaceID != models.DefaultWorkspaceID || manifest.HostCount != 1 || !manifest.Signed ||
			manifest.SigningKeyID != key.keyID || manifest.SignatureAlg != compliance.EvidencePackSignatureAlg {
			t.Fatalf("unexpected manifest metadata: %+v", manifest)
		}

		noKey, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{})
		if err != nil {
			t.Fatalf("verify signed without key returned error: %v", err)
		}
		if noKey.Valid || !noKey.Signed || noKey.SignatureVerified || len(noKey.Errors) == 0 {
			t.Fatalf("signed pack verified without a key: %+v", noKey)
		}
		downgrade, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{AllowUnsigned: true})
		if err != nil {
			t.Fatalf("verify signed with allow-unsigned returned error: %v", err)
		}
		if downgrade.Valid || downgrade.VerificationMode != "" {
			t.Fatalf("signed pack accepted under allow-unsigned downgrade: %+v", downgrade)
		}
		wrongKey, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{PubKey: wrongPub})
		if err != nil {
			t.Fatalf("verify signed with wrong key returned error: %v", err)
		}
		if wrongKey.Valid || wrongKey.SignatureVerified {
			t.Fatalf("signed pack verified with wrong public key: %+v", wrongKey)
		}

		var expectedFrameworks []string
		for _, fw := range compliance.ListFrameworks() {
			expectedFrameworks = append(expectedFrameworks, fw.ID)
		}
		sort.Strings(expectedFrameworks)
		if strings.Join(manifest.Frameworks, ",") != strings.Join(expectedFrameworks, ",") {
			t.Fatalf("manifest frameworks = %v, want %v", manifest.Frameworks, expectedFrameworks)
		}
		if len(manifest.Files) != 5+len(expectedFrameworks) {
			t.Fatalf("manifest files = %d, want %d", len(manifest.Files), 5+len(expectedFrameworks))
		}

		entries := readEvidencePackEntries(t, archive)
		if marker := evidencePackEntriesContain(entries, "hst_other", "other-host", "other-leak", "fp-other-leak"); marker != "" {
			t.Fatalf("other workspace data leaked into evidence pack: %s", marker)
		}
		if !strings.Contains(string(entries["host-summary.json"]), hostID) {
			t.Fatal("evidence pack host-summary missing primary host")
		}
		if !strings.Contains(string(entries["poam.csv"]), "Primary private finding marker") {
			t.Fatal("evidence pack poam.csv missing primary finding")
		}
		if !strings.Contains(string(entries["manifest.json"]), `"signed":true`) {
			t.Fatal("manifest.json missing signed=true")
		}

		mergeKey := env.createScopedKey(t, "signed-pack-merge", fullScopes)
		resp, archive = env.doJSON(http.MethodPost, "/api/v1/compliance/evidence-pack?frameworks=cis_rhel&tag=env=prod", map[string]any{
			"frameworks": []string{"cis_ubuntu"},
			"tags":       []string{"env=prod"},
		}, mergeKey, nil)
		requireStatus(t, resp, http.StatusOK)
		merged, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{PubKey: key.pub})
		if err != nil || !merged.Valid || merged.Manifest == nil {
			t.Fatalf("verify merged pack: err=%v result=%+v", err, merged)
		}
		if got := strings.Join(merged.Manifest.Frameworks, ","); got != "cis_rhel,cis_ubuntu" {
			t.Fatalf("merged frameworks = %q, want cis_rhel,cis_ubuntu", got)
		}
		if merged.Manifest.HostCount != 1 {
			t.Fatalf("merged pack host count = %d, want 1", merged.Manifest.HostCount)
		}

		resp, archive = env.doJSON(http.MethodPost, "/api/v1/compliance/evidence-pack", map[string]any{"include_verified": true}, mergeKey, nil)
		requireStatus(t, resp, http.StatusOK)
		includeVerified, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{PubKey: key.pub})
		if err != nil {
			t.Fatalf("verify include_verified pack: %v", err)
		}
		if !includeVerified.Valid || !includeVerified.Signed || !includeVerified.SignatureVerified ||
			includeVerified.VerificationMode != compliance.VerifyModeSignedAndVerified {
			t.Fatalf("include_verified pack verification = %+v", includeVerified)
		}

		for _, tc := range []struct {
			name    string
			path    string
			body    []byte
			headers map[string]string
		}{
			{name: "malformed json", path: "/api/v1/compliance/evidence-pack", body: []byte("{"), headers: map[string]string{"Content-Type": "application/json"}},
			{name: "invalid framework body", path: "/api/v1/compliance/evidence-pack", body: []byte(`{"frameworks":["bogus"]}`), headers: map[string]string{"Content-Type": "application/json"}},
			{name: "invalid tag body", path: "/api/v1/compliance/evidence-pack", body: []byte(`{"tags":["=bad"]}`), headers: map[string]string{"Content-Type": "application/json"}},
			{name: "removed framework body", path: "/api/v1/compliance/evidence-pack", body: []byte(`{"frameworks":["soc2"]}`), headers: map[string]string{"Content-Type": "application/json"}},
			{name: "removed framework query", path: "/api/v1/compliance/evidence-pack?frameworks=hipaa", body: nil, headers: nil},
			{name: "invalid framework query", path: "/api/v1/compliance/evidence-pack?frameworks=cis_ubuntu,bogus", body: nil, headers: nil},
			{name: "invalid tag query", path: "/api/v1/compliance/evidence-pack?tag==bad", body: nil, headers: nil},
		} {
			resp, _ := env.requestRawWithClient(&http.Client{}, http.MethodPost, tc.path, tc.body, mergeKey, tc.headers)
			requireStatus(t, resp, http.StatusBadRequest)
		}
	})

	t.Run("unsigned", func(t *testing.T) {
		t.Parallel()
		env := newPacksTestEnv(t)
		now := time.Now().UTC()
		env.ingestPacksHost(t, "packs-unsigned", packsCleanFacts("packs-unsigned", now), map[string]string{"env": "prod"})
		packKey := env.createScopedKey(t, "unsigned-pack", fullScopes)

		resp, archive := env.rawRequestWithClient(&http.Client{}, http.MethodPost, "/api/v1/compliance/evidence-pack", nil, packKey)
		requireStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("Content-Type"); got != "application/gzip" {
			t.Fatalf("content type = %q", got)
		}
		if got := resp.Header.Get("X-Vulnfrog-Signed"); got != "false" {
			t.Fatalf("X-Vulnfrog-Signed = %q, want false", got)
		}
		if values := resp.Header.Values("X-Vulnfrog-Signing-Key-ID"); len(values) != 0 {
			t.Fatalf("unsigned pack set signing key id header: %v", values)
		}

		defaultCheck, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{})
		if err != nil {
			t.Fatalf("default verify unsigned returned error: %v", err)
		}
		if defaultCheck.Valid || defaultCheck.Signed || len(defaultCheck.Errors) == 0 {
			t.Fatalf("unsigned pack passed default verifier: %+v", defaultCheck)
		}
		integrity, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{AllowUnsigned: true})
		if err != nil {
			t.Fatalf("allow-unsigned verify returned error: %v", err)
		}
		if !integrity.Valid || integrity.Signed || integrity.SignatureVerified ||
			integrity.VerificationMode != compliance.VerifyModeIntegrityOnly || integrity.SigningKeyID != "" {
			t.Fatalf("unexpected unsigned verification: %+v", integrity)
		}
		if integrity.Manifest == nil || integrity.Manifest.Signed || integrity.Manifest.SigningKeyID != "" || integrity.Manifest.SignatureAlg != "" {
			t.Fatalf("unexpected unsigned manifest: %+v", integrity.Manifest)
		}
		withKey, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{
			PubKey:        key.pub,
			AllowUnsigned: true,
		})
		if err != nil {
			t.Fatalf("unsigned verify with pubkey returned error: %v", err)
		}
		if withKey.Valid {
			t.Fatalf("unsigned pack verified with public key: %+v", withKey)
		}

		entries := readEvidencePackEntries(t, archive)
		if got := evidencePackEntriesContain(entries, `"signed":true`); got != "" {
			t.Fatalf("unsigned manifest unexpectedly signed: %s", got)
		}
	})
}

func TestCompliancePackEmptyTagSkipsFindingLookup(t *testing.T) {
	t.Parallel()
	rec := &packsRecordingStore{}
	env := newPacksTestEnv(t, func(o *api.Options) {
		rec.Store = o.Store
		o.Store = rec
	})
	now := time.Now().UTC()
	hostID, _ := env.ingestPacksHost(t, "packs-tag-host", packsCleanFacts("packs-tag-host", now), map[string]string{"env": "prod"})
	seedPacksOtherWorkspace(t, env.store)
	seedPacksFinding(t, env.store, models.DefaultWorkspaceID, hostID, "packs-tag-host", "fp-primary-secret", "Primary secret finding marker", models.CategoryExposure, models.SeverityCritical)

	rec.resetFilters()
	resp, raw := env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag=env=missing", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if filters := rec.recordedFilters(); len(filters) != 0 {
		t.Fatalf("empty tag framework evaluation queried findings: %+v", filters)
	}
	var eval compliance.FrameworkEvaluation
	if err := json.Unmarshal(raw, &eval); err != nil {
		t.Fatalf("decode empty tag evaluation: %v", err)
	}
	if eval.TotalHosts != 0 || len(eval.Controls) == 0 {
		t.Fatalf("empty tag evaluation = %+v", eval)
	}
	if marker := evidencePackEntriesContain(map[string][]byte{"body": raw}, "fp-primary-secret", "other-leak", "hst_other"); marker != "" {
		t.Fatalf("empty tag evaluation leaked finding or other workspace data: %s", marker)
	}

	rec.resetFilters()
	resp, archive := env.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?tag=env=missing", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if filters := rec.recordedFilters(); len(filters) != 0 {
		t.Fatalf("empty tag evidence pack queried findings: %+v", filters)
	}
	entries := readEvidencePackEntries(t, archive)
	var manifest compliance.EvidencePackManifest
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.HostCount != 0 {
		t.Fatalf("empty tag pack host_count = %d, want 0", manifest.HostCount)
	}
	if marker := evidencePackEntriesContain(entries, "packs-tag-host", "fp-primary-secret", "Primary secret finding marker", "other-host", "other-leak", "hst_other", "fp-other-leak"); marker != "" {
		t.Fatalf("empty tag evidence pack leaked workspace data: %s", marker)
	}

	rec.resetFilters()
	resp = env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag=env=prod", nil, "", &eval)
	requireStatus(t, resp, http.StatusOK)
	if eval.TotalHosts != 1 {
		t.Fatalf("prod tag evaluation total_hosts = %d, want 1", eval.TotalHosts)
	}
	filters := rec.recordedFilters()
	if len(filters) != 1 || len(filters[0].HostIDs) != 1 || filters[0].HostIDs[0] != hostID || filters[0].Tags["env"] != "prod" {
		t.Fatalf("prod tag finding filter = %+v", filters)
	}

	rec.resetFilters()
	complianceOnlyKey := env.createScopedKey(t, "packs-no-findings-read", []string{models.PermComplianceRead})
	resp, _ = env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_ubuntu?tag=env=prod", nil, complianceOnlyKey)
	requireStatus(t, resp, http.StatusOK)
	if filters := rec.recordedFilters(); len(filters) != 0 {
		t.Fatalf("framework evaluation without findings:read queried findings: %+v", filters)
	}

	rec.resetFilters()
	resp, archive = env.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?tag=env=prod", nil, "")
	requireStatus(t, resp, http.StatusOK)
	filters = rec.recordedFilters()
	if len(filters) != 1 || len(filters[0].HostIDs) != 1 || filters[0].HostIDs[0] != hostID || filters[0].Tags["env"] != "prod" {
		t.Fatalf("prod tag evidence pack finding filter = %+v", filters)
	}
	entries = readEvidencePackEntries(t, archive)
	if marker := evidencePackEntriesContain(entries, "other-host", "other-leak", "hst_other", "fp-other-leak"); marker != "" {
		t.Fatalf("prod evidence pack leaked other workspace data: %s", marker)
	}
	if marker := evidencePackEntriesContain(entries, "packs-tag-host", "Primary secret finding marker"); marker == "" {
		t.Fatal("prod evidence pack missing primary host data")
	}
}

func TestIngestCryptoAssetsRejectsMalformedAndOversized(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	ctx := context.Background()
	hostID, agentToken := env.enrollNamedHost("packs-ingest")

	validLibPath := "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1"
	baseFacts := testSnapshotFacts()
	baseFacts.Host.Hostname = "packs-ingest"
	baseFacts.CryptoAssets = &models.CryptoAssetEvidence{
		LoadedLibs: []models.LoadedCryptoLibrary{{
			Library:      "libcrypto",
			Path:         validLibPath,
			Version:      "3.5.1",
			Provenance:   "dpkg_owner",
			ProcessCount: 1,
			SamplePIDs:   []int{42},
			SampleComms:  []string{"nginx"},
		}},
	}
	resp := env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         baseFacts,
		"snapshot_mode": models.SnapshotModeFull,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)

	fastFacts := testSnapshotFacts()
	fastFacts.Host.Hostname = "packs-ingest"
	resp = env.request(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
		"facts":         fastFacts,
		"snapshot_mode": models.SnapshotModeFast,
	}, agentToken, nil)
	requireStatus(t, resp, http.StatusOK)
	latest, err := env.store.GetLatestSnapshot(ctx, models.DefaultWorkspaceID, hostID)
	if err != nil {
		t.Fatalf("load latest snapshot: %v", err)
	}
	if latest.Facts.CryptoAssets == nil || len(latest.Facts.CryptoAssets.LoadedLibs) != 1 ||
		latest.Facts.CryptoAssets.LoadedLibs[0].Path != validLibPath {
		t.Fatalf("fast mode did not preserve crypto_assets: %+v", latest.Facts.CryptoAssets)
	}

	oversizedLibs := make([]models.LoadedCryptoLibrary, models.MaxCryptoLoadedLibs+1)
	for i := range oversizedLibs {
		oversizedLibs[i] = models.LoadedCryptoLibrary{
			Library:      "libcrypto",
			Path:         fmt.Sprintf("/usr/lib/libcrypto.so.%d", i),
			ProcessCount: 1,
		}
	}
	oversizedAnchors := make([]models.CATrustAnchor, models.MaxCryptoTrustAnchors+1)
	for i := range oversizedAnchors {
		oversizedAnchors[i] = models.CATrustAnchor{
			SourcePath: "/etc/ssl/certs/ca-certificates.crt",
			Subject:    "CN=Anchor",
			SHA256:     fmt.Sprintf("%064x", i),
		}
	}
	longPathLibs := make([]models.LoadedCryptoLibrary, models.MaxCryptoLoadedLibs)
	for i := range longPathLibs {
		longPathLibs[i] = models.LoadedCryptoLibrary{
			Library:      "libcrypto",
			Path:         "/usr/lib/" + strings.Repeat("a", 4080) + fmt.Sprintf("%03d.so", i),
			ProcessCount: 1,
		}
	}

	cases := []struct {
		name   string
		assets *models.CryptoAssetEvidence
	}{
		{
			name: "invalid loaded library process count",
			assets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{{
				Library: "libcrypto", Path: "/usr/lib/libcrypto.so.3", ProcessCount: 0,
			}}},
		},
		{
			name: "invalid trust anchor sha256",
			assets: &models.CryptoAssetEvidence{TrustAnchors: []models.CATrustAnchor{{
				SourcePath: "/etc/ssl/certs/ca-certificates.crt", Subject: "CN=Bad", SHA256: "not-a-sha256",
			}}, TrustAnchorTotal: 1},
		},
		{
			name:   "loaded libs limit exceeded",
			assets: &models.CryptoAssetEvidence{LoadedLibs: oversizedLibs},
		},
		{
			name:   "trust anchors limit exceeded",
			assets: &models.CryptoAssetEvidence{TrustAnchors: oversizedAnchors, TrustAnchorTotal: len(oversizedAnchors)},
		},
		{
			name:   "serialized bytes exceeded",
			assets: &models.CryptoAssetEvidence{LoadedLibs: longPathLibs},
		},
	}
	for _, tc := range cases {
		for _, mode := range []string{models.SnapshotModeFull, models.SnapshotModeFast} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				facts := testSnapshotFacts()
				facts.Host.Hostname = "packs-ingest"
				facts.CryptoAssets = tc.assets
				resp, raw := env.rawRequest(http.MethodPost, "/api/v1/ingest/snapshot", map[string]any{
					"facts":         facts,
					"snapshot_mode": mode,
				}, agentToken)
				requireStatus(t, resp, http.StatusBadRequest)
				var errBody map[string]string
				if err := json.Unmarshal(raw, &errBody); err != nil || errBody["error"] == "" {
					t.Fatalf("rejection body = %s", string(raw))
				}
			})
		}
	}
}

func TestComplianceCISKubernetesEndToEnd(t *testing.T) {
	t.Parallel()
	env := newPacksTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := env.store.EnsureWorkspace(ctx, models.Workspace{ID: "ws_other_k8s", Name: "Other K8s", CreatedAt: now}); err != nil {
		t.Fatalf("EnsureWorkspace: %v", err)
	}
	saveCluster := func(ws, name string, findings []k8s.PostureFinding) {
		t.Helper()
		postureBytes, err := json.Marshal(k8s.PostureReport{
			ClusterName:   name,
			CloudProvider: "eks",
			EvaluatedAt:   now.Add(-5 * time.Minute),
			Complete:      true,
			Findings:      findings,
		})
		if err != nil {
			t.Fatalf("marshal posture: %v", err)
		}
		auditBytes, err := json.Marshal(k8s.AuditReport{
			LinesScanned: 100,
			Findings:     []k8s.AuditFinding{},
		})
		if err != nil {
			t.Fatalf("marshal audit: %v", err)
		}
		if err := env.store.SaveK8sPostureSnapshot(ctx, store.K8sPostureSnapshot{
			WorkspaceID:          ws,
			ClusterName:          name,
			CloudProvider:        "eks",
			Complete:             true,
			PostureScore:         90,
			PostureFindingsCount: len(findings),
			PostureJSON:          postureBytes,
			AuditJSON:            auditBytes,
			AttackPathsJSON:      []byte(`[]`),
			WarningsJSON:         []byte(`[]`),
			EvaluatedAt:          now.Add(-5 * time.Minute),
			CreatedAt:            now.Add(-5 * time.Minute),
		}); err != nil {
			t.Fatalf("SaveK8sPostureSnapshot(%s/%s): %v", ws, name, err)
		}
	}

	saveCluster(models.DefaultWorkspaceID, "prod-clean", []k8s.PostureFinding{})
	saveCluster(models.DefaultWorkspaceID, "prod-priv", []k8s.PostureFinding{{
		RuleID:   "K8S-001",
		Severity: models.SeverityCritical,
		Resource: "priv-pod",
		Kind:     "Pod",
	}})
	saveCluster("ws_other_k8s", "other-cluster-leak", []k8s.PostureFinding{{
		RuleID:   "K8S-007",
		Severity: models.SeverityCritical,
		Resource: "leak-binding",
		Kind:     "ClusterRoleBinding",
	}})

	var listing struct {
		Frameworks []compliance.FrameworkInfo `json:"frameworks"`
	}
	resp := env.request(http.MethodGet, "/api/v1/compliance/frameworks", nil, "", &listing)
	requireStatus(t, resp, http.StatusOK)
	if len(listing.Frameworks) != 3 {
		t.Fatalf("host frameworks count = %d, want 3", len(listing.Frameworks))
	}

	var eval compliance.FrameworkEvaluation
	resp = env.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_kubernetes", nil, "", &eval)
	requireStatus(t, resp, http.StatusOK)
	if eval.Framework.ID != compliance.FrameworkCISKubernetes || eval.TotalHosts != 2 || eval.ObservedHosts != 2 {
		t.Fatalf("unexpected cis_kubernetes header: %+v", eval)
	}
	if got := packsFindControl(t, eval, "5.2.1").Status; got != compliance.FrameworkStatusFail {
		t.Fatalf("5.2.1 status = %q, want fail", got)
	}
	if got := packsFindControl(t, eval, "5.1.1").Status; got != compliance.FrameworkStatusPass {
		t.Fatalf("5.1.1 status = %q, want pass (other workspace K8S-007 must not leak)", got)
	}
	if got := packsFindControl(t, eval, "1.2.1").Status; got != compliance.FrameworkStatusPass {
		t.Fatalf("1.2.1 status = %q, want pass", got)
	}
	_, rawEval := env.rawRequest(http.MethodGet, "/api/v1/compliance/frameworks/cis_kubernetes", nil, "")
	if strings.Contains(string(rawEval), "other-cluster-leak") {
		t.Fatalf("other workspace cluster leaked into cis_kubernetes evaluation")
	}

	complianceOnlyKey := env.createScopedKey(t, "k8s-compliance-only", []string{models.PermComplianceRead})
	resp, rawScoped := env.rawRequestWithClient(&http.Client{}, http.MethodGet, "/api/v1/compliance/frameworks/cis_kubernetes", nil, complianceOnlyKey)
	requireStatus(t, resp, http.StatusOK)
	var scopedEval compliance.FrameworkEvaluation
	if err := json.Unmarshal(rawScoped, &scopedEval); err != nil {
		t.Fatalf("decode scoped cis_kubernetes eval: %v", err)
	}
	for _, ctl := range scopedEval.Controls {
		if len(ctl.HostEvidence) != 0 {
			t.Fatalf("compliance:read-only caller received cluster HostEvidence on %s", ctl.ControlID)
		}
	}

	resp, archive := env.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?frameworks=cis_kubernetes", nil, "")
	requireStatus(t, resp, http.StatusOK)
	verifyRes, err := compliance.VerifyEvidencePackReader(bytes.NewReader(archive), compliance.EvidencePackVerifyOptions{AllowUnsigned: true})
	if err != nil || !verifyRes.Valid {
		t.Fatalf("verify cis_kubernetes evidence pack: err=%v res=%+v", err, verifyRes)
	}
	entries := readEvidencePackEntries(t, archive)
	var packEval compliance.FrameworkEvaluation
	if err := json.Unmarshal(entries["frameworks/cis_kubernetes.json"], &packEval); err != nil {
		t.Fatalf("decode frameworks/cis_kubernetes.json: %v", err)
	}
	if packEval.TotalHosts != 2 || packsFindControl(t, packEval, "5.2.1").Status != compliance.FrameworkStatusFail ||
		packsFindControl(t, packEval, "5.1.1").Status != compliance.FrameworkStatusPass {
		t.Fatalf("unexpected evidence pack cis_kubernetes evaluation: %+v", packEval)
	}
	if strings.Contains(string(entries["frameworks/cis_kubernetes.json"]), "other-cluster-leak") {
		t.Fatalf("other workspace cluster leaked into cis_kubernetes evidence pack")
	}

	// Workspace exceeding the 200-cluster list cap must fail closed to unknown rather than falsely passing.
	truncEnv := newPacksTestEnv(t)
	postureClean, err := json.Marshal(k8s.PostureReport{
		ClusterName: "c", CloudProvider: "eks", EvaluatedAt: now.Add(-2 * time.Minute), Complete: true, Findings: []k8s.PostureFinding{},
	})
	if err != nil {
		t.Fatalf("marshal clean posture: %v", err)
	}
	postureFail, err := json.Marshal(k8s.PostureReport{
		ClusterName: "c", CloudProvider: "eks", EvaluatedAt: now.Add(-3 * time.Minute), Complete: true,
		Findings: []k8s.PostureFinding{{RuleID: "K8S-001", Severity: models.SeverityCritical, Resource: "hidden-priv", Kind: "Pod"}},
	})
	if err != nil {
		t.Fatalf("marshal failing posture: %v", err)
	}
	auditClean, err := json.Marshal(k8s.AuditReport{LinesScanned: 10, Findings: []k8s.AuditFinding{}})
	if err != nil {
		t.Fatalf("marshal clean audit: %v", err)
	}
	if err := truncEnv.store.SaveK8sPostureSnapshot(ctx, store.K8sPostureSnapshot{
		WorkspaceID: models.DefaultWorkspaceID, ClusterName: "cluster-000-oldest-failing", CloudProvider: "eks",
		Complete: true, PostureScore: 50, PostureFindingsCount: 1, PostureJSON: postureFail, AuditJSON: auditClean,
		AttackPathsJSON: []byte(`[]`), WarningsJSON: []byte(`[]`), EvaluatedAt: now.Add(-3 * time.Minute), CreatedAt: now.Add(-3 * time.Minute),
	}); err != nil {
		t.Fatalf("save failing cluster: %v", err)
	}
	for i := 1; i <= 200; i++ {
		if err := truncEnv.store.SaveK8sPostureSnapshot(ctx, store.K8sPostureSnapshot{
			WorkspaceID: models.DefaultWorkspaceID, ClusterName: fmt.Sprintf("cluster-%03d", i), CloudProvider: "eks",
			Complete: true, PostureScore: 100, PostureJSON: postureClean, AuditJSON: auditClean,
			AttackPathsJSON: []byte(`[]`), WarningsJSON: []byte(`[]`), EvaluatedAt: now.Add(-2 * time.Minute), CreatedAt: now.Add(-2 * time.Minute),
		}); err != nil {
			t.Fatalf("save cluster %d: %v", i, err)
		}
	}
	var truncEval compliance.FrameworkEvaluation
	resp = truncEnv.request(http.MethodGet, "/api/v1/compliance/frameworks/cis_kubernetes", nil, "", &truncEval)
	requireStatus(t, resp, http.StatusOK)
	if got := packsFindControl(t, truncEval, "5.2.1").Status; got != compliance.FrameworkStatusUnknown {
		t.Fatalf("truncated 201-cluster evaluate 5.2.1 = %q, want unknown", got)
	}
	resp, truncArchive := truncEnv.rawRequest(http.MethodPost, "/api/v1/compliance/evidence-pack?frameworks=cis_kubernetes", nil, "")
	requireStatus(t, resp, http.StatusOK)
	truncEntries := readEvidencePackEntries(t, truncArchive)
	var truncPackEval compliance.FrameworkEvaluation
	if err := json.Unmarshal(truncEntries["frameworks/cis_kubernetes.json"], &truncPackEval); err != nil {
		t.Fatalf("decode truncated pack eval: %v", err)
	}
	if got := packsFindControl(t, truncPackEval, "5.2.1").Status; got != compliance.FrameworkStatusUnknown {
		t.Fatalf("truncated 201-cluster evidence-pack 5.2.1 = %q, want unknown", got)
	}
}
