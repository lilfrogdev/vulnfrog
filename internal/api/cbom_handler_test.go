package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store/sqlite"
	"github.com/lilfrogdev/vulnfrog/internal/testdb"
)

func cbomTestPrincipal(perms ...string) *auth.Principal {
	return &auth.Principal{
		Kind:        auth.PrincipalUser,
		ID:          "usr_cbom",
		WorkspaceID: models.DefaultWorkspaceID,
		Permissions: perms,
	}
}

func seedCBOMHost(t *testing.T, st *sqlite.SQLiteStore, host models.Host, snap *models.Snapshot) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if host.ID == "" {
		host.ID = "hst_cbom"
	}
	host.WorkspaceID = models.DefaultWorkspaceID
	if host.Hostname == "" {
		host.Hostname = host.ID
	}
	if host.Status == "" {
		host.Status = models.HostStatusOnline
	}
	if host.CreatedAt.IsZero() {
		host.CreatedAt = now
	}
	if host.LastHeartbeatAt.IsZero() {
		host.LastHeartbeatAt = now
	}
	if snap != nil {
		if snap.ID == "" {
			snap.ID = "snp_" + host.ID
		}
		snap.WorkspaceID = models.DefaultWorkspaceID
		snap.HostID = host.ID
		if snap.CollectedAt.IsZero() {
			snap.CollectedAt = now
		}
		if snap.CreatedAt.IsZero() {
			snap.CreatedAt = now
		}
		host.LatestSnapshotID = snap.ID
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		t.Fatalf("upsert host %s: %v", host.ID, err)
	}
	if snap != nil {
		if err := st.CreateSnapshot(ctx, *snap); err != nil {
			t.Fatalf("create snapshot %s: %v", snap.ID, err)
		}
	}
}

func newCBOMTestServer(t *testing.T) *Server {
	t.Helper()
	st := testdb.OpenMemory(t, apiTestDBTemplate, sqlite.Open)
	return &Server{store: st}
}

func seedCBOMFixtures(t *testing.T, s *Server) {
	t.Helper()
	st := s.store.(*sqlite.SQLiteStore)
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	trusted := true
	seedCBOMHost(t, st, models.Host{
		ID: "hst_prod", Hostname: "prod.cbom", Tags: map[string]string{"env": "prod"},
	}, &models.Snapshot{
		ID: "snp_prod",
		Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				FIPSEnabled:      true,
				CryptoPolicy:     "FIPS",
				SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
				SSHPQCKex:        true,
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "prod.cbom:443", Subject: "CN=prod.cbom", Issuer: "CN=Test CA",
				NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
				KeyExchange: "X25519MLKEM768", PQCKeyExchange: true, PublicKeyAlgo: "ECDSA", PublicKeyBits: 256,
				SignatureAlgo: "ML-DSA-65", TrustVerified: &trusted,
			}},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 55, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
			},
		},
	})
	seedCBOMHost(t, st, models.Host{
		ID: "hst_dev", Hostname: "dev.cbom", Tags: map[string]string{"env": "dev"},
	}, &models.Snapshot{
		ID: "snp_dev",
		Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "dev.cbom:443", Subject: "CN=dev.cbom", Issuer: "CN=Test CA",
				NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				KeyExchange: "ECDHE", PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
			}},
		},
	})
}

func callCBOM(t *testing.T, s *Server, target string, p *auth.Principal) (*httptest.ResponseRecorder, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	s.handleCryptoCBOM(rec, req, p)
	return rec, rec.Body.String()
}

func TestHandleCryptoCBOMPermissions(t *testing.T) {
	t.Parallel()
	s := newCBOMTestServer(t)
	seedCBOMFixtures(t, s)
	all := []string{
		models.PermComplianceExport, models.PermHostsRead, models.PermFindingsRead,
		models.PermComplianceRead, models.PermRuntimeRead,
	}

	cases := []struct {
		name string
		p    *auth.Principal
		want int
	}{
		{name: "nil principal", p: nil, want: http.StatusForbidden},
		{name: "missing export", p: cbomTestPrincipal(models.PermHostsRead), want: http.StatusForbidden},
		{name: "missing hosts read", p: cbomTestPrincipal(models.PermComplianceExport), want: http.StatusForbidden},
		{name: "required perms", p: cbomTestPrincipal(all...), want: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, body := callCBOM(t, s, "/api/v1/crypto/cbom", tc.p)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, body)
			}
			if tc.want == http.StatusOK {
				if got := rec.Header().Get("Content-Type"); got != compliance.CBOMMediaType {
					t.Fatalf("Content-Type = %q, want %q", got, compliance.CBOMMediaType)
				}
			}
		})
	}
}

func TestHandleCryptoCBOMProjection(t *testing.T) {
	t.Parallel()
	s := newCBOMTestServer(t)
	seedCBOMFixtures(t, s)

	basePerms := []string{models.PermComplianceExport, models.PermHostsRead, models.PermFindingsRead}
	rec, body := callCBOM(t, s, "/api/v1/crypto/cbom", cbomTestPrincipal(basePerms...))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, body)
	}
	if got := rec.Header().Get("Content-Type"); got != compliance.CBOMMediaType {
		t.Fatalf("Content-Type = %q", got)
	}
	if !json.Valid([]byte(body)) {
		t.Fatalf("response is not valid JSON: %s", body)
	}
	if !strings.Contains(body, "prod.cbom:443") || !strings.Contains(body, `"value":"installed"`) {
		t.Fatalf("projected CBOM missing TLS cert or installed library: %s", body)
	}
	for _, hidden := range []string{
		`"vulnfrog:fips_enabled"`, `"vulnfrog:ssh_pqc_kex"`, `"value":"configured"`,
		`"type":"ssh"`, "mlkem768x25519-sha256", `"value":"loaded"`, "libcrypto.so.3",
	} {
		if strings.Contains(body, hidden) {
			t.Fatalf("unprivileged CBOM leaked %q: %s", hidden, body)
		}
	}

	full := append(append([]string{}, basePerms...), models.PermComplianceRead, models.PermRuntimeRead)
	rec, body = callCBOM(t, s, "/api/v1/crypto/cbom", cbomTestPrincipal(full...))
	if rec.Code != http.StatusOK {
		t.Fatalf("full status = %d: %s", rec.Code, body)
	}
	for _, want := range []string{
		`"value":"configured"`, `"vulnfrog:fips_enabled"`, `"vulnfrog:ssh_pqc_kex"`,
		`"value":"loaded"`, "mlkem768x25519-sha256", "libcrypto.so.3",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("authorized CBOM missing %q: %s", want, body)
		}
	}
}

func TestHandleCryptoCBOMProjectionMinimumPermissions(t *testing.T) {
	t.Parallel()
	s := newCBOMTestServer(t)
	seedCBOMFixtures(t, s)

	minPerms := []string{models.PermComplianceExport, models.PermHostsRead}
	rec, body := callCBOM(t, s, "/api/v1/crypto/cbom", cbomTestPrincipal(minPerms...))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, body)
	}
	if !json.Valid([]byte(body)) {
		t.Fatalf("response is not valid JSON: %s", body)
	}
	if !strings.Contains(body, "prod.cbom:443") || !strings.Contains(body, `"value":"installed"`) {
		t.Fatalf("minimum-permission CBOM missing TLS cert or installed library: %s", body)
	}
	for _, hidden := range []string{
		`"vulnfrog:fips_enabled"`, `"vulnfrog:ssh_pqc_kex"`, `"value":"configured"`,
		`"type":"ssh"`, "mlkem768x25519-sha256", `"value":"loaded"`, "libcrypto.so.3",
	} {
		if strings.Contains(body, hidden) {
			t.Fatalf("minimum-permission CBOM leaked %q: %s", hidden, body)
		}
	}
}

func TestHandleCryptoCBOMFilters(t *testing.T) {
	t.Parallel()
	s := newCBOMTestServer(t)
	seedCBOMFixtures(t, s)
	p := cbomTestPrincipal(
		models.PermComplianceExport, models.PermHostsRead, models.PermFindingsRead,
		models.PermComplianceRead, models.PermRuntimeRead,
	)

	rec, body := callCBOM(t, s, "/api/v1/crypto/cbom?host=prod.cbom", p)
	if rec.Code != http.StatusOK {
		t.Fatalf("host filter status = %d: %s", rec.Code, body)
	}
	if !strings.Contains(body, "prod.cbom:443") || strings.Contains(body, "dev.cbom") {
		t.Fatalf("host filter mismatch: %s", body)
	}
	var doc compliance.CBOMDocument
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode host-filtered cbom: %v", err)
	}
	if got := propValue(doc.Metadata.Properties, "vulnfrog:hosts_total"); got != "1" {
		t.Fatalf("host-filtered hosts_total = %q", got)
	}

	rec, body = callCBOM(t, s, "/api/v1/crypto/cbom?tag=env%3Ddev", p)
	if rec.Code != http.StatusOK {
		t.Fatalf("tag filter status = %d: %s", rec.Code, body)
	}
	if !strings.Contains(body, "dev.cbom:443") || strings.Contains(body, "prod.cbom") {
		t.Fatalf("tag filter mismatch: %s", body)
	}

	rec, body = callCBOM(t, s, "/api/v1/crypto/cbom?tag=bad+key%3Dx", p)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid tag status = %d, want 400: %s", rec.Code, body)
	}
}

func propValue(props []compliance.CBOMProperty, name string) string {
	for _, prop := range props {
		if prop.Name == name {
			return prop.Value
		}
	}
	return ""
}
