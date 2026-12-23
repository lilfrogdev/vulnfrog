package compliance

import (
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func floatPtr(v float64) *float64 {
	return &v
}

func cryptoFleet() ([]models.Host, map[string]*models.Snapshot) {
	hosts := []models.Host{
		{ID: "h-pqc", Hostname: "pqc-host", Status: models.HostStatusOnline},
		{ID: "h-legacy", Hostname: "Legacy-Host", Status: models.HostStatusOnline},
		{ID: "h-file", Hostname: "file-only-host", Status: models.HostStatusOnline},
		{ID: "h-nosnap", Hostname: "no-snapshot-host", Status: models.HostStatusOffline},
	}

	snapshots := map[string]*models.Snapshot{
		"h-pqc": {HostID: "h-pqc", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				FIPSEnabled:      true,
				CryptoPolicy:     "FIPS",
				SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
				SSHPQCKex:        true,
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "pqc-host:443", TLSVersion: "TLS 1.3",
				KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
				PublicKeyAlgo: "ECDSA", PublicKeyBits: 384, SignatureAlgo: "SHA256-RSA",
			}},
		}},
		"h-legacy": {HostID: "h-legacy", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"},
			},
			TLSCerts: []models.TLSCertInfo{
				{
					Source: "probe", Target: "legacy-host:443", TLSVersion: "TLS 1.1",
					PublicKeyAlgo: "RSA", PublicKeyBits: 1024, SignatureAlgo: "SHA256-RSA",
				},
				{
					Source: "file", Target: "/etc/ssl/legacy.pem",
					PublicKeyAlgo: "RSA", PublicKeyBits: 1024, SignatureAlgo: "SHA1-RSA",
				},
				{Source: "probe", Target: "legacy-host:8443", Error: "handshake failed"},
			},
		}},
		"h-file": {HostID: "h-file", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "file", Target: "/etc/ssl/certs/app.pem",
				PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "SHA256-RSA",
			}},
		}},
	}
	return hosts, snapshots
}

func TestBuildCryptoPostureMixedFleet(t *testing.T) {
	hosts, snapshots := cryptoFleet()
	resp := BuildCryptoPosture(hosts, snapshots, "")

	if resp.PQCReadinessPct != 50 {
		t.Errorf("PQCReadinessPct = %v, want 50", resp.PQCReadinessPct)
	}
	if resp.TLSEndpointsTotal != 2 {
		t.Errorf("TLSEndpointsTotal = %d, want 2", resp.TLSEndpointsTotal)
	}
	if resp.TLSPQCEnabled != 1 {
		t.Errorf("TLSPQCEnabled = %d, want 1", resp.TLSPQCEnabled)
	}
	if resp.TLSLegacyCount != 1 {
		t.Errorf("TLSLegacyCount = %d, want 1", resp.TLSLegacyCount)
	}
	if resp.WeakCertCount != 2 {
		t.Errorf("WeakCertCount = %d, want 2", resp.WeakCertCount)
	}
	if resp.SSHPQCHosts != 1 || resp.SSHTotalHosts != 2 {
		t.Errorf("SSH hosts = %d/%d, want 1/2", resp.SSHPQCHosts, resp.SSHTotalHosts)
	}
	wantVersions := map[string]int{"TLS 1.3": 1, "TLS 1.1": 1}
	if !reflect.DeepEqual(resp.TLSVersionCounts, wantVersions) {
		t.Errorf("TLSVersionCounts = %v, want %v", resp.TLSVersionCounts, wantVersions)
	}

	wantHosts := []models.HostCryptoSummary{
		{
			HostID: "h-file", Hostname: "file-only-host", HostStatus: models.HostStatusOnline,
			SignatureReady: boolPtr(false), SignatureBasis: "tls:classical",
		},
		{
			HostID: "h-legacy", Hostname: "Legacy-Host", HostStatus: models.HostStatusOnline,
			TLSEndpoints: 1, TLSLegacyCount: 1, WeakCertCount: 2,
			SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"},
		},
		{HostID: "h-nosnap", Hostname: "no-snapshot-host", HostStatus: models.HostStatusOffline},
		{
			HostID: "h-pqc", Hostname: "pqc-host", HostStatus: models.HostStatusOnline,
			FIPSEnabled: true, CryptoPolicy: "FIPS", TLSEndpoints: 1, TLSPQCEnabled: 1,
			SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true,
			KEXReady: boolPtr(true), KEXBasis: "tls:negotiated,ssh:configured(mlkem)",
			SignatureReady: boolPtr(false), SignatureBasis: "tls:classical",
		},
	}
	if !reflect.DeepEqual(resp.Hosts, wantHosts) {
		t.Errorf("Hosts = %+v, want %+v", resp.Hosts, wantHosts)
	}

	wantKEX := models.PQCMetric{Ready: 1, Assessed: 1, Unknown: 3, Pct: floatPtr(100)}
	wantSig := models.PQCMetric{Ready: 0, Assessed: 2, Unknown: 2, Pct: floatPtr(0)}
	wantLib := models.PQCMetric{Ready: 0, Assessed: 0, Unknown: 4, Pct: nil}
	if !reflect.DeepEqual(resp.KEXReady, wantKEX) {
		t.Errorf("KEXReady = %+v, want %+v", resp.KEXReady, wantKEX)
	}
	if !reflect.DeepEqual(resp.SignatureReady, wantSig) {
		t.Errorf("SignatureReady = %+v, want %+v", resp.SignatureReady, wantSig)
	}
	if !reflect.DeepEqual(resp.LibraryReady, wantLib) {
		t.Errorf("LibraryReady = %+v, want %+v", resp.LibraryReady, wantLib)
	}

	if len(resp.Endpoints) != 4 {
		t.Fatalf("Endpoints len = %d, want 4", len(resp.Endpoints))
	}
	wantOrder := []string{
		"file-only-host|/etc/ssl/certs/app.pem|file",
		"Legacy-Host|/etc/ssl/legacy.pem|file",
		"Legacy-Host|legacy-host:443|probe",
		"pqc-host|pqc-host:443|probe",
	}
	for i, want := range wantOrder {
		e := resp.Endpoints[i]
		got := e.Hostname + "|" + e.Target + "|" + e.Source
		if got != want {
			t.Errorf("Endpoints[%d] = %s, want %s", i, got, want)
		}
	}
	legacyFile := resp.Endpoints[1]
	if legacyFile.LegacyTLS || !legacyFile.WeakKey {
		t.Errorf("legacy file cert flags = legacy:%v weak:%v, want false/true", legacyFile.LegacyTLS, legacyFile.WeakKey)
	}
	if resp.Endpoints[0].LegacyTLS || resp.Endpoints[0].WeakKey {
		t.Errorf("file-only cert wrongly flagged: %+v", resp.Endpoints[0])
	}
}

func TestBuildCryptoPostureHostFilter(t *testing.T) {
	hosts, snapshots := cryptoFleet()

	byName := BuildCryptoPosture(hosts, snapshots, "LEGACY-host")
	if len(byName.Hosts) != 1 || byName.Hosts[0].HostID != "h-legacy" {
		t.Fatalf("hostname filter returned %+v", byName.Hosts)
	}
	if byName.TLSEndpointsTotal != 1 || byName.SSHPQCHosts != 0 || byName.SSHTotalHosts != 1 {
		t.Errorf("hostname filter aggregates = %+v", byName)
	}
	if len(byName.Endpoints) != 2 || byName.Endpoints[0].HostID != "h-legacy" {
		t.Errorf("hostname filter endpoints = %+v", byName.Endpoints)
	}

	byID := BuildCryptoPosture(hosts, snapshots, "h-pqc")
	if len(byID.Hosts) != 1 || byID.Hosts[0].HostID != "h-pqc" {
		t.Fatalf("ID filter returned %+v", byID.Hosts)
	}
	if byID.PQCReadinessPct != 100 || byID.TLSPQCEnabled != 1 || byID.SSHPQCHosts != 1 {
		t.Errorf("ID filter aggregates = %+v", byID)
	}

	missing := BuildCryptoPosture(hosts, snapshots, "does-not-exist")
	if len(missing.Hosts) != 0 || len(missing.Endpoints) != 0 || missing.PQCReadinessPct != 0 {
		t.Errorf("missing filter returned %+v", missing)
	}
}

func TestBuildCryptoPostureEmpty(t *testing.T) {
	resp := BuildCryptoPosture(nil, nil, "")
	if resp.PQCReadinessPct != 0 {
		t.Errorf("PQCReadinessPct = %v, want 0", resp.PQCReadinessPct)
	}
	if resp.TLSVersionCounts == nil || resp.Hosts == nil || resp.Endpoints == nil {
		t.Fatalf("expected non-nil empty collections, got %+v", resp)
	}
	if len(resp.Hosts) != 0 || len(resp.Endpoints) != 0 || len(resp.TLSVersionCounts) != 0 {
		t.Errorf("expected empty collections, got %+v", resp)
	}
	if resp.KEXReady.Pct != nil || resp.SignatureReady.Pct != nil || resp.LibraryReady.Pct != nil {
		t.Errorf("expected nil pct metrics for empty fleet, got %+v %+v %+v", resp.KEXReady, resp.SignatureReady, resp.LibraryReady)
	}
}

func TestAssessHostKEXDimensions(t *testing.T) {
	cases := []struct {
		name      string
		facts     models.SnapshotFacts
		wantReady *bool
		wantBasis string
	}{
		{
			name: "tls negotiated and ssh configured mlkem",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true},
				TLSCerts:   []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: boolPtr(true),
			wantBasis: "tls:negotiated,ssh:configured(mlkem)",
		},
		{
			name: "tls negotiated ssh classical",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"}},
				TLSCerts:   []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "SecP256r1MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:negotiated,ssh:configured_classical",
		},
		{
			name: "tls classical ssh sntrup",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"sntrup761x25519-sha512"}},
				TLSCerts:   []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.2"}},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:negotiated_classical,ssh:configured(sntrup)",
		},
		{
			name: "ssh only sntrup",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"sntrup761x25519-sha512"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "ssh:configured(sntrup)",
		},
		{
			name: "ssh only pqc flag without algorithms incomplete",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHPQCKex: true},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "mixed tls endpoints one lacks mlkem",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true},
					{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519"},
				},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:negotiated,tls:negotiated_classical",
		},
		{
			name: "probe error incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", Error: "handshake failed"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "tls 1.3 missing key exchange incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "non authoritative tls collector incomplete",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"tls": {Status: models.CollectorStatusPartial},
				},
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "non authoritative compliance collector incomplete",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"compliance": {Status: models.CollectorStatusUnavailable},
				},
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true},
				TLSCerts:   []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "incomplete probe overrides classical failure",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"}},
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", TLSVersion: "TLS 1.2"},
					{Source: "probe", Error: "handshake failed"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "ssh present without ssh kex algorithms incomplete",
			facts: models.SnapshotFacts{
				SSH:      models.SSHConfig{Present: true},
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unrecognized kex incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "MLKEM-BOGUS", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "bare pqc flag without key exchange incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "contradictory classical kex with pqc flag incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "pqc kex with tls 1.2 contradiction incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.2", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "contradictory ssh pqc flag incomplete",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"}, SSHPQCKex: true},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unrecognized ssh kex unknown not classical",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"future-kex-sha512"}, SSHPQCKex: false},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "mixed unrecognized and classical ssh kex unknown",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{SSHKexAlgorithms: []string{"diffie-hellman-group14-sha256", "future-kex-sha512"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "file cert pqc kex without tls version incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "file", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "file cert contradictory tls 1.3 handshake metadata incomplete",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "file", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "standalone mlkem group rejected",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "MLKEM768", PQCKeyExchange: true}},
			},
			wantReady: nil,
			wantBasis: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
			snaps := map[string]*models.Snapshot{"h1": {HostID: "h1", Facts: tc.facts}}
			resp := BuildCryptoPosture(hosts, snaps, "")
			h := resp.Hosts[0]
			if !reflect.DeepEqual(h.KEXReady, tc.wantReady) {
				t.Errorf("KEXReady = %v, want %v", derefBool(h.KEXReady), derefBool(tc.wantReady))
			}
			if h.KEXBasis != tc.wantBasis {
				t.Errorf("KEXBasis = %q, want %q", h.KEXBasis, tc.wantBasis)
			}
		})
	}
}

func derefBool(p *bool) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestAssessHostSignatureDimensions(t *testing.T) {
	sshCompliance := &models.CompliancePosture{SSHKexAlgorithms: []string{"mlkem768x25519-sha256"}, SSHPQCKex: true}
	cases := []struct {
		name      string
		facts     models.SnapshotFacts
		wantReady *bool
		wantBasis string
	}{
		{
			name: "ssh only uncollected unknown",
			facts: models.SnapshotFacts{
				SSH:        models.SSHConfig{Present: true},
				Compliance: sshCompliance,
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "empty and unknown algos unknown",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "", SignatureAlgo: "UNKNOWN SIGNATURE ALGORITHM"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "mldsa leaf and slhdsa issuer ready",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "ML-DSA-65", SignatureAlgo: "SLH-DSA-SHA2-128s"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "tls:leaf+issuer_pqc",
		},
		{
			name: "pqc ready with ssh uncollected suffix",
			facts: models.SnapshotFacts{
				Compliance: sshCompliance,
				TLSCerts:   []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "ML-DSA-65", SignatureAlgo: "SLH-DSA-SHA2-128s"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "tls:leaf+issuer_pqc;ssh:uncollected",
		},
		{
			name: "fips oids ready",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "2.16.840.1.101.3.4.3.18", SignatureAlgo: "OID 2.16.840.1.101.3.4.3.20"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "tls:leaf+issuer_pqc",
		},
		{
			name: "leaf pqc issuer classical",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "ML-DSA-44", SignatureAlgo: "SHA256-RSA"}},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:leaf_pqc_issuer_classical",
		},
		{
			name: "issuer pqc leaf classical",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "ECDSA", SignatureAlgo: "ML-DSA-65"}},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:issuer_pqc_leaf_classical",
		},
		{
			name: "mixed pqc classical",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "ML-DSA-44", SignatureAlgo: "SHA256-RSA"},
					{Source: "probe", PublicKeyAlgo: "ECDSA", SignatureAlgo: "ML-DSA-65"},
				},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:mixed_pqc_classical",
		},
		{
			name: "non authoritative tls unknown",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{
					"tls": {Status: models.CollectorStatusSkipped},
				},
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "ML-DSA-65", SignatureAlgo: "ML-DSA-65"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "incomplete probe overrides classical failure",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "RSA", SignatureAlgo: "SHA256-RSA"},
					{Source: "probe", Error: "handshake failed"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unknown signature component overrides classical failure",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "RSA", SignatureAlgo: "SHA256-RSA"},
					{Source: "probe", PublicKeyAlgo: "RSA", SignatureAlgo: "FUTURE-SIG"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unknown leaf with classical issuer unknown",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: "FUTURE-SIG", SignatureAlgo: "SHA256-RSA"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "full pqc cert plus classical cert mixed basis",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "ML-DSA-65", SignatureAlgo: "ML-DSA-65"},
					{Source: "probe", PublicKeyAlgo: "ECDSA", SignatureAlgo: "SHA256-RSA"},
				},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:mixed_pqc_classical",
		},
		{
			name: "hash slhdsa name and oid unknown",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "HashSLH-DSA-SHA2-128s-with-SHA256", SignatureAlgo: "2.16.840.1.101.3.4.3.35"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "ed448 oid classical",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "OID 1.3.101.113", SignatureAlgo: "1.3.101.113"},
				},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:classical",
		},
		{
			name: "csor sha3 ecdsa and rsa oids classical",
			facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", PublicKeyAlgo: "ECDSA", SignatureAlgo: "OID 2.16.840.1.101.3.4.3.10"},
					{Source: "probe", PublicKeyAlgo: "RSA", SignatureAlgo: "2.16.840.1.101.3.4.3.14"},
				},
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:classical",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
			snaps := map[string]*models.Snapshot{"h1": {HostID: "h1", Facts: tc.facts}}
			resp := BuildCryptoPosture(hosts, snaps, "")
			h := resp.Hosts[0]
			if !reflect.DeepEqual(h.SignatureReady, tc.wantReady) {
				t.Errorf("SignatureReady = %v, want %v", derefBool(h.SignatureReady), derefBool(tc.wantReady))
			}
			if h.SignatureBasis != tc.wantBasis {
				t.Errorf("SignatureBasis = %q, want %q", h.SignatureBasis, tc.wantBasis)
			}
		})
	}
}

func TestVersionAtLeast(t *testing.T) {
	cases := []struct {
		raw        string
		reqMajor   int
		reqMinor   int
		allowOpen  bool
		wantMeets  bool
		wantParsed bool
	}{
		{"3.5.0", 3, 5, true, true, true},
		{"3.5", 3, 5, true, true, true},
		{"1:3.5.0", 3, 5, true, true, true},
		{"3.5.0-r0", 3, 5, true, true, true},
		{"3.0.0+really3.5.0", 3, 5, true, true, true},
		{"3.5.1-rc1", 3, 5, true, true, true},
		{"3.5.0~beta1", 3, 5, true, false, true},
		{"3.5.0-rc1", 3, 5, true, false, true},
		{"3.5.0rc1", 3, 5, true, false, true},
		{"3.4.9", 3, 5, true, false, true},
		{"go1.24.2", 1, 24, false, true, true},
		{"2:1.24~1", 1, 24, false, true, true},
		{"v1.24.0", 1, 24, false, true, true},
		{"1.24rc1", 1, 24, false, false, true},
		{"1.23.5", 1, 24, false, false, true},
		{"go1.24.0beta1", 1, 24, false, false, true},
		{"", 3, 5, true, false, false},
		{"weird", 3, 5, true, false, false},
		{"3", 3, 5, true, false, false},
		{"İ+really3.5.0", 3, 5, true, false, false},
		{"3.5.x", 3, 5, true, false, false},
		{"3.5foo", 3, 5, true, false, false},
		{"3.5.0.bar", 3, 5, true, false, false},
		{"99999999999999999999.5.0", 3, 5, true, false, false},
		{"1.1.1w-0+deb11u1", 3, 5, true, false, true},
		{"1.1.1f", 3, 5, true, false, true},
		{"3.5.0-", 3, 5, true, false, false},
		{"3.5.0+!!!", 3, 5, true, false, false},
		{"3.5.0a", 3, 5, true, false, false},
		{"go1.24x", 1, 24, false, false, false},
		{"3.5.0--", 3, 5, true, false, false},
	}
	for _, tc := range cases {
		meets, ok := versionAtLeast(tc.raw, tc.reqMajor, tc.reqMinor, tc.allowOpen)
		if meets != tc.wantMeets || ok != tc.wantParsed {
			t.Errorf("versionAtLeast(%q, %d, %d, %v) = (%v, %v), want (%v, %v)", tc.raw, tc.reqMajor, tc.reqMinor, tc.allowOpen, meets, ok, tc.wantMeets, tc.wantParsed)
		}
	}
}

func TestAssessHostLibraryDimensions(t *testing.T) {
	cases := []struct {
		name      string
		facts     models.SnapshotFacts
		wantReady *bool
		wantBasis string
	}{
		{
			name: "openssl ready",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "openssl", Version: "1:3.5.0-1"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "capability:openssl>=3.5",
		},
		{
			name: "go ready debian metapackage and alpine openssl",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.5.0-r0"},
					{Name: "golang-go", Version: "2:1.24~1"},
				},
			},
			wantReady: boolPtr(true),
			wantBasis: "capability:openssl>=3.5,go>=1.24",
		},
		{
			name: "go versioned package go prefix",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "golang-1.24", Version: "go1.24.2"}},
			},
			wantReady: boolPtr(true),
			wantBasis: "capability:go>=1.24",
		},
		{
			name: "below threshold",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "openssl", Version: "3.5.0~beta1"}},
			},
			wantReady: boolPtr(false),
			wantBasis: "capability:below_threshold",
		},
		{
			name: "unparseable version unknown not false",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "openssl", Version: "unknown"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unrelated packages ignored",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{
					{Name: "python3-openssl", Version: "3.5.0"},
					{Name: "golang-github-foo", Version: "1.24.2"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "skipped packages collector unknown",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusSkipped}},
				Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.4.0"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "partial packages collector unknown",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusPartial}},
				Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.4.0"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "unavailable packages collector unknown",
			facts: models.SnapshotFacts{
				CollectorReports: map[string]models.CollectorReport{"packages": {Status: models.CollectorStatusUnavailable}},
				Packages:         []models.PackageInfo{{Name: "openssl", Version: "3.4.0"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "fast mode carried forward packages unknown",
			facts: models.SnapshotFacts{
				SnapshotMode: models.SnapshotModeFast,
				Packages:     []models.PackageInfo{{Name: "openssl", Version: "3.4.0"}},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "malformed openssl suffix unknown",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.5.0-"},
					{Name: "openssl", Version: "3.5.0+!!!"},
					{Name: "openssl", Version: "3.5.0a"},
					{Name: "go", Version: "go1.24x"},
				},
			},
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "historical openssl letter below threshold",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "openssl", Version: "1.1.1f"}},
			},
			wantReady: boolPtr(false),
			wantBasis: "capability:below_threshold",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
			snaps := map[string]*models.Snapshot{"h1": {HostID: "h1", Facts: tc.facts}}
			resp := BuildCryptoPosture(hosts, snaps, "")
			h := resp.Hosts[0]
			if !reflect.DeepEqual(h.LibraryReady, tc.wantReady) {
				t.Errorf("LibraryReady = %v, want %v", derefBool(h.LibraryReady), derefBool(tc.wantReady))
			}
			if h.LibraryBasis != tc.wantBasis {
				t.Errorf("LibraryBasis = %q, want %q", h.LibraryBasis, tc.wantBasis)
			}
		})
	}
}

func TestPQCMetricAggregationAndRounding(t *testing.T) {
	hosts := []models.Host{
		{ID: "h1", Hostname: "a"},
		{ID: "h2", Hostname: "b"},
		{ID: "h3", Hostname: "c"},
		{ID: "h4", Hostname: "d"},
	}
	snaps := map[string]*models.Snapshot{
		"h1": {HostID: "h1", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
		}},
		"h2": {HostID: "h2", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true}},
		}},
		"h3": {HostID: "h3", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{Source: "probe", TLSVersion: "TLS 1.2"}},
		}},
	}
	resp := BuildCryptoPosture(hosts, snaps, "")
	wantKEX := models.PQCMetric{Ready: 2, Assessed: 3, Unknown: 1, Pct: floatPtr(66.7)}
	if !reflect.DeepEqual(resp.KEXReady, wantKEX) {
		t.Errorf("KEXReady = %+v, want %+v", resp.KEXReady, wantKEX)
	}
	if resp.SignatureReady.Assessed != 0 || resp.SignatureReady.Pct != nil {
		t.Errorf("SignatureReady = %+v, want zero assessed and nil pct", resp.SignatureReady)
	}
	if resp.LibraryReady.Assessed != 0 || resp.LibraryReady.Pct != nil {
		t.Errorf("LibraryReady = %+v, want zero assessed and nil pct", resp.LibraryReady)
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(data), `"pct":null`) {
		t.Errorf("expected null pct in JSON, got %s", data)
	}
}

func TestLegacyScorePreservedForContradictoryFlags(t *testing.T) {
	hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
	snaps := map[string]*models.Snapshot{
		"h1": {HostID: "h1", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms: []string{"diffie-hellman-group14-sha1"},
				SSHPQCKex:        true,
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", TLSVersion: "TLS 1.3",
				KeyExchange: "X25519", PQCKeyExchange: true,
			}},
		}},
	}
	resp := BuildCryptoPosture(hosts, snaps, "")
	if resp.TLSPQCEnabled != 1 || resp.TLSEndpointsTotal != 1 {
		t.Errorf("legacy TLS counts = %d/%d, want 1/1", resp.TLSPQCEnabled, resp.TLSEndpointsTotal)
	}
	if resp.SSHPQCHosts != 1 || resp.SSHTotalHosts != 1 {
		t.Errorf("legacy SSH counts = %d/%d, want 1/1", resp.SSHPQCHosts, resp.SSHTotalHosts)
	}
	if resp.PQCReadinessPct != 100 {
		t.Errorf("PQCReadinessPct = %v, want 100", resp.PQCReadinessPct)
	}
	if resp.Hosts[0].KEXReady != nil || resp.Hosts[0].KEXBasis != "" {
		t.Errorf("KEXReady = %v basis %q, want nil/empty", derefBool(resp.Hosts[0].KEXReady), resp.Hosts[0].KEXBasis)
	}
}

func TestFinalizePQCMetricRoundingTie(t *testing.T) {
	m := models.PQCMetric{Ready: 201, Assessed: 400}
	finalizePQCMetric(&m)
	if m.Pct == nil || *m.Pct != 50.3 {
		t.Fatalf("Pct = %v, want 50.3", m.Pct)
	}
}

type pqcTestCertOpts struct {
	spkiOID        asn1.ObjectIdentifier
	tbsSigOID      asn1.ObjectIdentifier
	outerSigOID    asn1.ObjectIdentifier
	pubKeyBytes    []byte
	sigBytes       []byte
	spkiParams     []byte
	tbsSigParams   []byte
	outerSigParams []byte
}

func buildPQCTestCertPEM(t *testing.T, opts pqcTestCertOpts) []byte {
	t.Helper()
	params := func(raw []byte) asn1.RawValue {
		if raw == nil {
			return asn1.RawValue{}
		}
		return asn1.RawValue{FullBytes: raw}
	}
	var tbs struct {
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       *big.Int
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Issuer             pkix.RDNSequence
		Validity           struct {
			NotBefore time.Time
			NotAfter  time.Time
		}
		Subject              pkix.RDNSequence
		SubjectPublicKeyInfo struct {
			Algorithm        pkix.AlgorithmIdentifier
			SubjectPublicKey asn1.BitString
		}
	}
	tbs.Version = 2
	tbs.SerialNumber = big.NewInt(1)
	tbs.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: opts.tbsSigOID, Parameters: params(opts.tbsSigParams)}
	tbs.Issuer = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc issuer"}}}
	tbs.Validity.NotBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Validity.NotAfter = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	tbs.Subject = pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "pqc.test"}}}
	tbs.SubjectPublicKeyInfo.Algorithm = pkix.AlgorithmIdentifier{Algorithm: opts.spkiOID, Parameters: params(opts.spkiParams)}
	tbs.SubjectPublicKeyInfo.SubjectPublicKey = asn1.BitString{Bytes: opts.pubKeyBytes, BitLength: len(opts.pubKeyBytes) * 8}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatalf("marshal tbs: %v", err)
	}
	var cert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	cert.TBSCertificate = asn1.RawValue{FullBytes: tbsDER}
	cert.SignatureAlgorithm = pkix.AlgorithmIdentifier{Algorithm: opts.outerSigOID, Parameters: params(opts.outerSigParams)}
	cert.SignatureValue = asn1.BitString{Bytes: opts.sigBytes, BitLength: len(opts.sigBytes) * 8}
	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestClassifySignatureAlgoRejectsMalformedPQC(t *testing.T) {
	badAlgs := []string{
		"ML--DSA__6 5",
		"MLDSA65",
		"2.16.840.1.101.3.4.3.17 ",
		" 2.16.840.1.101.3.4.3.17",
		"OID  2.16.840.1.101.3.4.3.17",
		"oid 2.16.840.1.101.3.4.3.17",
		"ML-D\u017fA-65",
		"ml-dsa-65",
	}
	for _, alg := range badAlgs {
		if got := classifySignatureAlgo(alg); got != algoUnknown {
			t.Errorf("classifySignatureAlgo(%q) = %v, want algoUnknown", alg, got)
		}
		hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
		snaps := map[string]*models.Snapshot{
			"h1": {HostID: "h1", Facts: models.SnapshotFacts{
				TLSCerts: []models.TLSCertInfo{{Source: "probe", PublicKeyAlgo: alg, SignatureAlgo: alg}},
			}},
		}
		resp := BuildCryptoPosture(hosts, snaps, "")
		if resp.Hosts[0].SignatureReady != nil {
			t.Errorf("alg %q: SignatureReady = %v, want nil", alg, derefBool(resp.Hosts[0].SignatureReady))
		}
	}
}

func TestBuildCryptoPostureMalformedCertFileBlocksReadiness(t *testing.T) {
	pqcOID := func(n int) asn1.ObjectIdentifier {
		return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, n}
	}
	fill := func(n int, v byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = v
		}
		return b
	}
	valid := pqcTestCertOpts{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: fill(1952, 0x01), sigBytes: fill(3309, 0x02),
	}
	malformed := valid
	malformed.tbsSigOID = pqcOID(17)

	t.Run("malformed cert alongside valid blocks readiness", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "valid.pem"), buildPQCTestCertPEM(t, valid), 0o600); err != nil {
			t.Fatalf("write valid: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bad.pem"), buildPQCTestCertPEM(t, malformed), 0o600); err != nil {
			t.Fatalf("write bad: %v", err)
		}
		certs, err := collectors.CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
		if err == nil {
			t.Fatalf("CollectTLS: want partial error for malformed cert file")
		}
		if len(certs) == 0 {
			t.Fatalf("CollectTLS: want preserved certs alongside partial error")
		}
		hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
		snaps := map[string]*models.Snapshot{
			"h1": {HostID: "h1", Facts: models.SnapshotFacts{TLSCerts: certs}},
		}
		resp := BuildCryptoPosture(hosts, snaps, "")
		if resp.Hosts[0].SignatureReady != nil {
			t.Errorf("SignatureReady = %v, want nil", derefBool(resp.Hosts[0].SignatureReady))
		}
	})

	for name, pemBytes := range map[string][]byte{
		"unterminated cert PEM alongside valid":   []byte("-----BEGIN CERTIFICATE-----\nAAAA\n"),
		"invalid base64 cert PEM alongside valid": []byte("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n"),
	} {
		t.Run(name+" blocks readiness", func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "valid.pem"), buildPQCTestCertPEM(t, valid), 0o600); err != nil {
				t.Fatalf("write valid: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "bad.pem"), pemBytes, 0o600); err != nil {
				t.Fatalf("write bad: %v", err)
			}
			certs, err := collectors.CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
			if err == nil {
				t.Fatalf("CollectTLS: want partial error for malformed cert PEM")
			}
			if len(certs) == 0 {
				t.Fatalf("CollectTLS: want preserved certs alongside partial error")
			}
			hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
			snaps := map[string]*models.Snapshot{
				"h1": {HostID: "h1", Facts: models.SnapshotFacts{TLSCerts: certs}},
			}
			resp := BuildCryptoPosture(hosts, snaps, "")
			if resp.Hosts[0].SignatureReady != nil {
				t.Errorf("SignatureReady = %v, want nil", derefBool(resp.Hosts[0].SignatureReady))
			}
		})
	}

	t.Run("private key only alongside valid keeps readiness", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "valid.pem"), buildPQCTestCertPEM(t, valid), 0o600); err != nil {
			t.Fatalf("write valid: %v", err)
		}
		priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}})
		if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), priv, 0o600); err != nil {
			t.Fatalf("write priv: %v", err)
		}
		certs, err := collectors.CollectTLS(context.Background(), []string{filepath.Join(dir, "*.pem")}, nil)
		if err != nil {
			t.Fatalf("CollectTLS: %v", err)
		}
		hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
		snaps := map[string]*models.Snapshot{
			"h1": {HostID: "h1", Facts: models.SnapshotFacts{TLSCerts: certs}},
		}
		resp := BuildCryptoPosture(hosts, snaps, "")
		if !reflect.DeepEqual(resp.Hosts[0].SignatureReady, boolPtr(true)) {
			t.Errorf("SignatureReady = %v, want true", derefBool(resp.Hosts[0].SignatureReady))
		}
	})
}

func TestBuildCryptoPosturePQCVerifiedCert(t *testing.T) {
	pqcOID := func(n int) asn1.ObjectIdentifier {
		return asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, n}
	}
	fill := func(n int, v byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = v
		}
		return b
	}
	valid := pqcTestCertOpts{
		spkiOID: pqcOID(18), tbsSigOID: pqcOID(18), outerSigOID: pqcOID(18),
		pubKeyBytes: fill(1952, 0x01), sigBytes: fill(3309, 0x02),
	}
	with := func(fn func(*pqcTestCertOpts)) pqcTestCertOpts {
		o := valid
		fn(&o)
		return o
	}
	asn1Null := []byte{0x05, 0x00}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		opts      pqcTestCertOpts
		wantReady *bool
		wantBasis string
	}{
		{
			name:      "structurally valid ML-DSA-65 ready",
			opts:      valid,
			wantReady: boolPtr(true),
			wantBasis: "tls:leaf+issuer_pqc",
		},
		{
			name: "placeholder key and signature rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.pubKeyBytes = []byte{1, 2, 3, 4}
				o.sigBytes = []byte{1}
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "all zero key and signature rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.pubKeyBytes = make([]byte, 1952)
				o.sigBytes = make([]byte, 3309)
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "mismatched TBS OID rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.tbsSigOID = pqcOID(17)
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "non-empty SPKI parameters rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.spkiParams = asn1Null
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "non-empty outer signature parameters rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.outerSigParams = asn1Null
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "out of range .35 OID rejected",
			opts: with(func(o *pqcTestCertOpts) {
				o.spkiOID = pqcOID(35)
				o.tbsSigOID = pqcOID(35)
				o.outerSigOID = pqcOID(35)
			}),
			wantReady: nil,
			wantBasis: "",
		},
		{
			name: "valid Ed448 cert classified classical",
			opts: pqcTestCertOpts{
				spkiOID:     asn1.ObjectIdentifier{1, 3, 101, 113},
				tbsSigOID:   asn1.ObjectIdentifier{1, 3, 101, 113},
				outerSigOID: asn1.ObjectIdentifier{1, 3, 101, 113},
				pubKeyBytes: fill(57, 0x01), sigBytes: fill(114, 0x02),
			},
			wantReady: boolPtr(false),
			wantBasis: "tls:classical",
		},
	}

	if classifySignatureAlgo("id-ml-dsa-65") != algoPQC {
		t.Errorf("id-ml-dsa-65 = %v, want algoPQC", classifySignatureAlgo("id-ml-dsa-65"))
	}
	if classifySignatureAlgo("id-ML-DSA-65") != algoUnknown {
		t.Errorf("id-ML-DSA-65 = %v, want algoUnknown", classifySignatureAlgo("id-ML-DSA-65"))
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pemBytes := buildPQCTestCertPEM(t, tc.opts)
			certs, err := collectors.ParseCertPEM(pemBytes, "test.pem", now)
			if err != nil {
				certs = nil
			}
			hosts := []models.Host{{ID: "h1", Hostname: "host1"}}
			snaps := map[string]*models.Snapshot{
				"h1": {HostID: "h1", Facts: models.SnapshotFacts{TLSCerts: certs}},
			}
			resp := BuildCryptoPosture(hosts, snaps, "")
			h := resp.Hosts[0]
			if !reflect.DeepEqual(h.SignatureReady, tc.wantReady) {
				t.Errorf("SignatureReady = %v, want %v", derefBool(h.SignatureReady), derefBool(tc.wantReady))
			}
			if h.SignatureBasis != tc.wantBasis {
				t.Errorf("SignatureBasis = %q, want %q", h.SignatureBasis, tc.wantBasis)
			}
		})
	}
}
