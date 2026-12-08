package compliance

import (
	"reflect"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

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
		{HostID: "h-file", Hostname: "file-only-host", HostStatus: models.HostStatusOnline},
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
		},
	}
	if !reflect.DeepEqual(resp.Hosts, wantHosts) {
		t.Errorf("Hosts = %+v, want %+v", resp.Hosts, wantHosts)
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
}
