package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/compliance"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func main() {
	trusted := true
	untrusted := false
	hosts := []models.Host{
		{ID: "h-pqc", WorkspaceID: models.DefaultWorkspaceID, Hostname: "pqc-host", Status: models.HostStatusOnline},
		{ID: "h-fail", WorkspaceID: models.DefaultWorkspaceID, Hostname: "failed-probe-host", Status: models.HostStatusOnline},
	}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshots := map[string]*models.Snapshot{
		"h-pqc": {
			ID: "s-pqc", HostID: "h-pqc", Facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{
					FIPSEnabled:      true,
					CryptoPolicy:     "FIPS",
					SSHKexAlgorithms: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
					SSHPQCKex:        true,
				},
				TLSCerts: []models.TLSCertInfo{
					{
						Source: "probe", Target: "pqc-host:443", Subject: "CN=pqc-host", Issuer: "CN=Example PQC CA",
						NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
						KeyExchange: "X25519MLKEM768", PQCKeyExchange: true, PublicKeyAlgo: "ECDSA",
						PublicKeyBits: 384, SignatureAlgo: "ML-DSA-65", TrustVerified: &trusted,
					},
					{
						Source: "probe", Target: "pqc-host:8443", Subject: "CN=legacy.pqc-host", Issuer: "CN=Example Classical CA",
						NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
						KeyExchange: "ECDHE", PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
						TrustVerified: &untrusted, TrustError: "certificate signed by unknown authority",
					},
					{Source: "probe", Target: "pqc-host:9443", Error: "tls handshake failed"},
					{
						Source: "probe", Target: "pqc-host:10443", Subject: "CN=unknown-sig", Issuer: "CN=Unknown CA",
						NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
						KeyExchange: "X25519MLKEM768", PQCKeyExchange: true, PublicKeyAlgo: "RSA",
						PublicKeyBits: 2048, SignatureAlgo: "not-rsa", TrustVerified: &untrusted,
					},
				},
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.5.1", Ecosystem: "deb", Manager: "dpkg", Arch: "amd64"},
					{Name: "vim", Version: "9.1", Ecosystem: "deb", Manager: "dpkg"},
				},
				LoadedLibraries: []models.LoadedLibrary{
					{PID: 101, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Provenance: "elf_build_id+dpkg_owner"},
				},
			},
		},
		"h-fail": {
			ID: "s-fail", HostID: "h-fail", Facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Ecosystem: "deb", Manager: "dpkg"}},
				TLSCerts: []models.TLSCertInfo{{Source: "probe", Target: "failed-probe-host:443", Error: "connection refused"}},
			},
		},
	}
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	doc, err := compliance.BuildCBOM(hosts, snapshots, compliance.CBOMOptions{Timestamp: ts, ToolVersion: "vulnfrog-cbom-fixture"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "build CBOM fixture: %v\n", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		fmt.Fprintf(os.Stderr, "encode CBOM fixture: %v\n", err)
		os.Exit(1)
	}
}
