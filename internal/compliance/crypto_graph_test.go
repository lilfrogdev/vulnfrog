package compliance

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var cgTestNow = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func cgTestReports(now time.Time, names ...string) map[string]models.CollectorReport {
	reports := make(map[string]models.CollectorReport, len(names))
	for _, name := range names {
		reports[name] = models.CollectorReport{
			Status:        models.CollectorStatusComplete,
			Authoritative: true,
			StartedAt:     now.Add(-time.Minute),
			CollectedAt:   now,
		}
	}
	return reports
}

func cgTestSnapshot(hostID string, facts models.SnapshotFacts, names ...string) *models.Snapshot {
	facts.CollectorReports = cgTestReports(cgTestNow, names...)
	return &models.Snapshot{HostID: hostID, Facts: facts}
}

func cgTestHasGap(gaps []CryptoPolicyGap, code string) *CryptoPolicyGap {
	for i := range gaps {
		if gaps[i].Code == code {
			return &gaps[i]
		}
	}
	return nil
}

func cgTestPlanHost(t *testing.T, policyID string, host models.Host, snap *models.Snapshot) HostMigrationPlanItem {
	t.Helper()
	plan, err := BuildCryptoMigrationPlan(policyID, []models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
	if err != nil {
		t.Fatalf("BuildCryptoMigrationPlan(%s) error: %v", policyID, err)
	}
	if len(plan.Hosts) != 1 {
		t.Fatalf("plan hosts = %d, want 1", len(plan.Hosts))
	}
	return plan.Hosts[0]
}

func cgTestGoodTLS(keyExchange, signature string) models.TLSCertInfo {
	return models.TLSCertInfo{
		Source:         "probe",
		Target:         "app.example:443",
		Subject:        "CN=app.example",
		Issuer:         "CN=issuer",
		NotAfter:       cgTestNow.Add(365 * 24 * time.Hour),
		TLSVersion:     "TLS 1.3",
		CipherSuite:    "TLS_AES_256_GCM_SHA384",
		KeyExchange:    keyExchange,
		PQCKeyExchange: strings.Contains(strings.ToUpper(keyExchange), "MLKEM") || strings.Contains(strings.ToUpper(keyExchange), "ML-KEM"),
		PublicKeyAlgo:  signature,
		PublicKeyBits:  256,
		SignatureAlgo:  signature,
	}
}

func TestCryptoGraphDeterminismAndIdentityCollision(t *testing.T) {
	anchorSHA := strings.Repeat("a", 64)
	anchor := models.CATrustAnchor{
		SourcePath:    "/etc/ssl/certs/ca-a.pem",
		Subject:       "CN=Root A",
		Issuer:        "CN=Root A",
		SHA256:        anchorSHA,
		NotBefore:     cgTestNow.Add(-24 * time.Hour),
		NotAfter:      cgTestNow.Add(365 * 24 * time.Hour),
		PublicKeyAlgo: "ECDSA",
		PublicKeyBits: 384,
		SignatureAlgo: "SHA384-RSA",
		IsCA:          true,
	}
	anchorOther := anchor
	anchorOther.SourcePath = "/etc/ssl/certs/ca-z.pem"
	anchorOther.Subject = "CN=Root A Different"

	certA := models.TLSCertInfo{
		Source: "probe", Target: "app:443", Subject: "CN=app", Issuer: "CN=issuer",
		NotBefore: cgTestNow.Add(-time.Hour), NotAfter: cgTestNow.Add(48 * time.Hour),
		PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
		TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768",
	}
	certB := certA
	certB.PublicKeyAlgo = "ECDSA"
	certB.PublicKeyBits = 384

	h1 := models.Host{ID: "h1", Hostname: "alpha", Tags: map[string]string{"env": "prod"}}
	h2 := models.Host{ID: "h2", Hostname: "beta"}
	snap1 := cgTestSnapshot("h1", models.SnapshotFacts{
		TLSCerts: []models.TLSCertInfo{certA, certB},
		Packages: []models.PackageInfo{
			{Name: "libssl3", Version: "3.5.1", Arch: "amd64", Manager: "dpkg", Ecosystem: "deb"},
			{Name: "libssl3", Version: "3.5.1", Arch: "arm64", Manager: "dpkg", Ecosystem: "deb"},
		},
		CryptoAssets: &models.CryptoAssetEvidence{
			LoadedLibs: []models.LoadedCryptoLibrary{{
				Library: "libcrypto", Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3.5.1",
				Device: "0:35", Inode: 123, NamespaceID: "4026531840", Version: "3.5.1",
				Provenance: "dpkg_owner", ProcessCount: 2, SamplePIDs: []int{10, 20},
			}},
			TrustAnchors: []models.CATrustAnchor{anchor},
		},
	}, "tls", "packages", "compliance", "ssh", "crypto_assets")
	snap2 := cgTestSnapshot("h2", models.SnapshotFacts{
		CryptoAssets: &models.CryptoAssetEvidence{TrustAnchors: []models.CATrustAnchor{anchorOther}},
	}, "tls", "packages", "compliance", "ssh", "crypto_assets")
	snapshots := map[string]*models.Snapshot{"h1": snap1, "h2": snap2}

	graph1 := BuildCryptoAssetGraph([]models.Host{h1, h2}, snapshots, cgTestNow)
	graph2 := BuildCryptoAssetGraph([]models.Host{h2, h1}, snapshots, cgTestNow)
	if !reflect.DeepEqual(graph1, graph2) {
		t.Fatalf("graph is not deterministic across host order")
	}
	if graph1.TotalHosts != 2 || graph1.ObservedHosts != 2 {
		t.Fatalf("host counts = %d/%d, want 2/2", graph1.TotalHosts, graph1.ObservedHosts)
	}
	var tlsNodes, libNodes, caNodes int
	tlsIDs := map[string]struct{}{}
	libIDs := map[string]struct{}{}
	for _, node := range graph1.Nodes {
		switch node.Kind {
		case "tls_cert":
			tlsNodes++
			tlsIDs[node.ID] = struct{}{}
		case "crypto_lib":
			libNodes++
			libIDs[node.ID] = struct{}{}
		case "ca_trust_anchor":
			caNodes++
			if node.Metadata["source_path"] != "/etc/ssl/certs/ca-a.pem" {
				t.Errorf("ca source_path = %v, want deterministic minimum", node.Metadata["source_path"])
			}
		}
	}
	if tlsNodes != 2 || len(tlsIDs) != 2 {
		t.Errorf("tls nodes = %d unique %d, want 2 unique", tlsNodes, len(tlsIDs))
	}
	if libNodes != 3 || len(libIDs) != 3 {
		t.Errorf("lib nodes = %d unique %d, want 3 unique (runtime + two arch packages)", libNodes, len(libIDs))
	}
	if caNodes != 1 {
		t.Errorf("ca nodes = %d, want 1 deduplicated anchor", caNodes)
	}
	trustEdges := 0
	prev := ""
	for _, edge := range graph1.Edges {
		if edge.From == prev && edge.Relation == "" {
			t.Errorf("unexpected edge order")
		}
		key := edge.From + "|" + edge.Relation + "|" + edge.To
		if prev != "" && key <= prev {
			t.Errorf("edges not strictly sorted at %q", key)
		}
		prev = key
		if edge.Relation == "trusts_ca" {
			trustEdges++
		}
	}
	if trustEdges != 2 {
		t.Errorf("trusts_ca edges = %d, want 2", trustEdges)
	}
	if len(graph1.Nodes) > 1 {
		for i := 1; i < len(graph1.Nodes); i++ {
			if graph1.Nodes[i-1].ID >= graph1.Nodes[i].ID {
				t.Fatalf("nodes not strictly sorted")
			}
		}
	}
}

func TestCryptoGraphReadinessHonesty(t *testing.T) {
	lib := models.LoadedCryptoLibrary{
		Library: "libcrypto", Path: "/usr/lib/libcrypto.so.3.5.1", Version: "3.5.1",
		Provenance: "dpkg_owner", ProcessCount: 1,
	}

	deleted := lib
	deleted.Deleted = true
	host := models.Host{ID: "h-del", Hostname: "deleted"}
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		CryptoAssets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{deleted}},
	}, "crypto_assets")
	graph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
	if graph.Hosts[0].LibraryReady != nil {
		t.Fatalf("deleted loaded lib LibraryReady = %v, want nil", *graph.Hosts[0].LibraryReady)
	}

	valid := lib
	snapValid := cgTestSnapshot(host.ID, models.SnapshotFacts{
		CryptoAssets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{valid}},
	}, "crypto_assets")
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snapValid}, cgTestNow)
	if graph.Hosts[0].LibraryReady == nil || !*graph.Hosts[0].LibraryReady {
		t.Fatalf("valid loaded lib LibraryReady = %v, want true", graph.Hosts[0].LibraryReady)
	}

	sshCompliance := &models.CompliancePosture{
		SSHKexAlgorithms:  []string{"mlkem1024-sha384"},
		SSHPQCKex:         true,
		SSHCryptoObserved: false,
	}
	sshSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		SSH:        models.SSHConfig{Present: true, Port: 22},
		Compliance: sshCompliance,
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh")
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: sshSnap}, cgTestNow)
	if graph.Hosts[0].ProtocolReady != nil {
		t.Fatalf("ProtocolReady with SSHCryptoObserved=false = %v, want nil", *graph.Hosts[0].ProtocolReady)
	}

	sshCompliance.SSHCryptoObserved = true
	sshSnap = cgTestSnapshot(host.ID, models.SnapshotFacts{
		SSH:        models.SSHConfig{Present: true, Port: 22},
		Compliance: sshCompliance,
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh")
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: sshSnap}, cgTestNow)
	if graph.Hosts[0].ProtocolReady == nil || !*graph.Hosts[0].ProtocolReady {
		t.Fatalf("ProtocolReady with observed clean SSH = %v, want true", graph.Hosts[0].ProtocolReady)
	}

	legacy := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-87")
	legacy.TLSVersion = "TLS 1.1"
	legacySnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{legacy},
	}, "tls", "compliance", "ssh")
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: legacySnap}, cgTestNow)
	if graph.Hosts[0].ProtocolReady == nil || *graph.Hosts[0].ProtocolReady {
		t.Fatalf("ProtocolReady with legacy TLS = %v, want false", graph.Hosts[0].ProtocolReady)
	}

	staleSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{SSHCryptoObserved: true},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh")
	report := staleSnap.Facts.CollectorReports["tls"]
	report.CollectedAt = cgTestNow.Add(-25 * time.Hour)
	report.StartedAt = report.CollectedAt.Add(-time.Second)
	staleSnap.Facts.CollectorReports["tls"] = report
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: staleSnap}, cgTestNow)
	if graph.Hosts[0].ProtocolReady != nil {
		t.Fatalf("ProtocolReady with stale tls report = %v, want nil", *graph.Hosts[0].ProtocolReady)
	}
}

func TestCryptoGraphPolicyCNSA20(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}

	hybrid := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("X25519MLKEM768", "ML-DSA-87")},
	}, "tls", "compliance", "ssh")
	item := cgTestPlanHost(t, CryptoPolicyCNSA20, host, hybrid)
	gap := cgTestHasGap(item.Gaps, "cnsa2_tls_kex_hybrid_not_pure")
	if gap == nil || gap.Severity != "high" || gap.HNDLRelevant || gap.Dimension != "kex" {
		t.Fatalf("hybrid gap = %+v", gap)
	}
	if item.PolicyCompliant == nil || *item.PolicyCompliant {
		t.Fatalf("hybrid PolicyCompliant = %v, want false", item.PolicyCompliant)
	}

	pure := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh", "packages")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, pure)
	if len(item.Gaps) != 0 {
		t.Fatalf("pure MLKEM1024 gaps = %+v, want none", item.Gaps)
	}
	if item.PolicyCompliant == nil || !*item.PolicyCompliant {
		t.Fatalf("pure MLKEM1024 PolicyCompliant = %v, want true", item.PolicyCompliant)
	}
	if item.Urgency != "compliant" || item.UrgencyScore != 0 {
		t.Fatalf("pure urgency = %s/%d, want compliant/0", item.Urgency, item.UrgencyScore)
	}

	classical := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("X25519", "ML-DSA-87")},
	}, "tls", "compliance", "ssh")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, classical)
	gap = cgTestHasGap(item.Gaps, "cnsa2_tls_kex_classical")
	if gap == nil || gap.Severity != "critical" || !gap.HNDLRelevant {
		t.Fatalf("classical kex gap = %+v", gap)
	}

	sshUnknown := cgTestSnapshot(host.ID, models.SnapshotFacts{
		SSH: models.SSHConfig{Present: true, Port: 22},
		Compliance: &models.CompliancePosture{
			SSHKexAlgorithms: []string{"mlkem1024-sha384"}, SSHPQCKex: true, SSHCryptoObserved: true,
		},
		TLSCerts: []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh", "packages")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, sshUnknown)
	if len(item.Gaps) != 0 {
		t.Fatalf("CNSA SSH present gaps = %+v, want none", item.Gaps)
	}
	if item.PolicyCompliant != nil {
		t.Fatalf("CNSA SSH present PolicyCompliant = %v, want nil", *item.PolicyCompliant)
	}

	sshHybrid := cgTestSnapshot(host.ID, models.SnapshotFacts{
		SSH: models.SSHConfig{Present: true, Port: 22},
		Compliance: &models.CompliancePosture{
			SSHKexAlgorithms: []string{"mlkem1024nistp384-sha384"}, SSHPQCKex: true, SSHCryptoObserved: true,
		},
		TLSCerts: []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh", "packages")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, sshHybrid)
	gap = cgTestHasGap(item.Gaps, "cnsa2_ssh_kex_hybrid_not_pure")
	if gap == nil || gap.Severity != "high" || gap.HNDLRelevant {
		t.Fatalf("ssh hybrid gap = %+v", gap)
	}

	sshClassical := cgTestSnapshot(host.ID, models.SnapshotFacts{
		SSH: models.SSHConfig{Present: true, Port: 22},
		Compliance: &models.CompliancePosture{
			SSHKexAlgorithms: []string{"curve25519-sha256"}, SSHCryptoObserved: true,
		},
		TLSCerts: []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
	}, "tls", "compliance", "ssh", "packages")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, sshClassical)
	gap = cgTestHasGap(item.Gaps, "cnsa2_ssh_kex_classical")
	if gap == nil || gap.Severity != "critical" || !gap.HNDLRelevant {
		t.Fatalf("ssh classical gap = %+v", gap)
	}

	oldLib := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
		Packages:   []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Manager: "dpkg"}},
	}, "tls", "compliance", "ssh", "packages")
	item = cgTestPlanHost(t, CryptoPolicyCNSA20, host, oldLib)
	gap = cgTestHasGap(item.Gaps, "cnsa2_library_capability")
	if gap == nil || gap.Severity != "medium" || !gap.Heuristic || gap.Dimension != "library" {
		t.Fatalf("cnsa library gap = %+v", gap)
	}
}

func TestCryptoGraphPolicyNISTIR8547(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}

	mlkem512 := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS("ML-KEM-512", "ML-DSA-44")},
	}, "tls", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, mlkem512)
	gap := cgTestHasGap(item.Gaps, "nist_8547_kex_mlkem512_advisory")
	if gap == nil || gap.Severity != "low" || gap.Dimension != "kex" {
		t.Fatalf("mlkem512 advisory gap = %+v", gap)
	}
	if item.PolicyCompliant == nil || !*item.PolicyCompliant {
		t.Fatalf("mlkem512 PolicyCompliant = %v, want true", item.PolicyCompliant)
	}

	for _, kex := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
			Compliance: &models.CompliancePosture{},
			TLSCerts:   []models.TLSCertInfo{cgTestGoodTLS(kex, "ML-DSA-65")},
		}, "tls", "compliance", "packages")
		item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, snap)
		if len(item.Gaps) != 0 {
			t.Fatalf("%s gaps = %+v, want none", kex, item.Gaps)
		}
		if item.PolicyCompliant == nil || !*item.PolicyCompliant {
			t.Fatalf("%s PolicyCompliant = %v, want true", kex, item.PolicyCompliant)
		}
	}

	disallowedCert := models.TLSCertInfo{
		Source: "probe", Target: "legacy:443", TLSVersion: "TLS 1.0",
		CipherSuite: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", KeyExchange: "RSA",
		PublicKeyAlgo: "RSA", PublicKeyBits: 1024, SignatureAlgo: "SHA1-RSA",
	}
	disallowed := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{disallowedCert},
	}, "tls", "compliance")
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, disallowed)
	for _, dim := range []string{"protocol", "certificate", "signature"} {
		found := false
		for _, g := range item.Gaps {
			if g.Code == "nist_8547_disallowed_now" && g.Dimension == dim && g.Severity == "critical" {
				found = true
			}
		}
		if !found {
			t.Errorf("missing disallowed-now critical gap for dimension %s: %+v", dim, item.Gaps)
		}
	}
	if item.PolicyCompliant == nil || *item.PolicyCompliant {
		t.Fatalf("disallowed PolicyCompliant = %v, want false", item.PolicyCompliant)
	}

	deprecatedCert := models.TLSCertInfo{
		Source: "probe", Target: "classical:443", TLSVersion: "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256", KeyExchange: "X25519",
		PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "SHA256-RSA",
	}
	deprecated := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{deprecatedCert},
	}, "tls", "compliance")
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, deprecated)
	gap = cgTestHasGap(item.Gaps, "nist_8547_kex_deprecated_2030")
	if gap == nil || gap.Severity != "high" || !gap.HNDLRelevant {
		t.Fatalf("deprecated kex gap = %+v", gap)
	}
	sigGap := cgTestHasGap(item.Gaps, "nist_8547_signature_deprecated_2030")
	if sigGap == nil || sigGap.Severity != "medium" || sigGap.HNDLRelevant {
		t.Fatalf("deprecated signature gap = %+v", sigGap)
	}
}

func TestCryptoGraphPolicyEUDORA(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}

	missing := cgTestPlanHost(t, CryptoPolicyEUDORA, host, &models.Snapshot{HostID: host.ID})
	inventoryCount := 0
	for _, gap := range missing.Gaps {
		if gap.Code == "dora_art8_inventory_gap" && gap.Severity == "medium" && gap.Dimension == "inventory" {
			inventoryCount++
		}
	}
	if inventoryCount != 4 {
		t.Fatalf("inventory gaps = %d, want 4: %+v", inventoryCount, missing.Gaps)
	}
	if missing.PolicyCompliant == nil || *missing.PolicyCompliant {
		t.Fatalf("missing inventory PolicyCompliant = %v, want false", missing.PolicyCompliant)
	}

	legacyCert := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	legacyCert.TLSVersion = "TLS 1.0"
	legacy := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{legacyCert},
	}, "tls", "ssh", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyEUDORA, host, legacy)
	gap := cgTestHasGap(item.Gaps, "dora_art9_legacy_tls")
	if gap == nil || gap.Severity != "critical" || !gap.HNDLRelevant {
		t.Fatalf("legacy tls gap = %+v", gap)
	}

	tls12 := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	tls12.TLSVersion = "TLS 1.2"
	tls12.CipherSuite = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
	tls12Snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{tls12},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, tls12Snap)
	gap = cgTestHasGap(item.Gaps, "dora_art9_tls12_non_aead")
	if gap == nil || gap.Severity != "high" || !gap.HNDLRelevant {
		t.Fatalf("tls12 non-aead gap = %+v", gap)
	}

	expiring := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	expiring.NotAfter = cgTestNow.Add(10 * 24 * time.Hour)
	expiring.DaysRemaining = 400
	expiring.Expired = false
	expiring.SelfSigned = true
	verified := false
	expiring.TrustVerified = &verified
	expiringSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{expiring},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, expiringSnap)
	gap = cgTestHasGap(item.Gaps, "dora_art9_expiring_certificate")
	if gap == nil || gap.Severity != "high" || !gap.Heuristic || !strings.Contains(gap.Observed, "10 days") {
		t.Fatalf("expiring cert gap = %+v", gap)
	}
	if cgTestHasGap(item.Gaps, "dora_art9_expired_certificate") != nil {
		t.Fatalf("expiring cert wrongly marked expired: %+v", item.Gaps)
	}
	gap = cgTestHasGap(item.Gaps, "dora_art9_untrusted_certificate")
	if gap == nil || gap.Severity != "medium" {
		t.Fatalf("untrusted cert gap = %+v", gap)
	}

	expired := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	expired.NotAfter = cgTestNow.Add(-time.Hour)
	expired.Expired = false
	expired.DaysRemaining = 365
	expiredSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{expired},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, expiredSnap)
	gap = cgTestHasGap(item.Gaps, "dora_art9_expired_certificate")
	if gap == nil || gap.Severity != "critical" {
		t.Fatalf("expired cert gap = %+v", gap)
	}

	pqcMissing := cgTestGoodTLS("X25519", "ML-DSA-65")
	pqcMissing.PQCKeyExchange = false
	pqcMissing.TLSVersion = "TLS 1.2"
	pqcMissing.CipherSuite = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	pqcSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{pqcMissing},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, pqcSnap)
	gap = cgTestHasGap(item.Gaps, "dora_art9_pqc_kex_missing")
	if gap == nil || gap.Severity != "medium" || !gap.Heuristic {
		t.Fatalf("pqc missing gap = %+v", gap)
	}

	oldLib := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	oldLibSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{oldLib},
		Packages:   []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, oldLibSnap)
	gap = cgTestHasGap(item.Gaps, "dora_art9_library_capability")
	if gap == nil || gap.Severity != "medium" || !gap.Heuristic {
		t.Fatalf("dora library gap = %+v", gap)
	}

	good := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	trusted := true
	good.TrustVerified = &trusted
	good.SelfSigned = false
	good.PublicKeyBits = 256
	goodSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{good},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item = cgTestPlanHost(t, CryptoPolicyEUDORA, host, goodSnap)
	if len(item.Gaps) != 0 {
		t.Fatalf("good DORA gaps = %+v, want none", item.Gaps)
	}
	if item.PolicyCompliant != nil {
		t.Fatalf("good DORA PolicyCompliant = %v, want nil (Article 10 unverified)", *item.PolicyCompliant)
	}
	if item.Urgency != "unknown" || item.UrgencyScore != 0 {
		t.Fatalf("good DORA urgency = %s/%d, want unknown/0", item.Urgency, item.UrgencyScore)
	}
}

func TestCryptoGraphHNDLScoringAndExposure(t *testing.T) {
	tags := map[string]string{"data": "regulated", "tier": "prod", "env": "production"}
	tls := cgTestGoodTLS("X25519", "ML-DSA-65")
	tls.PQCKeyExchange = false

	makeSnap := func(bind string, hostIPs []string, firewall models.FirewallPosture, includeReports bool) *models.Snapshot {
		facts := models.SnapshotFacts{
			Host:       models.HostMetadata{IPs: hostIPs},
			Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: bind, Port: 443, Public: true}},
			Firewall:   firewall,
			Compliance: &models.CompliancePosture{},
			TLSCerts:   []models.TLSCertInfo{tls},
		}
		if includeReports {
			return cgTestSnapshot("h1", facts, "tls", "compliance", "ports", "firewall")
		}
		return cgTestSnapshot("h1", facts, "tls", "compliance")
	}

	host := models.Host{ID: "h1", Hostname: "host1", Tags: tags}

	confirmedSnap := makeSnap("1.1.1.1", nil, models.FirewallPosture{Active: false}, true)
	item := cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, confirmedSnap)
	if item.ExposureState != ExposureConfirmedPublic {
		t.Fatalf("confirmed exposure = %s", item.ExposureState)
	}
	if item.UrgencyScore != 72 || item.Urgency != "high" {
		t.Fatalf("confirmed score/urgency = %d/%s, want 72/high", item.UrgencyScore, item.Urgency)
	}
	wantFactors := []string{"exposure:confirmed_public", "data:regulated", "tier:prod_critical"}
	if !reflect.DeepEqual(item.HNDLFactors, wantFactors) {
		t.Fatalf("confirmed factors = %v, want %v", item.HNDLFactors, wantFactors)
	}
	if item.DataSensitivity != "regulated" {
		t.Fatalf("data sensitivity = %q, want regulated", item.DataSensitivity)
	}

	inferredSnap := makeSnap("0.0.0.0", []string{"10.0.0.5"}, models.FirewallPosture{Active: false}, true)
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, inferredSnap)
	if item.ExposureState != ExposureInferredPublic || item.UrgencyScore != 62 {
		t.Fatalf("inferred exposure/score = %s/%d, want inferred_public/62", item.ExposureState, item.UrgencyScore)
	}
	if len(item.HNDLFactors) == 0 || item.HNDLFactors[0] != "exposure:inferred_public" {
		t.Fatalf("inferred factors = %v", item.HNDLFactors)
	}

	restrictedFW := models.FirewallPosture{
		Active: true, DefaultInbound: "drop",
		Rules: []models.FirewallRule{{Action: "allow", Direction: "inbound", Protocol: "tcp", Port: "443", From: "10.0.0.0/8"}},
	}
	internalSnap := makeSnap("0.0.0.0", nil, restrictedFW, true)
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, internalSnap)
	if item.ExposureState != ExposureInternal {
		t.Fatalf("restricted firewall exposure = %s, want internal", item.ExposureState)
	}
	if item.UrgencyScore != 47 || item.Urgency != "medium" {
		t.Fatalf("internal score/urgency = %d/%s, want 47/medium", item.UrgencyScore, item.Urgency)
	}
	for _, factor := range item.HNDLFactors {
		if strings.HasPrefix(factor, "exposure:") {
			t.Fatalf("internal exposure should not add factor: %v", item.HNDLFactors)
		}
	}

	unknownSnap := makeSnap("1.1.1.1", nil, models.FirewallPosture{Active: false}, false)
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, unknownSnap)
	if item.ExposureState != ExposureUnknown || item.UrgencyScore != 52 {
		t.Fatalf("unknown exposure/score = %s/%d, want unknown/52", item.ExposureState, item.UrgencyScore)
	}
	if len(item.HNDLFactors) == 0 || item.HNDLFactors[0] != "exposure:unknown" {
		t.Fatalf("unknown factors = %v", item.HNDLFactors)
	}
}

func TestCryptoGraphSignatureOnlyGapHasNoHNDLMultipliers(t *testing.T) {
	cert := cgTestGoodTLS("ML-KEM-768", "ECDSA")
	cert.PublicKeyBits = 256
	cert.SignatureAlgo = "SHA256-RSA"
	snap := cgTestSnapshot("h1", models.SnapshotFacts{
		Host:       models.HostMetadata{IPs: []string{"1.1.1.1"}},
		Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: "1.1.1.1", Port: 443, Public: true}},
		Firewall:   models.FirewallPosture{Active: false},
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
	}, "tls", "compliance", "ports", "firewall")
	host := models.Host{
		ID: "h1", Hostname: "host1",
		Tags: map[string]string{"data": "classified", "tier": "critical", "env": "production"},
	}
	item := cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, snap)
	gap := cgTestHasGap(item.Gaps, "nist_8547_signature_deprecated_2030")
	if gap == nil || gap.HNDLRelevant {
		t.Fatalf("signature gap = %+v", gap)
	}
	if len(item.HNDLFactors) != 0 {
		t.Fatalf("signature-only HNDLFactors = %v, want none", item.HNDLFactors)
	}
	if item.DataSensitivity != "classified" {
		t.Fatalf("data sensitivity = %q, want classified", item.DataSensitivity)
	}
	if item.ExposureState != ExposureConfirmedPublic {
		t.Fatalf("exposure = %s, want confirmed_public", item.ExposureState)
	}
	if item.UrgencyScore != 6 || item.Urgency != "low" {
		t.Fatalf("signature-only score/urgency = %d/%s, want 6/low", item.UrgencyScore, item.Urgency)
	}
}

func TestCryptoGraphDeterministicRankingAndExpiryMetadata(t *testing.T) {
	cert := cgTestGoodTLS("X25519", "ML-DSA-65")
	cert.NotAfter = cgTestNow.Add(10 * 24 * time.Hour)
	cert.DaysRemaining = 500
	cert.Expired = false
	makeSnap := func(id string) *models.Snapshot {
		return cgTestSnapshot(id, models.SnapshotFacts{
			Compliance: &models.CompliancePosture{},
			TLSCerts:   []models.TLSCertInfo{cert},
		}, "tls", "compliance")
	}
	hosts := []models.Host{
		{ID: "h2", Hostname: "Bravo"},
		{ID: "h3", Hostname: "alpha"},
		{ID: "h1", Hostname: "alpha"},
	}
	snapshots := map[string]*models.Snapshot{
		"h1": makeSnap("h1"), "h2": makeSnap("h2"), "h3": makeSnap("h3"),
	}
	plan, err := BuildCryptoMigrationPlan(CryptoPolicyNISTIR8547, hosts, snapshots, cgTestNow)
	if err != nil {
		t.Fatalf("plan error: %v", err)
	}
	if len(plan.Hosts) != 3 {
		t.Fatalf("hosts = %d, want 3", len(plan.Hosts))
	}
	wantOrder := []string{"h1", "h3", "h2"}
	for i, wantID := range wantOrder {
		if plan.Hosts[i].HostID != wantID {
			t.Fatalf("rank %d host = %s, want %s (all=%+v)", i+1, plan.Hosts[i].HostID, wantID, plan.Hosts)
		}
		if plan.Hosts[i].Rank != i+1 {
			t.Fatalf("rank field = %d, want %d", plan.Hosts[i].Rank, i+1)
		}
	}

	graph := BuildCryptoAssetGraph([]models.Host{{ID: "h1", Hostname: "alpha"}}, map[string]*models.Snapshot{"h1": makeSnap("h1")}, cgTestNow)
	for _, node := range graph.Nodes {
		if node.Kind != "tls_cert" {
			continue
		}
		if got := node.Metadata["days_remaining"]; got != 10 {
			t.Fatalf("graph cert days_remaining = %v, want 10 recomputed from NotAfter", got)
		}
		if got := node.Metadata["expired"]; got != false {
			t.Fatalf("graph cert expired = %v, want false", got)
		}
	}

	invalid, err := BuildCryptoMigrationPlan("unknown-policy", hosts, snapshots, cgTestNow)
	if err == nil {
		t.Fatalf("expected error for unknown policy, got %+v", invalid)
	}
	if !ValidCryptoPolicyID(CryptoPolicyCNSA20) || !ValidCryptoPolicyID(CryptoPolicyNISTIR8547) || !ValidCryptoPolicyID(CryptoPolicyEUDORA) {
		t.Fatalf("known policies should be valid")
	}
	if ValidCryptoPolicyID("bogus") {
		t.Fatalf("bogus policy should be invalid")
	}
	if len(ListCryptoPolicies()) != 3 {
		t.Fatalf("ListCryptoPolicies len = %d, want 3", len(ListCryptoPolicies()))
	}
}

func TestCryptoGraphH2NoFalseComplianceWithoutPolicyEvidence(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	noCipher := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	noCipher.CipherSuite = ""
	noSig := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	noSig.PublicKeyAlgo = ""
	noSig.SignatureAlgo = ""
	cases := []struct {
		name  string
		facts models.SnapshotFacts
		names []string
	}{
		{
			name: "unrelated_package",
			facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{{Name: "curl", Version: "8.5.0", Arch: "amd64", Manager: "dpkg"}},
			},
			names: []string{"tls", "compliance", "ssh", "packages"},
		},
		{
			name: "empty_compliance_posture",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{},
			},
			names: []string{"tls", "compliance", "ssh"},
		},
		{
			name: "errored_tls_probe",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{},
				TLSCerts: []models.TLSCertInfo{{
					Source: "probe", Target: "bad.example:443", Error: "dial timeout",
				}},
			},
			names: []string{"tls", "compliance", "ssh"},
		},
		{
			name: "missing_cipher_suite",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{},
				TLSCerts:   []models.TLSCertInfo{noCipher},
			},
			names: []string{"tls", "compliance", "ssh"},
		},
		{
			name: "missing_signature_algo",
			facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{},
				TLSCerts:   []models.TLSCertInfo{noSig},
			},
			names: []string{"tls", "compliance", "ssh"},
		},
	}
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547} {
		for _, tc := range cases {
			snap := cgTestSnapshot(host.ID, tc.facts, tc.names...)
			item := cgTestPlanHost(t, policyID, host, snap)
			if item.PolicyCompliant != nil {
				t.Fatalf("%s/%s PolicyCompliant = %v, want nil", policyID, tc.name, *item.PolicyCompliant)
			}
		}
	}
}

func TestCryptoGraphH3ExplicitKEXClassification(t *testing.T) {
	host := models.Host{
		ID: "h1", Hostname: "host1",
		Tags: map[string]string{"data": "classified", "tier": "critical", "env": "production"},
	}
	baseFacts := func(cert models.TLSCertInfo, compliance *models.CompliancePosture, ssh models.SSHConfig) models.SnapshotFacts {
		return models.SnapshotFacts{
			Host:       models.HostMetadata{IPs: []string{"1.1.1.1"}},
			Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: "1.1.1.1", Port: 443, Public: true}},
			Firewall:   models.FirewallPosture{Active: false},
			SSH:        ssh,
			Compliance: compliance,
			TLSCerts:   []models.TLSCertInfo{cert},
		}
	}

	emptyKEX := cgTestGoodTLS("", "ML-DSA-87")
	emptyKEX.PQCKeyExchange = true
	emptySnap := cgTestSnapshot(host.ID, baseFacts(emptyKEX, &models.CompliancePosture{}, models.SSHConfig{}), "tls", "compliance", "ssh", "ports", "firewall")
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547} {
		item := cgTestPlanHost(t, policyID, host, emptySnap)
		if item.PolicyCompliant != nil {
			t.Fatalf("%s empty TLS 1.3 KEX PolicyCompliant = %v, want nil", policyID, *item.PolicyCompliant)
		}
		for _, gap := range item.Gaps {
			if gap.Code == "cnsa2_tls_kex_classical" || gap.Code == "nist_8547_kex_deprecated_2030" {
				t.Fatalf("%s empty TLS 1.3 KEX produced classical gap: %+v", policyID, gap)
			}
		}
		if len(item.HNDLFactors) != 0 {
			t.Fatalf("%s empty TLS 1.3 KEX HNDLFactors = %v, want none", policyID, item.HNDLFactors)
		}
	}

	fakeKEX := cgTestGoodTLS("MLKEM-FAKE", "ML-DSA-87")
	fakeKEX.PQCKeyExchange = true
	fakeSnap := cgTestSnapshot(host.ID, baseFacts(fakeKEX, &models.CompliancePosture{}, models.SSHConfig{}), "tls", "compliance", "ssh", "ports", "firewall")
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547} {
		item := cgTestPlanHost(t, policyID, host, fakeSnap)
		if item.PolicyCompliant != nil {
			t.Fatalf("%s MLKEM-FAKE PolicyCompliant = %v, want nil", policyID, *item.PolicyCompliant)
		}
		for _, gap := range item.Gaps {
			if gap.Dimension == "kex" {
				t.Fatalf("%s MLKEM-FAKE produced kex gap: %+v", policyID, gap)
			}
		}
		if len(item.HNDLFactors) != 0 {
			t.Fatalf("%s MLKEM-FAKE HNDLFactors = %v, want none", policyID, item.HNDLFactors)
		}
	}

	spoofedClassical := cgTestGoodTLS("X25519", "ML-DSA-87")
	spoofedClassical.PQCKeyExchange = true
	spoofedSnap := cgTestSnapshot(host.ID, baseFacts(spoofedClassical, &models.CompliancePosture{}, models.SSHConfig{}), "tls", "compliance", "ssh", "ports", "firewall")
	item := cgTestPlanHost(t, CryptoPolicyCNSA20, host, spoofedSnap)
	gap := cgTestHasGap(item.Gaps, "cnsa2_tls_kex_classical")
	if gap == nil || !gap.HNDLRelevant {
		t.Fatalf("spoofed PQC bool classical gap = %+v, want HNDL classical", gap)
	}

	sntrupCert := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	sntrupSnap := cgTestSnapshot(host.ID, baseFacts(sntrupCert, &models.CompliancePosture{
		SSHKexAlgorithms:  []string{"sntrup761x25519-sha512"},
		SSHCryptoObserved: true,
	}, models.SSHConfig{Present: true, Port: 22}), "tls", "compliance", "ssh", "ports", "firewall")
	item = cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, sntrupSnap)
	gap = cgTestHasGap(item.Gaps, "nist_8547_ssh_kex_non_nist_pq")
	if gap == nil || gap.Severity != "medium" || gap.Dimension != "kex" || gap.HNDLRelevant {
		t.Fatalf("sntrup non-NIST gap = %+v", gap)
	}
	if cgTestHasGap(item.Gaps, "nist_8547_kex_deprecated_2030") != nil {
		t.Fatalf("sntrup wrongly reported as classical kex: %+v", item.Gaps)
	}
	if len(item.HNDLFactors) != 0 {
		t.Fatalf("sntrup HNDLFactors = %v, want none", item.HNDLFactors)
	}
}

func TestCryptoGraphM5NodeIDsUseLengthPrefixedHashing(t *testing.T) {
	base := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	certA := base
	certA.Target = "a|b"
	certA.Subject = "c"
	certB := base
	certB.Target = "a"
	certB.Subject = "b|c"
	if cgTLSNodeHash("h1", certA) == cgTLSNodeHash("h1", certB) {
		t.Fatalf("TLS node IDs collided across pipe boundaries")
	}

	libA := models.LoadedCryptoLibrary{
		Library: "libcrypto|a", Path: "b", Device: "0:1", Inode: 1, NamespaceID: "ns", Version: "3.5.1",
	}
	libB := models.LoadedCryptoLibrary{
		Library: "libcrypto", Path: "a|b", Device: "0:1", Inode: 1, NamespaceID: "ns", Version: "3.5.1",
	}
	if cgLoadedLibHash("h1", libA) == cgLoadedLibHash("h1", libB) {
		t.Fatalf("loaded library node IDs collided across pipe boundaries")
	}

	pkgA := models.PackageInfo{Name: "openssl|a", Version: "c", Arch: "amd64", Manager: "dpkg"}
	pkgB := models.PackageInfo{Name: "openssl", Version: "a|c", Arch: "amd64", Manager: "dpkg"}
	if cgPackageHash("h1", pkgA) == cgPackageHash("h1", pkgB) {
		t.Fatalf("package node IDs collided across pipe boundaries")
	}

	snap := cgTestSnapshot("h1", models.SnapshotFacts{
		TLSCerts:     []models.TLSCertInfo{certA, certB},
		Packages:     []models.PackageInfo{pkgA, pkgB},
		CryptoAssets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{libA, libB}},
	}, "tls", "packages", "crypto_assets")
	graph := BuildCryptoAssetGraph([]models.Host{{ID: "h1", Hostname: "h1"}}, map[string]*models.Snapshot{"h1": snap}, cgTestNow)
	tlsNodes, pkgNodes, runtimeNodes := 0, 0, 0
	for _, node := range graph.Nodes {
		switch node.Kind {
		case "tls_cert":
			tlsNodes++
		case "crypto_lib":
			if node.Metadata["kind"] == "installed" {
				pkgNodes++
			}
			if node.Metadata["kind"] == "runtime" {
				runtimeNodes++
			}
		}
	}
	if tlsNodes != 2 || pkgNodes != 2 || runtimeNodes != 2 {
		t.Fatalf("node counts = tls:%d pkg:%d runtime:%d, want 2 each", tlsNodes, pkgNodes, runtimeNodes)
	}
}

func TestCryptoGraphM6DORAAdvisoryHeuristicStaysUnknown(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	good := cgTestGoodTLS("X25519", "ML-DSA-65")
	good.PQCKeyExchange = false
	trusted := true
	good.TrustVerified = &trusted
	good.SelfSigned = false
	good.PublicKeyBits = 256
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{good},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyEUDORA, host, snap)
	gap := cgTestHasGap(item.Gaps, "dora_art9_pqc_kex_missing")
	if gap == nil || !gap.Heuristic || gap.HNDLRelevant {
		t.Fatalf("DORA pqc heuristic gap = %+v", gap)
	}
	if len(item.Gaps) != 1 {
		t.Fatalf("DORA gaps = %+v, want only pqc heuristic", item.Gaps)
	}
	if item.PolicyCompliant != nil {
		t.Fatalf("DORA heuristic-only PolicyCompliant = %v, want nil", *item.PolicyCompliant)
	}
}

func TestCryptoGraphEUDORANotYetValidCertificate(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	cert := cgTestGoodTLS("X25519MLKEM768", "ML-DSA-65")
	cert.NotBefore = cgTestNow.Add(24 * time.Hour)
	trusted := true
	cert.TrustVerified = &trusted
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
		Packages:   []models.PackageInfo{{Name: "libssl3", Version: "3.5.1", Manager: "dpkg"}},
	}, "tls", "ssh", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyEUDORA, host, snap)
	gap := cgTestHasGap(item.Gaps, "dora_art9_not_yet_valid_certificate")
	if gap == nil || gap.Severity != "critical" || gap.Heuristic {
		t.Fatalf("not-yet-valid cert gap = %+v", gap)
	}
	if item.PolicyCompliant == nil || *item.PolicyCompliant {
		t.Fatalf("not-yet-valid PolicyCompliant = %v, want false", item.PolicyCompliant)
	}
}

func TestCryptoGraphRound2NISTUnknownSignatureStaysUnknown(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	cert := cgTestGoodTLS("ML-KEM-768", "MYSTERY-SIG")
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
	}, "tls", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, snap)
	if item.PolicyCompliant != nil {
		t.Fatalf("unknown signature PolicyCompliant = %v, want nil", *item.PolicyCompliant)
	}
}

func TestCryptoGraphRound2FutureNotBeforeFailsAllPolicies(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	cases := []struct {
		policyID string
		kex      string
		sig      string
		code     string
	}{
		{CryptoPolicyCNSA20, "MLKEM1024", "ML-DSA-87", "cnsa2_certificate_not_yet_valid"},
		{CryptoPolicyNISTIR8547, "ML-KEM-768", "ML-DSA-65", "nist_8547_certificate_not_yet_valid"},
	}
	for _, tc := range cases {
		cert := cgTestGoodTLS(tc.kex, tc.sig)
		cert.NotBefore = cgTestNow.Add(24 * time.Hour)
		cert.NotAfter = cgTestNow.Add(365 * 24 * time.Hour)
		snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
			Compliance: &models.CompliancePosture{},
			TLSCerts:   []models.TLSCertInfo{cert},
		}, "tls", "compliance", "packages")
		item := cgTestPlanHost(t, tc.policyID, host, snap)
		gap := cgTestHasGap(item.Gaps, tc.code)
		if gap == nil || gap.Dimension != "certificate" || gap.Severity != "critical" {
			t.Fatalf("%s future NotBefore gap = %+v", tc.policyID, item.Gaps)
		}
		if item.PolicyCompliant == nil || *item.PolicyCompliant {
			t.Fatalf("%s future NotBefore PolicyCompliant = %v, want false", tc.policyID, item.PolicyCompliant)
		}
	}
}

func TestCryptoGraphRound2FileCertTLSMetadataIsNotNegotiated(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	cert := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	cert.Source = "file"
	cert.Target = "/etc/ssl/app.pem"
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
	}, "tls", "compliance", "ssh", "packages")
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547} {
		item := cgTestPlanHost(t, policyID, host, snap)
		if item.PolicyCompliant != nil {
			t.Fatalf("%s file cert PolicyCompliant = %v, want nil", policyID, *item.PolicyCompliant)
		}
		for _, gap := range item.Gaps {
			if gap.Dimension == "kex" || gap.Dimension == "protocol" {
				t.Fatalf("%s file cert produced live TLS gap: %+v", policyID, gap)
			}
		}
	}
	graph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
	if graph.Hosts[0].KEXReady != nil || graph.Hosts[0].ProtocolReady != nil {
		t.Fatalf("file cert readiness KEX/Protocol = %v/%v, want nil/nil", graph.Hosts[0].KEXReady, graph.Hosts[0].ProtocolReady)
	}
}

func TestCryptoGraphRound2SkippedTLSReportSuppressesGapsAndHNDL(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1", Tags: map[string]string{"data": "classified", "tier": "critical", "env": "production"}}
	cert := cgTestGoodTLS("X25519", "ML-DSA-87")
	cert.PQCKeyExchange = false
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
	}, "tls", "compliance", "ssh", "packages")
	report := snap.Facts.CollectorReports["tls"]
	report.Status = models.CollectorStatusSkipped
	report.Authoritative = false
	snap.Facts.CollectorReports["tls"] = report
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547} {
		item := cgTestPlanHost(t, policyID, host, snap)
		if item.PolicyCompliant != nil {
			t.Fatalf("%s skipped tls PolicyCompliant = %v, want nil", policyID, *item.PolicyCompliant)
		}
		if len(item.HNDLFactors) != 0 {
			t.Fatalf("%s skipped tls HNDLFactors = %v, want none", policyID, item.HNDLFactors)
		}
		for _, gap := range item.Gaps {
			if gap.HNDLRelevant || gap.Code == "cnsa2_tls_kex_classical" || gap.Code == "nist_8547_kex_deprecated_2030" {
				t.Fatalf("%s skipped tls produced failure/HNDL gap: %+v", policyID, gap)
			}
		}
	}
	doraItem := cgTestPlanHost(t, CryptoPolicyEUDORA, host, snap)
	gap := cgTestHasGap(doraItem.Gaps, "dora_art8_inventory_gap")
	if gap == nil || gap.Asset != "tls" {
		t.Fatalf("DORA skipped tls inventory gap = %+v", doraItem.Gaps)
	}
	if len(doraItem.HNDLFactors) != 0 {
		t.Fatalf("DORA skipped tls HNDLFactors = %v, want none", doraItem.HNDLFactors)
	}
	if cgTestHasGap(doraItem.Gaps, "dora_art9_legacy_tls") != nil {
		t.Fatalf("DORA skipped tls produced legacy gap: %+v", doraItem.Gaps)
	}
}

func TestCryptoGraphRound2UnknownClassificationHonesty(t *testing.T) {
	if got := cgClassifySSHKEX("gss-group14-sha256-custom"); got != cgSSHKEXUnknown {
		t.Fatalf("gss-group14-sha256-custom = %v, want unknown", got)
	}
	if got := cgClassifySSHKEX("gss-group14-sha256-evil"); got != cgSSHKEXUnknown {
		t.Fatalf("gss-group14-sha256-evil = %v, want unknown", got)
	}
	if got := cgClassifySSHKEX("gss-group14-sha256-BglghkgBZQMEAgE="); got != cgSSHKEXUnknown {
		t.Fatalf("non-Kerberos GSS KEX = %v, want unknown", got)
	}

	host := models.Host{ID: "h1", Hostname: "host1", Tags: map[string]string{"data": "classified", "tier": "critical"}}
	unknownCipher := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	unknownCipher.CipherSuite = "TLS_TOTALLY_UNKNOWN_CIPHER"
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{unknownCipher},
	}, "tls", "compliance", "packages")
	item := cgTestPlanHost(t, CryptoPolicyCNSA20, host, snap)
	if item.PolicyCompliant != nil {
		t.Fatalf("unknown cipher PolicyCompliant = %v, want nil", *item.PolicyCompliant)
	}
	if len(item.HNDLFactors) != 0 {
		t.Fatalf("unknown cipher HNDLFactors = %v, want none", item.HNDLFactors)
	}
	if cgTestHasGap(item.Gaps, "cnsa2_protocol_cipher_not_cnsa") != nil {
		t.Fatalf("unknown cipher produced CNSA cipher gap: %+v", item.Gaps)
	}

	doraCipher := cgTestGoodTLS("X25519", "ML-DSA-65")
	doraCipher.TLSVersion = "TLS 1.2"
	doraCipher.CipherSuite = "TLS_TOTALLY_UNKNOWN_CIPHER"
	doraCipher.PQCKeyExchange = false
	trusted := true
	doraCipher.TrustVerified = &trusted
	doraSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{doraCipher},
	}, "tls", "ssh", "compliance", "packages")
	doraItem := cgTestPlanHost(t, CryptoPolicyEUDORA, host, doraSnap)
	if cgTestHasGap(doraItem.Gaps, "dora_art9_tls12_non_aead") != nil {
		t.Fatalf("unknown cipher produced DORA non-AEAD gap: %+v", doraItem.Gaps)
	}
	if len(doraItem.HNDLFactors) != 0 {
		t.Fatalf("unknown cipher DORA HNDLFactors = %v, want none", doraItem.HNDLFactors)
	}
}

func TestCryptoGraphRound2IncompleteTLSNodeAndProtocolReadiness(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	missingKEX := cgTestGoodTLS("", "ML-DSA-87")
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{missingKEX},
	}, "tls", "compliance", "ssh", "packages")
	graph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
	foundTLS := false
	for _, node := range graph.Nodes {
		if node.Kind != "tls_cert" {
			continue
		}
		foundTLS = true
		if node.PQCReady != nil {
			t.Fatalf("TLS 1.3 empty KEX node PQCReady = %v, want nil", *node.PQCReady)
		}
	}
	if !foundTLS {
		t.Fatalf("TLS cert node missing")
	}

	missingCipher := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	missingCipher.CipherSuite = ""
	cipherSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{missingCipher},
	}, "tls", "compliance", "ssh", "packages")
	graph = BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: cipherSnap}, cgTestNow)
	if graph.Hosts[0].ProtocolReady != nil {
		t.Fatalf("live TLS 1.3 empty CipherSuite ProtocolReady = %v, want nil", *graph.Hosts[0].ProtocolReady)
	}
}

func TestCryptoGraphRound3NilSnapshotAcrossPolicies(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	for _, policyID := range []string{CryptoPolicyCNSA20, CryptoPolicyNISTIR8547, CryptoPolicyEUDORA} {
		item := cgTestPlanHost(t, policyID, host, nil)
		if policyID == CryptoPolicyEUDORA {
			if cgTestHasGap(item.Gaps, "dora_art8_inventory_gap") == nil {
				t.Fatalf("DORA nil snapshot missing inventory gap: %+v", item.Gaps)
			}
			if item.PolicyCompliant == nil || *item.PolicyCompliant {
				t.Fatalf("DORA nil snapshot PolicyCompliant = %v, want false", item.PolicyCompliant)
			}
			continue
		}
		if item.PolicyCompliant != nil {
			t.Fatalf("%s nil snapshot PolicyCompliant = %v, want nil", policyID, *item.PolicyCompliant)
		}
	}
}

func TestCryptoGraphRound3ExpiredCertFailsCNSAAndNIST(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	cases := []struct {
		policyID string
		kex      string
		sig      string
		code     string
		names    []string
	}{
		{CryptoPolicyCNSA20, "MLKEM1024", "ML-DSA-87", "cnsa2_cert_expired", []string{"tls", "compliance", "ssh", "packages"}},
		{CryptoPolicyNISTIR8547, "ML-KEM-768", "ML-DSA-65", "nist_8547_cert_expired", []string{"tls", "compliance", "packages"}},
	}
	for _, tc := range cases {
		cert := cgTestGoodTLS(tc.kex, tc.sig)
		cert.NotAfter = cgTestNow.Add(-time.Hour)
		cert.Expired = false
		cert.DaysRemaining = 365
		snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
			Compliance: &models.CompliancePosture{},
			TLSCerts:   []models.TLSCertInfo{cert},
		}, tc.names...)
		item := cgTestPlanHost(t, tc.policyID, host, snap)
		gap := cgTestHasGap(item.Gaps, tc.code)
		if gap == nil || gap.Dimension != "certificate" || gap.Severity != "critical" || gap.HNDLRelevant {
			t.Fatalf("%s expired cert gap = %+v", tc.policyID, item.Gaps)
		}
		if item.PolicyCompliant == nil || *item.PolicyCompliant {
			t.Fatalf("%s expired cert PolicyCompliant = %v, want false", tc.policyID, item.PolicyCompliant)
		}
	}
}

func TestCryptoGraphRound3UnknownCipherStaysUnknown(t *testing.T) {
	host := models.Host{
		ID: "h1", Hostname: "host1",
		Tags: map[string]string{"data": "classified", "tier": "critical", "env": "production"},
	}
	cert := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	cert.CipherSuite = "TLS_RSA_WITH_AES_MYSTERY_SHA"
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Host:       models.HostMetadata{IPs: []string{"1.1.1.1"}},
		Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: "1.1.1.1", Port: 443, Public: true}},
		Firewall:   models.FirewallPosture{Active: false},
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{cert},
	}, "tls", "compliance", "ssh", "packages", "ports", "firewall")
	item := cgTestPlanHost(t, CryptoPolicyCNSA20, host, snap)
	if len(item.HNDLFactors) != 0 {
		t.Fatalf("CNSA mystery cipher HNDLFactors = %v, want none", item.HNDLFactors)
	}
	if item.PolicyCompliant != nil {
		t.Fatalf("CNSA mystery cipher PolicyCompliant = %v, want nil", *item.PolicyCompliant)
	}
	if cgTestHasGap(item.Gaps, "cnsa2_protocol_cipher_not_cnsa") != nil {
		t.Fatalf("CNSA mystery cipher produced cipher gap: %+v", item.Gaps)
	}

	nistCert := cgTestGoodTLS("ML-KEM-768", "ML-DSA-65")
	nistCert.CipherSuite = "TLS_RSA_WITH_AES_MYSTERY_SHA"
	nistSnap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		Compliance: &models.CompliancePosture{},
		TLSCerts:   []models.TLSCertInfo{nistCert},
	}, "tls", "compliance", "packages")
	nistItem := cgTestPlanHost(t, CryptoPolicyNISTIR8547, host, nistSnap)
	if nistItem.PolicyCompliant != nil {
		t.Fatalf("NIST mystery cipher PolicyCompliant = %v, want nil", *nistItem.PolicyCompliant)
	}
}

func TestCryptoGraphRound3SSHAuthorityBlocksWeakHNDL(t *testing.T) {
	host := models.Host{
		ID: "h1", Hostname: "host1",
		Tags: map[string]string{"data": "classified", "tier": "critical", "env": "production"},
	}
	cert := cgTestGoodTLS("MLKEM1024", "ML-DSA-87")
	facts := models.SnapshotFacts{
		Host:       models.HostMetadata{IPs: []string{"1.1.1.1"}},
		Ports:      []models.ListeningSocket{{Protocol: "tcp", BindAddress: "1.1.1.1", Port: 443, Public: true}},
		Firewall:   models.FirewallPosture{Active: false},
		Compliance: &models.CompliancePosture{WeakSSHCrypto: []string{"cipher:3des-cbc"}},
		TLSCerts:   []models.TLSCertInfo{cert},
	}
	snap := cgTestSnapshot(host.ID, facts, "tls", "compliance", "packages", "ports", "firewall")
	cnsaItem := cgTestPlanHost(t, CryptoPolicyCNSA20, host, snap)
	if len(cnsaItem.HNDLFactors) != 0 {
		t.Fatalf("CNSA unauthenticated WeakSSHCrypto HNDLFactors = %v, want none", cnsaItem.HNDLFactors)
	}
	if cgTestHasGap(cnsaItem.Gaps, "cnsa2_protocol_ssh_weak") != nil {
		t.Fatalf("CNSA unauthenticated WeakSSHCrypto produced gap: %+v", cnsaItem.Gaps)
	}
	if cnsaItem.PolicyCompliant != nil {
		t.Fatalf("CNSA unauthenticated WeakSSHCrypto PolicyCompliant = %v, want nil", *cnsaItem.PolicyCompliant)
	}

	doraItem := cgTestPlanHost(t, CryptoPolicyEUDORA, host, snap)
	if len(doraItem.HNDLFactors) != 0 {
		t.Fatalf("DORA unauthenticated WeakSSHCrypto HNDLFactors = %v, want none", doraItem.HNDLFactors)
	}
	if cgTestHasGap(doraItem.Gaps, "dora_art9_weak_ssh_crypto") != nil {
		t.Fatalf("DORA unauthenticated WeakSSHCrypto produced gap: %+v", doraItem.Gaps)
	}
}

func TestCryptoGraphRound3NonAuthoritativeNodesHaveNilPQCReady(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	makeFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			SSH: models.SSHConfig{Present: true, Port: 22},
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms:  []string{"mlkem1024-sha384"},
				SSHPQCKex:         true,
				SSHCryptoObserved: true,
			},
			TLSCerts: []models.TLSCertInfo{cgTestGoodTLS("MLKEM1024", "ML-DSA-87")},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.5.1", Arch: "amd64", Manager: "dpkg"}},
			CryptoAssets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{{
				Library: "libcrypto", Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", Version: "3.5.1",
				Provenance: "dpkg_owner", ProcessCount: 1,
			}}},
		}
	}
	collectors := []string{"tls", "ssh", "compliance", "packages", "crypto_assets"}
	findNode := func(graph CryptoAssetGraph, kind, libKind string) *CryptoGraphNode {
		for i := range graph.Nodes {
			node := &graph.Nodes[i]
			if node.Kind != kind {
				continue
			}
			if libKind != "" && node.Metadata["kind"] != libKind {
				continue
			}
			return node
		}
		return nil
	}
	baseSnap := cgTestSnapshot(host.ID, makeFacts(), collectors...)
	baseGraph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: baseSnap}, cgTestNow)
	if node := findNode(baseGraph, "tls_cert", ""); node == nil || node.PQCReady == nil || !*node.PQCReady {
		t.Fatalf("baseline TLS node PQCReady = %+v, want true", node)
	}
	if node := findNode(baseGraph, "ssh_config", ""); node == nil || node.PQCReady == nil || !*node.PQCReady {
		t.Fatalf("baseline SSH node PQCReady = %+v, want true", node)
	}
	if node := findNode(baseGraph, "crypto_lib", "runtime"); node == nil || node.PQCReady == nil || !*node.PQCReady {
		t.Fatalf("baseline runtime lib node PQCReady = %+v, want true", node)
	}
	if node := findNode(baseGraph, "crypto_lib", "installed"); node == nil || node.PQCReady == nil || !*node.PQCReady {
		t.Fatalf("baseline package lib node PQCReady = %+v, want true", node)
	}

	for _, mode := range []string{"stale", "non_authoritative"} {
		for _, collector := range collectors {
			snap := cgTestSnapshot(host.ID, makeFacts(), collectors...)
			report := snap.Facts.CollectorReports[collector]
			if mode == "stale" {
				report.CollectedAt = cgTestNow.Add(-25 * time.Hour)
				report.StartedAt = report.CollectedAt.Add(-time.Second)
			} else {
				report.Authoritative = false
			}
			snap.Facts.CollectorReports[collector] = report
			graph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
			var node *CryptoGraphNode
			switch collector {
			case "tls":
				node = findNode(graph, "tls_cert", "")
			case "ssh", "compliance":
				node = findNode(graph, "ssh_config", "")
			case "crypto_assets":
				node = findNode(graph, "crypto_lib", "runtime")
			case "packages":
				node = findNode(graph, "crypto_lib", "installed")
			}
			if node == nil {
				t.Fatalf("%s/%s node missing", mode, collector)
			}
			if node.PQCReady != nil {
				t.Fatalf("%s/%s node PQCReady = %v, want nil", mode, collector, *node.PQCReady)
			}
		}
	}
}

func TestCryptoGraphRound3UnverifiedNamespaceLibraryNodesStayDistinct(t *testing.T) {
	host := models.Host{ID: "h1", Hostname: "host1"}
	libA := models.LoadedCryptoLibrary{
		Library: "libcrypto", Path: "/usr/lib/libcrypto.so.3", Device: "0:35", Inode: 123,
		NamespaceID: "", Version: "3.5.1", Provenance: "dpkg_owner", ProcessCount: 1,
		SamplePIDs: []int{10},
	}
	libB := libA
	libB.SamplePIDs = []int{20}
	snap := cgTestSnapshot(host.ID, models.SnapshotFacts{
		CryptoAssets: &models.CryptoAssetEvidence{LoadedLibs: []models.LoadedCryptoLibrary{libA, libB}},
	}, "crypto_assets")
	graph := BuildCryptoAssetGraph([]models.Host{host}, map[string]*models.Snapshot{host.ID: snap}, cgTestNow)
	runtimeNodes := 0
	seenIDs := map[string]struct{}{}
	for _, node := range graph.Nodes {
		if node.Kind == "crypto_lib" && node.Metadata["kind"] == "runtime" {
			runtimeNodes++
			seenIDs[node.ID] = struct{}{}
		}
	}
	if runtimeNodes != 2 || len(seenIDs) != 2 {
		t.Fatalf("unverified namespace runtime nodes = %d unique %d, want 2 unique", runtimeNodes, len(seenIDs))
	}

	commA := libA
	commA.SamplePIDs = nil
	commA.SampleComms = []string{"nginx"}
	commB := commA
	commB.SampleComms = []string{"postgres"}
	if cgLoadedLibHash(host.ID, commA) == cgLoadedLibHash(host.ID, commB) {
		t.Fatalf("unverified namespace libraries with distinct comms collided")
	}
}

func TestCryptoGraphRound3GSSKEXSuffixRecognition(t *testing.T) {
	if got := cgClassifySSHKEX("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g=="); got != cgSSHKEXClassical {
		t.Fatalf("mixed-case Kerberos GSS KEX = %v, want classical", got)
	}
	if got := cgClassifySSHKEX("gss-group14-sha256-towm5slw5ew8mqkay+al2g=="); got != cgSSHKEXClassical {
		t.Fatalf("lowercased Kerberos GSS KEX = %v, want classical", got)
	}
	for _, prefix := range []string{"gss-group15-sha512-", "gss-group17-sha512-", "gss-group18-sha512-", "gss-curve448-sha512-"} {
		if got := cgClassifySSHKEX(prefix + "toWM5Slw5Ew8Mqkay+al2g=="); got != cgSSHKEXClassical {
			t.Fatalf("RFC 8732 GSS KEX %s = %v, want classical", prefix, got)
		}
	}
	if got := cgClassifySSHKEX("gss-group14-sha256-9.999"); got != cgSSHKEXUnknown {
		t.Fatalf("invalid dotted suffix GSS KEX = %v, want unknown", got)
	}
	if got := cgClassifySSHKEX("gss-group14-sha256-BglghkgBZQMEAgE="); got != cgSSHKEXUnknown {
		t.Fatalf("non-Kerberos GSS KEX = %v, want unknown", got)
	}
	if got := cgClassifyCipherSuite("TLS_DH_ANON_WITH_NULL_SHA"); got != cgCipherUnknown {
		t.Fatalf("non-IANA TLS_DH_ANON_WITH_NULL_SHA = %v, want unknown", got)
	}
	for _, code := range []string{"cnsa2_cert_expired", "nist_8547_cert_expired"} {
		step := cgRemediationStep(CryptoPolicyGap{Dimension: "certificate", Code: code})
		if !strings.Contains(strings.ToLower(step), "expired") {
			t.Fatalf("remediation for %s = %q, want expired certificate replacement advice", code, step)
		}
	}
}
