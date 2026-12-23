package compliance

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

var cbomSerialPattern = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func cbomFixture() ([]models.Host, map[string]*models.Snapshot) {
	trusted := true
	untrusted := false
	hosts := []models.Host{
		{ID: "h-pqc", WorkspaceID: models.DefaultWorkspaceID, Hostname: "pqc-host", Status: models.HostStatusOnline},
		{ID: "h-fail", WorkspaceID: models.DefaultWorkspaceID, Hostname: "failed-probe-host", Status: models.HostStatusOnline},
		{ID: "h-empty", WorkspaceID: models.DefaultWorkspaceID, Hostname: "empty-host", Status: models.HostStatusOffline},
	}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	snapshots := map[string]*models.Snapshot{
		"h-pqc": {
			ID: "s-pqc", HostID: "h-pqc", Facts: models.SnapshotFacts{
				Compliance: &models.CompliancePosture{
					FIPSEnabled:      true,
					CryptoPolicy:     "FIPS",
					SSHKexAlgorithms: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"},
					SSHPQCKex:        true,
				},
				TLSCerts: []models.TLSCertInfo{
					{
						Source:         "probe",
						Target:         "pqc-host:443",
						Subject:        "CN=pqc-host",
						Issuer:         "CN=Example PQC CA",
						NotBefore:      t1,
						NotAfter:       t2,
						TLSVersion:     "TLS 1.3",
						CipherSuite:    "TLS_AES_256_GCM_SHA384",
						KeyExchange:    "X25519MLKEM768",
						PQCKeyExchange: true,
						PublicKeyAlgo:  "ECDSA",
						PublicKeyBits:  384,
						SignatureAlgo:  "ML-DSA-65",
						TrustVerified:  &trusted,
					},
					{
						Source:        "probe",
						Target:        "pqc-host:8443",
						Subject:       "CN=legacy.pqc-host",
						Issuer:        "CN=Example Classical CA",
						NotBefore:     t1,
						NotAfter:      t2,
						TLSVersion:    "TLS 1.3",
						CipherSuite:   "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
						KeyExchange:   "ECDHE",
						PublicKeyAlgo: "RSA",
						PublicKeyBits: 2048,
						SignatureAlgo: "SHA256-RSA",
						TrustVerified: &untrusted,
						TrustError:    "certificate signed by unknown authority",
					},
					{Source: "probe", Target: "pqc-host:9443", Error: "tls handshake failed"},
				},
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.5.1", Ecosystem: "deb", Manager: "dpkg", Arch: "amd64"},
					{Name: "libgnutls30", Version: "3.8.6", Ecosystem: "deb", Manager: "dpkg"},
					{Name: "vim", Version: "9.1", Ecosystem: "deb", Manager: "dpkg"},
				},
				LoadedLibraries: []models.LoadedLibrary{
					{PID: 101, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
					{PID: 102, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
					{PID: 103, SONAME: "libmbedcrypto.so.14", PackageName: "libmbedtls14", Version: "2.28.8", Provenance: "elf_build_id"},
				},
			},
		},
		"h-fail": {
			ID: "s-fail", HostID: "h-fail", Facts: models.SnapshotFacts{
				Packages: []models.PackageInfo{
					{Name: "openssl", Version: "3.0.13", Ecosystem: "deb", Manager: "dpkg"},
				},
				TLSCerts: []models.TLSCertInfo{
					{Source: "probe", Target: "failed-probe-host:443", Error: "connection refused"},
				},
			},
		},
	}
	return hosts, snapshots
}

func propMap(props []CBOMProperty) map[string]string {
	out := make(map[string]string, len(props))
	for _, prop := range props {
		out[prop.Name] = prop.Value
	}
	return out
}

func mustProp(t *testing.T, props []CBOMProperty, name, want string) {
	t.Helper()
	got, ok := propMap(props)[name]
	if !ok {
		t.Fatalf("missing property %q", name)
	}
	if want != "" && got != want {
		t.Fatalf("property %q = %q, want %q", name, got, want)
	}
}

func validateCBOMDocument(t *testing.T, doc *CBOMDocument) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal cbom: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal cbom: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Version != 1 {
		t.Fatalf("unexpected envelope: %q %q %d", doc.BOMFormat, doc.SpecVersion, doc.Version)
	}
	if !cbomSerialPattern.MatchString(doc.SerialNumber) {
		t.Fatalf("invalid serialNumber %q", doc.SerialNumber)
	}
	if _, err := time.Parse(time.RFC3339, doc.Metadata.Timestamp); err != nil {
		t.Fatalf("invalid metadata timestamp: %v", err)
	}
	if len(doc.Metadata.Tools.Components) == 0 {
		t.Fatal("metadata tools components missing")
	}
	tool := doc.Metadata.Tools.Components[0]
	if tool.Type != "application" || tool.Name != "vulnfrog" || tool.Version == "" {
		t.Fatalf("unexpected tool component: %+v", tool)
	}
	if len(doc.Metadata.Properties) == 0 {
		t.Fatal("metadata properties missing")
	}
	for _, prop := range doc.Metadata.Properties {
		if strings.TrimSpace(prop.Name) == "" || strings.TrimSpace(prop.Value) == "" {
			t.Fatalf("invalid metadata property: %+v", prop)
		}
	}
	metaProps := propMap(doc.Metadata.Properties)
	for _, name := range []string{
		"vulnfrog:pqc_readiness_pct", "vulnfrog:kex_ready", "vulnfrog:signature_ready",
		"vulnfrog:library_ready", "vulnfrog:hosts_total", "vulnfrog:tls_endpoints_total",
		"vulnfrog:tls_failed_probes", "vulnfrog:failed_probe_count", "vulnfrog:coverage_note",
	} {
		if _, ok := metaProps[name]; !ok {
			t.Fatalf("missing metadata property %q", name)
		}
	}

	byRef := make(map[string]*CBOMComponent, len(doc.Components))
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.BOMRef == "" || comp.Name == "" || comp.Type == "" {
			t.Fatalf("component missing identity: %+v", comp)
		}
		if _, dup := byRef[comp.BOMRef]; dup {
			t.Fatalf("duplicate bom-ref %q", comp.BOMRef)
		}
		byRef[comp.BOMRef] = comp
		if i > 0 && doc.Components[i-1].BOMRef >= comp.BOMRef {
			t.Fatalf("components not sorted: %q >= %q", doc.Components[i-1].BOMRef, comp.BOMRef)
		}
	}
	for i := range doc.Components {
		comp := &doc.Components[i]
		switch comp.Type {
		case "cryptographic-asset":
			validateCBOMCryptoAsset(t, comp, byRef)
		case "library":
			if comp.CryptoProperties != nil {
				t.Fatalf("library %q must not carry cryptoProperties", comp.BOMRef)
			}
			props := propMap(comp.Properties)
			basis := props["vulnfrog:evidence_basis"]
			if basis != "installed" && basis != "loaded" && basis != "loaded_unverified" {
				t.Fatalf("library %q evidence_basis = %q", comp.BOMRef, basis)
			}
			if props["vulnfrog:package_manager"] == "" || props["vulnfrog:ecosystem"] == "" {
				t.Fatalf("library %q missing package identity properties: %v", comp.BOMRef, props)
			}
		default:
			t.Fatalf("unexpected component type %q", comp.Type)
		}
		for _, prop := range comp.Properties {
			if strings.TrimSpace(prop.Name) == "" || strings.TrimSpace(prop.Value) == "" {
				t.Fatalf("invalid component property on %q: %+v", comp.BOMRef, prop)
			}
		}
		if strings.HasPrefix(comp.BOMRef, "crypto-") && comp.Type != "cryptographic-asset" {
			t.Fatalf("crypto-ref component %q has wrong type %q", comp.BOMRef, comp.Type)
		}
	}

	seenDep := make(map[string]bool, len(doc.Dependencies))
	for i, dep := range doc.Dependencies {
		if i > 0 && doc.Dependencies[i-1].Ref >= dep.Ref {
			t.Fatalf("dependencies not sorted: %q >= %q", doc.Dependencies[i-1].Ref, dep.Ref)
		}
		if seenDep[dep.Ref] {
			t.Fatalf("duplicate dependency ref %q", dep.Ref)
		}
		seenDep[dep.Ref] = true
		if dep.DependsOn == nil {
			t.Fatalf("dependency %q has nil dependsOn", dep.Ref)
		}
		if _, ok := byRef[dep.Ref]; !ok {
			t.Fatalf("dependency ref %q does not resolve", dep.Ref)
		}
		for j, target := range dep.DependsOn {
			if j > 0 && dep.DependsOn[j-1] >= target {
				t.Fatalf("dependsOn not sorted for %q", dep.Ref)
			}
			if _, ok := byRef[target]; !ok {
				t.Fatalf("dependency %q target %q does not resolve", dep.Ref, target)
			}
			if target == dep.Ref {
				t.Fatalf("dependency %q depends on itself", dep.Ref)
			}
		}
	}

	text := string(raw)
	for _, forbidden := range []string{
		"PRIVATE KEY", "privateKey", "private_key", "nistQuantumSecurityLevel", "certificationLevel",
		"pqc-host:9443", "connection refused",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("CBOM leaked forbidden marker %q", forbidden)
		}
	}
}

func validateCBOMCryptoAsset(t *testing.T, comp *CBOMComponent, byRef map[string]*CBOMComponent) {
	t.Helper()
	if comp.CryptoProperties == nil {
		t.Fatalf("crypto asset %q missing cryptoProperties", comp.BOMRef)
	}
	props := comp.CryptoProperties
	switch props.AssetType {
	case "algorithm":
		if props.AlgorithmProperties == nil || props.AlgorithmProperties.Primitive == "" {
			t.Fatalf("algorithm %q missing primitive", comp.BOMRef)
		}
		switch props.AlgorithmProperties.Primitive {
		case "kem", "key-agree", "signature", "hash", "pke", "other", "unknown":
		default:
			t.Fatalf("algorithm %q invalid primitive %q", comp.BOMRef, props.AlgorithmProperties.Primitive)
		}
	case "protocol":
		if props.ProtocolProperties == nil {
			t.Fatalf("protocol %q missing protocolProperties", comp.BOMRef)
		}
		pp := props.ProtocolProperties
		if pp.Type != "tls" && pp.Type != "ssh" {
			t.Fatalf("protocol %q invalid type %q", comp.BOMRef, pp.Type)
		}
		if pp.Type == "tls" && pp.Version == "" {
			t.Fatalf("TLS protocol %q missing version", comp.BOMRef)
		}
		for _, ref := range pp.CryptoRefArray {
			target, ok := byRef[ref]
			if !ok {
				t.Fatalf("protocol %q cryptoRefArray unresolved ref %q", comp.BOMRef, ref)
			}
			if target.Type != "cryptographic-asset" {
				t.Fatalf("protocol %q cryptoRefArray target %q is not cryptographic asset", comp.BOMRef, ref)
			}
		}
		for _, suite := range pp.CipherSuites {
			if suite.Name == "" {
				t.Fatalf("protocol %q cipher suite missing name", comp.BOMRef)
			}
			for _, ref := range suite.Algorithms {
				target, ok := byRef[ref]
				if !ok {
					t.Fatalf("protocol %q cipher suite alg ref %q unresolved", comp.BOMRef, ref)
				}
				if target.CryptoProperties == nil || target.CryptoProperties.AssetType != "algorithm" {
					t.Fatalf("protocol %q cipher suite alg ref %q not algorithm", comp.BOMRef, ref)
				}
			}
		}
		if pp.Type == "ssh" {
			if got := propMap(comp.Properties)["vulnfrog:observation_basis"]; got != "configured" {
				t.Fatalf("SSH protocol %q observation_basis = %q, want configured", comp.BOMRef, got)
			}
		}
	case "certificate":
		if props.CertificateProperties == nil {
			t.Fatalf("certificate %q missing certificateProperties", comp.BOMRef)
		}
		cp := props.CertificateProperties
		if cp.NotValidBefore != "" {
			if _, err := time.Parse(time.RFC3339, cp.NotValidBefore); err != nil {
				t.Fatalf("certificate %q invalid notValidBefore: %v", comp.BOMRef, err)
			}
		}
		if cp.NotValidAfter != "" {
			if _, err := time.Parse(time.RFC3339, cp.NotValidAfter); err != nil {
				t.Fatalf("certificate %q invalid notValidAfter: %v", comp.BOMRef, err)
			}
		}
		if cp.SignatureAlgorithmRef != "" {
			sig, ok := byRef[cp.SignatureAlgorithmRef]
			if !ok || sig.CryptoProperties == nil || sig.CryptoProperties.AssetType != "algorithm" || sig.CryptoProperties.AlgorithmProperties == nil {
				t.Fatalf("certificate %q signatureAlgorithmRef %q is not an algorithm", comp.BOMRef, cp.SignatureAlgorithmRef)
			}
			if p := sig.CryptoProperties.AlgorithmProperties.Primitive; p != "signature" && p != "unknown" {
				t.Fatalf("certificate %q signatureAlgorithmRef %q primitive = %q, want signature or unknown", comp.BOMRef, cp.SignatureAlgorithmRef, p)
			}
		}
		if cp.SubjectPublicKeyRef != "" {
			pub, ok := byRef[cp.SubjectPublicKeyRef]
			if !ok || pub.CryptoProperties == nil || pub.CryptoProperties.AssetType != "related-crypto-material" || pub.CryptoProperties.RelatedCryptoMaterialProperties == nil || pub.CryptoProperties.RelatedCryptoMaterialProperties.Type != "public-key" {
				t.Fatalf("certificate %q subjectPublicKeyRef %q is not public-key material", comp.BOMRef, cp.SubjectPublicKeyRef)
			}
		}
	case "related-crypto-material":
		if props.RelatedCryptoMaterialProperties == nil {
			t.Fatalf("related material %q missing properties", comp.BOMRef)
		}
		rc := props.RelatedCryptoMaterialProperties
		if rc.Type != "public-key" {
			t.Fatalf("related material %q type = %q, want public-key", comp.BOMRef, rc.Type)
		}
		alg, ok := byRef[rc.AlgorithmRef]
		if !ok || alg.CryptoProperties == nil || alg.CryptoProperties.AssetType != "algorithm" {
			t.Fatalf("related material %q algorithmRef %q is not an algorithm", comp.BOMRef, rc.AlgorithmRef)
		}
	default:
		t.Fatalf("component %q invalid assetType %q", comp.BOMRef, props.AssetType)
	}
}

func TestBuildCBOMStructureAndReferences(t *testing.T) {
	hosts, snapshots := cbomFixture()
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: ts, ToolVersion: "9.9.9"})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	if doc.Metadata.Timestamp != ts.Format(time.RFC3339) {
		t.Fatalf("timestamp = %q, want %q", doc.Metadata.Timestamp, ts.Format(time.RFC3339))
	}
	if doc.Metadata.Tools.Components[0].Version != "9.9.9" {
		t.Fatalf("tool version = %q", doc.Metadata.Tools.Components[0].Version)
	}

	var sshProto, tlsProto, cert, publicKey, kem768, kem761, keyAgree, mlDSA65, sigRSA, loadedLib, installedLib *CBOMComponent
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.CryptoProperties != nil {
			switch comp.CryptoProperties.AssetType {
			case "protocol":
				if comp.CryptoProperties.ProtocolProperties.Type == "ssh" {
					sshProto = comp
				} else if comp.CryptoProperties.ProtocolProperties.Type == "tls" && comp.CryptoProperties.ProtocolProperties.Version == "1.3" && propMap(comp.Properties)["vulnfrog:target"] == "pqc-host:443" {
					tlsProto = comp
				}
			case "certificate":
				if comp.CryptoProperties.CertificateProperties.SubjectName == "CN=pqc-host" {
					cert = comp
				}
			case "related-crypto-material":
				if comp.CryptoProperties.RelatedCryptoMaterialProperties.Size == 384 {
					publicKey = comp
				}
			case "algorithm":
				ap := comp.CryptoProperties.AlgorithmProperties
				switch {
				case comp.Name == "X25519MLKEM768" && ap.Primitive == "kem":
					kem768 = comp
				case comp.Name == "mlkem768x25519-sha256" && ap.Primitive == "kem":
					kem761 = comp
				case comp.Name == "ECDHE" && ap.Primitive == "key-agree":
					keyAgree = comp
				case comp.Name == "ML-DSA-65" && ap.Primitive == "signature":
					mlDSA65 = comp
				case comp.Name == "SHA256-RSA" && ap.Primitive == "signature":
					sigRSA = comp
				}
			}
		} else if comp.Type == "library" {
			props := propMap(comp.Properties)
			if comp.Name == "openssl" && props["vulnfrog:evidence_basis"] == "loaded" {
				loadedLib = comp
			}
			if comp.Name == "openssl" && props["vulnfrog:evidence_basis"] == "installed" && comp.Version == "3.5.1" {
				installedLib = comp
			}
		}
	}
	if sshProto == nil || tlsProto == nil || cert == nil || publicKey == nil {
		t.Fatalf("missing expected assets: ssh=%v tls=%v cert=%v pub=%v", sshProto != nil, tlsProto != nil, cert != nil, publicKey != nil)
	}
	if kem768 == nil || kem768.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "768" {
		t.Fatalf("missing ML-KEM-768 KEX algorithm: %+v", kem768)
	}
	if kem761 == nil || kem761.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "768" {
		t.Fatalf("missing SSH ML-KEM-768 algorithm: %+v", kem761)
	}
	if keyAgree == nil || keyAgree.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "" {
		t.Fatalf("missing key-agree algorithm: %+v", keyAgree)
	}
	if mlDSA65 == nil || mlDSA65.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "65" {
		t.Fatalf("missing ML-DSA-65 algorithm: %+v", mlDSA65)
	}
	if sigRSA == nil {
		t.Fatal("missing SHA256-RSA signature algorithm")
	}

	sshRefs := sshProto.CryptoProperties.ProtocolProperties.CryptoRefArray
	if len(sshRefs) != 3 {
		t.Fatalf("SSH cryptoRefArray = %v, want 3 algorithms", sshRefs)
	}
	for _, ref := range sshRefs {
		comp := findComponent(t, doc, ref)
		if comp.CryptoProperties.AlgorithmProperties.Primitive != "kem" && comp.CryptoProperties.AlgorithmProperties.Primitive != "key-agree" {
			t.Fatalf("SSH alg %q primitive = %q", comp.Name, comp.CryptoProperties.AlgorithmProperties.Primitive)
		}
		if propMap(comp.Properties)["vulnfrog:observation_basis"] != "configured" {
			t.Fatalf("SSH alg %q basis = %q", comp.Name, propMap(comp.Properties)["vulnfrog:observation_basis"])
		}
	}
	mustProp(t, sshProto.Properties, "vulnfrog:observation_basis", "configured")

	if tlsProto.CryptoProperties.ProtocolProperties.Version != "1.3" {
		t.Fatalf("TLS protocol version = %q", tlsProto.CryptoProperties.ProtocolProperties.Version)
	}
	if len(tlsProto.CryptoProperties.ProtocolProperties.CipherSuites) != 1 ||
		tlsProto.CryptoProperties.ProtocolProperties.CipherSuites[0].Name != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("TLS cipher suites = %+v", tlsProto.CryptoProperties.ProtocolProperties.CipherSuites)
	}
	if algs := tlsProto.CryptoProperties.ProtocolProperties.CipherSuites[0].Algorithms; len(algs) != 0 {
		t.Fatalf("TLS 1.3 cipher suite algorithms = %v, want omitted", algs)
	}
	if !containsString(tlsProto.CryptoProperties.ProtocolProperties.CryptoRefArray, cert.BOMRef) ||
		!containsString(tlsProto.CryptoProperties.ProtocolProperties.CryptoRefArray, kem768.BOMRef) {
		t.Fatalf("TLS protocol cryptoRefArray = %v, missing cert or KEX", tlsProto.CryptoProperties.ProtocolProperties.CryptoRefArray)
	}
	mustProp(t, tlsProto.Properties, "vulnfrog:pqc_key_exchange", "true")

	cp := cert.CryptoProperties.CertificateProperties
	if cp.SignatureAlgorithmRef != mlDSA65.BOMRef {
		t.Fatalf("cert signatureAlgorithmRef = %q, want %q", cp.SignatureAlgorithmRef, mlDSA65.BOMRef)
	}
	if cp.SubjectPublicKeyRef != publicKey.BOMRef {
		t.Fatalf("cert subjectPublicKeyRef = %q, want %q", cp.SubjectPublicKeyRef, publicKey.BOMRef)
	}
	if publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Size != 384 ||
		publicKey.CryptoProperties.RelatedCryptoMaterialProperties.AlgorithmRef == "" {
		t.Fatalf("public key metadata = %+v", publicKey.CryptoProperties.RelatedCryptoMaterialProperties)
	}
	mustProp(t, cert.Properties, "vulnfrog:trust_verified", "true")

	var trustErrorCert *CBOMComponent
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.CryptoProperties != nil && comp.CryptoProperties.AssetType == "certificate" &&
			comp.CryptoProperties.CertificateProperties.SubjectName == "CN=legacy.pqc-host" {
			trustErrorCert = comp
		}
	}
	if trustErrorCert == nil {
		t.Fatal("missing trust-error certificate")
	}
	mustProp(t, trustErrorCert.Properties, "vulnfrog:trust_verified", "false")
	mustProp(t, trustErrorCert.Properties, "vulnfrog:trust_error", "certificate signed by unknown authority")

	if loadedLib == nil || installedLib == nil {
		t.Fatalf("missing library evidence: loaded=%v installed=%v", loadedLib != nil, installedLib != nil)
	}
	mustProp(t, loadedLib.Properties, "vulnfrog:loaded_process_count", "2")
	mustProp(t, loadedLib.Properties, "vulnfrog:package_manager", "dpkg")
	mustProp(t, loadedLib.Properties, "vulnfrog:ecosystem", "deb")
	if got := propMap(loadedLib.Properties)["vulnfrog:host_id"]; got != "h-pqc" {
		t.Fatalf("loaded library host = %q", got)
	}

	var gnore *CBOMComponent
	for i := range doc.Components {
		if doc.Components[i].Name == "libgnutls30" {
			gnore = &doc.Components[i]
		}
	}
	if gnore == nil || gnore.Type != "library" || propMap(gnore.Properties)["vulnfrog:evidence_basis"] != "installed" {
		t.Fatalf("missing installed gnutls library: %+v", gnore)
	}
	for _, comp := range doc.Components {
		if comp.Name == "vim" {
			t.Fatal("non-crypto package emitted as library")
		}
	}

	failedHostLib := findLibrary(t, doc, "openssl", "3.0.13", "installed")
	mustProp(t, failedHostLib.Properties, "vulnfrog:kex_ready", "unknown")
	mustProp(t, failedHostLib.Properties, "vulnfrog:signature_ready", "unknown")
	mustProp(t, failedHostLib.Properties, "vulnfrog:library_ready", "false")
	mustProp(t, failedHostLib.Properties, "vulnfrog:library_basis", "capability:below_threshold")
	mustProp(t, failedHostLib.Properties, "vulnfrog:failed_probe_count", "1")
	mustProp(t, failedHostLib.Properties, "vulnfrog:coverage_note", "1 failed TLS probe(s); no certificate or protocol asset emitted")

	pqcHostLib := findLibrary(t, doc, "openssl", "3.5.1", "installed")
	mustProp(t, pqcHostLib.Properties, "vulnfrog:fips_enabled", "true")
	mustProp(t, pqcHostLib.Properties, "vulnfrog:crypto_policy", "FIPS")
	mustProp(t, pqcHostLib.Properties, "vulnfrog:ssh_pqc_kex", "true")
	if got := propMap(pqcHostLib.Properties)["vulnfrog:kex_ready"]; got != "unknown" {
		t.Fatalf("pqc host kex_ready = %q, want unknown due to failed probe", got)
	}
	if got := propMap(pqcHostLib.Properties)["vulnfrog:signature_ready"]; got != "unknown" {
		t.Fatalf("pqc host signature_ready = %q, want unknown due to failed probe", got)
	}

	meta := propMap(doc.Metadata.Properties)
	if meta["vulnfrog:hosts_total"] != "3" {
		t.Fatalf("hosts_total = %q", meta["vulnfrog:hosts_total"])
	}
	if meta["vulnfrog:tls_failed_probes"] != "2" {
		t.Fatalf("tls_failed_probes = %q, want 2", meta["vulnfrog:tls_failed_probes"])
	}
	mustProp(t, doc.Metadata.Properties, "vulnfrog:failed_probe_count", "2")

	for _, dep := range doc.Dependencies {
		if dep.Ref == tlsProto.BOMRef {
			if !containsString(dep.DependsOn, cert.BOMRef) || !containsString(dep.DependsOn, kem768.BOMRef) {
				t.Fatalf("TLS protocol dependency = %v, missing cert/KEX", dep.DependsOn)
			}
		}
		if dep.Ref == cert.BOMRef {
			if !containsString(dep.DependsOn, mlDSA65.BOMRef) || !containsString(dep.DependsOn, publicKey.BOMRef) {
				t.Fatalf("cert dependency = %v", dep.DependsOn)
			}
		}
	}
}

func TestBuildCBOMDeterministicAndFiltered(t *testing.T) {
	hosts, snapshots := cbomFixture()
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	opts := CBOMOptions{Timestamp: ts}
	first, err := BuildCBOM(hosts, snapshots, opts)
	if err != nil {
		t.Fatalf("first BuildCBOM: %v", err)
	}
	second, err := BuildCBOM(hosts, snapshots, opts)
	if err != nil {
		t.Fatalf("second BuildCBOM: %v", err)
	}
	rawFirst, _ := json.Marshal(first)
	rawSecond, _ := json.Marshal(second)
	if string(rawFirst) != string(rawSecond) {
		t.Fatal("BuildCBOM output is not deterministic across repeated calls")
	}
	validateCBOMDocument(t, first)

	custom, err := BuildCBOM(hosts, snapshots, CBOMOptions{
		Timestamp:    ts,
		SerialNumber: "urn:uuid:12345678-1234-5234-8234-123456789abc",
	})
	if err != nil {
		t.Fatalf("custom serial BuildCBOM: %v", err)
	}
	if custom.SerialNumber != "urn:uuid:12345678-1234-5234-8234-123456789abc" {
		t.Fatalf("custom serial = %q", custom.SerialNumber)
	}
	customAgain, _ := BuildCBOM(hosts, snapshots, CBOMOptions{
		Timestamp:    ts,
		SerialNumber: "urn:uuid:12345678-1234-5234-8234-123456789abc",
	})
	if custom.SerialNumber != customAgain.SerialNumber {
		t.Fatal("explicit serial not preserved")
	}

	filtered, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: ts, HostFilter: "failed-probe-host"})
	if err != nil {
		t.Fatalf("filtered BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, filtered)
	rawFiltered, _ := json.Marshal(filtered)
	if strings.Contains(string(rawFiltered), "pqc-host") {
		t.Fatalf("host filter leaked pqc-host: %s", rawFiltered)
	}
	if meta := propMap(filtered.Metadata.Properties); meta["vulnfrog:hosts_total"] != "1" {
		t.Fatalf("filtered hosts_total = %q", meta["vulnfrog:hosts_total"])
	}
	for _, comp := range filtered.Components {
		if props := propMap(comp.Properties); props["vulnfrog:host_id"] != "h-fail" {
			t.Fatalf("filtered component %q host_id = %q", comp.BOMRef, props["vulnfrog:host_id"])
		}
	}
}

func TestBuildCBOMReadinessProperties(t *testing.T) {
	hosts := []models.Host{
		{ID: "h-ready", Hostname: "ready-host"},
		{ID: "h-below", Hostname: "below-host"},
	}
	snapshots := map[string]*models.Snapshot{
		"h-ready": {ID: "s-ready", HostID: "h-ready", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms: []string{"mlkem768x25519-sha256"},
				SSHPQCKex:        true,
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "ready-host:443", TLSVersion: "TLS 1.3", KeyExchange: "X25519MLKEM768",
				PQCKeyExchange: true, PublicKeyAlgo: "ML-DSA-65", PublicKeyBits: 1952, SignatureAlgo: "ML-DSA-87",
			}},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.5.1", Ecosystem: "deb", Manager: "dpkg"}},
		}},
		"h-below": {ID: "s-below", HostID: "h-below", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "below-host:443", TLSVersion: "TLS 1.2", KeyExchange: "ECDHE",
				PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
			}},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.13", Ecosystem: "deb", Manager: "dpkg"}},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)

	ready := findLibrary(t, doc, "openssl", "3.5.1", "installed")
	for name, want := range map[string]string{
		"vulnfrog:kex_ready":       "true",
		"vulnfrog:signature_ready": "true",
		"vulnfrog:library_ready":   "true",
		"vulnfrog:library_basis":   "capability:openssl>=3.5",
	} {
		mustProp(t, ready.Properties, name, want)
	}
	mustProp(t, ready.Properties, "vulnfrog:kex_basis", "tls:negotiated,ssh:configured(mlkem)")

	below := findLibrary(t, doc, "openssl", "3.0.13", "installed")
	for name, want := range map[string]string{
		"vulnfrog:kex_ready":       "false",
		"vulnfrog:kex_basis":       "tls:negotiated_classical",
		"vulnfrog:signature_ready": "false",
		"vulnfrog:signature_basis": "tls:classical",
		"vulnfrog:library_ready":   "false",
		"vulnfrog:library_basis":   "capability:below_threshold",
	} {
		mustProp(t, below.Properties, name, want)
	}
}

func TestBuildCBOMEmptyFleet(t *testing.T) {
	doc, err := BuildCBOM(nil, nil, CBOMOptions{Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM empty: %v", err)
	}
	validateCBOMDocument(t, doc)
	if doc.Components == nil || len(doc.Components) != 0 {
		t.Fatalf("components = %#v, want empty slice", doc.Components)
	}
	if doc.Dependencies == nil || len(doc.Dependencies) != 0 {
		t.Fatalf("dependencies = %#v, want empty slice", doc.Dependencies)
	}
}

func findComponent(t *testing.T, doc *CBOMDocument, ref string) *CBOMComponent {
	t.Helper()
	for i := range doc.Components {
		if doc.Components[i].BOMRef == ref {
			return &doc.Components[i]
		}
	}
	t.Fatalf("component ref %q not found", ref)
	return nil
}

func findLibrary(t *testing.T, doc *CBOMDocument, name, version, basis string) *CBOMComponent {
	t.Helper()
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.Type != "library" || comp.Name != name || comp.Version != version {
			continue
		}
		if propMap(comp.Properties)["vulnfrog:evidence_basis"] == basis {
			return comp
		}
	}
	t.Fatalf("library %s %s (%s) not found", name, version, basis)
	return nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestBuildCBOMScrubsHostSecrets(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeymaterial\n-----END RSA PRIVATE KEY-----"
	bearer := "Bearer supersecrettoken123456"
	password := "password=supersecretvalue"
	hosts := []models.Host{{ID: "h-secret", Hostname: "secret-host"}}
	snapshots := map[string]*models.Snapshot{
		"h-secret": {ID: "s-secret", HostID: "h-secret", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "secret-host:443?password=supersecretvalue",
				Subject: "CN=leak " + pemKey, Issuer: "CN=issuer " + bearer,
				NotBefore:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
				TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768",
				PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "ML-DSA-65",
				TrustError: "failed " + password,
			}},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal cbom: %v", err)
	}
	text := string(raw)
	for _, forbidden := range []string{
		"-----BEGIN", "-----END", "PRIVATE KEY", "secretkeymaterial",
		"supersecrettoken123456", "supersecretvalue",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("CBOM leaked secret marker %q: %s", forbidden, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatal("expected scrubbed fields to contain redaction marker")
	}
}

func TestBuildCBOMNoFabricatedTLSCrypto(t *testing.T) {
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	hosts := []models.Host{
		{ID: "h-bare", Hostname: "bare-host"},
		{ID: "h-subject", Hostname: "subject-host"},
	}
	snapshots := map[string]*models.Snapshot{
		"h-bare": {ID: "s-bare", HostID: "h-bare", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "bare-host:443", TLSVersion: "TLS 1.3",
				CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768",
				PQCKeyExchange: true,
			}},
		}},
		"h-subject": {ID: "s-subject", HostID: "h-subject", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "subject-host:443", Subject: "CN=partial",
				TLSVersion: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				KeyExchange: "ECDHE",
			}},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: ts})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	var certs, pubKeys, algorithms int
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.Name == "unknown" {
			t.Fatalf("fabricated unknown component: %+v", comp)
		}
		if comp.CryptoProperties == nil {
			continue
		}
		switch comp.CryptoProperties.AssetType {
		case "certificate":
			certs++
			cp := comp.CryptoProperties.CertificateProperties
			if cp.SubjectName != "CN=partial" {
				t.Fatalf("unexpected certificate %+v", cp)
			}
			if cp.SignatureAlgorithmRef != "" || cp.SubjectPublicKeyRef != "" {
				t.Fatalf("incomplete certificate fabricated refs: %+v", cp)
			}
		case "related-crypto-material":
			pubKeys++
		case "algorithm":
			algorithms++
			if strings.EqualFold(comp.Name, "unknown") {
				t.Fatalf("fabricated unknown algorithm: %+v", comp)
			}
		case "protocol":
			pp := comp.CryptoProperties.ProtocolProperties
			for _, suite := range pp.CipherSuites {
				if len(suite.Algorithms) != 0 {
					t.Fatalf("cipher suite %q attached unexpected algorithms %v", suite.Name, suite.Algorithms)
				}
			}
			if pp.Version == "1.3" {
				for _, ref := range pp.CryptoRefArray {
					target := findComponent(t, doc, ref)
					if target.CryptoProperties == nil || target.CryptoProperties.AssetType != "algorithm" {
						t.Fatalf("TLS 1.3 ref %q is not algorithm", ref)
					}
				}
			}
		}
	}
	if certs != 1 || pubKeys != 0 {
		t.Fatalf("certs=%d pubKeys=%d, want 1 certificate and 0 public keys", certs, pubKeys)
	}
	if algorithms != 2 {
		t.Fatalf("algorithms=%d, want only 2 observed KEX algorithms", algorithms)
	}
}

func TestBuildCBOMLibraryClassificationIdentityAndPID(t *testing.T) {
	cases := map[string]bool{
		"openssl": true, "libssl3": true, "libcrypto.so.3": true,
		"libgnutls30": true, "libnss3": true, "nss": true, "libnss-systemd": false,
		"openssh-sftp": false, "harness": false, "golang-go": true, "golang-1.22": true,
		"golang-github-foo": false, "libmbedtls14": true, "libsodium23": true,
		"libbotan-2-19": true, "boringssl": true, "wolfssl": true, "vim": false,
	}
	for name, want := range cases {
		if got := isCryptoLibraryName(name); got != want {
			t.Fatalf("isCryptoLibraryName(%q) = %v, want %v", name, got, want)
		}
	}

	hosts := []models.Host{{ID: "h-lib", Hostname: "lib-host"}}
	snapshots := map[string]*models.Snapshot{
		"h-lib": {ID: "s-lib", HostID: "h-lib", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "openssl", Version: "3.5.1", Arch: "arm64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "openssh-sftp", Version: "1.0", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "libnss-systemd", Version: "1.0", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "harness", Version: "1.0", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 7, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
				{PID: 7, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
				{PID: 8, SONAME: "libssl.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
				{PID: 9, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
			},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)

	installed := make([]*CBOMComponent, 0, 2)
	var loadedVerified, loadedUnknownVersion *CBOMComponent
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.Type != "library" {
			if comp.Name == "openssh-sftp" || comp.Name == "libnss-systemd" || comp.Name == "harness" {
				t.Fatalf("non-crypto package emitted: %q", comp.Name)
			}
			continue
		}
		props := propMap(comp.Properties)
		if comp.Name == "openssh-sftp" || comp.Name == "libnss-systemd" || comp.Name == "harness" {
			t.Fatalf("non-crypto package emitted: %q", comp.Name)
		}
		switch props["vulnfrog:evidence_basis"] {
		case "installed":
			if comp.Name == "openssl" {
				installed = append(installed, comp)
				if props["vulnfrog:arch"] == "" {
					t.Fatalf("installed library missing arch: %+v", props)
				}
			}
		case "loaded":
			if comp.Version == "" {
				t.Fatalf("empty-version loaded library claimed installed version: %+v", comp)
			}
			if comp.Name == "openssl" && comp.Version == "3.5.1" && props["vulnfrog:arch"] == "amd64" {
				loadedVerified = comp
			}
		case "loaded_unverified":
			if comp.Name == "openssl" && comp.Version == "" {
				loadedUnknownVersion = comp
			}
		}
	}
	if len(installed) != 2 {
		t.Fatalf("installed openssl components = %d, want 2 distinct architectures", len(installed))
	}
	if installed[0].BOMRef == installed[1].BOMRef {
		t.Fatal("installed libraries with different arch share bom-ref")
	}
	if loadedVerified == nil {
		t.Fatal("missing verified loaded openssl component")
	}
	mustProp(t, loadedVerified.Properties, "vulnfrog:loaded_process_count", "2")
	mustProp(t, loadedVerified.Properties, "vulnfrog:package_manager", "dpkg")
	mustProp(t, loadedVerified.Properties, "vulnfrog:arch", "amd64")
	if loadedUnknownVersion == nil {
		t.Fatal("missing unverified loaded library with unknown version")
	}
	if loadedUnknownVersion.Version != "" {
		t.Fatalf("unknown loaded version was overwritten with %q", loadedUnknownVersion.Version)
	}
	mustProp(t, loadedUnknownVersion.Properties, "vulnfrog:package_manager", "unknown")
	mustProp(t, loadedUnknownVersion.Properties, "vulnfrog:ecosystem", "unknown")
}

func TestBuildCBOMScrubsLibrarySecrets(t *testing.T) {
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretlibmaterial\n-----END RSA PRIVATE KEY-----"
	bearer := "Bearer librarysecrettoken123456"
	password := "password=librarysecretvalue"
	hosts := []models.Host{{ID: "h-libsecret", Hostname: "libsecret-host"}}
	snapshots := map[string]*models.Snapshot{
		"h-libsecret": {ID: "s-libsecret", HostID: "h-libsecret", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl3 " + bearer, Version: "3.5.1 " + password, Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "libssl3 " + pemKey, Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{
					PID: 1, SONAME: "libcrypto.so.3", PackageName: "openssl3 " + bearer,
					Version: "3.5.1 " + password, Architecture: "amd64",
					BuildID: "build " + pemKey, Provenance: "elf_build_id+dpkg_owner",
				},
			},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal cbom: %v", err)
	}
	text := string(raw)
	for _, forbidden := range []string{
		"-----BEGIN", "-----END", "PRIVATE KEY", "secretlibmaterial",
		"librarysecrettoken123456", "librarysecretvalue",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("CBOM leaked library secret marker %q: %s", forbidden, text)
		}
	}
	var libraries int
	for _, comp := range doc.Components {
		if comp.Type == "library" {
			libraries++
		}
	}
	if libraries < 2 {
		t.Fatalf("library components = %d, want scrubbed libraries emitted", libraries)
	}
}

func TestBuildCBOMUnknownAlgorithmPrimitives(t *testing.T) {
	hosts := []models.Host{{ID: "h-unknown", Hostname: "unknown-host"}}
	snapshots := map[string]*models.Snapshot{
		"h-unknown": {ID: "s-unknown", HostID: "h-unknown", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms: []string{"mystery-kex-sha256"},
			},
			TLSCerts: []models.TLSCertInfo{{
				Source: "probe", Target: "unknown-host:443", TLSVersion: "TLS 1.3",
				CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "mystery-kex",
				PublicKeyAlgo: "mystery-public-key", SignatureAlgo: "mystery-signature",
			}},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	wantUnknown := map[string]bool{
		"mystery-kex": true, "mystery-kex-sha256": true,
		"mystery-public-key": true, "mystery-signature": true,
	}
	for _, comp := range doc.Components {
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		if !wantUnknown[comp.Name] {
			continue
		}
		delete(wantUnknown, comp.Name)
		if got := comp.CryptoProperties.AlgorithmProperties.Primitive; got != "unknown" {
			t.Fatalf("unrecognized algorithm %q primitive = %q, want unknown", comp.Name, got)
		}
	}
	if len(wantUnknown) != 0 {
		t.Fatalf("missing unrecognized algorithm components: %v", wantUnknown)
	}
}

func TestBuildCBOMExactAlgorithmClassificationAndBasisIdentity(t *testing.T) {
	hosts := []models.Host{{ID: "h-alg", Hostname: "alg-host"}}
	snapshots := map[string]*models.Snapshot{
		"h-alg": {ID: "s-alg", HostID: "h-alg", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				SSHKexAlgorithms: []string{"curve25519-sha256"},
			},
			TLSCerts: []models.TLSCertInfo{
				{
					Source: "probe", Target: "alg-host:443", TLSVersion: "TLS 1.3",
					CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "curve25519-sha256",
					PublicKeyAlgo: "not-rsa", PublicKeyBits: 256, SignatureAlgo: "not-rsa",
				},
				{
					Source: "probe", Target: "alg-host:8443", TLSVersion: "TLS 1.3",
					CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "curve25519-sha256",
					PublicKeyAlgo: "2.16.840.1.101.3.4.3.170", PublicKeyBits: 2048,
					SignatureAlgo: "2.16.840.1.101.3.4.3.170",
				},
			},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)

	byBasis := map[string]*CBOMComponent{}
	var unknownNames []string
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		prim := comp.CryptoProperties.AlgorithmProperties.Primitive
		if comp.Name == "not-rsa" || comp.Name == "2.16.840.1.101.3.4.3.170" {
			unknownNames = append(unknownNames, comp.Name)
			if prim != "unknown" {
				t.Fatalf("bogus algorithm %q primitive = %q, want unknown", comp.Name, prim)
			}
		}
		if comp.Name == "curve25519-sha256" {
			basis := propMap(comp.Properties)["vulnfrog:observation_basis"]
			if prim != "key-agree" {
				t.Fatalf("curve25519-sha256 primitive = %q, want key-agree", prim)
			}
			byBasis[basis] = comp
		}
	}
	if len(unknownNames) != 2 {
		t.Fatalf("bogus algorithm components = %v, want not-rsa and OID .170", unknownNames)
	}
	configured, negotiated := byBasis["configured"], byBasis["negotiated"]
	if configured == nil || negotiated == nil {
		t.Fatalf("expected configured and negotiated curve25519-sha256 components, got bases %v", len(byBasis))
	}
	if configured.BOMRef == negotiated.BOMRef {
		t.Fatal("configured and negotiated algorithm components collapsed into one bom-ref")
	}
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != "protocol" {
			continue
		}
		pp := comp.CryptoProperties.ProtocolProperties
		switch pp.Type {
		case "ssh":
			if !containsString(pp.CryptoRefArray, configured.BOMRef) ||
				containsString(pp.CryptoRefArray, negotiated.BOMRef) {
				t.Fatalf("SSH protocol refs = %v, want configured ref %q only", pp.CryptoRefArray, configured.BOMRef)
			}
		case "tls":
			if !containsString(pp.CryptoRefArray, negotiated.BOMRef) ||
				containsString(pp.CryptoRefArray, configured.BOMRef) {
				t.Fatalf("TLS protocol refs = %v, want negotiated ref %q only", pp.CryptoRefArray, negotiated.BOMRef)
			}
		}
	}
}

func TestBuildCBOMRejectsUnverifiedAndAmbiguousLoadedOwnership(t *testing.T) {
	hosts := []models.Host{
		{ID: "h-deleted", Hostname: "deleted-host"},
		{ID: "h-ambiguous", Hostname: "ambiguous-host"},
	}
	snapshots := map[string]*models.Snapshot{
		"h-deleted": {ID: "s-deleted", HostID: "h-deleted", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 1, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner", Deleted: true},
				{PID: 2, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id"},
				{PID: 3, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "not_verified_owner"},
			},
		}},
		"h-ambiguous": {ID: "s-ambiguous", HostID: "h-ambiguous", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "rpm", Manager: "rpm"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 4, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "dpkg_owner"},
			},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)
	for _, comp := range doc.Components {
		if comp.Type != "library" {
			continue
		}
		props := propMap(comp.Properties)
		if props["vulnfrog:evidence_basis"] == "loaded" {
			t.Fatalf("loaded library %q %q wrongly promoted: %v", comp.Name, comp.Version, props)
		}
		if comp.Name == "openssl" && comp.Version == "3.5.1" && props["vulnfrog:evidence_basis"] == "loaded_unverified" {
			if got := props["vulnfrog:package_manager"]; got != "unknown" {
				t.Fatalf("unverified library package_manager = %q, want unknown", got)
			}
		}
	}
}

func TestBuildCBOMRejectsInvalidSerialNumber(t *testing.T) {
	hosts, snapshots := cbomFixture()
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, serial := range []string{
		"not-a-uuid",
		"urn:uuid:12345678-1234-5234-8234-123456789ABC",
		"urn:uuid:1234",
	} {
		if _, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: ts, SerialNumber: serial}); err == nil {
			t.Fatalf("BuildCBOM accepted invalid serial %q", serial)
		}
	}
}

func TestCBOMValidateCycloneDX16Schema(t *testing.T) {
	trusted := true
	untrusted := false
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	hosts := []models.Host{
		{ID: "h-rich", Hostname: "rich-host"},
		{ID: "h-rich2", Hostname: "rich-host-2"},
	}
	snapshots := map[string]*models.Snapshot{
		"h-rich": {ID: "s-rich", HostID: "h-rich", Facts: models.SnapshotFacts{
			Compliance: &models.CompliancePosture{
				FIPSEnabled:      true,
				CryptoPolicy:     "FIPS",
				SSHKexAlgorithms: []string{"mlkem768x25519-sha512", "curve25519-sha256"},
				SSHPQCKex:        true,
			},
			TLSCerts: []models.TLSCertInfo{
				{
					Source: "probe", Target: "rich-host:443", Subject: "CN=rich-host", Issuer: "CN=PQC CA",
					NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
					KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
					PublicKeyAlgo: "ML-DSA-65", PublicKeyBits: 1952, SignatureAlgo: "ML-DSA-65",
					TrustVerified: &trusted,
				},
				{
					Source: "probe", Target: "rich-host:8443", Subject: "CN=rich-host-legacy", Issuer: "CN=Classical CA",
					NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
					KeyExchange: "ECDHE", PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "SHA256-RSA",
					TrustVerified: &untrusted, TrustError: "certificate expired",
				},
				{
					Source: "probe", Target: "rich-host:9443", Subject: "CN=partial-cert",
					TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768",
					PQCKeyExchange: true,
				},
				{Source: "probe", Target: "rich-host:10443", Error: "connection refused"},
			},
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "libgnutls30", Version: "3.8.6", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "openssh-sftp", Version: "1.0", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 11, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
				{PID: 12, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "elf_build_id+dpkg_owner"},
				{PID: 13, SONAME: "libmbedcrypto.so.14", PackageName: "libmbedtls14", Version: "2.28.8", Architecture: "amd64", Provenance: "elf_build_id"},
			},
		}},
		"h-rich2": {ID: "s-rich2", HostID: "h-rich2", Facts: models.SnapshotFacts{
			TLSCerts: []models.TLSCertInfo{
				{
					Source: "probe", Target: "rich-host-2:443", TLSVersion: "TLS 1.3",
					CipherSuite: "TLS_AES_256_GCM_SHA384", KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
				},
				{
					Source: "probe", Target: "rich-host-2:8443", Subject: "CN=unknown-sig", Issuer: "CN=Unknown CA",
					NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
					KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
					PublicKeyAlgo: "ECDSA", PublicKeyBits: 256, SignatureAlgo: "not-rsa",
				},
				{
					Source: "probe", Target: "rich-host-2:9443", Subject: "CN=oid-sig", Issuer: "CN=OID CA",
					NotBefore: t1, NotAfter: t2, TLSVersion: "TLS 1.3", CipherSuite: "TLS_AES_256_GCM_SHA384",
					KeyExchange: "X25519MLKEM768", PQCKeyExchange: true,
					PublicKeyAlgo: "RSA", PublicKeyBits: 2048, SignatureAlgo: "2.16.840.1.101.3.4.3.170",
				},
			},
		}},
	}
	doc, err := BuildCBOM(hosts, snapshots, CBOMOptions{Timestamp: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), ToolVersion: "9.9.9"})
	if err != nil {
		t.Fatalf("BuildCBOM: %v", err)
	}
	validateCBOMDocument(t, doc)

	var hasTLS13, hasTLS12, hasSSH, hasIncompleteCert bool
	for i := range doc.Components {
		comp := &doc.Components[i]
		if comp.CryptoProperties == nil {
			continue
		}
		switch comp.CryptoProperties.AssetType {
		case "protocol":
			pp := comp.CryptoProperties.ProtocolProperties
			if pp.Type == "ssh" {
				hasSSH = true
			}
			if pp.Type == "tls" && pp.Version == "1.3" && propMap(comp.Properties)["vulnfrog:target"] == "rich-host:443" {
				hasTLS13 = true
			}
			if pp.Type == "tls" && pp.Version == "1.2" {
				hasTLS12 = true
			}
			for _, suite := range pp.CipherSuites {
				if len(suite.Algorithms) != 0 {
					t.Fatalf("cipher suite %q unexpectedly carried algorithm refs %v", suite.Name, suite.Algorithms)
				}
			}
		case "certificate":
			cp := comp.CryptoProperties.CertificateProperties
			if cp.SubjectName == "CN=partial-cert" {
				hasIncompleteCert = true
				if cp.SignatureAlgorithmRef != "" || cp.SubjectPublicKeyRef != "" {
					t.Fatalf("incomplete certificate has refs: %+v", cp)
				}
			}
		}
	}
	if !hasTLS13 || !hasTLS12 || !hasSSH || !hasIncompleteCert {
		t.Fatalf("rich fixture missing assets: tls13=%v tls12=%v ssh=%v incompleteCert=%v",
			hasTLS13, hasTLS12, hasSSH, hasIncompleteCert)
	}

	if out := strings.TrimSpace(os.Getenv("VULNFROG_CBOM_FIXTURE_OUT")); out != "" {
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
			t.Fatalf("write fixture %q: %v", out, err)
		}
	}
}

func TestBuildCBOMOwnershipIndexDeterminismAndAmbiguity(t *testing.T) {
	ts := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	hosts := []models.Host{
		{ID: "h-owner", Hostname: "owner-host"},
		{ID: "h-ambig", Hostname: "ambig-host"},
	}
	snapshots := map[string]*models.Snapshot{
		"h-owner": {ID: "s-owner", HostID: "h-owner", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "Acme-Runtime", Version: "1.2.3", Arch: "AMD64", Ecosystem: "deb", Manager: "dpkg"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 21, SONAME: "libcrypto.so.3", PackageName: "acme-runtime", Version: "1.2.3", Architecture: "amd64", Provenance: "dpkg_owner"},
			},
		}},
		"h-ambig": {ID: "s-ambig", HostID: "h-ambig", Facts: models.SnapshotFacts{
			Packages: []models.PackageInfo{
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "deb", Manager: "dpkg"},
				{Name: "openssl", Version: "3.5.1", Arch: "amd64", Ecosystem: "rpm", Manager: "rpm"},
			},
			LoadedLibraries: []models.LoadedLibrary{
				{PID: 22, SONAME: "libcrypto.so.3", PackageName: "openssl", Version: "3.5.1", Architecture: "amd64", Provenance: "dpkg_owner"},
			},
		}},
	}
	opts := CBOMOptions{Timestamp: ts, ToolVersion: "9.9.9"}
	first, err := BuildCBOM(hosts, snapshots, opts)
	if err != nil {
		t.Fatalf("first BuildCBOM: %v", err)
	}
	second, err := BuildCBOM(hosts, snapshots, opts)
	if err != nil {
		t.Fatalf("second BuildCBOM: %v", err)
	}
	firstRaw, _ := json.Marshal(first)
	secondRaw, _ := json.Marshal(second)
	if string(firstRaw) != string(secondRaw) {
		t.Fatal("BuildCBOM output is not deterministic across repeated calls")
	}
	validateCBOMDocument(t, first)

	compJSON, err := json.Marshal(first.Components)
	if err != nil {
		t.Fatalf("marshal components: %v", err)
	}
	depJSON, err := json.Marshal(first.Dependencies)
	if err != nil {
		t.Fatalf("marshal dependencies: %v", err)
	}
	seed := strings.Join([]string{ts.Format(time.RFC3339Nano), "", "9.9.9", string(compJSON), string(depJSON)}, "\x00")
	if want := "urn:uuid:" + deterministicUUID(seed); first.SerialNumber != want {
		t.Fatalf("serialNumber = %q, want %q", first.SerialNumber, want)
	}

	owner := findLibrary(t, first, "libcrypto.so.3", "1.2.3", "loaded")
	mustProp(t, owner.Properties, "vulnfrog:package_manager", "dpkg")
	mustProp(t, owner.Properties, "vulnfrog:ecosystem", "deb")

	ambiguous := findLibrary(t, first, "openssl", "3.5.1", "loaded_unverified")
	mustProp(t, ambiguous.Properties, "vulnfrog:package_manager", "unknown")
	mustProp(t, ambiguous.Properties, "vulnfrog:ecosystem", "unknown")
}
