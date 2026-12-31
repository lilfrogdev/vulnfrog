package pluginhost

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/keymaterial"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/releaseverify"
	"gopkg.in/yaml.v3"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func signingKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireOK(t, err)
	return priv
}

func sign(t *testing.T, priv *ecdsa.PrivateKey, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	requireOK(t, err)
	return sig
}

func publicPEM(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	requireOK(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestKeyringRotation(t *testing.T) {
	var data []byte
	var keys []*ecdsa.PrivateKey
	var ids []string
	for range MaxKeyringKeys {
		priv := signingKey(t)
		id, err := keymaterial.KeyID(&priv.PublicKey, "plugin")
		requireOK(t, err)
		keys = append(keys, priv)
		ids = append(ids, id)
		data = append(data, publicPEM(t, &priv.PublicKey)...)
	}
	path := filepath.Join(t.TempDir(), "keys.pem")
	requireOK(t, os.WriteFile(path, data, 0o600))
	ring, err := LoadKeyringFile(path, releaseverify.FileTrustOptions{})
	requireOK(t, err)
	if ring.Len() != MaxKeyringKeys || !slices.Equal(ring.KeyIDs(), ids) {
		t.Fatal("keyring lost or reordered keys")
	}
	ring.KeyIDs()[0] = "replaced"
	sums := []byte("# vulnfrog-plugin: demo@v1.0.0\n")
	for i, key := range keys {
		sig := sign(t, key, sums)
		id, err := ring.VerifySignature(sums, sig)
		requireOK(t, err)
		if id != ids[i] {
			t.Fatalf("bad signer for key %d", i)
		}
		if _, err := ring.VerifySignature(append(bytes.Clone(sums), '!'), sig); err == nil {
			t.Fatal("accepted altered sums")
		}
		sig[len(sig)-1] ^= 1
		if _, err := ring.VerifySignature(sums, sig); err == nil {
			t.Fatal("accepted altered signature")
		}
	}
	extra := signingKey(t)
	if _, err := ParseKeyringPEM(append(data, publicPEM(t, &extra.PublicKey)...)); err == nil {
		t.Fatal("accepted 17 keys")
	}
	if _, err := ring.VerifySignature(sums, sign(t, extra, sums)); err == nil {
		t.Fatal("accepted untrusted signer")
	}
}

func TestRejectInvalidTrustMaterial(t *testing.T) {
	key := signingKey(t)
	valid := publicPEM(t, &key.PublicKey)
	block, _ := pem.Decode(valid)
	params := elliptic.P384().Params()
	wrongCurve := &ecdsa.PublicKey{Curve: elliptic.P384(), X: params.Gx, Y: params.Gy}
	rsaKey := &rsa.PublicKey{N: new(big.Int).SetBytes(bytes.Repeat([]byte{0xab}, 256)), E: 65537}
	for name, input := range map[string][]byte{
		"empty":            nil,
		"duplicate":        bytes.Repeat(valid, 2),
		"leading":          append([]byte("garbage\n"), valid...),
		"trailing":         append(bytes.Clone(valid), []byte("garbage")...),
		"embedded":         bytes.Join([][]byte{valid, valid}, []byte("garbage\n")),
		"malformed block":  append([]byte("-----BEGIN PUBLIC KEY-----\n!\n"), valid...),
		"headers":          pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes, Headers: map[string]string{"Test": "header"}}),
		"noncanonical":     pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: append(block.Bytes, 0)}),
		"P-384":            publicPEM(t, wrongCurve),
		"RSA":              publicPEM(t, rsaKey),
		"Ed25519 RFC 8410": []byte("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseKeyringPEM(input); err == nil {
				t.Fatal("invalid key accepted")
			}
		})
	}
}

func TestSignedHeader(t *testing.T) {
	line := "# vulnfrog-plugin: demo@v1.2.3-rc.2+build\n"
	name, ver, tag, err := ExtractSignedPluginHeader([]byte("# other\n" + line))
	requireOK(t, err)
	if name != "demo" || tag != "v1.2.3-rc.2+build" || ver.ExactTag() != tag {
		t.Fatal("signed identity lost build metadata")
	}
	for _, data := range []string{"", "# other\n", line + line, line + "#vulnfrog-plugin: bad@v1.0.0", signedHeader + "a--b@v1.0.0", signedHeader + "demo@1.0.0", signedHeader + "demo@v01.2.3", signedHeader + "demo@v1.2.3 "} {
		if _, _, _, err := ExtractSignedPluginHeader([]byte(data)); err == nil {
			t.Errorf("accepted header %q", data)
		}
	}
}

func testManifest() Manifest {
	return Manifest{
		APIVersion: APIVersion, Name: "demo", Version: "v1.0.0", MinVulnfrogVersion: "0.20.0",
		Capabilities: Capabilities{
			CLICommands:    []CLICommandSpec{{Name: "echo"}},
			Scanners:       []ScannerSpec{{Name: "inventory", Capabilities: []string{"fixture"}}},
			MCPTools:       []MCPToolDecl{{Name: "demo_lookup", ReadOnly: true, Perm: models.PermHostsRead}},
			MCPResources:   []MCPResourceDecl{{Name: "status", URI: "vulnfrog://plugins/demo/status", Perm: models.PermHostsRead}},
			AllowedEnvVars: []string{"FIXTURE_INPUT", "FIXTURE_MODE"},
			SupportsAirgap: true,
		},
		Artifacts: map[string]PlatformArtifact{CurrentPlatform(): {Bin: "demo-bin"}},
	}
}

func TestManifestStrict(t *testing.T) {
	raw, err := yaml.Marshal(testManifest())
	requireOK(t, err)
	_, err = ParseManifest(raw)
	requireOK(t, err)
	for _, invalid := range [][]byte{
		append(bytes.Clone(raw), []byte("unknown: field\n")...),
		append(bytes.Clone(raw), []byte("---\n")...),
		append(bytes.Clone(raw), []byte("---\nname: another\n")...),
		append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxManifestBytes)...),
	} {
		if _, err := ParseManifest(invalid); err == nil {
			t.Fatal("accepted invalid YAML")
		}
	}
	for _, name := range []string{"", "A", "1a", "a--b", "a-", "a_b", "a/b", strings.Repeat("a", 64)} {
		if ValidatePluginName(name) == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.APIVersion = "v2" },
		func(m *Manifest) { m.Version = "1.0.0" },
		func(m *Manifest) { m.MinVulnfrogVersion = "invalid" },
		func(m *Manifest) { m.Artifacts = nil },
		func(m *Manifest) { m.Artifacts["linux/../../bad"] = PlatformArtifact{Bin: "bin"} },
		func(m *Manifest) {
			m.Artifacts[CurrentPlatform()] = PlatformArtifact{Bin: "bin", SHA256: strings.Repeat("A", 64)}
		},
		func(m *Manifest) {
			m.Capabilities.CLICommands = append(m.Capabilities.CLICommands, CLICommandSpec{Name: "echo"})
		},
		func(m *Manifest) {
			m.Capabilities.Scanners = append(m.Capabilities.Scanners, ScannerSpec{Name: "inventory"})
		},
		func(m *Manifest) { m.Capabilities.MCPTools[0].Name = "other_tool" },
		func(m *Manifest) { m.Capabilities.MCPTools[0].AnyPerms = []string{"invalid"} },
		func(m *Manifest) { m.Capabilities.MCPTools[0].AllPerms = []string{"invalid"} },
		func(m *Manifest) {
			m.Capabilities.MCPTools = append(m.Capabilities.MCPTools, m.Capabilities.MCPTools[0])
		},
		func(m *Manifest) { m.Capabilities.MCPResources[0].URI = "vulnfrog://plugins/other/status" },
		func(m *Manifest) { m.Capabilities.MCPResources[0].URI += ".." },
		func(m *Manifest) { m.Capabilities.MCPResources[0].URI += "\x00" },
		func(m *Manifest) {
			m.Capabilities.MCPResources = append(m.Capabilities.MCPResources, m.Capabilities.MCPResources[0])
		},
	} {
		m := testManifest()
		change(&m)
		if ValidateManifest(m) == nil {
			t.Errorf("invalid manifest accepted: %+v", m)
		}
	}
	for _, bin := range []string{".", "..", "../escape", "a/b", `a\b`, "a..b", "a\nb", "a\x7fb", ManifestFileName, ChecksumsFileName, SignatureFileName} {
		m := testManifest()
		m.Artifacts[CurrentPlatform()] = PlatformArtifact{Bin: bin}
		if ValidateManifest(m) == nil {
			t.Errorf("invalid binary name %q accepted", bin)
		}
	}
}
