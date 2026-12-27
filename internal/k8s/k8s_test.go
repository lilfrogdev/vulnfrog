package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func boolPtr(v bool) *bool    { return &v }
func int64Ptr(v int64) *int64 { return &v }

func testCACertPEM(t *testing.T, srv *httptest.Server) []byte {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("server certificate is nil")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

func TestValidateHTTPSURL(t *testing.T) {
	strict := netutil.StrictPublicEgressPolicy()
	if _, err := validateHTTPSURL(strict, "https://k8s.example.com:6443"); err != nil {
		t.Fatalf("valid public https URL rejected: %v", err)
	}
	bad := []string{
		"http://k8s.example.com",
		"https://user:pass@k8s.example.com",
		"https://k8s.example.com/path?x=1",
		"https://k8s.example.com/path#frag",
		"https://169.254.169.254/latest",
		"https://metadata.google.internal/computeMetadata/v1",
		"https://127.0.0.1:6443",
		"https://10.0.0.1:6443",
		"https:///missing-host",
		"https://k8s.example.com:\n",
		"",
	}
	for _, raw := range bad {
		if _, err := validateHTTPSURL(strict, raw); err == nil {
			t.Errorf("strict policy accepted %q", raw)
		}
	}
	permissive := policyFromFlags(true, true)
	for _, raw := range []string{"https://127.0.0.1:6443", "https://10.0.0.1:6443"} {
		if _, err := validateHTTPSURL(permissive, raw); err != nil {
			t.Errorf("permissive policy rejected %q: %v", raw, err)
		}
	}
	for _, raw := range []string{"https://169.254.169.254", "https://metadata.google.internal"} {
		if _, err := validateHTTPSURL(permissive, raw); err == nil {
			t.Errorf("permissive policy accepted metadata endpoint %q", raw)
		}
	}
}

func TestParseKubeconfigValidRelativeAndAbsolute(t *testing.T) {
	dir := t.TempDir()
	caPEM, _ := testClientCert(t)
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("  token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML := `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.example.com:6443
    certificate-authority: ca.crt
users:
- name: prod-user
  user:
    tokenFile: token
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
`
	cfg, err := ParseKubeconfig([]byte(cfgYAML), KubeconfigOptions{BaseDir: dir})
	if err != nil {
		t.Fatalf("ParseKubeconfig valid: %v", err)
	}
	if cfg.ClusterName != "prod" || cfg.APIServer != "https://k8s.example.com:6443" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if string(cfg.CACertPEM) != string(caPEM) {
		t.Fatalf("CA = %q", cfg.CACertPEM)
	}
	if cfg.BearerToken != "token-value" {
		t.Fatalf("token = %q", cfg.BearerToken)
	}
	if cfg.AllowLoopback || cfg.AllowPrivate {
		t.Fatal("default kubeconfig flags should deny loopback and private")
	}

	absYAML := strings.Replace(cfgYAML, "certificate-authority: ca.crt", "certificate-authority: "+filepath.Join(dir, "ca.crt"), 1)
	if _, err := ParseKubeconfig([]byte(absYAML), KubeconfigOptions{BaseDir: dir}); err == nil {
		t.Fatal("absolute file path accepted without AllowAbsoluteFiles")
	}
	cfgAbs, err := ParseKubeconfig([]byte(absYAML), KubeconfigOptions{BaseDir: dir, AllowAbsoluteFiles: true})
	if err != nil || string(cfgAbs.CACertPEM) != string(caPEM) {
		t.Fatalf("absolute file path with AllowAbsoluteFiles failed: %v", err)
	}

	traversalYAML := strings.Replace(cfgYAML, "certificate-authority: ca.crt", "certificate-authority: ../ca.crt", 1)
	if _, err := ParseKubeconfig([]byte(traversalYAML), KubeconfigOptions{BaseDir: dir}); err == nil {
		t.Fatal("relative traversal path accepted")
	}

	httpYAML := strings.Replace(cfgYAML, "https://k8s.example.com:6443", "http://k8s.example.com:6443", 1)
	if _, err := ParseKubeconfig([]byte(httpYAML), KubeconfigOptions{BaseDir: dir}); err == nil {
		t.Fatal("http server accepted")
	}
	metaYAML := strings.Replace(cfgYAML, "https://k8s.example.com:6443", "https://169.254.169.254", 1)
	if _, err := ParseKubeconfig([]byte(metaYAML), KubeconfigOptions{BaseDir: dir, AllowLoopback: true, AllowPrivate: true}); err == nil {
		t.Fatal("metadata server accepted")
	}

	missingCtx := strings.Replace(cfgYAML, "current-context: prod", "current-context: nope", 1)
	if _, err := ParseKubeconfig([]byte(missingCtx), KubeconfigOptions{BaseDir: dir}); err == nil {
		t.Fatal("missing context accepted")
	}
}

func TestParseKubeconfigRejectsSecurityIssues(t *testing.T) {
	base := `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.example.com:6443
    %s
users:
- name: prod-user
  user:
    token: abc
    %s
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
`
	tests := []struct {
		name    string
		cluster string
		user    string
		extra   string
		wantErr string
	}{
		{name: "insecure skip tls", cluster: "insecure-skip-tls-verify: true", wantErr: "insecure-skip-tls-verify"},
		{name: "exec plugin", user: "exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: /bin/sh\n      args: [\"-c\", \"id\"]", wantErr: "exec"},
		{name: "auth provider", user: "auth-provider:\n      name: oidc", wantErr: "auth-provider"},
		{name: "multi document", extra: "\n---\napiVersion: v1\nkind: Config\n", wantErr: "single YAML document"},
		{name: "invalid base64", cluster: `certificate-authority-data: "@@@notbase64@@@"`, wantErr: "base64"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := fmt.Sprintf(base, tc.cluster, tc.user) + tc.extra
			_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	t.Run("base64 raw over limit", func(t *testing.T) {
		raw := strings.Repeat("A", maxBase64RawBytes+1)
		doc := fmt.Sprintf(base, "certificate-authority-data: "+raw, "")
		_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{})
		if err == nil || !strings.Contains(err.Error(), "encoded size") {
			t.Fatalf("err = %v, want encoded size error", err)
		}
	})
	t.Run("base64 decoded over limit", func(t *testing.T) {
		raw := base64.StdEncoding.EncodeToString(make([]byte, maxBase64DecodedBytes+1))
		doc := fmt.Sprintf(base, "certificate-authority-data: "+raw, "")
		_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{})
		if err == nil || !strings.Contains(err.Error(), "decoded size") {
			t.Fatalf("err = %v, want decoded size error", err)
		}
	})
	t.Run("tokenFile over limit", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte(strings.Repeat("a", int(maxTokenFileBytes)+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		doc := `apiVersion: v1
current-context: c
clusters:
- name: c
  cluster:
    server: https://k8s.example.com
users:
- name: u
  user:
    tokenFile: token
contexts:
- name: c
  context:
    cluster: c
    user: u
`
		if _, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{BaseDir: dir}); err == nil {
			t.Fatal("oversized tokenFile accepted")
		}
	})
}

func TestLoadKubeconfigFile(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	caPEM, _ := testClientCert(t)
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	doc := `apiVersion: v1
current-context: local
clusters:
- name: local
  cluster:
    server: https://127.0.0.1:6443
    certificate-authority: ` + caPath + `
users:
- name: u
  user:
    token: abc
contexts:
- name: local
  context:
    cluster: local
    user: u
`
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadKubeconfigFile(path, "local")
	if err != nil {
		t.Fatalf("LoadKubeconfigFile: %v", err)
	}
	if string(cfg.CACertPEM) != string(caPEM) || cfg.BearerToken != "abc" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.APIServer != "https://127.0.0.1:6443" {
		t.Fatalf("APIServer = %q", cfg.APIServer)
	}
	if _, err := LoadKubeconfigFile(dir, ""); err == nil {
		t.Fatal("directory accepted as kubeconfig")
	}
	if _, err := LoadKubeconfigFile(filepath.Join(dir, "missing"), ""); err == nil {
		t.Fatal("missing kubeconfig accepted")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("a", int(maxKubeconfigBytes)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKubeconfigFile(big, ""); err == nil {
		t.Fatal("oversized kubeconfig accepted")
	}
}

func TestKubeconfigErrorsSentinelAndRedacted(t *testing.T) {
	const template = `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: %s
users:
- name: prod-user
  user:
    token: TOKENSECRET
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
`
	base := fmt.Sprintf(template, "https://k8s.example.com:6443")
	secrets := []string{"URLSECRET", "QUERYSECRET", "ESCAPESECRET", "TOKENSECRET", "EXECSECRET", "BASE64SECRET", "PATHSECRET"}
	docs := map[string]string{
		"malformed yaml":          "apiVersion: v1\ncurrent-context: prod\ntoken: TOKENSECRET\nclusters: [\n",
		"multi document":          base + "\n---\napiVersion: v1\ntoken: TOKENSECRET\n",
		"missing context":         strings.Replace(base, "current-context: prod", "current-context: missing", 1),
		"missing cluster":         strings.Replace(base, "    cluster: prod-cluster", "    cluster: missing-cluster", 1),
		"insecure skip tls":       strings.Replace(base, "    server: https://k8s.example.com:6443", "    server: https://k8s.example.com:6443\n    insecure-skip-tls-verify: true", 1),
		"exec plugin":             strings.Replace(base, "    token: TOKENSECRET", "    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: /bin/echo\n      args: [\"EXECSECRET\"]", 1),
		"auth provider":           strings.Replace(base, "    token: TOKENSECRET", "    auth-provider:\n      name: oidc\n      config:\n        id-token: TOKENSECRET", 1),
		"invalid server userinfo": fmt.Sprintf(template, "https://alice:URLSECRET@k8s.example.com:6443"),
		"invalid server query":    fmt.Sprintf(template, "https://k8s.example.com:6443?token=QUERYSECRET"),
		"invalid server escape":   fmt.Sprintf(template, "https://alice:ESCAPESECRET@k8s.example.com/%zz"),
		"invalid base64":          strings.Replace(base, "    server: https://k8s.example.com:6443", "    server: https://k8s.example.com:6443\n    certificate-authority-data: \"@@@BASE64SECRET@@@\"", 1),
		"path traversal":          strings.Replace(base, "    server: https://k8s.example.com:6443", "    server: https://k8s.example.com:6443\n    certificate-authority: ../PATHSECRET", 1),
		"missing client key": strings.Replace(base, "    token: TOKENSECRET", `    token: TOKENSECRET
    client-certificate-data: `+base64.StdEncoding.EncodeToString([]byte("cert")), 1),
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{BaseDir: t.TempDir(), AllowAbsoluteFiles: true})
			if err == nil {
				t.Fatal("invalid kubeconfig accepted")
			}
			if !errors.Is(err, ErrInvalidKubeconfig) {
				t.Fatalf("error does not wrap ErrInvalidKubeconfig: %v", err)
			}
			for _, secret := range secrets {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaked %q: %v", secret, err)
				}
			}
		})
	}

	t.Run("load errors wrap sentinel", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := LoadKubeconfigFile(filepath.Join(dir, "missing"), ""); !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("missing file error = %v", err)
		}
		if _, err := LoadKubeconfigFile(dir, ""); !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("directory error = %v", err)
		}
		big := filepath.Join(dir, "big")
		if err := os.WriteFile(big, []byte(strings.Repeat("a", int(maxKubeconfigBytes)+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKubeconfigFile(big, ""); !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("oversized file error = %v", err)
		}
	})

	t.Run("missing referenced certificate wraps sentinel", func(t *testing.T) {
		doc := fmt.Sprintf(`apiVersion: v1
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.example.com:6443
    certificate-authority: missing-ca.crt
contexts:
- name: prod
  context:
    cluster: prod-cluster
`)
		_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{BaseDir: t.TempDir()})
		if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("missing referenced certificate error = %v", err)
		}
	})
}

func TestParseKubeconfigRejectsInvalidTLSMaterial(t *testing.T) {
	const template = `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.example.com:6443
    %s
users:
- name: prod-user
  user:
    token: abc
    %s
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
`
	invalidCA := base64.StdEncoding.EncodeToString([]byte("not a certificate"))
	invalidCert := base64.StdEncoding.EncodeToString([]byte("not a client certificate"))
	invalidKey := base64.StdEncoding.EncodeToString([]byte("not a client key"))
	docs := map[string]string{
		"invalid ca pem":          fmt.Sprintf(template, "certificate-authority-data: "+invalidCA, ""),
		"invalid client cert/key": fmt.Sprintf(template, "", "client-certificate-data: "+invalidCert+"\n    client-key-data: "+invalidKey),
	}
	for name, doc := range docs {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{})
			if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
				t.Fatalf("err = %v, want ErrInvalidKubeconfig", err)
			}
		})
	}
	t.Run("invalid ca file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		doc := fmt.Sprintf(template, "certificate-authority: ca.crt", "")
		_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{BaseDir: dir})
		if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("err = %v, want ErrInvalidKubeconfig", err)
		}
	})
	t.Run("load invalid ca", func(t *testing.T) {
		dir := t.TempDir()
		caPath := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		doc := fmt.Sprintf(template, "certificate-authority: "+caPath, "")
		cfgPath := filepath.Join(dir, "config")
		if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadKubeconfigFile(cfgPath, "prod")
		if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
			t.Fatalf("err = %v, want ErrInvalidKubeconfig", err)
		}
	})
}

func TestParseKubeconfigRejectsEmptyTLSMaterial(t *testing.T) {
	const template = `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod-cluster
  cluster:
    server: https://k8s.example.com:6443
    %s
users:
- name: prod-user
  user:
    token: abc
    %s
contexts:
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
`
	certPEM, keyPEM := testClientCert(t)
	cases := []struct {
		name    string
		cluster string
		user    string
		files   map[string][]byte
	}{
		{
			name:    "empty certificate authority file",
			cluster: "certificate-authority: ca.crt",
			files:   map[string][]byte{"ca.crt": {}},
		},
		{
			name:    "whitespace certificate authority file",
			cluster: "certificate-authority: ca.crt",
			files:   map[string][]byte{"ca.crt": []byte(" \n\t")},
		},
		{
			name:    "empty certificate authority data",
			cluster: `certificate-authority-data: ""`,
		},
		{
			name:    "whitespace certificate authority data",
			cluster: `certificate-authority-data: "   "`,
		},
		{
			name:    "whitespace decoded certificate authority data",
			cluster: `certificate-authority-data: "` + base64.StdEncoding.EncodeToString([]byte(" \n")) + `"`,
		},
		{
			name:  "empty client certificate file",
			user:  "client-certificate: client.crt\n    client-key: client.key",
			files: map[string][]byte{"client.crt": {}, "client.key": keyPEM},
		},
		{
			name:  "empty client key file",
			user:  "client-certificate: client.crt\n    client-key: client.key",
			files: map[string][]byte{"client.crt": certPEM, "client.key": {}},
		},
		{
			name: "empty client certificate data",
			user: `client-certificate-data: ""
    client-key-data: ` + base64.StdEncoding.EncodeToString(keyPEM),
		},
		{
			name: "empty client key data",
			user: `client-certificate-data: ` + base64.StdEncoding.EncodeToString(certPEM) + `
    client-key-data: ""`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			doc := fmt.Sprintf(template, tc.cluster, tc.user)
			_, err := ParseKubeconfig([]byte(doc), KubeconfigOptions{BaseDir: dir})
			if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
				t.Fatalf("err = %v, want ErrInvalidKubeconfig", err)
			}
		})
	}
}

func TestFromInCluster(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("  sa-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("SA-CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := FromInCluster(WithServiceAccountDir(dir), WithInClusterEnv("10.0.0.10", "6443"))
	if err != nil {
		t.Fatalf("FromInCluster: %v", err)
	}
	if cfg.APIServer != "https://10.0.0.10:6443" || cfg.BearerToken != "sa-token" || string(cfg.CACertPEM) != "SA-CA" {
		t.Fatalf("unexpected in-cluster config: %+v", cfg)
	}
	for _, badPort := range []string{"", "0", "65536", "abc"} {
		if _, err := FromInCluster(WithServiceAccountDir(dir), WithInClusterEnv("10.0.0.10", badPort)); err == nil {
			t.Errorf("invalid port %q accepted", badPort)
		}
	}
	if _, err := FromInCluster(WithServiceAccountDir(dir), WithInClusterEnv("169.254.169.254", "443")); err == nil {
		t.Fatal("metadata host accepted for in-cluster config")
	}
	if _, err := FromInCluster(WithServiceAccountDir(t.TempDir()), WithInClusterEnv("10.0.0.10", "443")); err == nil {
		t.Fatal("missing token accepted")
	}
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "token"), []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir2, "ca.crt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := FromInCluster(WithServiceAccountDir(dir2), WithInClusterEnv("10.0.0.10", "443")); err == nil {
		t.Fatal("directory ca.crt accepted")
	}
}

func TestNewClientValidation(t *testing.T) {
	cases := []ClientConfig{
		{APIServer: "http://127.0.0.1:6443", AllowLoopback: true},
		{APIServer: "https://169.254.169.254", AllowLoopback: true, AllowPrivate: true},
		{APIServer: "https://metadata.google.internal", AllowLoopback: true, AllowPrivate: true},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, CACertPEM: []byte("not a cert")},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, ClientCertPEM: []byte("cert")},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, ClientCertPEM: []byte("cert"), ClientKeyPEM: []byte("key")},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, BearerToken: "bad\ntoken"},
	}
	for i, cfg := range cases {
		if _, err := NewClient(cfg); err == nil {
			t.Errorf("case %d accepted invalid client config", i)
		}
	}
	tlsCases := []ClientConfig{
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, CACertPEM: []byte("not a cert")},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, ClientCertPEM: []byte("cert")},
		{APIServer: "https://127.0.0.1:6443", AllowLoopback: true, ClientCertPEM: []byte("cert"), ClientKeyPEM: []byte("key")},
	}
	for i, cfg := range tlsCases {
		_, err := NewClient(cfg)
		if err == nil || !errors.Is(err, ErrInvalidKubeconfig) {
			t.Errorf("tls case %d err = %v, want ErrInvalidKubeconfig", i, err)
		}
	}

	certPEM, keyPEM := testClientCert(t)
	if _, err := NewClient(ClientConfig{
		APIServer:     "https://k8s.example.com:6443",
		ClientCertPEM: certPEM,
		ClientKeyPEM:  keyPEM,
	}); err != nil {
		t.Fatalf("valid client certificate rejected: %v", err)
	}
}

func testClientCert(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

type apiTestServer struct {
	mu       sync.Mutex
	requests []string
	auth     []string
}

func (a *apiTestServer) record(r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	a.auth = append(a.auth, r.Header.Get("Authorization"))
}

func TestClientCollectPaginationDataAndSensitiveExclusion(t *testing.T) {
	rec := &apiTestServer{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request: %s", r.Method)
		}
		if strings.Contains(r.URL.Path, "/secrets") {
			t.Errorf("secrets endpoint queried: %s", r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/v1/namespaces":
			writeJSON(w, `{"items":[{"metadata":{"name":"default","labels":{"tier":"dev"}}}],"metadata":{}}`)
		case "/api/v1/nodes":
			writeJSON(w, `{"items":[{"metadata":{"name":"node-1","labels":{"topology.kubernetes.io/region":"us-east-1","eks.amazonaws.com/nodegroup":"ng"}},"spec":{"providerID":"aws:///us-east-1a/i-123"},"status":{"nodeInfo":{"kubeletVersion":"v1.30.1","osImage":"Amazon Linux 2"}}}],"metadata":{}}`)
		case "/api/v1/pods":
			if r.URL.Query().Get("continue") == "" {
				writeJSON(w, `{"items":[{"metadata":{"name":"web","namespace":"default","labels":{"app":"web"},"annotations":{"secret-annotation":"SHOULD_NOT_APPEAR"}},"spec":{"nodeName":"node-1","serviceAccountName":"web-sa","automountServiceAccountToken":true,"hostPID":false,"containers":[{"name":"app","image":"nginx:1.25","env":[{"name":"SECRET_ENV","value":"ENV_SECRET_VALUE"}],"envFrom":[{"secretRef":{"name":"db"}}],"ports":[{"hostPort":8080,"containerPort":80}],"securityContext":{"privileged":true,"allowPrivilegeEscalation":true,"capabilities":{"add":["SYS_ADMIN"],"drop":["ALL"]}},"volumeMounts":[{"name":"host","mountPath":"/host","readOnly":false}]}],"initContainers":[{"name":"init","image":"busybox"}],"volumes":[{"name":"host","hostPath":{"path":"/etc"}}]},"status":{"containerStatuses":[{"name":"app","imageID":"docker-pullable://nginx@sha256:abcdef0123456789"}]}}],"metadata":{"continue":"page2"}}`)
			} else if r.URL.Query().Get("continue") == "page2" {
				writeJSON(w, `{"items":[{"metadata":{"name":"api","namespace":"default","labels":{"app":"api"}},"spec":{"serviceAccountName":"default","containers":[{"name":"main","image":"api:1"}]}}],"metadata":{}}`)
			} else {
				t.Errorf("unexpected continue token: %s", r.URL.Query().Get("continue"))
				http.Error(w, "bad token", http.StatusBadRequest)
			}
		case "/api/v1/services":
			writeJSON(w, `{"items":[{"metadata":{"name":"web","namespace":"default"},"spec":{"type":"LoadBalancer","selector":{"app":"web"},"ports":[{"name":"http","protocol":"TCP","port":80,"targetPort":8080,"nodePort":30080},{"name":"https","protocol":"TCP","port":443,"targetPort":"https"}]}}],"metadata":{}}`)
		case "/api/v1/serviceaccounts":
			writeJSON(w, `{"items":[{"metadata":{"name":"web-sa","namespace":"default"},"automountServiceAccountToken":false}],"metadata":{}}`)
		case "/apis/apps/v1/daemonsets":
			writeJSON(w, `{"items":[{"metadata":{"name":"agent","namespace":"kube-system","labels":{"app":"agent"}},"spec":{"template":{"spec":{"hostPID":true,"hostNetwork":true,"containers":[{"name":"agent","image":"agent:1","securityContext":{"privileged":true}}]}}}}],"metadata":{}}`)
		case "/apis/rbac.authorization.k8s.io/v1/roles":
			writeJSON(w, `{"items":[{"metadata":{"name":"reader","namespace":"default"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}],"metadata":{}}`)
		case "/apis/rbac.authorization.k8s.io/v1/rolebindings":
			writeJSON(w, `{"items":[{"metadata":{"name":"reader-binding","namespace":"default"},"roleRef":{"kind":"Role","name":"reader"},"subjects":[{"kind":"ServiceAccount","name":"web-sa","namespace":"default"}]}],"metadata":{}}`)
		case "/apis/rbac.authorization.k8s.io/v1/clusterroles":
			writeJSON(w, `{"items":[{"metadata":{"name":"cluster-reader"},"rules":[{"apiGroups":[""],"resources":["nodes"],"verbs":["get"]}]}],"metadata":{}}`)
		case "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings":
			writeJSON(w, `{"items":[{"metadata":{"name":"cluster-reader-binding"},"roleRef":{"kind":"ClusterRole","name":"cluster-reader"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}],"metadata":{}}`)
		default:
			writeJSON(w, `{"items":[],"metadata":{}}`)
		}
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	cfg := ClientConfig{
		ClusterName:   "prod",
		APIServer:     srv.URL,
		BearerToken:   "secret-bearer-token",
		CACertPEM:     testCACertPEM(t, srv),
		AllowLoopback: true,
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	snap, err := client.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(snap.Pods) != 2 {
		t.Fatalf("pods = %d, want 2", len(snap.Pods))
	}
	if snap.CloudProvider != "eks" || snap.Region != "us-east-1" {
		t.Fatalf("cloud = %q region = %q", snap.CloudProvider, snap.Region)
	}
	if snap.Nodes[0].KubeletVersion != "v1.30.1" || snap.Nodes[0].OSImage != "Amazon Linux 2" || snap.Nodes[0].Region != "us-east-1" {
		t.Fatalf("node decode mismatch: %+v", snap.Nodes[0])
	}
	web := snap.Pods[0]
	if web.Name != "web" || web.ServiceAccountName != "web-sa" || web.AutomountServiceAccountToken == nil || !*web.AutomountServiceAccountToken {
		t.Fatalf("pod decode mismatch: %+v", web)
	}
	if len(web.Containers) != 1 || len(web.InitContainers) != 1 {
		t.Fatalf("container decode mismatch: %+v", web)
	}
	c := web.Containers[0]
	if len(c.HostPorts) != 1 || c.HostPorts[0] != 8080 {
		t.Fatalf("host ports = %v", c.HostPorts)
	}
	if c.ImageDigest != "sha256:abcdef0123456789" || c.ImageID != "docker-pullable://nginx@sha256:abcdef0123456789" {
		t.Fatalf("image fields mismatch: %q %q", c.ImageID, c.ImageDigest)
	}
	if c.SecurityContext == nil || !boolPtrValue(c.SecurityContext.Privileged) || len(c.SecurityContext.AddCapabilities) != 1 {
		t.Fatalf("security context mismatch: %+v", c.SecurityContext)
	}
	if len(web.Volumes) != 1 || web.Volumes[0].HostPath != "/etc" {
		t.Fatalf("volumes = %+v", web.Volumes)
	}
	if len(snap.Services) != 1 || len(snap.Services[0].Ports) != 2 {
		t.Fatalf("services = %+v", snap.Services)
	}
	if snap.Services[0].Ports[0].TargetPort != "8080" || snap.Services[0].Ports[1].TargetPort != "https" {
		t.Fatalf("target ports = %+v", snap.Services[0].Ports)
	}
	if len(snap.ServiceAccounts) != 1 || snap.ServiceAccounts[0].AutomountServiceAccountToken == nil || *snap.ServiceAccounts[0].AutomountServiceAccountToken {
		t.Fatalf("service account decode mismatch: %+v", snap.ServiceAccounts)
	}
	if len(snap.DaemonSets) != 1 || !snap.DaemonSets[0].Privileged || !snap.DaemonSets[0].HostPID || !snap.DaemonSets[0].HostNet {
		t.Fatalf("daemonset decode mismatch: %+v", snap.DaemonSets)
	}
	if len(snap.Roles) != 1 || len(snap.RoleBindings) != 1 || len(snap.ClusterRoles) != 1 || len(snap.ClusterRoleBindings) != 1 {
		t.Fatalf("rbac decode mismatch: %+v", snap)
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SHOULD_NOT_APPEAR", "ENV_SECRET_VALUE", "secret-annotation", "annotations", `"env"`, "envFrom"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("snapshot JSON leaked %q: %s", secret, encoded)
		}
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	sawContinue := false
	for i, req := range rec.requests {
		if strings.Contains(req, "/secrets") {
			t.Fatalf("secret endpoint requested: %s", req)
		}
		if !strings.HasPrefix(req, "GET ") {
			t.Fatalf("non-GET recorded: %s", req)
		}
		if rec.auth[i] != "Bearer secret-bearer-token" {
			t.Fatalf("auth header = %q", rec.auth[i])
		}
		if strings.Contains(req, "/api/v1/pods?") && strings.Contains(req, "continue=page2") {
			sawContinue = true
		}
		if strings.Contains(req, "/api/v1/pods?") && !strings.Contains(req, "limit=250") {
			t.Fatalf("pods request missing page limit: %s", req)
		}
	}
	if !sawContinue {
		t.Fatal("pagination continue token was not used")
	}
}

func TestClientCollectPartialRBACAndAllUnavailable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/apps/v1/daemonsets":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "/api/v1/serviceaccounts":
			http.Error(w, "not found", http.StatusNotFound)
		case "/api/v1/pods":
			writeJSON(w, `{"items":[{"metadata":{"name":"p","namespace":"default"},"spec":{"containers":[{"name":"c","image":"i"}]}}],"metadata":{}}`)
		default:
			writeJSON(w, `{"items":[],"metadata":{}}`)
		}
	}))
	defer srv.Close()
	client, err := NewClient(ClientConfig{APIServer: srv.URL, CACertPEM: testCACertPEM(t, srv), AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect partial: %v", err)
	}
	if !snap.Partial {
		t.Fatal("snapshot should be partial")
	}
	if !stringSliceContains(snap.UnavailableResources, "daemonsets") || !stringSliceContains(snap.UnavailableResources, "serviceaccounts") {
		t.Fatalf("unavailable = %v", snap.UnavailableResources)
	}
	if len(snap.Warnings) == 0 {
		t.Fatal("partial snapshot should have warnings")
	}
	if len(snap.Pods) != 1 {
		t.Fatalf("pods = %d", len(snap.Pods))
	}
	report := EvaluatePosture(snap)
	if report.Complete {
		t.Fatal("posture report should be incomplete for partial snapshot")
	}
	if len(report.Warnings) == 0 {
		t.Fatal("posture report should warn about partial snapshot")
	}

	srvAll := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer srvAll.Close()
	clientAll, err := NewClient(ClientConfig{APIServer: srvAll.URL, CACertPEM: testCACertPEM(t, srvAll), AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientAll.Collect(context.Background()); err == nil {
		t.Fatal("all-forbidden collection should fail")
	}
}

func TestClientCollectRedirectAndMetadataAndLoop(t *testing.T) {
	var redirected int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			mu.Lock()
			redirected++
			mu.Unlock()
			writeJSON(w, `{"items":[],"metadata":{}}`)
			return
		}
		if r.URL.Path == "/api/v1/namespaces" {
			http.Redirect(w, r, "/redirected", http.StatusFound)
			return
		}
		writeJSON(w, `{"items":[],"metadata":{}}`)
	}))
	defer srv.Close()
	client, err := NewClient(ClientConfig{APIServer: srv.URL, CACertPEM: testCACertPEM(t, srv), AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Collect(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect error = %v", err)
	}
	mu.Lock()
	if redirected != 0 {
		t.Fatalf("redirect target was followed %d times", redirected)
	}
	mu.Unlock()

	loopHits := 0
	srvLoop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces" {
			loopHits++
			writeJSON(w, `{"items":[{"metadata":{"name":"ns"}}],"metadata":{"continue":"same"}}`)
			return
		}
		writeJSON(w, `{"items":[],"metadata":{}}`)
	}))
	defer srvLoop.Close()
	loopClient, err := NewClient(ClientConfig{APIServer: srvLoop.URL, CACertPEM: testCACertPEM(t, srvLoop), AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := loopClient.Collect(context.Background())
	if err != nil {
		t.Fatalf("repeated continue Collect: %v", err)
	}
	if !snap.Truncated || loopHits > 2 {
		t.Fatalf("loop detection failed: truncated=%v hits=%d", snap.Truncated, loopHits)
	}
	foundWarning := false
	for _, w := range snap.Warnings {
		if strings.Contains(w, "repeated continue token") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing repeated continue warning: %v", snap.Warnings)
	}
}

func TestClientCollectPageAndObjectLimits(t *testing.T) {
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces" {
			hits++
			cont := r.URL.Query().Get("continue")
			next := "t" + cont + "1"
			writeJSON(w, fmt.Sprintf(`{"items":[{"metadata":{"name":"ns-%s"}}],"metadata":{"continue":"%s"}}`, cont, next))
			return
		}
		writeJSON(w, `{"items":[],"metadata":{}}`)
	}))
	defer srv.Close()
	client, err := NewClient(ClientConfig{
		APIServer:           srv.URL,
		CACertPEM:           testCACertPEM(t, srv),
		AllowLoopback:       true,
		MaxPagesPerResource: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect max pages: %v", err)
	}
	if !snap.Truncated || hits != 2 || len(snap.Namespaces) != 2 {
		t.Fatalf("max pages failed: truncated=%v hits=%d namespaces=%d", snap.Truncated, hits, len(snap.Namespaces))
	}

	srvObj := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/namespaces" {
			writeJSON(w, `{"items":[{"metadata":{"name":"a"}},{"metadata":{"name":"b"}}],"metadata":{}}`)
			return
		}
		writeJSON(w, `{"items":[],"metadata":{}}`)
	}))
	defer srvObj.Close()
	objClient, err := NewClient(ClientConfig{
		APIServer:             srvObj.URL,
		CACertPEM:             testCACertPEM(t, srvObj),
		AllowLoopback:         true,
		MaxObjectsPerResource: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	objSnap, err := objClient.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect max objects: %v", err)
	}
	if !objSnap.Truncated || len(objSnap.Namespaces) != 1 {
		t.Fatalf("max objects failed: truncated=%v namespaces=%d", objSnap.Truncated, len(objSnap.Namespaces))
	}
}

func TestClientCollectOversizedPagesCountTowardTotalBytes(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = io.WriteString(w, strings.Repeat("x", 512))
	}))
	defer srv.Close()
	client, err := NewClient(ClientConfig{
		APIServer:     srv.URL,
		CACertPEM:     testCACertPEM(t, srv),
		AllowLoopback: true,
		MaxPageBytes:  64,
		MaxTotalBytes: 128,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := client.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect oversized pages: %v", err)
	}
	if !snap.Truncated {
		t.Fatal("snapshot should be truncated after oversized pages")
	}
	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 2 {
		t.Fatalf("oversized pages bypassed MaxTotalBytes: hits=%d, want 2", gotHits)
	}
	foundTotalWarning := false
	for _, w := range snap.Warnings {
		if strings.Contains(w, "maximum total response bytes") {
			foundTotalWarning = true
		}
	}
	if !foundTotalWarning {
		t.Fatalf("missing total response byte warning: %v", snap.Warnings)
	}
}

func findingsByRule(findings []PostureFinding, ruleID string) []PostureFinding {
	var out []PostureFinding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestPostureContainerCoverageAndHostSecurity(t *testing.T) {
	snap := ClusterSnapshot{
		Pods: []Pod{{
			Name:        "web",
			Namespace:   "default",
			HostPID:     true,
			HostNetwork: true,
			HostIPC:     true,
			Containers: []Container{{
				Name: "main",
				SecurityContext: &ContainerSecurityContext{
					Privileged: boolPtr(true),
				},
				VolumeMounts: []VolumeMount{{Name: "opt", MountPath: "/opt", ReadOnly: true}},
			}},
			InitContainers: []Container{{
				Name:            "init",
				SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true)},
			}},
			EphemeralContainers: []Container{{
				Name:            "debug",
				SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true)},
			}},
			Volumes: []Volume{
				{Name: "etc", HostPath: "/etc"},
				{Name: "opt", HostPath: "/opt/data"},
				{Name: "data", HostPath: "/srv/data"},
			},
		}},
	}
	report := EvaluatePosture(snap)
	if report.Summary.PodsScanned != 1 {
		t.Fatalf("pods scanned = %d", report.Summary.PodsScanned)
	}
	priv := findingsByRule(report.Findings, "K8S-001")
	if len(priv) != 3 {
		t.Fatalf("K8S-001 findings = %d, want 3: %+v", len(priv), priv)
	}
	kinds := map[string]bool{}
	for _, f := range priv {
		if f.Severity != models.SeverityCritical || f.Kind != "Pod" || f.Resource != "web" {
			t.Fatalf("unexpected K8S-001 finding: %+v", f)
		}
		kinds[evidenceString(f, "container_kind")] = true
	}
	for _, k := range []string{"container", "init", "ephemeral"} {
		if !kinds[k] {
			t.Fatalf("missing container_kind %q in %+v", k, kinds)
		}
	}

	host := findingsByRule(report.Findings, "K8S-002")
	if len(host) != 1 || host[0].Severity != models.SeverityHigh {
		t.Fatalf("K8S-002 findings = %+v", host)
	}
	if host[0].Evidence["host_pid"] != true || host[0].Evidence["host_network"] != true || host[0].Evidence["host_ipc"] != true {
		t.Fatalf("K8S-002 evidence = %+v", host[0].Evidence)
	}

	hostPaths := findingsByRule(report.Findings, "K8S-003")
	if len(hostPaths) != 2 {
		t.Fatalf("K8S-003 findings = %d, want 2 (readonly /opt excluded): %+v", len(hostPaths), hostPaths)
	}
	severities := map[string]models.Severity{}
	for _, f := range hostPaths {
		severities[evidenceString(f, "host_path")] = f.Severity
	}
	if severities["/etc"] != models.SeverityCritical {
		t.Fatalf("/etc severity = %q", severities["/etc"])
	}
	if severities["/srv/data"] != models.SeverityHigh {
		t.Fatalf("/srv/data severity = %q", severities["/srv/data"])
	}
	if _, exists := severities["/opt/data"]; exists {
		t.Fatal("read-only non-sensitive hostPath was flagged")
	}
}

func TestPostureCapabilitiesAndEscalationAndRoot(t *testing.T) {
	pod := Pod{
		Name:      "app",
		Namespace: "prod",
		RunAsUser: int64Ptr(1000),
		Containers: []Container{
			{
				Name: "caps",
				SecurityContext: &ContainerSecurityContext{
					AddCapabilities: []string{"CAP_SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"},
				},
			},
			{
				Name: "escalate",
				SecurityContext: &ContainerSecurityContext{
					RunAsUser:                int64Ptr(0),
					AllowPrivilegeEscalation: boolPtr(true),
				},
			},
			{
				Name: "safe",
				SecurityContext: &ContainerSecurityContext{
					RunAsNonRoot:             boolPtr(true),
					AllowPrivilegeEscalation: boolPtr(true),
				},
			},
		},
	}
	report := EvaluatePosture(ClusterSnapshot{Pods: []Pod{pod}})
	k004 := findingsByRule(report.Findings, "K8S-004")
	if len(k004) != 2 {
		t.Fatalf("K8S-004 findings = %d, want 2: %+v", len(k004), k004)
	}
	byContainer := map[string]PostureFinding{}
	for _, f := range k004 {
		byContainer[evidenceString(f, "container")] = f
	}
	caps := byContainer["caps"]
	if caps.Severity != models.SeverityHigh {
		t.Fatalf("caps severity = %q", caps.Severity)
	}
	dangerous, ok := caps.Evidence["dangerous_capabilities"].([]string)
	if !ok || len(dangerous) != 4 {
		t.Fatalf("dangerous caps = %#v", caps.Evidence["dangerous_capabilities"])
	}
	esc := byContainer["escalate"]
	if esc.Evidence["allow_privilege_escalation"] != true {
		t.Fatalf("escalation evidence = %+v", esc.Evidence)
	}
	if _, exists := byContainer["safe"]; exists {
		t.Fatal("non-root escalation container was flagged")
	}
	if len(findingsByRule(report.Findings, "K8S-010")) != 0 {
		t.Fatal("root finding produced for non-exposed workload")
	}
}

func TestPostureAutomountPrecedenceAndDefaultSA(t *testing.T) {
	saFalse := ServiceAccount{Name: "custom", Namespace: "ns", AutomountServiceAccountToken: boolPtr(false)}
	saTrue := ServiceAccount{Name: "custom", Namespace: "ns", AutomountServiceAccountToken: boolPtr(true)}
	tests := []struct {
		name          string
		podAutomount  *bool
		sa            *ServiceAccount
		wantAuto      bool
		wantSource    string
		saName        string
		wantDefaultSA bool
	}{
		{name: "pod true overrides SA false", podAutomount: boolPtr(true), sa: &saFalse, wantAuto: true, wantSource: "pod", saName: "custom"},
		{name: "pod false overrides SA true", podAutomount: boolPtr(false), sa: &saTrue, wantAuto: false, saName: "custom"},
		{name: "SA false when pod unset", sa: &saFalse, wantAuto: false, saName: "custom"},
		{name: "SA true when pod unset", sa: &saTrue, wantAuto: true, wantSource: "service_account", saName: "custom"},
		{name: "default true without SA", wantAuto: true, wantSource: "default", saName: "custom"},
		{name: "default service account", saName: "default", wantAuto: true, wantSource: "default", wantDefaultSA: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snap := ClusterSnapshot{
				Pods: []Pod{{
					Name:                         "web",
					Namespace:                    "ns",
					ServiceAccountName:           tc.saName,
					AutomountServiceAccountToken: tc.podAutomount,
					Containers:                   []Container{{Name: "app", Image: "nginx"}},
				}},
			}
			if tc.sa != nil {
				snap.ServiceAccounts = []ServiceAccount{*tc.sa}
			}
			report := EvaluatePosture(snap)
			auto := findingsByRule(report.Findings, "K8S-005")
			if tc.wantAuto {
				if len(auto) != 1 {
					t.Fatalf("K8S-005 count = %d, want 1: %+v", len(auto), auto)
				}
				if got := evidenceString(auto[0], "automount_source"); got != tc.wantSource {
					t.Fatalf("automount_source = %q, want %q", got, tc.wantSource)
				}
				if auto[0].Severity != models.SeverityMedium {
					t.Fatalf("K8S-005 severity = %q", auto[0].Severity)
				}
			} else if len(auto) != 0 {
				t.Fatalf("unexpected K8S-005: %+v", auto)
			}
			def := findingsByRule(report.Findings, "K8S-006")
			if tc.wantDefaultSA {
				if len(def) != 1 || def[0].Severity != models.SeverityMedium {
					t.Fatalf("K8S-006 = %+v", def)
				}
			} else if len(def) != 0 {
				t.Fatalf("unexpected K8S-006: %+v", def)
			}
		})
	}

	privSnap := ClusterSnapshot{Pods: []Pod{{
		Name:                         "priv",
		Namespace:                    "ns",
		ServiceAccountName:           "custom",
		AutomountServiceAccountToken: boolPtr(true),
		Containers:                   []Container{{Name: "app", SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true)}}},
	}}}
	privReport := EvaluatePosture(privSnap)
	auto := findingsByRule(privReport.Findings, "K8S-005")
	if len(auto) != 1 || auto[0].Severity != models.SeverityHigh {
		t.Fatalf("privileged automount severity = %+v", auto)
	}
}

func TestPostureServiceSelectorExposureAndRootOnExposed(t *testing.T) {
	basePod := func(labels map[string]string) Pod {
		return Pod{
			Name:      "web",
			Namespace: "ns",
			Labels:    labels,
			Containers: []Container{{
				Name:  "app",
				Image: "nginx",
			}},
		}
	}
	tests := []struct {
		name         string
		pod          Pod
		service      *Service
		wantExpose   bool
		wantSeverity models.Severity
		wantRoot     bool
	}{
		{
			name:    "empty selector matches zero pods",
			pod:     basePod(map[string]string{"app": "web"}),
			service: &Service{Name: "lb", Namespace: "ns", Type: "LoadBalancer", Selector: map[string]string{}},
		},
		{
			name:    "empty value selector requires label key",
			pod:     basePod(map[string]string{"other": "x"}),
			service: &Service{Name: "np", Namespace: "ns", Type: "NodePort", Selector: map[string]string{"app": ""}},
		},
		{
			name:         "empty value selector matches existing empty label",
			pod:          basePod(map[string]string{"app": ""}),
			service:      &Service{Name: "np", Namespace: "ns", Type: "NodePort", Selector: map[string]string{"app": ""}},
			wantExpose:   true,
			wantSeverity: models.SeverityMedium,
			wantRoot:     true,
		},
		{
			name:    "cluster IP service is not exposure",
			pod:     basePod(map[string]string{"app": "web"}),
			service: &Service{Name: "svc", Namespace: "ns", Type: "ClusterIP", Selector: map[string]string{"app": "web"}},
		},
		{
			name:         "load balancer high exposure",
			pod:          basePod(map[string]string{"app": "web"}),
			service:      &Service{Name: "lb", Namespace: "ns", Type: "LoadBalancer", Selector: map[string]string{"app": "web"}},
			wantExpose:   true,
			wantSeverity: models.SeverityHigh,
			wantRoot:     true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snap := ClusterSnapshot{Pods: []Pod{tc.pod}}
			if tc.service != nil {
				snap.Services = []Service{*tc.service}
			}
			report := EvaluatePosture(snap)
			exp := findingsByRule(report.Findings, "K8S-009")
			if tc.wantExpose {
				if len(exp) != 1 || exp[0].Severity != tc.wantSeverity {
					t.Fatalf("K8S-009 = %+v, want severity %q", exp, tc.wantSeverity)
				}
				auto := findingsByRule(report.Findings, "K8S-005")
				if len(auto) != 1 || auto[0].Severity != models.SeverityHigh {
					t.Fatalf("exposed automount should be high: %+v", auto)
				}
			} else if len(exp) != 0 {
				t.Fatalf("unexpected K8S-009: %+v", exp)
			}
			root := findingsByRule(report.Findings, "K8S-010")
			if tc.wantRoot {
				if len(root) != 1 || root[0].Severity != models.SeverityMedium {
					t.Fatalf("K8S-010 = %+v", root)
				}
			} else if len(root) != 0 {
				t.Fatalf("unexpected K8S-010: %+v", root)
			}
		})
	}

	hostPortSnap := ClusterSnapshot{Pods: []Pod{{
		Name:      "hp",
		Namespace: "ns",
		Containers: []Container{{
			Name:            "app",
			HostPorts:       []int{8080},
			SecurityContext: &ContainerSecurityContext{RunAsNonRoot: boolPtr(true)},
		}},
	}}}
	hpReport := EvaluatePosture(hostPortSnap)
	hp := findingsByRule(hpReport.Findings, "K8S-009")
	if len(hp) != 1 || hp[0].Severity != models.SeverityHigh {
		t.Fatalf("hostPort K8S-009 = %+v", hp)
	}
	if len(findingsByRule(hpReport.Findings, "K8S-010")) != 0 {
		t.Fatal("non-root hostPort container flagged for K8S-010")
	}
}

func TestPostureServiceExposureDeduplicatesMixedCase(t *testing.T) {
	snap := ClusterSnapshot{
		Pods: []Pod{{
			Name:      "web",
			Namespace: "ns",
			Labels:    map[string]string{"app": "web"},
		}},
		Services: []Service{
			{Name: "My-Web-Svc", Namespace: "ns", Type: "LoadBalancer", Selector: map[string]string{"app": "web"}},
			{Name: "My-Web-Svc", Namespace: "ns", Type: "LoadBalancer", Selector: map[string]string{"app": "web"}},
		},
	}
	report := EvaluatePosture(snap)
	exposed := findingsByRule(report.Findings, "K8S-009")
	if len(exposed) != 1 {
		t.Fatalf("K8S-009 count = %d, want 1", len(exposed))
	}
	services, ok := exposed[0].Evidence["services"].([]string)
	if !ok || len(services) != 1 || services[0] != "My-Web-Svc" {
		t.Fatalf("services = %#v, want [My-Web-Svc]", exposed[0].Evidence["services"])
	}
	kinds, ok := exposed[0].Evidence["exposure_kind"].([]string)
	if !ok || len(kinds) != 1 || kinds[0] != "LoadBalancer" {
		t.Fatalf("exposure_kind = %#v, want [LoadBalancer]", exposed[0].Evidence["exposure_kind"])
	}
}

func TestPostureRBACScopingAndClusterAdmin(t *testing.T) {
	snap := ClusterSnapshot{
		ClusterRoles: []RBACRole{
			{
				Name: "risky",
				Rules: []PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
					{APIGroups: []string{""}, Resources: []string{"pods/exec"}, Verbs: []string{"create"}},
					{APIGroups: []string{""}, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}},
				},
			},
			{
				Name: "wild",
				Rules: []PolicyRule{
					{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
				},
			},
			{Name: "cluster-admin", Rules: []PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}},
		},
		RoleBindings: []RBACBinding{
			{
				Name:      "risky-ns",
				Namespace: "team-a",
				RoleKind:  "ClusterRole",
				RoleName:  "risky",
				Subjects:  []RBACSubject{{Kind: "ServiceAccount", Name: "deployer"}},
			},
			{
				Name:      "wild-ns",
				Namespace: "team-b",
				RoleKind:  "ClusterRole",
				RoleName:  "wild",
				Subjects:  []RBACSubject{{Kind: "ServiceAccount", Name: "deployer"}},
			},
			{
				Name:      "admin-ns",
				Namespace: "team-a",
				RoleKind:  "ClusterRole",
				RoleName:  "cluster-admin",
				Subjects:  []RBACSubject{{Kind: "User", Name: "alice"}},
			},
			{
				Name:      "escaping",
				Namespace: "team-c",
				RoleKind:  "ClusterRole",
				RoleName:  "cluster-admin",
				Subjects:  []RBACSubject{{Kind: "Group", Name: "system:masters"}},
			},
			{
				Name:      "admin-group",
				Namespace: "team-d",
				RoleKind:  "ClusterRole",
				RoleName:  "cluster-admin",
				Subjects:  []RBACSubject{{Kind: "Group", Name: "system:authenticated"}},
			},
		},
		ClusterRoleBindings: []RBACBinding{
			{
				Name:     "risky-cluster",
				RoleKind: "ClusterRole",
				RoleName: "risky",
				Subjects: []RBACSubject{{Kind: "User", Name: "bob"}},
			},
			{
				Name:     "admin-system",
				RoleKind: "ClusterRole",
				RoleName: "cluster-admin",
				Subjects: []RBACSubject{{Kind: "Group", Name: "system:masters"}},
			},
			{
				Name:     "admin-user",
				RoleKind: "ClusterRole",
				RoleName: "cluster-admin",
				Subjects: []RBACSubject{{Kind: "User", Name: "bob"}},
			},
		},
		Pods: []Pod{
			{
				Name:               "a",
				Namespace:          "team-a",
				ServiceAccountName: "deployer",
				Containers:         []Container{{Name: "app"}},
			},
			{
				Name:               "b",
				Namespace:          "team-b",
				ServiceAccountName: "deployer",
				Containers:         []Container{{Name: "app"}},
			},
			{
				Name:               "c",
				Namespace:          "team-c",
				ServiceAccountName: "deployer",
				Containers:         []Container{{Name: "app"}},
			},
		},
	}
	report := EvaluatePosture(snap)
	k007 := findingsByRule(report.Findings, "K8S-007")
	if len(k007) != 3 {
		t.Fatalf("K8S-007 findings = %d, want 3: %+v", len(k007), k007)
	}
	for _, f := range k007 {
		switch f.Resource {
		case "admin-user":
			if f.Severity != models.SeverityCritical || f.Namespace != "" {
				t.Fatalf("cluster admin finding mismatch: %+v", f)
			}
		case "admin-ns":
			if f.Severity != models.SeverityHigh || f.Namespace != "team-a" {
				t.Fatalf("namespace admin finding mismatch: %+v", f)
			}
		case "admin-group":
			if f.Severity != models.SeverityHigh || f.Namespace != "team-d" {
				t.Fatalf("broad group admin finding mismatch: %+v", f)
			}
		default:
			t.Fatalf("unexpected K8S-007 finding: %+v", f)
		}
	}

	k008 := findingsByRule(report.Findings, "K8S-008")
	if len(k008) != 3 {
		t.Fatalf("K8S-008 findings = %d, want 3: %+v", len(k008), k008)
	}
	for _, f := range k008 {
		switch f.Resource {
		case "risky-ns":
			if f.Namespace != "team-a" || f.Severity != models.SeverityHigh || evidenceString(f, "scope") != "namespace:team-a" {
				t.Fatalf("risky-ns mismatch: %+v", f)
			}
			subjects := f.Evidence["subjects"].([]map[string]any)
			if subjects[0]["namespace"] != "team-a" {
				t.Fatalf("subject namespace not inherited: %+v", subjects)
			}
		case "wild-ns":
			if f.Namespace != "team-b" || f.Severity != models.SeverityCritical || evidenceString(f, "scope") != "namespace:team-b" {
				t.Fatalf("wild-ns mismatch: %+v", f)
			}
		case "risky-cluster":
			if f.Namespace != "" || f.Severity != models.SeverityHigh || evidenceString(f, "scope") != "cluster" {
				t.Fatalf("risky-cluster mismatch: %+v", f)
			}
		default:
			t.Fatalf("unexpected K8S-008 finding: %+v", f)
		}
	}

	auto := findingsByRule(report.Findings, "K8S-005")
	if len(auto) != 3 {
		t.Fatalf("K8S-005 findings = %d, want 3: %+v", len(auto), auto)
	}
	for _, f := range auto {
		switch f.Resource {
		case "a", "b":
			if f.Severity != models.SeverityHigh || f.Evidence["risky_rbac"] != true {
				t.Fatalf("risky RBAC automount mismatch: %+v", f)
			}
		case "c":
			if f.Severity != models.SeverityMedium || f.Evidence["risky_rbac"] != false {
				t.Fatalf("non-risky automount mismatch: %+v", f)
			}
		}
	}
}

func assertPostureBounded(t *testing.T, value any) {
	t.Helper()
	switch v := value.(type) {
	case string:
		if len(v) > maxPostureEvidenceStringBytes {
			t.Fatalf("evidence string too long: %d bytes", len(v))
		}
	case []string:
		if len(v) > maxPostureEvidenceItems {
			t.Fatalf("evidence string slice too long: %d", len(v))
		}
		for _, item := range v {
			assertPostureBounded(t, item)
		}
	case []int:
		if len(v) > maxPostureEvidenceItems {
			t.Fatalf("evidence int slice too long: %d", len(v))
		}
	case []map[string]any:
		if len(v) > maxPostureEvidenceItems {
			t.Fatalf("evidence map slice too long: %d", len(v))
		}
		for _, item := range v {
			assertPostureBounded(t, item)
		}
	case map[string]any:
		if len(v) > maxPostureEvidenceItems {
			t.Fatalf("evidence map too large: %d keys", len(v))
		}
		for key, item := range v {
			assertPostureBounded(t, key)
			assertPostureBounded(t, item)
		}
	}
}

func TestPostureEvidenceBoundedAndRoleSummaryReuse(t *testing.T) {
	longValue := strings.Repeat("x", 4096)
	rules := make([]PolicyRule, 0, 40)
	for i := 0; i < 40; i++ {
		rules = append(rules, PolicyRule{
			APIGroups:     []string{"", longValue},
			Resources:     []string{"secrets", longValue},
			Verbs:         []string{"get", "list", longValue},
			ResourceNames: []string{longValue},
		})
	}
	subjects := make([]RBACSubject, 0, 40)
	for i := 0; i < 40; i++ {
		subjects = append(subjects, RBACSubject{
			Kind:      "ServiceAccount",
			Name:      fmt.Sprintf("sa-%d-%s", i, longValue),
			Namespace: "ns",
		})
	}
	services := make([]Service, 0, 40)
	for i := 0; i < 40; i++ {
		services = append(services, Service{
			Name:      fmt.Sprintf("svc-%02d", i),
			Namespace: "ns",
			Type:      "LoadBalancer",
			Selector:  map[string]string{"app": "web"},
		})
	}
	hostPorts := make([]int, 0, 40)
	for i := 0; i < 40; i++ {
		hostPorts = append(hostPorts, 8000+i)
	}
	snap := ClusterSnapshot{
		ClusterRoles: []RBACRole{{Name: "big", Rules: rules}},
		RoleBindings: []RBACBinding{{
			Name:      "big-binding",
			Namespace: "ns",
			RoleKind:  "ClusterRole",
			RoleName:  "big",
			Subjects:  subjects,
		}},
		Services: services,
		Pods: []Pod{{
			Name:      "web",
			Namespace: "ns",
			Labels:    map[string]string{"app": "web"},
			Containers: []Container{{
				Name:            "main",
				Image:           longValue,
				HostPorts:       hostPorts,
				SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true), AddCapabilities: []string{"SYS_ADMIN", longValue}},
			}},
			InitContainers: []Container{{
				Name: "init",
				VolumeMounts: []VolumeMount{{
					Name: "host", MountPath: "/host", ReadOnly: false,
				}},
			}},
			Volumes: []Volume{{Name: "host", HostPath: "/" + longValue}},
		}},
	}
	report := EvaluatePosture(snap)
	k008 := findingsByRule(report.Findings, "K8S-008")
	if len(k008) != 1 {
		t.Fatalf("K8S-008 count = %d, want 1", len(k008))
	}
	ev := k008[0].Evidence
	if ev["secret_read"] != true || ev["has_wildcard"] != false {
		t.Fatalf("summary flags mismatch: %+v", ev)
	}
	sampleRules, ok := ev["sample_rules"].([]string)
	if !ok || len(sampleRules) == 0 || len(sampleRules) > maxRBACSampleRules {
		t.Fatalf("sample_rules = %#v", ev["sample_rules"])
	}
	grants, ok := ev["grants"].([]map[string]any)
	if !ok || len(grants) != 1 || grants[0]["reason"] != "secret_read" {
		t.Fatalf("grants = %#v", ev["grants"])
	}
	subjectsEvidence, ok := ev["subjects"].([]map[string]any)
	if !ok || len(subjectsEvidence) != maxPostureEvidenceItems {
		t.Fatalf("subjects evidence len = %d", len(subjectsEvidence))
	}
	for _, f := range report.Findings {
		assertPostureBounded(t, f.Evidence)
	}
	priv := findingsByRule(report.Findings, "K8S-001")
	if len(priv) != 1 || len(ev["sample_rules"].([]string)) > maxRBACSampleRules {
		t.Fatalf("privileged findings = %+v", priv)
	}
	exposed := findingsByRule(report.Findings, "K8S-009")
	if len(exposed) != 1 || len(exposed[0].Evidence["services"].([]string)) != maxPostureEvidenceItems {
		t.Fatalf("exposed services evidence = %+v", exposed)
	}
}

func TestPosturePartialLimitsDeterminismAndCancellation(t *testing.T) {
	partial := ClusterSnapshot{
		Partial:              true,
		Truncated:            true,
		UnavailableResources: []string{"roles"},
		Warnings:             []string{"snapshot warning"},
		Pods: []Pod{
			{Name: "p1", Namespace: "ns", Containers: []Container{{Name: "a", SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true)}}}},
			{Name: "p2", Namespace: "ns", Containers: []Container{{Name: "b", SecurityContext: &ContainerSecurityContext{Privileged: boolPtr(true)}}}},
		},
	}
	fixed := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	opts := DefaultPostureOptions()
	opts.Now = func() time.Time { return fixed }
	report, err := EvaluatePostureContext(context.Background(), partial, opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete || !report.Truncated {
		t.Fatalf("complete=%v truncated=%v", report.Complete, report.Truncated)
	}
	if len(report.Warnings) < 3 {
		t.Fatalf("warnings = %v", report.Warnings)
	}

	optsLimited := opts
	optsLimited.MaxFindings = 1
	limited, err := EvaluatePostureContext(context.Background(), partial, optsLimited)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited.Findings) != 1 || !limited.Truncated || limited.Complete {
		t.Fatalf("finding cap failed: findings=%d truncated=%v complete=%v", len(limited.Findings), limited.Truncated, limited.Complete)
	}

	optsWarn := opts
	optsWarn.MaxWarnings = 1
	warnLimited, err := EvaluatePostureContext(context.Background(), partial, optsWarn)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnLimited.Warnings) > 1 || !warnLimited.Truncated || warnLimited.Complete {
		t.Fatalf("warning cap failed: warnings=%d truncated=%v complete=%v", len(warnLimited.Warnings), warnLimited.Truncated, warnLimited.Complete)
	}

	a := ClusterSnapshot{
		Services: []Service{
			{Name: "b", Namespace: "ns", Type: "NodePort", Selector: map[string]string{"app": "web"}},
			{Name: "a", Namespace: "ns", Type: "LoadBalancer", Selector: map[string]string{"app": "web"}},
		},
		Pods: []Pod{
			{Name: "p2", Namespace: "ns", Labels: map[string]string{"app": "web"}, Volumes: []Volume{{Name: "v2", HostPath: "/etc"}, {Name: "v1", HostPath: "/proc"}}},
			{Name: "p1", Namespace: "ns", Labels: map[string]string{"app": "web"}, Containers: []Container{{Name: "c", HostPorts: []int{9090, 8080}}}},
		},
	}
	b := a
	b.Pods = []Pod{a.Pods[1], a.Pods[0]}
	b.Services = []Service{a.Services[1], a.Services[0]}
	ra, err := EvaluatePostureContext(context.Background(), a, opts)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := EvaluatePostureContext(context.Background(), b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ra.Findings, rb.Findings) {
		t.Fatalf("posture findings not deterministic:\nA=%+v\nB=%+v", ra.Findings, rb.Findings)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := EvaluatePostureContext(ctx, a, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context err = %v", err)
	}
}

func TestPostureDaemonSets(t *testing.T) {
	report := EvaluatePosture(ClusterSnapshot{
		DaemonSets: []DaemonSet{{Name: "agent", Namespace: "kube-system", Privileged: true, HostPID: true, HostNet: true}},
	})
	if len(findingsByRule(report.Findings, "K8S-001")) != 1 || len(findingsByRule(report.Findings, "K8S-002")) != 1 {
		t.Fatalf("daemonset findings = %+v", report.Findings)
	}
}

func auditJSONLine(t *testing.T, event map[string]any) string {
	t.Helper()
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func TestParseAuditLogRulesDedupAndSanitization(t *testing.T) {
	var b strings.Builder
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":                  "a1",
		"stage":                    "RequestReceived",
		"verb":                     "create",
		"requestURI":               "/api/v1/namespaces/prod/pods/web/exec?stderr=1&token=SUPERSECRET",
		"requestReceivedTimestamp": "2024-01-01T00:00:01Z",
		"user":                     map[string]any{"username": "alice", "groups": []string{"devs"}},
		"objectRef":                map[string]any{"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "web"},
		"responseStatus":           map[string]any{"code": 101},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a1",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/prod/pods/web/exec?stderr=1&token=SUPERSECRET",
		"stageTimestamp": "2024-01-01T00:00:02Z",
		"user":           map[string]any{"username": "alice", "groups": []string{"devs"}},
		"objectRef":      map[string]any{"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "web"},
		"responseStatus": map[string]any{"code": 200},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a2",
		"stage":          "ResponseComplete",
		"verb":           "list",
		"requestURI":     "/api/v1/namespaces/prod/secrets?limit=1",
		"stageTimestamp": "2024-01-01T00:00:03Z",
		"user":           map[string]any{"username": "bob"},
		"objectRef":      map[string]any{"resource": "secrets", "namespace": "prod"},
		"responseStatus": map[string]any{"code": 200},
		"responseObject": map[string]any{"data": map[string]any{"password": "RESPONSE_SECRET"}},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a3",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/apis/rbac.authorization.k8s.io/v1/namespaces/prod/rolebindings",
		"stageTimestamp": "2024-01-01T00:00:04Z",
		"user":           map[string]any{"username": "carol"},
		"objectRef":      map[string]any{"resource": "rolebindings", "namespace": "prod", "name": "bind-admin"},
		"responseStatus": map[string]any{"code": 201},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a4",
		"stage":          "ResponseComplete",
		"verb":           "get",
		"requestURI":     "/api/v1/pods",
		"stageTimestamp": "2024-01-01T00:00:05Z",
		"user":           map[string]any{"username": "system:anonymous", "groups": []string{"system:unauthenticated"}},
		"responseStatus": map[string]any{"code": 403},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a5",
		"stage":          "ResponseComplete",
		"verb":           "get",
		"requestURI":     "/healthz?verbose=true",
		"stageTimestamp": "2024-01-01T00:00:06Z",
		"user":           map[string]any{"username": "system:anonymous"},
		"responseStatus": map[string]any{"code": 200},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a6",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/prod/pods",
		"stageTimestamp": "2024-01-01T00:00:07Z",
		"user":           map[string]any{"username": "dave"},
		"objectRef":      map[string]any{"resource": "pods", "namespace": "prod", "name": "bad"},
		"requestObject": map[string]any{
			"spec": map[string]any{
				"hostPID":     true,
				"hostNetwork": true,
				"hostIPC":     true,
				"containers": []map[string]any{{
					"name":            "c",
					"env":             []map[string]any{{"name": "POD_ENV", "value": "POD_ENV_SECRET"}},
					"securityContext": map[string]any{"privileged": true},
				}},
				"volumes": []map[string]any{{"name": "host", "hostPath": map[string]any{"path": "/etc"}}},
			},
		},
		"responseStatus": map[string]any{"code": 201},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a7",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/prod/serviceaccounts/default/token",
		"stageTimestamp": "2024-01-01T00:00:08Z",
		"user":           map[string]any{"username": "eve"},
		"objectRef":      map[string]any{"resource": "serviceaccounts", "subresource": "token", "namespace": "prod", "name": "default"},
		"responseStatus": map[string]any{"code": 201},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a8",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/prod/pods",
		"stageTimestamp": "2024-01-01T00:00:09Z",
		"user":           map[string]any{"username": "frank"},
		"objectRef":      map[string]any{"resource": "pods", "namespace": "prod", "name": "good"},
		"requestObject":  map[string]any{"spec": map[string]any{"containers": []map[string]any{{"name": "c", "image": "nginx"}}}},
		"responseStatus": map[string]any{"code": 201},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "a9",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/prod/pods/web/exec",
		"stageTimestamp": "2024-01-01T00:00:10Z",
		"user":           map[string]any{"username": "system:kube-scheduler"},
		"objectRef":      map[string]any{"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "web"},
		"responseStatus": map[string]any{"code": 101},
	}))

	report, err := ParseAuditLog(strings.NewReader(b.String()), DefaultAuditParseOptions())
	if err != nil {
		t.Fatalf("ParseAuditLog: %v", err)
	}
	if report.LinesScanned != 10 || report.MalformedLines != 0 || report.Truncated {
		t.Fatalf("report counters mismatch: %+v", report)
	}
	gotRules := map[string]int{}
	for _, f := range report.Findings {
		gotRules[f.RuleID]++
	}
	want := map[string]int{
		"K8S-AUDIT-001": 1,
		"K8S-AUDIT-002": 1,
		"K8S-AUDIT-003": 1,
		"K8S-AUDIT-004": 1,
		"K8S-AUDIT-005": 1,
		"K8S-AUDIT-006": 1,
	}
	if !reflect.DeepEqual(gotRules, want) {
		t.Fatalf("rules = %v, want %v; findings=%+v", gotRules, want, report.Findings)
	}
	for _, f := range report.Findings {
		switch f.RuleID {
		case "K8S-AUDIT-001":
			if f.StatusCode != 200 || f.User != "alice" || f.Namespace != "prod" || f.Subresource != "exec" {
				t.Fatalf("dedup did not prefer ResponseComplete: %+v", f)
			}
			if auditEvidenceString(f, "request_uri") != "/api/v1/namespaces/prod/pods/web/exec" {
				t.Fatalf("request_uri not stripped: %q", auditEvidenceString(f, "request_uri"))
			}
			if !f.Timestamp.Equal(time.Date(2024, 1, 1, 0, 0, 2, 0, time.UTC)) {
				t.Fatalf("timestamp = %v", f.Timestamp)
			}
		case "K8S-AUDIT-005":
			if f.Evidence["privileged"] != true || f.Evidence["host_pid"] != true || f.Evidence["host_network"] != true || f.Evidence["host_ipc"] != true {
				t.Fatalf("pod posture evidence mismatch: %+v", f.Evidence)
			}
			paths := f.Evidence["host_paths"].([]string)
			if len(paths) != 1 || paths[0] != "/etc" {
				t.Fatalf("host_paths = %v", paths)
			}
		case "K8S-AUDIT-004":
			if auditEvidenceString(f, "request_uri") != "/api/v1/pods" || f.StatusCode != 403 {
				t.Fatalf("anonymous finding mismatch: %+v", f)
			}
		}
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	out := string(encoded)
	for _, secret := range []string{"SUPERSECRET", "RESPONSE_SECRET", "POD_ENV_SECRET", "requestObject", "responseObject", "headers"} {
		if strings.Contains(out, secret) {
			t.Fatalf("audit output leaked %q: %s", secret, out)
		}
	}

	optsSys := DefaultAuditParseOptions()
	optsSys.IncludeSystemActors = true
	sysReport, err := ParseAuditLog(strings.NewReader(b.String()), optsSys)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(findingsByRuleID(sysReport.Findings, "K8S-AUDIT-001")); got != 2 {
		t.Fatalf("system actor inclusion K8S-AUDIT-001 count = %d, want 2", got)
	}
}

func auditEvidenceString(f AuditFinding, key string) string {
	if f.Evidence == nil {
		return ""
	}
	s, _ := f.Evidence[key].(string)
	return s
}

func findingsByRuleID(findings []AuditFinding, ruleID string) []AuditFinding {
	var out []AuditFinding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestParseAuditLogStagePreferenceAndHealthExclusions(t *testing.T) {
	var b strings.Builder
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "p1",
		"stage":          "RequestReceived",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/ns/pods/p/attach?x=1",
		"stageTimestamp": "2024-01-02T00:00:01Z",
		"user":           map[string]any{"username": "alice"},
		"objectRef":      map[string]any{"resource": "pods", "subresource": "attach", "namespace": "ns", "name": "p"},
		"responseStatus": map[string]any{"code": 0},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "p1",
		"stage":          "Panic",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/ns/pods/p/attach?x=1",
		"stageTimestamp": "2024-01-02T00:00:02Z",
		"user":           map[string]any{"username": "alice"},
		"objectRef":      map[string]any{"resource": "pods", "subresource": "attach", "namespace": "ns", "name": "p"},
		"responseStatus": map[string]any{"code": 500},
	}))
	for i, path := range []string{"/healthz", "/livez", "/readyz", "/version", "/healthz/ping"} {
		b.WriteString(auditJSONLine(t, map[string]any{
			"auditID":        fmt.Sprintf("h%d", i),
			"stage":          "ResponseComplete",
			"verb":           "get",
			"requestURI":     path,
			"stageTimestamp": "2024-01-02T00:00:03Z",
			"user":           map[string]any{"username": "system:anonymous"},
			"responseStatus": map[string]any{"code": 200},
		}))
	}
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "uri-only",
		"stage":          "ResponseComplete",
		"verb":           "list",
		"requestURI":     "/api/v1/namespaces/uri-ns/secrets?watch=true",
		"stageTimestamp": "2024-01-02T00:00:04Z",
		"user":           map[string]any{"username": "bob"},
		"responseStatus": map[string]any{"code": 200},
	}))
	report, err := ParseAuditLog(strings.NewReader(b.String()), DefaultAuditParseOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(findingsByRuleID(report.Findings, "K8S-AUDIT-001")) != 1 {
		t.Fatalf("Panic dedup failed: %+v", report.Findings)
	}
	if f := findingsByRuleID(report.Findings, "K8S-AUDIT-001")[0]; f.StatusCode != 500 {
		t.Fatalf("expected Panic status 500, got %+v", f)
	}
	if len(findingsByRuleID(report.Findings, "K8S-AUDIT-004")) != 0 {
		t.Fatalf("health endpoints flagged: %+v", findingsByRuleID(report.Findings, "K8S-AUDIT-004"))
	}
	sec := findingsByRuleID(report.Findings, "K8S-AUDIT-002")
	if len(sec) != 1 || sec[0].Namespace != "uri-ns" || sec[0].Resource != "secrets" {
		t.Fatalf("URI fallback failed: %+v", sec)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("unexpected findings count %d: %+v", len(report.Findings), report.Findings)
	}
}

func TestParseAuditLogOverlongMalformedAndBounds(t *testing.T) {
	longLine := strings.Repeat("x", 100000)
	valid1 := auditJSONLine(t, map[string]any{
		"auditID": "v1", "stage": "ResponseComplete", "verb": "get", "requestURI": "/api/v1/secrets",
		"stageTimestamp": "2024-01-03T00:00:01Z", "user": map[string]any{"username": "bob"},
		"objectRef": map[string]any{"resource": "secrets"}, "responseStatus": map[string]any{"code": 200},
	})
	valid2 := auditJSONLine(t, map[string]any{
		"auditID": "v2", "stage": "ResponseComplete", "verb": "get", "requestURI": "/api/v1/secrets",
		"stageTimestamp": "2024-01-03T00:00:02Z", "user": map[string]any{"username": "bob"},
		"objectRef": map[string]any{"resource": "secrets"}, "responseStatus": map[string]any{"code": 200},
	})
	opts := DefaultAuditParseOptions()
	opts.MaxLineBytes = 512
	input := valid1 + longLine + "\n" + "{not json}\n" + "\n" + valid2
	report, err := ParseAuditLog(strings.NewReader(input), opts)
	if err != nil {
		t.Fatalf("ParseAuditLog overlong: %v", err)
	}
	if report.LinesScanned != 5 || report.MalformedLines != 2 {
		t.Fatalf("overlong counters: lines=%d malformed=%d", report.LinesScanned, report.MalformedLines)
	}
	if len(findingsByRuleID(report.Findings, "K8S-AUDIT-002")) != 2 {
		t.Fatalf("valid lines after overlong not parsed: %+v", report.Findings)
	}

	t.Run("max bytes", func(t *testing.T) {
		opts := DefaultAuditParseOptions()
		opts.MaxBytes = int64(len(valid1) + 5)
		r, err := ParseAuditLog(strings.NewReader(valid1+valid2), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated || r.LinesScanned != 1 || len(r.Findings) != 1 || len(r.Warnings) == 0 {
			t.Fatalf("max bytes failed: %+v", r)
		}
	})
	t.Run("max bytes exact", func(t *testing.T) {
		opts := DefaultAuditParseOptions()
		opts.MaxBytes = int64(len(valid1))
		r, err := ParseAuditLog(strings.NewReader(valid1), opts)
		if err != nil {
			t.Fatal(err)
		}
		if r.Truncated || r.LinesScanned != 1 || len(r.Findings) != 1 {
			t.Fatalf("exact max bytes failed: %+v", r)
		}
	})
	t.Run("max lines", func(t *testing.T) {
		opts := DefaultAuditParseOptions()
		opts.MaxLines = 2
		r, err := ParseAuditLog(strings.NewReader(valid1+valid2+valid2), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated || r.LinesScanned != 2 || len(r.Findings) != 2 {
			t.Fatalf("max lines failed: %+v", r)
		}
	})
	t.Run("max lines exact", func(t *testing.T) {
		opts := DefaultAuditParseOptions()
		opts.MaxLines = 2
		r, err := ParseAuditLog(strings.NewReader(valid1+valid2), opts)
		if err != nil {
			t.Fatal(err)
		}
		if r.Truncated || r.LinesScanned != 2 {
			t.Fatalf("exact max lines failed: %+v", r)
		}
	})
	t.Run("max events", func(t *testing.T) {
		opts := DefaultAuditParseOptions()
		opts.MaxEvents = 2
		valid3 := strings.Replace(valid2, `"v2"`, `"v3"`, 1)
		r, err := ParseAuditLog(strings.NewReader(valid1+valid2+valid3), opts)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated || len(r.Findings) != 2 {
			t.Fatalf("max events failed: %+v", r)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := ParseAuditLogContext(ctx, strings.NewReader(valid1), DefaultAuditParseOptions()); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled err = %v", err)
		}
	})
	t.Run("nil reader", func(t *testing.T) {
		if _, err := ParseAuditLog(nil, DefaultAuditParseOptions()); err == nil {
			t.Fatal("nil reader accepted")
		}
	})
}

func TestParseAuditLogMalformedStageOnlyAndPodRequestSpec(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"stage":"ResponseComplete"}` + "\n")
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "missing-spec",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/ns/pods",
		"stageTimestamp": "2024-01-05T00:00:01Z",
		"user":           map[string]any{"username": "alice"},
		"objectRef":      map[string]any{"resource": "pods", "namespace": "ns", "name": "p"},
		"requestObject":  map[string]any{"metadata": map[string]any{"name": "p"}},
		"responseStatus": map[string]any{"code": 201},
	}))
	b.WriteString(auditJSONLine(t, map[string]any{
		"auditID":        "null-spec",
		"stage":          "ResponseComplete",
		"verb":           "create",
		"requestURI":     "/api/v1/namespaces/ns/pods",
		"stageTimestamp": "2024-01-05T00:00:02Z",
		"user":           map[string]any{"username": "alice"},
		"objectRef":      map[string]any{"resource": "pods", "namespace": "ns", "name": "p"},
		"requestObject":  map[string]any{"spec": nil},
		"responseStatus": map[string]any{"code": 201},
	}))
	report, err := ParseAuditLog(strings.NewReader(b.String()), DefaultAuditParseOptions())
	if err != nil {
		t.Fatal(err)
	}
	if report.MalformedLines != 3 {
		t.Fatalf("malformed lines = %d, want 3", report.MalformedLines)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected warning for malformed pod requestObject")
	}
	if len(findingsByRuleID(report.Findings, "K8S-AUDIT-005")) != 0 {
		t.Fatalf("malformed pod requestObject produced findings: %+v", report.Findings)
	}
}

func TestParseAuditLogMalformedObjectsAndRequestObject(t *testing.T) {
	valid := auditJSONLine(t, map[string]any{
		"auditID": "v1", "stage": "ResponseComplete", "verb": "get", "requestURI": "/api/v1/secrets",
		"stageTimestamp": "2024-01-04T00:00:01Z", "user": map[string]any{"username": "bob"},
		"objectRef": map[string]any{"resource": "secrets"}, "responseStatus": map[string]any{"code": 200},
	})
	nonEvents := []string{
		"{}\n",
		"[]\n",
		"{\"foo\":\"bar\"}\n",
		"123\n",
		"\"str\"\n",
		"true\n",
		"null\n",
	}
	corruptRequests := []any{"not-an-object", []any{"not", "an", "object"}, true}
	var b strings.Builder
	for _, line := range nonEvents {
		b.WriteString(line)
	}
	for i, reqObj := range corruptRequests {
		b.WriteString(auditJSONLine(t, map[string]any{
			"auditID":        fmt.Sprintf("bad-%d", i),
			"stage":          "ResponseComplete",
			"verb":           "create",
			"requestURI":     "/api/v1/namespaces/prod/pods",
			"stageTimestamp": "2024-01-04T00:00:02Z",
			"user":           map[string]any{"username": "dave"},
			"objectRef":      map[string]any{"resource": "pods", "namespace": "prod", "name": "bad"},
			"requestObject":  reqObj,
			"responseStatus": map[string]any{"code": 201},
		}))
	}
	b.WriteString(valid)
	report, err := ParseAuditLog(strings.NewReader(b.String()), DefaultAuditParseOptions())
	if err != nil {
		t.Fatal(err)
	}
	wantMalformed := len(nonEvents) + len(corruptRequests)
	if report.MalformedLines != wantMalformed {
		t.Fatalf("malformed lines = %d, want %d", report.MalformedLines, wantMalformed)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected warning for malformed requestObject")
	}
	if got := len(findingsByRuleID(report.Findings, "K8S-AUDIT-005")); got != 0 {
		t.Fatalf("malformed pod requestObject produced findings: %d", got)
	}
	if got := len(findingsByRuleID(report.Findings, "K8S-AUDIT-002")); got != 1 {
		t.Fatalf("valid event findings = %d, want 1", got)
	}
}

func TestParseKubeconfigRejectsUnquotedBlankTLSFields(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "blank_ca_data",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\n    certificate-authority-data:\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    token: tok\n",
		},
		{
			name: "blank_ca_path",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\n    certificate-authority:\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    token: tok\n",
		},
		{
			name: "blank_client_cert_data",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    client-certificate-data:\n",
		},
		{
			name: "blank_client_cert_path",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    client-certificate:\n",
		},
		{
			name: "blank_client_key_data",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    client-key-data:\n",
		},
		{
			name: "blank_client_key_path",
			yaml: "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: c\n  cluster:\n    server: https://10.0.0.1:6443\ncontexts:\n- name: prod\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    client-key:\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseKubeconfig([]byte(tc.yaml), KubeconfigOptions{AllowPrivate: true})
			if !errors.Is(err, ErrInvalidKubeconfig) {
				t.Fatalf("ParseKubeconfig(%s) err = %v, want ErrInvalidKubeconfig", tc.name, err)
			}
		})
	}
}
