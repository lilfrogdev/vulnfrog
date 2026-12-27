package k8s

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

// ErrInvalidKubeconfig identifies kubeconfig parse and validation failures.
var ErrInvalidKubeconfig = errors.New("k8s: invalid kubeconfig")

var kubeconfigURLPattern = regexp.MustCompile(`(?i)https?://[^\s"']+`)

func redactKubeconfigURL(raw string) string {
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return ""
	}
	scheme := raw[:idx]
	rest := raw[idx+3:]
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		rest = rest[at+1:]
	}
	return scheme + "://" + rest
}

func redactKubeconfigErrorText(s string) string {
	return kubeconfigURLPattern.ReplaceAllStringFunc(s, redactKubeconfigURL)
}

func wrapInvalidKubeconfig(err error) error {
	if err == nil || errors.Is(err, ErrInvalidKubeconfig) {
		return err
	}
	return fmt.Errorf("%w: %s", ErrInvalidKubeconfig, redactKubeconfigErrorText(err.Error()))
}

func validateKubeconfigTLS(cfg ClientConfig) error {
	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
			return errors.New("kubeconfig certificate-authority is not a valid PEM certificate")
		}
	}
	if len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0 {
		if len(cfg.ClientCertPEM) == 0 || len(cfg.ClientKeyPEM) == 0 {
			return errors.New("kubeconfig client certificate and key must both be provided")
		}
		if _, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM); err != nil {
			return errors.New("kubeconfig client certificate or key is invalid")
		}
	}
	return nil
}

func requireNonEmptyTLSBytes(field string, data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: kubeconfig %s is empty", ErrInvalidKubeconfig, field)
	}
	return data, nil
}

func yamlNodeTLSString(field string, node yaml.Node) (string, bool, error) {
	if node.Kind == 0 {
		return "", false, nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return "", true, fmt.Errorf("%w: kubeconfig %s is empty", ErrInvalidKubeconfig, field)
	}
	var value string
	if err := node.Decode(&value); err != nil {
		return "", true, fmt.Errorf("%w: kubeconfig %s must be a string", ErrInvalidKubeconfig, field)
	}
	if strings.TrimSpace(value) == "" {
		return "", true, fmt.Errorf("%w: kubeconfig %s is empty", ErrInvalidKubeconfig, field)
	}
	return value, true, nil
}

type kubeconfigDocument struct {
	CurrentContext string          `yaml:"current-context"`
	Contexts       []kubeContext   `yaml:"contexts"`
	Clusters       []kubeCluster   `yaml:"clusters"`
	Users          []kubeUserEntry `yaml:"users"`
}

type kubeContext struct {
	Name    string `yaml:"name"`
	Context struct {
		Cluster   string `yaml:"cluster"`
		User      string `yaml:"user"`
		Namespace string `yaml:"namespace"`
	} `yaml:"context"`
}

type kubeCluster struct {
	Name    string `yaml:"name"`
	Cluster struct {
		Server                   string    `yaml:"server"`
		CertificateAuthority     yaml.Node `yaml:"certificate-authority"`
		CertificateAuthorityData yaml.Node `yaml:"certificate-authority-data"`
		InsecureSkipTLSVerify    *bool     `yaml:"insecure-skip-tls-verify"`
	} `yaml:"cluster"`
}

type kubeUserEntry struct {
	Name string `yaml:"name"`
	User struct {
		Token                 string    `yaml:"token"`
		TokenFile             string    `yaml:"tokenFile"`
		ClientCertificate     yaml.Node `yaml:"client-certificate"`
		ClientCertificateData yaml.Node `yaml:"client-certificate-data"`
		ClientKey             yaml.Node `yaml:"client-key"`
		ClientKeyData         yaml.Node `yaml:"client-key-data"`
		Exec                  yaml.Node `yaml:"exec"`
		AuthProvider          yaml.Node `yaml:"auth-provider"`
	} `yaml:"user"`
}

func validateHTTPSURL(policy netutil.EgressPolicy, raw string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("url is required")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x1f || raw[i] == 0x7f || raw[i] == ' ' {
			return nil, errors.New("url must not contain control characters or spaces")
		}
	}
	u, err := policy.ValidateURL(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("url scheme must be https")
	}
	if u.User != nil {
		return nil, errors.New("url must not contain userinfo")
	}
	if u.Opaque != "" {
		return nil, errors.New("url must not be opaque")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, errors.New("url must not contain a query or fragment")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("url must have a host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("url has an empty port")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("url has an invalid port")
		}
	}
	u.Scheme = "https"
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

func policyFromFlags(allowLoopback, allowPrivate bool) netutil.EgressPolicy {
	return netutil.EgressPolicy{
		AllowLoopback:   allowLoopback,
		AllowPrivate:    allowPrivate,
		FollowRedirects: false,
		ProxyFromEnv:    false,
	}
}

func FromInCluster(opts ...InClusterOption) (ClientConfig, error) {
	ic := inClusterConfig{serviceAccountDir: DefaultInClusterSADir}
	for _, opt := range opts {
		if opt != nil {
			opt(&ic)
		}
	}
	host := ic.host
	port := ic.port
	if !ic.envSet {
		host = os.Getenv("KUBERNETES_SERVICE_HOST")
		port = os.Getenv("KUBERNETES_SERVICE_PORT")
	}
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return ClientConfig{}, errors.New("in-cluster config: service host is empty")
	}
	if strings.ContainsAny(host, "/\\?#@ \t\r\n") || strings.Contains(host, "://") {
		return ClientConfig{}, errors.New("in-cluster config: invalid service host")
	}
	host = strings.Trim(host, "[]")
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return ClientConfig{}, errors.New("in-cluster config: invalid service port")
	}
	if strings.TrimSpace(ic.serviceAccountDir) == "" {
		return ClientConfig{}, errors.New("in-cluster config: service account directory is required")
	}
	rawServer := "https://" + net.JoinHostPort(host, strconv.Itoa(portNum))
	if _, err := validateHTTPSURL(policyFromFlags(true, true), rawServer); err != nil {
		return ClientConfig{}, fmt.Errorf("in-cluster config: %w", err)
	}

	root, err := os.OpenRoot(ic.serviceAccountDir)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("in-cluster config: open service account directory: %w", err)
	}
	defer root.Close()

	tokenBytes, err := readRootFile(root, "token", maxTokenFileBytes, true)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("in-cluster config: read token: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return ClientConfig{}, errors.New("in-cluster config: token is empty")
	}
	if strings.ContainsAny(token, "\r\n") {
		return ClientConfig{}, errors.New("in-cluster config: token contains newline")
	}
	caBytes, err := readRootFile(root, "ca.crt", maxCertFileBytes, false)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("in-cluster config: read ca.crt: %w", err)
	}

	return ClientConfig{
		APIServer:     rawServer,
		BearerToken:   token,
		CACertPEM:     caBytes,
		AllowLoopback: true,
		AllowPrivate:  true,
	}, nil
}

func LoadKubeconfigFile(path, contextName string) (cfg ClientConfig, err error) {
	defer func() { err = wrapInvalidKubeconfig(err) }()
	if strings.TrimSpace(path) == "" {
		return ClientConfig{}, errors.New("kubeconfig path is required")
	}
	clean := filepath.Clean(path)
	if strings.ContainsAny(clean, "\x00\r\n") {
		return ClientConfig{}, errors.New("kubeconfig path contains control characters")
	}
	f, err := os.Open(clean)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("open kubeconfig: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return ClientConfig{}, fmt.Errorf("stat kubeconfig: %w", err)
	}
	if !info.Mode().IsRegular() {
		return ClientConfig{}, errors.New("kubeconfig must be a regular file")
	}
	if info.Size() > maxKubeconfigBytes {
		return ClientConfig{}, errors.New("kubeconfig exceeds maximum size")
	}
	data, err := readBounded(f, maxKubeconfigBytes)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("read kubeconfig: %w", err)
	}
	return ParseKubeconfig(data, KubeconfigOptions{
		ContextName:        contextName,
		BaseDir:            filepath.Dir(clean),
		AllowAbsoluteFiles: true,
		AllowLoopback:      true,
		AllowPrivate:       true,
	})
}

func ParseKubeconfig(data []byte, opts KubeconfigOptions) (cfg ClientConfig, err error) {
	defer func() { err = wrapInvalidKubeconfig(err) }()
	if len(data) == 0 {
		return ClientConfig{}, errors.New("kubeconfig is empty")
	}
	if int64(len(data)) > maxKubeconfigBytes {
		return ClientConfig{}, errors.New("kubeconfig exceeds maximum size")
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc kubeconfigDocument
	if err := dec.Decode(&doc); err != nil {
		return ClientConfig{}, errors.New("parse kubeconfig: malformed YAML")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return ClientConfig{}, errors.New("kubeconfig must contain a single YAML document")
		}
		return ClientConfig{}, errors.New("parse kubeconfig trailing document: invalid YAML")
	}

	contextName := strings.TrimSpace(opts.ContextName)
	if contextName == "" {
		contextName = strings.TrimSpace(doc.CurrentContext)
	}
	if contextName == "" {
		if len(doc.Contexts) == 1 {
			contextName = doc.Contexts[0].Name
		} else {
			return ClientConfig{}, errors.New("kubeconfig current-context is empty")
		}
	}
	var chosenContext *kubeContext
	for i := range doc.Contexts {
		if doc.Contexts[i].Name == contextName {
			chosenContext = &doc.Contexts[i]
			break
		}
	}
	if chosenContext == nil {
		return ClientConfig{}, fmt.Errorf("kubeconfig context %q not found", contextName)
	}
	clusterName := strings.TrimSpace(chosenContext.Context.Cluster)
	if clusterName == "" {
		return ClientConfig{}, errors.New("kubeconfig context has no cluster")
	}
	var chosenCluster *kubeCluster
	for i := range doc.Clusters {
		if doc.Clusters[i].Name == clusterName {
			chosenCluster = &doc.Clusters[i]
			break
		}
	}
	if chosenCluster == nil {
		return ClientConfig{}, fmt.Errorf("kubeconfig cluster %q not found", clusterName)
	}
	cluster := chosenCluster.Cluster
	if cluster.InsecureSkipTLSVerify != nil && *cluster.InsecureSkipTLSVerify {
		return ClientConfig{}, errors.New("kubeconfig: insecure-skip-tls-verify is not allowed")
	}
	rawServer := strings.TrimSpace(cluster.Server)
	if rawServer == "" {
		return ClientConfig{}, errors.New("kubeconfig cluster has no server")
	}
	if strings.ContainsAny(rawServer, "\x00\r\n") {
		return ClientConfig{}, errors.New("kubeconfig server contains control characters")
	}
	policy := policyFromFlags(opts.AllowLoopback, opts.AllowPrivate)
	serverURL, err := validateHTTPSURL(policy, rawServer)
	if err != nil {
		return ClientConfig{}, fmt.Errorf("kubeconfig server: %w", netutil.RedactURLError(err))
	}
	server := serverURL.Scheme + "://" + serverURL.Host + serverURL.Path

	cfg = ClientConfig{
		ClusterName:   contextName,
		APIServer:     server,
		TLSMinVersion: opts.TLSMinVersion,
		AllowLoopback: opts.AllowLoopback,
		AllowPrivate:  opts.AllowPrivate,
	}

	if cluster.CertificateAuthority.Kind != 0 && cluster.CertificateAuthorityData.Kind != 0 {
		return ClientConfig{}, errors.New("kubeconfig cluster specifies both certificate-authority and certificate-authority-data")
	}
	caDataVal, hasCAData, err := yamlNodeTLSString("certificate-authority-data", cluster.CertificateAuthorityData)
	if err != nil {
		return ClientConfig{}, err
	}
	caPathVal, hasCAPath, err := yamlNodeTLSString("certificate-authority", cluster.CertificateAuthority)
	if err != nil {
		return ClientConfig{}, err
	}
	switch {
	case hasCAData:
		ca, err := decodeBase64Field(caDataVal, "certificate-authority-data")
		if err != nil {
			return ClientConfig{}, err
		}
		ca, err = requireNonEmptyTLSBytes("certificate-authority-data", ca)
		if err != nil {
			return ClientConfig{}, err
		}
		cfg.CACertPEM = ca
	case hasCAPath:
		ca, err := readReferencedFile(opts, caPathVal, maxCertFileBytes)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("kubeconfig certificate-authority: %w", err)
		}
		ca, err = requireNonEmptyTLSBytes("certificate-authority", ca)
		if err != nil {
			return ClientConfig{}, err
		}
		cfg.CACertPEM = ca
	}

	userName := strings.TrimSpace(chosenContext.Context.User)
	if userName != "" {
		var chosenUser *kubeUserEntry
		for i := range doc.Users {
			if doc.Users[i].Name == userName {
				chosenUser = &doc.Users[i]
				break
			}
		}
		if chosenUser == nil {
			return ClientConfig{}, fmt.Errorf("kubeconfig user %q not found", userName)
		}
		u := chosenUser.User
		if u.Exec.Kind != 0 {
			return ClientConfig{}, errors.New("kubeconfig: exec credential plugins are not allowed")
		}
		if u.AuthProvider.Kind != 0 {
			return ClientConfig{}, errors.New("kubeconfig: auth-provider plugins are not allowed")
		}
		if u.Token != "" && u.TokenFile != "" {
			return ClientConfig{}, errors.New("kubeconfig user specifies both token and tokenFile")
		}
		token := u.Token
		if u.TokenFile != "" {
			b, err := readReferencedFile(opts, u.TokenFile, maxTokenFileBytes)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("kubeconfig tokenFile: %w", err)
			}
			token = strings.TrimSpace(string(b))
		} else if token != "" {
			token = strings.TrimSpace(token)
		}
		if strings.ContainsAny(token, "\r\n") {
			return ClientConfig{}, errors.New("kubeconfig token contains newline")
		}
		cfg.BearerToken = token

		if u.ClientCertificate.Kind != 0 && u.ClientCertificateData.Kind != 0 {
			return ClientConfig{}, errors.New("kubeconfig user specifies both client-certificate and client-certificate-data")
		}
		if u.ClientKey.Kind != 0 && u.ClientKeyData.Kind != 0 {
			return ClientConfig{}, errors.New("kubeconfig user specifies both client-key and client-key-data")
		}
		certDataVal, hasCertData, err := yamlNodeTLSString("client-certificate-data", u.ClientCertificateData)
		if err != nil {
			return ClientConfig{}, err
		}
		certPathVal, hasCertPath, err := yamlNodeTLSString("client-certificate", u.ClientCertificate)
		if err != nil {
			return ClientConfig{}, err
		}
		keyDataVal, hasKeyData, err := yamlNodeTLSString("client-key-data", u.ClientKeyData)
		if err != nil {
			return ClientConfig{}, err
		}
		keyPathVal, hasKeyPath, err := yamlNodeTLSString("client-key", u.ClientKey)
		if err != nil {
			return ClientConfig{}, err
		}
		switch {
		case hasCertData:
			b, err := decodeBase64Field(certDataVal, "client-certificate-data")
			if err != nil {
				return ClientConfig{}, err
			}
			b, err = requireNonEmptyTLSBytes("client-certificate-data", b)
			if err != nil {
				return ClientConfig{}, err
			}
			cfg.ClientCertPEM = b
		case hasCertPath:
			b, err := readReferencedFile(opts, certPathVal, maxCertFileBytes)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("kubeconfig client-certificate: %w", err)
			}
			b, err = requireNonEmptyTLSBytes("client-certificate", b)
			if err != nil {
				return ClientConfig{}, err
			}
			cfg.ClientCertPEM = b
		}
		switch {
		case hasKeyData:
			b, err := decodeBase64Field(keyDataVal, "client-key-data")
			if err != nil {
				return ClientConfig{}, err
			}
			b, err = requireNonEmptyTLSBytes("client-key-data", b)
			if err != nil {
				return ClientConfig{}, err
			}
			cfg.ClientKeyPEM = b
		case hasKeyPath:
			b, err := readReferencedFile(opts, keyPathVal, maxCertFileBytes)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("kubeconfig client-key: %w", err)
			}
			b, err = requireNonEmptyTLSBytes("client-key", b)
			if err != nil {
				return ClientConfig{}, err
			}
			cfg.ClientKeyPEM = b
		}
		if (len(cfg.ClientCertPEM) > 0) != (len(cfg.ClientKeyPEM) > 0) {
			return ClientConfig{}, errors.New("kubeconfig client certificate and key must both be provided")
		}
	}
	if err := validateKubeconfigTLS(cfg); err != nil {
		return ClientConfig{}, err
	}
	return cfg, nil
}

func decodeBase64Field(raw, field string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxBase64RawBytes {
		return nil, fmt.Errorf("kubeconfig %s exceeds maximum encoded size", field)
	}
	clean := strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t', ' ':
			return -1
		default:
			return r
		}
	}, trimmed)
	if clean == "" {
		return nil, fmt.Errorf("kubeconfig %s is empty", field)
	}
	decoded, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "="))
	}
	if err != nil {
		return nil, fmt.Errorf("kubeconfig %s is not valid base64", field)
	}
	if len(decoded) > maxBase64DecodedBytes {
		return nil, fmt.Errorf("kubeconfig %s exceeds maximum decoded size", field)
	}
	return decoded, nil
}

func readReferencedFile(opts KubeconfigOptions, raw string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("file path is empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x1f || raw[i] == 0x7f {
			return nil, errors.New("file path contains control characters")
		}
	}
	if strings.ContainsAny(raw, "\x00") {
		return nil, errors.New("file path contains control characters")
	}
	cleaned := filepath.Clean(raw)
	if hasTraversal(raw) || hasTraversal(cleaned) {
		return nil, errors.New("file path must not contain '..'")
	}
	if filepath.IsAbs(raw) {
		if !opts.AllowAbsoluteFiles {
			return nil, errors.New("absolute file path is not allowed")
		}
		f, err := os.Open(cleaned)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("referenced file must be a regular file")
		}
		if info.Size() > maxBytes {
			return nil, errors.New("referenced file exceeds maximum size")
		}
		return readBounded(f, maxBytes)
	}
	if strings.TrimSpace(opts.BaseDir) == "" {
		return nil, errors.New("base directory is required for relative file path")
	}
	root, err := os.OpenRoot(opts.BaseDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRootFile(root, cleaned, maxBytes, true)
}

func hasTraversal(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func readRootFile(root *os.Root, name string, maxBytes int64, required bool) ([]byte, error) {
	if name == "" || filepath.IsAbs(name) || hasTraversal(name) {
		return nil, errors.New("invalid relative file name")
	}
	f, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("referenced file must be a regular file")
	}
	if info.Size() > maxBytes {
		return nil, errors.New("referenced file exceeds maximum size")
	}
	return readBounded(f, maxBytes)
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("file exceeds maximum size")
	}
	return data, nil
}
