package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const weakRSA1024PKCS8PEM = `-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAN6gQIx42L+IJu1Q
QbYV2jwlroYl5yEqPZXTSwGqwJIAtbLvzSpD32rSncDSrC5fPtvmTnQBlC0jBDCR
qSgrPLkXLQpxCEdSsTrmPjZNOLGqy+vu9KZQAjsVsUPCPMqfxuRWfpu8Mirc/Cu/
iQeUVKYqcX+vCxjEO7pl4Zo5wusTAgMBAAECgYBJMv7WUTvPSiimee+JO8ksYqVu
NVM4O+fQ9g7hBvBXcUVNBvz6CyQQPx0glASKIMYNzr139jbu2mcbwyEP9Jt7kQAp
a8G9fq9FJFKlbMIV3CIfyWm+kp9tamjdtOxbgXGNoyUM7+KCK8vlu5ygD5jj73y0
W1QRF1xNTVlfdeLwSQJBAP4Pa0OjhEG5gebXm/wd2DORPlQuz4zYWqSuAqs1wqo/
n+2jhyA5MBc/qQAmJavTQt3RRdwM94/or4pXys7BV1sCQQDgU2R0XqufI/p2V3n0
01LOqVxbCQiKuIoUl+1nDTQk0pq6hhnClXPmKZmg83A66Cs58VDdiw8r0EHuqc/O
lMCpAkEAn2rHcMrS+3bO1y3ll/6WIk16IdK5s3Qy9HCoBgyW2MNRtAjPil24Gm58
ujY1nyrSI2PkhR6x3OAx/gn2nWPeTwJAO9CgsZLoykdqqpGKuGh85RQtxyxydaLd
Vr5oFBlmNQdfMKs/RS5auB2RlGQ1Ic/0br/U4y4IPpOKcRwgiCIL+QJANq6DQleQ
LAgu6zsL1nB/ltZhaj4GkhwIIxdFgfvOhy74wZRPF0pAPFQ8JNJtPD0kPlIPL/hq
mP8zIpkFW6cMVw==
-----END PRIVATE KEY-----
`

func rsaSigner2048(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA 2048 key: %v", err)
	}
	return key
}

func ecSignerP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	return key
}

func pkcs8PEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func pkcs1PEM(key *rsa.PrivateKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func sec1PEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC SEC1: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func saJSONString(t *testing.T, pemKey, tokenURI string) string {
	t.Helper()
	m := map[string]any{
		"type":           "service_account",
		"project_id":     "test-project-123",
		"private_key_id": "key-123",
		"private_key":    pemKey,
		"client_email":   "test-sa@test-project-123.iam.gserviceaccount.com",
		"token_uri":      tokenURI,
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal SA JSON: %v", err)
	}
	return string(b)
}

type tlsTestServer struct {
	Server *httptest.Server
	Opts   ClientOptions
	mu     sync.Mutex
	counts map[string]int
}

func newTLSTestServer(t *testing.T, handler http.Handler) *tlsTestServer {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	ts := &tlsTestServer{Server: srv, counts: map[string]int{}}
	ts.Opts = ClientOptions{
		rootCAs:            pool,
		Timeout:            10 * time.Second,
		Now:                func() time.Time { return time.Now().UTC() },
		Getenv:             func(string) string { return "" },
		ProjectID:          "test-project-123",
		allowTestEndpoints: true,
		tokenURL:           srv.URL + "/token",
		apiBaseURL:         srv.URL,
	}
	return ts
}

func (ts *tlsTestServer) incr(key string) {
	ts.mu.Lock()
	ts.counts[key]++
	ts.mu.Unlock()
}

func (ts *tlsTestServer) count(key string) int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.counts[key]
}

func (ts *tlsTestServer) client(t *testing.T, extra func(*ClientOptions)) *GCPClient {
	t.Helper()
	opts := ts.Opts
	if extra != nil {
		extra(&opts)
	}
	c, err := NewGCPClient(opts)
	if err != nil {
		t.Fatalf("NewGCPClient: %v", err)
	}
	return c
}

func jsonResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func verifyJWTAssertion(rawJWT, expectedAlg, tokenURL, email string, pubRSA *rsa.PublicKey, pubEC *ecdsa.PublicKey) error {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return fmt.Errorf("JWT parts = %d, want 3", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode JWT header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return fmt.Errorf("parse JWT header: %w", err)
	}
	if header["alg"] != expectedAlg {
		return fmt.Errorf("JWT alg = %v, want %s", header["alg"], expectedAlg)
	}
	if header["typ"] != "JWT" {
		return fmt.Errorf("JWT typ = %v, want JWT", header["typ"])
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode JWT claims: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return fmt.Errorf("parse JWT claims: %w", err)
	}
	if claims["iss"] != email || claims["aud"] != tokenURL {
		return fmt.Errorf("JWT claims iss/aud mismatch: %v / %v (want aud %s)", claims["iss"], claims["aud"], tokenURL)
	}
	iat, iatOK := claims["iat"].(float64)
	exp, expOK := claims["exp"].(float64)
	if !iatOK || !expOK || exp-iat <= 0 || exp-iat > 3600 {
		return fmt.Errorf("JWT iat/exp invalid: %v %v", claims["iat"], claims["exp"])
	}
	scope, _ := claims["scope"].(string)
	if scope == "" || strings.TrimSpace(scope) == "https://www.googleapis.com/auth/cloud-platform" {
		return fmt.Errorf("JWT scope must be read-only, got %q", scope)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("decode JWT signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch expectedAlg {
	case "RS256":
		if err := rsa.VerifyPKCS1v15(pubRSA, crypto.SHA256, digest[:], sig); err != nil {
			return fmt.Errorf("RS256 signature verification failed: %w", err)
		}
	case "ES256":
		if len(sig) != 64 {
			return fmt.Errorf("ES256 signature length = %d, want 64 fixed bytes", len(sig))
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pubEC, digest[:], r, s) {
			return fmt.Errorf("ES256 signature verification failed")
		}
	default:
		return fmt.Errorf("unexpected alg %s", expectedAlg)
	}
	return nil
}
