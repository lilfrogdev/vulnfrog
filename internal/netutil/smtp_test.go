package netutil

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateSMTPTarget(t *testing.T) {
	valid := []struct {
		host, port         string
		wantHost, wantPort string
	}{
		{"smtp.example.com", "", "smtp.example.com", "587"},
		{"  SMTP.Example.com  ", " 2525 ", "SMTP.Example.com", "2525"},
		{"smtp.example.com.", "", "smtp.example.com.", "587"},
		{"a-b.example.com", "1", "a-b.example.com", "1"},
		{"a.example.com", "65535", "a.example.com", "65535"},
		{"127.0.0.1", "25", "127.0.0.1", "25"},
		{"10.0.0.5", "", "10.0.0.5", "587"},
		{"[::1]", "2525", "::1", "2525"},
		{"::1", "", "::1", "587"},
		{"[fd00::1]", "465", "fd00::1", "465"},
		{"::ffff:127.0.0.1", "", "127.0.0.1", "587"},
	}
	for _, tc := range valid {
		gotHost, gotPort, err := ValidateSMTPTarget(tc.host, tc.port)
		if err != nil {
			t.Errorf("ValidateSMTPTarget(%q, %q) error: %v", tc.host, tc.port, err)
			continue
		}
		if gotHost != tc.wantHost || gotPort != tc.wantPort {
			t.Errorf("ValidateSMTPTarget(%q, %q) = (%q, %q), want (%q, %q)", tc.host, tc.port, gotHost, gotPort, tc.wantHost, tc.wantPort)
		}
	}

	invalid := []struct{ host, port string }{
		{"", "25"},
		{"   ", "25"},
		{"http://smtp.example.com", "25"},
		{"smtp.example.com/path", "25"},
		{"smtp.example.com?x=1", "25"},
		{"smtp.example.com#frag", "25"},
		{"user@smtp.example.com", "25"},
		{`smtp\example.com`, "25"},
		{"smtp.example.com\r\n", "25"},
		{"smtp example.com", "25"},
		{"smtp.example.com\t", "25"},
		{"smtp.example.com:587", "25"},
		{"localhost:25", "25"},
		{"[::1]:587", "25"},
		{"[::1", "25"},
		{"::1]", "25"},
		{"[127.0.0.1]", "25"},
		{"fe80::1%eth0", "25"},
		{"[fe80::1%25eth0]", "25"},
		{"smtp..example.com", "25"},
		{"smtp.example.com..", "25"},
		{".", "25"},
		{"-smtp.example.com", "25"},
		{"smtp-.example.com", "25"},
		{strings.Repeat("a", 64) + ".example.com", "25"},
		{strings.Repeat("a.", 127) + "com", "25"},
		{"metadata.google.internal", "25"},
		{"sub.metadata.goog", "25"},
		{"metadata.tencentyun.com", "25"},
		{"instance-data", "25"},
		{"metadata", "25"},
		{"169.254.169.254", "25"},
		{"100.100.100.200", "25"},
		{"192.0.0.192", "25"},
		{"168.63.129.16", "25"},
		{"[fd00:ec2::254]", "25"},
		{"fe80::1", "25"},
		{"[fe80::1]", "25"},
		{"0.0.0.0", "25"},
		{"::", "25"},
		{"224.0.0.1", "25"},
		{"255.255.255.255", "25"},
		{"64:ff9b::a9fe:a9fe", "25"},
		{"smtp.example.com", "0"},
		{"smtp.example.com", "65536"},
		{"smtp.example.com", "-1"},
		{"smtp.example.com", "abc"},
		{"smtp.example.com", "+25"},
		{"smtp.example.com", "25 25"},
		{"smtp.example.com", "587\n"},
		{"smtp.example.com", "587\r\n"},
		{"smtp.example.com", "25.5"},
		{"smtp.example.com", "0x19"},
		{"smtp.example.com", "999999999999999999999999"},
	}
	for _, tc := range invalid {
		if gotHost, gotPort, err := ValidateSMTPTarget(tc.host, tc.port); err == nil {
			t.Errorf("ValidateSMTPTarget(%q, %q) = (%q, %q), nil error; want rejection", tc.host, tc.port, gotHost, gotPort)
		}
	}
}

func TestParseRequireStartTLS(t *testing.T) {
	truthy := []string{"true", " TRUE ", "1", "yes", "Yes"}
	for _, raw := range truthy {
		got, err := ParseRequireStartTLS(raw)
		if err != nil || !got {
			t.Errorf("ParseRequireStartTLS(%q) = (%v, %v), want (true, nil)", raw, got, err)
		}
	}
	falsy := []string{"", "  ", "false", " FALSE ", "0", "no", "NO"}
	for _, raw := range falsy {
		got, err := ParseRequireStartTLS(raw)
		if err != nil || got {
			t.Errorf("ParseRequireStartTLS(%q) = (%v, %v), want (false, nil)", raw, got, err)
		}
	}
	for _, raw := range []string{"maybe", "2", "on", "off", "t", "f", "true\r\n", "\ttrue", "true\n"} {
		if got, err := ParseRequireStartTLS(raw); err == nil {
			t.Errorf("ParseRequireStartTLS(%q) = (%v, nil), want error", raw, got)
		}
	}
}

func TestValidateSMTPConfigRejectsRawControlCharacters(t *testing.T) {
	if err := ValidateSMTPConfig("smtp.example.com", "587", "true"); err != nil {
		t.Fatalf("ValidateSMTPConfig valid config error: %v", err)
	}
	cases := []struct {
		name            string
		host, port, tls string
	}{
		{"control host", "smtp.example.com\r\n", "587", "true"},
		{"leading tab host", "\tsmtp.example.com", "587", "true"},
		{"control port", "smtp.example.com", "587\n", "true"},
		{"control starttls", "smtp.example.com", "587", "true\r\n"},
		{"control port only", "", "587\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSMTPConfig(tc.host, tc.port, tc.tls); err == nil {
				t.Fatalf("ValidateSMTPConfig(%q, %q, %q) = nil, want error", tc.host, tc.port, tc.tls)
			}
		})
	}
}

type smtpMock struct {
	ln                net.Listener
	cert              *tls.Certificate
	advertiseStartTLS bool

	mu    sync.Mutex
	cmds  []string
	sni   string
	body  string
	conns map[net.Conn]struct{}

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func startSMTPMock(t *testing.T, advertiseStartTLS bool, cert *tls.Certificate) *smtpMock {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	m := &smtpMock{
		ln:                ln,
		cert:              cert,
		advertiseStartTLS: advertiseStartTLS,
		conns:             make(map[net.Conn]struct{}),
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			m.conns[c] = struct{}{}
			m.mu.Unlock()
			m.wg.Add(1)
			go func() {
				defer m.wg.Done()
				defer func() {
					m.mu.Lock()
					delete(m.conns, c)
					m.mu.Unlock()
					_ = c.Close()
				}()
				m.serveConn(c)
			}()
		}
	}()
	t.Cleanup(m.Close)
	return m
}

func (m *smtpMock) Close() {
	m.closeOnce.Do(func() {
		_ = m.ln.Close()
		m.mu.Lock()
		for c := range m.conns {
			_ = c.Close()
		}
		m.mu.Unlock()
		m.wg.Wait()
	})
}

func (m *smtpMock) port(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(m.ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener addr: %v", err)
	}
	return port
}

func (m *smtpMock) record(line string) {
	m.mu.Lock()
	m.cmds = append(m.cmds, line)
	m.mu.Unlock()
}

func (m *smtpMock) hasCmd(prefix string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix = strings.ToUpper(prefix)
	for _, cmd := range m.cmds {
		if strings.HasPrefix(strings.ToUpper(cmd), prefix) {
			return true
		}
	}
	return false
}

func (m *smtpMock) serverName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sni
}

func (m *smtpMock) messageBody() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.body
}

func (m *smtpMock) serveConn(base net.Conn) {
	c := base
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	write := func(s string) error {
		if _, err := rw.WriteString(s); err != nil {
			return err
		}
		return rw.Flush()
	}
	if err := write("220 mock ESMTP\r\n"); err != nil {
		return
	}
	tlsActive := false
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		m.record(trimmed)
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"):
			lines := []string{"250-mock"}
			if m.advertiseStartTLS && !tlsActive {
				lines = append(lines, "250-STARTTLS")
			}
			lines = append(lines, "250 AUTH PLAIN")
			if err := write(strings.Join(lines, "\r\n") + "\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "HELO"):
			if err := write("250 mock\r\n"); err != nil {
				return
			}
		case upper == "STARTTLS":
			if err := write("220 Ready to start TLS\r\n"); err != nil {
				return
			}
			if m.cert == nil {
				return
			}
			cfg := ServerTLSConfig()
			cfg.Certificates = []tls.Certificate{*m.cert}
			tc := tls.Server(base, cfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			m.mu.Lock()
			m.sni = tc.ConnectionState().ServerName
			m.mu.Unlock()
			c = tc
			rw = bufio.NewReadWriter(bufio.NewReader(tc), bufio.NewWriter(tc))
			tlsActive = true
		case strings.HasPrefix(upper, "AUTH"):
			if err := write("235 2.7.0 Authentication successful\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "MAIL FROM"):
			if err := write("250 OK\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "RCPT TO"):
			if err := write("250 OK\r\n"); err != nil {
				return
			}
		case upper == "DATA":
			if err := write("354 End data with <CR><LF>.<CR><LF>\r\n"); err != nil {
				return
			}
			var b strings.Builder
			for {
				l, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			m.body = b.String()
			m.mu.Unlock()
			if err := write("250 OK\r\n"); err != nil {
				return
			}
		case upper == "QUIT":
			_ = write("221 Bye\r\n")
			return
		default:
			if err := write("250 OK\r\n"); err != nil {
				return
			}
		}
	}
}

func newSMTPTestCert(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	return newSMTPTestCertFor(t, "localhost")
}

func newSMTPTestCertFor(t *testing.T, dnsNames ...string) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestSendSMTPPlainRelay(t *testing.T) {
	mock := startSMTPMock(t, false, nil)
	err := SendSMTP(context.Background(), SMTPMessage{
		Host:     "127.0.0.1",
		Port:     mock.port(t),
		Username: "user",
		Password: "pass",
		From:     "from@example.com",
		To:       []string{"to@example.com", "cc@example.com"},
		Body:     []byte("Subject: alert\r\n\r\nhello\r\n"),
	})
	if err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	for _, cmd := range []string{"EHLO", "AUTH PLAIN", "MAIL FROM", "RCPT TO", "DATA", "QUIT"} {
		if !mock.hasCmd(cmd) {
			t.Errorf("mock server did not receive %s", cmd)
		}
	}
	if body := mock.messageBody(); !strings.Contains(body, "Subject: alert") || !strings.Contains(body, "hello") {
		t.Errorf("message body = %q", body)
	}
}

func TestSendSMTPRequiresStartTLSBeforeAuth(t *testing.T) {
	mock := startSMTPMock(t, false, nil)
	err := SendSMTP(context.Background(), SMTPMessage{
		Host:            "127.0.0.1",
		Port:            mock.port(t),
		Username:        "user",
		Password:        "pass",
		From:            "from@example.com",
		To:              []string{"to@example.com"},
		Body:            []byte("Subject: alert\r\n\r\nhello\r\n"),
		RequireStartTLS: true,
	})
	if err == nil {
		t.Fatal("SendSMTP succeeded without STARTTLS, want error")
	}
	if !strings.Contains(strings.ToUpper(err.Error()), "STARTTLS") {
		t.Errorf("error = %q, want STARTTLS mention", err)
	}
	for _, cmd := range []string{"AUTH", "MAIL FROM", "RCPT TO", "DATA"} {
		if mock.hasCmd(cmd) {
			t.Errorf("mock server received %s before STARTTLS requirement was enforced", cmd)
		}
	}
}

func TestSendSMTPStartTLSVerificationFailureBlocksAuth(t *testing.T) {
	cert, _ := newSMTPTestCert(t)
	mock := startSMTPMock(t, true, cert)
	err := SendSMTP(context.Background(), SMTPMessage{
		Host:            "127.0.0.1",
		Port:            mock.port(t),
		Username:        "user",
		Password:        "pass",
		From:            "from@example.com",
		To:              []string{"to@example.com"},
		Body:            []byte("Subject: alert\r\n\r\nhello\r\n"),
		RequireStartTLS: true,
	})
	if err == nil {
		t.Fatal("SendSMTP succeeded with untrusted STARTTLS certificate, want error")
	}
	if !mock.hasCmd("STARTTLS") {
		t.Error("mock server did not receive STARTTLS")
	}
	for _, cmd := range []string{"AUTH", "MAIL FROM", "RCPT TO", "DATA"} {
		if mock.hasCmd(cmd) {
			t.Errorf("mock server received %s after failed STARTTLS", cmd)
		}
	}
}

func TestSendSMTPStartTLSSuccessPreservesHostname(t *testing.T) {
	cert, roots := newSMTPTestCert(t)
	mock := startSMTPMock(t, true, cert)
	tlsCfg := ClientTLSConfig()
	tlsCfg.RootCAs = roots
	err := SendSMTP(context.Background(), SMTPMessage{
		Host:            "localhost",
		Port:            mock.port(t),
		Username:        "user",
		Password:        "pass",
		From:            "from@example.com",
		To:              []string{"to@example.com"},
		Body:            []byte("Subject: secure\r\n\r\nhello\r\n"),
		RequireStartTLS: true,
		TLSConfig:       tlsCfg,
	})
	if err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	if got := mock.serverName(); got != "localhost" {
		t.Errorf("TLS ServerName = %q, want %q", got, "localhost")
	}
	for _, cmd := range []string{"STARTTLS", "AUTH PLAIN", "MAIL FROM", "DATA", "QUIT"} {
		if !mock.hasCmd(cmd) {
			t.Errorf("mock server did not receive %s", cmd)
		}
	}
	if body := mock.messageBody(); !strings.Contains(body, "Subject: secure") {
		t.Errorf("message body = %q", body)
	}
}

func TestSendSMTPFailsOverAcrossCandidateIPsWithinBudget(t *testing.T) {
	origLookup, origDial := lookupIPAddr, dialRaw
	t.Cleanup(func() {
		lookupIPAddr = origLookup
		dialRaw = origDial
	})

	mock := startSMTPMock(t, false, nil)
	stalled := 0
	lookupIPAddr = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("127.0.0.2")},
			{IP: net.ParseIP("127.0.0.1")},
		}, nil
	}
	dialRaw = func(ctx context.Context, dialer *net.Dialer, network, target string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		if host == "127.0.0.2" {
			stalled++
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return origDial(ctx, dialer, network, target)
	}

	const budget = 800 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	err := SendSMTP(ctx, SMTPMessage{
		Host: "dualstack.example.com",
		Port: mock.port(t),
		From: "from@example.com",
		To:   []string{"to@example.com"},
		Body: []byte("Subject: failover\r\n\r\nhello\r\n"),
	})
	if err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	if stalled != 1 {
		t.Errorf("stalled first candidate %d times, want 1", stalled)
	}
	if elapsed := time.Since(start); elapsed >= budget {
		t.Errorf("SendSMTP took %v, want failover before %v budget", elapsed, budget)
	}
	if body := mock.messageBody(); !strings.Contains(body, "Subject: failover") {
		t.Errorf("message body = %q", body)
	}
}

func TestSendSMTPPreservesTrailingDotForDNSLookup(t *testing.T) {
	origLookup := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = origLookup })

	cert, roots := newSMTPTestCertFor(t, "smtp.example.com")
	mock := startSMTPMock(t, true, cert)
	var lookedUpHost string
	lookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		lookedUpHost = host
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}

	tlsCfg := ClientTLSConfig()
	tlsCfg.RootCAs = roots
	err := SendSMTP(context.Background(), SMTPMessage{
		Host:            "smtp.example.com.",
		Port:            mock.port(t),
		Username:        "user",
		Password:        "pass",
		From:            "from@example.com",
		To:              []string{"to@example.com"},
		Body:            []byte("Subject: fqdn\r\n\r\nhello\r\n"),
		RequireStartTLS: true,
		TLSConfig:       tlsCfg,
	})
	if err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	if lookedUpHost != "smtp.example.com." {
		t.Errorf("DNS lookup host = %q, want %q", lookedUpHost, "smtp.example.com.")
	}
	if got := mock.serverName(); got != "smtp.example.com" {
		t.Errorf("TLS ServerName = %q, want %q", got, "smtp.example.com")
	}
	if body := mock.messageBody(); !strings.Contains(body, "Subject: fqdn") {
		t.Errorf("message body = %q", body)
	}
}

func TestSendSMTPBlocksMetadataTargets(t *testing.T) {
	for _, host := range []string{
		"169.254.169.254",
		"metadata.google.internal",
		"100.100.100.200",
		"[fd00:ec2::254]",
	} {
		err := SendSMTP(context.Background(), SMTPMessage{
			Host: host,
			Port: "25",
			From: "from@example.com",
			To:   []string{"to@example.com"},
			Body: []byte("Subject: alert\r\n\r\nhello\r\n"),
		})
		if err == nil {
			t.Errorf("SendSMTP(%q) succeeded, want blocked error", host)
		}
	}
}

func startStallTCPServer(t *testing.T) (string, string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func() {
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	return host, port, accepted
}

func TestSendSMTPContextBoundsOperation(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		host, port, _ := startStallTCPServer(t)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := SendSMTP(ctx, SMTPMessage{
			Host: host,
			Port: port,
			From: "from@example.com",
			To:   []string{"to@example.com"},
			Body: []byte("Subject: alert\r\n\r\nhello\r\n"),
		})
		if err == nil {
			t.Fatal("SendSMTP succeeded against stalled server, want deadline error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("SendSMTP took %v, want prompt return near 100ms deadline", elapsed)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		host, port, accepted := startStallTCPServer(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- SendSMTP(ctx, SMTPMessage{
				Host: host,
				Port: port,
				From: "from@example.com",
				To:   []string{"to@example.com"},
				Body: []byte("Subject: alert\r\n\r\nhello\r\n"),
			})
		}()
		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("mock server never accepted connection")
		}
		cancel()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("SendSMTP succeeded after context cancellation, want error")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("SendSMTP did not return promptly after context cancellation")
		}
	})

	t.Run("already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := SendSMTP(ctx, SMTPMessage{
			Host: "127.0.0.1",
			Port: "25",
			From: "from@example.com",
			To:   []string{"to@example.com"},
		}); err == nil {
			t.Fatal("SendSMTP succeeded with canceled context, want error")
		}
	})
}

func TestSMTPValidationErrorsDoNotDiscloseCredentials(t *testing.T) {
	cases := []struct {
		host     string
		port     string
		startTLS string
		secret   string
	}{
		{"alice:supersecret@smtp.example.com", "587", "", "supersecret"},
		{"smtp.example.com", "secretport", "", "secretport"},
		{"smtp.example.com", "587", "secretflag", "secretflag"},
		{"alice:ctrlsecret@smtp.example.com\r\n", "587", "", "ctrlsecret"},
	}
	for _, tc := range cases {
		err := ValidateSMTPConfig(tc.host, tc.port, tc.startTLS)
		if err == nil {
			t.Fatalf("ValidateSMTPConfig(%q, %q, %q) = nil, want error", tc.host, tc.port, tc.startTLS)
		}
		if strings.Contains(err.Error(), tc.secret) {
			t.Errorf("ValidateSMTPConfig error leaked %q: %v", tc.secret, err)
		}
	}
}
