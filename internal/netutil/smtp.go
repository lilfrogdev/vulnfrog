package netutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const DefaultSMTPPort = "587"

type SMTPMessage struct {
	Host            string
	Port            string
	Username        string
	Password        string
	From            string
	To              []string
	Body            []byte
	RequireStartTLS bool
	Policy          *EgressPolicy
	TLSConfig       *tls.Config
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return true
		}
	}
	return false
}

func ValidateSMTPConfig(host, port, requireStartTLS string) error {
	if host != "" {
		if _, _, err := ValidateSMTPTarget(host, port); err != nil {
			return fmt.Errorf("invalid smtp_host: %w", err)
		}
	} else if port != "" {
		if _, _, err := ValidateSMTPTarget("example.com", port); err != nil {
			return fmt.Errorf("invalid smtp_port: %w", err)
		}
	}
	if requireStartTLS != "" {
		if _, err := ParseRequireStartTLS(requireStartTLS); err != nil {
			return fmt.Errorf("invalid require_starttls: %w", err)
		}
	}
	return nil
}

func ValidateSMTPTarget(host, port string) (normHost, normPort string, err error) {
	if hasControlChar(host) {
		return "", "", errors.New("netutil: invalid smtp host")
	}
	if hasControlChar(port) {
		return "", "", errors.New("netutil: invalid smtp port")
	}
	host = strings.Trim(host, " ")
	if host == "" {
		return "", "", errors.New("netutil: smtp host is required")
	}
	normPort, err = normalizeSMTPPort(port)
	if err != nil {
		return "", "", err
	}
	if hasControlOrSpace(host) {
		return "", "", errors.New("netutil: invalid smtp host")
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@\\") {
		return "", "", errors.New("netutil: invalid smtp host")
	}

	policy := DefaultWebhookEgressPolicy()
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return "", "", errors.New("netutil: invalid smtp host")
		}
		inner := host[1 : len(host)-1]
		if inner == "" || strings.Contains(inner, "%") {
			return "", "", errors.New("netutil: invalid smtp host")
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", "", errors.New("netutil: invalid smtp host")
		}
		addr = addr.Unmap()
		if policy.IsBlockedAddr(addr) {
			return "", "", errors.New("netutil: smtp host is not allowed")
		}
		return addr.String(), normPort, nil
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if strings.Contains(host, "%") || addr.Zone() != "" {
			return "", "", errors.New("netutil: invalid smtp host")
		}
		addr = addr.Unmap()
		if policy.IsBlockedAddr(addr) {
			return "", "", errors.New("netutil: smtp host is not allowed")
		}
		return addr.String(), normPort, nil
	}
	if strings.Contains(host, ":") {
		return "", "", errors.New("netutil: invalid smtp host")
	}
	if IsBlockedMetadataHost(host) {
		return "", "", errors.New("netutil: smtp host is not allowed")
	}

	if !IsValidDNSName(host) {
		return "", "", errors.New("netutil: invalid smtp host")
	}
	return host, normPort, nil
}

func normalizeSMTPPort(port string) (string, error) {
	port = strings.Trim(port, " ")
	if port == "" {
		port = DefaultSMTPPort
	}
	if hasControlOrSpace(port) {
		return "", errors.New("netutil: invalid smtp port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", errors.New("netutil: invalid smtp port")
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("netutil: invalid smtp port")
	}
	return strconv.Itoa(n), nil
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func ParseRequireStartTLS(raw string) (bool, error) {
	if hasControlChar(raw) {
		return false, errors.New("netutil: invalid require_starttls value")
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return false, nil
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return false, errors.New("netutil: invalid require_starttls value")
	}
}

func SendSMTP(ctx context.Context, msg SMTPMessage) error {
	normHost, normPort, err := ValidateSMTPTarget(msg.Host, msg.Port)
	if err != nil {
		return err
	}
	policy := DefaultWebhookEgressPolicy()
	if msg.Policy != nil {
		policy = *msg.Policy
	}
	if ip, ok := ParseAddr(normHost); ok && policy.IsBlockedAddr(ip) {
		return errors.New("netutil: smtp host is not allowed")
	}

	opDeadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(opDeadline) {
		opDeadline = d
	}
	opCtx, cancelOp := context.WithDeadline(ctx, opDeadline)
	defer cancelOp()

	serverName := strings.TrimSuffix(normHost, ".")
	dialCtx, cancelDial := context.WithTimeout(opCtx, 5*time.Second)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := policy.DialContext(dialer)(dialCtx, "tcp", net.JoinHostPort(normHost, normPort))
	cancelDial()
	if err != nil {
		return fmt.Errorf("netutil: smtp dial: %w", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(opDeadline)
	stop := context.AfterFunc(opCtx, func() { _ = conn.Close() })
	defer stop()

	client, err := smtp.NewClient(conn, serverName)
	if err != nil {
		return err
	}
	defer client.Close()

	hasStartTLS, _ := client.Extension("STARTTLS")
	if msg.RequireStartTLS && !hasStartTLS {
		return errors.New("netutil: smtp server does not support STARTTLS")
	}
	if hasStartTLS {
		var tlsCfg *tls.Config
		if msg.TLSConfig == nil {
			tlsCfg = ClientTLSConfig()
		} else {
			tlsCfg = msg.TLSConfig.Clone()
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = serverName
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("netutil: smtp starttls: %w", err)
		}
	}
	if msg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", msg.Username, msg.Password, serverName)); err != nil {
			return fmt.Errorf("netutil: smtp auth: %w", err)
		}
	}
	if err := client.Mail(msg.From); err != nil {
		return fmt.Errorf("netutil: smtp mail from: %w", err)
	}
	for _, rcpt := range msg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("netutil: smtp rcpt to: %w", err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("netutil: smtp data: %w", err)
	}
	if _, err := w.Write(msg.Body); err != nil {
		return fmt.Errorf("netutil: smtp write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("netutil: smtp close body: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("netutil: smtp quit: %w", err)
	}
	return nil
}
