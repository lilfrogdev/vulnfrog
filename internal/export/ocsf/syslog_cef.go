package ocsf

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	syslogFacilityDefault = 1
	syslogFrameDeadline   = 10 * time.Second
	cefDeviceVendor       = "Vulnfrog"
	cefDeviceProduct      = "Vulnfrog"
)

type cefField struct {
	key   string
	value string
}

func parseSyslogFrameConfig(cfg map[string]string) (string, int, error) {
	framing := strings.ToLower(strings.TrimSpace(cfg["framing"]))
	switch framing {
	case "", "octet", "octet_counting", "rfc5425":
		framing = "octet"
	case "lf":
	default:
		return "", 0, errors.New("syslog_cef framing must be octet or lf")
	}
	facility := syslogFacilityDefault
	if raw := strings.TrimSpace(cfg["facility"]); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 23 {
			return "", 0, errors.New("syslog_cef facility must be 0..23")
		}
		facility = n
	}
	return framing, facility, nil
}

func cefEscapeHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func cefEscapeExtension(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "=", `\=`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func syslogToken(raw, fallback string, maxLen int) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= 0x21 && r <= 0x7e && b.Len()+1 <= maxLen {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return fallback
	}
	return out
}

func syslogEventHostname(ev Event) string {
	raw := ""
	if ev.Device != nil && strings.TrimSpace(ev.Device.Hostname) != "" {
		raw = ev.Device.Hostname
	} else if ev.Unmapped != nil {
		if h, ok := ev.Unmapped["hostname"].(string); ok {
			raw = h
		}
	}
	return syslogToken(strings.TrimSpace(raw), "-", 255)
}

func syslogSeverityForOCSF(severityID int) int {
	switch severityID {
	case severityIDCritical, severityIDFatal:
		return 2
	case severityIDHigh:
		return 3
	case severityIDMedium:
		return 4
	case severityIDLow:
		return 5
	case severityIDInformational:
		return 6
	default:
		return 5
	}
}

func cefSeverityForOCSF(severityID int) int {
	switch severityID {
	case severityIDCritical, severityIDFatal:
		return 10
	case severityIDHigh:
		return 8
	case severityIDMedium:
		return 5
	case severityIDLow:
		return 3
	case severityIDInformational:
		return 1
	default:
		return 0
	}
}

func eventTitleForCEF(ev Event) string {
	if ev.Finding != nil {
		return firstNonEmpty(ev.Finding.Title, ev.Finding.UID, ev.ClassName)
	}
	if ev.FindingInfo != nil {
		return firstNonEmpty(ev.FindingInfo.Title, ev.FindingInfo.UID, ev.ClassName)
	}
	if len(ev.FindingInfoList) > 0 {
		return firstNonEmpty(ev.FindingInfoList[0].Title, ev.FindingInfoList[0].UID, ev.ClassName)
	}
	return firstNonEmpty(ev.ClassName, "OCSF Event")
}

func eventUIDForCEF(ev Event) string {
	if ev.Finding != nil {
		return firstNonEmpty(ev.Finding.UID, "unknown")
	}
	if ev.FindingInfo != nil {
		return firstNonEmpty(ev.FindingInfo.UID, "unknown")
	}
	if len(ev.FindingInfoList) > 0 {
		return firstNonEmpty(ev.FindingInfoList[0].UID, "unknown")
	}
	return "unknown"
}

func cefMessage(ev Event) string {
	deviceVersion := firstNonEmpty(version.Version, "0.0.0")
	signatureID := "OCSF-" + strconv.Itoa(ev.ClassUID)
	name := cefEscapeHeader(firstNonEmpty(eventTitleForCEF(ev), classNames[ev.ClassUID]))
	severity := strconv.Itoa(cefSeverityForOCSF(ev.SeverityID))
	hostname := syslogEventHostname(ev)
	fields := make([]cefField, 0, 12)
	fields = append(fields,
		cefField{"rt", strconv.FormatInt(ev.Time, 10)},
		cefField{"cat", firstNonEmpty(ev.ClassName, classNames[ev.ClassUID])},
		cefField{"externalId", eventUIDForCEF(ev)},
		cefField{"msg", eventTitleForCEF(ev)},
	)
	if hostname != "-" {
		fields = append(fields, cefField{"dvchost", hostname})
	}
	fields = append(fields,
		cefField{"cs1Label", "OCSFClassUID"},
		cefField{"cs1", strconv.Itoa(ev.ClassUID)},
		cefField{"cs2Label", "OCSFSeverity"},
		cefField{"cs2", ev.Severity},
		cefField{"cs3Label", "OCSFStatus"},
		cefField{"cs3", ev.Status},
	)
	if ev.Unmapped != nil {
		if workspace, ok := ev.Unmapped["workspace_id"].(string); ok && strings.TrimSpace(workspace) != "" {
			fields = append(fields,
				cefField{"cs4Label", "OCSFWorkspace"},
				cefField{"cs4", workspace},
			)
		}
	}
	var ext strings.Builder
	for i, f := range fields {
		if i > 0 {
			ext.WriteByte(' ')
		}
		ext.WriteString(f.key)
		ext.WriteByte('=')
		ext.WriteString(cefEscapeExtension(f.value))
	}
	return "CEF:0|" + cefDeviceVendor + "|" + cefDeviceProduct + "|" + cefEscapeHeader(deviceVersion) + "|" + signatureID + "|" + name + "|" + severity + "|" + ext.String()
}

func FormatSyslogCEF(ev Event, cfg map[string]string) ([]byte, error) {
	if err := ValidateEvent(ev); err != nil {
		return nil, err
	}
	framing, facility, err := parseSyslogFrameConfig(cfg)
	if err != nil {
		return nil, err
	}
	if err := validateConfigValueStrings(cfg); err != nil {
		return nil, err
	}
	pri := facility*8 + syslogSeverityForOCSF(ev.SeverityID)
	ts := time.UnixMilli(ev.Time).UTC().Format("2006-01-02T15:04:05.000Z")
	hostname := syslogEventHostname(ev)
	appName := syslogToken(strings.TrimSpace(cfg["app_name"]), "vulnfrog", 48)
	frame := "<" + strconv.Itoa(pri) + ">1 " + ts + " " + hostname + " " + appName + " - OCSF - " + cefMessage(ev)
	if framing == "lf" {
		return []byte(frame + "\n"), nil
	}
	return []byte(strconv.Itoa(len(frame)) + " " + frame), nil
}

func writeAll(conn io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func deliverSyslogCEF(ctx context.Context, cfg map[string]string, frame []byte) error {
	host, port, err := syslogHostPort(cfg)
	if err != nil {
		return err
	}
	plaintext, err := syslogPlaintextAllowed(cfg)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(syslogFrameDeadline)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	policy := netutil.DefaultWebhookEgressPolicy()
	dial := policy.DialContext(dialer)
	if plaintext {
		dial = wrapPrivateDial(dial)
	}
	rawConn, err := dial(dialCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	if err := rawConn.SetDeadline(deadline); err != nil {
		_ = rawConn.Close()
		return err
	}
	if plaintext {
		if !plaintextRemoteAllowed(rawConn.RemoteAddr()) {
			_ = rawConn.Close()
			return errors.New("plaintext syslog target resolved to a public address")
		}
		if err := writeAll(rawConn, frame); err != nil {
			_ = rawConn.Close()
			return err
		}
		_ = rawConn.Close()
		return nil
	}
	tlsCfg := clientTLSConfig()
	tlsCfg.ServerName = host
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = tlsConn.Close()
		return err
	}
	if err := writeAll(tlsConn, frame); err != nil {
		_ = tlsConn.Close()
		return err
	}
	_ = tlsConn.Close()
	return nil
}
