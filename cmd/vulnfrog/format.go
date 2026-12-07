package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type IPZone string

const (
	ZoneUnknown  IPZone = "unknown"
	ZonePublic   IPZone = "public"
	ZoneMesh     IPZone = "mesh"
	ZoneLAN      IPZone = "lan"
	ZoneDocker   IPZone = "docker"
	ZoneLoopback IPZone = "loopback"
)

type ClassifiedIP struct {
	IP   string `json:"ip"`
	Zone IPZone `json:"zone"`
	CIDR string `json:"cidr,omitempty"`
}

func classifyIP(raw string) ClassifiedIP {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ClassifiedIP{Zone: ZoneUnknown}
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ClassifiedIP{IP: trimmed, Zone: ZoneUnknown}
	}
	addr = addr.Unmap()

	if addr.IsUnspecified() || addr.IsMulticast() ||
		(addr.Is4() && addr == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
		return ClassifiedIP{IP: addr.String(), Zone: ZoneUnknown}
	}

	if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return ClassifiedIP{IP: addr.String(), Zone: ZoneLoopback}
	}

	if addr.Is4() {
		octets := addr.As4()
		switch {
		case octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127:
			return ClassifiedIP{IP: addr.String(), Zone: ZoneMesh, CIDR: "100.64.0.0/10"}
		case octets[0] == 172 && (octets[1] == 17 || octets[1] == 18):
			return ClassifiedIP{IP: addr.String(), Zone: ZoneDocker}
		case octets[0] == 10 ||
			(octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
			(octets[0] == 192 && octets[1] == 168):
			return ClassifiedIP{
				IP:   addr.String(),
				Zone: ZoneLAN,
				CIDR: fmt.Sprintf("%d.%d.%d.0/24", octets[0], octets[1], octets[2]),
			}
		}
		return ClassifiedIP{IP: addr.String(), Zone: ZonePublic}
	}

	raw16 := addr.As16()
	if raw16[0]&0xfe == 0xfc {
		return ClassifiedIP{IP: addr.String(), Zone: ZoneLAN, CIDR: netip.PrefixFrom(addr, 64).Masked().String()}
	}
	return ClassifiedIP{IP: addr.String(), Zone: ZonePublic}
}

func formatHostIPs(ips []string) string {
	labels := map[IPZone]string{ZonePublic: "Public", ZoneMesh: "Mesh", ZoneLAN: "LAN"}
	order := []IPZone{ZonePublic, ZoneMesh, ZoneLAN}
	groups := map[IPZone][]string{}
	seen := map[string]bool{}

	for _, raw := range ips {
		classified := classifyIP(raw)
		if classified.IP == "" || seen[classified.IP] {
			continue
		}
		switch classified.Zone {
		case ZonePublic, ZoneMesh, ZoneLAN:
		default:
			continue
		}
		seen[classified.IP] = true
		groups[classified.Zone] = append(groups[classified.Zone], classified.IP)
	}

	parts := make([]string, 0, 3)
	for _, zone := range order {
		for _, ip := range groups[zone] {
			parts = append(parts, labels[zone]+" "+ip)
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func joinOrDash(items []string) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		if v := strings.TrimSpace(item); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

func writeJSONOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeTable(w io.Writer, headers []string, rows [][]string) {
	if len(headers) == 0 {
		return
	}

	widths := make([]int, len(headers))
	head := make([]string, len(headers))
	for i, header := range headers {
		head[i] = sanitizeTerminal(strings.ToUpper(header))
		widths[i] = visibleWidth(head[i])
	}

	normalized := make([][]string, len(rows))
	for r, row := range rows {
		cells := make([]string, len(headers))
		for i := range headers {
			if i < len(row) {
				cells[i] = sanitizeTerminal(row[i])
			}
			if vw := visibleWidth(cells[i]); vw > widths[i] {
				widths[i] = vw
			}
		}
		normalized[r] = cells
	}

	writeRow := func(cells []string) {
		for i, cell := range cells {
			if i == len(cells)-1 {
				fmt.Fprint(w, cell)
				continue
			}
			fmt.Fprint(w, cell)
			fmt.Fprint(w, strings.Repeat(" ", widths[i]-visibleWidth(cell)+2))
		}
		fmt.Fprintln(w)
	}

	writeRow(head)
	rule := make([]string, len(headers))
	for i := range headers {
		rule[i] = strings.Repeat("-", widths[i])
	}
	fmt.Fprintln(w, strings.Join(rule, "  "))
	for _, row := range normalized {
		writeRow(row)
	}
}

func colorSev(s models.Severity, color bool) string {
	label := strings.ToUpper(strings.TrimSpace(string(s)))
	if !color || label == "" {
		return label
	}
	switch s {
	case models.SeverityCritical:
		return "\x1b[1;31m" + label + "\x1b[0m"
	case models.SeverityHigh:
		return "\x1b[31m" + label + "\x1b[0m"
	case models.SeverityMedium:
		return "\x1b[33m" + label + "\x1b[0m"
	case models.SeverityLow:
		return "\x1b[36m" + label + "\x1b[0m"
	case models.SeverityInfo:
		return "\x1b[2m" + label + "\x1b[0m"
	default:
		return label
	}
}

func colorStatus(s string, color bool) string {
	if !color || s == "" {
		return s
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "online", "pass", "on_track", "verified":
		return "\x1b[32m" + s + "\x1b[0m"
	case "degraded", "warn", "due_soon", "modified":
		return "\x1b[33m" + s + "\x1b[0m"
	case "offline", "fail", "overdue", "kev_urgent", "alert":
		return "\x1b[31m" + s + "\x1b[0m"
	default:
		return s
	}
}

func formatSLA(f models.Finding, now time.Time) string {
	if f.SLADueAt == nil {
		return "-"
	}
	remaining := f.SLADueAt.Sub(now)
	if remaining < 0 {
		days := int(math.Ceil(-remaining.Hours() / 24))
		return fmt.Sprintf("OVERDUE %dd", days)
	}
	days := int(math.Ceil(remaining.Hours() / 24))
	if f.KEV {
		return fmt.Sprintf("KEV %dd", days)
	}
	return fmt.Sprintf("%dd left", days)
}

func truncateText(s string, max int) string {
	clean := strings.Join(strings.Fields(s), " ")
	if max <= 0 {
		return ""
	}
	runes := []rune(clean)
	if len(runes) <= max {
		return clean
	}
	return string(runes[:max]) + "..."
}

func formatBytes(b int64) string {
	units := []string{"B", "KiB", "MiB", "GiB"}
	value := float64(b)
	unit := 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", b)
	}
	text := strconv.FormatFloat(value, 'f', 1, 64)
	text = strings.TrimSuffix(text, ".0")
	return text + " " + units[unit]
}

func formatAgo(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	delta := now.Sub(t)
	if delta < 0 || delta < time.Minute {
		return "just now"
	}
	if delta < time.Hour {
		return fmt.Sprintf("%dm ago", int(delta/time.Minute))
	}
	if delta < 24*time.Hour {
		return fmt.Sprintf("%dh ago", int(delta/time.Hour))
	}
	return fmt.Sprintf("%dd ago", int(delta/(24*time.Hour)))
}

func parseTTLHours(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, "d") {
		days, err := strconv.Atoi(strings.TrimSpace(lower[:len(lower)-1]))
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid TTL %q: days must be a positive integer", raw)
		}
		return days * 24, nil
	}
	if hours, err := strconv.Atoi(s); err == nil {
		if hours <= 0 {
			return 0, fmt.Errorf("invalid TTL %q: duration must be positive", raw)
		}
		return hours, nil
	}
	duration, err := time.ParseDuration(lower)
	if err != nil {
		return 0, fmt.Errorf("invalid TTL %q (use 24, 7d, or 24h)", raw)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("invalid TTL %q: duration must be positive", raw)
	}
	hours := int(math.Ceil(duration.Hours()))
	if hours < 1 {
		hours = 1
	}
	return hours, nil
}

// sanitizeTerminal strips OSC/non-SGR escapes and control characters from untrusted cells while preserving SGR color.
func sanitizeTerminal(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0x1b {
			if i+1 < len(s) && s[i+1] == ']' {
				j := i + 2
				for j < len(s) {
					if s[j] == 0x07 {
						j++
						break
					}
					if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
						j += 2
						break
					}
					j++
				}
				i = j
				continue
			}
			if i+1 < len(s) && s[i+1] == '[' {
				j := i + 2
				for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3f {
					j++
				}
				if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
					if s[j] == 'm' {
						b.WriteString(s[i : j+1])
					}
					i = j + 1
					continue
				}
				i += 2
				continue
			}
			if i+1 < len(s) {
				i += 2
			} else {
				i++
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			if c == '\r' || c == '\n' || c == '\t' {
				b.WriteByte(' ')
			}
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func visibleWidth(s string) int {
	return utf8.RuneCountInString(stripANSI(s))
}
