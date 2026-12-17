package main

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func (a *cliApp) cmdReport(args []string, g globalFlags) int {
	p := a.newParser("report", &g)
	out := p.fs.String("out", "", "write the report to a file")
	pos, code, ok := p.parse(args)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		return a.errf("usage: vulnfrog report [--out path]")
	}

	c, _, err := a.client(g)
	if err != nil {
		return a.errf("%v", err)
	}
	ctx := context.Background()

	health, err := c.Health(ctx)
	if err != nil {
		return a.errf("health: %v", err)
	}
	overview, err := c.Overview(ctx)
	if err != nil {
		return a.errf("overview: %v", err)
	}
	hosts, err := c.ListHosts(ctx)
	if err != nil {
		return a.errf("list hosts: %v", err)
	}
	surface, err := c.AttackSurface(ctx, "", "", "")
	if err != nil {
		return a.errf("attack surface: %v", err)
	}
	findings, err := c.ListFindings(ctx, "", "", "", "open", "", reportFindingLimit)
	if err != nil {
		return a.errf("list findings: %v", err)
	}
	var compliance *models.ComplianceSummary
	if summary, err := c.ComplianceSummary(ctx); err == nil {
		compliance = &summary
	}
	var runtime *models.RuntimeSummaryResponse
	if summary, err := c.RuntimeSummary(ctx, ""); err == nil {
		runtime = &summary
	}
	var crypto *models.CryptoPostureResponse
	if posture, err := c.CryptoPosture(ctx, ""); err == nil {
		crypto = &posture
	}

	now := time.Now().UTC()

	if g.JSON {
		bundle := reportBundle{
			GeneratedAt:   now,
			Health:        health,
			Overview:      overview,
			Hosts:         hosts,
			AttackSurface: surface,
			Findings:      findings,
			Compliance:    compliance,
			Runtime:       runtime,
			Crypto:        crypto,
		}
		var buf bytes.Buffer
		if err := writeJSONOut(&buf, bundle); err != nil {
			return a.errf("encode report: %v", err)
		}
		if *out == "" {
			if _, err := a.stdout.Write(buf.Bytes()); err != nil {
				return a.errf("write report: %v", err)
			}
			return 0
		}
		if err := os.WriteFile(*out, buf.Bytes(), 0o600); err != nil {
			return a.errf("write %s: %v", *out, err)
		}
		if err := os.Chmod(*out, 0o600); err != nil {
			return a.errf("secure %s: %v", *out, err)
		}
		fmt.Fprintf(a.stdout, "Wrote report bundle to %s (%s)\n", *out, formatBytes(int64(buf.Len())))
		return 0
	}

	data := reportBuildData(health, overview, hosts, surface, findings, compliance, runtime, crypto, now)
	tmpl, err := reportParseTemplate()
	if err != nil {
		return a.errf("parse report template: %v", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return a.errf("render report: %v", err)
	}
	if *out == "" {
		if _, err := a.stdout.Write(buf.Bytes()); err != nil {
			return a.errf("write report: %v", err)
		}
		return 0
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o600); err != nil {
		return a.errf("write %s: %v", *out, err)
	}
	if err := os.Chmod(*out, 0o600); err != nil {
		return a.errf("secure %s: %v", *out, err)
	}
	fmt.Fprintf(a.stdout, "Wrote executive report to %s (%s)\n", *out, formatBytes(int64(buf.Len())))
	return 0
}

const reportFindingLimit = 500

func reportParseTemplate() (*template.Template, error) {
	return template.New("report").
		Funcs(template.FuncMap{"lower": strings.ToLower}).
		Parse(reportHTMLTemplate)
}

type reportBundle struct {
	GeneratedAt   time.Time                      `json:"generated_at"`
	Health        HealthResponse                 `json:"health"`
	Overview      models.FleetOverview           `json:"overview"`
	Hosts         []models.Host                  `json:"hosts"`
	AttackSurface []models.AttackSurfaceEntry    `json:"attack_surface"`
	Findings      []models.Finding               `json:"findings"`
	Compliance    *models.ComplianceSummary      `json:"compliance"`
	Runtime       *models.RuntimeSummaryResponse `json:"runtime"`
	Crypto        *models.CryptoPostureResponse  `json:"crypto,omitempty"`
}

type reportHostRow struct {
	Hostname    string
	Status      string
	Posture     string
	IPs         string
	Exposure    string
	CritHigh    string
	RuntimeMode string
	Tags        string
}

type reportSurfaceRow struct {
	Host      string
	Bind      string
	Process   string
	Firewall  string
	Risk      string
	RiskClass string
	Toxic     bool
}

type reportFindingRow struct {
	Severity      string
	SeverityClass string
	Host          string
	Category      string
	Controls      string
	SLA           string
	Title         string
	Remediation   string
}

type reportMatrixRow struct {
	Host      string
	FIPS      string
	Auditd    string
	MAC       string
	Fapolicyd string
	Time      string
	Updates   string
	Pass      string
}

type reportCryptoRow struct {
	Host      string
	Target    string
	TLS       string
	KEX       string
	PQC       string
	Key       string
	Signature string
	Issues    string
}

type reportCryptoHostRow struct {
	Host       string
	KEX        string
	Signatures string
	Libraries  string
	Basis      string
}

type reportSensorRow struct {
	Host   string
	Status string
	Mode   string
	Active string
	BTF    string
	Kernel string
	Open   string
}

type reportMitreRow struct {
	Technique     string
	Rule          string
	Severity      string
	SeverityClass string
	Count         string
	Title         string
}

type reportDetectionRow struct {
	Time          string
	Host          string
	Kind          string
	Severity      string
	SeverityClass string
	MITRE         string
	Rule          string
	Process       string
	Detail        string
}

type reportHTMLData struct {
	GeneratedAt   string
	ServerVersion string
	FIPS          bool
	FIPSBadge     string
	DemoMode      bool

	PostureScore        string
	Evidence            *models.EvidenceConfidence
	HostsOnline         string
	CritHighOpen        string
	ExposedSurface      string
	ComplianceReadiness string
	ActiveSensors       string
	PQCReadiness        string

	Baseline              string
	FedRAMPMode           bool
	AssessmentStatus      string
	ObservedHosts         string
	UnknownControls       int
	NotApplicableControls int
	HasCompliance         bool
	Families              []models.ComplianceControlFamilySummary
	SLA                   models.ComplianceSLABreakdown
	Matrix                []reportMatrixRow
	HasRuntime            bool
	Sensors               []reportSensorRow
	MITRE                 []reportMitreRow
	Detections            []reportDetectionRow
	RuntimeActiveNote     string

	HasCrypto          bool
	CryptoKEXReady     string
	CryptoSigReady     string
	CryptoLibReady     string
	CryptoPQCEndpoints string
	CryptoLegacyTLS    string
	CryptoWeakCerts    string
	CryptoSSH          string
	CryptoHosts        []reportCryptoHostRow
	CryptoEndpoints    []reportCryptoRow

	Hosts    []reportHostRow
	Surface  []reportSurfaceRow
	Findings []reportFindingRow

	FindingsNote string
}

func reportBuildData(
	health HealthResponse,
	overview models.FleetOverview,
	hosts []models.Host,
	surface []models.AttackSurfaceEntry,
	findings []models.Finding,
	compliance *models.ComplianceSummary,
	runtime *models.RuntimeSummaryResponse,
	crypto *models.CryptoPostureResponse,
	now time.Time,
) reportHTMLData {
	data := reportHTMLData{
		GeneratedAt:   now.Format("2006-01-02 15:04:05 UTC"),
		ServerVersion: strings.TrimSpace(health.Version),
		FIPS:          health.FIPSBuild,
		FIPSBadge:     "FIPS 140-3: disabled",
		DemoMode:      health.DemoMode,
	}
	if data.FIPS {
		data.FIPSBadge = "FIPS 140-3: enabled"
	}
	if data.ServerVersion == "" {
		data.ServerVersion = "unknown"
	}

	data.Evidence = overview.EvidenceConfidence
	data.PostureScore = fmt.Sprintf("%d/100", overview.PostureScore)
	data.HostsOnline = fmt.Sprintf("%d/%d", overview.OnlineHosts, overview.HostCount)
	data.CritHighOpen = fmt.Sprintf("%d / %d", overview.FindingCounts.Critical, overview.FindingCounts.High)
	data.ExposedSurface = fmt.Sprintf("%d / %d", overview.ExposedPortCount, overview.ToxicComboCount)
	data.ComplianceReadiness = "n/a"
	data.ActiveSensors = "n/a"
	data.PQCReadiness = "n/a"

	publicByHost := make(map[string]int, len(surface))
	for _, entry := range surface {
		if entry.Public {
			publicByHost[entry.HostID]++
		}
	}
	runtimeByHost := make(map[string]models.RuntimeHostSensorSummary, len(hosts))
	if runtime != nil {
		for _, h := range runtime.Hosts {
			runtimeByHost[h.HostID] = h
		}
		data.HasRuntime = true
		data.ActiveSensors = fmt.Sprintf("%d/%d", runtime.ActiveSensors, runtime.TotalHosts)
		data.RuntimeActiveNote = fmt.Sprintf("%d of %d hosts reporting active sensors", runtime.ActiveSensors, runtime.TotalHosts)
	}

	for _, host := range hosts {
		exposure := "No"
		if n := publicByHost[host.ID]; n > 0 {
			exposure = fmt.Sprintf("Yes (%d)", n)
		}
		mode := "n/a"
		if h, ok := runtimeByHost[host.ID]; ok {
			mode = h.Sensor.Mode
			if !h.Sensor.Enabled {
				mode = models.RuntimeModeDisabled
			}
		}
		data.Hosts = append(data.Hosts, reportHostRow{
			Hostname:    host.Hostname,
			Status:      string(host.Status),
			Posture:     fmt.Sprintf("%d", host.PostureScore),
			IPs:         formatHostIPs(host.IPs),
			Exposure:    exposure,
			CritHigh:    fmt.Sprintf("%d / %d", host.FindingCounts.Critical, host.FindingCounts.High),
			RuntimeMode: mode,
			Tags:        formatHostTags(host.Tags),
		})
	}

	for _, entry := range surface {
		if !entry.Public {
			continue
		}
		process := entry.Process
		if entry.ContainerName != "" {
			process = strings.TrimSpace(process + " (" + entry.ContainerName + ")")
		}
		if process == "" {
			process = "-"
		}
		firewall := entry.FirewallStatus
		if firewall == "" {
			firewall = "-"
		}
		data.Surface = append(data.Surface, reportSurfaceRow{
			Host:      entry.Hostname,
			Bind:      net.JoinHostPort(entry.BindAddress, fmt.Sprintf("%d", entry.Port)),
			Process:   process,
			Firewall:  firewall,
			Risk:      strings.ToUpper(string(entry.ExposureRisk)),
			RiskClass: reportSevClass(entry.ExposureRisk),
			Toxic:     entry.Toxic,
		})
	}

	for _, f := range findings {
		controls := strings.Join(f.Controls, ", ")
		if controls == "" {
			controls = "-"
		}
		remediation := f.Remediation
		if remediation == "" {
			remediation = "-"
		}
		data.Findings = append(data.Findings, reportFindingRow{
			Severity:      strings.ToUpper(string(f.Severity)),
			SeverityClass: reportSevClass(f.Severity),
			Host:          f.Hostname,
			Category:      string(f.Category),
			Controls:      controls,
			SLA:           formatSLA(f, now),
			Title:         f.Title,
			Remediation:   truncateText(remediation, 160),
		})
	}

	totalOpen := overview.FindingCounts.Critical + overview.FindingCounts.High +
		overview.FindingCounts.Medium + overview.FindingCounts.Low + overview.FindingCounts.Info
	if len(findings) >= reportFindingLimit && totalOpen > len(findings) {
		data.FindingsNote = fmt.Sprintf("showing %d of %d open", len(findings), totalOpen)
	} else {
		data.FindingsNote = fmt.Sprintf("%d open", len(findings))
	}

	if compliance != nil {
		data.HasCompliance = true
		data.Baseline = compliance.Baseline
		data.FedRAMPMode = compliance.FedRAMPMode
		data.AssessmentStatus = compliance.AssessmentStatus
		data.ObservedHosts = fmt.Sprintf("%d/%d (%.1f%%)", compliance.ObservedHosts, compliance.TotalHosts, compliance.CoveragePercent)
		data.UnknownControls = compliance.UnknownControls
		data.NotApplicableControls = compliance.NotApplicableControls
		data.Families = compliance.ControlFamilies
		data.SLA = compliance.SLA
		if compliance.AssessmentStatus == models.AssessmentStatusInsufficientEvidence {
			data.ComplianceReadiness = "0% · insufficient evidence"
		} else {
			data.ComplianceReadiness = fmt.Sprintf("%d%% · %d overdue", compliance.ReadinessScore, compliance.SLA.Overdue)
		}
		for _, row := range compliance.HostMatrix {
			mac := strings.TrimSpace(row.MACFramework + "/" + row.MACMode)
			if mac == "" || mac == "/" {
				mac = "-"
			}
			data.Matrix = append(data.Matrix, reportMatrixRow{
				Host:      row.Hostname,
				FIPS:      opsYesNo(row.FIPSEnabled),
				Auditd:    opsYesNo(row.AuditdActive),
				MAC:       mac,
				Fapolicyd: reportFapolicyd(row.FapolicydMode, row.FapolicydIntegrity),
				Time:      opsYesNo(row.TimeSyncActive),
				Updates:   opsYesNo(row.AutoUpdatesEnabled),
				Pass:      fmt.Sprintf("%d/%d", row.PassCount, row.TotalChecks),
			})
		}
	}

	if crypto != nil {
		data.HasCrypto = true
		data.PQCReadiness = fmt.Sprintf("%.1f%%", crypto.PQCReadinessPct)
		data.CryptoKEXReady = formatPQCMetric(crypto.KEXReady)
		data.CryptoSigReady = formatPQCMetric(crypto.SignatureReady)
		data.CryptoLibReady = formatPQCMetric(crypto.LibraryReady)
		data.CryptoPQCEndpoints = fmt.Sprintf("%d/%d", crypto.TLSPQCEnabled, crypto.TLSEndpointsTotal)
		data.CryptoLegacyTLS = fmt.Sprintf("%d", crypto.TLSLegacyCount)
		data.CryptoWeakCerts = fmt.Sprintf("%d", crypto.WeakCertCount)
		data.CryptoSSH = fmt.Sprintf("%d/%d", crypto.SSHPQCHosts, crypto.SSHTotalHosts)
		for _, h := range crypto.Hosts {
			hostname := h.Hostname
			if hostname == "" {
				hostname = h.HostID
			}
			data.CryptoHosts = append(data.CryptoHosts, reportCryptoHostRow{
				Host:       hostname,
				KEX:        formatPQCReady(h.KEXReady),
				Signatures: formatPQCReady(h.SignatureReady),
				Libraries:  formatPQCReady(h.LibraryReady),
				Basis:      formatHostPQCBasis(h),
			})
		}
		for _, ep := range crypto.Endpoints {
			hostname := ep.Hostname
			if hostname == "" {
				hostname = ep.HostID
			}
			key := strings.TrimSpace(ep.PublicKeyAlgo)
			if ep.PublicKeyBits > 0 {
				key = strings.TrimSpace(key + " " + strconv.Itoa(ep.PublicKeyBits))
			}
			data.CryptoEndpoints = append(data.CryptoEndpoints, reportCryptoRow{
				Host:      hostname,
				Target:    ep.Target,
				TLS:       orDash(ep.TLSVersion),
				KEX:       orDash(ep.KeyExchange),
				PQC:       opsYesNo(ep.PQCKeyExchange),
				Key:       orDash(key),
				Signature: orDash(ep.SignatureAlgo),
				Issues:    cryptoIssues(ep),
			})
		}
	}

	if runtime != nil {
		for _, h := range runtime.Hosts {
			data.Sensors = append(data.Sensors, reportSensorRow{
				Host:   h.Hostname,
				Status: string(h.HostStatus),
				Mode:   h.Sensor.Mode,
				Active: opsYesNo(h.Sensor.Active),
				BTF:    opsYesNo(h.Sensor.BTFAvailable),
				Kernel: h.Kernel,
				Open:   fmt.Sprintf("%d", h.OpenDetections),
			})
		}
		for _, c := range runtime.MITREBreakdown {
			data.MITRE = append(data.MITRE, reportMitreRow{
				Technique:     c.Technique,
				Rule:          c.RuleID,
				Severity:      strings.ToUpper(string(c.Severity)),
				SeverityClass: reportSevClass(c.Severity),
				Count:         fmt.Sprintf("%d", c.Count),
				Title:         c.RuleTitle,
			})
		}
		for i, ev := range runtime.RecentDetections {
			if i >= 12 {
				break
			}
			mitre := ev.MITRETechnique
			if mitre == "" {
				mitre = "-"
			}
			rule := ev.RuleID
			if rule == "" {
				rule = "-"
			}
			data.Detections = append(data.Detections, reportDetectionRow{
				Time:          opsTime(ev.Timestamp),
				Host:          ev.Hostname,
				Kind:          ev.Kind,
				Severity:      strings.ToUpper(string(ev.Severity)),
				SeverityClass: reportSevClass(ev.Severity),
				MITRE:         mitre,
				Rule:          rule,
				Process:       ev.Comm,
				Detail:        opsRuntimeDetail(ev),
			})
		}
	}
	return data
}

func reportFapolicyd(mode, integrity string) string {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		return "-"
	}
	if integrity = strings.TrimSpace(integrity); integrity != "" {
		return mode + " (" + integrity + ")"
	}
	return mode
}

func reportSevClass(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical:
		return "critical"
	case models.SeverityHigh:
		return "high"
	case models.SeverityMedium:
		return "medium"
	case models.SeverityLow:
		return "low"
	default:
		return "info"
	}
}

const reportHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnfrog Executive Security &amp; Compliance Report</title>
<style>
*,*::before,*::after{box-sizing:border-box}
:root{
  color-scheme:light;
  --bg:#fafafa;--surface:#fff;--inset:#f7f7f7;--text:#171717;--muted:#666;--border:#e5e5e5;
  --brand:#3d9a3a;--green:#276f26;--tint:rgba(61,154,58,.08);--line:rgba(61,154,58,.10);
  --crit:#b91c1c;--high:oklch(48% .16 42);--warn:oklch(45% .10 75);--low:oklch(43% .08 190);
  --shadow:0 2px 4px rgba(0,0,0,.03),0 8px 22px rgba(20,45,20,.025);
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
@media screen and (prefers-color-scheme: dark){
  :root{
    color-scheme:dark;
    --bg:#0a0a0a;--surface:#141414;--inset:#1b1b1b;--text:#fafafa;--muted:#a3a3a3;--border:rgba(255,255,255,.10);
    --green:#5cc959;--tint:rgba(61,154,58,.12);--line:rgba(61,154,58,.14);
    --crit:#fca5a5;--high:oklch(80% .14 48);--warn:oklch(84% .13 85);--low:oklch(81% .11 190);
    --shadow:0 2px 12px rgba(0,0,0,.18);
  }
}
body{
  margin:0;background:var(--bg);color:var(--text);overflow-wrap:anywhere;
  font:14px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
  font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased;
}
body::before{
  content:"";position:absolute;inset:0 0 auto;height:440px;z-index:-1;
  background:radial-gradient(ellipse at 50% 0,var(--tint),transparent 70%),
    linear-gradient(to right,var(--line) 1px,transparent 1px) center top/44px 44px,
    linear-gradient(to bottom,var(--line) 1px,transparent 1px) center top/44px 44px;
  mask-image:linear-gradient(#000,transparent);
}
header,main,footer{max-width:1240px;margin:auto;padding:0 clamp(14px,4vw,40px)}
header{padding-top:clamp(24px,4vw,48px)}
.topbar,.brand,.sub,.section-head,.compliance-head{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.brand{margin-right:auto;font-size:20px;font-weight:750;letter-spacing:-.045em}
h1{margin:24px 0 10px;font-size:clamp(26px,4vw,38px);line-height:1.16;letter-spacing:-.04em;text-wrap:balance}
.sub{margin:0;gap:4px 20px;color:var(--muted);font:12px/1.6 var(--mono)}
section{margin-top:36px}
.section-head{justify-content:space-between;gap:4px 14px;margin-bottom:12px}
h2,h3{margin:0;font-size:clamp(18px,2vw,21px);letter-spacing:-.025em;line-height:1.35;text-wrap:balance}
h3{font-size:16px;margin:24px 0 10px}
.section-note{margin:0;color:var(--muted);font:12px/1.5 var(--mono)}
.card,.metrics{background:var(--surface);border:1px solid var(--border);border-radius:16px;overflow:hidden;box-shadow:var(--shadow)}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin-top:28px}
.metric{display:flex;flex-direction:column;justify-content:space-between;gap:10px;padding:clamp(14px,2vw,22px)}
.metric:not(:nth-child(4n+1)){border-left:1px solid var(--border)}
.metric:nth-child(n+5){border-top:1px solid var(--border)}
.metric-label{font-size:13px;color:var(--muted);font-weight:500}
.metric-value{font-size:clamp(21px,2.3vw,28px);line-height:1.2;font-weight:650;letter-spacing:-.035em}
.metrics::before{content:"";grid-column:1/-1;height:2px;background:linear-gradient(90deg,transparent,var(--brand),#9bd35a,var(--brand),transparent)}
.table-wrap{overflow-x:auto;overscroll-behavior-inline:contain;border-radius:inherit}
.table-wrap:focus-visible{outline:2px solid var(--brand);outline-offset:-2px}
table{width:100%;border-collapse:collapse;font-size:13px}
@media screen{
  .table-wrap table{min-width:48rem}
  .table-wrap td{max-width:32rem}
  .table-wrap td:first-child,.table-wrap .host{min-width:7rem}
  .table-wrap td.muted{min-width:14rem}
}
th,td{padding:12px 16px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--inset);font-size:12px;font-weight:600;color:var(--muted);white-space:nowrap}
td{overflow-wrap:break-word}
.evidence td{overflow-wrap:anywhere}
.evidence th{width:22%;background:transparent;white-space:normal;font-size:inherit}
.evidence ul{margin:0;padding-left:1.2em}
tbody tr:last-child>*{border-bottom:0}
tbody tr:hover{background:var(--tint)}
.num{white-space:nowrap}
.mono{font:12px/1.65 var(--mono)}
.muted{color:var(--muted)}
.empty{padding:20px;margin:0;color:var(--muted)}
.badge{
  display:inline-flex;align-items:center;gap:6px;max-width:100%;border-radius:999px;padding:3px 10px;
  font-size:11px;font-weight:650;letter-spacing:.025em;color:var(--muted);
  border:1px solid color-mix(in srgb,currentColor 24%,transparent);
  background:color-mix(in srgb,currentColor 8%,var(--surface));white-space:nowrap;
}
.badge::before{content:"";width:6px;height:6px;flex:none;border-radius:50%;background:currentColor}
.ok{color:var(--green)}
.warn,.sev-medium{color:var(--warn)}
.bad,.sev-critical{color:var(--crit)}
.sev-high{color:var(--high)}
.sev-low{color:var(--low)}
.compliance-head{margin-bottom:14px}
.stat{display:inline-flex;align-items:baseline;gap:8px;max-width:100%;background:var(--surface);border:1px solid var(--border);
  border-radius:9px;padding:6px 10px;font-size:12.5px;color:var(--muted)}
.stat b{font-weight:600;color:var(--text)}
footer{padding-top:30px;padding-bottom:44px;color:var(--muted);font-size:12px}
@media screen and (max-width:900px){
  .metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
  .metric:nth-child(odd){border-left:0}
  .metric:nth-child(n+3){border-top:1px solid var(--border)}
  .metric-label{font-size:12px}
  th,td{padding:10px 12px}
  .evidence th{width:32%}
}
@media print{
  :root{color-scheme:light;--bg:#fff;--text:#000;--muted:#333;--border:#bbb;--shadow:none}
  body::before{display:none}
  header,main,footer{max-width:none;padding:0}
  h1{font-size:20pt;margin-top:12pt}
  h2,h3{font-size:12pt}
  section,.metrics{margin-top:16pt}
  header,.metrics,.section-head,h3,.compliance-head,thead{break-after:avoid}
  .metrics,.stat,tr{break-inside:avoid}
  .metric{padding:8pt;gap:4pt}
  .metric-value{font-size:13pt}
  .card,.table-wrap{overflow:visible;border-radius:0}
  thead{display:table-header-group}
  th,.badge{white-space:normal;overflow-wrap:normal}
  td,.num{white-space:normal;overflow-wrap:anywhere}
  .metrics::before{display:none}
  th,td{min-width:36pt;padding:4pt}
  th,table,.mono,.metric-label,.section-note,.stat{font-size:8pt}
  .badge{padding:1pt 3pt;font-size:7pt;border-color:currentColor}
  .badge::before{display:none}
}
</style>
</head>
<body>
<header>
<div class="topbar">
<div class="brand">
  <svg width="36" height="30" viewBox="0 0 40 32" aria-hidden="true">
    <path fill="#3d9a3a" d="M2 12a8 8 0 0 1 13-9q5-1 10 0a8 8 0 0 1 13 9c7 9-12 19-18 20C14 31-5 21 2 12Z"/>
    <path fill="#9bd35a" d="M2 12a8 8 0 0 1 13-9q5-1 10 0a8 8 0 0 1 13 9c4 8-12 16-18 17C14 28-2 20 2 12Z"/>
    <g fill="#171717"><circle cx="9" cy="8" r="4.5"/><circle cx="31" cy="8" r="4.5"/></g>
    <g fill="#fff"><circle cx="10.5" cy="6.5" r="1.5"/><circle cx="29.5" cy="6.5" r="1.5"/></g>
    <path d="M7 16q13 6 26 0M17 12l1 .5m4 0 1-.5" fill="none" stroke="#171717" stroke-width="1.8" stroke-linecap="round"/>
  </svg>
  Vulnfrog
</div>
<span class="badge {{if .FIPS}}ok{{else}}warn{{end}}">{{.FIPSBadge}}</span>
{{if .DemoMode}}<span class="badge neutral">demo mode</span>{{end}}
</div>
<h1>Executive Security &amp; Compliance Report</h1>
<p class="sub">
<span>Generated {{.GeneratedAt}}</span>
<span>Server {{.ServerVersion}}</span>
</p>
</header>
<main>
<section class="metrics" aria-label="Fleet overview">
<div class="metric"><span class="metric-label">Evidence Confidence &amp; Coverage</span><span class="metric-value">{{with .Evidence}}{{.Level}} · {{.ObservedHosts}}/{{.TotalHosts}}{{else}}n/a{{end}}</span></div>
<div class="metric"><span class="metric-label">Posture Score</span><span class="metric-value">{{.PostureScore}}</span></div>
<div class="metric"><span class="metric-label">Hosts Online / Total</span><span class="metric-value">{{.HostsOnline}}</span></div>
<div class="metric"><span class="metric-label">Critical / High Open</span><span class="metric-value">{{.CritHighOpen}}</span></div>
<div class="metric"><span class="metric-label">Exposed Ports / Attack Paths</span><span class="metric-value">{{.ExposedSurface}}</span></div>
<div class="metric"><span class="metric-label">Compliance Readiness · Overdue SLAs</span><span class="metric-value">{{.ComplianceReadiness}}</span></div>
<div class="metric"><span class="metric-label">Active eBPF Sensors</span><span class="metric-value">{{.ActiveSensors}}</span></div>
<div class="metric"><span class="metric-label">PQC Readiness</span><span class="metric-value">{{.PQCReadiness}}</span></div>
</section>

<section>
<div class="section-head"><h2>Evidence Confidence &amp; Operational Readiness</h2>
{{with .Evidence}}<span class="badge {{if eq .Level "high"}}ok{{else if eq .Level "degraded"}}warn{{else}}bad{{end}}">{{.Level}}</span>{{end}}</div>
<div class="card">
{{with .Evidence}}
<table class="evidence"><tbody>
<tr><th scope="row">Coverage</th><td>{{.ObservedHosts}}/{{.TotalHosts}} hosts observed · {{.StaleHosts}} stale hosts · {{.CollectorGaps}} collector gaps</td></tr>
<tr><th scope="row">Analysis</th><td>{{.AnalysisPending}} pending · {{.AnalysisFailed}} failed</td></tr>
<tr><th scope="row">Advisories</th><td>{{.AdvisoryStatus}}{{with .AdvisoryLastError}}: {{.}}{{end}}</td></tr>
<tr><th scope="row">Runtime drops</th><td>{{.RuntimeCaptureDropped}} capture · {{.RuntimeDeliveryDropped}} delivery</td></tr>
<tr><th scope="row">Outbox</th><td>{{.OutboxPending}} pending · {{.OutboxDeadLetter}} dead letters</td></tr>
<tr><th scope="row">Log uploads</th><td>{{.LogUploadPending}} pending · {{.LogUploadFailed}} failed</td></tr>
{{with .Reasons}}<tr><th scope="row">Reasons</th><td><ul>{{range .}}<li>{{.}}</li>{{end}}</ul></td></tr>{{end}}
</tbody></table>
{{else}}<p class="empty">Evidence confidence metadata was not reported by the server.</p>{{end}}
</div>
</section>

<section>
<div class="section-head"><h2>Fleet Posture &amp; Trust Boundaries</h2><p class="section-note">{{len .Hosts}} hosts</p></div>
<div class="card">
{{if .Hosts}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Fleet posture"><table>
<thead><tr><th>Hostname</th><th>Status</th><th>Posture</th><th>Trust-Zone IPs</th><th>Public Exposure</th><th>Crit / High</th><th>eBPF Mode</th><th>Tags</th></tr></thead>
<tbody>
{{range .Hosts}}<tr>
<td><strong>{{.Hostname}}</strong></td>
<td>{{.Status}}</td>
<td class="num">{{.Posture}}</td>
<td class="mono">{{.IPs}}</td>
<td>{{.Exposure}}</td>
<td class="num">{{.CritHigh}}</td>
<td class="mono">{{.RuntimeMode}}</td>
<td class="mono">{{.Tags}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No hosts enrolled.</p>{{end}}
</div>
</section>

<section>
<div class="section-head"><h2>Fleet CBOM &amp; PQC Readiness</h2><p class="section-note">{{if .HasCrypto}}{{.CryptoPQCEndpoints}} TLS endpoints PQC-enabled{{else}}crypto data unavailable{{end}}</p></div>
{{if .HasCrypto}}
<div class="compliance-head">
<span class="stat">PQC readiness <b>{{.PQCReadiness}}</b></span>
<span class="stat">KEX ready <b>{{.CryptoKEXReady}}</b></span>
<span class="stat">Signatures ready <b>{{.CryptoSigReady}}</b></span>
<span class="stat">Libraries ready (capability) <b>{{.CryptoLibReady}}</b></span>
<span class="stat">TLS PQC endpoints <b>{{.CryptoPQCEndpoints}}</b></span>
<span class="stat">Legacy TLS <b>{{.CryptoLegacyTLS}}</b></span>
<span class="stat">Weak certs <b>{{.CryptoWeakCerts}}</b></span>
<span class="stat">SSH PQC hosts <b>{{.CryptoSSH}}</b></span>
</div>
{{if .CryptoHosts}}
<h3>Host PQC Readiness</h3>
<div class="card">
<div class="table-wrap" tabindex="0" role="region" aria-label="Host PQC readiness"><table>
<thead><tr><th>Host</th><th>KEX</th><th>Signatures</th><th>Libraries (capability)</th><th>Evidence basis</th></tr></thead>
<tbody>
{{range .CryptoHosts}}<tr>
<td>{{.Host}}</td>
<td>{{.KEX}}</td>
<td>{{.Signatures}}</td>
<td>{{.Libraries}}</td>
<td class="mono">{{.Basis}}</td>
</tr>{{end}}
</tbody>
</table></div>
</div>
<h3>Cryptographic Endpoints</h3>
{{end}}
<div class="card">
{{if .CryptoEndpoints}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Cryptographic endpoints"><table>
<thead><tr><th>Host</th><th>Target</th><th>TLS</th><th>Key exchange</th><th>PQC</th><th>Key</th><th>Signature</th><th>Issues</th></tr></thead>
<tbody>
{{range .CryptoEndpoints}}<tr>
<td>{{.Host}}</td>
<td class="mono">{{.Target}}</td>
<td class="mono">{{.TLS}}</td>
<td class="mono">{{.KEX}}</td>
<td>{{.PQC}}</td>
<td class="mono">{{.Key}}</td>
<td class="mono">{{.Signature}}</td>
<td>{{.Issues}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No cryptographic endpoints detected.</p>{{end}}
</div>
{{else}}
<div class="card"><p class="empty">Crypto posture was unavailable from the server.</p></div>
{{end}}
</section>

<section>
<div class="section-head"><h2>Public Attack Surface &amp; Attack Paths</h2><p class="section-note">{{len .Surface}} listening services</p></div>
<div class="card">
{{if .Surface}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Public attack surface"><table>
<thead><tr><th>Host</th><th>Bind</th><th>Process / Container</th><th>Firewall</th><th>Risk</th><th>Attack Path</th></tr></thead>
<tbody>
{{range .Surface}}<tr>
<td>{{.Host}}</td>
<td class="mono">{{.Bind}}</td>
<td>{{.Process}}</td>
<td>{{.Firewall}}</td>
<td><span class="badge sev-{{.RiskClass}}">{{.Risk}}</span></td>
<td>{{if .Toxic}}<span class="badge bad">Attack path</span>{{else}}<span class="muted">-</span>{{end}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No exposed services detected.</p>{{end}}
</div>
</section>

<section>
<div class="section-head"><h2>Open Security Findings</h2><p class="section-note">{{.FindingsNote}}</p></div>
<div class="card">
{{if .Findings}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Open findings"><table>
<thead><tr><th>Severity</th><th>Host</th><th>Category</th><th>NIST Controls</th><th>SLA</th><th>Title</th><th>Remediation</th></tr></thead>
<tbody>
{{range .Findings}}<tr>
<td><span class="badge sev-{{.SeverityClass}}">{{.Severity}}</span></td>
<td class="host">{{.Host}}</td>
<td>{{.Category}}</td>
<td class="mono">{{.Controls}}</td>
<td class="num">{{.SLA}}</td>
<td>{{.Title}}</td>
<td class="muted">{{.Remediation}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No open findings.</p>{{end}}
</div>
</section>

<section>
<div class="section-head"><h2>NIST 800-53 Rev 5 Compliance &amp; ConMon SLAs</h2><p class="section-note">{{if .HasCompliance}}baseline {{.Baseline}}{{else}}compliance data unavailable{{end}}</p></div>
{{if .HasCompliance}}
<div class="compliance-head">
<span class="stat">Baseline <b>{{.Baseline}}</b></span>
<span class="stat">FedRAMP mode <b>{{if .FedRAMPMode}}on{{else}}off{{end}}</b></span>
{{if .AssessmentStatus}}<span class="stat">Assessment <b>{{.AssessmentStatus}}</b></span>{{end}}
<span class="stat">Observed hosts <b>{{.ObservedHosts}}</b></span>
<span class="stat">Unknown controls <b>{{.UnknownControls}}</b></span>
{{if .NotApplicableControls}}<span class="stat">Not applicable <b>{{.NotApplicableControls}}</b></span>{{end}}
<span class="stat">Total open <b>{{.SLA.TotalOpen}}</b></span>
<span class="stat">Overdue <b>{{.SLA.Overdue}}</b></span>
<span class="stat">Due soon <b>{{.SLA.DueSoon}}</b></span>
<span class="stat">On track <b>{{.SLA.OnTrack}}</b></span>
<span class="stat">KEV open <b>{{.SLA.KEVOpen}}</b></span>
</div>
<div class="card">
{{if .Families}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Control families"><table>
<thead><tr><th>Family</th><th>Name</th><th>Status</th><th>Open</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th></tr></thead>
<tbody>
{{range .Families}}<tr>
<td class="mono">{{.Family}}</td>
<td>{{.Name}}</td>
<td><span class="badge {{if eq (lower .Status) "pass"}}ok{{else if eq (lower .Status) "warn"}}warn{{else if or (eq (lower .Status) "unknown") (eq (lower .Status) "not_applicable")}}neutral{{else}}bad{{end}}">{{.Status}}</span></td>
<td class="num">{{.OpenFindings}}</td>
<td class="num">{{.Critical}}</td>
<td class="num">{{.High}}</td>
<td class="num">{{.Medium}}</td>
<td class="num">{{.Low}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No control family data.</p>{{end}}
</div>

<h3>Host Compliance Matrix</h3>
<div class="card">
{{if .Matrix}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Host compliance matrix"><table>
<thead><tr><th>Host</th><th>FIPS</th><th>auditd</th><th>MAC</th><th>fapolicyd</th><th>Time sync</th><th>Auto updates</th><th>Checks passing</th></tr></thead>
<tbody>
{{range .Matrix}}<tr>
<td>{{.Host}}</td><td>{{.FIPS}}</td><td>{{.Auditd}}</td><td class="mono">{{.MAC}}</td>
<td class="mono">{{.Fapolicyd}}</td>
<td>{{.Time}}</td><td>{{.Updates}}</td><td class="num">{{.Pass}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No host compliance data.</p>{{end}}
</div>
{{else}}
<div class="card"><p class="empty">Compliance summary was unavailable from the server.</p></div>
{{end}}
</section>

<section>
<div class="section-head"><h2>Runtime eBPF Detections</h2><p class="section-note">{{if .HasRuntime}}{{.RuntimeActiveNote}}{{else}}runtime data unavailable{{end}}</p></div>
{{if .HasRuntime}}
<div class="card">
{{if .Sensors}}
<div class="table-wrap" tabindex="0" role="region" aria-label="Runtime sensors"><table>
<thead><tr><th>Host</th><th>Status</th><th>Mode</th><th>Active</th><th>BTF</th><th>Kernel</th><th>Open detections</th></tr></thead>
<tbody>
{{range .Sensors}}<tr>
<td>{{.Host}}</td><td>{{.Status}}</td><td class="mono">{{.Mode}}</td>
<td>{{.Active}}</td><td>{{.BTF}}</td><td class="mono">{{.Kernel}}</td><td class="num">{{.Open}}</td>
</tr>{{end}}
</tbody>
</table></div>
{{else}}<p class="empty">No sensor data.</p>{{end}}
</div>

{{if .MITRE}}
<h3>MITRE ATT&amp;CK Breakdown</h3>
<div class="card">
<div class="table-wrap" tabindex="0" role="region" aria-label="MITRE ATT&amp;CK breakdown"><table>
<thead><tr><th>Technique</th><th>Rule</th><th>Severity</th><th>Count</th><th>Title</th></tr></thead>
<tbody>
{{range .MITRE}}<tr>
<td class="mono">{{.Technique}}</td><td class="mono">{{.Rule}}</td>
<td><span class="badge sev-{{.SeverityClass}}">{{.Severity}}</span></td>
<td class="num">{{.Count}}</td><td>{{.Title}}</td>
</tr>{{end}}
</tbody>
</table></div>
</div>
{{end}}

{{if .Detections}}
<h3>Recent Detections</h3>
<div class="card">
<div class="table-wrap" tabindex="0" role="region" aria-label="Recent detections"><table>
<thead><tr><th>Time (UTC)</th><th>Host</th><th>Kind</th><th>Severity</th><th>MITRE</th><th>Rule</th><th>Process</th><th>Detail</th></tr></thead>
<tbody>
{{range .Detections}}<tr>
<td class="mono">{{.Time}}</td><td class="host">{{.Host}}</td><td>{{.Kind}}</td>
<td><span class="badge sev-{{.SeverityClass}}">{{.Severity}}</span></td>
<td class="mono">{{.MITRE}}</td><td class="mono">{{.Rule}}</td>
<td class="mono">{{.Process}}</td><td class="muted">{{.Detail}}</td>
</tr>{{end}}
</tbody>
</table></div>
</div>
{{end}}
{{else}}
<div class="card"><p class="empty">Runtime summary was unavailable from the server.</p></div>
{{end}}
</section>
</main>
<footer>
<p>Generated by the Vulnfrog CLI from your self-hosted server. This report is a point-in-time snapshot and contains no external references or remote assets.</p>
</footer>
</body>
</html>
`
