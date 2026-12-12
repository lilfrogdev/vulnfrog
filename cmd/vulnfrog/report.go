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
	CryptoPQCEndpoints string
	CryptoLegacyTLS    string
	CryptoWeakCerts    string
	CryptoSSH          string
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
		tags := formatHostTags(host.Tags)
		if tags == "-" {
			tags = "—"
		}
		data.Hosts = append(data.Hosts, reportHostRow{
			Hostname:    host.Hostname,
			Status:      string(host.Status),
			Posture:     fmt.Sprintf("%d", host.PostureScore),
			IPs:         formatHostIPs(host.IPs),
			Exposure:    exposure,
			CritHigh:    fmt.Sprintf("%d / %d", host.FindingCounts.Critical, host.FindingCounts.High),
			RuntimeMode: mode,
			Tags:        tags,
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
		data.CryptoPQCEndpoints = fmt.Sprintf("%d/%d", crypto.TLSPQCEnabled, crypto.TLSEndpointsTotal)
		data.CryptoLegacyTLS = fmt.Sprintf("%d", crypto.TLSLegacyCount)
		data.CryptoWeakCerts = fmt.Sprintf("%d", crypto.WeakCertCount)
		data.CryptoSSH = fmt.Sprintf("%d/%d", crypto.SSHPQCHosts, crypto.SSHTotalHosts)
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
:root{color-scheme:light;
--bg:oklch(97.8% .004 255);--surface:oklch(100% 0 0);--surface-2:oklch(96.4% .006 255);
--text:oklch(24% .02 255);--muted:oklch(52% .02 255);--border:oklch(89% .008 255);
--accent:oklch(55% .14 255);--accent-soft:oklch(93% .04 255);
--good:oklch(55% .14 155);--good-soft:oklch(94% .05 155);
--warn:oklch(62% .14 85);--warn-soft:oklch(95% .06 85);
--bad:oklch(52% .2 25);--bad-soft:oklch(94% .05 25);
--crit:oklch(45% .21 15);--crit-soft:oklch(94% .06 15);
--shadow:0 1px 2px oklch(20% .02 255 / .06),0 10px 30px oklch(20% .02 255 / .05)}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;
--bg:oklch(18% .012 255);--surface:oklch(22% .014 255);--surface-2:oklch(26% .016 255);
--text:oklch(94% .006 255);--muted:oklch(70% .014 255);--border:oklch(33% .014 255);
--accent:oklch(72% .12 255);--accent-soft:oklch(30% .05 255);
--good:oklch(76% .13 155);--good-soft:oklch(30% .05 155);
--warn:oklch(80% .13 85);--warn-soft:oklch(32% .05 85);
--bad:oklch(70% .17 25);--bad-soft:oklch(32% .07 25);
--crit:oklch(66% .2 15);--crit-soft:oklch(32% .07 15);
--shadow:0 1px 2px oklch(0% 0 0 / .4)}}
:root[data-theme="light"]{color-scheme:light;
--bg:oklch(97.8% .004 255);--surface:oklch(100% 0 0);--surface-2:oklch(96.4% .006 255);
--text:oklch(24% .02 255);--muted:oklch(52% .02 255);--border:oklch(89% .008 255);
--accent:oklch(55% .14 255);--accent-soft:oklch(93% .04 255);
--good:oklch(55% .14 155);--good-soft:oklch(94% .05 155);
--warn:oklch(62% .14 85);--warn-soft:oklch(95% .06 85);
--bad:oklch(52% .2 25);--bad-soft:oklch(94% .05 25);
--crit:oklch(45% .21 15);--crit-soft:oklch(94% .06 15)}
:root[data-theme="dark"]{color-scheme:dark;
--bg:oklch(18% .012 255);--surface:oklch(22% .014 255);--surface-2:oklch(26% .016 255);
--text:oklch(94% .006 255);--muted:oklch(70% .014 255);--border:oklch(33% .014 255);
--accent:oklch(72% .12 255);--accent-soft:oklch(30% .05 255);
--good:oklch(76% .13 155);--good-soft:oklch(30% .05 155);
--warn:oklch(80% .13 85);--warn-soft:oklch(32% .05 85);
--bad:oklch(70% .17 25);--bad-soft:oklch(32% .07 25);
--crit:oklch(66% .2 15);--crit-soft:oklch(32% .07 15)}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
-webkit-font-smoothing:antialiased}
.topbar{display:flex;align-items:flex-start;justify-content:space-between;gap:24px;
padding:40px clamp(20px,4vw,56px) 28px;border-bottom:1px solid var(--border);
background:linear-gradient(180deg,var(--surface) 0%,var(--bg) 100%)}
.eyebrow{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--accent)}
h1{margin:6px 0 8px;font-size:clamp(24px,3vw,36px);letter-spacing:-.02em;line-height:1.15}
.sub{margin:0;color:var(--muted);font-size:13.5px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.theme-toggle{flex:none;border:1px solid var(--border);background:var(--surface);color:var(--text);
border-radius:999px;padding:8px 16px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;box-shadow:var(--shadow)}
.theme-toggle:hover{border-color:var(--accent)}
main{max-width:1180px;margin:0 auto;padding:32px clamp(16px,4vw,40px) 72px}
section{margin-top:34px}
.section-head{display:flex;align-items:baseline;justify-content:space-between;gap:16px;margin-bottom:12px}
h2{margin:0;font-size:18px;letter-spacing:-.01em}
.section-note{margin:0;color:var(--muted);font-size:12.5px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px;margin-top:26px}
.metric{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow)}
.metric-label{display:block;font-size:11.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.metric-value{display:block;margin-top:8px;font-size:26px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;overflow:hidden;box-shadow:var(--shadow)}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{position:sticky;top:0;text-align:left;font-size:11px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;
color:var(--muted);background:var(--surface-2);padding:10px 14px;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:top}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--surface-2)}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.muted{color:var(--muted)}
.empty{padding:20px 18px;margin:0;color:var(--muted);font-size:13.5px}
.badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:2px 10px;
font-size:11px;font-weight:700;letter-spacing:.03em;text-transform:uppercase;border:1px solid transparent;white-space:nowrap}
.badge.ok{color:var(--good);background:var(--good-soft);border-color:color-mix(in oklch,var(--good) 30%,transparent)}
.badge.warn{color:var(--warn);background:var(--warn-soft);border-color:color-mix(in oklch,var(--warn) 30%,transparent)}
.badge.bad{color:var(--bad);background:var(--bad-soft);border-color:color-mix(in oklch,var(--bad) 30%,transparent)}
.badge.neutral{color:var(--muted);background:var(--surface-2);border-color:var(--border)}
.badge.sev-critical{color:var(--crit);background:var(--crit-soft);border-color:color-mix(in oklch,var(--crit) 35%,transparent)}
.badge.sev-high{color:var(--bad);background:var(--bad-soft);border-color:color-mix(in oklch,var(--bad) 30%,transparent)}
.badge.sev-medium{color:var(--warn);background:var(--warn-soft);border-color:color-mix(in oklch,var(--warn) 30%,transparent)}
.badge.sev-low{color:var(--accent);background:var(--accent-soft);border-color:color-mix(in oklch,var(--accent) 30%,transparent)}
.badge.sev-info{color:var(--muted);background:var(--surface-2);border-color:var(--border)}
.compliance-head{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.stat{display:inline-flex;align-items:baseline;gap:8px;background:var(--surface);border:1px solid var(--border);
border-radius:10px;padding:8px 12px;font-size:12.5px;color:var(--muted)}
.stat b{font-size:15px;color:var(--text);font-variant-numeric:tabular-nums}
footer{max-width:1180px;margin:0 auto;padding:0 clamp(16px,4vw,40px) 56px;color:var(--muted);font-size:12px}
@media print{
:root,:root[data-theme="dark"]{color-scheme:light;
--bg:#fff;--surface:#fff;--surface-2:#f2f2f2;--surface-muted:#f2f2f2;
--text:#000;--muted:#333;--border:#bbb;
--accent:#000;--accent-soft:#eee;--good:#000;--good-soft:#eee;
--warn:#000;--warn-soft:#eee;--bad:#000;--bad-soft:#eee;
--crit:#000;--crit-soft:#eee;--shadow:none}
.theme-toggle{display:none}
body{background:#fff;color:#000;font-size:11pt}
.topbar{background:#fff;border-color:#bbb;padding:24px 0 16px}
main,footer{max-width:100%;padding:0}
.card,.metric{box-shadow:none;border-color:#bbb}
.metric{background:#fff}
section,.metric,.card{break-inside:avoid}
thead{display:table-header-group}
tr{break-inside:avoid}
th{background:#f2f2f2;color:#000}
td,th{border-color:#ccc}
}
</style>
</head>
<body>
<header class="topbar">
<div>
<div class="eyebrow">Vulnfrog</div>
<h1>Executive Security &amp; Compliance Report</h1>
<p class="sub">
<span>Generated {{.GeneratedAt}}</span>
<span>·</span>
<span>Server {{.ServerVersion}}</span>
<span>·</span>
<span class="badge {{if .FIPS}}ok{{else}}warn{{end}}">{{.FIPSBadge}}</span>
{{if .DemoMode}}<span class="badge neutral">demo mode</span>{{end}}
</p>
</div>
<button id="theme-toggle" class="theme-toggle" type="button" aria-label="Toggle light or dark theme">Toggle theme</button>
</header>
<main>
<section>
<div class="metrics">
<div class="metric"><span class="metric-label">Evidence Confidence &amp; Coverage</span><span class="metric-value">{{with .Evidence}}{{.Level}} · {{.ObservedHosts}}/{{.TotalHosts}}{{else}}n/a{{end}}</span></div>
<div class="metric"><span class="metric-label">Posture Score</span><span class="metric-value">{{.PostureScore}}</span></div>
<div class="metric"><span class="metric-label">Hosts Online / Total</span><span class="metric-value">{{.HostsOnline}}</span></div>
<div class="metric"><span class="metric-label">Critical / High Open</span><span class="metric-value">{{.CritHighOpen}}</span></div>
<div class="metric"><span class="metric-label">Exposed Ports / Attack Paths</span><span class="metric-value">{{.ExposedSurface}}</span></div>
<div class="metric"><span class="metric-label">Compliance Readiness · Overdue SLAs</span><span class="metric-value">{{.ComplianceReadiness}}</span></div>
<div class="metric"><span class="metric-label">Active eBPF Sensors</span><span class="metric-value">{{.ActiveSensors}}</span></div>
<div class="metric"><span class="metric-label">PQC Readiness</span><span class="metric-value">{{.PQCReadiness}}</span></div>
</div>
</section>

<section>
<div class="section-head"><h2>Evidence Confidence &amp; Operational Readiness</h2>
{{with .Evidence}}<span class="badge {{if eq .Level "high"}}ok{{else if eq .Level "degraded"}}warn{{else}}bad{{end}}">{{.Level}}</span>{{end}}</div>
<div class="card">
{{with .Evidence}}
<table><tbody>
<tr><td>Coverage</td><td>{{.ObservedHosts}}/{{.TotalHosts}} hosts observed · {{.StaleHosts}} stale hosts · {{.CollectorGaps}} collector gaps</td></tr>
<tr><td>Analysis</td><td>{{.AnalysisPending}} pending · {{.AnalysisFailed}} failed</td></tr>
<tr><td>Advisories</td><td>{{.AdvisoryStatus}}{{with .AdvisoryLastError}} — {{.}}{{end}}</td></tr>
<tr><td>Runtime drops</td><td>{{.RuntimeCaptureDropped}} capture · {{.RuntimeDeliveryDropped}} delivery</td></tr>
<tr><td>Outbox</td><td>{{.OutboxPending}} pending · {{.OutboxDeadLetter}} dead letters</td></tr>
<tr><td>Log uploads</td><td>{{.LogUploadPending}} pending · {{.LogUploadFailed}} failed</td></tr>
{{with .Reasons}}<tr><td>Reasons</td><td><ul>{{range .}}<li>{{.}}</li>{{end}}</ul></td></tr>{{end}}
</tbody></table>
{{else}}<p class="empty">Evidence confidence metadata was not reported by the server.</p>{{end}}
</div>
</section>

<section>
<div class="section-head"><h2>Fleet Posture &amp; Trust Boundaries</h2><p class="section-note">{{len .Hosts}} hosts</p></div>
<div class="card">
{{if .Hosts}}
<div class="table-wrap"><table>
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
<span class="stat">TLS PQC endpoints <b>{{.CryptoPQCEndpoints}}</b></span>
<span class="stat">Legacy TLS <b>{{.CryptoLegacyTLS}}</b></span>
<span class="stat">Weak certs <b>{{.CryptoWeakCerts}}</b></span>
<span class="stat">SSH PQC hosts <b>{{.CryptoSSH}}</b></span>
</div>
<div class="card">
{{if .CryptoEndpoints}}
<div class="table-wrap"><table>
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
<div class="table-wrap"><table>
<thead><tr><th>Host</th><th>Bind</th><th>Process / Container</th><th>Firewall</th><th>Risk</th><th>Attack Path</th></tr></thead>
<tbody>
{{range .Surface}}<tr>
<td>{{.Host}}</td>
<td class="mono">{{.Bind}}</td>
<td>{{.Process}}</td>
<td>{{.Firewall}}</td>
<td><span class="badge sev-{{.RiskClass}}">{{.Risk}}</span></td>
<td>{{if .Toxic}}<span class="badge bad">Attack path</span>{{else}}<span class="muted">—</span>{{end}}</td>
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
<div class="table-wrap"><table>
<thead><tr><th>Severity</th><th>Host</th><th>Category</th><th>NIST Controls</th><th>SLA</th><th>Title</th><th>Remediation</th></tr></thead>
<tbody>
{{range .Findings}}<tr>
<td><span class="badge sev-{{.SeverityClass}}">{{.Severity}}</span></td>
<td>{{.Host}}</td>
<td>{{.Category}}</td>
<td class="mono">{{.Controls}}</td>
<td>{{.SLA}}</td>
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
<div class="table-wrap"><table>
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

<div class="section-head" style="margin-top:18px"><h2 style="font-size:15px">Host Compliance Matrix</h2></div>
<div class="card">
{{if .Matrix}}
<div class="table-wrap"><table>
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
<div class="table-wrap"><table>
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
<div class="section-head" style="margin-top:18px"><h2 style="font-size:15px">MITRE ATT&amp;CK Breakdown</h2></div>
<div class="card">
<div class="table-wrap"><table>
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
<div class="section-head" style="margin-top:18px"><h2 style="font-size:15px">Recent Detections</h2></div>
<div class="card">
<div class="table-wrap"><table>
<thead><tr><th>Time (UTC)</th><th>Host</th><th>Kind</th><th>Severity</th><th>MITRE</th><th>Rule</th><th>Process</th><th>Detail</th></tr></thead>
<tbody>
{{range .Detections}}<tr>
<td class="mono">{{.Time}}</td><td>{{.Host}}</td><td>{{.Kind}}</td>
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
<script>
(function () {
  var root = document.documentElement;
  var button = document.getElementById("theme-toggle");
  try {
    var saved = localStorage.getItem("vulnfrog-theme");
    if (saved === "light" || saved === "dark") {
      root.setAttribute("data-theme", saved);
    }
  } catch (err) {}
  if (!button) {
    return;
  }
  button.addEventListener("click", function () {
    var current = root.getAttribute("data-theme");
    if (current !== "light" && current !== "dark") {
      current = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    var next = current === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {
      localStorage.setItem("vulnfrog-theme", next);
    } catch (err) {}
  });
})();
</script>
</body>
</html>
`
