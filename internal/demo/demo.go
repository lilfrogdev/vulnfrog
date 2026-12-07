package demo

import (
	"context"
	"fmt"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	DemoAdminEmail    = "admin@vulnfrog.local"
	DemoAdminPassword = "vulnfrog-demo"
)

type Result struct {
	Seeded       bool
	AdminEmail   string
	AdminPass    string
	DemoAPIKey   string
	HostsCreated int
}

func Seed(ctx context.Context, st store.Store, authenticator *auth.LocalAdminAuth) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	wid := models.DefaultWorkspaceID

	needsSetup, err := authenticator.NeedsSetup(ctx, wid)
	if err != nil {
		return nil, err
	}
	if needsSetup {
		if _, err := authenticator.SetupAdmin(ctx, wid, DemoAdminEmail, DemoAdminPassword); err != nil {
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
			AdminPass:  DemoAdminPassword,
		}, nil
	}

	_, rawKey, err := authenticator.CreateAPIKey(ctx, wid, "demo-mcp-key", []string{auth.ScopeRead, auth.ScopeWrite}, nil)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	an := analyzer.New(demoOSVQuerier{})
	policy := models.DefaultPolicy(wid)
	plans := demoHostPlans(now)

	var primaryHost *models.Host
	var primaryFindings []models.Finding
	for _, plan := range plans {
		host, findings, err := seedHost(ctx, st, an, wid, policy, plan)
		if err != nil {
			return nil, err
		}
		if primaryHost == nil {
			primaryHost = host
			primaryFindings = findings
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
		AdminPass:    DemoAdminPassword,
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

func seedHost(ctx context.Context, st store.Store, an *analyzer.Analyzer, wid string, policy models.Policy, plan hostPlan) (*models.Host, []models.Finding, error) {
	host := plan.host
	host.WorkspaceID = wid
	if host.CreatedAt.IsZero() {
		host.CreatedAt = plan.prevAt.Add(-48 * time.Hour)
	}
	if err := st.UpsertHost(ctx, host); err != nil {
		return nil, nil, err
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
		return nil, nil, err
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
		return nil, nil, err
	}
	if !plan.firstSeenAt.IsZero() {
		prevResult := an.Analyze(ctx, wid, host, prevSnap, nil, policy, nil)
		if _, err := st.ReplaceHostFindings(ctx, wid, host.ID, prevResult.Findings, plan.firstSeenAt); err != nil {
			return nil, nil, err
		}
	}
	result := an.Analyze(ctx, wid, host, currSnap, &prevSnap, policy, nil)

	if _, err := st.ReplaceHostFindings(ctx, wid, host.ID, result.Findings, plan.currAt); err != nil {
		return nil, nil, err
	}
	if err := st.CreateDriftEvents(ctx, result.Drift); err != nil {
		return nil, nil, err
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
		return nil, nil, err
	}
	return &host, result.Findings, nil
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
		AgentVersion:  "0.3.0",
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
		Source:        "file",
		Target:        "api.acme-prod.dev:443",
		Subject:       "CN=api.acme-prod.dev",
		Issuer:        "Let's Encrypt R3",
		SANs:          []string{"api.acme-prod.dev"},
		NotBefore:     now.Add(-85 * 24 * time.Hour),
		NotAfter:      now.Add(5 * 24 * time.Hour),
		DaysRemaining: 5,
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
		Tags:          map[string]string{"env": "prod", "role": "api", "region": "eu-central"},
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
			Compliance:        compliance,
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
		Kernel:        "5.15.0-119-generic",
		Arch:          "amd64",
		UptimeSeconds: 2_419_200,
		IPs:           []string{"198.51.100.22", "10.0.1.24"},
		AgentVersion:  "0.3.0",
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
		Tags:          map[string]string{"env": "prod", "role": "database", "region": "us-east"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-63 * 24 * time.Hour),
	}

	return hostPlan{
		host: host,
		prev: models.SnapshotFacts{
			Host:         meta,
			Ports:        prevPorts,
			Firewall:     models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
			SSH:          ssh,
			Docker:       models.DockerPosture{Available: true, Containers: []models.DockerContainer{}},
			Packages:     packages,
			TLSCerts:     []models.TLSCertInfo{prevCert},
			Processes:    prevProcesses,
			Services:     prevServices,
			Compliance:   compliance,
			SnapshotMode: models.SnapshotModeFull,
		},
		curr: models.SnapshotFacts{
			Host:              meta,
			Ports:             currPorts,
			Firewall:          models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow", DefaultOutbound: "allow", Rules: []models.FirewallRule{}},
			SSH:               ssh,
			Docker:            models.DockerPosture{Available: true, Containers: []models.DockerContainer{exporter}},
			Packages:          packages,
			TLSCerts:          []models.TLSCertInfo{currCert},
			Processes:         currProcesses,
			Services:          currServices,
			ContainerPackages: currContainerPackages,
			Compliance:        compliance,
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
		AgentVersion:  "0.3.0",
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
		Source:        "file",
		Target:        "db-01:5432",
		Subject:       "CN=db-01",
		Issuer:        "CN=Vulnfrog Internal CA",
		SANs:          []string{"db-01", "10.20.4.11"},
		NotBefore:     now.Add(-275 * 24 * time.Hour),
		NotAfter:      now.Add(90 * 24 * time.Hour),
		DaysRemaining: 90,
	}
	compliance := &models.CompliancePosture{
		FIPSEnabled:          true,
		CryptoPolicy:         "FIPS",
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
	}
	processes := []models.ProcessInfo{
		{PID: 811, PPID: 1, User: "root", Comm: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 1604, PPID: 1, User: "postgres", Comm: "postgres", Args: "/usr/pgsql-15/bin/postgres -D /var/lib/pgsql/15/data"},
	}
	services := []models.ServiceInfo{
		{Unit: "sshd.service", ActiveState: "active", SubState: "running", Description: "OpenSSH server daemon", PID: 811, Process: "sshd", User: "root"},
		{Unit: "postgresql-15.service", ActiveState: "active", SubState: "running", Description: "PostgreSQL 15 database server", PID: 1604, Process: "postgres", User: "postgres"},
		{Unit: "auditd.service", ActiveState: "active", SubState: "running", Description: "Security Auditing Service", PID: 704, Process: "auditd", User: "root"},
	}
	facts := models.SnapshotFacts{
		Host:         meta,
		Ports:        []models.ListeningSocket{sshSocket, pgSocket},
		Firewall:     models.FirewallPosture{Backend: "firewalld", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
		SSH:          ssh,
		Docker:       models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages:     packages,
		TLSCerts:     []models.TLSCertInfo{cert},
		Processes:    processes,
		Services:     services,
		Compliance:   compliance,
		SnapshotMode: models.SnapshotModeFull,
	}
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
		Tags:          map[string]string{"env": "prod", "role": "database", "region": "us-gov-east", "tier": "fedramp"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-120 * 24 * time.Hour),
	}
	return hostPlan{
		host:        host,
		prev:        facts,
		curr:        facts,
		prevAt:      now.Add(-9 * time.Hour),
		currAt:      now.Add(-2 * time.Minute),
		firstSeenAt: now.Add(-20 * 24 * time.Hour),
	}
}

func workerEdgeHost(now time.Time) hostPlan {
	meta := models.HostMetadata{
		Hostname:      "worker-edge-3",
		OS:            "linux",
		Distro:        "Debian",
		DistroVersion: "12.5",
		Kernel:        "6.1.0-21-amd64",
		Arch:          "amd64",
		UptimeSeconds: 907_200,
		IPs:           []string{"203.0.113.77", "10.0.3.30"},
		AgentVersion:  "0.3.0",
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
	compliance := &models.CompliancePosture{
		FIPSEnabled:          false,
		CryptoPolicy:         "DEFAULT",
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
		Host:         meta,
		Ports:        []models.ListeningSocket{sshSocket},
		Firewall:     models.FirewallPosture{Backend: "nftables", Active: true, DefaultInbound: "deny", DefaultOutbound: "allow", Rules: []models.FirewallRule{ufwRuleFrom(22, "10.0.0.0/8")}},
		SSH:          ssh,
		Docker:       models.DockerPosture{Available: false, Containers: []models.DockerContainer{}},
		Packages:     packages,
		Processes:    processes,
		Services:     services,
		Compliance:   compliance,
		SnapshotMode: models.SnapshotModeFull,
	}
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
		Tags:          map[string]string{"env": "prod", "role": "worker", "region": "us-west"},
		Status:        models.HostStatusOnline,
		CreatedAt:     now.Add(-45 * 24 * time.Hour),
	}
	return hostPlan{
		host:        host,
		prev:        facts,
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
